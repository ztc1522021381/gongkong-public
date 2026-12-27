"""Wave 1 tests for embedded external software adapter bus (gk/bus/adapters.py)."""

from __future__ import annotations

import sys
import threading
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import policy  # noqa: E402
from gk.bus import adapters as bus  # noqa: E402
from gk.packs.embedded.adapters import KeilBuildAdapter, SerialMonitorAdapter, build_default_registry  # noqa: E402
from gk.packs.embedded.adapters.inst_serial import SerialPortLock  # noqa: E402
from webapp import api  # noqa: E402
from webapp import identity as I  # noqa: E402


class _MockAdapter:
    adapter_id = "mock_hw"
    slot = "debug_flash"
    transport = "cli"
    license = "MIT"

    def __init__(self):
        self.calls: list[tuple[str, dict]] = []

    def health(self) -> dict[str, Any]:
        return {"available": True}

    def actions(self) -> list[bus.ActionSpec]:
        return [
            bus.ActionSpec("debug.probe_list", "L0_READ", "list probes"),
            bus.ActionSpec("debug.read_mem", "L0_READ", "read memory"),
            bus.ActionSpec("build.compile", "L1_WORKSPACE_WRITE", "compile firmware"),
            bus.ActionSpec("debug.flash", "L2_HARDWARE_MUTATE", "flash firmware", requires_approval=True),
            bus.ActionSpec("debug.reset", "L2_HARDWARE_MUTATE", "reset target", requires_approval=True),
            # Attempted downgrade: declared L0, must be escalated by policy.classify_tool_effects!
            bus.ActionSpec("debug.write_mem", "L0_READ", "write memory"),
        ]

    def invoke(self, action: str, params: dict[str, Any], ctx: Any) -> bus.AdapterResult:
        self.calls.append((action, params))
        return bus.AdapterResult(True, self.adapter_id, action, "ok", data={"called": action})


class _FakeApprovals:
    def __init__(self, approved: bool = False):
        self.approved = approved
        self.requests: list[str] = []

    def consume_or_request(self, *, action, target_path, **_kw):
        self.requests.append(f"flash:{action}:{target_path}")
        return self.approved, {"id": "appr-flash-1", "status": "approved" if self.approved else "pending"}

    def consume_or_request_action(self, *, action, payload_desc="", payload_obj=None, **_kw):
        self.requests.append(f"act:{action}:{payload_desc}")
        return self.approved, {"id": "appr-act-1", "status": "approved" if self.approved else "pending"}


# ----------------------------------------------------------- Policy Mapping --
def test_policy_classifies_all_adapter_actions_single_source():
    for act in policy.ADAPTER_READ_ACTIONS:
        eff = policy.classify_tool_effects(act)
        assert eff == [policy.EFFECT_READ_HOST], f"{act} -> {eff}"
    for act in policy.ADAPTER_WRITE_ACTIONS:
        eff = policy.classify_tool_effects(act)
        assert eff == [policy.EFFECT_WRITE_HOST], f"{act} -> {eff}"
    for act in policy.ADAPTER_HW_MUTATE_ACTIONS:
        eff = policy.classify_tool_effects(act)
        assert policy.EFFECT_WRITE_DEVICE in eff and policy.requires_approval(eff), f"{act} -> {eff}"
    # debug.read_mem must NOT be auto-allowed in policy.py (anti Read-Clear default)
    assert not policy.is_effect_auto_allowed(policy.classify_tool_effects("debug.read_mem"))
    # Unknown action fails closed
    assert policy.classify_tool_effects("eda.mystery_action") == [policy.EFFECT_UNKNOWN]


# ------------------------------------------------------- Bus Gatekeeping -----
def test_adapter_bus_l0_l1_l2_and_read_mem_safeguard(tmp_path):
    mock = _MockAdapter()
    reg = bus.AdapterRegistry(allowed_roots=[str(tmp_path)])
    reg.register(mock)
    ctx = I.Context("t1", "u1", "s1", role="engineer")

    # L0 allowed directly
    r0 = reg.invoke("mock_hw", "debug.probe_list", {}, ctx)
    assert r0.ok is True

    # L1 blocks path outside allowed_roots and protected governance files
    outside = tmp_path.parent / "outside.uvprojx"
    r_out = reg.invoke("mock_hw", "build.compile", {"project_path": str(outside)}, ctx)
    assert r_out.ok is False and r_out.error_code == "path_denied"

    r_req = reg.invoke("mock_hw", "build.compile", {"project_path": str(tmp_path / "requirements.json")}, ctx)
    assert r_req.ok is False and r_req.error_code == "path_denied"

    # debug.read_mem: SRAM & Flash allowed in L0
    assert reg.invoke("mock_hw", "debug.read_mem", {"addr": "0x20000000", "size": 64}, ctx).ok is True
    assert reg.invoke("mock_hw", "debug.read_mem", {"addr": "0x08000000", "size": 256}, ctx).ok is True

    # debug.read_mem: Peripheral Read-Clear region (0x40013800) & oversized read MUST escalate to L2!
    r_periph = reg.invoke("mock_hw", "debug.read_mem", {"addr": "0x40013800", "size": 16}, ctx)
    assert r_periph.ok is False and r_periph.error_code == "approval_required"
    r_big = reg.invoke("mock_hw", "debug.read_mem", {"addr": "0x20000000", "size": 131072}, ctx)
    assert r_big.ok is False and r_big.error_code == "approval_required"

    # Declared L0 downgrade on debug.write_mem is blocked by policy escalation
    r_down = reg.invoke("mock_hw", "debug.write_mem", {"addr": "0x20000000", "hex_bytes": "01"}, ctx)
    assert r_down.ok is False and r_down.error_code == "approval_required"

    # L2 with unapproved vs approved ticket
    fw = tmp_path / "app.hex"
    fw.write_text(":00000001FF\n", encoding="utf-8")
    fa_deny = _FakeApprovals(approved=False)
    r_l2_pending = reg.invoke(
        "mock_hw", "debug.flash", {"firmware_path": str(fw), "probe_serial": "STLINK1234"}, ctx, approvals=fa_deny
    )
    assert r_l2_pending.ok is False and r_l2_pending.error_code == "approval_required"
    assert r_l2_pending.data["status"] == "pending_approval"

    fa_ok = _FakeApprovals(approved=True)
    r_l2_ok = reg.invoke(
        "mock_hw", "debug.flash", {"firmware_path": str(fw), "probe_serial": "STLINK1234"}, ctx, approvals=fa_ok
    )
    assert r_l2_ok.ok is True

    # Invalid probe serial (CLI flag injection) rejected
    r_bad_sn = reg.invoke("mock_hw", "debug.reset", {"probe_serial": "-ob RDP=0xCC"}, ctx, approvals=fa_ok)
    assert r_bad_sn.ok is False and r_bad_sn.error_code == "invalid_probe_serial"


# --------------------------------------------------- Local Bridge Security ---
def test_local_bridge_auth_and_config_guards(monkeypatch):
    bus.validate_local_bridge_request(
        {"Origin": "http://127.0.0.1:19820", "X-Bridge-Token": "tok-secret"},
        "127.0.0.1:19820",
        "tok-secret",
    )
    with pytest.raises(PermissionError):
        bus.validate_local_bridge_request({"X-Bridge-Token": "tok-secret"}, "evil.example:19820", "tok-secret")
    with pytest.raises(PermissionError):
        bus.validate_local_bridge_request(
            {"Origin": "https://evil.example", "X-Bridge-Token": "tok-secret"}, "127.0.0.1:19820", "tok-secret"
        )
    with pytest.raises(PermissionError):
        bus.validate_local_bridge_request({"X-Bridge-Token": "wrong"}, "127.0.0.1:19820", "tok-secret")

    class _BridgeMock(_MockAdapter):
        adapter_id = "lceda_pro_bridge"
        slot = "eda_board"
        transport = "bridge_local"

        def actions(self):
            return [bus.ActionSpec("eda.run_erc", "L0_READ", "erc", requires_bridge=True)]

    monkeypatch.delenv("GK_LCEDA_BRIDGE_TOKEN", raising=False)
    reg = bus.AdapterRegistry(
        adapter_configs={
            "lceda_pro_bridge": {
                "enabled": True,
                "version": "1.0.0",
                "host": "127.0.0.1",
                "token_env": "GK_LCEDA_BRIDGE_TOKEN",
            }
        }
    )
    reg.register(_BridgeMock())
    r = reg.invoke("lceda_pro_bridge", "eda.run_erc", {}, None)
    assert r.ok is False and r.error_code == "bridge_token_missing"


# ------------------------------------------------------ Keil & Serial Tests --
def test_keil_adapter_scan_project(tmp_path):
    (tmp_path / "demo.uvprojx").write_text("<Project/>", encoding="utf-8")
    (tmp_path / "main.c").write_text("int main(void){return 0;}", encoding="utf-8")
    adapter = KeilBuildAdapter()
    h = adapter.health()
    assert "available" in h
    res = adapter.invoke("build.scan_project", {"project_path": str(tmp_path)}, None)
    assert res.ok is True
    assert len(res.data["projects"]) == 1
    assert len(res.data["sources"]) == 1


def test_serial_adapter_mutex_and_guaranteed_close_on_error(tmp_path):
    closed = {"n": 0}
    opened = {"n": 0}

    class _FakeSerial:
        def __init__(self, port, baud, timeout):
            opened["n"] += 1

        def read(self, _n):
            raise OSError("USB unplugged")

        def write(self, data):
            return len(data)

        def close(self):
            closed["n"] += 1

    adapter = SerialMonitorAdapter(
        allowed_ports=["COM9"],
        serial_factory=lambda p, b, t: _FakeSerial(p, b, t),
        lock_dir=tmp_path,
    )
    # Disallowed port rejected
    r_deny = adapter.invoke("inst.serial_capture", {"port": "COM1"}, None)
    assert r_deny.ok is False and r_deny.error_code == "port_denied"

    # Exception during read MUST still close handle AND release COM port lock
    r_err = adapter.invoke("inst.serial_capture", {"port": "COM9", "duration_ms": 100}, None)
    assert r_err.ok is False and r_err.error_code == "serial_error"
    assert opened["n"] == 1 and closed["n"] == 1

    # Lock must be acquirable again immediately after exception recovery
    lk = SerialPortLock("COM9", lock_dir=tmp_path)
    assert lk.acquire(blocking=False) is True
    try:
        r_busy = adapter.invoke("inst.serial_capture", {"port": "COM9", "duration_ms": 100}, None)
        assert r_busy.ok is False and r_busy.error_code == "port_busy"
    finally:
        lk.release()

    # Concurrent double-lock on same COM port: exactly one winner
    winners: list[bool] = []
    guard = threading.Lock()
    barrier = threading.Barrier(2)

    def contend():
        lk2 = SerialPortLock("COM9", lock_dir=tmp_path)
        barrier.wait()
        got = lk2.acquire(blocking=False)
        with guard:
            winners.append(got)
        if got:
            lk2.release()

    ts = [threading.Thread(target=contend) for _ in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert winners.count(True) == 1


# ------------------------------------------------------- API & Config Smoke --
def test_embedded_adapter_routes_and_default_registry():
    reg = build_default_registry(ROOT)
    ids = {a.adapter_id for a in reg.list_all()}
    assert {"keil_mdk", "serial_monitor"}.issubset(ids)

    api.validate_route_permissions()
    assert api.GET_ROUTE_PERMISSIONS["/api/embedded/adapters"] == "user"
    assert api.POST_ROUTE_PERMISSIONS["/api/embedded/adapters/invoke"] == "engineer"

    listed = api.embedded_adapters({})
    assert listed["ok"] is True
    assert isinstance(listed["adapters"], list)
