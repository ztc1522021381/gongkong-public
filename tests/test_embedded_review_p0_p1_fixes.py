"""Regression tests for all 7 review fixes (P0-1, P0-2, P1-1, P1-2, P1-3, P2-1, P2-2)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gk.bus import adapters as bus  # noqa: E402
from gk.kernel.scope import Scope  # noqa: E402
from gk.packs.embedded.adapters import (  # noqa: E402
    LcedaProAdapter,
    OpenOcdAdapter,
    SerialMonitorAdapter,
    StlinkJlinkAdapter,
)
from gk.packs.embedded.adapters.debug_openocd import (  # noqa: E402
    compute_backup_size,
    persistent_backup_path,
    resolve_idcode_addr,
)
from webapp import api, flash_approvals  # noqa: E402
from webapp import identity as I  # noqa: E402


# ---------------------------------------------------------------------- P0-1 --
def test_p0_1_lceda_offline_actions_work_without_bridge_token(tmp_path, monkeypatch):
    monkeypatch.delenv("GK_LCEDA_BRIDGE_TOKEN", raising=False)
    net_p = tmp_path / "board.json"
    net_p.write_text(json.dumps({"components": [{"ref": "U1", "value": "STM32F407"}], "nets": []}), encoding="utf-8")

    reg = bus.AdapterRegistry(
        allowed_roots=[str(tmp_path)],
        adapter_configs={
            "lceda_pro_bridge": {
                "enabled": True,
                "version": "1.0.0",
                "host": "127.0.0.1",
                "port": 19820,
                "token_env": "GK_LCEDA_BRIDGE_TOKEN",
            }
        },
        strict_lock=True,
    )
    reg.register(LcedaProAdapter())

    # Offline action MUST succeed without token
    r_off = reg.invoke("lceda_pro_bridge", "eda.inspect_netlist", {"netlist_path": str(net_p)}, None)
    assert r_off.ok is True

    # Online bridge action MUST still fail without token
    r_on = reg.invoke("lceda_pro_bridge", "eda.run_erc", {"project_path": str(net_p)}, None)
    assert r_on.ok is False and r_on.error_code == "bridge_token_missing"


# ---------------------------------------------------------------------- P0-2 --
def test_p0_2_l2_invoke_always_calls_record_result():
    recorded: list[tuple] = []

    class _FakeApprovals:
        def consume_or_request_action(self, **_kw):
            return True, {"id": "tk-1", "status": "approved"}

        def record_result(self, aid, tid, uid, ok, note):
            recorded.append((aid, tid, uid, ok, note))

    class _L2Adapter:
        adapter_id = "l2_demo"
        slot = "debug_flash"
        transport = "cli"
        license = "MIT"

        def __init__(self, mode: str):
            self.mode = mode

        def health(self):
            return {"available": True}

        def actions(self):
            return [
                bus.ActionSpec(
                    "debug.reset", "L2_HARDWARE_MUTATE", "reset", requires_approval=True, rollback="manual_recovery"
                )
            ]

        def invoke(self, action: str, params: dict[str, Any], ctx: Any):
            if self.mode == "raise":
                raise RuntimeError("usb crashed")
            return bus.AdapterResult(self.mode == "ok", self.adapter_id, action, f"mode={self.mode}")

    ctx = I.Context("t1", "u1", "s1", role="engineer")
    fa = _FakeApprovals()

    for mode, want_ok in (("ok", True), ("fail", False)):
        reg = bus.AdapterRegistry()
        reg.register(_L2Adapter(mode))
        reg.invoke("l2_demo", "debug.reset", {}, ctx, approvals=fa)
        assert recorded[-1][:4] == ("tk-1", "t1", "u1", want_ok)

    reg_err = bus.AdapterRegistry()
    reg_err.register(_L2Adapter("raise"))
    with pytest.raises(RuntimeError, match="usb crashed"):
        reg_err.invoke("l2_demo", "debug.reset", {}, ctx, approvals=fa)
    assert recorded[-1][:4] == ("tk-1", "t1", "u1", False)
    assert "usb crashed" in recorded[-1][4]


# ---------------------------------------------------------------------- P1-1 --
def test_p1_1_probe_lock_idcode_mapping_and_persistent_backup(tmp_path, monkeypatch):
    # Family-aware DBGMCU_IDCODE addresses
    assert resolve_idcode_addr("stm32f0") == "0x40015800"
    assert resolve_idcode_addr("stm32g0") == "0x40015800"
    assert resolve_idcode_addr("stm32h7") == "0x5c001000"
    assert resolve_idcode_addr("stm32f4") == "0xe0042000"
    assert resolve_idcode_addr("stm32l4") == "0xe0042000"

    # Dynamic page-aligned backup size > 64KB
    big_fw = tmp_path / "big.bin"
    big_fw.write_bytes(b"\xff" * (100 * 1024 + 123))
    bsz = compute_backup_size(big_fw)
    assert bsz == 104 * 1024

    # Persistent backup path is NOT under flash_snapshots
    bp = persistent_backup_path("tenant-x", "tk-99", "app")
    assert "flash_backups" in bp.parts
    assert "flash_snapshots" not in bp.parts

    # Probe lock prevents concurrent collision
    fake_oocd = tmp_path / "openocd.exe"
    fake_oocd.write_bytes(b"bin")
    oocd = OpenOcdAdapter(binary=str(fake_oocd), allow_flash=True)

    class _BusyLock:
        def acquire(self, blocking=False):
            return False

        def release(self):
            pass

    r_busy = oocd.invoke(
        "debug.probe_list",
        {"probe_serial": "SN1234", "_probe_lock_factory": lambda _s: _BusyLock()},
        I.Context("t1", "u1", "s1"),
    )
    assert r_busy.ok is False and r_busy.error_code == "probe_busy"

    # Omitting expected_chip explicitly sets chip_id_verified=False and respects load_addr
    seen_cmds: list[list[str]] = []
    import runtime

    monkeypatch.setattr(
        runtime,
        "exec_cmd",
        lambda cmd, **_kw: (
            seen_cmds.append(list(cmd)),
            SimpleNamespace(returncode=0, stdout="", stderr="", timed_out=False),
        )[1],
    )
    snap = tmp_path / "fw.bin"
    snap.write_bytes(b"\xaa" * (80 * 1024))
    r_ok = oocd.invoke(
        "debug.flash",
        {"load_addr": "0x08020000", "_approval_ticket": {"id": "tk-42", "snapshot_path": str(snap)}},
        I.Context("tenant-x", "u1", "s1"),
    )
    assert r_ok.ok is True
    assert r_ok.data["chip_id_verified"] is False
    assert r_ok.data["load_addr"] == "0x08020000"
    assert r_ok.data["backup_size"] == 80 * 1024
    # Verify backup command targeted persistent out/flash_backups (NOT flash_snapshots)
    assert any("flash_backups" in c and "0x08020000" in c for c in seen_cmds[0])


# ---------------------------------------------------------------------- P1-2 --
def test_p1_2_strict_lock_rejects_missing_version_and_missing_binary_hash(tmp_path):
    fake_bin = tmp_path / "tool.exe"
    fake_bin.write_bytes(b"abc")

    class _A:
        adapter_id = "unpinned"
        slot = "build"
        transport = "cli"
        license = "MIT"

        def health(self):
            return {"available": True}

        def actions(self):
            return [bus.ActionSpec("build.scan_project", "L0_READ", "scan")]

        def invoke(self, action, params, ctx):
            return bus.AdapterResult(True, self.adapter_id, action, "ok")

    reg1 = bus.AdapterRegistry(adapter_configs={"unpinned": {"enabled": True, "version": ""}}, strict_lock=True)
    reg1.register(_A())
    assert reg1.invoke("unpinned", "build.scan_project", {}, None).error_code == "version_lock_missing"

    reg2 = bus.AdapterRegistry(
        adapter_configs={
            "unpinned": {"enabled": True, "version": "1.0.0", "binary": str(fake_bin), "binary_sha256": ""}
        },
        strict_lock=True,
    )
    reg2.register(_A())
    assert reg2.invoke("unpinned", "build.scan_project", {}, None).error_code == "binary_hash_mismatch"


# ---------------------------------------------------------------------- P1-3 --
def test_p1_3_jlink_only_reports_unavailable_and_not_implemented(monkeypatch):
    import shutil

    monkeypatch.setattr(shutil, "which", lambda name: "C:/JLink/JLink.exe" if "JLink" in name else None)
    ad = StlinkJlinkAdapter(binary="C:/nonexistent/STM32_Programmer_CLI.exe")
    h = ad.health()
    assert h["available"] is False
    assert h["jlink_detected"] is True
    assert h["jlink_status"] == "not_implemented"


# ----------------------------------------------------------------- P2-1/P2-2 --
def test_p2_1_serial_send_registers_scope_cleanup_and_p2_2_global_kill_switch(tmp_path, monkeypatch):
    # P2-1: _send registers cleanup on Scope
    closed = {"n": 0}

    class _FakeSer:
        def write(self, data):
            return len(data)

        def close(self):
            closed["n"] += 1

    sm = SerialMonitorAdapter(allowed_ports=["COM8"], serial_factory=lambda p, b, t: _FakeSer(), lock_dir=tmp_path)
    sc = Scope("send-scope")
    r = sm.invoke("inst.serial_send", {"port": "COM8", "payload_hex": "0102", "_scope": sc}, None)
    assert r.ok is True
    sc.dispose()
    assert closed["n"] == 1

    # P2-2: engage_kill_switch terminates active processes
    terminated = {"n": 0}

    class _FakeProc:
        def terminate(self):
            terminated["n"] += 1

    reg = bus.AdapterRegistry()
    reg.register_active_process(_FakeProc())
    assert reg.engage_kill_switch("estop") == 1
    assert terminated["n"] == 1

    # P2-2: API kill switch revokes approvals across MULTIPLE tenants
    monkeypatch.setattr(I, "DB_PATH", tmp_path / "platform.db")
    monkeypatch.setattr(I, "_INIT_DONE_FOR", None)
    I.init_db()
    flash_approvals.consume_or_request_action(
        tenant_id="tenant-a", action="debug.reset", payload_desc="reset-a", payload_obj={"a": 1}, requested_by="u1"
    )
    flash_approvals.consume_or_request_action(
        tenant_id="tenant-b", action="debug.reset", payload_desc="reset-b", payload_obj={"b": 2}, requested_by="u2"
    )

    prev_ks = api._EMBEDDED_KILL_SWITCH
    prev_kr = api._EMBEDDED_KILL_REASON
    try:
        res = api.embedded_kill_switch(
            {"reason": "multi_tenant_estop", "_ctx": I.Context("tenant-a", "admin", "s", role="admin")}
        )
        assert res["ok"] is True
        assert res["revoked_approvals"] == 2
        assert set(res["revoked_tenants"]) == {"tenant-a", "tenant-b"}
    finally:
        api._EMBEDDED_KILL_SWITCH = prev_ks
        api._EMBEDDED_KILL_REASON = prev_kr
