"""v1.2 mother-plan alignment tests: D1 Scope, D3 BaseToolBox/rollback/artifact_hashes, D4 binary_sha256, G1/G2."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gk.bus import adapters as bus  # noqa: E402
from gk.bus.tools import BaseToolBox  # noqa: E402
from gk.kernel.scope import ROLLBACK_CLASSES, Scope  # noqa: E402
from gk.packs.embedded.adapters import OpenOcdAdapter, SerialMonitorAdapter, StlinkJlinkAdapter  # noqa: E402
from webapp import api  # noqa: E402
from webapp import identity as I  # noqa: E402


def test_d3_action_spec_rollback_enum_and_aliases():
    assert bus.ActionSpec("build.compile", "L1_WORKSPACE_WRITE", "x", rollback="auto_clean").rollback == "auto_cleanup"
    assert (
        bus.ActionSpec("debug.flash", "L2_HARDWARE_MUTATE", "x", rollback="manual_restore").rollback
        == "manual_recovery"
    )
    assert (
        bus.ActionSpec("inst.serial_send", "L2_HARDWARE_MUTATE", "x", rollback="irreversible").rollback
        == "irreversible"
    )
    assert all(c in ROLLBACK_CLASSES for c in ("auto_cleanup", "manual_recovery", "irreversible"))
    with pytest.raises(ValueError, match="rollback"):
        bus.ActionSpec("build.compile", "L1_WORKSPACE_WRITE", "x", rollback="magic_undo")
    with pytest.raises(ValueError, match="timeout_s"):
        bus.ActionSpec("build.compile", "L1_WORKSPACE_WRITE", "x", timeout_s=0)


def test_d1_d3_d4_scope_toolbox_artifact_hash_and_binary_lock(tmp_path):
    fake_bin = tmp_path / "tool.exe"
    fake_bin.write_bytes(b"trusted-binary")
    good_sha = hashlib.sha256(b"trusted-binary").hexdigest()
    art_file = tmp_path / "out.bin"
    art_file.write_bytes(b"firmware-bytes")
    art_sha = hashlib.sha256(b"firmware-bytes").hexdigest()

    class _A:
        adapter_id = "demo_tool"
        slot = "build"
        transport = "cli"
        license = "MIT"

        def health(self):
            return {"available": True}

        def actions(self):
            return [
                bus.ActionSpec("build.scan_project", "L0_READ", "scan", rollback="auto_cleanup"),
                bus.ActionSpec(
                    "debug.reset", "L2_HARDWARE_MUTATE", "reset", requires_approval=True, rollback="manual_recovery"
                ),
            ]

        def invoke(self, action: str, params: dict[str, Any], ctx: Any) -> bus.AdapterResult:
            return bus.AdapterResult(True, self.adapter_id, action, "done", artifacts=[str(art_file)])

    # 1. D4 mismatch blocks invoke
    reg_bad = bus.AdapterRegistry(
        adapter_configs={
            "demo_tool": {"enabled": True, "version": "1.0.0", "binary": str(fake_bin), "binary_sha256": "0" * 64}
        }
    )
    reg_bad.register(_A())
    r_bad = reg_bad.invoke("demo_tool", "build.scan_project", {}, None)
    assert r_bad.ok is False and r_bad.error_code == "binary_hash_mismatch"

    # 2. D4 valid hash allows invoke + D3 auto-computes artifact_hashes + mounts onto BaseToolBox
    reg_ok = bus.AdapterRegistry(
        adapter_configs={
            "demo_tool": {"enabled": True, "version": "1.0.0", "binary": str(fake_bin), "binary_sha256": good_sha}
        }
    )
    reg_ok.register(_A())
    tb = BaseToolBox(tmp_path)
    ctx = I.Context("t1", "u1", "s1", role="engineer")
    mounted = reg_ok.register_on_toolbox(tb, ctx)
    assert "demo_tool.build.scan_project" in mounted
    tr = tb.call("demo_tool.build.scan_project", {})
    assert tr.ok is True
    assert tr.data["artifact_hashes"][str(art_file)] == art_sha

    # 3. G2 Kill Switch blocks L2 immediately
    reg_ok.engage_kill_switch("test_estop")
    r_kill = reg_ok.invoke("demo_tool", "debug.reset", {}, ctx)
    assert r_kill.ok is False and r_kill.error_code == "kill_switch_active"

    # 4. D1 Scope.on_dispose cleans up SerialMonitorAdapter resources
    closed = {"n": 0}

    class _FakeSer:
        def read(self, _n):
            return b"hello\n"

        def close(self):
            closed["n"] += 1

    sm = SerialMonitorAdapter(allowed_ports=["COM7"], serial_factory=lambda p, b, t: _FakeSer(), lock_dir=tmp_path)
    sc = Scope("test-serial")
    res = sm.invoke("inst.serial_capture", {"port": "COM7", "duration_ms": 60, "_scope": sc}, None)
    assert res.ok is True
    sc.dispose()
    assert closed["n"] == 1


def test_g1_chip_id_mismatch_and_backup_firmware_note(tmp_path, monkeypatch):
    fake_oocd = tmp_path / "openocd.exe"
    fake_cube = tmp_path / "STM32_Programmer_CLI.exe"
    snap = tmp_path / "fw.hex"
    fake_oocd.write_bytes(b"bin")
    fake_cube.write_bytes(b"bin")
    snap.write_text(":00000001FF\n", encoding="utf-8")

    import runtime

    # Chip ID mismatch must abort BEFORE flashing
    monkeypatch.setattr(
        runtime,
        "exec_cmd",
        lambda cmd, **_kw: SimpleNamespace(returncode=0, stdout="0xE0042000: 00000419\n", stderr="", timed_out=False),
    )
    oocd = OpenOcdAdapter(binary=str(fake_oocd), allow_flash=True)
    r_mis = oocd.invoke(
        "debug.flash",
        {"expected_chip": "0413", "_approval_ticket": {"snapshot_path": str(snap)}},
        None,
    )
    assert r_mis.ok is False and r_mis.error_code == "chip_id_mismatch"

    # Matching chip ID proceeds and explicitly warns when backup file isn't produced
    r_ok = oocd.invoke(
        "debug.flash",
        {"expected_chip": "0419", "_approval_ticket": {"snapshot_path": str(snap)}},
        None,
    )
    assert r_ok.ok is True
    assert r_ok.data["backup_ok"] is False
    assert "无法自动恢复" in r_ok.data["backup_note"]

    cube = StlinkJlinkAdapter(binary=str(fake_cube), allow_flash=True)
    r_cmis = cube.invoke(
        "debug.flash",
        {"expected_chip": "0413", "_approval_ticket": {"snapshot_path": str(snap)}},
        None,
    )
    assert r_cmis.ok is False and r_cmis.error_code == "chip_id_mismatch"

    # G2 HTTP route permission check
    api.validate_route_permissions()
    assert api.POST_ROUTE_PERMISSIONS["/api/embedded/kill_switch"] == "admin"
