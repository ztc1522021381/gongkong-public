"""Wave 3 tests: OpenOCD, ST-Link/J-Link, HardFault decoder, and sigrok-cli adapters."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gk.packs.embedded.adapters import (  # noqa: E402
    OpenOcdAdapter,
    SigrokLogicAdapter,
    StlinkJlinkAdapter,
    build_default_registry,
)
from gk.packs.embedded.adapters.debug_openocd import parse_hardfault_regs  # noqa: E402
from gk.packs.embedded.adapters.inst_sigrok import parse_sigrok_decoded  # noqa: E402


def test_parse_hardfault_regs_decodes_fault_bits_and_addresses():
    # BusFault PRECISERR (bit 9) + BFARVALID (bit 15) + UsageFault DIVBYZERO (bit 25) + HFSR FORCED (bit 30)
    raw = "CFSR: 0x02008200\nHFSR: 0x40000000\nBFAR: 0xDEAD0004\nMMFAR: 0x00000000\nPC: 0x08001234"
    res = parse_hardfault_regs(raw)
    assert "PRECISERR" in res["fault_flags"]
    assert "DIVBYZERO" in res["fault_flags"]
    assert "FORCED" in res["fault_flags"]
    assert res["bfar"] == "0xdead0004"
    assert res["mmfar"] is None
    assert len(res["root_cause_hints"]) >= 3


def test_parse_sigrok_decoded_extracts_frames_and_anomalies():
    stdout = "i2c-1: Start\ni2c-1: Address write: 0x50\ni2c-1: NACK\nuart-1: 0x41 framing error\n"
    res = parse_sigrok_decoded(stdout, protocol="i2c")
    assert len(res["frames"]) == 4
    assert len(res["anomalies"]) == 2
    assert "NACK" in res["anomalies"][0]["decoded"]


def test_openocd_and_stlink_flash_guards_and_snapshot_binding(tmp_path, monkeypatch):
    fake_oocd = tmp_path / "openocd.exe"
    fake_cube = tmp_path / "STM32_Programmer_CLI.exe"
    snap = tmp_path / "fw_readonly.hex"
    fake_oocd.write_bytes(b"bin")
    fake_cube.write_bytes(b"bin")
    snap.write_text(":00000001FF\n", encoding="utf-8")

    # 1. allow_flash=False MUST refuse flashing
    oocd_locked = OpenOcdAdapter(binary=str(fake_oocd), allow_flash=False)
    r_dis = oocd_locked.invoke("debug.flash", {"_approval_ticket": {"snapshot_path": str(snap)}}, None)
    assert r_dis.ok is False and r_dis.error_code == "flash_disabled"

    # 2. Missing approval ticket MUST refuse flashing
    oocd = OpenOcdAdapter(binary=str(fake_oocd), allow_flash=True)
    r_no_tk = oocd.invoke("debug.flash", {"firmware_path": str(snap)}, None)
    assert r_no_tk.ok is False and r_no_tk.error_code == "approval_required"

    # 3. CLI flag injection in probe_serial MUST be rejected
    r_inj = oocd.invoke("debug.probe_list", {"probe_serial": "-c shutdown"}, None)
    assert r_inj.ok is False and r_inj.error_code == "invalid_probe_serial"

    # 4. Valid snapshot executes discrete argv via runtime.exec_cmd
    seen_cmds: list[list[str]] = []

    def fake_exec(cmd, **_kw):
        seen_cmds.append(list(cmd))
        return SimpleNamespace(returncode=0, stdout="CFSR: 0x02000000\n", stderr="", timed_out=False)

    import runtime

    monkeypatch.setattr(runtime, "exec_cmd", fake_exec)
    r_ok = oocd.invoke(
        "debug.flash",
        {"probe_serial": "STLINK9999", "_approval_ticket": {"snapshot_path": str(snap), "file_sha256": "aa" * 32}},
        None,
    )
    assert r_ok.ok is True
    assert any("program {" in part for part in seen_cmds[-1])
    assert "adapter serial STLINK9999" in seen_cmds[-1]

    # ST-Link CubeProg read_regs + flash
    cube = StlinkJlinkAdapter(binary=str(fake_cube), allow_flash=True)
    r_regs = cube.invoke("debug.read_regs", {"probe_serial": "STLINK9999"}, None)
    assert r_regs.ok is True and "DIVBYZERO" in r_regs.data["fault_flags"]

    r_cf = cube.invoke(
        "debug.flash",
        {"probe_serial": "STLINK9999", "_approval_ticket": {"snapshot_path": str(snap), "file_sha256": "bb" * 32}},
        None,
    )
    assert r_cf.ok is True
    assert str(snap) in seen_cmds[-1]


def test_sigrok_rejects_option_injection_and_registry_has_all_seven(tmp_path, monkeypatch):
    fake_sr = tmp_path / "sigrok-cli.exe"
    fake_sr.write_bytes(b"bin")
    sr = SigrokLogicAdapter(binary=str(fake_sr))

    r_bad = sr.invoke("inst.logic_capture", {"driver": "-O evil"}, None)
    assert r_bad.ok is False and r_bad.error_code == "bad_param"

    import runtime

    monkeypatch.setattr(
        runtime,
        "exec_cmd",
        lambda cmd, **_kw: SimpleNamespace(
            returncode=0, stdout="i2c: Address write: 0x3C\ni2c: NACK\n", stderr="", timed_out=False
        ),
    )
    r_ok = sr.invoke(
        "inst.logic_capture", {"driver": "fx2lafw", "decoder": "i2c:scl=D0:sda=D1", "channels": "D0,D1"}, None
    )
    assert r_ok.ok is True
    assert len(r_ok.data["frames"]) == 2
    assert len(r_ok.data["anomalies"]) == 1

    # Default registry exposes all 7 adapters across 4 slots
    reg = build_default_registry(ROOT)
    ids = {a.adapter_id for a in reg.list_all()}
    assert ids == {
        "keil_mdk",
        "serial_monitor",
        "sigrok_logic",
        "openocd_cli",
        "stm32_cube_prog",
        "kicad_cli",
        "lceda_pro_bridge",
        "eplan_p8_29",
    }
