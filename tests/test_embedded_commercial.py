"""Regression & integration tests for Embedded commercial capabilities.

Covers:
  1. Embedded project importer (.ioc / .uvprojx / platformio.ini), XXE rejection, starter requirements & safe merge.
  2. Embedded formal A4 PDF / HTML acceptance report, XSS escaping, content_sha256 tamper rejection,
     real PDF export (or honest html_fallback), and hardware flash approval audit section.
  3. Embedded toolchain probe & CLI wizard (GPL-3.0 notice, JSON output, readiness flags).
  4. Hardware flash approval notification hook (gk.bus.notify) + physical safe-state confirmation gate.
  5. API endpoints (/api/embedded/toolchain, /api/embedded/import, /api/embedded/report/pdf, /api/flash/approve)
     and RBAC route permissions.
"""

from __future__ import annotations

import base64
from pathlib import Path
from unittest import mock

import pytest
import verdict as V
from gk.bus import notify as _notify
from gk.governance import approvals as _appr
from gk.packs.embedded import importer as emb_imp
from gk.packs.embedded import report_pdf as emb_pdf
from gk.packs.embedded import toolchain as emb_tc
from webapp import api as web_api
from webapp import flash_approvals as FA
from webapp import identity as I

from tests._pro_test_util import has_pro_module, require_pro_module

SAMPLE_IOC = """#MicroXplorer Configuration settings - do not modify
MxCube.Version=6.11.0
ProjectManager.ProjectName=motor_ctrl_f407
ProjectManager.TargetToolchain=STM32CubeIDE
Mcu.Family=STM32F4
Mcu.Name=STM32F407VGTx
Mcu.UserName=STM32F407VGT6
Mcu.Package=LQFP100
RCC.SYSCLKFreq_VALUE=168000000
Mcu.IP0=ADC1
Mcu.IP1=CAN1
Mcu.IP2=IWDG
Mcu.IP3=RCC
Mcu.IP4=TIM1
Mcu.IP5=USART2
PA5.Signal=GPIO_Output
PA5.GPIO_Label=LED_RUN
PA5.Locked=true
PC13.Signal=GPIO_EXTI13
PC13.GPIO_Label=ESTOP_BTN
PC13.Locked=true
"""

SAMPLE_UVPROJX = """<?xml version="1.0" encoding="UTF-8" standalone="no" ?>
<Project>
  <Targets>
    <Target>
      <TargetName>pump_f103</TargetName>
      <TargetOption>
        <TargetCommonOption>
          <Device>STM32F103C8</Device>
          <Vendor>STMicroelectronics</Vendor>
          <Cpu>IRAM(0x20000000,0x5000) IROM(0x08000000,0x10000)</Cpu>
          <OutputName>pump_f103</OutputName>
        </TargetCommonOption>
        <TargetArmAds>
          <Cads>
            <VariousControls>
              <Define>USE_HAL_DRIVER, STM32F103xB</Define>
              <IncludePath>../Core/Inc;../Drivers/STM32F1xx_HAL_Driver/Inc</IncludePath>
            </VariousControls>
          </Cads>
        </TargetArmAds>
      </TargetOption>
      <Groups>
        <Group>
          <GroupName>Application/User</GroupName>
          <Files>
            <File><FilePath>../Core/Src/main.c</FilePath></File>
            <File><FilePath>../Core/Src/hal_uart_proto.c</FilePath></File>
            <File><FilePath>../Core/Src/hal_iwdg.c</FilePath></File>
            <File><FilePath>../Middlewares/Third_Party/FreeRTOS/tasks.c</FilePath></File>
          </Files>
        </Group>
      </Groups>
    </Target>
  </Targets>
</Project>
"""

SAMPLE_PLATFORMIO = """[platformio]
default_envs = stm32f4_ctrl

[env:stm32f4_ctrl]
platform = ststm32
board = disco_f407vg
framework = stm32cube
monitor_speed = 115200
test_framework = unity
build_flags =
    -DENABLE_UART=1
    -DENABLE_IWDG=1
"""


def _make_sample_embedded_pkg(*, verdict: str = V.PASS, with_xss: bool = False) -> dict:
    note = '<script>alert("xss")</script>' if with_xss else "所有关联测试均在 Renode 中通过"
    pkg = {
        "schema_version": 2,
        "run_id": "emb-run-20261225-001",
        "project_id": "motor_ctrl_f407",
        "vertical": {"id": "embedded", "pack_version": "1.0.0"},
        "verdict": verdict,
        "reasons": ["all_requirements_covered_and_passed", "static_no_blocking"],
        "bundle_sha256": "a" * 64,
        "compiler": {"name": "PlatformIO 6.1 + arm-none-eabi-gcc 12.3"},
        "rules": [
            {
                "name": "REQ-BOOT-001",
                "text": "系统时钟与启动初始化正常",
                "test_ids": ["test_boot_init"],
                "state": V.EXECUTED_PASS,
                "note": note,
            },
            {
                "name": "REQ-WDG-001",
                "text": "看门狗喂狗与超时复位保护",
                "test_ids": ["test_watchdog_timeout"],
                "state": V.EXECUTED_PASS if verdict == V.PASS else V.EXECUTED_FAIL,
                "note": "",
            },
        ],
        "static_findings": [
            {
                "severity": "warning",
                "file": "src/main.c",
                "line": 42,
                "id": "unusedVariable",
                "message": "Unused variable: tmp",
            }
        ],
        "scenes": {
            "ran": True,
            "missing_peripherals": [],
            "results": [
                {"id": "test_boot_init", "passed": True, "peripheral": "RCC", "reason": ""},
                {"id": "test_watchdog_timeout", "passed": verdict == V.PASS, "peripheral": "IWDG", "reason": ""},
            ],
        },
        "ts": 1766640000.0,
    }
    pkg["content_sha256"] = emb_pdf.compute_content_sha256(pkg)
    return pkg


# ---------------------------------------------------------------------------
# 1. Importer tests
# ---------------------------------------------------------------------------


def test_import_stm32_ioc_and_starter_requirements() -> None:
    parsed = emb_imp.parse_embedded_project(SAMPLE_IOC, filename="motor_ctrl_f407.ioc")
    assert parsed["source_format"] == "stm32cubemx_ioc"
    assert parsed["project_name"] == "motor_ctrl_f407"
    assert parsed["mcu"] == "STM32F407VGT6"
    assert parsed["sysclk_mhz"] == 168.0
    assert "CAN1" in parsed["peripherals"]
    assert "IWDG" in parsed["peripherals"]
    assert "USART2" in parsed["peripherals"]
    assert len(parsed["pins"]) == 2

    req_ids = {r["id"] for r in parsed["starter_requirements"]}
    assert {
        "REQ-BOOT-001",
        "REQ-WDG-001",
        "REQ-UART-001",
        "REQ-CAN-001",
        "REQ-PWM-001",
        "REQ-ADC-001",
        "REQ-SAFE-001",
    } <= req_ids
    assert all(r["verified"] is False and r["source"] == "auto_draft" for r in parsed["starter_requirements"])


def test_import_keil_uvprojx_and_xxe_blocked() -> None:
    parsed = emb_imp.parse_embedded_project(SAMPLE_UVPROJX, filename="pump_f103.uvprojx")
    assert parsed["source_format"] == "keil_uvprojx"
    assert parsed["mcu"] == "STM32F103C8"
    assert parsed["has_rtos"] is True
    assert "UART" in parsed["peripherals"]
    assert "IWDG" in parsed["peripherals"]
    assert len(parsed["source_files"]) == 4

    xxe = '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Project/>'
    with pytest.raises(ValueError, match="DOCTYPE"):
        emb_imp.parse_embedded_project(xxe, filename="evil.uvprojx")


def test_import_platformio_ini_and_non_destructive_merge() -> None:
    parsed = emb_imp.parse_embedded_project(SAMPLE_PLATFORMIO, filename="platformio.ini")
    assert parsed["source_format"] == "platformio_ini"
    assert parsed["mcu"] == "disco_f407vg"
    assert parsed["environments"][0]["test_framework"] == "unity"
    assert "UART" in parsed["peripherals"]

    existing = [{"id": "REQ-BOOT-001", "text": "人工已审核需求", "test_ids": ["test_real_boot"], "verified": True}]
    merged, stats = emb_imp.merge_requirements(existing, parsed["starter_requirements"], mode="merge")
    assert stats["skipped"] == 1
    assert stats["added"] == len(parsed["starter_requirements"]) - 1
    boot = [r for r in merged if r["id"] == "REQ-BOOT-001"][0]
    assert boot["text"] == "人工已审核需求"
    assert boot["verified"] is True


# ---------------------------------------------------------------------------
# 2. Embedded A4 PDF / HTML acceptance report tests
# ---------------------------------------------------------------------------


def test_embedded_report_html_escaping_and_flash_section() -> None:
    require_pro_module("embedded_pdf")
    pkg = _make_sample_embedded_pkg(verdict=V.PASS, with_xss=True)
    flash_rec = {
        "id": "flash-abc123",
        "status": "consumed",
        "action": "flash_stm32",
        "expected_chip": "STM32F407VG",
        "probe_serial": "STLINK-001",
        "file_sha256": "b" * 64,
        "view_sha256": "c" * 64,
        "physical_safety_confirmed": True,
        "safety_note": "现场急停已按下，电机脱耦",
        "requested_by": "eng-alice",
        "decided_by": "admin-bob",
    }
    res = emb_pdf.export_embedded_acceptance_pdf(
        pkg,
        project_info={"project_name": "motor_ctrl_f407", "mcu": "STM32F407VGT6", "sysclk_mhz": 168.0},
        flash_approval=flash_rec,
        fmt="html",
        organization="工控自动化测试部",
    )
    assert res["rendered_as"] == "html"
    assert res["filename"].endswith(".html")
    html_out = base64.b64decode(res["content_b64"]).decode("utf-8")
    assert '<script>alert("xss")</script>' not in html_out
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_out
    assert "真机烧录审批与只读快照审计留痕" in html_out
    assert "现场急停已按下，电机脱耦" in html_out
    assert "REQ-BOOT-001" in html_out


def test_embedded_report_rejects_tampered_content_sha256() -> None:
    require_pro_module("embedded_pdf")
    pkg = _make_sample_embedded_pkg(verdict=V.FAIL)
    pkg["verdict"] = V.PASS  # Tamper verdict without recomputing content_sha256
    with pytest.raises(PermissionError, match="content_sha256"):
        emb_pdf.export_embedded_acceptance_pdf(pkg, fmt="html", verify_hash=True)


def test_embedded_report_pdf_honest_fallback_when_browser_missing(tmp_path: Path) -> None:
    require_pro_module("embedded_pdf")
    from gk_pro import embedded_pdf as pro_emb_pdf

    pkg = _make_sample_embedded_pkg(verdict=V.PASS)
    with mock.patch.object(pro_emb_pdf, "_find_headless_browser", return_value=None):
        res = emb_pdf.export_embedded_acceptance_pdf(pkg, fmt="pdf", archive_dir=tmp_path)
    assert res["rendered_as"] == "html_fallback"
    assert res["fallback_reason"]
    assert res["archived_path"] and Path(res["archived_path"]).is_file()


# ---------------------------------------------------------------------------
# 3. Toolchain probe tests
# ---------------------------------------------------------------------------


def test_embedded_toolchain_probe_structure_and_gpl_notice() -> None:
    report = emb_tc.probe_embedded_toolchain(check_versions=False)
    assert isinstance(report["ready_for_simulation"], bool)
    assert isinstance(report["ready_for_hardware_flash"], bool)
    ids = {t["id"] for t in report["tools"]}
    assert {"platformio", "renode", "cppcheck", "arm_gcc", "stm32_cli", "openocd", "jlink"} <= ids
    assert any("GPL-3.0" in n and "Cppcheck" in n for n in report["license_notices"])


# ---------------------------------------------------------------------------
# 4. Flash approval notification + physical safe-state confirmation tests
# ---------------------------------------------------------------------------


def test_flash_approval_physical_safety_gate_and_notify_hook(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    FA.clear_all()
    fw = tmp_path / "firmware.elf"
    fw.write_bytes(b"\x7fELF" + b"\x00" * 64)

    sent_events: list[_notify.NotifyEvent] = []

    class _FakeNotifier:
        def send(self, event: _notify.NotifyEvent) -> dict:
            sent_events.append(event)
            return {"ok": True, "status": 200, "provider": "fake"}

    monkeypatch.setattr(_notify, "notifier_from_env", lambda: _FakeNotifier())

    consumed, ticket = FA.consume_or_request(
        tenant_id="emb-t1",
        action="flash_stm32",
        target_path=fw,
        probe_serial="STLINK001",
        expected_chip_id="STM32F407",
        requested_by="eng-a",
        run_id="run-1",
    )
    assert consumed is False
    assert ticket["requires_physical_safety_confirm"] is True
    assert len(sent_events) == 1
    assert sent_events[0].kind == "approval.created"
    assert sent_events[0].approval_id == ticket["id"]
    assert sent_events[0].view_sha256 == _appr.approval_view_hash(ticket)

    # Requiring physical safety without confirmation must be blocked
    with pytest.raises(PermissionError, match="物理安全态"):
        FA.approve(
            ticket["id"],
            tenant_id="emb-t1",
            user_id="admin-b",
            require_physical_safety=True,
        )

    # Confirming physical safety + matching view_sha256 succeeds and sends approval.approved
    approved = FA.approve(
        ticket["id"],
        tenant_id="emb-t1",
        user_id="admin-b",
        expected_view_sha256=sent_events[0].view_sha256,
        physical_safety_confirmed=True,
        safety_note="急停按下，断电确认",
        require_physical_safety=True,
    )
    assert approved["status"] == "approved"
    assert approved["physical_safety_confirmed"] is True
    assert approved["safety_note"] == "急停按下，断电确认"
    assert len(sent_events) == 2
    assert sent_events[1].kind == "approval.approved"


# ---------------------------------------------------------------------------
# 5. API routes & RBAC tests
# ---------------------------------------------------------------------------


def test_embedded_api_routes_and_permissions() -> None:
    web_api.validate_route_permissions()
    assert web_api.GET_ROUTE_PERMISSIONS["/api/embedded/toolchain"] == "user"
    assert web_api.POST_ROUTE_PERMISSIONS["/api/embedded/import"] == "engineer"
    assert web_api.POST_ROUTE_PERMISSIONS["/api/embedded/report/pdf"] == "engineer"

    tc_res = web_api.embedded_toolchain({"versions": "0"})
    assert "tools" in tc_res

    eng_ctx = I.Context("default", "eng1", "test", role=I.ROLE_ENGINEER)
    imp_res = web_api.embedded_import({"filename": "demo.ioc", "content_text": SAMPLE_IOC, "_ctx": eng_ctx})
    assert imp_res["applied"] is False
    assert imp_res["mcu"] == "STM32F407VGT6"

    if has_pro_module("embedded_pdf"):
        pkg = _make_sample_embedded_pkg(verdict=V.PASS)
        pdf_res = web_api.embedded_report_pdf({"acceptance": pkg, "format": "html", "_ctx": eng_ctx})
        assert pdf_res["rendered_as"] == "html"
        assert pdf_res["report_sha256"]


def test_flash_approve_api_enforces_mobile_view_hash_and_physical_safety(tmp_path: Path) -> None:
    FA.clear_all()
    fw = tmp_path / "app.bin"
    fw.write_bytes(b"\x11\x22\x33\x44" * 16)
    _, ticket = FA.consume_or_request(
        tenant_id="default",
        action="flash_stm32",
        target_path=fw,
        requested_by="eng1",
    )
    admin_ctx = I.Context("default", "admin1", "test", role=I.ROLE_ADMIN)
    view_sha = _appr.approval_view_hash(ticket)

    # Mobile approval without expected_view_sha256 is rejected
    with pytest.raises(PermissionError, match="expected_view_sha256"):
        web_api.flash_approve(
            {"id": ticket["id"], "source": "mobile", "physical_safety_confirmed": True, "_ctx": admin_ctx}
        )

    # Mobile approval without physical_safety_confirmed is rejected
    with pytest.raises(PermissionError, match="物理安全态"):
        web_api.flash_approve(
            {"id": ticket["id"], "source": "mobile", "expected_view_sha256": view_sha, "_ctx": admin_ctx}
        )

    # Mobile approval with both succeeds
    res = web_api.flash_approve(
        {
            "id": ticket["id"],
            "source": "mobile",
            "expected_view_sha256": view_sha,
            "physical_safety_confirmed": True,
            "safety_note": "手机远程确认：现场安全员已就位",
            "_ctx": admin_ctx,
        }
    )
    assert res["ok"] is True
    assert res["approval"]["physical_safety_confirmed"] is True
