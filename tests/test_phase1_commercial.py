"""Comprehensive tests for Phase 1 commercial PLC deliverables:
1. Formal A4 PDF acceptance report exporter (integrity, XSS escaping, SVG waveform, real PDF)
2. Zero-dependency Siemens TIA Portal CSV / TSV / XLSX variable table importer & spec merge
3. IEC 61131-3 standard FB library (TON/TOF/TP/R_TRIG/F_TRIG/CTU/CTD/SR/RS) via run_plc
4. Compiler path override (GK_PLC_EXE / PLC_EXE) and install_hint
5. API route permissions & audit trail
"""

from __future__ import annotations

import base64
import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import compiler_probe  # noqa: E402
import run_plc  # noqa: E402
import verdict as V  # noqa: E402
from exporters import acceptance_pdf  # noqa: E402
from gk.packs.plc import iec_std_fbs  # noqa: E402
from importers import tia_tags  # noqa: E402
from tests._pro_test_util import require_pro_module  # noqa: E402
from webapp import api  # noqa: E402


def _sample_acceptance(*, verdict_val: str = "pass", title_xss: str = "") -> tuple[dict, dict, list[dict]]:
    spec = {
        "id": "demo_washer",
        "title": title_xss or "滚筒洗衣机顺控验收",
        "scan_ms": 10,
        "points": [
            {"tag": "StartBtn", "addr": "I0.0", "dir": "DI", "type": "BOOL", "cn": "启动按钮", "normal": 0},
            {"tag": "DoorLocked", "addr": "I0.2", "dir": "DI", "type": "BOOL", "cn": "门锁到位", "normal": 1},
            {"tag": "DrumFwd", "addr": "Q0.3", "dir": "DO", "type": "BOOL", "cn": "滚筒正转"},
            {"tag": "AlarmLamp", "addr": "Q0.7", "dir": "DO", "type": "BOOL", "cn": "报警灯"},
        ],
    }
    rules = [
        {"name": "脱水门锁", "kind": "interlock", "state": "executed_pass", "trigger_seen_cycles": [150]},
        {"name": "加热防干烧", "kind": "interlock", "state": "executed_pass", "trigger_seen_cycles": [60]},
    ]
    if verdict_val == "fail":
        rules.append(
            {
                "name": "电机过热",
                "kind": "safety",
                "state": "executed_fail",
                "trigger_seen_cycles": [40],
                "fails": [{"cycle": 41, "tag": "AlarmLamp", "expected": 1, "actual": 0}],
            }
        )
    pkg = V.build_acceptance(
        run_id="20261225T130000Z-demo_washer-abcdef012345",
        project_id="demo_washer",
        started_at="2026-12-25T13:00:00Z",
        finished_at="2026-12-25T13:00:08Z",
        verdict=verdict_val,
        verdict_reason=["all_rules_executed_pass"] if verdict_val == "pass" else ["rule_failed:电机过热"],
        artifacts={
            "spec_path": "projects/demo_washer/spec.json",
            "spec_sha256": V.sha256_text(json.dumps(spec, sort_keys=True, ensure_ascii=False)),
            "code_role": "project",
            "code_path": "projects/demo_washer/main.st",
            "code_sha256": V.sha256_text("PROGRAM Washer END_PROGRAM"),
            "compiler_path": "bin/plc.exe",
            "compiler_sha256": "deadbeef" * 8,
            "scan_ms": 10,
            "wall_clock_note": "持续时间按 scan_ms×周期数换算，不是操作系统墙钟",
        },
        rules=rules,
        scenes={
            "ran": True,
            "results": [
                {"id": "il_door_lock", "name": "脱水门锁", "ok": True, "cycles": 320, "reason": "全部断言通过"},
                {"id": "il_dry_heat", "name": "加热防干烧", "ok": verdict_val != "fail", "cycles": 300, "reason": ""},
            ],
            "mutants": {"ran": True, "killed": 4, "tried": 4},
        },
        consistency={"ok": True},
        validate={"ok": True},
        agent={"ok": True},
        expected_rule_count=len(rules),
    )
    trace = [
        {
            "cycle": c,
            "state": {
                "StartBtn": 1 if 3 <= c <= 6 else 0,
                "DoorLocked": 1 if c < 15 else 0,
                "DrumFwd": 1 if 8 <= c < 15 else 0,
                "AlarmLamp": 1 if c >= 15 else 0,
            },
        }
        for c in range(1, 25)
    ]
    return pkg, spec, trace


# ------------------------------------------------------------ PDF Exporter ---
def test_pdf_report_escapes_xss_and_rejects_tampered_acceptance():
    require_pro_module("plc_pdf")
    pkg, spec, trace = _sample_acceptance(verdict_val="undetermined", title_xss='<script>alert("xss")</script>')
    html = acceptance_pdf.render_acceptance_html(pkg, spec=spec, trace=trace)
    assert "<script>" not in html
    assert "&lt;script&gt;" in html
    assert "未判定 · UNDETERMINED" in html
    assert "严禁直接将未通过或未判定版本下载至真实生产 PLC" in html
    assert "<svg" in html
    assert "DrumFwd" in html
    assert pkg["content_sha256"] in html

    tampered = dict(pkg)
    tampered["verdict"] = "pass"
    with pytest.raises(PermissionError, match="content_sha256"):
        acceptance_pdf.export_acceptance_pdf(tampered, spec=spec, verify_hash=True)


def test_pdf_report_html_and_real_pdf_export(tmp_path):
    require_pro_module("plc_pdf")
    pkg, spec, trace = _sample_acceptance(verdict_val="pass")
    res_html = acceptance_pdf.export_acceptance_pdf(pkg, spec=spec, trace=trace, fmt="html", verify_hash=True)
    assert res_html["ok"] is True
    assert res_html["rendered_as"] == "html"
    assert res_html["filename"].endswith("_PASS.html")

    res = acceptance_pdf.export_acceptance_pdf(
        pkg,
        spec=spec,
        trace=trace,
        fmt="pdf",
        verify_hash=True,
        archive_dir=tmp_path,
    )
    assert res["ok"] is True
    raw = base64.b64decode(res["data_b64"])
    assert len(raw) == res["size"]
    if acceptance_pdf.find_pdf_browser() is not None:
        assert res["rendered_as"] == "pdf"
        assert raw.startswith(b"%PDF-")
        assert res["filename"].endswith("_PASS.pdf")
        assert Path(res["saved_path"]).is_file()
    else:
        assert res["rendered_as"] == "html_fallback"
        assert res["fallback_reason"]


# ------------------------------------------------------- TIA Tags Importer ---
def _make_minimal_xlsx(rows: list[list[str]]) -> bytes:
    """Create a valid minimal .xlsx ZIP archive in memory (sharedStrings + inlineStr mix)."""
    shared: list[str] = []
    sheet_rows_xml: list[str] = []
    for ri, row in enumerate(rows, 1):
        cells: list[str] = []
        for ci, val in enumerate(row):
            col_let = chr(ord("A") + ci)
            if ri == 1:
                cells.append(f'<c r="{col_let}{ri}" t="inlineStr"><is><t>{val}</t></is></c>')
            else:
                idx = len(shared)
                shared.append(val)
                cells.append(f'<c r="{col_let}{ri}" t="s"><v>{idx}</v></c>')
        sheet_rows_xml.append(f'<row r="{ri}">{"".join(cells)}</row>')
    ss_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        + "".join(f"<si><t>{s}</t></si>" for s in shared)
        + "</sst>"
    )
    ws_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        f"<sheetData>{''.join(sheet_rows_xml)}</sheetData>"
        "</worksheet>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("xl/sharedStrings.xml", ss_xml)
        zf.writestr("xl/worksheets/sheet1.xml", ws_xml)
    return buf.getvalue()


def test_tia_importer_parses_csv_gbk_and_xlsx_and_preserves_manual_fields():
    require_pro_module("plc_pro")
    csv_text = (
        "Name;Path;Data Type;Logical Address;Comment\n"
        "StartBtn;Default;%BOOL;%I0.0;启动按钮\n"
        "PumpRun;Default;BOOL;%Q0.1;水泵运行\n"
        "TempPV;Analog;REAL;%IW64;温度测量\n"
        "StartBtn;Dup;BOOL;%I0.9;重复忽略\n"
    )
    parsed = tia_tags.parse_tia_tags(csv_text.encode("gb18030"), filename="tia_tags.csv")
    assert parsed["ok"] is True
    assert parsed["source_format"] == "csv"
    assert parsed["stats"]["total_imported"] == 3
    assert parsed["stats"]["skipped"] == 1
    by_tag = {p["tag"]: p for p in parsed["points"]}
    assert by_tag["StartBtn"]["dir"] == "DI"
    assert by_tag["StartBtn"]["addr"] == "I0.0"
    assert by_tag["PumpRun"]["dir"] == "DO"
    assert by_tag["TempPV"]["dir"] == "AI"

    xlsx_bytes = _make_minimal_xlsx(
        [
            ["名称", "数据类型", "地址", "注释"],
            ["MotorCmd", "BOOL", "%Q1.0", "电机启动指令"],
            ["SpeedRef", "REAL", "%QW80", "速度给定"],
            ["AuxFlag", "BOOL", "%M10.2", "辅助标志"],
        ]
    )
    px = tia_tags.parse_tia_tags(xlsx_bytes, filename="PLC_Tags.xlsx")
    assert px["source_format"] == "xlsx"
    assert px["stats"]["total_imported"] == 3
    xtags = {p["tag"]: p for p in px["points"]}
    assert xtags["MotorCmd"]["dir"] == "DO"
    assert xtags["SpeedRef"]["dir"] == "AO"
    assert xtags["AuxFlag"]["dir"] == "MEM"

    # Merge preserves manual normal/alarm/interlocks
    existing_spec = {
        "points": [
            {
                "tag": "StartBtn",
                "addr": "I0.0",
                "dir": "DI",
                "type": "BOOL",
                "cn": "老启动",
                "normal": 1,
                "alarm": "急停",
            }
        ],
        "interlocks": [{"name": "KeepMe", "rule": "StartBtn=0 -> PumpRun=0"}],
    }
    merged, mstats = tia_tags.merge_points_into_spec(existing_spec, parsed["points"], mode="merge")
    assert mstats == {"added": 2, "updated": 1, "total": 3}
    assert merged["interlocks"][0]["name"] == "KeepMe"
    s_pt = next(p for p in merged["points"] if p["tag"] == "StartBtn")
    assert s_pt["normal"] == 1
    assert s_pt["alarm"] == "急停"


def test_tia_importer_rejects_zip_traversal():
    require_pro_module("plc_pro")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../evil.xml", "<x/>")
    with pytest.raises(ValueError, match="非法路径"):
        tia_tags.parse_tia_tags(buf.getvalue(), filename="evil.xlsx")


# ----------------------------------------------------------- IEC Standard FBs --
def test_iec_std_fbs_detection_and_simulation(tmp_path):
    # Variable literally named "rs" must NOT trigger RS injection
    assert iec_std_fbs.needed_std_fbs("PROGRAM P VAR rs : INT; END_VAR rs := 1; END_PROGRAM") == []
    # User-defined TON overrides built-in TON
    assert (
        iec_std_fbs.needed_std_fbs("FUNCTION_BLOCK TON END_FUNCTION_BLOCK PROGRAM P VAR t : TON; END_VAR END_PROGRAM")
        == []
    )
    assert iec_std_fbs.needed_std_fbs("PROGRAM P VAR t : TON; r : R_TRIG; END_VAR END_PROGRAM") == ["TON", "R_TRIG"]

    if not compiler_probe.compiler_status(run_plc.PLC_EXE).get("ok"):
        pytest.skip("plc.exe unavailable")

    st_src = """
PROGRAM StdFbDemo
VAR
    en : BOOL;
    in_off : BOOL;
    in_tp : BOOL;
    clk : BOOL;
    cu : BOOL;
    rst : BOOL;
    s_in : BOOL;
    r_in : BOOL;
    t_on : TON;
    t_off : TOF;
    t_p : TP;
    rt : R_TRIG;
    ft : F_TRIG;
    cnt : CTU;
    latch_sr : SR;
    q_ton : BOOL;
    q_tof : BOOL;
    q_tp : BOOL;
    q_rt : BOOL;
    q_ft : BOOL;
    q_cnt : BOOL;
    cv_cnt : INT;
    q_sr : BOOL;
END_VAR
t_on(IN := en, PT := T#30ms);
q_ton := t_on.Q;
t_off(IN := in_off, PT := T#20ms);
q_tof := t_off.Q;
t_p(IN := in_tp, PT := T#20ms);
q_tp := t_p.Q;
rt(CLK := clk);
q_rt := rt.Q;
ft(CLK := clk);
q_ft := ft.Q;
cnt(CU := cu, R := rst, PV := 2);
q_cnt := cnt.Q;
cv_cnt := cnt.CV;
latch_sr(S1 := s_in, R := r_in);
q_sr := latch_sr.Q1;
END_PROGRAM
"""
    st_path = tmp_path / "std_fb_demo.st"
    st_path.write_text(st_src, encoding="utf-8")
    diag = run_plc.check_st(st_path)
    assert diag.ok is True, diag.raw

    res = run_plc.simulate_in_subprocess(
        st_path,
        cycles=6,
        inputs={
            "1": {"en": 1, "in_off": 0, "in_tp": 1, "clk": 1, "cu": 1, "s_in": 1, "r_in": 1},
            "2": {"in_off": 1, "in_tp": 0, "cu": 0, "s_in": 0, "r_in": 0},
            "3": {"in_off": 0, "clk": 0, "cu": 1},
            "4": {"en": 0, "r_in": 1},
        },
        scan_ms=10,
    )
    rows = {r["cycle"]: r["state"] for r in res["trace"]}
    # TON 30ms @ 10ms scan: Q rises on cycle 3, resets on cycle 4
    assert rows[1]["q_ton"] == 0 and rows[2]["q_ton"] == 0 and rows[3]["q_ton"] == 1 and rows[4]["q_ton"] == 0
    # TOF cold-boot safe: cycle 1 (in_off=0 before ever True) must be 0; after True at c2 -> falls at c4 (20ms)
    assert rows[1]["q_tof"] == 0 and rows[2]["q_tof"] == 1 and rows[3]["q_tof"] == 1 and rows[4]["q_tof"] == 0
    # TP 20ms @ 10ms scan: Q=1 on c1 & c2, Q=0 on c3
    assert rows[1]["q_tp"] == 1 and rows[2]["q_tp"] == 1 and rows[3]["q_tp"] == 0
    # R_TRIG / F_TRIG
    assert rows[1]["q_rt"] == 1 and rows[2]["q_rt"] == 0
    assert rows[2]["q_ft"] == 0 and rows[3]["q_ft"] == 1 and rows[4]["q_ft"] == 0
    # CTU PV=2
    assert rows[1]["cv_cnt"] == 1 and rows[1]["q_cnt"] == 0
    assert rows[3]["cv_cnt"] == 2 and rows[3]["q_cnt"] == 1
    # SR (Set dominates Reset)
    assert rows[1]["q_sr"] == 1 and rows[2]["q_sr"] == 1 and rows[4]["q_sr"] == 0


# ---------------------------------------------- Compiler Override & Routes ---
def test_compiler_override_and_route_permissions(tmp_path, monkeypatch):
    fake_bin = tmp_path / "custom_plc.exe"
    monkeypatch.setenv("GK_PLC_EXE", str(fake_bin))
    assert compiler_probe.find_compiler(tmp_path) == fake_bin
    st = compiler_probe.compiler_status(fake_bin)
    assert st["ok"] is False
    assert st["reason"] == "missing"
    assert "GK_PLC_EXE" in st["install_hint"]

    api.validate_route_permissions()
    assert api.POST_ROUTE_PERMISSIONS["/api/export/acceptance_report"] == "engineer"
    assert api.POST_ROUTE_PERMISSIONS["/api/import/tia_tags"] == "engineer"
