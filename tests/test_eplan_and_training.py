"""EPLAN 2.9 AutomationML adapter, training auto-grader, component catalog, and 4-skin UI tests."""

from __future__ import annotations

import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gk.packs.embedded.adapters import build_default_registry  # noqa: E402
from gk.packs.embedded.adapters.eda_eplan29 import export_gongkong_to_aml, parse_eplan_aml  # noqa: E402
from tests._pro_test_util import has_pro_module, require_compiler, require_pro_module  # noqa: E402
from webapp import api  # noqa: E402


def test_eplan_aml_roundtrip_and_guid_binding():
    require_pro_module("eplan_29")
    pts = [
        {"name": "DI_START", "dir": "DI", "addr": "%IX0.0", "type": "BOOL", "desc": "启动按钮"},
        {"name": "DO_PUMP", "dir": "DO", "addr": "%QX0.0", "type": "BOOL", "desc": "水泵控制"},
        {"name": "AI_LEVEL", "dir": "AI", "addr": "%IW64", "type": "REAL", "desc": "液位变送"},
    ]
    xml_text = export_gongkong_to_aml("tank_demo", pts)
    parsed = parse_eplan_aml(xml_text.encode("utf-8"), filename="tank_demo.aml")
    assert parsed["ok"] is True
    assert parsed["stats"]["tag_count"] == 3
    assert parsed["stats"]["guid_bound_count"] == 3
    names = {t["name"]: t for t in parsed["tags"]}
    assert names["DI_START"]["address"] == "%IX0.0"
    assert names["DO_PUMP"]["direction"] == "DO"
    assert names["AI_LEVEL"]["data_type"] == "REAL"


def test_eplan_aml_rejects_xxe_doctype():
    require_pro_module("eplan_29")
    evil = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><CAEXFile/>'
    with pytest.raises(ValueError, match="XXE"):
        parse_eplan_aml(evil)


def test_eplan_adapter_registered_and_offline_ready():
    reg = build_default_registry(ROOT)
    healths = {a["adapter_id"]: a for a in reg.health_all()}
    assert "eplan_p8_29" in healths
    if has_pro_module("eplan_29"):
        assert healths["eplan_p8_29"]["health"]["offline_ready"] is True
    else:
        assert healths["eplan_p8_29"]["health"]["offline_ready"] is False
        assert healths["eplan_p8_29"]["health"]["reason"] == "pro_license_required"


def test_eplan_api_import_and_export_routes():
    require_pro_module("eplan_29")
    exported = api.eplan_export_aml({"id": "q1"})
    assert exported["ok"] is True
    assert exported["point_count"] > 0
    imported = api.eplan_import_aml({"filename": exported["filename"], "content_text": exported["aml_xml"]})
    assert imported["ok"] is True
    assert imported["stats"]["tag_count"] == exported["point_count"]


def test_training_grade_returns_valid_breakdown():
    require_compiler(ROOT)
    res = api.training_grade({"id": "q1"})
    assert res["ok"] is True
    assert res["score"] == 100
    assert res["breakdown"]["tests"]["passed"] == res["breakdown"]["tests"]["total"]
    assert set(res["breakdown"].keys()) == {"syntax", "consistency", "tests"}
    assert "disclaimer" in res


def test_component_catalog_search_and_filter():
    all_cat = api.component_catalog({})
    assert all_cat["ok"] is True
    assert len(all_cat["items"]) >= 8
    safety = api.component_catalog({"category": "安全"})
    assert len(safety["items"]) >= 1
    assert all(x["category"] == "安全" for x in safety["items"])
    searched = api.component_catalog({"q": "SWDIO"})
    assert len(searched["items"]) >= 1


def test_frontend_has_four_selected_skins_and_new_views():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    core_js = (ROOT / "web" / "js" / "core.js").read_text(encoding="utf-8")
    for skin in ('data-ui="clear"', 'data-ui="paper"', 'data-ui="tactile"', 'data-ui="amber"'):
        assert skin in html, f"missing {skin} in #popStyleSeg"
    assert 'data-ui="mono"' not in html
    assert 'let ui = "clear"' in core_js
    for req_id in ('id="v-training"', 'id="v-catalog"', 'id="eplanBox"', 'id="btnEplanImport"', 'id="btnEplanExport"'):
        assert req_id in html, f"missing {req_id}"


def test_p0_3_eplan_blocks_arbitrary_aml_read_and_export_traversal(tmp_path):
    require_pro_module("eplan_29")
    from gk.bus.adapters import AdapterRegistry
    from gk.packs.embedded.adapters.eda_eplan29 import Eplan29Adapter
    from webapp import identity

    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "secret.aml"
    outside.write_text("<CAEXFile/>", encoding="utf-8")

    reg = AdapterRegistry(
        allowed_roots=[str(ws)],
        adapter_configs={"eplan_p8_29": {"enabled": True, "version": "2.9.0"}},
        strict_lock=False,
    )
    reg.register(Eplan29Adapter())
    ctx = identity.Context(tenant_id="t1", user_id="u1", session_id="s1", role="engineer")

    r_read = reg.invoke("eplan_p8_29", "eplan.parse_aml", {"aml_path": str(outside)}, ctx)
    assert r_read.ok is False

    for bad_proj in ("../../escape", "sub/evil", r"sub\evil"):
        r_exp = reg.invoke(
            "eplan_p8_29",
            "eplan.export_aml",
            {"project": bad_proj, "out_dir": str(ws), "points": []},
            ctx,
        )
        assert r_exp.ok is False and r_exp.error_code == "path_denied"
    assert not (tmp_path / "escape.eplan29.aml").exists()


def test_p0_4_eplan_w3u_command_has_no_embedded_quotes(tmp_path, monkeypatch):
    require_pro_module("eplan_29")
    import types

    import runtime
    from gk.packs.embedded.adapters import eda_eplan29

    fake_exe = tmp_path / "W3u.exe"
    fake_exe.write_bytes(b"mz")
    captured: list[list[str]] = []

    def _fake_exec(cmd, **_kwargs):
        captured.append(list(cmd))
        return types.SimpleNamespace(returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(runtime, "exec_cmd", _fake_exec)
    ad = eda_eplan29.Eplan29Adapter(binary=str(fake_exe))
    res = ad.invoke("eplan.run_action", {"eplan_action": "XPlcExportAction"}, None)
    assert res.ok is True
    assert captured and "/Variant:Electric P8" in captured[0]
    assert not any('"' in part for part in captured[0])


def test_p1_6_eplan_import_aml_base64_validation_and_engineer_role():
    assert api.POST_ROUTE_PERMISSIONS["/api/eplan/import_aml"] == "engineer"
    with pytest.raises(ValueError, match="content_b64"):
        api.eplan_import_aml({"filename": "bad.aml", "content_b64": "!!!not-valid-base64!!!"})


def test_p2_1_training_grade_weak_weight_and_code_limit(monkeypatch):
    import registry
    import specgen

    with pytest.raises(ValueError, match="256 KB"):
        api.training_grade({"id": "q1", "code": "A" * (256 * 1024 + 10)})

    require_compiler(ROOT)

    total_tests = len(registry.load_spec("q1").get("tests") or [])
    assert total_tests > 0
    monkeypatch.setattr(
        specgen,
        "run_tests",
        lambda *_a, **_kw: [{"name": f"c{i}", "verdict": "weak", "detail": "weak pass"} for i in range(total_tests)],
    )
    res = api.training_grade({"id": "q1"})
    assert res["breakdown"]["tests"]["score"] == 25
    assert res["breakdown"]["tests"]["passed"] == 0
    assert res["breakdown"]["tests"]["cases"][0]["verdict"] == "weak"


def test_p2_2_eplan_deterministic_guid_is_rfc4122_v5():
    require_pro_module("eplan_29")
    import uuid

    from gk.packs.embedded.adapters.eda_eplan29 import _deterministic_guid

    g1 = _deterministic_guid("tag:demo:DI_START")
    g2 = _deterministic_guid("tag:demo:DI_START")
    assert g1 == g2
    assert uuid.UUID(g1).version == 5
