"""Tests for Phase 2 commercial foundations & E2E PLC drill:
- tools/setup_compiler.py (offline binary/zip, SHA-256 verification, HTTPS-only)
- webapp/capabilities.py & GET /api/capabilities
- gk/bus/notify.py (webhook formatting, scheme enforcement, local HTTP delivery)
- GET /api/jobs/events (incremental after_seq + tenant isolation)
- flash_approvals physical safety confirmation & TTL metadata
- Full E2E drill on projects/q1 (compile -> simulate -> acceptance -> PDF export)
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import compiler_probe  # noqa: E402
import registry  # noqa: E402
import run_plc  # noqa: E402
import verdict as V  # noqa: E402
from exporters import acceptance_pdf, tia_scl  # noqa: E402
import importlib.util

from gk.bus import notify  # noqa: E402
from importers import tia_tags  # noqa: E402
from webapp import api, capabilities, flash_approvals, jobs  # noqa: E402
from webapp import identity as I  # noqa: E402

_sc_spec = importlib.util.spec_from_file_location("setup_compiler", ROOT / "tools" / "setup_compiler.py")
assert _sc_spec and _sc_spec.loader
setup_compiler = importlib.util.module_from_spec(_sc_spec)
_sc_spec.loader.exec_module(setup_compiler)


# ----------------------------------------------------------- setup_compiler --
def test_setup_compiler_offline_binary_zip_and_guards(tmp_path):
    fake_content = b"MZ" + b"A" * 2048
    sha = hashlib.sha256(fake_content).hexdigest()
    off_dir = tmp_path / "offline"
    off_dir.mkdir()
    target_dir = tmp_path / "dest"

    bin_name = "plc.exe" if sys.platform == "win32" else "plc"
    src_bin = off_dir / bin_name
    src_bin.write_bytes(fake_content)

    # Wrong hash must abort
    with pytest.raises(ValueError, match="SHA-256"):
        setup_compiler._install_from_offline(off_dir, target_dir, "0" * 64)

    # Valid direct install
    installed = setup_compiler._install_from_offline(off_dir, target_dir, sha)
    assert installed.is_file()
    assert setup_compiler._sha256_file(installed) == sha

    # Valid zip archive install
    zip_dir = tmp_path / "zip_bundle"
    zip_dir.mkdir()
    zpath = zip_dir / "gongkong-compiler-test.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr(f"bin/{bin_name}", fake_content)
    dest2 = tmp_path / "dest2"
    inst2 = setup_compiler._install_from_offline(zip_dir, dest2, sha)
    assert inst2.is_file()
    assert setup_compiler._sha256_file(inst2) == sha

    # Online download rejects plain http non-localhost
    with pytest.raises(ValueError, match="https"):
        setup_compiler._download_verified("http://evil.example/plc.exe", dest2, sha)


# ------------------------------------------------------------- capabilities --
def test_capabilities_reads_modules_config_and_is_public():
    cap = capabilities.build_capabilities(ROOT, role="engineer")
    assert cap["api_version"] == "v1"
    assert "plc" in cap["enabled_modules"]
    by_id = {m["id"]: m for m in cap["modules"]}
    assert by_id["plc"]["tier"] == "core"
    assert by_id["chip_eda"]["tier"] == "lab"
    assert by_id["chip_eda"]["enabled"] is False
    lic = cap.get("license") or {}
    lic_mods = set(lic.get("modules") or []) if lic.get("valid") else set()
    assert cap["features"]["pdf_report"] is bool(lic.get("valid") and ("*" in lic_mods or "plc_pdf" in lic_mods))
    assert cap["features"]["tia_tags_import"] is bool(lic.get("valid") and ("*" in lic_mods or "plc_pro" in lic_mods))
    assert "/api/capabilities" in api.PUBLIC_GET
    assert api.GET_ROUTE_PERMISSIONS["/api/capabilities"] == "public"


# ------------------------------------------------------------------ notify --
def test_webhook_notifier_formats_and_delivers():
    with pytest.raises(ValueError, match="https"):
        notify.validate_webhook_url("http://external.example/hook")

    ev = notify.NotifyEvent(
        kind="approval.created",
        title="真机烧录审批",
        body="请核验固件指纹",
        run_id="r-1",
        approval_id="appr-1",
        view_sha256="abcdef0123456789" * 4,
    )
    assert notify.format_webhook_payload(ev, provider="wecom")["msgtype"] == "text"
    assert notify.format_webhook_payload(ev, provider="dingtalk")["msgtype"] == "text"
    assert notify.format_webhook_payload(ev, provider="feishu")["msg_type"] == "text"
    gen = notify.format_webhook_payload(ev, provider="generic")
    assert gen["approval_id"] == "appr-1"

    received: list[dict] = []

    class _H(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length") or "0")
            received.append(json.loads(self.rfile.read(n).decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"errcode":0}')

        def log_message(self, *_args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        wh = notify.WebhookNotifier(f"http://127.0.0.1:{port}/hook", provider="wecom", timeout_s=3.0)
        res = wh.send(ev)
        assert res["ok"] is True
        assert received and "appr-1" in received[0]["text"]["content"]
    finally:
        srv.shutdown()
        srv.server_close()


# ------------------------------------------------------ incremental events --
def test_job_events_incremental_and_tenant_isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(I, "DB_PATH", tmp_path / "platform.db")
    monkeypatch.setattr(I, "_INIT_DONE_FOR", None)
    I.init_db()

    ctx_a = I.Context("tenant-a", "alice", "s1", role="engineer")
    ctx_b = I.Context("tenant-b", "bob", "s2", role="engineer")
    jobs.create_job(ctx_a, "run-ev-1", "q1", "plc")
    jobs.append_event("run-ev-1", "step", {"n": 1})
    jobs.append_event("run-ev-1", "step", {"n": 2})
    jobs.append_event("run-ev-1", "finish", {"ok": True})

    r1 = api.job_events({"run_id": "run-ev-1", "after_seq": "1", "limit": "10", "_ctx": ctx_a})
    assert [e["seq"] for e in r1["events"]] == [2, 3]
    assert r1["next_seq"] == 3

    # Cross-tenant access must raise FileNotFoundError
    with pytest.raises(FileNotFoundError):
        api.job_events({"run_id": "run-ev-1", "after_seq": "0", "_ctx": ctx_b})

    # Approval row metadata check
    rec = flash_approvals._row_to_dict({"id": "a1", "status": "pending"})
    assert rec["ttl_seconds"] == 300
    assert rec["requires_physical_safety_confirm"] is True


# -------------------------------------------------------------- E2E PLC drill --
def test_e2e_q1_plc_drill_import_simulate_pdf_and_scl(tmp_path):
    if not compiler_probe.compiler_status(run_plc.PLC_EXE).get("ok"):
        pytest.skip("plc.exe unavailable")

    # 1. Load real q1 project & simulate TIA CSV export -> re-import merge
    spec = registry.load_spec("q1")
    src = registry.load_source("q1")
    csv_lines = ["Name,Data Type,Logical Address,Comment"]
    for p in spec["points"][:5]:
        csv_lines.append(f"{p['tag']},{p['type']},%{p['addr']},{p['cn']}")
    parsed = tia_tags.parse_tia_tags("\n".join(csv_lines).encode("utf-8-sig"), filename="q1_tia.csv")
    merged, stats = tia_tags.merge_points_into_spec(spec, parsed["points"], mode="merge")
    assert stats["updated"] == 5 and stats["added"] == 0
    assert len(merged["interlocks"]) == len(spec["interlocks"])

    # 2. Real plc.exe compile & MCJIT simulation
    st_file = tmp_path / "q1.st"
    st_file.write_text(src, encoding="utf-8")
    sim = run_plc.simulate_in_subprocess(st_file, cycles=20, inputs={"1": {"DoorLocked": 1}, "3": {"StartBtn": 1}})
    assert len(sim["trace"]) == 20

    # 3. Build verifiable acceptance package & export formal PDF + draft SCL
    comp = compiler_probe.compiler_status(run_plc.PLC_EXE)
    pkg = V.build_acceptance(
        run_id="e2e-q1-smoke-0001",
        project_id="q1",
        started_at="2026-12-25T13:50:00Z",
        finished_at="2026-12-25T13:50:05Z",
        verdict="undetermined",
        verdict_reason=["e2e_smoke_only"],
        artifacts=compiler_probe.artifacts_block("q1", spec, src, comp),
        rules=[],
        scenes={"ran": False, "reason": "e2e_smoke"},
        consistency={"ok": True},
        validate={"ok": True},
        agent={"ok": True},
        expected_rule_count=len(spec["interlocks"]),
    )
    pdf_res = acceptance_pdf.export_acceptance_pdf(pkg, spec=spec, trace=sim["trace"], fmt="pdf", verify_hash=True)
    assert pdf_res["ok"] is True
    raw = base64.b64decode(pdf_res["data_b64"])
    if acceptance_pdf.find_pdf_browser():
        assert pdf_res["rendered_as"] == "pdf"
        assert raw.startswith(b"%PDF-")

    # Formal SCL export must refuse undetermined package; draft mode marks DRAFT_ONLY_NOT_VERIFIED
    with pytest.raises(PermissionError):
        tia_scl.export_to_scl(src, project_id="q1", acceptance_pkg=pkg, require_verified=True)
    draft = tia_scl.export_to_scl(src, project_id="q1", acceptance_pkg=pkg, require_verified=False)
    assert draft["draft_only"] is True
    assert "DRAFT_ONLY_NOT_VERIFIED" in draft["content"]
