"""阶段 1.3 回归测试：
- 验收包绑定 spec_sha256，改完规格后旧“通过”拒绝接受
- out/accept.jsonl 并发追加在 path_lock 内保持哈希链连续
- api.code_action("accept") 支持按 run_id 精确接受
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import registry  # noqa: E402
import verdict as V  # noqa: E402
from webapp import evidence  # noqa: E402


def _make_signed_pkg(root: Path, run_id: str, pid: str, code: str, spec_sha: str) -> dict:
    pkg = V.build_acceptance(
        run_id=run_id,
        project_id=pid,
        started_at="2026-12-23T00:00:00+0000",
        finished_at="2026-12-23T00:00:01+0000",
        verdict=V.PASS,
        verdict_reason=["all_rules_executed_pass"],
        artifacts={"code_sha256": V.sha256_text(code), "spec_sha256": spec_sha},
        rules=[{"name": "R1", "kind": "interlock", "state": V.EXECUTED_PASS}],
        scenes={"ran": True, "results": [], "mutants": {"ran": True, "killed": 1, "tried": 1}},
        consistency={"ok": True, "error": None, "detail": {}},
        validate={"ok": True},
        agent={"turns": 1, "tool_calls": 1, "timed_out": False, "finished": True},
        expected_rule_count=1,
    )
    out_dir = root / "out" / "runs" / run_id
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "acceptance.json").write_text(json.dumps(pkg, ensure_ascii=False), encoding="utf-8")
    return pkg


def test_13_verify_acceptance_gate_rejects_changed_spec(tmp_path, monkeypatch):
    code = "PROGRAM P\nEND_PROGRAM\n"
    spec_v1 = {"id": "demo", "points": [], "interlocks": [{"name": "R1"}], "safety": []}
    spec_v2 = {"id": "demo", "points": [], "interlocks": [{"name": "R1"}, {"name": "R2"}], "safety": []}
    sha_v1 = V.sha256_text(evidence.canonical_spec_text(spec_v1))

    pkg = _make_signed_pkg(tmp_path, "run-spec-1", "demo", code, sha_v1)
    monkeypatch.setattr(registry, "HERE", tmp_path)
    monkeypatch.setattr(registry, "load_spec", lambda _pid: spec_v2)

    with pytest.raises(PermissionError, match="spec_sha256|规格"):
        registry._verify_acceptance_gate("demo", code, pkg, tenant_id="default")


def test_13_accept_jsonl_concurrent_append_keeps_hash_chain(tmp_path, monkeypatch):
    monkeypatch.setattr(registry, "HERE", tmp_path)

    errors: list[Exception] = []

    def _worker(i: int) -> None:
        try:
            registry._append_accept_audit(f"p{i}", {"run_id": f"r{i}", "verdict": "pass"}, forced=False)
        except Exception as e:  # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=_worker, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    lines = [ln for ln in (tmp_path / "out" / "accept.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 10
    prev = ""
    for ln in lines:
        obj = json.loads(ln)
        assert obj["prev_hash"] == prev, "并发追加导致 accept.jsonl 哈希链断裂"
        prev = obj["row_hash"]


def _setup_tenant_acceptance(tmp_path, monkeypatch, run_id: str, pid: str = "demo"):
    from webapp import api, identity, store

    code = "PROGRAM P\nVAR x: BOOL; END_VAR\nx := TRUE;\nEND_PROGRAM\n"
    spec = {
        "id": pid,
        "title": "demo",
        "points": [{"tag": "x", "addr": "%QX0.0", "dir": "DO", "type": "BOOL", "cn": "输出"}],
        "interlocks": [{"name": "R1"}],
        "safety": [],
        "tests": [],
    }
    proj_dir = tmp_path / "projects" / pid
    proj_dir.mkdir(parents=True, exist_ok=True)
    (proj_dir / "main.st").write_text(code, encoding="utf-8")
    (proj_dir / "agent.st").write_text(code, encoding="utf-8")
    (proj_dir / "spec.json").write_text(json.dumps(spec, ensure_ascii=False), encoding="utf-8")

    spec_sha = V.sha256_text(evidence.canonical_spec_text(spec))
    pkg = V.build_acceptance(
        run_id=run_id,
        project_id=pid,
        started_at="2026-12-28T00:00:00+0000",
        finished_at="2026-12-28T00:00:01+0000",
        verdict=V.PASS,
        verdict_reason=["all_rules_executed_pass"],
        artifacts={"code_sha256": V.sha256_text(code), "spec_sha256": spec_sha},
        rules=[{"name": "R1", "kind": "interlock", "state": V.EXECUTED_PASS}],
        scenes={"ran": True, "results": [], "mutants": {"ran": True, "killed": 1, "tried": 1}},
        consistency={"ok": True, "error": None, "detail": {}},
        validate={"ok": True},
        agent={"turns": 1, "tool_calls": 1, "timed_out": False, "finished": True},
        expected_rule_count=1,
    )
    ctx = identity.Context(tenant_id="t1", user_id="u1", session_id="s1", is_anonymous=False, role="admin")
    monkeypatch.setattr(store, "ROOT", tmp_path)
    monkeypatch.setattr(identity, "DB_PATH", tmp_path / "out" / "platform.db")
    monkeypatch.setattr(identity, "_INIT_DONE_FOR", None)
    identity.init_db()
    monkeypatch.setattr(registry, "HERE", tmp_path)
    monkeypatch.setattr(registry, "PROJECTS_DIR", tmp_path / "projects")
    monkeypatch.setattr(api, "ROOT", tmp_path)
    monkeypatch.setenv("GK_REPO_ROOT", str(tmp_path))
    store.write_acceptance(ctx, run_id, pkg)
    return api, ctx, pkg


def test_13_code_action_accept_by_run_id(tmp_path, monkeypatch):
    api, ctx, _ = _setup_tenant_acceptance(tmp_path, monkeypatch, "run-accept-1")
    res = api.code_action("accept", {"id": "demo", "run_id": "run-accept-1"}, ctx)
    assert res.get("accepted") is True or res.get("ok") is True, res


def test_13_export_tia_scl_by_run_id(tmp_path, monkeypatch):
    api, ctx, _ = _setup_tenant_acceptance(tmp_path, monkeypatch, "run-scl-1")
    res = api.export_tia_scl({"id": "demo", "run_id": "run-scl-1", "_ctx": ctx})
    assert "scl" in res or res.get("ok") is True, res


def test_13_export_acceptance_report_by_run_id(tmp_path, monkeypatch):
    from tests._pro_test_util import require_pro_module

    require_pro_module("plc_pdf")
    api, ctx, _ = _setup_tenant_acceptance(tmp_path, monkeypatch, "run-pdf-1")
    res = api.export_acceptance_report({"id": "demo", "run_id": "run-pdf-1", "format": "html", "_ctx": ctx})
    assert res.get("rendered_as") == "html", res


def test_13_embedded_report_pdf_by_run_id(tmp_path, monkeypatch):
    from tests._pro_test_util import require_pro_module

    require_pro_module("embedded_pdf")
    api, ctx, _ = _setup_tenant_acceptance(tmp_path, monkeypatch, "run-emb-pdf-1")
    res = api.embedded_report_pdf({"id": "demo", "run_id": "run-emb-pdf-1", "format": "html", "_ctx": ctx})
    assert res.get("rendered_as") == "html", res
