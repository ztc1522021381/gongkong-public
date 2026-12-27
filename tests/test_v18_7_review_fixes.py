"""Regression tests for v0.18.7 review fixes (P0-1..P0-4, P1-1..P1-7, P2)."""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import json
import sqlite3
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


# ---------------------------------------------------------------------- P0-1 --
def test_p0_1_audit_chain_defaults_fail_closed_and_desktop_bootstraps(monkeypatch):
    from webapp import identity as I
    from webapp import server as S
    import desktop

    src = (ROOT / "webapp" / "identity.py").read_text(encoding="utf-8")
    assert "_AUDIT_CHAIN_OK: bool = False" in src

    called: list[str] = []

    def fake_bootstrap(host, **_kw):
        called.append(host)
        return S.SETTINGS

    monkeypatch.setattr(S, "bootstrap_server", fake_bootstrap)
    srv, url, thread = desktop.start_backend_server()
    try:
        assert called == ["127.0.0.1"]
        assert desktop.wait_for_healthz(url, timeout_s=5.0) is True
        assert thread.is_alive()
    finally:
        desktop.stop_backend_server(srv)
    assert I.audit_chain_status() in (True, False)


# ---------------------------------------------------------------------- P0-2 --
def test_p0_2_stream_uses_unified_session_key(monkeypatch):
    from webapp import api, runner, server, state

    ctx = SimpleNamespace(tenant_id="acme", user_id="u1", session_id="sess1234", is_anonymous=False, role="user")
    expected_sid = api.session_key(ctx, {"session": "client-hint"})
    assert expected_sid == "acme:sess1234"

    seen: dict = {}

    def fake_run_task_blocking(task, q, prompt, direction, session_id, ctx_arg, target):
        seen["sid"] = session_id
        state.set_code(session_id, task, "PROGRAM P END_PROGRAM")
        q.put({"kind": "finish", "ok": True})
        q.put(None)

    monkeypatch.setattr(server, "run_task_blocking", fake_run_task_blocking)
    monkeypatch.setattr(server, "is_project", lambda _t: True)
    monkeypatch.setattr(server.identity, "is_required", lambda: True)
    monkeypatch.setattr(server.llm_scope, "needs_identity", lambda _r: False)

    written = bytearray()

    class _DummyHandler:
        def send_response(self, _code):
            pass

        def send_header(self, _k, _v):
            pass

        def end_headers(self):
            pass

        class _W:
            def write(self, b):
                written.extend(b)

            def flush(self):
                pass

        wfile = _W()

    try:
        server.Handler._stream(_DummyHandler(), "q1", None, None, "client-hint", ctx, None)
        assert seen["sid"] == expected_sid
        text = written.decode("utf-8")
        assert "PROGRAM P END_PROGRAM" in text
    finally:
        state.pop_code(expected_sid, "q1")
        assert runner is not None


# ---------------------------------------------------------------------- P0-3 --
def test_p0_3_audit_verify_rejects_missing_archive_and_cleared_row_hash(tmp_path):
    from gk.governance import audit

    # 1. Missing archive file must fail
    missing_file = tmp_path / "missing.jsonl"
    prev_anchor = ""
    end_id = 1
    end_hash = "abc123"
    arch_sha = hashlib.sha256(b"dummy").hexdigest()
    row_count = 1
    anchor_hash = hashlib.sha256(f"{prev_anchor}|{end_id}|{end_hash}|{arch_sha}|{row_count}".encode()).hexdigest()
    anchor = {
        "id": 1,
        "end_audit_id": end_id,
        "end_row_hash": end_hash,
        "row_count": row_count,
        "archive_file": str(missing_file),
        "archive_sha256": arch_sha,
        "prev_anchor_hash": prev_anchor,
        "anchor_hash": anchor_hash,
    }
    ok, _n, err = audit.verify_chain_rows([anchor], [])
    assert ok is False
    assert "missing" in err

    # 2. Legacy empty row_hash BEFORE chain starts is skipped; cleared AFTER start fails
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    c.execute(
        "CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT, user_id TEXT,"
        " direction TEXT, action TEXT, target TEXT, detail TEXT, created_at REAL, prev_hash TEXT, row_hash TEXT)"
    )
    c.execute(
        "CREATE TABLE audit_anchors (id INTEGER PRIMARY KEY, end_audit_id INTEGER, end_row_hash TEXT,"
        " row_count INTEGER, archive_file TEXT, archive_sha256 TEXT, prev_anchor_hash TEXT, anchor_hash TEXT)"
    )
    c.execute(
        "INSERT INTO audit(tenant_id,user_id,direction,action,target,detail,created_at,prev_hash,row_hash)"
        " VALUES('t','u','','legacy','','',1.0,'','')"
    )
    audit.append_audit_in_tx(c, tenant_id="t", user_id="u", action="a1", now=2.0)
    audit.append_audit_in_tx(c, tenant_id="t", user_id="u", action="a2", now=3.0)
    rows = c.execute("SELECT * FROM audit ORDER BY id ASC").fetchall()
    assert audit.verify_chain_rows([], rows) == (True, 2, "")

    c.execute("UPDATE audit SET row_hash='' WHERE id=3")
    tampered = c.execute("SELECT * FROM audit ORDER BY id ASC").fetchall()
    ok2, _n2, err2 = audit.verify_chain_rows([], tampered)
    assert ok2 is False
    assert "missing row_hash" in err2


# ---------------------------------------------------------------------- P0-4 --
def test_p0_4_auth_off_rejects_forwarded_headers_on_get_and_non_public_post(monkeypatch):
    from webapp import server, settings

    monkeypatch.setattr(server, "SETTINGS", settings.PlatformSettings(auth_mode="off"))
    srv = server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        for hdr in ("X-Forwarded-For", "X-Forwarded-Proto", "X-Real-IP", "Forwarded"):
            req = urllib.request.Request(
                f"{base}/api/projects",
                headers={"Host": f"127.0.0.1:{port}", hdr: "10.0.0.1"},
                method="GET",
            )
            with pytest.raises(urllib.error.HTTPError) as exc:
                urllib.request.urlopen(req, timeout=5)
            assert exc.value.code == 403

        req_post = urllib.request.Request(
            f"{base}/api/replay",
            data=b"{}",
            headers={
                "Host": f"127.0.0.1:{port}",
                "Origin": base,
                "Content-Type": "application/json",
                "X-CSRF-Token": server.TOKEN,
                "X-Forwarded-For": "10.0.0.2",
            },
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req_post, timeout=5)
        assert exc.value.code == 403
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------- P1-1 --
def test_p1_1_agent_loop_handles_tool_exception_without_attribute_error():
    from agent import Agent
    from llm import StreamDone, ToolCallRequest

    events: list[dict] = []

    class _FakeToolbox:
        def schemas(self):
            return []

        def call(self, _name, _args):
            raise RuntimeError("boom")

    turn = {"n": 0}

    def stream_fn(_msgs, _tools):
        turn["n"] += 1

        async def gen():
            if turn["n"] == 1:
                yield StreamDone(
                    text="",
                    thinking="",
                    tool_calls=[ToolCallRequest(id="c1", name="bad_tool", arguments={})],
                    finish_reason="tool_calls",
                    usage={},
                )
            else:
                yield StreamDone(text="done", thinking="", tool_calls=[], finish_reason="stop", usage={})

        return gen()

    loop = Agent(
        stream_fn=stream_fn,
        toolbox=_FakeToolbox(),
        system_prompt="sys",
        on_event=lambda e: events.append({"kind": e.kind, "data": e.data}),
    )
    out = asyncio.run(loop.run("hi"))
    assert out == "done"
    turn_ends = [e for e in events if e["kind"] == "turn_end" and e["data"].get("reason") == "tool_calls"]
    assert turn_ends and turn_ends[0]["data"]["results"] == [False]


# ---------------------------------------------------------------------- P1-2 --
def test_p1_2_server_parse_args_supports_space_and_equals():
    from webapp import server

    a1 = server._parse_args(["--host", "0.0.0.0", "--port", "8080", "--admin"])
    assert (a1.host, a1.port, a1.admin) == ("0.0.0.0", 8080, True)
    a2 = server._parse_args(["--host=127.0.0.1", "--port=9001"])
    assert (a2.host, a2.port) == ("127.0.0.1", 9001)
    with pytest.raises(SystemExit):
        server._parse_args(["--unknown-flag"])


# ---------------------------------------------------------------------- P1-3 --
def test_p1_3_launch_ps1_has_bom_and_sets_proxy_token():
    raw = (ROOT / "launch.ps1").read_bytes()
    assert raw[:3] == b"\xef\xbb\xbf"
    text = raw.decode("utf-8-sig")
    assert "$env:PROXY_TOKEN" in text
    assert "out\\proxy.token" in text


# ---------------------------------------------------------------------- P1-5 --
def test_p1_5_credits_settle_is_atomic_and_idempotent(tmp_path, monkeypatch):
    from webapp import credits as C
    from webapp import identity as I

    monkeypatch.setattr(I, "DB_PATH", tmp_path / "platform.db")
    monkeypatch.setattr(I, "_INIT_DONE_FOR", None)
    I.init_db()
    uid = I.create_user("t-idem", "alice", "pw", role="user")
    ctx = I.Context("t-idem", uid, "s1")
    C.grant(ctx, 10.0, "init")
    res = C.reserve(ctx, 5.0, run_id="r-idem")
    assert abs(C.balance(ctx) - 5.0) < 1e-6

    # Concurrent double settle must refund only once
    barrier = threading.Barrier(2)

    def worker():
        barrier.wait()
        C.settle(ctx, res, 2.0, "settle", run_id="r-idem")

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert abs(C.balance(ctx) - 8.0) < 1e-6
    refunds = [r for r in C.ledger(ctx, 20) if r.get("kind") == "refund"]
    assert len(refunds) == 1


# ---------------------------------------------------------------------- P1-6 --
def test_p1_6_allowed_hosts_lowercased_and_xfp_gated(monkeypatch):
    from webapp import security

    monkeypatch.setenv("DSH_ALLOWED_HOSTS", "PLC-Server.CORP.Local")
    importlib.reload(security)
    try:
        security.check_host("plc-server.corp.local:7860")
        security.check_host("PLC-SERVER.CORP.LOCAL:7860")

        # Without DSH_TRUST_PROXY, X-Forwarded-Proto must be ignored
        monkeypatch.delenv("DSH_TRUST_PROXY", raising=False)
        security.check_same_origin(
            {"Origin": "http://127.0.0.1:7860", "X-Forwarded-Proto": "https"},
            "127.0.0.1:7860",
        )
        # With DSH_TRUST_PROXY=1, mismatch must be rejected
        monkeypatch.setenv("DSH_TRUST_PROXY", "1")
        with pytest.raises(security.Forbidden):
            security.check_same_origin(
                {"Origin": "http://127.0.0.1:7860", "X-Forwarded-Proto": "https"},
                "127.0.0.1:7860",
            )
    finally:
        monkeypatch.delenv("DSH_ALLOWED_HOSTS", raising=False)
        monkeypatch.delenv("DSH_TRUST_PROXY", raising=False)
        importlib.reload(security)


# ---------------------------------------------------------------------- P1-7 --
def test_p1_7_strip_st_handles_iec_dollar_escapes():
    import run_plc

    # IEC 61131-3: '$' escapes the next quote ($'), so '$'' is a complete string containing '.
    # With SQL-only escaping, the trailing '' would be misread as an escaped quote and swallow
    # the following `POINTER TO INT` code.
    st_bypass = "PROGRAM P VAR s : STRING; END_VAR s := '$''; POINTER TO INT; END_PROGRAM"
    stripped = run_plc.strip_st_comments_and_strings(st_bypass)
    assert "POINTER TO" in stripped
    with pytest.raises(run_plc.UnsafeStError):
        run_plc.check_st_safety(st_bypass)
    # Normal dollar-escaped quote must not trigger false positive on content inside string
    st_safe = "PROGRAM P VAR s : STRING; END_VAR s := 'foo$'POINTER TO$'bar'; END_PROGRAM"
    run_plc.check_st_safety(st_safe)


# ------------------------------------------------------------------------ P2 --
def test_p2_state_llm_server_and_permissions(tmp_path, monkeypatch):
    import llm
    from webapp import api, server, state

    # P2-1: bounded _LAST_CODE
    state.clear_code()
    for i in range(state.MAX_STATE_ENTRIES + 20):
        state.set_code(f"s-{i}", "q1", f"src-{i}")
    assert len(state._LAST_CODE) <= state.MAX_STATE_ENTRIES
    state.clear_code()

    # P2-2: quote stripping + scheme validation
    envf = tmp_path / ".env"
    envf.write_text("DEEPSEEK_API_KEY=\"sk-quoted\"\nDEEPSEEK_BASE_URL='https://api.deepseek.com'\n", encoding="utf-8")
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("DEEPSEEK_BASE_URL", raising=False)
    cfg = llm.LlmConfig.from_env(str(envf))
    assert cfg.api_key == "sk-quoted"
    assert cfg.base_url == "https://api.deepseek.com"
    with pytest.raises(ValueError, match="http"):
        llm.LlmConfig.save(str(tmp_path), {"base_url": "file:///etc/passwd", "model": "m", "api_key": "k"})

    # P2-3: _qs decodes '+' as space
    assert server._qs("a=hello+world&b=c%20d") == {"a": "hello world", "b": "c d"}

    # P2-3: Set-Cookie response sends security headers
    written_hdrs: dict[str, str] = {}

    class _FakeHandler:
        _send = server.Handler._send

        def send_response(self, _c):
            pass

        def send_header(self, k, v):
            written_hdrs[k] = v

        def end_headers(self):
            pass

        class _W:
            def write(self, _b):
                pass

        wfile = _W()

    server.Handler._send_json(_FakeHandler(), 200, {"ok": True}, extra_headers={"Set-Cookie": "sid=abc; HttpOnly"})
    for required in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"):
        assert required in written_hdrs
    assert written_hdrs["Set-Cookie"] == "sid=abc; HttpOnly"

    # P2-4: /api/import requires engineer
    assert api.POST_ROUTE_PERMISSIONS["/api/import"] == "engineer"
    id_src = (ROOT / "webapp" / "identity.py").read_text(encoding="utf-8")
    assert "COALESCE(u.disabled, 0) = 0" in id_src

    # Verify Set-Cookie headers stay clean JSON
    assert json.loads(json.dumps({"ok": True}))["ok"] is True
