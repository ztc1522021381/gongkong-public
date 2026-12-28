"""Enterprise upgrades inspired by wanxin-report audit:
1. Password complexity, timing-safe unknown user check, 5-fail 15-min lockout + unlock, must_change enforcement.
2. Encrypted backups (GKBK1), daily immutable audit CSV archive, cooldown-deduplicated alert webhook.
3. Admin-only RBAC on ops endpoints and account unlock endpoint.
4. UI discipline (non-stacking glass, reduced-transparency fallback, error cards, 3-step onboarding tour).
"""

from __future__ import annotations

import hashlib
import sqlite3
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests._pro_test_util import require_pro_module  # noqa: E402
from webapp import api, identity, ops, server  # noqa: E402


@pytest.fixture()
def isolated_db(tmp_path, monkeypatch):
    db = tmp_path / "platform.db"
    monkeypatch.setattr(identity, "DB_PATH", db)
    monkeypatch.setattr(identity, "_INIT_DONE_FOR", None)
    identity.init_db()
    yield tmp_path, db


def _admin_ctx(uid: str = "adm1", tenant: str = "t1"):
    return identity.Context(
        tenant_id=tenant, user_id=uid, session_id="adm-sess", is_anonymous=False, role="admin", username="admin"
    )


def test_password_problem_rules():
    assert identity.password_problem("short1", "u1") is not None
    assert identity.password_problem("a" * 65 + "1", "u1") is not None
    assert identity.password_problem("onlyletters", "u1") is not None
    assert identity.password_problem("1234567890", "u1") is not None
    assert identity.password_problem("User1234", "user1234") is not None
    assert identity.password_problem("GoodPass123", "alice") is None


def test_lockout_and_admin_unlock(isolated_db):
    tmp_path, _ = isolated_db
    adm_id = identity.create_user("t1", "root", "AdminPass!1", role="admin")
    uid = identity.create_user("t1", "alice", "AlicePass1!", role="engineer")
    assert identity.authenticate("t1", "ghost", "Wrong1234") is None

    for _ in range(identity.LOGIN_LOCK_THRESHOLD):
        assert identity.authenticate("t1", "alice", "WrongPass1!") is None

    with pytest.raises(identity.AccountLocked):
        identity.authenticate("t1", "alice", "AlicePass1!")

    # Admin unlock restores login immediately
    api.admin_user_unlock({"user_id": uid, "_ctx": _admin_ctx(adm_id, "t1")})
    assert identity.authenticate("t1", "alice", "AlicePass1!") == uid


def test_must_change_lifecycle_and_enforcement(isolated_db):
    adm_id = identity.create_user("t1", "root", "AdminPass!1", role="admin")
    adm_ctx = _admin_ctx(adm_id, "t1")

    created = api.admin_user_create(
        {
            "tenant": "t1",
            "username": "new_eng",
            "password": "InitPassword1",
            "role": "engineer",
            "_ctx": adm_ctx,
        }
    )
    assert created["must_change"] is True
    uid = created["user_id"]
    sid = identity.create_session("t1", uid)
    ctx = identity.resolve_session(sid)
    assert ctx is not None and ctx.must_change is True

    # Simulate server _must_change_blocked check
    calls: list[tuple[int, str, str, str]] = []

    class _DummyHandler:
        def _fail(self, status, message, *, code="", next_step=""):
            calls.append((status, message, code, next_step))

    h = _DummyHandler()
    assert server.Handler._must_change_blocked(h, ctx, "/api/projects") is True
    assert calls[0][0] == 403 and calls[0][2] == "PASSWORD_CHANGE_REQUIRED"
    assert server.Handler._must_change_blocked(h, ctx, "/api/auth/password") is False

    # Weak password rejected
    with pytest.raises(ValueError):
        api.auth_password({"old_password": "InitPassword1", "new_password": "onlyletters", "_ctx": ctx})

    # Strong password succeeds and clears must_change
    res = api.auth_password({"old_password": "InitPassword1", "new_password": "UpdatedPass9", "_ctx": ctx})
    assert res["ok"] is True and res["must_change"] is False
    ctx2 = identity.resolve_session(sid)
    assert ctx2 is not None and ctx2.must_change is False
    assert server.Handler._must_change_blocked(h, ctx2, "/api/projects") is False


def test_encrypted_backup_roundtrip_and_tamper(isolated_db):
    require_pro_module("enterprise_gov")
    tmp_path, db = isolated_db
    with pytest.raises(ValueError):
        ops.encrypt_bytes(b"hello", "short")

    secret = "super-secret-backup-key-2026"
    ct = ops.encrypt_bytes(b"sqlite-payload-demo", secret)
    assert ct.startswith(ops.MAGIC_V2)
    assert b"sqlite-payload-demo" not in ct
    assert ops.decrypt_bytes(ct, secret) == b"sqlite-payload-demo"

    # Verify backward-compatible decryption of legacy GKBK1 (100k rounds) backups
    import hmac
    import secrets

    from gk_pro import ops_enterprise

    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(16)
    enc_k, mac_k = ops_enterprise._derive_keys(secret, salt, rounds=ops_enterprise._KDF_ROUNDS_V1)
    ct_v1 = ops_enterprise._xor_ctr(b"legacy-v1-payload", enc_k, nonce)
    tag_v1 = hmac.new(mac_k, ops.MAGIC_V1 + salt + nonce + ct_v1, hashlib.sha256).digest()
    blob_v1 = ops.MAGIC_V1 + salt + nonce + tag_v1 + ct_v1
    assert ops.decrypt_bytes(blob_v1, secret) == b"legacy-v1-payload"

    with pytest.raises(ValueError):
        ops.decrypt_bytes(ct, "wrong-secret-backup-key")

    tampered = bytearray(ct)
    tampered[-1] ^= 0xFF
    with pytest.raises(ValueError):
        ops.decrypt_bytes(bytes(tampered), secret)

    out_dir = tmp_path / "backups"
    res = ops.create_backup(db_path=db, out_dir=out_dir, keep=2, key=secret)
    assert res["ok"] is True and res["encrypted"] is True
    bak_file = out_dir / res["filename"]
    sha_file = out_dir / (res["filename"] + ".sha256")
    assert bak_file.is_file() and sha_file.is_file()
    raw_enc = bak_file.read_bytes()
    assert hashlib.sha256(raw_enc).hexdigest() == res["sha256"]
    dec = ops.decrypt_bytes(raw_enc, secret)
    assert dec.startswith(b"SQLite format 3\x00")


def test_daily_immutable_audit_csv_archive(isolated_db):
    require_pro_module("enterprise_gov")
    tmp_path, db = isolated_db
    yesterday_ts = time.time() - 86400 * 2
    y_day = time.strftime("%Y-%m-%d", time.gmtime(yesterday_ts))
    c = sqlite3.connect(str(db))
    try:
        c.execute(
            "INSERT INTO audit(tenant_id,user_id,direction,action,target,detail,created_at,prev_hash,row_hash)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            ("t1", "u1", "plc", "login", "alice", "ok", yesterday_ts, "", "h1"),
        )
        c.commit()
    finally:
        c.close()

    arch_dir = tmp_path / "audit_archive"
    r1 = ops.archive_daily_audit(archive_dir=arch_dir, db_path=db)
    assert r1["ok"] is True
    assert r1["written_files"] == [f"audit_{y_day}.csv"]
    assert r1["row_count"] == 1
    csv_path = arch_dir / f"audit_{y_day}.csv"
    sha_path = arch_dir / f"audit_{y_day}.csv.sha256"
    assert csv_path.is_file() and sha_path.is_file()
    assert csv_path.read_bytes().startswith(b"\xef\xbb\xbf")

    # Re-run must never overwrite existing immutable daily file
    r2 = ops.archive_daily_audit(archive_dir=arch_dir, db_path=db)
    assert r2["written_files"] == []
    assert r2["skipped_existing"] == 1


def test_alert_webhook_cooldown_dedup():
    sent: list[object] = []

    class _FakeNotifier:
        def send(self, ev):
            sent.append(ev)
            return {"ok": True, "status": 200}

    ops._LAST_ALERT_TS.clear()
    n = _FakeNotifier()
    r1 = ops.send_alert("test_kind_cd", "测试告警", "详情", repeat_min=60, notifier=n)
    r2 = ops.send_alert("test_kind_cd", "测试告警", "详情", repeat_min=60, notifier=n)
    assert r1["ok"] is True and not r1.get("skipped")
    assert r2["ok"] is True and r2.get("skipped") is True and r2.get("reason") == "cooldown"
    assert len(sent) == 1


def test_ops_and_unlock_route_permissions_admin_only():
    api.validate_route_permissions()
    assert api.GET_ROUTE_PERMISSIONS["/api/admin/ops/status"] == "admin"
    assert api.POST_ROUTE_PERMISSIONS["/api/admin/ops/backup"] == "admin"
    assert api.POST_ROUTE_PERMISSIONS["/api/admin/ops/archive"] == "admin"
    assert api.POST_ROUTE_PERMISSIONS["/api/admin/users/unlock"] == "admin"


def test_ui_material_discipline_error_card_and_tour():
    css = (ROOT / "web" / "style.css").read_text(encoding="utf-8")
    js = (ROOT / "web" / "js" / "core.js").read_text(encoding="utf-8")
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")

    assert "@supports not (backdrop-filter: blur(1px))" in css
    assert "@media (prefers-reduced-transparency: reduce)" in css
    assert "backdrop-filter: none !important;" in css
    assert "--fs-title: 22px;" in css
    assert "tabular-nums" in css

    assert "gk_tour_done" in js
    assert "showErrorCard" in js
    assert "PASSWORD_CHANGE_REQUIRED" in js
    assert 'id="tourMask"' in html
    assert 'id="opsStatusBox"' in html
    assert 'id="pfMustChangeBanner"' in html


def test_p1_1_lockout_expiry_resets_counter_and_disabled_precedes_lock(isolated_db, monkeypatch):
    _, _ = isolated_db
    uid = identity.create_user("t1", "exp_user", "ValidPass1!", role="user")
    t_now = [1000.0]
    monkeypatch.setattr(time, "time", lambda: t_now[0])

    for _ in range(identity.LOGIN_LOCK_THRESHOLD):
        assert identity.authenticate("t1", "exp_user", "WrongPass1!") is None
    with pytest.raises(identity.AccountLocked):
        identity.authenticate("t1", "exp_user", "ValidPass1!")

    # Advance past lock expiry: 1 wrong password must NOT instantly re-lock
    t_now[0] += identity.LOGIN_LOCK_SECONDS + 5.0
    assert identity.authenticate("t1", "exp_user", "WrongPass1!") is None
    rec = identity.get_user_record(uid)
    assert rec is not None and rec["failed_count"] == 1 and float(rec["locked_until"] or 0.0) == 0.0

    # Disabled user that also has active lock returns None (not AccountLocked)
    with identity._db() as c:
        c.execute("UPDATE users SET disabled=1, locked_until=? WHERE user_id=?", (t_now[0] + 600.0, uid))
    assert identity.authenticate("t1", "exp_user", "ValidPass1!") is None


def test_p1_3_backup_error_leaves_no_plaintext_tmp_file(isolated_db, monkeypatch):
    require_pro_module("enterprise_gov")
    tmp_path, db = isolated_db
    out_dir = tmp_path / "backups"
    orig_read_bytes = Path.read_bytes

    def _boom_read(self):
        if self.name.startswith(".tmp-") and self.suffix == ".db":
            raise RuntimeError("injected read failure mid-backup")
        return orig_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _boom_read)
    with pytest.raises(RuntimeError, match="injected read failure"):
        ops.create_backup(db_path=db, out_dir=out_dir, key="super-secret-backup-key-2026")
    assert list(out_dir.glob(".tmp-*.db")) == []
