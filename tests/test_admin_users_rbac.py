"""Frontend refactor & 3-tier RBAC regression tests."""

from __future__ import annotations

import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from webapp import api, flash_approvals, identity, state  # noqa: E402


@pytest.fixture()
def isolated_identity(tmp_path, monkeypatch):
    monkeypatch.setattr(identity, "DB_PATH", tmp_path / "platform.db")
    monkeypatch.setattr(flash_approvals, "SNAPSHOT_ROOT", tmp_path / "flash_snapshots")
    yield tmp_path


def _ctx_for(uid: str, tenant: str, username: str, role: str, session_id: str = ""):
    return identity.Context(
        tenant_id=tenant,
        user_id=uid,
        username=username,
        role=role,
        session_id=session_id,
        is_anonymous=False,
    )


def test_state_set_role_preserves_three_tiers():
    sid = "test-role-sid-3tier"
    try:
        assert state.set_role(sid, "user") == "user"
        assert state.get_role(sid) == "user"
        assert state.set_role(sid, "engineer") == "engineer"
        assert state.get_role(sid) == "engineer"
        assert state.set_role(sid, "admin") == "admin"
        assert state.get_role(sid) == "admin"
        assert state.set_role(sid, "unknown_role") == "user"
        assert state.get_role(sid) == "user"
        assert state.set_role(sid, "") == "user"
    finally:
        state._SESSION_ROLES.pop(sid, None)
        state._SESSION_ROLES_TS.pop(sid, None)


def test_auth_me_returns_username_and_engineer_role(isolated_identity):
    uid = identity.create_user("t1", "alice_eng", "StrongPass!1", role="engineer")
    raw_sid = identity.create_session("t1", uid)
    ctx = identity.resolve_session(raw_sid)
    assert ctx is not None
    assert ctx.username == "alice_eng"
    assert ctx.role == "engineer"
    res = api.auth_me({}, ctx)
    assert res["context"]["username"] == "alice_eng"
    assert res["context"]["role"] == "engineer"


def test_auth_password_preserves_current_session_and_revokes_others(isolated_identity):
    uid = identity.create_user("t1", "bob", "OldPass!123", role="engineer")
    sid_keep = identity.create_session("t1", uid)
    sid_other = identity.create_session("t1", uid)
    ctx = identity.resolve_session(sid_keep)
    assert ctx is not None

    with pytest.raises(PermissionError):
        api.auth_password(
            {"old_password": "OldPass!123", "new_password": "NewPass!456", "_ctx": identity.anonymous_context()}
        )

    with pytest.raises(PermissionError):
        api.auth_password({"old_password": "WrongPass!1", "new_password": "NewPass!456", "_ctx": ctx})

    with pytest.raises(ValueError):
        api.auth_password({"old_password": "OldPass!123", "new_password": "short", "_ctx": ctx})

    ok = api.auth_password({"old_password": "OldPass!123", "new_password": "NewPass!456", "_ctx": ctx})
    assert ok["ok"] is True
    assert identity.resolve_session(sid_keep) is not None
    assert identity.resolve_session(sid_other) is None
    assert identity.authenticate("t1", "bob", "NewPass!456") == uid
    assert identity.authenticate("t1", "bob", "OldPass!123") is None


def test_admin_users_route_permissions_and_rbac():
    assert api.GET_ROUTE_PERMISSIONS["/api/admin/users"] == "admin"
    for route in (
        "/api/admin/users/create",
        "/api/admin/users/role",
        "/api/admin/users/status",
        "/api/admin/users/reset_password",
        "/api/admin/users/kick",
    ):
        assert api.POST_ROUTE_PERMISSIONS[route] == "admin"
    assert api.GET_ROUTE_PERMISSIONS["/api/flash/approvals"] == "engineer"
    assert api.POST_ROUTE_PERMISSIONS["/api/auth/password"] == "user"


def test_admin_users_crud_and_last_active_admin_guard(isolated_identity):
    admin_id = identity.create_user("t1", "root_admin", "AdminPass!1", role="admin")
    admin_ctx = _ctx_for(admin_id, "t1", "root_admin", "admin")

    # Create engineer
    created = api.admin_user_create(
        {
            "tenant": "t1",
            "username": "eng1",
            "password": "EngPassword!1",
            "role": "engineer",
            "_ctx": admin_ctx,
        }
    )
    assert created["ok"] is True
    eng_id = created["user_id"]
    assert created["role"] == "engineer"

    # List must never leak pw_hash / pw_salt
    listed = api.admin_users_list({"tenant": "t1", "_ctx": admin_ctx})
    assert len(listed["users"]) == 2
    for u in listed["users"]:
        assert "pw_hash" not in u
        assert "pw_salt" not in u

    # Last active admin cannot be downgraded or disabled
    with pytest.raises(PermissionError):
        api.admin_user_role({"user_id": admin_id, "role": "engineer", "_ctx": admin_ctx})
    with pytest.raises(PermissionError):
        api.admin_user_status({"user_id": admin_id, "disabled": True, "_ctx": admin_ctx})

    # Session kick & role change revokes sessions
    eng_sid = identity.create_session("t1", eng_id)
    assert identity.resolve_session(eng_sid) is not None
    assert api.admin_user_role({"user_id": eng_id, "role": "user", "_ctx": admin_ctx})["role"] == "user"
    assert identity.resolve_session(eng_sid) is None

    # Promote to admin, then original admin can be downgraded
    api.admin_user_role({"user_id": eng_id, "role": "admin", "_ctx": admin_ctx})
    assert api.admin_user_role({"user_id": admin_id, "role": "engineer", "_ctx": admin_ctx})["role"] == "engineer"

    # Kick & reset password & disable/enable
    s1 = identity.create_session("t1", admin_id)
    kicked = api.admin_user_kick({"user_id": admin_id, "_ctx": _ctx_for(eng_id, "t1", "eng1", "admin")})
    assert kicked["revoked_sessions"] >= 1
    assert identity.resolve_session(s1) is None

    api.admin_user_reset_password(
        {"user_id": admin_id, "new_password": "ResetPass!99", "_ctx": _ctx_for(eng_id, "t1", "eng1", "admin")}
    )
    assert identity.authenticate("t1", "root_admin", "ResetPass!99") == admin_id
    api.admin_user_status({"user_id": admin_id, "disabled": True, "_ctx": _ctx_for(eng_id, "t1", "eng1", "admin")})
    assert identity.authenticate("t1", "root_admin", "ResetPass!99") is None


def test_flash_approvals_list_scoped_for_engineer_vs_admin(isolated_identity):
    fw_a = isolated_identity / "fw_a.bin"
    fw_b = isolated_identity / "fw_b.bin"
    fw_a.write_bytes(b"\x00\x01\x02\x03" * 16)
    fw_b.write_bytes(b"\x04\x05\x06\x07" * 16)

    ok_a, _ = flash_approvals.consume_or_request(
        tenant_id="t1", action="debug.flash", target_path=fw_a, requested_by="eng_a"
    )
    ok_b, _ = flash_approvals.consume_or_request(
        tenant_id="t1", action="debug.flash", target_path=fw_b, requested_by="eng_b"
    )
    assert ok_a is False and ok_b is False

    eng_a_ctx = _ctx_for("eng_a", "t1", "a", "engineer")
    admin_ctx = _ctx_for("adm", "t1", "admin", "admin")

    rows_a = api.flash_approvals_list({"_ctx": eng_a_ctx})["approvals"]
    assert len(rows_a) == 1
    assert rows_a[0]["requested_by"] == "eng_a"

    rows_admin = api.flash_approvals_list({"_ctx": admin_ctx})["approvals"]
    assert len(rows_admin) == 2


def test_index_html_has_new_codex_shell_and_required_ids():
    html = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    for req_id in (
        'id="killBanner"',
        'id="authScreen"',
        'id="acctAnchor"',
        'id="acctPopover"',
        'id="profileDrawer"',
        'id="v-adapters"',
        'id="v-security"',
        'id="v-team"',
        'id="newUserMask"',
        'id="killConfirmMask"',
        'src="/js/admin_views.js"',
    ):
        assert req_id in html, f"missing {req_id} in web/index.html"
    assert 'id="btnStyleToggle"' not in html
    assert 'id="popStyleSeg"' in html
    assert 'id="loginMask"' not in html
    assert 'id="nuTenant" value="default" placeholder="default" readonly' in html
    assert 'id="btnAdRefresh" data-min-role="admin" data-deny-mode="hide"' in html


def test_p0_1_admin_users_tenant_isolation_blocks_idor(isolated_identity):
    t1_adm = identity.create_user("t1", "adm1", "AdminPass!1", role="admin")
    t1_ctx = _ctx_for(t1_adm, "t1", "adm1", "admin")
    t2_uid = identity.create_user("t2", "bob2", "BobPass!123", role="engineer")
    t2_sid = identity.create_session("t2", t2_uid)
    identity.create_user("t2", "adm2", "AdminPass!2", role="admin")

    # List scoped strictly to caller tenant
    rows = api.admin_users_list({"_ctx": t1_ctx})["users"]
    assert all(u["tenant_id"] == "t1" for u in rows)
    with pytest.raises(PermissionError):
        api.admin_users_list({"tenant": "t2", "_ctx": t1_ctx})

    # Cannot create user in another tenant
    with pytest.raises(PermissionError):
        api.admin_user_create(
            {
                "tenant": "t2",
                "username": "evil_admin",
                "password": "EvilPassword1!",
                "role": "admin",
                "_ctx": t1_ctx,
            }
        )

    # Cannot mutate any user belonging to another tenant
    for fn, payload in (
        (api.admin_user_role, {"user_id": t2_uid, "role": "user", "_ctx": t1_ctx}),
        (api.admin_user_status, {"user_id": t2_uid, "disabled": True, "_ctx": t1_ctx}),
        (api.admin_user_reset_password, {"user_id": t2_uid, "new_password": "HackedPass1!", "_ctx": t1_ctx}),
        (api.admin_user_unlock, {"user_id": t2_uid, "_ctx": t1_ctx}),
        (api.admin_user_kick, {"user_id": t2_uid, "_ctx": t1_ctx}),
    ):
        with pytest.raises(PermissionError):
            fn(payload)

    # Verify t2 user is completely untouched
    rec = identity.get_user_record(t2_uid)
    assert rec is not None and rec["role"] == "engineer" and not rec["disabled"]
    assert identity.authenticate("t2", "bob2", "BobPass!123") == t2_uid
    assert identity.resolve_session(t2_sid) is not None


def test_p0_2_rescan_is_admin_only_and_preserves_disabled_state(isolated_identity, monkeypatch):
    import json

    assert api.POST_ROUTE_PERMISSIONS["/api/embedded/adapters/rescan"] == "admin"

    fake_bin = isolated_identity / "openocd.exe"
    fake_bin.write_bytes(b"fake-openocd-binary")
    cfg_dir = isolated_identity / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    cfg_path = cfg_dir / "embedded_adapters.json"
    cfg_path.write_text(
        json.dumps(
            {
                "strict_lock": True,
                "allowed_roots": [],
                "adapters": {
                    "openocd_cli": {
                        "enabled": False,
                        "transport": "cli",
                        "binary": "",
                        "binary_sha256": "",
                        "version": "",
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(api, "ROOT", isolated_identity)
    import gk.packs.embedded.adapters.debug_openocd as mod_ocd

    monkeypatch.setattr(mod_ocd, "_locate_openocd", lambda _b="": str(fake_bin))

    adm_id = identity.create_user("t1", "adm1", "AdminPass!1", role="admin")
    res = api.embedded_adapters_rescan({"_ctx": _ctx_for(adm_id, "t1", "adm1", "admin")})
    assert res["ok"] is True
    assert "openocd_cli" in res["detected"]
    assert "openocd_cli" not in res["mounted"]

    saved = json.loads(cfg_path.read_text(encoding="utf-8"))
    assert saved["adapters"]["openocd_cli"]["enabled"] is False
    assert saved["adapters"]["openocd_cli"]["binary_sha256"]


def test_p1_2_admin_unlock_clears_user_ip_rate_limit_bucket(isolated_identity):
    adm_id = identity.create_user("t1", "adm1", "AdminPass!1", role="admin")
    uid = identity.create_user("t1", "u_ip", "GoodPass123", role="user")
    adm_ctx = _ctx_for(adm_id, "t1", "adm1", "admin")
    api._LOGIN_FAILS.clear()

    for _ in range(identity.LOGIN_LOCK_THRESHOLD):
        with pytest.raises(PermissionError):
            api.auth_login({"tenant": "t1", "username": "u_ip", "password": "BadPassword1", "_client_ip": "10.0.0.9"})

    # Unlock clears DB lock AND user_ip:* in-memory rate-limit keys
    api.admin_user_unlock({"user_id": uid, "_ctx": adm_ctx})
    payload, _cookie = api.auth_login(
        {"tenant": "t1", "username": "u_ip", "password": "GoodPass123", "_client_ip": "10.0.0.9"}
    )
    assert payload["ok"] is True


def test_p1_4_and_p1_5_frontend_security_guards():
    acct_js = (ROOT / "web" / "js" / "account.js").read_text(encoding="utf-8")
    core_js = (ROOT / "web" / "js" / "core.js").read_text(encoding="utf-8")
    adm_js = (ROOT / "web" / "js" / "admin_views.js").read_text(encoding="utf-8")
    assert "AUTH.canSwitchRole = !AUTH.required" not in acct_js
    assert '"mono"' not in core_js
    assert "const upper =" in adm_js and "const digits =" in adm_js and "const syms =" in adm_js
