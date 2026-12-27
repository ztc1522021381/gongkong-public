"""控制台的 JSON 接口。每个函数返回要序列化成 JSON 的 dict。

约定：
- 项目 id 一律过 registry.project_dir() 白名单，非法名抛 ValueError（server 转 400）。
- 找不到项目抛 FileNotFoundError（404），越权抛 PermissionError（403），
  参数不对抛 ValueError（400），其它异常 500。映射在 server.py 里统一做。
"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

import llm
import mcp_client
import points
import registry
import replay
import skills
import specgen
import threshold_search as tune_mod
import trend as signal_mod

from . import state
from .history import compute_stats, read_history

ROOT = Path(__file__).resolve().parent.parent
LLM_JSON = ROOT / "config" / "llm.json"

# 大模型接口预设：界面「模型配置」一键填入官方 OpenAI 兼容 base_url / model
LLM_PRESETS = [
    # 本地代理（默认）
    {"name": "DSH 代理（默认）", "base_url": "http://127.0.0.1:18080", "model": "deepseek-chat", "key": "local"},
    # 国内官方 API
    {"name": "DeepSeek 官方", "base_url": "https://api.deepseek.com", "model": "deepseek-chat", "key": ""},
    {
        "name": "通义千问（阿里云百炼）",
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model": "qwen-plus",
        "key": "",
    },
    {"name": "智谱 GLM 官方", "base_url": "https://open.bigmodel.cn/api/paas/v4", "model": "glm-4-flash", "key": ""},
    {"name": "Kimi（月之暗面）", "base_url": "https://api.moonshot.cn/v1", "model": "moonshot-v1-8k", "key": ""},
    {
        "name": "豆包（火山方舟 Ark）",
        "base_url": "https://ark.cn-beijing.volces.com/api/v3",
        "model": "doubao-1-5-pro-32k-250115",
        "key": "",
    },
    {"name": "MiniMax 官方", "base_url": "https://api.minimax.chat/v1", "model": "MiniMax-Text-01", "key": ""},
    {
        "name": "腾讯混元官方",
        "base_url": "https://api.hunyuan.cloud.tencent.com/v1",
        "model": "hunyuan-turbo",
        "key": "",
    },
    {
        "name": "百度千帆（ERNIE）",
        "base_url": "https://qianfan.baidubce.com/v2",
        "model": "ernie-4.0-turbo-128k",
        "key": "",
    },
    {"name": "阶跃星辰（StepFun）", "base_url": "https://api.stepfun.com/v1", "model": "step-1-8k", "key": ""},
    {
        "name": "百川智能（Baichuan）",
        "base_url": "https://api.baichuan-ai.com/v1",
        "model": "Baichuan4-Turbo",
        "key": "",
    },
    {"name": "零一万物（Yi）", "base_url": "https://api.lingyiwanwu.com/v1", "model": "yi-lightning", "key": ""},
    {
        "name": "硅基流动（SiliconFlow）",
        "base_url": "https://api.siliconflow.cn/v1",
        "model": "Qwen/Qwen2.5-72B-Instruct",
        "key": "",
    },
    # 海外官方 API（均支持 OpenAI 兼容协议）
    {"name": "OpenAI 官方", "base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini", "key": ""},
    {
        "name": "Anthropic Claude 官方",
        "base_url": "https://api.anthropic.com/v1/",
        "model": "claude-3-7-sonnet-latest",
        "key": "",
    },
    {
        "name": "Google Gemini 官方",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "model": "gemini-2.0-flash",
        "key": "",
    },
    {"name": "xAI Grok 官方", "base_url": "https://api.x.ai/v1", "model": "grok-2-latest", "key": ""},
    {"name": "Mistral 官方", "base_url": "https://api.mistral.ai/v1", "model": "mistral-small-latest", "key": ""},
    {
        "name": "Groq 官方",
        "base_url": "https://api.groq.com/openai/v1",
        "model": "llama-3.3-70b-versatile",
        "key": "",
    },
    {"name": "OpenRouter", "base_url": "https://openrouter.ai/api/v1", "model": "openai/gpt-4o-mini", "key": ""},
    # 本地 / 自部署
    {"name": "本地 Ollama", "base_url": "http://127.0.0.1:11434/v1", "model": "qwen2.5:7b", "key": "ollama"},
    {"name": "本地 LM Studio / vLLM", "base_url": "http://127.0.0.1:1234/v1", "model": "local-model", "key": "local"},
]


def _pid(value) -> str:
    """取并校验项目 id。"""
    pid = (value or "").strip() if isinstance(value, str) else ""
    if not pid:
        raise ValueError("缺少项目 id")
    registry.project_dir(pid)  # 非法名在这里就拦掉
    return pid


def session_key(ctx: object | None, params: dict | None = None) -> str:
    """统一会话标识（阶段 2.5）：登录态强绑定服务端 Context，匿名态才允许使用请求参数。"""
    if ctx is not None and not getattr(ctx, "is_anonymous", True) and getattr(ctx, "session_id", ""):
        return f"{getattr(ctx, 'tenant_id', 'default')}:{ctx.session_id}"[:64]
    p = params or {}
    v = p.get("session")
    return v.strip()[:64] if isinstance(v, str) else ""


def _sid(params: dict | None) -> str:
    """会话 id：委托 session_key(ctx, params)。"""
    p = params or {}
    return session_key(p.get("_ctx"), p)


def _llm_public() -> dict:
    try:
        cur = llm.LlmConfig.load(str(ROOT)).public()
    except Exception as e:  # noqa: BLE001 - 没配 key 也要能开界面
        cur = {"has_key": False, "error": str(e)[:120]}
    return {"current": cur, "presets": LLM_PRESETS, "source": "llm.json" if LLM_JSON.exists() else ".env"}


# ------------------------------------------------------------------ GET ----
# GET 处理器统一收 params（query 解析结果）；用不到的也要收，免得路由层多传参数报错。
def projects(params: dict | None = None) -> dict:
    return {"projects": registry.list_projects()}


def llm_config(params: dict | None = None) -> dict:
    return _llm_public()


def history(params: dict | None = None, ctx=None) -> dict:
    from . import store

    eff_ctx = ctx or (params or {}).get("_ctx")
    if eff_ctx is not None:
        rows = store.read_history(eff_ctx, 40)
        if rows or getattr(eff_ctx, "tenant_id", "default") != "default":
            return {"rows": rows}
    return {"rows": read_history(40)}


def stats(params: dict | None = None, ctx=None) -> dict:
    from . import store

    eff_ctx = ctx or (params or {}).get("_ctx")
    if eff_ctx is not None:
        rows = store.read_history(eff_ctx, 200)
        if rows or getattr(eff_ctx, "tenant_id", "default") != "default":
            return compute_stats(rows)
    return compute_stats(read_history(200))


def project_points(params: dict) -> dict:
    task = _pid(params.get("task") or "q1")
    sid = _sid(params)
    spec = registry.load_spec(task)
    src = state.get_code(sid, task) or registry.load_source(task)
    demo = replay.DEMO.get(task) or spec.get("demo") or {"cycles": 200, "injections": {}}
    return {
        **spec,
        "consistency": points.check_consistency(spec, src),
        "code_source": "agent" if state.get_code(sid, task) else "project",
        "demo": demo,
        "fault_rows": replay.read_faults(task, 50),
        "has_spec_bak": (registry.project_dir(task) / "spec.json.bak").exists(),
        "has_tests": bool(spec.get("tests")),
        "test_results": registry.load_test_results(task),
        "spec_hash": registry.spec_hash(spec),
    }


def auth_status(params: dict | None = None, ctx=None) -> dict:
    """登录状态、模型分类、两层角色（admin/user）与额度。

    关键：只有配了自己的 key/反代时才需要登录与余额。
    平台默认模型自用 —— 页面不显示登录入口，也不显示余额。
    """
    from . import identity as I
    from . import llm_scope

    scope = llm_scope.current_scope(str(ROOT))
    # 登录开关只看 DSH_AUTH，绝不因删除 config/llm.json 而静默关闭（R10）
    req_login = I.is_required()
    eff_ctx = ctx or I.anonymous_context(_sid(params))
    return {
        "required": req_login,
        "mode": I.auth_mode(),
        "cookie": I.SESSION_COOKIE,
        "scope": scope,
        "role": I.normalize_role(getattr(eff_ctx, "role", I.ROLE_USER)),
        "can_switch_role": I.role_switch_enabled() and not req_login,
        "audit_chain_ok": I.audit_chain_status(),
    }


def auth_role(body: dict, ctx=None) -> dict:
    """两层角色切换。

    安全约束：
      - 强制登录模式下角色由服务端账号决定，禁止切换；
      - 默认模式下同样禁止前端自助升权为 admin，仅当显式开启 GK_ALLOW_ROLE_SWITCH=1
        （或 --allow-role-switch）时允许本地演示切换。
    """
    from . import identity as I

    if I.is_required():
        raise PermissionError("账号登录模式下角色由服务端账号决定，禁止切换")
    if not I.role_switch_enabled():
        raise PermissionError("默认模式下禁止自助切换角色（如需管理员请使用 --admin 或 GK_DEFAULT_ROLE=admin 启动）")
    role = I.normalize_role(body.get("role"))
    eff_ctx_in = ctx or body.get("_ctx")
    sid = _sid(body) or (eff_ctx_in.session_id if eff_ctx_in else "") or "local"
    eff = state.set_role(sid, role)
    eff_ctx = I.anonymous_context(sid, eff)
    I.audit(eff_ctx, "role_switch", eff, f"切换为{I.ROLE_LABELS[eff]}")
    return {"ok": True, "role": eff, "label": I.ROLE_LABELS[eff]}


def auth_me(params: dict, ctx) -> dict:
    """当前身份与余额。"""
    from . import credits as C
    from . import identity as I
    from . import llm_scope

    scope = llm_scope.current_scope(str(ROOT))
    d = ctx.as_dict()
    if not ctx.is_anonymous and not getattr(ctx, "username", ""):
        rec = I.get_user_record(ctx.user_id)
        if rec:
            d["username"] = str(rec.get("username") or d["username"])
    return {
        "context": d,
        "scope": scope,
        # 自用模型没有余额概念（不产生外部费用）
        "balance": None if (ctx.is_anonymous or not scope["needs_identity"]) else C.balance(ctx),
        "run_cap": C.RUN_CAP,
        "rates": {"tokens_per_credit": C.TOKENS_PER_CREDIT, "cpu_seconds_per_credit": C.CPU_SECONDS_PER_CREDIT},
    }


def auth_password(body: dict) -> dict:
    """用户自助修改口令：校验旧口令与新口令长度 >= 8，保留当前会话仅踢其他设备。"""
    from . import identity as I

    ctx = _ctx(body)
    if ctx.is_anonymous:
        raise PermissionError("匿名免登录模式下无法修改口令")
    old_pw = str(body.get("old_password") or "")
    new_pw = str(body.get("new_password") or "")
    if not old_pw or not new_pw:
        raise ValueError("当前口令与新口令均不能为空")
    pw_err = I.password_problem(new_pw, str((I.get_user_record(ctx.user_id) or {}).get("username") or ""))
    if pw_err:
        raise ValueError(pw_err)
    rec = I.get_user_record(ctx.user_id)
    if not rec:
        raise FileNotFoundError("当前账号不存在")
    if I.authenticate(str(rec["tenant_id"]), str(rec["username"]), old_pw) != ctx.user_id:
        I.audit(ctx, "password_change_denied", ctx.user_id, "旧口令验证失败")
        raise PermissionError("当前口令不正确")
    I.reset_user_password(ctx.user_id, new_pw, exclude_session_id=ctx.session_id, must_change=False)
    I.audit(ctx, "password_change", ctx.user_id, "自助改密成功（已吊销其他设备会话并解除首登改密标记）")
    return {"ok": True, "must_change": False, "message": "口令已更新，其他设备会话已自动失效"}


def _require_same_tenant_user(ctx, user_id: str) -> dict:
    """强制校验目标用户存在且属于当前管理员同一租户（防跨租户 IDOR 越权）。"""
    from . import identity as I

    uid = str(user_id or "").strip()
    if not uid:
        raise ValueError("缺少 user_id")
    rec = I.get_user_record(uid)
    if not rec:
        raise FileNotFoundError(f"找不到用户：{uid}")
    if str(rec.get("tenant_id") or "") != str(ctx.tenant_id):
        raise PermissionError("禁止跨租户管理其他组织成员")
    return rec


def admin_users_list(params: dict | None = None) -> dict:
    """管理员查询本租户成员列表（绝不返回口令哈希/盐，禁止跨租户枚举）。"""
    from . import identity as I

    ctx = _ctx(params)
    req_tenant = str((params or {}).get("tenant") or "").strip()
    if req_tenant and req_tenant != str(ctx.tenant_id):
        raise PermissionError("禁止跨租户查询其他组织成员")
    now = time.time()
    users = I.list_users(ctx.tenant_id)
    for u in users:
        u["role"] = I.normalize_role(u.get("role"))
        u["disabled"] = bool(u.get("disabled"))
        u["must_change"] = bool(u.get("must_change"))
        lu = float(u.get("locked_until") or 0.0)
        u["locked"] = lu > now
        u["locked_until"] = lu if lu > now else 0.0
        u["failed_count"] = int(u.get("failed_count") or 0)
    return {"ok": True, "users": users}


def admin_user_create(body: dict) -> dict:
    from . import identity as I

    ctx = _ctx(body)
    req_tenant = str(body.get("tenant") or "").strip()
    if req_tenant and req_tenant != str(ctx.tenant_id):
        raise PermissionError("禁止跨租户创建其他组织成员")
    tenant = str(ctx.tenant_id)
    username = str(body.get("username") or "").strip()
    password = str(body.get("password") or "")
    role = I.normalize_role(body.get("role") or I.ROLE_USER)
    if not username:
        raise ValueError("用户名不能为空")
    pw_err = I.password_problem(password, username)
    if pw_err:
        raise ValueError(pw_err)
    must_change = bool(body.get("must_change", True))
    uid = I.create_user(tenant, username, password, role=role, must_change=must_change)
    I.audit(ctx, "admin_user_create", uid, f"tenant={tenant} username={username} role={role} must_change={must_change}")
    return {
        "ok": True,
        "user_id": uid,
        "tenant_id": tenant,
        "username": username,
        "role": role,
        "must_change": must_change,
    }


def _check_not_last_active_admin(rec: dict, *, new_role: str | None = None, disable: bool = False) -> None:
    from . import identity as I

    is_active_admin = I.normalize_role(rec.get("role")) == I.ROLE_ADMIN and not bool(rec.get("disabled"))
    removing_admin = (new_role is not None and I.normalize_role(new_role) != I.ROLE_ADMIN) or disable
    if is_active_admin and removing_admin:
        if I.count_active_admins(str(rec["tenant_id"])) <= 1:
            raise PermissionError("不能降级或停用租户内最后一个活跃管理员（Admin）账号")


def admin_user_role(body: dict) -> dict:
    from . import identity as I

    ctx = _ctx(body)
    uid = str(body.get("user_id") or "").strip()
    rec = _require_same_tenant_user(ctx, uid)
    role = I.normalize_role(body.get("role"))
    _check_not_last_active_admin(rec, new_role=role)
    norm = I.set_user_role(uid, role)
    I.audit(ctx, "admin_user_role", uid, f"role={norm}（已吊销该用户全部会话）")
    return {"ok": True, "user_id": uid, "role": norm}


def admin_user_status(body: dict) -> dict:
    from . import identity as I

    ctx = _ctx(body)
    uid = str(body.get("user_id") or "").strip()
    rec = _require_same_tenant_user(ctx, uid)
    disabled = bool(body.get("disabled"))
    _check_not_last_active_admin(rec, disable=disabled)
    I.set_user_disabled(uid, disabled)
    I.audit(ctx, "admin_user_status", uid, f"disabled={disabled}")
    return {"ok": True, "user_id": uid, "disabled": disabled}


def admin_user_reset_password(body: dict) -> dict:
    from . import identity as I

    ctx = _ctx(body)
    uid = str(body.get("user_id") or "").strip()
    rec = _require_same_tenant_user(ctx, uid)
    new_pw = str(body.get("new_password") or "")
    pw_err = I.password_problem(new_pw, str(rec.get("username") or ""))
    if pw_err:
        raise ValueError(pw_err)
    must_change = bool(body.get("must_change", True))
    I.reset_user_password(uid, new_pw, exclude_session_id=None, must_change=must_change)
    I.audit(ctx, "admin_user_reset_password", uid, f"管理员重置口令（已全清该用户会话 must_change={must_change}）")
    return {"ok": True, "user_id": uid, "must_change": must_change}


def admin_user_unlock(body: dict) -> dict:
    from . import identity as I

    ctx = _ctx(body)
    uid = str(body.get("user_id") or "").strip()
    rec = _require_same_tenant_user(ctx, uid)
    I.unlock_user(uid)
    _clear_login_fail_tiers(str(rec["tenant_id"]), str(rec["username"]), "")
    I.audit(ctx, "admin_user_unlock", uid, f"管理员解锁账号 {rec['username']}")
    return {"ok": True, "user_id": uid}


def admin_ops_status(params: dict | None = None) -> dict:
    from . import ops

    return ops.ops_status()


def admin_ops_backup(body: dict) -> dict:
    from . import identity as I
    from . import ops

    ctx = _ctx(body)
    res = ops.create_backup()
    I.audit(
        ctx,
        "admin_ops_backup",
        str(res.get("filename") or ""),
        f"encrypted={res.get('encrypted')} sha256={str(res.get('sha256') or '')[:16]}",
    )
    return res


def admin_ops_archive(body: dict) -> dict:
    from . import identity as I
    from . import ops

    ctx = _ctx(body)
    res = ops.archive_daily_audit()
    I.audit(
        ctx,
        "admin_ops_archive",
        "audit_archive",
        f"written={len(res.get('written_files') or [])} rows={res.get('row_count') or 0}",
    )
    return res


def admin_user_kick(body: dict) -> dict:
    from . import identity as I

    ctx = _ctx(body)
    uid = str(body.get("user_id") or "").strip()
    _require_same_tenant_user(ctx, uid)
    revoked = I.revoke_user_sessions(uid, exclude_session_id=None)
    I.audit(ctx, "admin_user_kick", uid, f"revoked_sessions={revoked}")
    return {"ok": True, "user_id": uid, "revoked_sessions": revoked}


# 登录失败限速（防暴力破解）
_LOGIN_LOCK = threading.Lock()
_LOGIN_FAILS: dict[str, list[float]] = {}
_LOGIN_WINDOW_S = 300.0
_LOGIN_MAX_FAILS = 5


def _check_and_reserve_login_keys(keys: list[str]) -> None:
    """单锁原子限速检查（防并发竞态），按 IP 与 (tenant, username) 双维度限流。"""
    now = time.time()
    with _LOGIN_LOCK:
        for key in keys:
            hits = [t for t in _LOGIN_FAILS.get(key, []) if now - t < _LOGIN_WINDOW_S]
            _LOGIN_FAILS[key] = hits
            if len(hits) >= _LOGIN_MAX_FAILS:
                raise PermissionError("登录失败次数过多，请 5 分钟后再试")


def _record_login_fail(keys: list[str]) -> None:
    now = time.time()
    with _LOGIN_LOCK:
        for key in keys:
            hits = [t for t in _LOGIN_FAILS.get(key, []) if now - t < _LOGIN_WINDOW_S]
            hits.append(now)
            _LOGIN_FAILS[key] = hits


def _clear_login_fail(keys: list[str]) -> None:
    with _LOGIN_LOCK:
        for key in keys:
            _LOGIN_FAILS.pop(key, None)


def _login_tier_specs(tenant: str, username: str, client_ip: str) -> list[tuple[str, int]]:
    from . import settings as _settings

    cfg = _settings.PlatformSettings.from_env()
    u = f"{tenant}:{username}".lower()
    specs: list[tuple[str, int]] = [(f"user:{u}", cfg.login_max_fails_user)]
    if client_ip:
        specs.append((f"user_ip:{u}:{client_ip}", cfg.login_max_fails_user_ip))
        specs.append((f"ip:{client_ip}", cfg.login_max_fails_ip))
    return specs


def _check_login_rate_tiers(tenant: str, username: str, client_ip: str) -> None:
    """三档原子限速检查（阶段 2.2）：(用户+来源)=5、(用户)=20、(来源)=50。"""
    now = time.time()
    specs = _login_tier_specs(tenant, username, client_ip)
    with _LOGIN_LOCK:
        for key, limit in specs:
            hits = [t for t in _LOGIN_FAILS.get(key, []) if now - t < _LOGIN_WINDOW_S]
            _LOGIN_FAILS[key] = hits
            if len(hits) >= limit:
                raise PermissionError("登录失败次数过多，请 5 分钟后再试")


def _record_login_fail_tiers(tenant: str, username: str, client_ip: str) -> None:
    now = time.time()
    specs = _login_tier_specs(tenant, username, client_ip)
    with _LOGIN_LOCK:
        for key, _ in specs:
            hits = [t for t in _LOGIN_FAILS.get(key, []) if now - t < _LOGIN_WINDOW_S]
            hits.append(now)
            _LOGIN_FAILS[key] = hits


def _clear_login_fail_tiers(tenant: str, username: str, client_ip: str) -> None:
    specs = _login_tier_specs(tenant, username, client_ip)
    u = f"{tenant}:{username}".lower()
    user_ip_prefix = f"user_ip:{u}:"
    with _LOGIN_LOCK:
        for key, _ in specs:
            _LOGIN_FAILS.pop(key, None)
        if not client_ip:
            for k in [k for k in _LOGIN_FAILS if k.startswith(user_ip_prefix)]:
                _LOGIN_FAILS.pop(k, None)


def auth_login(body: dict, user_agent: str = "") -> tuple[dict, str]:
    """登录。成功返回 (payload, Set-Cookie 头)，失败抛 PermissionError。

    失败时不区分「租户不存在」「用户不存在」「口令错」—— 避免枚举；
    并做三档失败限速（用户+来源 / 用户 / 来源）与审计。
    """
    from . import identity as I

    tenant = (body.get("tenant") or I.DEFAULT_TENANT).strip()
    username = (body.get("username") or "").strip()
    password = body.get("password") or ""
    if not username or not password:
        raise ValueError("用户名和口令不能为空")
    client_ip = str(body.get("_client_ip") or "").strip()
    _check_login_rate_tiers(tenant, username, client_ip)
    try:
        uid = I.authenticate(tenant, username, password)
    except I.AccountLocked as exc:
        safe_tenant = "".join(ch for ch in tenant if ch.isalnum() or ch in ("_", "-"))[:32] or "invalid"
        I.audit(
            I.Context(safe_tenant, "unknown", "login-locked", is_anonymous=True, role=I.ROLE_USER),
            "login_locked",
            username[:64],
            f"账号锁定拦截 ip={client_ip[:45]}",
        )
        raise PermissionError(str(exc)) from exc
    if uid is None:
        _record_login_fail_tiers(tenant, username, client_ip)
        safe_tenant = "".join(ch for ch in tenant if ch.isalnum() or ch in ("_", "-"))[:32] or "invalid"
        I.audit(
            I.Context(safe_tenant, "unknown", "login-fail", is_anonymous=True, role=I.ROLE_USER),
            "login_failed",
            username[:64],
            f"登录失败 ip={client_ip[:45]}",
        )
        raise PermissionError("租户、用户名或口令不对")
    _clear_login_fail_tiers(tenant, username, client_ip)
    rec = I.get_user_record(uid) or {}
    role = I.normalize_role(rec.get("role"))
    must_change = bool(rec.get("must_change"))
    sid = I.create_session(tenant, uid, user_agent)
    sec_attr = "; Secure" if body.get("_is_https") else ""
    cookie = f"{I.SESSION_COOKIE}={sid}; Path=/; HttpOnly; SameSite=Lax{sec_attr}; Max-Age={int(I.SESSION_TTL)}"
    # 响应体内绝不回传原始 session_id（保护 HttpOnly 会话令牌）
    safe_sid = I._session_key(sid)[:16]
    ctx = I.Context(
        tenant, uid, safe_sid, role=role, username=str(rec.get("username") or username), must_change=must_change
    )
    I.audit(ctx, "login", username[:64], f"登录成功（{I.ROLE_LABELS[role]}）")
    return {"ok": True, "context": ctx.as_dict()}, cookie


def auth_logout(body: dict, user_agent: str = "") -> tuple[dict, str]:
    """登出：删服务端会话 + 清 Cookie。"""
    from . import identity as I

    cookie = body.get("_cookie") or ""
    sid = ""
    for part in (cookie or "").split(";"):
        kv = part.strip()
        if kv.startswith(I.SESSION_COOKIE + "="):
            sid = kv[len(I.SESSION_COOKIE) + 1 :].strip()
            break
    if sid:
        ctx = I.resolve_session(sid)
        if ctx:
            I.audit(ctx, "logout", ctx.user_id, "登出")
        I.destroy_session(sid)
    clear = f"{I.SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
    return {"ok": True}, clear


def balance_vendor(params: dict | None = None) -> dict:
    """查模型厂商的真实余额（可选）。

    只有配了自己的 key/反代时才有意义 —— 平台默认模型没有厂商账户可查。
    查不到就明确说查不了，绝不编造数字。
    """
    from . import llm_scope
    from . import vendor_balance as VB

    scope = llm_scope.current_scope(str(ROOT))
    if not scope["needs_identity"]:
        return {"ok": False, "provider": "none", "reason": "平台默认模型没有厂商账户，无需查余额", "scope": scope}
    return VB.query_current(str(ROOT))


def capabilities(params: dict | None = None) -> dict:
    """动态能力发现接口（供 Web / 桌面 / 未来手机端按模块分级与环境状态渲染）。"""
    from . import capabilities as _cap

    eff_ctx = (params or {}).get("_ctx")
    role = getattr(eff_ctx, "role", "user") if eff_ctx is not None else "user"
    return _cap.build_capabilities(ROOT, role=role)


def job_events(params: dict) -> dict:
    """弱网断线续传增量事件拉取接口：GET /api/jobs/events?run_id=...&after_seq=N&limit=100。"""
    from . import jobs as _jobs

    ctx = _ctx(params)
    run_id = str(params.get("run_id") or "").strip()
    if not run_id:
        raise ValueError("缺少 run_id 参数")
    job = _jobs.get_job(ctx, run_id)
    if job is None:
        raise FileNotFoundError(f"找不到运行任务：{run_id}")
    try:
        after_seq = max(0, int(params.get("after_seq") or 0))
    except ValueError as exc:
        raise ValueError("after_seq 必须是非负整数") from exc
    try:
        limit = max(1, min(500, int(params.get("limit") or 100)))
    except ValueError as exc:
        raise ValueError("limit 必须是整数") from exc
    events = _jobs.list_events_after(run_id, after_seq=after_seq, limit=limit)
    next_seq = events[-1]["seq"] if events else after_seq
    return {
        "ok": True,
        "run_id": run_id,
        "status": job.get("status"),
        "after_seq": after_seq,
        "next_seq": next_seq,
        "events": events,
    }


def directions(params: dict | None = None) -> dict:
    """方向列表与展示配置（含各方向可选目标平台/官方软件清单）。"""
    import directions as D
    import policy as _pol

    targets = {d: [{"id": k, "label": lbl} for k, lbl in rows] for d, rows in _pol.TARGETS_BY_DIRECTION.items()}
    return {"directions": D.list_public(), "default": D.default_id(), "targets": targets}


def artifacts_list(params: dict) -> dict:
    """某次运行的产物清单（右侧结果面板按类型渲染）。按租户隔离。"""
    run_id = params.get("run_id") or ""
    if not run_id:
        raise ValueError("缺少 run_id")
    from . import store

    return {"artifacts": store.list_artifacts(_ctx(params), run_id)}


def artifact_get(params: dict) -> dict:
    key = params.get("object_key") or ""
    if not key:
        raise ValueError("缺少 object_key")
    from . import store

    return {"artifact": store.read_artifact(_ctx(params), key)}


def runs_list(params: dict) -> dict:
    """当前租户的运行记录（会话历史用）。按租户隔离。"""
    from . import store

    ctx = _ctx(params)
    rows = store.list_runs(ctx, 50)
    out = []
    for r in rows:
        out.append(
            {
                "run_id": r["run_id"],
                "project_id": r["project_id"],
                "verdict": r["verdict"],
                "verdict_cn": {"pass": "通过", "fail": "未通过", "undetermined": "未判定"}.get(
                    r["verdict"], r["verdict"]
                ),
                "verdict_reason": (r.get("reason") or "").split("；") if r.get("reason") else [],
                "started_at": r.get("started_at"),
                "finished_at": r.get("finished_at"),
                "vertical": r.get("direction"),
                "artifacts": len(store.list_artifacts(ctx, r["run_id"])),
            }
        )
    return {"runs": out, "session": ctx.session_id, "tenant": ctx.tenant_id}


def acceptance_latest(params: dict) -> dict:
    """最近一次验收包（接受候选版之前界面必须展示它）。

    必须走 store（按租户读 out/tenants/<tenant>/runs/）——
    runner 用 store.write_acceptance 写的，verdict.latest_acceptance 找的是
    out/runs/，两条路径不一致会让这里读不到验收包。
    """
    import verdict as V

    from . import store

    ctx = _ctx(params)
    pid = params.get("task") or None
    pkg = store.latest_acceptance(ctx, pid)
    return {
        "package": pkg,
        "verdict": (pkg or {}).get("verdict"),
        "verdict_cn": V.VERDICT_CN.get((pkg or {}).get("verdict"), "无验收记录"),
        "rules_summary": (pkg or {}).get("rules_summary"),
    }


def acceptance_get(params: dict) -> dict:
    """按 run_id 取单个验收包。

    必须走 store（按租户读 out/tenants/<tenant>/runs/）—— runner 用
    store.write_acceptance 写的，verdict.load_acceptance 找 out/runs/ 读不到。
    老数据（out/runs/ 里的历史验收包）回退到旧路径，保持兼容。
    """
    import verdict as V

    from . import store

    rid = params.get("run_id") or ""
    if not rid:
        raise ValueError("缺少 run_id")
    ctx = _ctx(params)
    pkg = store.read_acceptance(ctx, rid)
    if pkg is None:
        pkg = V.load_acceptance(ROOT, rid)  # 兼容老数据
    if pkg is None:
        raise FileNotFoundError(f"没有验收包 {rid}")
    return {"package": pkg}


def code(params: dict) -> dict:
    task = _pid(params.get("task") or "q1")
    sid = _sid(params)
    cand = None if state.in_view_base(sid, task) else (state.get_code(sid, task) or registry.agent_source(task))
    base = registry.load_source(task)
    return {
        "task": task,
        "source": cand or base,
        "code_source": "agent" if cand else "project",
        "base": base if cand else None,
        "has_backup": (registry.project_dir(task) / "main.st.bak").exists(),
        "builtin": bool(registry.load_spec(task).get("builtin")),
    }


def faults(params: dict) -> dict:
    task = params.get("task") or None
    try:
        limit = int(params.get("limit", "200"))
    except (TypeError, ValueError):
        limit = 200
    return {"rows": replay.read_faults(task, limit)}


def spec_draft(params: dict) -> dict:
    pid = _pid(params.get("id"))
    cur = registry.load_spec(pid)
    draft = registry.load_draft(pid)
    return {
        "id": pid,
        "task_text": registry.load_task_text(pid),
        "draft": draft,
        "diff": specgen.diff_sections(cur, draft) if draft else None,
        "has_spec_bak": (registry.project_dir(pid) / "spec.json.bak").exists(),
    }


def spec_draft_status(params: dict) -> dict:
    pid = params.get("id") or ""
    job = state.get_job(_sid(params), pid) or {}
    running = bool(job) and not job.get("done") and not job.get("cancelled")
    return {
        "running": running,
        "cancelled": bool(job.get("cancelled")) and not job.get("done"),
        "elapsed": round(time.time() - job["t0"], 1) if job else 0,
        "done": bool(job.get("done")),
        "error": job.get("error"),
        "draft": job.get("draft"),
        "diff": job.get("diff"),
    }


def signal_datasets(params: dict | None = None) -> dict:
    return {
        "datasets": [{"kind": k, **v} for k, v in signal_mod.DATASETS.items()],
        "points": signal_mod.POINTS,
        "sample_s": signal_mod.SAMPLE_S,
        "frames": {k: signal_mod.load_dataset(k) for k in signal_mod.DATASETS},
        "harness": {k: v for k, v in signal_mod.current_harness().items() if k != "templates"},
        "kept_rounds": tune_mod.public_state()["kept_rounds"],
        "inject": signal_mod.INJECT_ENABLED,
    }


def signal_scan(params: dict | None = None) -> dict:
    return {"rows": signal_mod.scan_params(), "confirm_rows": signal_mod.scan_confirm()}


def rsi_state(params: dict | None = None) -> dict:
    return tune_mod.public_state()


def run_ticket(body: dict | None = None) -> dict:
    """给页面签发一次性 /api/run ticket。只能通过走完 check_write 的 POST 调到。"""
    from . import security

    return {"ok": True, "ticket": security.issue_ticket(), "ttl": security.TICKET_TTL}


def run_cancel(body: dict | None = None) -> dict:
    """手动停止当前身份会话正在运行的 Agent（A-9：绑定租户与用户身份）。"""
    ctx = _ctx(body)
    cancelled = state.cancel_active_run(_sid(body), ctx=ctx)
    return {"ok": True, "cancelled": cancelled}


def mcp_config(params: dict | None = None) -> dict:
    """获取外部 STM32 / COMSOL 工具链状态、GitHub 开源 MCP 挂载清单与已装载 Skills。

    按租户隔离读取；非管理员一律对 env / headers 脱敏（仅保留键名与占位符）。
    """
    from . import identity as I

    p = params or {}
    ctx = _ctx(p)
    tid = getattr(ctx, "tenant_id", I.DEFAULT_TENANT)
    is_admin = I.normalize_role(getattr(ctx, "role", I.ROLE_USER)) == I.ROLE_ADMIN
    direction = str(p.get("direction") or "embedded").strip() or "embedded"
    bridge = mcp_client.load_bridge_config(ROOT, tenant_id=tid)
    servers_raw = [s.to_dict() for s in mcp_client.load_mcp_servers(ROOT, tenant_id=tid)]
    if not is_admin:
        servers_raw = [mcp_client.redact_mcp_server_dict(s) for s in servers_raw]
    import policy as _pol

    return {
        "servers": servers_raw,
        "presets": mcp_client.ALL_MCP_PRESETS,
        "bridge": bridge,
        "toolchains": mcp_client.probe_stm32_toolchains(bridge),
        "comsol": mcp_client.probe_comsol_toolchains(bridge),
        "skills": [s.public() for s in skills.discover_skills(ROOT, direction)],
        "targets": {d: [{"id": k, "label": lbl} for k, lbl in rows] for d, rows in _pol.TARGETS_BY_DIRECTION.items()},
        "tenant_id": tid,
        "secret_redacted": not is_admin,
    }


def mcp_config_save(body: dict) -> dict:
    """保存 MCP Client 挂载配置与桌面 STM32 桥接授权（按租户隔离、白名单校验、写审计）。"""
    import json as _json

    from . import identity as I

    ctx = _ctx(body)
    if "_ctx" in body and I.normalize_role(getattr(ctx, "role", I.ROLE_USER)) != I.ROLE_ADMIN:
        raise PermissionError("当前为普通用户，无权修改 MCP / 烧录配置")
    tid = getattr(ctx, "tenant_id", I.DEFAULT_TENANT)
    before_bridge = mcp_client.load_bridge_config(ROOT, tenant_id=tid)
    before_servers = {s.id: s.to_dict() for s in mcp_client.load_mcp_servers(ROOT, tenant_id=tid)}

    if "servers" in body:
        incoming = body.get("servers") or []
        if not isinstance(incoming, list):
            raise ValueError("servers 必须是数组")
        validated: list[mcp_client.McpServerConfig] = []
        import policy as _pol

        for raw in incoming:
            if not isinstance(raw, dict):
                raise ValueError("servers 元素必须是对象")
            cfg = mcp_client.McpServerConfig.from_dict(raw)
            mcp_client.validate_mcp_command(cfg, root=ROOT)
            if _pol.is_live_capable_mcp(cfg.enabled, cfg.direction, cfg.targets) and not _pol.flag(
                "GK_ALLOW_LIVE", False
            ):
                raise PermissionError(
                    f"拒绝启用真机方向 MCP 服务 {cfg.id!r}：需先在服务端显式设置 GK_ALLOW_LIVE=1（阶段 3.3）。"
                )
            validated.append(cfg)
        mcp_client.save_mcp_servers(ROOT, validated, tenant_id=tid)
        summary = [
            {
                "id": c.id,
                "enabled": c.enabled,
                "transport": c.transport,
                "env_keys": sorted(c.env.keys()),
                "header_keys": sorted(c.headers.keys()),
            }
            for c in validated
        ]
        if set(before_servers.keys()) != {c.id for c in validated} or any(
            before_servers.get(c.id) != c.to_dict() for c in validated
        ):
            I.audit(ctx, "mcp_servers_change", tid, _json.dumps(summary, ensure_ascii=False))

    if "bridge" in body and isinstance(body["bridge"], dict):
        after_bridge = mcp_client.save_bridge_config(ROOT, body["bridge"], tenant_id=tid)
        if before_bridge.get("allow_flash") != after_bridge.get("allow_flash"):
            I.audit(
                ctx,
                "bridge_allow_flash_change",
                tid,
                f"allow_flash: {before_bridge.get('allow_flash')} -> {after_bridge.get('allow_flash')}",
            )
        for rkey in ("allowed_roots", "comsol_allowed_roots"):
            if before_bridge.get(rkey) != after_bridge.get(rkey):
                I.audit(
                    ctx,
                    "bridge_allowed_roots_change",
                    f"{tid}:{rkey}",
                    _json.dumps(
                        {"before": before_bridge.get(rkey), "after": after_bridge.get(rkey)}, ensure_ascii=False
                    ),
                )
        if before_bridge.get("enabled") != after_bridge.get("enabled"):
            I.audit(
                ctx,
                "bridge_enabled_change",
                tid,
                f"enabled: {before_bridge.get('enabled')} -> {after_bridge.get('enabled')}",
            )

    return mcp_config({"direction": body.get("direction") or "embedded", "_ctx": ctx})


def mcp_test(body: dict) -> dict:
    """探测单个已保存的 MCP Server 能否成功握手并拉取工具清单。

    安全约束：
      - 禁止接受请求体中的 server / command / args（防止经测试接口启动任意本机命令）；
      - 启动前强制过 mcp_client.validate_mcp_command 白名单校验。
    """
    from . import identity as I

    if "server" in body or "command" in body or "args" in body:
        raise PermissionError("/api/mcp/test 只允许测试已保存的 MCP 服务 id，不接受请求体里的 command/args")
    sid_target = str(body.get("id") or "").strip()
    if not sid_target:
        raise ValueError("缺少已保存的 MCP 服务 id")
    ctx = _ctx(body)
    if "_ctx" in body and I.normalize_role(getattr(ctx, "role", I.ROLE_USER)) != I.ROLE_ADMIN:
        raise PermissionError("当前为普通用户，无权修改 MCP / 烧录配置")
    tid = getattr(ctx, "tenant_id", I.DEFAULT_TENANT)
    raw = None
    for s in mcp_client.load_mcp_servers(ROOT, tenant_id=tid):
        if s.id == sid_target:
            raw = s.to_dict()
            break
    if not isinstance(raw, dict):
        raise FileNotFoundError(f"当前租户未保存 MCP 服务：{sid_target}")
    cfg = mcp_client.McpServerConfig.from_dict({**raw, "enabled": True})
    cfg = mcp_client.inject_comsol_env(cfg, mcp_client.load_bridge_config(ROOT, tenant_id=tid), fallback_root=ROOT)
    mcp_client.validate_mcp_command(cfg, root=ROOT)
    res = mcp_client.probe_mcp_server(cfg, strict_allowlist=True, root=ROOT)
    I.audit(ctx, "mcp_test", cfg.id, f"ok={res.get('ok')} ms={res.get('ms')}")
    return res


# ----------------------------------------------------------------- POST ----
def replay_run(body: dict) -> dict:
    """手操台 / 回放：{task, cycles, injections, code?} → trace + 汇总，并落故障台账。"""
    task = _pid(body.get("task") or "q1")
    registry.load_spec(task)
    try:
        cycles = int(body.get("cycles") or 600)
    except (TypeError, ValueError):
        cycles = 600
    cycles = max(1, min(cycles, 5000))
    src = body.get("code") or state.get_code(_sid(body), task) or registry.load_source(task)
    try:
        r = replay.run(task, src, cycles, body.get("injections") or {})
    except Exception as e:  # noqa: BLE001 - 编译错误/注入错误都回给前端显示
        return {"error": str(e)[:2000]}
    try:
        r["logged"] = replay.log_faults(replay.rows_from_summary(task, r["summary"]))
    except Exception as e:  # noqa: BLE001
        sys.stderr.write(f"[web] 写故障台账失败：{type(e).__name__}: {e}\n")
        r["logged"] = 0
    return r


def signal_analyze(body: dict) -> dict:
    kind = str(body.get("dataset") or "failure")
    if kind not in signal_mod.DATASETS:
        raise ValueError(f"unknown dataset {kind}")
    try:
        cursor = int(body.get("cursor", 0))
    except (TypeError, ValueError):
        cursor = 0
    res = signal_mod.analyze(kind, cursor)
    res.pop("frames", None)  # 整段原始帧走 /api/signal/datasets 一次性拉，这里只回特征
    return res


def signal_inject(body: dict) -> dict:
    signal_mod.INJECT_ENABLED = bool(body.get("on"))
    return {"inject": signal_mod.INJECT_ENABLED}


def rsi_start(body: dict) -> dict:
    try:
        rounds = max(1, min(10, int(body.get("rounds", 6))))
    except (TypeError, ValueError):
        rounds = 6
    return tune_mod.start(rounds, str(body.get("from", "naive")))


def rsi_reset(body: dict | None = None) -> dict:
    return tune_mod.reset()


def faults_clear(body: dict) -> dict:
    return {"removed": replay.clear_faults(body.get("task") or None)}


def code_reset(body: dict) -> dict:
    task = body.get("task") or ""
    sid = _sid(body)
    state.pop_code(sid, task)
    if body.get("view") == "base":
        state.add_view_base(sid, task)  # 只看不删候选版
    return {"ok": True}


def llm_config_save(body: dict) -> dict:
    """保存模型配置。改了接口地址就必须给新 key —— 规则在 LlmConfig.save 里。"""
    from . import identity as I

    saved = llm.LlmConfig.save(str(ROOT), body)
    I.audit(_ctx(body), "llm_config_save", str(saved.get("model") or ""), f"base_url={saved.get('base_url')}")
    return {"ok": True, **_llm_public()}


def llm_config_reset(body: dict | None = None) -> dict:
    from . import identity as I

    LLM_JSON.unlink(missing_ok=True)
    I.audit(_ctx(body), "llm_config_reset", "llm.json", "reset to default")
    return {"ok": True, **_llm_public()}


def llm_test(body: dict | None = None) -> dict:
    try:
        return llm.test_connection(llm.LlmConfig.load(str(ROOT)))
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)[:160]}


def task_save(body: dict) -> dict:
    pid = _pid(body.get("id"))
    registry.load_source(pid)
    text = (body.get("text") or "").strip()
    if not text:
        raise ValueError("题面为空")
    registry.save_task_text(pid, text)
    return {"ok": True, "id": pid}


def flash_approvals_list(params: dict | None = None) -> dict:
    """列出当前租户的真机烧录审批单：admin 看全租户，engineer 仅看自己提交的单据。"""
    from . import flash_approvals as FA
    from . import identity as I

    ctx = _ctx(params)
    tid = getattr(ctx, "tenant_id", I.DEFAULT_TENANT)
    include_closed = str((params or {}).get("all") or "").strip() in ("1", "true", "yes")
    rows = FA.list_approvals(tid, include_closed=include_closed)
    if I.normalize_role(getattr(ctx, "role", I.ROLE_USER)) != I.ROLE_ADMIN:
        uid = str(getattr(ctx, "user_id", "") or "")
        rows = [r for r in rows if str(r.get("requested_by") or "") == uid]
    return {"approvals": rows}


def flash_approve(body: dict) -> dict:
    """管理员一次性批准指定烧录审批单（绑定固件 SHA-256、视图哈希与现场物理安全态确认）。"""
    from . import flash_approvals as FA
    from . import identity as I

    ctx = _ctx(body)
    if I.normalize_role(getattr(ctx, "role", I.ROLE_USER)) != I.ROLE_ADMIN:
        raise PermissionError("仅管理员可批准真机烧录审批单")
    aid = str(body.get("id") or "").strip()
    if not aid:
        raise ValueError("缺少审批单 id")
    src_channel = str(body.get("source") or "").strip().lower()
    is_remote = src_channel in ("mobile", "remote", "webhook")
    exp_sha = str(body.get("expected_sha256") or "").strip() or None
    exp_view = str(body.get("expected_view_sha256") or "").strip() or None
    if is_remote and not exp_view:
        raise PermissionError("移动端/远程审批必须携带 expected_view_sha256 视图绑定校验")
    phys_raw = body.get("physical_safety_confirmed")
    phys_confirm = None if phys_raw is None else bool(phys_raw)
    rec = FA.approve(
        aid,
        tenant_id=ctx.tenant_id,
        user_id=ctx.user_id,
        expected_sha256=exp_sha,
        expected_view_sha256=exp_view,
        physical_safety_confirmed=phys_confirm,
        safety_note=str(body.get("safety_note") or ""),
        require_physical_safety=bool(body.get("require_physical_safety")) or is_remote,
    )
    return {"ok": True, "approval": rec}


def flash_deny(body: dict) -> dict:
    """管理员拒绝指定烧录审批单。"""
    from . import flash_approvals as FA
    from . import identity as I

    ctx = _ctx(body)
    if I.normalize_role(getattr(ctx, "role", I.ROLE_USER)) != I.ROLE_ADMIN:
        raise PermissionError("仅管理员可拒绝真机烧录审批单")
    aid = str(body.get("id") or "").strip()
    if not aid:
        raise ValueError("缺少审批单 id")
    rec = FA.deny(aid, tenant_id=ctx.tenant_id, user_id=ctx.user_id)
    return {"ok": True, "approval": rec}


def spec_draft_start(body: dict) -> dict:
    """题面 → LLM 结构化草案：后台线程跑，前端轮询 /api/spec/draft/status，使用共享对象与 Event 取消。"""
    pid = _pid(body.get("id"))
    src = registry.load_source(pid)
    cur = registry.load_spec(pid)
    text = (body.get("text") or "").strip() or registry.load_task_text(pid)
    if not text:
        raise ValueError("没有题面：请在弹窗里粘贴题面文字")
    if (body.get("text") or "").strip():
        registry.save_task_text(pid, body["text"])
    sid = _sid(body)
    old = state.get_job_ref(sid, pid)
    if old and not old.get("done") and not old.get("cancelled"):
        return {"error": "这个项目正在生成，等它完成或先取消", "conflict": True}
    cancel_ev = threading.Event()
    job = {
        "pid": pid,
        "t0": time.time(),
        "done": False,
        "cancelled": False,
        "cancel_event": cancel_ev,
        "draft": None,
        "diff": None,
        "error": None,
    }
    state.set_job(sid, pid, job)

    def _work(job=job, cancel_ev=cancel_ev, pid=pid, text=text, src=src, cur=cur):
        try:
            draft = specgen.draft_from_task(text, src, cur)
            with state.JOBS_LOCK:
                if cancel_ev.is_set() or job.get("cancelled"):
                    return
                registry.save_draft(pid, draft)
                job["draft"] = draft
                job["diff"] = specgen.diff_sections(cur, draft)
        except Exception as e:  # noqa: BLE001 - 模型/JSON 错误原样回给界面
            with state.JOBS_LOCK:
                job["error"] = f"{type(e).__name__}: {str(e)[:300]}"
        finally:
            with state.JOBS_LOCK:
                job["done"] = True

    threading.Thread(target=_work, daemon=True).start()
    return {"ok": True}


def spec_draft_cancel(body: dict) -> dict:
    pid = body.get("id") or ""
    sid = _sid(body)
    cancelled = state.cancel_job(sid, pid)
    return {"ok": True, "cancelled": cancelled}


def spec_draft_clear(body: dict) -> dict:
    registry.clear_draft(_pid(body.get("id")))
    return {"ok": True}


def tests_run(body: dict) -> dict:
    """试跑用例（草案里的或 spec 里的）+ 变异自检；不写 spec，只留 tests.last.json。"""
    pid = _pid(body.get("id"))
    cand = registry.agent_source(pid)
    src = cand or registry.load_source(pid)
    spec = registry.load_spec(pid)
    tests = body.get("tests") or spec.get("tests") or []
    res = specgen.run_tests(src, tests, spec)
    cov = specgen.coverage(res, spec)
    clean_res = [{k: v for k, v in r.items() if k != "rule_records"} for r in res]
    rec = registry.save_test_results(pid, clean_res, cov, "agent" if cand else "project", spec)
    return {"ok": True, "results": clean_res, "coverage": cov, "at": rec["at"]}


def tests_clear(body: dict) -> dict:
    (registry.project_dir(_pid(body.get("id"))) / "tests.last.json").unlink(missing_ok=True)
    return {"ok": True}


def spec_restore(body: dict) -> dict:
    from . import identity as I

    pid = _pid(body.get("id"))
    saved = registry.restore_spec(pid)
    I.audit(_ctx(body), "spec_restore", pid, "restore spec.json.bak")
    return {"ok": True, "spec": saved, "id": pid}


def spec_apply(body: dict) -> dict:
    """逐项确认后：把勾选的行合并进 spec.json（save_spec 内部先留 spec.json.bak）。"""
    from . import identity as I

    pid = _pid(body.get("id"))
    draft = registry.load_draft(pid)
    if not draft:
        raise FileNotFoundError("没有草案")
    cur = registry.load_spec(pid)
    new = specgen.apply_sections(cur, draft, body.get("accept") or {})
    # 点表变了要重新和 ST 核对一遍，缺的报出来
    chk = points.check_consistency(new, registry.load_source(pid))
    saved = registry.save_spec(pid, new)
    saved["consistency"] = chk
    I.audit(_ctx(body), "spec_apply", pid, f"sections={list((body.get('accept') or {}).keys())}")
    return {"ok": True, "spec": saved, "id": pid}


def spec_save(body: dict) -> dict:
    """把界面里改过的点表/步序/联锁写回 projects/<id>/spec.json（= 用户确认）。

    规则校验分两层（改进方案 5.4）：
      errors   结构化字段非法 / 旧散文也无法解析 → 400 拒绝落盘
      warnings 仍是旧散文口径但可解析 → 落盘，同时回 warnings 让界面提示迁移
    """
    pid = _pid(body.get("id"))
    spec = body.get("spec") or {}
    if not spec:
        raise ValueError("id and spec required")
    # 阶段 2.1：保存点表时若携带打开时的 expected_spec_sha256，不一致则返回 409 conflict
    expected_sha = str(body.get("expected_spec_sha256") or "").strip()
    if expected_sha:
        import verdict as _V

        from . import evidence as _evidence

        cur_spec = registry.load_spec(pid)
        cur_sha = _V.sha256_text(_evidence.canonical_spec_text(cur_spec))
        if cur_sha != expected_sha:
            return {"error": "点表已被其他人修改（spec_sha256 冲突），请刷新后重试", "conflict": True}
    # 安全规则的写法/变量在保存前就校验，别等回放时才发现永远触发不到
    bad = []
    stvars = points.parse_st_vars(registry.load_source(pid))
    for r in spec.get("safety") or []:
        if r.get("trigger"):
            continue  # 结构化规则由 registry.save_spec 统一校验
        p = points.parse_safety(r.get("rule", ""))
        if not p:
            bad.append(f"「{r.get('name')}」写法不对")
        elif [v for v, _ in p[0] if v not in stvars]:
            bad.append(f"「{r.get('name')}」变量不在 ST 里")
    if bad:
        raise ValueError("安全规则有问题：" + "；".join(bad))
    try:
        registry.save_spec(pid, spec)
    except registry.SpecRuleError as e:
        raise ValueError(str(e)) from e
    saved = registry.load_spec(pid)  # 回给界面的就是文件里的那份
    _, warns = registry.check_rules(pid, saved)
    from . import identity as I

    I.audit(
        _ctx(body), "spec_save", pid, f"rules={len(saved.get('interlocks') or []) + len(saved.get('safety') or [])}"
    )
    return {"ok": True, "id": pid, "inferred": bool(saved.get("inferred")), "spec": saved, "warnings": warns}


def import_st(body: dict) -> dict:
    """拖拽导入：{name?, filename?, content}"""
    from . import identity as I

    content = body.get("content") or ""
    check = registry.validate_st(content)
    if not check["ok"]:
        return {"error": "；".join(check["issues"]), "issues": check["issues"]}
    info = registry.create_project(body.get("name"), body.get("filename"), content)
    I.audit(
        _ctx(body), "project_import", str(info.get("id") or ""), f"filename={str(body.get('filename') or '')[:120]}"
    )
    return {"ok": True, **info, "projects": registry.list_projects()}


def code_save(body: dict) -> dict:
    """人在代码页手改后写回 main.st；例题不允许覆盖（例题的修改走 agent.st 候选版）。"""
    pid = _pid(body.get("id") or body.get("task"))
    source = body.get("source") or ""
    spec = registry.load_spec(pid)
    base = registry.load_source(pid)
    if spec.get("builtin"):
        raise PermissionError("例题不允许直接覆盖；可让 agent 生成候选版再接受")
    if source.strip() and source.strip() != base.strip():
        registry.save_source(pid, source)  # 内部留 main.st.bak
        from . import identity as I

        I.audit(_ctx(body), "code_save", pid, f"chars={len(source)}")
    state.pop_code(_sid(body), pid)
    return {"ok": True, "id": pid}


def code_action(act: str, body: dict, ctx=None) -> dict:
    """接受 / 回滚 / 恢复。

    闸门（平台化方案 4.11）：
      1. 验收包只能由 worker 写入 —— 不接受调用方从请求体传进来的 acceptance
      2. 接受时比对验收包里的 code_sha256 与要接受的代码哈希，不一致就拒绝
      3. 强制接受要二次确认并写审计
    """
    import verdict as V

    from . import identity as I
    from . import store

    pid = _pid(body.get("id") or body.get("task"))
    eff_ctx = ctx or _ctx(body)
    if act == "accept":
        req_run_id = str(body.get("run_id") or "").strip()
        if req_run_id:
            pkg = store.load_acceptance(eff_ctx, req_run_id)
            if pkg is None:
                raise FileNotFoundError(f"找不到指定运行 {req_run_id!r} 的验收包")
        else:
            pkg = store.latest_acceptance(eff_ctx, pid)
        cand = registry.agent_source(pid)
        if cand is not None and pkg:
            want = (pkg.get("artifacts") or {}).get("code_sha256")
            got = V.sha256_text(cand)
            if want and want != got:
                raise PermissionError(
                    "候选版与验收包不是同一份代码：验收包 code_sha256="
                    f"{want[:16]}…，当前 agent.st={got[:16]}…。重新跑一次再接受。"
                )
        r = registry.accept_agent_code(
            pid, force=bool(body.get("force")), gate=pkg, tenant_id=getattr(eff_ctx, "tenant_id", None)
        )
        I.audit(eff_ctx, "code_accept", pid, f"forced={bool(body.get('force'))} run_id={req_run_id}")
    else:
        fn = {"rollback": registry.rollback_agent_code, "restore": registry.restore_backup}[act]
        r = fn(pid)
        I.audit(eff_ctx, f"code_{act}", pid, act)
    sid = _sid(body)
    state.pop_code(sid, pid)
    state.discard_view_base(sid, pid)
    return r


def export_tia_scl(body: dict) -> dict:
    """将项目 ST 源码导出为西门子博图 TIA Portal `.scl`（P0-1/A-2：闸门下沉到导出器、仅管理员、三指纹审计）。"""
    from exporters import tia_scl

    from . import identity as I
    from . import settings as _settings
    from . import store

    pid = _pid(body.get("id") or body.get("task"))
    ctx = _ctx(body)
    if I.normalize_role(getattr(ctx, "role", I.ROLE_USER)) != I.ROLE_ADMIN:
        raise PermissionError("当前为普通用户，无权导出西门子 TIA .scl 工程文件（单机自用请加 --admin 启动）")
    src = registry.agent_source(pid) if body.get("use_candidate") else registry.load_source(pid)
    if src is None:
        raise FileNotFoundError("没有可导出的源码")
    req_run_id = str(body.get("run_id") or "").strip()
    if req_run_id:
        pkg = store.load_acceptance(ctx, req_run_id, verify_hash=True)
        if pkg is None:
            raise FileNotFoundError(f"找不到指定运行 {req_run_id!r} 的验收包")
    else:
        pkg = store.latest_acceptance(ctx, pid, verify_hash=True)
    # A-10：统一从 PlatformSettings 读取 GK_EXPORT_ALLOW_UNVERIFIED
    cur_cfg = _settings.PlatformSettings.from_env()
    allow_draft = bool(body.get("allow_draft")) and bool(cur_cfg.export_allow_unverified)
    try:
        res = tia_scl.export_to_scl(
            src,
            project_id=pid,
            acceptance_pkg=pkg,
            tenant_id=ctx.tenant_id,
            require_verified=not allow_draft,
        )
    except PermissionError as exc:
        I.audit(ctx, "export_tia_scl_denied", pid, f"reason={str(exc)[:200]}")
        return {"error": str(exc), "conflict": True}
    I.audit(
        ctx,
        "export_tia_scl",
        pid,
        f"verified={res['verified']} file={res['filename']} "
        f"source_sha256={res['source_sha256']} acceptance_run_id={res['acceptance_run_id'] or ''} "
        f"content_sha256={res['acceptance_content_sha256'] or ''}",
    )
    return res


def export_acceptance_report(body: dict) -> dict:
    """导出正式 A4 PDF 验收报告（无头浏览器不可用时优雅降级返回可打印 HTML）。"""
    import json

    from exporters import acceptance_pdf

    from . import identity as I
    from . import store

    pid = _pid(body.get("id") or body.get("task"))
    ctx = _ctx(body)
    req_run_id = str(body.get("run_id") or "").strip()
    if req_run_id:
        pkg = store.load_acceptance(ctx, req_run_id, verify_hash=True)
        if pkg is None:
            raise FileNotFoundError(f"找不到指定运行 {req_run_id!r} 的验收包")
    else:
        pkg = store.latest_acceptance(ctx, pid, verify_hash=True)
        if pkg is None:
            raise FileNotFoundError(f"项目 {pid!r} 暂无验收包，请先运行一次 Agent 验收")
    try:
        spec = registry.load_spec(pid)
    except (FileNotFoundError, ValueError, OSError):
        spec = None

    trace = body.get("trace") if isinstance(body.get("trace"), list) else None
    if trace is None:
        # 优先读取项目最近一次场景测试的轨迹用于绘制矢量波形（若存在）
        try:
            tlast = registry.project_dir(pid) / "tests.last.json"
            if tlast.is_file():
                tdata = json.loads(tlast.read_text(encoding="utf-8"))
                for case in tdata.get("results") or []:
                    if isinstance(case, dict) and isinstance(case.get("trace"), list) and case["trace"]:
                        trace = case["trace"]
                        break
        except (OSError, ValueError, KeyError):
            trace = None

    fmt = str(body.get("format") or "pdf").strip().lower()
    if fmt not in ("pdf", "html"):
        raise ValueError("format 只能是 pdf 或 html")
    org = str(body.get("organization") or "").strip()[:80]
    run_id = str(pkg.get("run_id") or "").strip()
    arch_dir = (
        (ROOT / "out" / "runs" / run_id)
        if (run_id and "/" not in run_id and "\\" not in run_id and ".." not in run_id)
        else None
    )
    if arch_dir is not None and not arch_dir.is_dir():
        arch_dir = None

    try:
        res = acceptance_pdf.export_acceptance_pdf(
            pkg,
            spec=spec,
            trace=trace,
            fmt=fmt,
            verify_hash=True,
            archive_dir=arch_dir,
            organization=org,
        )
    except PermissionError as exc:
        I.audit(ctx, "export_acceptance_report_denied", pid, f"reason={str(exc)[:200]}")
        return {"error": str(exc), "conflict": True}
    I.audit(
        ctx,
        "export_acceptance_report",
        pid,
        f"rendered_as={res['rendered_as']} file={res['filename']} "
        f"run_id={res['acceptance_run_id'] or ''} report_sha256={res['report_sha256']} "
        f"content_sha256={res['content_sha256'] or ''}",
    )
    return res


def import_tia_tags(body: dict) -> dict:
    """导入西门子 TIA Portal 变量表（.xlsx / .csv / .tsv），支持预览与非破坏性合并。"""
    import base64

    from importers import tia_tags

    from . import identity as I

    pid = _pid(body.get("id") or body.get("task"))
    ctx = _ctx(body)
    filename = str(body.get("filename") or "tags.csv").strip()[:120]
    b64 = body.get("content_b64")
    txt = body.get("content_text")
    if isinstance(b64, str) and b64:
        try:
            raw = base64.b64decode(b64, validate=True)
        except Exception as exc:
            raise ValueError(f"content_b64 解码失败：{exc}") from exc
    elif isinstance(txt, str) and txt:
        raw = txt.encode("utf-8")
    else:
        raise ValueError("缺少导入文件内容（content_b64 或 content_text）")

    parsed = tia_tags.parse_tia_tags(raw, filename=filename)
    apply_now = bool(body.get("apply"))
    if not apply_now:
        return {"applied": False, **parsed}

    mode = str(body.get("mode") or "merge").strip().lower()
    if mode not in ("merge", "replace"):
        raise ValueError("mode 只能是 merge 或 replace")
    spec = registry.load_spec(pid)
    merged, merge_stats = tia_tags.merge_points_into_spec(spec, parsed["points"], mode=mode)
    registry.save_spec(pid, merged)
    I.audit(
        ctx,
        "import_tia_tags",
        pid,
        f"format={parsed['source_format']} mode={mode} added={merge_stats['added']} updated={merge_stats['updated']}",
    )
    return {"applied": True, "mode": mode, "merge_stats": merge_stats, **parsed}


_EMBEDDED_KILL_SWITCH = False
_EMBEDDED_KILL_REASON = ""


def _embedded_kill_switch_active() -> bool:
    return _EMBEDDED_KILL_SWITCH


def embedded_kill_switch(body: dict) -> dict:
    """G2 真机一键急停（Kill Switch）：全局冻结 L2 硬件操作并跨租户作废全部待审批/已批未消费单，须重启服务恢复。"""
    global _EMBEDDED_KILL_SWITCH, _EMBEDDED_KILL_REASON
    from gk.packs.embedded.adapters import build_default_registry

    from . import flash_approvals as _fa
    from . import identity as I

    ctx = _ctx(body)
    reason = str(body.get("reason") or "admin_estop").strip()[:160]
    _EMBEDDED_KILL_SWITCH = True
    _EMBEDDED_KILL_REASON = reason

    # 跨租户收集全部待审批/已批准未消费审批单并逐一作废
    _fa._ensure_table()
    with I._db() as c:
        rows = c.execute("SELECT id, tenant_id FROM flash_approvals WHERE status IN ('pending','approved')").fetchall()
    revoked = 0
    revoked_tenants: set[str] = set()
    for r in rows:
        tid_row = str(r["tenant_id"] or "default")
        try:
            _fa.deny(str(r["id"]), tenant_id=tid_row, user_id=ctx.user_id)
            revoked += 1
            revoked_tenants.add(tid_row)
        except (PermissionError, FileNotFoundError, ValueError):
            continue

    reg = build_default_registry(ROOT)
    terminated = reg.engage_kill_switch(reason)
    I.audit(
        ctx,
        "embedded_kill_switch",
        "global",
        f"reason={reason} revoked={revoked} tenants={sorted(revoked_tenants)} terminated={terminated}",
    )
    return {
        "ok": True,
        "kill_switch_active": True,
        "reason": reason,
        "revoked_approvals": revoked,
        "revoked_tenants": sorted(revoked_tenants),
        "terminated_processes": terminated,
    }


def embedded_adapters(params: dict | None = None) -> dict:
    """列出已注册的嵌入式外部软件适配器、健康状态与声明动作（按插槽）。"""
    from gk.packs.embedded.adapters import build_default_registry

    reg = build_default_registry(ROOT)
    return {
        "ok": True,
        "kill_switch_active": _EMBEDDED_KILL_SWITCH,
        "allowed_roots_configured": bool(reg.allowed_roots),
        "adapters": reg.health_all(),
    }


def embedded_adapters_rescan(body: dict | None = None) -> dict:
    """管理员重新探测本机已安装的嵌入式外部工具，原子更新路径与 SHA-256 元数据。

    安全约束（D4）：不自动把原本 enabled=false 的高危/未授权适配器翻转为 enabled=true。
    """
    import hashlib
    import importlib.util
    import json

    from gk.kernel import io as gk_io
    from gk.packs.embedded.adapters import build_default_registry
    from gk.packs.embedded.adapters.build_keil import _locate_uv4
    from gk.packs.embedded.adapters.debug_openocd import _locate_openocd
    from gk.packs.embedded.adapters.debug_stlink_jlink import _locate_cubeprog
    from gk.packs.embedded.adapters.eda_eplan29 import _locate_eplan_w3u
    from gk.packs.embedded.adapters.eda_kicad import _locate_kicad_cli
    from gk.packs.embedded.adapters.inst_sigrok import _locate_sigrok

    from . import identity as I

    cfg_path = ROOT / "config" / "embedded_adapters.json"
    detected: list[str] = []
    enabled_detected: list[str] = []
    locators = {
        "keil_mdk": _locate_uv4,
        "sigrok_logic": _locate_sigrok,
        "openocd_cli": _locate_openocd,
        "stm32_cube_prog": _locate_cubeprog,
        "kicad_cli": _locate_kicad_cli,
        "eplan_p8_29": _locate_eplan_w3u,
    }

    with gk_io.path_lock(cfg_path):
        cfg: dict = {"strict_lock": True, "allowed_roots": [], "adapters": {}}
        if cfg_path.is_file():
            try:
                loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    cfg = loaded
            except (OSError, ValueError) as exc:
                sys.stderr.write(f"[adapters] 读取配置失败，将重建：{exc}\n")

        adapters_cfg = cfg.setdefault("adapters", {})
        for aid, fn in locators.items():
            cur = adapters_cfg.setdefault(aid, {"enabled": False, "transport": "cli"})
            found = fn(str(cur.get("binary") or ""))
            if found and Path(found).is_file():
                h = hashlib.sha256()
                with Path(found).open("rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        h.update(chunk)
                cur["binary"] = str(found)
                cur["binary_sha256"] = h.hexdigest()
                if not str(cur.get("version") or "").strip():
                    cur["version"] = "auto-detected"
                detected.append(aid)
                if cur.get("enabled"):
                    enabled_detected.append(aid)

        # pyserial 纯 Python 包：仅补齐元数据，保留管理员显式 enabled 开关
        serial_cur = adapters_cfg.setdefault(
            "serial_monitor", {"enabled": False, "slot": "instrument", "transport": "cli"}
        )
        if importlib.util.find_spec("serial") is not None:
            if not str(serial_cur.get("version") or "").strip():
                serial_cur["version"] = "1.0.0"
            detected.append("serial_monitor")
            if serial_cur.get("enabled"):
                enabled_detected.append("serial_monitor")

        gk_io.atomic_write_json(cfg_path, cfg, indent=2)

    I.audit(
        _ctx(body),
        "embedded_adapters_rescan",
        ",".join(detected) or "none",
        f"detected={len(detected)} enabled_detected={len(enabled_detected)}",
    )

    reg = build_default_registry(ROOT)
    return {
        "ok": True,
        "mounted": enabled_detected,
        "detected": detected,
        "kill_switch_active": _EMBEDDED_KILL_SWITCH,
        "allowed_roots_configured": bool(reg.allowed_roots),
        "adapters": reg.health_all(),
    }


def eplan_import_aml(body: dict) -> dict:
    """离线解析上传或粘贴的 EPLAN Electric P8 2.9 AutomationML (.aml / .xml) 文件。"""
    import base64
    import binascii
    import xml.etree.ElementTree as ET

    from gk.packs.embedded.adapters.eda_eplan29 import parse_eplan_aml

    filename = str(body.get("filename") or "project.aml").strip()[:160]
    b64 = body.get("content_b64")
    txt = body.get("content_text")
    if isinstance(b64, str) and b64:
        try:
            raw = base64.b64decode(b64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("content_b64 解码失败") from exc
    elif isinstance(txt, str) and txt.strip():
        raw = txt.encode("utf-8")
    else:
        raise ValueError("缺少 AutomationML 文件内容（content_b64 或 content_text）")
    try:
        return parse_eplan_aml(raw, filename=filename)
    except (ValueError, ET.ParseError) as exc:
        return {"ok": False, "error": f"解析 EPLAN AML 失败：{exc}"}


def eplan_export_aml(params: dict | None = None) -> dict:
    """导出指定项目的 PLC 点表为 AutomationML 2.0 (.aml) 字符串（用于回传 EPLAN 2.9）。"""
    from gk.packs.embedded.adapters.eda_eplan29 import export_gongkong_to_aml

    pid = _pid((params or {}).get("id") or "q1")
    spec = registry.load_spec(pid)
    pts = spec.get("points") if isinstance(spec.get("points"), list) else []
    xml_text = export_gongkong_to_aml(pid, pts)
    return {
        "ok": True,
        "id": pid,
        "filename": f"{pid}.eplan29.aml",
        "point_count": len(pts),
        "aml_xml": xml_text,
    }


def training_grade(body: dict) -> dict:
    """原创离线实训评分：语法检查（25 分）+ 点表引用一致（25 分）+ 用例联锁通过率（50 分）。"""
    import re
    import tempfile

    import run_plc

    from . import identity as I

    pid = _pid(body.get("id") or "q1")
    spec = registry.load_spec(pid)
    submitted = body.get("code")
    if isinstance(submitted, str) and len(submitted.encode("utf-8")) > 256 * 1024:
        raise ValueError("提交的 ST 代码超过 256 KB 上限")
    src = (
        str(submitted)
        if isinstance(submitted, str) and submitted.strip()
        else (registry.agent_source(pid) or registry.load_source(pid))
    )
    pts = spec.get("points") if isinstance(spec.get("points"), list) else []
    tests = spec.get("tests") if isinstance(spec.get("tests"), list) else []

    # 1. ST 语法编译检查（25 分）
    syntax_ok = False
    syntax_note = ""
    try:
        with tempfile.TemporaryDirectory(prefix="gk_grade_") as td:
            st_file = Path(td) / "submission.st"
            st_file.write_text(src, encoding="utf-8")
            diag = run_plc.check_st(st_file)
            syntax_ok = bool(diag.ok)
            errs = getattr(diag, "errors", None) or []
            syntax_note = "编译检查通过" if syntax_ok else f"发现 {len(errs)} 处语法/类型问题"
    except Exception as exc:  # noqa: BLE001 - 评分失败需给学员明确反馈
        syntax_ok = False
        syntax_note = f"语法检查异常：{type(exc).__name__}: {str(exc)[:120]}"
    syntax_score = 25 if syntax_ok else 0

    # 2. 点表引用一致性（25 分）
    stripped = run_plc.strip_st_comments_and_strings(src)
    expected_names = [
        str(p.get("tag") or p.get("name") or p.get("id") or "").strip()
        for p in pts
        if str(p.get("tag") or p.get("name") or p.get("id") or "").strip()
    ]
    matched_pts = [nm for nm in expected_names if re.search(rf"\b{re.escape(nm)}\b", stripped)]
    missing_pts = [nm for nm in expected_names if nm not in matched_pts]
    if expected_names:
        consist_score = round(25 * len(matched_pts) / len(expected_names))
    else:
        consist_score = 25

    # 3. 测试用例与安全联锁通过率（50 分）：pass 计 1.0，weak 计 0.5
    passed_weight = 0.0
    passed_cnt = 0
    total_cnt = len(tests)
    case_rows: list[dict] = []
    if syntax_ok and total_cnt > 0:
        try:
            res = specgen.run_tests(src, tests, spec)
            for r in res:
                verdict = str(r.get("verdict") or "").lower()
                if verdict == "pass" or (not verdict and bool(r.get("ok"))):
                    passed_weight += 1.0
                    passed_cnt += 1
                    ok = True
                    status_lbl = "pass"
                elif verdict == "weak":
                    passed_weight += 0.5
                    ok = False
                    status_lbl = "weak"
                else:
                    ok = False
                    status_lbl = verdict or "fail"
                case_rows.append(
                    {
                        "name": str(r.get("name") or r.get("id") or "用例"),
                        "ok": ok,
                        "verdict": status_lbl,
                        "detail": str(r.get("detail") or r.get("note") or "")[:140],
                    }
                )
        except Exception as exc:  # noqa: BLE001 - 评分异常回传原因
            case_rows.append(
                {
                    "name": "仿真执行",
                    "ok": False,
                    "verdict": "error",
                    "detail": f"{type(exc).__name__}: {str(exc)[:120]}",
                }
            )
    elif total_cnt == 0 and syntax_ok:
        passed_weight = 1.0
        passed_cnt = 1
        total_cnt = 1
        case_rows.append(
            {"name": "无预设用例（仅验证语法与点表）", "ok": True, "verdict": "pass", "detail": "建议补充联锁测试"}
        )

    test_score = round(50 * passed_weight / total_cnt) if total_cnt > 0 else 0
    total_score = syntax_score + consist_score + test_score
    I.audit(
        _ctx(body),
        "training_grade",
        pid,
        f"score={total_score} syntax={syntax_score} consist={consist_score} tests={test_score}",
    )
    return {
        "ok": True,
        "id": pid,
        "score": total_score,
        "breakdown": {
            "syntax": {"score": syntax_score, "max": 25, "ok": syntax_ok, "note": syntax_note},
            "consistency": {
                "score": consist_score,
                "max": 25,
                "matched": len(matched_pts),
                "total": len(expected_names),
                "missing": missing_pts,
            },
            "tests": {"score": test_score, "max": 50, "passed": passed_cnt, "total": total_cnt, "cases": case_rows},
        },
        "disclaimer": "自动评分仅用于离线教学练习与逻辑复盘，不等同于现场电气调试或安全认证。",
    }


def component_catalog(params: dict | None = None) -> dict:
    """原创通用 IEC / 嵌入式标准器件与端子速查库（不含第三方品牌目录或图片）。"""
    import json

    cat_path = ROOT / "config" / "component_catalog.json"
    if not cat_path.is_file():
        return {"ok": True, "note": "", "categories": [], "items": []}
    doc = json.loads(cat_path.read_text(encoding="utf-8"))
    items = list(doc.get("items") or [])
    categories = sorted({str(x.get("category") or "") for x in items if x.get("category")})
    q = str((params or {}).get("q") or "").strip().lower()
    cat = str((params or {}).get("category") or "").strip()
    if cat and cat != "all":
        items = [x for x in items if x.get("category") == cat]
    if q:
        items = [
            x
            for x in items
            if q
            in " ".join(
                str(x.get(k) or "") for k in ("code", "category", "iec_ref", "name", "spec", "terminals", "check")
            ).lower()
        ]
    return {"ok": True, "note": str(doc.get("note") or ""), "categories": categories, "items": items}


def embedded_adapter_invoke(body: dict) -> dict:
    """通过统一总线门禁调用嵌入式外部软件适配器（L0/L1/L2 + G2 Kill Switch + 审计）。"""
    from gk.packs.embedded.adapters import build_default_registry

    from . import flash_approvals as _fa
    from . import identity as I

    ctx = _ctx(body)
    adapter_id = str(body.get("adapter_id") or "").strip()
    action = str(body.get("action") or "").strip()
    params = body.get("params") if isinstance(body.get("params"), dict) else {}
    if not adapter_id or not action:
        raise ValueError("缺少 adapter_id 或 action 参数")

    reg = build_default_registry(ROOT)
    if _EMBEDDED_KILL_SWITCH:
        reg.engage_kill_switch(_EMBEDDED_KILL_REASON or "admin_estop")
    res = reg.invoke(adapter_id, action, params, ctx, approvals=_fa)
    I.audit(
        ctx,
        "embedded_adapter_invoke",
        f"{adapter_id}:{action}",
        f"ok={res.ok} error_code={res.error_code or ''} summary={res.summary[:160]}",
    )
    return res.to_dict()


def embedded_toolchain(params: dict, ctx=None) -> dict:
    """探测嵌入式工具链就绪状态（PlatformIO / Renode / Cppcheck / 烧录器）及开源许可说明。"""
    from gk.packs.embedded import toolchain as emb_tc

    check_ver = str((params or {}).get("versions") or "1").strip().lower() not in ("0", "false", "no")
    return emb_tc.probe_embedded_toolchain(check_versions=check_ver)


def embedded_import(body: dict) -> dict:
    """导入嵌入式工程配置（STM32CubeMX .ioc / Keil .uvprojx / platformio.ini），支持生成并合并 requirements.json。"""
    import base64
    import json

    from gk.packs.embedded import importer as emb_imp

    from . import identity as I

    ctx = _ctx(body)
    filename = str(body.get("filename") or "").strip()[:160]
    b64 = body.get("content_b64")
    txt = body.get("content_text")
    if isinstance(b64, str) and b64:
        try:
            raw: bytes | str = base64.b64decode(b64, validate=True)
        except Exception as exc:
            raise ValueError(f"content_b64 解码失败：{exc}") from exc
    elif isinstance(txt, str) and txt:
        raw = txt
    else:
        raise ValueError("缺少导入文件内容（content_b64 或 content_text）")

    parsed = emb_imp.parse_embedded_project(raw, filename=filename)
    if not bool(body.get("apply")):
        return {"applied": False, **parsed}

    pid = _pid(body.get("id") or body.get("task"))
    mode = str(body.get("mode") or "merge").strip().lower()
    req_path = registry.project_dir(pid) / "requirements.json"
    existing: list[dict] = []
    if req_path.is_file():
        try:
            loaded = json.loads(req_path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                existing = loaded
            elif isinstance(loaded, dict) and isinstance(loaded.get("requirements"), list):
                existing = loaded["requirements"]
        except (OSError, ValueError):
            existing = []
    merged, merge_stats = emb_imp.merge_requirements(existing, parsed["starter_requirements"], mode=mode)
    req_path.parent.mkdir(parents=True, exist_ok=True)
    req_path.write_text(json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    I.audit(
        ctx,
        "embedded_import",
        pid,
        f"format={parsed['source_format']} mcu={parsed.get('mcu', '')} mode={mode} "
        f"added={merge_stats['added']} skipped={merge_stats['skipped']}",
    )
    return {"applied": True, "mode": mode, "merge_stats": merge_stats, "requirements_path": str(req_path), **parsed}


def embedded_report_pdf(body: dict) -> dict:
    """导出嵌入式固件正式 A4 PDF 验收报告（含需求四态矩阵、Cppcheck、Renode 测试与烧录审批留痕）。"""
    from gk.packs.embedded import report_pdf as emb_pdf

    from . import flash_approvals as FA
    from . import identity as I
    from . import store

    ctx = _ctx(body)
    pid_raw = str(body.get("id") or body.get("task") or "").strip()
    req_run_id = str(body.get("run_id") or "").strip()
    pkg = body.get("acceptance") if isinstance(body.get("acceptance"), dict) else None
    if pkg is None:
        if req_run_id:
            pkg = store.load_acceptance(ctx, req_run_id, verify_hash=True)
            if pkg is None:
                raise FileNotFoundError(f"找不到指定运行 {req_run_id!r} 的验收包")
        elif pid_raw:
            pid = _pid(pid_raw)
            pkg = store.latest_acceptance(ctx, pid, verify_hash=True)
            if pkg is None:
                raise FileNotFoundError(f"项目 {pid!r} 暂无验收包，请先运行一次嵌入式验收")
        else:
            raise ValueError("缺少 acceptance、run_id 或项目 id")

    fmt = str(body.get("format") or "pdf").strip().lower()
    if fmt not in ("pdf", "html"):
        raise ValueError("format 只能是 pdf 或 html")
    org = str(body.get("organization") or "").strip()[:80]
    project_info = body.get("project_info") if isinstance(body.get("project_info"), dict) else None

    flash_appr = body.get("flash_approval") if isinstance(body.get("flash_approval"), dict) else None
    flash_aid = str(body.get("flash_approval_id") or "").strip()
    if flash_appr is None and flash_aid:
        for item in FA.list_approvals(ctx.tenant_id, include_closed=True):
            if item.get("id") == flash_aid:
                flash_appr = item
                break

    run_id = str(pkg.get("run_id") or "").strip()
    arch_dir = (
        (ROOT / "out" / "runs" / run_id)
        if (run_id and "/" not in run_id and "\\" not in run_id and ".." not in run_id)
        else None
    )
    if arch_dir is not None and not arch_dir.is_dir():
        arch_dir = None

    try:
        res = emb_pdf.export_embedded_acceptance_pdf(
            pkg,
            project_info=project_info,
            flash_approval=flash_appr,
            fmt=fmt,
            verify_hash=True,
            archive_dir=arch_dir,
            organization=org,
        )
    except PermissionError as exc:
        I.audit(ctx, "embedded_report_pdf_denied", pid_raw or run_id or "embedded", f"reason={str(exc)[:200]}")
        return {"error": str(exc), "conflict": True}
    I.audit(
        ctx,
        "embedded_report_pdf",
        pid_raw or run_id or "embedded",
        f"rendered_as={res['rendered_as']} file={res['filename']} report_sha256={res['report_sha256']}",
    )
    return res


def project_delete(body: dict) -> dict:
    from . import identity as I

    pid = _pid(body.get("id"))
    ok = registry.delete_project(pid)  # 例题 / 坏 spec 抛 PermissionError（403）
    if ok:
        replay.clear_faults(pid)  # 项目没了，台账里它的记录也一起清，别留旧账
        I.audit(_ctx(body), "project_delete", pid, "deleted")
    return {"ok": ok, "projects": registry.list_projects()}


# 路由表：路径 → 函数。GET 的函数收 params（query），POST 的收 body（JSON）。
# 带租户的接口签名是 (params, ctx)；公开接口只收 params。
GET_ROUTES = {
    "/api/auth/status": auth_status,
    "/api/auth/me": auth_me,
    "/api/capabilities": capabilities,
    "/api/jobs/events": job_events,
    "/api/balance/vendor": balance_vendor,
    "/api/directions": directions,
    "/api/projects": projects,
    "/api/runs": runs_list,
    "/api/artifacts": artifacts_list,
    "/api/artifact": artifact_get,
    "/api/llm/config": llm_config,
    "/api/history": history,
    "/api/stats": stats,
    "/api/points": project_points,
    "/api/acceptance": acceptance_latest,
    "/api/acceptance/get": acceptance_get,
    "/api/code": code,
    "/api/faults": faults,
    "/api/spec/draft": spec_draft,
    "/api/spec/draft/status": spec_draft_status,
    "/api/signal/datasets": signal_datasets,
    "/api/signal/scan": signal_scan,
    "/api/tune/state": rsi_state,
    "/api/mcp/config": mcp_config,
    "/api/flash/approvals": flash_approvals_list,
    "/api/embedded/toolchain": embedded_toolchain,
    "/api/embedded/adapters": embedded_adapters,
    "/api/eplan/export_aml": eplan_export_aml,
    "/api/catalog": component_catalog,
    "/api/admin/users": admin_users_list,
    "/api/admin/ops/status": admin_ops_status,
}

POST_ROUTES = {
    "/api/auth/login": auth_login,
    "/api/auth/logout": auth_logout,
    "/api/auth/role": auth_role,
    "/api/auth/password": auth_password,
    "/api/admin/users/create": admin_user_create,
    "/api/admin/users/role": admin_user_role,
    "/api/admin/users/status": admin_user_status,
    "/api/admin/users/reset_password": admin_user_reset_password,
    "/api/admin/users/unlock": admin_user_unlock,
    "/api/admin/users/kick": admin_user_kick,
    "/api/admin/ops/backup": admin_ops_backup,
    "/api/admin/ops/archive": admin_ops_archive,
    "/api/run/ticket": run_ticket,
    "/api/run/cancel": run_cancel,
    "/api/mcp/config": mcp_config_save,
    "/api/mcp/test": mcp_test,
    "/api/flash/approve": flash_approve,
    "/api/flash/deny": flash_deny,
    "/api/replay": replay_run,
    "/api/signal/analyze": signal_analyze,
    "/api/signal/inject": signal_inject,
    "/api/tune/start": rsi_start,
    "/api/tune/reset": rsi_reset,
    "/api/faults/clear": faults_clear,
    "/api/code/reset": code_reset,
    "/api/llm/config": llm_config_save,
    "/api/llm/config/reset": llm_config_reset,
    "/api/llm/test": llm_test,
    "/api/task/save": task_save,
    "/api/spec/draft/start": spec_draft_start,
    "/api/spec/draft/cancel": spec_draft_cancel,
    "/api/spec/draft/clear": spec_draft_clear,
    "/api/tests/run": tests_run,
    "/api/tests/clear": tests_clear,
    "/api/spec/restore": spec_restore,
    "/api/spec/apply": spec_apply,
    "/api/spec/save": spec_save,
    "/api/import": import_st,
    "/api/import/tia_tags": import_tia_tags,
    "/api/embedded/import": embedded_import,
    "/api/embedded/report/pdf": embedded_report_pdf,
    "/api/embedded/adapters/invoke": embedded_adapter_invoke,
    "/api/embedded/adapters/rescan": embedded_adapters_rescan,
    "/api/eplan/import_aml": eplan_import_aml,
    "/api/training/grade": training_grade,
    "/api/embedded/kill_switch": embedded_kill_switch,
    "/api/code/save": code_save,
    "/api/export/tia_scl": export_tia_scl,
    "/api/export/acceptance_report": export_acceptance_report,
    "/api/project/delete": project_delete,
}
for _act in ("accept", "rollback", "restore"):
    POST_ROUTES["/api/code/" + _act] = (lambda act: lambda body, ctx=None: code_action(act, body, ctx))(_act)

# 不需要身份的接口（登录前也可访问）
PUBLIC_GET = frozenset({"/api/auth/status", "/api/directions", "/api/capabilities"})
PUBLIC_POST = frozenset({"/api/auth/login", "/api/auth/logout"})

# 仅管理员可调用的读接口（普通用户一律 403 拦截，防止读取敏感配置/密钥）
ADMIN_GET = frozenset(
    {
        "/api/mcp/config",
        "/api/balance/vendor",
        "/api/admin/users",
        "/api/admin/ops/status",
    }
)

# 仅管理员可调用的写接口（普通用户一律 403 拦截）
ADMIN_POST = frozenset(
    {
        "/api/mcp/config",
        "/api/mcp/test",
        "/api/flash/approve",
        "/api/flash/deny",
        "/api/embedded/kill_switch",
        "/api/embedded/adapters/rescan",
        "/api/admin/users/create",
        "/api/admin/users/role",
        "/api/admin/users/status",
        "/api/admin/users/reset_password",
        "/api/admin/users/unlock",
        "/api/admin/users/kick",
        "/api/admin/ops/backup",
        "/api/admin/ops/archive",
        "/api/llm/config/reset",
        "/api/task/save",
        "/api/project/delete",
        "/api/spec/save",
        "/api/spec/apply",
        "/api/spec/restore",
        "/api/code/save",
        "/api/code/accept",
        "/api/code/rollback",
        "/api/code/restore",
        "/api/export/tia_scl",
        "/api/faults/clear",
        "/api/tune/start",
        "/api/tune/reset",
        "/api/signal/inject",
    }
)

# 声明式路由权限表（阶段 2.4 + 6.10）：每条路由必须声明最低所需角色（public / user / engineer / admin）
GET_ROUTE_PERMISSIONS: dict[str, str] = {
    path: ("public" if path in PUBLIC_GET else ("admin" if path in ADMIN_GET else "user")) for path in GET_ROUTES
}
if "/api/flash/approvals" in GET_ROUTE_PERMISSIONS:
    GET_ROUTE_PERMISSIONS["/api/flash/approvals"] = "engineer"
POST_ROUTE_PERMISSIONS: dict[str, str] = {
    path: ("public" if path in PUBLIC_POST else ("admin" if path in ADMIN_POST else "user")) for path in POST_ROUTES
}
for _eng_path in (
    "/api/tests/clear",
    "/api/spec/draft/start",
    "/api/spec/draft/cancel",
    "/api/spec/draft/clear",
    "/api/import",
    "/api/import/tia_tags",
    "/api/embedded/import",
    "/api/embedded/report/pdf",
    "/api/embedded/adapters/invoke",
    "/api/eplan/import_aml",
    "/api/export/acceptance_report",
):
    if _eng_path in POST_ROUTE_PERMISSIONS:
        POST_ROUTE_PERMISSIONS[_eng_path] = "engineer"


def validate_route_permissions() -> None:
    """启动自检：每条 GET/POST 路由必须显式登记权限，防新接口漏配（阶段 2.4）。"""
    missing_get = sorted(set(GET_ROUTES) - set(GET_ROUTE_PERMISSIONS))
    missing_post = sorted(set(POST_ROUTES) - set(POST_ROUTE_PERMISSIONS))
    if missing_get or missing_post:
        raise RuntimeError(f"存在未声明权限的路由：GET={missing_get} POST={missing_post}")
    allowed = {"public", "user", "engineer", "admin"}
    bad = [(p, r) for p, r in [*GET_ROUTE_PERMISSIONS.items(), *POST_ROUTE_PERMISSIONS.items()] if r not in allowed]
    if bad:
        raise RuntimeError(f"存在非法路由权限声明：{bad}")


def _with_ctx(fn):
    """给只收一个参数的接口包上 ctx。

    逐个改 38 个函数体风险大（容易漏改、容易改错），用适配器统一处理：
    签名变成 (params, ctx)，但函数体不用动 —— 它内部用的是 _sid(params)
    取 session，租户过滤由 store 层负责（那里已经强制要 Context）。

    刻意不用 functools.wraps：它会复制原函数签名（1 个参数），
    让 inspect 看到与实际行为不符的签名，掩盖「这个接口其实收 ctx」这件事。
    """

    def wrapper(params, ctx=None):
        # 把上下文塞进 params，函数内部用 _ctx(params) 取
        p = dict(params or {})
        p["_ctx"] = ctx
        return fn(p)

    wrapper.__name__ = getattr(fn, "__name__", "route")
    wrapper.__doc__ = getattr(fn, "__doc__", None)
    return wrapper


for _p, _fn in list(GET_ROUTES.items()):
    # 已经收 ctx 的（auth_me）与公开接口都不包装
    if _p in PUBLIC_GET or _p == "/api/auth/me":
        continue
    GET_ROUTES[_p] = _with_ctx(_fn)
for _p, _fn in list(POST_ROUTES.items()):
    if _p in PUBLIC_POST or _p in ("/api/code/accept", "/api/code/rollback", "/api/code/restore"):
        continue
    POST_ROUTES[_p] = _with_ctx(_fn)


def _ctx(params: dict | None):
    """从 params 里取上下文（由 _with_ctx 塞进来）。"""
    from . import identity as I

    return (params or {}).get("_ctx") or I.anonymous_context((params or {}).get("session") or "")
