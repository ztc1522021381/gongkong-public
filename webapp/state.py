"""进程内共享状态：按会话隔离，不再是进程级单例。

为什么改
--------
以前 LAST_CODE / JOBS / VIEW_BASE 是全局字典，键只有项目 id：
    - 两个人同时用同一个项目会互相覆盖「最近提交的代码」
    - 一个人开两个标签页看同一个项目也会串
    - 重启就丢，也没法多进程

现在键是 (session_id, task_id)。session_id 由前端生成（每个标签页一个），
后端不生成也不持久化 —— 页面刷新换新 session 是安全的：候选版在磁盘上
（agent.st），代码面板会从那里读回来。

session_id 为空（老前端、CLI、MCP）时退化成单会话，行为与以前一致。
"""

from __future__ import annotations

import asyncio
import threading
import time
import uuid

MAX_STATE_ENTRIES = 500
STATE_TTL_SECONDS = 86400.0

# 每个 (session, task) 最近一次 agent 提交的 ST 源码（界面代码面板显示用）
_LAST_CODE: dict[tuple[str, str], str] = {}
_LAST_CODE_TS: dict[tuple[str, str], float] = {}
# 「看工程版」：这些 (session, task) 暂时不显示候选版
_VIEW_BASE: set[tuple[str, str]] = set()
_VIEW_BASE_TS: dict[tuple[str, str], float] = {}
# 题面 → 草案 的后台生成任务（每个 (session, task) 最多一个）
_JOBS: dict[tuple[str, str], dict] = {}
_JOBS_TS: dict[tuple[str, str], float] = {}
JOBS_LOCK = threading.Lock()
# 单机/演示模式下的会话角色（admin / user），按 session_id 隔离
_SESSION_ROLES: dict[str, str] = {}
_SESSION_ROLES_TS: dict[str, float] = {}
# 运行中的 Agent Future（A-9：键为 (tenant_id, user_id, session_id)，防跨用户取消他人运行）
_ACTIVE_RUNS: dict[tuple[str, str, str], object] = {}

_STATE_LOCK = threading.Lock()


def _prune_dict_locked(
    data: dict, ts_map: dict, *, max_entries: int = MAX_STATE_ENTRIES, ttl: float = STATE_TTL_SECONDS, can_evict=None
) -> None:
    now = time.monotonic()
    # Clean timestamps for keys removed directly (e.g., tests calling .pop())
    for k in [k for k in ts_map if k not in data]:
        ts_map.pop(k, None)
    # Remove expired entries
    expired = [k for k, t in ts_map.items() if now - t > ttl and (can_evict is None or can_evict(k, data.get(k)))]
    for k in expired:
        data.pop(k, None)
        ts_map.pop(k, None)
    # Evict oldest entries if over capacity
    if len(data) > max_entries:
        candidates = [k for k in data if can_evict is None or can_evict(k, data.get(k))]
        candidates.sort(key=lambda k: ts_map.get(k, 0.0))
        for k in candidates[: max(0, len(data) - max_entries)]:
            data.pop(k, None)
            ts_map.pop(k, None)


def _prune_set_locked(
    data: set, ts_map: dict, *, max_entries: int = MAX_STATE_ENTRIES, ttl: float = STATE_TTL_SECONDS
) -> None:
    now = time.monotonic()
    for k in [k for k in ts_map if k not in data]:
        ts_map.pop(k, None)
    expired = [k for k, t in ts_map.items() if now - t > ttl]
    for k in expired:
        data.discard(k)
        ts_map.pop(k, None)
    if len(data) > max_entries:
        candidates = sorted(data, key=lambda k: ts_map.get(k, 0.0))
        for k in candidates[: max(0, len(data) - max_entries)]:
            data.discard(k)
            ts_map.pop(k, None)


def _run_key(session_id: str | None, ctx: object | None = None) -> tuple[str, str, str]:
    sid = (session_id or "").strip() or "local"
    if ctx is None:
        return ("default", "anonymous", sid)
    tid = str(getattr(ctx, "tenant_id", "default") or "default").strip() or "default"
    uid = str(getattr(ctx, "user_id", "anonymous") or "anonymous").strip() or "anonymous"
    if not getattr(ctx, "is_anonymous", True) and getattr(ctx, "session_id", ""):
        sid = str(ctx.session_id).strip() or sid
    return (tid, uid, sid)


def set_active_run(session_id: str | None, fut: object, ctx: object | None = None) -> None:
    key = _run_key(session_id, ctx)
    with _STATE_LOCK:
        _ACTIVE_RUNS[key] = fut


def clear_active_run(session_id: str | None, fut: object | None = None, ctx: object | None = None) -> None:
    key = _run_key(session_id, ctx)
    with _STATE_LOCK:
        if fut is None or _ACTIVE_RUNS.get(key) is fut:
            _ACTIVE_RUNS.pop(key, None)


def cancel_active_run(session_id: str | None, ctx: object | None = None) -> bool:
    key = _run_key(session_id, ctx)
    with _STATE_LOCK:
        fut = _ACTIVE_RUNS.get(key)
    if fut is not None and hasattr(fut, "cancel"):
        return bool(fut.cancel())
    return False


def get_role(session_id: str | None, default: str = "user") -> str:
    sid = (session_id or "").strip()
    if not sid:
        return default
    with _STATE_LOCK:
        _prune_dict_locked(_SESSION_ROLES, _SESSION_ROLES_TS)
        return _SESSION_ROLES.get(sid, default)


def set_role(session_id: str | None, role: str) -> str:
    sid = (session_id or "").strip()
    raw = str(role or "").strip().lower()
    norm = raw if raw in ("admin", "engineer", "user") else "user"
    if sid:
        with _STATE_LOCK:
            _SESSION_ROLES[sid] = norm
            _SESSION_ROLES_TS[sid] = time.monotonic()
            _prune_dict_locked(_SESSION_ROLES, _SESSION_ROLES_TS)
    return norm


def _key(session_id: str | None, task_id: str) -> tuple[str, str]:
    return (session_id or "", task_id or "")


def new_session() -> str:
    return uuid.uuid4().hex[:16]


# ------------------------------------------------------------ LAST_CODE -----
def get_code(session_id: str | None, task_id: str) -> str | None:
    k = _key(session_id, task_id)
    with _STATE_LOCK:
        _prune_dict_locked(_LAST_CODE, _LAST_CODE_TS)
        val = _LAST_CODE.get(k)
        if val is not None:
            _LAST_CODE_TS[k] = time.monotonic()
        return val


def set_code(session_id: str | None, task_id: str, source: str) -> None:
    k = _key(session_id, task_id)
    with _STATE_LOCK:
        _LAST_CODE[k] = source
        _LAST_CODE_TS[k] = time.monotonic()
        _prune_dict_locked(_LAST_CODE, _LAST_CODE_TS)


def pop_code(session_id: str | None, task_id: str) -> None:
    k = _key(session_id, task_id)
    with _STATE_LOCK:
        _LAST_CODE.pop(k, None)
        _LAST_CODE_TS.pop(k, None)


def all_code() -> dict[tuple[str, str], str]:
    with _STATE_LOCK:
        _prune_dict_locked(_LAST_CODE, _LAST_CODE_TS)
        return dict(_LAST_CODE)


def clear_code() -> None:
    with _STATE_LOCK:
        _LAST_CODE.clear()
        _LAST_CODE_TS.clear()


# ------------------------------------------------------------ VIEW_BASE -----
def in_view_base(session_id: str | None, task_id: str) -> bool:
    with _STATE_LOCK:
        _prune_set_locked(_VIEW_BASE, _VIEW_BASE_TS)
        return _key(session_id, task_id) in _VIEW_BASE


def add_view_base(session_id: str | None, task_id: str) -> None:
    k = _key(session_id, task_id)
    with _STATE_LOCK:
        _VIEW_BASE.add(k)
        _VIEW_BASE_TS[k] = time.monotonic()
        _prune_set_locked(_VIEW_BASE, _VIEW_BASE_TS)


def discard_view_base(session_id: str | None, task_id: str) -> None:
    k = _key(session_id, task_id)
    with _STATE_LOCK:
        _VIEW_BASE.discard(k)
        _VIEW_BASE_TS.pop(k, None)


# ----------------------------------------------------------------- JOBS -----
def _job_done(_key, job: dict | None) -> bool:
    return bool(job and job.get("done"))


def get_job_ref(session_id: str | None, task_id: str) -> dict | None:
    """返回共享作业对象引用（仅供内部在 cancel_event / 锁保护下读写）。"""
    with JOBS_LOCK:
        _prune_dict_locked(_JOBS, _JOBS_TS, can_evict=_job_done)
        return _JOBS.get(_key(session_id, task_id))


def get_job(session_id: str | None, task_id: str) -> dict | None:
    with JOBS_LOCK:
        _prune_dict_locked(_JOBS, _JOBS_TS, can_evict=_job_done)
        j = _JOBS.get(_key(session_id, task_id))
        return dict(j) if j else None


def set_job(session_id: str | None, task_id: str, job: dict) -> None:
    k = _key(session_id, task_id)
    with JOBS_LOCK:
        _JOBS[k] = job
        _JOBS_TS[k] = time.monotonic()
        _prune_dict_locked(_JOBS, _JOBS_TS, can_evict=_job_done)


def cancel_job(session_id: str | None, task_id: str) -> bool:
    """取消作业：直接置共享对象的 cancel_event 与 cancelled 标志，避免副本覆盖 bug。"""
    with JOBS_LOCK:
        j = _JOBS.get(_key(session_id, task_id))
        if not j or j.get("done"):
            return False
        j["cancelled"] = True
        ev = j.get("cancel_event")
        if ev is not None:
            ev.set()
        return True


def job_keys() -> list[tuple[str, str]]:
    with JOBS_LOCK:
        return list(_JOBS)


def get_job_by_key(key: tuple[str, str]) -> dict | None:
    with JOBS_LOCK:
        j = _JOBS.get(key)
        return dict(j) if j else None


# -------------------------------------------------------- 兼容老调用 -------
# 老代码直接 import LAST_CODE / VIEW_BASE / JOBS 读写。给它们一个按 key 的映射外观，
# 键仍是 (session, task) 二元组；单会话调用方传 ("", task) 即可。
class _LegacyCode(dict):
    def __setitem__(self, k, v):  # type: ignore[override]
        if isinstance(k, tuple):
            with _STATE_LOCK:
                _LAST_CODE[k] = v
        else:  # 老式 key=task_id
            with _STATE_LOCK:
                _LAST_CODE[("", k)] = v

    def __getitem__(self, k):  # type: ignore[override]
        with _STATE_LOCK:
            if isinstance(k, tuple):
                return _LAST_CODE[k]
            return _LAST_CODE[("", k)]

    def get(self, k, default=None):  # type: ignore[override]
        with _STATE_LOCK:
            if isinstance(k, tuple):
                return _LAST_CODE.get(k, default)
            return _LAST_CODE.get(("", k), default)

    def pop(self, k, *a):  # type: ignore[override]
        with _STATE_LOCK:
            if isinstance(k, tuple):
                return _LAST_CODE.pop(k, *a)
            return _LAST_CODE.pop(("", k), *a)


LAST_CODE = _LegacyCode()
VIEW_BASE = _VIEW_BASE
JOBS = _JOBS

# 常驻事件循环：每个请求新建 loop 会让 httpx 的 AsyncClient 在 loop 关闭后才 GC，
# 触发大量 "Event loop is closed" 噪音。这里复用同一个 loop。
LOOP = asyncio.new_event_loop()
_LOOP_THREAD = threading.Thread(target=LOOP.run_forever, daemon=True)
_LOOP_THREAD.start()


def run_async(coro):
    """在常驻 loop 上跑协程并阻塞等待结果。"""
    return asyncio.run_coroutine_threadsafe(coro, LOOP).result()
