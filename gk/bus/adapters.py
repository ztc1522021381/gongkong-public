"""Unified external software adapter bus aligned with mother plan D1-D4 & G1/G2 (Layer 2: bus).

Single security & lifecycle source of truth:
  - D1: Integrates ``gk.kernel.scope.Scope`` (``on_dispose()`` LIFO cleanup) and
    canonical ``ROLLBACK_CLASSES`` (``auto_cleanup`` / ``manual_recovery`` / ``irreversible``).
  - D2: Approvals, audit callback, and Kill Switch are injected by Layer 5 shell;
    missing approval service on L2 actions fails closed.
  - D3: Maps ``L0_READ`` / ``L1_WORKSPACE_WRITE`` / ``L2_HARDWARE_MUTATE`` directly onto
    ``policy.classify_tool_effects()``, validates ``rollback`` & ``timeout_s``, and
    auto-computes SHA-256 for returned file artifacts. Also exposes
    ``register_on_toolbox()`` to mount adapter actions onto ``gk.bus.tools.BaseToolBox``.
  - D4: Enforces ``binary_sha256`` hash lock when configured on an adapter entry.
  - G2: Supports in-memory Kill Switch that immediately blocks all L2 hardware mutations.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import urlparse

import policy
from gk.bus.tools import BaseToolBox, Tool, ToolResult
from gk.kernel.scope import ROLLBACK_CLASSES, Scope

RiskLevel = Literal["L0_READ", "L1_WORKSPACE_WRITE", "L2_HARDWARE_MUTATE"]
SlotType = Literal["build", "debug_flash", "instrument", "eda_board"]
TransportType = Literal["cli", "mcp", "bridge_local"]

_RISK_RANK: dict[RiskLevel, int] = {
    "L0_READ": 0,
    "L1_WORKSPACE_WRITE": 1,
    "L2_HARDWARE_MUTATE": 2,
}

_ROLLBACK_ALIASES: dict[str, str] = {
    "auto_clean": "auto_cleanup",
    "manual_restore": "manual_recovery",
}

_MAX_READ_MEM_BYTES = 65536
_SAFE_READ_MEM_RANGES: tuple[tuple[int, int], ...] = (
    (0x0800_0000, 0x08FF_FFFF),  # STM32 main Flash
    (0x2000_0000, 0x3FFF_FFFF),  # Cortex-M SRAM region
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
_PATH_PARAM_KEYS = (
    "project_path",
    "uvprojx_path",
    "ioc_path",
    "aml_path",
    "netlist_path",
    "bom_path",
    "out_dir",
    "src_dir",
    "path",
)


def normalize_rollback(value: str) -> str:
    raw = str(value or "auto_cleanup").strip().lower()
    norm = _ROLLBACK_ALIASES.get(raw, raw)
    if norm not in ROLLBACK_CLASSES:
        raise ValueError(f"非法 rollback 枚举：{value!r}（仅允许 {ROLLBACK_CLASSES}）")
    return norm


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class ActionSpec:
    name: str
    risk: RiskLevel
    description: str
    requires_approval: bool = False
    requires_physical_safety: bool = False
    requires_bridge: bool = False
    rollback: str = "auto_cleanup"
    timeout_s: float = 60.0

    def __post_init__(self) -> None:
        norm = normalize_rollback(self.rollback)
        object.__setattr__(self, "rollback", norm)
        if float(self.timeout_s) <= 0:
            raise ValueError(f"动作 {self.name!r} 的 timeout_s 必须为正数")


@dataclass(frozen=True)
class AdapterResult:
    ok: bool
    adapter_id: str
    action: str
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    artifacts: list[str] = field(default_factory=list)
    artifact_hashes: dict[str, str] = field(default_factory=dict)
    error_code: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "adapter_id": self.adapter_id,
            "action": self.action,
            "summary": self.summary,
            "data": self.data,
            "artifacts": self.artifacts,
            "artifact_hashes": self.artifact_hashes,
            "error_code": self.error_code,
        }


@runtime_checkable
class ExternalToolAdapter(Protocol):
    adapter_id: str
    slot: SlotType
    transport: TransportType
    license: str

    def health(self) -> dict[str, Any]: ...

    def actions(self) -> list[ActionSpec]: ...

    def invoke(self, action: str, params: dict[str, Any], ctx: Any) -> AdapterResult: ...


def effective_risk(spec: ActionSpec, params: dict[str, Any] | None = None) -> RiskLevel:
    """Compute effective risk by taking the stricter of ``spec.risk`` and ``policy.classify_tool_effects()``."""
    effects = policy.classify_tool_effects(spec.name, spec.description)
    pol_risk: RiskLevel
    if policy.EFFECT_WRITE_DEVICE in effects or policy.EFFECT_EXEC_HOST in effects or policy.EFFECT_DESKTOP in effects:
        pol_risk = "L2_HARDWARE_MUTATE"
    elif policy.EFFECT_WRITE_HOST in effects:
        pol_risk = "L1_WORKSPACE_WRITE"
    elif policy.is_effect_auto_allowed(effects):
        pol_risk = "L0_READ"
    else:
        pol_risk = "L2_HARDWARE_MUTATE"

    chosen: RiskLevel = spec.risk if _RISK_RANK[spec.risk] >= _RISK_RANK[pol_risk] else pol_risk

    if spec.name.strip().lower() == "debug.read_mem" and params:
        raw_addr = str(params.get("addr") or "").strip()
        if not policy.HEX_ADDR_RE.fullmatch(raw_addr):
            return "L2_HARDWARE_MUTATE"
        addr = int(raw_addr, 16)
        size = int(params.get("size") or 0)
        if size <= 0 or size > _MAX_READ_MEM_BYTES:
            return "L2_HARDWARE_MUTATE"
        end = addr + size - 1
        in_safe = any(lo <= addr and end <= hi for lo, hi in _SAFE_READ_MEM_RANGES)
        if not in_safe:
            return "L2_HARDWARE_MUTATE"
        if _RISK_RANK[chosen] > _RISK_RANK["L0_READ"] and spec.risk == "L0_READ":
            return "L0_READ"
    return chosen


def validate_allowed_path(raw_path: str, allowed_roots: list[str], *, for_write: bool = False) -> Path:
    """Ensure ``raw_path`` stays strictly inside ``allowed_roots`` and avoids forbidden governance files."""
    roots = [Path(r).expanduser().resolve() for r in (allowed_roots or []) if str(r).strip()]
    if not roots:
        raise PermissionError("未配置授权工程目录（allowed_roots 为空），拒绝访问外部路径")
    s = str(raw_path or "").strip()
    if not s:
        raise ValueError("路径不能为空")
    p = Path(s).expanduser()
    resolved = (roots[0] / p).resolve() if not p.is_absolute() else p.resolve()
    if not any(resolved == rt or resolved.is_relative_to(rt) for rt in roots):
        raise PermissionError(f"路径越界（不在 allowed_roots 内）：{resolved}")
    if for_write:
        name_low = resolved.name.lower()
        if name_low in policy.EMBEDDED_FORBIDDEN_FILENAMES:
            raise PermissionError(f"安全门禁拒绝修改受保护文件：{resolved.name}")
        if "config" in {part.lower() for part in resolved.parts} and resolved.suffix.lower() == ".json":
            raise PermissionError(f"安全门禁拒绝修改配置文件：{resolved}")
    return resolved


def validate_local_bridge_request(
    headers: dict[str, str],
    host_header: str,
    expected_token: str,
    *,
    token_header: str = "X-Bridge-Token",
) -> None:
    """Validate local EDA bridge requests: loopback Host, optional Origin match, constant-time token."""
    raw_host = (host_header or "").strip().lower()
    if raw_host.startswith("["):
        end = raw_host.find("]")
        bare_host = raw_host[: end + 1] if end > 0 else raw_host
    else:
        bare_host = raw_host.split(":", 1)[0]
    if bare_host not in _LOOPBACK_HOSTS:
        raise PermissionError(f"本地桥接拒绝非本机 Host：{host_header[:80]!r}")

    origin = (headers.get("Origin") or headers.get("origin") or "").strip()
    if origin:
        if origin == "null":
            raise PermissionError("本地桥接拒绝 null Origin")
        o_host = (urlparse(origin).hostname or "").lower()
        if o_host not in _LOOPBACK_HOSTS:
            raise PermissionError(f"本地桥接拒绝非本机 Origin：{origin[:80]!r}")

    tok = (expected_token or "").strip()
    if not tok:
        raise PermissionError("本地桥接未配置鉴权令牌，拒绝请求")
    supplied = ""
    for k, v in (headers or {}).items():
        if k.lower() == token_header.lower():
            supplied = str(v or "").strip()
            break
    if not hmac.compare_digest(supplied, tok):
        raise PermissionError("本地桥接令牌无效")


def load_adapters_config(config_path: Path) -> dict[str, Any]:
    """Load ``config/embedded_adapters.json`` with fail-closed defaults."""
    p = Path(config_path)
    default: dict[str, Any] = {"strict_lock": True, "allowed_roots": [], "adapters": {}}
    if not p.is_file():
        return default
    raw = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return default
    return {
        "strict_lock": bool(raw.get("strict_lock", True)),
        "allowed_roots": [str(r) for r in (raw.get("allowed_roots") or []) if str(r).strip()],
        "adapters": dict(raw.get("adapters") or {}) if isinstance(raw.get("adapters"), dict) else {},
    }


def _attach_artifact_hashes(res: AdapterResult) -> AdapterResult:
    if not res.artifacts or res.artifact_hashes:
        return res
    hashes: dict[str, str] = {}
    for art in res.artifacts:
        try:
            digest = _sha256_file(Path(art))
        except OSError:
            digest = None
        if digest:
            hashes[str(art)] = digest
    return replace(res, artifact_hashes=hashes) if hashes else res


class AdapterRegistry:
    """Slot-indexed registry with unified D1-D4 & G2 gatekeeper."""

    def __init__(
        self,
        *,
        allowed_roots: list[str] | None = None,
        adapter_configs: dict[str, dict[str, Any]] | None = None,
        kill_switch_fn: Callable[[], bool] | None = None,
        strict_lock: bool = True,
    ):
        self._adapters: dict[str, ExternalToolAdapter] = {}
        self.allowed_roots: list[str] = list(allowed_roots or [])
        self.adapter_configs: dict[str, dict[str, Any]] = dict(adapter_configs or {})
        self._kill_switch_fn = kill_switch_fn
        self._strict_lock = bool(strict_lock)
        self._killed = False
        self._kill_reason = ""
        self._active_procs: set[Any] = set()
        self._lock = threading.Lock()

    def register_active_process(self, proc: Any) -> None:
        with self._lock:
            self._active_procs.add(proc)

    def unregister_active_process(self, proc: Any) -> None:
        with self._lock:
            self._active_procs.discard(proc)

    def is_killed(self) -> bool:
        with self._lock:
            local = self._killed
        ext = bool(self._kill_switch_fn()) if self._kill_switch_fn is not None else False
        return local or ext

    def engage_kill_switch(self, reason: str = "operator_estop") -> int:
        """G2: Latch kill switch, block all L2 mutations, and terminate tracked in-flight processes."""
        with self._lock:
            self._killed = True
            self._kill_reason = str(reason or "operator_estop")
            procs = list(self._active_procs)
            self._active_procs.clear()
        terminated = 0
        for proc in procs:
            term = getattr(proc, "terminate", None)
            if callable(term):
                try:
                    term()
                    terminated += 1
                except OSError:
                    continue
        return terminated

    def register(self, adapter: ExternalToolAdapter) -> None:
        if not isinstance(adapter, ExternalToolAdapter):
            raise TypeError(f"适配器 {adapter!r} 未实现 ExternalToolAdapter 协议")
        self._adapters[adapter.adapter_id] = adapter

    def get(self, adapter_id: str) -> ExternalToolAdapter | None:
        return self._adapters.get(str(adapter_id or "").strip())

    def list_all(self) -> list[ExternalToolAdapter]:
        return list(self._adapters.values())

    def list_by_slot(self, slot: SlotType) -> list[ExternalToolAdapter]:
        return [a for a in self._adapters.values() if a.slot == slot]

    def _is_enabled(self, adapter_id: str) -> bool:
        if not self.adapter_configs:
            return True
        cfg = self.adapter_configs.get(adapter_id)
        if cfg is None:
            return False
        return bool(cfg.get("enabled", False))

    def _verify_binary_hash_lock(self, adapter_id: str) -> tuple[str, str] | None:
        """D4: Enforce ``version`` and ``binary_sha256`` lock under strict mode (default ON)."""
        if not self.adapter_configs or adapter_id not in self.adapter_configs:
            return None
        cfg = self.adapter_configs.get(adapter_id) or {}
        if self._strict_lock and not str(cfg.get("version") or "").strip():
            return (
                "version_lock_missing",
                f"适配器 {adapter_id} 未声明 version 版本锁（D4 严格模式下拒绝未锁定版本的外部适配器）",
            )
        want = str(cfg.get("binary_sha256") or "").strip().lower()
        bin_path = str(cfg.get("binary") or "").strip()
        if self._strict_lock and bin_path and not want:
            return (
                "binary_hash_mismatch",
                f"适配器 {adapter_id} 已配置 binary 但缺少 binary_sha256 哈希锁",
            )
        if not want:
            return None
        if len(want) != 64 or not all(ch in "0123456789abcdef" for ch in want):
            return (
                "binary_hash_mismatch",
                f"适配器 {adapter_id} 配置的 binary_sha256 格式非法（须为 64 位十六进制）",
            )
        if not bin_path:
            return (
                "binary_hash_mismatch",
                f"适配器 {adapter_id} 已声明 binary_sha256 但未配置 binary 路径",
            )
        actual = _sha256_file(Path(bin_path))
        if actual is None:
            return (
                "binary_hash_mismatch",
                f"适配器 {adapter_id} 锁定的可执行文件不存在：{bin_path}",
            )
        if not hmac.compare_digest(actual.lower(), want):
            return (
                "binary_hash_mismatch",
                f"适配器 {adapter_id} 可执行文件哈希不匹配（期望 {want[:12]}…，实际 {actual[:12]}…）",
            )
        return None

    def health_all(self) -> list[dict[str, Any]]:
        killed = self.is_killed()
        out: list[dict[str, Any]] = []
        for a in self._adapters.values():
            enabled = self._is_enabled(a.adapter_id)
            cfg = self.adapter_configs.get(a.adapter_id) or {}
            try:
                h = dict(a.health() or {})
            except Exception as exc:  # noqa: BLE001
                h = {"available": False, "error": f"{type(exc).__name__}: {exc}"}
            if killed:
                h["kill_switch_active"] = True
            lock_res = self._verify_binary_hash_lock(a.adapter_id) if enabled else None
            if lock_res:
                h["binary_lock_ok"] = False
                h["binary_lock_code"] = lock_res[0]
                h["binary_lock_error"] = lock_res[1]
            elif cfg.get("binary_sha256") or (self._strict_lock and cfg.get("version")):
                h["binary_lock_ok"] = True
            acts = [
                {
                    "name": s.name,
                    "risk": effective_risk(s),
                    "rollback": s.rollback,
                    "timeout_s": s.timeout_s,
                    "description": s.description,
                    "requires_approval": s.requires_approval or effective_risk(s) == "L2_HARDWARE_MUTATE",
                    "requires_physical_safety": s.requires_physical_safety or effective_risk(s) == "L2_HARDWARE_MUTATE",
                }
                for s in a.actions()
            ]
            out.append(
                {
                    "adapter_id": a.adapter_id,
                    "slot": a.slot,
                    "transport": a.transport,
                    "version": str(cfg.get("version") or ""),
                    "license": a.license,
                    "enabled": enabled,
                    "health": h,
                    "actions": acts,
                }
            )
        return out

    def invoke(
        self,
        adapter_id: str,
        action_name: str,
        params: dict[str, Any] | None,
        ctx: Any,
        *,
        approvals: Any = None,
        scope: Scope | None = None,
    ) -> AdapterResult:
        aid = str(adapter_id or "").strip()
        act_name = str(action_name or "").strip()
        p = dict(params or {})

        adapter = self._adapters.get(aid)
        if adapter is None:
            return AdapterResult(False, aid, act_name, f"未注册的适配器：{aid}", error_code="adapter_not_found")
        if not self._is_enabled(aid):
            return AdapterResult(False, aid, act_name, f"适配器未启用：{aid}", error_code="adapter_disabled")

        # D4 version & binary hash lock verification
        lock_res = self._verify_binary_hash_lock(aid)
        if lock_res:
            return AdapterResult(False, aid, act_name, lock_res[1], error_code=lock_res[0])

        spec = next((s for s in adapter.actions() if s.name == act_name), None)
        if spec is None:
            return AdapterResult(
                False, aid, act_name, f"适配器 {aid} 不支持动作：{act_name}", error_code="action_not_found"
            )

        # Local bridge transport guard: enforce ONLY when action actually requires the bridge (P0-1)
        cfg = self.adapter_configs.get(aid) or {}
        if adapter.transport == "bridge_local" and spec.requires_bridge:
            host = str(cfg.get("host") or "127.0.0.1").strip().lower()
            if host not in _LOOPBACK_HOSTS:
                return AdapterResult(
                    False, aid, act_name, f"本地桥接禁止绑定非本机地址：{host}", error_code="bridge_host_denied"
                )
            tok_env = str(cfg.get("token_env") or "").strip()
            if not tok_env or not (os.environ.get(tok_env) or "").strip():
                return AdapterResult(
                    False,
                    aid,
                    act_name,
                    f"本地桥接缺少鉴权令牌环境变量：{tok_env or '(unset)'}",
                    error_code="bridge_token_missing",
                )

        risk = effective_risk(spec, p)

        # G2 Kill Switch blocks ALL L2 hardware mutations immediately
        if (risk == "L2_HARDWARE_MUTATE" or spec.requires_approval) and self.is_killed():
            return AdapterResult(
                False,
                aid,
                act_name,
                f"真机一键急停（Kill Switch）已触发（{self._kill_reason or 'active'}），拒绝执行一切 L2 硬件操作",
                error_code="kill_switch_active",
            )

        # Path allowlist check
        roots = self.allowed_roots
        for k in _PATH_PARAM_KEYS:
            val = p.get(k)
            if isinstance(val, str) and val.strip():
                try:
                    validate_allowed_path(val, roots, for_write=(risk != "L0_READ"))
                except (PermissionError, ValueError) as exc:
                    return AdapterResult(False, aid, act_name, str(exc), error_code="path_denied")

        # Probe serial validation
        ps = p.get("probe_serial")
        if isinstance(ps, str) and ps.strip() and not policy.PROBE_SERIAL_RE.fullmatch(ps.strip()):
            return AdapterResult(False, aid, act_name, f"非法的探针序列号：{ps!r}", error_code="invalid_probe_serial")

        # D2 L2 approval gate (fail-closed)
        eff_approvals = approvals if approvals is not None else getattr(ctx, "approvals", None)
        approval_ticket: dict[str, Any] | None = None
        approval_tid = str(getattr(ctx, "tenant_id", "default") or "default")
        approval_uid = str(getattr(ctx, "user_id", "agent") or "agent")
        if risk == "L2_HARDWARE_MUTATE" or spec.requires_approval:
            if eff_approvals is None:
                return AdapterResult(
                    False,
                    aid,
                    act_name,
                    f"动作 {act_name} 属于 L2 高危操作，未注入审批服务，已拒绝执行",
                    error_code="approval_required",
                )
            if act_name == "debug.flash":
                fw_raw = str(p.get("firmware_path") or p.get("path") or "").strip()
                if not fw_raw:
                    return AdapterResult(
                        False, aid, act_name, "烧录动作必须提供 firmware_path", error_code="missing_firmware"
                    )
                try:
                    fw_path = validate_allowed_path(fw_raw, roots, for_write=False)
                except (PermissionError, ValueError) as exc:
                    return AdapterResult(False, aid, act_name, str(exc), error_code="path_denied")
                approved, ticket = eff_approvals.consume_or_request(
                    tenant_id=approval_tid,
                    action=act_name,
                    target_path=fw_path,
                    probe_serial=str(ps or "").strip(),
                    load_addr=str(p.get("load_addr") or "").strip(),
                    expected_chip_id=str(p.get("expected_chip") or "").strip(),
                    requested_by=approval_uid,
                )
            else:
                public_payload = {k: v for k, v in p.items() if not str(k).startswith("_")}
                approved, ticket = eff_approvals.consume_or_request_action(
                    tenant_id=approval_tid,
                    action=f"{aid}:{act_name}",
                    payload_desc=f"{aid}:{act_name}",
                    payload_obj=public_payload,
                    requested_by=approval_uid,
                )
            if not approved:
                return AdapterResult(
                    False,
                    aid,
                    act_name,
                    f"需要人工审批（审批单 {ticket.get('id', '')}，须核验 view_sha256 与物理安全态）",
                    data={"status": "pending_approval", "approval": ticket},
                    error_code="approval_required",
                )
            approval_ticket = ticket if isinstance(ticket, dict) else None
            p["_approval_ticket"] = ticket

        # Share host-level probe_lock from approvals service when available
        if eff_approvals is not None and hasattr(eff_approvals, "probe_lock"):
            p["_probe_lock_factory"] = lambda serial: eff_approvals.probe_lock(serial, tenant_id=approval_tid)

        # D1 Scope lifecycle management + P0-2 guaranteed D2 record_result()
        owns_scope = scope is None and getattr(ctx, "scope", None) is None
        eff_scope = scope or getattr(ctx, "scope", None) or Scope(f"adapter:{aid}:{act_name}")
        p["_scope"] = eff_scope
        res: AdapterResult | None = None
        exc_note = ""
        try:
            res = adapter.invoke(act_name, p, ctx)
            res = _attach_artifact_hashes(res)
            return res
        except Exception as exc:
            exc_note = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            if approval_ticket is not None and approval_ticket.get("id") and eff_approvals is not None:
                rec_fn = getattr(eff_approvals, "record_result", None)
                if callable(rec_fn):
                    ok_flag = bool(res.ok) if res is not None else False
                    note = (res.summary or res.error_code) if res is not None else exc_note
                    rec_fn(str(approval_ticket["id"]), approval_tid, approval_uid, ok_flag, str(note)[:200])
            if owns_scope:
                eff_scope.dispose()

    def register_on_toolbox(
        self,
        toolbox: BaseToolBox,
        ctx: Any,
        *,
        approvals: Any = None,
        only_enabled: bool = True,
    ) -> list[str]:
        """D3: Mount adapter actions as standard ``Tool`` entries onto ``gk.bus.tools.BaseToolBox``."""
        registered: list[str] = []
        for a in self._adapters.values():
            if only_enabled and not self._is_enabled(a.adapter_id):
                continue
            for spec in a.actions():
                tname = f"{a.adapter_id}.{spec.name}"

                def _make_fn(_aid: str, _act: str):
                    def _call(**kwargs: Any) -> ToolResult:
                        r = self.invoke(_aid, _act, kwargs, ctx, approvals=approvals)
                        return ToolResult(r.ok, r.summary, r.to_dict())

                    return _call

                tool = Tool(
                    name=tname,
                    description=f"[{spec.risk} | rollback={spec.rollback}] {spec.description}",
                    parameters={"type": "object", "properties": {}, "additionalProperties": True},
                    fn=_make_fn(a.adapter_id, spec.name),
                )
                if toolbox.register(tool):
                    registered.append(tname)
        return registered
