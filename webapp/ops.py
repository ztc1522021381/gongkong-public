"""运维状态摘要、告警 Webhook（MIT 外壳）与企业加密备份/归档薄代理桩（转发至 ``gk_pro.ops_enterprise``）。"""

from __future__ import annotations

import os
import shutil
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from gk.bus import notify as _notify
from gk.kernel.licensing import LicenseRequiredError

from . import identity as _identity

ROOT = Path(__file__).resolve().parent.parent
MODULE_ID = "enterprise_gov"
MAGIC_V1 = b"GKBK1"
MAGIC_V2 = b"GKBK2"
_MIN_KEY_LEN = 12
_ALERT_LOCK = threading.Lock()
_LAST_ALERT_TS: dict[str, float] = {}


def _load_enterprise():
    try:
        from gk_pro import _license, ops_enterprise as _impl
    except ImportError as exc:
        raise LicenseRequiredError(
            MODULE_ID,
            reason="abi_mismatch_or_missing",
            message=(
                "企业加密备份、恢复与不可变审计归档属于商业扩展模块（gk_pro）。"
                "当前环境未安装匹配的 Python 3.13 编译二进制，请联系版权方获取授权发行包。"
            ),
        ) from exc
    _license.require_module(MODULE_ID)
    return _impl


def _positive_int(name: str, default: int, *, lo: int = 1, hi: int = 100_000) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return max(lo, min(hi, int(raw)))
    except ValueError:
        return default


def backup_key_from_env() -> str:
    raw = os.environ.get("GK_BACKUP_KEY") or ""
    if not raw:
        return ""
    if len(raw) < _MIN_KEY_LEN:
        raise ValueError(f"GK_BACKUP_KEY 长度至少 {_MIN_KEY_LEN} 位（或留空以禁用加密）")
    return raw


def backup_dir_from_env() -> Path:
    raw = (os.environ.get("GK_BACKUP_DIR") or "").strip()
    return Path(raw) if raw else (ROOT / "out" / "backups")


def audit_archive_dir_from_env() -> Path:
    raw = (os.environ.get("GK_AUDIT_ARCHIVE_DIR") or "").strip()
    return Path(raw) if raw else (ROOT / "out" / "audit_archive")


def _disk_free_mb(path: Path) -> int:
    target = path if path.exists() else (path.parent if path.parent.exists() else ROOT)
    usage = shutil.disk_usage(str(target))
    return int(usage.free // (1024 * 1024))


def _infer_provider(url: str) -> str:
    explicit = (os.environ.get("GK_ALERT_PROVIDER") or "").strip().lower()
    if explicit in ("generic", "wecom", "dingtalk", "feishu"):
        return explicit
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if "qyapi.weixin.qq.com" in host:
        return "wecom"
    if "oapi.dingtalk.com" in host:
        return "dingtalk"
    if "feishu.cn" in host or "larksuite.com" in host:
        return "feishu"
    return "generic"


def send_alert(
    kind: str,
    title: str,
    body: str,
    *,
    force: bool = False,
    webhook_url: str | None = None,
    repeat_min: int | None = None,
    notifier: Any = None,
) -> dict[str, Any]:
    """发送运维告警（按 kind 冷却去重，绝不包含业务数据或密钥）。"""
    url = (os.environ.get("GK_ALERT_WEBHOOK") or "").strip() if webhook_url is None else webhook_url.strip()
    if notifier is None and not url:
        return {"ok": False, "skipped": True, "reason": "webhook_not_configured"}
    cd_min = _positive_int("GK_ALERT_REPEAT_MIN", 360) if repeat_min is None else max(0, int(repeat_min))
    now = time.time()
    with _ALERT_LOCK:
        last = _LAST_ALERT_TS.get(kind, 0.0)
        if not force and cd_min > 0 and last > 0 and (now - last) < cd_min * 60:
            return {"ok": True, "skipped": True, "reason": "cooldown"}
        _LAST_ALERT_TS[kind] = now

    try:
        eff_notifier = notifier or _notify.WebhookNotifier(url, provider=_infer_provider(url), timeout_s=5.0)
        ev = _notify.NotifyEvent(
            kind=kind,
            title=f"工控工作台 · {title}",
            body=str(body)[:500],
            tenant_id="system",
        )
        res = eff_notifier.send(ev)
        if not res.get("ok"):
            with _ALERT_LOCK:
                _LAST_ALERT_TS.pop(kind, None)
        return res
    except Exception as exc:  # noqa: BLE001
        with _ALERT_LOCK:
            _LAST_ALERT_TS.pop(kind, None)
        sys.stderr.write(f"[ops] 告警发送失败 ({kind}): {type(exc).__name__}: {exc}\n")
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def encrypt_bytes(plaintext: bytes, key: str) -> bytes:
    return _load_enterprise().encrypt_bytes(plaintext, key)


def decrypt_bytes(blob: bytes, key: str) -> bytes:
    return _load_enterprise().decrypt_bytes(blob, key)


def restore_backup(backup_path: Path, target_db_path: Path, *, key: str | None = None) -> dict[str, Any]:
    eff_key = backup_key_from_env() if key is None else key
    return _load_enterprise().restore_backup(backup_path, target_db_path, key=eff_key)


def create_backup(
    db_path: Path | None = None,
    *,
    out_dir: Path | None = None,
    keep: int | None = None,
    key: str | None = None,
) -> dict[str, Any]:
    src_path = Path(db_path) if db_path is not None else _identity.DB_PATH
    target_dir = Path(out_dir) if out_dir is not None else backup_dir_from_env()
    eff_keep = _positive_int("GK_BACKUP_KEEP", 14, lo=1, hi=365) if keep is None else max(1, int(keep))
    eff_key = backup_key_from_env() if key is None else key
    min_free = _positive_int("GK_MIN_FREE_DISK_MB", 200, lo=32, hi=100_000)
    return _load_enterprise().create_backup(
        src_path,
        out_dir=target_dir,
        keep=eff_keep,
        key=eff_key,
        min_free_mb=min_free,
        alert_fn=send_alert,
    )


def archive_daily_audit(*, archive_dir: Path | None = None, db_path: Path | None = None) -> dict[str, Any]:
    eff_dir = Path(archive_dir) if archive_dir is not None else audit_archive_dir_from_env()
    eff_db = Path(db_path) if db_path is not None else _identity.DB_PATH
    return _load_enterprise().archive_daily_audit(
        archive_dir=eff_dir,
        db_path=eff_db,
        alert_fn=send_alert,
    )


def ops_status() -> dict[str, Any]:
    """管理员只读运维状态摘要（留于 MIT 外壳，不回传任何密钥或 Webhook URL 原文）。"""
    bdir = backup_dir_from_env()
    adir = audit_archive_dir_from_env()
    min_free = _positive_int("GK_MIN_FREE_DISK_MB", 200, lo=32, hi=100_000)
    baks = []
    if bdir.is_dir():
        baks = sorted(
            [p for p in bdir.iterdir() if p.is_file() and (p.name.endswith(".db") or p.name.endswith(".db.enc"))],
            key=lambda p: p.stat().st_mtime,
            reverse=True,
        )
    csvs = []
    if adir.is_dir():
        csvs = sorted(
            [p for p in adir.iterdir() if p.is_file() and p.name.startswith("audit_") and p.name.endswith(".csv")],
            key=lambda p: p.name,
            reverse=True,
        )
    key_err = ""
    key_ok = False
    try:
        key_ok = bool(backup_key_from_env())
    except ValueError as exc:
        key_err = str(exc)

    free_mb = _disk_free_mb(bdir)
    return {
        "ok": True,
        "backup": {
            "count": len(baks),
            "latest": baks[0].name if baks else None,
            "latest_size_bytes": baks[0].stat().st_size if baks else 0,
            "encrypted_enabled": key_ok,
            "key_error": key_err,
            "interval_min": _positive_int("GK_BACKUP_INTERVAL_MIN", 30, lo=1, hi=1440),
            "keep": _positive_int("GK_BACKUP_KEEP", 14, lo=1, hi=365),
        },
        "audit_archive": {
            "daily_count": len(csvs),
            "latest_file": csvs[0].name if csvs else None,
        },
        "disk": {
            "free_mb": free_mb,
            "min_free_mb": min_free,
            "low_disk": free_mb < min_free,
        },
        "alert": {
            "webhook_configured": bool((os.environ.get("GK_ALERT_WEBHOOK") or "").strip()),
            "repeat_min": _positive_int("GK_ALERT_REPEAT_MIN", 360, lo=1, hi=10080),
        },
    }


def run_ops_cycle() -> dict[str, Any]:
    """后台定时任务单次执行：备份 + 往日审计不可变归档（未授权时优雅跳过）。"""
    out: dict[str, Any] = {}
    for key_name, fn in (("backup", create_backup), ("archive", archive_daily_audit)):
        try:
            out[key_name] = fn()
        except LicenseRequiredError as exc:
            out[key_name] = {"ok": False, "skipped": True, "reason": exc.reason, "module_id": exc.module_id}
        except Exception as exc:  # noqa: BLE001
            out[key_name] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            sys.stderr.write(f"[ops] 定时 {key_name} 失败：{type(exc).__name__}: {exc}\n")
    return out
