"""Outbound notification bus for approvals, run finishes, and audit alerts (Layer 2: bus).

Zero upward dependencies on ``webapp/``. Supports:
  - Generic JSON webhooks
  - WeCom (企业微信), DingTalk (钉钉), and Feishu (飞书) bot webhooks
  - HTTPS-only enforcement (except localhost / 127.0.0.1 for local testing)
  - Future mobile App Push providers can implement the ``Notifier`` Protocol cleanly.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class NotifyEvent:
    kind: str  # "approval.created" | "run.finished" | "audit.alert"
    title: str
    body: str
    tenant_id: str = "default"
    run_id: str = ""
    approval_id: str = ""
    view_sha256: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


class Notifier(Protocol):
    def send(self, event: NotifyEvent) -> dict[str, Any]: ...


def validate_webhook_url(url: str) -> str:
    clean = str(url or "").strip()
    if not clean:
        raise ValueError("Webhook URL 不能为空")
    parsed = urllib.parse.urlparse(clean)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https" and host:
        return clean
    if scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return clean
    raise ValueError("Webhook URL 仅支持 https://（本机调试除外）")


def format_webhook_payload(event: NotifyEvent, *, provider: str = "generic") -> dict[str, Any]:
    """Format a ``NotifyEvent`` into provider-specific webhook JSON."""
    prov = (provider or "generic").strip().lower()
    text_lines = [f"[{event.title}]", event.body]
    if event.approval_id:
        text_lines.append(f"审批单: {event.approval_id}")
    if event.view_sha256:
        text_lines.append(f"核验指纹: {event.view_sha256[:16]}")
    if event.run_id:
        text_lines.append(f"运行ID: {event.run_id}")
    full_text = "\n".join(text_lines)

    if prov == "wecom":
        return {"msgtype": "text", "text": {"content": full_text}}
    if prov == "dingtalk":
        return {"msgtype": "text", "text": {"content": full_text}}
    if prov == "feishu":
        return {"msg_type": "text", "content": {"text": full_text}}
    return {
        "event": event.kind,
        "title": event.title,
        "body": event.body,
        "tenant_id": event.tenant_id,
        "run_id": event.run_id,
        "approval_id": event.approval_id,
        "view_sha256": event.view_sha256,
        "extra": dict(event.extra),
    }


class WebhookNotifier:
    """HTTPS webhook notifier with strict scheme checks and bounded timeouts."""

    def __init__(self, url: str, *, provider: str = "generic", timeout_s: float = 5.0):
        self.url = validate_webhook_url(url)
        self.provider = (provider or "generic").strip().lower()
        self.timeout_s = max(0.5, float(timeout_s))

    def send(self, event: NotifyEvent) -> dict[str, Any]:
        payload = format_webhook_payload(event, provider=self.provider)
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            self.url,
            data=data,
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:  # noqa: S310
                status = int(getattr(resp, "status", 200))
                return {"ok": 200 <= status < 300, "status": status, "provider": self.provider}
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            return {"ok": False, "error": f"{type(exc).__name__}", "provider": self.provider}


def notifier_from_env() -> WebhookNotifier | None:
    url = (os.environ.get("GK_NOTIFY_WEBHOOK_URL") or "").strip()
    if not url:
        return None
    provider = (os.environ.get("GK_NOTIFY_PROVIDER") or "generic").strip().lower()
    return WebhookNotifier(url, provider=provider)
