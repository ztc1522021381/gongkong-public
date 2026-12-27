"""Open-shell licensing protocol and exception definitions (Layer 0: kernel, MIT).

Zero upward dependencies. Defines the contract shared by the MIT shell and the
optional proprietary ``gk_pro`` binary extension package.
"""

from __future__ import annotations

from dataclasses import dataclass, field


class LicenseRequiredError(PermissionError):
    """Raised when a commercial module lacks a valid license or matching binary."""

    def __init__(
        self,
        module_id: str,
        reason: str = "missing_license",
        message: str | None = None,
    ) -> None:
        self.module_id = str(module_id or "")
        self.reason = str(reason or "missing_license")
        super().__init__(
            message or f"功能模块 '{self.module_id}' 需要有效的 gongkong 商业授权（原因：{self.reason}）。"
        )


@dataclass(frozen=True)
class LicenseStatus:
    valid: bool
    mode: str  # "licensed" | "community" | "expired" | "invalid" | "abi_mismatch"
    tier: str = "community"
    customer: str = ""
    modules: tuple[str, ...] = field(default_factory=tuple)
    expires_at: str | None = None
    reason: str = ""

    def to_public_dict(self) -> dict[str, object]:
        """Redacted summary for ``/api/capabilities`` (never exposes signatures or HW hashes)."""
        return {
            "valid": bool(self.valid),
            "mode": str(self.mode),
            "tier": str(self.tier),
            "customer": str(self.customer) if self.valid else "",
            "modules": list(self.modules) if self.valid else [],
            "expires_at": self.expires_at,
            "reason": str(self.reason),
        }


def get_license_status() -> LicenseStatus:
    """Query ``gk_pro.capabilities`` lazily; degrade gracefully when unavailable."""
    try:
        from gk_pro import capabilities as pro_caps
    except ImportError:
        return LicenseStatus(valid=False, mode="community", reason="pro_module_unavailable")
    return pro_caps.get_license_status()
