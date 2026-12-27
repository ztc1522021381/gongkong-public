"""Thin MIT proxy stub for formal A4 PLC acceptance PDF exporter (forwards to ``gk_pro``)."""

from __future__ import annotations

from typing import Any

from gk.kernel.licensing import LicenseRequiredError

MODULE_ID = "plc_pdf"


def _load_impl():
    try:
        from gk_pro import _license
        from gk_pro import acceptance_pdf as _impl
    except ImportError as exc:
        raise LicenseRequiredError(
            MODULE_ID,
            reason="abi_mismatch_or_missing",
            message=(
                "正式 A4 PDF 验收报告属于商业扩展模块（gk_pro）。"
                "当前环境未安装匹配的 Python 3.13 编译二进制，请联系版权方获取授权发行包。"
            ),
        ) from exc
    _license.require_module(MODULE_ID)
    return _impl


def verify_acceptance_integrity(pkg: dict[str, Any]) -> None:
    return _load_impl().verify_acceptance_integrity(pkg)


def find_pdf_browser() -> str | None:
    return _load_impl().find_pdf_browser()


def render_acceptance_html(*args: Any, **kwargs: Any) -> str:
    return _load_impl().render_acceptance_html(*args, **kwargs)


def export_acceptance_pdf(*args: Any, **kwargs: Any) -> dict[str, Any]:
    return _load_impl().export_acceptance_pdf(*args, **kwargs)
