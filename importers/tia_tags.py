"""Thin MIT proxy stub for Siemens TIA Portal tag importer (forwards to ``gk_pro``)."""

from __future__ import annotations

from typing import Any

from gk.kernel.licensing import LicenseRequiredError

MODULE_ID = "plc_pro"


def _load_impl():
    try:
        from gk_pro import _license
        from gk_pro import tia_tags as _impl
    except ImportError as exc:
        raise LicenseRequiredError(
            MODULE_ID,
            reason="abi_mismatch_or_missing",
            message=(
                "TIA Portal 企业变量表导入属于商业扩展模块（gk_pro）。"
                "当前环境未安装匹配的 Python 3.13 编译二进制，请联系版权方获取授权发行包。"
            ),
        ) from exc
    _license.require_module(MODULE_ID)
    return _impl


def infer_direction(addr: str, data_type: str = "", explicit_dir: str = "") -> str:
    return _load_impl().infer_direction(addr, data_type, explicit_dir)


def parse_tia_tags(*args: Any, **kwargs: Any) -> dict[str, Any]:
    return _load_impl().parse_tia_tags(*args, **kwargs)


def merge_points_into_spec(*args: Any, **kwargs: Any) -> dict[str, Any]:
    return _load_impl().merge_points_into_spec(*args, **kwargs)
