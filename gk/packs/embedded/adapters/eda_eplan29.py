"""Thin MIT proxy stub for EPLAN Electric P8 2.9 adapter (forwards to ``gk_pro``)."""

from __future__ import annotations

from typing import Any

from gk.bus.adapters import ActionSpec, AdapterResult
from gk.kernel.licensing import LicenseRequiredError

MODULE_ID = "eplan_29"


def _load_impl():
    try:
        from gk_pro import _license
        from gk_pro import eda_eplan29 as _impl
    except ImportError as exc:
        raise LicenseRequiredError(
            MODULE_ID,
            reason="abi_mismatch_or_missing",
            message=(
                "EPLAN Electric P8 2.9 工程互联属于商业扩展模块（gk_pro）。"
                "当前环境未安装匹配的 Python 3.13 编译二进制，请联系版权方获取授权发行包。"
            ),
        ) from exc
    _license.require_module(MODULE_ID)
    return _impl


def _deterministic_guid(seed: str) -> str:
    return _load_impl()._deterministic_guid(seed)


def _locate_eplan_w3u(configured_binary: str = "") -> str | None:
    try:
        from gk_pro import eda_eplan29 as _impl
    except ImportError:
        return None
    return _impl._locate_eplan_w3u(configured_binary)


def parse_eplan_aml(raw_bytes: bytes, *, filename: str = "project.aml") -> dict[str, Any]:
    return _load_impl().parse_eplan_aml(raw_bytes, filename=filename)


def export_gongkong_to_aml(project_name: str, points: list[dict[str, Any]]) -> str:
    return _load_impl().export_gongkong_to_aml(project_name, points)


class Eplan29Adapter:
    """Compatibility wrapper keeping exact adapter metadata for registry discovery."""

    adapter_id = "eplan_p8_29"
    slot = "eda_board"
    transport = "cli"
    license = "proprietary-external"

    def __init__(self, *, binary: str = ""):
        self._binary = str(binary or "").strip()

    def health(self) -> dict[str, Any]:
        exe = _locate_eplan_w3u(self._binary)
        try:
            from gk_pro import _license

            st = _license.get_status(use_cache=True)
            licensed = st.valid and ("*" in st.modules or MODULE_ID in st.modules)
        except ImportError:
            licensed = False
        if not licensed:
            return {
                "available": False,
                "offline_ready": False,
                "reason": "pro_license_required",
                "install_hint": "EPLAN 2.9 工程互联属于商业扩展模块，需配置包含 eplan_29 授权的 config/license.gk。",
            }
        if not exe:
            return {
                "available": False,
                "offline_ready": True,
                "reason": "missing_w3u",
                "install_hint": "离线 AutomationML (.aml) PLC 数据导入/导出可直接运行；本机无头脚本互联需安装 EPLAN Electric P8 2.9 (W3u.exe)。",
            }
        return {"available": True, "offline_ready": True, "binary": exe}

    def actions(self) -> list[ActionSpec]:
        return [
            ActionSpec(
                "eplan.parse_aml",
                "L0_READ",
                "离线解析 EPLAN 2.9 导出的 AutomationML (.aml/.xml) PLC 变量与 GUID 映射。",
                rollback="auto_cleanup",
                timeout_s=30.0,
            ),
            ActionSpec(
                "eplan.export_aml",
                "L1_WORKSPACE_WRITE",
                "将 gongkong 点表导出为独立的 AutomationML 2.0 (.aml) 文件（不覆写原工程）。",
                rollback="auto_cleanup",
                timeout_s=30.0,
            ),
            ActionSpec(
                "eplan.run_action",
                "L1_WORKSPACE_WRITE",
                "通过 W3u.exe 无头命令行触发白名单 EPLAN 2.9 导入/导出动作。",
                rollback="auto_cleanup",
                timeout_s=180.0,
            ),
        ]

    def invoke(self, action: str, params: dict[str, Any], ctx: Any) -> AdapterResult:
        impl = _load_impl().Eplan29Adapter(binary=self._binary)
        return impl.invoke(action, params, ctx)
