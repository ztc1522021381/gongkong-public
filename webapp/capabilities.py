"""Module visibility, tier metadata, and dynamic capability discovery (Layer 5: shell).

Reads ``config/modules.json`` (falling back to safe defaults if missing) so Web,
Desktop, and future mobile clients dynamically render only enabled modules.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

DEFAULT_MODULES: dict[str, dict[str, Any]] = {
    "plc": {
        "tier": "core",
        "label": "PLC 离线安全验收（IEC 61131-3 ST）",
        "enabled": True,
        "description": "第一尖刀核心模块：确定性仿真、规则四态、PDF 验收报告与 TIA 点表/导出",
    },
    "embedded": {
        "tier": "addon",
        "label": "嵌入式固件验收（STM32 / Renode）",
        "enabled": True,
        "description": "第二主力模块：静态检查、原生单测、Renode 离线仿真与烧录审批",
    },
    "comsol": {
        "tier": "addon",
        "label": "COMSOL 多物理场仿真（选配）",
        "enabled": False,
        "description": "行业选配：需本机 COMSOL Multiphysics",
    },
    "chip_eda": {
        "tier": "lab",
        "label": "Chip EDA 数字验证（实验室）",
        "enabled": False,
        "description": "实验扩展：需 Docker 与 Verilator / Yosys",
    },
    "chem": {
        "tier": "lab",
        "label": "化工工艺扩展（实验室）",
        "enabled": False,
        "description": "实验扩展：默认隐藏",
    },
}


def load_modules_config(root: Path) -> dict[str, dict[str, Any]]:
    cfg_path = Path(root) / "config" / "modules.json"
    merged = {k: dict(v) for k, v in DEFAULT_MODULES.items()}
    if not cfg_path.is_file():
        return merged
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        mods = raw.get("modules") if isinstance(raw, dict) else None
        if isinstance(mods, dict):
            for mid, info in mods.items():
                if not isinstance(info, dict):
                    continue
                base = dict(merged.get(mid, {"tier": "lab", "label": mid, "enabled": False, "description": ""}))
                base["enabled"] = bool(info.get("enabled", base.get("enabled", False)))
                for k in ("tier", "label", "description"):
                    if isinstance(info.get(k), str) and info[k].strip():
                        base[k] = info[k].strip()
                merged[mid] = base
    except (OSError, json.JSONDecodeError, ValueError):
        return merged
    return merged


def _probe_prerequisites(module_id: str, root: Path) -> dict[str, Any]:
    if module_id == "plc":
        import compiler_probe

        st = compiler_probe.compiler_status(compiler_probe.find_compiler(root))
        return {"ready": bool(st.get("ok")), "detail": "已就绪" if st.get("ok") else str(st.get("reason") or "missing")}
    if module_id == "embedded":
        has_pio = shutil.which("pio") is not None
        has_renode = shutil.which("renode") is not None
        return {"ready": has_pio or has_renode, "detail": f"pio={int(has_pio)}, renode={int(has_renode)}"}
    if module_id == "chip_eda":
        has_docker = shutil.which("docker") is not None
        return {"ready": has_docker, "detail": "docker=1" if has_docker else "需要 Docker 与工具链"}
    if module_id == "comsol":
        has_comsol = shutil.which("comsol") is not None
        return {"ready": has_comsol, "detail": "comsol=1" if has_comsol else "未检测到本机 COMSOL CLI"}
    return {"ready": False, "detail": "建设中"}


def build_capabilities(root: Path, *, role: str = "user") -> dict[str, Any]:
    mods = load_modules_config(root)
    modules_out: list[dict[str, Any]] = []
    enabled_ids: list[str] = []
    for mid, info in mods.items():
        en = bool(info.get("enabled"))
        if en:
            enabled_ids.append(mid)
        prereq = _probe_prerequisites(mid, root)
        modules_out.append(
            {
                "id": mid,
                "tier": info.get("tier", "lab"),
                "label": info.get("label", mid),
                "description": info.get("description", ""),
                "enabled": en,
                "prerequisites": prereq,
            }
        )
    from gk.kernel.licensing import get_license_status

    lic = get_license_status()
    lic_mods = set(lic.modules) if lic.valid else set()

    def _has(mod: str) -> bool:
        return bool(lic.valid and ("*" in lic_mods or mod in lic_mods))

    return {
        "api_version": "v1",
        "role": role,
        "enabled_modules": enabled_ids,
        "modules": modules_out,
        "license": lic.to_public_dict(),
        "features": {
            "pdf_report": _has("plc_pdf"),
            "embedded_pdf_report": _has("embedded_pdf"),
            "tia_tags_import": _has("plc_pro"),
            "eplan_29": _has("eplan_29"),
            "enterprise_ops": _has("enterprise_gov"),
            "tia_scl_export": True,
            "incremental_job_events": True,
            "webhook_notify": True,
            "iec_std_fbs": True,
        },
    }
