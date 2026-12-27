"""Embedded external software adapters (build, instrument, debug/flash, EDA)."""

from __future__ import annotations

from pathlib import Path

from gk.bus.adapters import AdapterRegistry, load_adapters_config

from .build_keil import KeilBuildAdapter
from .debug_openocd import OpenOcdAdapter
from .debug_stlink_jlink import StlinkJlinkAdapter
from .eda_eplan29 import Eplan29Adapter
from .eda_kicad import KicadCliAdapter
from .eda_lceda_pro import LcedaProAdapter
from .inst_serial import SerialMonitorAdapter
from .inst_sigrok import SigrokLogicAdapter


def build_default_registry(
    root: Path, *, config_path: Path | None = None, strict_lock: bool | None = None
) -> AdapterRegistry:
    """Create the default embedded adapter registry from ``config/embedded_adapters.json``."""
    cfg_p = config_path or (Path(root) / "config" / "embedded_adapters.json")
    cfg = load_adapters_config(cfg_p)
    acfg = cfg.get("adapters") or {}
    eff_strict = bool(cfg.get("strict_lock", True)) if strict_lock is None else bool(strict_lock)

    reg = AdapterRegistry(
        allowed_roots=list(cfg.get("allowed_roots") or []),
        adapter_configs=acfg,
        strict_lock=eff_strict,
    )
    keil_cfg = acfg.get("keil_mdk") or {}
    serial_cfg = acfg.get("serial_monitor") or {}
    sigrok_cfg = acfg.get("sigrok_logic") or {}
    openocd_cfg = acfg.get("openocd_cli") or {}
    cube_cfg = acfg.get("stm32_cube_prog") or {}
    kicad_cfg = acfg.get("kicad_cli") or {}
    lceda_cfg = acfg.get("lceda_pro_bridge") or {}
    eplan_cfg = acfg.get("eplan_p8_29") or {}

    reg.register(KeilBuildAdapter(binary=str(keil_cfg.get("binary") or "")))
    reg.register(SerialMonitorAdapter(allowed_ports=list(serial_cfg.get("allowed_ports") or [])))
    reg.register(SigrokLogicAdapter(binary=str(sigrok_cfg.get("binary") or "")))
    reg.register(
        OpenOcdAdapter(
            binary=str(openocd_cfg.get("binary") or ""),
            interface_cfg=str(openocd_cfg.get("interface_cfg") or "interface/stlink.cfg"),
            target_cfg=str(openocd_cfg.get("target_cfg") or "target/stm32f4x.cfg"),
            allow_flash=bool(openocd_cfg.get("allow_flash", False)),
        )
    )
    reg.register(
        StlinkJlinkAdapter(
            binary=str(cube_cfg.get("binary") or ""),
            allow_flash=bool(cube_cfg.get("allow_flash", False)),
        )
    )
    reg.register(KicadCliAdapter(binary=str(kicad_cfg.get("binary") or "")))
    reg.register(
        LcedaProAdapter(
            host=str(lceda_cfg.get("host") or "127.0.0.1"),
            port=int(lceda_cfg.get("port") or 19820),
            token_env=str(lceda_cfg.get("token_env") or "GK_LCEDA_BRIDGE_TOKEN"),
        )
    )
    reg.register(Eplan29Adapter(binary=str(eplan_cfg.get("binary") or "")))
    return reg


__all__ = [
    "Eplan29Adapter",
    "KeilBuildAdapter",
    "KicadCliAdapter",
    "LcedaProAdapter",
    "OpenOcdAdapter",
    "SerialMonitorAdapter",
    "SigrokLogicAdapter",
    "StlinkJlinkAdapter",
    "build_default_registry",
]
