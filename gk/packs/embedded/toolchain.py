"""Embedded toolchain probe & license disclosure (Layer 4: pack='embedded').

Probes external CLI tools required for Embedded verification and hardware flashing
using ``runtime.exec_cmd`` (zero bare subprocess, zero shell=True):
  - PlatformIO (pio)           — Apache-2.0 — build & Unity test runner
  - Renode (renode)            — MIT        — MCU & peripheral emulation
  - Cppcheck (cppcheck)        — GPL-3.0    — static analysis (isolated subprocess)
  - arm-none-eabi-gcc          — GPL-3.0*   — ARM Cortex-M cross-compiler
  - STM32_Programmer_CLI       — ST EULA    — STM32 ST-Link hardware flasher
  - OpenOCD (openocd)          — GPL-2.0    — SWD/JTAG hardware flasher
  - J-Link (JLink / JLinkExe)  — SEGGER     — J-Link hardware flasher
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any

import runtime

LICENSE_NOTICES: list[str] = [
    "Cppcheck 为 GPL-3.0 开源静态分析工具，本平台仅通过独立外部子进程调用（不链接其源码/库），您可通过环境变量 CPPCHECK_BIN 自由替换。",
    "OpenOCD 为 GPL-2.0 开源调试/烧录工具，同样以独立外部子进程方式调用，您可通过环境变量 OPENOCD_BIN 自由替换。",
    "STM32CubeProgrammer / SEGGER J-Link 为芯片原厂/第三方专有烧录工具，需由用户按各自许可协议自行安装。",
]

_TOOL_SPECS: list[dict[str, Any]] = [
    {
        "id": "platformio",
        "name": "PlatformIO CLI (pio)",
        "category": "simulation",
        "env_var": "PIO_BIN",
        "commands": ("pio", "platformio"),
        "version_args": ("--version",),
        "license": "Apache-2.0",
        "required_for": "固件编译与 Unity 单元测试调度",
        "install_hint": "pip install platformio 或使用官方安装脚本；离线部署请配置内部 PyPI 镜像",
        "extra_paths": (
            Path.home() / ".platformio" / "penv" / "Scripts" / "pio.exe",
            Path.home() / ".platformio" / "penv" / "bin" / "pio",
        ),
    },
    {
        "id": "renode",
        "name": "Renode Emulator",
        "category": "simulation",
        "env_var": "RENODE_BIN",
        "commands": ("renode", "renode-test"),
        "version_args": ("--version",),
        "license": "MIT",
        "required_for": "STM32/Cortex-M 离线指令级与外设仿真",
        "install_hint": "从 https://renode.io 下载便携版并设置环境变量 RENODE_BIN 指向可执行文件",
        "extra_paths": (
            Path(r"C:\Program Files\Renode\bin\Renode.exe"),
            Path.home() / "renode" / "renode",
            Path("/opt/renode/renode"),
        ),
    },
    {
        "id": "cppcheck",
        "name": "Cppcheck",
        "category": "simulation",
        "env_var": "CPPCHECK_BIN",
        "commands": ("cppcheck",),
        "version_args": ("--version",),
        "license": "GPL-3.0 (独立外部子进程)",
        "required_for": "C/C++ 静态安全检查（空指针/越界/未初始化）",
        "install_hint": "从 https://cppcheck.sourceforge.io 安装并加入 PATH，或设置环境变量 CPPCHECK_BIN",
        "extra_paths": (
            Path(r"C:\Program Files\Cppcheck\cppcheck.exe"),
            Path("/usr/bin/cppcheck"),
        ),
    },
    {
        "id": "arm_gcc",
        "name": "ARM GNU Toolchain (arm-none-eabi-gcc)",
        "category": "build",
        "env_var": "ARM_GCC_BIN",
        "commands": ("arm-none-eabi-gcc",),
        "version_args": ("--version",),
        "license": "GPL-3.0 + GCC Runtime Library Exception",
        "required_for": "Cortex-M 交叉编译（PlatformIO 也会自动管理一份）",
        "install_hint": "安装 Arm GNU Toolchain 或由 PlatformIO 首次构建自动拉取",
        "extra_paths": (),
    },
    {
        "id": "stm32_cli",
        "name": "STM32_Programmer_CLI",
        "category": "flash",
        "env_var": "STM32_CLI_BIN",
        "commands": ("STM32_Programmer_CLI", "STM32_Programmer_CLI.exe"),
        "version_args": ("--version",),
        "license": "STMicroelectronics EULA",
        "required_for": "ST-Link 真机固件烧录与读回校验（需审批）",
        "install_hint": "安装 STM32CubeProgrammer 并将 bin 目录加入 PATH，或设置 STM32_CLI_BIN",
        "extra_paths": (
            Path(r"C:\Program Files\STMicroelectronics\STM32Cube\STM32CubeProgrammer\bin\STM32_Programmer_CLI.exe"),
            Path(
                r"C:\Program Files (x86)\STMicroelectronics\STM32Cube\STM32CubeProgrammer\bin\STM32_Programmer_CLI.exe"
            ),
        ),
    },
    {
        "id": "openocd",
        "name": "OpenOCD",
        "category": "flash",
        "env_var": "OPENOCD_BIN",
        "commands": ("openocd",),
        "version_args": ("--version",),
        "license": "GPL-2.0 (独立外部子进程)",
        "required_for": "通用 SWD/JTAG 真机烧录（需审批）",
        "install_hint": "安装 OpenOCD 并加入 PATH，或设置环境变量 OPENOCD_BIN",
        "extra_paths": (),
    },
    {
        "id": "jlink",
        "name": "SEGGER J-Link Commander",
        "category": "flash",
        "env_var": "JLINK_BIN",
        "commands": ("JLink.exe", "JLinkExe", "JLink"),
        "version_args": ("-?",),
        "license": "SEGGER EULA",
        "required_for": "J-Link 探针真机烧录（需审批）",
        "install_hint": "安装 SEGGER J-Link Software Pack 并设置 JLINK_BIN",
        "extra_paths": (
            Path(r"C:\Program Files\SEGGER\JLink\JLink.exe"),
            Path(r"C:\Program Files (x86)\SEGGER\JLink\JLink.exe"),
        ),
    },
]


def _find_binary(spec: dict[str, Any]) -> str | None:
    env_var = spec.get("env_var") or ""
    if env_var:
        raw = (os.environ.get(env_var) or "").strip()
        if raw and Path(raw).is_file():
            return raw
    for cmd in spec.get("commands") or ():
        found = shutil.which(cmd)
        if found:
            return found
    for extra in spec.get("extra_paths") or ():
        try:
            if Path(extra).is_file():
                return str(extra)
        except OSError:
            continue
    return None


def _probe_version(binary: str, version_args: tuple[str, ...], timeout_s: float = 5.0) -> str:
    if not version_args:
        return ""
    res = runtime.exec_cmd([binary, *version_args], timeout=timeout_s)
    combined = (res.stdout or "") + "\n" + (res.stderr or "")
    for line in combined.splitlines():
        s = line.strip()
        if s:
            return s[:120]
    return ""


def probe_embedded_toolchain(*, check_versions: bool = True, timeout_s: float = 5.0) -> dict[str, Any]:
    """Probe all embedded tools and return commercial readiness & license metadata."""
    tools_out: list[dict[str, Any]] = []
    by_id: dict[str, bool] = {}

    for spec in _TOOL_SPECS:
        path = _find_binary(spec)
        found = bool(path)
        by_id[spec["id"]] = found
        version = ""
        if found and check_versions and path:
            try:
                version = _probe_version(path, spec.get("version_args") or (), timeout_s=timeout_s)
            except (OSError, RuntimeError, ValueError) as exc:
                version = f"(版本探测异常: {exc})"
        tools_out.append(
            {
                "id": spec["id"],
                "name": spec["name"],
                "category": spec["category"],
                "found": found,
                "path": path or "",
                "version": version,
                "env_var": spec["env_var"],
                "license": spec["license"],
                "required_for": spec["required_for"],
                "install_hint": spec["install_hint"],
            }
        )

    sim_ready = bool(by_id.get("platformio") and by_id.get("renode") and by_id.get("cppcheck"))
    build_ready = bool(by_id.get("platformio") or by_id.get("arm_gcc"))
    flash_ready = bool(by_id.get("stm32_cli") or by_id.get("openocd") or by_id.get("jlink"))
    missing_sim = [t["id"] for t in tools_out if t["category"] == "simulation" and not t["found"]]

    return {
        "platform": sys.platform,
        "ready_for_simulation": sim_ready,
        "ready_for_build": build_ready,
        "ready_for_hardware_flash": flash_ready,
        "missing_for_simulation": missing_sim,
        "tools": tools_out,
        "license_notices": list(LICENSE_NOTICES),
    }
