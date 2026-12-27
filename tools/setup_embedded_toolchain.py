"""Embedded toolchain diagnostic & setup wizard.

Probes PlatformIO (pio), Renode, Cppcheck (GPL-3.0 isolated subprocess),
arm-none-eabi-gcc, STM32_Programmer_CLI, OpenOCD, and J-Link, showing
versions, environment variable overrides, license notices, and actionable
install guidance.

Usage:
    python tools/setup_embedded_toolchain.py --status
    python tools/setup_embedded_toolchain.py --json
    python tools/setup_embedded_toolchain.py --no-version
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gk.packs.embedded import toolchain as emb_tc  # noqa: E402


def _print_human(report: dict) -> None:
    print("=== gongkong 嵌入式工具链诊断 ===")
    print(f"仿真验证就绪 (PlatformIO + Renode + Cppcheck): {'YES' if report['ready_for_simulation'] else 'NO'}")
    print(f"固件构建就绪 (PlatformIO / ARM-GCC):          {'YES' if report['ready_for_build'] else 'NO'}")
    print(f"真机烧录就绪 (ST-Link / OpenOCD / J-Link):    {'YES' if report['ready_for_hardware_flash'] else 'NO'}")
    print()
    for t in report["tools"]:
        mark = "[OK]  " if t["found"] else "[MISS]"
        print(f"{mark} {t['name']} ({t['license']})")
        print(f"       用途：{t['required_for']}")
        if t["found"]:
            print(f"       路径：{t['path']}")
            if t["version"]:
                print(f"       版本：{t['version']}")
        else:
            print(f"       环境变量覆盖：{t['env_var']}")
            print(f"       安装建议：{t['install_hint']}")
    print()
    print("--- 开源与外部工具许可说明 ---")
    for note in report["license_notices"]:
        print(f"- {note}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="gongkong 嵌入式工具链诊断与配置向导")
    parser.add_argument("--status", action="store_true", help="输出人类可读的工具链就绪状态（默认）")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式输出探测结果")
    parser.add_argument("--no-version", action="store_true", help="仅探测路径，跳过 --version 子进程调用")
    parser.add_argument("--strict-sim", action="store_true", help="若仿真三件套未就绪则返回非零退出码")
    args = parser.parse_args(argv)

    report = emb_tc.probe_embedded_toolchain(check_versions=not args.no_version)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        _print_human(report)

    if args.strict_sim and not report["ready_for_simulation"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
