"""Embedded project importer (Layer 4: pack='embedded').

Zero-dependency parser for real-world embedded engineering projects:
  - STM32CubeMX ``.ioc`` (MCU, clock tree, enabled IPs/peripherals, pinout & GPIO labels)
  - Keil MDK ``.uvprojx`` (XML target, device, CPU, defines, include paths, C/H/ASM sources)
  - PlatformIO ``platformio.ini`` (environments, platform, board, framework, build_flags, test_framework)

Also generates non-destructive starter ``requirements.json`` drafts mapped to detected
peripherals so engineers can go from an existing STM32/MCU project to verifiable
4-state acceptance requirements in minutes.
"""

from __future__ import annotations

import configparser
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

MAX_IMPORT_BYTES = 5 * 1024 * 1024  # 5 MiB safety ceiling

_PIN_RE = re.compile(r"^(P[A-K]\d{1,2})\.(Signal|GPIO_Label|Mode|Locked|GPIO_PuPd|GPIO_Speed)$")
_IP_KEY_RE = re.compile(r"^Mcu\.IP(\d+)$")
_SAFETY_LABEL_RE = re.compile(r"(ESTOP|E_STOP|EMG|FAULT|ALARM|RELAY|SAFE|INTERLOCK|LIMIT|BRAKE|ENABLE)", re.IGNORECASE)


def _decode_text(raw: bytes) -> str:
    if len(raw) > MAX_IMPORT_BYTES:
        raise ValueError(f"导入文件过大（{len(raw)} 字节，上限 {MAX_IMPORT_BYTES} 字节）")
    for enc in ("utf-8-sig", "utf-8", "gb18030", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _detect_format(filename: str, text: str) -> str:
    ext = Path(filename or "").suffix.lower()
    if ext == ".ioc":
        return "stm32cubemx_ioc"
    if ext == ".uvprojx":
        return "keil_uvprojx"
    if ext == ".ini" or Path(filename or "").name.lower() == "platformio.ini":
        return "platformio_ini"
    head = text.lstrip()[:400]
    if head.startswith("<?xml") or "<Project" in head:
        return "keil_uvprojx"
    if "Mcu.Name=" in text or "Mcu.Family=" in text or "MxCube.Version=" in text:
        return "stm32cubemx_ioc"
    if "[env:" in text or "[platformio]" in text:
        return "platformio_ini"
    raise ValueError(f"无法识别的嵌入式工程格式：{filename or '(unknown)'}（支持 .ioc / .uvprojx / platformio.ini）")


def parse_stm32_ioc(text: str) -> dict[str, Any]:
    """Parse STM32CubeMX ``.ioc`` key-value file."""
    kv: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().replace("\\:", ":").replace("\\=", "=")
        kv[k] = v

    if not any(k.startswith("Mcu.") or k.startswith("ProjectManager.") for k in kv):
        raise ValueError("不是有效的 STM32CubeMX .ioc 文件（缺少 Mcu.* 或 ProjectManager.* 字段）")

    ip_pairs: list[tuple[int, str]] = []
    pins_map: dict[str, dict[str, Any]] = {}
    for k, v in kv.items():
        m_ip = _IP_KEY_RE.match(k)
        if m_ip and v:
            ip_pairs.append((int(m_ip.group(1)), v))
            continue
        m_pin = _PIN_RE.match(k)
        if m_pin:
            pin_name, field = m_pin.group(1), m_pin.group(2)
            rec = pins_map.setdefault(
                pin_name, {"pin": pin_name, "signal": "", "label": "", "mode": "", "locked": False}
            )
            if field == "Signal":
                rec["signal"] = v
            elif field == "GPIO_Label":
                rec["label"] = v
            elif field == "Mode":
                rec["mode"] = v
            elif field == "Locked":
                rec["locked"] = v.lower() == "true"

    ip_pairs.sort(key=lambda pair: pair[0])
    peripherals = [
        name
        for _, name in ip_pairs
        if name not in ("NVIC", "SYS", "RCC", "CORTEX_M4", "CORTEX_M3", "CORTEX_M7", "CORTEX_M0+")
    ]
    all_ips = [name for _, name in ip_pairs]
    pins = sorted(pins_map.values(), key=lambda p: p["pin"])

    sysclk_hz_raw = kv.get("RCC.SYSCLKFreq_VALUE") or kv.get("RCC.HCLKFreq_Value") or ""
    sysclk_mhz: float | None = None
    if sysclk_hz_raw:
        try:
            hz = float(sysclk_hz_raw)
            sysclk_mhz = round(hz / 1_000_000.0, 3) if hz > 1000.0 else round(hz, 3)
        except ValueError:
            sysclk_mhz = None

    mcu = kv.get("Mcu.UserName") or kv.get("Mcu.Name") or ""
    family = kv.get("Mcu.Family") or ""
    project_name = kv.get("ProjectManager.ProjectName") or ""
    toolchain = kv.get("ProjectManager.TargetToolchain") or ""

    return {
        "source_format": "stm32cubemx_ioc",
        "project_name": project_name,
        "mcu": mcu,
        "mcu_family": family,
        "package": kv.get("Mcu.Package") or "",
        "toolchain": toolchain,
        "sysclk_mhz": sysclk_mhz,
        "peripherals": peripherals,
        "all_ips": all_ips,
        "pins": pins,
        "source_files": [],
        "environments": [],
        "warnings": [] if mcu else ["未在 .ioc 中检测到 Mcu.Name / Mcu.UserName"],
    }


def parse_keil_uvprojx(text: str) -> dict[str, Any]:
    """Parse Keil MDK ``.uvprojx`` XML project safely (blocks XXE/DOCTYPE)."""
    low = text.lower()
    if "<!doctype" in low or "<!entity" in low:
        raise ValueError("拒绝包含 DOCTYPE / ENTITY 声明的 XML 文件（安全限制）")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"Keil .uvprojx XML 解析失败：{exc}") from exc

    targets: list[dict[str, Any]] = []
    all_sources: list[str] = []
    all_defines: list[str] = []
    all_includes: list[str] = []
    detected_peripherals: set[str] = set()

    for tnode in root.findall(".//Targets/Target"):
        tname = (tnode.findtext("TargetName") or "").strip()
        common = tnode.find("TargetOption/TargetCommonOption")
        device = (common.findtext("Device") or "").strip() if common is not None else ""
        vendor = (common.findtext("Vendor") or "").strip() if common is not None else ""
        cpu = (common.findtext("Cpu") or "").strip() if common is not None else ""
        out_name = (common.findtext("OutputName") or "").strip() if common is not None else ""

        cads = tnode.find("TargetOption/TargetArmAds/Cads/VariousControls")
        defines_raw = (cads.findtext("Define") or "").strip() if cads is not None else ""
        inc_raw = (cads.findtext("IncludePath") or "").strip() if cads is not None else ""
        defines = [d.strip() for d in re.split(r"[,;\s]+", defines_raw) if d.strip()]
        includes = [p.strip() for p in inc_raw.split(";") if p.strip()]
        all_defines.extend(defines)
        all_includes.extend(includes)

        files: list[str] = []
        for fnode in tnode.findall(".//Groups/Group/Files/File"):
            fp = (fnode.findtext("FilePath") or "").strip()
            if fp:
                files.append(fp)
                all_sources.append(fp)
                low_fp = fp.lower()
                for token, periph in (
                    ("uart", "UART"),
                    ("usart", "USART"),
                    ("iwdg", "IWDG"),
                    ("wwdg", "WWDG"),
                    ("can", "CAN"),
                    ("adc", "ADC"),
                    ("tim", "TIM"),
                    ("spi", "SPI"),
                    ("i2c", "I2C"),
                    ("gpio", "GPIO"),
                    ("dma", "DMA"),
                ):
                    if f"_{token}" in low_fp or f"/{token}" in low_fp or f"\\{token}" in low_fp:
                        detected_peripherals.add(periph)

        targets.append(
            {
                "name": tname,
                "device": device,
                "vendor": vendor,
                "cpu": cpu,
                "output_name": out_name,
                "defines": defines,
                "include_paths": includes,
                "file_count": len(files),
            }
        )

    if not targets:
        raise ValueError("不是有效的 Keil .uvprojx 文件（未找到 <Targets><Target> 节点）")

    primary = targets[0]
    has_rtos = any("rtos" in s.lower() or "freertos" in s.lower() for s in all_sources)

    return {
        "source_format": "keil_uvprojx",
        "project_name": primary["name"] or primary["output_name"],
        "mcu": primary["device"],
        "mcu_family": primary["vendor"],
        "package": "",
        "toolchain": "Keil MDK-ARM",
        "sysclk_mhz": None,
        "cpu": primary["cpu"],
        "has_rtos": has_rtos,
        "targets": targets,
        "defines": sorted(set(all_defines)),
        "include_paths": sorted(set(all_includes)),
        "peripherals": sorted(detected_peripherals),
        "all_ips": sorted(detected_peripherals),
        "pins": [],
        "source_files": sorted(set(all_sources)),
        "environments": [],
        "warnings": [] if primary["device"] else ["未在 .uvprojx 中检测到目标器件 <Device>"],
    }


def parse_platformio_ini(text: str) -> dict[str, Any]:
    """Parse PlatformIO ``platformio.ini`` configuration."""
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error as exc:
        raise ValueError(f"platformio.ini 解析失败：{exc}") from exc

    envs: list[dict[str, Any]] = []
    default_envs: list[str] = []
    if parser.has_section("platformio") and parser.has_option("platformio", "default_envs"):
        default_envs = [e.strip() for e in re.split(r"[,\s]+", parser.get("platformio", "default_envs")) if e.strip()]

    for sec in parser.sections():
        if not sec.startswith("env:"):
            continue
        env_name = sec[4:].strip()
        items = dict(parser.items(sec))
        build_flags = [f.strip() for f in items.get("build_flags", "").splitlines() if f.strip()]
        lib_deps = [d.strip() for d in items.get("lib_deps", "").splitlines() if d.strip()]
        envs.append(
            {
                "name": env_name,
                "platform": items.get("platform", "").strip(),
                "board": items.get("board", "").strip(),
                "framework": items.get("framework", "").strip(),
                "build_flags": build_flags,
                "monitor_speed": items.get("monitor_speed", "").strip(),
                "test_framework": items.get("test_framework", "").strip(),
                "upload_protocol": items.get("upload_protocol", "").strip(),
                "debug_tool": items.get("debug_tool", "").strip(),
                "lib_deps": lib_deps,
            }
        )

    if not envs:
        raise ValueError("platformio.ini 中未找到任何 [env:*] 环境配置")

    primary = envs[0]
    if default_envs:
        for e in envs:
            if e["name"] == default_envs[0]:
                primary = e
                break

    peripherals: set[str] = set()
    flags_joined = " ".join(" ".join(e["build_flags"]) for e in envs).upper()
    for token in ("UART", "USART", "CAN", "IWDG", "ADC", "PWM", "TIM", "SPI", "I2C", "GPIO"):
        if token in flags_joined:
            peripherals.add(token)

    return {
        "source_format": "platformio_ini",
        "project_name": primary["name"],
        "mcu": primary["board"] or primary["platform"],
        "mcu_family": primary["platform"],
        "package": "",
        "toolchain": f"PlatformIO ({primary['framework'] or 'baremetal'})",
        "sysclk_mhz": None,
        "default_envs": default_envs,
        "environments": envs,
        "peripherals": sorted(peripherals),
        "all_ips": sorted(peripherals),
        "pins": [],
        "source_files": [],
        "warnings": [] if primary["board"] or primary["platform"] else ["主环境缺少 board / platform 声明"],
    }


def generate_starter_requirements(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    """Generate starter ``requirements.json`` items derived from parsed hardware/project info."""
    reqs: list[dict[str, Any]] = []
    mcu = parsed.get("mcu") or "目标 MCU"
    periphs = [str(p).upper() for p in (parsed.get("peripherals") or [])]
    pins = parsed.get("pins") or []

    reqs.append(
        {
            "id": "REQ-BOOT-001",
            "text": f"{mcu} 上电初始化、系统时钟配置与主循环启动正常，无 HardFault 或未初始化外设访问",
            "test_ids": ["test_boot_init"],
            "source": "auto_draft",
            "verified": False,
        }
    )

    if any(p.startswith(("IWDG", "WWDG")) for p in periphs):
        reqs.append(
            {
                "id": "REQ-WDG-001",
                "text": "看门狗（IWDG/WWDG）在正常周期内稳定喂狗；任务阻塞超时后可靠触发硬件复位并进入安全态",
                "test_ids": ["test_watchdog_feed_and_timeout"],
                "source": "auto_draft",
                "verified": False,
            }
        )

    uarts = [p for p in periphs if p.startswith(("USART", "UART", "LPUART"))]
    if uarts:
        reqs.append(
            {
                "id": "REQ-UART-001",
                "text": f"串口（{', '.join(uarts[:3])}）协议帧解析正确，面对截断帧、非法校验和或缓冲区满时拒绝执行且不溢出",
                "test_ids": ["test_uart_protocol_framing"],
                "source": "auto_draft",
                "verified": False,
            }
        )

    cans = [p for p in periphs if p.startswith(("CAN", "FDCAN"))]
    if cans:
        reqs.append(
            {
                "id": "REQ-CAN-001",
                "text": f"CAN 总线（{', '.join(cans[:2])}）心跳/指令超时或 Bus-Off 时在规定周期内切入安全停机态",
                "test_ids": ["test_can_timeout_safe_state"],
                "source": "auto_draft",
                "verified": False,
            }
        )

    tims = [p for p in periphs if p.startswith(("TIM", "PWM"))]
    if tims:
        reqs.append(
            {
                "id": "REQ-PWM-001",
                "text": f"定时器/PWM（{', '.join(tims[:3])}）占空比严格限幅；收到急停或故障信号后立即封锁输出",
                "test_ids": ["test_pwm_limit_and_cutoff"],
                "source": "auto_draft",
                "verified": False,
            }
        )

    adcs = [p for p in periphs if p.startswith("ADC")]
    if adcs:
        reqs.append(
            {
                "id": "REQ-ADC-001",
                "text": f"ADC 采样（{', '.join(adcs[:2])}）量程换算准确，传感器断线/越限时触发故障告警并置安全输出",
                "test_ids": ["test_adc_range_and_fault"],
                "source": "auto_draft",
                "verified": False,
            }
        )

    buses = [p for p in periphs if p.startswith(("SPI", "I2C"))]
    if buses:
        reqs.append(
            {
                "id": "REQ-BUS-001",
                "text": f"片外总线（{', '.join(buses[:3])}）读写超时或 NACK 时不死锁，具备重试与降级上报机制",
                "test_ids": ["test_bus_timeout_recovery"],
                "source": "auto_draft",
                "verified": False,
            }
        )

    safety_pins = [p for p in pins if _SAFETY_LABEL_RE.search(str(p.get("label") or ""))]
    if safety_pins:
        labels = ", ".join(f"{p['pin']}({p['label']})" for p in safety_pins[:4])
        reqs.append(
            {
                "id": "REQ-SAFE-001",
                "text": f"安全关键引脚（{labels}）触发时优先于普通控制逻辑，强制进入物理安全态并锁存故障",
                "test_ids": ["test_safety_pin_interlock"],
                "source": "auto_draft",
                "verified": False,
            }
        )

    return reqs


def merge_requirements(
    existing: list[dict[str, Any]],
    drafted: list[dict[str, Any]],
    *,
    mode: str = "merge",
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Merge drafted requirements into existing requirements without overwriting verified entries."""
    if mode not in ("merge", "replace"):
        raise ValueError("mode 只能是 merge 或 replace")
    if mode == "replace":
        out = [dict(r) for r in drafted]
        return out, {"added": len(out), "skipped": 0, "total": len(out)}

    out = [dict(r) for r in (existing or []) if isinstance(r, dict)]
    seen = {str(r.get("id") or "").strip() for r in out if str(r.get("id") or "").strip()}
    added = 0
    skipped = 0
    for item in drafted:
        rid = str(item.get("id") or "").strip()
        if rid and rid in seen:
            skipped += 1
            continue
        out.append(dict(item))
        if rid:
            seen.add(rid)
        added += 1
    return out, {"added": added, "skipped": skipped, "total": len(out)}


def parse_embedded_project(raw: bytes | str, *, filename: str = "") -> dict[str, Any]:
    """Auto-detect and parse an embedded project file, returning hardware summary + starter requirements."""
    text = _decode_text(raw) if isinstance(raw, (bytes, bytearray)) else str(raw)
    if len(text.encode("utf-8")) > MAX_IMPORT_BYTES:
        raise ValueError(f"导入内容过大（上限 {MAX_IMPORT_BYTES} 字节）")
    fmt = _detect_format(filename, text)
    if fmt == "stm32cubemx_ioc":
        parsed = parse_stm32_ioc(text)
    elif fmt == "keil_uvprojx":
        parsed = parse_keil_uvprojx(text)
    elif fmt == "platformio_ini":
        parsed = parse_platformio_ini(text)
    else:
        raise ValueError(f"不支持的格式：{fmt}")

    starter_reqs = generate_starter_requirements(parsed)
    parsed["starter_requirements"] = starter_reqs
    parsed["summary"] = {
        "mcu": parsed.get("mcu") or "",
        "peripheral_count": len(parsed.get("peripherals") or []),
        "pin_count": len(parsed.get("pins") or []),
        "source_file_count": len(parsed.get("source_files") or []),
        "environment_count": len(parsed.get("environments") or []),
        "starter_requirement_count": len(starter_reqs),
    }
    return parsed
