"""Pure-offline EDA netlist/BOM parser & CubeMX .ioc <-> schematic pinout verifier (Layer 4: embedded).

Zero GUI coupling, zero hardware risk, zero external Python dependencies:
  - ``parse_netlist()`` supports JSON netlists (LCEDA Pro / internal standard),
    KiCad S-expression ``.net`` files, and Protel/Altium-style text netlists.
  - ``parse_bom()`` supports ``.csv`` / ``.tsv`` (UTF-8 / BOM / GBK / GB18030) with
    bilingual headers and flags missing footprints, duplicate designators, and
    decoupling-capacitor / voltage-rating review hints.
  - ``check_pinout_sync()`` cross-checks an STM32CubeMX ``.ioc`` (via
    ``gk.packs.embedded.importer.parse_stm32_ioc``) against a schematic netlist to
    catch the most expensive hardware bring-up bugs before PCB fabrication:
      1. Pin unconnected or mismatched against ``.ioc`` label/signal
      2. UART TX-to-TX / RX-to-RX straight wiring (missing crossover)
      3. I2C SCL/SDA missing pull-up resistor to power rail (VDD/3V3/VCC)
      4. SWD debug pins (PA13/PA14) reassigned or unrouted
      5. BOOT0 missing pull-down to GND / NRST missing pull-up or filter cap
"""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any

from gk.packs.embedded import importer as emb_imp

_POWER_NET_RE = re.compile(r"^(?:V?DD\w*|VCC\w*|3V3\w*|3\.3V\w*|5V\w*|1V8\w*|AVDD\w*|\+3V3|\+5V|\+1V8|VDDA)$", re.I)
_GND_NET_RE = re.compile(r"^(?:GND\w*|VSS\w*|AGND\w*|DGND\w*|PGND\w*|VSSA)$", re.I)
_PIN_BASE_RE = re.compile(r"\b(P[A-K]\d{1,2})\b")
_UART_TX_RE = re.compile(r"(?:UART|USART|LPUART)\d*_?TX\b|(?:^|_)TXD?\d*$", re.I)
_UART_RX_RE = re.compile(r"(?:UART|USART|LPUART)\d*_?RX\b|(?:^|_)RXD?\d*$", re.I)
_I2C_RE = re.compile(r"I2C\d*_(?:SCL|SDA)", re.I)
_SWD_PINS = {"PA13": "SWDIO", "PA14": "SWCLK"}

_BOM_ALIASES: dict[str, tuple[str, ...]] = {
    "ref": ("designator", "ref", "reference", "references", "位号", "编号", "标号", "元器件位号"),
    "value": ("value", "comment", "part", "name", "器件", "型号", "参数", "值", "名称", "规格"),
    "footprint": ("footprint", "package", "pkg", "封装", "封装名称"),
    "qty": ("qty", "quantity", "count", "数量"),
    "mpn": (
        "mpn",
        "lcsc",
        "lcsc part",
        "supplier part",
        "manufacturer part",
        "料号",
        "物料编码",
        "立创编号",
        "供应商编号",
    ),
    "rating": ("rating", "voltage", "power", "耐压", "电压", "功率", "额定值"),
}


def _decode_bytes(raw: bytes) -> str:
    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _norm_hdr(s: str) -> str:
    return re.sub(r"[\s_\-:：/]+", " ", str(s or "").lstrip("\ufeff").strip().lower()).strip()


def _normalize_netlist_dict(data: dict[str, Any], *, source_format: str) -> dict[str, Any]:
    comps: list[dict[str, Any]] = []
    for c in data.get("components") or []:
        if not isinstance(c, dict):
            continue
        ref = str(c.get("ref") or c.get("designator") or "").strip()
        if not ref:
            continue
        comps.append(
            {
                "ref": ref,
                "value": str(c.get("value") or c.get("part") or c.get("comment") or "").strip(),
                "footprint": str(c.get("footprint") or c.get("package") or "").strip(),
                "pin_count": int(c.get("pin_count") or 0),
            }
        )
    nets: list[dict[str, Any]] = []
    for n in data.get("nets") or []:
        if not isinstance(n, dict):
            continue
        name = str(n.get("name") or "").strip()
        if not name:
            continue
        nodes: list[dict[str, str]] = []
        for nd in n.get("nodes") or n.get("pins") or []:
            if isinstance(nd, dict):
                ref = str(nd.get("ref") or "").strip()
                pin = str(nd.get("pin") or "").strip()
                pin_name = str(nd.get("pin_name") or nd.get("name") or "").strip()
                if ref:
                    nodes.append({"ref": ref, "pin": pin, "pin_name": pin_name})
            elif isinstance(nd, str) and "." in nd:
                ref, pin = nd.split(".", 1)
                nodes.append({"ref": ref.strip(), "pin": pin.strip(), "pin_name": ""})
        nets.append({"name": name, "nodes": nodes})
    return {
        "ok": True,
        "source_format": source_format,
        "components": comps,
        "nets": nets,
        "stats": {
            "component_count": len(comps),
            "net_count": len(nets),
            "node_count": sum(len(n["nodes"]) for n in nets),
        },
    }


def _parse_kicad_sexp_net(text: str) -> dict[str, Any]:
    """Extract components and nets from a KiCad S-expression ``.net`` file."""
    comps: list[dict[str, Any]] = []
    for m in re.finditer(
        r'\(comp\s+\(ref\s+"?([^"\s)]+)"?\)(.*?)(?=\(comp\s|\(libparts\s|\(nets\s|\Z)',
        text,
        re.S,
    ):
        ref = m.group(1).strip()
        block = m.group(2)
        val_m = re.search(r'\(value\s+"?([^")]+)"?\)', block)
        fp_m = re.search(r'\(footprint\s+"?([^")]+)"?\)', block)
        comps.append(
            {
                "ref": ref,
                "value": val_m.group(1).strip() if val_m else "",
                "footprint": fp_m.group(1).strip() if fp_m else "",
            }
        )

    nets: list[dict[str, Any]] = []
    for m in re.finditer(
        r'\(net\s+\(code\s+"?[^")"]+"?\)\s+\(name\s+"?([^")]+)"?\)(.*?)(?=\(net\s|\)\s*\Z)', text, re.S
    ):
        name = m.group(1).strip()
        block = m.group(2)
        nodes: list[dict[str, str]] = []
        for nm in re.finditer(r"\(node\s+([^)]+)\)", block):
            nb = nm.group(1)
            r_m = re.search(r'\(ref\s+"?([^"\s)]+)"?\)', nb)
            p_m = re.search(r'\(pin\s+"?([^"\s)]+)"?\)', nb)
            pf_m = re.search(r'\(pinfunction\s+"?([^")]+)"?\)', nb)
            if r_m:
                nodes.append(
                    {
                        "ref": r_m.group(1).strip(),
                        "pin": p_m.group(1).strip() if p_m else "",
                        "pin_name": pf_m.group(1).strip() if pf_m else "",
                    }
                )
        nets.append({"name": name, "nodes": nodes})
    return _normalize_netlist_dict({"components": comps, "nets": nets}, source_format="kicad_net")


def _parse_protel_net(text: str) -> dict[str, Any]:
    """Parse Protel / Altium / LCEDA exported bracketed text netlist."""
    comps: list[dict[str, Any]] = []
    nets: list[dict[str, Any]] = []
    mode = ""
    buf: list[str] = []

    def _flush() -> None:
        if not buf:
            return
        if mode == "comp":
            ref = buf[0].strip()
            fp = buf[1].strip() if len(buf) > 1 else ""
            val = buf[2].strip() if len(buf) > 2 else ""
            if ref:
                comps.append({"ref": ref, "footprint": fp, "value": val})
        elif mode == "net":
            name = buf[0].strip()
            nodes: list[dict[str, str]] = []
            for ln in buf[1:]:
                token = ln.strip().split()[0] if ln.strip() else ""
                if "-" in token:
                    ref, pin = token.split("-", 1)
                    nodes.append({"ref": ref.strip(), "pin": pin.strip(), "pin_name": ""})
            if name:
                nets.append({"name": name, "nodes": nodes})
        buf.clear()

    for raw in text.splitlines():
        s = raw.strip()
        if s == "[":
            _flush()
            mode = "comp"
        elif s == "(":
            _flush()
            mode = "net"
        elif s in ("]", ")"):
            _flush()
            mode = ""
        elif mode and s:
            buf.append(s)
    _flush()
    return _normalize_netlist_dict({"components": comps, "nets": nets}, source_format="protel_net")


def parse_netlist(raw: bytes | str, *, filename: str = "board.json") -> dict[str, Any]:
    """Auto-detect and parse JSON, KiCad ``.net``, or Protel/Altium text netlist."""
    text = _decode_bytes(raw) if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    if not text.strip():
        raise ValueError("网表内容为空")
    ext = Path(filename or "").suffix.lower()
    stripped = text.lstrip()
    if ext == ".json" or stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"JSON 网表解析失败：{exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError("JSON 网表顶层必须是对象（包含 components / nets）")
        return _normalize_netlist_dict(obj, source_format="json_netlist")
    if "(export" in stripped[:300] or "(net " in stripped[:1000]:
        return _parse_kicad_sexp_net(text)
    if "\n[" in text or stripped.startswith("[") or "\n(" in text:
        return _parse_protel_net(text)
    raise ValueError(f"无法识别的网表格式：{filename}（支持 JSON / KiCad .net / Protel 文本网表）")


def parse_bom(raw: bytes | str, *, filename: str = "bom.csv") -> dict[str, Any]:
    """Parse and review a BOM CSV/TSV file with bilingual column detection."""
    text = _decode_bytes(raw) if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    if not text.strip():
        raise ValueError("BOM 内容为空")
    sample = "\n".join(text.splitlines()[:5])
    if "\t" in sample and sample.count("\t") >= sample.count(","):
        delim = "\t"
    elif ";" in sample and sample.count(";") > sample.count(","):
        delim = ";"
    else:
        delim = ","
    rows = [
        [str(c).strip() for c in r]
        for r in csv.reader(io.StringIO(text), delimiter=delim)
        if any(str(c).strip() for c in r)
    ]
    if not rows:
        raise ValueError("BOM 中无有效行")

    header_idx = -1
    cols: dict[str, int] = {}
    for ri, row in enumerate(rows[:5]):
        cand: dict[str, int] = {}
        for ci, h in enumerate(row):
            nh = _norm_hdr(h)
            for field, aliases in _BOM_ALIASES.items():
                if field not in cand and nh in aliases:
                    cand[field] = ci
                    break
        if "ref" in cand and ("value" in cand or "footprint" in cand):
            header_idx = ri
            cols = cand
            break
    if header_idx < 0:
        raise ValueError("无法识别 BOM 表头：请至少包含 Designator/位号 与 Value/器件 或 Footprint/封装 列")

    items: list[dict[str, Any]] = []
    issues: list[dict[str, str]] = []
    seen_refs: set[str] = set()
    ic_count = 0
    decoupling_count = 0

    def _cell(row: list[str], field: str) -> str:
        idx = cols.get(field)
        return row[idx].strip() if (idx is not None and idx < len(row)) else ""

    for line_no, row in enumerate(rows[header_idx + 1 :], start=header_idx + 2):
        ref_raw = _cell(row, "ref")
        val = _cell(row, "value")
        fp = _cell(row, "footprint")
        mpn = _cell(row, "mpn")
        rating = _cell(row, "rating")
        if not ref_raw:
            continue
        refs = [r.strip() for r in re.split(r"[,;\s]+", ref_raw) if r.strip()]
        for ref in refs:
            if ref in seen_refs:
                issues.append(
                    {
                        "code": "duplicate_ref",
                        "severity": "error",
                        "ref": ref,
                        "message": f"第 {line_no} 行位号重复：{ref}",
                    }
                )
            seen_refs.add(ref)
            if ref.upper().startswith("U"):
                ic_count += 1
            if ref.upper().startswith("C") and re.search(r"(100n|0\.1u|104|4\.7u|10u)", val, re.I):
                decoupling_count += 1
        if not fp:
            issues.append(
                {
                    "code": "missing_footprint",
                    "severity": "warning",
                    "ref": ref_raw,
                    "message": f"第 {line_no} 行缺少封装信息：{ref_raw}",
                }
            )
        items.append(
            {
                "ref": ref_raw,
                "refs": refs,
                "value": val,
                "footprint": fp,
                "mpn": mpn,
                "rating": rating,
                "qty": len(refs),
            }
        )

    if ic_count > 0 and decoupling_count < ic_count:
        issues.append(
            {
                "code": "low_decoupling_caps",
                "severity": "warning",
                "ref": "BOM",
                "message": f"检测到 {ic_count} 颗 IC（U*），但去耦电容（100nF/0.1uF/4.7uF/10uF）仅 {decoupling_count} 颗，建议核对电源去耦配比",
            }
        )

    errors = sum(1 for i in issues if i["severity"] == "error")
    warnings = sum(1 for i in issues if i["severity"] == "warning")
    return {
        "ok": errors == 0,
        "filename": filename,
        "items": items,
        "issues": issues,
        "stats": {
            "line_count": len(items),
            "unique_refs": len(seen_refs),
            "ic_count": ic_count,
            "decoupling_caps": decoupling_count,
            "errors": errors,
            "warnings": warnings,
        },
    }


def _find_mcu_ref(netlist: dict[str, Any], explicit_ref: str = "") -> str:
    if explicit_ref:
        return explicit_ref.strip()
    for c in netlist.get("components") or []:
        if re.search(r"STM32|GD32|ESP32|CH32|AT32|RP2040|NRF52", c.get("value", ""), re.I):
            return c["ref"]
    counts: dict[str, int] = {}
    for n in netlist.get("nets") or []:
        for nd in n.get("nodes") or []:
            r = nd.get("ref", "")
            if r.upper().startswith("U"):
                counts[r] = counts.get(r, 0) + 1
    return max(counts, key=counts.get) if counts else ""


def _resistor_connected_to_rail(
    net_name: str,
    net_by_name: dict[str, list[dict[str, str]]],
    node_nets_by_ref: dict[str, set[str]],
    rail_re: re.Pattern[str],
) -> bool:
    for nd in net_by_name.get(net_name, []):
        ref = nd.get("ref", "")
        if not ref.upper().startswith("R"):
            continue
        other_nets = node_nets_by_ref.get(ref, set())
        if any(rail_re.match(on) for on in other_nets if on != net_name):
            return True
    return False


def _cap_connected_to_gnd(
    net_name: str,
    net_by_name: dict[str, list[dict[str, str]]],
    node_nets_by_ref: dict[str, set[str]],
) -> bool:
    for nd in net_by_name.get(net_name, []):
        ref = nd.get("ref", "")
        if not ref.upper().startswith("C"):
            continue
        other_nets = node_nets_by_ref.get(ref, set())
        if any(_GND_NET_RE.match(on) for on in other_nets if on != net_name):
            return True
    return False


def check_pinout_sync(
    ioc_raw: bytes | str,
    netlist_raw: bytes | str,
    *,
    netlist_filename: str = "board.json",
    mcu_ref: str = "",
) -> dict[str, Any]:
    """Cross-check STM32CubeMX ``.ioc`` pinout against schematic netlist."""
    ioc_text = _decode_bytes(ioc_raw) if isinstance(ioc_raw, (bytes, bytearray)) else str(ioc_raw or "")
    ioc = emb_imp.parse_stm32_ioc(ioc_text)
    netlist = parse_netlist(netlist_raw, filename=netlist_filename)

    chosen_mcu = _find_mcu_ref(netlist, mcu_ref)
    if not chosen_mcu:
        return {
            "ok": False,
            "verdict": "undetermined",
            "mcu_ref": "",
            "checked_pins": 0,
            "issues": [
                {
                    "code": "mcu_not_found",
                    "severity": "error",
                    "pin": "",
                    "signal": "",
                    "net": "",
                    "message": "网表中未识别出 MCU 元件，请显式指定 mcu_ref",
                    "fix_hint": "在参数中传入 mcu_ref（如 U1）",
                }
            ],
            "summary": "未识别到 MCU，无法核对",
        }

    net_by_name: dict[str, list[dict[str, str]]] = {n["name"]: list(n["nodes"]) for n in netlist["nets"]}
    node_nets_by_ref: dict[str, set[str]] = {}
    mcu_pin_to_net: dict[str, str] = {}
    for net in netlist["nets"]:
        nname = net["name"]
        for nd in net["nodes"]:
            ref = nd["ref"]
            node_nets_by_ref.setdefault(ref, set()).add(nname)
            if ref == chosen_mcu:
                for cand in (nd.get("pin_name", ""), nd.get("pin", "")):
                    m = _PIN_BASE_RE.search(cand.upper())
                    if m:
                        mcu_pin_to_net[m.group(1)] = nname

    issues: list[dict[str, Any]] = []
    checked = 0
    ioc_pins = {p["pin"]: p for p in ioc.get("pins") or []}

    # 1. Check .ioc pins against netlist connectivity & functional checks
    for pin_name, pinfo in sorted(ioc_pins.items()):
        sig = str(pinfo.get("signal") or "").strip()
        if not sig or sig.startswith("RCC_"):
            continue
        checked += 1
        net_name = mcu_pin_to_net.get(pin_name, "")
        if not net_name or net_name.lower().startswith("unconnected"):
            issues.append(
                {
                    "code": "pin_unconnected",
                    "severity": "error",
                    "pin": pin_name,
                    "signal": sig,
                    "net": net_name,
                    "message": f".ioc 配置了 {pin_name}={sig}，但在原理图网表（{chosen_mcu}）上未连接或悬空",
                    "fix_hint": f"核对 {chosen_mcu} 引脚 {pin_name} 的网络连线与封装引脚定义",
                }
            )
            continue

        # 2. UART TX-to-TX / RX-to-RX straight connection check
        nodes_on_net = net_by_name.get(net_name, [])
        if _UART_TX_RE.search(sig):
            peer_tx = [
                f"{nd['ref']}.{nd.get('pin_name') or nd.get('pin')}"
                for nd in nodes_on_net
                if nd["ref"] != chosen_mcu and _UART_TX_RE.search(nd.get("pin_name", ""))
            ]
            if peer_tx:
                issues.append(
                    {
                        "code": "uart_tx_rx_straight",
                        "severity": "error",
                        "pin": pin_name,
                        "signal": sig,
                        "net": net_name,
                        "message": f"UART TX 直连风险：MCU {pin_name}({sig}) 与 {', '.join(peer_tx)} 同挂网络 {net_name}，未与对方 RX 交叉",
                        "fix_hint": "将 MCU TX 改为连接外设 RX",
                    }
                )
        elif _UART_RX_RE.search(sig):
            peer_rx = [
                f"{nd['ref']}.{nd.get('pin_name') or nd.get('pin')}"
                for nd in nodes_on_net
                if nd["ref"] != chosen_mcu and _UART_RX_RE.search(nd.get("pin_name", ""))
            ]
            if peer_rx:
                issues.append(
                    {
                        "code": "uart_tx_rx_straight",
                        "severity": "error",
                        "pin": pin_name,
                        "signal": sig,
                        "net": net_name,
                        "message": f"UART RX 直连风险：MCU {pin_name}({sig}) 与 {', '.join(peer_rx)} 同挂网络 {net_name}，未与对方 TX 交叉",
                        "fix_hint": "将 MCU RX 改为连接外设 TX",
                    }
                )

        # 3. I2C pull-up resistor check
        if _I2C_RE.search(sig):
            if not _resistor_connected_to_rail(net_name, net_by_name, node_nets_by_ref, _POWER_NET_RE):
                issues.append(
                    {
                        "code": "i2c_missing_pullup",
                        "severity": "warning",
                        "pin": pin_name,
                        "signal": sig,
                        "net": net_name,
                        "message": f"I2C 总线 {pin_name}({sig}) 所在网络 {net_name} 未检测到上拉电阻至 VDD/3V3",
                        "fix_hint": f"在 {net_name} 与 VDD/3V3 之间增加 4.7kΩ（或 2.2kΩ）上拉电阻",
                    }
                )

        # 4. SWD debug pin reassignment check
        if pin_name in _SWD_PINS and _SWD_PINS[pin_name] not in sig.upper():
            issues.append(
                {
                    "code": "swd_conflict",
                    "severity": "warning",
                    "pin": pin_name,
                    "signal": sig,
                    "net": net_name,
                    "message": f"SWD 调试引脚 {pin_name} 在 .ioc 中被复用为 {sig}，可能导致下载/在线调试失联",
                    "fix_hint": f"建议保留 {pin_name} 为 SYS_{_SWD_PINS[pin_name]}",
                }
            )

    # 5. NRST & BOOT0 essential circuit checks (from netlist pin_name)
    for net in netlist["nets"]:
        nname = net["name"]
        for nd in net["nodes"]:
            if nd["ref"] != chosen_mcu:
                continue
            pn = (nd.get("pin_name") or "").upper()
            if pn in ("NRST", "RESET", "NRESET"):
                has_pu = _resistor_connected_to_rail(nname, net_by_name, node_nets_by_ref, _POWER_NET_RE)
                has_cap = _cap_connected_to_gnd(nname, net_by_name, node_nets_by_ref)
                if not has_cap:
                    issues.append(
                        {
                            "code": "missing_nrst_circuit",
                            "severity": "warning",
                            "pin": nd.get("pin") or "NRST",
                            "signal": "NRST",
                            "net": nname,
                            "message": f"复位脚 NRST（网络 {nname}）未检测到对地滤波电容（推荐 100nF）",
                            "fix_hint": f"在 {nname} 与 GND 之间增加 100nF 电容"
                            + ("及 10kΩ 上拉" if not has_pu else ""),
                        }
                    )
            elif pn == "BOOT0":
                has_pd = _resistor_connected_to_rail(nname, net_by_name, node_nets_by_ref, _GND_NET_RE)
                direct_gnd = bool(_GND_NET_RE.match(nname))
                if not has_pd and not direct_gnd:
                    issues.append(
                        {
                            "code": "missing_boot0_pulldown",
                            "severity": "error",
                            "pin": nd.get("pin") or "BOOT0",
                            "signal": "BOOT0",
                            "net": nname,
                            "message": f"启动脚 BOOT0（网络 {nname}）未检测到下拉电阻到 GND，上电启动模式不确定",
                            "fix_hint": f"在 {nname} 与 GND 之间增加 10kΩ 下拉电阻",
                        }
                    )

    errors = sum(1 for i in issues if i["severity"] == "error")
    warnings = sum(1 for i in issues if i["severity"] == "warning")
    verdict = "fail" if errors > 0 else "pass"
    return {
        "ok": errors == 0,
        "verdict": verdict,
        "mcu": ioc.get("mcu") or "",
        "mcu_ref": chosen_mcu,
        "checked_pins": checked,
        "error_count": errors,
        "warning_count": warnings,
        "issues": issues,
        "summary": f"核对 {chosen_mcu} 共 {checked} 个引脚：错误 {errors} 项，警告 {warnings} 项（结论：{verdict}）",
    }
