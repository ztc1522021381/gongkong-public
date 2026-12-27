"""sigrok-cli logic analyzer protocol decoding adapter (Layer 4: embedded)."""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any

import runtime
from gk.bus.adapters import ActionSpec, AdapterResult

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_:=,.-]{0,63}$")
_ANOMALY_RE = re.compile(r"\b(NACK|NAK|ERROR|ERR|FRAMING|PARITY|OVERFLOW|CRC_FAIL|STUFF)\b", re.I)


def parse_sigrok_decoded(text: str, *, protocol: str = "") -> dict[str, Any]:
    """Parse ``sigrok-cli -P ...`` decoded stdout into structured frames and anomalies."""
    frames: list[dict[str, Any]] = []
    anomalies: list[dict[str, Any]] = []
    for idx, raw in enumerate((text or "").splitlines()):
        line = raw.strip()
        if not line:
            continue
        proto = protocol
        decoded = line
        if ":" in line:
            left, right = line.split(":", 1)
            if re.fullmatch(r"[A-Za-z0-9_-]{1,24}", left.strip()):
                proto = left.strip()
                decoded = right.strip()
        hex_match = re.findall(r"\b0x[0-9a-fA-F]+\b|\b[0-9A-Fa-f]{2}\b", decoded)
        item = {"seq": idx + 1, "protocol": proto, "decoded": decoded[:300], "hex": " ".join(hex_match[:16])}
        frames.append(item)
        if _ANOMALY_RE.search(decoded):
            anomalies.append(item)
    return {
        "protocol": protocol or (frames[0]["protocol"] if frames else "unknown"),
        "frames": frames[:500],
        "anomalies": anomalies[:100],
    }


def _locate_sigrok(configured_binary: str = "") -> str | None:
    if configured_binary:
        p = Path(configured_binary)
        return str(p) if p.is_file() else None
    return shutil.which("sigrok-cli") or shutil.which("sigrok-cli.exe")


class SigrokLogicAdapter:
    adapter_id = "sigrok_logic"
    slot = "instrument"
    transport = "cli"
    license = "GPL-3.0-external"

    def __init__(self, *, binary: str = ""):
        self._binary = str(binary or "").strip()

    def health(self) -> dict[str, Any]:
        exe = _locate_sigrok(self._binary)
        if not exe:
            return {
                "available": False,
                "reason": "missing",
                "install_hint": "未检测到 sigrok-cli，请安装 sigrok-cli 或在 config/embedded_adapters.json 中设置 sigrok_logic.binary。",
            }
        return {"available": True, "binary": exe}

    def actions(self) -> list[ActionSpec]:
        return [
            ActionSpec(
                name="inst.logic_capture",
                risk="L0_READ",
                rollback="auto_cleanup",
                timeout_s=30.0,
                description="调用 sigrok-cli 抓取逻辑分析仪通道并做 I2C/SPI/UART/CAN 协议解码。",
            ),
        ]

    def invoke(self, action: str, params: dict[str, Any], ctx: Any) -> AdapterResult:
        if action != "inst.logic_capture":
            return AdapterResult(
                False, self.adapter_id, action, f"不支持的动作：{action}", error_code="action_not_found"
            )
        exe = _locate_sigrok(self._binary)
        if not exe:
            return AdapterResult(
                False, self.adapter_id, action, "未检测到 sigrok-cli 可执行文件", error_code="tool_missing"
            )

        driver = str(params.get("driver") or "fx2lafw").strip()
        sample_rate = str(params.get("sample_rate") or "1M").strip()
        channels = str(params.get("channels") or "").strip()
        decoder = str(params.get("decoder") or "").strip()
        samples = max(100, min(1_000_000, int(params.get("samples") or 10000)))

        for field_name, val in (
            ("driver", driver),
            ("sample_rate", sample_rate),
            ("channels", channels),
            ("decoder", decoder),
        ):
            if val and not _SAFE_TOKEN_RE.fullmatch(val):
                return AdapterResult(
                    False, self.adapter_id, action, f"非法参数 {field_name}={val!r}", error_code="bad_param"
                )

        cmd = [exe, "--driver", driver, "--config", f"samplerate={sample_rate}", "--samples", str(samples)]
        if channels:
            cmd.extend(["--channels", channels])
        if decoder:
            cmd.extend(["-P", decoder])
        res = runtime.exec_cmd(cmd, timeout=30.0, env=runtime.minimal_env())
        out = (res.stdout or "") + (res.stderr or "")
        decoded = parse_sigrok_decoded(res.stdout or "", protocol=decoder.split(":", 1)[0] if decoder else "")
        ok = res.returncode == 0
        return AdapterResult(
            ok,
            self.adapter_id,
            action,
            f"sigrok 解码 {len(decoded['frames'])} 帧、异常 {len(decoded['anomalies'])} 条",
            data={"returncode": res.returncode, **decoded, "raw_tail": out[-1000:]},
            error_code="" if ok else "capture_failed",
        )
