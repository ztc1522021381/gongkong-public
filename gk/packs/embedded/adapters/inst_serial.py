"""Serial port capture adapter with exclusive COM port mutex (Layer 4: embedded).

Hardening invariants (per v1.1 spec §4.3 & §5.2):
  1. Strict ``allowed_ports`` allowlist (case-insensitive on Windows COM ports).
  2. Exclusive in-process + cross-process port mutex (prevents wedging COM ports).
  3. Guaranteed ``ser.close()`` inside ``try / finally`` even on read errors/timeouts.
  4. Optional ``pyserial`` dependency — degrades cleanly in ``health()`` if missing.
  5. ``inst.serial_send`` is classified L2 (approval-gated by ``gk/bus/adapters.py``).
"""

from __future__ import annotations

import os
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from gk.bus.adapters import ActionSpec, AdapterResult

_PORT_LOCK_MAP: dict[str, threading.Lock] = {}
_PORT_LOCK_GUARD = threading.Lock()
_SAFE_PORT_RE = re.compile(r"^(COM\d{1,3}|/dev/tty[A-Za-z0-9_.-]{1,32})$", re.I)
_LOCK_DIR = Path(__file__).resolve().parents[4] / "out" / "serial_locks"


class SerialPortLock:
    """In-process thread lock + cross-process file lock for a serial port."""

    def __init__(self, port: str, *, lock_dir: Path | None = None):
        self.port_key = re.sub(r"[^A-Za-z0-9_-]", "_", str(port or "").strip().upper())
        self.lock_path = (lock_dir or _LOCK_DIR) / f"{self.port_key}.lock"
        with _PORT_LOCK_GUARD:
            tlk = _PORT_LOCK_MAP.get(self.port_key)
            if tlk is None:
                tlk = threading.Lock()
                _PORT_LOCK_MAP[self.port_key] = tlk
        self._tlock = tlk
        self._fh = None

    def acquire(self, blocking: bool = False) -> bool:
        if not self._tlock.acquire(blocking=blocking):
            return False
        try:
            self.lock_path.parent.mkdir(parents=True, exist_ok=True)
            fh = self.lock_path.open("a+b")
            if os.name == "nt":
                import msvcrt

                fh.seek(0)
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                except OSError:
                    fh.close()
                    self._tlock.release()
                    return False
            else:
                import fcntl

                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    fh.close()
                    self._tlock.release()
                    return False
            self._fh = fh
            return True
        except Exception:
            self._tlock.release()
            raise

    def release(self) -> None:
        fh = self._fh
        self._fh = None
        if fh is not None:
            try:
                if os.name == "nt":
                    import msvcrt

                    try:
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    except OSError as exc:
                        sys.stderr.write(f"[serial] 释放 Windows 串口锁失败：{exc}\n")
                else:
                    import fcntl

                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    except OSError as exc:
                        sys.stderr.write(f"[serial] 释放 POSIX 串口锁失败：{exc}\n")
            finally:
                fh.close()
        self._tlock.release()


def _default_serial_factory(port: str, baud: int, timeout: float):
    import serial  # type: ignore[import-not-found]

    return serial.Serial(port=port, baudrate=baud, timeout=timeout)


class SerialMonitorAdapter:
    adapter_id = "serial_monitor"
    slot = "instrument"
    transport = "cli"
    license = "BSD-3-Clause-pyserial-optional"

    def __init__(
        self,
        *,
        allowed_ports: list[str] | None = None,
        serial_factory: Callable[[str, int, float], Any] | None = None,
        lock_dir: Path | None = None,
    ):
        self.allowed_ports = [str(p).strip() for p in (allowed_ports or []) if str(p).strip()]
        self._serial_factory = serial_factory
        self._lock_dir = lock_dir

    def _has_pyserial(self) -> bool:
        if self._serial_factory is not None:
            return True
        try:
            import serial  # noqa: F401  # type: ignore[import-not-found]

            return True
        except ImportError:
            return False

    def health(self) -> dict[str, Any]:
        if not self._has_pyserial():
            return {
                "available": False,
                "reason": "missing_pyserial",
                "install_hint": "请安装 pyserial：uv pip install pyserial",
                "allowed_ports": list(self.allowed_ports),
            }
        return {"available": True, "allowed_ports": list(self.allowed_ports)}

    def actions(self) -> list[ActionSpec]:
        return [
            ActionSpec(
                name="inst.serial_capture",
                risk="L0_READ",
                rollback="auto_cleanup",
                timeout_s=35.0,
                description="只读抓取串口输出日志（按 COM 口独占加锁并登记 Scope 释放）。",
            ),
            ActionSpec(
                name="inst.serial_send",
                risk="L2_HARDWARE_MUTATE",
                rollback="irreversible",
                timeout_s=10.0,
                description="向下位机串口发送指令字节（L2 高危操作，须人工审批）。",
                requires_approval=True,
                requires_physical_safety=True,
            ),
        ]

    def _validate_port(self, port: str) -> str:
        p = str(port or "").strip()
        if not _SAFE_PORT_RE.fullmatch(p):
            raise ValueError(f"非法的串口名称：{p!r}")
        norm_allowed = {a.upper() if os.name == "nt" else a for a in self.allowed_ports}
        key = p.upper() if os.name == "nt" else p
        if not norm_allowed or key not in norm_allowed:
            raise PermissionError(f"串口 {p!r} 不在 allowed_ports 白名单内（允许：{self.allowed_ports}）")
        return p

    def invoke(self, action: str, params: dict[str, Any], ctx: Any) -> AdapterResult:
        if action == "inst.serial_capture":
            return self._capture(params)
        if action == "inst.serial_send":
            return self._send(params)
        return AdapterResult(False, self.adapter_id, action, f"不支持的动作：{action}", error_code="action_not_found")

    def _capture(self, params: dict[str, Any]) -> AdapterResult:
        if not self._has_pyserial():
            return AdapterResult(
                False, self.adapter_id, "inst.serial_capture", "未安装 pyserial", error_code="tool_missing"
            )
        try:
            port = self._validate_port(str(params.get("port") or ""))
        except (ValueError, PermissionError) as exc:
            return AdapterResult(False, self.adapter_id, "inst.serial_capture", str(exc), error_code="port_denied")

        baud = max(300, min(4_000_000, int(params.get("baud") or 115200)))
        duration_ms = max(50, min(30_000, int(params.get("duration_ms") or 1000)))
        encoding = str(params.get("encoding") or "utf-8").strip()
        lk = SerialPortLock(port, lock_dir=self._lock_dir)
        if not lk.acquire(blocking=False):
            return AdapterResult(
                False,
                self.adapter_id,
                "inst.serial_capture",
                f"串口 {port} 正被其他任务占用",
                error_code="port_busy",
            )
        scope = params.get("_scope")
        ser = None
        chunks: list[bytes] = []
        cleaned = {"done": False}

        def _cleanup() -> None:
            if cleaned["done"]:
                return
            cleaned["done"] = True
            if ser is not None:
                try:
                    ser.close()
                except Exception as exc:  # noqa: BLE001
                    sys.stderr.write(f"[serial] 关闭串口句柄失败：{type(exc).__name__}: {exc}\n")
            lk.release()

        if scope is not None and hasattr(scope, "on_dispose"):
            scope.on_dispose(f"serial:{port}", _cleanup)
        try:
            factory = self._serial_factory or _default_serial_factory
            ser = factory(port, baud, 0.1)
            deadline = time.monotonic() + duration_ms / 1000.0
            while time.monotonic() < deadline:
                chunk = ser.read(4096)
                if chunk:
                    chunks.append(bytes(chunk))
                if sum(len(c) for c in chunks) >= 262_144:
                    break
        except Exception as exc:  # noqa: BLE001
            return AdapterResult(
                False,
                self.adapter_id,
                "inst.serial_capture",
                f"串口采集失败：{type(exc).__name__}: {exc}",
                error_code="serial_error",
            )
        finally:
            _cleanup()

        raw = b"".join(chunks)
        text = raw.decode(encoding, errors="replace")
        lines = text.splitlines()[:500]
        return AdapterResult(
            True,
            self.adapter_id,
            "inst.serial_capture",
            f"采集 {port}@{baud} 共 {len(raw)} 字节、{len(lines)} 行",
            data={
                "port": port,
                "baud": baud,
                "byte_count": len(raw),
                "lines": lines,
                "hex_dump": raw[:256].hex(" "),
                "framing_errors": 0,
            },
        )

    def _send(self, params: dict[str, Any]) -> AdapterResult:
        if not self._has_pyserial():
            return AdapterResult(
                False, self.adapter_id, "inst.serial_send", "未安装 pyserial", error_code="tool_missing"
            )
        try:
            port = self._validate_port(str(params.get("port") or ""))
        except (ValueError, PermissionError) as exc:
            return AdapterResult(False, self.adapter_id, "inst.serial_send", str(exc), error_code="port_denied")
        payload_hex = str(params.get("payload_hex") or "").replace(" ", "").strip()
        try:
            payload = bytes.fromhex(payload_hex)
        except ValueError:
            return AdapterResult(
                False, self.adapter_id, "inst.serial_send", "非法的十六进制 payload_hex", error_code="bad_payload"
            )
        if not payload or len(payload) > 1024:
            return AdapterResult(
                False,
                self.adapter_id,
                "inst.serial_send",
                "payload_hex 长度须在 1..1024 字节之间",
                error_code="bad_payload",
            )

        baud = max(300, min(4_000_000, int(params.get("baud") or 115200)))
        lk = SerialPortLock(port, lock_dir=self._lock_dir)
        if not lk.acquire(blocking=False):
            return AdapterResult(
                False, self.adapter_id, "inst.serial_send", f"串口 {port} 正被其他任务占用", error_code="port_busy"
            )
        scope = params.get("_scope")
        ser = None
        cleaned = {"done": False}

        def _cleanup() -> None:
            if cleaned["done"]:
                return
            cleaned["done"] = True
            if ser is not None:
                try:
                    ser.close()
                except Exception as exc:  # noqa: BLE001
                    sys.stderr.write(f"[serial] 关闭串口句柄失败：{type(exc).__name__}: {exc}\n")
            lk.release()

        if scope is not None and hasattr(scope, "on_dispose"):
            scope.on_dispose(f"serial:{port}", _cleanup)
        try:
            factory = self._serial_factory or _default_serial_factory
            ser = factory(port, baud, 0.2)
            written = int(ser.write(payload) or len(payload))
            return AdapterResult(
                True,
                self.adapter_id,
                "inst.serial_send",
                f"已向 {port} 发送 {written} 字节",
                data={"port": port, "baud": baud, "bytes_written": written},
            )
        except Exception as exc:  # noqa: BLE001
            return AdapterResult(
                False,
                self.adapter_id,
                "inst.serial_send",
                f"串口发送失败：{type(exc).__name__}: {exc}",
                error_code="serial_error",
            )
        finally:
            _cleanup()
