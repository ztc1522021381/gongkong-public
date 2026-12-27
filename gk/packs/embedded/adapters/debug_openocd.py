"""OpenOCD debug & flash adapter + Cortex-M HardFault decoder + shared G1 helpers (Layer 4: embedded).

Strict invariants:
  - All CLI calls go through ``runtime.exec_cmd()`` with discrete argv lists (zero shell/split).
  - Every ``debug.*`` operation acquires the host-level ``probe_lock`` (injected via
    ``_probe_lock_factory`` from ``flash_approvals`` or local cross-process fallback) and
    registers release on ``Scope.on_dispose()``.
  - G1 chip ID address follows ``DBGMCU_IDCODE_BY_FAMILY`` (never hardcoded only to F4);
    omitting ``expected_chip`` always sets ``chip_id_verified=False``.
  - G1 firmware backups are written persistently under ``out/flash_backups/<tenant>/<ticket>/``
    starting at ``load_addr`` with page-aligned size >= image size (never hardcoded 64 KB
    and never stored inside the expiring ``out/flash_snapshots/`` directory).
"""

from __future__ import annotations

import os
import re
import shutil
import sys
import threading
from pathlib import Path
from typing import Any

import policy
import runtime
from gk.bus.adapters import ActionSpec, AdapterResult

_CLI_TIMEOUT_S = 60.0
_ROOT_DIR = Path(__file__).resolve().parents[4]
_BACKUP_ROOT = _ROOT_DIR / "out" / "flash_backups"
_PROBE_LOCK_DIR = _ROOT_DIR / "out" / "probe_locks"
_MAX_BACKUP_BYTES = 2 * 1024 * 1024
_PAGE_BYTES = 4096

# STM32 DBGMCU_IDCODE register addresses by MCU family
DBGMCU_IDCODE_BY_FAMILY: dict[str, int] = {
    "stm32f0": 0x4001_5800,
    "stm32g0": 0x4001_5800,
    "stm32l0": 0x4001_5800,
    "stm32f1": 0xE004_2000,
    "stm32f2": 0xE004_2000,
    "stm32f3": 0xE004_2000,
    "stm32f4": 0xE004_2000,
    "stm32f7": 0xE004_2000,
    "stm32l4": 0xE004_2000,
    "stm32g4": 0xE004_2000,
    "stm32h7": 0x5C00_1000,
}

_LOCAL_PROBE_LOCKS: dict[str, threading.Lock] = {}
_LOCAL_PROBE_GUARD = threading.Lock()


class _FallbackProbeLock:
    """Cross-process + thread mutex used when invoked standalone without approvals.probe_lock."""

    def __init__(self, key: str):
        safe = re.sub(r"[^A-Za-z0-9_-]", "_", key or "global_swd")
        self.lock_path = _PROBE_LOCK_DIR / f"{safe}.lock"
        with _LOCAL_PROBE_GUARD:
            tlk = _LOCAL_PROBE_LOCKS.get(safe)
            if tlk is None:
                tlk = threading.Lock()
                _LOCAL_PROBE_LOCKS[safe] = tlk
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
                        sys.stderr.write(f"[probe] 释放 Windows 探针锁失败：{exc}\n")
                else:
                    import fcntl

                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                    except OSError as exc:
                        sys.stderr.write(f"[probe] 释放 POSIX 探针锁失败：{exc}\n")
            finally:
                fh.close()
        self._tlock.release()


def acquire_probe_lock(params: dict[str, Any], probe_serial: str, ctx: Any) -> tuple[Any | None, Any]:
    """Acquire host-wide probe lock and register cleanup on ``Scope.on_dispose()``."""
    tid = str(getattr(ctx, "tenant_id", "default") or "default")
    factory = params.get("_probe_lock_factory")
    lk = factory(probe_serial) if callable(factory) else _FallbackProbeLock(f"{tid}_{probe_serial or 'global'}")
    if not lk.acquire(blocking=False):
        return None, lambda: None
    released = {"done": False}

    def _release() -> None:
        if released["done"]:
            return
        released["done"] = True
        lk.release()

    scope = params.get("_scope")
    if scope is not None and hasattr(scope, "on_dispose"):
        scope.on_dispose(f"probe:{probe_serial or 'global'}", _release)
    return lk, _release


def resolve_idcode_addr(mcu_family: str = "", explicit_addr: str = "") -> str:
    """Resolve DBGMCU_IDCODE address from explicit override or STM32 family table."""
    ea = str(explicit_addr or "").strip()
    if ea:
        if not policy.HEX_ADDR_RE.fullmatch(ea):
            raise ValueError(f"非法的 idcode_addr：{ea!r}")
        return ea
    fam = str(mcu_family or "").strip().lower()
    for prefix, addr in DBGMCU_IDCODE_BY_FAMILY.items():
        if fam.startswith(prefix):
            return hex(addr)
    # Default STM32F4/F1/L4/G4 family address
    return hex(DBGMCU_IDCODE_BY_FAMILY["stm32f4"])


def persistent_backup_path(tenant_id: str, ticket_id: str, snap_stem: str) -> Path:
    safe_t = re.sub(r"[^A-Za-z0-9_-]", "_", str(tenant_id or "default"))[:48] or "default"
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "_", str(ticket_id or "manual"))[:64] or "manual"
    safe_stem = re.sub(r"[^A-Za-z0-9_.-]", "_", str(snap_stem or "fw"))[:64] or "fw"
    out_dir = _BACKUP_ROOT / safe_t / safe_id
    out_dir.mkdir(parents=True, exist_ok=True)
    return out_dir / f"{safe_stem}.backup.bin"


def compute_backup_size(snap: Path, explicit_size: int = 0) -> int:
    if explicit_size and int(explicit_size) > 0:
        raw_sz = int(explicit_size)
    else:
        file_sz = snap.stat().st_size if snap.is_file() else 0
        # For .hex/.elf/.axf containers, reserve at least file_sz rounded up to 4KB page (min 64KB)
        raw_sz = max(file_sz, 0x10000)
    aligned = ((raw_sz + _PAGE_BYTES - 1) // _PAGE_BYTES) * _PAGE_BYTES
    return min(aligned, _MAX_BACKUP_BYTES)


_CFSR_BITS: tuple[tuple[int, str, str], ...] = (
    (1 << 0, "IACCVIOL", "指令访问违例（检查 PC/函数指针是否指向非法地址或未对齐）"),
    (1 << 1, "DACCVIOL", "数据访问违例（检查 MMFAR 指向的空指针/越界/只读区写入）"),
    (1 << 7, "MMARVALID", "MMFAR 地址有效"),
    (1 << 8, "IBUSERR", "取指总线错误"),
    (1 << 9, "PRECISERR", "精确数据总线错误（查看 BFAR 定位确切非法地址）"),
    (1 << 10, "IMPRECISERR", "非精确数据总线错误（常见于写缓冲/DMA/外设时钟未开启）"),
    (1 << 15, "BFARVALID", "BFAR 地址有效"),
    (1 << 16, "UNDEFINSTR", "未定义指令（栈破坏、错误函数指针或指令集不匹配）"),
    (1 << 17, "INVSTATE", "非法执行状态（检查 Thumb 位/EPSR）"),
    (1 << 18, "INVPC", "非法 PC 加载（异常返回 EXC_RETURN 被破坏）"),
    (1 << 24, "UNALIGNED", "非对齐内存访问"),
    (1 << 25, "DIVBYZERO", "除零异常（检查除法运算分母）"),
)


def parse_hardfault_regs(raw: str | dict[str, int]) -> dict[str, Any]:
    """Decode Cortex-M ``CFSR`` / ``HFSR`` / ``MMFAR`` / ``BFAR`` into root-cause hints."""
    regs: dict[str, int] = {}
    if isinstance(raw, dict):
        for k, v in raw.items():
            regs[str(k).upper()] = int(v)
    else:
        for name, val in re.findall(
            r"\b(CFSR|HFSR|MMFAR|BFAR|PC|LR|SP|PSR|R\d+)\s*[:=]\s*(0x[0-9a-fA-F]+)", str(raw or ""), re.I
        ):
            regs[name.upper()] = int(val, 16)

    cfsr = regs.get("CFSR", 0)
    hfsr = regs.get("HFSR", 0)
    flags: list[str] = []
    hints: list[str] = []
    for bit, name, hint in _CFSR_BITS:
        if cfsr & bit:
            flags.append(name)
            if name not in ("MMARVALID", "BFARVALID"):
                hints.append(hint)
    if hfsr & (1 << 30):
        flags.append("FORCED")
        hints.append("由可配置故障（MemManage/Bus/UsageFault）升级触发 HardFault")
    if hfsr & (1 << 1):
        flags.append("VECTTBL")
        hints.append("向量表读取总线错误（检查 VTOR 与启动文件）")

    return {
        "registers": {k: hex(v) for k, v in regs.items()},
        "fault_flags": flags,
        "mmfar": hex(regs["MMFAR"]) if (cfsr & (1 << 7)) and "MMFAR" in regs else None,
        "bfar": hex(regs["BFAR"]) if (cfsr & (1 << 15)) and "BFAR" in regs else None,
        "root_cause_hints": hints or (["未检测到典型 Fault 位域置位"] if regs else []),
    }


def _locate_openocd(configured_binary: str = "") -> str | None:
    if configured_binary:
        p = Path(configured_binary)
        return str(p) if p.is_file() else None
    return shutil.which("openocd") or shutil.which("openocd.exe")


class OpenOcdAdapter:
    adapter_id = "openocd_cli"
    slot = "debug_flash"
    transport = "cli"
    license = "GPL-2.0-external"

    def __init__(
        self,
        *,
        binary: str = "",
        interface_cfg: str = "interface/stlink.cfg",
        target_cfg: str = "target/stm32f4x.cfg",
        allow_flash: bool = False,
    ):
        self._binary = str(binary or "").strip()
        self.interface_cfg = str(interface_cfg or "interface/stlink.cfg").strip()
        self.target_cfg = str(target_cfg or "target/stm32f4x.cfg").strip()
        self.allow_flash = bool(allow_flash)

    def health(self) -> dict[str, Any]:
        exe = _locate_openocd(self._binary)
        if not exe:
            return {
                "available": False,
                "reason": "missing",
                "allow_flash": self.allow_flash,
                "install_hint": "未检测到 openocd，请安装 OpenOCD 或在 config/embedded_adapters.json 中设置 openocd_cli.binary。",
            }
        return {"available": True, "binary": exe, "allow_flash": self.allow_flash}

    def actions(self) -> list[ActionSpec]:
        return [
            ActionSpec(
                "debug.probe_list",
                "L0_READ",
                "检测 OpenOCD 与调试探针连通性。",
                rollback="auto_cleanup",
                timeout_s=20.0,
            ),
            ActionSpec(
                "debug.read_regs",
                "L0_READ",
                "读取核心与 Fault 寄存器并自动解读 HardFault 根因。",
                rollback="auto_cleanup",
                timeout_s=25.0,
            ),
            ActionSpec(
                "debug.read_mem",
                "L0_READ",
                "读取目标内存（SRAM/Flash 走 L0；外设区由总线自动升 L2）。",
                rollback="auto_cleanup",
                timeout_s=25.0,
            ),
            ActionSpec(
                "debug.rtt_capture", "L0_READ", "短时抓取目标板 RTT/SWO 日志。", rollback="auto_cleanup", timeout_s=30.0
            ),
            ActionSpec(
                "debug.flash",
                "L2_HARDWARE_MUTATE",
                "烧录服务端只读固件快照（强审批 + G1 芯片核对/持久化原固件备份）。",
                True,
                True,
                rollback="manual_recovery",
                timeout_s=60.0,
            ),
            ActionSpec(
                "debug.reset",
                "L2_HARDWARE_MUTATE",
                "复位目标板（L2 审批）。",
                True,
                True,
                rollback="manual_recovery",
                timeout_s=20.0,
            ),
            ActionSpec(
                "debug.halt",
                "L2_HARDWARE_MUTATE",
                "暂停目标 CPU（L2 审批）。",
                True,
                True,
                rollback="manual_recovery",
                timeout_s=20.0,
            ),
            ActionSpec(
                "debug.write_mem",
                "L2_HARDWARE_MUTATE",
                "写入目标内存/寄存器（L2 审批）。",
                True,
                True,
                rollback="manual_recovery",
                timeout_s=20.0,
            ),
        ]

    def _base_cmd(self, exe: str, probe_serial: str = "") -> list[str]:
        cmd = [exe, "-f", self.interface_cfg]
        if probe_serial:
            if not policy.PROBE_SERIAL_RE.fullmatch(probe_serial):
                raise PermissionError(f"非法的探针序列号：{probe_serial!r}")
            cmd.extend(["-c", f"adapter serial {probe_serial}"])
        cmd.extend(["-f", self.target_cfg])
        return cmd

    def invoke(self, action: str, params: dict[str, Any], ctx: Any) -> AdapterResult:
        exe = _locate_openocd(self._binary)
        if not exe:
            return AdapterResult(
                False, self.adapter_id, action, "未检测到 OpenOCD 可执行文件", error_code="tool_missing"
            )
        ps = str(params.get("probe_serial") or "").strip()
        try:
            cmd = self._base_cmd(exe, ps)
        except PermissionError as exc:
            return AdapterResult(False, self.adapter_id, action, str(exc), error_code="invalid_probe_serial")

        if action == "debug.rtt_capture":
            return AdapterResult(
                False,
                self.adapter_id,
                action,
                "RTT 抓包需配合运行中 OpenOCD 会话与目标控制块地址配置",
                error_code="not_configured",
            )

        if action == "debug.flash":
            if not self.allow_flash:
                return AdapterResult(
                    False, self.adapter_id, action, "未开启烧录授权（allow_flash=false）", error_code="flash_disabled"
                )
            ticket = params.get("_approval_ticket")
            if not isinstance(ticket, dict) or not ticket.get("snapshot_path"):
                return AdapterResult(
                    False, self.adapter_id, action, "缺少有效审批单及只读固件快照", error_code="approval_required"
                )

        lk, release_lk = acquire_probe_lock(params, ps, ctx)
        if lk is None:
            return AdapterResult(
                False, self.adapter_id, action, f"探针 {ps or 'global-swd'} 正被其他任务占用", error_code="probe_busy"
            )
        try:
            return self._dispatch_locked(action, params, ctx, cmd, ps)
        finally:
            release_lk()

    def _dispatch_locked(self, action: str, params: dict[str, Any], ctx: Any, cmd: list[str], ps: str) -> AdapterResult:
        if action == "debug.probe_list":
            cmd.extend(["-c", "init; targets; shutdown"])
            res = runtime.exec_cmd(cmd, timeout=20.0, env=runtime.minimal_env())
            out = (res.stdout or "") + (res.stderr or "")
            return AdapterResult(
                res.returncode == 0,
                self.adapter_id,
                action,
                out[-400:].strip() or f"exit={res.returncode}",
                data={"returncode": res.returncode, "output": out[-3000:]},
            )

        if action == "debug.read_regs":
            cmd.extend(["-c", "init; halt; reg; mdw 0xE000ED28 5; shutdown"])
            res = runtime.exec_cmd(cmd, timeout=25.0, env=runtime.minimal_env())
            out = (res.stdout or "") + (res.stderr or "")
            decoded = parse_hardfault_regs(out)
            return AdapterResult(
                res.returncode == 0,
                self.adapter_id,
                action,
                "已读取寄存器并解析 Fault 位域",
                data={"returncode": res.returncode, "raw": out[-3000:], **decoded},
            )

        if action == "debug.read_mem":
            raw_addr = str(params.get("addr") or "").strip()
            size = int(params.get("size") or 64)
            if not policy.HEX_ADDR_RE.fullmatch(raw_addr):
                return AdapterResult(False, self.adapter_id, action, f"非法地址：{raw_addr!r}", error_code="bad_addr")
            words = max(1, (size + 3) // 4)
            cmd.extend(["-c", f"init; mdw {raw_addr} {words}; shutdown"])
            res = runtime.exec_cmd(cmd, timeout=25.0, env=runtime.minimal_env())
            out = (res.stdout or "") + (res.stderr or "")
            return AdapterResult(
                res.returncode == 0,
                self.adapter_id,
                action,
                f"读取 {raw_addr} ({size}B) exit={res.returncode}",
                data={"returncode": res.returncode, "addr": raw_addr, "size": size, "output": out[-3000:]},
            )

        if action == "debug.flash":
            ticket = params["_approval_ticket"]
            snap = Path(str(ticket["snapshot_path"]))
            if not snap.is_file():
                return AdapterResult(
                    False, self.adapter_id, action, f"只读固件快照不存在：{snap}", error_code="snapshot_missing"
                )

            expected_chip = str(params.get("expected_chip") or ticket.get("expected_chip") or "").strip().lower()
            chip_id_verified = False
            if expected_chip:
                try:
                    id_addr = resolve_idcode_addr(
                        str(params.get("mcu_family") or self.target_cfg),
                        str(params.get("idcode_addr") or ""),
                    )
                except ValueError as exc:
                    return AdapterResult(False, self.adapter_id, action, str(exc), error_code="bad_addr")
                id_res = runtime.exec_cmd(
                    [*cmd, "-c", f"init; mdw {id_addr} 1; shutdown"], timeout=15.0, env=runtime.minimal_env()
                )
                id_out = ((id_res.stdout or "") + (id_res.stderr or "")).lower()
                if id_res.returncode != 0 or expected_chip not in id_out:
                    return AdapterResult(
                        False,
                        self.adapter_id,
                        action,
                        f"G1 芯片 ID 核对失败（地址 {id_addr}，期望包含 {expected_chip!r}），已中止烧录",
                        data={
                            "expected_chip": expected_chip,
                            "idcode_addr": id_addr,
                            "chip_id_verified": False,
                            "probe_output": id_out[-500:],
                        },
                        error_code="chip_id_mismatch",
                    )
                chip_id_verified = True

            load_addr = str(params.get("load_addr") or ticket.get("load_addr") or "0x08000000").strip()
            if not policy.HEX_ADDR_RE.fullmatch(load_addr):
                return AdapterResult(
                    False, self.adapter_id, action, f"非法烧录地址：{load_addr!r}", error_code="bad_addr"
                )
            backup_size = compute_backup_size(snap, int(params.get("backup_size") or 0))
            tid = str(getattr(ctx, "tenant_id", "default") or "default")
            backup_path = persistent_backup_path(tid, str(ticket.get("id") or "manual"), snap.stem)
            backup_cmd = [
                *cmd,
                "-c",
                f"init; halt; dump_image {{{backup_path.as_posix()}}} {load_addr} {hex(backup_size)}; shutdown",
            ]
            bk_res = runtime.exec_cmd(backup_cmd, timeout=25.0, env=runtime.minimal_env())
            backup_ok = bk_res.returncode == 0 and backup_path.is_file()
            backup_note = (
                f"已持久化备份原固件（{backup_size}B @ {load_addr}）至 {backup_path}"
                if backup_ok
                else "原固件备份失败，若烧录异常无法自动恢复"
            )

            snap_posix = snap.as_posix()
            cmd.extend(["-c", f"program {{{snap_posix}}} verify reset exit"])
            res = runtime.exec_cmd(cmd, timeout=_CLI_TIMEOUT_S, env=runtime.minimal_env())
            out = (res.stdout or "") + (res.stderr or "")
            ok = res.returncode == 0
            return AdapterResult(
                ok,
                self.adapter_id,
                action,
                f"OpenOCD 烧录{'成功' if ok else '失败'}（exit={res.returncode}；{backup_note}）",
                data={
                    "returncode": res.returncode,
                    "snapshot_sha256": ticket.get("file_sha256"),
                    "chip_id_verified": chip_id_verified,
                    "load_addr": load_addr,
                    "backup_size": backup_size,
                    "backup_ok": backup_ok,
                    "backup_path": str(backup_path) if backup_ok else None,
                    "backup_note": backup_note,
                    "output": out[-3000:],
                },
                artifacts=[str(backup_path)] if backup_ok else [],
                error_code="" if ok else "flash_failed",
            )

        if action == "debug.reset":
            cmd.extend(["-c", "init; reset run; shutdown"])
            res = runtime.exec_cmd(cmd, timeout=20.0, env=runtime.minimal_env())
            return AdapterResult(
                res.returncode == 0,
                self.adapter_id,
                action,
                f"reset exit={res.returncode}",
                data={"returncode": res.returncode},
            )

        if action == "debug.halt":
            cmd.extend(["-c", "init; halt; shutdown"])
            res = runtime.exec_cmd(cmd, timeout=20.0, env=runtime.minimal_env())
            return AdapterResult(
                res.returncode == 0,
                self.adapter_id,
                action,
                f"halt exit={res.returncode}",
                data={"returncode": res.returncode},
            )

        if action == "debug.write_mem":
            raw_addr = str(params.get("addr") or "").strip()
            hex_bytes = str(params.get("hex_bytes") or "").replace(" ", "").strip()
            if not policy.HEX_ADDR_RE.fullmatch(raw_addr) or not re.fullmatch(r"[0-9a-fA-F]{2,64}", hex_bytes):
                return AdapterResult(
                    False, self.adapter_id, action, "非法的写内存地址或十六进制数据", error_code="bad_payload"
                )
            val_int = int(hex_bytes[:8], 16)
            cmd.extend(["-c", f"init; mww {raw_addr} 0x{val_int:08x}; shutdown"])
            res = runtime.exec_cmd(cmd, timeout=20.0, env=runtime.minimal_env())
            return AdapterResult(
                res.returncode == 0,
                self.adapter_id,
                action,
                f"write_mem {raw_addr} exit={res.returncode}",
                data={"returncode": res.returncode},
            )

        return AdapterResult(False, self.adapter_id, action, f"不支持的动作：{action}", error_code="action_not_found")
