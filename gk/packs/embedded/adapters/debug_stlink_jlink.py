"""ST-Link (STM32_Programmer_CLI) adapter (Layer 4: embedded).

J-Link detection is reported transparently as ``jlink_status="not_implemented"`` so
``health()`` never advertises ``available=True`` when ``STM32_Programmer_CLI`` is missing.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import policy
import runtime
from gk.bus.adapters import ActionSpec, AdapterResult

from .debug_openocd import (
    acquire_probe_lock,
    compute_backup_size,
    parse_hardfault_regs,
    persistent_backup_path,
    resolve_idcode_addr,
)

_CLI_TIMEOUT_S = 60.0


def _locate_cubeprog(configured_binary: str = "") -> str | None:
    if configured_binary:
        p = Path(configured_binary)
        return str(p) if p.is_file() else None
    found = shutil.which("STM32_Programmer_CLI") or shutil.which("STM32_Programmer_CLI.exe")
    if found:
        return found
    for cand in (
        r"C:\Program Files\STMicroelectronics\STM32Cube\STM32CubeProgrammer\bin\STM32_Programmer_CLI.exe",
        r"C:\ST\STM32CubeProgrammer\bin\STM32_Programmer_CLI.exe",
    ):
        if Path(cand).is_file():
            return cand
    return None


def _locate_jlink() -> str | None:
    return shutil.which("JLinkExe") or shutil.which("JLink.exe")


class StlinkJlinkAdapter:
    adapter_id = "stm32_cube_prog"
    slot = "debug_flash"
    transport = "cli"
    license = "proprietary-external"

    def __init__(self, *, binary: str = "", allow_flash: bool = False):
        self._binary = str(binary or "").strip()
        self.allow_flash = bool(allow_flash)

    def health(self) -> dict[str, Any]:
        cp = _locate_cubeprog(self._binary)
        jl = _locate_jlink()
        if not cp:
            return {
                "available": False,
                "reason": "missing_cubeprog",
                "cubeprog": None,
                "jlink_detected": bool(jl),
                "jlink_status": "not_implemented" if jl else "missing",
                "allow_flash": self.allow_flash,
                "install_hint": "未检测到 STM32_Programmer_CLI（J-Link 执行后端尚未实现）；请在 config/embedded_adapters.json 中配置 stm32_cube_prog.binary。",
            }
        return {
            "available": True,
            "cubeprog": cp,
            "jlink_detected": bool(jl),
            "jlink_status": "not_implemented" if jl else "missing",
            "allow_flash": self.allow_flash,
        }

    def actions(self) -> list[ActionSpec]:
        return [
            ActionSpec(
                "debug.probe_list", "L0_READ", "枚举在线 ST-Link 探针。", rollback="auto_cleanup", timeout_s=20.0
            ),
            ActionSpec(
                "debug.read_regs",
                "L0_READ",
                "读取核心/Fault 寄存器并解析 HardFault。",
                rollback="auto_cleanup",
                timeout_s=25.0,
            ),
            ActionSpec(
                "debug.read_mem",
                "L0_READ",
                "读取目标内存（SRAM/Flash 走 L0；外设区由总线升 L2）。",
                rollback="auto_cleanup",
                timeout_s=25.0,
            ),
            ActionSpec(
                "debug.flash",
                "L2_HARDWARE_MUTATE",
                "烧录只读固件快照至目标芯片（强审批 + G1 芯片核对/持久化原固件备份）。",
                True,
                True,
                rollback="manual_recovery",
                timeout_s=60.0,
            ),
            ActionSpec(
                "debug.reset",
                "L2_HARDWARE_MUTATE",
                "复位目标芯片（L2 审批）。",
                True,
                True,
                rollback="manual_recovery",
                timeout_s=20.0,
            ),
            ActionSpec(
                "debug.halt",
                "L2_HARDWARE_MUTATE",
                "暂停目标芯片（L2 审批）。",
                True,
                True,
                rollback="manual_recovery",
                timeout_s=20.0,
            ),
        ]

    def _conn_args(self, probe_serial: str = "") -> list[str]:
        ps = (probe_serial or "").strip()
        args = ["port=SWD"]
        if ps:
            if not policy.PROBE_SERIAL_RE.fullmatch(ps):
                raise PermissionError(f"非法的探针序列号：{ps!r}")
            args.append(f"sn={ps}")
        return args

    def invoke(self, action: str, params: dict[str, Any], ctx: Any) -> AdapterResult:
        exe = _locate_cubeprog(self._binary)
        if not exe:
            return AdapterResult(
                False, self.adapter_id, action, "未检测到 STM32_Programmer_CLI", error_code="tool_missing"
            )
        ps = str(params.get("probe_serial") or "").strip()
        try:
            conn = self._conn_args(ps)
        except PermissionError as exc:
            return AdapterResult(False, self.adapter_id, action, str(exc), error_code="invalid_probe_serial")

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
            return self._dispatch_locked(exe, conn, action, params, ctx)
        finally:
            release_lk()

    def _dispatch_locked(
        self, exe: str, conn: list[str], action: str, params: dict[str, Any], ctx: Any
    ) -> AdapterResult:
        if action == "debug.probe_list":
            res = runtime.exec_cmd([exe, "-l"], timeout=20.0, env=runtime.minimal_env())
            out = (res.stdout or "") + (res.stderr or "")
            return AdapterResult(
                res.returncode == 0,
                self.adapter_id,
                action,
                f"probe_list exit={res.returncode}",
                data={"returncode": res.returncode, "output": out[-3000:]},
            )

        if action == "debug.read_regs":
            res = runtime.exec_cmd(
                [exe, "-c", *conn, "-r32", "0xE000ED28", "0x14"], timeout=25.0, env=runtime.minimal_env()
            )
            out = (res.stdout or "") + (res.stderr or "")
            return AdapterResult(
                res.returncode == 0,
                self.adapter_id,
                action,
                "已读取 Cortex-M Fault 寄存器",
                data={"returncode": res.returncode, "raw": out[-3000:], **parse_hardfault_regs(out)},
            )

        if action == "debug.read_mem":
            raw_addr = str(params.get("addr") or "").strip()
            size = int(params.get("size") or 64)
            if not policy.HEX_ADDR_RE.fullmatch(raw_addr):
                return AdapterResult(False, self.adapter_id, action, f"非法地址：{raw_addr!r}", error_code="bad_addr")
            res = runtime.exec_cmd(
                [exe, "-c", *conn, "-r32", raw_addr, hex(size)], timeout=25.0, env=runtime.minimal_env()
            )
            out = (res.stdout or "") + (res.stderr or "")
            return AdapterResult(
                res.returncode == 0,
                self.adapter_id,
                action,
                f"read_mem {raw_addr} exit={res.returncode}",
                data={"returncode": res.returncode, "output": out[-3000:]},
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
                        str(params.get("mcu_family") or ""),
                        str(params.get("idcode_addr") or ""),
                    )
                except ValueError as exc:
                    return AdapterResult(False, self.adapter_id, action, str(exc), error_code="bad_addr")
                id_res = runtime.exec_cmd(
                    [exe, "-c", *conn, "-r32", id_addr, "0x4"], timeout=15.0, env=runtime.minimal_env()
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
            bk_res = runtime.exec_cmd(
                [exe, "-c", *conn, "-u", load_addr, hex(backup_size), str(backup_path)],
                cwd=backup_path.parent,
                timeout=25.0,
                env=runtime.minimal_env(),
            )
            backup_ok = bk_res.returncode == 0 and backup_path.is_file()
            backup_note = (
                f"已持久化备份原固件（{backup_size}B @ {load_addr}）至 {backup_path}"
                if backup_ok
                else "原固件备份失败，若烧录异常无法自动恢复"
            )

            cmd = [exe, "-c", *conn, "-w", str(snap)]
            if snap.suffix.lower() == ".bin":
                cmd.append(load_addr)
            cmd.extend(["-v", "-rst"])
            res = runtime.exec_cmd(cmd, cwd=snap.parent, timeout=_CLI_TIMEOUT_S, env=runtime.minimal_env())
            out = (res.stdout or "") + (res.stderr or "")
            ok = res.returncode == 0
            return AdapterResult(
                ok,
                self.adapter_id,
                action,
                f"CubeProg 烧录{'成功' if ok else '失败'}（exit={res.returncode}；{backup_note}）",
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
            res = runtime.exec_cmd([exe, "-c", *conn, "-rst"], timeout=20.0, env=runtime.minimal_env())
            return AdapterResult(
                res.returncode == 0,
                self.adapter_id,
                action,
                f"reset exit={res.returncode}",
                data={"returncode": res.returncode},
            )

        if action == "debug.halt":
            res = runtime.exec_cmd([exe, "-c", *conn, "-halt"], timeout=20.0, env=runtime.minimal_env())
            return AdapterResult(
                res.returncode == 0,
                self.adapter_id,
                action,
                f"halt exit={res.returncode}",
                data={"returncode": res.returncode},
            )

        return AdapterResult(False, self.adapter_id, action, f"不支持的动作：{action}", error_code="action_not_found")
