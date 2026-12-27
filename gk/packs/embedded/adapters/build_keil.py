"""Keil uVision5 (MDK) build adapter (Layer 4: embedded).

Reuses the battle-tested ARMCC/ARMCLANG log parser and CLI runner from
``directions/embedded/desktop_bridge.py`` — zero duplicated parsing logic.
"""

from __future__ import annotations

import importlib.util
import shutil
import tempfile
from pathlib import Path
from typing import Any

import runtime
from gk.bus.adapters import ActionSpec, AdapterResult

_CLI_TIMEOUT_S = 300.0
_BRIDGE_PATH = Path(__file__).resolve().parents[4] / "directions" / "embedded" / "desktop_bridge.py"


def _parse_keil_log(text: str) -> dict[str, Any]:
    """Reuse ``directions/embedded/desktop_bridge.py::_parse_keil_log`` (avoids directions.py shadowing)."""
    spec = importlib.util.spec_from_file_location("_gk_emb_desktop_bridge", _BRIDGE_PATH)
    if spec is None or spec.loader is None:
        return {"errors": [], "warnings": [], "footprint": None}
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod._parse_keil_log(text)


def _locate_uv4(configured_binary: str = "") -> str | None:
    if configured_binary:
        p = Path(configured_binary)
        return str(p) if p.is_file() else None
    found = shutil.which("UV4") or shutil.which("UV4.exe")
    if found:
        return found
    for cand in (r"C:\Keil_v5\UV4\UV4.exe", r"D:\Keil_v5\UV4\UV4.exe", r"C:\Keil\UV4\UV4.exe"):
        if Path(cand).is_file():
            return cand
    return None


class KeilBuildAdapter:
    adapter_id = "keil_mdk"
    slot = "build"
    transport = "cli"
    license = "proprietary-external"

    def __init__(self, *, binary: str = ""):
        self._binary = str(binary or "").strip()

    def health(self) -> dict[str, Any]:
        uv4 = _locate_uv4(self._binary)
        if not uv4:
            return {
                "available": False,
                "reason": "missing",
                "install_hint": "未检测到 Keil5 UV4.exe，请在 config/embedded_adapters.json 中设置 keil_mdk.binary。",
            }
        return {"available": True, "binary": uv4}

    def actions(self) -> list[ActionSpec]:
        return [
            ActionSpec(
                name="build.scan_project",
                risk="L0_READ",
                rollback="auto_cleanup",
                timeout_s=30.0,
                description="扫描 Keil .uvprojx / STM32 工程结构（源文件、头文件路径、输出固件）。",
            ),
            ActionSpec(
                name="build.compile",
                risk="L1_WORKSPACE_WRITE",
                rollback="auto_cleanup",
                timeout_s=300.0,
                description="调用 Keil UV4.exe 编译指定 .uvprojx，返回结构化错误/警告与 Flash/RAM 占用。",
            ),
        ]

    def invoke(self, action: str, params: dict[str, Any], ctx: Any) -> AdapterResult:
        if action == "build.scan_project":
            return self._scan_project(params)
        if action == "build.compile":
            return self._compile(params)
        return AdapterResult(False, self.adapter_id, action, f"不支持的动作：{action}", error_code="action_not_found")

    def _scan_project(self, params: dict[str, Any]) -> AdapterResult:
        raw_dir = str(params.get("project_path") or "").strip()
        p = Path(raw_dir)
        if not p.exists():
            return AdapterResult(
                False, self.adapter_id, "build.scan_project", f"工程路径不存在：{p}", error_code="not_found"
            )
        root = p.parent if p.is_file() else p
        sources: list[str] = []
        projects: list[str] = []
        artifacts: list[str] = []
        for f in root.rglob("*"):
            if not f.is_file():
                continue
            suf = f.suffix.lower()
            if suf == ".uvprojx" and len(projects) < 20:
                projects.append(str(f))
            elif suf in (".c", ".cpp", ".s", ".asm") and len(sources) < 200:
                sources.append(str(f))
            elif suf in (".axf", ".elf", ".hex", ".bin") and len(artifacts) < 30:
                artifacts.append(str(f))
        return AdapterResult(
            True,
            self.adapter_id,
            "build.scan_project",
            f"发现 {len(projects)} 个 Keil 工程、{len(sources)} 个源文件、{len(artifacts)} 个固件产物",
            data={"root": str(root), "projects": projects, "sources": sources, "elf_hex": artifacts},
            artifacts=artifacts[:10],
        )

    def _compile(self, params: dict[str, Any]) -> AdapterResult:
        uv4 = _locate_uv4(self._binary)
        if not uv4:
            return AdapterResult(
                False,
                self.adapter_id,
                "build.compile",
                "未找到 Keil5 UV4.exe",
                error_code="tool_missing",
            )
        raw_proj = str(params.get("project_path") or params.get("uvprojx_path") or "").strip()
        proj = Path(raw_proj)
        if not proj.is_file() or proj.suffix.lower() != ".uvprojx":
            return AdapterResult(
                False,
                self.adapter_id,
                "build.compile",
                f"无效的 Keil 工程文件：{proj}",
                error_code="invalid_project",
            )
        target = str(params.get("target") or "").strip()
        rebuild = bool(params.get("rebuild"))
        with tempfile.NamedTemporaryFile(suffix=".log", delete=False) as tf:
            log_path = Path(tf.name)
        try:
            cmd = [uv4, "-r" if rebuild else "-b", str(proj), "-j0", "-o", str(log_path)]
            if target:
                cmd.extend(["-t", target])
            res = runtime.exec_cmd(cmd, cwd=proj.parent, timeout=_CLI_TIMEOUT_S, env=runtime.minimal_env())
            if res.timed_out:
                return AdapterResult(
                    False,
                    self.adapter_id,
                    "build.compile",
                    f"Keil5 编译超时（>{_CLI_TIMEOUT_S:.0f}s）",
                    error_code="timeout",
                )
            log_txt = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""
            parsed = _parse_keil_log(log_txt)
            ok = res.returncode in (0, 1) and not parsed["errors"]
            fp = parsed.get("footprint")
            summary = f"UV4 exit={res.returncode}, errors={len(parsed['errors'])}, warnings={len(parsed['warnings'])}"
            if fp:
                summary += f", Flash={fp['flash_bytes']}B, RAM={fp['ram_bytes']}B"
            return AdapterResult(
                ok,
                self.adapter_id,
                "build.compile",
                summary,
                data={"returncode": res.returncode, **parsed, "project": str(proj), "log_tail": log_txt[-2000:]},
                error_code="" if ok else "compile_failed",
            )
        finally:
            log_path.unlink(missing_ok=True)
