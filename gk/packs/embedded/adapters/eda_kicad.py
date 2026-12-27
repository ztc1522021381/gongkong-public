"""KiCad 8+ CLI adapter: offline ERC/DRC/netlist/BOM/Gerber + pinout sync (Layer 4: embedded)."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

import runtime
from gk.bus.adapters import ActionSpec, AdapterResult

from .eda_offline import check_pinout_sync as _check_pinout_sync
from .eda_offline import parse_bom as _parse_bom
from .eda_offline import parse_netlist as _parse_netlist

_CLI_TIMEOUT_S = 120.0


def _locate_kicad_cli(configured_binary: str = "") -> str | None:
    if configured_binary:
        p = Path(configured_binary)
        return str(p) if p.is_file() else None
    found = shutil.which("kicad-cli") or shutil.which("kicad-cli.exe")
    if found:
        return found
    for cand in (
        r"C:\Program Files\KiCad\9.0\bin\kicad-cli.exe",
        r"C:\Program Files\KiCad\8.0\bin\kicad-cli.exe",
        "/usr/bin/kicad-cli",
        "/usr/local/bin/kicad-cli",
    ):
        if Path(cand).is_file():
            return cand
    return None


class KicadCliAdapter:
    adapter_id = "kicad_cli"
    slot = "eda_board"
    transport = "cli"
    license = "GPL-3.0-external"

    def __init__(self, *, binary: str = ""):
        self._binary = str(binary or "").strip()

    def health(self) -> dict[str, Any]:
        cli = _locate_kicad_cli(self._binary)
        if not cli:
            return {
                "available": False,
                "offline_ready": True,
                "reason": "missing",
                "install_hint": "离线网表/BOM/pinout 核对可直接运行；ERC/DRC/Gerber 需安装 KiCad 8+ 或配置 kicad_cli.binary。",
            }
        return {"available": True, "offline_ready": True, "binary": cli}

    def actions(self) -> list[ActionSpec]:
        return [
            ActionSpec(
                "eda.inspect_netlist",
                "L0_READ",
                "离线解析 KiCad .net / JSON / Protel 网表。",
                rollback="auto_cleanup",
                timeout_s=30.0,
            ),
            ActionSpec(
                "eda.check_pinout_sync",
                "L0_READ",
                "联合核对 STM32CubeMX .ioc 与原理图网表。",
                rollback="auto_cleanup",
                timeout_s=30.0,
            ),
            ActionSpec("eda.review_bom", "L0_READ", "离线审查 BOM CSV/TSV。", rollback="auto_cleanup", timeout_s=30.0),
            ActionSpec(
                "eda.run_erc",
                "L0_READ",
                "调用 kicad-cli sch erc 导出 JSON 违规列表。",
                rollback="auto_cleanup",
                timeout_s=120.0,
            ),
            ActionSpec(
                "eda.run_drc",
                "L0_READ",
                "调用 kicad-cli pcb drc 导出 JSON 违规列表。",
                rollback="auto_cleanup",
                timeout_s=120.0,
            ),
            ActionSpec(
                "eda.export_fab",
                "L1_WORKSPACE_WRITE",
                "调用 kicad-cli 导出 Gerber/钻孔至指定目录。",
                rollback="auto_cleanup",
                timeout_s=120.0,
            ),
            ActionSpec(
                "eda.propose_patch",
                "L1_WORKSPACE_WRITE",
                "生成结构化改板补丁副本（.patch.json），不修改原工程。",
                rollback="auto_cleanup",
                timeout_s=60.0,
            ),
        ]

    def invoke(self, action: str, params: dict[str, Any], ctx: Any) -> AdapterResult:
        if action == "eda.inspect_netlist":
            p = Path(str(params.get("netlist_path") or params.get("project_path") or ""))
            if not p.is_file():
                return AdapterResult(False, self.adapter_id, action, f"网表文件不存在：{p}", error_code="not_found")
            parsed = _parse_netlist(p.read_bytes(), filename=p.name)
            st = parsed["stats"]
            return AdapterResult(
                True,
                self.adapter_id,
                action,
                f"解析完成：{st['component_count']} 器件 / {st['net_count']} 网络",
                data=parsed,
            )

        if action == "eda.review_bom":
            p = Path(str(params.get("bom_path") or params.get("path") or ""))
            if not p.is_file():
                return AdapterResult(False, self.adapter_id, action, f"BOM 文件不存在：{p}", error_code="not_found")
            parsed = _parse_bom(p.read_bytes(), filename=p.name)
            st = parsed["stats"]
            return AdapterResult(
                parsed["ok"],
                self.adapter_id,
                action,
                f"BOM 审查：{st['line_count']} 行，错误 {st['errors']}，警告 {st['warnings']}",
                data=parsed,
            )

        if action == "eda.check_pinout_sync":
            ioc_p = Path(str(params.get("ioc_path") or ""))
            net_p = Path(str(params.get("netlist_path") or ""))
            if not ioc_p.is_file() or not net_p.is_file():
                return AdapterResult(
                    False, self.adapter_id, action, "必须提供有效的 ioc_path 与 netlist_path", error_code="not_found"
                )
            res = _check_pinout_sync(
                ioc_p.read_bytes(),
                net_p.read_bytes(),
                netlist_filename=net_p.name,
                mcu_ref=str(params.get("mcu_ref") or ""),
            )
            return AdapterResult(res["ok"], self.adapter_id, action, res["summary"], data=res)

        if action == "eda.propose_patch":
            proj_p = Path(str(params.get("project_path") or ""))
            ops = params.get("ops") if isinstance(params.get("ops"), list) else []
            if not ops:
                return AdapterResult(
                    False, self.adapter_id, action, "缺少结构化改板操作 ops[]", error_code="bad_payload"
                )
            out_dir = Path(str(params.get("out_dir") or proj_p.parent))
            out_dir.mkdir(parents=True, exist_ok=True)
            patch_path = out_dir / f"{proj_p.stem or 'board'}.kicad.patch.json"
            patch_doc = {
                "adapter": self.adapter_id,
                "source_project": str(proj_p),
                "apply_mode": "review_copy_only",
                "ops": ops,
            }
            patch_path.write_text(json.dumps(patch_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            return AdapterResult(
                True,
                self.adapter_id,
                action,
                f"已生成独立改板补丁副本：{patch_path.name}（未修改原工程）",
                data=patch_doc,
                artifacts=[str(patch_path)],
            )

        if action in ("eda.run_erc", "eda.run_drc", "eda.export_fab"):
            cli = _locate_kicad_cli(self._binary)
            if not cli:
                return AdapterResult(
                    False, self.adapter_id, action, "未检测到 kicad-cli 可执行文件", error_code="tool_missing"
                )
            return self._run_kicad_cli(cli, action, params)

        return AdapterResult(False, self.adapter_id, action, f"不支持的动作：{action}", error_code="action_not_found")

    def _run_kicad_cli(self, cli: str, action: str, params: dict[str, Any]) -> AdapterResult:
        proj_p = Path(str(params.get("project_path") or ""))
        if not proj_p.is_file():
            return AdapterResult(False, self.adapter_id, action, f"工程文件不存在：{proj_p}", error_code="not_found")
        if action in ("eda.run_erc", "eda.run_drc"):
            kind = "erc" if action == "eda.run_erc" else "drc"
            sub = "sch" if kind == "erc" else "pcb"
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
                out_json = Path(tf.name)
            try:
                cmd = [cli, sub, kind, "--format", "json", "--output", str(out_json), str(proj_p)]
                res = runtime.exec_cmd(cmd, cwd=proj_p.parent, timeout=_CLI_TIMEOUT_S, env=runtime.minimal_env())
                if res.timed_out:
                    return AdapterResult(False, self.adapter_id, action, f"kicad-cli {kind} 超时", error_code="timeout")
                report = (
                    json.loads(out_json.read_text(encoding="utf-8"))
                    if out_json.is_file() and out_json.stat().st_size > 0
                    else {}
                )
                violations = report.get("violations") or []
                return AdapterResult(
                    res.returncode == 0 and len(violations) == 0,
                    self.adapter_id,
                    action,
                    f"kicad-cli {kind.upper()} 完成：{len(violations)} 项违规",
                    data={"returncode": res.returncode, "violations": violations},
                )
            finally:
                out_json.unlink(missing_ok=True)

        # eda.export_fab
        out_dir = Path(str(params.get("out_dir") or (proj_p.parent / "fab")))
        out_dir.mkdir(parents=True, exist_ok=True)
        cmd = [cli, "pcb", "export", "gerbers", "--output", str(out_dir), str(proj_p)]
        res = runtime.exec_cmd(cmd, cwd=proj_p.parent, timeout=_CLI_TIMEOUT_S, env=runtime.minimal_env())
        ok = res.returncode == 0
        return AdapterResult(
            ok,
            self.adapter_id,
            action,
            f"Gerber 导出{'完成' if ok else '失败'}（exit={res.returncode}）",
            data={"returncode": res.returncode, "out_dir": str(out_dir)},
            artifacts=[str(out_dir)] if ok else [],
            error_code="" if ok else "export_failed",
        )
