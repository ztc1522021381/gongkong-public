"""LCEDA Pro (嘉立创EDA 专业版) adapter: offline netlist/BOM/pinout + local token-gated bridge (Layer 4: embedded)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from gk.bus.adapters import ActionSpec, AdapterResult

from .eda_offline import check_pinout_sync as _check_pinout_sync
from .eda_offline import parse_bom as _parse_bom
from .eda_offline import parse_netlist as _parse_netlist


class LcedaProAdapter:
    adapter_id = "lceda_pro_bridge"
    slot = "eda_board"
    transport = "bridge_local"
    license = "proprietary-external"

    def __init__(self, *, host: str = "127.0.0.1", port: int = 19820, token_env: str = "GK_LCEDA_BRIDGE_TOKEN"):
        self.host = str(host or "127.0.0.1").strip()
        self.port = int(port or 19820)
        self.token_env = str(token_env or "GK_LCEDA_BRIDGE_TOKEN").strip()

    def health(self) -> dict[str, Any]:
        tok_set = bool((os.environ.get(self.token_env) or "").strip())
        if not tok_set:
            return {
                "available": False,
                "offline_ready": True,
                "reason": "missing_bridge_token",
                "install_hint": f"离线网表/BOM/pinout 核对可直接调用；在线桥接需设置环境变量 {self.token_env} 并启动嘉立创EDA 扩展插件。",
            }
        return {"available": True, "offline_ready": True, "endpoint": f"http://{self.host}:{self.port}"}

    def actions(self) -> list[ActionSpec]:
        return [
            ActionSpec(
                "eda.inspect_netlist",
                "L0_READ",
                "离线解析嘉立创EDA 导出的 JSON/Protel/KiCad 网表。",
                requires_bridge=False,
                rollback="auto_cleanup",
                timeout_s=30.0,
            ),
            ActionSpec(
                "eda.check_pinout_sync",
                "L0_READ",
                "联合核对 STM32CubeMX .ioc 与原理图网表（引脚/TX-RX/I2C上拉/BOOT0/NRST/SWD）。",
                requires_bridge=False,
                rollback="auto_cleanup",
                timeout_s=30.0,
            ),
            ActionSpec(
                "eda.review_bom",
                "L0_READ",
                "离线审查 BOM CSV/TSV（重复位号、缺失封装、去耦电容配比）。",
                requires_bridge=False,
                rollback="auto_cleanup",
                timeout_s=30.0,
            ),
            ActionSpec(
                "eda.run_erc",
                "L0_READ",
                "通过受鉴权本地桥接调用嘉立创EDA 原理图 ERC。",
                requires_bridge=True,
                rollback="auto_cleanup",
                timeout_s=60.0,
            ),
            ActionSpec(
                "eda.run_drc",
                "L0_READ",
                "通过受鉴权本地桥接调用嘉立创EDA PCB DRC。",
                requires_bridge=True,
                rollback="auto_cleanup",
                timeout_s=60.0,
            ),
            ActionSpec(
                "eda.export_fab",
                "L1_WORKSPACE_WRITE",
                "通过本地桥接导出 Gerber/BOM/坐标文件至授权目录。",
                requires_bridge=True,
                rollback="auto_cleanup",
                timeout_s=120.0,
            ),
            ActionSpec(
                "eda.propose_patch",
                "L1_WORKSPACE_WRITE",
                "生成结构化改板补丁副本（.patch.json），不直接覆写原工程。",
                requires_bridge=False,
                rollback="auto_cleanup",
                timeout_s=60.0,
            ),
        ]

    def _call_bridge(self, action: str, params: dict[str, Any]) -> AdapterResult:
        token = (os.environ.get(self.token_env) or "").strip()
        if not token:
            return AdapterResult(
                False,
                self.adapter_id,
                action,
                f"未设置本地桥接令牌环境变量 {self.token_env}",
                error_code="bridge_token_missing",
            )
        url = f"http://{self.host}:{self.port}/api/eda/{action.split('.')[-1]}"
        data = json.dumps(params, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "X-Bridge-Token": token,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15.0) as resp:  # noqa: S310
                obj = json.loads(resp.read().decode("utf-8", errors="replace"))
                return AdapterResult(
                    bool(obj.get("ok", True)), self.adapter_id, action, str(obj.get("summary") or "ok"), data=obj
                )
        except (urllib.error.URLError, OSError, json.JSONDecodeError) as exc:
            return AdapterResult(
                False,
                self.adapter_id,
                action,
                f"连接嘉立创EDA 本地桥接失败：{type(exc).__name__}",
                error_code="bridge_unreachable",
            )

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
            patch_path = out_dir / f"{proj_p.stem or 'board'}.lceda.patch.json"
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
            return self._call_bridge(action, params)

        return AdapterResult(False, self.adapter_id, action, f"不支持的动作：{action}", error_code="action_not_found")
