# Third-Party Notices

以下为本仓库直接引用或随 CI/部署使用的主要第三方组件及许可证说明（仅供参考，对外分发前请由法务/合规负责人复核）。

| 组件 | 用途 | 许可证 | 说明 |
|---|---|---|---|
| **RuSTy (`plc` / `plc.exe` + `iec61131std.dll`)** | IEC 61131-3 ST 编译器、LLVM IR 生成与配套标准库运行时 DLL | **LGPL / GPL**（请以对应发行版 LICENSE 为准） | 来源：`https://github.com/PLC-lang/rusty`（v1.0.8）。`bin/iec61131std.dll` 由 `tools/setup_compiler.py` 从 RuSTy 官方包中一并提取，属于 RuSTy 运行时依赖，**请勿删除**；均仅作为独立外部子进程运行，不包含于公开混合仓或 `gk_pro/` 中。 |
| `cryptography` | Ed25519 离线授权签名验证与发证 | Apache-2.0 / BSD-3-Clause | 运行依赖（见 `requirements.txt` / `requirements.lock`） |
| `llvmlite` | 在受控子进程中加载并执行 LLVM IR 进行逻辑仿真 | BSD-2-Clause | 运行依赖（见 `requirements.txt` / `requirements.lock`） |
| `openai` | OpenAI 兼容 LLM 流式 API 客户端 | Apache-2.0 | 运行依赖（见 `requirements.txt` / `requirements.lock`） |
| `pywebview` | 可选独立桌面窗口（Windows WebView2 壳） | BSD-3-Clause | 可选依赖（`pyproject.toml` `[project.optional-dependencies].desktop`） |
| `pytest` / `ruff` | 开发期测试、静态检查与格式化 | MIT | 开发依赖（见 `requirements-dev.txt`） |

完整 Python 依赖清单及哈希见 [requirements.lock](requirements.lock)；CI 每次运行同时生成 CycloneDX SBOM 产物。
