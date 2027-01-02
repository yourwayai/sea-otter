# Sea-Otter (DevSweep) 演进路线与待办清单 (Optimization Backlog)

> **版本定位**：基于 [architecture-and-lessons-learned.md](architecture-and-lessons-learned.md) (v1.2 Milestone Release) 实战指南提炼，记录项目后续的迭代规划与具体待办项。  
> **更新状态（2027-01-02）**：P0/P1/P2 共 **12 项工程规划任务全部完成**；**v1.0.0 与 v1.0.1 均已发布**（v1.0.1 包含两轮体检修复、21 项健康检查修复与 37 个新增回归测试，测试总数 117 项全绿）。分发闭环已打通：**PyPI**（包名 `sea-otter-cli`）通过 Trusted Publishing 发布 v1.0.1，**`yourwayai/homebrew-tap`** 已创建并完成 `brew install` / `brew test` 实测，并已接入 macOS CI 自动验收。生态扩展方面，**Raycast 插件**已落地于主仓 `raycast/` 目录（Scan AI Tools + Restore Cleanup Sessions 两个命令，接入主仓 CI）。后续重点为 Raycast Store 上架、`launchd` 守护进程与 `v1.0.2` 小修。

---

## 📋 待办进度看板 (Kanban)

```
[ 工程任务已完成 (12) ] ─────────> [ 进行中 (0) ] ──────────> [ 后续规划 (3) ]
• 四级安全矩阵 (L1~L4)                                 • P0 阶段: 0 项 (全部达成!)
• 端侧大模型引擎 (AIModelScanner)                      • P1 阶段: 0 项 (全部达成!)
• 细粒度会话与向量裁剪 (Slim Mode)                     • P2 阶段: 0 项 (全部达成!)
• 规则 Schema v1.2 规范与校验 (Validator)
• 根目录散落与幽灵探测 (RootOrphanScanner)
• 多通道发布孤岛检测 (ChannelRedundancyScanner)
• 原子隔离与无损回滚 (Quarantine & Rollback)
• 官方规则库第一轮扩充 (Chrome/Edge/微信/飞书/VSCode)
• 三级反向映射引擎 (AssociationEngine)
• 敏感凭据深度隐私审计 (SecretLeakAuditor)
• Agentic MCP Server (sea-otter-mcp)
• 扫描并发与 I/O 性能优化 (os.scandir + ThreadPoolExecutor)
• v1.0.0 正式发布及 GitHub Release 产物
• Homebrew Formula v1.0.0 源码包 SHA-256
```

### 发布与分发状态

- [x] **GitHub Release v1.0.0**：已推送附注 Tag，Release 工作流通过规则同步、单元测试、sdist/wheel 构建和 `twine check`，发布页面包含 wheel 与 sdist。
- [x] **GitHub Release v1.0.1**：已发布并挂载 sdist/wheel 产物；发布工作流已拆分为 macOS 构建 + Linux OIDC 发布两个 job。
- [x] **Homebrew Formula 校验值**：`packaging/homebrew/sea-otter.rb` 已更新为 v1.0.1 的 PyPI sdist 规范 URL 与 SHA-256（`e057ea80…c41d`），并与 `yourwayai/homebrew-tap` 的 `Formula/sea-otter.rb` 保持逐字节同步。
- [x] **PyPI 发布**：已通过 GitHub Actions Trusted Publishing（OIDC，`environment: pypi`）完成发布，PyPI 包名为 `sea-otter-cli`（已发布 `v1.0.1`，安装命令 `pip install sea-otter-cli`）。
- [x] **Homebrew Tap**：`yourwayai/homebrew-tap` 已创建（`Formula/sea-otter.rb` + README），并实测 `brew install yourwayai/tap/sea-otter`、`brew test -v` 以及 `sea-otter` / `sea-otter-mcp` 双入口通过；中英文 README 已于 `234012d` 补充 Homebrew 安装方式与 Homebrew 7 `brew trust` 说明。

### v1.0.0 后工程维护 (2026-12)

- [x] **第一轮体检修复（P1）**：修复 Python 3.8 运行时不兼容注解（`tuple[...]` → `typing.Tuple`）并新增 CI `python38-compat` 冒烟任务；工作区免疫改为限定深度的嵌套探测（最大 3 层、跳过符号链接与 `node_modules`）；清理 ruff 报出的死代码与未使用导入，并在 CI 加入 `lint` 门禁。
- [x] **CI 依赖升级**：`actions/checkout`、`setup-python`、`setup-node`、`upload-artifact` 升级至 v7。
- [x] **第二轮体检修复（P2 可维护性）**：
  * `sea_otter/scanner.py`（3082 行）拆分为 `sea_otter/scanner/` 子包（common / models / ai_models / secrets / orphans / channels / associations / rules），`__init__.py` 保持对外导出兼容；
  * 新增 `sea_otter/service.py`，统一 CLI 与 MCP 的模式解析、报告过滤与清理候选筛选；
  * 删除重复的 `setup.py`，`pyproject.toml` 成为唯一元数据源（`setuptools>=64`）；`MANIFEST.in` 去掉根目录 `rules/`、`schema/` 重复打包；
  * 系统红线匹配限定在 macOS `Library` 关键容器层级，避免误伤 `SomeApp/Mail` 这类同名子目录；AppleScript 路径转义同时处理 `\` 与 `"`；
  * 测试从单文件拆为 7 个模块 + `test_suite.py` 聚合入口，用例 **67 → 80**；清理测试隔离到临时目录，不再触碰真实 `~/.Trash`；CLI 测试在未安装入口时回退 `python -m sea_otter.cli`；
  * CI：macOS 矩阵补充 Python 3.10 / 3.13，接入 coverage（基线 65%）；
  * 官网 `assets/logo.png` 从 1254px / 1.29 MB 压缩至 512px / 260 KB。

---

## 阶段一：P0 核心资产与模型细分治理（最高优先级，已全部完成 🎉）

### [x] Task 01: 端侧大模型与权重专项识别引擎 (AIModelScanner)
* **痛点/价值**：以 Google Chrome 为代表的现代软件会静默拉取 4GB 的端侧大模型（`OptGuideOnDeviceModel` / Gemini Nano），Ollama、Jan、Cherry Studio 也会下载海量权重（`.gguf`、`.safetensors`），传统清理工具对此完全失明。
* **涉及模块**：
  * `sea_otter/scanner/ai_models.py`（实现 `AIModelScanner`，支持 `.gguf`, `.safetensors`, `.onnx`, `.bin`, `.pt`, `GGUF` Magic Header 嗅探与 Chrome Optimization Guide 解析）
  * `rules/google-chrome.yaml` / `sea_otter/rules/google-chrome.yaml`（新增 Chrome 端侧模型与缓存规则，严密排除 `Default/` 与 `Profile *` 用户目录）
  * `sea_otter/ui.py`（增加 `get_model_badge` 视觉标签 `🧠[本地模型权重 (4.0 GB)]`）
  * `sea_otter/cli.py`（支持 `scan -m / --models` 与 `clean --models` 专项扫描与修剪模式）
  * `schema/rule.schema.json`（扩充 `is_model_weight`, `model_name`, `model_format`, `regenerable` 规范）
* **验收结果**：
  1. ✅ 能够精准嗅探并识别 `.gguf`、`.safetensors`、`.onnx`、`.bin`、`.pt` 及 Magic Header；
  2. ✅ 准确识别系统上真实存在的 Chrome Gemini Nano（`OptGuideOnDeviceModel`，4.0 GB）并在 CLI 呈现醒目标签；
  3. ✅ 支持通过 `sea-otter clean --models` 进行独立模型修剪减负，安全保护宿主应用账号与配置；
  4. ✅ 单元测试全套覆盖并通过验证。

---

### [x] Task 02: 本地会话库与向量嵌入细粒度裁剪模式
* **痛点/价值**：Electron 类 AI 客户端（如 Cherry Studio）呈现“二进制附件 + 向量嵌入”双重膨胀，用户往往只想清理海量临时图片/PDF 会话附件（`Data/` 1.5GB）或过期的向量数据库（`IndexedDB/` 1.2GB），而希望保留助手 Prompt 预设与核心对话文本。
* **涉及模块**：
  * `rules/cherry-studio.yaml` / `sea_otter/rules/cherry-studio.yaml`（将单一工作区细分拆解为会话大附件、向量嵌入库、知识库文档与渲染缓存）
  * `sea_otter/scanner/models.py`（`TargetMatch` 扩充 `prunable`、`sub_target_of`、`regenerable` 属性，支持嵌套 `sub_targets` 递归解析与去重）
  * `sea_otter/safety.py`（安全防线增强通配符排除检查，保护父目录不被误删）
  * `sea_otter/ui.py`（新增 `get_prunable_badge` 标识 `📎[会话大附件]`、`🛠️[运行时组件]` 与 `✂️[可减负]`）
  * `sea_otter/cli.py`（新增 `clean -s / --slim` 安全减负模式，自动放行 L3 减负项同时硬隔离核心数据库）
  * `schema/rule.schema.json`（扩充 `prunable` 与 `sub_targets` 规范）
* **验收结果**：
  1. ✅ 将 Cherry Studio 单一目录成功拆分为 14 处细粒度子项，精准识别本机实机存在的 **1.3 GB 会话大附件** 与 **1.2 GB 向量数据库**（共释放 3.0 GB）；
  2. ✅ 提供 `sea-otter clean --slim` 安全减负模式，仅清除附件、向量库与渲染缓存，100% 保留核心会话数据库（`cherrystudio.sqlite`）、助手 Prompt 模板与 API 密钥；
  3. ✅ 单元测试全覆盖，验证规则结构、子项目解析与排除保护。

---

### [x] Task 03: 规则库 Schema v1.2 升级与数据规范校验
* **痛点/价值**：此前的 `schema/rule.schema.json` 缺少对发布通道分支、端侧模型特征与幽灵目录规则的约束，验证时缺少全字段深度语义校验。
* **涉及模块**：
  * `schema/rule.schema.json` & `sea_otter/schema/rule.schema.json`（全面升级至 Schema v1.2）
  * `sea_otter/validator.py`（实现轻量零依赖的 Rule Schema v1.2 深度校验器）
  * `sea_otter/cli.py` (`cmd_rules validate` 支持展示通道分支与幽灵规则状态）
  * `rules/google-chrome.yaml` / `sea_otter/rules/google-chrome.yaml`（落地 channels 与 ghost_rules 生产示例）
* **验收结果**：
  1. ✅ Schema 新增 `channels`（定义 `current_channel` 与 `related_channels` 矩阵）；
  2. ✅ Schema 完善 `targets.ai_models`（包含 `is_model_weight`、`model_name`、`model_format`、`regenerable`、`prunable`、`sub_targets` 声明）；
  3. ✅ Schema 新增 `ghost_rules`（支持 `root_patterns` 与正则表达式语法校验）；
  4. ✅ 运行 `sea-otter rules validate` 成功全量校验当前 15 条内置规则，并输出通道与幽灵规则特征；
  5. ✅ 单元测试新增 `TestRuleSchemaV12`，全覆盖正常与各类异常（非法 ID、非法类别、缺少字段、无效正则等）场景。

---

## 阶段二：P1 扫描盲区穿透与原子无损回滚（系统级鲁棒性）

### [x] Task 04: 跨平台代码 Bug 与根目录散落探测引擎 (RootOrphanScanner)
* **痛点/价值**：传统清理软件假设“软件一定会规矩地把文件写在二级子目录”。现实中，跨平台代码 Bug 经常在 `~/Library/Application Support/` 直属根节点生成 `(null)` 幽灵目录、10 年前解包的中文引导图（`2052-TM1000*.png`）、死锁标记（`.ACCC_Lock`）与骨架空目录（`ProApps`）。
* **涉及模块**：
  * `sea_otter/scanner/orphans.py`（实现 `RootOrphanScanner` 与 `ghost_rules.root_patterns` 联动探测）
  * `sea_otter/safety.py`（增强 `L1_SAFE` 幽灵/散落模式判定）
  * `sea_otter/ui.py`（新增 `get_ghost_badge` 与幽灵/骨架/死锁/散落分类标签）
  * `sea_otter/cli.py`（新增 `scan -g / --ghosts` 与 `clean -g / --ghosts` 专项模式）
* **验收结果**：
  1. ✅ 准确正则捕获异常目录：`^(\(null\)|undefined|null|none|\s+)$`（不区分大小写）；
  2. ✅ 捕获根节点散落的历史解包单文件（`2052-TM*`）、CoreData 违规库（`default.store*`）与过期死锁标志（`.ACCC_Lock` / `.ADCS_Lock` / `*.lock`）；
  3. ✅ 识别大小 `< 64KB` 且子孙项全空的骨架空目录（Skeleton Dirs），并内置 macOS 原生系统目录白名单防止误伤；
  4. ✅ 全部归类至 **L1 极低风险**，支持 `sea-otter clean --ghosts` 一键安全隔离清理，单元测试全套通过。

---

### [x] Task 05: 浏览器与 IDE 多通道发布孤岛检测引擎 (ChannelRedundancyScanner)
* **痛点/价值**：开发者常并存安装前沿测试版（Canary / Dev / Beta）与正式版（Stable）。当用户已稳定在正式版时，测试通道往往长期滞留数百兆无用缓存。
* **涉及模块**：
  * `sea_otter/scanner/channels.py`（实现 `ChannelRedundancyScanner` 多通道矩阵合并与 90 天活跃度交叉仲裁）
  * `rules/microsoft-edge.yaml` & `sea_otter/rules/microsoft-edge.yaml`（新增 Edge 全通道与端侧模型规则）
  * `rules/google-chrome.yaml` & `sea_otter/rules/google-chrome.yaml`（补全 Canary / Beta / Dev 通道矩阵）
  * `sea_otter/ui.py` & `sea_otter/cli.py`（新增 `🏝️[停用测试通道]` 徽标与 `scan/clean -C --channels` 模式）
* **验收结果**：
  1. ✅ 自动关联产品家族通道矩阵（Edge / Canary / Dev / Beta；Chrome / Canary / Beta / Dev；VS Code / Insiders）；
  2. ✅ 实现活跃度交叉仲裁（Channel Cross-Check）：当正式版 30 天内活跃使用、测试通道超过 90 天未启动且未运行时，精准标记为停用测试通道孤岛并支持 `sea-otter clean --channels` 一键安全清理；
  3. ✅ 实机验证成功捕获已卸载但滞留超过 9 个月的 `Google Chrome Beta` 数据孤岛，单元测试与规则校验全套通过。

---

### [x] Task 06: 原子隔离区与一键无损回滚系统 (`sea-otter rollback`)
* **痛点/价值**：直接调用系统删除操作即使放入废纸篓，在面对上百个散落文件时也很难定位和精准恢复。必须实现带元数据清单的原子归档。
* **涉及模块**：
  * `sea_otter/cleaner.py`（实现 `QuarantineManager` 与 `SafeCleaner` 时间戳隔离归档、`manifest.json` 原子写入及防穿越回滚）
  * `sea_otter/scanner/models.py`（`TargetMatch` 补充 `tool_id` / `tool_name` 归属元数据）
  * `sea_otter/cli.py`（新增 `rollback [session_id]`、`--list`、`--dry-run`、`--force`、`-y` 与 `--json` 子命令）
* **验收结果**：
  1. ✅ 清理时自动在 `~/.Trash/AppSupport_Cleanup_<timestamp>/` 建立隔离目录（支持重名文件自动消歧）；
  2. ✅ 自动生成标准 v1.2.0 `manifest.json`，完整记录原始绝对路径、时间戳、所属 App、大小与风险等级；
  3. ✅ 执行 `sea-otter rollback [session_id]` 可逐条安全恢复至原路径，支持冲突保护、防越界校验与重复回滚跳过，单元测试全套通过。

---

### [x] Task 07: 官方规则库第一轮扩充 (Chrome / Edge / 微信开发者工具 / 飞书 & Steam / VS Code)
* **痛点/价值**：将实战排查中发现的大头软件规则正式纳入官方仓库。
* **涉及模块**：
  * `rules/google-chrome.yaml`（扩充端侧模型、GoogleUpdater 与着色器缓存）
  * `rules/microsoft-edge.yaml`（新增 Edge 多通道分支、端侧语音/语言模型与 EdgeUpdater 缓存）
  * `rules/wechat-devtools.yaml`（新增微信 web 开发者工具模拟器、编译产物与项目缓存）
  * `rules/lark-and-steam.yaml`（新增飞书离线历史与 Steam 孤儿库，免疫游戏本体与存档）
  * `rules/vscode.yaml`（新增 VS Code 多通道矩阵与工作区/更新缓存）
* **验收结果**：
  1. ✅ 新增并扩充 5 款高频软件规则，规则总数增至 19 款并全部通过 Schema v1.2 校验；
  2. ✅ 经真机扫描验证，成功识别出本机 Chrome、Edge 与 VS Code 的真实残留与缓存占用。

---

## 阶段三：P2 生态扩展、反向推导与体验演进（长效价值）

### [x] Task 08: 应用名与路径脱节的三级反向映射引擎 (Association Engine)
* **痛点/价值**：解决“应用叫 VS Code，目录叫 Code；应用叫 ChatGPT，目录叫 com.openai.chat”导致的 79+ 款已卸载历史应用漏报难题。
* **涉及模块**：
  * `sea_otter/scanner/associations.py`（实现 `AssociationEngine` 三级反向映射引擎，并接入 `RuleScanner.scan_all` 与去重）
  * `sea_otter/ui.py` & `sea_otter/cli.py`（新增 `get_association_badge` 与 `scan/clean -A --associations` 专项模式）
* **验收结果**：
  1. ✅ 一级：通过目录下 `Info.plist` / `CFBundleIdentifier` 及辅助启动器前缀回溯反查本地应用；
  2. ✅ 二级：内置 40+ 款高频脱节目录特征字典（如 `Code`、`com.openai.chat`、`Telegram Desktop`、`byteexec`、`IBKR Desktop`、`Lingma` 等）反查并交叉核对进程锁；
  3. ✅ 三级：启发式探测（归一化应用名匹配 + 进程追踪 + 超过 180 天未被任何进程访问），自动排除 macOS 原生目录与规则已覆盖目录；
  4. ✅ 经实机扫描验证与单元测试全覆盖（共 56 项测试全数通过）。

---

### [x] Task 09: 敏感凭据与 API Key 深度隐私审计 (Secret Leak Warning)
* **痛点/价值**：废弃应用残留的 SQLite 或 JSON 文件中常保存有明文 OAuth Token 或 API Key（如 WorkBuddy 残留明文 Token），存在本地信息泄露隐患。
* **涉及模块**：
  * `sea_otter/scanner/secrets.py`（实现 `SecretLeakAuditor`，支持文件名模式、JSON/YAML/ENV 敏感键与 SQLite 只读 URI 审计及脱敏输出）
  * `sea_otter/safety.py`（保持已卸载孤儿含凭据目录归属 `L2_ORPHAN` 同时默认不勾选保护）
  * `sea_otter/ui.py` & `sea_otter/cli.py`（新增 `get_secret_badge` 高危隐私告警标志、`scan -S --secrets` 专项模式与清理前备份/抹除提示）
* **验收结果**：
  1. ✅ 深度检测常见凭据文件名（`oauth_creds.json`、`auth.json`、`bootstrap_token.enc`、`id_ed25519`、`.env` 等）、文本敏感键名（`access_token`、`api_key`、`secret`、`private_key`）及 SQLite 数据库只读表字段，绝不回显明文凭据值；
  2. ✅ 终端展示 `⚠️[高危隐私告警·明文凭据/Secret Included]` 徽标与脱敏审计线索，并在清理前展示备份/安全抹除提示框；
  3. ✅ 经实机扫描验证与单元测试全覆盖（共 61 项测试全数通过）。

---

### [x] Task 10: Agentic MCP Server 原生接口集成
* **痛点/价值**：现代开发者通过自然语言直接在 Antigravity、Claude Code、Cursor 中与 AI 协作，工具应具备原生 Agentic 能力。
* **涉及模块**：
  * `sea_otter/mcp_server.py`（不依赖第三方 MCP SDK，仅用标准库实现标准 MCP JSON-RPC 2.0 over stdio 服务端）
  * `pyproject.toml`（PEP 621 统一元数据，暴露 `sea-otter-mcp` 命令入口）
* **验收结果**：
  1. ✅ 符合标准 Model Context Protocol (MCP) 规范（支持 `initialize`、`notifications/initialized`、`ping`、`tools/list`、`tools/call` 及换行/`Content-Length` 双传输帧）；
  2. ✅ 暴露 `sea_otter_scan`、`sea_otter_clean`、`sea_otter_rollback` 工具给 AI Agent 调用；
  3. ✅ `sea_otter_clean` 默认 `dry_run=true` 并强制 `dry_run=false && confirm=true` 双重确认机制，支持在 AI 对话中查看空间占用、隐私告警并交互确认减负；
  4. ✅ 新增 MCP 协议与端到端调用测试并通过全部 64 项单元测试。

---

### [x] Task 11: 扫描并发与 I/O 性能优化
* **痛点/价值**：当用户目录中存在大量深度目录或海量小文件时，单线程扫描会产生可感知的 I/O 阻塞。
* **涉及模块**：
  * `sea_otter/scanner/common.py` 与 `rules.py`（全面以 `os.scandir` 替代 `os.walk`、工作窃取并发体积统计、单次进程/应用索引快照、只读无锁 `immutable=1` SQLite 审计与 `ThreadPoolExecutor` 并发调度）
* **验收结果**：
  1. ✅ 使用轻量高效的 `os.scandir` 全面替代全部 5 处 `os.walk`（`sea_otter/` 目录已零 `os.walk` 残留）；
  2. ✅ 引入 `concurrent.futures.ThreadPoolExecutor` 并行执行全盘规则与三大穿透引擎扫描，并保证确定性报告顺序与线程安全；
  3. ✅ 实机全盘 `scan_all()` 耗时由基线 **19.207s** 缩短至 **8.927s**（提速 **53.5%**），全套 67 项单元测试总耗时由 64.553s（64 项）降至 42.366s（67 项）。

---

## 💡 后续路线

工程规划任务与分发闭环（GitHub Release、PyPI、Homebrew Tap + Tap CI）均已完成，Raycast 插件已落地。

1. [x] **Homebrew Tap CI**：`yourwayai/homebrew-tap` 已加入 `.github/workflows/ci.yml`（`macos-15` arm64），每次推送自动执行 `brew trust` → `brew style Formula/sea-otter.rb` → `brew audit --strict` → `brew install` → `brew test -v` → 二进制冒烟检查，实测全绿（`25/25 条规则完全合规`）。
2. [x] **Raycast 插件（代码落地）**：位于主仓 `raycast/`，复用 `sea-otter scan --json` / `clean` / `rollback --json`：
   * `Scan AI Tools`：按状态分组展示残留占用，支持全部 / 本地模型 / 安全减负 / 幽灵文件 / 停用通道 / 孤儿关联 / 敏感凭据七种扫描模式；支持清理、`--dry-run` 预览、目标详情（风险等级、徽标、安全原因、凭据线索）；
   * `Restore Cleanup Sessions`：列出隔离会话，一键无损回滚 / 预览回滚 / 查看条目 / 定位隔离目录；
   * 主仓 CI 新增 `raycast-extension` 任务（`tsc --noEmit` + `eslint` + `ray build`）；
   * 待办：截取 `metadata/` 截图并提交 `raycast/extensions` PR 上架 Raycast Store。
3. [ ] macOS `launchd` 健康巡检守护进程（后台周期扫描 + 阈值提醒）。
4. [ ] 可选：`v1.0.2` 小修（`rules validate` 在 `0/0` 条规则时返回非 `0`、`extract_process_identifiers` 支持带空格可执行名、继续扩充规则库）。
