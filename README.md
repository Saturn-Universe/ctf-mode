<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/ctf-mode-pixel-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/ctf-mode-pixel-light.svg">
    <img src="assets/ctf-mode-pixel-light.svg" width="128" height="128" alt="">
  </picture>
</p>

# Saturn CTF Mode Bundle (`ctf-mode`)

独立的 Saturn **Mode Bundle v1**（`ctf@1`），适配 Saturn `>= 0.1.3-dev.2`（推荐 `>= 0.1.3-dev.6`）。内置多题并行编排、角色级工具硬隔离、动态止损与断点续派、实时 WebUI 看板、CTFd / GZCTF / CTF Plus 平台联动、分题证据账本，以及与 `knowledge-wiki` 的全自动、零人工介入跨 Mode 自我强化闭环。

## 目录结构

```text
ctf-mode/
├── mode.toml                   # Mode Bundle v1 清单 ([bundle] + [modes."ctf@1"])
├── prompts/
│   ├── instructions.md         # 全局 CTF 与 Wiki 脱敏纪律
│   ├── main.md                 # Coordinator 策略（动态干预决策树 + Wiki 闭环编排）
│   └── worker.md               # Depth-1/Depth-2 Worker 执行纪律与按需检索
├── plugin/
│   ├── package.json            # saturn-plugin-ctf v0.3.0 (AGPL-3.0-only)
│   ├── index.mjs               # CTF 插件入口（含 ctf_export_writeup）
│   └── src/                    # 看板、账本、平台适配、WebUI 与 writeup 脱敏导出
├── assets/
│   ├── ctf-wiki-schema.md      # CTF 领域 Knowledge Wiki SCHEMA 模板
│   └── vuln-wiki-schema.md     # CVE + CTF 通用漏洞安全知识库 SCHEMA（ctf-wiki-schema 严格超集）
├── scripts/
│   └── prepare-wiki-corpus.mjs # 多源 CVE/PoC 与 CTF/WP 语料清洗、脱敏与并行分片脚本
├── skills/
│   └── ctf-reverse/
│       └── SKILL.md            # 内置逆向与固件分析技能（禁用 read_file 读二进制 + 宿主机降级引导）
└── test/
    ├── ctf-plugin.test.mjs     # 插件单测（含 ctf_export_writeup 脱敏与防穿越）
    ├── mode-config.test.mjs    # Mode Bundle v1、工具隔离与 schema 校验
    └── wiki-corpus.test.mjs    # 通用漏洞 Wiki Schema 与语料预处理脚本端到端测试
```

## 核心特性

1. **角色级工具硬隔离**：
   - 全局禁用 `run_readonly_command`、`run_process`。
   - `main`（Coordinator）物理封禁 `shell`、`write_file`、`edit_file`、`apply_patch`、`run_process`、`start_process`、`write_process`、`stop_process`、`sandbox_target_*`，专注选题调度、止损、交 flag 与驱动 Wiki 沉淀。
   - `worker` 封禁 `ctf_platform_connect`、`ctf_platform_sync`、`ctf_board_init`、`ctf_board_register`、`ctf_scan_workspace`、`ctf_export_writeup`，专注单题攻防与账本记录。
2. **动态干预与止损**：
   - `team_steer_member` 针对连续卡点、偏离方向或跨题线索定向纠偏；
   - `team_stop_member` 及时释放低效/无解槽位并立刻回收远程靶机（`ctf_platform_instance(action="stop")`），保留账本进度后按需重派或补位新题。
3. **运行时调优、传输退避与推理分层**：
   - `main_effort = "medium"`、`worker_effort = "high"`；
   - `model_timeout_ms = 600000`、`tool_timeout_ms = 1800000`、`shell_timeout_ms = 300000`、`max_parallel_tools = 4`；
   - `retry`（10 次模型退避 / 1 次工具调用 + `base_delay_ms = 3000` / `max_delay_ms = 30000` + `transport_base_delay_ms = 2000` / `transport_max_delay_ms = 30000` 传输级退避与 Coordinator 暂停续跑）与 `compaction`（`threshold_ratio = 0.72`）；
   - `remote_write = false`（远程网关协同默认只读，按需在服务端 `config.toml` 显式放开）。

## 校验与安装

确保已安装 Saturn `>= 0.1.3-dev.2`（推荐 `>= 0.1.3-dev.6`）：

```bash
# 方式 A：直接从 GitHub 安装（Saturn >= 0.1.2-dev.15）
saturn mode install https://github.com/Saturn-Universe/ctf-mode

# 方式 B：本地开发目录校验并安装到 $SATURN_HOME/modes/ctf-mode
saturn mode check .
saturn mode install .

# 如已存在旧版本，使用 --force 覆盖安装
saturn mode install . --force

# 启动 CTF Mode
saturn --mode ctf@1
```

> **运行固件 / Pwn / 逆向题环境建议**：`ctf@1` 默认要求 Docker 隔离沙箱（`saturn-sandbox` 提供 `file`、`strings`、`hexdump`、`binwalk`、`unsquashfs`、`readelf`、`objdump`、`qemu-*` 等 Linux 工具链）。若在无 Docker 的宿主机（如 Windows）降级执行，将缺少上述 Linux 工具链；处理嵌入式固件或 ELF 类题目时，建议在 **Docker 沙箱或具备常规分析工具链的 Linux 环境（如 Docker 容器、Linux 主机/虚拟机等）** 中运行。

## 可选配置覆写（`$SATURN_HOME/config.toml`）

可在用户级 `$SATURN_HOME/config.toml` 中按需覆写插件、并发规模或远程协同参数（Saturn `>= 0.1.3-dev.1` 已取消团队并发与容器数固定上限，扩大并发时请保持 `max_active_depth1`、`max_active_challenges`、`max_concurrent_containers` 同步调大）：

```toml
[modes."ctf@1"]
# 战队远程协同需要允许远程成员 /steer 或审批时再显式开启
remote_write = false

[modes."ctf@1".team]
default_concurrency = 3
max_concurrency = 5
max_active_depth1 = 3

[modes."ctf@1".sandbox]
max_concurrent_containers = 6

[modes."ctf@1".plugins.ctf.config]
max_active_challenges = 3
max_helpers_per_challenge = 2
board_port = 0
auto_submit = false
max_remote_instances = 1
instance_cooldown_ms = 30000
auto_stop_on_solve = true
wiki_raw_dir = ".saturn-wiki/raw/ctf"
```

## 搭配 `knowledge-wiki` 全自动自我强化

当环境中同时安装了 `knowledge-wiki`（`wiki-query@1`、`wiki-build@1`、`wiki-verify@1`、`wiki-dream@1`）时，`ctf@1` 会自动运行零人工介入的知识闭环（未安装时自动跳过，不影响纯 CTF 运行）：

1. **赛中按需检索**：Coordinator 或 Depth-1 Worker 遇到陌生组件/协议或首轮卡点时，通过 `spawn_team` 派发只读成员（`modeRef: "wiki-query@1"`，不占 Docker 槽位）检索历史手法与工具坑点。
2. **自动脱敏导出与双阶段审核入库**：题目 `solved`（或沉淀高价值排障结论的 `blocked`）后，Coordinator 自动调用 `ctf_export_writeup` 将已验证事实、已证伪假设与方法论摘要脱敏写入 `<wiki_raw_dir>/<event>/<challenge>.md`；随后派发 Extractor（`modeRef: "wiki-build@1"`，首次自动传入本包 `assets/ctf-wiki-schema.md` 调用 `wiki_init`）提炼到 `staging/`，再派独立 Verifier（`modeRef: "wiki-verify@1"`）溯源核验后正式发布。
3. **自动整理进化（Dream）**：每累积发布 3–5 题或赛后收尾时，Coordinator 自动派发 Dreamer（`modeRef: "wiki-dream@1"`）检查 `wiki_dream_status` 并按阈值自动执行纠偏、修链、合并重复页、归档与提交。

### 推荐的 `knowledge-wiki` `redactPatterns` 双重防线配置

`ctf_export_writeup` 已在导出阶段对常见 `flag{...}` / `CTF{...}` / 自定义大写花括号 flag、JWT/Bearer/API Token、PEM 私钥和 `ip:port` 执行确定性脱敏。建议在 `$SATURN_HOME/config.toml` 中为 `wiki-build@1`、`wiki-verify@1`、`wiki-dream@1` 同步配置领域 `redactPatterns` 作为第二道防线（例如匹配比赛自定义 flag 前缀或内部临时域名）：

```toml
[modes."wiki-build@1".plugins."knowledge-wiki".config]
redactPatterns = [
  '(?i:\b(?:flag|ctf|[a-z0-9]{1,12}ctf|datacon|saturn)\{[^{}\r\n]{1,256}\})',
  '''\b[A-Z][A-Z0-9_-]{1,23}\{[^\s{};"'<>]{4,160}\}''',
  '\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}:\d{1,5}\b',
]

[modes."wiki-verify@1".plugins."knowledge-wiki".config]
redactPatterns = [
  '(?i:\b(?:flag|ctf|[a-z0-9]{1,12}ctf|datacon|saturn)\{[^{}\r\n]{1,256}\})',
  '''\b[A-Z][A-Z0-9_-]{1,23}\{[^\s{};"'<>]{4,160}\}''',
  '\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}:\d{1,5}\b',
]

[modes."wiki-dream@1".plugins."knowledge-wiki".config]
redactPatterns = [
  '(?i:\b(?:flag|ctf|[a-z0-9]{1,12}ctf|datacon|saturn)\{[^{}\r\n]{1,256}\})',
  '''\b[A-Z][A-Z0-9_-]{1,23}\{[^\s{};"'<>]{4,160}\}''',
  '\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}:\d{1,5}\b',
]
```

## 离线批量预建漏洞安全知识库（CVE + CTF）

如需预先将 Vulhub、Nuclei Templates、Google Security Research、ExploitDB 或历年 CTF+WP 仓库导入共享的知识库（同时服务 `ctf@1` 与后续漏洞/渗透/审计 Mode），可使用本仓库提供的通用安全 Schema [assets/vuln-wiki-schema.md](assets/vuln-wiki-schema.md)（严格兼容 `ctf-wiki-schema.md`）与语料清洗分片脚本 [scripts/prepare-wiki-corpus.mjs](scripts/prepare-wiki-corpus.mjs)：

```bash
# 1. 清洗、脱敏并按实体生成并行批次映射（默认写入 .saturn-wiki/raw/ 与 .saturn-wiki/_intake/）
node scripts/prepare-wiki-corpus.mjs \
  --source /path/to/vulhub:vulhub:primary \
  --source /path/to/nuclei-templates/http/cves:nuclei:primary \
  --source /path/to/google-ctf:ctf:primary \
  --since 2023 \
  --out ./.saturn-wiki

# 2. 用通用漏洞安全 Schema 初始化 Knowledge Wiki
node "${SATURN_HOME:-$HOME/.saturn}/modes/knowledge-wiki/plugin/index.mjs" wiki_init \
  '{"schemaTemplatePath":"./assets/vuln-wiki-schema.md","initGit":true}'

# 3. 启动 wiki-build@1 并让 Coordinator 读取 .saturn-wiki/_intake/batches-input.json 发起多路并行建库
saturn --mode wiki-build@1
```

## 本地测试

需要 Node.js `>= 26.0.0`（与 Saturn 宿主运行环境一致），无需安装额外 npm 依赖：

```bash
node --test test/ctf-plugin.test.mjs test/mode-config.test.mjs test/wiki-corpus.test.mjs
```

已安装全局 `saturn` CLI（`>= 0.1.3-dev.2`）或设置 `SATURN_ROOT=/path/to/Saturn` 时，测试会自动联动运行 `saturn mode check` 离线校验。
