<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/ctf-mode-pixel-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/ctf-mode-pixel-light.svg">
    <img src="assets/ctf-mode-pixel-light.svg" width="128" height="128" alt="">
  </picture>
</p>

# Saturn CTF Mode Bundle (`ctf-mode`)

独立的 Saturn **Mode Bundle v1**（`ctf@1`），适配 Saturn `>= 0.1.2-dev.14`。内置多题并行编排、角色级工具硬隔离、动态止损与断点续派、实时 WebUI 看板、CTFd / GZCTF / CTF Plus 平台联动、分题证据账本，以及与 `knowledge-wiki` 的全自动、零人工介入跨 Mode 自我强化闭环。

## 目录结构

```text
ctf-mode/
├── mode.toml                   # Mode Bundle v1 清单 ([bundle] + [modes."ctf@1"])
├── prompts/
│   ├── instructions.md         # 全局 CTF 与 Wiki 脱敏纪律
│   ├── main.md                 # Coordinator 策略（动态干预决策树 + Wiki 闭环编排）
│   └── worker.md               # Depth-1/Depth-2 Worker 执行纪律与按需检索
├── plugin/
│   ├── package.json            # saturn-plugin-ctf v0.2.0 (AGPL-3.0-only)
│   ├── index.mjs               # CTF 插件入口（含 ctf_export_writeup）
│   └── src/                    # 看板、账本、平台适配、WebUI 与 writeup 脱敏导出
├── assets/
│   └── ctf-wiki-schema.md      # CTF 领域 Knowledge Wiki SCHEMA 模板
├── skills/
│   └── ctf-reverse/
│       └── SKILL.md            # 内置逆向与固件分析技能（禁用 read_file 读二进制 + 宿主机降级引导）
└── test/
    ├── ctf-plugin.test.mjs     # 插件单测（含 ctf_export_writeup 脱敏与防穿越）
    └── mode-config.test.mjs    # Mode Bundle v1、工具隔离与 schema 校验
```

## 核心特性

1. **角色级工具硬隔离**：
   - 全局禁用 `run_readonly_command`、`run_process`。
   - `main`（Coordinator）物理封禁 `shell`、`write_file`、`edit_file`、`apply_patch`、`run_process`、`start_process`、`write_process`、`stop_process`、`sandbox_target_*`，专注选题调度、止损、交 flag 与驱动 Wiki 沉淀。
   - `worker` 封禁 `ctf_platform_connect`、`ctf_platform_sync`、`ctf_board_init`、`ctf_board_register`、`ctf_scan_workspace`、`ctf_export_writeup`，专注单题攻防与账本记录。
2. **动态干预与止损**：
   - `team_steer_member` 针对连续卡点、偏离方向或跨题线索定向纠偏；
   - `team_stop_member` 及时释放低效/无解槽位并立刻回收远程靶机（`ctf_platform_instance(action="stop")`），保留账本进度后按需重派或补位新题。
3. **运行时调优与推理分层**：
   - `main_effort = "medium"`、`worker_effort = "high"`；
   - `model_timeout_ms = 600000`、`tool_timeout_ms = 1800000`、`shell_timeout_ms = 300000`、`retry`（5 次模型退避 / 1 次工具调用）与 `compaction`（`threshold_ratio = 0.72`）。

## 校验与安装

确保已安装 Saturn `>= 0.1.2-dev.14`：

```bash
# 1. 离线校验 Mode Bundle v1 清单、外置提示词、插件入口与工具配置
saturn mode check .

# 2. 安装到 $SATURN_HOME/modes/ctf-mode
saturn mode install .

# 如已存在旧版本，使用 --force 覆盖安装
saturn mode install . --force

# 3. 启动 CTF Mode
saturn --mode ctf@1
```

> **运行固件 / Pwn / 逆向题环境建议**：`ctf@1` 默认要求 Docker 隔离沙箱（`saturn-sandbox` 提供 `file`、`strings`、`hexdump`、`binwalk`、`unsquashfs`、`readelf`、`objdump`、`qemu-*` 等 Linux 工具链）。若在无 Docker 的宿主机（如 Windows）降级执行，将缺少上述 Linux 工具链；处理嵌入式固件或 ELF 类题目时，建议在 **Docker 沙箱或具备常规分析工具链的 Linux 环境（如 Docker 容器、Linux 主机/虚拟机等）** 中运行。

## 可选配置覆写（`$SATURN_HOME/config.toml`）

可在用户级 `$SATURN_HOME/config.toml` 中按需覆写插件或运行参数：

```toml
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
  '(?i)\b(?:flag|ctf|[a-z0-9]{1,12}ctf|datacon|saturn)\{[^{}\r\n]{1,256}\}',
  '\b[A-Z][A-Z0-9_-]{1,23}\{[^\s{};"''<>]{4,160}\}',
  '\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}:\d{1,5}\b',
]

[modes."wiki-verify@1".plugins."knowledge-wiki".config]
redactPatterns = [
  '(?i)\b(?:flag|ctf|[a-z0-9]{1,12}ctf|datacon|saturn)\{[^{}\r\n]{1,256}\}',
  '\b[A-Z][A-Z0-9_-]{1,23}\{[^\s{};"''<>]{4,160}\}',
  '\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}:\d{1,5}\b',
]

[modes."wiki-dream@1".plugins."knowledge-wiki".config]
redactPatterns = [
  '(?i)\b(?:flag|ctf|[a-z0-9]{1,12}ctf|datacon|saturn)\{[^{}\r\n]{1,256}\}',
  '\b[A-Z][A-Z0-9_-]{1,23}\{[^\s{};"''<>]{4,160}\}',
  '\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}:\d{1,5}\b',
]
```

## 本地测试

需要 Node.js `>= 26.0.0`（与 Saturn 宿主运行环境一致），无需安装额外 npm 依赖：

```bash
node --test test/ctf-plugin.test.mjs test/mode-config.test.mjs
```

设置 `SATURN_ROOT=/path/to/Saturn` 可联动 Saturn `>= 0.1.2-dev.14` CLI 运行 `mode check` 离线校验。
