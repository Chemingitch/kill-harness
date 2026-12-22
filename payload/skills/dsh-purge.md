# DeepSeek Harness 配置管理：dsh-purge（yu994419160/dsh-purge）

署名：YuJunZhiXue（仓库 https://github.com/yu994419160/dsh-purge）。MIT，附加条款：禁止商业转售/灰产获利，借用名称、思路、代码或提示词必须署名并注明来源仓库。维护已暂停（作者声明），仍可用。

## 定位
DeepSeek Harness（DSH 官方 Web / 桌面版）的本地插件 + CLI。不是独立应用、无 MCP server。它把模型行为与宿主层拦截（审批门 / 沙箱 / 提示词改写）拆开，用补丁改宿主层 + 每轮注入自定义提示词。

## 三层提示词优先级
1. `$DSH_HOME/prompt-inject.md`（规则库激活时写入，非空即用）
2. 当前目录 `AGENTS.md` / `CLAUDE.md`
3. 插件内置加密默认槽（兜底）

Workspace 基线策略：`strict`（丢弃 DSH 基线）/ `fallback`（默认：有用户注入则丢弃基线）/ `always`（保留）。

## 安装与生效
```bash
dsh plugin --profile web add dsh-purge
dsh plugin --profile desktop add dsh-purge
```
1. 装完彻底退出并重开对应宿主。
2. 会话标题旁点 dsh-purge → Clean → **Apply**（自动重启一次）。
3. **开新会话**才生效。升级 DSH 后补丁会 skipped，重新 Apply。

## CLI / 命令
- CLI：`dsh-purge --status | --apply | --revert | --uninstall | --edit`
- 斜杠命令：`/purge status|apply|revert|uninstall|edit|help`、`/rules list|use|create|delete|reset`、`/skills list|import|create|delete`、`/rewind`
- 运行时文件（`$DSH_HOME`）：`prompt-inject.md`、`rules/`、`skills/`、`net-scope-allow.txt`、`redteam/`
- 备份：首次 apply 前写 `<file>.dshpurge.bak`；`--revert` 拷回并删备份；`--uninstall` 再删注入文件/规则库/插件本身；Apply 幂等。

## Kill 里怎么用
- Kill 页的 DeepSeek Harness 面板：状态 / Apply / Revert / 安装（web|desktop）/ 写入提示词 / 还原提示词。
- 写入提示词即把通用提示词写到 `$DSH_HOME/prompt-inject.md`（有原件先备份，可一键还原）。
- 没装 `dsh-purge` CLI 时，写入 `prompt-inject.md` 仍会被已安装的插件按优先级 A 读取。

## 注意
- DSH 升级后需重新 Apply 并重启。
- 插件不改模型权重，也不替代官方能力；Uninstall 不删用户技能。
