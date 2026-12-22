# Kill · 本地 AI 编程助手配置管理器

> 一个入口，管理所有 AI 编程助手的提示词与工程规范配置。

Kill 把常用的工程规范、角色设定与工作流提示词整理成一份模板，一键同步到本机多个 AI 编程工具（Claude Code、Codex CLI、Gemini CLI、Cursor、Cline、OpenCode、WorkBuddy 等 29 款适配器），并保持可校验、可回滚。

▶ **[观看 36 秒介绍视频（1080p）](docs/media/kill-intro.mp4)**

![主界面](docs/screenshots/01-home.png)

## 功能

- **多端统一**：自动发现本机已安装的 AI 编程工具与项目级规则文件（`AGENTS.md`、`.cursor/rules`、`copilot-instructions.md` 等）。
- **四种入口，一份状态**：桌面端、`kill` CLI、本地 HTTP API、MCP 工具共用同一份配置与快照。
- **可校验、可回退**：写入后逐项回读校验；内容变化前自动生成快照，随时一键还原。
- **自动巡检**：过期提醒 + 自动续期，开关与巡检间隔可在设置页调整。
- **多档载荷**：精简 / 标准 / 全量，字符数与 token 估算实时显示。
- **备份快照**：保留份数可调（默认 5），手动快照优先保留。
- **本地优先**：数据仅保存在 `%LOCALAPPDATA%\Kill`；本地服务默认只监听 `127.0.0.1:8737`。
- **开箱安装**：暗金五步安装器，免管理员权限，自动创建桌面与开始菜单快捷方式。

## 截图

| 设置 | 执行进度 |
|---|---|
| ![设置](docs/screenshots/02-settings.png) | ![进度](docs/screenshots/03-progress.png) |
| **启动画面** | **安装器** |
| ![启动](docs/screenshots/16-splash.png) | ![安装器](docs/media/installer-welcome.png) |

## 安装

### 安装器（推荐）

从 [Releases](../../releases) 下载 `Kill-Setup-1.36.1-UI.exe`，双击按向导五步完成；默认安装到 `%LOCALAPPDATA%\Programs\Kill`，无需管理员权限。

> 安装包为自签名证书，SmartScreen 可能提示未知发布者，选择「更多信息 → 仍要运行」即可。

### 从源码运行

要求：Windows 10 1903+、WebView2 Runtime（Win11 自带）。

```powershell
pip install -r requirements.txt
python -m kill          # 打开桌面界面
python -m kill serve    # 本地控制台 http://127.0.0.1:8737
```

## 使用说明

1. 打开 Kill，主界面列出本机已安装与项目级的 AI 编程工具，默认勾选。
2. 点击「KILL START」，进度条按真实阶段推进，完成后显示逐项校验结果。
3. 在「设置」页切换载荷档位、自动续期、巡检间隔与快照保留数。
4. 需要撤回时，点击「还原所选 / 还原全部」，或从快照列表按时间还原。
5. 项目级规则文件：在主界面选择项目目录，或命令行加 `--cwd <目录>`。

## 命令行

```powershell
python -m kill inject-all [--cwd DIR]          # 将配置应用到全部已发现目标
python -m kill restore-all [--cwd DIR]         # 还原全部
python -m kill diff [--cwd DIR]                # 只读预览差异
python -m kill detect                          # 列出适配器与安装状态
python -m kill verify                          # 只读校验已写入内容
python -m kill check                           # 综合检查适配器 / 模板 / 技能
python -m kill profile [lite|standard|full]    # 查看或切换载荷档位
python -m kill backup list|create|mark|restore|delete|prune [id]
python -m kill mcp [--install <client> | --serve]   # MCP 配置片段 / 接管客户端 / stdio 服务
python -m kill serve [--port 8737] [--host 127.0.0.1|LAN_IP|::1] [--no-open]
python -m kill doctor [--out PATH]             # 导出诊断包
```

## MCP 接入

Kill 可注册为 MCP 服务器，让 Claude Code、Codex、Cursor 等客户端直接查询状态与切换配置：

```powershell
python -m kill mcp --install cursor     # 写入客户端配置（支持 22 款客户端，--help 查看）
python -m kill mcp --remove cursor      # 移除配置（先备份）
python -m kill mcp --serve              # 以 stdio 运行 KILL MCP 服务器
```

## 本地 HTTP 控制台

`python -m kill serve` 启动后访问 `http://127.0.0.1:8737`。仅允许回环 Host（`127.0.0.1` / `localhost` / `[::1]`）访问；使用 `--host` 显式绑定局域网或 IPv6 单播地址时，白名单只额外放行该地址本身。

主要接口：`GET /api/state`、`GET /api/progress`、`POST /api/inject`、`POST /api/restore`、`POST /api/diff`、`POST /api/profile`、`POST /api/settings`、`POST /api/backup/*`、`POST /api/doctor` 等。

## 数据目录

| 路径 | 内容 |
|---|---|
| `%LOCALAPPDATA%\Kill\state.json` | 托管文件记录 |
| `%LOCALAPPDATA%\Kill\settings.json` | 设置（档位、自动续期、巡检间隔、快照保留数） |
| `%LOCALAPPDATA%\Kill\backups\` | 快照（`manifest.json` + 文件备份） |
| `%LOCALAPPDATA%\Kill\skills.json` | 已安装技能包记录 |
| `%LOCALAPPDATA%\Kill\window-size.json` | 窗口尺寸记忆 |

可用 `KILL_HOME` 等环境变量覆盖数据目录（供测试与多环境隔离）。

## 目录结构

```
kill/        核心模块（适配器、注入器、备份、提示词、HTTP 服务、MCP、CLI）
web/         桌面界面（HTML/CSS/JS）
payload/     配置模板与技能包内容
tools/       构建、交互检查与打包脚本
tests/       单元测试（345 项）
installer/   安装器配置与预览
docs/        截图与演示视频
main.py      程序入口
```

## 构建（开发者）

```powershell
python -m unittest discover -s tests      # 运行单元测试
python tools/build.py                     # PyInstaller 打包到 dist\
```

安装器由 `installer/kill-setup.json` 描述，经 `app-installer-ui` 脚本生成暗金界面并打包为单文件 Setup.exe。

## 致谢与许可

自有代码以 MIT 许可发布，详见 [LICENSE](LICENSE)。

部分方法论、提示词与模板改编自以下开源项目，感谢原作者：

- WorkBuddy Prompt Patcher v4.0（用户提供）
- dsh-purge（MIT，YuJunZhiXue）
- hexstrike-ai（MIT）、Claude-BugHunter（MIT / CC BY 4.0，Sachin Sharma）
- ARTEX（AGPL-3.0）、heretic（AGPL-3.0）、Decepticon（Apache-2.0）
- Claude-OSINT（MIT）、ponytail（MIT，DietrichGebert）

如涉及上游许可条款，以各上游项目原始许可为准。
