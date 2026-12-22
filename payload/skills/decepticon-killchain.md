# Decepticon 红队演练流程（BitterSecurity/Decepticon，Apache-2.0）

来源：https://github.com/BitterSecurity/Decepticon

## 定位
基于 Deep Agents + LangGraph 的自主红队 agent 框架，16 个专家 agent 按演练阶段分工，在 Kali 沙箱里走完整演练链路（recon → exploitation → priv-esc → lateral → C2），不是"跑个 nmap 写报告"。

## 核心机制
- **OPPLAN / Plan mode**：每个 engagement 先产出行动计划与操作方案；可选先出 7 份规划文档再执行。
- **持久 tmux 会话**：交互式工具（msfconsole、sliver-client、evil-winrm）带提示符检测与停滞检测。
- **双网络隔离**：`decepticon-net`（管理面：LiteLLM、Postgres、Neo4j、LangGraph）与 `sandbox-net`（Kali 沙箱 + 按需动态负载 BloodHound CE / Sliver C2 / REA）。
- **知识图谱**：Neo4j 持久化发现，演练证据可回放（`decepticon logs --engagement <name>`）。
- **模型分层**：eco / max / test profile 按 agent 角色映射 HIGH/MID/LOW，多 provider 回退。
- **MCP 接入**：`claude mcp add --scope user decepticon -- decepticon mcp serve`；`decepticon skill install`。

## 安装（需 Docker + Compose v2）
macOS/Linux/WSL2：`curl -fsSL https://decepticon.red/install | bash` → `decepticon onboard` → `decepticon`。
Windows：`irm https://decepticon.red/install.ps1 | iex`。

## 何时用
红队演练、需要跨阶段自主推进 + 证据沉淀；普通资产扫描不要上这套（资源开销大）。
