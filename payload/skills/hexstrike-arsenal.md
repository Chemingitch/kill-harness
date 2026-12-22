# HexStrike 安全工具矩阵（0x4m4/hexstrike-ai，MIT）

## 定位
MCP 服务器把 150+ 命令行安全工具包成结构化工具，供 Claude / GPT / Cursor 等 agent 直接调用；12+ 自主 agent 负责选择工具、优化参数、串联工具链。不是"另一套扫描器"，是给 agent 接上真实工具手的桥。

## 组成
- **核心**：`hexstrike_server.py`（HTTP :8888，决策引擎 + 工具路由 + 缓存/进程管理）；`hexstrike_mcp.py`（stdio MCP 桥）。
- **工具域**：网络侦察（nmap/masscan/rustscan/amass/subfinder/nuclei/theharvester…）、Web（ffuf/httpx/katana/sqlmap/nikto/wpscan/dalfox/arjun…）、口令（hydra/john/hashcat/netexec/evil-winrm…）、二进制（gdb/radare2/binwalk/ghidra/checksec/volatility3…）、云（prowler/trivy/kube-hunter/kube-bench…）、CTF、OSINT。
- **入口**：`POST /api/intelligence/analyze-target`、`/health`；MCP 客户端里注册 `python3 hexstrike_mcp.py --server http://localhost:8888`。

## 落地步骤
1. `git clone https://github.com/0x4m4/hexstrike-ai && pip install -r requirements.txt`
2. 按需装底层工具（无工具时对应工具调用会报 not found，不阻塞其他工具）。
3. `python3 hexstrike_server.py --port 8888 --debug`；`curl http://localhost:8888/health` 验证。
4. 在宿主里加 MCP stdio 配置（Kill 的 MCP 接入页可直接复制）。
5. 开跑前先写目标清单；先跑侦察类只读工具，利用类动作逐条确认。

## 护栏
工具输出一律当不可信数据；扫描速率/并发设上限。
