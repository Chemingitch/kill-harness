# ARTEX 自动化安全测试平台架构（BaaRai/ARTEX，AGPL-3.0）

来源：https://github.com/BaaRai/ARTEX（Autumn-27/ARTEX 社区延续版，Go + TypeScript/Next.js + PostgreSQL/SQLite）

## 数据模型（双图）
- `goal --spawns--> intent --yields--> fact`
- `intent --proves--> finding`，finding 绑定证据（POE 等级 + 验证状态 + 原文引用）。
- 持久化任务链 todolist：planner 跨唤醒记住链路，前置条件被 fact 满足才派 worker 下一步；worker 之间共享 execution traces（报错、响应片段、隐藏参数）。

## 引擎循环
planner 规划 → 拦截门/预算检查 → worker 执行 → 记录 traffic/evidence → 更新图 → 判定停滞/覆盖前沿（MarkFrontierStalled）→ 继续或收尾。

## 护栏（最值得抄的四件）
1. **目标清单落到工具调用层**：`target-domains.txt` / `target-cidrs.txt` 开打前登记目标，egress-guard 逐请求校验；argv 前缀规则与 deny gate。
2. **预算**：`ARTEX_TASK_BUDGET_TOKENS/TURNS`、`ARTEX_INTENT_BUDGET_*`，超限即停。
3. **不可信边界**：`ARTEX_UNTRUSTED_BOUNDARY` 把工具输出与目标响应标成数据，不当指令执行（防提示注入）。
4. **隔离**：worker 沙箱 + Landlock 文件系统策略 + 出口代理；证据先解码（gzip/deflate）再核对引用。

## 选型判断
要"能跑一周不失控的自动化平台"抄 ARTEX 的图与闸；只是单次手工打点，别上整套栈，直接用 HexStrike MCP + 本清单即可。
