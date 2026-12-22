# 漏洞赏金六阶段方法论（elementalsouls/Claude-BugHunter）

署名：Sachin Sharma（elementalsouls/Claude-BugHunter）。代码 MIT，内容 CC BY 4.0。
来源：https://github.com/elementalsouls/Claude-BugHunter

## 六阶段（非线性，每步有产出）
1. **Scope**：把资产范围写进配置/技能，列出目标域名 / 应用 / 接口 / 排除项。
2. **Recon**：子域、端口、指纹、JS 端点、历史 URL，产出资产图。
3. **Map & Rank**：按攻击面与赏金权重排序，找"高价值 + 低竞争"入口。
4. **Hunt**：按漏洞类别加载打法（IDOR、SSRF、XSS、SQLi、认证绕过、业务逻辑、API 越权…），每条假设对应一个可证伪的测试。
5. **Validate**：复现、最小化 PoC、确认影响范围、去重、PII 脱敏。
6. **Report**：平台格式对齐（HackerOne / Bugcrowd / Intigriti / 客户红队），严重性给 VRT 映射。

## 7 问验证门（提交前逐条过）
1. 测试动作与既定范围一致？
2. 有可复现的请求/响应证据（不是推测）？
3. 影响说得出具体后果（数据、资金、权限、可用性）？
4. 证据已脱敏且不牵连第三方？
5. 不是已知 OOS / 已知不修复项？
6. 不是重复提交（先搜披露库/历史）？
7. 报告能让审核者 5 分钟内复现？

任一为否 → 不提交，回到 Hunt/Validate。

## 严重性
用 VRT 思维定级：先问"拿到这个能直接做什么"，再映射 CVSS；证据强度写进报告，不夸大。

## 常见坑
- 只扫不收（没有资产图）→ 漏高价值资产。
- 拿扫描器输出当发现 → 没有影响链，必被 triage 拒。
- 报告只写"存在漏洞"不写复现步骤。
