# 外部侦察与暴露面测绘（elementalsouls/Claude-OSINT，MIT）

来源：https://github.com/elementalsouls/Claude-OSINT

## 结构（8 个技能）
- `osint-methodology`：怎么想（目标→资产→关系→置信度）。
- `offensive-osint`：用什么（100+ 侦察能力、80+ dork、80 条 secret 正则、9 个只读凭据校验器、27 条测试路径模板）。
- `org-attack-surface`：法人实体 → 自有足迹。
- `email-domain-security`：SPF/DKIM/DMARC 可伪造性与邮件供应链。
- `identity-provider-recon`：租户/联邦/用户枚举面。
- `cloud-saas-exposure`：云与 SaaS 暴露。
- `exposure-risk-quantification`：FAIR 思路的风险金额化与董事会一页纸。
- `continuous-exposure-monitoring`：重复扫描、diff、CTI 噪声。

## 资产图模型
节点：域名、子域、IP/ASN、证书、邮箱、租户、云桶、代码仓库、员工身份。边：归属、解析、证书包含、同 ASN、同租户。
每个结论带**置信度 + 证据来源 + 严重性 + 可检测性**，四者缺一不算发现。

## 执行顺序
1. 种子（主域 / 公司名 / ASN）→ 被动数据（CT、DNS、WHOIS、公开仓库）。
2. 扩展 → 主动轻探测 → 服务指纹。
3. 秘密扫描（只读、不验证登录态；凭据校验只用官方只读端点）。
4. 测试路径模板匹配 → 排序 → 交 Hunting 阶段。

## 特点
隐蔽、只读、证据可回溯；dork 与 secret 正则直接抄，不要临场编。
