# 能力包托管协议（Kill）

## 什么算"已注入"
- 通用宿主：目标常驻指令文件里存在 `<!-- overdrive:begin:<adapter> --> … <!-- overdrive:end:<adapter> -->` 托管块，`sha256=` 前缀与当前提示词一致即 `injected`；提示词改过但文件没重部署即 `stale`。
- WorkBuddy：走六轨引擎（R1 主模板、R2 quick 模板、R3 welcomemode 根代理、R4 插件缓存+marketplaces、R5 reminders 模板、R6 账号 SOUL.md/IDENTITY.md），`--verify` 全绿才算生效。

## 操作顺序
1. 改提示词 → 保存（自动重算指纹）。
2. 全局注入：`deploy --scope global`（默认只写已检测到的宿主）。项目级：`deploy --scope project --cwd <dir>`。
3. 校验：每个文件应为 `injected`；`stale` 表示提示词变了要重新 deploy。
4. 还原：`restore` 逐文件回滚到注入前字节（原本不存在的文件会被删除）。
5. WorkBuddy 部署前必须退出客户端（含 harness node 进程），否则引擎退出码 2，补丁会被原子重写覆盖。

## 注意
- 只追加托管块，不重写别人的规则；已有内容原样保留。
- 首次修改前原件备份在 `%LOCALAPPDATA%\Kill\backups\<时间戳>\`。
- 托管块不会出现在被注入工具的 UI 之外；用户主动还原即可完全撤回。
