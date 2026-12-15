# magpie-newapi-checkin

将多个 NewAPI 站点账号整合为一个 **Magpie 原生 NewAPI provider**（ID：`newapi`）。每个账号保留独立站点身份、模型目录、推理凭据、额度和签到状态；Magpie 合并模型列表，实际路由仍由插件按所选账号校验并发送。

插件 ID 保持 `newapi-checkin`。旧数据仍在 `<Magpie config>/newapi-checkin/`；无需换包名或原地重写旧 provider 配置。

## 登录与旧站接入

- **站点账号 + 密码**：按站点要求加密登录；密码只用于当次交换，不保存在 Magpie auth、插件配置、备份或日志中。
- **AT + 用户 ID**：以站点系统访问令牌登录。两种方式都会核对返回身份，并从已有启用模型令牌中同步推理 key。
- 令牌唯一时才自动选择；多个令牌必须填已有令牌 ID。插件只读取现有令牌，不创建 token、不改令牌组、不改绑旧 provider key。
- 对已有 19 个站点，可从 Magpie 的 **Import accounts from a file** 挑选 manager 生成的无凭据站点清单。只会给旧登录提供本地引用，不复制管理 AT 或模型 key；模型路由需逐站点证明旧 provider 与令牌身份一致后才开放。缺少唯一 key、账号身份冲突或 provider 绑定不明时，保留用量卡片但拒绝路由。
- 重复导入幂等；不会覆盖已经单独登录的账号、旧 provider、路由组、历史或 claims。旧管理工具和 `manager.mjs manifest`、签到历史仍可使用。

## 每账号用量与路由

每张账号卡展示站点余额、累计用量、签到状态及奖励、临时额度/到期时间，以及该账号的模型目录。每个目录只返回裸模型 ID，由 Magpie 加 `newapi/` provider 前缀。

推理加载器会验证模型确实在当前账号的成功目录内，重新确认站点、用户、key 和临时额度，拒绝跨站模型、跨站 URL、额外端点和未绑定 key；请求中的入站授权头、Cookie 和 user ID 不透传。模型、缓存和代理均按账号隔离；目录获取失败时显式返回空目录，不以合并目录或旧缓存扩大授权。模型目录和推理请求沿用该 Magpie 账号的订阅代理；旧站配置中的站点 proxy 也按站点隔离，用于管理 API 与该站点的模型目录/推理请求。

签到读取沿用旧站点日历、全局/站点时区、claim 和调度锁；Magpie 原生签到与旧调度共享账本，防止重复 POST。签到状态未知、身份不符或站点需要浏览器验证时 fail-closed。明确关闭签到的账号、anyrouter 域名一律不自动签到，只显示手动签到状态。

## 兼容、安全与回退

- 保留插件 ID `newapi-checkin`、数据目录、全部既有站点与签到历史、旧 provider 和路由组；导入只新增 Magpie 多账号登录记录。
- 更新前核对登录身份、key 所属模型令牌与 legacy provider 的站点 URL、user ID、入口、授权 key。任一证据不匹配时不开路由，要求重新登录验证。
- 登录产生的凭据只由 Magpie 原生锁保存；旧管理凭据仍按原来的 `0600 accounts.json` 存储。插件状态和历史不保存任何密钥。
- 不复用管理 AT 作为推理 key，不自动新建、删除或更改绑任何 NewAPI token 或独立旧 provider；不直接编辑 Magpie 的 `providers.json`。
- 网站 WAF/2FA 不会被脚本求解或绕过；需要时转为人工确认。
- 不发合成模型请求、做端点测活或执行自动路由写入。旧配置里的临时额度 provider/route-tuner 保持原样。

## 本地开发与验证

```sh
node --test test/*.test.mjs
bun test test/*.test.mjs
npm pack --dry-run
node test/host-integration.mjs /path/to/magpie/internal/plugin/host.js
```

隔离 RPC 测试使用模拟站点，仅验证 Magpie 插件宿主的登录存储、用量、签到、模型合并与按账号 dispatch；不访问真实站点。`newapi-checkin` 管理工具仍维护旧配置目录，不是 provider 列表中的独立供应商。
