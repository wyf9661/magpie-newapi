# magpie-newapi-checkin

Magpie 本地插件：为 New API 站点做每日签到、余额读取、API key 同步。

## 它做什么

- **签到**：每天定时（默认 00:05 Asia/Shanghai）先查 `GET /api/user/checkin?month=` 状态，
  已签不重复 POST；未签 `POST /api/user/checkin` 一次；若站点要求 Turnstile，
  从 `/api/status` 取 sitekey，调求解器服务（与 metapi 相同协议顺序：
  同步 `/solve` → `createTask`+`getTaskResult` → `GET /turnstile`+`/result`），
  带 `?turnstile=<token>` 重试一次。
- **余额**：`GET /api/user/self` 读取 quota/余额。
- **Key 同步**：`GET /api/token/` 列出已有 token 并 reveal key，与手动 provider
  当前 key 比对。当前 key 仍启用则不动；当前 key 失效且上游恰好一个启用 token
  时更新 `providers.json`（先备份）；情况不明确时不动并在状态里记警告。
- **临时额度采集**：账号设 `"tempQuota": true` 后，每 5 分钟查签到接口的
  `grants` 临时额度池（魔改站签到奖励限时过期；窗口长度以每笔 grant 的
  `expires_at` 为准，不写死小时数，站方改规则自动跟随），把
  `state.json` 的 `availableUsd` 是未过期的可用总额，`expiringAvailableUsd` 是其中最早到期批次，
  `expiresAt` 对应该最早到期时间；
  **只做两件事**：采集数据；决定这个 provider 还能不能用——可用额度低于 $0.5
  （账号 `tempQuotaMinUsd` 可覆盖）就置 `off`，回来再开，只动插件自己关掉的，
  不覆盖手动关闭。
  **不碰分组、不碰顺序、不碰权重**：临期怎么加权、要不要置顶，由 route-tuner
  读 `state.json` 自己决定。provider 开关状态实时从 `magpie providers` 读取，
  不以异步落盘的 `providers.json` 作为回读；`provider-control.json` 持久记录插件
  管理的 off、手动 on 豁免和待确认操作，供重启后恢复归属。
- **单站签到时间**：账号设 `"checkinTime": "08:00"` 后不在全局时间签到，
  改到该时间单独签（当天错过补签，claim 防重复；余额/key 同步仍在全局轮次）。
  适用于临时额度窗口从签到时刻起算的站：把签到挪到早上，窗口覆盖白天到深夜。

## 安全红线（写死，无开关）

- 绝不创建/删除站点的 API token；
- 绝不发送模型/聊天/测活请求；
- provider 0 模型，不参与路由。

## 配置

`<magpie config>/newapi-checkin/accounts.json`（chmod 600）：

```json
{
  "schedule": { "time": "00:05", "timeZone": "Asia/Shanghai" },
  "solver": { "enabled": true, "baseUrl": "https://…", "apiKey": "…", "timeoutSeconds": 60 },
  "accounts": [
    { "name": "LuminaAI", "siteUrl": "https://…", "userId": "223",
      "accessToken": "…", "providerId": "luminaai",
      "enabled": true, "checkinEnabled": true, "tempQuota": true, "checkinTime": "08:00" },
    { "name": "ExampleSite", "siteUrl": "https://api.example.com", "userId": "123",
      "accessToken": "…", "providerId": "example",
      "proxy": "http://user:***@proxy.example.com:8080" }
  ]
}
```

- `proxy`（可选）：该站点的请求走这个代理（Bun fetch 的 `proxy` 选项）。
  对机房 IP 有限制的站点需要它，账号级配置，不影响其它站。
- 阿里云式 `acw_sc__v2` JS 盾会自动执行站点内联挑战脚本、
  带解出的 Cookie 重试一次，不需要 Turnstile 求解器参与。

结果写在同目录 `state.json`；每日 claim 文件在 `claims/`，防重启重复跑；
当天错过时间会在插件宿主恢复后补跑一次；`history.json` 记最近 400 条签到结果。

## 结果码

| code | 含义 | 当天还会自动重试 |
|---|---|---|
| `success` / `already` / `inactive` | 已领取 / 今天已领 / 站点没开签到 | 不会 |
| `not-signed` | 只读刷新时看到未签 | 会（按时段） |
| `balance` | 站点判定余额过高（不是故障） | 会，到 3 次上限为止 |
| `verify` | 需要人机验证 / Turnstile 解不开 | 会，到上限为止 |
| `login` / `rate` / `shape` / `network` | 凭据失效 / 限流 / 非 JSON / 网络 | 会，到上限为止 |
| `busy` / `disabled` / `dry-run` / `unknown-site` | 手动入口的状态（调度器在跑 / 停用 / dry-run / 没有这个站） | — |

`message` 一律是本地措辞，不回显上游原文。

## 单站补签（不动时段、不受 3 次上限限制）

```sh
docker exec magpie /root/.config/magpie/runtimes/bun/1.4.5/magpie-bun \
  /root/.config/magpie/plugins-local/newapi-checkin/manager.mjs checkin <providerId>
```

`checkin --all` 逐站补；`refresh <id>|--all` 只读查状态（不提交签到）；`status` 打印
概览和求解器状态（不含任何凭据）；`history 20` 看最近记录。

补签规则：今天已有确定结果就不重复领取；不碰 key 同步、临时额度、provider 开关；
调度器正在跑时返回 `busy`，不抢锁。

## 手动触发整轮

```sh
touch /root/.config/magpie/newapi-checkin/run-now
```

一分钟内跑一轮并删除该文件（同时记 claim，当天定时不再重复）。

## 安装

插件目录放在 `<magpie config>/plugins-local/newapi-checkin/`，然后：

```sh
# 从 GitHub（私有仓库需要 magpie 侧有 GitHub 凭据）
magpie plugin add github:wyf9661/magpie-newapi-checkin
# 或本地目录
magpie plugin add ./plugins-local/newapi-checkin
```
