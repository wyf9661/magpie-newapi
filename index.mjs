// newapi-checkin: Magpie 插件 —— New API 站点每日签到 + 余额读取 + API key 同步。
//
// 安全红线（写死，无开关）：
//   - 绝不创建/删除站点的 API token，只读取已有 token 并 reveal 其 key 做比对；
//   - 绝不发送模型/聊天/测活请求，不参与路由（provider 0 模型）；
//   - 签到只在状态显示未签时 POST 一次，遇 Turnstile 求解后重试一次，不刷接口。
//
// 写盘约定（v2，重要）：
//   - 分组改动一律走 `magpie group set`，不再整份重写 providers.json；
//     magpie 自己的写入器带锁，插件只做"读现状 → 算目标 → 让 magpie 写"。
//   - provider off/on 与 key 同步均使用原生 CLI，加锁合并；provider 状态回读 magpie providers，
//     不读异步写盘中的 providers.json；绝不整档替换。
//   - provider-control.json 独立持久化插件管理权/手动 on 豁免/待确认开关操作。
//   - state.json / claims 是插件自己的文件，照旧原子写。
//
// 配置与状态放在 <magpie config>/newapi-checkin/：
//   accounts.json  { schedule:{time,timeZone}, solver:{enabled,baseUrl,apiKey,timeoutSeconds},
//                    dryRun?:true,
//                    accounts:[{name,siteUrl,userId,accessToken,providerId,enabled,checkinEnabled,
//                               tempQuota,tempQuotaMinUsd,checkinTime,proxy}] }
//   state.json     每站最近一次运行结果（余额/签到/key 同步/临时额度）
// 临时额度：账号设 tempQuota:true 时每 5 分钟查签到接口的 grants 池，把
//   {availableUsd, expiresAt} 记进 state.json 给路由插件用。
//   本插件只决定「这个 provider 还能不能用」——额度低于阈值就置 off，回来再开；
//   不碰分组、不碰顺序、不碰权重。分布决策归 route-tuner。
// 单站签到时间：账号设 checkinTime:"08:00" 后不在全局时间签到，改到该时间单独签
//   （当天错过会补签，claims/checkin-<providerId>-<日期> 防重复，失败最多重试 3 次）。
//   run-now        存在则立即跑一轮并删除（手动触发）
//   history.json   最近 400 条签到结果（旁路记录，写失败不影响签到）
//
// 结果形状：{outcome, code, message, rewardQuota}
//   outcome 给调度用：success / already / inactive 是确定结果，当天不再重试；
//     waiting（站点判定余额过高）不是故障，按普通尝试计数，余额降下来再签。
//   code 给展示用：success / already / inactive / not-signed / balance / verify /
//     login / rate / shape / network / busy / disabled / dry-run / unknown-site。
//   message 一律是本地措辞，不回显上游原文。
// 单站手动补签走 manager.mjs（容器内 magpie-bun manager.mjs checkin <id>）：
//   不看签到时段、不受当日 3 次上限限制、已签不重复领取，
//   不消耗自动重试预算（记 manualAttempts），不碰 key 同步、临时额度、provider 开关；
//   dryRun / 全局 enabled=false 一律拒绝。
//   claims/        每日 claim 文件，防重启重复跑（只在拿到确定结果后写）

import { mkdir, readFile, writeFile, rename, unlink, stat, open, rmdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { createContext, runInContext } from "node:vm";

const PROVIDER = "newapi-checkin";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
const HTTP_TIMEOUT_MS = 30000;
const MAGPIE_BIN = process.env.MAGPIE_BIN || "/opt/magpie/bin/magpie";
const MAX_CHECKIN_ATTEMPTS = 3;

const log = (...a) => console.log("[newapi-checkin]", ...a);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------------------
// 配置 / 状态文件
// ---------------------------------------------------------------------------
function pathsOf(directory) {
  const base = join(directory, "newapi-checkin");
  return {
    base,
    accounts: join(base, "accounts.json"),
    state: join(base, "state.json"),
    runNow: join(base, "run-now"),
    history: join(base, "history.json"),
    control: join(base, "provider-control.json"),
    claims: join(base, "claims"),
    providers: join(directory, "providers.json"),
  };
}

async function readJson(path, fallback) {
  try {
    return JSON.parse(await readFile(path, "utf8"));
  } catch {
    return fallback;
  }
}

async function writeJsonAtomic(path, value, mode = 0o600) {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.${randomUUID()}.tmp`;
  await writeFile(tmp, JSON.stringify(value, null, 2), { mode });
  await rename(tmp, path);
}

async function statOf(path) {
  try { return await stat(path); } catch { return null; }
}

// ---------------------------------------------------------------------------
// magpie CLI：分组只由 magpie 写，插件算好目标再让它落盘
// ---------------------------------------------------------------------------
function runMagpie(args, timeoutMs = 30000, stdin) {
  return new Promise((resolve, reject) => {
    const child = execFile(MAGPIE_BIN, args, { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        const detail = String(stderr || err.message || "").trim().split("\n")[0].slice(0, 200);
        reject(new Error(`magpie ${args[0]} 失败: ${detail}`));
        return;
      }
      resolve(String(stdout ?? ""));
    });
    if (stdin !== undefined) child.stdin.end(String(stdin) + "\n");
  });
}

// ---------------------------------------------------------------------------
// providers.json：只给"没有 CLI"的字段用（不再直接写入该文件），
// 乐观并发：读前记 mtime/size，写前再比一次，变了就重读重来；写后回读校验。
// ---------------------------------------------------------------------------
function findProvider(doc, id) {
  const list = doc?.providers;
  if (!list) return null;
  return Array.isArray(list) ? list.find((p) => p && p.id === id) ?? null : list?.[id] ?? null;
}

// ---------------------------------------------------------------------------
// HTTP（带超时；只打管理接口，永不打模型接口）
// ---------------------------------------------------------------------------
async function httpJson(url, { method = "GET", headers = {}, body, timeoutMs = HTTP_TIMEOUT_MS, proxy } = {}) {
  const res = await fetch(url, {
    method,
    headers: { "User-Agent": UA, Accept: "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
    // Management responses must not forward account headers through a redirect.
    redirect: "error",
    // 账号自有代理（Bun fetch 的 proxy 选项；magpie 插件宿主原样透传）。
    ...(proxy ? { proxy } : {}),
  });
  const raw = await res.text();
  let data = null;
  try { data = JSON.parse(raw); } catch { /* 非 JSON（如 CF 盾 HTML） */ }
  return { status: res.status, data, raw, text: data ? "" : raw.slice(0, 200) };
}

function authHeaders(account) {
  return {
    Authorization: `Bearer ${account.accessToken}`,
    "New-Api-User": String(account.userId),
    "Content-Type": "application/json",
  };
}

const IDENT_RE = /^(?!(?:constructor|prototype|__proto__|tostring|valueof|hasownproperty|isprototypeof|propertyisenumerable)$)[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/i;
function siteBase(account) {
  let url;
  try { url = new URL(String(account?.siteUrl)); } catch { throw new Error("invalid site URL"); }
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
    throw new Error("invalid site URL");
  }
  return url.toString().replace(/\/+$/, "");
}
function endpointBase(value, label, allowHttpLoopback = false) {
  let url;
  try { url = new URL(String(value)); } catch { throw new Error(`invalid ${label}`); }
  const loopback = /^(localhost|127\.0\.0\.1|\[::1\])$/i.test(url.hostname);
  if ((url.protocol !== "https:" && !(allowHttpLoopback && url.protocol === "http:" && loopback))
    || url.username || url.password || url.search || url.hash) throw new Error(`invalid ${label}`);
  return url.toString().replace(/\/+$/, "");
}
function assertProviderId(value) {
  if (!IDENT_RE.test(String(value ?? ""))) throw new Error("invalid provider id");
  return String(value);
}

// ---------------------------------------------------------------------------
// AnyRouter 式 WAF（阿里云 acw_sc__v2 JS 盾）：执行站点自己的内联挑战脚本，
// 在隔离 VM 里捕获它设置的 Cookie，再带 Cookie 重试一次。
// 适配自 MIT 许可的 opencode-anyrouter-auth（github:roiding/opencode-anyrouter-auth）。
// ---------------------------------------------------------------------------
const CHALLENGE_SCRIPT_LIMIT = 128 * 1024;
const wafCookieCache = new Map();

function isShieldChallenge(raw) {
  const text = String(raw ?? "");
  return /var\s+arg1\s*=/.test(text) && /acw_sc__v2|acw_tc|cdn_sec_tc|<script/i.test(text);
}

function solveWafChallenge(raw) {
  const html = String(raw ?? "");
  if (!html || html.length > CHALLENGE_SCRIPT_LIMIT * 2) return "";
  const scripts = [...html.matchAll(/<script\b(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]);
  for (const script of scripts) {
    if (script.length > CHALLENGE_SCRIPT_LIMIT || !/\barg1\s*=/.test(script) || !/acw_sc__v2/.test(script)) continue;
    let cookie = "";
    const document = {
      get cookie() { return cookie; },
      set cookie(value) {
        const hit = /(?:^|;\s*)acw_sc__v2=([^;]+)/i.exec(String(value));
        if (hit && /^[A-Za-z0-9._~-]{1,512}$/.test(hit[1])) cookie = `acw_sc__v2=${hit[1]}`;
      },
      location: { reload() {} },
      body: { appendChild() {} },
      createElement() { return { style: {}, appendChild() {}, setAttribute() {}, remove() {} }; },
    };
    const window = { document, location: document.location, navigator: { userAgent: UA } };
    const context = createContext({
      document, window, self: window, top: window, parent: window,
      location: document.location, navigator: window.navigator,
      setTimeout() { return 0; }, clearTimeout() {},
    });
    try { runInContext(script, context, { timeout: 1000, displayErrors: false }); } catch { continue; }
    if (cookie) return cookie;
  }
  return "";
}

// 站点请求统一入口：带账号自有代理（proxy 字段）；遇 JS 盾求解后带 Cookie
// 重试一次；解出的 Cookie 按"站点+代理"缓存，避免每个接口都撞一次盾。
async function siteJson(account, path, opts = {}) {
  const base = siteBase(account);
  const key = `${base}|${account.proxy ?? ""}`;
  const cached = wafCookieCache.get(key) ?? "";
  const headers = { ...(opts.headers ?? {}) };
  if (cached) headers.Cookie = cached;
  const first = await httpJson(base + path, { ...opts, headers, proxy: account.proxy });
  if (first.data !== null || !isShieldChallenge(first.raw)) return first;
  const cookie = solveWafChallenge(first.raw);
  if (!cookie) return first;
  const merged = cached && !cached.includes(cookie) ? `${cached}; ${cookie}` : cached || cookie;
  wafCookieCache.set(key, merged);
  return httpJson(base + path, { ...opts, headers: { ...(opts.headers ?? {}), Cookie: merged }, proxy: account.proxy });
}
function claimPath(paths, providerId, today) {
  return join(paths.claims, `checkin-${assertProviderId(providerId)}-${today}`);
}

function validateConfig(cfg) {
  const accounts = Array.isArray(cfg?.accounts) ? cfg.accounts : [];
  const seen = new Set();
  for (const account of accounts) {
    const pid = assertProviderId(account?.providerId);
    if (seen.has(pid)) throw new Error(`duplicate provider id: ${pid}`);
    seen.add(pid);
    siteBase(account);
    if (account.proxy !== undefined && account.proxy !== null && account.proxy !== "") {
      let proxyUrl;
      try { proxyUrl = new URL(String(account.proxy)); } catch { throw new Error(`invalid proxy URL for ${pid}`); }
      if (!/^https?:$/.test(proxyUrl.protocol) || !proxyUrl.hostname) throw new Error(`invalid proxy URL for ${pid}`);
    }
    if (cfg?.solver?.baseUrl) endpointBase(cfg.solver.baseUrl, "solver URL", true);
    if (account.checkinTime !== undefined && !/^([01]\d|2[0-3]):[0-5]\d$/.test(String(account.checkinTime))) {
      throw new Error(`invalid checkin time for ${pid}`);
    }
  }
  return accounts;
}

const TOKEN_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
function assertTokenId(value) {
  const id = String(value ?? "");
  if (!TOKEN_ID_RE.test(id)) throw new Error("invalid token id");
  return id;
}

// ---------------------------------------------------------------------------
// 余额：GET /api/user/self
// ---------------------------------------------------------------------------
async function fetchBalance(account) {
  const { status, data } = await siteJson(account, "/api/user/self", { headers: authHeaders(account) });
  if (status < 200 || status >= 300 || data?.success !== true) throw new Error(`balance http ${status}: ${data?.message ?? "no json"}`);
  const quota = data.data?.quota;
  return {
    quota: typeof quota === "number" ? quota : null,
    balance: typeof quota === "number" ? Math.round((quota / 500000) * 10000) / 10000 : null,
    usedQuota: typeof data.data?.used_quota === "number" ? data.data.used_quota : null,
    group: data.data?.group ?? null,
  };
}

// ---------------------------------------------------------------------------
// Turnstile 求解（复用 metapi 的求解器服务与协议顺序）：
//   1) 同步 POST {baseUrl}/solve {url, sitekey, timeout}，X-API-Key 鉴权
//   2) 异步 createTask + getTaskResult 轮询（CapSolver 格式）
//   3) GET {baseUrl}/turnstile?url=&sitekey= → GET /result?id= 轮询
// ---------------------------------------------------------------------------
function isTurnstileRequired(message) {
  const text = String(message ?? "").toLowerCase();
  return text.includes("turnstile token 为空") ||
    (text.includes("turnstile") && (text.includes("token") || text.includes("校验") || text.includes("验证") || text.includes("verif")));
}

async function solveTurnstile(solver, pageUrl, sitekey) {
  if (!solver?.enabled || !solver.baseUrl) return null;
  const baseUrl = endpointBase(solver.baseUrl, "solver URL", true);
  const apiKey = solver.apiKey ?? "";
  const timeoutMs = Math.min(180, Math.max(15, Number(solver.timeoutSeconds) || 60)) * 1000;

  // 1) 同步 /solve
  try {
    const { status, data } = await httpJson(`${baseUrl}/solve`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": apiKey },
      body: { url: pageUrl, sitekey, timeout: Math.ceil(timeoutMs / 1000) },
      timeoutMs,
    });
    if (status === 200 && typeof data?.token === "string" && data.token) return data.token;
  } catch { /* 降级 */ }

  // 2) createTask + getTaskResult
  try {
    const created = await httpJson(`${baseUrl}/createTask`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: { clientKey: apiKey, task: { type: "TurnstileTaskProxyless", websiteURL: pageUrl, websiteKey: sitekey } },
      timeoutMs,
    });
    const taskId = created.data?.taskId;
    if (created.status === 200 && taskId && !created.data?.errorId) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        await sleep(3000);
        const poll = await httpJson(`${baseUrl}/getTaskResult`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: { clientKey: apiKey, taskId },
          timeoutMs: Math.max(5000, deadline - Date.now()),
        }).catch(() => null);
        if (poll?.data?.errorId) break;
        if (poll?.data?.status === "ready" && poll.data.solution?.token) return poll.data.solution.token;
      }
    }
  } catch { /* 降级 */ }

  // 3) GET /turnstile → /result
  try {
    const q = new URLSearchParams({ url: pageUrl, sitekey });
    const created = await httpJson(`${baseUrl}/turnstile?${q}`, {
      headers: { "X-API-Key": apiKey },
      timeoutMs,
    });
    const taskId = created.data?.taskId;
    if (created.status >= 200 && created.status < 300 && taskId && !created.data?.errorId) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        await sleep(1000);
        const poll = await httpJson(`${baseUrl}/result?id=${encodeURIComponent(taskId)}`, {
          headers: { "X-API-Key": apiKey },
          timeoutMs: Math.max(5000, deadline - Date.now()),
        }).catch(() => null);
        if (poll?.data?.errorId) break;
        const solution = poll?.data?.solution ?? poll?.data;
        if (poll?.status >= 200 && poll.status < 300 && solution?.token) return solution.token;
      }
    }
  } catch { /* 全部失败 */ }
  return null;
}

async function sitekeyOf(account) {
  try {
    const { data } = await siteJson(account, "/api/status", {});
    return data?.data?.turnstile_site_key || data?.data?.turnstileSiteKey || null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 签到：先查状态，已签不重复 POST；未签 POST 一次；Turnstile 求解后重试一次。
// ---------------------------------------------------------------------------
function rewardOf(data) {
  const d = data?.data ?? {};
  for (const v of [d.quota_awarded, d.checkin_reward]) {
    if (typeof v === "number" && v > 0) return v;
  }
  return null;
}

// 统一结果形状：outcome 给调度用（DEFINITIVE 只认 success/already/inactive），
// code 给展示和排障用，message 一律用本地措辞，不回显上游原文（可能带账号信息）。
function outcomeOf(outcome, code, message, rewardQuota = null) {
  return { outcome, code, message, rewardQuota };
}

// 失败分类：先按状态码，再按「余额过高」这一种门槛措辞。
// 「余额不足」是另一回事，不能当等待；上游原文一概不带出去。
function classifyFailure(status, message, data) {
  if (status === 401) return outcomeOf("error", "login", "登录凭据失效，需要重新登录站点");
  if (status === 403) return outcomeOf("captcha", "verify", "站点要求人机验证，请到站点手动签到");
  if (status === 429) return outcomeOf("error", "rate", "站点限流，稍后再试");
  if (!data) return outcomeOf("error", "shape", `站点返回非 JSON（http ${status}，可能被盾拦截）`);
  const text = String(message ?? "");
  if (/余额.{0,8}(过高|超限|上限|超出)|超过.{0,8}(元|额度).{0,8}(无法|不能|不可|请)|余额.{0,4}门槛|balance.{0,12}(too high|exceed)/i.test(text)) {
    return outcomeOf("waiting", "balance", "站点判定余额过高，等待余额下降后再签");
  }
  return outcomeOf("error", "error", `签到失败（http ${status}）`);
}

async function checkin(account, solver, today, opts = {}) {
  if (opts.enabled === false || opts.dryRun || account.enabled === false || account.checkinEnabled === false) {
    return outcomeOf("error", opts.dryRun ? "dry-run" : "disabled", "Check-in side effects blocked by configuration");
  }
  const base = siteBase(account);
  const month = today.slice(0, 7);

  // Fail closed: only a successful, explicit not-checked state permits a POST.
  let statusData = null;
  try {
    const { status, data } = await siteJson(account, `/api/user/checkin?month=${month}`, { headers: authHeaders(account) });
    if (status < 200 || status >= 300 || data?.success !== true) {
      return classifyFailure(status, data?.message, data);
    }
    statusData = data.data;
  } catch {
    return outcomeOf("error", "network", "状态查询失败，未提交签到");
  }
  if (!statusData || typeof statusData !== "object") {
    return outcomeOf("error", "shape", "状态格式未知，未提交签到");
  }

  if (statusData) {
    if (statusData.enabled === false || statusData.checkin_enabled === false) {
      return outcomeOf("inactive", "inactive", "站点未开启签到");
    }
    const records = statusData.stats?.records ?? statusData.records ?? statusData.checkins ?? [];
    const hit = Array.isArray(records)
      ? records.find((r) => String(r?.checkin_date ?? r?.date ?? "").startsWith(today))
      : null;
    if (statusData.stats?.checked_in_today === true || statusData.checked_in_today === true || statusData.today_checked === true || hit) {
      const reward = hit ? rewardOf({ data: hit }) ?? (typeof hit.quota_awarded === "number" ? hit.quota_awarded : null) : null;
      return outcomeOf("already", "already", "今日已签到", reward);
    }
  }

  const flags = [statusData.stats?.checked_in_today, statusData.checked_in_today, statusData.today_checked]
    .filter((value) => value !== undefined);
  if (!flags.length || flags.some((value) => value !== false)) {
    return outcomeOf("error", "shape", "签到状态未知，未提交签到");
  }

  // 只读刷新：查完状态就返回，不提交、不求解、不计数。
  if (opts.readOnly) {
    return statusData
      ? outcomeOf("pending", "not-signed", "今日未签到")
      : outcomeOf("pending", "unknown", "状态接口无响应，未验证");
  }

  const post = (query = "") =>
    siteJson(account, `/api/user/checkin${query}`, { method: "POST", headers: authHeaders(account), body: {} });

  let res;
  try {
    res = await post();
  } catch (e) {
    return outcomeOf("error", "network", `签到请求失败: ${e.message}`);
  }

  if (res.status >= 200 && res.status < 300 && res.data?.success === true) {
    return outcomeOf("success", "success", "签到成功", rewardOf(res.data));
  }

  const message = String(res.data?.message ?? "");
  if (res.status >= 200 && res.status < 300 && /已签|already|重复/i.test(message)) {
    return outcomeOf("already", "already", "今日已签到");
  }

  if (isTurnstileRequired(message)) {
    const sitekey = await sitekeyOf(account);
    if (!sitekey) return outcomeOf("captcha", "verify", "需要 Turnstile 但取不到 sitekey");
    const token = await solveTurnstile(solver, `${base}/`, sitekey);
    if (!token) return outcomeOf("captcha", "verify", "Turnstile 求解失败（求解器未配置或无结果）");
    try {
      const retry = await post(`?turnstile=${encodeURIComponent(token)}`);
      if (retry.status >= 200 && retry.status < 300 && retry.data?.success === true) {
        return outcomeOf("success", "success", "签到成功（Turnstile 求解后）", rewardOf(retry.data));
      }
      const retryMsg = String(retry.data?.message ?? "");
      if (retry.status >= 200 && retry.status < 300 && /已签|already|重复/i.test(retryMsg)) return outcomeOf("already", "already", "今日已签到");
      return outcomeOf("captcha", "verify", "Turnstile 求解后仍未通过，请到站点手动完成验证");
    } catch (e) {
      return outcomeOf("error", "network", `Turnstile 重试请求失败: ${e.message}`);
    }
  }

  return classifyFailure(res.status, message, res.data);
}

// 拿到确定结果才算跑完：这些结局当天不再重试。
const DEFINITIVE = new Set(["success", "already", "inactive"]);

// ---------------------------------------------------------------------------
// Token 同步：只读已有 token + reveal key，与手动 provider 的 key 比对。
// 当前 key 仍在上游且启用 → 不动；当前 key 失效且上游恰好一个启用 token → 更新；
// 其余情况（多个启用且无一匹配等）→ 不动，记警告。绝不创建/删除 token。
// ---------------------------------------------------------------------------
async function listTokens(account) {
  const base = siteBase(account);
  const all = [];
  for (let page = 0; page < 50; page++) {
    const { status, data } = await siteJson(account, `/api/token/?p=${page}&size=100`, {
      headers: authHeaders(account),
    });
    if (status < 200 || status >= 300 || data?.success !== true) throw new Error(`token list http ${status}: ${data?.message ?? "no json"}`);
    const items = data.data?.items ?? data.data ?? [];
    if (!Array.isArray(items) || !items.length) break;
    all.push(...items);
    if (items.length < 100) break;
  }
  return all;
}

async function revealKeys(account, ids) {
  const base = siteBase(account);
  const safeIds = ids.map((id) => { assertTokenId(id); return id; });
  const out = new Map();
  // 优先批量接口
  try {
    const { status, data } = await siteJson(account, "/api/token/batch/keys", {
      method: "POST",
      headers: authHeaders(account),
      body: { ids: safeIds },
    });
    const map = data?.data?.keys ?? data?.data;
    if (status >= 200 && status < 300 && data?.success === true && map && typeof map === "object") {
      for (const [id, key] of Object.entries(map)) if (typeof key === "string") out.set(String(id), key);
    }
  } catch { /* 回退逐个 */ }
  for (const id of safeIds) {
    const safeId = id;
    if (out.has(String(id))) continue;
    try {
      const { status, data } = await siteJson(account, `/api/token/${encodeURIComponent(safeId)}/key`, {
        method: "POST",
        headers: authHeaders(account),
        body: {},
      });
      const key = data?.data?.key ?? data.data;
      if (status >= 200 && status < 300 && data?.success === true && typeof key === "string") out.set(String(id), key);
    } catch { /* 单个失败跳过 */ }
  }
  return out;
}

const normalizeKey = (k) => (typeof k === "string" ? (k.startsWith("sk-") ? k : `sk-${k}`) : k);

async function syncKey(account, paths, cfg) {
  if (cfg?.enabled === false || cfg?.dryRun || account.enabled === false) return { action: "disabled-config" };
  const providerId = assertProviderId(account.providerId);
  const tokens = await listTokens(account);
  const enabled = tokens.filter((t) => t.status === 1);
  const result = { tokenCount: tokens.length, enabledCount: enabled.length, action: "none", message: "" };

  const providersDoc = await readJson(paths.providers, null);
  const provider = findProvider(providersDoc, providerId);
  if (!provider) {
    result.action = "warn";
    result.message = `providers.json 里没有 ${providerId}`;
    return result;
  }
  const currentKey = normalizeKey(provider.key ?? "");
  const keys = await revealKeys(account, enabled.map((t) => t.id));
  const enabledKeys = [...keys.values()].map(normalizeKey);

  if (currentKey && enabledKeys.includes(currentKey)) {
    result.message = "当前 key 仍有效";
    return result;
  }
  if (!(enabled.length === 1 && enabledKeys.length === 1)) {
    result.action = "warn";
    result.message = `当前 key 不在上游启用列表，且启用 token 数为 ${enabled.length}，不自动更改`;
    return result;
  }

  const newKey = enabledKeys[0];
  if (cfg?.dryRun) {
    result.action = "dry-run";
    result.message = `会同步 key …${newKey.slice(-4)}`;
    return result;
  }

  // Native CLI owns locking and merge. Never overwrite providers.json.
  await runMagpie(["provider", "key", providerId, "-"], 30000, newKey);
  const liveKeys = (await runMagpie(["provider", "keys", providerId], 30000))
    .split(/\r?\n/).map((line) => line.trim()).filter(Boolean).map(normalizeKey);
  if (!liveKeys.includes(newKey)) throw new Error("key readback mismatch");

  result.action = "updated";
  result.message = `key 已同步（上游唯一启用 token …${newKey.slice(-4)}）`;
  return result;
}

// ---------------------------------------------------------------------------
// 临时额度（grants）调度：魔改站签到奖励进 grants 池，限时过期。
// 每 5 分钟查一次：可用 >= 阈值（默认 $0.5，可用账号 tempQuotaMinUsd 覆盖）
// → 恢复插件关掉的 off；路由优先级由 route-tuner 决定；
// 可用低于阈值/无 grants → 提前关掉 provider 不再调度，不等彻底用完。
// 只动本插件管理的 off，不覆盖手动关闭；你手动打开过就放弃管理。
// ---------------------------------------------------------------------------
const TEMP_QUOTA_POLL_MS = 5 * 60_000;
const TEMP_QUOTA_MIN_USD = 0.5;
const QUOTA_PER_USD = 500000;
let lastTempQuotaPoll = 0;
let tempQuotaRunning = false;
const pendingCommandsApplied = new Set();

async function fetchTempQuota(account, month) {
  const { status, data } = await siteJson(account, `/api/user/checkin?month=${month}`, {
    headers: authHeaders(account),
  });
  if (status < 200 || status >= 300 || data?.success !== true) throw new Error(`checkin status http ${status}`);
  return summarizeGrants(data.data?.grants);
}

function summarizeGrants(grants, now = Date.now()) {
  if (!grants) {
    throw new Error("invalid grants available");
  }
  const records = (grants.records ?? []).map((r) => ({
    ...r,
    available: Number.isFinite(r?.available) ? r.available : r?.quota,
  }));
  const aggregate = Number.isFinite(grants.available) ? grants.available : grants.quota;
  if (!Number.isFinite(aggregate) || aggregate < 0) throw new Error("invalid grants available");
  if (aggregate > 0 && (!records.length)) {
    throw new Error("invalid grants records: availability unknown");
  }
  if (records.some((r) => !Number.isFinite(r?.available) || r.available < 0
    || (r.available > 0 && (!Number.isFinite(r.expires_at) || r.expires_at <= 0)))) {
    throw new Error("invalid grant record");
  }
  const live = records.filter((r) => r.available > 0 && r.expires_at * 1000 > now)
    .sort((a, b) => a.expires_at - b.expires_at);
  // The aggregate may still include expired grants. Never attach its whole amount
  // to the first expiry: later grants remain usable after that deadline.
  const total = live.reduce((sum, r) => sum + r.available, 0);
  const available = Math.min(aggregate, total);
  const firstExpiry = live[0]?.expires_at;
  const expiringAvailable = Math.min(available, live.filter((r) => r.expires_at === firstExpiry)
    .reduce((sum, r) => sum + r.available, 0));
  return {
    available,
    expiringAvailable,
    expiresAt: available > 0 ? new Date(firstExpiry * 1000).toISOString() : null,
    hasGrants: true,
  };
}

function parseProviderState(text, pid) {
  const lines = String(text).replace(/\x1b\[[0-9;]*m/g, "").split("\n");
  const rows = lines.filter((line) => {
    const fields = line.trim().split(/\s{2,}/);
    const custom = fields.includes("custom") || /\bcustom\s*$/.test(fields[0] ?? "");
    return custom && fields.includes(pid);
  });
  if (rows.length !== 1) throw new Error("unknown provider CLI shape");
  return { off: /○\s+switched off\b/.test(rows[0]) };
}

async function liveProvider(pid) {
  // `provider <id>` omits the off flag and may query upstream balance.
  // The list prints the daemon's live switch, without probing the vendor.
  return parseProviderState(await runMagpie(["providers"]), pid);
}

async function applyTempQuota(account, available, state, paths, cfg) {
  if (cfg?.enabled === false || cfg?.dryRun || account.enabled === false) return "disabled-config";
  const pid = assertProviderId(account.providerId);
  const provider = await liveProvider(pid);
  // A separate journal is committed before CLI writes. State snapshots are not
  // ownership evidence: they can lag, fail to save, or be replaced by another pass.
  let control;
  try { control = JSON.parse(await readFile(paths.control, "utf8")); }
  catch (e) {
    if (e.code !== "ENOENT") throw new Error("provider control journal unreadable");
    // Missing journal means ownership is unknown. Do not reconstruct control
    // authority from the ordinary result snapshot: it may be stale or copied.
    control = { managed: Object.create(null), manualOn: Object.create(null), pending: Object.create(null) };
  }
  if (!control || typeof control !== "object" || Array.isArray(control)) throw new Error("invalid provider control journal");
  control.managed ??= Object.create(null);
  control.manualOn ??= Object.create(null);
  control.pending ??= Object.create(null);
  const map = (value) => value && typeof value === "object" && !Array.isArray(value);
  if (![control.managed, control.manualOn, control.pending].every(map)
    || [...Object.values(control.managed), ...Object.values(control.manualOn)].some((value) => value !== true)
    || Object.values(control.pending).some((value) => !map(value) || typeof value.off !== "boolean")) {
    throw new Error("invalid provider control journal");
  }
  const save = async () => {
    await writeJsonAtomic(paths.control, control);
    state.tempQuotaManagedOff = { ...control.managed };
    state.tempQuotaManualOn = { ...control.manualOn };
  };
  const has = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
  const pending = has(control.pending, pid) ? control.pending[pid] : null;
  if (pending) {
    const pendingKey = `${pid}:${pending.token ?? ""}`;
    if (!pendingCommandsApplied.has(pendingKey)) return "pending-unknown";
    if (provider.off === pending.off) {
      if (pending.off) control.managed[pid] = true;
      else delete control.managed[pid];
    }
    delete control.pending[pid];
    pendingCommandsApplied.delete(pendingKey);
    await save();
  }
  if (!provider.off && has(control.managed, pid)) {
    control.manualOn[pid] = true;
    delete control.managed[pid];
    await save();
  }
  if (!provider.off && has(control.manualOn, pid)) return "manual-on";
  if (provider.off && has(control.manualOn, pid)) {
    delete control.manualOn[pid];
    await save();
  }
  const shouldOff = !(available > 0);
  const change = shouldOff ? !provider.off : provider.off && has(control.managed, pid);
  if (!change) return provider.off ? (has(control.managed, pid) ? "already-off" : "off-manual") : "already-on";

  control.pending[pid] = { off: shouldOff, at: new Date().toISOString(), token: randomUUID() };
  await save(); // If this fails, no provider command is sent.
  await runMagpie(["provider", shouldOff ? "off" : "on", pid]);
  pendingCommandsApplied.add(`${pid}:${control.pending[pid].token}`);
  if ((await liveProvider(pid)).off !== shouldOff) throw new Error("provider readback mismatch");
  if (shouldOff) control.managed[pid] = true;
  else delete control.managed[pid];
  delete control.pending[pid];
  await save();
  return shouldOff ? "disabled" : "enabled";
}

async function pollTempQuota(paths) {
  return withSchedulerLease(paths, () => pollTempQuotaLocked(paths));
}

async function pollTempQuotaLocked(paths) {
  if (tempQuotaRunning || running) return;
  const cfg = await readJson(paths.accounts, null);
  validateConfig(cfg);
  const accounts = (cfg?.accounts ?? []).filter((a) => a.enabled !== false && a.tempQuota === true);
  if (!accounts.length || cfg.enabled === false || cfg.dryRun) return;
  tempQuotaRunning = true;
  try {
    const timeZone = cfg.schedule?.timeZone || "Asia/Shanghai";
    const month = todayIn(timeZone).slice(0, 7);
    const state = (await readJson(paths.state, null)) ?? { accounts: {} };
    state.accounts ??= {};
    let anyError = false;
    for (const account of accounts) {
      const pid = account.providerId;
      const prev = state.accounts[pid]?.tempQuota;
      try {
        const tq = await fetchTempQuota(account, month);
        const quotaPerUsd = Number.isFinite(Number(account.quotaPerUsd)) && Number(account.quotaPerUsd) > 0
          ? Number(account.quotaPerUsd) : QUOTA_PER_USD;
        const minUsd = typeof account.tempQuotaMinUsd === "number" ? account.tempQuotaMinUsd : TEMP_QUOTA_MIN_USD;
        // 临时额度用完就关，别接着烧永久额度（站点本身也是先扣临时的）
        const effective = tq.available >= minUsd * quotaPerUsd ? tq.available : 0;
        const safe = tq.expiresAt && Date.parse(tq.expiresAt) <= Date.now() ? 0 : effective;
        const action = await applyTempQuota(account, safe, state, paths, cfg);
        state.accounts[pid] = {
          ...(state.accounts[pid] ?? { name: account.name, providerId: pid }),
          tempQuota: {
            available: tq.available,
            availableUsd: Math.round((tq.available / quotaPerUsd) * 10000) / 10000,
            expiringAvailable: tq.expiringAvailable,
            expiringAvailableUsd: Math.round((tq.expiringAvailable / quotaPerUsd) * 10000) / 10000,
            quotaPerUsd,
            expiresAt: tq.expiresAt,
            hasGrants: tq.hasGrants,
            minUsd,
            belowThreshold: effective === 0 && tq.available > 0,
            checkedAt: new Date().toISOString(),
            action,
          },
        };
        log(`${account.name}: 临时额度=${tq.available} 到期=${tq.expiresAt ?? "-"} 动作=${action}`);
      } catch (e) {
        anyError = true;
        state.accounts[pid] = {
          ...(state.accounts[pid] ?? { name: account.name, providerId: pid }),
          tempQuota: { ...(prev ?? {}), lastErrorAt: new Date().toISOString(), action: "error", error: e.message },
        };
        log(`${account.name}: 临时额度查询失败 ${e.message}（不改调度）`);
      }
      await writeJsonAtomic(paths.state, state);
    }
  } catch (e) {
    log("临时额度轮询失败:", e.message);
  } finally {
    tempQuotaRunning = false;
  }
}

// ---------------------------------------------------------------------------
// 一轮运行
// ---------------------------------------------------------------------------
function todayIn(timeZone) {
  return new Intl.DateTimeFormat("en-CA", { timeZone, year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());
}

function minutesIn(timeZone) {
  const parts = new Intl.DateTimeFormat("en-GB", { timeZone, hour: "2-digit", minute: "2-digit", hour12: false }).formatToParts(new Date());
  const h = Number(parts.find((p) => p.type === "hour")?.value ?? 0) % 24;
  const m = Number(parts.find((p) => p.type === "minute")?.value ?? 0);
  return h * 60 + m;
}

function attemptsToday(state, pid, today) {
  const a = state?.accounts?.[pid]?.checkinAttempts;
  return a && a.date === today ? Number(a.n) || 0 : 0;
}

function bumpAttempts(state, pid, today) {
  state.accounts ??= {};
  state.accounts[pid] ??= { providerId: pid };
  state.accounts[pid].checkinAttempts = { date: today, n: attemptsToday(state, pid, today) + 1 };
}

// 签到历史：只记结果，不记凭据；写失败不影响主流程。
async function recordCheckin(paths, account, outcome, source, today) {
  try {
    const doc = (await readJson(paths.history, null)) ?? { records: [] };
    doc.records ??= [];
    doc.records.push({
      at: new Date().toISOString(),
      date: today,
      providerId: account.providerId,
      name: account.name,
      outcome: outcome?.outcome ?? "error",
      code: outcome?.code ?? outcome?.outcome ?? "error",
      message: String(outcome?.message ?? "").slice(0, 160),
      rewardQuota: typeof outcome?.rewardQuota === "number" ? outcome.rewardQuota : null,
      source: source === "manual" ? "manual" : source === "scheduled" ? "scheduled" : "round",
    });
    if (doc.records.length > 400) doc.records = doc.records.slice(-400);
    await writeJsonAtomic(paths.history, doc);
  } catch { /* 历史是旁路 */ }
}

// 单站手动补签：不看签到时段、不受当日自动重试上限限制；
// 已经拿到确定结果就不重复领取；不碰 key 同步、不碰临时额度、不关 provider。
async function manualCheckin(paths, providerId) {
  providerId = assertProviderId(providerId);
  const cfg = await readJson(paths.accounts, null);
  validateConfig(cfg);
  const account = (cfg?.accounts ?? []).find((a) => a.providerId === providerId);
  if (!account) return outcomeOf("error", "unknown-site", `配置里没有 ${providerId}`);
  if (cfg.enabled === false) return { ...outcomeOf("error", "disabled", "插件全局急停开着，先关掉再补签"), providerId, name: account.name };
  if (cfg.dryRun) return { ...outcomeOf("error", "dry-run", "dry-run 开着，只计划不执行"), providerId, name: account.name };
  if (account.enabled === false) return { ...outcomeOf("error", "disabled", "站点在配置里是停用的"), providerId, name: account.name };
  if (account.checkinEnabled === false) return { ...outcomeOf("error", "disabled", "该站的签到开关是关的"), providerId, name: account.name };
  const timeZone = cfg.schedule?.timeZone || "Asia/Shanghai";
  const today = todayIn(timeZone);
  let state = (await readJson(paths.state, null)) ?? { accounts: {} };
  state.accounts ??= {};
  const prev = state.accounts[providerId] ?? {};
  if (prev.checkinAttempts?.date === today && DEFINITIVE.has(prev.checkin?.outcome)) {
    return { ...outcomeOf(prev.checkin.outcome, prev.checkin.code ?? prev.checkin.outcome, "今天已经签过，不重复领取", prev.checkin.rewardQuota ?? null), providerId, name: account.name, skipped: true };
  }
  const lease = await acquireLease(paths);
  if (!lease) return { ...outcomeOf("error", "busy", "调度器正在跑，等一分钟再试"), providerId, name: account.name };
  try {
    state = (await readJson(paths.state, null)) ?? { accounts: {} };
    state.accounts ??= {};
    const lockedPrevious = state.accounts[providerId] ?? {};
    if (lockedPrevious.checkinAttempts?.date === today && DEFINITIVE.has(lockedPrevious.checkin?.outcome)) {
      return { ...outcomeOf(lockedPrevious.checkin.outcome, lockedPrevious.checkin.code ?? lockedPrevious.checkin.outcome,
        "今天已经签过，不重复领取", lockedPrevious.checkin.rewardQuota ?? null), providerId, name: account.name, skipped: true };
    }
    if (existsSync(claimPath(paths, providerId, today))) {
      return { ...outcomeOf("already", "already", "Daily claim already recorded"), providerId, name: account.name, skipped: true };
    }
    const outcome = await checkin(account, cfg.solver, today, { manual: true })
      .catch((e) => outcomeOf("error", "network", e.message));
    const at = new Date().toISOString();
    state = (await readJson(paths.state, null)) ?? { accounts: {} };
    state.accounts ??= {};
    const entry = { ...(state.accounts[providerId] ?? { name: account.name, providerId }) };
    // Share the scheduler's day ledger without spending its retry budget.
    entry.checkinAttempts = { date: today, n: attemptsToday(state, providerId, today) };
    entry.checkin = { ...outcome, at, manual: true };
    // 手动补签不动自动重试预算，单独记 manualAttempts
    const seen = state.accounts[providerId]?.manualAttempts;
    entry.manualAttempts = { date: today, n: (seen?.date === today ? Number(seen.n) || 0 : 0) + 1 };
    try { entry.balance = await fetchBalance(account); } catch (e) { entry.balance = { error: e.message }; }
    state.accounts[providerId] = entry;
    await writeJsonAtomic(paths.state, state);
    // 拿到确定结果就落 claim，别让 60 秒后的定时 pass 再提交一次
    if (DEFINITIVE.has(outcome.outcome)) {
      await mkdir(paths.claims, { recursive: true, mode: 0o700 }).catch(() => {});
      await writeFile(claimPath(paths, providerId, today), at, { mode: 0o600 }).catch(() => {});
    }
    await recordCheckin(paths, account, outcome, "manual", today);
    return { providerId, name: account.name, at, ...outcome };
  } finally {
    await releaseLease(lease);
  }
}

// 只读刷新：只 GET 状态，绝不 POST。已有确定结果的站不降级：
// 成功的结果和奖励保留，只在缺奖励时补上，并记下刷新时间。
async function refreshOne(paths, providerId) {
  const result = await withSchedulerLease(paths, () => refreshOneLocked(paths, providerId));
  if (result !== false) return result;
  const cfg = await readJson(paths.accounts, null);
  const code = cfg?.dryRun ? "dry-run" : cfg?.enabled === false ? "disabled" : "busy";
  return { providerId, ...outcomeOf("error", code, code === "busy" ? "调度器正在跑，稍后刷新" : "Refresh blocked by configuration") };
}

async function refreshOneLocked(paths, providerId) {
  providerId = assertProviderId(providerId);
  const cfg = await readJson(paths.accounts, null);
  validateConfig(cfg);
  if (!cfg || cfg.enabled === false || cfg.dryRun) return outcomeOf("error", cfg?.dryRun ? "dry-run" : "disabled", "Refresh blocked by configuration");
  const account = (cfg?.accounts ?? []).find((a) => a?.providerId === providerId);
  if (!account) return outcomeOf("error", "unknown-site", `配置里没有 ${providerId}`);
  let today;
  try { today = todayIn(cfg?.schedule?.timeZone || "Asia/Shanghai"); } catch { today = todayIn("Asia/Shanghai"); }
  const r = await checkin(account, cfg.solver, today, { readOnly: true })
    .catch((e) => outcomeOf("error", "network", e.message));
  const state = (await readJson(paths.state, null)) ?? { accounts: {} };
  state.accounts ??= {};
  const entry = { ...(state.accounts[providerId] ?? { name: account.name, providerId }) };
  const prevDone = entry.checkinAttempts?.date === today && DEFINITIVE.has(entry.checkin?.outcome);
  if (prevDone) {
    entry.checkin = { ...entry.checkin, at: entry.checkin.at ?? new Date().toISOString(), refreshed: true };
    if (typeof entry.checkin.rewardQuota !== "number" && typeof r.rewardQuota === "number") {
      entry.checkin.rewardQuota = r.rewardQuota;
    }
  } else if (r.outcome !== "pending" || !entry.checkin) {
    // 只有真的拿到状态（已签/未开）或本来就没有记录时才写；不能把用尽重试洗成 pending
    entry.checkin = { ...r, at: new Date().toISOString(), refreshed: true };
    if (entry.checkinAttempts?.date !== today) entry.checkinAttempts = { date: today, n: 0 };
  }
  state.accounts[providerId] = entry;
  await writeJsonAtomic(paths.state, state);
  return { providerId, name: account.name, kept: prevDone ? entry.checkin.outcome : null, ...r };
}

let running = false;

async function runOnce(paths, reason) {
  return withSchedulerLease(paths, () => runOnceLocked(paths, reason));
}

async function runOnceLocked(paths, reason) {
  if (running) { log("上一轮还在跑，跳过"); return false; }
  running = true;
  try {
    const cfg = await readJson(paths.accounts, null);
    if (!cfg?.accounts?.length || cfg.enabled === false) { log("配置无效或停用，跳过"); return false; }
    validateConfig(cfg);
    if (cfg.dryRun) { log("[dry-run] 仅计划：" + cfg.accounts.filter(a => a.enabled !== false).map(a => a.providerId).join(",")); return false; }
    const timeZone = cfg.schedule?.timeZone || "Asia/Shanghai";
    const today = todayIn(timeZone);
    const state = (await readJson(paths.state, null)) ?? { accounts: {} };
    state.lastRunAt = new Date().toISOString();
    state.lastRunReason = reason;
    state.date = today;

    for (const account of cfg.accounts) {
      if (account.enabled === false) continue;
      const entry = { ...(state.accounts[account.providerId] ?? {}), name: account.name, providerId: account.providerId, at: new Date().toISOString() };
      if (state.accounts[account.providerId]?.tempQuota) {
        entry.tempQuota = state.accounts[account.providerId].tempQuota;
      }
      try { entry.balance = await fetchBalance(account); }
      catch (e) { entry.balance = { error: e.message }; }

      // 设了 checkinTime 的账号不在全局轮次签到（手动触发除外），由单独的定时 pass 签；
      // 保留其上次签到结果，避免被本轮覆盖。
      const deferred = account.checkinTime && reason !== "manual";
      const previous = state.accounts[account.providerId] ?? {};
      if (previous.checkinAttempts) entry.checkinAttempts = previous.checkinAttempts;
      if (previous.checkin) entry.checkin = previous.checkin;
      const doneToday = (DEFINITIVE.has(previous.checkin?.outcome) && previous.checkinAttempts?.date === today)
        || existsSync(claimPath(paths, account.providerId, today));

      if (account.checkinEnabled !== false && !deferred && !doneToday && attemptsToday(state, account.providerId, today) < MAX_CHECKIN_ATTEMPTS) {
        try { entry.checkin = await checkin(account, cfg.solver, today); }
        catch (e) { entry.checkin = outcomeOf("error", "network", e.message); }
        entry.checkin.at = new Date().toISOString();
        bumpAttempts(state, account.providerId, today);
        entry.checkinAttempts = state.accounts[account.providerId].checkinAttempts;
        await recordCheckin(paths, account, entry.checkin, reason, today);
        if (DEFINITIVE.has(entry.checkin.outcome)) {
          await mkdir(paths.claims, { recursive: true, mode: 0o700 }).catch(() => {});
          await writeFile(claimPath(paths, account.providerId, today),
            new Date().toISOString(), { mode: 0o600 }).catch(() => {});
        }
      }

      try { entry.keySync = await syncKey(account, paths, cfg); }
      catch (e) { entry.keySync = { action: "error", message: e.message }; }

      state.accounts[account.providerId] = entry;
      log(`${account.name}: 余额=${entry.balance?.balance ?? entry.balance?.error ?? "?"} 签到=${entry.checkin?.outcome ?? "-"} key=${entry.keySync?.action}`);
      await writeJsonAtomic(paths.state, state);
    }
    log(`本轮完成（${reason}）`);
    return true;
  } catch (e) {
    log("运行失败:", e.message);
    return false;
  } finally {
    running = false;
  }
}

// ---------------------------------------------------------------------------
// 调度：每分钟检查；到点或错过当天时间则跑（claim 文件防重复）；run-now 手动触发。
// ---------------------------------------------------------------------------
// 单站签到 pass：checkinTime 到点（或当天错过补签）时单独签，claim 防重复。
let accountCheckinRunning = false;
async function pollAccountCheckins(paths) {
  return withSchedulerLease(paths, () => pollAccountCheckinsLocked(paths));
}

async function pollAccountCheckinsLocked(paths) {
  if (accountCheckinRunning || running) return;
  const cfg = await readJson(paths.accounts, null);
  validateConfig(cfg);
  const accounts = (cfg?.accounts ?? []).filter(
    (a) => a.enabled !== false && a.checkinEnabled !== false && a.checkinTime);
  if (!accounts.length || cfg.enabled === false || cfg.dryRun) return;
  const timeZone = cfg.schedule?.timeZone || "Asia/Shanghai";
  const today = todayIn(timeZone);
  const nowMin = minutesIn(timeZone);
  accountCheckinRunning = true;
  try {
    for (const account of accounts) {
      const [hh, mm] = String(account.checkinTime).split(":").map(Number);
      if (nowMin < hh * 60 + mm) continue;
      const claim = claimPath(paths, account.providerId, today);
      if (existsSync(claim)) continue;

      let state = (await readJson(paths.state, null)) ?? { accounts: {} };
      // 今天已有确定结果（含刚手动补过的）就绝不再提交一次
      const prevState = state.accounts?.[account.providerId];
      if (prevState?.checkinAttempts?.date === today && DEFINITIVE.has(prevState.checkin?.outcome)) continue;
      if (attemptsToday(state, account.providerId, today) >= MAX_CHECKIN_ATTEMPTS) continue;

      const result = await checkin(account, cfg.solver, today)
        .catch((e) => outcomeOf("error", "network", e.message));

      state = (await readJson(paths.state, null)) ?? { accounts: {} };
      state.accounts ??= {};
      state.accounts[account.providerId] = {
        ...(state.accounts[account.providerId] ?? { name: account.name, providerId: account.providerId }),
        checkin: { ...result, at: new Date().toISOString(), scheduledTime: account.checkinTime },
      };
      bumpAttempts(state, account.providerId, today);
      await writeJsonAtomic(paths.state, state);
      await recordCheckin(paths, account, result, "scheduled", today);

      // 只有拿到确定结果才落 claim；失败留着重试，最多 3 次
      if (DEFINITIVE.has(result.outcome)) {
        await mkdir(paths.claims, { recursive: true, mode: 0o700 }).catch(() => {});
        await writeFile(claim, new Date().toISOString(), { mode: 0o600 }).catch(() => {});
      }
      log(`${account.name}: 单独签到（${account.checkinTime}）结果=${result.outcome}`);
      // 签到后立即刷新临时额度调度，不等下一轮 5 分钟轮询
      lastTempQuotaPoll = 0;
    }
  } catch (e) {
    log("单站签到 pass 失败:", e.message);
  } finally {
    accountCheckinRunning = false;
  }
}

async function acquireLease(paths) {
  await mkdir(paths.base, { recursive: true, mode: 0o700 });
  const dir = join(paths.base, "scheduler.lock.d");
  const owner = join(dir, "owner.json");
  for (let attempt = 0; attempt < 3; attempt++) {
    const token = randomUUID();
    try {
      await mkdir(dir, { mode: 0o700 });
      await writeFile(owner, JSON.stringify({ pid: process.pid, token }), { mode: 0o600 });
      return { close: async () => {}, dir, owner, token };
    } catch (e) {
      if (e.code !== "EEXIST") throw e;
      let lock;
      try { lock = JSON.parse(await readFile(owner, "utf8")); } catch { continue; }
      try { process.kill(lock.pid, 0); return null; }
      catch (err) { if (err.code !== "ESRCH") return null; }
      // Reclaim by atomic rename. Never unlink the pathname after observing a
      // stale PID: another process may have acquired a new lock in between.
      const stale = `${dir}.stale-${randomUUID()}`;
      try {
        await rename(dir, stale);
        await unlink(join(stale, "owner.json")).catch(() => {});
        await rmdir(stale).catch(() => {});
      } catch (err) {
        if (err.code !== "ENOENT") return null;
      }
    }
  }
  return null;
}

async function releaseLease(lease) {
  if (!lease) return;
  try {
    const lock = JSON.parse(await readFile(lease.owner, "utf8"));
    if (lock.token === lease.token) {
      const released = `${lease.dir}.released-${randomUUID()}`;
      await rename(lease.dir, released);
      await rmdir(released).catch(() => {});
    }
  } catch { /* already reclaimed or removed */ }
  await lease.close().catch(() => {});
}

async function withSchedulerLease(paths, operation) {
  const cfg = await readJson(paths.accounts, null);
  if (!cfg?.accounts?.length || cfg.enabled === false || cfg.dryRun) return false;
  const lease = await acquireLease(paths);
  if (!lease) return false;
  try { return await operation(); }
  finally {
    await releaseLease(lease);
  }
}

let ticking = false;

async function tick(paths) {
  if (ticking) return;
  ticking = true;
  // 全局急停：accounts.json 顶层 enabled=false 时，签到/写 off 一律不做
  let lease;
  try {
    const gate = await readJson(paths.accounts, null);
    if (!gate?.accounts?.length || gate.enabled === false) return;
    if (gate.dryRun) { log("[dry-run] no POST, solver, claims, key or provider writes"); return; }
    lease = await acquireLease(paths);
    if (!lease) return;
    await pollAccountCheckinsLocked(paths);
    const quotaState = await readJson(paths.state, null);
    const expired = Object.values(quotaState?.accounts ?? {}).some(a => a.tempQuota?.expiresAt && Date.parse(a.tempQuota.expiresAt) <= Date.now() && a.tempQuota.availableUsd > 0);
    if (expired || Date.now() - lastTempQuotaPoll >= TEMP_QUOTA_POLL_MS) {
      lastTempQuotaPoll = Date.now();
      await pollTempQuotaLocked(paths);
    }
    if (existsSync(paths.runNow)) {
      const cfg = await readJson(paths.accounts, null);
      const today = todayIn(cfg?.schedule?.timeZone || "Asia/Shanghai");
      const completed = await runOnceLocked(paths, "manual");
      if (completed) await unlink(paths.runNow).catch(() => {});
      return;
    }
    const cfg = await readJson(paths.accounts, null);
    if (!cfg?.accounts?.length) return;
    const timeZone = cfg.schedule?.timeZone || "Asia/Shanghai";
    const [hh, mm] = String(cfg.schedule?.time || "00:05").split(":").map(Number);
    const today = todayIn(timeZone);
    if (minutesIn(timeZone) < hh * 60 + mm) return;
    const claim = join(paths.claims, today);
    const state = await readJson(paths.state, null);
    const pending = cfg.accounts.filter(a => a.enabled !== false && a.checkinEnabled !== false && !a.checkinTime)
      .filter(a => !DEFINITIVE.has(state?.accounts?.[a.providerId]?.checkin?.outcome)
        || state?.date !== today);
    const retry = pending.some(a => attemptsToday(state, a.providerId, today) < MAX_CHECKIN_ATTEMPTS);
    if (existsSync(claim) && !retry) return;
    if (state?.date === today && state?.lastRunAt && !retry) return;
    if (state?.date === today && Date.now() - Date.parse(state.lastRunAt) < 15 * 60_000) return;
    const completed = await runOnceLocked(paths, "scheduled");
    if (completed) {
      await mkdir(paths.claims, { recursive: true, mode: 0o700 });
      await writeFile(claim, new Date().toISOString(), { mode: 0o600 });
    }

  } catch (e) {
    log("tick 失败:", e.message);
  } finally {
    if (lease) await releaseLease(lease);
    ticking = false;
  }
}

// ---------------------------------------------------------------------------
// 插件入口：provider 0 模型、不参与路由；调度在插件宿主存活期间运行。
// ---------------------------------------------------------------------------
let timer = null;

async function server(input) {
  const directory = typeof input?.directory === "string" && input.directory
    ? input.directory
    : join(process.env.HOME ?? "/root", ".config", "magpie");
  const paths = pathsOf(directory);
  if (!timer) {
    timer = setInterval(() => { tick(paths); }, 60_000);
    timer.unref?.();
    setTimeout(() => { tick(paths); }, 5_000).unref?.();
    log(`已加载，配置目录 ${paths.base}`);
  }
  return {
    config: async (cfg) => {
      cfg.provider ??= {};
      cfg.provider[PROVIDER] ??= { name: "New API 签到", npm: "@ai-sdk/openai-compatible", api: "", models: {} };
    },
    auth: {
      provider: PROVIDER,
      methods: [
        {
          type: "api",
          label: "无需登录（配置在 newapi-checkin/accounts.json）",
          keyless: true,
          authorize: async () => ({ type: "success", key: "newapi-checkin", metadata: {} }),
        },
      ],
      loader: async () => ({ apiKey: "newapi-checkin", fetch: globalThis.fetch }),
      usage: async () => {
        try {
          const [state, cfg] = await Promise.all([readJson(paths.state, null), readJson(paths.accounts, null)]);
          const zone = typeof cfg?.schedule?.timeZone === "string" && cfg.schedule.timeZone ? cfg.schedule.timeZone : "Asia/Shanghai";
          let today;
          try { today = todayIn(zone); } catch { today = todayIn("Asia/Shanghai"); }
          const accounts = (cfg?.accounts ?? []).filter((a) => a && a.enabled !== false);
          const label = { success: "已签", already: "今日已签", inactive: "站点无签到", pending: "未签", waiting: "等待余额下降", captcha: "需要人机验证", error: "失败" };
          const money = (q) => (typeof q === "number" ? `$${(q / 500000).toFixed(2)}` : null);
          let done = 0, reward = 0, failed = 0;
          const windows = accounts.map((a) => {
            const e = state?.accounts?.[a.providerId] ?? {};
            const c = e.checkin ?? {};
            const fresh = e.checkinAttempts?.date === today;
            const outcome = fresh ? (c.outcome ?? "pending") : "pending";
            if (fresh && DEFINITIVE.has(c.outcome)) done++;
            if (fresh && (c.outcome === "error" || c.outcome === "captcha")) failed++;
            if (fresh && typeof c.rewardQuota === "number") reward += c.rewardQuota;
            const parts = [label[outcome] ?? outcome];
            const got = fresh ? money(c.rewardQuota) : null;
            if (got) parts.push(`奖励 ${got}`);
            if (typeof e.balance?.balance === "number") parts.push(`余额 $${e.balance.balance.toFixed(2)}`);
            return { name: a.name || a.providerId, display: parts.join(" · "), aside: false };
          });
          const bits = [`${today} 已签 ${done}/${accounts.length}`, `奖励 ${money(reward) ?? "$0.00"}`];
          if (failed) bits.push(`待处理 ${failed}`);
          if (cfg?.dryRun) bits.push("dry-run（只计划不执行）");
          if (typeof state?.lastRunAt === "string") bits.push(`上次运行 ${state.lastRunAt.replace("T", " ").slice(0, 16)}Z`);
          return { windows, note: bits.join(" · ") };
        } catch (e) {
          return { windows: [], note: `状态读取失败：${String(e?.message ?? e).slice(0, 80)}` };
        }
      },
    },
    provider: {
      id: PROVIDER,
      models: async () => ({}),
    },
  };
}

export default { id: PROVIDER, server };
export const __test = {
  fetchTempQuota,
  checkin,
  manualCheckin,
  refreshOne,
  pollAccountCheckins,
  classifyFailure,
  outcomeOf,
  recordCheckin,
  applyTempQuota,
  parseProviderState,
  tick,
  acquireLease,
  pathsOf,
};
