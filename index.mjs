// Native NewAPI accounts use Magpie's sign-in store. The v1 configuration,
// ledger and claims stay in newapi-checkin/; upgrades never replace providers.
// Never log upstream response bodies, credentials or raw network exceptions.

import { mkdir, readFile, writeFile, rename, unlink } from "node:fs/promises";
import { acquireLease, releaseLease } from "./lease.mjs";
import { readDocument } from './read-document.mjs';
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { execFile, spawn } from "node:child_process";
import { HTTP_TIMEOUT_MS, accountDay, assertProviderId, checkinBase, endpointBase, siteBase, solveWafChallenge, summarizeBonus, summarizeGrants, timeoutSignal, validateConfig } from "./core.mjs";
import { assertBinding, createHub, idsIn, ownPluginSpec, pluginItems, pluginItemIds } from "./hub.mjs";

import { SOURCE, accountStore, sameAccount, manualOnly, modelKey, siteProviderId, identity, siteAssignments, signInRecord, configuredSites } from "./accounts.mjs";
import { directMethod, directBinding } from './direct.mjs';
import { loginMethods, ownedEnabledTokens, syncExisting, validAT } from './login.mjs';
import { createBindings } from './bindings.mjs';
import { createRouting } from './routing.mjs';
import { createHostRelistQueue } from './lifecycle.mjs';
import { createUsage } from './usage.mjs';
import { createQuest } from './quest.mjs';
import { NEWAPI_ICON, accountLabel, accountText, siteLabel } from './presentation.mjs';
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
const MAGPIE_BIN = process.env.MAGPIE_BIN || "/opt/magpie/bin/magpie";
const MAX_CHECKIN_ATTEMPTS = 3;
const VERIFY_PENDING_BACKOFF_MS = 15 * 60_000;
const ADD_SITE_ID = 'newapi-add';

const log = (...a) => console.log("[newapi-checkin]", ...a);
class LoginError extends Error {}

// ---------------------------------------------------------------------------
// 配置 / 状态文件
// ---------------------------------------------------------------------------
function pathsOf(directory) {
  const base = join(directory, "newapi-checkin");
  return {
    base,
    auth: join(directory, 'plugin-auth.json'),
    accounts: join(base, "accounts.json"),
    state: join(base, "state.json"),
    runNow: join(base, "run-now"),
    history: join(base, "history.json"),
    notices: join(base, "notices.json"),
    managedProviders: join(base, "providers-managed.json"),
    control: join(base, "provider-control.json"),
    claims: join(base, "claims"),
    providers: join(directory, "providers.json"),
  };
}

async function readJson(path, fallback) {
  let raw;
  try { raw = await readFile(path, "utf8"); }
  catch (error) {
    if (error?.code === "ENOENT") return fallback;
    throw error;
  }
  try { return JSON.parse(raw); }
  catch { throw new Error(`invalid JSON in ${path}`); }
}

async function writeJsonAtomic(path, value, mode = 0o600) {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.${randomUUID()}.tmp`;
  await writeFile(tmp, JSON.stringify(value, null, 2), { mode });
  await rename(tmp, path);
}

// ---------------------------------------------------------------------------
// magpie CLI：分组只由 magpie 写，插件算好目标再让它落盘
// ---------------------------------------------------------------------------
function runMagpie(args, timeoutMs = 30000, stdin) {
  return new Promise((resolve, reject) => {
    const child = execFile(MAGPIE_BIN, args, { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        reject(new Error(`magpie ${args[0]} 失败（code=${err.code ?? "unknown"}）`));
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
async function httpJson(url, { method = "GET", headers = {}, body, timeoutMs = HTTP_TIMEOUT_MS, proxy, signal, management = false } = {}) {
  const budget = timeoutSignal(signal, timeoutMs);
  const res = await fetch(url, {
    method,
    headers: { "User-Agent": UA, Accept: "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: budget,
    // Management responses must not forward account headers through a redirect.
    redirect: "error",
    // 账号自有代理（Bun fetch 的 proxy 选项；magpie 插件宿主原样透传）。
    ...(proxy ? { proxy } : {}),
  });
  if (management) {
    const { raw, data } = await readDocument(res, budget);
    return { status: res.status, data, raw, text: data ? '' : raw.slice(0, 200) };
  }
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

function isShieldChallenge(raw) {
  const text = String(raw ?? "");
  return /var\s+arg1\s*=/.test(text) && /aliyun_waf|acw_tc|cdn_sec_tc|<script/i.test(text);
}

// Remote challenge pages are untrusted executable code. Never eval them in the
// plugin host; preserve the response so the UI can tell the site needs attention.
async function siteJson(account, path, opts = {}) {
  const { base: overrideBase, ...rest } = opts;
  const base = overrideBase ?? siteBase(account);
  const response = await httpJson(base + path, { ...rest, proxy: account.proxy, management: true })
    .catch(() => { throw new Error('站点请求未完成'); });
  if (response.data === null && isShieldChallenge(response.raw)) response.text = "站点要求浏览器人机验证；为安全起见插件不会执行站点返回的脚本";
  return response;
}
// Check-in (and its temporary-quota grants) may live on a dedicated check-in site.
function checkinJson(account, path, opts = {}) {
  return siteJson(account, path, { ...opts, base: checkinBase(account) });
}
function claimPath(paths, providerId, today) {
  return join(paths.claims, `checkin-${assertProviderId(providerId)}-${today}`);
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
async function fetchBalance(account, signal) {
  const { status, data: response } = await siteJson(account, "/api/user/self", { headers: authHeaders(account), signal });
  if (status < 200 || status >= 300 || response?.success !== true) throw new Error(`balance http ${status}`);
  const data = response.data ?? {};
  const quota = data.quota;
  return {
    id: data.id ?? null,
    username: accountText(data.username),
    email: accountText(data.email),
    group: accountText(data.group),
    quota: typeof quota === 'number' ? quota : null,
    balance: typeof quota === 'number' ? Math.round((quota / (account.quotaPerUsd ?? 500000)) * 10000) / 10000 : null,
    usedQuota: typeof data.used_quota === 'number' ? data.used_quota : null,
  };
}

// ---------------------------------------------------------------------------
// 可选 Turnstile 求解：签到返回 Turnstile token 为空时调用配置的求解器，拿到
// token 后在同一次签到里带 ?turnstile= 重试。未配置/未启用时保持转人工。
// 依次尝试三种接口形状：
//   1) 同步 POST {baseUrl}/solve {url, sitekey, timeout}，X-API-Key 鉴权
//   2) 异步 POST /createTask + /getTaskResult（CapSolver 格式）
//   3) GET {baseUrl}/turnstile?url=&sitekey=&timeout= → GET /result?id= 轮询
// ---------------------------------------------------------------------------
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function isTurnstileRequired(message) {
  const text = String(message ?? "").toLowerCase();
  return text.includes("turnstile token 为空") ||
    (text.includes("turnstile") && (text.includes("token") || text.includes("校验") || text.includes("验证") || text.includes("verif")));
}

function solverStageName(stage) {
  return ({ solve: '/solve', create: '/createTask', poll: 'task poll', turnstile: '/turnstile', result: '/result' })[stage] ?? 'solver';
}

function solverFailureOutcome(failure) {
  const stage = solverStageName(failure?.stage);
  if (failure?.code === 'timeout') return outcomeOf('captcha', 'solver-timeout', 'Turnstile 求解失败：求解超时，未取得 token');
  if (failure?.code === 'cancelled') return outcomeOf('captcha', 'solver-cancelled', 'Turnstile 求解失败：本次求解已取消');
  if (failure?.code === 'network') return outcomeOf('captcha', 'solver-network', `Turnstile 求解失败：求解器 ${stage} 连接失败`);
  if (failure?.code === 'http') return outcomeOf('captcha', 'solver-http', `Turnstile 求解失败：求解器 ${stage} 返回 HTTP ${failure.status}`);
  if (failure?.code === 'rejected') return outcomeOf('captcha', 'solver-rejected', `Turnstile 求解失败：求解器 ${stage} 拒绝了任务`);
  if (failure?.code === 'empty-token') return outcomeOf('captcha', 'solver-empty-token', `Turnstile 求解失败：求解器 ${stage} 未返回 token`);
  if (failure?.code === 'config') return outcomeOf('captcha', 'solver-config', 'Turnstile 求解失败：求解器配置无效');
  return outcomeOf('captcha', 'solver-unavailable', 'Turnstile 求解失败，未取得 token');
}

async function solveTurnstile(solver, pageUrl, sitekey, signal) {
  if (!solver?.enabled || !solver.baseUrl) return { token: null, failure: { code: 'config', stage: 'solve' } };
  let baseUrl;
  try { baseUrl = endpointBase(solver.baseUrl, 'solver URL', true); }
  catch { return { token: null, failure: { code: 'config', stage: 'solve' } }; }
  const apiKey = solver.apiKey ?? '';
  const timeoutMs = Math.min(180, Math.max(15, Number(solver.timeoutSeconds) || 60)) * 1000;
  const deadline = Date.now() + timeoutMs;
  const remaining = () => deadline - Date.now();
  const pause = (ms) => sleep(Math.max(0, Math.min(ms, remaining())));
  const outOfBudget = () => Boolean(signal?.aborted) || remaining() <= 0;
  let failure = null;
  let activeStage = 'solve';
  const remember = (next) => {
    const priority = (item) => item.code === 'cancelled' ? 7 : item.code === 'timeout' ? 6
      : item.code === 'http' && item.status >= 500 ? 5 : item.code === 'http' ? 4
        : item.code === 'rejected' ? 3 : item.code === 'network' ? 2 : 1;
    if (!failure || priority(next) > priority(failure)) failure = next;
  };
  const budgetFailure = (stage) => ({ code: signal?.aborted ? 'cancelled' : 'timeout', stage });
  const tryHttp = async (stage, url, options) => {
    activeStage = stage;
    try {
      const result = await httpJson(url, options);
      if (result.status < 200 || result.status >= 300) {
        remember({ code: 'http', stage, status: result.status });
        return null;
      }
      return result;
    } catch {
      remember({ code: signal?.aborted ? 'cancelled' : 'network', stage });
      return null;
    }
  };

  // 1) 同步 /solve
  if (!outOfBudget()) {
    const result = await tryHttp('solve', `${baseUrl}/solve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: { url: pageUrl, sitekey, timeout: Math.ceil(timeoutMs / 1000) },
      timeoutMs: remaining() + 3000,
      signal,
    });
    if (result) {
      if (typeof result.data?.token === 'string' && result.data.token) return { token: result.data.token, failure: null };
      remember({ code: result.data?.errorId ? 'rejected' : 'empty-token', stage: 'solve' });
    }
  }

  // 2) createTask + getTaskResult
  if (!outOfBudget()) {
    const created = await tryHttp('create', `${baseUrl}/createTask`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: { clientKey: apiKey, task: { type: 'TurnstileTaskProxyless', websiteURL: pageUrl, websiteKey: sitekey } },
      timeoutMs: remaining(),
      signal,
    });
    const taskId = created?.data?.taskId;
    if (created && taskId && !created.data?.errorId) {
      while (!outOfBudget()) {
        await pause(1500);
        if (outOfBudget()) break;
        const poll = await tryHttp('poll', `${baseUrl}/getTaskResult`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: { clientKey: apiKey, taskId },
          timeoutMs: Math.max(1000, remaining()),
          signal,
        });
        if (!poll) break;
        if (poll.data?.errorId) { remember({ code: 'rejected', stage: 'poll' }); break; }
        if (poll.data?.status === 'ready') {
          if (typeof poll.data.solution?.token === 'string' && poll.data.solution.token) {
            return { token: poll.data.solution.token, failure: null };
          }
          remember({ code: 'empty-token', stage: 'poll' });
          break;
        }
      }
    } else if (created) {
      remember({ code: created.data?.errorId ? 'rejected' : 'empty-token', stage: 'create' });
    }
  }

  // 3) GET /turnstile → /result
  if (!outOfBudget()) {
    const q = new URLSearchParams({ url: pageUrl, sitekey, timeout: String(Math.ceil(timeoutMs / 1000)) });
    const created = await tryHttp('turnstile', `${baseUrl}/turnstile?${q}`, {
      headers: { 'X-API-Key': apiKey },
      timeoutMs: remaining(),
      signal,
    });
    const taskId = created?.data?.taskId;
    if (created && taskId && !created.data?.errorId) {
      while (!outOfBudget()) {
        await pause(1000);
        if (outOfBudget()) break;
        const poll = await tryHttp('result', `${baseUrl}/result?id=${encodeURIComponent(taskId)}`, {
          headers: { 'X-API-Key': apiKey },
          timeoutMs: Math.max(1000, remaining()),
          signal,
        });
        if (!poll) break;
        if (poll.data?.errorId) { remember({ code: 'rejected', stage: 'result' }); break; }
        const solution = poll.data?.solution ?? poll.data;
        if (typeof solution?.token === 'string' && solution.token) return { token: solution.token, failure: null };
        if (poll.data?.status === 'ready') { remember({ code: 'empty-token', stage: 'result' }); break; }
      }
    } else if (created) {
      remember({ code: created.data?.errorId ? 'rejected' : 'empty-token', stage: 'turnstile' });
    }
  }
  if (outOfBudget()) failure = budgetFailure(activeStage);
  return { token: null, failure: failure ?? { code: 'unavailable', stage: 'solver' } };
}

async function sitekeyOf(account, signal) {
  try {
    const { data } = await checkinJson(account, "/api/status", { signal });
    const payload = data?.data ?? data;
    return payload?.turnstile_site_key || payload?.turnstileSiteKey || payload?.turnstile_siteKey || null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 只处理标准签到；需要人机验证时交给用户，不执行远端脚本或重试验证。
// ---------------------------------------------------------------------------
function rewardOf(data) {
  const d = data?.data ?? {};
  for (const v of [d.quota_awarded, d.checkin_reward, d.bonus_awarded]) {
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
function classifyFailure(status, message, data, responseText = "") {
  if (/浏览器验证|不会执行站点返回的脚本/.test(String(responseText))) return outcomeOf("captcha", "verify", "站点要求浏览器验证，请到站点手动完成");
  if (status === 401) return outcomeOf("error", "login", "登录凭据失效，需要重新登录站点");
  if (status === 403 || /turnstile|captcha|人机验证/i.test(String(message ?? ""))) return outcomeOf("captcha", "verify", "站点要求人机验证，请到站点手动签到");
  if (status === 429) return outcomeOf("error", "rate", "站点限流，稍后再试");
  if (!data) return outcomeOf("error", "shape", `站点返回非 JSON（http ${status}，可能被盾拦截）`);
  const text = String(message ?? "");
  if (/check[-\s]?in feature is not enabled|签到功能未开启/i.test(text)) {
    return outcomeOf("inactive", "inactive", "站点未开启标准签到");
  }
  if (/余额.{0,8}(过高|超限|上限|超出)|超过.{0,8}(元|额度).{0,8}(无法|不能|不可|请)|余额.{0,4}门槛|balance.{0,12}(too high|exceed)/i.test(text)) {
    return outcomeOf("waiting", "balance", "站点判定余额过高，等待余额下降后再签");
  }
  return outcomeOf("error", "error", `签到失败（http ${status}）`);
}

// quest 模块只需要这些宿主能力；实例在模块级，签到与只读查询共用同一个。
const quest = createQuest({ UA, httpJson, outcomeOf, sitekeyOf, solveTurnstile, solverFailureOutcome, readJson, writeJsonAtomic, validateConfig, log });

async function checkinStatus(account, today, signal) {
  if (account.checkinFormat === 'quest') {
    return { result: await quest.checkin(account, null, { readOnly: true, signal }) };
  }
  const month = today.slice(0, 7);
  try {
    const response = await checkinJson(account, '/api/user/checkin?month=' + month, { headers: authHeaders(account), signal });
    const { status, data } = response;
    if (status < 200 || status >= 300 || data?.success !== true) {
      return { result: classifyFailure(status, data?.message, data, response.text) };
    }
    return { payload: data.data, result: statusResult(data.data, today) };
  } catch {
    return { result: outcomeOf('error', 'network', '状态查询失败，未提交签到') };
  }
}

function statusResult(statusData, today) {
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

  return outcomeOf('pending', 'not-signed', '今日未签到');
}

async function checkin(account, solver, today, opts = {}) {
  if (opts.enabled === false || opts.dryRun || account.enabled === false || manualOnly(account)) {
    return outcomeOf('error', opts.dryRun ? 'dry-run' : 'disabled', '签到已关闭');
  }
  if (account.checkinFormat === 'quest') return quest.checkin(account, solver, opts);
  const { result } = await checkinStatus(account, today, opts.signal);
  if (opts.confirm && !await opts.confirm()) return outcomeOf('error', 'busy', '配置已变更，未提交签到');
  if (opts.readOnly || result.outcome !== 'pending') return result;
  let res;
  try {
    res = await checkinJson(account, '/api/user/checkin', {
      method: 'POST', headers: authHeaders(account), body: {}, signal: opts.signal,
    });
  } catch {
    return outcomeOf('error', 'network', '签到请求未完成，请先检查站点记录');
  }

  if (res.status >= 200 && res.status < 300 && res.data?.success === true) {
    return outcomeOf("success", "success", "签到成功", rewardOf(res.data));
  }

  const message = String(res.data?.message ?? "");
  if (res.status >= 200 && res.status < 300 && /已签|already|重复/i.test(message)) {
    return outcomeOf("already", "already", "今日已签到");
  }

  if (isTurnstileRequired(message) && solver?.enabled && solver.baseUrl) {
    const sitekey = await sitekeyOf(account, opts.signal);
    if (!sitekey) return outcomeOf('captcha', 'solver-sitekey', '站点要求 Turnstile，但取不到 sitekey');
    const solved = await solveTurnstile(solver, `${checkinBase(account)}/`, sitekey, opts.signal);
    if (!solved.token) return solverFailureOutcome(solved.failure);
    const token = solved.token;
    let retry;
    try {
      retry = await checkinJson(account, `/api/user/checkin?turnstile=${encodeURIComponent(token)}`, {
        method: "POST", headers: authHeaders(account), body: {}, signal: opts.signal,
      });
    } catch {
      return outcomeOf('error', 'network', 'Turnstile 重试请求未完成，请先检查站点记录');
    }
    if (retry.status >= 200 && retry.status < 300 && retry.data?.success === true) {
      return outcomeOf("success", "success", "签到成功（Turnstile 求解后）", rewardOf(retry.data));
    }
    const retryMessage = String(retry.data?.message ?? "");
    if (retry.status >= 200 && retry.status < 300 && /已签|already|重复/i.test(retryMessage)) {
      return outcomeOf("already", "already", "今日已签到");
    }
    if (isTurnstileRequired(retryMessage) || retry.status === 403) {
      return outcomeOf('captcha', 'site-rejected', '站点拒绝了求解结果，请到站点手动完成验证');
    }
    return classifyFailure(retry.status, retryMessage, retry.data, retry.text);
  }

  return classifyFailure(res.status, message, res.data, res.text);
}

// 拿到确定结果才算跑完：这些结局当天不再重试。
const DEFINITIVE = new Set(["success", "already", "inactive"]);

function verifyPendingInBackoff(checkin, attempts, today, now = Date.now()) {
  if (attempts?.date !== today || checkin?.code !== 'verify-pending') return false;
  const at = Date.parse(checkin.at ?? '');
  return !Number.isFinite(at) || now - at < VERIFY_PENDING_BACKOFF_MS;
}

// ---------------------------------------------------------------------------
// Token 同步：只读已有 token + reveal key，与手动 provider 的 key 比对。
// 当前 key 仍在上游且启用 → 不动；当前 key 失效且上游恰好一个启用 token → 更新；
// 其余情况（多个启用且无一匹配等）→ 不动，记警告。绝不创建/删除 token。
// ---------------------------------------------------------------------------
async function listTokens(account, signal) {
  const all = [];
  const seen = new Set();
  let total;
  for (let page = 1; page <= 50; page++) {
    const { status, data } = await siteJson(account, '/api/token/?p=' + page + '&page_size=100&size=100', {
      headers: authHeaders(account), signal,
    });
    if (status < 200 || status >= 300 || data?.success !== true) throw new Error('token list unavailable');
    const result = data.data;
    const items = result?.items ?? result;
    const size = result?.page_size ?? 100;
    if (!Array.isArray(items) || !Number.isSafeInteger(size) || size < 1 || items.length > size ||
        (result.page != null && result.page !== page)) throw new Error('incomplete token list');
    if (page === 1) total = result.total;
    if (result.total !== total || (total !== undefined && (!Number.isSafeInteger(total) || total < all.length + items.length))) {
      throw new Error('inconsistent token list');
    }
    for (const item of items) {
      if (typeof item?.id !== 'string' && !Number.isSafeInteger(item?.id)) throw new Error('invalid token id');
      const id = assertTokenId(item.id);
      if (seen.has(id) || !Number.isInteger(item.status)) throw new Error('invalid token list');
      seen.add(id);
      all.push(item);
    }
    if (total !== undefined ? all.length === total : items.length < size) return all;
    if (!items.length) throw new Error('incomplete token list');
  }
  throw new Error('token list truncated');
}

async function readTokenKey(account, tokenId, signal) {
  const id = assertTokenId(tokenId);
  const { status, data } = await siteJson(account, '/api/token/' + encodeURIComponent(id) + '/key', {
    method: 'POST', headers: authHeaders(account), body: {}, signal,
  });
  if (status < 200 || status >= 300 || data?.success !== true ||
      (data.data?.id != null && String(data.data.id) !== id) ||
      (data.data?.user_id != null && String(data.data.user_id) !== String(account.userId))) return null;
  return data.data?.key ?? data.data;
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
      const wanted = new Set(safeIds.map(String));
      for (const [id, key] of Object.entries(map)) {
        if (!wanted.has(id)) throw new Error("unexpected token id in reveal response");
        if (typeof key === "string" && /^[A-Za-z0-9_-]{8,512}$/.test(key)) out.set(String(id), key);
      }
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

const normalizeKey = (k) => typeof k === "string" ? modelKey(k) : null;

async function setProviderKey(providerId, key) {
  providerId = assertProviderId(providerId);
  const normalized = normalizeKey(key);
  if (!normalized) throw new Error("invalid inference API key");
  await runMagpie(["provider", "key", providerId, "-"], 30000, normalized);
  const liveKeys = (await runMagpie(["provider", "keys", providerId], 30000))
    .split(/\r?\n/).map((line) => line.trim()).filter(Boolean).map(normalizeKey);
  if (!liveKeys.includes(normalized)) throw new Error("key readback mismatch");
}

async function syncKey(account, paths, cfg, operations = {}) {
  if (cfg?.enabled === false || cfg?.dryRun || account.enabled === false || account.routeEnabled !== true) return { action: "disabled-config" };
  const providerId = assertProviderId(account.providerId);
  if (account.nativeProvider === true) return { action: "native-provider" };
  const provider = findProvider(await readJson(paths.providers, null), providerId);
  if (!provider) return { action: "warn", message: `providers.json 里没有 ${providerId}` };
  assertBinding(provider, account);
  const verifyBalance = operations.fetchBalance ?? fetchBalance;
  const getTokens = operations.listTokens ?? listTokens;
  const getKeys = operations.revealKeys ?? revealKeys;
  const writeKey = operations.setProviderKey ?? setProviderKey;
  const identity = await verifyBalance(account);
  if (String(identity.id) !== String(account.userId)) throw new Error("account identity mismatch");
  const currentKeyText = typeof provider.key === "string" ? provider.key.trim() : "";
  const currentKey = normalizeKey(currentKeyText);
  if (currentKeyText && !currentKey) return { action: "conflict", message: "旧 provider key 格式无法确认，未改写" };
  const explicitKey = account.apiKey != null && account.apiKey !== "";
  let newKey = normalizeKey(account.apiKey);
  if (explicitKey && !newKey) return { action: "conflict", message: "显式推理 key 无法确认，未改写" };
  let enabledCount = 0;
  if (!newKey) {
    const tokens = await getTokens(account);
    const enabled = ownedEnabledTokens(account, tokens);
    enabledCount = enabled.length;
    const selected = account.tokenId !== undefined
      ? enabled.filter(t => String(t.id) === String(account.tokenId))
      : enabled;
    if (account.tokenId !== undefined && selected.length !== 1) {
      return { action: currentKey ? "conflict" : "warn", message: "指定 token 不存在、未启用或无法验证归属", enabledCount };
    }
    if (!selected.length) {
      return { action: currentKey ? "conflict" : "warn", message: currentKey ? "旧 provider key 无本站用户归属证明，未改写" : "没有可验证归属的启用 token", enabledCount };
    }
    const keys = await getKeys(account, selected.map(t => t.id));
    if (currentKey && account.tokenId === undefined) {
      const matches = selected.filter(t => normalizeKey(keys.get(String(t.id))) === currentKey);
      if (matches.length === 1) return { action: "none", message: "旧 provider key 与本站唯一归属 token 一致", enabledCount };
      return { action: "conflict", message: "旧 provider key 不匹配本站已验证 token，未改写", enabledCount };
    }
    if (selected.length === 1 && keys.has(String(selected[0].id))) newKey = normalizeKey(keys.get(String(selected[0].id)));
  }
  if (!newKey || newKey === normalizeKey(account.accessToken)) {
    return { action: "warn", message: `无法安全确定推理 API key（已验证归属 token 数 ${enabledCount}）`, enabledCount };
  }
  if (currentKey && currentKey !== newKey) {
    return { action: "conflict", message: "旧 provider 已有不同 key；拒绝自动改绑", enabledCount };
  }
  if (currentKey === newKey) return { action: "none", message: "当前 key 与指定本站 key 一致", enabledCount };
  await writeKey(providerId, newKey);
  return { action: "updated", message: "推理 API key 已同步", enabledCount };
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

async function fetchTempQuota(account, month) {
  const { status, data } = await checkinJson(account, `/api/user/checkin?month=${month}`, {
    headers: authHeaders(account),
  });
  if (status < 200 || status >= 300 || data?.success !== true) throw new Error(`checkin status http ${status}`);
  const payload = data.data ?? {};
  if (payload.grants !== undefined) return summarizeGrants(payload.grants);
  const bonus = summarizeBonus(payload);
  if (bonus) return bonus;
  throw new Error("unsupported temporary quota schema");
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

async function liveProvider(pid, account, paths) {
  const provider = findProvider(await readJson(paths.providers, null), pid);
  if (!provider) throw new Error("managed provider is absent");
  assertBinding(provider, account);
  // The list prints the daemon's live switch, without probing the vendor.
  return { ...parseProviderState(await runMagpie(["providers"]), pid), provider };
}

async function adoptCreatedTempProvider(account, paths) {
  if (account.nativeProvider === true) return "native-provider";
  if (account.routeEnabled === undefined) throw new Error("temporary-quota control requires explicit route management");
  const provider = await liveProvider(account.providerId, account, paths);
  if (!provider.off) return "manual-on";
  let control;
  try { control = JSON.parse(await readFile(paths.control, "utf8")); }
  catch (error) { if (error.code !== "ENOENT") throw new Error("provider control journal unreadable"); control = { managed: {}, manualOn: {}, pending: {} }; }
  control.managed ??= {};
  control.manualOn ??= {};
  control.pending ??= {};
  delete control.manualOn[account.providerId];
  control.managed[account.providerId] = true;
  await writeJsonAtomic(paths.control, control);
  return "managed-off";
}

async function applyTempQuota(account, available, state, paths, cfg, options = {}) {
  if (account.nativeProvider === true) return "native-provider";
  if (cfg?.enabled === false || cfg?.dryRun || account.enabled === false || account.routeEnabled !== true) return "disabled-config";
  const pid = assertProviderId(account.providerId);
  const provider = await liveProvider(pid, account, paths);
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
    || Object.values(control.pending).some((value) => !map(value) || typeof value.off !== "boolean" || typeof value.fromOff !== "boolean" || value.off === value.fromOff)) {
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
    if (provider.off === pending.off) {
      if (pending.off) control.managed[pid] = true;
      else delete control.managed[pid];
      delete control.pending[pid];
      await save();
    } else if (provider.off === pending.fromOff) {
      // The CLI did not change the state (or the process stopped before it ran).
      // Clear the journal and let this pass retry the desired transition.
      delete control.pending[pid];
      await save();
    } else {
      return "pending-unknown";
    }
  }
  if (options.release && !provider.off && has(control.managed, pid)) {
    delete control.managed[pid];
    delete control.manualOn[pid];
    await save();
    return "released-on";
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
  const shouldOff = options.forceOn === true ? false : !(available > 0);
  const change = shouldOff ? !provider.off : provider.off && has(control.managed, pid);
  if (!change) return provider.off ? (has(control.managed, pid) ? "already-off" : "off-manual") : "already-on";

  control.pending[pid] = { fromOff: provider.off, off: shouldOff, at: new Date().toISOString() };
  await save(); // If this fails, no provider command is sent.
  await runMagpie(["provider", shouldOff ? "off" : "on", pid]);
  if ((await liveProvider(pid, account, paths)).off !== shouldOff) throw new Error("provider readback mismatch");
  if (shouldOff) control.managed[pid] = true;
  else delete control.managed[pid];
  delete control.pending[pid];
  await save();
  return shouldOff ? "disabled" : "enabled";
}

async function releaseTempQuotaProviderLocked(paths, providerId) {
  providerId = assertProviderId(providerId);
  const cfg = await readJson(paths.accounts, null);
  if (!cfg) return "disabled-config";
  validateConfig(cfg);
  const account = cfg.accounts.find(a => a.providerId === providerId);
  if (!account || account.nativeProvider === true || cfg.enabled === false || cfg.dryRun || account.enabled === false || account.routeEnabled !== true) return "disabled-config";
  if (account.tempQuota === true) return "still-managed";
  let control;
  try { control = JSON.parse(await readFile(paths.control, "utf8")); }
  catch (error) { if (error.code === "ENOENT") return "not-managed"; throw new Error("provider control journal unreadable"); }
  if (!control?.managed?.[providerId] && !control?.pending?.[providerId]) return "not-managed";
  const state = (await readJson(paths.state, { accounts: {} })) ?? { accounts: {} };
  return applyTempQuota(account, 0, state, paths, cfg, { forceOn: true, release: true });
}

async function releaseTempQuotaProvider(paths, providerId) {
  return withSchedulerLease(paths, () => releaseTempQuotaProviderLocked(paths, providerId));
}

async function pollTempQuotaLocked(paths) {
  if (tempQuotaRunning || running) return;
  const cfg = await readJson(paths.accounts, null);
  validateConfig(cfg);
  const accounts = (cfg?.accounts ?? []).filter((a) => a.enabled !== false && a.nativeProvider !== true && !manualOnly(a) && a.tempQuota === true && a.routeEnabled === true && a.checkinFormat !== 'quest');
  if (!accounts.length || cfg.enabled === false || cfg.dryRun) return;
  tempQuotaRunning = true;
  try {
    const timeZone = cfg.schedule?.timeZone || "Asia/Shanghai";
    const month = todayIn(timeZone).slice(0, 7);
    const state = (await readJson(paths.state, null)) ?? { accounts: {} };
    state.accounts ??= {};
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
            source: tq.source,
            minUsd,
            belowThreshold: effective === 0 && tq.available > 0,
            checkedAt: new Date().toISOString(),
            action,
          },
        };
        log(`${account.name}: 临时额度=${tq.available} 到期=${tq.expiresAt ?? "-"} 动作=${action}`);
      } catch (e) {
        let action = "error";
        const knownExpired = prev?.expiresAt && Date.parse(prev.expiresAt) <= Date.now() && (prev.availableUsd ?? 0) > 0;
        if (knownExpired && account.routeEnabled === true) {
          try { action = await applyTempQuota(account, 0, state, paths, cfg); }
          catch { action = "error"; }
        }
        state.accounts[pid] = {
          ...(state.accounts[pid] ?? { name: account.name, providerId: pid }),
          tempQuota: { ...(prev ?? {}), lastErrorAt: new Date().toISOString(), action, error: e.message, stale: true },
        };
        log(`${account.name}: 临时额度查询失败 ${e.message}${knownExpired ? `（上次确认额度已过期，额度开关=${action}）` : "（保留当前调度状态）"}`);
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
async function recordCheckin(paths, account, outcome, source, today, accountUid) {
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
      ...(accountUid ? { accountUid } : {}),
      rewardQuota: typeof outcome?.rewardQuota === "number" ? outcome.rewardQuota : null,
      source: ['manual', 'scheduled', 'native'].includes(source) ? source : 'round',
    });
    if (doc.records.length > 400) doc.records = doc.records.slice(-400);
    await writeJsonAtomic(paths.history, doc);
  } catch { /* 历史是旁路 */ }
}

// 单站手动补签：不看签到时段、不受当日自动重试上限限制；
// 已经拿到确定结果就不重复领取；不碰 key 同步、不碰临时额度、不关 provider。
// A handoff holds the per-identity reservation continuously. The writer is
// dropped only for ordinary read-only preflight; reacquire and verify before
// even the first POST. Never let another account's ledger updates get lost.
function reservationName(account, today) {
  // Older scheduler records permit numeric strings with leading zeros. Use
  // their exact representation, without changing the login ID validator.
  const scope = createHash('sha256').update(`${siteBase(account)}\n${account.userId}`).digest('hex');
  return `claim-${scope}-${today}`;
}

async function manualCheckin(paths, providerId, native, scheduled) {
  providerId = assertProviderId(providerId);
  const busy = () => ({ ...outcomeOf('error', 'busy', '调度器忙，请稍后再试'), providerId });
  let lease = await acquireLease(paths);
  if (!lease) return busy();
  let reservation;
  try {
    const current = await native?.();
    const cfg = current?.cfg ?? await readJson(paths.accounts, null);
    validateConfig(cfg);
    const account = current?.site ?? cfg.accounts.find(a => a.providerId === providerId);
    if (account?.providerId !== providerId) {
      const direct = (cfg.directSites ?? []).find(a => a.providerId === providerId);
      if (direct) {
        if (cfg.enabled === false || cfg.dryRun || direct.enabled === false) {
          return { ...outcomeOf('error', cfg.dryRun ? 'dry-run' : 'disabled', '签到已关闭'), providerId, name: direct.name };
        }
        return { ...outcomeOf('inactive', 'direct', 'API Key 直连不参与签到'), providerId, name: direct.name };
      }
      return outcomeOf('error', 'unknown-site', '账号不存在或已变更');
    }
    if (cfg.enabled === false || cfg.dryRun || account.enabled === false || manualOnly(account)) {
      return { ...outcomeOf('error', cfg.dryRun ? 'dry-run' : 'disabled', '签到已关闭'), providerId, name: account.name };
    }
    if (scheduled && (JSON.stringify(account) !== JSON.stringify(scheduled.site) ||
        JSON.stringify(cfg.schedule) !== JSON.stringify(scheduled.schedule))) return busy();
    const today = accountDay(account, cfg);
    const ledgerKey = current?.ledgerKey ?? providerId;
    const claim = ledgerKey === providerId ? claimPath(paths, providerId, today) : join(paths.claims, `checkin-account-${current.uid}-${today}`);
    let state = (await readJson(paths.state, null)) ?? { accounts: {} };
    state.accounts ??= {};
    const lockedPrevious = state.accounts[ledgerKey] ?? {};
    if (verifyPendingInBackoff(lockedPrevious.checkin, lockedPrevious.checkinAttempts, today)) {
      let checkin = lockedPrevious.checkin;
      if (!Number.isFinite(Date.parse(checkin.at ?? ''))) {
        checkin = { ...checkin, at: new Date().toISOString() };
        state.accounts[ledgerKey] = { ...lockedPrevious, checkin };
        await writeJsonAtomic(paths.state, state);
      }
      return { ...checkin, providerId, name: account.name, skipped: true };
    }
    if (lockedPrevious.checkinAttempts?.date === today && DEFINITIVE.has(lockedPrevious.checkin?.outcome)) {
      return { ...outcomeOf(lockedPrevious.checkin.outcome, lockedPrevious.checkin.code ?? lockedPrevious.checkin.outcome,
        "今天已经签过，不重复领取", lockedPrevious.checkin.rewardQuota ?? null), providerId, name: account.name, skipped: true };
    }
    if (existsSync(claim)) {
      return { ...outcomeOf("already", "already", "Daily claim already recorded"), providerId, name: account.name, skipped: true };
    }
    if (native) {
      const [h, m] = (account.checkinTime ?? cfg.schedule?.time ?? '00:05').split(':').map(Number);
      const zone = account.checkinTimeZone || cfg.schedule?.timeZone || 'Asia/Shanghai';
      if (cfg.accounts.some(a => a.providerId === providerId) && minutesIn(zone) < h * 60 + m) {
        return outcomeOf('waiting', 'time', '未到站点签到时间，等待原定时任务');
      }
    }
    if ((native || scheduled) && attemptsToday(state, ledgerKey, today) >= MAX_CHECKIN_ATTEMPTS) {
      return outcomeOf('waiting', 'limit', '已用完今日自动签到次数');
    }
    reservation = await acquireLease(paths, reservationName(account, today));
    if (!reservation) return busy();
    if (account.checkinFormat !== 'quest') {
      await releaseLease(lease);
      lease = null;
    }
    if (native) {
      const balance = await fetchBalance(account);
      if (String(balance.id) !== String(account.userId)) return outcomeOf('error', 'login', '账号身份不符');
    }
    let confirmed = Boolean(lease);
    async function confirm() {
      lease = await acquireLease(paths);
      if (!lease) return false;
      const latest = await native?.();
      const latestCfg = latest?.cfg ?? await readJson(paths.accounts, null);
      const owner = await readJson(reservation.owner, null);
      if (owner?.token !== reservation.token || owner.pid !== process.pid || accountDay(account, cfg) !== today ||
          JSON.stringify(latestCfg) !== JSON.stringify(cfg) ||
          (native && (latest?.uid !== current.uid || latest?.key !== current.key ||
            JSON.stringify(latest.site) !== JSON.stringify(account))) || existsSync(claim)) return false;
      state = (await readJson(paths.state, null)) ?? { accounts: {} };
      state.accounts ??= {};
      const previous = state.accounts[ledgerKey] ?? {};
      confirmed = ['checkin', 'checkinAttempts', 'manualAttempts'].every(k =>
        JSON.stringify(previous[k]) === JSON.stringify(lockedPrevious[k]));
      return confirmed;
    }
    const options = lease ? { paths } : { paths, confirm };
    const outcome = await checkin(account, cfg.solver, today, options).catch(error => {
      if (!scheduled) throw error;
      return outcomeOf('error', 'network', error.message);
    });
    if (!confirmed) return busy();
    const at = new Date().toISOString();
    if (native || scheduled) bumpAttempts(state, ledgerKey, today);
    const entry = { ...state.accounts[ledgerKey], name: account.name, providerId };
    entry.checkinAttempts = { date: today, n: attemptsToday(state, ledgerKey, today) };
    entry.checkin = { ...outcome, at, ...(scheduled ? { scheduledTime: account.checkinTime } : { manual: !native }) };
    if (!native && !scheduled) {
      const seen = entry.manualAttempts;
      entry.manualAttempts = { date: today, n: (seen?.date === today ? Number(seen.n) || 0 : 0) + 1 };
    }
    if (!scheduled) {
      try { entry.balance = await fetchBalance(account); } catch { entry.balance = { error: '余额查询失败' }; }
    }
    state.accounts[ledgerKey] = entry;
    await writeJsonAtomic(paths.state, state);
    if (DEFINITIVE.has(outcome.outcome)) {
      await mkdir(paths.claims, { recursive: true, mode: 0o700 }).catch(() => {});
      await writeFile(claim, at, { mode: 0o600 }).catch(() => {});
    }
    await recordCheckin(paths, account, outcome, scheduled ? 'scheduled' : native ? 'native' : 'manual', today, ledgerKey === providerId ? undefined : current.uid);
    return { providerId, name: account.name, at, ...outcome };
  } finally {
    try { await releaseLease(reservation); }
    finally { await releaseLease(lease); }
  }
}

// 只读刷新：只 GET 状态，绝不 POST。已有确定结果的站不降级：
// 成功的结果和奖励保留，只在缺奖励时补上，并记下刷新时间。
async function refreshOne(paths, providerId) {
  providerId = assertProviderId(providerId);
  const blocked = () => ({ providerId, ...outcomeOf('error', 'busy', '调度器正在跑，稍后刷新') });
  let lease = await acquireLease(paths);
  if (!lease) return blocked();
  try {
    const cfg = await readJson(paths.accounts, null);
    if (!cfg || cfg.enabled === false || cfg.dryRun || (!cfg.accounts?.length && !cfg.directSites?.length)) {
      return { providerId, ...outcomeOf('error', cfg?.dryRun ? 'dry-run' : 'disabled', 'Refresh blocked by configuration') };
    }
    validateConfig(cfg);
    const account = cfg.accounts.find(a => a.providerId === providerId);
    if (!account) {
      const direct = (cfg.directSites ?? []).find(a => a.providerId === providerId);
      if (direct) {
        return { providerId, name: direct.name,
          ...(direct.enabled === false ? outcomeOf('error', 'disabled', '站点已停用') : outcomeOf('inactive', 'direct', 'API Key 直连不参与签到')) };
      }
      return outcomeOf('error', 'unknown-site', `配置里没有 ${providerId}`);
    }
    const today = accountDay(account, cfg);
    const previous = (await readJson(paths.state, null))?.accounts?.[providerId]?.checkin;
    if (account.checkinFormat !== 'quest') {
      await releaseLease(lease);
      lease = null;
    }
    const result = await checkin(account, cfg.solver, today, { readOnly: true })
      .catch(() => outcomeOf('error', 'network', '状态查询失败，未提交签到'));
    if (!lease) {
      lease = await acquireLease(paths);
      if (!lease) return blocked();
      const latest = await readJson(paths.accounts, null);
      const current = (await readJson(paths.state, null))?.accounts?.[providerId]?.checkin;
      if (JSON.stringify(latest) !== JSON.stringify(cfg) || accountDay(account, cfg) !== today ||
          JSON.stringify(current) !== JSON.stringify(previous)) return blocked();
    }
    return await saveRefresh(paths, account, today, result);
  } finally { await releaseLease(lease); }
}

async function saveRefresh(paths, account, today, r) {
  const { providerId } = account;
  const state = (await readJson(paths.state, null)) ?? { accounts: {} };
  state.accounts ??= {};
  const entry = { ...(state.accounts[providerId] ?? { name: account.name, providerId }) };
  const prevDone = entry.checkinAttempts?.date === today && DEFINITIVE.has(entry.checkin?.outcome);
  const preservePending = entry.checkinAttempts?.date === today && entry.checkin?.code === 'verify-pending' &&
    !DEFINITIVE.has(r.outcome);
  if (preservePending) {
    entry.checkin = { ...entry.checkin, refreshedAt: new Date().toISOString() };
  } else if (prevDone) {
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
  return { providerId, name: account.name, kept: prevDone || preservePending ? entry.checkin.outcome : null, ...r };
}

let running = false;

async function mapLimit(items, limit, worker) {
  const results = new Array(items.length);
  let next = 0;
  const lanes = Math.min(Math.max(1, limit), items.length);
  await Promise.all(Array.from({ length: lanes }, async () => {
    for (;;) {
      const index = next++;
      if (index >= items.length) return;
      results[index] = await worker(items[index], index);
    }
  }));
  return results;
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
    let completed = true;

    // Network work per account (balance, check-in, key sync) runs in bounded
    // parallel; accounts belong to independent sites and each holds its own
    // per-identity reservation. State, history and claim writes stay serial in
    // config order so one account cannot clobber another's ledger update.
    const concurrency = Math.min(8, Math.max(1, Number(cfg.schedule?.concurrency) || 4));
    const prepared = await mapLimit(cfg.accounts, concurrency, async account => {
      if (account.enabled === false) return null;
      const day = accountDay(account, cfg);
      const previous = state.accounts[account.providerId] ?? {};
      const entry = { ...previous, name: account.name, providerId: account.providerId, at: new Date().toISOString() };
      if (previous.tempQuota) entry.tempQuota = previous.tempQuota;
      try { entry.balance = await fetchBalance(account); }
      catch (e) { entry.balance = { error: e.message }; }

      // 设了 checkinTime 的账号不在全局轮次签到（手动触发除外），由单独的定时 pass 签；
      // 保留其上次签到结果，避免被本轮覆盖。
      const deferred = account.checkinTime && reason !== "manual";
      if (previous.checkinAttempts) entry.checkinAttempts = previous.checkinAttempts;
      if (previous.checkin) entry.checkin = previous.checkin;
      const pendingBackoff = verifyPendingInBackoff(previous.checkin, previous.checkinAttempts, day);
      if (pendingBackoff && !Number.isFinite(Date.parse(previous.checkin?.at ?? ''))) {
        entry.checkin = { ...previous.checkin, at: new Date().toISOString() };
      }
      const doneToday = (DEFINITIVE.has(previous.checkin?.outcome) && previous.checkinAttempts?.date === day)
        || existsSync(claimPath(paths, account.providerId, day));
      let ranCheckin = false;
      if (!manualOnly(account) && !deferred && !doneToday && !pendingBackoff &&
          attemptsToday(state, account.providerId, day) < MAX_CHECKIN_ATTEMPTS) {
        const reservation = await acquireLease(paths, reservationName(account, day));
        if (!reservation) return { blocked: true, account, day };
        try { entry.checkin = await checkin(account, cfg.solver, day, { paths }); }
        catch (e) { entry.checkin = outcomeOf("error", "network", e.message); }
        finally { await releaseLease(reservation); }
        ranCheckin = true;
      }
      try { entry.keySync = await syncKey(account, paths, cfg); }
      catch (e) { entry.keySync = { action: "error", message: e.message }; }
      return { account, day, entry, ranCheckin };
    });

    for (const item of prepared) {
      if (!item) continue;
      if (item.blocked) { completed = false; continue; }
      const { account, day, entry, ranCheckin } = item;
      if (ranCheckin) {
        entry.checkin.at = new Date().toISOString();
        bumpAttempts(state, account.providerId, day);
        entry.checkinAttempts = state.accounts[account.providerId].checkinAttempts;
        await recordCheckin(paths, account, entry.checkin, reason, day);
        if (DEFINITIVE.has(entry.checkin.outcome)) {
          await mkdir(paths.claims, { recursive: true, mode: 0o700 }).catch(() => {});
          await writeFile(claimPath(paths, account.providerId, day),
            new Date().toISOString(), { mode: 0o600 }).catch(() => {});
        }
      }
      state.accounts[account.providerId] = entry;
      log(`${account.name}: 余额=${entry.balance?.balance ?? entry.balance?.error ?? "?"} 签到=${entry.checkin?.outcome ?? "-"} key=${entry.keySync?.action}`);
      await writeJsonAtomic(paths.state, state);
    }
    if (completed) log(`本轮完成（${reason}）`);
    return completed;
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
  if (accountCheckinRunning || running) return;
  const cfg = await readJson(paths.accounts, null);
  validateConfig(cfg);
  const accounts = (cfg?.accounts ?? []).filter(
    (a) => a.enabled !== false && !manualOnly(a) && a.checkinTime);
  if (!accounts.length || cfg.enabled === false || cfg.dryRun) return;
  const timeZone = cfg.schedule?.timeZone || "Asia/Shanghai";
  const nowMin = minutesIn(timeZone);
  accountCheckinRunning = true;
  try {
    for (const account of accounts) {
      const today = accountDay(account, cfg);
      const [hh, mm] = String(account.checkinTime).split(":").map(Number);
      if (nowMin < hh * 60 + mm) continue;
      if (existsSync(claimPath(paths, account.providerId, today))) continue;
      const result = await manualCheckin(paths, account.providerId, null, { site: account, schedule: cfg.schedule });
      if (!result.at) continue;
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
let lastProviderEnsurePoll = 0;
let lastNoticePoll = 0;

function hubOf(paths) {
  return createHub({ ...__test, paths });
}


async function tick(paths) {
  if (ticking) return;
  ticking = true;
  // 全局急停：accounts.json 顶层 enabled=false 时，签到/写 off 一律不做
  let lease;
  try {
    const gate = await readJson(paths.accounts, null);
    if (!gate?.accounts?.length || gate.enabled === false) return;
    if (gate.dryRun) { log("[dry-run] no POST, solver, claims, key or provider writes"); return; }
    await pollAccountCheckins(paths);
    lease = await acquireLease(paths);
    if (!lease) return;
    const hub = hubOf(paths);
    if (Date.now() - lastProviderEnsurePoll >= 15 * 60_000) {
      lastProviderEnsurePoll = Date.now();
      await hub.pollProvidersLocked();
    }
    if (Date.now() - lastNoticePoll >= 60 * 60_000) {
      await releaseLease(lease);
      lease = null;
      if (await hub.pollNotices()) lastNoticePoll = Date.now();
      lease = await acquireLease(paths);
      if (!lease) return;
      const latest = await readJson(paths.accounts, null);
      if (!latest?.accounts?.length || latest.enabled === false || latest.dryRun) return;
    }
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
    const pending = cfg.accounts.filter(a => a.enabled !== false && !manualOnly(a) && !a.checkinTime)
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
// 每站一个原生 provider；动态站点通过有界 slots 注册，旧聚合 ID 仅在
// 唯一旧账号身份可核实时保留为该站点的 provider ID。
// ---------------------------------------------------------------------------
let timer = null;
const siteSlots = new Map();

async function readySites(paths, pending) {
  const saved = await readJson(paths.auth, {});
  const cfg = await readJson(paths.accounts, { accounts: [] });
  validateConfig(cfg);
  const sites = configuredSites(cfg, saved);
  const ready = [];
  for (const [id, uid] of pending) {
    const matching = Object.entries(saved).filter(([key]) => key === id || key.startsWith(id + '#'));
    const site = sites.find(a => siteProviderId(a) === id);
    if (!site) continue;
    if ((cfg.directSites ?? []).some(a => siteProviderId(a) === id)) {
      if (matching.some(([, login]) => {
        try { return login.uid === uid && !!directBinding(login, site); } catch { return false; }
      })) ready.push(id);
      continue;
    }
    const login = matching[0]?.[1];
    if (matching.length !== 1 || !site.nativeProvider || site.enabled === false || login?.type !== 'oauth' ||
        login.uid !== uid || identity(site).uid !== uid || login.access !== site.accessToken ||
        login.metadata?.source !== SOURCE || login.metadata?.providerId !== id ||
        login.metadata?.reference !== false || !login.metadata?.modelKey) continue;
    if (identity(login.metadata).uid === uid) ready.push(id);
  }
  return ready;
}

function relistSavedSites(providerIds) {
  // Batch sites committed during the short add window into one host reload.
  const script = 'bin="$1"; shift; "$bin" plugin off magpie-newapi; "$bin" plugin on magpie-newapi; ' +
    'for provider in "$@"; do i=0; while [ "$i" -lt 30 ]; do "$bin" provider show "$provider" >/dev/null 2>&1 && "$bin" provider set "$provider" billing=payg && break; i=$((i+1)); sleep 1; done; done';
  spawn('/bin/sh', ['-c', script, 'magpie-newapi-relist', MAGPIE_BIN, ...providerIds],
    { detached: true, stdio: 'ignore' })
    .on('error', () => log('Site saved; plugin reload failed. Reload the plugin manually.')).unref();
}

function relistQueue(paths, pending) {
  // Host save happens after authorize returns. A rejected or delayed save must
  // not cycle the plugin or change billing for an unauthenticated provider.
  return createHostRelistQueue(async (ids, batch) => {
    try {
      let ready;
      for (let i = 0; i < 10; i++) {
        ready = await readySites(paths, batch);
        if (ready.length === ids.length) break;
        if (i < 9) await new Promise(resolve => setTimeout(resolve, 250));
      }
      for (const id of ready) pending.delete(batch.get(id));
      if (ready.length) relistSavedSites(ready);
      if (ready.length < ids.length) log('Site saved; login not confirmed. Check the provider before retrying.');
    } catch { log('Cannot verify saved login. Check site settings before reloading.'); }
  });
}

async function addSiteIds(paths, load = readJson, config) {
  const used = new Set();
  const providerDoc = await load(paths.providers, null);
  for (const id of idsIn(providerDoc, 'providers')) used.add(id);
  for (const id of idsIn(providerDoc, 'groups')) used.add(id);
  const accountCfg = config ?? await load(paths.accounts, { accounts: [] });
  for (const a of [...(accountCfg.accounts ?? []), ...(accountCfg.directSites ?? [])]) if (a?.providerId) used.add(a.providerId);
  const saved = paths.auth ? await load(paths.auth, {}) : {};
  try {
    for (const site of siteAssignments(accountCfg.accounts ?? [], saved)) used.add(siteProviderId(site));
  } catch { /* incomplete or legacy config is validated by the caller */ }
  for (const key of Object.keys(saved)) {
    used.add(key);
    const base = key.split('#')[0];
    if (base) used.add(base);
  }
  const pluginDoc = await load(join(dirname(paths.base), 'plugin-providers.json'), []);
  for (const id of pluginItems(pluginDoc).filter(item => !ownPluginSpec(item?.spec)).flatMap(pluginItemIds)) if (id) used.add(id);
  if (used.has(ADD_SITE_ID)) throw new LoginError('保留 ID newapi-add 已被占用。');
  used.add(ADD_SITE_ID);
  return used;
}

function derivedProviderId(siteUrl, userId, used) {
  let host = 'site';
  try { host = new URL(siteUrl).hostname.replace(/[^a-z0-9-]+/gi, '-').replace(/^-+|-+$/g, '').toLowerCase() || 'site'; } catch {}
  const prefix = `newapi-${host.slice(0, 40)}`;
  for (let counter = 0; counter < 1000; counter++) {
    const digest = createHash('sha256').update(`${siteUrl}\n${userId}\n${counter}`).digest('hex').slice(0, 8);
    const candidate = `${prefix}-${digest}`.slice(0, 64);
    if (!used.has(candidate)) return candidate;
  }
  throw new LoginError('无法分配站点 ID。');
}

async function resumeConflict(paths, providerId, resume) {
  const existing = await readJson(paths.providers, null);
  if (findProvider(existing, ADD_SITE_ID)) return '保留 ID newapi-add 已被现有供应商占用。';
  if (new Set(idsIn(existing, 'groups')).has(ADD_SITE_ID)) return '保留 ID newapi-add 与现有路由组冲突。';
  const accountCfg = await readJson(paths.accounts, { accounts: [] });
  if (Array.isArray(accountCfg.accounts) && accountCfg.accounts.some(a => a.providerId === ADD_SITE_ID)) return '保留 ID newapi-add 已被站点占用。';
  const saved = paths.auth ? await readJson(paths.auth, {}) : {};
  if (Object.keys(saved).some(key => key === ADD_SITE_ID || key.startsWith(ADD_SITE_ID + '#'))) return '保留 ID newapi-add 已有登录记录。';
  if (findProvider(existing, providerId)) return '站点 ID 已被现有供应商占用。';
  if (new Set(idsIn(existing, 'groups')).has(providerId)) return '站点 ID 与现有路由组冲突。';
  const existingSite = accountCfg.accounts?.find(a => a.providerId === providerId);
  if (!existingSite?.nativeProvider || existingSite.enabled === false ||
      ['siteUrl', 'name', 'userId', 'accessToken', 'tokenId', 'checkinSite'].some(k => existingSite[k] !== resume[k])) {
    throw new LoginError('站点配置已变更，请从原供应商重新登录。');
  }
  if (Object.keys(saved).some(key => key === providerId || key.startsWith(providerId + '#'))) return '站点 ID 已有登录记录。';

  const pluginDoc = await readJson(join(dirname(paths.base), 'plugin-providers.json'), []);
  if (pluginItems(pluginDoc).some(item => pluginItemIds(item).includes(ADD_SITE_ID) && !ownPluginSpec(item?.spec))) return '保留 ID newapi-add 已被其它插件供应商占用。';
  if (pluginItems(pluginDoc).some(item => !ownPluginSpec(item?.spec) && pluginItemIds(item).includes(providerId))) {
    return '站点 ID 与其它插件供应商冲突。';
  }
  return '';
}

async function siteAtSlot(paths, slot) {
  let pending = siteSlots.get(paths.base);
  if (!pending) {
    pending = (async () => {
      const cfg = await readJson(paths.accounts, { accounts: [] });
      validateConfig(cfg);
      const saved = paths.auth ? await readJson(paths.auth, {}) : {};
      const sites = configuredSites(cfg, saved).sort((a, b) => a.providerId.localeCompare(b.providerId));
      if (sites.length > 100) return [];
      const existing = await readJson(paths.providers, null);
      const groupIds = new Set(idsIn(existing, 'groups'));
      const pluginDoc = await readJson(join(dirname(paths.base), 'plugin-providers.json'), []);
      const pluginItemsList = pluginItems(pluginDoc);
      const pluginConflicts = new Set(pluginItemsList.filter(item => !ownPluginSpec(item?.spec)).flatMap(pluginItemIds).filter(Boolean));
      const addConflictIds = new Set([...groupIds, ...pluginConflicts]);
      const addAvailable = !findProvider(existing, ADD_SITE_ID) &&
        !pluginItemsList.some(item => pluginItemIds(item).includes(ADD_SITE_ID) && !ownPluginSpec(item?.spec)) &&
        !addConflictIds.has(ADD_SITE_ID) &&
        !sites.some(site => site.providerId === ADD_SITE_ID) &&
        !Object.keys(saved).some(key => key === ADD_SITE_ID || key.startsWith(ADD_SITE_ID + '#'));
      const slots = sites.map(site => {
        const id = siteProviderId(site);
        return !groupIds.has(id) && !pluginConflicts.has(id) ? site : null;
      });
      if (addAvailable && slots.length < 100) slots.push({ providerId: ADD_SITE_ID, isAddSite: true });
      return slots;
    })();
    siteSlots.set(paths.base, pending);
    pending.catch(() => { if (siteSlots.get(paths.base) === pending) siteSlots.delete(paths.base); });
  }
  const sites = await pending;
  if (!Number.isInteger(slot) || slot < 0 || slot >= sites.length) return null;
  return sites[slot];
}

async function server(input, options = {}, slot = 0) {
  const directory = typeof input?.directory === "string" && input.directory
    ? input.directory
    : join(process.env.HOME ?? "/root", ".config", "magpie");
  const paths = pathsOf(directory);
  let site;
  try { site = await siteAtSlot(paths, slot); } catch { return {}; }
  if (!site) return {};
  const hostManaged = input?.project?.id === "magpie";
  if (site.isAddSite) {
    // Only this still-loaded slot can resume its own interrupted handoff.
    // After re-enumeration the existing fixed site owns all future logins.
    const pending = new Map();
    const scheduleHostRelist = relistQueue(paths, pending);
    const addPrompts = [
      { type: 'text', key: 'name', message: '站点名称', validate: v => String(v ?? '').trim() ? undefined : '请输入站点名称' },
      { type: 'text', key: 'siteUrl', message: 'NewAPI 站点地址（例如 https://api.example.com）', validate: v => { try { siteBase({ siteUrl: String(v ?? '').trim() }); return undefined; } catch { return '请输入有效的 HTTPS 站点地址'; } } },
      { type: 'text', key: 'checkinSite', message: '签到站点地址（可留空，默认与 API 站点相同）', validate: v => { const text = String(v ?? '').trim(); if (!text) return undefined; try { siteBase({ siteUrl: text }); return undefined; } catch { return '请输入有效的 HTTPS 签到站点地址'; } } },
      { type: 'password', key: 'accessToken', message: '系统访问令牌 AT', validate: v => validAT(String(v ?? '')) ? undefined : '请输入有效的系统 AT（不能使用 sk- 模型 key）' },
      { type: 'text', key: 'userId', message: '站点用户 ID', validate: v => /^[1-9][0-9]{0,19}$/.test(String(v ?? '').trim()) ? undefined : '请输入数字用户 ID' },
      { type: 'text', key: 'tokenId', message: '已有模型令牌 ID（可留空自动选择）', validate: v => !String(v ?? '').trim() || /^[A-Za-z0-9_-]{1,128}$/.test(String(v).trim()) ? undefined : '令牌 ID 格式不正确' },
    ];
    const addMethod = {
      type: 'api', keyless: true, label: 'NewAPI', prompts: addPrompts,
      async ask(inputs = {}) {
        const keys = ['name', 'siteUrl', 'checkinSite', 'accessToken', 'userId', 'tokenId'];
        const optional = new Set(['checkinSite', 'tokenId']);
        const next = keys.find(key => inputs[key] === undefined || (!optional.has(key) && !String(inputs[key]).trim()));
        if (next) return addPrompts.find(p => p.key === next);
        return null;
      },
      async authorize(inputs = {}, { signal } = {}) {
        try {
          const name = String(inputs.name ?? '').trim();
          const siteUrl = siteBase({ siteUrl: String(inputs.siteUrl ?? '').trim() });
          const checkinSite = String(inputs.checkinSite ?? '').trim();
          const userId = String(inputs.userId ?? '').trim();
          const accessToken = String(inputs.accessToken ?? '').trim();
          const tokenId = String(inputs.tokenId ?? '').trim() || undefined;
          if (!String(name).trim() || name.length > 120 || /[\x00-\x1f\x7f]/.test(name)) throw new LoginError('站点名称无效。');
          if (!validAT(accessToken)) throw new LoginError('请输入系统 AT，不能使用 sk- 模型 key。');
          if (!/^[1-9][0-9]{0,19}$/.test(userId)) throw new LoginError('请输入正整数用户 ID。');
          if (tokenId && !/^[A-Za-z0-9_-]{1,128}$/.test(tokenId)) throw new LoginError('令牌 ID 格式不正确。');
          let normalizedCheckinSite;
          if (checkinSite) { try { normalizedCheckinSite = siteBase({ siteUrl: checkinSite }); } catch { throw new LoginError('签到站点地址无效。'); } }
          const cfg = await readJson(paths.accounts, { accounts: [] });
          validateConfig(cfg);
          const existing = cfg.accounts.find(a => siteBase(a) === siteUrl && String(a.userId) === userId);
          const uid = identity({ siteUrl, userId }).uid;
          if (!existing && [...cfg.accounts, ...(cfg.directSites ?? [])].some(a => siteBase(a) === siteUrl)) throw new LoginError('站点已存在，请从现有供应商添加账号。');
          if (existing && pending.get(uid) !== existing.providerId) throw new LoginError('同一站点和用户已经添加。');
          const providerId = existing?.providerId ?? derivedProviderId(siteUrl, userId, await addSiteIds(paths, readJson, cfg));
          const account = { providerId, name, siteUrl, userId, accessToken, tokenId, enabled: true, checkinEnabled: true, noticeEnabled: true,
            ...(normalizedCheckinSite ? { checkinSite: normalizedCheckinSite } : {}) };
          if (existing) {
            const conflict = await resumeConflict(paths, providerId, account);
            if (conflict) throw new LoginError(conflict);
          }
          validateConfig({ accounts: [account] });
          signal?.throwIfAborted();
          const selected = await syncExisting({ fetchBalance, listTokens, readTokenKey }, account, { tokenId, signal });
          const record = signInRecord({ ...account, username: selected.balance?.username, email: selected.balance?.email, group: selected.balance?.group }, { ...selected, reference: false, legacyId: providerId });
          signal?.throwIfAborted();
          if (existing) {
            const lease = await acquireLease(paths);
            if (!lease) throw new LoginError('站点配置忙，请稍后重试。');
            try {
              const conflict = await resumeConflict(paths, providerId, account);
              if (conflict) throw new LoginError(conflict);
            } finally { await releaseLease(lease); }
          } else {
            await hubOf(paths).add(account);
            pending.set(uid, providerId);
          }
          siteSlots.delete(paths.base);
          if (hostManaged) scheduleHostRelist(providerId, uid);
          return { type: 'success', provider: providerId, accountId: record.accountId, uid: record.uid, refresh: '', expires: 0, access: record.access, metadata: record.metadata };
        } catch (e) {
          return { type: 'failed', error: e instanceof LoginError ? e.message : '站点请求或配置异常，未保存账号。' };
        }
      },
    };
    const addDirect = directMethod({ adding: true,
      prepare: async inputs => {
        const siteUrl = siteBase({ siteUrl: inputs.siteUrl });
        const cfg = await readJson(paths.accounts, { accounts: [] });
        validateConfig(cfg);
        if (cfg.enabled === false || cfg.dryRun || cfg.accounts.length + (cfg.directSites?.length ?? 0) >= 100 ||
            [...cfg.accounts, ...(cfg.directSites ?? [])].some(a => siteBase(a) === siteUrl)) throw new LoginError('站点已存在或不可用。');
        return { providerId: derivedProviderId(siteUrl, 'direct', await addSiteIds(paths, readJson, cfg)), name: inputs.name.trim(), siteUrl };
      },
      commit: async (site, uid, signal) => {
        await hubOf(paths).addDirect(site, signal);
        siteSlots.delete(paths.base);
        if (hostManaged) scheduleHostRelist(site.providerId, uid);
      },
    });
    return {
      config: async cfg => { cfg.provider ??= {}; cfg.provider[ADD_SITE_ID] = { name: 'NewAPI', website: '', npm: '@ai-sdk/openai-compatible', api: '', models: {}, billing: 'payg' }; },
      auth: { provider: ADD_SITE_ID, icon: NEWAPI_ICON, single: true, methods: [addMethod, addDirect] },
      provider: { id: ADD_SITE_ID, models: async () => ({}) },
    };
  }

  const providerId = siteProviderId(site);
  const hub = hubOf(paths);
  const store = accountStore(paths, readJson, providerId, hostManaged);
  const io = { siteJson, fetchBalance, listTokens, readTokenKey, checkinStatus, authHeaders,
    oldProvider: async id => findProvider(await readJson(paths.providers, null), id),
    ledger: async id => (await readJson(paths.state, null))?.accounts?.[id],
    claim: (id, current) => manualCheckin(paths, id, current) };
  const prepareDirect = async () => (await store.site(site));
  const direct = directMethod({ prepare: prepareDirect, async commit(original) {
    const latest = await prepareDirect();
    if (siteBase(latest) !== siteBase(original)) throw new LoginError('站点配置已变更。');
  } });
  const bindings = createBindings(store, io);
  const { usage, checkin: nativeCheckin, temporary } = createUsage(bindings, io);
  const routing = createRouting(bindings, temporary, providerId);
  io.listed = routing.listed;
  if (!timer && input?.project?.id === "magpie") {
    timer = setInterval(() => { tick(paths); }, 60_000);
    timer.unref?.();
    setTimeout(() => { tick(paths); }, 5_000).unref?.();
    log("已加载 NewAPI（站点独立 provider）");
  }
  return {
    config: async cfg => {
      cfg.provider ??= {};
      cfg.provider[providerId] = { ...cfg.provider[providerId], name: siteLabel(site), website: siteBase(site),
        npm: '@ai-sdk/openai-compatible', api: '', models: {}, billing: cfg.provider[providerId]?.billing || 'payg' };
    },
    auth: {
      provider: providerId,
      icon: NEWAPI_ICON,
      single: false,
      same: sameAccount,
      importFrom: '旧版 NewAPI 站点清单或聚合账号（仅迁入可核验的本站身份）',
      import: store.importSites,
      methods: [...loginMethods(store, io, site, providerId), direct],
      usage, checkin: nativeCheckin, loader: routing.loader,
    },
    provider: { id: providerId, models: routing.models },
  };
}

export default { id: SOURCE, server };
export const __test = {
  server, siteAtSlot, siteProviderId, identity,
  accountDay, rewardOf, validateConfig, solveWafChallenge, releaseLease, readJson,
  writeJsonAtomic, runMagpie, siteJson, fetchBalance, listTokens, readTokenKey, revealKeys, findProvider, syncKey, setProviderKey, adoptCreatedTempProvider, liveProvider, hubOf,
  fetchTempQuota,
  checkin,
  checkinStatus,
  manualCheckin,
  refreshOne,
  pollAccountCheckins,
  classifyFailure,
  outcomeOf,
  recordCheckin,
  applyTempQuota,
  releaseTempQuotaProvider,
  releaseTempQuotaProviderLocked,
  parseProviderState,
  tick,
  runOnceLocked,
  acquireLease,
  addSiteIds,
  readySites,
  createHostRelistQueue,
  pathsOf,
};
