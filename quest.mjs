// 网页表单签到（checkinFormat: "quest"）：签到不在 API 上，而在同源页面的一个
// 服务端渲染表单里。GET {checkinBase}/quest/：今日已签时页面写「已签 … 明天
// 零点」；未签时出现 form#checkin 和 Cloudflare Turnstile 小组件，把 token
// 填进隐藏字段 cf-turnstile-response 再 POST 就会跳回已签页面。登录会话放在
// checkinCookie，只随签到站（checkinBase）的 quest 请求发送；会话过期时用
// checkinUsername/checkinPassword 重新登录站点（Turnstile 复用 solver），把新
// cookie 写回 accounts.json 后重试一次。
import { checkinBase, formBody, loginConfigured, timeoutSignal } from './core.mjs';

// 宿主能力由 index.mjs 注入：本模块不碰调度、账本或 magpie CLI。
export function createQuest(io) {
  const { UA, httpJson, outcomeOf, sitekeyOf, solveTurnstile, solverFailureOutcome, readJson, writeJsonAtomic, validateConfig, log } = io;

  const QUEST_PAGE = '/quest/';

  function questHeaders(account) {
    return { 'User-Agent': UA, Accept: 'text/html,application/xhtml+xml', Cookie: account.checkinCookie };
  }

  function questOrigin(account) {
    return new URL(checkinBase(account)).origin;
  }

  // 每个 quest 请求都过这道检查：只允许签到站同源，且必须带着签到 cookie。
  function questUrl(account, url) {
    if (typeof account.checkinCookie !== 'string' || !account.checkinCookie.trim()) throw new Error('missing check-in cookie');
    const parsed = new URL(url);
    if (parsed.origin !== questOrigin(account) || parsed.username || parsed.password) throw new Error('check-in URL outside the check-in site');
    return parsed.toString();
  }

  async function questFetch(account, url, opts = {}) {
    const target = questUrl(account, url);
    const res = await fetch(target, {
      method: opts.method ?? 'GET',
      headers: { ...questHeaders(account), ...(opts.headers ?? {}) },
      body: opts.body,
      signal: timeoutSignal(opts.signal),
      redirect: 'manual',
      ...(account.proxy ? { proxy: account.proxy } : {}),
    });
    const text = await res.text();
    return { status: res.status, location: res.headers.get('Location') ?? null, text };
  }

  // 页面可见文字：去掉脚本/样式/模板/注释与标签，属性里的字不算。
  function questText(html) {
    return String(html ?? '')
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<template[\s\S]*?<\/template>/gi, ' ')
      .replace(/<!--[\s\S]*?-->/g, ' ')
      .replace(/<[^>]*>/g, ' ')
      .replace(/&nbsp;/gi, ' ')
      .replace(/&amp;/gi, '&')
      .replace(/\s+/g, ' ');
  }

  // 已签页面的文案：「已签 $x.x 明天零点(北京时间)再来」；两个词必须同时出现。
  function questSigned(html) {
    const text = questText(html);
    if (!text.includes('已签') || !text.includes('明天零点')) return null;
    const m = text.match(/已签\s*(?:的奖励)?\s*[,，:：]?\s*\$\s*([0-9]+(?:\.[0-9]+)?)/);
    const usd = m ? Number(m[1]) : null;
    return { usd: Number.isFinite(usd) ? usd : null };
  }

  function questEntity(value) {
    return String(value ?? '')
      .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
      .replace(/&#([0-9]+);/g, (_, d) => String.fromCodePoint(Number(d)))
      .replace(/&quot;/gi, '"').replace(/&apos;|&#39;/gi, "'")
      .replace(/&lt;/gi, '<').replace(/&gt;/gi, '>').replace(/&amp;/gi, '&');
  }

  // 标签里的属性值：双引号/单引号/不带引号都认；属性名要有空白或开头边界。
  function questAttr(tag, name) {
    const re = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>\`]+))`, 'i');
    const m = re.exec(String(tag ?? ''));
    if (!m) return null;
    return questEntity(m[1] ?? m[2] ?? m[3] ?? '');
  }

  // 取 form#checkin 的 action、隐藏字段与表单内的 Turnstile sitekey；表单随页面渲染，字段不写死。
  function questForm(html) {
    const text = String(html ?? '');
    const tagRe = /<form\b[^>]*>/gi;
    let m;
    while ((m = tagRe.exec(text))) {
      const tag = m[0];
      if (questAttr(tag, 'id') !== 'checkin') continue;
      const rest = text.slice(m.index + tag.length);
      const close = /<\/form\s*>/i.exec(rest);
      const inner = close ? rest.slice(0, close.index) : rest;
      const fields = Object.create(null);
      const inputRe = /<input\b[^>]*>/gi;
      let input;
      while ((input = inputRe.exec(inner))) {
        const name = questAttr(input[0], 'name');
        if (!name) continue;
        fields[name] = questAttr(input[0], 'value') ?? '';
      }
      const sitekey = questAttr(inner, 'data-sitekey');
      return { action: questAttr(tag, 'action') ?? '', fields, sitekey };
    }
    return null;
  }

  // 页面金额是美元；换算成站点额度，与标准签到的 rewardQuota 同单位。
  function questReward(account, usd) {
    return Number.isFinite(usd) ? Math.round(usd * (account.quotaPerUsd ?? 500000)) : null;
  }

  function questLoginWall(html) {
    return /(?:^|\s)id\s*=\s*(?:"site-login"|'site-login'|site-login)(?=[\s>]|$)/i.test(String(html ?? ''));
  }

  function uncertainSubmission(message) {
    return outcomeOf('pending', 'verify-pending',
      `签到提交结果未确认；${message}。下次自动重试会先只读核对状态，不会直接重复提交`);
  }

  async function questCheckinOnce(account, solver, opts = {}) {
    const base = checkinBase(account);
    const pageUrl = base + QUEST_PAGE;
    const origin = questOrigin(account);
    let page;
    try { page = await questFetch(account, pageUrl, { signal: opts.signal }); }
    catch { return outcomeOf('error', 'network', '签到页请求未完成，请先检查站点记录'); }
    if (page.status === 401) return outcomeOf('error', 'login', '签到会话失效，需要更新 check-in cookie');
    if (page.status === 403 || page.status === 429) return outcomeOf('captcha', 'verify', '签到页拒绝了访问，请到站点手动签到');
    if (page.status >= 300 && page.status < 400) return outcomeOf('error', 'login', '签到页跳转了，登录会话可能已失效，需要更新 check-in cookie');
    if (page.status < 200 || page.status >= 300) return outcomeOf('error', 'error', `签到页返回 http ${page.status}`);
    const html = page.text;
    const signedBefore = questSigned(html);
    if (signedBefore) return outcomeOf('already', 'already', '今日已签到', questReward(account, signedBefore.usd));
    const form = questForm(html);
    if (!form) {
      if (questLoginWall(html)) return outcomeOf('error', 'login', '签到页未登录，需要更新 check-in cookie');
      return outcomeOf('error', 'shape', '签到页没有签到表单，未提交');
    }
    if (opts.readOnly) return outcomeOf('pending', 'not-signed', '今日未签到');
    let actionUrl;
    try { actionUrl = new URL(form.action.trim() || pageUrl, pageUrl).toString(); }
    catch { return outcomeOf('error', 'shape', '签到表单地址无效，未提交'); }
    if (new URL(actionUrl).origin !== origin) return outcomeOf('error', 'shape', '签到表单不在签到站点，未提交');
    const sitekey = form.sitekey;
    if (!sitekey) return outcomeOf('captcha', 'verify', '签到页没有 Turnstile sitekey，请到站点手动签到');
    if (!solver?.enabled || !solver.baseUrl) return outcomeOf('captcha', 'verify', '站点要求 Turnstile，但未配置求解器，请到站点手动签到');
    const solved = await solveTurnstile(solver, pageUrl, sitekey, opts.signal);
    if (!solved.token) return solverFailureOutcome(solved.failure);
    const token = solved.token;
    const body = formBody({ ...form.fields, 'cf-turnstile-response': token });
    const postHeaders = { 'Content-Type': 'application/x-www-form-urlencoded', Origin: origin, Referer: pageUrl };
    let res;
    try {
      res = await questFetch(account, actionUrl, { method: 'POST', body, headers: postHeaders, signal: opts.signal });
    } catch { return uncertainSubmission('签到请求中断'); }
    if (res.status === 401) return uncertainSubmission('签到提交后返回 401，结果未能确认');
    if (res.status === 403) return outcomeOf('captcha', 'site-rejected', 'Turnstile token 已提交，但站点仍拒绝本次签到，请手动核对');
    if (res.status === 429) return outcomeOf('captcha', 'verify', '签到页拒绝了本次提交，请到站点手动签到');
    if (!(res.status >= 200 && res.status < 400)) {
      return res.status >= 500
        ? uncertainSubmission(`签到站返回 http ${res.status}`)
        : outcomeOf('error', 'error', `签到请求返回 http ${res.status}`);
    }
    let after = res;
    for (let hop = 0; hop < 2 && after.status >= 300 && after.status < 400 && after.location; hop += 1) {
      let next;
      try { next = new URL(after.location, actionUrl).toString(); } catch { next = null; }
      if (!next || new URL(next).origin !== origin) return uncertainSubmission('签到后跳转目标无法核对');
      if (after.status === 307 || after.status === 308) {
        return uncertainSubmission(`签到已提交，站点要求 ${after.status} 重发 POST；为避免重复领取未自动重发`);
      }
      try {
        after = await questFetch(account, next, { signal: opts.signal });
      } catch { return uncertainSubmission('签到已提交，但确认页请求中断'); }
    }
    if (after.status >= 300 && after.status < 400) return uncertainSubmission(`签到已提交，但确认页仍在跳转（http ${after.status}）`);
    if (after.status >= 200 && after.status < 300) {
      const signedAfter = questSigned(after.text);
      if (signedAfter) return outcomeOf('success', 'success', '签到成功', questReward(account, signedAfter.usd));
      if (questLoginWall(after.text)) return uncertainSubmission('签到已提交，但确认页回到了登录页面');
      return uncertainSubmission('已收到签到响应，但页面没有明确显示完成状态');
    }
    return uncertainSubmission(`确认页返回 http ${after.status}`);
  }

  // ---------------------------------------------------------------------------
  // quest 会话续期：cookie 过期（登录墙/401/跳转）时，用账号密码重新登录站点，
  // 再用面板 access_token 换一张新的 quest cookie，写回 accounts.json 后重试一次。
  // 密码只发给签到站同源的 /api/user/login；Turnstile 复用 solver。
  // ---------------------------------------------------------------------------
  // site-login 可能同时下发「清旧 + 设新」多条 Set-Cookie：只接受可用的 quest 值。
  // 空值、Max-Age<=0、已过期的一律丢弃；Path=/quest 的优先。
  function questCookieFrom(res) {
    if (res.status < 200 || res.status >= 400) return null;
    const lines = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [res.headers.get('set-cookie') ?? ''];
    const candidates = lines.flatMap(line => String(line).split(/,(?=[^;,=\s]+=)/))
      .map(raw => {
        const [pairPart, ...attrs] = String(raw).split(';');
        const pair = pairPart.trim();
        if (!pair.startsWith('quest=') || pair === 'quest=') return null;
        const lower = attrs.map(a => a.trim().toLowerCase());
        if (lower.some(a => a.startsWith('max-age=') && Number(a.slice(8)) <= 0)) return null;
        const expires = lower.find(a => a.startsWith('expires='));
        const at = expires ? Date.parse(expires.slice(8)) : NaN;
        if (Number.isFinite(at) && at <= Date.now()) return null;
        const scoped = lower.some(a => a === 'path=/quest' || a === 'path=/quest/');
        return { pair, rank: scoped ? 0 : 1 };
      })
      .filter(Boolean)
      .sort((a, b) => a.rank - b.rank);
    if (!candidates.length) return null;
    const cookie = `${candidates[0].pair}; new_api_has_session=1`;
    return /^[\u0020-\u007e]{1,4096}$/.test(cookie) ? cookie : null;
  }

  async function questRelogin(account, solver, opts = {}) {
    if (!loginConfigured(account)) return null;
    const base = checkinBase(account);
    const origin = questOrigin(account);
    let sitekey = null;
    try { sitekey = await sitekeyOf(account, opts.signal); } catch { sitekey = null; }
    let token = '';
    if (sitekey) {
      if (!solver?.enabled || !solver.baseUrl) return null;
      const solved = await solveTurnstile(solver, `${base}/`, sitekey, opts.signal);
      if (!solved.token) return { failure: solverFailureOutcome(solved.failure) };
      token = solved.token;
    }
    let login;
    try {
      login = await httpJson(`${base}/api/user/login${token ? `?turnstile=${encodeURIComponent(token)}` : ''}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: origin, Referer: `${origin}/sign-in` },
        body: { username: account.checkinUsername.trim(), password: account.checkinPassword },
        signal: opts.signal,
        ...(account.proxy ? { proxy: account.proxy } : {}),
      });
    } catch { return null; }
    if (login.status < 200 || login.status >= 300 || login.data?.success !== true) return null;
    const access = login.data?.data?.access_token;
    if (typeof access !== 'string' || !access) return null;
    let res;
    try {
      res = await fetch(`${base}/quest/site-login`, {
        method: 'POST',
        headers: { 'User-Agent': UA, 'Content-Type': 'application/x-www-form-urlencoded', Origin: origin, Referer: `${base}/quest/` },
        body: formBody({ token: access }),
        redirect: 'manual',
        signal: timeoutSignal(opts.signal),
        ...(account.proxy ? { proxy: account.proxy } : {}),
      });
    } catch { return null; }
    return questCookieFrom(res);
  }

  // Callers already hold the scheduler lease (same lock as hub.mutate), so this
  // read-modify-write of accounts.json cannot race another configuration update.
  async function saveQuestCookie(paths, providerId, cookie) {
    if (!paths?.accounts) return false;
    try {
      const cfg = await readJson(paths.accounts, null);
      const site = cfg?.accounts?.find(a => a?.providerId === providerId);
      if (!site || site.checkinFormat !== 'quest') return false;
      site.checkinCookie = cookie;
      validateConfig(cfg);
      await writeJsonAtomic(paths.accounts, cfg);
      return true;
    } catch { return false; }
  }

  async function questCheckin(account, solver, opts = {}) {
    const hasCookie = typeof account.checkinCookie === 'string' && account.checkinCookie.trim() !== '';
    if (opts.readOnly) {
      if (!hasCookie) return outcomeOf('error', 'login', '签到会话缺失，需要更新 check-in cookie');
      return questCheckinOnce(account, solver, opts);
    }
    const attempt = cookie => questCheckinOnce(cookie ? { ...account, checkinCookie: cookie } : account, solver, opts);
    const persist = async (cookie) => {
      if (!opts.paths) return;
      const saved = await saveQuestCookie(opts.paths, account.providerId, cookie);
      if (!saved) log(`${account.name ?? account.providerId}: 新的 quest cookie 未写回 accounts.json`);
    };
    if (!hasCookie && loginConfigured(account)) {
      const login = await questRelogin(account, solver, opts);
      if (login?.failure) return login.failure;
      if (!login) return outcomeOf('error', 'login', '签到会话缺失，自动登录未成功，请到站点手动签到');
      await persist(login);
      // A freshly issued session must not trigger a second login in the same run.
      return attempt(login);
    }
    const outcome = await attempt();
    if (outcome.code !== 'login' || !loginConfigured(account)) return outcome;
    const login = await questRelogin(account, solver, opts);
    if (login?.failure) return login.failure;
    if (!login) return outcome;
    await persist(login);
    return attempt(login);
  }

  return { checkin: questCheckin };
}
