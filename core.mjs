import { createHash } from 'node:crypto';

export const IDENT_RE = /^(?!(?:constructor|prototype|__proto__|tostring|valueof|hasownproperty|isprototypeof|propertyisenumerable)$)[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/i;
const TOKEN_RE = /^[^\s\x00-\x1f\x7f]{1,4096}$/;
const USER_ID_RE = /^[0-9]{1,20}$/;

export function assertProviderId(value) {
  if (!IDENT_RE.test(String(value ?? ''))) throw new Error('invalid provider id');
  return String(value);
}

// A model key is either bare or sk- prefixed. Normalization is idempotent:
// the stored sk- form must stay inside the same alphabet and length bound.
export function modelKey(value, management) {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9_-]{8,512}$/.test(value)) return null;
  const raw = value.replace(/^sk-/, '');
  if (!raw || /^(?:sk-|nap_)/i.test(raw) || raw === management?.replace(/^sk-/, '')) return null;
  const key = `sk-${raw}`;
  return /^[a-zA-Z0-9_-]{8,512}$/.test(key) ? key : null;
}

function validTimeZone(value, label) {
  try { new Intl.DateTimeFormat('en-CA', { timeZone: value }).format(new Date(0)); }
  catch { throw new Error(`invalid ${label}`); }
}

export function siteBase(account) {
  let url;
  try { url = new URL(String(account?.siteUrl)); } catch { throw new Error('invalid site URL'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) throw new Error('invalid site URL');
  url.pathname = url.pathname.replace(/\/+$/, '').replace(/\/v1$/i, '') || '/';
  return url.toString().replace(/\/$/, '');
}

// The check-in flow may live on a different origin than the API (for example a
// dedicated check-in site). An empty value keeps the API site for compatibility.
export function checkinBase(account) {
  const value = account?.checkinSite;
  if (value === undefined || value === null || value === '') return siteBase(account);
  try { return siteBase({ siteUrl: value }); } catch { throw new Error('invalid check-in site URL'); }
}

export function endpointBase(value, label, allowHttpLocal = false) {
  let url;
  try { url = new URL(String(value)); } catch { throw new Error(`invalid ${label}`); }
  const loopback = /^(localhost|127\.0\.0\.1|\[::1\])$/i.test(url.hostname);
  // Single-label hostnames only resolve on the local network / Docker DNS.
  const localService = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(url.hostname);
  if ((url.protocol !== 'https:' && !(allowHttpLocal && url.protocol === 'http:' && (loopback || localService)))
    || url.username || url.password || url.search || url.hash) throw new Error(`invalid ${label}`);
  return url.toString().replace(/\/+$/, '');
}

// 账号密码是否都配置齐（续期能否尝试的唯一依据）。
export const loginConfigured = account =>
  typeof account?.checkinUsername === 'string' && account.checkinUsername.trim() !== ''
  && typeof account?.checkinPassword === 'string' && account.checkinPassword.trim() !== '';

function assertProxy(proxy, pid) {
  if (proxy === undefined || proxy === null || proxy === '') return;
  let url;
  try { url = new URL(String(proxy)); } catch { throw new Error(`invalid proxy URL for ${pid}`); }
  if (!/^https?:$/.test(url.protocol) || !url.hostname) throw new Error(`invalid proxy URL for ${pid}`);
}

// 签到凭据（cookie / 账号密码）只接受可打印 ASCII，换行会污染请求头或表单。
// 返回该字段是否已配置；配置了但非法时抛错。
function hasCheckinText(value, label, pid) {
  if (value === undefined || value === null || value === '') return false;
  if (typeof value !== 'string' || !value.trim() || value.length > 4096 || !/^[\u0020-\u007e]+$/.test(value)) {
    throw new Error(`invalid ${label} for ${pid}`);
  }
  return true;
}

export function validateConfig(cfg, { allowMissingCheckinCredentials = false } = {}) {
  if (!cfg || typeof cfg !== 'object' || Array.isArray(cfg)) throw new Error('invalid configuration');
  const accounts = Array.isArray(cfg.accounts) ? cfg.accounts : [];
  if (!Array.isArray(cfg.accounts)) throw new Error('accounts must be an array');
  if (cfg.directSites !== undefined && !Array.isArray(cfg.directSites)) throw new Error('invalid direct sites');
  const directIds = new Set();
  const directUrls = new Set();
  for (const site of cfg.directSites ?? []) {
    if (!site || typeof site !== 'object' || Object.keys(site).some(k => !['providerId', 'name', 'siteUrl', 'enabled', 'routeEnabled', 'proxy'].includes(k)) ||
        // `newapi` is the legacy alias for a configured account; `newapi-add`
        // is the login sentinel. Neither may be claimed by a config-only site.
        !/^[a-z0-9][a-z0-9-]{0,127}$/.test(assertProviderId(site.providerId)) ||
        site.providerId === 'newapi-add' || site.providerId === 'newapi' ||
        typeof site.siteUrl !== 'string' || siteBase(site) !== site.siteUrl ||
        typeof site.name !== 'string' || !site.name.trim() || site.name.length > 120 || /[\p{Cc}\p{Cf}]/u.test(site.name) ||
        directIds.has(site.providerId) || directUrls.has(site.siteUrl)) throw new Error('invalid direct site');
    for (const key of ['enabled', 'routeEnabled']) {
      if (site[key] !== undefined && typeof site[key] !== 'boolean') throw new Error(`invalid ${key} for ${site.providerId}`);
    }
    assertProxy(site.proxy, site.providerId);
    directIds.add(site.providerId);
    directUrls.add(site.siteUrl);
  }
  if (cfg.schedule !== undefined) {
    if (!cfg.schedule || typeof cfg.schedule !== 'object' || Array.isArray(cfg.schedule)) throw new Error('invalid schedule');
    if (cfg.schedule.time !== undefined && !/^([01]\d|2[0-3]):[0-5]\d$/.test(String(cfg.schedule.time))) throw new Error('invalid schedule time');
    if (cfg.schedule.timeZone !== undefined) validTimeZone(cfg.schedule.timeZone, 'schedule time zone');
  }
  if (cfg.solver?.baseUrl) endpointBase(cfg.solver.baseUrl, 'solver URL', true);
  if (cfg.solver?.apiKey !== undefined && cfg.solver.apiKey !== null && cfg.solver.apiKey !== ''
    && (typeof cfg.solver.apiKey !== 'string' || !TOKEN_RE.test(cfg.solver.apiKey))) throw new Error('invalid solver key');
  const seen = new Set(directIds);
  for (const account of accounts) {
    if (!account || typeof account !== 'object' || Array.isArray(account)) throw new Error('invalid account');
    const pid = assertProviderId(account.providerId);
    const effectiveId = account.nativeProviderId == null ? pid : assertProviderId(account.nativeProviderId);
    if (seen.has(pid) || seen.has(effectiveId) || directIds.has(pid) || directIds.has(effectiveId) || directUrls.has(siteBase(account))) {
      throw new Error(`duplicate provider id: ${pid}`);
    }
    seen.add(pid);
    seen.add(effectiveId);
    siteBase(account);
    if (account.checkinSite !== undefined && account.checkinSite !== null && account.checkinSite !== '') {
      if (typeof account.checkinSite !== 'string') throw new Error(`invalid check-in site URL for ${pid}`);
      try { siteBase({ siteUrl: account.checkinSite }); } catch { throw new Error(`invalid check-in site URL for ${pid}`); }
    }
    const checkinFormat = account.checkinFormat ?? 'standard';
    if (checkinFormat !== '' && checkinFormat !== 'standard' && checkinFormat !== 'quest') {
      throw new Error(`invalid check-in format for ${pid}`);
    }
    const hasCookie = hasCheckinText(account.checkinCookie, 'check-in cookie', pid);
    const hasLoginUser = hasCheckinText(account.checkinUsername, 'check-in login username', pid);
    const hasLoginPassword = hasCheckinText(account.checkinPassword, 'check-in login password', pid);
    if (hasLoginUser !== hasLoginPassword) {
      throw new Error(`check-in login username and password must be set together (${pid})`);
    }
    const hasLogin = loginConfigured(account);
    if (checkinFormat === 'quest' && !hasCookie && !hasLogin && !allowMissingCheckinCredentials) {
      throw new Error(`check-in cookie is required for the quest check-in format (${pid})`);
    }
    if (checkinFormat !== 'quest' && (hasLogin || hasCookie)) {
      throw new Error(hasLogin
        ? `check-in login credentials require the quest check-in format (${pid})`
        : `check-in cookie requires the quest check-in format (${pid})`);
    }
    if (typeof account.userId !== 'string' && typeof account.userId !== 'number') throw new Error(`invalid user id for ${pid}`);
    if (!USER_ID_RE.test(String(account.userId ?? ''))) throw new Error(`invalid user id for ${pid}`);
    if (typeof account.accessToken !== 'string' || !TOKEN_RE.test(account.accessToken)) throw new Error(`invalid access token for ${pid}`);
    if (account.apiKey !== undefined && account.apiKey !== null && account.apiKey !== ''
      && !modelKey(account.apiKey, account.accessToken)) throw new Error(`invalid API key for ${pid}`);
    if (account.tokenId !== undefined && !/^[A-Za-z0-9_-]{1,128}$/.test(String(account.tokenId))) throw new Error(`invalid token id for ${pid}`);
    for (const key of ['enabled', 'checkinEnabled', 'routeEnabled', 'tempQuota', 'noticeEnabled']) {
      if (account[key] !== undefined && typeof account[key] !== 'boolean') throw new Error(`invalid ${key} for ${pid}`);
    }
    assertProxy(account.proxy, pid);
    if (account.checkinTime !== undefined && account.checkinTime !== null && !/^([01]\d|2[0-3]):[0-5]\d$/.test(String(account.checkinTime))) throw new Error(`invalid checkin time for ${pid}`);
    if (account.checkinTimeZone !== undefined) validTimeZone(account.checkinTimeZone, `check-in time zone for ${pid}`);
    for (const key of ['tempQuotaMinUsd', 'quotaPerUsd']) {
      if (account[key] !== undefined && (typeof account[key] !== 'number' || !Number.isFinite(account[key]) || account[key] < (key === 'quotaPerUsd' ? Number.MIN_VALUE : 0))) throw new Error(`invalid ${key} for ${pid}`);
    }
    if (account.name !== undefined && (typeof account.name !== 'string' || !account.name.trim() || account.name.length > 120)) throw new Error(`invalid name for ${pid}`);
  }
  return accounts;
}

export function accountDay(account, cfg, now = new Date()) {
  const zone = account?.checkinTimeZone || cfg?.schedule?.timeZone || 'Asia/Shanghai';
  return new Intl.DateTimeFormat('en-CA', { timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit' }).format(now);
}

function validRecord(available, expiresAt, now) {
  if (!Number.isFinite(available) || available < 0) throw new Error('invalid temporary quota amount');
  if (available > 0 && (!Number.isFinite(expiresAt) || expiresAt <= 0)) throw new Error('invalid temporary quota expiry');
  return { available, expires_at: expiresAt, live: available > 0 && expiresAt * 1000 > now };
}

export function summarizeGrants(grants, now = Date.now()) {
  if (!grants || typeof grants !== 'object' || Array.isArray(grants)) throw new Error('invalid grants available');
  const rows = Array.isArray(grants.records) ? grants.records.map((r) => validRecord(
    Number.isFinite(r?.available) ? r.available : r?.quota,
    r?.expires_at,
    now,
  )) : [];
  const aggregate = Number.isFinite(grants.available) ? grants.available : grants.quota;
  if (!Number.isFinite(aggregate) || aggregate < 0 || (aggregate > 0 && rows.length === 0)) throw new Error('invalid grants records');
  const live = rows.filter((r) => r.live).sort((a, b) => a.expires_at - b.expires_at);
  const available = Math.min(aggregate, live.reduce((sum, r) => sum + r.available, 0));
  const firstExpiry = live[0]?.expires_at;
  const expiringAvailable = Math.min(available, live.filter((r) => r.expires_at === firstExpiry).reduce((sum, r) => sum + r.available, 0));
  return { available, expiringAvailable, expiresAt: available > 0 ? new Date(firstExpiry * 1000).toISOString() : null, source: 'grants', hasGrants: true };
}

export function summarizeBonus(data, now = Date.now()) {
  const recognized = Object.hasOwn(data ?? {}, 'active_bonus') || Object.hasOwn(data ?? {}, 'latest_bonus') || Object.hasOwn(data ?? {}, 'bonus_setting');
  if (!recognized) return null;
  const bonus = data?.active_bonus ?? data?.latest_bonus;
  if (!bonus || bonus.status !== 'active') return { available: 0, expiringAvailable: 0, expiresAt: null, source: 'bonus', hasGrants: true };
  const available = Number.isFinite(bonus.remaining_amount) ? bonus.remaining_amount : bonus.amount;
  const expiry = bonus.expire_at;
  const record = validRecord(available, expiry, now);
  if (!record.live) return { available: 0, expiringAvailable: 0, expiresAt: null, source: 'bonus', hasGrants: true };
  return { available: record.available, expiringAvailable: record.available, expiresAt: new Date(expiry * 1000).toISOString(), source: 'bonus', hasGrants: true };
}

export function noticeKey(content) {
  return createHash('sha256').update(String(content)).digest('hex');
}

// Third-party challenge pages are untrusted executable code. We deliberately
// do not evaluate them in-process; return empty and let the caller report it.
export function solveWafChallenge() { return ''; }

// 所有出站请求共用一套超时语义：外部 signal 与固定超时合并。
export const HTTP_TIMEOUT_MS = 30000;

export function timeoutSignal(signal, timeoutMs = HTTP_TIMEOUT_MS) {
  return signal ? AbortSignal.any([signal, AbortSignal.timeout(timeoutMs)]) : AbortSignal.timeout(timeoutMs);
}

// 表单体（application/x-www-form-urlencoded），与浏览器提交的编码一致。
export function formBody(params) {
  return Object.entries(params).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join('&');
}
