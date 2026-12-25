import { pollNotices as runNotices } from './notices.mjs';
import { mkdir, open, readFile, rename, stat, unlink } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { dirname, join } from 'node:path';
import { accountDay, assertProviderId, checkinBase, noticeKey, siteBase, validateConfig } from './core.mjs';
import { manualOnly, siteAssignments, siteProviderId, SOURCE } from './accounts.mjs';
import { ownedEnabledTokens, validAT } from './login.mjs';

const EDITABLE = new Set(['name', 'accessToken', 'apiKey', 'enabled', 'checkinEnabled', 'checkinSite', 'checkinFormat', 'checkinCookie', 'checkinUsername', 'checkinPassword', 'routeEnabled', 'noticeEnabled', 'checkinTime', 'checkinTimeZone', 'tempQuota', 'tempQuotaMinUsd', 'quotaPerUsd', 'proxy', 'tokenId']);
const SITE_FIELDS = new Set(['providerId', 'siteUrl', 'userId', ...EDITABLE]);
const has = (o, key) => Object.hasOwn(o ?? {}, key);
const cleanKey = key => {
  if (typeof key !== 'string' || !/^[A-Za-z0-9_-]{8,512}$/.test(key) || /^nap_/i.test(key) || key.includes('*')) return null;
  const normalized = key.startsWith('sk-') ? key : `sk-${key}`;
  return /^[A-Za-z0-9_-]{8,512}$/.test(normalized) ? normalized : null;
};
const DIRECT_EDITABLE = new Set(['name', 'enabled', 'routeEnabled', 'proxy']);
const normalizedSiteKey = value => cleanKey(value) || (typeof value === 'string' && /^nap_[^\s]{1,4096}$/i.test(value) ? value : null);
const magpieId = value => /^[a-z0-9][a-z0-9-]{0,127}$/.test(String(value ?? ''));
const OWN_PLUGIN_SPEC = /^github:wyf9661\/magpie-newapi(?:-checkin)?(?:#[A-Za-z0-9._/-]+)?$/i;
export const ownPluginSpec = spec => OWN_PLUGIN_SPEC.test(String(spec ?? ''));
export const idsIn = (doc, field) => {
  const value = doc?.[field];
  if (Array.isArray(value)) return value.map(item => typeof item === 'string' ? item : item?.id).filter(id => typeof id === 'string');
  return value && typeof value === 'object' ? Object.keys(value) : [];
};

export const pluginItems = doc => {
  if (Array.isArray(doc)) return doc.map(value => value && typeof value === 'object' && !Array.isArray(value)
    ? { ...value, _registryIds: [value.id].filter(id => typeof id === 'string') } : value);
  if (!doc || typeof doc !== 'object') return [];
  return Object.entries(doc).map(([key, value]) => {
    const ids = [key, value && typeof value === 'object' && !Array.isArray(value) ? value.id : undefined]
      .filter(id => typeof id === 'string');
    return value && typeof value === 'object' && !Array.isArray(value)
      ? { ...value, id: value.id ?? key, _registryIds: [...new Set(ids)] }
      : { id: key, _registryIds: [key] };
  });
};

export const pluginItemIds = item => [...new Set([
  ...(Array.isArray(item?._registryIds) ? item._registryIds : []),
  typeof item?.id === 'string' ? item.id : undefined,
].filter(id => typeof id === 'string'))];

function normalizeCheckinSite(value) {
  if (value === undefined || value === null || value === '') return '';
  if (typeof value !== 'string') throw new Error('invalid check-in site URL');
  const text = value.trim();
  if (!text) return '';
  try { return siteBase({ siteUrl: text }); } catch { throw new Error('invalid check-in site URL'); }
}

function normalizeCheckinFormat(value) {
  if (value === undefined || value === null || value === '' || value === 'standard') return '';
  if (value === 'quest') return 'quest';
  throw new Error('invalid check-in format');
}

// 可选字符串字段：空值统一归一成 ''（调用方据此删除该字段）。
function normalizeOptionalText(value, label, { trim = true } = {}) {
  if (value === undefined || value === null || value === '') return '';
  if (typeof value !== 'string') throw new Error(`invalid ${label}`);
  return trim ? value.trim() : value;
}

const normalizeCheckinCookie = value => normalizeOptionalText(value, 'check-in cookie');
const normalizeCheckinUsername = value => normalizeOptionalText(value, 'check-in username');
// 密码不 trim：前后空格可能是密码的一部分。
const normalizeCheckinPassword = value => normalizeOptionalText(value, 'check-in password', { trim: false });

function validateAddInput(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(k => !SITE_FIELDS.has(k))) throw new Error('unsupported site fields');
  const providerId = assertProviderId(input.providerId);
  if (!magpieId(providerId) || providerId === 'newapi-add') throw new Error('provider id is reserved or invalid');
  if (typeof input.name !== 'undefined' && (typeof input.name !== 'string' || !input.name.trim() || input.name.length > 120 || /[\x00-\x1f\x7f]/.test(input.name))) throw new Error('invalid site name');
  if (typeof input.siteUrl !== 'string') throw new Error('invalid site URL');
  const siteUrl = siteBase(input);
  if (!validAT(input.accessToken)) throw new Error('accessToken must be a management AT, not a model key');
  if (!/^[1-9][0-9]{0,19}$/.test(String(input.userId ?? ''))) throw new Error('invalid user id');
  if (input.tokenId !== undefined && !/^[A-Za-z0-9_-]{1,128}$/.test(String(input.tokenId))) throw new Error('invalid token id');
  const { checkinSite: rawCheckinSite, checkinFormat: rawCheckinFormat, checkinCookie: rawCheckinCookie, checkinUsername: rawCheckinUsername, checkinPassword: rawCheckinPassword, ...rest } = input;
  const checkinSite = normalizeCheckinSite(rawCheckinSite);
  const checkinFormat = normalizeCheckinFormat(rawCheckinFormat);
  const checkinCookie = normalizeCheckinCookie(rawCheckinCookie);
  const checkinUsername = normalizeCheckinUsername(rawCheckinUsername);
  const checkinPassword = normalizeCheckinPassword(rawCheckinPassword);
  return { ...rest, providerId, siteUrl, userId: String(input.userId), ...(checkinSite ? { checkinSite } : {}),
    ...(checkinFormat ? { checkinFormat } : {}), ...(checkinCookie ? { checkinCookie } : {}),
    ...(checkinUsername ? { checkinUsername } : {}), ...(checkinPassword ? { checkinPassword } : {}) };
}

const ROUTES = ['chat', 'responses', 'anthropic', 'gemini', 'decide', 'mediaURL', 'modelsURL'];

// A record with no route field is only the user's model picks for a signed-in
// plugin account (magpie's ownOf puts it in its picks map), not an old custom
// provider: it has nothing to bind to and no key to borrow.
export const hasRoute = provider => !!provider && ROUTES.some(key => provider[key]);

export function assertBinding(provider, account) {
  const root = siteBase(account);
  const api = `${root}/v1`;
  if (provider.account || provider.preset || provider.plugin) throw new Error('provider binding conflict');
  const routes = ROUTES;
  let routeSeen = false;
  for (const key of routes) {
    if (!provider[key]) continue;
    const value = String(provider[key]).replace(/\/+$/, '');
    if (value !== api) throw new Error('provider binding conflict');
    routeSeen = true;
  }
  const balance = String(provider.balanceURL ?? '').replace(/\/+$/, '');
  if (balance && !new Set([`${root}/api/user/self`, `${root}/api/usage/token`]).has(balance)) throw new Error('provider binding conflict');
  if (!routeSeen) throw new Error('provider binding conflict');
  const user = Object.entries(provider.headers ?? {}).find(([key]) => key.toLowerCase() === 'new-api-user')?.[1];
  if (user !== undefined && String(user) !== String(account.userId)) throw new Error('provider identity conflict');
}

async function lockAuthStore(path) {
  const lock = path + '.lock';
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const started = Date.now();
  for (;;) {
    try {
      const handle = await open(lock, 'wx', 0o600);
      await handle.close();
      return async () => { await unlink(lock).catch(() => {}); };
    } catch (error) {
      if (error.code !== 'EEXIST') throw error;
    }
    try {
      const info = await stat(lock);
      if (Date.now() - info.mtimeMs > 10000) await unlink(lock).catch(() => {});
    } catch { /* lock went away */ }
    if (Date.now() - started > 20000) throw new Error('auth store busy');
    await new Promise(resolve => setTimeout(resolve, 10));
  }
}

// Removing a site target also clears the host sign-ins bound to that site;
// otherwise plugin-auth.json keeps orphaned accounts with no site config.
async function removeSiteAuth(paths, site) {
  if (!paths.auth) return [];
  const unlock = await lockAuthStore(paths.auth);
  try {
    let raw;
    try { raw = await readFile(paths.auth, 'utf8'); }
    catch (error) { if (error.code === 'ENOENT') return []; throw error; }
    let all;
    try { all = JSON.parse(raw); } catch { throw new Error('plugin auth store unreadable'); }
    if (!all || typeof all !== 'object' || Array.isArray(all)) throw new Error('plugin auth store unreadable');
    const url = siteBase(site);
    const ids = new Set([site.providerId, siteProviderId(site)].filter(Boolean));
    const keys = Object.keys(all).filter(key => {
      const m = all[key]?.metadata;
      if (m?.source !== SOURCE) return false;
      if (m.siteUrl) {
        try { if (siteBase({ siteUrl: m.siteUrl }) === url) return true; } catch { /* invalid binding */ }
      }
      return [...ids].some(id => key === id || key.startsWith(id + '#'));
    });
    if (!keys.length) return [];
    for (const key of keys) delete all[key];
    const tmp = `${paths.auth}.${randomUUID()}.tmp`;
    const handle = await open(tmp, 'w', 0o600);
    try { await handle.writeFile(JSON.stringify(all, null, 2) + '\n'); await handle.sync(); }
    finally { await handle.close(); }
    try { await rename(tmp, paths.auth); }
    catch (error) { await unlink(tmp).catch(() => {}); throw error; }
    return keys;
  } finally { await unlock(); }
}

export function createHub(io) {
  const { paths, readJson, writeJsonAtomic, acquireLease, releaseLease, runMagpie, siteJson, fetchBalance, listTokens, revealKeys } = io;
  const registry = join(paths.base, 'providers-managed.json');
  const noticePath = join(paths.base, 'notices.json');

  async function config() { return (await readJson(paths.accounts, null)) ?? { schedule: { time: '00:05', timeZone: 'Asia/Shanghai' }, accounts: [] }; }
  async function revision() {
    try { return noticeKey(await readFile(paths.accounts, 'utf8')); }
    catch (error) { if (error.code === 'ENOENT') return 'new'; throw error; }
  }
  async function list() {
    const cfg = await config(); validateConfig(cfg);
    const state = await readJson(paths.state, { accounts: {} });
    const providers = await readJson(paths.providers, { providers: [] });
    const managed = await managedDoc();
    const sites = cfg.accounts.map(a => {
        const e = state.accounts?.[a.providerId] ?? {};
        const provider = io.findProvider(providers, a.providerId);
        return {
          providerId: a.providerId, name: a.name || a.providerId, siteUrl: siteBase(a), userId: String(a.userId),
          checkinSite: a.checkinSite ? checkinBase(a) : null,
          checkinFormat: a.checkinFormat === 'quest' ? 'quest' : null,
          checkinCookieConfigured: Boolean(a.checkinCookie),
          checkinLoginConfigured: Boolean(a.checkinUsername && a.checkinPassword),
          accessTokenConfigured: Boolean(a.accessToken), apiKeyConfigured: Boolean(a.apiKey), proxyConfigured: Boolean(a.proxy),
          enabled: a.enabled !== false, checkinEnabled: !manualOnly(a),
          routeEnabled: a.routeEnabled ?? null, noticeEnabled: a.noticeEnabled !== false,
          checkinTime: a.checkinTime ?? null, checkinTimeZone: a.checkinTimeZone || cfg.schedule?.timeZone || 'Asia/Shanghai',
          tempQuota: a.tempQuota === true, hasProvider: Boolean(provider),
          checkin: e.checkin ? { outcome: e.checkin.outcome, code: e.checkin.code, at: e.checkin.at, date: e.checkinAttempts?.date } : null,
          balance: e.balance?.balance ?? null,
          temporary: e.tempQuota ? {
            availableUsd: e.tempQuota.availableUsd ?? null, expiresAt: e.tempQuota.expiresAt ?? null,
            checkedAt: e.tempQuota.checkedAt ?? null, action: e.tempQuota.action ?? null,
            stale: e.tempQuota.stale === true || e.tempQuota.action === 'error',
          } : null,
          routing: {
            ...(e.providerSync ? { action: e.providerSync.action, code: e.providerSync.code, at: e.providerSync.at } : {}),
            ...(managed.sites?.[a.providerId] ? {
              createdByPlugin: managed.sites[a.providerId].created === true,
              pending: managed.sites[a.providerId].pending === true,
              finalizing: managed.sites[a.providerId].finalize === true,
              heldOff: managed.sites[a.providerId].holdOff === true,
              routeOff: managed.sites[a.providerId].routeOff === true,
            } : {}),
          },
        };
      });
    for (const a of cfg.directSites ?? []) {
      sites.push({
        providerId: a.providerId, name: a.name || a.providerId, siteUrl: siteBase(a),
        direct: true, enabled: a.enabled !== false, checkinEnabled: false,
        routeEnabled: a.routeEnabled ?? null, proxyConfigured: Boolean(a.proxy),
        hasProvider: Boolean(io.findProvider(providers, a.providerId)),
      });
    }
    return { revision: await revision(), enabled: cfg.enabled !== false, dryRun: cfg.dryRun === true, sites };
  }
  async function locked(operation) {
    const lease = await acquireLease(paths);
    if (!lease) throw new Error('busy: scheduler or configuration update in progress');
    try { return await operation(); } finally { await releaseLease(lease); }
  }
  async function mutate(change, expectedRevision) {
    return locked(async () => {
      if (expectedRevision && expectedRevision !== await revision()) throw new Error('configuration revision conflict');
      const cfg = await config();
      await change(cfg);
      validateConfig(cfg);
      await writeJsonAtomic(paths.accounts, cfg);
      return list();
    });
  }
  async function add(input, expectedRevision, direct = false, signal) {
    // Capture only primitive fields before waiting for the shared lock. The
    // locked callback validates and uses this snapshot, never a caller-owned
    // mutable object.
    const snapshot = input && typeof input === 'object' && !Array.isArray(input) ? { ...input } : input;
    return mutate(async cfg => {
      signal?.throwIfAborted();
      const site = direct ? snapshot : validateAddInput({ ...snapshot });
      if (direct) validateConfig({ accounts: [], directSites: [site] });
      const existing = await readJson(paths.providers, null);
      if (io.findProvider(existing, site.providerId)) throw new Error('provider id conflicts with existing provider');
      const groupIds = new Set(idsIn(existing, 'groups'));
      if (groupIds.has(site.providerId)) throw new Error('provider id conflicts with route group');
      const pluginDoc = await readJson(join(paths.base, '..', 'plugin-providers.json'), []);
      if (pluginItems(pluginDoc).some(item => pluginItemIds(item).includes(site.providerId) && !ownPluginSpec(item?.spec))) throw new Error('provider id conflicts with another plugin');
      const saved = paths.auth ? await readJson(paths.auth, {}) : {};
      if (Object.keys(saved).some(key => key === site.providerId || key.startsWith(site.providerId + '#'))) throw new Error('provider id conflicts with an existing login');
      const reserved = 'newapi-add';
      if (io.findProvider(existing, reserved) || groupIds.has(reserved) ||
          [...cfg.accounts, ...(cfg.directSites ?? [])].some(a => a.providerId === reserved) ||
          Object.keys(saved).some(key => key === reserved || key.startsWith(reserved + '#')) ||
          pluginItems(pluginDoc).some(item => pluginItemIds(item).includes(reserved) && !ownPluginSpec(item?.spec))) {
        throw new Error('reserved add-site slot is occupied');
      }
      if (cfg.accounts.length + (cfg.directSites?.length ?? 0) >= 100) throw new Error('site slots full');
      const effectiveIds = [...siteAssignments(cfg.accounts, saved), ...(cfg.directSites ?? [])].map(siteProviderId);
      if (effectiveIds.includes(site.providerId)) throw new Error('duplicate provider id');
      if ((cfg.directSites ?? []).some(a => a.siteUrl === site.siteUrl) || cfg.accounts.some(a => siteBase(a) === site.siteUrl)) throw new Error('duplicate site identity');
      signal?.throwIfAborted();
      if (direct) (cfg.directSites ??= []).push(site);
      else cfg.accounts.push({ enabled: true, checkinEnabled: true, noticeEnabled: true, ...site, nativeProvider: true });
    }, expectedRevision);
  }
  const addDirect = (site, signal) => add(site, undefined, true, signal);
  async function update(id, patch, expectedRevision) {
    assertProviderId(id);
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) throw new Error('invalid site patch');
    if (Object.keys(patch).some(k => ['providerId', 'siteUrl', 'userId'].includes(k))) throw new Error('rebind is not an ordinary update; add a new site id instead');
    if (Object.keys(patch).some(k => !EDITABLE.has(k))) throw new Error('unsupported site fields');
    const { checkinSite: rawCheckinSite, checkinFormat: rawCheckinFormat, checkinCookie: rawCheckinCookie, checkinUsername: rawCheckinUsername, checkinPassword: rawCheckinPassword, ...rest } = patch;
    const hasCheckinSite = Object.hasOwn(patch, 'checkinSite');
    const hasCheckinFormat = Object.hasOwn(patch, 'checkinFormat');
    const hasCheckinCookie = Object.hasOwn(patch, 'checkinCookie');
    const hasCheckinUsername = Object.hasOwn(patch, 'checkinUsername');
    const hasCheckinPassword = Object.hasOwn(patch, 'checkinPassword');
    const checkinSite = hasCheckinSite ? normalizeCheckinSite(rawCheckinSite) : undefined;
    const checkinFormat = hasCheckinFormat ? normalizeCheckinFormat(rawCheckinFormat) : undefined;
    const checkinCookie = hasCheckinCookie ? normalizeCheckinCookie(rawCheckinCookie) : undefined;
    const checkinUsername = hasCheckinUsername ? normalizeCheckinUsername(rawCheckinUsername) : undefined;
    const checkinPassword = hasCheckinPassword ? normalizeCheckinPassword(rawCheckinPassword) : undefined;
    return mutate(async cfg => {
      const site = cfg.accounts.find(a => a.providerId === id);
      if (!site) {
        const direct = (cfg.directSites ?? []).find(a => a.providerId === id);
        if (!direct) throw new Error('unknown site');
        if (Object.keys(patch).some(k => !DIRECT_EDITABLE.has(k))) throw new Error('unsupported site fields for direct site');
        Object.assign(direct, rest);
        return;
      }
      Object.assign(site, rest);
      if (hasCheckinSite) {
        if ((checkinSite || '') !== (site.checkinSite ?? '')) {
          delete site.checkinUsername;
          delete site.checkinPassword;
        }
        if (checkinSite) site.checkinSite = checkinSite;
        else delete site.checkinSite;
      }
      if (hasCheckinFormat) {
        if (checkinFormat) site.checkinFormat = checkinFormat;
        else delete site.checkinFormat;
        if (checkinFormat !== 'quest') {
          delete site.checkinCookie;
          delete site.checkinUsername;
          delete site.checkinPassword;
        }
      }
      if (hasCheckinCookie) {
        if (checkinCookie) site.checkinCookie = checkinCookie;
        else delete site.checkinCookie;
      }
      if (hasCheckinUsername) {
        if (checkinUsername) site.checkinUsername = checkinUsername;
        else delete site.checkinUsername;
      }
      if (hasCheckinPassword) {
        if (checkinPassword) site.checkinPassword = checkinPassword;
        else delete site.checkinPassword;
      }
    }, expectedRevision);
  }
  async function remove(id, expectedRevision) {
    assertProviderId(id);
    return mutate(async cfg => {
      const account = cfg.accounts.find(a => a.providerId === id);
      const direct = (cfg.directSites ?? []).find(a => a.providerId === id);
      if (!account && !direct) throw new Error('unknown site');
      const target = account ?? direct;
      if (account) {
        cfg.accounts = cfg.accounts.filter(a => a.providerId !== id);
        // This unregisters the management account only. A native provider, its
        // keys, routing groups, claims and history are deliberately not deleted.
      } else {
        cfg.directSites = cfg.directSites.filter(a => a.providerId !== id);
        if (!cfg.directSites.length) delete cfg.directSites;
      }
      // Remove the host sign-ins bound to the deleted site target; otherwise
      // plugin-auth.json keeps orphaned accounts with no configuration entry.
      validateConfig(cfg);
      await removeSiteAuth(paths, target);
    }, expectedRevision);
  }
  async function managedDoc() { return (await readJson(registry, { sites: {} })) ?? { sites: {} }; }
  async function saveManaged(doc) { await writeJsonAtomic(registry, doc); }
  async function providerDoc() {
    const doc = await readJson(paths.providers, null);
    if (!doc || (!Array.isArray(doc.providers) && (!doc.providers || typeof doc.providers !== 'object'))) throw new Error('providers registry unavailable');
    return doc;
  }
  async function saveKey(id, key) {
    await io.setProviderKey(id, key);
    const saved = (await runMagpie(['provider', 'keys', id])).split(/\r?\n/).map(x => cleanKey(x.trim()));
    if (!saved.includes(key)) throw new Error('provider key readback mismatch');
  }
  async function refreshModels(id) {
    const output = (await runMagpie(['provider', 'refresh', id], 45000)).replace(/\x1b\[[0-9;]*m/g, '');
    const count = output.match(/(?:^|\n)\s*(?:[✓+!]\s*)?(\d+) models? from\b/i)?.[1];
    if (count === undefined) throw new Error('provider model refresh result unreadable; provider kept off');
    if (Number(count) < 1) throw new Error('provider returned no models; provider kept off');
    return Number(count);
  }
  async function plan(account, cfg) {
    if (account.nativeProvider === true) return { action: 'native-provider' };
    if (cfg.enabled === false || cfg.dryRun || account.enabled === false || account.routeEnabled === undefined) return { action: 'unmanaged' };
    const provider = io.findProvider(await providerDoc(), account.providerId);
    if (provider) {
      try { assertBinding(provider, account); } catch { return { action: 'conflict', code: 'binding' }; }
    }
    if (account.routeEnabled === false) return { action: provider ? 'off' : 'absent', provider };
    if (!magpieId(account.providerId)) return { action: 'conflict', code: 'invalid-provider-id' };
    if (account.proxy && !provider) return { action: 'needs-proxy', code: 'management-proxy-does-not-configure-provider-proxy' };
    const identity = await fetchBalance(account);
    if (String(identity.id) !== String(account.userId)) return { action: 'conflict', code: 'identity' };
    const currentKeyText = typeof provider?.key === 'string' ? provider.key.trim() : '';
    const currentKey = cleanKey(currentKeyText);
    if (currentKeyText && !currentKey) return { action: 'conflict', code: 'existing-key-unreadable' };
    const explicitKey = account.apiKey != null && account.apiKey !== '';
    let key = cleanKey(account.apiKey);
    if (explicitKey && !key) return { action: 'conflict', code: 'explicit-key-invalid' };
    let enabledCount = 0;
    if (!key) {
      const tokens = await listTokens(account);
      const enabled = ownedEnabledTokens(account, tokens);
      enabledCount = enabled.length;
      const selected = account.tokenId !== undefined
        ? enabled.filter(t => String(t.id) === String(account.tokenId))
        : enabled;
      if (account.tokenId !== undefined && selected.length !== 1) {
        return { action: currentKey ? 'conflict' : 'needs-key', code: 'selected-token-unavailable-or-not-owned', enabledTokens: enabledCount };
      }
      if (!selected.length) {
        return { action: currentKey ? 'conflict' : 'needs-key', code: 'no-token-with-verified-user-ownership', enabledTokens: enabledCount };
      }
      const keys = await revealKeys(account, selected.map(t => t.id));
      if (currentKey && account.tokenId === undefined) {
        const matches = selected.filter(t => cleanKey(keys.get(String(t.id))) === currentKey);
        if (matches.length !== 1) return { action: 'conflict', code: 'existing-key-not-bound-to-unique-owned-token', enabledTokens: enabledCount };
        key = currentKey;
      } else if (selected.length === 1 && keys.has(String(selected[0].id))) {
        key = cleanKey(keys.get(String(selected[0].id)));
      }
    }
    if (!key || key === cleanKey(account.accessToken)) return { action: 'needs-key', code: 'ambiguous-or-unavailable', enabledTokens: enabledCount };
    if (currentKey && currentKey !== key) return { action: 'conflict', code: 'refusing-to-rebind-existing-provider-key', enabledTokens: enabledCount };
    return { action: provider ? 'sync' : 'create', key, provider, needsKeyWrite: !currentKey };
  }
  async function finalizeCreated(id, account, managed) {
    const record = managed.sites[id];
    if (!record?.created || !record.finalize) return { providerId: id, action: 'ready' };
    const provider = io.findProvider(await providerDoc(), id);
    if (!provider) throw new Error('created provider missing during finalization');
    assertBinding(provider, account);
    if (record.holdOff) return { providerId: id, action: 'held-off', code: 'explicit-ensure-required' };
    await runMagpie(['provider', 'set', id, 'list=on']);
    const modelCount = await refreshModels(id);
    if (account.tempQuota === true) {
      await io.adoptCreatedTempProvider(account, paths);
    } else {
      await runMagpie(['provider', 'on', id]);
      if ((await io.liveProvider(id, account, paths)).off) throw new Error('provider enable readback mismatch');
    }
    record.finalize = false;
    record.routeOff = false;
    record.at = new Date().toISOString();
    await saveManaged(managed);
    return { providerId: id, action: account.tempQuota ? 'created-off' : 'created-on', models: modelCount, code: account.tempQuota ? 'waiting-for-temporary-quota' : 'ready' };
  }
  async function ensureLocked(id, apply = false, explicit = false) {
    assertProviderId(id);
    const cfg = await config(); validateConfig(cfg);
    const account = cfg.accounts.find(a => a.providerId === id);
    if (!account) {
      if ((cfg.directSites ?? []).some(a => a.providerId === id)) return { providerId: id, action: 'native-provider' };
      throw new Error('unknown site');
    }
    const managed = await managedDoc(); managed.sites ??= {};
    if (managed.sites[id]?.pending) return { providerId: id, action: 'pending', code: 'inspect-native-provider-before-reconcile' };
    const result = await plan(account, cfg);
    const safe = {
      providerId: id, action: result.action,
      ...(result.code ? { code: result.code } : {}),
      ...(result.enabledTokens !== undefined ? { enabledTokens: result.enabledTokens } : {}),
    };
    if (!apply || ['unmanaged', 'native-provider', 'absent', 'conflict', 'needs-key', 'needs-proxy'].includes(result.action)) return safe;
    const previous = managed.sites[id];
    if (previous?.holdOff && !explicit) return { providerId: id, action: 'held-off', code: 'explicit-ensure-required' };
    if (previous?.holdOff && explicit) { previous.holdOff = false; await saveManaged(managed); }
    if (result.action === 'off') {
      await runMagpie(['provider', 'off', id]);
      managed.sites[id] = { ...(previous ?? {}), siteUrl: siteBase(account), userId: String(account.userId), routeOff: true, at: new Date().toISOString() };
      await saveManaged(managed);
      return { providerId: id, action: 'off' };
    }
    if (result.action === 'create') {
      if (previous?.created) return { providerId: id, action: 'absent', code: 'removed-provider-not-recreated' };
      managed.sites[id] = { siteUrl: siteBase(account), userId: String(account.userId), pending: true, at: new Date().toISOString() };
      await saveManaged(managed);
      const output = await runMagpie(['provider', 'add', account.name || id,
        `id=${id}`, `url=${siteBase(account)}/v1`, `responses=${siteBase(account)}/v1`,
        `balance=${siteBase(account)}/api/usage/token`, `header.New-Api-User=${account.userId}`, 'list=off']);
      const addLine = output.replace(/\x1b\[[0-9;]*m/g, '').split(/\r?\n/).find(line => /\badded\b/i.test(line));
      const addedId = addLine?.match(/\(([^()\s]+)\)\s*$/)?.[1];
      if (!addedId) throw new Error('provider add result unclear; inspect native providers before retrying');
      if (addedId !== id) {
        // Never switch off an unexpected provider based only on CLI text. Keep
        // the operation pending until an explicit reconcile can bind it to this site.
        managed.sites[id] = { siteUrl: siteBase(account), userId: String(account.userId), pending: true, unexpectedProviderId: addedId, at: new Date().toISOString() };
        await saveManaged(managed);
        return { providerId: id, action: 'pending', code: 'provider-id-race-inspect-required' };
      }
      const live = io.findProvider(await providerDoc(), id);
      if (!live) throw new Error('provider creation needs reconciliation');
      assertBinding(live, account);
      await runMagpie(['provider', 'off', id]);
      await saveKey(id, result.key);
      managed.sites[id] = { siteUrl: siteBase(account), userId: String(account.userId), created: true, pending: false, finalize: true, routeOff: true, at: new Date().toISOString() };
      await saveManaged(managed);
      return finalizeCreated(id, account, managed);
    }
    if (result.needsKeyWrite) await saveKey(id, result.key);
    if (previous?.finalize) return finalizeCreated(id, account, managed);
    if (previous?.routeOff === true) {
      if (account.tempQuota === true) {
        // An explicit route re-enable re-establishes quota ownership. The
        // provider remains off until the next fresh quota reading says on.
        await io.adoptCreatedTempProvider(account, paths);
        previous.routeOff = false;
        previous.at = new Date().toISOString();
        await saveManaged(managed);
        return { providerId: id, action: 'waiting-for-temporary-quota' };
      }
      await runMagpie(['provider', 'on', id]);
      if ((await io.liveProvider(id, account, paths)).off) throw new Error('provider enable readback mismatch');
      previous.routeOff = false;
      previous.at = new Date().toISOString();
      await saveManaged(managed);
    }
    return { providerId: id, action: result.needsKeyWrite ? 'synced' : 'ready' };
  }
  async function ensure(id, apply = false) { return locked(() => ensureLocked(id, apply, true)); }
  async function reconcile(id) {
    return locked(async () => {
      assertProviderId(id);
      const cfg = await config(); validateConfig(cfg);
      const account = cfg.accounts.find(a => a.providerId === id);
      if (!account) {
        if ((cfg.directSites ?? []).some(a => a.providerId === id)) return { providerId: id, action: 'native-provider' };
        throw new Error('unknown site');
      }
      if (account.nativeProvider === true) return { providerId: id, action: 'native-provider' };
      const providers = await providerDoc();
      const managed = await managedDoc(); managed.sites ??= {};
      const pending = managed.sites?.[id];
      if (!pending?.pending) throw new Error('no pending operation');
      let provider = io.findProvider(providers, id);
      if (!provider && pending.unexpectedProviderId) {
        const unexpected = io.findProvider(providers, pending.unexpectedProviderId);
        if (unexpected) {
          assertBinding(unexpected, account);
          pending.orphanedProviderId = pending.unexpectedProviderId;
          await saveManaged(managed);
          return { providerId: id, action: 'pending', code: 'unexpected-provider-id-inspect-before-off' };
        }
      }
      if (!provider) {
        managed.sites[id] = { siteUrl: siteBase(account), userId: String(account.userId), pending: false, retryable: true, orphanedProviderId: pending.orphanedProviderId, at: new Date().toISOString() };
        await saveManaged(managed);
        return { providerId: id, action: 'cleared-absent', code: 'retry-ensure-explicitly' };
      }
      assertBinding(provider, account);
      await runMagpie(['provider', 'off', id]);
      managed.sites[id] = { siteUrl: siteBase(account), userId: String(account.userId), pending: false, created: true, finalize: true, routeOff: true, holdOff: true, at: new Date().toISOString() };
      await saveManaged(managed);
      return { providerId: id, action: 'reconciled-off', code: 'explicit-ensure-required-to-enable' };
    });
  }
  async function pollProvidersLocked(force = false) {
    const cfg = await config(); validateConfig(cfg);
    if (cfg.enabled === false || cfg.dryRun) return;
    const state = await readJson(paths.state, { accounts: {} }); state.accounts ??= {};
    for (const a of cfg.accounts) {
      if (a.enabled === false || a.nativeProvider === true || a.routeEnabled === undefined) continue;
      if (a.routeEnabled === true && a.tempQuota !== true && io.releaseTempQuotaProviderLocked) await io.releaseTempQuotaProviderLocked(paths, a.providerId).catch(() => {});
      const entry = state.accounts[a.providerId] ??= {};
      if (!force && entry.providerSync?.at && Date.now() - Date.parse(entry.providerSync.at) < 15 * 60000) continue;
      let result;
      try { result = await ensureLocked(a.providerId, true, false); }
      catch { result = { providerId: a.providerId, action: 'error', code: 'native-sync-failed-check-pending' }; }
      entry.providerSync = { ...result, at: new Date().toISOString() };
      await writeJsonAtomic(paths.state, state);
    }
  }

  async function notices() { return (await readJson(noticePath, null)) ?? { sites: {}, events: [] }; }
  async function pollNotices(force = false) {
    return runNotices({ paths, config, notices, locked, siteJson, save: doc => writeJsonAtomic(noticePath, doc) }, force);
  }
  async function markNoticesRead() {
    return locked(async () => {
      const doc = await notices(); for (const event of doc.events) event.read = true;
      await writeJsonAtomic(noticePath, doc); return { action: 'marked-read' };
    });
  }
  async function site(id) {
    assertProviderId(id);
    const cfg = await config(); validateConfig(cfg);
    const account = cfg.accounts.find(a => a.providerId === id);
    if (account) return { account, cfg };
    const direct = (cfg.directSites ?? []).find(a => a.providerId === id);
    return direct ? { direct, cfg } : null;
  }
  return { list, add, addDirect, update, remove, ensure, ensureLocked, reconcile, plan, pollProvidersLocked, notices, pollNotices, markNoticesRead, site };
}
