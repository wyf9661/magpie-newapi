import { createHash } from 'node:crypto';
import { assertProviderId, siteBase, validateConfig } from './core.mjs';

export const PROVIDER = 'newapi';
export const SOURCE = 'newapi-checkin';

// Identity is independent of the display name, login method, key and host slot.
export function identity(site) {
  const base = siteBase(site);
  const id = String(site.userId ?? '');
  if (!/^[1-9][0-9]{0,19}$/.test(id) || (typeof site.userId === 'number' && !Number.isSafeInteger(site.userId))) {
    throw new Error('invalid user id');
  }
  const uid = createHash('sha256').update(`${base}\n${id}`).digest('hex');
  const url = new URL(base);
  const suffix = url.pathname === '/' ? '' : ` · ${uid.slice(0, 10)}`;
  return { uid, accountId: `${url.host}${suffix} · ${id}` };
}

export function modelKey(value, management) {
  if (typeof value !== 'string' || !/^[a-zA-Z0-9_-]{8,512}$/.test(value)) return null;
  const raw = value.replace(/^sk-/, '');
  if (!raw || /^(?:sk-|nap_)/i.test(raw) || raw === management?.replace(/^sk-/, '')) return null;
  return `sk-${raw}`;
}

export function sameAccount(a, b) {
  return !!a?.uid && a.uid === b?.uid && a?.metadata?.source === SOURCE && b?.metadata?.source === SOURCE;
}

export function manualOnly(site) {
  return site.checkinEnabled === false || site.providerId?.toLowerCase() === 'anyrouter' ||
    /(^|\.)anyrouter\.top\.?$/i.test(new URL(siteBase(site)).hostname);
}

// Only a non-secret reference leaves the old directory during offline import.
// The host, not this plugin, allocates slots and owns plugin-auth.json.lock.
export function manifest(cfg) {
  const accounts = validateConfig(cfg);
  const sites = accounts.map(a => ({ providerId: a.providerId, uid: identity(a).uid }));
  if (new Set(sites.map(s => s.uid)).size !== sites.length) throw new Error('duplicate site identity');
  if (!sites.length || sites.length > 100) throw new Error('invalid import size');
  return { source: SOURCE, version: 1, sites };
}

function existing(cfg, uid) {
  const matches = cfg.accounts.filter(a => identity(a).uid === uid);
  if (matches.length > 1) throw new Error('duplicate site identity');
  return matches[0];
}

export function signInRecord(site, { key, tokenId, legacyId, reference = false } = {}) {
  const { uid, accountId } = identity(site);
  const metadata = { source: SOURCE, siteUrl: siteBase(site), userId: String(site.userId), reference };
  if (legacyId) metadata.legacyId = assertProviderId(legacyId);
  if (tokenId != null) metadata.tokenId = String(tokenId);
  if (key != null) {
    metadata.modelKey = modelKey(key, site.accessToken);
    if (!metadata.modelKey) throw new Error('invalid inference key');
  }
  if (!reference && !site.accessToken) throw new Error('missing management credential');
  return { type: 'success', accountId, uid, refresh: '', expires: 0,
    access: reference ? `local:${uid}` : site.accessToken, metadata };
}

export function accountStore(paths, readJson) {
  async function config() {
    const cfg = await readJson(paths.accounts, { accounts: [] });
    validateConfig(cfg);
    return cfg;
  }

  async function resolve(auth) {
    const m = auth?.metadata;
    if (m?.source !== SOURCE || identity(m).uid !== auth.uid || typeof m.reference !== 'boolean') {
      throw new Error('invalid NewAPI account');
    }
    const cfg = await config();
    const legacy = existing(cfg, auth.uid);
    if ((m.legacyId && legacy?.providerId !== m.legacyId) || (m.reference && (!m.legacyId || auth.access !== `local:${auth.uid}`))) {
      throw new Error('legacy site binding changed');
    }
    const pid = legacy?.providerId ?? `native-${auth.uid}`;
    if (!legacy && cfg.accounts.some(a => a.providerId === pid)) throw new Error('site id conflict');
    const site = { ...legacy, siteUrl: siteBase(m), userId: String(m.userId), providerId: pid,
      name: legacy?.name || identity(m).accountId, accessToken: m.reference ? legacy.accessToken : auth.access };
    validateConfig({ accounts: [site] });
    const key = m.reference ? null : modelKey(m.modelKey, site.accessToken);
    const enabled = cfg.enabled !== false && !cfg.dryRun && site.enabled !== false;
    return { cfg, site, uid: auth.uid, enabled, key, routable: !!key && enabled && site.routeEnabled !== false,
      checkable: enabled && !manualOnly(site) };
  }

  // Accept only the exact, locally generated manifest. Never accept a file's
  // credentials, URLs, proxy overrides, or aliases for a different site.
  async function importSites(texts) {
    try {
      if (texts.length !== 1) throw new Error();
      const cfg = await config();
      if (JSON.stringify(JSON.parse(texts[0])) !== JSON.stringify(manifest(cfg))) throw new Error();
      // Magpie replaces a matching login on import. Never downgrade a user
      // who has already signed in explicitly to a local reference.
      const saved = paths.auth ? await readJson(paths.auth, {}) : {};
      const signedIn = new Set(Object.entries(saved)
        .filter(([k, v]) => (k === PROVIDER || k.startsWith(PROVIDER + '#')) &&
          v?.metadata?.source === SOURCE && !v.metadata.reference).map(([, v]) => v.uid));
      return cfg.accounts.map(a => signedIn.has(identity(a).uid)
        ? { type: 'failed', error: '已单独登录，保留当前账号。' }
        : signInRecord(a, { reference: true, legacyId: a.providerId }));
    } catch {
      return [{ type: 'failed', error: '站点清单无效或配置已变更，请重新生成清单。' }];
    }
  }

  return { resolve, importSites, config, legacy: async uid => existing(await config(), uid) };
}
