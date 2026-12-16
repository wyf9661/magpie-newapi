import { createHash } from 'node:crypto';
import { assertProviderId, siteBase, validateConfig } from './core.mjs';

export const LEGACY_PROVIDER = 'newapi';
export const SOURCE = 'newapi-checkin';

export function siteProviderId(site) {
  return assertProviderId(site?.nativeProviderId ?? site?.providerId);
}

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

export function apiKeyIdentity(site, key) {
  const normalized = modelKey(key, site.accessToken);
  if (!normalized || normalized !== key) throw new Error('invalid inference key');
  const siteUid = identity(site).uid;
  const uid = createHash('sha256').update(`${siteUid}\napi-key\n${key}`).digest('hex');
  return { uid, siteUid };
}

function keyAccountIdentity(auth) {
  const m = auth?.metadata;
  if (m?.source !== SOURCE || m.keyOnly !== true || m.reference !== false ||
      typeof m.providerId !== 'string' || !['api', 'success'].includes(auth.type)) {
    throw new Error('invalid inference account');
  }
  const result = apiKeyIdentity(m, auth.key);
  if (result.uid !== m.uid || result.siteUid !== m.siteUid) throw new Error('inference account identity conflict');
  return result;
}

export function apiKeyRecord(site, key, label = '') {
  const { uid, siteUid } = apiKeyIdentity(site, key);
  if (typeof label !== 'string' || label.length > 60 || /[\p{Cc}\p{Cf}]/u.test(label)) throw new Error('invalid key label');
  const provider = siteProviderId(site);
  return { type: 'success', provider, key, metadata: {
    source: SOURCE, providerId: provider, siteUrl: siteBase(site), userId: String(site.userId),
    legacyId: site.providerId, reference: false, keyOnly: true, uid, siteUid,
    email: `API key${label.trim() ? ' · ' + label.trim() : ''} · …${key.slice(-4)}`,
  } };
}

export function sameAccount(a, b) {
  if (a?.metadata?.source !== SOURCE || b?.metadata?.source !== SOURCE ||
      (a.metadata.keyOnly === true) !== (b.metadata.keyOnly === true)) return false;
  const provider = m => m.providerId ?? LEGACY_PROVIDER;
  if (provider(a.metadata) !== provider(b.metadata)) return false;
  if (a.metadata.keyOnly === true) {
    try { return keyAccountIdentity(a).uid === keyAccountIdentity(b).uid; } catch { return false; }
  }
  return !!a.uid && a.uid === b.uid;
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

// A single, identity-verified legacy subscription may keep its old provider
// ID so existing routed model references still point at that same site.
export function siteAssignments(sites, saved = {}) {
  const byUid = new Map();
  for (const site of sites) {
    const uid = identity(site).uid;
    if (byUid.has(uid)) throw new Error('duplicate site identity');
    byUid.set(uid, site);
  }
  const legacyAll = Object.entries(saved).filter(([key]) => key === LEGACY_PROVIDER || key.startsWith(LEGACY_PROVIDER + '#'));
  if (legacyAll.some(([, value]) => value?.metadata?.source !== SOURCE)) throw new Error('legacy provider binding conflict');
  const keys = legacyAll.filter(([, value]) => value?.metadata?.keyOnly === true);
  const legacy = legacyAll.filter(([, value]) => value?.metadata?.keyOnly !== true);
  if (legacy.length > 1) throw new Error('ambiguous legacy provider accounts');
  let aliasUid = null;
  if (legacy.length === 1) {
    const [key, value] = legacy[0];
    let metadataUid;
    try { metadataUid = identity(value.metadata).uid; } catch { throw new Error('invalid legacy provider identity'); }
    if (value.uid !== metadataUid || (value.metadata.reference === true && value.access !== `local:${metadataUid}`)) {
      throw new Error('legacy provider identity conflict');
    }
    const site = byUid.get(metadataUid);
    if (!site || (value.metadata.legacyId && value.metadata.legacyId !== site.providerId)) {
      throw new Error('legacy provider site is not uniquely configured');
    }
    aliasUid = metadataUid;
  }
  for (const [, value] of keys) {
    const { siteUid } = keyAccountIdentity(value);
    const site = byUid.get(siteUid);
    if (!site || value.metadata.providerId !== LEGACY_PROVIDER || value.metadata.legacyId !== site.providerId ||
        (aliasUid && aliasUid !== siteUid)) throw new Error('legacy inference site conflict');
    aliasUid = siteUid;
  }
  const assigned = sites.map(site => ({ ...site, nativeProviderId: identity(site).uid === aliasUid ? LEGACY_PROVIDER : site.providerId }));
  if (new Set(assigned.map(siteProviderId)).size !== assigned.length) throw new Error('site provider ID conflict');
  return assigned;
}

export function signInRecord(site, { key, tokenId, legacyId, reference = false } = {}) {
  const { uid, accountId } = identity(site);
  const provider = siteProviderId(site);
  const metadata = { source: SOURCE, providerId: provider, siteUrl: siteBase(site), userId: String(site.userId), reference };
  if (legacyId) metadata.legacyId = assertProviderId(legacyId);
  if (tokenId != null) metadata.tokenId = String(tokenId);
  if (key != null) {
    metadata.modelKey = modelKey(key, site.accessToken);
    if (!metadata.modelKey) throw new Error('invalid inference key');
  }
  if (!reference && !site.accessToken) throw new Error('missing management credential');
  return { type: 'success', provider, accountId, uid, refresh: '', expires: 0,
    access: reference ? `local:${uid}` : site.accessToken, metadata };
}

export function accountStore(paths, readJson, expectedProviderId) {
  async function config() {
    const cfg = await readJson(paths.accounts, { accounts: [] });
    validateConfig(cfg);
    return cfg;
  }

  async function resolve(auth) {
    const m = auth?.metadata;
    if (m?.keyOnly === true) {
      const { uid, siteUid } = keyAccountIdentity(auth);
      const cfg = await config();
      const saved = paths.auth ? await readJson(paths.auth, {}) : {};
      const assigned = siteAssignments(cfg.accounts, saved).find(site => identity(site).uid === siteUid);
      if (!assigned || siteProviderId(assigned) !== m.providerId ||
          (expectedProviderId && m.providerId !== expectedProviderId) || m.legacyId !== assigned.providerId ||
          !modelKey(auth.key, assigned.accessToken)) throw new Error('inference site binding changed');
      const enabled = cfg.enabled !== false && !cfg.dryRun && assigned.enabled !== false;
      // This key is explicitly supplied for inference, not proof of ownership
      // of the management user. Never borrow that user's AT or check-in quota.
      const site = { ...assigned, siteUrl: siteBase(m), userId: String(m.userId), accessToken: '' };
      return { cfg, site, uid, enabled, key: auth.key, keyOnly: true, accountId: m.email,
        routable: enabled && assigned.routeEnabled !== false, checkable: false };
    }
    if (m?.source !== SOURCE || identity(m).uid !== auth.uid || typeof m.reference !== 'boolean') {
      throw new Error('invalid NewAPI account');
    }
    const cfg = await config();
    const legacy = existing(cfg, auth.uid);
    const saved = paths.auth ? await readJson(paths.auth, {}) : {};
    const assigned = legacy && siteAssignments(cfg.accounts, saved).find(a => identity(a).uid === auth.uid);
    const providerId = assigned && siteProviderId(assigned);
    const oldUnscoped = m.providerId == null && providerId === LEGACY_PROVIDER;
    if (!legacy || !assigned || (m.providerId !== providerId && !oldUnscoped) ||
        (expectedProviderId && providerId !== expectedProviderId) ||
        (m.legacyId && legacy.providerId !== m.legacyId) ||
        (m.reference && (!m.legacyId || auth.access !== `local:${auth.uid}`))) {
      throw new Error('site binding changed');
    }
    const site = { ...assigned, siteUrl: siteBase(m), userId: String(m.userId),
      name: legacy.name || identity(m).accountId, accessToken: m.reference ? legacy.accessToken : auth.access };
    validateConfig({ accounts: [site] });
    const key = m.reference ? null : modelKey(m.modelKey, site.accessToken);
    const enabled = cfg.enabled !== false && !cfg.dryRun && site.enabled !== false;
    return { cfg, site, uid: auth.uid, enabled, key, routable: !!key && enabled && site.routeEnabled !== false,
      checkable: enabled && !manualOnly(site) };
  }

  async function previousTokenId(uid, providerId) {
    if (!paths.auth) return undefined;
    const cfg = await config();
    const saved = await readJson(paths.auth, {});
    const assigned = siteAssignments(cfg.accounts, saved).find(site => identity(site).uid === uid);
    if (!assigned || siteProviderId(assigned) !== providerId) return undefined;
    const matches = Object.entries(saved).filter(([key, value]) => {
      if (!(key === providerId || key.startsWith(providerId + '#')) || value?.metadata?.source !== SOURCE || value.metadata.keyOnly === true) return false;
      if (value.metadata.providerId !== providerId && !(providerId === LEGACY_PROVIDER && value.metadata.providerId == null)) return false;
      try { return value.uid === uid && identity(value.metadata).uid === uid; } catch { return false; }
    });
    return matches.length === 1 && typeof matches[0][1]?.metadata?.tokenId === 'string'
      ? matches[0][1].metadata.tokenId : undefined;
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
      const assigned = siteAssignments(cfg.accounts, saved);
      const signedIn = new Set(Object.entries(saved)
        .filter(([, value]) => value?.metadata?.source === SOURCE && typeof value.metadata.providerId === 'string')
        .map(([, value]) => value.metadata.providerId));
      return assigned.map(site => {
        const target = siteProviderId(site);
        if (signedIn.has(target) || target === LEGACY_PROVIDER && Object.keys(saved).some(key => key === LEGACY_PROVIDER || key.startsWith(LEGACY_PROVIDER + '#'))) {
          return { type: 'failed', provider: target, accountId: identity(site).accountId, error: '该站点已有登录，保留当前账号；如需换号请从供应商行重新登录。' };
        }
        return signInRecord(site, { reference: true, legacyId: site.providerId });
      });
    } catch {
      return [{ type: 'failed', error: '站点清单无效或配置已变更，请重新生成清单。' }];
    }
  }

  return { resolve, importSites, config, previousTokenId, legacy: async uid => existing(await config(), uid) };
}
