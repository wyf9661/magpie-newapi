import { createHash } from 'node:crypto';
import { assertProviderId, checkinBase, siteBase, validateConfig } from './core.mjs';
import { directBinding, isDirect } from './direct.mjs';
import { accountLabel, accountText, siteLabel } from './presentation.mjs';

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
  const key = `sk-${raw}`;
  // Normalization must be idempotent: the stored key is parsed again on
  // every resolve, so the prefixed form has to stay inside the same bound.
  return /^[a-zA-Z0-9_-]{8,512}$/.test(key) ? key : null;
}

export function sameAccount(a, b) {
  // The uid is the identity: the site plus the panel user for managed
  // accounts, the site plus the key for direct ones. A different provider ID
  // keeps two accounts apart, except when one side is the unscoped legacy
  // record for the aliased provider.
  if (!a?.uid || a.uid !== b?.uid || a?.metadata?.source !== SOURCE || b?.metadata?.source !== SOURCE || isDirect(a) !== isDirect(b)) return false;
  const pa = a.metadata.providerId, pb = b.metadata.providerId;
  if (pa !== pb) {
    const legacy = value => value == null || value === LEGACY_PROVIDER;
    if (!legacy(pa) || !legacy(pb)) return false;
  }
  return true;
}

// Extra users share the site transport, quota and check-in policy, but never
// credentials (management token, model key, cookies or check-in login).
export const SITE_POLICY_FIELDS = ['checkinSite', 'checkinFormat', 'checkinTime', 'checkinTimeZone'];
export function panelSite(site, userId) {
  if (site.userId != null && String(site.userId) === String(userId)) return { ...site };
  const { providerId, nativeProviderId, name, siteUrl, enabled, checkinEnabled, routeEnabled, proxy, quotaPerUsd, tempQuota, tempQuotaMinUsd } = site;
  const policy = { providerId, nativeProviderId, name, siteUrl, enabled, checkinEnabled, routeEnabled, proxy, quotaPerUsd, tempQuota, tempQuotaMinUsd, userId };
  for (const key of SITE_POLICY_FIELDS) if (site[key] !== undefined) policy[key] = site[key];
  return policy;
}

export function manualOnly(site) {
  if (site.checkinEnabled === false || site.providerId?.toLowerCase() === 'anyrouter') return true;
  const hosts = [siteBase(site)];
  try { hosts.push(checkinBase(site)); } catch { /* invalid override is rejected by validateConfig */ }
  return hosts.some((value) => /(^|\.)anyrouter\.top\.?$/i.test(new URL(value).hostname));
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
  const legacy = recordsFor(saved, LEGACY_PROVIDER);
  // One configured site may hold several identities under the alias: a second
  // panel account or a second direct key of the same site is a separate
  // account, not an ambiguous binding. What must stay unique is the site.
  let aliasSite = null;
  for (const value of legacy) {
    const m = value?.metadata;
    if (m?.source !== SOURCE || (m.providerId != null && m.providerId !== LEGACY_PROVIDER)) throw new Error('legacy provider binding conflict');
    let site;
    if (isDirect(value) || m.kind === 'managed') {
      site = sites.find(a => a.providerId === m.legacyId && siteBase(a) === m.siteUrl);
      if (!site) throw new Error('legacy provider site is not uniquely configured');
      const anchor = { ...site, nativeProviderId: LEGACY_PROVIDER };
      if (isDirect(value)) directBinding(value, anchor);
      else if (identity(m).uid !== value.uid || m.reference !== false || !modelKey(m.modelKey, value.access)) throw new Error('legacy provider identity conflict');
    } else {
      let uid;
      try { uid = identity(m).uid; } catch { throw new Error('invalid legacy provider identity'); }
      if (value.uid !== uid || (m.reference === true && value.access !== `local:${uid}`)) throw new Error('legacy provider identity conflict');
      site = byUid.get(uid);
      if (!site || (m.legacyId && m.legacyId !== site.providerId)) throw new Error('legacy provider site is not uniquely configured');
    }
    if (aliasSite && aliasSite.providerId !== site.providerId) throw new Error('ambiguous legacy provider accounts');
    aliasSite = site;
  }
  const assigned = sites.map(site => ({ ...site, nativeProviderId: aliasSite && site.providerId === aliasSite.providerId ? LEGACY_PROVIDER : site.providerId }));
  if (new Set(assigned.map(siteProviderId)).size !== assigned.length) throw new Error('site provider ID conflict');
  return assigned;
}

// Configured panel accounts (with the legacy alias resolved) and config-only
// direct sites share one provider namespace, so effective IDs must be unique.
export function configuredSites(cfg, saved = {}) {
  const sites = [...siteAssignments(cfg.accounts, saved), ...(cfg.directSites ?? [])];
  const ids = new Set();
  for (const site of sites) {
    const id = siteProviderId(site);
    if (ids.has(id)) throw new Error('site provider ID conflict');
    ids.add(id);
  }
  return sites;
}

export function signInRecord(site, { key, tokenId, legacyId, reference = false, managed = false } = {}) {
  const { uid } = identity(site);
  const accountId = accountLabel(site);
  const provider = siteProviderId(site);
  const metadata = { source: SOURCE, providerId: provider, siteUrl: siteBase(site), userId: String(site.userId), reference };
  const username = accountText(site.username);
  const email = accountText(site.email);
  if (username) metadata.username = username;
  if (email) metadata.email = email;
  const siteName = accountText(site.name, 120);
  if (siteName) metadata.siteName = siteName;
  if (typeof site.group === 'string' && site.group.trim()) metadata.plan = site.group.trim();
  if (managed) metadata.kind = 'managed';
  if (legacyId) metadata.legacyId = assertProviderId(legacyId);
  if (tokenId != null) metadata.tokenId = String(tokenId);
  if (key != null) {
    metadata.modelKey = modelKey(key, site.accessToken);
    if (!metadata.modelKey) throw new Error('invalid inference key');
  }
  if (!reference && !site.accessToken) throw new Error('missing management credential');
  return { type: 'success', provider, accountId: accountLabel(site), uid, refresh: '', expires: 0,
    access: reference ? `local:${uid}` : site.accessToken, metadata };
}

const recordsFor = (saved, providerId) => Object.entries(saved).filter(([key]) => key === providerId || key.startsWith(providerId + '#')).map(([, value]) => value);

export function accountStore(paths, readJson, expectedProviderId, requireSaved = false) {
  async function config() {
    const cfg = await readJson(paths.accounts, { accounts: [] });
    validateConfig(cfg);
    return cfg;
  }

  async function currentSite(fixed, cfg, saved, allowDisabled = false) {
    cfg ??= await config();
    saved ??= paths.auth ? await readJson(paths.auth, {}) : {};
    const providerId = expectedProviderId ?? siteProviderId(fixed);
    const latest = configuredSites(cfg, saved).find(a => siteProviderId(a) === providerId);
    if (!latest || siteBase(latest) !== siteBase(fixed) || (!allowDisabled && (cfg.enabled === false || cfg.dryRun || latest.enabled === false))) {
      throw new Error('site binding changed');
    }
    return latest;
  }

  async function resolve(auth) {
    const m = auth?.metadata;
    if (isDirect(auth)) {
      const cfg = await config();
      const saved = paths.auth ? await readJson(paths.auth, {}) : {};
      const current = await currentSite(m, cfg, saved, true);
      const key = directBinding(auth, current);
      const providerId = siteProviderId(current);
      const records = recordsFor(saved, providerId);
      if (records.length) requireSaved = true;
      if (requireSaved && !records.some(value => value.uid === auth.uid && directBinding(value, current) === key)) throw new Error('login changed');
      const enabled = cfg.enabled !== false && !cfg.dryRun && current.enabled !== false;
      return { cfg, site: { providerId, siteUrl: siteBase(current), proxy: current.proxy, routeEnabled: current.routeEnabled },
        uid: auth.uid, direct: true, label: accountText(auth.accountId, 120), enabled, key,
        routable: enabled && current.routeEnabled !== false, checkable: false };
    }
    if (m?.source !== SOURCE || identity(m).uid !== auth.uid || typeof m.reference !== 'boolean') throw new Error('invalid NewAPI account');
    const cfg = await config();
    const saved = paths.auth ? await readJson(paths.auth, {}) : {};
    const managed = m.kind === 'managed';
    const legacy = managed ? null : existing(cfg, auth.uid);
    const assigned = await currentSite({ ...m, providerId: m.providerId ?? LEGACY_PROVIDER }, cfg, saved, true);
    const providerId = siteProviderId(assigned);
    const oldUnscoped = m.providerId == null && providerId === LEGACY_PROVIDER;
    if ((m.providerId !== providerId && !oldUnscoped) || (m.legacyId && assigned.providerId !== m.legacyId) ||
        (managed ? (!m.legacyId || m.reference) : (!legacy || legacy.providerId !== assigned.providerId)) ||
        (m.reference && (!m.legacyId || auth.access !== `local:${auth.uid}`))) throw new Error('site binding changed');
    // A retained loader may outlive logout. Match only this UID, not its
    // siblings; stale auth copies cannot borrow a fresh sibling's credentials.
    const records = recordsFor(saved, providerId);
    if (records.length) requireSaved = true;
    if (requireSaved) {
      const matches = records.filter(record => record?.uid === auth.uid);
      const record = matches[0];
      if (matches.length !== 1 || record.access !== auth.access || identity(record.metadata).uid !== auth.uid ||
          ['kind', 'source', 'providerId', 'legacyId', 'reference', 'modelKey', 'tokenId'].some(k => record.metadata[k] !== m[k])) throw new Error('login changed');
    }
    const policy = panelSite(assigned, m.userId);
    const site = { ...policy, siteUrl: siteBase(m), userId: String(m.userId),
      name: accountText(m.siteName, 120) || assigned.name || siteLabel(assigned),
      username: accountText(m.username || m.email || policy.username || policy.email),
      email: accountText(m.email || policy.email),
      group: accountText(m.plan || policy.group),
      accessToken: m.reference ? legacy.accessToken : auth.access };
    // A secondary panel identity inherits the site check-in policy but not the
    // primary account's cookie/login credentials, so quest policy may resolve
    // without credentials and fail closed at check-in time instead.
    validateConfig({ accounts: [site] }, { allowMissingCheckinCredentials: managed });
    const key = m.reference ? null : modelKey(m.modelKey, site.accessToken);
    const enabled = cfg.enabled !== false && !cfg.dryRun && site.enabled !== false;
    return { cfg, site, uid: auth.uid, tokenId: m.tokenId, reference: m.reference, enabled, key, routable: !!key && enabled && site.routeEnabled !== false,
      checkable: enabled && !manualOnly(site), ledgerKey: managed ? `${assigned.providerId}#${auth.uid}` : assigned.providerId };
  }

  async function previous(uid, providerId, assigned) {
    if (!paths.auth) return {};
    const saved = await readJson(paths.auth, {});
    const matches = recordsFor(saved, providerId).filter(a => {
      const m = a?.metadata;
      if (a?.uid !== uid || m?.source !== SOURCE || isDirect(a) || (m.legacyId && m.legacyId !== assigned?.providerId)) return false;
      if (m.providerId !== providerId && !(providerId === LEGACY_PROVIDER && m.providerId == null)) return false;
      try { return identity(m).uid === uid; } catch { return false; }
    });
    if (matches.length > 1) throw new Error('ambiguous account binding');
    return matches[0]?.metadata ?? {};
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

  return { resolve, importSites, config, site: currentSite, previous };
}
