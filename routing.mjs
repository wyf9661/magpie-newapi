import { createHash } from 'node:crypto';
import { siteBase } from './core.mjs';
import { readDocument } from './read-document.mjs';
import { flight } from './flight.mjs';

const SDK = '@ai-sdk/openai-compatible';
const ENDPOINTS = new Set(['/chat/completions', '/responses', '/responses/compact', '/embeddings', '/messages', '/messages/count_tokens']);
const TTL = 5 * 60_000;
const STALE_TTL = 30_000;
const unavailable = (recoverable = true) => {
  const error = new Error('该账号未提供此模型或当前不可路由，请刷新模型目录。');
  error.catalogRecoverable = recoverable;
  return error;
};
const recoverableCatalogError = error => error?.catalogRecoverable === false ? false
  : Boolean(error?.catalogRecoverable) || error?.name === 'AbortError';
const baseOf = context => `${siteBase(context.site)}/v1`;

function fingerprint(context) {
  return createHash('sha256').update(JSON.stringify([
    context.uid, context.site.providerId, context.site.siteUrl, context.site.userId,
    context.site.accessToken, context.site.apiKey, context.site.proxy ?? '',
    context.site.tokenId, context.tokenId, context.key, context.reference === true,
    context.site.tempQuota, context.site.tempQuotaMinUsd, context.site.quotaPerUsd,
  ])).digest('hex');
}

export async function fetchModelDocument(context, signal) {
  let response;
  try {
    response = await fetch(`${baseOf(context)}/models`, {
      method: 'GET', ...(context.site.proxy ? { proxy: context.site.proxy } : {}),
      headers: { Accept: 'application/json', Authorization: `Bearer ${context.key}` },
      signal, redirect: 'error',
    });
  } catch (error) {
    if (signal?.aborted) throw error;
    error.catalogRecoverable = true;
    throw error;
  }
  if (!response.ok) {
    response.body?.cancel().catch(() => {});
    const temporary = response.status >= 500 || response.status === 408 || response.status === 425 || response.status === 429;
    throw unavailable(temporary);
  }
  let doc;
  try {
    ({ data: doc } = await readDocument(response, signal, true));
  } catch (error) {
    if (signal?.aborted) throw error;
    error.catalogRecoverable = true;
    throw error;
  }
  if (doc?.success === false || doc?.error) throw unavailable(false);
  return doc?.data ?? doc?.models ?? doc;
}

export function catalog(rows, context, providerId) {
  if (!Array.isArray(rows)) throw unavailable();
  const models = new Map();
  for (const row of rows) {
    const id = typeof row === 'string' ? row : row?.id;
    if (typeof id !== 'string' || !id || id.length > 256 || /[\s\p{Cc}\p{Cf}?#\\]/u.test(id) ||
        Object.hasOwn(Object.prototype, id) || /^(?:sk-|nap_|(?:plugin:)?newapi\/)/i.test(id) ||
        (context.key && id.includes(context.key.slice(3))) || (context.site.accessToken && id.includes(context.site.accessToken))) continue;
    // Model IDs stay bare within this site's provider; no site URL or key
    // enters the model record, and the loader supplies this site's endpoint.
    models.set(id, { id, name: id, providerID: providerId, api: { id, npm: SDK }, status: 'active' });
  }
  if (rows.length > 0 && models.size === 0) throw unavailable(true);
  return models;
}

// Directory reads have a shared timeout and transport signal, but each caller
// owns only its wait. Fresh identity generations never publish stale results.
export function createRouting(store, temporary, providerId) {
  const cache = new Map();
  let generation = 0;
  let sequence = 0;
  const latestReads = new Map();
  function cancelEntry(entry) {
    if (!entry) return;
    entry.cancelled = true;
    entry.request?.cancel();
  }

  function invalidate() {
    generation++;
    for (const entry of cache.values()) cancelEntry(entry);
    cache.clear();
    latestReads.clear();
    store.invalidate?.();
  }

  function current(context) {
    if (!context.routable) return null;
    const entry = cache.get(context.uid);
    return entry?.binding === fingerprint(context) ? entry : null;
  }

  async function eligible(context, signal) {
    if (!context.routable) return false;
    if (context.site.tempQuota !== true) return true;
    if (!context.enabled) return false;
    const q = await temporary(context, signal);
    const threshold = (context.site.tempQuotaMinUsd ?? 0.5) * (context.site.quotaPerUsd ?? 500000);
    return q?.available > 0 && q.available >= threshold && Date.parse(q.expiresAt) > Date.now();
  }

  async function restoreCatalog(context, auth, signal, epoch, binding, stale, request, error) {
    if (!stale?.models || stale.cancelled || !recoverableCatalogError(error) ||
        epoch !== generation || signal?.aborted || fingerprint(context) !== binding || stale.staleUntil <= Date.now()) return null;
    const belongsToRequest = entry => !entry || entry === request || entry?.recoveredFrom === request;
    if (!belongsToRequest(cache.get(context.uid))) return null;
    let latest;
    try { latest = await store.resolve(auth, { signal }); } catch { return null; }
    if (epoch !== generation || signal?.aborted || !latest?.routable || fingerprint(latest) !== binding) return null;
    try { if (!await eligible(latest, signal)) return null; } catch { return null; }
    if (epoch !== generation || signal?.aborted || fingerprint(latest) !== binding || stale.staleUntil <= Date.now()) return null;
    const latestCache = cache.get(context.uid);
    if (!belongsToRequest(latestCache)) return null;
    if (latestCache?.recoveredFrom === request && latestCache.staleUntil > Date.now()) return latestCache.models;
    const restored = {
      binding,
      models: stale.models,
      until: stale.staleUntil,
      staleUntil: stale.staleUntil,
      cancelled: false,
      recoveredFrom: request,
    };
    cache.set(context.uid, restored);
    return restored.models;
  }

  async function directory(context, auth, signal, epoch, order, force = false) {
    signal?.throwIfAborted();
    if (epoch !== generation || !await eligible(context, signal)) return null;
    signal?.throwIfAborted();
    if (epoch !== generation) return null;
    const binding = fingerprint(context);
    const previous = current(context);
    // File reads and quota requests can finish out of order. Older callers
    // may join their own binding, never evict or republish over a newer one.
    const latestRead = latestReads.get(context.uid) ?? 0;
    const superseded = order < latestRead;
    if (!previous && superseded) return null;
    latestReads.set(context.uid, Math.max(latestRead, order));
    if (previous?.request) {
      try {
        return await previous.request.wait(signal);
      } catch (error) {
        const restored = await restoreCatalog(context, auth, signal, epoch, binding, previous, previous, error);
        if (restored) return restored;
        throw error;
      }
    }
    if (previous && (!force || superseded) && Date.now() < previous.until) return previous.models;
    const old = cache.get(context.uid);
    if (old?.request && old !== previous) cancelEntry(old);
    const entry = {
      binding,
      models: previous?.models,
      until: previous?.until ?? 0,
      staleUntil: previous?.staleUntil ?? 0,
      cancelled: false,
    };
    const pending = flight(9000, async shared => {
      const rows = await fetchModelDocument(context, shared);
      shared.throwIfAborted();
      let latest;
      try {
        latest = await store.resolve(auth, { signal: shared });
      } catch (error) {
        error.catalogRecoverable = false;
        throw error;
      }
      if (!latest.routable || fingerprint(latest) !== binding || cache.get(context.uid) !== entry) throw unavailable(false);
      return catalog(rows, latest, providerId);
    }, models => {
      if (cache.get(context.uid) !== entry) return;
      const now = Date.now();
      entry.models = models;
      entry.until = now + TTL;
      entry.staleUntil = now + TTL + STALE_TTL;
      entry.cancelled = false;
      delete entry.request;
    }, () => {
      if (cache.get(context.uid) === entry) cache.delete(context.uid);
    });
    entry.request = pending;
    cache.set(context.uid, entry);
    try {
      return await pending.wait(signal);
    } catch (error) {
      // A failed refresh must not turn a previously verified directory into an
      // empty provider. Only temporary transport/catalog failures may use the
      // old directory; binding changes, auth failures, explicit cancellation,
      // and an entry replaced by a newer request fail closed.
      const restored = previous && !entry.cancelled
        ? await restoreCatalog(context, auth, signal, epoch, binding, previous, entry, error)
        : null;
      if (restored) return restored;
      throw error;
    }
  }

  async function models(_provider, { auth, signal, refresh } = {}) {
    if (!auth) {
      invalidate();
      return {};
    }
    const epoch = generation, order = ++sequence;
    try {
      const short = AbortSignal.timeout(15_000);
      const budget = signal ? AbortSignal.any([signal, short]) : short;
      const context = await store.resolve(auth, { discover: true, refresh, signal: budget });
      const list = await directory(context, auth, budget, epoch, order, refresh === true);
      return list && epoch === generation && !budget.aborted && current(context)?.models === list
        ? Object.fromEntries(list) : {};
    } catch {
      // A thrown listing can mean "all models" to the host. Explicitly empty.
      return {};
    }
  }

  async function loader(getAuth) {
    const epoch = generation;
    const firstAuth = await getAuth();
    const original = await store.resolve(firstAuth, { discover: true, signal: AbortSignal.timeout(12_000) });
    const baseURL = baseOf(original);
    return { baseURL, async fetch(url, init = {}) {
      let body, target;
      try {
        if (typeof init.body !== 'string') throw unavailable();
        body = JSON.parse(init.body);
        target = new URL(url);
      } catch { throw unavailable(); }
      const endpoint = target.href.slice(baseURL.length);
      if (init.method !== 'POST' || !target.href.startsWith(baseURL) || !ENDPOINTS.has(endpoint) ||
          typeof body?.model !== 'string') throw unavailable();
      const order = ++sequence;
      const auth = await getAuth();
      const context = await store.resolve(auth, { discover: true, signal: init.signal });
      if (!context.routable || context.uid !== original.uid || baseOf(context) !== baseURL ||
          !original.routable || context.key !== original.key) throw unavailable();
      const list = await directory(context, auth, init.signal, epoch, order);
      if (!list?.has(body.model) || !await eligible(context, init.signal)) throw unavailable();
      // Quota I/O can outlive logout; resolve again after the last remote read.
      const latest = await store.resolve(await getAuth(), { signal: init.signal });
      if (!latest.routable || latest.uid !== context.uid || fingerprint(latest) !== fingerprint(context) ||
          epoch !== generation || current(latest)?.models !== list) throw unavailable();
      init.signal?.throwIfAborted();
      const incoming = new Headers(init.headers);
      const headers = new Headers({ 'Content-Type': 'application/json', Authorization: `Bearer ${latest.key}` });
      for (const name of ['accept', 'anthropic-version', 'anthropic-beta', 'openai-beta']) {
        if (incoming.has(name)) headers.set(name, incoming.get(name));
      }
      try {
        return await globalThis.fetch(baseURL + endpoint, {
          method: 'POST', headers, body: init.body, signal: init.signal, redirect: 'error',
          ...(latest.site.proxy ? { proxy: latest.site.proxy } : {}),
        });
      } catch {
        if (init.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
        throw new Error('模型请求未完成。');
      }
    } };
  }

  return { models, loader, listed: context => current(context)?.models };
}
