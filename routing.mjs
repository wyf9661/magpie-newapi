import { createHash } from 'node:crypto';
import { siteBase } from './core.mjs';

const SDK = '@ai-sdk/openai-compatible';
const ENDPOINTS = new Set(['/chat/completions', '/responses', '/responses/compact', '/embeddings', '/messages', '/messages/count_tokens']);
const TTL = 5 * 60_000;
const unavailable = () => new Error('该账号未提供此模型或当前不可路由，请刷新模型目录。');
const baseOf = context => `${siteBase(context.site)}/v1`;
const fingerprint = context => createHash('sha256').update(context.key).digest('hex');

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
  return models;
}

// Magpie may keep a loader across listings. Only this signed-in site's
// successful directory may authorize a request.
export function createRouting(store, temporary, providerId) {
  const cache = new Map();
  function current(context) {
    if (!context.routable) return null;
    const entry = cache.get(context.uid);
    return entry?.binding === fingerprint(context) ? entry : null;
  }

  async function eligible(context, signal) {
    if (!context.routable) return false;
    // An explicitly supplied key is a separate inference credential. The
    // management user's temporary grant is not evidence of this key's quota.
    if (context.keyOnly === true || context.site.tempQuota !== true) return true;
    if (!context.enabled) return false;
    const q = await temporary(context, signal);
    const threshold = (context.site.tempQuotaMinUsd ?? 0.5) * (context.site.quotaPerUsd ?? 500000);
    return q?.available > 0 && q.available >= threshold && Date.parse(q.expiresAt) > Date.now();
  }

  async function directory(context, signal, force = false) {
    if (!await eligible(context, signal)) return null;
    const previous = current(context);
    if (!force && previous && Date.now() < previous.until) return previous.models;
    if (previous?.request) return previous.request;
    const entry = { binding: fingerprint(context), until: 0 };
    cache.set(context.uid, entry);
    const timeout = AbortSignal.timeout(9000);
    entry.request = (async () => {
      const response = await fetch(`${baseOf(context)}/models`, {
        method: 'GET', ...(context.site.proxy ? { proxy: context.site.proxy } : {}), headers: { Accept: 'application/json', Authorization: `Bearer ${context.key}` },
        signal: signal ? AbortSignal.any([signal, timeout]) : timeout, redirect: 'error',
      });
      if (!response.ok) throw unavailable();
      const doc = await response.json();
      if (doc?.success === false || doc?.error) throw unavailable();
      const models = catalog(doc?.data ?? doc?.models ?? doc, context, providerId);
      if (cache.get(context.uid) !== entry || signal?.aborted) throw unavailable();
      entry.models = models;
      entry.until = Date.now() + TTL;
      return models;
    })();
    try { return await entry.request; }
    catch {
      if (cache.get(context.uid) === entry) cache.delete(context.uid);
      throw unavailable();
    } finally { delete entry.request; }
  }

  async function models(_provider, { auth, signal, refresh } = {}) {
    if (!auth) return {};
    try {
      const short = AbortSignal.timeout(15_000);
      const budget = signal ? AbortSignal.any([signal, short]) : short;
      const context = await store.resolve(auth, { discover: true, refresh, signal: budget });
      const list = await directory(context, budget, refresh === true);
      return list ? Object.fromEntries(list) : {};
    } catch {
      // A thrown listing can mean "all models" to the host. Explicitly empty.
      return {};
    }
  }

  async function loader(getAuth) {
    const original = await store.resolve(await getAuth(), { discover: true, signal: AbortSignal.timeout(12_000) });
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
      const context = await store.resolve(await getAuth(), { discover: true, signal: init.signal });
      if (!context.routable || context.uid !== original.uid || baseOf(context) !== baseURL ||
          !original.routable || context.key !== original.key) throw unavailable();
      const list = await directory(context, init.signal);
      if (!list?.has(body.model)) throw unavailable();
      const latest = await store.resolve(await getAuth());
      if (!latest.routable || latest.uid !== context.uid || latest.key !== context.key ||
          current(latest)?.models !== list || !await eligible(latest, init.signal)) throw unavailable();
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
