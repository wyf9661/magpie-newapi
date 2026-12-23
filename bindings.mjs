import { modelKey } from './accounts.mjs';
import { assertBinding, hasRoute } from './hub.mjs';
import { syncExisting } from './login.mjs';

// A legacy login is a reference, not permission to borrow a custom provider's
// key. The account's own authenticated token list must prove the binding.
// Keep an imported key in memory only, scoped to this login and configuration.
export function createBindings(store, io) {
  const known = new Map();
  const unchanged = (a, b) => a && a.site.accessToken === b.site.accessToken &&
    a.site.providerId === b.site.providerId && a.site.tokenId === b.site.tokenId &&
    a.site.apiKey === b.site.apiKey && a.site.proxy === b.site.proxy;

  async function lookup(site, signal) {
    const found = await io.oldProvider(site.providerId);
    const provider = hasRoute(found) ? found : null;
    if (provider) assertBinding(provider, site);
    const selected = await syncExisting(io, site, { signal });
    // A conflict requires an explicit login. Never replace the old provider.
    for (const expected of [site.apiKey, provider?.key]) {
      if (expected && modelKey(expected, site.accessToken) !== selected.key) throw new Error('binding conflict');
    }
    return selected;
  }

  async function resolve(auth, { discover = false, refresh = false, signal } = {}) {
    const context = await store.resolve(auth);
    const { site, uid } = context;
    if (!auth.metadata.reference || !context.enabled || site.routeEnabled === false) {
      known.delete(uid);
      return context;
    }
    let entry = known.get(uid);
    if (!unchanged(entry, context)) { known.delete(uid); entry = null; }
    if (discover && !entry?.pending && (!entry || refresh || Date.now() >= entry.until)) {
      const previous = entry?.tokenId;
      entry = { site, tokenId: previous, until: 0 };
      known.set(uid, entry);
      entry.pending = lookup(site, signal).then(result => {
        if (signal?.aborted || (previous && result.tokenId !== previous)) return;
        entry.tokenId = result.tokenId;
        entry.key = result.key;
      }).catch(() => {}).finally(() => {
        entry.until = Date.now() + (entry.key ? 30 : 5) * 60_000;
        delete entry.pending;
      });
    }
    if (entry?.pending) await entry.pending;
    if (!entry?.key || entry !== known.get(uid) || Date.now() >= entry.until) return context;
    return { ...context, key: entry.key, routable: true };
  }
  return { resolve };
}
