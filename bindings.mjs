import { flight } from './flight.mjs';
import { modelKey } from './accounts.mjs';
import { assertBinding, hasRoute } from './hub.mjs';
import { syncExisting } from './login.mjs';

// A legacy login is a reference, not permission to borrow a custom provider's
// key. The account's own authenticated token list must prove the binding.
// Keep an imported key in memory only, scoped to this login and configuration.
export function createBindings(store, io) {
  const known = new Map();
  let generation = 0, sequence = 0;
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
    signal?.throwIfAborted();
    const epoch = generation, order = ++sequence;
    const context = await store.resolve(auth);
    signal?.throwIfAborted();
    const { site, uid } = context;
    const active = auth.metadata.reference && context.enabled && site.routeEnabled !== false;
    const current = known.get(uid);
    if (generation !== epoch || (current?.order > order && (!active || !unchanged(current, context)))) {
      throw new Error('binding superseded');
    }
    if (!active) {
      known.get(uid)?.pending?.cancel();
      known.delete(uid);
      return context;
    }
    let entry = current;
    if (!unchanged(entry, context)) {
      entry?.pending?.cancel();
      known.delete(uid);
      entry = null;
    }
    if (discover && !entry?.pending && (!entry || refresh || Date.now() >= entry.until)) {
      const previous = entry?.tokenId;
      entry = { site, tokenId: previous, until: 0, order };
      known.set(uid, entry);
      entry.pending = flight(15_000, async shared => {
        const result = await lookup(site, shared).catch(() => null);
        shared.throwIfAborted();
        const latest = await store.resolve(auth);
        if (!latest.enabled || latest.site.routeEnabled === false || !unchanged(entry, latest)) throw new Error('binding changed');
        return previous && result?.tokenId !== previous ? null : result;
      }, result => {
        if (result) {
          entry.tokenId = result.tokenId;
          entry.key = result.key;
        }
        entry.until = Date.now() + (entry.key ? 30 : 5) * 60_000;
        delete entry.pending;
      }, () => { if (known.get(uid) === entry) known.delete(uid); });
    }
    if (entry) entry.order = Math.max(order, entry.order);
    if (entry?.pending) await entry.pending.wait(signal);
    signal?.throwIfAborted();
    if (!entry?.key || entry !== known.get(uid) || Date.now() >= entry.until) return context;
    return { ...context, key: entry.key, routable: true };
  }
  function invalidate() {
    generation++;
    for (const entry of known.values()) entry.pending?.cancel();
    known.clear();
  }
  return { resolve, invalidate };
}
