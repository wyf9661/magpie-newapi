import test from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as turn } from 'node:timers/promises';
import { createBindings } from '../bindings.mjs';
import { createRouting } from '../routing.mjs';

function fixture(t) {
  const calls = [];
  const saved = globalThis.fetch;
  t.after(() => { globalThis.fetch = saved; });
  globalThis.fetch = (_url, { signal }) => new Promise(resolve => {
    calls.push({ signal, finish: id => resolve(Response.json({ data: [id] })) });
  });
  const auth = { uid: 'fixture', routable: true, key: 'fixture-model-key',
    site: { providerId: 'a', siteUrl: 'https://a.example', accessToken: 'fixture-management' } };
  const routing = createRouting({ resolve: async a => a }, null, 'a');
  const read = (signal, refresh = false) => routing.models({}, { auth, signal, refresh }).then(Object.keys);
  return { auth, routing, calls, read };
}

test('20 readers share one directory even when the initiator cancels', async t => {
  const { calls, read } = fixture(t);
  const leader = new AbortController();
  const reads = [read(leader.signal), ...Array.from({ length: 19 }, () => read())];
  await turn();
  leader.abort();
  assert.equal(calls.length, 1);
  calls[0].finish('first');
  const [cancelled, ...live] = await Promise.all(reads);
  assert.deepEqual(cancelled, []);
  assert.equal(live.filter(ids => ids.join() === 'first').length, 19);
  assert.equal(calls[0].signal.aborted, false);
  assert.deepEqual(await read(), ['first']);
  assert.equal(calls.length, 1);
});

test('followers leave promptly; the last departure evicts before abort and late results cannot publish', async t => {
  const { calls, read, routing, auth } = fixture(t);
  const first = new AbortController(), last = new AbortController();
  const a = read(first.signal), b = read(last.signal);
  await turn();
  last.abort();
  assert.deepEqual(await Promise.race([b, turn().then(() => 'pending')]), []);
  assert.equal(calls[0].signal.aborted, false);
  first.abort();
  assert.equal(calls[0].signal.aborted, true);
  assert.deepEqual(await a, []);
  const replacement = read();
  await turn();
  assert.equal(calls.length, 2);
  calls[0].finish('stale');
  await turn();
  assert.equal(routing.listed(auth), undefined);
  calls[1].finish('fresh');
  assert.deepEqual(await replacement, ['fresh']);
  assert.deepEqual([...routing.listed(auth).keys()], ['fresh']);
  assert.deepEqual(await read(), ['fresh']);
  assert.deepEqual(await read(first.signal), []);
});

for (const field of ['accessToken', 'proxy']) {
  test(`changing ${field} separates generations even with the same model key`, async t => {
    const { auth, calls, read } = fixture(t);
    const old = read();
    await turn();
    auth.site = { ...auth.site, [field]: 'changed' };
    const next = read();
    await turn();
    assert.equal(calls.length, 2);
    calls[1].finish('new');
    calls[0].finish('old');
    assert.deepEqual(await old, []);
    assert.deepEqual(await next, ['new']);
    assert.deepEqual(await read(), ['new']);
  });
}

test('logout invalidates in-flight publication even when the transport ignores abort', async t => {
  const { calls, read, routing, auth } = fixture(t);
  const listing = read();
  await turn();
  assert.deepEqual(await routing.models({}, {}), {});
  calls[0].finish('stale');
  assert.deepEqual(await listing, []);
  assert.equal(routing.listed(auth), undefined);
});

test('concurrent explicit refreshes share a single new generation', async t => {
  const { calls, read } = fixture(t);
  const original = read();
  await turn();
  calls[0].finish('initial');
  assert.deepEqual(await original, ['initial']);
  const reads = Array.from({ length: 20 }, () => read(undefined, true));
  await turn();
  for (const call of calls.slice(1)) call.finish('updated');
  const results = await Promise.all(reads);
  assert.equal(calls.length, 2);
  assert.equal(results.filter(ids => ids.join() === 'updated').length, 20);
});

test('distinct immutable login snapshots cannot publish after a new binding wins', async t => {
  const { calls, read, routing, auth } = fixture(t);
  const old = read();
  await turn();
  const replacement = routing.models({}, { auth: { ...auth, key: 'fixture-new-key' } });
  await turn();
  calls[1].finish('new');
  calls[0].finish('old');
  assert.deepEqual(Object.keys(await replacement), ['new']);
  assert.deepEqual(await old, []);
});

test('a slow old resolver cannot displace a newer catalog or abort its transport', async t => {
  const { calls, auth } = fixture(t);
  const blocked = Promise.withResolvers();
  const routing = createRouting({ resolve: async a => {
    if (a === auth) await blocked.promise;
    return a;
  } }, null, 'a');
  const changed = { ...auth, key: 'new-fixture-key' };
  const old = routing.models({}, { auth });
  const fresh = routing.models({}, { auth: changed });
  await turn();
  blocked.resolve();
  await turn();
  for (const call of calls) call.finish('fresh');
  assert.deepEqual(await old, {});
  assert.deepEqual(Object.keys(await fresh), ['fresh']);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].signal.aborted, false);
});

test('a stale reference resolution cannot cancel discovery on the replacement proxy', async () => {
  const make = proxy => ({ uid: 'a', metadata: { reference: true }, enabled: true, routable: false,
    site: { providerId: 'a', userId: '42', proxy, accessToken: 'fixture-management' } });
  const old = make('old'), next = make('new');
  const gate = Promise.withResolvers(), response = Promise.withResolvers();
  const lookups = [];
  const bindings = createBindings({ resolve: async a => {
    if (a === old) await gate.promise;
    return a;
  } }, {
    oldProvider: async () => null,
    fetchBalance: async site => { lookups.push(site.proxy); await response.promise; return { id: 42 }; },
    listTokens: async () => [{ status: 1, id: 8, user_id: 42 }],
    readTokenKey: async () => 'fixture-model-key',
  });
  const resolve = a => bindings.resolve(a, { discover: true }).then(r => r.routable, () => false);
  const stale = resolve(old), current = resolve(next);
  await turn();
  gate.resolve();
  await turn();
  response.resolve();
  assert.equal(await current, true);
  assert.equal(await stale, false);
  assert.deepEqual(lookups, ['new']);
});
