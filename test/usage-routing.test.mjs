import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import plugin, { __test as io } from '../index.mjs';
import { manifest, signInRecord } from '../accounts.mjs';

const ok = data => Response.json({ success: true, data });
const expires = Math.floor(Date.now() / 1000) + 86400;
const site = id => ({ providerId: id, name: 'Site ' + id, siteUrl: 'https://' + id + '.example',
  userId: '42', accessToken: 'local-management-' + id });
const signed = a => signInRecord(a, { key: 'local-model-' + a.providerId, tokenId: 5 });
const field = (card, name) => card.windows.find(w => w.name === name)?.display;

async function setup(t, accounts = [site('a')], saved = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-account-'));
  const paths = io.pathsOf(directory);
  const cfg = { accounts, schedule: { time: '00:00', timeZone: 'Asia/Shanghai' } };
  const save = () => io.writeJsonAtomic(paths.accounts, cfg);
  await save();
  if (Object.keys(saved).length) await io.writeJsonAtomic(paths.auth, saved);
  const sorted = [...accounts].sort((a, b) => a.providerId.localeCompare(b.providerId));
  const hooks = await Promise.all(sorted.map((_, slot) => plugin.server({ directory }, {}, slot)));
  const byId = new Map(hooks.filter(h => h.auth).map(h => [h.auth.provider, h]));
  const hookFor = auth => byId.get(auth?.metadata?.providerId ?? auth?.provider) ?? byId.get(auth?.provider);
  const calls = [];
  const mocks = {};
  const original = globalThis.fetch;
  t.after(async () => { globalThis.fetch = original; await rm(directory, { recursive: true, force: true }); });
  globalThis.fetch = async (url, init) => {
    const u = new URL(url);
    const id = u.hostname.split('.')[0];
    const path = u.pathname;
    const headers = new Headers(init.headers);
    const call = { path, id, method: init.method, headers, init };
    calls.push(call);
    if (mocks[path]) return mocks[path](call);
    if (path === '/api/user/self') return ok({ id: 42, username: 'alice-' + id, email: id + '@example.test', group: 'plan-' + id, quota: id === 'a' ? 750000 : 2000000, used_quota: 125000 });
    if (path === '/api/user/checkin') return init.method === 'GET' ? ok({ checked_in_today: false }) : ok({ quota_awarded: 25000 });
    if (path === '/api/token/') return ok([{ id: 5, status: 1, user_id: 42 }]);
    if (path === '/api/token/5/key') return ok({ key: 'local-model-' + id });
    if (path === '/v1/models') return ok([{ id: 'common' }, { id: 'only-' + id }, 'common', 'newapi/bad', '__proto__',
      'local-management-' + id, 'sk-local-model-' + id, 'line\\nbreak']);
    if (path === '/v1/chat/completions') return new Response(null, { status: 204 });
    throw new Error('unhandled offline fixture');
  };
  const list = (auth, refresh = false) => hookFor(auth).provider.models({}, { auth, refresh });
  const card = async auth => hookFor(auth).auth.usage(async () => auth, { models: await list(auth) });
  const claim = auth => hookFor(auth).auth.checkin(async () => auth);
  const loader = auth => hookFor(auth).auth.loader(async () => auth);
  const refs = () => hooks.find(h => h.auth)?.auth.import([JSON.stringify(manifest(cfg))]);
  return { hooks, hookFor, cfg, save, paths, calls, mocks, list, card, claim, loader, refs };
}

// No external transport, no prompts: exercise only the plugin's dispatch decision.
function dispatch(loader, model, base = loader.baseURL) {
  return loader.fetch(base + '/chat/completions', { method: 'POST', body: JSON.stringify({ model }),
    headers: { Authorization: 'Bearer incoming', Cookie: 'private', 'New-Api-User': 'wrong', 'x-api-key': 'wrong' } });
}

test('usage card sanitizes identity and plan fields from the verified balance response', async t => {
  const { card, mocks } = await setup(t);
  mocks['/api/user/self'] = () => ok({ id: 42, username: '  alice\nadmin  ', email: 'alice@example.test', group: ' Pro\tPlan ' });
  const result = await card(signed(site('a')));
  assert.equal(result.user, 'alice admin');
  assert.equal(result.plan, 'Pro Plan');
});

test('separate balances, usage, rewards, grants and bonus; reads do not submit or modify history', async t => {
  const a = site('a'), b = { ...site('b'), quotaPerUsd: 1000000 };
  const { mocks, card, paths, calls } = await setup(t, [a, b]);
  mocks['/api/user/checkin'] = ({ id }) => ok(id === 'a' ? {
    stats: { checked_in_today: true, records: [{ checkin_date: io.accountDay(a, {}), quota_awarded: 50000 }] },
    grants: { available: 500000, records: [{ available: 500000, expires_at: expires }] },
  } : { checked_in_today: false, active_bonus: { status: 'active', remaining_amount: 250000, expire_at: expires } });
  const [ca, cb] = await Promise.all([card(signed(a)), card(signed(b))]);
  assert.equal(ca.balance, '$1.50'); assert.equal(cb.balance, '$2.00');
  assert.equal(ca.user, 'alice-a'); assert.equal(cb.plan, 'plan-b');
  assert.equal(field(ca, '累计用量'), '$0.25'); assert.equal(field(cb, '累计用量'), '$0.125');
  assert.equal(field(ca, '临时额度'), '$1.00'); assert.equal(field(cb, '临时额度'), '$0.25');
  assert.equal(ca.windows.find(w => w.name === '临时额度').resetsAt, new Date(expires * 1000).toISOString());
  assert.match(field(ca, '模型'), /2 个.*only-a/); assert.match(field(cb, '模型'), /2 个.*only-b/);
  assert.doesNotMatch(JSON.stringify([ca, cb]), /local-(model|management)/);
  assert.ok(calls.every(c => c.method === 'GET'));
  assert.deepEqual(await readdir(paths.base), ['accounts.json']);
});

test('native usage maps verify-pending check-in to waiting', async t => {
  const a = site('a');
  const { hooks, paths } = await setup(t, [a]);
  await io.writeJsonAtomic(paths.state, { accounts: { a: {
    checkinAttempts: { date: io.accountDay(a, {}), n: 1 },
    checkin: { outcome: 'pending', code: 'verify-pending', message: 'confirmation pending', at: new Date().toISOString() },
  } } });
  const auth = signed(a);
  const result = await hooks[0].auth.checkin(async () => auth);
  assert.equal(result.outcome, 'waiting');
});

test('manual-only and disabled stay closed through native hook, legacy manual and scheduled paths', async t => {
  const a = { ...site('anyrouter'), checkinEnabled: false, checkinTime: '00:00', routeEnabled: true, tempQuota: true };
  const b = { ...site('b'), checkinEnabled: false, checkinTime: '00:00' };
  const alias = { ...site('alias'), siteUrl: 'https://anyrouter.top', checkinEnabled: false };
  const c = { ...site('c'), checkinEnabled: false };
  const { claim, list, paths, calls, mocks, save, cfg, card, refs } = await setup(t, [a, b, alias, c]);
  const records = await refs();
  const anyRef = records.find(auth => auth.metadata.providerId === 'anyrouter');
  for (const auth of records) assert.equal((await claim(auth)).outcome, 'inactive');
  assert.equal((await io.manualCheckin(paths, 'anyrouter')).code, 'disabled');
  a.checkinEnabled = true; await save();
  await io.pollAccountCheckins(paths);
  assert.equal((await claim(anyRef)).outcome, 'inactive');
  assert.equal((await claim(signed(alias))).outcome, 'inactive');
  assert.equal(calls.length, 0);
  mocks['/api/user/checkin'] = () => ok({ checked_in_today: false,
    grants: { available: 250000, records: [{ available: 250000, expires_at: expires }] } });
  const manualCard = await card(anyRef);
  assert.equal(field(manualCard, '临时额度'), '$0.50');
  const manualModels = await list(signed(a));
  assert.ok(manualModels['only-anyrouter']);
  assert.ok(calls.some(c => c.method === 'POST' && c.path === '/api/token/5/key'));
  assert.ok(!calls.some(c => c.method === 'POST' && c.path.includes('checkin')));
  cfg.dryRun = true; await save(); calls.length = 0;
  assert.equal((await claim(signed(site('c')))).outcome, 'inactive');
  assert.ok((await card(signed(site('c')))).error);
  assert.equal(calls.length, 0);
  assert.deepEqual(await readdir(paths.base), ['accounts.json']);
});

test('shared lock and per-account claims make host, manual and legacy scheduling idempotent', async t => {
  const a = { ...site('a'), checkinTime: '00:00' };
  const bSite = site('b');
  const { claim, refs, paths, calls } = await setup(t, [a, bSite]);
  const [ref] = await refs();
  const prior = { providerId: 'untouched', outcome: 'already' };
  await io.writeJsonAtomic(paths.history, { records: [prior] });
  const lock = await io.acquireLease(paths);
  try { assert.equal((await claim(ref)).outcome, 'failed'); } finally { await io.releaseLease(lock); }
  assert.equal(calls.length, 0);
  const first = await claim(ref);
  assert.equal(first.outcome, 'claimed'); assert.equal(first.credit, 0.05);
  assert.equal((await claim(signed(a))).outcome, 'done');
  assert.ok((await io.manualCheckin(paths, 'a')).skipped);
  await io.pollAccountCheckins(paths);
  const b = signed(site('b'));
  assert.equal((await claim(b)).outcome, 'claimed');
  assert.equal((await claim(b)).outcome, 'done');
  const { records } = await io.readJson(paths.history);
  assert.deepEqual(records[0], prior);
  assert.deepEqual(records.slice(1).map(i => i.providerId), ['a', 'b']);
  assert.ok(records.slice(1).every(i => i.source === 'native'));
  assert.equal((await readdir(paths.claims)).length, 2);
  assert.equal(calls.filter(c => c.method === 'POST').length, 2);
  for (const f of [paths.state, paths.history]) assert.doesNotMatch(await readFile(f, 'utf8'), /local-(management|model)/);
});

test('identity failure, unknown status and verification challenge never submit, leak or reset the budget', async t => {
  const { claim, card, mocks, calls, paths, hookFor } = await setup(t);
  const a = signed(site('a'));
  mocks['/api/user/self'] = () => ok({ id: 43, quota: 900000 });
  assert.match((await card(a)).error, /不符/);
  assert.equal((await claim(a)).outcome, 'failed');
  assert.ok(!calls.some(c => c.path.endsWith('/checkin')));
  const bindingError = await hookFor(a).auth.usage(async () => ({}), {});
  assert.deepEqual(bindingError, { user: '', plan: '', windows: [], error: '账号绑定已变更，请重新登录' });
  delete mocks['/api/user/self'];
  mocks['/api/user/checkin'] = () => ok({ checked_in_today: null });
  assert.equal((await claim(a)).outcome, 'failed');
  mocks['/api/user/checkin'] = () => Response.json({ success: false, message: 'captcha local-management-a' }, { status: 403 });
  assert.equal((await claim(a)).outcome, 'captcha');
  mocks['/api/user/checkin'] = () => { throw new Error('local-management-a'); };
  assert.equal((await claim(a)).outcome, 'failed');
  assert.equal((await claim(a)).outcome, 'ineligible');
  assert.ok(!calls.some(c => c.method === 'POST'));
  assert.doesNotMatch(await readFile(paths.history, 'utf8'), /local-management/);
});

test('independent site catalogs reject another provider’s models; cache, headers and destinations are isolated', async t => {
  const { list, loader, calls, mocks } = await setup(t, [site('a'), site('b')]);
  let a = signed(site('a'));
  const b = signed(site('b'));
  const [one, two] = await Promise.all([list(a), list(b)]);
  assert.deepEqual(Object.keys(one), ['common', 'only-a']); assert.deepEqual(Object.keys(two), ['common', 'only-b']);
  assert.doesNotMatch(JSON.stringify([one, two]), /local-|https|newapi\//);
  const left = await loader(a), right = await loader(b);
  assert.equal(left.baseURL, 'https://a.example/v1'); assert.equal(right.baseURL, 'https://b.example/v1');
  await Promise.all([dispatch(left, 'common'), dispatch(right, 'common'), dispatch(right, 'only-b')]);
  await assert.rejects(dispatch(left, 'only-b')); await assert.rejects(dispatch(right, 'only-a'));
  await assert.rejects(dispatch(left, 'common', right.baseURL));
  mocks['/v1/models'] = () => { throw new Error('offline'); };
  assert.deepEqual(Object.keys(await list(a, true)), ['common', 'only-a']);
  await dispatch(left, 'common');
  a = b;
  await dispatch(left, 'common');
  assert.equal(calls.filter(c => c.method === 'POST').length, 5);
  for (const c of calls) {
    assert.equal(c.headers.get('authorization'), 'Bearer sk-local-model-' + c.id);
    assert.equal(c.init.redirect, 'error');
    for (const h of ['cookie', 'new-api-user', 'x-api-key']) assert.ok(!c.headers.has(h));
  }
});

test('repeated failed refreshes retain the last verified catalog until the fixed stale cutoff', async t => {
  const auth = signed(site('a'));
  const { list, mocks } = await setup(t);
  assert.deepEqual(Object.keys(await list(auth)), ['common', 'only-a']);
  mocks['/v1/models'] = () => new Response('temporary upstream failure', { status: 503 });
  assert.deepEqual(Object.keys(await list(auth, true)), ['common', 'only-a']);
  assert.deepEqual(Object.keys(await list(auth, true)), ['common', 'only-a']);
});

test('all callers sharing a failed refresh recover the same verified catalog', async t => {
  const auth = signed(site('a'));
  const { list, mocks, calls } = await setup(t);
  assert.deepEqual(Object.keys(await list(auth)), ['common', 'only-a']);
  const started = Promise.withResolvers(), release = Promise.withResolvers();
  mocks['/v1/models'] = async () => {
    started.resolve();
    await release.promise;
    return new Response('temporary upstream failure', { status: 503 });
  };
  const leader = list(auth, true);
  await started.promise;
  const follower = list(auth, true);
  await new Promise(resolve => setTimeout(resolve, 20));
  release.resolve();
  const results = await Promise.all([leader, follower]);
  assert.deepEqual(results.map(result => Object.keys(result)), [['common', 'only-a'], ['common', 'only-a']]);
  assert.equal(calls.filter(call => call.path === '/v1/models').length, 2);
});

test('ordinary catalog reads wait for an in-flight forced refresh instead of using stale models', async t => {
  const auth = signed(site('a'));
  const { list, mocks, calls } = await setup(t);
  assert.deepEqual(Object.keys(await list(auth)), ['common', 'only-a']);
  const started = Promise.withResolvers(), release = Promise.withResolvers();
  mocks['/v1/models'] = async () => {
    started.resolve();
    await release.promise;
    return new Response('forbidden', { status: 403 });
  };
  const refresh = list(auth, true);
  await started.promise;
  const ordinary = list(auth);
  await new Promise(resolve => setTimeout(resolve, 20));
  release.resolve();
  assert.deepEqual(await Promise.all([refresh, ordinary]), [{}, {}]);
  assert.equal(calls.filter(call => call.path === '/v1/models').length, 2);
});

test('failed model refresh retains the last verified catalog briefly and recovers on a later refresh', async t => {
  const auth = signed(site('a'));
  const { list, mocks, calls } = await setup(t);
  const initial = await list(auth);
  assert.deepEqual(Object.keys(initial), ['common', 'only-a']);
  mocks['/v1/models'] = () => new Response('temporary upstream failure', { status: 503 });
  const stale = await list(auth, true);
  assert.deepEqual(Object.keys(stale), ['common', 'only-a']);
  assert.equal(calls.filter(c => c.path === '/v1/models').length, 2);
  mocks['/v1/models'] = () => ok([{ id: 'common' }, { id: 'recovered' }]);
  assert.deepEqual(Object.keys(await list(auth, true)), ['common', 'recovered']);
});

test('explicit catalog auth refusal does not revive a stale model directory', async t => {
  const auth = signed(site('a'));
  const { list, mocks } = await setup(t);
  assert.deepEqual(Object.keys(await list(auth)), ['common', 'only-a']);
  mocks['/v1/models'] = () => new Response('forbidden', { status: 403 });
  assert.deepEqual(Object.keys(await list(auth, true)), []);
});

test('stale catalog recovery has an absolute cutoff and cannot roll forever', async t => {
  const auth = signed(site('a'));
  const { list, mocks } = await setup(t);
  const realNow = Date.now;
  let now = realNow();
  Date.now = () => now;
  t.after(() => { Date.now = realNow; });
  assert.deepEqual(Object.keys(await list(auth)), ['common', 'only-a']);
  mocks['/v1/models'] = () => { throw new Error('temporary offline'); };
  now += 5 * 60_000 + 29_000;
  assert.deepEqual(Object.keys(await list(auth, true)), ['common', 'only-a']);
  now += 2_000;
  assert.deepEqual(Object.keys(await list(auth, true)), []);
});

test('nonempty but invalid model rows keep the last verified catalog', async t => {
  const auth = signed(site('a'));
  const { list, mocks } = await setup(t);
  assert.deepEqual(Object.keys(await list(auth)), ['common', 'only-a']);
  mocks['/v1/models'] = () => ok([{}, { id: '' }, { name: 'missing-id' }]);
  assert.deepEqual(Object.keys(await list(auth, true)), ['common', 'only-a']);
});

test('inference forwards 400 and temporary 502/503 responses unchanged without retry', async t => {
  const auth = signed(site('a'));
  const { list, loader, mocks, calls } = await setup(t);
  await list(auth);
  const route = await loader(auth);
  for (const status of [400, 502, 503]) {
    const body = `upstream fixture ${status}`;
    mocks['/v1/chat/completions'] = () => new Response(body, { status, headers: { 'x-fixture-status': String(status) } });
    const response = await dispatch(route, 'common');
    assert.equal(response.status, status);
    assert.equal(response.headers.get('x-fixture-status'), String(status));
    assert.equal(await response.text(), body);
  }
  assert.equal(calls.filter(c => c.path === '/v1/chat/completions').length, 3);
});

test('legacy reference: unique key in memory, no key copied from provider or exposed on ambiguous refresh', async t => {
  const a = site('a');
  const { refs, list, loader, card, mocks, calls, paths, save } = await setup(t, [a]);
  const [ref] = await refs();
  const provider = { id: 'a', chat: a.siteUrl + '/v1', key: 'sk-wrong-key' };
  await io.writeJsonAtomic(paths.providers, { providers: [provider] });
  assert.deepEqual(await list(ref), {});
  assert.ok(!calls.some(c => c.path === '/v1/models'));
  provider.key = 'sk-local-model-a'; await io.writeJsonAtomic(paths.providers, { providers: [provider] });
  assert.deepEqual(Object.keys(await list(ref, true)), ['common', 'only-a']);
  const siteLoader = await loader(ref);
  await dispatch(siteLoader, 'only-a');
  mocks['/api/token/'] = () => ok([{ id: 5, status: 1, user_id: 42 }, { id: 6, status: 1, user_id: 42 }]);
  mocks['/api/user/models'] = () => ok(['not-routable']);
  calls.length = 0;
  assert.deepEqual(await list(ref, true), {}); await assert.rejects(dispatch(siteLoader, 'only-a'));
  assert.match(field(await card(ref), '模型'), /待绑定.*not-routable/);
  assert.ok(!calls.some(c => c.method === 'POST'));
  assert.doesNotMatch(JSON.stringify(ref), /local-/);
  assert.deepEqual(await io.readJson(paths.providers), { providers: [provider] });
  a.userId = '43'; await save();
  assert.deepEqual(await list(ref), {}); await assert.rejects(dispatch(siteLoader, 'common'));
});

test('reference login ignores a picks-only record kept under the same provider id', async t => {
  const a = site('a');
  const { refs, list, loader, paths } = await setup(t, [a]);
  const [ref] = await refs();
  // magpie keeps model picks for a signed-in plugin account in providers.json
  // with no route field (ownOf's picks map): it is not an old custom provider.
  await io.writeJsonAtomic(paths.providers, { providers: [{ id: 'a', name: '', key: '', models: ['only-a'], pickedFrom: ['only-a'] }] });
  assert.deepEqual(Object.keys(await list(ref, true)), ['common', 'only-a']);
  const siteLoader = await loader(ref);
  await dispatch(siteLoader, 'only-a');
  assert.deepEqual(await io.readJson(paths.providers), { providers: [{ id: 'a', name: '', key: '', models: ['only-a'], pickedFrom: ['only-a'] }] });
});

test('temporary balance enforces threshold and expiry during listing and after loader is cached', async t => {
  const a = { ...site('a'), tempQuota: true, tempQuotaMinUsd: 0.5 };
  const { list, loader, mocks, calls, save } = await setup(t, [a]);
  let available = 250000, expiry = expires;
  mocks['/api/user/checkin'] = () => ok({ grants: { available, records: [{ available, expires_at: expiry }] } });
  const auth = signed(a);
  assert.equal(Object.keys(await list(auth)).length, 2);
  const siteLoader = await loader(auth);
  available--; await assert.rejects(dispatch(siteLoader, 'common'));
  available++; expiry = 1;
  assert.deepEqual(await list(auth), {}); await assert.rejects(dispatch(siteLoader, 'common'));
  a.routeEnabled = false; await save();
  assert.deepEqual(await list(auth), {}); await assert.rejects(dispatch(siteLoader, 'common'));
  assert.ok(calls.every(c => c.method === 'GET'));
});

test('reference discovery serves surviving readers after leader cancellation', async t => {
  const { hooks, refs, calls, mocks } = await setup(t);
  const [auth] = await refs();
  const leader = new AbortController();
  const ready = Promise.withResolvers(), resume = Promise.withResolvers();
  mocks['/api/user/self'] = async () => {
    ready.resolve();
    await resume.promise;
    return ok({ id: 42, quota: 500000 });
  };
  const read = signal => hooks[0].provider.models({}, { auth, signal });
  const first = read(leader.signal);
  await ready.promise;
  const second = read();
  await new Promise(resolve => setTimeout(resolve, 30));
  leader.abort();
  resume.resolve();
  assert.deepEqual(await first, {});
  assert.deepEqual(Object.keys(await second), ['common', 'only-a']);
  assert.equal(calls.filter(c => c.path === '/api/user/self').length, 1);
  assert.equal(calls.filter(c => c.path === '/v1/models').length, 1);
});

for (const change of ['logout', 'replace', 'proxy']) {
  test(`discard directory after ${change} on disk without another listing`, async t => {
    const a = site('a'), auth = signed(a);
    const { mocks, list, save, paths } = await setup(t, [a], { a: auth });
    mocks['/v1/models'] = async () => {
      if (change === 'proxy') {
        a.proxy = 'http://proxy.example:8080';
        await save();
      } else {
        await io.writeJsonAtomic(paths.auth, change === 'logout' ? {} : { a: { ...auth, access: 'other-fixture' } });
      }
      return ok(['obsolete']);
    };
    assert.deepEqual(await list(auth), {});
    if (change !== 'proxy') assert.deepEqual(await list(auth), {});
  });

  test(`do not revive stale directory after ${change} during a failed refresh`, async t => {
    const a = site('a'), auth = signed(a);
    const { mocks, list, save, paths } = await setup(t, [a], { a: auth });
    assert.deepEqual(Object.keys(await list(auth)), ['common', 'only-a']);
    mocks['/v1/models'] = async () => {
      if (change === 'proxy') {
        a.proxy = 'http://proxy.example:8080';
        await save();
      } else {
        await io.writeJsonAtomic(paths.auth, change === 'logout' ? {} : { a: { ...auth, access: 'other-fixture' } });
      }
      return new Response('temporary upstream failure', { status: 503 });
    };
    assert.deepEqual(await list(auth, true), {});
    assert.deepEqual(await list(auth), {});
  });
}

test('read-only refresh rechecks the account after unlocked I/O and discards a replaced login', async t => {
  const a = site('a');
  const { paths, save, mocks } = await setup(t, [a]);
  let available;
  mocks['/api/user/checkin'] = async () => {
    const lease = await io.acquireLease(paths);
    available = Boolean(lease);
    try {
      a.accessToken = 'nap_changed_fixture';
      await save();
    } finally { await io.releaseLease(lease); }
    return ok({ checked_in_today: true });
  };
  const result = await io.refreshOne(paths, 'a');
  assert.equal(available, true);
  assert.equal(result.outcome, 'error');
  assert.equal(await io.readJson(paths.state, null), null);
});

test('native preflight releases the writer, excludes same-day duplicate attempts and preserves other sites', async t => {
  const a = { ...site('a'), checkinTime: '00:00' }, b = site('b');
  const { claim, paths, mocks, calls } = await setup(t, [a, b]);
  const started = Promise.withResolvers(), finish = Promise.withResolvers();
  mocks['/api/user/checkin'] = async ({ id, method }) => {
    if (method === 'POST') return ok({ quota_awarded: 25000 });
    if (id === 'a') { started.resolve(); await finish.promise; }
    return ok({ checked_in_today: false });
  };
  const work = claim(signed(a));
  await started.promise;
  const other = await claim(signed(b));
  const duplicate = await io.manualCheckin(paths, 'a');
  await io.pollAccountCheckins(paths);
  finish.resolve();
  assert.equal((await work).outcome, 'claimed');
  assert.equal(other.outcome, 'claimed');
  assert.equal(duplicate.code, 'busy');
  const state = await io.readJson(paths.state);
  for (const id of ['a', 'b']) {
    assert.equal(state.accounts[id].checkin.outcome, 'success');
    assert.equal(calls.filter(c => c.id === id && c.method === 'POST').length, 1);
  }
  assert.ok(!(await readdir(paths.base)).some(name => /lock|guard/.test(name)));
});

for (const source of ['native', 'manual', 'scheduled']) {
  test(`${source} abandons pending check-in when configuration changes before submission`, async t => {
    const a = { ...site('a'), checkinTime: '00:00' };
    const { claim, paths, mocks, calls, save } = await setup(t, [a]);
    mocks['/api/user/checkin'] = async ({ method }) => {
      if (method === 'POST') return ok({ quota_awarded: 1 });
      a.enabled = false;
      await save();
      return ok({ checked_in_today: false });
    };
    if (source === 'native') await claim(signed(a));
    else if (source === 'manual') await io.manualCheckin(paths, 'a');
    else await io.pollAccountCheckins(paths);
    assert.equal(calls.filter(c => c.method === 'POST').length, 0);
    assert.equal(await io.readJson(paths.state, null), null);
    assert.equal(await io.readJson(paths.history, null), null);
  });
}

test('run-now does not re-POST a quest result while verification backoff is active', async t => {
  const account = { ...site('birdman'), checkinFormat: 'quest', checkinCookie: 'quest=fixture' };
  const { paths, calls, mocks, save, cfg } = await setup(t, [account]);
  cfg.solver = { enabled: true, baseUrl: 'http://cf-solver:3000', timeoutSeconds: 30 };
  await save();
  const today = io.accountDay(account, cfg);
  await io.writeJsonAtomic(paths.state, { accounts: { birdman: {
    checkinAttempts: { date: today, n: 1 },
    checkin: { outcome: 'pending', code: 'verify-pending', message: 'read the site before retrying', at: new Date().toISOString() },
  } } });
  await io.writeJsonAtomic(paths.runNow, 'manual');
  mocks['/quest/'] = () => new Response('<form id="checkin"><input type="hidden" name="csrf"><div data-sitekey="sitekey"></div></form>');
  mocks['/quest/checkin'] = ({ method }) => {
    if (method === 'POST') return new Response('', { status: 303, headers: { Location: '/quest/' } });
    return new Response('<p>not signed</p>');
  };
  mocks['/solve'] = () => Response.json({ token: 'fixture' });
  await io.runOnceLocked(paths, 'manual');
  assert.equal(calls.filter(call => call.path === '/quest/checkin' && call.method === 'POST').length, 0);
  const state = await io.readJson(paths.state, null);
  assert.equal(state.accounts.birdman.checkin.code, 'verify-pending');
  assert.equal(state.accounts.birdman.checkinAttempts.n, 1);
});

test('global rounds skip reserved identities but keep the rest of the round and the pending trigger', async t => {
  const a = { ...site('a'), noticeEnabled: false, nativeProvider: true };
  const b = { ...site('b'), noticeEnabled: false, nativeProvider: true };
  const { paths, claim, mocks, calls } = await setup(t, [a, b]);
  const started = Promise.withResolvers(), finish = Promise.withResolvers();
  mocks['/api/user/checkin'] = async ({ id, method }) => {
    if (method === 'POST') return ok({ quota_awarded: 1000 });
    if (id === 'a') { started.resolve(); await finish.promise; }
    return ok({ checked_in_today: false });
  };
  const work = claim(signed(a));
  await started.promise;
  await io.writeJsonAtomic(paths.runNow, {});
  await io.tick(paths);
  const before = await io.readJson(paths.state, null);
  finish.resolve();
  assert.equal((await work).outcome, 'claimed');
  assert.equal(before?.accounts?.b?.checkin?.outcome, 'success');
  assert.deepEqual(await io.readJson(paths.runNow, null), {});
  await io.tick(paths);
  assert.equal(await io.readJson(paths.runNow, null), null);
  for (const id of ['a', 'b']) assert.equal(calls.filter(c => c.id === id && c.method === 'POST').length, 1);
});

test('a legacy numeric account retains its original user ID and schedule fields', async t => {
  const { paths, calls } = await setup(t, [{ ...site('a'), userId: '0042', checkinTime: '00:00' }]);
  await io.pollAccountCheckins(paths);
  const state = await io.readJson(paths.state, null);
  assert.equal(state?.accounts?.a?.checkin?.scheduledTime, '00:00');
  assert.equal(calls.find(c => c.method === 'POST').headers.get('New-Api-User'), '0042');
});

test('a logout during the last temporary-quota read prevents dispatch', async t => {
  const siteA = { ...site('a'), tempQuota: true };
  const auth = signed(siteA);
  const { loader, mocks, paths, calls } = await setup(t, [siteA], { a: auth });
  let reads = 0;
  mocks['/api/user/checkin'] = async () => {
    if (++reads === 2) await io.writeJsonAtomic(paths.auth, {});
    return ok({ grants: { available: 500000, records: [{ available: 500000, expires_at: expires }] } });
  };
  await assert.rejects(dispatch(await loader(auth), 'common'));
  assert.equal(reads, 2);
  assert.equal(calls.filter(c => c.method === 'POST').length, 0);
});

test('successful inference streams keep the original response, body and backpressure', async t => {
  const { loader, mocks } = await setup(t);
  let pulls = 0;
  const stream = new ReadableStream({
    pull(controller) {
      pulls++;
      controller.enqueue(new TextEncoder().encode('data: chunk\n\n'));
      controller.close();
    },
  }, { highWaterMark: 0 });
  const response = new Response(stream, { headers: { 'Content-Type': 'text/event-stream' } });
  mocks['/v1/chat/completions'] = () => response;
  const result = await dispatch(await loader(signed(site('a'))), 'common');
  assert.equal(result, response);
  assert.equal(pulls, 0);
  assert.equal(await result.text(), 'data: chunk\n\n');
});
