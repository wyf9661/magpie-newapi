import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHub, ownPluginSpec, pluginItemIds, pluginItems } from '../hub.mjs';
import { __test as api } from '../index.mjs';

const sample = { providerId: 'sample', name: 'Sample', siteUrl: 'https://site.example', userId: '419', accessToken: 'fixture-management-token', routeEnabled: true };
async function fixture(t, extra = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-hub-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = api.pathsOf(dir);
  await api.writeJsonAtomic(paths.accounts, { accounts: [sample], ...extra });
  await api.writeJsonAtomic(paths.providers, { providers: [] });
  return { paths, hub: createHub({ ...api, paths }) };
}

function boundProvider(key = 'fixture-inference-key') {
  return { id: 'sample', name: 'Sample', chat: 'https://site.example/v1', responses: 'https://site.example/v1', balanceURL: 'https://site.example/api/usage/token', headers: { 'New-Api-User': '419' }, key };
}

test('plugin ownership matching is exact', () => {
  assert.equal(ownPluginSpec('github:wyf9661/magpie-newapi-checkin'), true);
  assert.equal(ownPluginSpec('github:wyf9661/magpie-newapi-checkin#feature/refactor'), true);
  assert.equal(ownPluginSpec('github:wyf9661/magpie-newapi'), true);
  assert.equal(ownPluginSpec('github:wyf9661/magpie-newapi#feature/refactor'), true);
  assert.equal(ownPluginSpec('github:wyf9661/magpie-newapi-fork#abc'), false);
  assert.equal(ownPluginSpec('github:other/magpie-newapi-checkin#abc'), false);
  assert.equal(ownPluginSpec('github:other/magpie-newapi#abc'), false);
  const normalized = pluginItems({ registryKey: { id: 'value-id', spec: 'github:someone/external' } });
  assert.deepEqual(pluginItemIds(normalized[0]).sort(), ['registryKey', 'value-id']);
});

test('site CRUD is locked, revision checked and never returns secrets', async t => {
  const { paths, hub } = await fixture(t);
  let result = await hub.list();
  assert.equal(result.sites.length, 1);
  assert.ok(!JSON.stringify(result).includes(sample.accessToken));
  const updated = await hub.update('sample', { checkinEnabled: false }, result.revision);
  assert.equal(updated.sites[0].checkinEnabled, false);
  await assert.rejects(() => hub.update('sample', { checkinEnabled: true }, result.revision), /revision/);
  await assert.rejects(() => hub.update('sample', { siteUrl: 'https://other.example' }, updated.revision), /rebind/);
  const pinned = await hub.update('sample', { checkinSite: 'https://checkin.example/v1/' }, updated.revision);
  assert.equal((await api.readJson(paths.accounts)).accounts[0].checkinSite, 'https://checkin.example');
  assert.equal(pinned.sites[0].checkinSite, 'https://checkin.example');
  await assert.rejects(() => hub.update('sample', { checkinSite: 'http://checkin.example' }, pinned.revision), /check-in site/);
  const cleared = await hub.update('sample', { checkinSite: '' }, pinned.revision);
  assert.equal(cleared.sites[0].checkinSite, null);
  assert.equal(Object.hasOwn((await api.readJson(paths.accounts)).accounts[0], 'checkinSite'), false);
});

test('quest format and its check-in cookie are editable without echoing the cookie', async t => {
  const { paths, hub } = await fixture(t);
  const listed = await hub.list();
  assert.equal(listed.sites[0].checkinFormat, null);
  assert.equal(listed.sites[0].checkinCookieConfigured, false);
  const updated = await hub.update('sample', { checkinFormat: 'quest', checkinCookie: 'quest_session=abc' }, listed.revision);
  const saved = (await api.readJson(paths.accounts)).accounts[0];
  assert.equal(saved.checkinFormat, 'quest');
  assert.equal(saved.checkinCookie, 'quest_session=abc');
  assert.equal(updated.sites[0].checkinFormat, 'quest');
  assert.equal(updated.sites[0].checkinCookieConfigured, true);
  assert.ok(!JSON.stringify(updated).includes('quest_session=abc'));
  await assert.rejects(() => hub.update('sample', { checkinFormat: 'form' }, updated.revision), /check-in format/);
  const switched = await hub.update('sample', { checkinFormat: 'standard' }, updated.revision);
  assert.equal(switched.sites[0].checkinFormat, null);
  assert.equal(switched.sites[0].checkinCookieConfigured, false);
  const switchedSaved = (await api.readJson(paths.accounts)).accounts[0];
  assert.equal(Object.hasOwn(switchedSaved, 'checkinFormat'), false);
  assert.equal(Object.hasOwn(switchedSaved, 'checkinCookie'), false);
  await assert.rejects(() => hub.update('sample', { checkinCookie: 'quest_session=abc' }, switched.revision), /requires the quest/);
});

test('quest login credentials are editable, hidden and dropped when leaving the quest format', async t => {
  const { paths, hub } = await fixture(t);
  const listed = await hub.list();
  assert.equal(listed.sites[0].checkinLoginConfigured, false);
  const updated = await hub.update('sample', {
    checkinFormat: 'quest', checkinCookie: 'quest_session=abc',
    checkinUsername: 'wyf9661', checkinPassword: 'pw-12345',
  }, listed.revision);
  assert.equal(updated.sites[0].checkinLoginConfigured, true);
  assert.ok(!JSON.stringify(updated).includes('pw-12345'));
  const saved = (await api.readJson(paths.accounts)).accounts[0];
  assert.equal(saved.checkinUsername, 'wyf9661');
  assert.equal(saved.checkinPassword, 'pw-12345');
  await assert.rejects(() => hub.update('sample', { checkinUsername: '' }, updated.revision), /must be set together/);
  const cleared = await hub.update('sample', { checkinUsername: '', checkinPassword: '' }, updated.revision);
  assert.equal(cleared.sites[0].checkinLoginConfigured, false);
  const restored = await hub.update('sample', { checkinUsername: 'wyf9661', checkinPassword: 'pw-12345' }, cleared.revision);
  const switched = await hub.update('sample', { checkinFormat: 'standard' }, restored.revision);
  assert.equal(switched.sites[0].checkinLoginConfigured, false);
  const switchedSaved = (await api.readJson(paths.accounts)).accounts[0];
  assert.equal(Object.hasOwn(switchedSaved, 'checkinUsername'), false);
  assert.equal(Object.hasOwn(switchedSaved, 'checkinPassword'), false);
});

test('changing checkinSite drops the stored quest login credentials', async t => {
  const { paths, hub } = await fixture(t);
  let listed = await hub.list();
  const withCreds = await hub.update('sample', {
    checkinFormat: 'quest', checkinCookie: 'quest_session=abc',
    checkinUsername: 'wyf9661', checkinPassword: 'pw-12345',
  }, listed.revision);
  const moved = await hub.update('sample', { checkinSite: 'https://checkin.example' }, withCreds.revision);
  assert.equal(moved.sites[0].checkinLoginConfigured, false);
  const saved = (await api.readJson(paths.accounts)).accounts[0];
  assert.equal(saved.checkinSite, 'https://checkin.example');
  assert.equal(Object.hasOwn(saved, 'checkinUsername'), false);
  assert.equal(Object.hasOwn(saved, 'checkinPassword'), false);
  // Re-stating the same checkinSite keeps the credentials.
  const again = await hub.update('sample', {
    checkinFormat: 'quest', checkinCookie: 'quest_session=abc',
    checkinUsername: 'wyf9661', checkinPassword: 'pw-12345',
  }, moved.revision);
  const same = await hub.update('sample', { checkinSite: 'https://checkin.example' }, again.revision);
  assert.equal(same.sites[0].checkinLoginConfigured, true);
});

test('site add accepts a validated checkinSite override', async t => {
  const { paths, hub } = await fixture(t, { accounts: [] });
  const added = await hub.add({ ...sample, checkinSite: 'https://checkin.example/' });
  assert.equal(added.sites[0].providerId, 'sample');
  assert.equal(added.sites[0].checkinSite, 'https://checkin.example');
  assert.equal((await api.readJson(paths.accounts)).accounts[0].checkinSite, 'https://checkin.example');
  await assert.rejects(() => hub.add({ ...sample, providerId: 'other', userId: '420', checkinSite: 'http://checkin.example' }), /check-in site/);
});

test('first add works with empty config; duplicate ids and bad json fail closed', async t => {
  const { paths, hub } = await fixture(t, { accounts: [] });
  const added = await hub.add(sample);
  assert.equal(added.sites[0].providerId, 'sample');
  assert.equal(added.sites[0].routeEnabled, true);
  assert.equal((await api.readJson(paths.accounts)).accounts[0].nativeProvider, true);
  assert.equal((await hub.ensure('sample', true)).action, 'native-provider');
  assert.equal((await hub.reconcile('sample')).action, 'native-provider');
  await assert.rejects(() => hub.add(sample), /duplicate/);
  await assert.rejects(() => hub.add({ ...sample, providerId: 'not_magpie_id' }), /provider id/);
  await writeFile(paths.accounts, '{bad');
  await assert.rejects(() => hub.add({ ...sample, providerId: 'second' }));
  assert.equal(await readFile(paths.accounts, 'utf8'), '{bad');
});

test('add rejects object-shaped route groups and unrelated plugin specs', async t => {
  const { paths, hub } = await fixture(t, { accounts: [] });
  await api.writeJsonAtomic(paths.providers, { providers: {}, groups: { taken: { members: [] } } });
  await api.writeJsonAtomic(join(paths.base, '..', 'plugin-providers.json'), {
    ownAdd: { id: 'newapi-add', spec: 'github:wyf9661/magpie-newapi#abc' },
    'registry-plugin-taken': { id: 'plugin-taken', spec: 'github:someone/magpie-newapi-checkin-fork#abc' },
    'registry-exact-taken': { id: 'exact-taken', spec: 'github:someone/other-plugin#abc' },
  });
  await assert.rejects(() => hub.add({ ...sample, providerId: 'taken' }), /route group/);
  await assert.rejects(() => hub.add({ ...sample, providerId: 'registry-plugin-taken' }), /another plugin/);
  await assert.rejects(() => hub.add({ ...sample, providerId: 'plugin-taken' }), /another plugin/);
  await assert.rejects(() => hub.add({ ...sample, providerId: 'exact-taken' }), /another plugin/);
});

test('add uses an immutable snapshot while waiting for the configuration lease', async t => {
  const { paths } = await fixture(t, { accounts: [] });
  let release;
  const acquireLease = async () => { await new Promise(resolve => { release = resolve; }); return { close: async () => {} }; };
  const releaseLease = async lease => lease.close();
  const hub = createHub({ ...api, paths, acquireLease, releaseLease });
  const input = { ...sample, providerId: 'snapshot-site' };
  const pending = hub.add(input);
  input.accessToken = 'sk-model-key-mutation';
  release();
  await assert.doesNotReject(pending);
  assert.equal((await api.readJson(paths.accounts)).accounts[0].accessToken, sample.accessToken);
});

test('config-only direct sites support list, update, ensure and removal only after host sign-ins are gone', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-hub-direct-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const paths = api.pathsOf(directory);
  const site = { providerId: 'directly', name: 'Direct', siteUrl: 'https://direct.example' };
  const directAuth = uid => ({ type: 'oauth', refresh: '', expires: 0, access: 'sk-' + uid, uid, accountId: 'key',
    metadata: { source: 'newapi-checkin', providerId: 'directly', siteUrl: 'https://direct.example', kind: 'direct' } });
  await api.writeJsonAtomic(paths.accounts, { accounts: [], directSites: [site] });
  await api.writeJsonAtomic(paths.providers, { providers: [] });
  await api.writeJsonAtomic(paths.auth, { directly: directAuth('direct_a'),
    'directly#two': directAuth('direct_b'), other: { type: 'api', key: 'other' } });
  const calls = [];
  const hub = createHub({ ...api, paths,
    fetchBalance: (...args) => { calls.push(['balance', ...args]); throw new Error('no panel'); },
    runMagpie: (...args) => { calls.push(['cli', ...args]); throw new Error('no cli'); },
  });
  let listed = await hub.list();
  const row = listed.sites.find(s => s.providerId === 'directly');
  assert.ok(row?.direct);
  assert.equal(row.name, 'Direct');
  assert.equal(row.checkinEnabled, false);
  assert.equal(row.enabled, true);
  assert.equal(Object.hasOwn(row, 'userId'), false, 'direct rows carry no panel account placeholder');
  assert.equal(Object.hasOwn(row, 'accessTokenConfigured'), false);
  assert.equal((await hub.ensure('directly', true)).action, 'native-provider');
  assert.equal((await hub.reconcile('directly')).action, 'native-provider');
  assert.deepEqual(calls, [], 'direct-only site operations never touch panel or CLI providers');
  const updated = await hub.update('directly', {
    name: 'Renamed', enabled: false, routeEnabled: false, proxy: 'http://127.0.0.1:8080',
  }, listed.revision);
  let saved = await api.readJson(paths.accounts);
  assert.deepEqual(saved.directSites[0], {
    providerId: 'directly', name: 'Renamed', siteUrl: 'https://direct.example',
    enabled: false, routeEnabled: false, proxy: 'http://127.0.0.1:8080',
  });
  assert.equal(updated.sites.find(s => s.providerId === 'directly').name, 'Renamed');
  await assert.rejects(() => hub.update('directly', { checkinEnabled: false }, updated.revision), /direct site/);
  await assert.rejects(() => hub.update('directly', { siteUrl: 'https://other.example' }, updated.revision), /rebind/);
  await assert.rejects(() => hub.remove('directly', updated.revision), /sign out/i);
  saved = await api.readJson(paths.accounts);
  assert.equal(saved.directSites.length, 1);
  assert.deepEqual(Object.keys(await api.readJson(paths.auth)).sort(), ['directly', 'directly#two', 'other']);
  await api.writeJsonAtomic(paths.auth, { other: { type: 'api', key: 'other' } });
  const removed = await hub.remove('directly', updated.revision);
  saved = await api.readJson(paths.accounts);
  assert.equal(saved.directSites, undefined);
  assert.equal(removed.sites.some(s => s.providerId === 'directly'), false);
  assert.deepEqual(Object.keys(await api.readJson(paths.auth)), ['other']);
});

test('site removal refuses provider-id, prefix, site-bound and legacy-alias host auth', async t => {
  const directSite = { providerId: 'solo', name: 'Solo', siteUrl: 'https://solo.example' };
  const directAuth = (key, metadata) => ({ type: 'oauth', refresh: '', expires: 0, access: 'sk-' + key, uid: 'uid-' + key,
    metadata: { source: 'newapi-checkin', providerId: 'solo', siteUrl: 'https://solo.example', kind: 'direct', ...metadata } });
  const legacySite = { ...sample, providerId: 'caroline', siteUrl: 'https://caroline.example' };
  const legacyUid = api.identity(legacySite).uid;
  const cases = [
    { name: 'provider id', site: directSite, direct: true, auth: { solo: directAuth('solo') } },
    { name: 'provider id without plugin metadata', site: directSite, direct: true, auth: { solo: { type: 'api', key: 'foreign' } } },
    { name: 'provider prefix', site: directSite, direct: true, auth: { 'solo#two': directAuth('two') } },
    { name: 'site URL binding', site: directSite, direct: true, auth: { foreign: directAuth('foreign', { providerId: 'foreign' }) } },
    { name: 'legacy alias', site: legacySite, direct: false, auth: {
      newapi: { type: 'oauth', refresh: '', expires: 0, access: legacySite.accessToken, uid: legacyUid,
        metadata: { source: 'newapi-checkin', siteUrl: legacySite.siteUrl, userId: legacySite.userId,
          reference: false, legacyId: legacySite.providerId, modelKey: 'sk-fixture-key' } },
    } },
  ];
  for (const item of cases) {
    const directory = await mkdtemp(join(tmpdir(), 'newapi-hub-refuse-'));
    t.after(() => rm(directory, { recursive: true, force: true }));
    const paths = api.pathsOf(directory);
    await api.writeJsonAtomic(paths.accounts, item.direct ? { accounts: [], directSites: [item.site] } : { accounts: [item.site] });
    await api.writeJsonAtomic(paths.providers, { providers: [] });
    await api.writeJsonAtomic(paths.auth, item.auth);
    const beforeAccounts = await readFile(paths.accounts, 'utf8');
    const beforeAuth = await readFile(paths.auth, 'utf8');
    const hub = createHub({ ...api, paths });
    await assert.rejects(() => hub.remove(item.site.providerId), /sign out/i, item.name);
    assert.equal(await readFile(paths.accounts, 'utf8'), beforeAccounts, item.name + ' config unchanged');
    assert.equal(await readFile(paths.auth, 'utf8'), beforeAuth, item.name + ' auth unchanged');
  }
});

test('account site removal succeeds without creating or changing host auth', async t => {
  const { paths, hub } = await fixture(t);
  const listed = await hub.list();
  const removed = await hub.remove('sample', listed.revision);
  assert.deepEqual(removed.sites, []);
  assert.deepEqual(await api.readJson(paths.accounts), { accounts: [] });
  await assert.rejects(() => readFile(paths.auth, 'utf8'), error => error.code === 'ENOENT');
});

test('fault-injected accounts persistence failure leaves host auth untouched', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-hub-fault-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const paths = api.pathsOf(directory);
  const site = { providerId: 'solo', name: 'Solo', siteUrl: 'https://solo.example' };
  await api.writeJsonAtomic(paths.accounts, { accounts: [], directSites: [site] });
  await api.writeJsonAtomic(paths.providers, { providers: [] });
  await api.writeJsonAtomic(paths.auth, { other: { type: 'api', key: 'other' } });
  const beforeAuth = await readFile(paths.auth, 'utf8');
  const hub = createHub({ ...api, paths,
    writeJsonAtomic: async (path, value) => {
      if (path === paths.accounts) throw new Error('injected accounts persistence failure');
      return api.writeJsonAtomic(path, value);
    },
  });
  await assert.rejects(() => hub.remove('solo'), /injected accounts persistence failure/);
  assert.equal((await api.readJson(paths.accounts)).directSites.length, 1);
  assert.equal(await readFile(paths.auth, 'utf8'), beforeAuth);
});

test('site removal fails closed when a host sign-in saves auth during config persistence', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-hub-race-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const paths = api.pathsOf(directory);
  const site = { providerId: 'solo', name: 'Solo', siteUrl: 'https://solo.example' };
  await api.writeJsonAtomic(paths.accounts, { accounts: [], directSites: [site] });
  await api.writeJsonAtomic(paths.providers, { providers: [] });
  let injected = false;
  const hub = createHub({ ...api, paths,
    writeJsonAtomic: async (path, value) => {
      if (path === paths.accounts && !injected) {
        injected = true;
        await api.writeJsonAtomic(paths.auth, { solo: { type: 'oauth', refresh: '', expires: 0, access: 'sk-solo', uid: 'uid-solo',
          metadata: { source: 'newapi-checkin', providerId: 'solo', siteUrl: 'https://solo.example', kind: 'direct' } } });
      }
      return api.writeJsonAtomic(path, value);
    },
  });
  await assert.rejects(() => hub.remove('solo'), /raced|sign out/i);
  assert.equal((await api.readJson(paths.accounts)).directSites.length, 1);
  assert.deepEqual(Object.keys(await api.readJson(paths.auth)), ['solo']);
});

test('effective provider IDs stay unique across accounts and direct sites', async t => {
  assert.throws(() => api.validateConfig({
    accounts: [{ ...sample, nativeProviderId: 'newapi' }],
    directSites: [{ providerId: 'newapi', name: 'Direct', siteUrl: 'https://direct.example' }],
  }), /invalid direct site|duplicate provider id/);
  assert.throws(() => api.validateConfig({
    accounts: [sample],
    directSites: [{ providerId: 'newapi', name: 'Direct', siteUrl: 'https://direct.example' }],
  }), /invalid direct site/);
  assert.throws(() => api.validateConfig({
    accounts: [{ ...sample, nativeProviderId: 'newapi' },
      { ...sample, providerId: 'other', siteUrl: 'https://other.example', nativeProviderId: 'newapi' }],
    directSites: [],
  }), /duplicate provider id/);
  const directory = await mkdtemp(join(tmpdir(), 'newapi-hub-alias-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const paths = api.pathsOf(directory);
  const site = { ...sample, providerId: 'caroline', siteUrl: 'https://caroline.example' };
  const uid = api.identity(site).uid;
  await api.writeJsonAtomic(paths.accounts, { accounts: [site],
    directSites: [{ providerId: 'newapi', name: 'Direct', siteUrl: 'https://direct.example' }] });
  await api.writeJsonAtomic(paths.providers, { providers: [] });
  await api.writeJsonAtomic(paths.auth, {
    newapi: { type: 'oauth', refresh: '', expires: 0, access: site.accessToken, uid,
      metadata: { source: 'newapi-checkin', siteUrl: site.siteUrl, userId: site.userId,
        reference: false, legacyId: site.providerId, modelKey: 'sk-fixture-inference-key' } },
  });
  await assert.rejects(() => api.siteAtSlot(paths, 0), /site provider ID conflict|invalid direct site/);
  assert.deepEqual(await api.server({ directory }), {}, 'an effective ID conflict disables registration instead of duplicating hooks');
  const hub = createHub({ ...api, paths });
  await assert.rejects(() => hub.addDirect({ providerId: 'newapi', name: 'Other', siteUrl: 'https://other.example' }),
    /invalid direct site|conflicts|duplicate/);
});

test('provider key normalization respects the 512-character boundary', async t => {
  const { paths } = await fixture(t);
  const hub = createHub({ ...api, paths, fetchBalance: async () => ({ id: '419' }) });
  const raw = 'k'.repeat(509);
  const ok = await hub.plan({ ...sample, apiKey: raw }, { accounts: [sample] });
  assert.equal(ok.action, 'create');
  assert.equal(ok.key, 'sk-' + raw);
  assert.equal(ok.key.length, 512);
  const tooLong = await hub.plan({ ...sample, apiKey: 'k'.repeat(510) }, { accounts: [sample] });
  assert.equal(tooLong.action, 'conflict');
  assert.equal(tooLong.code, 'explicit-key-invalid');
});

test('hub plan and ensure reject prefixed management and reused sk- keys before CLI or state changes', async t => {
  const managed = { ...sample, accessToken: 'management_fixture_token' };
  for (const apiKey of ['sk-' + 'nap_' + 'fixture_token', 'sk-' + 'sk-' + 'fixture_token', 'sk-' + managed.accessToken]) {
    const { paths } = await fixture(t, { accounts: [{ ...managed, apiKey }] });
    const calls = [];
    const writes = [];
    const hub = createHub({ ...api, paths,
      runMagpie: async (...args) => { calls.push(args); throw new Error('must not run CLI'); },
      setProviderKey: async (...args) => { writes.push(args); throw new Error('must not write key'); },
      fetchBalance: async () => ({ id: '419' }),
      listTokens: async () => { throw new Error('must not list tokens'); },
      revealKeys: async () => { throw new Error('must not reveal keys'); },
    });
    const plan = await hub.plan({ ...managed, apiKey }, { accounts: [{ ...managed, apiKey }] });
    assert.equal(plan.action, 'conflict');
    assert.equal(plan.code, 'explicit-key-invalid');
    let result, failure;
    try { result = await hub.ensure('sample', true); } catch (error) { failure = error; }
    if (failure) assert.match(failure.message, /invalid API key|invalid inference API key/);
    else {
      assert.equal(result.action, 'conflict');
      assert.equal(result.code, 'explicit-key-invalid');
    }
    assert.deepEqual(calls, []);
    assert.deepEqual(writes, []);
    assert.equal(await api.readJson(join(paths.base, 'providers-managed.json'), null), null);
    assert.deepEqual(await api.readJson(paths.providers), { providers: [] });
    assert.equal((await api.readJson(paths.accounts)).accounts[0].apiKey, apiKey);
  }
});

test('provider plan never treats a management token as a model API key', async t => {
  const { paths } = await fixture(t);
  const calls = [];
  const hub = createHub({ ...api, paths, runMagpie: async (...args) => { calls.push(args); }, fetchBalance: async () => ({ id: '419' }), listTokens: async () => [{ id: 1, status: 1, user_id: '419' }], revealKeys: async () => new Map([['1', 'fixture-inference-key']]) });
  const plan = await hub.ensure('sample', false);
  assert.equal(plan.action, 'create');
  assert.deepEqual(calls, []);
  assert.ok(!JSON.stringify(plan).includes('fixture-inference-key'));
  assert.ok(!JSON.stringify(plan).includes(sample.accessToken));
});

test('legacy background sync refuses to rebind an existing provider key to another valid token', async t => {
  const { paths } = await fixture(t);
  await api.writeJsonAtomic(paths.providers, { providers: [boundProvider('sk-current-owned-key')] });
  const writes = [];
  const calls = [];
  const hub = createHub({ ...api, paths,
    runMagpie: async (...args) => { calls.push(args); return ''; },
    fetchBalance: async () => ({ id: '419' }),
    listTokens: async () => [{ id: 1, status: 1, user_id: '419' }],
    revealKeys: async () => new Map([['1', 'sk-different-token-key']]),
    setProviderKey: async (...args) => { writes.push(args); },
  });
  const result = await hub.ensure('sample', true);
  assert.equal(result.action, 'conflict');
  assert.equal(result.code, 'existing-key-not-bound-to-unique-owned-token');
  assert.deepEqual(writes, []);
  assert.deepEqual(calls, []);
  assert.equal((await api.readJson(paths.providers)).providers[0].key, 'sk-current-owned-key');
  assert.doesNotMatch(JSON.stringify(result), /sk-current-owned-key|sk-different-token-key/);
});

test('missing or mismatched token owner fails closed before revealing or writing keys', async t => {
  for (const token of [{ id: 1, status: 1 }, { id: 1, status: 1, user_id: '420' }]) {
    const { paths } = await fixture(t);
    await api.writeJsonAtomic(paths.providers, { providers: [boundProvider('sk-current-owned-key')] });
    const calls = [];
    const hub = createHub({ ...api, paths,
      runMagpie: async (...args) => { calls.push(args); return ''; },
      fetchBalance: async () => ({ id: '419' }),
      listTokens: async () => [token],
      revealKeys: async () => { throw new Error('unowned token key must not be read'); },
      setProviderKey: async (...args) => { calls.push(['set-key', ...args]); },
    });
    const result = await hub.ensure('sample', true);
    assert.equal(result.action, 'conflict');
    assert.deepEqual(calls, []);
    assert.equal((await api.readJson(paths.providers)).providers[0].key, 'sk-current-owned-key');
  }
});

test('legacy scheduler key sync never replaces a different provider key or trusts unknown token ownership', async t => {
  const { paths } = await fixture(t);
  await api.writeJsonAtomic(paths.providers, { providers: [boundProvider('sk-current-owned-key')] });
  const writes = [];
  const operations = {
    fetchBalance: async () => ({ id: '419' }),
    listTokens: async () => [{ id: 1, status: 1, user_id: '419' }],
    revealKeys: async () => new Map([['1', 'sk-different-token-key']]),
    setProviderKey: async (...args) => writes.push(args),
  };
  const conflict = await api.syncKey(sample, paths, { enabled: true }, operations);
  assert.equal(conflict.action, 'conflict');
  assert.deepEqual(writes, []);
  operations.listTokens = async () => [{ id: 1, status: 1, user_id: '420' }];
  operations.revealKeys = async () => { throw new Error('must not reveal an unowned token'); };
  const wrongUser = await api.syncKey(sample, paths, { enabled: true }, operations);
  assert.equal(wrongUser.action, 'conflict');
  assert.deepEqual(writes, []);
  operations.listTokens = async () => [{ id: 1, status: 1 }];
  const unknownOwner = await api.syncKey(sample, paths, { enabled: true }, operations);
  assert.equal(unknownOwner.action, 'conflict');
  assert.deepEqual(writes, []);
  assert.equal((await api.readJson(paths.providers)).providers[0].key, 'sk-current-owned-key');
});

test('explicit apiKey is used without listing or revealing site tokens and stays secret in summaries', async t => {
  const { paths, hub } = await fixture(t, { accounts: [{ ...sample, apiKey: 'sk-explicit-inference-key' }] });
  const calls = [];
  const custom = createHub({ ...api, paths, fetchBalance: async () => ({ id: '419' }), listTokens: async () => { throw new Error('must not list tokens'); }, revealKeys: async () => { throw new Error('must not reveal keys'); }, runMagpie: async (...args) => calls.push(args) });
  const plan = await custom.ensure('sample', false);
  assert.equal(plan.action, 'create');
  assert.ok(!JSON.stringify(plan).includes('sk-explicit-inference-key'));
  assert.ok(!JSON.stringify(await hub.list()).includes('sk-explicit-inference-key'));
  assert.deepEqual(calls, []);
});

test('legacy routeEnabled omission is unmanaged and never triggers provider writes', async t => {
  const { paths } = await fixture(t, { accounts: [{ ...sample, routeEnabled: undefined }] });
  const calls = [];
  const hub = createHub({ ...api, paths, runMagpie: (...args) => { calls.push(args); }, fetchBalance: () => { throw new Error('must not access site'); } });
  assert.equal((await hub.ensure('sample', true)).action, 'unmanaged');
  await hub.pollProvidersLocked(true);
  assert.deepEqual(calls, []);
});

test('explicit routeEnabled=false is reconciled by the background provider poll', async t => {
  const { paths } = await fixture(t, { accounts: [{ ...sample, routeEnabled: false }] });
  await api.writeJsonAtomic(paths.providers, { providers: [boundProvider('sk-explicit-inference-key')] });
  const calls = [];
  const hub = createHub({ ...api, paths, runMagpie: async args => { calls.push(args); return ''; } });
  await hub.pollProvidersLocked(true);
  assert.ok(calls.some(args => args[0] === 'provider' && args[1] === 'off' && args[2] === 'sample'));
});

test('temporary quota never toggles an unmanaged legacy provider', async t => {
  const { paths } = await fixture(t);
  let called = false;
  const account = { ...sample, routeEnabled: undefined, tempQuota: true };
  const result = await api.applyTempQuota(account, 0, { accounts: {} }, paths, { enabled: true });
  assert.equal(result, 'disabled-config');
  assert.equal(called, false);
});

test('provider conflict and mismatched identity never change routing', async t => {
  const { paths } = await fixture(t);
  await api.writeJsonAtomic(paths.providers, { providers: [{ ...boundProvider(), chat: 'https://wrong.example/v1', key: 'private' }] });
  let called = false;
  const hub = createHub({ ...api, paths, runMagpie: () => { called = true; }, fetchBalance: async () => ({ id: '419' }) });
  assert.equal((await hub.ensure('sample', true)).action, 'conflict');
  assert.equal(called, false);
});

test('provider creation is journaled, bound, kept off until model refresh, then enabled', async t => {
  const { paths } = await fixture(t, { accounts: [{ ...sample, name: 'Site (victim)' }] });
  const calls = [];
  let off = true;
  const key = 'sk-fixture-inference-key';
  const runMagpie = async (args, _timeout, stdin) => {
    calls.push({ args, stdin });
    const [verb, action, id] = args;
    if (verb === 'provider' && action === 'add') {
      await api.writeJsonAtomic(paths.providers, { providers: [{ ...boundProvider(''), key: '' }] });
      return '✓ added Site (victim) (sample)\n  no models exposed yet\n';
    }
    if (verb === 'provider' && action === 'off') { off = true; return ''; }
    if (verb === 'provider' && action === 'keys') return key;
    if (verb === 'provider' && action === 'set') return '';
    if (verb === 'provider' && action === 'refresh') return '✓ 4 models from site.example\n';
    if (verb === 'provider' && action === 'on') { off = false; return ''; }
    if (verb === 'providers') return `Sample custom  sample  https://site.example  ${off ? '○ switched off' : '● switched on'}\n`;
    throw new Error(`unexpected command: ${args.join(' ')}`);
  };
  const hub = createHub({
    ...api, paths, runMagpie,
    fetchBalance: async () => ({ id: '419' }),
    listTokens: async () => [{ id: 1, status: 1, user_id: '419' }],
    revealKeys: async () => new Map([['1', key]]),
    setProviderKey: async (_id, value) => {
      assert.equal(value, key);
      const doc = await api.readJson(paths.providers, null);
      doc.providers[0].key = key;
      await api.writeJsonAtomic(paths.providers, doc);
    },
    liveProvider: async (id, account, livePaths) => {
      assert.equal(id, 'sample');
      assert.equal(account.providerId, 'sample');
      assert.equal(livePaths.providers, paths.providers);
      return { off };
    },
  });
  const result = await hub.ensure('sample', true);
  assert.deepEqual(result, { providerId: 'sample', action: 'created-on', models: 4, code: 'ready' });
  assert.equal(off, false);
  assert.deepEqual(calls.map(c => c.args.slice(0, 3)), [
    ['provider', 'add', 'Site (victim)'],
    ['provider', 'off', 'sample'],
    ['provider', 'keys', 'sample'],
    ['provider', 'set', 'sample'],
    ['provider', 'refresh', 'sample'],
    ['provider', 'on', 'sample'],
  ]);
  assert.equal(calls.find(c => c.args[1] === 'add').args.includes(`balance=https://site.example/api/usage/token`), true);
  assert.ok(!JSON.stringify(result).includes(key));
});

test('temporary quota provider route off then on restores plugin ownership', async t => {
  const { paths } = await fixture(t, { accounts: [{ ...sample, tempQuota: true, apiKey: 'sk-explicit-inference-key' }] });
  await api.writeJsonAtomic(paths.providers, { providers: [boundProvider('sk-explicit-inference-key')] });
  await api.writeJsonAtomic(join(paths.base, 'providers-managed.json'), { sites: { sample: { created: true, routeOff: false } } });
  await api.writeJsonAtomic(paths.control, { managed: {}, manualOn: { sample: true }, pending: {} });
  let off = false;
  const runMagpie = async args => {
    if (args[0] === 'provider' && args[1] === 'off') { off = true; return ''; }
    if (args[0] === 'provider' && args[1] === 'on') { off = false; return ''; }
    if (args[0] === 'providers') return `Sample custom  sample  https://site.example  ${off ? '○ switched off' : '● switched on'}\\n`;
    return '';
  };
  const adopt = async (_account, controlPaths) => {
    const control = await api.readJson(controlPaths.control, { managed: {}, manualOn: {}, pending: {} });
    delete control.manualOn.sample;
    control.managed.sample = true;
    await api.writeJsonAtomic(controlPaths.control, control);
  };
  const hub = createHub({ ...api, paths, runMagpie, fetchBalance: async () => ({ id: '419' }), adoptCreatedTempProvider: adopt, liveProvider: async () => ({ off }) });
  await hub.update('sample', { routeEnabled: false });
  assert.equal((await hub.ensure('sample', true)).action, 'off');
  assert.equal(off, true);
  await hub.update('sample', { routeEnabled: true });
  assert.equal((await hub.ensure('sample', true)).action, 'waiting-for-temporary-quota');
  const control = await api.readJson(paths.control, null);
  assert.equal(control.managed.sample, true);
  assert.equal(control.manualOn.sample, undefined);
  assert.equal(off, true);
});

test('reconciled provider remains off during background polling until explicit ensure', async t => {
  const { paths } = await fixture(t);
  await api.writeJsonAtomic(paths.providers, { providers: [boundProvider('fixture-inference-key')] });
  await api.writeJsonAtomic(join(paths.base, 'providers-managed.json'), { sites: { sample: { pending: true } } });
  const calls = [];
  let off = true;
  const hub = createHub({
    ...api, paths,
    runMagpie: async args => { calls.push(args); if (args[0] === 'providers') return 'Sample custom  sample  https://site.example  ○ switched off\n'; return ''; },
    fetchBalance: async () => ({ id: '419' }),
    listTokens: async () => [{ id: 1, status: 1, user_id: '419' }],
    revealKeys: async () => new Map([['1', 'fixture-inference-key']]),
    liveProvider: async (id, account, livePaths) => ({ off, id, account, livePaths }),
  });
  assert.equal((await hub.reconcile('sample')).action, 'reconciled-off');
  const result = await hub.ensureLocked('sample', true, false);
  assert.equal(result.action, 'held-off');
  assert.ok(!calls.some(args => args[1] === 'on'));
});

test('notices are public reads, baseline once, then hash-deduplicated local events', async t => {
  const { paths } = await fixture(t);
  let content = '<b>first</b>';
  const opts = [];
  const hub = createHub({ ...api, paths, siteJson: async (_account, path, option) => { assert.equal(path, '/api/notice'); opts.push(option); return { status: 200, data: { success: true, data: content } }; } });
  await hub.pollNotices(true);
  assert.equal((await hub.notices()).events.length, 0);
  content = '<script>untrusted</script> changed';
  await hub.pollNotices(true);
  await hub.pollNotices(true);
  const notices = await hub.notices();
  assert.equal(notices.events.length, 1);
  assert.equal(notices.events[0].content, content);
  assert.ok(opts.every(option => !option?.headers?.Authorization));
});

test('unknown notice response never erases the last good announcement', async t => {
  const { paths } = await fixture(t);
  let broken = false;
  const hub = createHub({ ...api, paths, siteJson: async () => broken ? { status: 200, data: { data: {} } } : { status: 200, data: { success: true, data: 'baseline' } } });
  await hub.pollNotices(true);
  broken = true;
  await hub.pollNotices(true);
  const notices = await hub.notices();
  assert.equal(notices.sites.sample.content, 'baseline');
  assert.ok(notices.sites.sample.error);
});

test('notice I/O is bounded, unlocked and stale site results cannot overwrite current events', async t => {
  const accounts = Array.from({ length: 6 }, (_, i) => ({ ...sample, providerId: `s${i}`, siteUrl: `https://s${i}.example` }));
  const { paths } = await fixture(t, { accounts });
  const events = [{ providerId: 's1', at: 'before', read: false }];
  await api.writeJsonAtomic(paths.notices, { sites: {}, events });
  const started = Promise.withResolvers(), resume = Promise.withResolvers();
  let active = 0, peak = 0, reads = 0;
  const hub = createHub({ ...api, paths, siteJson: async account => {
    reads++;
    peak = Math.max(peak, ++active);
    started.resolve();
    await resume.promise;
    active--;
    return { status: 200, data: { success: true, data: 'site ' + account.providerId } };
  } });
  const work = hub.pollNotices();
  await started.promise;
  const lease = await api.acquireLease(paths);
  try {
    if (lease) {
      await api.writeJsonAtomic(paths.notices, { sites: {}, events: [{ ...events[0], read: true }] });
      accounts[0].accessToken = 'nap_changed_fixture';
      await api.writeJsonAtomic(paths.accounts, { accounts });
    }
  } finally {
    await api.releaseLease(lease);
    resume.resolve();
    await work;
  }
  assert.ok(lease);
  assert.ok(peak > 1 && peak <= 4);
  assert.equal(reads, accounts.length);
  const result = await hub.notices();
  assert.equal(result.events[0].read, true);
  assert.equal(result.sites.s0, undefined);
  assert.equal(result.sites.s1.content, 'site s1');
});
