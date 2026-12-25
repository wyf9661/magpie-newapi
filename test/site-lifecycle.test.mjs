import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { __test as api } from '../index.mjs';

test('one pending provider relist batches successful site IDs without duplicate reloads', () => {
  const timers = [], batches = [];
  const queue = api.createHostRelistQueue(ids => batches.push(ids), fn => {
    timers.push(fn);
    return timers.length;
  });
  assert.equal(queue('newapi-a'), true);
  assert.equal(queue('newapi-b'), false);
  assert.equal(queue('newapi-a'), false);
  assert.equal(timers.length, 1);
  timers.shift()();
  assert.deepEqual(batches, [['newapi-a', 'newapi-b']]);
  assert.equal(queue('newapi-c'), true);
  timers.shift()();
  assert.deepEqual(batches, [['newapi-a', 'newapi-b'], ['newapi-c']]);
});

test('new-site ID discovery reads one provider snapshot for providers and groups', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-site-ids-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const paths = api.pathsOf(directory);
  await api.writeJsonAtomic(paths.providers, { providers: [{ id: 'existing-provider' }], groups: [{ id: 'existing-group' }] });
  await api.writeJsonAtomic(paths.accounts, { accounts: [{ providerId: 'existing-account' }] });
  await api.writeJsonAtomic(paths.auth, { 'existing-auth#user': { type: 'oauth' } });
  await api.writeJsonAtomic(join(dirname(paths.base), 'plugin-providers.json'), []);
  let providerReads = 0;
  const read = async (path, fallback) => {
    if (path === paths.providers) providerReads++;
    return api.readJson(path, fallback);
  };
  const used = await api.addSiteIds(paths, read);
  assert.equal(providerReads, 1);
  for (const id of ['existing-provider', 'existing-group', 'existing-account', 'existing-auth']) assert.ok(used.has(id));
});

test('host-managed adds wait for the matching login; an interrupted retry cannot duplicate the site', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-host-add-'));
  const original = globalThis.fetch;
  t.after(async () => { globalThis.fetch = original; await rm(directory, { recursive: true, force: true }); });
  const paths = api.pathsOf(directory);
  await api.writeJsonAtomic(paths.accounts, { accounts: [] });
  const inputs = { name: 'Added', siteUrl: 'https://added.example', userId: '42', accessToken: 'nap_new_site_management' };
  globalThis.fetch = async url => {
    const path = new URL(url).pathname;
    const ok = data => Response.json({ success: true, data });
    if (path === '/api/user/self') return ok({ id: 42, quota: 500000 });
    if (path === '/api/token/') return ok([{ id: 5, user_id: 42, status: 1 }]);
    if (path === '/api/token/5/key') return ok({ key: 'fixture_model_key_1234' });
    throw new Error('offline');
  };
  const { auth } = await api.server({ directory });
  const add = () => auth.methods[0].authorize(inputs);
  const first = await add();
  assert.equal(first.type, 'success');
  const before = await api.readJson(paths.accounts);
  const resumed = await add();
  assert.equal(resumed.type, 'success');
  assert.equal(resumed.provider, first.provider);
  assert.equal((await auth.methods[0].authorize({ ...inputs, name: 'Different' })).type, 'failed');
  const ready = () => api.readySites(paths, new Map([[first.provider, first.uid]]));
  assert.deepEqual(await ready(), []);
  await api.writeJsonAtomic(paths.auth, { [first.provider]: { ...resumed, uid: 'other' } });
  assert.deepEqual(await ready(), []);
  await api.writeJsonAtomic(paths.auth, { [first.provider]: { ...resumed, type: 'oauth' } });
  assert.deepEqual(await ready(), [first.provider]);
  assert.equal((await add()).type, 'failed');
  assert.deepEqual(await api.readJson(paths.accounts), before);
});

test('a reserved slot conflict introduced during validation blocks the actual write', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-reserved-'));
  const original = globalThis.fetch;
  t.after(async () => { globalThis.fetch = original; await rm(directory, { recursive: true, force: true }); });
  const paths = api.pathsOf(directory);
  await api.writeJsonAtomic(paths.accounts, { accounts: [] });
  const { auth } = await api.server({ directory });
  globalThis.fetch = async url => {
    const path = new URL(url).pathname;
    const ok = data => Response.json({ success: true, data });
    if (path === '/api/user/self') return ok({ id: 42, quota: 500000 });
    if (path === '/api/token/') return ok([{ id: 5, user_id: 42, status: 1 }]);
    if (path === '/api/token/5/key') {
      await api.writeJsonAtomic(paths.providers, { providers: [], groups: [{ id: 'newapi-add' }] });
      return ok({ key: 'fixture_model_key_1234' });
    }
    throw new Error('offline');
  };
  const result = await auth.methods[0].authorize({
    name: 'Blocked', siteUrl: 'https://blocked.example', userId: '42', accessToken: 'nap_fixture_site',
  });
  assert.equal(result.type, 'failed');
  assert.deepEqual(await api.readJson(paths.accounts), { accounts: [] });
});
