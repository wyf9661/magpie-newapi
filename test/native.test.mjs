import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import plugin, { __test as io } from '../index.mjs';
import { accountStore, identity, manifest, manualOnly } from '../accounts.mjs';

function sample(n) {
  return { providerId: n ? 'site-' + n : 'anyrouter', siteUrl: 'https://s' + n + '.example/v1/',
    userId: '42', name: 'Sample', accessToken: 'fixture-' + n, enabled: true, checkinEnabled: n !== 0 };
}

async function setup(t) {
  const directory = await mkdtemp(join(tmpdir(), 'native-newapi-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const paths = io.pathsOf(directory);
  const cfg = { accounts: Array.from({ length: 19 }, (_, i) => sample(i)) };
  await io.writeJsonAtomic(paths.accounts, cfg);
  await io.writeJsonAtomic(paths.providers, { providers: [{ id: 'site-1' }], groups: [{ members: ['site-1/foo'] }] });
  await io.writeJsonAtomic(paths.history, { records: [{ providerId: 'site-1', outcome: 'success' }] });
  await io.writeJsonAtomic(paths.state, { accounts: { 'site-1': { checkin: { outcome: 'success' } } } });
  await io.writeJsonAtomic(join(paths.claims, 'existing'), {});
  const hooks = await plugin.server({ directory });
  return { directory, paths, cfg, hooks, store: accountStore(paths, io.readJson) };
}

test('one native provider, no management or keyless placeholder; no models before sign-in', async t => {
  const { hooks } = await setup(t);
  const config = { provider: { other: { name: 'Keep' } } };
  await hooks.config(config);
  assert.deepEqual(Object.keys(config.provider), ['other', 'newapi']);
  assert.equal(config.provider.newapi.name, 'NewAPI');
  assert.equal(plugin.id, 'newapi-checkin');
  assert.equal(hooks.provider.id, 'newapi');
  assert.equal(hooks.auth.provider, 'newapi');
  assert.notEqual(hooks.auth.single, true);
  assert.ok(!hooks.auth.methods.some(m => m.keyless || m.label.includes('无需登录')));
  assert.deepEqual(await hooks.provider.models({}, {}), {});
});

test('19-site manifest has no credentials; import and repeat preserve files, identities and manual check-in', async t => {
  const { paths, directory, hooks, cfg, store } = await setup(t);
  const snapshot = async () => Promise.all([paths.accounts, paths.providers, paths.state, paths.history, join(paths.claims, 'existing')].map(f => readFile(f, 'utf8')));
  const before = await snapshot();
  const file = JSON.stringify(manifest(cfg));
  assert.ok(!file.includes('fixture-'));
  const records = await hooks.auth.import([file]);
  const next = await hooks.auth.import([file]);
  assert.equal(records.length, 19);
  assert.equal(new Set(records.map(a => a.uid)).size, 19);
  assert.equal(new Set(records.map(a => a.accountId)).size, 19);
  for (const [i, record] of records.entries()) {
    assert.equal(record.type, 'success');
    assert.equal(hooks.auth.same(record, next[i]), true);
    assert.equal(hooks.auth.same(record, next[(i + 1) % 19]), false);
    const resolved = await store.resolve(record);
    assert.equal(resolved.site.providerId, cfg.accounts[i].providerId);
    assert.equal(resolved.checkable, i !== 0);
    assert.equal(resolved.routable, false);
    assert.ok(!JSON.stringify(record).includes('fixture-'));
    assert.equal((await io.syncKey(resolved.site, paths, cfg)).action, 'disabled-config');
  }
  assert.deepEqual(await snapshot(), before);
  assert.ok(!(await readdir(directory)).includes('plugin-auth.json'));
});

test('canonical URL and UID identify a site; reject stale manifests, conflicting identities and rebinding', async t => {
  const { hooks, cfg, paths, store } = await setup(t);
  const a = sample(1);
  assert.deepEqual(identity(a), identity({ ...a, siteUrl: 'https://S1.example' }));
  assert.notEqual(identity(a).uid, identity({ ...a, userId: '43' }).uid);
  assert.notEqual(identity(a).uid, identity({ ...a, siteUrl: 'https://s1.example/tenant' }).uid);
  assert.throws(() => manifest({ accounts: [a, { ...a, providerId: 'alias' }] }));
  const file = JSON.stringify(manifest(cfg));
  const [record] = await hooks.auth.import([file]);
  await assert.rejects(store.resolve({ ...record, uid: identity(a).uid }));
  await assert.rejects(store.resolve({ ...record, metadata: { ...record.metadata, legacyId: a.providerId } }));
  cfg.accounts[0].userId = '43';
  await io.writeJsonAtomic(paths.accounts, cfg);
  await assert.rejects(store.resolve(record));
  for (const text of [file, '{', JSON.stringify(cfg)]) assert.equal((await hooks.auth.import([text]))[0].type, 'failed');
  assert.equal(manualOnly({ ...a, siteUrl: 'https://anyrouter.top', checkinEnabled: true }), true);
});
