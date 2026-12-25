import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { __test as io } from '../index.mjs';
import { accountStore } from '../accounts.mjs';
import { directBinding, directMethod, isDirect } from '../direct.mjs';

const site = { providerId: 'mazol', name: 'Mazol 公益站', siteUrl: 'https://mazol.example' };

async function fixture(t) {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-direct-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = io.pathsOf(dir);
  await io.writeJsonAtomic(paths.accounts, { accounts: [], directSites: [site] });
  return { dir, paths };
}

function offline(t, rows = [{ id: 'mazol-model' }]) {
  const calls = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    calls.push({ url: String(url), init });
    return Response.json({ data: rows });
  };
  t.after(() => { globalThis.fetch = original; });
  return calls;
}

test('direct keys use the shared NewAPI model-key contract without inventing a format', async () => {
  // RED on the interrupted baseline: directKey hard-required /^sk-/ and
  // modelKey() was not shared with it; bare keys were rejected outright.
  const { modelKey } = await import('../accounts.mjs');
  const { directKey } = await import('../direct.mjs');
  assert.equal(directKey('sk-offline_key_12345'), 'sk-offline_key_12345');
  assert.equal(directKey('offline_key_12345'), modelKey('offline_key_12345'));
  assert.equal(directKey('offline_key_12345'), 'sk-offline_key_12345');
  assert.equal(directKey('  offline_key_12345  '), 'sk-offline_key_12345');
  for (const bad of ['', '   ', 'short', 'two words', 'line\nbreak', 'nul\u0000key', 'sk-****', 'nap_management_token', 'sk-sk-double', 5, null, undefined]) {
    assert.equal(directKey(bad), null, 'rejected: ' + String(bad));
  }
});

test('a direct key signs in and reaches only the generic NewAPI model API', async t => {
  const { paths } = await fixture(t);
  const calls = offline(t);
  // Bare site key: normalised once by modelKey, and that same value is stored
  // and sent so identity and transport agree.
  const method = directMethod({ prepare: async () => site, commit: async () => {} });
  const result = await method.authorize({ apiKey: 'site_key_live_123', accountName: 'Mazol key' });
  assert.equal(result.type, 'success', result.error);
  assert.equal(result.access, 'sk-site_key_live_123');
  assert.equal(isDirect(result), true);
  assert.equal(result.metadata.providerId, 'mazol');
  assert.equal(result.metadata.siteUrl, 'https://mazol.example');
  assert.equal(result.metadata.kind, 'direct');
  assert.ok(!JSON.stringify(result.metadata).includes('site_key_live_123'), 'metadata never carries the key');
  assert.equal(calls.length, 1, 'no panel login, balance or token calls');
  assert.equal(calls[0].url, 'https://mazol.example/v1/models');
  assert.equal(calls[0].init.method, 'GET');
  assert.equal(calls[0].init.redirect, 'error');
  assert.equal(new Headers(calls[0].init.headers).get('authorization'), 'Bearer sk-site_key_live_123');
  assert.equal(new Headers(calls[0].init.headers).has('new-api-user'), false);
  const saved = await io.readJson(paths.accounts);
  assert.deepEqual(saved.accounts, []);
  assert.equal(JSON.stringify(saved).includes('site_key_live_123'), false, 'the key never lands in accounts.json');
  assert.equal(directBinding(result, site), 'sk-site_key_live_123');
  assert.throws(() => directBinding({ ...result, access: 'sk-other_key_123' }, site), /invalid direct binding/);
});

test('the configured management token is refused as an inference key without a format guess', async t => {
  const { paths } = await fixture(t);
  const managed = { ...site, userId: '42', accessToken: 'sk-admin_token_9' };
  await io.writeJsonAtomic(paths.accounts, { accounts: [managed] });
  const calls = offline(t);
  const method = directMethod({ prepare: async () => managed, commit: async () => {} });
  const refused = await method.authorize({ apiKey: 'sk-admin_token_9' });
  assert.equal(refused.type, 'failed');
  assert.equal(calls.length, 0, 'the equality check stops before any site call');
  // A different key with the same shape is a site key and is accepted.
  const accepted = await method.authorize({ apiKey: 'sk-admin_token_but_site_key' });
  assert.equal(accepted.type, 'success', accepted.error);
  assert.equal(calls.length, 1);
});

test('a direct account resolves without panel credentials and never becomes checkable', async t => {
  const { paths } = await fixture(t);
  offline(t);
  const method = directMethod({ prepare: async () => site, commit: async () => {} });
  const record = await method.authorize({ apiKey: 'sk-direct_key_bytes_1', accountName: 'Label' });
  const store = accountStore(paths, io.readJson, 'mazol');
  const context = await store.resolve(record);
  assert.equal(context.direct, true);
  assert.equal(context.key, 'sk-direct_key_bytes_1');
  assert.equal(context.routable, true);
  assert.equal(context.checkable, false);
  assert.equal(context.site.accessToken, undefined, 'no management token is invented');
  assert.equal(context.site.siteUrl, 'https://mazol.example');
  // A changed key under the same label is a different account, not a rename.
  const other = await method.authorize({ apiKey: 'sk-direct_key_bytes_2', accountName: 'Label' });
  assert.notEqual(other.uid, record.uid);
  assert.equal((await method.authorize({ apiKey: 'sk-direct_key_bytes_1', accountName: 'Renamed' })).uid, record.uid);
});

test('key normalization is idempotent at the 512-character contract boundary', async () => {
  const { modelKey } = await import('../accounts.mjs');
  const { directKey } = await import('../direct.mjs');
  const raw = 'a'.repeat(509);
  const max = 'sk-' + raw;
  assert.equal(max.length, 512);
  assert.equal(modelKey(raw), max);
  assert.equal(modelKey(max), max);
  assert.equal(modelKey(modelKey(raw)), max);
  assert.equal(directKey(raw), max);
  assert.equal(directKey(max), max);
  assert.equal(directKey(directKey(raw)), max);
  // Bare keys above 509 characters would grow past the 512-character bound
  // after prefixing and could not be parsed again.
  assert.equal(modelKey('a'.repeat(510)), null);
  assert.equal(modelKey('a'.repeat(512)), null);
  assert.equal(directKey('a'.repeat(510)), null);
  assert.equal(directKey('a'.repeat(512)), null);
  assert.equal(directKey('sk-' + raw + 'a'), null);
  // Minimum boundaries stay unchanged.
  assert.equal(directKey('abcdefgh'), 'sk-abcdefgh');
  assert.equal(directKey('abcdefg'), null);
  assert.equal(directKey('sk-abcde'), 'sk-abcde');
  assert.equal(directKey('sk-abcd'), null);
});

test('a maximum-length direct key stays usable after sign-in', async t => {
  const { paths } = await fixture(t);
  const calls = offline(t);
  const raw = 'b'.repeat(509);
  const method = directMethod({ prepare: async () => site, commit: async () => {} });
  const oversized = await method.authorize({ apiKey: 'c'.repeat(510), accountName: 'Too long' });
  assert.equal(oversized.type, 'failed');
  assert.equal(calls.length, 0, 'an over-bound key is refused before any site call');
  const result = await method.authorize({ apiKey: raw, accountName: 'Max key' });
  assert.equal(result.type, 'success', result.error);
  assert.equal(result.access, 'sk-' + raw);
  assert.equal(result.access.length, 512);
  assert.equal(directBinding(result, site), 'sk-' + raw);
  const store = accountStore(paths, io.readJson, 'mazol');
  const context = await store.resolve(result);
  assert.equal(context.key, 'sk-' + raw);
  assert.equal(context.routable, true);
  assert.equal(calls.length, 1);
});

test('a config-only direct site carries its own site proxy without panel placeholders', async t => {
  const { paths } = await fixture(t);
  const proxied = { ...site, proxy: 'http://127.0.0.1:8080', routeEnabled: true, enabled: true };
  await io.writeJsonAtomic(paths.accounts, { accounts: [], directSites: [proxied] });
  const calls = offline(t);
  const method = directMethod({ prepare: async () => proxied, commit: async () => {} });
  const result = await method.authorize({ apiKey: 'proxy_site_key_123', accountName: 'Proxy key' });
  assert.equal(result.type, 'success', result.error);
  assert.equal(calls[0].init.proxy, proxied.proxy);
  const context = await accountStore(paths, io.readJson, 'mazol').resolve(result);
  assert.equal(context.site.proxy, proxied.proxy);
  assert.equal(context.site.routeEnabled, true);
  assert.equal(context.site.accessToken, undefined);
});

test('direct site registration rejects duplicates, reserved ids, unknown fields and managed collisions', () => {
  assert.doesNotThrow(() => io.validateConfig({ accounts: [], directSites: [site] }));
  assert.doesNotThrow(() => io.validateConfig({ accounts: [], directSites: [{ ...site, enabled: false, routeEnabled: true, proxy: 'http://127.0.0.1:8080' }] }));
  assert.throws(() => io.validateConfig({ accounts: [], directSites: [{ ...site, extra: true }] }));
  assert.throws(() => io.validateConfig({ accounts: [], directSites: [{ ...site, enabled: 'no' }] }));
  assert.throws(() => io.validateConfig({ accounts: [], directSites: [{ ...site, proxy: 'ftp://127.0.0.1' }] }));
  assert.throws(() => io.validateConfig({ accounts: [], directSites: [{ ...site, providerId: 'newapi-add' }] }));
  assert.throws(() => io.validateConfig({ accounts: [], directSites: [site, { ...site, providerId: 'other' }] }));
  assert.throws(() => io.validateConfig({ accounts: [], directSites: [site, { ...site, siteUrl: 'https://b.example', name: 'B' }] }));
  assert.throws(() => io.validateConfig({ accounts: [], directSites: [{ ...site, name: 'bad\u0000name' }] }));
  assert.throws(() => io.validateConfig({ accounts: [{ providerId: 'other', name: 'O', siteUrl: site.siteUrl, userId: '42', accessToken: 'nap_x' }], directSites: [site] }));
});
