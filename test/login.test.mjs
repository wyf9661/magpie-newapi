import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, privateDecrypt } from 'node:crypto';
import { mkdtemp, rm, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import plugin, { __test as io } from '../index.mjs';
import { accountStore, modelKey, signInRecord, siteProviderId } from '../accounts.mjs';

const siteUrl = 'https://a.example/team/v1/';
const accessToken = 'nap_local-fixture';
const inference = 'fixture-inference';
const pass = 'offline-only-value';
const pwd = { siteUrl, username: 'local-user', password: pass };
const at = { siteUrl, userId: '42', accessToken };
const json = data => Response.json({ success: true, data });
const single = [{ id: 5, user_id: 42, status: 1 }];

async function setup(t, saved = {}) {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-login-'));
  const original = globalThis.fetch;
  t.after(async () => { globalThis.fetch = original; await rm(directory, { recursive: true, force: true }); });
  const paths = io.pathsOf(directory);
  const site = { providerId: 'a', name: 'A', siteUrl: 'https://a.example/team', userId: '42', accessToken: 'nap_management-fixture' };
  await io.writeJsonAtomic(paths.accounts, { accounts: [site] });
  await io.writeJsonAtomic(paths.providers, { providers: [], groups: [] });
  if (Object.keys(saved).length) await io.writeJsonAtomic(paths.auth, saved);
  const { auth } = await plugin.server({ directory });
  const calls = [];
  const options = {};
  globalThis.fetch = async (url, init) => {
    const u = new URL(url);
    const path = u.pathname.slice('/team'.length);
    calls.push({ path, u, init });
    if (options.error) throw new Error(pass + accessToken + inference);
    if (path === '/api/user/login/encryption-key') return options.encryption?.() ?? json({ enabled: false });
    if (path === '/api/user/login') return options.login?.() ?? json({ user: { id: 42 }, access_token: accessToken });
    if (path === '/api/user/self') return options.self?.() ?? json({ id: 42, quota: 0 });
    if (path === '/api/token/') return options.tokens?.(Number(u.searchParams.get('p'))) ?? json(single);
    if (path === '/api/token/5/key') return options.key?.() ?? json({ key: inference });
    throw new Error('unexpected endpoint');
  };
  async function login(inputs, method = inputs.username ? 0 : 1, signal) {
    calls.length = 0;
    const start = await auth.methods[method].authorize(inputs);
    assert.equal(start.method, 'auto');
    const result = await start.callback(undefined, { signal });
    assert.ok(!JSON.stringify(result).includes(pass));
    if (result.type === 'failed') {
      assert.ok(!JSON.stringify(result).includes(accessToken));
      assert.ok(!JSON.stringify(result).includes(inference));
    }
    return result;
  }
  return { auth, calls, options, paths, login, directory, site, store: accountStore(paths, io.readJson) };
}


test('manual add slot exposes validated NewAPI site fields and avoids ID collisions', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-add-'));
  const originalFetch = globalThis.fetch;
  t.after(() => { globalThis.fetch = originalFetch; return rm(directory, { recursive: true, force: true }); });
  const paths = io.pathsOf(directory);
  await io.writeJsonAtomic(paths.accounts, { accounts: [{ providerId: 'site-a', name: 'A', siteUrl: 'https://a.example', userId: '42', accessToken: 'nap_management-fixture' }] });
  const first = `newapi-b-example-${createHash('sha256').update('https://b.example\n43\n0').digest('hex').slice(0, 8)}`;
  const second = `newapi-b-example-${createHash('sha256').update('https://b.example\n43\n1').digest('hex').slice(0, 8)}`;
  await io.writeJsonAtomic(paths.providers, { providers: [], groups: [{ id: first, members: [] }] });
  globalThis.fetch = async (url) => {
    const path = new URL(url).pathname;
    if (path === '/api/user/self') return Response.json({ success: true, data: { id: 43, quota: 500000 } });
    if (path === '/api/token/') return Response.json({ success: true, data: [{ id: 5, user_id: 43, status: 1 }] });
    if (path === '/api/token/5/key') return Response.json({ success: true, data: { key: 'fixture_model_key_1234' } });
    throw new Error(`unexpected endpoint ${path}`);
  };
  const { auth } = await plugin.server({ directory }, {}, 1);
  assert.equal(auth.provider, 'newapi-add');
  assert.equal(auth.methods[0].label, 'NewAPI');
  assert.deepEqual(auth.methods[0].prompts.map(p => p.key), ['name', 'siteUrl', 'checkinSite', 'accessToken', 'userId', 'tokenId']);
  assert.equal((await auth.methods[0].ask({})).key, 'name');
  assert.equal((await auth.methods[0].ask({ name: 'X' })).key, 'siteUrl');
  assert.equal((await auth.methods[0].ask({ name: 'X', siteUrl: 'https://b.example' })).key, 'checkinSite');
  assert.equal((await auth.methods[0].ask({ name: 'X', siteUrl: 'https://b.example', checkinSite: '' })).key, 'accessToken');
  const result = await auth.methods[0].authorize({ name: 'Conflict', siteUrl: 'https://b.example', accessToken: 'nap_management-fixture', userId: '43' });
  assert.equal(result.type, 'success');
  assert.equal(result.provider, second);
});


test('manual add success persists a native site and exposes the real provider after slot refresh', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-add-success-'));
  const original = globalThis.fetch;
  t.after(async () => { globalThis.fetch = original; await rm(directory, { recursive: true, force: true }); });
  const paths = io.pathsOf(directory);
  const accounts = Array.from({ length: 19 }, (_, i) => ({
    providerId: i ? `site-${i}` : 'anyrouter', name: `Site ${i}`, siteUrl: `https://s${i}.example`,
    userId: '42', accessToken: `nap_fixture_${i}`, enabled: true,
  }));
  await io.writeJsonAtomic(paths.accounts, { accounts });
  await io.writeJsonAtomic(paths.providers, { providers: [], groups: [] });
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const path = new URL(url).pathname;
    assert.equal(new Headers(init.headers).get('authorization'), 'Bearer nap_new_site_management');
    if (path === '/api/user/self') return Response.json({ success: true, data: { id: 42, quota: 500000 } });
    if (path === '/api/token/') return Response.json({ success: true, data: [{ id: 5, user_id: 42, status: 1 }] });
    if (path === '/api/token/5/key') return Response.json({ success: true, data: { key: 'fixture_model_key_1234' } });
    throw new Error(`unexpected endpoint ${path}`);
  };
  t.after(() => { globalThis.fetch = originalFetch; });
  const add = await plugin.server({ directory }, {}, 19);
  const derived = `newapi-community-example-${createHash('sha256').update('https://community.example\n42\n0').digest('hex').slice(0, 8)}`;
  const result = await add.auth.methods[0].authorize({
    name: 'Community', siteUrl: 'https://community.example',
    accessToken: 'nap_new_site_management', userId: '42', tokenId: '5',
    checkinSite: 'https://checkin.community.example/',
  });
  assert.equal(result.type, 'success');
  assert.equal(result.provider, derived);
  assert.equal(result.metadata.providerId, derived);
  assert.equal(result.metadata.tokenId, '5');
  assert.equal(result.metadata.modelKey, 'sk-fixture_model_key_1234');
  const saved = await io.readJson(paths.accounts);
  assert.equal(saved.accounts.length, 20);
  assert.equal(saved.accounts.find(site => site.providerId === derived).nativeProvider, true);
  assert.equal(saved.accounts.find(site => site.providerId === derived).checkinSite, 'https://checkin.community.example');
  const providers = [];
  for (let slot = 0; slot < 100; slot++) {
    const hooks = await plugin.server({ directory }, {}, slot);
    if (hooks.auth?.provider) {
      providers.push(hooks.auth.provider);
      if (hooks.auth.provider === derived) {
        const cfg = { provider: {} };
        await hooks.config(cfg);
        assert.equal(cfg.provider[derived].billing, 'payg');
        assert.equal(cfg.provider[derived].name, 'Community · community.example');
      }
    }
  }
  assert.ok(providers.includes(derived));
});
test('password and AT login methods use the same site identity; only selected existing key and AT persist', async t => {
  const { auth, login, calls, directory, store, site } = await setup(t);
  assert.equal(auth.methods.length, 3);
  assert.deepEqual(auth.methods.map(method => method.label), ['站点账号密码登录', 'AT + 用户 ID 登录', 'API Key 直连']);
  for (const m of auth.methods) assert.equal(m.prompts.filter(p => p.type === 'password').length, 1);
  const a = await login(pwd);
  assert.equal(a.type, 'success');
  assert.equal(a.metadata.username, 'local-user');
  assert.equal(a.provider, siteProviderId(site));
  assert.deepEqual(calls.map(c => c.init.method), ['GET', 'POST', 'GET', 'GET', 'POST']);
  assert.ok(calls.every(c => c.init.redirect === 'error' && c.u.origin === 'https://a.example' && c.u.pathname.startsWith('/team/api/')));
  assert.equal(JSON.parse(calls[1].init.body).password, pass);
  assert.ok(calls.slice(2).every(c => c.init.headers.Authorization === 'Bearer ' + accessToken && c.init.headers['New-Api-User'] === '42'));
  const b = await login(at);
  assert.equal(b.type, 'success');
  assert.equal(b.metadata.tokenId, '5');
  assert.equal(b.metadata.modelKey, 'sk-' + inference);
  assert.equal(b.access, accessToken);
  assert.equal(auth.same(a, b), true);
  assert.deepEqual(calls.map(c => c.path), ['/api/user/self', '/api/token/', '/api/token/5/key']);
  assert.deepEqual((await readdir(directory)).filter(x => x !== 'providers.json'), ['newapi-checkin']);
  const restored = await store.resolve(JSON.parse(JSON.stringify(b)));
  assert.equal(restored.site.siteUrl, 'https://a.example/team');
  assert.equal(restored.key, b.metadata.modelKey);
});

test('re-login keeps the site check-in address stored in accounts.json', async t => {
  const { login, paths, store } = await setup(t);
  const cfg = await io.readJson(paths.accounts);
  cfg.accounts[0].checkinSite = 'https://checkin.example';
  await io.writeJsonAtomic(paths.accounts, cfg);
  const result = await login(at);
  assert.equal(result.type, 'success');
  const saved = await io.readJson(paths.accounts);
  assert.equal(saved.accounts[0].checkinSite, 'https://checkin.example');
  const resolved = await store.resolve(JSON.parse(JSON.stringify(result)));
  assert.equal(resolved.site.checkinSite, 'https://checkin.example');
});

test('re-login preserves stored identity fields when the balance endpoint omits them', async t => {
  const { login, paths, site } = await setup(t);
  const previous = signInRecord({ ...site, username: 'stored-user', email: 'stored@example.test', group: 'Stored Plan' }, { key: inference, tokenId: '5' });
  await io.writeJsonAtomic(paths.auth, { [previous.provider]: previous });
  const result = await login(at);
  assert.equal(result.type, 'success');
  assert.equal(result.metadata.username, 'stored-user');
  assert.equal(result.metadata.email, 'stored@example.test');
  assert.equal(result.metadata.plan, 'Stored Plan');
});

test('re-login preserves stored identity fields from an unscoped legacy newapi auth record', async t => {
  const legacySite = { providerId: 'a', name: 'A', siteUrl: 'https://a.example/team', userId: '42', accessToken: 'nap_management-fixture' };
  const previous = signInRecord({ ...legacySite, username: 'stored-user', email: 'stored@example.test', group: 'Stored Plan' }, { key: inference, tokenId: '5' });
  previous.metadata.providerId = undefined;
  previous.metadata.legacyId = legacySite.providerId;
  const { login } = await setup(t, { newapi: previous });
  const result = await login(at);
  assert.equal(result.type, 'success');
  assert.equal(result.metadata.username, 'stored-user');
  assert.equal(result.metadata.email, 'stored@example.test');
  assert.equal(result.metadata.plan, 'Stored Plan');
});

test('RSA-OAEP/SHA256 when required; no plaintext downgrade on malformed encryption config', async t => {
  const { login, calls, options } = await setup(t);
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  options.encryption = () => json({ enabled: true, kid: 'fixture', public_key: publicKey.export({ type: 'spki', format: 'pem' }) });
  assert.equal((await login(pwd)).type, 'success');
  const body = JSON.parse(calls[1].init.body);
  assert.ok(!calls[1].init.body.includes(pass));
  assert.equal(body.encryption_key_id, 'fixture');
  assert.equal(privateDecrypt({ key: privateKey, oaepHash: 'sha256' }, Buffer.from(body.password_encrypted, 'base64')).toString(), pass);
  options.encryption = () => json({ enabled: true, kid: 'fixture' });
  assert.equal((await login(pwd)).type, 'failed');
  assert.equal(calls.length, 1);
});

test('failed login, interactive verification, missing credentials and identity mismatches stop before token access', async t => {
  const { login, calls, options } = await setup(t);
  for (const answer of [{ success: false, message: pass }, { success: true, data: { id: 42 } },
    { success: true, data: { require_2fa: true, id: 42, access_token: accessToken } }]) {
    options.login = () => Response.json(answer);
    assert.equal((await login(pwd)).type, 'failed');
    assert.equal(calls.length, 2);
  }
  delete options.login;
  for (const answer of [() => json({ id: 43 }), () => json({ quota: 10 }), () => new Response(pass, { status: 403 })]) {
    options.self = answer;
    for (const input of [at, pwd]) {
      assert.equal((await login(input)).type, 'failed');
      assert.equal(calls.at(-1).path, '/api/user/self');
    }
  }
  options.error = true;
  for (const input of [at, pwd]) assert.equal((await login(input)).type, 'failed');
});

test('ambiguity across pages never reads any key; explicit token ID reads only that key', async t => {
  const { login, calls, options } = await setup(t);
  options.tokens = page => json({ page, total: 2, page_size: 1, items: [{ id: page + 3, status: 1, user_id: 42 }] });
  assert.match((await login(at)).error, /多个/);
  assert.equal(calls.filter(c => c.init.method !== 'GET').length, 0);
  assert.equal((await login({ ...at, tokenId: '5' })).type, 'success');
  assert.deepEqual(calls.filter(c => c.init.method === 'POST').map(c => c.path), ['/api/token/5/key']);
  assert.equal((await login({ ...at, tokenId: '9' })).type, 'failed');
  assert.ok(calls.every(c => c.init.method === 'GET'));
  for (const items of [[], [{ id: 5, status: 2 }], [{ id: 5, status: 1, expired_time: 1 }],
    [{ id: 5, status: 1 }], [{ id: 5, status: 1, user_id: 6 }], [...single, ...single], { items: [], total: 1 }, { items: single, total: 0 }]) {
    options.tokens = () => json(items);
    assert.equal((await login(at)).type, 'failed');
    assert.ok(calls.every(c => c.init.method === 'GET'));
  }
});

test('re-login reuses only the same site account’s previously verified token ID', async t => {
  const { login, calls, options, paths, site } = await setup(t);
  const previous = signInRecord(site, { key: inference, tokenId: '5' });
  await io.writeJsonAtomic(paths.auth, { [previous.provider]: previous });
  options.tokens = page => json({ page, total: 2, page_size: 1, items: [{ id: page + 3, status: 1, user_id: 42 }] });
  const result = await login(at);
  assert.equal(result.type, 'success');
  assert.equal(result.metadata.tokenId, '5');
  assert.deepEqual(calls.filter(c => c.path.includes('/key')).map(c => c.path), ['/api/token/5/key']);
});

test('reject management tokens, mismatched key response, masks and invalid inputs without side effects', async t => {
  const { login, calls, options, paths } = await setup(t);
  assert.equal(modelKey('sk-legacy-fixture', 'legacy-fixture'), null);
  for (const key of [accessToken, 'sk-' + accessToken, 'sk-****', 'nap_unrelated', '']) {
    options.key = () => json({ key });
    assert.equal((await login(at)).type, 'failed');
  }
  options.key = () => json({ id: 9, key: inference });
  assert.equal((await login(at)).type, 'failed');
  for (const patch of [{ accessToken: 'sk-invalid' }, { tokenId: '../5' }, { userId: '0' }, { userId: '' }]) {
    assert.equal((await login({ ...at, ...patch })).type, 'failed');
    assert.equal(calls.length, 0);
  }
  // A different valid user ID is a second identity on the same site, not a
  // rebind: it reaches the site and fails there on the identity recheck.
  assert.equal((await login({ ...at, userId: '43' })).type, 'failed');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, '/api/user/self');
  assert.equal(await io.readJson(paths.auth, null), null);
  assert.equal((await login(at, 1, AbortSignal.abort())).type, 'failed');
  assert.equal(calls.length, 0);
  await io.writeJsonAtomic(paths.accounts, { dryRun: true, accounts: [] });
  assert.equal((await login(pwd)).type, 'failed');
  assert.equal(calls.length, 0);
});
