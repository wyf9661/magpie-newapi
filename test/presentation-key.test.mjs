import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { accountStore, identity, sameAccount, signInRecord } from '../accounts.mjs';
import { accountLabel, siteLabel } from '../presentation.mjs';
import plugin, { __test as io } from '../index.mjs';

const MANAGEMENT_AT = 'nap_fixture_management_at';
const MODEL_KEY = 'sk-fixture-inference-key';
const site = { providerId: 'caroline', siteUrl: 'https://api.example/v1/',
  userId: '42', name: 'Community site', accessToken: MANAGEMENT_AT };

test('site labels use configured names and address fallback without identity hashes', () => {
  assert.equal(siteLabel(site), 'Community site · api.example');
  assert.equal(siteLabel({ ...site, name: '  Community site  ' }), 'Community site · api.example');
  assert.equal(siteLabel({ ...site, name: '' }), 'api.example');
  assert.equal(siteLabel({ ...site, name: ' ', siteUrl: 'https://api.example:8443/team/v1/' }), 'api.example:8443/team');
  assert.equal(accountLabel({ ...site, username: 'alice' }), 'alice');
  assert.equal(accountLabel({ ...site, email: 'alice@example.com' }), 'alice@example.com');
  assert.equal(accountLabel(site), '42 · api.example');
  assert.ok(!siteLabel(site).includes(identity(site).uid.slice(0, 6)));
  assert.ok(siteLabel(site).includes('api.example'));
});

test('same site identity matches only the same provider and UID', () => {
  const login = signInRecord(site, { key: MODEL_KEY, tokenId: '17', legacyId: 'caroline' });
  assert.equal(sameAccount(login, { ...login }), true);
  assert.equal(sameAccount(login, signInRecord({ ...site, providerId: 'other' }, { key: MODEL_KEY, tokenId: '17' })), false);
  assert.equal(sameAccount(login, signInRecord({ ...site, userId: '43' }, { key: MODEL_KEY, tokenId: '17' })), false);
});

test('sign-in record keeps the actual login account and plan in metadata', () => {
  const login = signInRecord({ ...site, name: 'My Site', username: 'alice', email: 'alice@example.com', group: 'Pro' }, { key: MODEL_KEY, tokenId: '17' });
  assert.equal(login.accountId, 'alice');
  assert.equal(login.metadata.username, 'alice');
  assert.equal(login.metadata.email, 'alice@example.com');
  assert.equal(login.metadata.plan, 'Pro');
  assert.equal(login.metadata.siteName, 'My Site');
});

test('regular NewAPI account resolves its selected existing key without independent key account behavior', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-account-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const auth = signInRecord(site, { key: MODEL_KEY, tokenId: '17', legacyId: 'caroline' });
  const paths = io.pathsOf(directory);
  await io.writeJsonAtomic(paths.accounts, { accounts: [site] });
  await io.writeJsonAtomic(paths.auth, { caroline: auth });
  const store = accountStore(paths, io.readJson, 'caroline');
  const context = await store.resolve(auth);
  assert.equal(context.site.siteUrl, 'https://api.example');
  assert.equal(context.site.accessToken, MANAGEMENT_AT);
  assert.equal(context.site.userId, '42');
  assert.equal(context.key, MODEL_KEY);
  assert.equal(context.routable, true);
  assert.equal(context.checkable, true);
});

test('account presentation does not expose credentials or offer removed key actions', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'newapi-presentation-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const paths = io.pathsOf(directory);
  await io.writeJsonAtomic(paths.accounts, { accounts: [site] });
  const { auth } = await plugin.server({ directory });
  assert.deepEqual(auth.methods.map(method => method.type), ['oauth', 'oauth', 'api']);
  assert.ok(!JSON.stringify(auth).includes(MANAGEMENT_AT));
  assert.ok(!JSON.stringify(auth).includes(MODEL_KEY));
  assert.ok(!JSON.stringify(auth).includes('show-api-key'));
});
