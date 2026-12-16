import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { accountStore, apiKeyRecord, identity, sameAccount, signInRecord } from '../accounts.mjs';
import { siteLabel } from '../presentation.mjs';
import { __test as io } from '../index.mjs';
import { createUsage } from '../usage.mjs';

const site = { providerId: 'caroline', nativeProviderId: 'newapi', siteUrl: 'https://api.example/v1/',
  userId: '42', name: 'Community site', accessToken: 'management-at-credential' };
const login = signInRecord(site, { key: 'sk-login-inference-123456', tokenId: '17', legacyId: 'caroline' });
const key = 'sk-independent-standalone-654321';
const independent = apiKeyRecord(site, key, 'community grant');

test('provider label omits identity hashes and retains the clickable site URL', () => {
  assert.equal(siteLabel(site), 'Community site · api.example');
  assert.ok(!siteLabel(site).includes(identity(site).uid.slice(0, 6)));
});

test('an explicit API key is a separate, site-bound login; it never replaces or impersonates account login', async t => {
  assert.equal(sameAccount(login, independent), false);
  assert.equal(sameAccount(independent, { ...independent }), true);
  assert.equal(sameAccount(independent, apiKeyRecord(site, 'sk-independent-standalone-654322')), false);
  assert.throws(() => apiKeyRecord(site, site.accessToken), /invalid inference key/);

  const directory = await mkdtemp(join(tmpdir(), 'newapi-key-account-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const paths = io.pathsOf(directory);
  await io.writeJsonAtomic(paths.accounts, { accounts: [site] });
  await io.writeJsonAtomic(paths.auth, { newapi: login, 'newapi#standalone': independent });
  const store = accountStore(paths, io.readJson, 'newapi');
  const context = await store.resolve(independent);
  assert.equal(context.site.siteUrl, 'https://api.example');
  assert.equal(context.site.accessToken, '');
  assert.equal(context.site.userId, '42');
  assert.equal(context.key, key);
  assert.equal(context.keyOnly, true);
  assert.equal(context.checkable, false);
  assert.equal(context.routable, true);
  assert.equal(await store.previousTokenId(identity(site).uid, 'newapi'), '17');
});

test('independent key usage reads nothing as the management user and exposes its secret only on explicit action', async () => {
  const events = [];
  const fakeContext = {
    uid: independent.metadata.uid, site: { ...site, siteUrl: 'https://api.example', accessToken: '' },
    cfg: { accounts: [site] }, checkable: false, enabled: true, key, keyOnly: true,
    accountId: independent.metadata.email, routable: true,
  };
  const store = { resolve: async () => fakeContext };
  const usage = createUsage(store, {
    siteJson: async (requestSite, path, options) => {
      events.push({ path, hasAT: !!requestSite.accessToken, headers: options.headers });
      return { status: 403, data: null };
    },
    fetchBalance: async () => { throw new Error('management balance must not be read'); },
    checkinStatus: async () => { throw new Error('management check-in must not be read'); },
    ledger: async () => { throw new Error('management history must not be read'); },
    authHeaders: () => { throw new Error('management user header must not be added'); },
    claim: async () => { throw new Error('independent key must not check in'); },
  });
  const card = await usage.usage(async () => independent, { models: { 'a-model': {} } });
  assert.ok(!JSON.stringify(card).includes(key));
  assert.equal(card.balance, undefined);
  assert.ok(card.windows.some(w => w.name === '余额' && /未知/.test(w.display)));
  assert.equal(events.length, 1);
  assert.equal(events[0].path, '/api/usage/token');
  assert.equal(events[0].hasAT, false);
  assert.deepEqual(events[0].headers, { Accept: 'application/json', Authorization: `Bearer ${key}` });
  await assert.rejects(usage.action(async () => independent, null, { id: 'other' }), /未知操作/);
  assert.equal((await usage.action(async () => independent, null, { id: 'show-api-key' })).message, key);
});
