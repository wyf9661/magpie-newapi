import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { __test as io } from '../index.mjs';
import { accountStore, panelSite, sameAccount, signInRecord, siteAssignments, siteProviderId } from '../accounts.mjs';
import { loginMethods } from '../login.mjs';

const primary = { providerId: 'caroline', name: 'Caroline 公益站', siteUrl: 'https://caroline.example',
  userId: '42', accessToken: 'nap_primary_management', enabled: true, routeEnabled: true };

const secondaryUser = '43';

function records() {
  // Records stored under the legacy alias name it as their provider while
  // legacyId keeps the configured site's own ID.
  const alias = { ...primary, nativeProviderId: 'newapi' };
  const first = signInRecord(alias, { key: 'panelkey_one_1', tokenId: '5', legacyId: primary.providerId });
  const secondSite = { ...panelSite(alias, secondaryUser), accessToken: 'nap_secondary_management' };
  const second = signInRecord(secondSite, { key: 'panelkey_two_2', tokenId: '6', legacyId: primary.providerId, managed: true });
  return { first, second };
}

test('a second managed identity on a legacy alias keeps the site registered under that alias', () => {
  // RED before the fix: the managed record was treated as a second legacy
  // account, siteAssignments threw "ambiguous legacy provider accounts", and
  // server() returned an empty slot, so the provider vanished on reload.
  const { first, second } = records();
  let assigned;
  assert.doesNotThrow(() => { assigned = siteAssignments([primary], { newapi: first, 'newapi#second': second }); });
  assert.equal(assigned.length, 1);
  assert.equal(siteProviderId(assigned[0]), 'newapi', 'the legacy alias still points at this site');
  // Genuinely ambiguous legacy records (both primary) are still refused.
  const otherPrimary = signInRecord({ ...primary, userId: '44' }, { key: 'panelkey_three_3', tokenId: '7' });
  assert.throws(() => siteAssignments([primary, { ...primary, providerId: 'other', userId: '44' }],
    { newapi: first, 'newapi#dup': otherPrimary }), /legacy|ambiguous|conflict/);
});

test('each managed identity resolves its own credentials, key and check-in ledger', async t => {
  const { first, second } = records();
  const dir = await mkdtemp(join(tmpdir(), 'newapi-multi-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = io.pathsOf(dir);
  await io.writeJsonAtomic(paths.accounts, { accounts: [primary] });
  await io.writeJsonAtomic(paths.auth, { newapi: first, 'newapi#second': second });
  const store = accountStore(paths, io.readJson, 'newapi', true);
  const a = await store.resolve(first);
  const b = await store.resolve(second);
  assert.notEqual(a.uid, b.uid);
  assert.equal(a.site.accessToken, 'nap_primary_management');
  assert.equal(b.site.accessToken, 'nap_secondary_management');
  assert.equal(a.key, 'sk-panelkey_one_1');
  assert.equal(b.key, 'sk-panelkey_two_2');
  assert.equal(a.site.userId, '42');
  assert.equal(b.site.userId, secondaryUser);
  assert.equal(a.routable && b.routable, true);
  assert.equal(a.site.checkinSite, undefined, 'the extra identity never inherits the primary cookie site');
  assert.equal(a.ledgerKey, 'caroline');
  assert.equal(b.ledgerKey, 'caroline#' + b.uid);
  assert.notEqual(a.ledgerKey, b.ledgerKey);
  // Business pick and provider id of the site are untouched.
  assert.equal(siteProviderId(a.site), 'newapi');
  assert.equal(siteProviderId(b.site), 'newapi');
});

test('secondary panel identities share check-in policy but never inherit panel credentials', async t => {
  const configured = {
    ...primary,
    checkinSite: 'https://checkin.example',
    checkinFormat: 'quest',
    checkinTime: '07:30',
    checkinTimeZone: 'UTC',
    checkinCookie: 'quest=primary; new_api_has_session=1',
    checkinUsername: 'primary-user',
    checkinPassword: 'primary-pass',
    apiKey: 'sk-primary-model-key',
    tokenId: '5',
  };
  const alias = { ...configured, nativeProviderId: 'newapi' };
  const first = signInRecord(alias, { key: 'panelkey_one_1', tokenId: '5', legacyId: configured.providerId });
  const secondSite = { ...panelSite(alias, secondaryUser), accessToken: 'nap_secondary_management' };
  assert.equal(secondSite.checkinSite, 'https://checkin.example');
  assert.equal(secondSite.checkinFormat, 'quest');
  assert.equal(secondSite.checkinTime, '07:30');
  assert.equal(secondSite.checkinTimeZone, 'UTC');
  for (const secret of ['checkinCookie', 'checkinUsername', 'checkinPassword', 'apiKey', 'tokenId']) {
    assert.equal(secondSite[secret], undefined, `primary credential field ${secret} is not inherited`);
  }
  assert.equal(secondSite.accessToken, 'nap_secondary_management');
  assert.notEqual(secondSite.accessToken, alias.accessToken);
  const second = signInRecord(secondSite, { key: 'panelkey_two_2', tokenId: '6', legacyId: configured.providerId, managed: true });
  const dir = await mkdtemp(join(tmpdir(), 'newapi-policy-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = io.pathsOf(dir);
  await io.writeJsonAtomic(paths.accounts, { accounts: [configured] });
  await io.writeJsonAtomic(paths.auth, { newapi: first, 'newapi#second': second });
  const store = accountStore(paths, io.readJson, 'newapi', true);
  const resolved = await store.resolve(second);
  assert.equal(resolved.site.checkinSite, 'https://checkin.example');
  assert.equal(resolved.site.checkinFormat, 'quest');
  assert.equal(resolved.site.checkinTime, '07:30');
  assert.equal(resolved.site.checkinTimeZone, 'UTC');
  assert.equal(resolved.site.checkinCookie, undefined);
  assert.equal(resolved.site.checkinUsername, undefined);
  assert.equal(resolved.site.checkinPassword, undefined);
  assert.equal(resolved.site.accessToken, 'nap_secondary_management');
  assert.equal(resolved.site.userId, secondaryUser);
  // A quest account without its own cookie/login must fail closed without
  // issuing a request that would borrow the primary account's cookie.
  const original = globalThis.fetch;
  let requests = 0;
  globalThis.fetch = async () => { requests++; throw new Error('must not fetch'); };
  t.after(() => { globalThis.fetch = original; });
  const outcome = await io.checkin(resolved.site, {}, '2026-12-26');
  assert.notEqual(outcome.outcome, 'success');
  assert.equal(requests, 0);
});

test('a secondary standard account checks in through the shared independent check-in site with its own token', async t => {
  const configured = {
    ...primary,
    checkinSite: 'https://checkin.example',
    checkinTime: '06:15',
    checkinTimeZone: 'UTC',
  };
  const alias = { ...configured, nativeProviderId: 'newapi' };
  const first = signInRecord(alias, { key: 'panelkey_one_1', tokenId: '5', legacyId: configured.providerId });
  const secondSite = { ...panelSite(alias, secondaryUser), accessToken: 'nap_secondary_management' };
  const second = signInRecord(secondSite, { key: 'panelkey_two_2', tokenId: '6', legacyId: configured.providerId, managed: true });
  const dir = await mkdtemp(join(tmpdir(), 'newapi-checkin-policy-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = io.pathsOf(dir);
  await io.writeJsonAtomic(paths.accounts, { accounts: [configured] });
  await io.writeJsonAtomic(paths.auth, { newapi: first, 'newapi#second': second });
  const store = accountStore(paths, io.readJson, 'newapi', true);
  const resolved = await store.resolve(second);
  assert.equal(resolved.site.checkinSite, 'https://checkin.example');
  assert.equal(resolved.site.checkinTime, '06:15');
  assert.equal(resolved.site.checkinTimeZone, 'UTC');
  const original = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init = {}) => {
    const headers = new Headers(init.headers);
    calls.push({ url: String(url), method: init.method ?? 'GET', headers });
    return Response.json({ success: true, data: { checked_in_today: true, stats: { checked_in_today: true } } });
  };
  t.after(() => { globalThis.fetch = original; });
  const outcome = await io.checkin(resolved.site, {}, '2026-12-26');
  assert.equal(outcome.outcome, 'already');
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://checkin.example/api/user/checkin?month=2026-12');
  assert.equal(calls[0].headers.get('authorization'), 'Bearer nap_secondary_management');
  assert.equal(calls[0].headers.get('new-api-user'), secondaryUser);
  assert.equal(calls[0].headers.has('cookie'), false);
});

test('a secondary panel login on a quest site succeeds without inheriting the primary cookie', async () => {
  const fixed = {
    ...primary,
    checkinSite: 'https://checkin.example',
    checkinFormat: 'quest',
    checkinCookie: 'quest=primary; new_api_has_session=1',
  };
  const store = {
    site: async () => fixed,
    previous: async () => ({}),
    resolve: async () => { throw new Error('unexpected retry resolve'); },
  };
  const ioStub = {
    fetchBalance: async () => ({ id: '43', username: 'second', email: '', group: 'plan-43', quota: 0 }),
    listTokens: async () => [{ id: 7, status: 1, user_id: '43', expired_time: -1 }],
    readTokenKey: async () => 'secondary_model_key',
  };
  const methods = loginMethods(store, ioStub, fixed, fixed.providerId);
  const start = await methods[1].authorize({ userId: '43', accessToken: 'nap_other_management' });
  const result = await start.callback(undefined, {});
  assert.equal(result.type, 'success', result.error);
  assert.equal(result.provider, fixed.providerId);
  assert.equal(result.metadata.kind, 'managed');
  assert.equal(result.metadata.modelKey, 'sk-secondary_model_key');
  assert.equal(result.access, 'nap_other_management');
  assert.ok(!JSON.stringify(result).includes('quest=primary'));
  assert.ok(!JSON.stringify(result.metadata).includes('nap_other_management'));
});

test('the host same hook never merges two keys, two users or a direct and a panel account', async t => {
  const { first, second } = records();
  assert.equal(sameAccount(first, { ...first }), true);
  assert.equal(sameAccount(first, second), false, 'same site, same label, different user stays two accounts');
  const renamed = { ...second, accountId: 'Another label' };
  assert.equal(sameAccount(second, renamed), true, 'the uid, not the label, identifies the account');
  const dir = await mkdtemp(join(tmpdir(), 'newapi-same-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = io.pathsOf(dir);
  await io.writeJsonAtomic(paths.accounts, { accounts: [primary], directSites: [{ providerId: 'caroline', name: 'Caroline 公益站', siteUrl: 'https://caroline.example' }] });
  const direct = { type: 'oauth', access: 'site_key_a', refresh: '', expires: 0, uid: 'direct-a',
    accountId: 'Same label', metadata: { source: 'newapi-checkin', providerId: 'caroline', siteUrl: 'https://caroline.example', kind: 'direct' } };
  const directAgain = { ...direct, access: 'site_key_a' };
  assert.equal(sameAccount(direct, directAgain), true, 'signing the same key in again is idempotent');
  const directOther = { ...direct, access: 'site_key_b', uid: 'direct-b' };
  assert.equal(sameAccount(direct, directOther), false, 'a second key with the same label is a second account');
  assert.equal(sameAccount(direct, { ...first, uid: direct.uid }), false, 'direct and panel accounts never merge');
});
