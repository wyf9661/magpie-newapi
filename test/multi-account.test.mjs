import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { __test as io } from '../index.mjs';
import { accountStore, panelSite, sameAccount, signInRecord, siteAssignments, siteProviderId } from '../accounts.mjs';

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
