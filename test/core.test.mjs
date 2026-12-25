import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { __test as api } from '../index.mjs';
import { siteBase } from '../core.mjs';

const account = { providerId: 'sample', name: 'Sample', siteUrl: 'https://site.example', userId: '419', accessToken: 'fixture-management-token' };
function withFetch(fn, operation) {
  const original = globalThis.fetch;
  globalThis.fetch = fn;
  return Promise.resolve().then(operation).finally(() => { globalThis.fetch = original; });
}
function json(data, status = 200) { return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } }); }

test('legacy config path remains stable for route-tuner and claims', () => {
  assert.equal(api.pathsOf('/tmp/config').base, '/tmp/config/newapi-checkin');
});

test('known WAF challenge is reported for manual verification without a second request', async () => {
  const calls = [];
  const challenge = `<html><script>var arg1='0123456789ABCDEF0123456789ABCDEF01234567'</script> aliyun_waf`;
  await withFetch(async (_url, opts) => { calls.push(opts.method); return new Response(challenge, { status: 403, headers: { 'Content-Type': 'text/html' } }); }, async () => {
    const result = await api.checkin(account, {}, '2026-12-14');
    assert.equal(result.code, 'verify');
    assert.deepEqual(calls, ['GET']);
  });
});

test('site URL normalizes a trailing NewAPI v1 suffix', () => {
  assert.equal(siteBase({ siteUrl: 'https://site.example/v1/' }), 'https://site.example');
});

test('check-in site override sends check-in reads and claims to its own origin', async () => {
  const calls = [];
  const pinned = { ...account, checkinSite: 'https://checkin.example/' };
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.origin}${u.pathname}${u.search}`);
    if (method === 'GET') return json({ success: true, data: { stats: { checked_in_today: false } } });
    return json({ success: true, data: { quota_awarded: 2000 } });
  }, async () => {
    const result = await api.checkin(pinned, {}, '2026-12-14');
    assert.equal(result.outcome, 'success');
    assert.equal(result.rewardQuota, 2000);
    assert.deepEqual(calls, [
      'GET https://checkin.example/api/user/checkin?month=2026-12',
      'POST https://checkin.example/api/user/checkin',
    ]);
  });
});

test('check-in site override leaves balance and other API calls on the API site', async () => {
  const calls = [];
  const pinned = { ...account, checkinSite: 'https://checkin.example' };
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    calls.push(`${opts.method ?? 'GET'} ${u.origin}${u.pathname}`);
    return json({ success: true, data: { id: 419, quota: 500000, grants: { available: 0, records: [] } } });
  }, async () => {
    await api.fetchBalance(pinned);
    await api.fetchTempQuota(pinned, '2026-12');
    assert.deepEqual(calls, ['GET https://site.example/api/user/self', 'GET https://checkin.example/api/user/checkin']);
  });
});

test('unknown check-in state never permits POST', async () => {
  const calls = [];
  await withFetch(async (url, opts) => { calls.push(opts.method); return json({ success: true, data: { enabled: true } }); }, async () => {
    const result = await api.checkin(account, {}, '2026-12-14');
    assert.equal(result.code, 'shape');
  });
  assert.deepEqual(calls, ['GET']);
});

test('disabled account does not make any request', async () => {
  await withFetch(() => { throw new Error('unexpected network'); }, async () => {
    const result = await api.checkin({ ...account, enabled: false }, {}, '2026-12-14');
    assert.equal(result.code, 'disabled');
  });
});

test('caroline active_bonus is a finite expiring quota, not permanent balance', async () => {
  const expires = Math.floor(Date.now() / 1000) + 3600;
  await withFetch(async () => json({ success: true, data: { active_bonus: { amount: 1698231, remaining_amount: 1000000, expire_at: expires, status: 'active' } } }), async () => {
    const q = await api.fetchTempQuota(account, '2026-12');
    assert.equal(q.available, 1000000);
    assert.equal(q.expiringAvailable, 1000000);
    assert.equal(q.expiresAt, new Date(expires * 1000).toISOString());
    assert.equal(q.source, 'bonus');
  });
});

test('legacy grants keeps later batches after the first batch expires', async () => {
  const now = Math.floor(Date.now() / 1000);
  await withFetch(async () => json({ success: true, data: { grants: { available: 900000, records: [
    { available: 200000, expires_at: now - 10 },
    { available: 300000, expires_at: now + 3600 },
    { available: 400000, expires_at: now + 7200 },
  ] } } }), async () => {
    const q = await api.fetchTempQuota(account, '2026-12');
    assert.equal(q.available, 700000);
    assert.equal(q.expiringAvailable, 300000);
  });
});

test('null active_bonus with recognized bonus schema means zero, not a parse failure', async () => {
  await withFetch(async () => json({ success: true, data: { active_bonus: null, latest_bonus: { remaining_amount: 50, expire_at: 1, status: 'expired' }, bonus_setting: { enabled: true } } }), async () => {
    const q = await api.fetchTempQuota(account, '2026-12');
    assert.equal(q.available, 0);
    assert.equal(q.expiresAt, null);
  });
});

test('unknown or malformed quota schemas fail closed', async () => {
  for (const data of [{}, { active_bonus: { remaining_amount: -1, expire_at: 9999999999, status: 'active' } }, { grants: { available: 1, records: [] } }]) {
    await withFetch(async () => json({ success: true, data }), () => assert.rejects(() => api.fetchTempQuota(account, '2026-12')));
  }
});

test('bonus_awarded is displayed as reward when quota_awarded is zero', () => {
  assert.equal(api.rewardOf({ data: { quota_awarded: 0, bonus_awarded: 1698231 } }), 1698231);
});

test('site accounting day is independent from local schedule time', () => {
  const cfg = { schedule: { time: '00:05', timeZone: 'Asia/Shanghai' } };
  const now = new Date('2026-12-13T16:05:43Z');
  assert.equal(api.accountDay({ ...account, checkinTimeZone: 'UTC' }, cfg, now), '2026-12-13');
  assert.equal(api.accountDay(account, cfg, now), '2026-12-14');
});

test('remote WAF script is never executed inside the plugin process', () => {
  delete process.env.NEWAPI_WAF_ESCAPED;
  const html = `<script>var arg1='0123456789ABCDEF0123456789ABCDEF01234567';
    document.createElement.constructor('return process')().env.NEWAPI_WAF_ESCAPED='unsafe';
    document.cookie='acw_sc__v2='+'f'.repeat(40);</script>`;
  api.solveWafChallenge(html);
  assert.equal(process.env.NEWAPI_WAF_ESCAPED, undefined);
});

test('configuration validates identifiers, booleans, credentials and timezones', () => {
  for (const patch of [ { providerId: '__proto__' }, { siteUrl: 'http://site.example' }, { accessToken: 'bad\r\ntoken' }, { enabled: 'false' }, { checkinTimeZone: 'Not/AZone' }, { quotaPerUsd: 0 }, { tempQuotaMinUsd: -1 },
    { checkinSite: 'http://checkin.example' }, { checkinSite: 'https://u:p@checkin.example' }, { checkinSite: 'https://checkin.example/?a=1' }, { checkinSite: 'https://checkin.example/#x' }, { checkinSite: 7 } ]) {
    assert.throws(() => api.validateConfig({ accounts: [{ ...account, ...patch }] }));
  }
  assert.doesNotThrow(() => api.validateConfig({ accounts: [{ ...account, checkinSite: 'https://checkin.example' }] }));
  assert.doesNotThrow(() => api.validateConfig({ accounts: [{ ...account, accessToken: 'nap_fixture-token' }] }));
  assert.throws(() => api.validateConfig({ accounts: [{ ...account, apiKey: 'nap_management-token' }] }));
  assert.throws(() => api.validateConfig({ accounts: [{ ...account, apiKey: 'sk-' + 'nap_' + 'management-token' }] }));
  assert.throws(() => api.validateConfig({ accounts: [{ ...account, apiKey: 'sk-' + 'sk-' + 'double-token' }] }));
  assert.throws(() => api.validateConfig({ accounts: [{ ...account, apiKey: 'sk-' + account.accessToken }] }));
  assert.doesNotThrow(() => api.validateConfig({ accounts: [{ ...account, apiKey: 'sk_fixture-inference-key' }] }));
});

test('released scheduler lock does not leak directories', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-lock-'));
  try {
    const paths = api.pathsOf(dir);
    for (let i = 0; i < 3; i++) {
      const lease = await api.acquireLease(paths);
      assert.ok(lease);
      await api.releaseLease(lease);
    }
    assert.deepEqual((await readdir(paths.base)).filter(x => x.startsWith('scheduler.lock')), []);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('malformed state is never silently reset to an empty ledger', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-state-'));
  try {
    const path = join(dir, 'state.json');
    await writeFile(path, '{bad json');
    await assert.rejects(() => api.readJson(path, { accounts: {} }));
    assert.equal(await readFile(path, 'utf8'), '{bad json');
  } finally { await rm(dir, { recursive: true, force: true }); }
});
