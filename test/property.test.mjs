// Deterministic property tests for invariants from past fixes.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { validateConfig, siteBase, endpointBase, accountDay, summarizeGrants } from '../core.mjs';
import { catalog } from '../routing.mjs';
import { readDocument } from '../read-document.mjs';
import { identity, signInRecord } from '../accounts.mjs';
import { __test as io } from '../index.mjs';

const rng = seed => { let s = seed >>> 0; return () => { s = (s * 1664525 + 1013904223) >>> 0; return s / 0x100000000; }; };
const pick = (g, xs) => xs[Math.floor(g() * xs.length)];
const int = (g, a, b) => a + Math.floor(g() * (b - a + 1));
const ok = data => Response.json({ success: true, data });

test('property: siteBase is idempotent, strips a trailing /v1 and rejects unsafe URLs', () => {
  const g = rng(0x51e);
  const hosts = ['api.example.test', 'a.b.c', '127.0.0.1:8443', 'x-y.example'];
  const paths = ['', '/', '/v1', '/v1/', '/api', '/api/', '/prefix/v1'];
  for (let i = 0; i < 300; i++) {
    const raw = `https://${pick(g, hosts)}${pick(g, paths)}`;
    const base = siteBase({ siteUrl: raw });
    assert.equal(siteBase({ siteUrl: base }), base, raw);
    assert.equal(base.startsWith('https://'), true);
    assert.equal(base.endsWith('/'), false);
    assert.equal(/\/v1$/i.test(base), false);
  }
  for (const bad of ['http://api.example.test', 'https://user:pass@api.example.test', 'https://api.example.test/?q=1',
    'https://api.example.test/#x', 'not a url', '', 'https://api.example.test/v1?x=1']) {
    assert.throws(() => siteBase({ siteUrl: bad }), undefined, bad);
  }
  // Loopback aliases are local-service-only (solver endpoints); public HTTP is refused.
  assert.equal(endpointBase('http://127.0.0.1:3000/', 'solver', true), 'http://127.0.0.1:3000');
  assert.equal(endpointBase('http://cf-solver:3000', 'solver', true), 'http://cf-solver:3000');
  assert.throws(() => endpointBase('http://example.com', 'solver', true));
  assert.throws(() => endpointBase('http://localhost:3000', 'solver'));
});

test('property: identity is deterministic per site+user, site-scoped and never leaks credentials', () => {
  const g = rng(0x1d);
  for (let i = 0; i < 200; i++) {
    const site = `https://s${int(g, 0, 50)}.example${pick(g, ['', '/base'])}`;
    const user = String(int(g, 1, 10 ** 9));
    const token = `management-${int(g, 1000, 9999)}`;
    const a = identity({ siteUrl: site, userId: user, accessToken: token });
    const b = identity({ siteUrl: site + '/', userId: user, accessToken: 'other' });
    assert.equal(a.uid, b.uid, 'token changes do not change identity');
    assert.match(a.uid, /^[0-9a-f]{64}$/);
    assert.equal(a.uid.includes(token), false);
    assert.equal(a.accountId.includes(token), false);
    const otherUser = identity({ siteUrl: site, userId: String(Number(user) + 1), accessToken: token });
    assert.notEqual(otherUser.uid, a.uid);
    const otherSite = identity({ siteUrl: `https://other-${i}.example`, userId: user, accessToken: token });
    assert.notEqual(otherSite.uid, a.uid);
  }
  const rec = signInRecord({ providerId: 'p', name: 'P', siteUrl: 'https://p.example', userId: '42', accessToken: 'mgmt-secret' },
    { key: 'model-key-value', tokenId: '5' });
  const metadata = JSON.stringify(rec.metadata);
  assert.equal(metadata.includes('mgmt-secret'), false, 'management AT never enters metadata');
  assert.equal(rec.accountId.includes('mgmt-secret'), false);
  assert.equal(rec.access, 'mgmt-secret');
});

test('property: validateConfig rejects every malformed credential field without mutating input', () => {
  const g = rng(0x7a1);
  const base = () => ({
    accounts: [{
      providerId: 'site_a', name: 'Site', siteUrl: 'https://api.example.test',
      userId: '42', accessToken: 'valid-management-token', enabled: true, checkinEnabled: true,
    }],
    schedule: { time: '00:05', timeZone: 'Asia/Shanghai' },
  });
  const good = base();
  validateConfig(good);
  assert.deepEqual(good, base(), 'validation does not mutate');
  const mutations = [
    cfg => { cfg.accounts[0].userId = 'abc'; },
    cfg => { cfg.accounts[0].userId = '1e3'; },
    cfg => { cfg.accounts[0].accessToken = 'has space'; },
    cfg => { cfg.accounts[0].providerId = 'Bad ID'; },
    cfg => { cfg.accounts[0].siteUrl = 'http://api.example.test'; },
    cfg => { cfg.accounts[0].checkinFormat = 'quest'; }, // no cookie/login credentials
    cfg => { cfg.accounts.push({ ...cfg.accounts[0], siteUrl: 'https://other.example.test' }); }, // duplicate provider id
    cfg => { cfg.accounts[0].name = ''; },
    cfg => { cfg.schedule.time = '25:00'; },
    cfg => { cfg.schedule.timeZone = 'Not/AZone'; },
    cfg => { cfg.directSites = [{ providerId: 'newapi-add', name: 'X', siteUrl: 'https://x.example' }]; },
    cfg => { cfg.accounts[0].checkinCookie = 'a\nb'; },
  ];
  for (const mutate of mutations) {
    const cfg = base();
    mutate(cfg);
    assert.throws(() => validateConfig(cfg), undefined, JSON.stringify(cfg).slice(0, 120));
  }
});

test('property: catalog never exposes blocked, stale or credential-shaped model ids', () => {
  const g = rng(0xca7);
  const key = 'sk-abcdefghijklmnop';
  const context = { key: 'nap_abcdef1234567890', site: { accessToken: 'mgmt-abcdef123456' } };
  for (let i = 0; i < 100; i++) {
    const valid = Array.from({ length: int(g, 1, 5) }, (_, j) => `model-${i}-${j}`);
    const rows = [...valid, '__proto__', 'constructor', 'prototype', 'sk-model-secret', 'newapi/model',
      'has space', 'has?query', 'line\nbreak', context.key, `x-${context.site.accessToken}`];
    const map = catalog(rows, context, 'provider');
    for (const id of map.keys()) {
      assert.equal(Object.hasOwn({}, id), false, id);
      assert.equal(/[\s\p{Cc}\p{Cf}?#\\]/u.test(id), false, id);
      assert.equal(id.startsWith('sk-') || id.startsWith('nap_'), false, id);
      assert.equal(id.includes(context.key.slice(3)) || id.includes(context.site.accessToken), false, id);
      assert.equal(map.get(id).providerID, 'provider');
    }
    assert.ok(valid.every(id => map.has(id)));
    assert.throws(() => catalog(['__proto__', 'sk-model-secret'], context, 'provider'));
    assert.deepEqual(catalog([], context, 'provider').size, 0);
  }
});

test('property: summarizeGrants never reports more available quota than live grants hold', () => {
  const g = rng(0x6a);
  const now = 1_800_000_000_000;
  for (let i = 0; i < 200; i++) {
    const records = Array.from({ length: int(g, 1, 4) }, () => {
      const available = int(g, 0, 1000);
      const expires_at = Math.floor((now + pick(g, [-60_000, 60_000, 3600_000, 86400_000])) / 1000);
      return { available, expires_at };
    });
    const aggregate = records.reduce((s, r) => s + r.available, 0) + int(g, 0, 50);
    const result = summarizeGrants({ available: aggregate, records }, now);
    assert.ok(result.available >= 0 && result.available <= aggregate);
    assert.ok(result.expiringAvailable <= result.available);
    assert.equal(result.source, 'grants');
    assert.equal(result.hasGrants, true);
    if (result.available > 0) assert.ok(Date.parse(result.expiresAt) > now);
    else assert.equal(result.expiresAt, null);
  }
});

test('property: readDocument enforces byte budgets and never parses an oversized success body', async () => {
  const megabytes = n => new Uint8Array(n);
  const streamOf = chunks => new ReadableStream({
    start(controller) { for (const chunk of chunks) controller.enqueue(chunk); controller.close(); },
  });
  const tooBig = new Response(streamOf([megabytes(2 * 1024 * 1024), megabytes(1)]), { status: 200 });
  await assert.rejects(() => readDocument(tooBig, undefined, false), /Response too large/);
  const error = new Response(streamOf([new Uint8Array(16 * 1024 + 128)]), { status: 500 });
  const bounded = await readDocument(error, undefined, false);
  assert.equal(bounded.data, null);
  assert.ok(bounded.raw.length <= 16 * 1024, 'error body bounded to 16 KiB');
  const good = new Response(JSON.stringify({ success: true, data: [1, 2, 3] }), { status: 200 });
  assert.deepEqual((await readDocument(good, undefined, true)).data, { success: true, data: [1, 2, 3] });
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(() => readDocument(new Response('{}', { status: 200 }), controller.signal, true), /Response unavailable/);
});

test('property: scheduled check-ins run independent sites concurrently but commit ledger writes serially', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-prop-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const ids = ['a', 'b', 'c'];
  const accounts = ids.map(id => ({
    providerId: id, name: `Site ${id}`, siteUrl: `https://${id}.example.test`,
    userId: '42', accessToken: `mgmt-${id}`, enabled: true, checkinEnabled: true, routeEnabled: true,
  }));
  const paths = io.pathsOf(dir);
  await io.writeJsonAtomic(paths.accounts, { accounts, schedule: { time: '00:00', timeZone: 'Asia/Shanghai', concurrency: 3 } });

  const original = globalThis.fetch;
  let inFlight = 0, maxInFlight = 0, posts = 0;
  const seen = [];
  globalThis.fetch = async (url, init = {}) => {
    const u = new URL(url);
    const id = u.hostname.split('.')[0];
    seen.push({ id, path: u.pathname, method: init.method });
    assert.ok(ids.includes(id), `unexpected host ${u.hostname}`);
    inFlight++;
    maxInFlight = Math.max(maxInFlight, inFlight);
    await new Promise(resolve => setTimeout(resolve, 25));
    inFlight--;
    if (u.pathname === '/api/user/self') return ok({ id: 42, username: `u-${id}`, group: 'plan', quota: 1000000, used_quota: 1000 });
    if (u.pathname === '/api/user/checkin') {
      if (init.method === 'POST') { posts++; return ok({ quota_awarded: 1000 }); }
      return ok({ checked_in_today: false });
    }
    if (u.pathname === '/api/token/') return ok([{ id: 5, status: 1, user_id: 42 }]);
    if (u.pathname === '/api/token/5/key') return ok({ key: `local-model-${id}` });
    throw new Error(`unexpected request ${url}`);
  };
  t.after(() => { globalThis.fetch = original; });
  const completed = await io.runOnceLocked(paths, 'scheduled');
  assert.equal(completed, true);
  assert.ok(maxInFlight >= 2, `independent sites must overlap (max=${maxInFlight})`);
  assert.equal(posts, ids.length, 'one POST per account, never duplicated');
  const state = await io.readJson(paths.state, null);
  const history = await io.readJson(paths.history, null);
  assert.equal(history.records.length, ids.length, 'ledger history has one record per account');
  for (const id of ids) {
    assert.equal(state.accounts[id].checkin.outcome, 'success');
    assert.equal(state.accounts[id].checkinAttempts.n, 1);
    assert.equal(state.accounts[id].keySync.action, 'warn'); // no providers.json in fixture; warning not error
  }
  assert.equal(await io.readJson(paths.state, null).then(s => s.date), accountDay(accounts[0], { schedule: { timeZone: 'Asia/Shanghai' } }));
});

test('property: accountDay honours the configured time zone at UTC boundaries', () => {
  const g = rng(0xda7);
  for (let i = 0; i < 200; i++) {
    const ms = 1_800_000_000_000 + int(g, 0, 90) * 86_400_000 + int(g, 0, 86_399) * 1000;
    const date = new Date(ms);
    const shanghai = accountDay({}, { schedule: { timeZone: 'Asia/Shanghai' } }, date);
    const utc = accountDay({}, { schedule: { timeZone: 'UTC' } }, date);
    assert.match(shanghai, /^\d{4}-\d{2}-\d{2}$/);
    assert.match(utc, /^\d{4}-\d{2}-\d{2}$/);
    const shifted = new Date(ms + 8 * 3600_000).toISOString().slice(0, 10);
    assert.equal(shanghai, shifted);
    assert.equal(accountDay({ checkinTimeZone: 'UTC' }, { schedule: { timeZone: 'Asia/Shanghai' } }, date), date.toISOString().slice(0, 10));
  }
});
