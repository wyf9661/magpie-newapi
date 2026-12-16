// Run explicitly: node test/host-integration.mjs /path/to/magpie/host.js
// The host executes only the local package, in a disposable home with a mock transport.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { mkdtemp, readFile, writeFile, rm, stat } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { __test as io } from '../index.mjs';
import { manifest, identity, siteProviderId } from '../accounts.mjs';
import { NEWAPI_ICON } from '../presentation.mjs';

const host = resolve(process.argv[2]);
const directory = await mkdtemp(join(tmpdir(), 'magpie-newapi-rpc-'));
const target = fileURLToPath(new URL('../', import.meta.url));
const authPath = join(directory, 'plugin-auth.json');
const paths = io.pathsOf(directory);
const preload = join(directory, 'offline.mjs');
const cfg = { accounts: Array.from({ length: 19 }, (_, i) => ({
  providerId: i ? `s-${i}` : 'anyrouter', userId: i === 1 || i === 2 ? '42' : '23',
  siteUrl: i === 1 ? 'https://a.example' : i === 2 ? 'https://b.example' : `https://s${i}.example`,
  name: i === 1 ? 'Caroline Site' : `Site ${i}`,
  accessToken: `fixture-${i}`, checkinEnabled: i !== 0, noticeEnabled: false,
})), dryRun: true };
const caroline = cfg.accounts[1];
const carolineUid = identity(caroline).uid;
const oldCaroline = { type: 'oauth', refresh: '', access: 'old-management-a', expires: 0,
  accountId: 'Caroline Site', uid: carolineUid,
  metadata: { source: 'newapi-checkin', siteUrl: caroline.siteUrl, userId: '42', reference: false,
    legacyId: caroline.providerId, tokenId: '5', modelKey: 'sk-inference-a' } };
let child;
const events = [];
const pending = new Map();
let seq = 0;
function rpc(method, params = {}) {
  return new Promise((ok, fail) => {
    const id = ++seq;
    const timeout = setTimeout(() => fail(new Error(`timeout: ${method}`)), 5000);
    pending.set(id, msg => {
      clearTimeout(timeout);
      if (msg.error) fail(new Error(`host rejected ${method}`));
      else ok(msg.result);
    });
    child.stdin.write(JSON.stringify({ id, method, params }) + '\n');
  });
}
try {
  await io.writeJsonAtomic(paths.accounts, cfg);
  await io.writeJsonAtomic(paths.providers, { providers: [{ id: 'site-1' }], groups: [{ id: 'auto-existing', members: ['site-1/foo'] }] });
  await io.writeJsonAtomic(authPath, { newapi: oldCaroline,
    'newapi-checkin': { type: 'api', key: 'newapi-checkin' }, other: { type: 'api', key: 'fixture' } });
  await writeFile(preload, `globalThis.fetch = async (url, init) => {
    const u = new URL(url);
    const ok = data => Response.json({ success: true, data });
    if (!['a.example', 'b.example'].includes(u.host)) throw new Error('offline');
    if (u.pathname === '/api/user/login/encryption-key') return ok({ enabled: false });
    if (u.pathname === '/api/user/login') return ok({ user: { id: 42 }, access_token: 'fixture-management' });
    if (u.pathname === '/api/user/self') return ok({ id: 42, quota: u.host === 'a.example' ? 500000 : 1000000 });
    if (u.pathname === '/api/token/') return ok([{ id: 5, status: 1, user_id: 42 }]);
    if (u.pathname === '/api/token/5/key') return ok({ key: 'sk-inference-' + u.host[0] });
    if (u.pathname === '/api/user/checkin') return ok({ checked_in_today: u.host === 'a.example',
      active_bonus: { status: 'active', remaining_amount: 250000, expire_at: Math.floor(Date.now() / 1000) + 3600 } });
    if (u.pathname === '/v1/models' || u.pathname === '/v1/chat/completions') {
      const h = new Headers(init.headers);
      const allowed = ['Bearer sk-inference-' + u.host[0], 'Bearer sk-standalone-' + u.host[0]];
      if (!allowed.includes(h.get('authorization')) || h.has('new-api-user') || h.has('cookie')) throw new Error('auth scope');
      if (u.pathname === '/v1/models') return ok(['shared', 'only-' + u.host[0], 'newapi/duplicate']);
      if (h.get('authorization') === 'Bearer sk-standalone-a') return new Response(null, { status: 204 });
      if (h.get('authorization') !== 'Bearer sk-inference-' + u.host[0]) throw new Error('independent key inference scope');
      return new Response(null, { status: 204 });
    }
    throw new Error('offline');
  };`);
  child = spawn(process.env.BUN_BIN || 'bun', ['--preload', preload, host], {
    cwd: directory, env: { PATH: process.env.PATH, HOME: directory }, stdio: ['pipe', 'pipe', 'pipe'],
  });
  child.stderr.on('data', b => events.push(b.toString()));
  createInterface({ input: child.stdout }).on('line', line => {
    const msg = JSON.parse(line);
    if (msg.event) { events.push(line); return; }
    pending.get(msg.id)?.(msg);
    pending.delete(msg.id);
  });
  const init = await rpc('init', { directory, authPath, plugins: [{ target, spec: 'local-test' }] });
  const ids = cfg.accounts.map(a => a === caroline ? 'newapi' : siteProviderId(a)).sort();
  assert.deepEqual(init.plugins[0].provides, ids);
  assert.ok(!init.plugins[0].provides.includes('newapi-checkin'));
  await io.writeJsonAtomic(paths.accounts, { ...cfg, dryRun: false });
  const provider = 'newapi';
  const rowsBefore = await rpc('providers');
  const before = rowsBefore.find(p => p.id === provider);
  assert.ok(before.signedIn);
  assert.match(before.name, /Caroline Site/);
  assert.equal(before.single, false);
  assert.equal(before.icon, NEWAPI_ICON);
  assert.equal(before.website, new URL(caroline.siteUrl).origin + '/');
  assert.ok(!before.name.includes(carolineUid.slice(0, 6)));
  assert.equal(before.accounts.length, 1);
  assert.deepEqual(before.models.map(m => m.id).sort(), ['only-a', 'shared']);
  const legacySnapshot = await readFile(paths.providers, 'utf8');
  const texts = [JSON.stringify(manifest(cfg))];
  const first = await rpc('importFiles', { provider, texts });
  assert.equal(first.results.filter(r => r.status === 'added').length, 18);
  assert.equal(first.results.filter(r => r.status === 'failed').length, 1);
  const second = await rpc('importFiles', { provider, texts });
  assert.equal(second.results.filter(r => r.status === 'added').length, 0);
  const listedRows = await rpc('providers');
  const listed = listedRows.find(r => r.id === provider);
  assert.equal(listed.accounts.length, 1);
  assert.equal(new Set(listedRows.flatMap(r => r.accounts.map(a => a.accountId))).size, 19);
  assert.deepEqual(await io.readJson(paths.providers), JSON.parse(legacySnapshot));
  assert.equal((await stat(authPath)).mode & 0o777, 0o600);
  const saved = JSON.parse(await readFile(authPath, 'utf8'));
  assert.equal(Object.keys(saved).length, 21);
  assert.equal(saved.other.key, 'fixture');
  assert.equal(saved['newapi-checkin'].key, 'newapi-checkin');
  assert.equal(saved.newapi.uid, carolineUid);
  assert.ok(!JSON.stringify(saved).includes('fixture-'));
  assert.deepEqual(await io.readJson(paths.accounts), { ...cfg, dryRun: false });
  console.log('Host: 19 independent provider IDs; Caroline legacy route ID retained; import skipped existing login.');
  assert.deepEqual(before.methods.map(m => m.type), ['oauth', 'oauth', 'api']);
  const pass = 'ephemeral-local-only';
  async function login(providerId, method, inputs) {
    const start = await rpc('authorize', { provider: providerId, account: 'new', method, inputs });
    assert.equal(start.method, 'auto');
    return rpc('callback', { session: start.session });
  }
  const a = await login(provider, 0, { username: 'user', password: pass });
  const bProvider = siteProviderId(cfg.accounts[2]);
  const at = { userId: '42', accessToken: 'fixture-management' };
  const b = await login(bProvider, 1, at);
  assert.ok(a.ok && b.ok && a.account !== b.account);
  const rejectedKey = await rpc('apiKey', { provider, method: 2, account: 'new',
    inputs: { apiKey: 'fixture-management', label: 'must reject management AT' }, key: '' });
  assert.equal(rejectedKey.ok, false);
  assert.ok(!Object.keys(await io.readJson(authPath)).some(k => k.includes('standalone')));
  assert.ok(!JSON.stringify(rejectedKey).includes(at.accessToken));
  const standalone = await rpc('apiKey', { provider, method: 2, account: 'new',
    inputs: { apiKey: 'sk-standalone-a', label: 'public gift' }, key: '' });
  assert.ok(standalone.ok && standalone.account !== a.account);
  const authWithKey = await io.readJson(authPath);
  assert.equal(authWithKey[a.account].type, 'oauth');
  assert.equal(authWithKey[a.account].access, at.accessToken);
  assert.equal(authWithKey[standalone.account].type, 'api');
  assert.equal(authWithKey[standalone.account].key, 'sk-standalone-a');
  assert.equal(authWithKey[standalone.account].metadata.keyOnly, true);
  assert.equal(authWithKey[standalone.account].metadata.tokenId, undefined);
  assert.ok(!events.some(e => e.includes('sk-standalone-a')));
  assert.equal((await login(provider, 1, at)).account, a.account);
  assert.equal((await login(provider, 1, { ...at, userId: '43' })).ok, false);
  const rows = await rpc('providers', { refresh: [provider, bProvider] });
  const rowA = rows.find(r => r.id === provider);
  const rowB = rows.find(r => r.id === bProvider);
  assert.ok(rowA.usage && rowA.checkin && rowA.importable);
  assert.ok(rowB.usage && rowB.checkin && rowB.importable);
  assert.equal(rowA.accounts.length, 2);
  assert.ok(rowA.accounts.some(x => x.key === a.account));
  assert.ok(rowA.accounts.some(x => x.key === standalone.account));
  assert.deepEqual(rowA.models.map(m => m.id).sort(), ['only-a', 'shared']);
  assert.deepEqual(rowB.models.map(m => m.id).sort(), ['only-b', 'shared']);
  assert.ok([...rowA.models, ...rowB.models].every(m => !m.url && m.apiId === m.id));
  const manual = first.results.find(r => r.status === 'added')?.account;
  assert.ok(manual);
  const rowsForManual = await rpc('providers');
  const manualRow = rowsForManual.find(r => r.accounts.some(x => x.key === manual));
  assert.equal((await rpc('checkin', { provider: manualRow.id, account: manual })).outcome, 'inactive');
  assert.equal(manualRow.accounts.find(x => x.key === manual).models, undefined);
  assert.deepEqual(manualRow.models, []);
  assert.ok(!manualRow.accounts.some(x => x.fellBack));
  const standaloneUsage = await rpc('usage', { provider, account: standalone.account });
  assert.ok(!standaloneUsage.balance);
  assert.ok(standaloneUsage.windows.some(w => w.name === '余额' && /未知/.test(w.display)));
  assert.ok(!JSON.stringify(standaloneUsage).includes('sk-standalone-a'));
  const independentLoader = await rpc('load', { provider, account: standalone.account });
  assert.equal(independentLoader.baseURL, 'https://a.example/v1');
  await rpc('fetch', { provider, account: standalone.account, model: 'only-a',
    url: independentLoader.baseURL + '/chat/completions', headers: { cookie: 'inbound' },
    body: Buffer.from(JSON.stringify({ model: 'only-a' })).toString('base64') });
  for (const [account, accountProvider, accountRow, letter, amount] of [[a.account, provider, rowA, 'a', '$1.00'], [b.account, bProvider, rowB, 'b', '$2.00']]) {
    const params = { provider: accountProvider, account };
    const usage = await rpc('usage', params);
    assert.equal(usage.balance, amount);
    assert.equal(usage.actions[0].id, 'show-api-key');
    assert.ok(!JSON.stringify(usage).includes('sk-inference'));
    assert.equal((await rpc('action', { ...params, id: 'show-api-key' })).message, 'sk-inference-' + letter);
    assert.equal(usage.windows.find(w => w.name === '临时额度').display, '$0.50');
    assert.equal(usage.windows.find(w => w.name === '签到').display, letter === 'a' ? '已签到' : '今日未签');
    assert.ok(usage.windows.find(w => w.name === '模型').display.includes('only-' + letter));
    const options = await rpc('load', params);
    assert.equal(options.baseURL, 'https://' + letter + '.example/v1');
    assert.ok(options.fetch && !options.apiKey);
    const dispatch = model => rpc('fetch', { ...params, model, url: options.baseURL + '/chat/completions',
      headers: { cookie: 'inbound' }, body: Buffer.from(JSON.stringify({ model })).toString('base64') });
    await dispatch('shared');
    await dispatch('only-' + letter);
    await assert.rejects(dispatch('only-' + (letter === 'a' ? 'b' : 'a')));
  }
  assert.equal((await rpc('checkin', { provider, account: a.account })).outcome, 'done');
  console.log('Host: two independent site catalogs, isolated usage/check-in and offline dispatch.');
  const after = await io.readJson(authPath);
  assert.equal(Object.keys(after).length, 22);
  assert.equal(after[standalone.account].key, 'sk-standalone-a');
  assert.equal(after[a.account].type, 'oauth');
  for (const [result, letter] of [[a, 'a'], [b, 'b']]) {
    const auth = after[result.account];
    assert.equal(auth.type, 'oauth');
    assert.equal(auth.metadata.modelKey, 'sk-inference-' + letter);
    assert.equal(auth.metadata.tokenId, '5');
    assert.equal(auth.access, at.accessToken);
    assert.ok(!Object.hasOwn(auth.metadata, 'password'));
  }
  for (const file of [authPath, authPath + '.bak', paths.accounts]) {
    assert.ok(!(await readFile(file, 'utf8')).includes(pass));
    assert.equal((await stat(file)).mode & 0o777, 0o600);
  }
  assert.ok(!events.some(e => [pass, at.accessToken, 'sk-inference'].some(v => e.includes(v))));
  assert.deepEqual(await io.readJson(paths.providers), JSON.parse(legacySnapshot));
  console.log('Host: 19 site providers, legacy Caroline route ID, disjoint models, two login flows and scoped dispatch.');
} finally {
  child?.stdin.end();
  child?.kill();
  await rm(directory, { recursive: true, force: true });
}
