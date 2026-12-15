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
import { manifest } from '../accounts.mjs';

const host = resolve(process.argv[2]);
const directory = await mkdtemp(join(tmpdir(), 'magpie-newapi-rpc-'));
const target = fileURLToPath(new URL('../', import.meta.url));
const authPath = join(directory, 'plugin-auth.json');
const paths = io.pathsOf(directory);
const preload = join(directory, 'offline.mjs');
const cfg = { accounts: Array.from({ length: 19 }, (_, i) => ({
  providerId: i ? `s-${i}` : 'anyrouter', userId: '23', siteUrl: `https://s${i}.example`,
  accessToken: `fixture-${i}`, checkinEnabled: i !== 0, noticeEnabled: false,
})), dryRun: true };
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
  await io.writeJsonAtomic(authPath, { 'newapi-checkin': { type: 'api', key: 'newapi-checkin' }, other: { type: 'api', key: 'fixture' } });
  await writeFile(preload, `globalThis.fetch = async (url, init) => {
    const u = new URL(url);
    const ok = data => Response.json({ success: true, data });
    if (!['a.example', 'b.example'].includes(u.host)) throw new Error('offline');
    if (u.pathname === '/api/user/login/encryption-key') return ok({ enabled: false });
    if (u.pathname === '/api/user/login') return ok({ user: { id: 42 }, access_token: 'fixture-management' });
    if (u.pathname === '/api/user/self') return ok({ id: 42, quota: u.host === 'a.example' ? 500000 : 1000000 });
    if (u.pathname === '/api/token/') return ok([{ id: 5, status: 1 }]);
    if (u.pathname === '/api/token/5/key') return ok({ key: 'fixture-inference-' + u.host[0] });
    if (u.pathname === '/api/user/checkin') return ok({ checked_in_today: u.host === 'a.example',
      active_bonus: { status: 'active', remaining_amount: 250000, expire_at: Math.floor(Date.now() / 1000) + 3600 } });
    if (u.pathname === '/v1/models' || u.pathname === '/v1/chat/completions') {
      const h = new Headers(init.headers);
      if (h.get('authorization') !== 'Bearer sk-' + 'fixture-' + 'inference-' + u.host[0] || h.has('new-api-user') || h.has('cookie')) throw new Error('auth scope');
      if (u.pathname === '/v1/models') return ok(['shared', 'only-' + u.host[0], 'newapi/duplicate']);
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
  assert.deepEqual(init.plugins[0].provides, ['newapi']);
  const provider = 'newapi';
  const [before] = await rpc('providers');
  assert.equal(before.signedIn, false);
  assert.equal(before.name, 'NewAPI');
  assert.equal(before.single, false);
  const texts = [JSON.stringify(manifest(cfg))];
  const first = await rpc('importFiles', { provider, texts });
  assert.equal(first.results.filter(r => r.status === 'added').length, 19);
  const second = await rpc('importFiles', { provider, texts });
  assert.deepEqual(second.results.map(r => r.account), first.results.map(r => r.account));
  const [listed] = await rpc('providers');
  assert.equal(listed.accounts.length, 19);
  assert.equal(new Set(listed.accounts.map(a => a.accountId)).size, 19);
  assert.equal((await stat(authPath)).mode & 0o777, 0o600);
  const saved = JSON.parse(await readFile(authPath, 'utf8'));
  assert.equal(Object.keys(saved).length, 21);
  assert.equal(saved.other.key, 'fixture');
  assert.equal(saved['newapi-checkin'].key, 'newapi-checkin');
  assert.ok(!JSON.stringify(saved).includes('fixture-'));
  assert.deepEqual(await io.readJson(paths.accounts), cfg);
  console.log('Host: 1 provider; 19 slots; repeat import stable; existing auth and legacy config preserved.');
  assert.deepEqual(before.methods.map(m => m.type), ['oauth', 'oauth']);
  await io.writeJsonAtomic(paths.accounts, { ...cfg, dryRun: false });
  const pass = 'ephemeral-local-only';
  async function login(method, inputs) {
    const start = await rpc('authorize', { provider, account: 'new', method, inputs });
    assert.equal(start.method, 'auto');
    return rpc('callback', { session: start.session });
  }
  const a = await login(0, { siteUrl: 'https://a.example', username: 'user', password: pass });
  const at = { siteUrl: 'https://b.example', userId: '42', accessToken: 'fixture-management' };
  const b = await login(1, at);
  assert.ok(a.ok && b.ok && a.account !== b.account);
  assert.equal((await login(1, { ...at, siteUrl: 'https://a.example/v1' })).account, a.account);
  assert.equal((await login(1, { ...at, userId: '43' })).ok, false);
  const [row] = await rpc('providers', { refresh: [provider] });
  assert.ok(row.usage && row.checkin && row.importable);
  assert.deepEqual(row.models.map(m => m.id).sort(), ['only-a', 'only-b', 'shared']);
  assert.ok(row.models.every(m => !m.url && m.apiId === m.id));
  const manual = first.results[0].account;
  assert.equal((await rpc('checkin', { provider, account: manual })).outcome, 'inactive');
  assert.deepEqual(row.accounts.find(x => x.key === manual).models, []);
  assert.ok(!row.accounts.some(x => x.fellBack));
  for (const [account, letter, amount] of [[a.account, 'a', '$1.00'], [b.account, 'b', '$2.00']]) {
    const params = { provider, account };
    assert.deepEqual(row.accounts.find(x => x.key === account).models.sort(), ['only-' + letter, 'shared']);
    const usage = await rpc('usage', params);
    assert.equal(usage.balance, amount);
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
  console.log('Host: merged 3 raw model IDs, isolated account directories, usage, check-in and offline dispatch.');
  const after = await io.readJson(authPath);
  assert.equal(Object.keys(after).length, 23);
  for (const [result, letter] of [[a, 'a'], [b, 'b']]) {
    const auth = after[result.account];
    assert.equal(auth.type, 'oauth');
    assert.equal(auth.metadata.modelKey, 'sk-fixture-inference-' + letter);
    assert.equal(auth.metadata.tokenId, '5');
    assert.equal(auth.access, at.accessToken);
    assert.ok(!Object.hasOwn(auth.metadata, 'password'));
  }
  for (const file of [authPath, authPath + '.bak', paths.accounts]) {
    assert.ok(!(await readFile(file, 'utf8')).includes(pass));
    assert.equal((await stat(file)).mode & 0o777, 0o600);
  }
  assert.ok(!events.some(e => [pass, at.accessToken, 'fixture-inference'].some(v => e.includes(v))));
  console.log('Host: both login methods and re-login persisted per account; no password on disk, no credentials logged.');
} finally {
  child?.stdin.end();
  child?.kill();
  await rm(directory, { recursive: true, force: true });
}
