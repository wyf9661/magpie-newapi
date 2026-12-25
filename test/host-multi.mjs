// Run explicitly: node test/host-multi.mjs /path/to/magpie/host.js
// Real host RPC and login persistence. No real CLI, upstream or gateway.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { __test as io } from '../index.mjs';

const host = resolve(process.argv[2]);
const target = fileURLToPath(new URL('../', import.meta.url));
const directory = await mkdtemp(join(tmpdir(), 'newapi-host-add-'));
const paths = io.pathsOf(directory);
const log = join(directory, 'calls');
const wire = [];
const transport = join(directory, 'transport');
const bin = join(directory, 'fixture-cli');
const preload = join(directory, 'offline.mjs');
let child;
async function start() {
  child = spawn(process.env.BUN_BIN || 'bun', ['--preload', preload, host], {
    cwd: directory, env: { HOME: directory, PATH: process.env.PATH, MAGPIE_BIN: bin },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  child.stderr.on('data', data => wire.push(String(data)));
  const pending = new Map();
  let id = 0;
  createInterface({ input: child.stdout }).on('line', line => {
    wire.push(line);
    const msg = JSON.parse(line);
    pending.get(msg.id)?.(msg);
    pending.delete(msg.id);
  });
  function rpc(method, params = {}) {
    return new Promise((resolve, reject) => {
      const seq = ++id;
      const timer = setTimeout(() => reject(new Error('RPC timeout: ' + method)), 5000);
      pending.set(seq, msg => {
        clearTimeout(timer);
        if (msg.error) reject(new Error('RPC failed: ' + method));
        else resolve(msg.result);
      });
      child.stdin.write(JSON.stringify({ id: seq, method, params }) + '\n');
    });
  }
  const init = await rpc('init', { directory, authPath: paths.auth, plugins: [{ target, spec: 'local-test' }] });
  return { rpc, ids: init.plugins[0].provides };
}
async function stop() {
  if (!child || child.exitCode !== null || child.signalCode) return;
  const exit = once(child, 'exit');
  child.kill();
  await exit;
}
const directKey = 'sk-offline_first_key_71395';
const otherKey = 'sk-offline_second_key_82647';
const label = 'Team label';
const siteUrl = 'https://direct.example/service';
const exact = async path => readFile(path, 'utf8').catch(e => { if (e.code !== 'ENOENT') throw e; return null; });
const keyLogin = (rpc, provider, method, inputs, again) => rpc('apiKey', { provider, method, inputs, account: 'new', again });
async function dispatch(rpc, params, model, override) {
  const options = await rpc('load', params);
  assert.equal(options.baseURL, siteUrl + '/v1');
  assert.ok(options.fetch && !options.apiKey);
  return rpc('fetch', { ...params, model, url: override ?? options.baseURL + '/chat/completions',
    headers: { cookie: 'inbound', authorization: 'Bearer caller', 'new-api-user': '17', 'x-api-key': 'caller' },
    body: Buffer.from(JSON.stringify({ model })).toString('base64') });
}
try {
  await writeFile(log, '');
  await writeFile(bin, `#!/bin/sh
printf '%s\n' "$*" >> "$HOME/calls"
`, { mode: 0o700 });
  await writeFile(preload, `import { appendFile } from 'node:fs/promises';
  globalThis.fetch = async (url, init) => {
    const u = new URL(url);
    const h = new Headers(init.headers);
    const key = h.get('authorization')?.slice(7);
    const scope = ({
      [${JSON.stringify(directKey)}]: 'first', [${JSON.stringify(otherKey)}]: 'second',
      'nap_panel_one_fixture': 'panel-one', 'nap_panel_two_fixture': 'panel-two', 'nap_panel_two_new': 'panel-two',
      'sk-model_panel_one_fixture': 'normal-one', 'sk-model_panel_two_fixture': 'normal-two',
    })[key] ?? 'unknown';
    await appendFile(${JSON.stringify(transport)}, JSON.stringify([u.origin, u.pathname, init.method, scope]) + '\\n');
    const ok = data => Response.json({ success: true, data });
    if (u.origin !== 'https://direct.example' || init.redirect !== 'error') throw new Error('fixture origin');
    if (u.pathname === '/service/api/user/login/encryption-key') return ok({ enabled: false });
    if (u.pathname === '/service/api/user/login') return ok({ user: { id: 42 }, access_token: 'nap_panel_one_fixture' });
    if (scope.startsWith('panel-')) {
      const one = scope === 'panel-one';
      const id = one ? 42 : 43;
      if (h.get('new-api-user') !== String(id)) throw new Error('wrong management account');
      if (u.pathname === '/service/api/user/self') return ok({ id, username: scope, group: scope + '-plan', quota: id * 500000 });
      if (u.pathname === '/service/api/token/') return ok([{ id: one ? 5 : 6, user_id: id, status: 1 }]);
      if (u.pathname === '/service/api/token/' + (one ? 5 : 6) + '/key') return ok({ key: 'model_panel_' + (one ? 'one' : 'two') + '_fixture' });
      if (u.pathname === '/service/api/user/checkin') {
        if (init.method === 'POST') return ok({ quota_awarded: one ? 50000 : 100000 });
        const exhausted = await Bun.file(${JSON.stringify(join(directory,'exhausted'))}).exists();
        return ok({ checked_in_today: false, active_bonus: { status: 'active', remaining_amount: one && exhausted ? 0 : 500000, expire_at: Math.floor(Date.now()/1000) + 3600 } });
      }
      throw new Error('unexpected management route');
    }
    if (scope === 'unknown') return Response.json({ error: 'rejected' }, { status: 401 });
    if (
        ['cookie','new-api-user','x-api-key'].some(name => h.has(name)) || init.redirect !== 'error') throw new Error('fixture auth scope');
    if (u.pathname === '/service/v1/models' && init.method === 'GET') return Response.json({ data: [{ id: scope + '-model' }, { id: key }, { id: key.slice(3) }] });
    if (u.pathname === '/service/v1/chat/completions' && init.method === 'POST' && JSON.parse(init.body).model === scope + '-model') return new Response(null, { status: 204 });
    throw new Error('unexpected request');
  };`);
  const before = await start();
  assert.deepEqual(before.ids, ['newapi-add']);
  const sentinel = (await before.rpc('providers')).find(row => row.id === 'newapi-add');
  const method = sentinel.methods.findIndex(m => m.label === 'API Key 直连');
  assert.notEqual(method, -1, 'add-site slot offers direct API Key login');
  assert.equal(sentinel.methods[method].type, 'api');
  const prompt = await before.rpc('prompt', { provider: 'newapi-add', method, inputs: { name: 'Direct site', siteUrl } });
  assert.equal(prompt.prompt.key, 'apiKey');
  assert.equal(prompt.prompt.type, 'pass' + 'word');
  const bad = await keyLogin(before.rpc, 'newapi-add', method, { name: 'Direct site', siteUrl, apiKey: 'nap_management_fixture' });
  assert.equal(bad.ok, false);
  assert.deepEqual(await Promise.all([exact(paths.accounts), exact(paths.auth), exact(transport)]), [null, null, null]);
  const added = await keyLogin(before.rpc, 'newapi-add', method, { name: 'Direct site', siteUrl: siteUrl + '/v1/', apiKey: directKey, accountName: label });
  assert.ok(added.ok, added.error);
  const { provider, account } = added;
  assert.ok(!before.ids.includes(provider));
  for (let i = 0; i < 80 && !(await readFile(log, 'utf8')).includes('billing=payg'); i++) await delay(50);
  assert.deepEqual((await readFile(log, 'utf8')).trim().split('\n'), [
    'plugin off magpie-newapi', 'plugin on magpie-newapi', 'provider show ' + provider, 'provider set ' + provider + ' billing=payg',
  ]);
  await stop();
  const after = await start();
  assert.deepEqual(after.ids, [provider, 'newapi-add']);
  const row = (await after.rpc('providers')).find(p => p.id === provider);
  assert.ok(row.signedIn && row.name.includes('Direct site'));
  assert.deepEqual(row.models.map(m => m.id), ['first-model']);
  assert.equal(row.accounts[0].accountId, label);
  assert.equal(row.accounts[0].hint, '');
  const params = { provider, account };
  const usage = await after.rpc('usage', params);
  assert.equal(usage.user, label);
  assert.equal(usage.plan, 'API Key 直连');
  assert.ok(!usage.error);
  assert.equal((await after.rpc('checkin', params)).outcome, 'inactive');
  await dispatch(after.rpc, params, 'first-model');
  await assert.rejects(dispatch(after.rpc, params, 'unknown'));
  await assert.rejects(dispatch(after.rpc, params, 'first-model', siteUrl + '/api/user/self'));
  const calls = (await readFile(transport, 'utf8')).trim().split('\n').map(JSON.parse);
  assert.ok(calls.some(([, route]) => route.endsWith('/chat/completions')));
  assert.ok(calls.every(([origin, route, , scope]) => origin === 'https://direct.example' && route.startsWith('/service/v1/') && scope === 'first'));
  const config = await readFile(paths.accounts, 'utf8');
  assert.deepEqual(JSON.parse(config).accounts, []);
  assert.ok(!config.includes(directKey) && !config.includes('userId') && !config.includes('accessToken'));
  const saved = JSON.parse(await readFile(paths.auth, 'utf8'));
  assert.equal(saved[account].access, directKey);
  assert.ok(!JSON.stringify(saved[account].metadata).includes(directKey));
  assert.ok(!wire.join('\n').includes(directKey.slice(-5)));
  assert.equal(await exact(paths.state), null);
  console.log('Host: direct-only site, no panel settings or calls, reload and scoped inference passed.');

  const mixed = after.rpc;
  const d = row.methods.findIndex(m => m.label === 'API Key 直连');
  const pw = row.methods.findIndex(m => m.label === '站点账号密码登录');
  const at = row.methods.findIndex(m => m.label === 'AT + 用户 ID 登录');
  assert.equal(row.single, false, 'a site exposes the native multi-account UI');
  const normal = async (rpc, method, inputs, again) => {
    const start = await rpc('authorize', { provider, account: 'new', again, method, inputs });
    return start.ok ? rpc('callback', { session: start.session }) : start;
  };
  const panelOne = await normal(mixed, pw, { username: 'first panel account', ['pass' + 'word']: 'offline-transient' });
  assert.ok(panelOne.ok, panelOne.error);
  const panelTwo = await normal(mixed, at, { userId: '43', accessToken: 'nap_panel_two_fixture' });
  assert.ok(panelTwo.ok, panelTwo.error);
  const second = await keyLogin(mixed, provider, d, { apiKey: otherKey, accountName: label });
  assert.ok(second.ok && second.account !== account);
  assert.equal((await keyLogin(mixed, provider, d, { apiKey: directKey, accountName: 'Renamed label' })).account, account);
  const expected = new Map([[account, 'first'], [second.account, 'second'], [panelOne.account, 'normal-one'], [panelTwo.account, 'normal-two']]);
  assert.equal(expected.size, 4);
  async function verify(rpc, expected) {
    const rows = await rpc('providers', { refresh: [provider] });
    assert.deepEqual(rows.map(p => p.id).sort(), ['newapi-add', provider].sort());
    const row = rows.find(p => p.id === provider);
    assert.equal(row.accounts.length, expected.size);
    assert.deepEqual(row.models.map(m => m.id).sort(), [...expected.values()].map(s => s + '-model').sort());
    for (const entry of row.accounts) {
      const scope = expected.get(entry.key);
      assert.deepEqual(entry.models, [scope + '-model']);
      assert.equal(entry.hint, '');
      if (!scope.startsWith('normal-')) assert.equal(entry.accountId, label);
      const params = { provider, account: entry.key };
      const usage = await rpc('usage', params);
      assert.equal(usage.user, scope.startsWith('normal-') ? scope.replace('normal', 'panel') : label);
      if (scope.startsWith('normal-')) assert.equal(usage.balance, scope.endsWith('one') ? '$42.00' : '$43.00');
      assert.ok(usage.windows.find(w => w.name === '模型').display.includes(scope + '-model'));
      await dispatch(rpc, params, scope + '-model');
      const sibling = [...expected.values()].find(s => s !== scope);
      await assert.rejects(dispatch(rpc, params, sibling + '-model'));
    }
  }
  await verify(mixed, expected);
  const steady = await Promise.all([exact(paths.accounts), exact(paths.auth), exact(transport), exact(paths.state)]);
  assert.equal((await keyLogin(mixed, provider, d, { apiKey: otherKey }, account)).ok, false);
  assert.equal((await keyLogin(mixed, provider, d, { apiKey: directKey }, panelOne.account)).ok, false);
  assert.equal((await normal(mixed, at, { userId: '42', accessToken: 'nap_panel_one_fixture' }, panelTwo.account)).ok, false);
  assert.equal((await normal(mixed, at, { userId: '42', accessToken: 'nap_panel_one_fixture' }, account)).ok, false);
  assert.equal((await keyLogin(mixed, provider, d, { apiKey: directKey, accountName: directKey })).ok, false);
  assert.deepEqual(await Promise.all([exact(paths.accounts), exact(paths.auth), exact(transport), exact(paths.state)]), steady);
  const rejected = await keyLogin(mixed, provider, d, { apiKey: 'sk-offline_rejected_key' });
  assert.equal(rejected.ok, false);
  assert.equal(await exact(paths.auth), steady[1]);
  for (const a of [panelOne.account, panelTwo.account]) {
    const result = await mixed('checkin', { provider, account: a });
    assert.equal(result.outcome, 'claimed');
  }
  assert.equal((await mixed('checkin', { provider, account: panelOne.account })).outcome, 'done');
  assert.equal((await mixed('checkin', { provider, account: panelTwo.account })).outcome, 'done');
  const ledger = await io.readJson(paths.state);
  assert.deepEqual(Object.values(ledger.accounts).map(x => x.checkin.rewardQuota).sort((a, b) => a - b), [50000, 100000]);
  const reauth = await normal(mixed, at, { userId: '43', accessToken: 'nap_panel_two_new' }, panelTwo.account);
  assert.equal(reauth.account, panelTwo.account);
  const snapshot = await io.readJson(paths.auth);
  const signedOut = { provider, account: panelOne.account };
  await mixed('signOut', signedOut);
  await mixed('reload', signedOut);
  await assert.rejects(dispatch(mixed, signedOut, 'normal-one-model'));
  expected.delete(panelOne.account);
  assert.deepEqual(await io.readJson(paths.auth), Object.fromEntries(Object.entries(snapshot).filter(([id]) => id !== panelOne.account)));
  await verify(mixed, expected);
  await stop();
  const restarted = await start();
  await verify(restarted.rpc, expected);
  assert.equal((await restarted.rpc('checkin', { provider, account: panelTwo.account })).outcome, 'done');
  assert.equal(await exact(paths.accounts), config);
  const mixedCalls = (await readFile(transport, 'utf8')).trim().split('\n').map(JSON.parse);
  assert.ok(mixedCalls.filter(([, , , scope]) => ['first', 'second'].includes(scope)).every(([, route]) => route.startsWith('/service/v1/')));
  assert.equal(mixedCalls.filter(([, route, method]) => route.endsWith('/api/user/checkin') && method === 'POST').length, 2);
  assert.ok(!wire.join('\n').includes(otherKey.slice(-5)) && !wire.join('\n').includes('offline-transient'));
  assert.equal(await exact(paths.providers), null);
  console.log('Host: one provider, two managed plus two same-label keys, account-scoped login, check-in and logout passed.');
} finally {
  await stop();
  await rm(directory, { recursive: true, force: true });
}
