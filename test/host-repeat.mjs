// Run explicitly: node test/host-repeat.mjs /path/to/magpie/host.js
// Reproducer for the production symptom "mazol 公益站 provider disappears
// after two logins". A legacy `newapi` alias site signs in a second distinct
// user on the same provider; repeat logins collapse; the provider and the
// route references in providers.json must survive every step and a host reload.
// Real host RPC and login persistence. No real CLI, upstream or gateway.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { __test as io } from '../index.mjs';
import { identity } from '../accounts.mjs';

const host = resolve(process.argv[2]);
const target = fileURLToPath(new URL('../', import.meta.url));
const directory = await mkdtemp(join(tmpdir(), 'newapi-host-repeat-'));
const paths = io.pathsOf(directory);
const preload = join(directory, 'offline.mjs');
const bin = join(directory, 'fixture-cli');
const wire = [];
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
    if (msg.event) return;
    pending.get(msg.id)?.(msg);
    pending.delete(msg.id);
  });
  function rpc(method, params = {}) {
    return new Promise((resolveRpc, reject) => {
      const seq = ++id;
      const timer = setTimeout(() => reject(new Error('RPC timeout: ' + method)), 5000);
      pending.set(seq, msg => {
        clearTimeout(timer);
        if (msg.error) reject(new Error('RPC failed: ' + method));
        else resolveRpc(msg.result);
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

const siteUrl = 'https://mazol.example';
const primary = { providerId: 'mazol', name: 'Mazol 公益站', siteUrl,
  userId: '42', accessToken: 'nap_mazol_primary_at', enabled: true, checkinEnabled: true };
const legacyRecord = {
  type: 'oauth', refresh: '', expires: 0, access: 'nap_mazol_primary_at',
  uid: identity(primary).uid, accountId: 'user42',
  metadata: { source: 'newapi-checkin', siteUrl, userId: '42', reference: false,
    legacyId: 'mazol', tokenId: '5', modelKey: 'sk-mazol_user42_key' },
};
const routes = {
  providers: [{ id: 'newapi', name: 'Mazol 公益站', chat: siteUrl + '/v1', key: 'sk-mazol_user42_key' }],
  groups: [{ id: 'mazol-group', members: ['newapi/mazol-model'] }],
};

try {
  await io.writeJsonAtomic(paths.accounts, { accounts: [primary], schedule: { time: '00:00', timeZone: 'UTC' } });
  await io.writeJsonAtomic(paths.auth, { newapi: legacyRecord });
  await io.writeJsonAtomic(paths.providers, routes);
  await writeFile(bin, `#!/bin/sh\nprintf '%s\\n' "$*" >> "$HOME/calls"\n`, { mode: 0o700 });
  await writeFile(preload, `import { existsSync } from 'node:fs';
  const keys = { 42: 'sk-mazol_user42_key', 43: 'sk-mazol_user43_key' };
  globalThis.fetch = async (url, init = {}) => {
    const u = new URL(url);
    const h = new Headers(init.headers);
    const ok = data => Response.json({ success: true, data });
    if (u.origin !== 'https://mazol.example' || init.redirect !== 'error') throw new Error('fixture origin');
    const auth = h.get('authorization') || '';
    if (auth.startsWith('Bearer sk-mazol_user')) {
      const key = auth.slice(7);
      const owner = key === keys[42] ? 42 : key === keys[43] ? 43 : 0;
      if (!owner || h.has('new-api-user') || h.has('cookie') || h.has('x-api-key')) throw new Error('fixture model scope');
      if (u.pathname === '/v1/models') return Response.json({ data: [
        { id: 'mazol-model' }, { id: 'user' + owner + '-model' }, { id: key }, { id: key.slice(3) },
      ] });
      if (u.pathname === '/v1/chat/completions' && init.method === 'POST' &&
          JSON.parse(init.body).model.startsWith('user' + owner)) return new Response(null, { status: 204 });
      throw new Error('unexpected model request');
    }
    const uid = Number(h.get('new-api-user'));
    if (u.pathname === '/api/user/login/encryption-key') return ok({ enabled: false });
    if (u.pathname === '/api/user/login') return ok({ user: { id: 42 }, access_token: 'nap_mazol_primary_at' });
    if (!keys[uid]) throw new Error('wrong management account');
    if (u.pathname === '/api/user/self') return ok({ id: uid, username: 'user' + uid, group: 'plan-' + uid, quota: uid * 500000 });
    if (u.pathname === '/api/token/') return ok([{ id: uid === 42 ? 5 : 6, user_id: uid, status: 1 }]);
    if (u.pathname === '/api/token/' + (uid === 42 ? 5 : 6) + '/key') return ok({ key: keys[uid].slice(3) });
    if (u.pathname === '/api/user/checkin') {
      if (init.method === 'POST') return ok({ quota_awarded: 50000 });
      return ok({ checked_in_today: true, active_bonus: { status: 'active', remaining_amount: 250000, expire_at: Math.floor(Date.now() / 1000) + 3600 } });
    }
    throw new Error('unexpected panel request');
  };`);

  const before = await start();
  assert.deepEqual(before.ids, ['newapi', 'newapi-add'], 'the legacy provider id is retained');
  let rows = await before.rpc('providers', { refresh: ['newapi'] });
  let row = rows.find(p => p.id === 'newapi');
  assert.ok(row?.signedIn, 'provider is listed before the second login');
  assert.equal(row.accounts.length, 1);
  assert.equal(row.accounts[0].key, 'newapi');

  const methods = row.methods.map(m => m.label);
  const at = methods.findIndex(label => label.includes('AT'));
  async function loginAt(userId, accessToken, again) {
    const start = await before.rpc('authorize', { provider: 'newapi', account: 'new', again, method: at,
      inputs: { userId, accessToken } });
    assert.equal(start.ok, true, start.error);
    return before.rpc('callback', { session: start.session });
  }
  const second = await loginAt('43', 'nap_mazol_user43_at');
  assert.equal(second.ok, true, second.error);
  assert.notEqual(second.account, 'newapi');
  rows = await before.rpc('providers', { refresh: ['newapi'] });
  row = rows.find(p => p.id === 'newapi');
  assert.ok(row, 'provider is still listed immediately after the second login');
  assert.equal(row.accounts.length, 2, 'two distinct same-site users stay two accounts');
  const keys = row.accounts.map(a => a.key).sort();
  assert.deepEqual(keys, ['newapi', second.account].sort());
  assert.deepEqual(row.models.map(m => m.id).sort(), ['mazol-model', 'user42-model', 'user43-model']);

  const repeated = await loginAt('43', 'nap_mazol_user43_at');
  assert.equal(repeated.account, second.account, 'a repeat login of the same user collapses');
  const primaryAgain = await loginAt('42', 'nap_mazol_primary_at');
  assert.equal(primaryAgain.account, 'newapi', 'the primary user keeps the legacy account key');
  rows = await before.rpc('providers');
  row = rows.find(p => p.id === 'newapi');
  assert.equal(row.accounts.length, 2, 'repeat logins never duplicate or drop an account');
  assert.deepEqual(row.accounts.map(a => a.key).sort(), keys);
  assert.deepEqual(await io.readJson(paths.providers), routes, 'route references are untouched');
  assert.equal((await readFile(paths.providers, 'utf8')), JSON.stringify(routes, null, 2));

  await stop();
  const after = await start();
  assert.deepEqual(after.ids, ['newapi', 'newapi-add'], 'the provider survives a host reload under the same id');
  rows = await after.rpc('providers', { refresh: ['newapi'] });
  row = rows.find(p => p.id === 'newapi');
  assert.ok(row?.signedIn, 'provider is still listed after reload');
  assert.equal(row.accounts.length, 2);
  assert.deepEqual(row.accounts.map(a => a.key).sort(), keys);
  assert.deepEqual(row.models.map(m => m.id).sort(), ['mazol-model', 'user42-model', 'user43-model']);
  for (const entry of row.accounts) {
    const usage = await after.rpc('usage', { provider: 'newapi', account: entry.key });
    assert.ok(!usage.error, 'usage reads for ' + entry.key + ': ' + usage.error);
    assert.equal(usage.user, entry.key === 'newapi' ? 'user42' : 'user43');
  }
  // Sibling isolation: signing out one account leaves the other and the provider.
  await after.rpc('signOut', { provider: 'newapi', account: second.account });
  rows = await after.rpc('providers');
  row = rows.find(p => p.id === 'newapi');
  assert.equal(row.accounts.length, 1);
  assert.equal(row.accounts[0].key, 'newapi');
  assert.deepEqual(await io.readJson(paths.providers), routes, 'route references survive logout');
  assert.ok(!wire.join('\n').includes('nap_mazol_user43_at'), 'no management token reaches logs');
  console.log('Host: legacy alias keeps provider and route references across two same-site users, repeat logins, logout and reload.');
} finally {
  await stop();
  await rm(directory, { recursive: true, force: true });
}
