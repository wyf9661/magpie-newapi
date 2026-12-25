// Run explicitly: node test/host-add.mjs /path/to/magpie/host.js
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
const bin = join(directory, 'fixture-cli');
const preload = join(directory, 'offline.mjs');
let child;
async function start() {
  child = spawn(process.env.BUN_BIN || 'bun', ['--preload', preload, host], {
    cwd: directory, env: { HOME: directory, PATH: process.env.PATH, MAGPIE_BIN: bin },
    stdio: ['pipe', 'pipe', 'ignore'],
  });
  const pending = new Map();
  let id = 0;
  createInterface({ input: child.stdout }).on('line', line => {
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
try {
  await io.writeJsonAtomic(paths.accounts, { accounts: [], schedule: { time: '00:00', timeZone: 'UTC' } });
  await writeFile(log, '');
  await writeFile(bin, `#!/bin/sh
printf '%s\n' "$*" >> "$HOME/calls"
`, { mode: 0o700 });
  await writeFile(preload, `globalThis.fetch = async (url, init) => {
    const u = new URL(url);
    if (!['one.example','two.example'].includes(u.host)) throw new Error('offline');
    const ok = data => Response.json({ success: true, data });
    if (u.pathname === '/api/user/self') return ok({ id: 42, username: u.host, group: 'Plan', quota: 500000 });
    if (u.pathname === '/api/token/') return ok([{ id: 5, user_id: 42, status: 1 }]);
    if (u.pathname === '/api/token/5/key') return ok({ key: 'fixture_model_key_1234' });
    if (u.pathname === '/v1/models') return ok(['only-' + u.host]);
    if (u.pathname === '/api/user/checkin' && init.method === 'GET') return ok({ checked_in_today: true });
    throw new Error('offline');
  };`);
  const before = await start();
  assert.deepEqual(before.ids, ['newapi-add']);
  const add = host => before.rpc('apiKey', { provider: 'newapi-add', account: 'new', method: 0,
    inputs: { name: 'Site ' + host, siteUrl: 'https://' + host, userId: '42', accessToken: 'nap_fixture_site' } });
  const saved = new Map();
  for (const name of ['one.example', 'two.example']) {
    const result = await add(name);
    assert.ok(result.ok);
    const auth = (await io.readJson(paths.auth))[result.account];
    assert.equal(auth.metadata.providerId, result.provider);
    assert.equal(auth.metadata.username, name);
    saved.set(name, result);
  }
  assert.equal((await add('one.example')).ok, false);
  assert.equal((await io.readJson(paths.accounts)).accounts.length, 2);
  const rows = await before.rpc('providers');
  assert.ok([...saved.values()].every(r => !rows.some(p => p.id === r.provider)));
  for (let attempt = 0; attempt < 80; attempt++) {
    if ((await readFile(log, 'utf8')).split('billing=payg').length >= 3) break;
    await delay(50);
  }
  const calls = (await readFile(log, 'utf8')).trim().split('\n');
  assert.deepEqual(calls.filter(x => x.startsWith('plugin ')), ['plugin off magpie-newapi', 'plugin on magpie-newapi']);
  for (const { provider } of saved.values()) {
    assert.ok(calls.includes('provider show ' + provider));
    assert.ok(calls.includes('provider set ' + provider + ' billing=payg'));
  }
  // Model the plugin reload boundary; the CLI recorder does not run a gateway.
  await stop();
  const after = await start();
  const providers = await after.rpc('providers');
  for (const [host, { provider, account }] of saved) {
    const row = providers.find(p => p.id === provider);
    assert.ok(row.signedIn && row.name.includes('Site ' + host));
    assert.deepEqual(row.models.map(m => m.id), ['only-' + host]);
    const usage = await after.rpc('usage', { provider, account });
    assert.equal(usage.balance, '$1.00');
    assert.equal(usage.plan, 'Plan');
    assert.equal(usage.user, host);
    assert.equal((await after.rpc('checkin', { provider, account })).outcome, 'done');
  }
  console.log('Host: 2 saved logins, duplicate rejected, one CLI reload request, two verified providers after RPC host restart.');
} finally {
  await stop();
  await rm(directory, { recursive: true, force: true });
}
