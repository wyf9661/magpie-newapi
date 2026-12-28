import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

function runManager(dir, ...args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['manager.mjs', ...args], {
      cwd: fileURLToPath(new URL('..', import.meta.url)),
      env: { ...process.env, HOME: dir, MAGPIE_CONFIG_DIR: dir },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '', stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({ code, signal, stdout, stderr }));
  });
}

test('manager status works with a configured account', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-manager-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const base = join(dir, 'newapi-checkin');
  await import('node:fs/promises').then(({ mkdir }) => mkdir(base, { recursive: true }));
  await writeFile(join(base, 'accounts.json'), JSON.stringify({ schedule: { timeZone: 'Asia/Shanghai' }, accounts: [
    { providerId: 'sample', name: 'Sample', siteUrl: 'https://site.example', userId: '1', accessToken: 'fixture-token' },
  ] }));
  const result = await runManager(dir);
  assert.equal(result.code, 0, result.stderr);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.sites[0].providerId, 'sample');
  assert.equal(parsed.sites[0].date.length, 10);
});

test('manager status counts an unconfirmed quest submission as waiting', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-manager-pending-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const base = join(dir, 'newapi-checkin');
  await import('node:fs/promises').then(({ mkdir }) => mkdir(base, { recursive: true }));
  const date = new Intl.DateTimeFormat('en-CA', { timeZone: 'Asia/Shanghai',
    year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());
  await writeFile(join(base, 'accounts.json'), JSON.stringify({ schedule: { timeZone: 'Asia/Shanghai' }, accounts: [
    { providerId: 'birdman', name: 'Birdman', siteUrl: 'https://birdman.example', userId: '1', accessToken: 'fixture-at', checkinFormat: 'quest', checkinCookie: 'quest=fixture' },
  ] }));
  await writeFile(join(base, 'state.json'), JSON.stringify({ accounts: {
    birdman: { checkinAttempts: { date, n: 1 }, checkin: { outcome: 'pending', code: 'verify-pending',
      message: 'submission unclear; read-only verification pending', at: new Date().toISOString() } },
  } }));
  const result = await runManager(dir);
  assert.equal(result.code, 0, result.stderr);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.summary.waiting, 1);
  assert.equal(parsed.summary.failed, 0);
  assert.equal(parsed.sites[0].code, 'verify-pending');
});

test('manager status and targets include config-only direct sites', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-manager-direct-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const base = join(dir, 'newapi-checkin');
  await import('node:fs/promises').then(({ mkdir }) => mkdir(base, { recursive: true }));
  await writeFile(join(base, 'accounts.json'), JSON.stringify({ schedule: { timeZone: 'Asia/Shanghai' },
    accounts: [], directSites: [{ providerId: 'direct-only', name: 'Direct only', siteUrl: 'https://direct.example' }] }));
  const status = await runManager(dir, 'status');
  assert.equal(status.code, 0, status.stderr);
  const parsed = JSON.parse(status.stdout);
  const row = parsed.sites.find(site => site.providerId === 'direct-only');
  assert.ok(row?.direct);
  assert.equal(row.name, 'Direct only');
  assert.equal(row.enabled, true);
  assert.equal(row.checkinEnabled, false);
  assert.equal(row.today, 'inactive');
  assert.equal(row.date.length, 10);
  const checkin = await runManager(dir, 'checkin', 'direct-only');
  assert.equal(checkin.code, 0, checkin.stderr);
  assert.equal(JSON.parse(checkin.stdout)[0].outcome, 'inactive');
  assert.equal(JSON.parse(checkin.stdout)[0].code, 'direct');
  const all = await runManager(dir, 'checkin', '--all');
  assert.equal(all.code, 0, all.stderr);
  assert.deepEqual(JSON.parse(all.stdout).map(r => r.providerId), ['direct-only']);
  const refresh = await runManager(dir, 'refresh', 'direct-only');
  assert.equal(refresh.code, 0, refresh.stderr);
  assert.equal(JSON.parse(refresh.stdout)[0].outcome, 'inactive');
});
