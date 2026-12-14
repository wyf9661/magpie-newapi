import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

function runManager(dir, command = 'status') {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['manager.mjs', command], {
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
