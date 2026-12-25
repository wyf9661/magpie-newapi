import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, readdir, rm, utimes, writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { __test as api } from '../index.mjs';

async function fixture(t, contents, old = true) {
  const base = await mkdtemp(join(tmpdir(), 'newapi-lease-'));
  t.after(() => rm(base, { recursive: true, force: true }));
  const dir = join(base, 'scheduler.lock.d');
  const owner = join(dir, 'owner.json');
  const age = path => utimes(path, 1, 1);
  await mkdir(dir);
  if (contents !== undefined) {
    await writeFile(owner, contents);
    if (old) await age(owner);
  }
  if (old) await age(dir);
  return { base, dir, owner };
}

for (const contents of [undefined, '{"pid":', 'null']) {
  test(`recover an abandoned scheduler directory: ${contents}`, async t => {
    for (let i = 0; i < 5; i++) {
      const paths = await fixture(t, contents);
      const lease = await api.acquireLease(paths);
      assert.ok(lease);
      assert.equal(JSON.parse(await readFile(paths.owner)).token, lease.token);
      await api.releaseLease(lease);
      assert.deepEqual(await readdir(paths.base), []);
    }
  });
}

test('give incomplete owners a grace period and never age out a live pid', async t => {
  for (const contents of [undefined, '{', '{}']) {
    assert.equal(await api.acquireLease(await fixture(t, contents, false)), null);
  }
  assert.equal(await api.acquireLease(await fixture(t, JSON.stringify({ pid: process.pid }))), null);
});

test('SIGKILL recovery elects one contender and late releases cannot move its successor', async t => {
  const paths = await fixture(t, undefined);
  await rm(paths.dir, { recursive: true });
  const child = spawn(process.execPath, ['-e', `import('./index.mjs').then(async ({ __test }) => {
    const lease = await __test.acquireLease({ base: process.env.BASE });
    setInterval(() => {}, 1000);
    console.log(lease.token);
  })`], { env: { ...process.env, BASE: paths.base } });
  t.after(() => { if (child.exitCode === null && !child.signalCode) child.kill(); });
  await once(child.stdout, 'data');
  assert.equal(await api.acquireLease(paths), null);
  const exited = once(child, 'exit');
  child.kill('SIGKILL');
  await exited;
  let previous;
  for (let round = 0; round < 5; round++) {
    const contenders = await Promise.all(Array.from({ length: 24 }, () => api.acquireLease(paths)));
    const winners = contenders.filter(Boolean);
    assert.equal(winners.length, 1);
    const [winner] = winners;
    if (previous) await api.releaseLease(previous);
    assert.equal(JSON.parse(await readFile(paths.owner)).token, winner.token);
    assert.equal(await api.acquireLease(paths), null);
    await api.releaseLease(winner);
    previous = winner;
  }
  assert.deepEqual(await readdir(paths.base), []);
});

test('independent processes racing an old torn owner leave exactly one live lease', async t => {
  const paths = await fixture(t, '{');
  const contenders = Array.from({ length: 6 }, () => {
    const child = spawn(process.execPath, ['-e', `import('./index.mjs').then(async ({ __test }) => {
      console.log('ready');
      process.stdin.once('data', async () => {
        const lease = await __test.acquireLease({ base: process.env.BASE });
        console.log(lease?.token ?? 'busy');
        process.stdin.once('end', async () => __test.releaseLease(lease));
      });
    })`], { env: { ...process.env, BASE: paths.base } });
    t.after(() => { if (child.exitCode === null && !child.signalCode) child.kill(); });
    return { child, ready: once(child.stdout, 'data'), exited: once(child, 'exit') };
  });
  await Promise.all(contenders.map(c => c.ready));
  const votes = await Promise.all(contenders.map(async ({ child }) => {
    const result = once(child.stdout, 'data');
    child.stdin.write('go');
    return String((await result)[0]).trim();
  }));
  const winners = votes.filter(token => token !== 'busy');
  assert.equal(winners.length, 1);
  assert.equal(JSON.parse(await readFile(paths.owner)).token, winners[0]);
  assert.equal(await api.acquireLease(paths), null);
  for (const { child } of contenders) child.stdin.end();
  for (const { exited } of contenders) assert.equal((await exited)[0], 0);
  assert.deepEqual(await readdir(paths.base), []);
});
