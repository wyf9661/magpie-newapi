import { mkdir, readFile, readdir, rename, rmdir, stat, unlink, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';

const GRACE_MS = 60_000;
const validPid = pid => Number.isInteger(pid) && pid > 0 && pid <= 0x7fffffff;
function dead(pid) {
  if (!validPid(pid)) return false;
  try { process.kill(pid, 0); return false; }
  catch (error) { return error.code === 'ESRCH'; }
}

// Publish a NONEMPTY directory atomically. A delayed reaper can only unlink
// the dead process's unique marker; rmdir cannot remove a published successor.
// Never rename a shared pathname away based on an earlier read of its owner.
async function guard(base, token, scope) {
  const path = join(base, `.${scope}-guard`);
  const name = `${process.pid}-${token}`;
  const stage = `${path}-${name}`;
  await mkdir(stage, { mode: 0o700 });
  try {
    await mkdir(join(stage, name), { mode: 0o700 });
    for (;;) {
      try {
        await rename(stage, path);
        return async () => {
          await rmdir(join(path, name));
          await rmdir(path).catch(ignoreRace);
        };
      } catch (error) {
        if (!['EEXIST', 'ENOTEMPTY'].includes(error.code)) throw error;
      }
      const entries = await readdir(path).catch(error => {
        if (error.code !== 'ENOENT') throw error;
        return [];
      });
      if (!entries.length) continue;
      const match = /^(\d+)-[a-f0-9-]{36}$/.exec(entries[0]);
      if (entries.length !== 1 || !match || !dead(Number(match[1]))) return null;
      await rmdir(join(path, entries[0])).catch(ignoreRace);
    }
  } finally {
    await rmdir(join(stage, name)).catch(ignoreRace);
    await rmdir(stage).catch(ignoreRace);
  }
}

function ignoreRace(error) {
  if (!['ENOENT', 'ENOTEMPTY', 'EEXIST'].includes(error.code)) throw error;
}

async function abandoned(dir, owner) {
  let lock;
  try { lock = JSON.parse(await readFile(owner, 'utf8')); }
  catch (error) {
    if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
  }
  if (validPid(lock?.pid)) return dead(lock.pid);
  const file = await stat(owner).catch(error => {
    if (error.code !== 'ENOENT') throw error;
  });
  return Date.now() - Math.max((await stat(dir)).mtimeMs, file?.mtimeMs ?? 0) >= GRACE_MS;
}

// Keep the existing on-disk owner contract for older hosts. Only the guard
// holder may inspect, reclaim, create or release the legacy lease.
export async function acquireLease({ base }, scope = 'scheduler') {
  if (!/^[a-z0-9-]{1,96}$/.test(scope)) throw new Error('Invalid lease scope');
  await mkdir(base, { recursive: true, mode: 0o700 });
  const token = randomUUID();
  const close = await guard(base, token, scope);
  if (!close) return null;
  const dir = join(base, `${scope}.lock.d`);
  const owner = join(dir, 'owner.json');
  let leased = false;
  try {
    try { await mkdir(dir, { mode: 0o700 }); }
    catch (error) {
      if (error.code !== 'EEXIST') throw error;
      if (!await abandoned(dir, owner)) return null;
      await unlink(owner).catch(ignoreRace);
      await rmdir(dir);
      await mkdir(dir, { mode: 0o700 });
    }
    await writeFile(owner, JSON.stringify({ pid: process.pid, token }), { flag: 'wx', mode: 0o600 });
    leased = true;
    return { dir, owner, token, close };
  } finally {
    if (!leased) await close();
  }
}

export async function releaseLease(lease) {
  if (!lease?.close) return;
  const { owner, dir, token, close } = lease;
  lease.close = null;
  try {
    const lock = JSON.parse(await readFile(owner, 'utf8'));
    if (lock.token !== token || lock.pid !== process.pid) return;
    await unlink(owner);
    await rmdir(dir);
  } catch (error) {
    if (error.code !== 'ENOENT' && !(error instanceof SyntaxError)) throw error;
  } finally { await close(); }
}
