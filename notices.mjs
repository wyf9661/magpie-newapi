import { noticeKey, siteBase, validateConfig } from './core.mjs';
import { acquireLease, releaseLease } from './lease.mjs';

async function fetchNotice(account, siteJson) {
  // Public read; no authorization headers. Do not write a partial baseline.
  const at = new Date().toISOString();
  try {
    const { status, data } = await siteJson(account, '/api/notice', {});
    const raw = typeof data === 'string' ? data : data?.success !== false ? data?.data : null;
    if (status < 200 || status >= 300 || typeof raw !== 'string' || raw.length > 65536) throw new Error();
    return { at, content: raw.trim() };
  } catch { return { at }; }
}

function mergeNotice(doc, account, { at, content }) {
  const id = account.providerId, root = siteBase(account), previous = doc.sites[id];
  if (content === undefined) {
    doc.sites[id] = { ...(previous ?? { siteUrl: root }), checkedAt: at, error: '公告读取失败，保留上次内容' };
    return;
  }
  const hash = noticeKey(content);
  const changed = previous && previous.siteUrl === root && hash !== previous.hash;
  if (changed && content) doc.events.push({ providerId: id, siteUrl: root, at, hash, content, read: false });
  doc.sites[id] = { siteUrl: root, content, hash, checkedAt: at, changedAt: changed ? at : previous?.changedAt ?? null };
}

export async function pollNotices({ paths, config, notices, locked, siteJson, save }, force) {
  const reservation = await acquireLease(paths, 'notices');
  if (!reservation) return false;
  try {
    const sites = await locked(async () => {
      const cfg = await config();
      validateConfig(cfg);
      if (cfg.enabled === false || cfg.dryRun) return [];
      const baseline = await notices();
      return cfg.accounts.filter(account => {
        const last = baseline.sites?.[account.providerId]?.checkedAt;
        return account.enabled !== false && account.noticeEnabled !== false &&
          (force || !last || !(Date.now() - Date.parse(last) < 3_600_000));
      });
    });
    if (!sites.length) return true;
    const results = [];
    for (let i = 0; i < sites.length; i += 4) {
      const batch = sites.slice(i, i + 4);
      results.push(...await Promise.all(batch.map(account => fetchNotice(account, siteJson))));
    }
    return await locked(async () => {
      const cfg = await config();
      validateConfig(cfg);
      if (cfg.enabled === false || cfg.dryRun) return false;
      const current = new Map(cfg.accounts.map(a => [a.providerId, a]));
      // Merge into the latest events so a concurrent mark-read is preserved.
      const doc = await notices();
      doc.sites ??= {};
      doc.events ??= [];
      let changed = false;
      for (const [i, account] of sites.entries()) {
        if (JSON.stringify(current.get(account.providerId)) !== JSON.stringify(account)) continue;
        mergeNotice(doc, account, results[i]);
        changed = true;
      }
      if (changed) {
        doc.events = doc.events.slice(-200);
        await save(doc);
      }
      return true;
    });
  } finally { await releaseLease(reservation); }
}
