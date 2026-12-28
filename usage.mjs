import { accountDay, summarizeBonus, summarizeGrants } from './core.mjs';
import { DIRECT_LABEL } from './direct.mjs';
import { catalog } from './routing.mjs';
import { accountLabel as presentationAccountLabel, accountText } from './presentation.mjs';

const outcomes = { success: 'claimed', already: 'done', inactive: 'inactive', waiting: 'ineligible', captcha: 'captcha' };
const money = value => '$' + value.toFixed(4).replace(/(\.\d{2}\d?)0$/, '$1').replace(/(\.\d{2})0$/, '$1');
const unit = site => site.quotaPerUsd ?? 500000;
const row = (name, display, extra) => ({ name, display, used: null, ...extra });
const inactive = { outcome: 'inactive', message: '自动签到已关闭，请在站点手动签到' };

function quota(payload) {
  try { return payload?.grants !== undefined ? summarizeGrants(payload.grants) : summarizeBonus(payload); }
  catch { return null; }
}

async function modelText(io, context, provider, signal) {
  const { site, key } = context;
  if (site.routeEnabled === false) return '路由已关闭';
  let ids = io.listed ? [...(io.listed(context)?.keys() ?? [])] : Object.keys(provider?.models ?? {});
  if (!key) {
    // Site access and token permissions differ. This read-only directory is
    // never offered for inference, even if the host merges other accounts.
    try {
      const res = await io.siteJson(site, '/api/user/models', { headers: io.authHeaders(site), signal });
      if (res.status !== 200 || res.data?.success !== true) throw new Error();
      ids = [...catalog(res.data.data, context).keys()];
    } catch { return '目录不可用 · 待登录绑定模型令牌'; }
  }
  if (!ids.length) return key ? '当前无可路由模型' : '待登录绑定模型令牌';
  const sample = ids.slice(0, 3).join('、').slice(0, 100);
  return (key ? '' : '仅站点目录，待绑定 · ') + ids.length + ' 个 · ' + sample + (ids.length > 3 ? '…' : '');
}

export function createUsage(store, io) {
  const status = (c, signal) => io.checkinStatus(c.site, accountDay(c.site, c.cfg), signal);
  async function temporary(c, signal) {
    if (!c.enabled || c.direct) return null;
    return quota((await status(c, signal)).payload);
  }

  async function usage(getAuth, provider, { signal } = {}) {
    let context;
    let auth;
    try {
      auth = await getAuth();
      context = await store.resolve(auth);
    } catch { return { user: '', plan: '', windows: [], error: '账号绑定已变更，请重新登录' }; }
    const { site, cfg, enabled } = context;
    const windows = [];
    if (context.direct) {
      const ids = [...(io.listed?.(context)?.keys() ?? [])];
      windows.push(row('模型', ids.length ? `${ids.length} 个 · ${ids.slice(0, 3).join('、').slice(0, 100)}` : '按此 Key 的模型目录路由'));
      return { user: context.label || DIRECT_LABEL, plan: DIRECT_LABEL, balance: '直连 Key 不查询面板余额', windows };
    }
    const card = { user: presentationAccountLabel(site), plan: site.group || auth.metadata?.plan || '', windows };
    if (!enabled) return { ...card, error: cfg.dryRun ? '试运行，未查询站点' : '账号已停用' };
    const balance = await io.fetchBalance(site, signal).catch(() => null);
    const verified = balance && String(balance.id) === String(site.userId);
    if (!verified) {
      card.user = '';
      card.plan = '';
      card.error = balance ? '用户 ID 不符，请重新登录' : '余额不可用，请检查站点或登录状态';
      windows.push(row('模型', '未验证账号'));
      return card;
    }
    if (balance.username) card.user = accountText(balance.username);
    else if (balance.email) card.user = accountText(balance.email);
    if (balance.group) card.plan = accountText(balance.group);
    card.balance = Number.isFinite(balance.balance) ? money(balance.balance) : '余额未知';
    if (Number.isFinite(balance.usedQuota)) windows.push(row('累计用量', money(balance.usedQuota / unit(site))));
    const [info, models] = await Promise.all([
      enabled ? status(context, signal) : null,
      modelText(io, context, provider, signal),
    ]);
    const q = quota(info?.payload);
    if (q) {
      const available = money(q.available / unit(site));
      const expiring = q.expiringAvailable < q.available ? ' · 近期到期 ' + money(q.expiringAvailable / unit(site)) : '';
      windows.push(row('临时额度', available + expiring, { resetsAt: q.expiresAt }));
    } else if (site.tempQuota || info?.payload?.grants || info?.payload?.active_bonus) {
      windows.push(row('临时额度', '未确认'));
    }
    windows.push(row('模型', models));
    return card;
  }

  async function checkin(getAuth) {
    try {
      const current = async () => store.resolve(await getAuth());
      const c = await current();
      if (c.direct) return { outcome: 'inactive', message: 'API Key 直连不参与签到' };
      if (!c.checkable) return inactive;
      const result = await io.claim(c.site.providerId, async () => {
        const again = await current();
        if (again.uid !== c.uid || !again.checkable) throw new Error();
        return again;
      });
      const outcome = result.skipped && result.outcome === 'success' ? 'done'
        : result.outcome === 'pending' && result.code === 'verify-pending' ? 'waiting'
          : outcomes[result.outcome] ?? 'failed';
      return { outcome, message: result.message, credit: Math.max(0, result.rewardQuota ?? 0) / unit(c.site) };
    } catch { return { outcome: 'failed', message: '未能确认账号或签到结果，请检查站点记录' }; }
  }
  return { usage, checkin, temporary };
}
