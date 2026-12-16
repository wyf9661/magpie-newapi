import { accountDay, summarizeBonus, summarizeGrants } from './core.mjs';
import { identity } from './accounts.mjs';
import { catalog } from './routing.mjs';

const outcomes = { success: 'claimed', already: 'done', inactive: 'inactive', waiting: 'ineligible', captcha: 'captcha' };
const labels = { success: '已签到', already: '已签到', inactive: '站点未开启', pending: '今日未签',
  captcha: '需手动验证', waiting: '待领取', error: '状态未知' };
const money = value => '$' + value.toFixed(4).replace(/(\.\d{2}\d?)0$/, '$1').replace(/(\.\d{2})0$/, '$1');
const unit = site => site.quotaPerUsd ?? 500000;
const row = (name, display, extra) => ({ name, display, used: null, ...extra });
const inactive = { outcome: 'inactive', message: '自动签到已关闭，请在站点手动签到' };
const keyActions = [{ id: 'show-api-key', label: '查看 API key',
  confirm: '仅在你确认后显示当前模型 API key；请避开屏幕共享，勿将 key 发到聊天或日志。' }];

function quota(payload) {
  try { return payload?.grants !== undefined ? summarizeGrants(payload.grants) : summarizeBonus(payload); }
  catch { return null; }
}

function statusText(result, site) {
  const label = labels[result?.outcome] ?? '状态未知';
  return result?.rewardQuota > 0 && Number.isFinite(result.rewardQuota)
    ? label + ' +' + money(result.rewardQuota / unit(site)) : label;
}

async function modelText(io, context, provider, signal) {
  const { site, key } = context;
  if (site.routeEnabled === false) return '路由已关闭';
  let ids = Object.keys(provider?.models ?? {});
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
    if (!c.enabled || c.keyOnly) return null;
    return quota((await status(c, signal)).payload);
  }

  async function usage(getAuth, provider, { signal } = {}) {
    let context;
    try { context = await store.resolve(await getAuth()); }
    catch { return { error: '账号绑定已变更，请重新登录' }; }
    const { site, cfg, checkable, enabled } = context;
    const windows = [];
    const card = { user: context.keyOnly ? context.accountId : identity(site).accountId, plan: context.keyOnly ? '独立 API key' : site.name, windows };
    if (!enabled) return { ...card, error: cfg.dryRun ? '试运行，未查询站点' : '账号已停用' };
    card.actions = keyActions;
    if (context.keyOnly) {
      // Ask only what this supplied key is entitled to read. Never attach the
      // configured user's AT or user ID to an independent key's requests.
      const response = await io.siteJson(site, '/api/usage/token', { signal,
        headers: { Accept: 'application/json', Authorization: `Bearer ${context.key}` } }).catch(() => null);
      const available = response?.status === 200 && response.data?.success === true ? response.data?.data?.total_available : undefined;
      if (typeof available === 'number' && Number.isFinite(available)) card.balance = money(available / unit(site));
      else windows.push(row('余额', '本站未提供此 key 的余额，未知不记为 0'));
      windows.push(row('签到', '独立 key 不参与账号签到'));
      windows.push(row('模型', await modelText(io, context, provider, signal)));
      return card;
    }
    const today = accountDay(site, cfg);
    const saved = await io.ledger(site.providerId).catch(() => null);
    const prior = saved?.checkinAttempts?.date === today ? saved.checkin : null;
    const balance = await io.fetchBalance(site, signal).catch(() => null);
    const verified = balance && String(balance.id) === String(site.userId);
    if (!verified) {
      card.error = balance ? '用户 ID 不符，请重新登录' : '余额不可用，请检查站点或登录状态';
      if (balance || !checkable) windows.push(row('签到', checkable ? '身份不符，未查询' : '手动签到'));
      else windows.push(row('签到', prior ? '本地记录 · ' + statusText(prior, site) : '状态未知'));
      windows.push(row('模型', '未验证账号'));
      return card;
    }
    card.balance = Number.isFinite(balance.balance) ? money(balance.balance) : '余额未知';
    if (Number.isFinite(balance.usedQuota)) windows.push(row('累计用量', money(balance.usedQuota / unit(site))));
    const [info, models] = await Promise.all([
      enabled ? status(context, signal) : null,
      modelText(io, context, provider, signal),
    ]);
    const done = ['success', 'already', 'inactive'].includes(prior?.outcome);
    const showing = done && !info?.result?.rewardQuota ? prior : info?.result;
    const checkin = showing?.outcome ? statusText(showing, site) : '状态未知';
    windows.push(row('签到', checkable ? checkin : checkin + ' · 手动'));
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
      if (!c.checkable) return inactive;
      const result = await io.claim(c.site.providerId, async () => {
        const again = await current();
        if (again.uid !== c.uid || !again.checkable) throw new Error();
        return again;
      });
      const outcome = result.skipped && result.outcome === 'success' ? 'done' : outcomes[result.outcome] ?? 'failed';
      return { outcome, message: result.message, credit: Math.max(0, result.rewardQuota ?? 0) / unit(c.site) };
    } catch { return { outcome: 'failed', message: '未能确认账号或签到结果，请检查站点记录' }; }
  }
  async function action(getAuth, _provider, { id, signal } = {}) {
    if (id !== 'show-api-key') throw new Error('未知操作');
    // The regular usage card never contains a key. Resolve/revalidate only on
    // this explicit, confirmed action; the host returns it without logging it.
    const c = await store.resolve(await getAuth(), { discover: true, signal });
    if (!c.enabled) return { message: '账号已停用，未显示 key。' };
    if (!c.key) return { message: '未找到可确认归属的模型 key，请登录或添加独立 key。' };
    if (c.key.length > 300) return { message: '当前 Magpie 展示长度不足，请在站点查看完整 key。' };
    return { message: c.key };
  }
  return { usage, checkin, temporary, action };
}
