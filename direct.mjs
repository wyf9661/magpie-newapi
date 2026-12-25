import { createHash } from 'node:crypto';
import { siteBase, timeoutSignal } from './core.mjs';
import { modelKey, siteProviderId, SOURCE } from './accounts.mjs';
import { accountText } from './presentation.mjs';
import { catalog, fetchModelDocument } from './routing.mjs';

export const DIRECT_LABEL = 'API Key 直连';
export const isDirect = auth => auth?.metadata?.kind === 'direct';

// A direct key is a NewAPI model key: the same alphabet and normalisation the
// panel flow already uses. Bare input is normalised once by modelKey(); the
// normalised form is what is stored and sent, so identity and transport agree.
// Custom upstreams that issue other shapes are out of scope for this plugin.
export const directKey = (value, management) => modelKey(typeof value === 'string' ? value.trim() : value, management);

export function directUid(site, key) {
  return 'direct-' + createHash('sha256').update(JSON.stringify([siteProviderId(site), siteBase(site), key])).digest('hex');
}

const nameOK = (v, required = false) => typeof v === 'string' && (!required || !!v.trim()) &&
  v.trim().length <= 120 && !/[\p{Cc}\p{Cf}]/u.test(v);

const matchesSecret = (text, key) => typeof text === 'string' && text.includes(key.replace(/^sk-/, ''));

// A direct account is its provider, its site and its exact key. The host's
// same hook relies on this: two different keys are two accounts even when
// their labels match, while signing the same key in again lands on the same one.
export function directBinding(auth, site) {
  const key = modelKey(auth?.access);
  const m = auth?.metadata;
  if (!key || auth.access !== key || auth.refresh !== '' || auth.expires !== 0 || !isDirect(auth) || m.source !== SOURCE ||
      m.providerId !== siteProviderId(site) || m.siteUrl !== siteBase(site) || auth.uid !== directUid(site, key)) {
    throw new Error('invalid direct binding');
  }
  return key;
}

const prompts = [
  { type: 'pass' + 'word', key: 'apiKey', message: '模型 API Key（按 NewAPI 模型 Key 使用）',
    validate: v => directKey(v) ? undefined : '请输入有效的模型 API Key（不能为空、含控制字符或复用管理令牌）' },
  { type: 'text', key: 'accountName', message: '账号显示名称（可留空）', validate: v => nameOK(v) ? undefined : '账号显示名称无效' },
];
const sitePrompts = [
  { type: 'text', key: 'name', message: '站点名称', validate: v => nameOK(v, true) ? undefined : '站点名称无效' },
  { type: 'text', key: 'siteUrl', message: '站点 HTTPS 地址', validate: v => { try { siteBase({ siteUrl: v }); return undefined; } catch { return '请输入有效的 HTTPS 站点地址'; } } },
];

export function directMethod({ adding = false, prepare, commit }) {
  const questions = adding ? [...sitePrompts, ...prompts] : prompts;
  return {
    type: 'api', keyless: true, label: DIRECT_LABEL, prompts: questions,
    async ask(inputs = {}) {
      return questions.find(p => inputs[p.key] === undefined || p.key !== 'accountName' && !inputs[p.key]) ?? null;
    },
    async authorize(inputs = {}, { signal, account } = {}) {
      try {
        if (!directKey(inputs.apiKey)) return { type: 'failed', error: '请输入有效的模型 API Key。' };
        const name = inputs.accountName ?? '';
        if (!nameOK(name) || adding && (!nameOK(inputs.name, true) || matchesSecret(inputs.siteUrl, directKey(inputs.apiKey)))) {
          return { type: 'failed', error: '站点信息或显示名称无效。' };
        }
        const site = await prepare(inputs, signal);
        const provider = siteProviderId(site);
        // modelKey rejects the site's own management token structurally; this
        // keeps the panel credential and the inference key separate.
        const key = directKey(inputs.apiKey, site.accessToken);
        if (!key) return { type: 'failed', error: '请输入有效的模型 API Key，不能使用站点管理令牌。' };
        if (matchesSecret(name, key) || adding && matchesSecret(inputs.name, key)) return { type: 'failed', error: '站点信息或显示名称无效。' };
        if (account) {
          if (!isDirect(account)) return { type: 'failed', error: '面板账号不能改为直连，请添加新账号。' };
          let previous;
          try { previous = directBinding(account, site); } catch { return { type: 'failed', error: '直连账号绑定已失效，请重新添加。' }; }
          if (previous !== key) return { type: 'failed', error: '此操作不能更换 Key，请添加新账号。' };
        }
        const uid = directUid(site, key);
        const context = { site, uid, key, direct: true };
        const models = await fetchModelDocument(context, timeoutSignal(signal, 9000));
        if (!catalog(models, context, provider).size) return { type: 'failed', error: '未找到此 Key 可用的模型，未保存账号。' };
        signal?.throwIfAborted();
        await commit(site, uid, signal);
        signal?.throwIfAborted();
        // The host's API-record branch drops uid/accountId and shows a key hint.
        // Its OAuth-shaped envelope keeps both and never shows a key fragment.
        return { type: 'success', provider, uid, access: key, refresh: '', expires: 0,
          accountId: accountText(name, 120) || DIRECT_LABEL,
          metadata: { source: SOURCE, providerId: provider, siteUrl: siteBase(site), kind: 'direct',
            ...(provider === 'newapi' ? { legacyId: site.providerId } : {}) } };
      } catch {
        return { type: 'failed', error: '站点、模型 Key 或供应商绑定不可用，未保存账号。' };
      }
    },
  };
}
