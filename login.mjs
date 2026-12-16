import { constants, createPublicKey, publicEncrypt } from 'node:crypto';
import { apiKeyRecord, identity, modelKey, signInRecord, siteProviderId } from './accounts.mjs';
import { siteBase, validateConfig } from './core.mjs';
import { catalog } from './routing.mjs';

// Only local, fixed explanations may cross the host's error/log boundary.
class LoginError extends Error {}
const fail = message => { throw new LoginError(message); };
const text = v => typeof v === 'string' ? v.trim() : '';
const tokenIdOK = v => /^[A-Za-z0-9_-]{1,128}$/.test(v);
const validId = id => (typeof id === 'string' || Number.isSafeInteger(id)) && /^[1-9][0-9]{0,19}$/.test(id);
const validAT = v => typeof v === 'string' && /^[\x21-\x7e]{1,4096}$/.test(v) && !/^sk-/i.test(v);
const ok = r => r.status >= 200 && r.status < 300 && r.data?.success === true;
const tokenPrompt = { type: 'text', key: 'tokenId', message: '已有模型令牌 ID（重新登录可沿用本站已验证的令牌）',
  validate: v => !text(v) || tokenIdOK(text(v)) ? undefined : '令牌 ID 格式不正确' };
const hidden = (key, message) => ({ type: 'password', key, message, validate: v => v ? undefined : '不能为空' });
const failed = e => ({ type: 'failed', error: e instanceof LoginError ? e.message : '站点请求或配置异常，未保存账号。' });

async function passwordLogin(io, site, inputs, signal) {
  const username = text(inputs.username);
  const password = inputs.password;
  if (!username || typeof password !== 'string' || !password) fail('请输入账号和密码。');
  const info = await io.siteJson(site, '/api/user/login/encryption-key', { signal });
  const body = { username };
  if (ok(info) && info.data.data?.enabled === true) {
    const { public_key: pem, kid } = info.data.data;
    if (typeof pem !== 'string' || !pem.startsWith('-----BEGIN PUBLIC KEY-----') || !text(kid)) fail('登录公钥无效。');
    const key = createPublicKey(pem);
    if (key.asymmetricKeyType !== 'rsa' || !(key.asymmetricKeyDetails?.modulusLength >= 2048)) fail('登录公钥不受支持。');
    body.password_encrypted = publicEncrypt({ key, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, Buffer.from(password)).toString('base64');
    body.encryption_key_id = kid;
  } else if ([404, 405].includes(info.status) || (ok(info) && info.data.data?.enabled === false)) {
    body.password = password;
  } else {
    fail('无法确认站点登录方式，请到站点验证或改用 AT。');
  }
  const response = await io.siteJson(site, '/api/user/login', { method: 'POST', signal, body,
    headers: { 'Content-Type': 'application/json' } });
  const data = response.data?.data;
  if (!ok(response) || data?.require_2fa || data?.requires_2fa) fail('登录未完成，请检查账号或在站点完成验证后改用 AT。');
  const userId = data?.user?.id ?? data?.id ?? data?.user_id;
  const accessToken = data?.access_token ?? data?.accessToken;
  if (!validId(userId) || !validAT(accessToken) || accessToken === password) fail('站点未返回可用的访问令牌和用户 ID，请改用 AT。');
  return { userId: String(userId), accessToken };
}

// A token may authorize inference only when the site explicitly reports that it
// belongs to the logged-in user. Unknown ownership is not treated as a match.
export function ownedEnabledTokens(site, tokens, now = Date.now()) {
  if (!Array.isArray(tokens)) throw new Error('invalid token list');
  return tokens.filter(t => t?.status === 1 && t.user_id != null && String(t.user_id) === String(site.userId) &&
    (t.expired_time == null || t.expired_time === -1 || t.expired_time === 0 ||
      (Number.isFinite(t.expired_time) && t.expired_time > now / 1000)));
}

// Obtain just the selected existing token. Never create a token, change its group,
// or reveal every key to guess which one the user intended.
export async function syncExisting(io, site, { tokenId, signal } = {}) {
  const balance = await io.fetchBalance(site, signal);
  if (!validId(balance.id) || String(balance.id) !== String(site.userId)) fail('站点返回的用户 ID 不符，已停止同步。');
  const selection = tokenId ?? site.tokenId;
  if (selection != null && !tokenIdOK(String(selection))) fail('令牌 ID 格式不正确。');
  const tokens = await io.listTokens(site, signal);
  const enabled = ownedEnabledTokens(site, tokens);
  const candidates = selection == null ? enabled : enabled.filter(t => String(t.id) === String(selection));
  if (candidates.length > 1) fail('有多个启用的模型令牌，请指定令牌 ID。');
  if (candidates.length !== 1) fail('未找到可用的模型令牌，请先检查站点上的令牌。');
  const item = candidates[0];
  const id = String(item.id);
  if (!tokenIdOK(id) || item.user_id == null || String(item.user_id) !== String(site.userId)) fail('模型令牌归属未能确认，已停止同步。');
  const key = modelKey(await io.readTokenKey(site, item.id, signal), site.accessToken);
  if (!key) fail('未能读取指定的模型令牌，未更改账号。');
  return { key, tokenId: id, balance };
}

export function loginMethods(store, io, fixedSite, providerId = siteProviderId(fixedSite)) {
  async function login(kind, inputs, signal) {
    try {
      signal?.throwIfAborted();
      const cfg = await store.config();
      if (cfg.enabled === false || cfg.dryRun) fail('插件已停用或处于试运行模式。');
      if (!fixedSite || siteProviderId(fixedSite) !== providerId) fail('站点配置已变化，请刷新供应商列表。');
      const site = { ...fixedSite, siteUrl: siteBase(fixedSite), userId: String(fixedSite.userId) };
      const tokenId = text(inputs.tokenId) || text(fixedSite.tokenId) ||
        await store.previousTokenId(identity(fixedSite).uid, providerId);
      if (tokenId && !tokenIdOK(tokenId)) fail('令牌 ID 格式不正确。');
      const login = kind === 'password' ? await passwordLogin(io, site, inputs, signal)
        : { userId: text(inputs.userId), accessToken: text(inputs.accessToken) };
      if (!validId(login.userId) || String(login.userId) !== site.userId || !validAT(login.accessToken)) fail('用户 ID 必须与此站点供应商绑定一致；AT 必须是系统访问令牌。');
      Object.assign(site, login);
      const legacy = await store.legacy(identity(site).uid);
      if (!legacy || legacy.providerId !== fixedSite.providerId || legacy.enabled === false) fail('该站点配置不存在或已停用。');
      const account = { ...legacy, ...site };
      validateConfig({ accounts: [account] });
      const selected = await syncExisting(io, account, { tokenId, signal });
      signal?.throwIfAborted();
      if (kind === 'password' && selected.key === modelKey(inputs.password)) fail('站点响应异常，未保存账号。');
      return signInRecord(site, { ...selected, legacyId: legacy?.providerId });
    } catch (e) { return failed(e); }
  }
  // The host's automatic callback stores only the explicitly constructed result,
  // never the prompt answers (including on hosts that merged API inputs).
  function method(kind, label, prompts) {
    return { type: 'oauth', label, prompts: [...prompts, tokenPrompt],
      authorize: async (inputs = {}) => ({ method: 'auto', url: '', instructions: '正在核对账号和已有模型令牌…',
        callback: async (_code, { signal } = {}) => login(kind, inputs, signal) }) };
  }
  return [
    method('password', '站点账号密码登录', [
      { type: 'text', key: 'username', message: '用户名或邮箱', validate: v => text(v) ? undefined : '请输入账号' },
      hidden('password', '站点密码（仅本次登录使用）'),
    ]),
    method('at', 'AT + 用户 ID 登录', [hidden('accessToken', '系统访问令牌 AT（非模型 key）'),
      { type: 'text', key: 'userId', message: '绑定的站点用户 ID', validate: v => validId(text(v)) ? undefined : '请输入有效的数字用户 ID' },
    ]),
    { type: 'api', label: '添加独立 API key（保留原账号登录）', prompts: [
      hidden('apiKey', '本站模型 API key（不是管理 AT，不创建或修改站点令牌）'),
      { type: 'text', key: 'label', message: 'key 备注（可留空）',
        validate: v => typeof v === 'string' && v.length <= 60 && !/[\p{Cc}\p{Cf}]/u.test(v) ? undefined : '备注过长或含特殊控制字符' },
    ], authorize: async (inputs = {}, { signal } = {}) => {
      try {
        signal?.throwIfAborted();
        const cfg = await store.config();
        const current = await store.legacy(identity(fixedSite).uid);
        if (cfg.enabled === false || cfg.dryRun || !current || current.enabled === false ||
            current.providerId !== fixedSite.providerId || providerId !== siteProviderId(fixedSite)) fail('站点配置已变更或停用，未添加 key。');
        const key = modelKey(text(inputs.apiKey), current.accessToken);
        if (!key) fail('请输入本站的模型 API key，不能使用管理 AT。');
        const record = apiKeyRecord({ ...current, nativeProviderId: providerId }, key, inputs.label ?? '');
        const timeout = AbortSignal.timeout(9000);
        const response = await fetch(`${siteBase(current)}/v1/models`, { method: 'GET', redirect: 'error',
          headers: { Accept: 'application/json', Authorization: `Bearer ${key}` },
          ...(current.proxy ? { proxy: current.proxy } : {}), signal: signal ? AbortSignal.any([signal, timeout]) : timeout });
        if (!response.ok) fail('该 key 的模型目录未通过验证，原登录未改动。');
        const doc = await response.json();
        if (doc?.success === false || doc?.error || !catalog(doc?.data ?? doc?.models ?? doc,
          { site: { ...current, accessToken: '' }, key }, providerId).size) fail('该 key 未返回可用模型，原登录未改动。');
        signal?.throwIfAborted();
        return record;
      } catch (e) { return failed(e); }
    } },
  ];
}
