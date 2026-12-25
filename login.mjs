import { constants, createPublicKey, publicEncrypt } from 'node:crypto';
import { identity, modelKey, panelSite, signInRecord, siteProviderId } from './accounts.mjs';
import { siteBase, validateConfig } from './core.mjs';

// Only local, fixed explanations may cross the host's error/log boundary.
class LoginError extends Error {}
const fail = message => { throw new LoginError(message); };
const text = v => typeof v === 'string' ? v.trim() : '';
const tokenIdOK = v => /^[A-Za-z0-9_-]{1,128}$/.test(v);
const validId = id => (typeof id === 'string' || Number.isSafeInteger(id)) && /^[1-9][0-9]{0,19}$/.test(id);
export const validAT = v => typeof v === 'string' && /^[\x21-\x7e]{1,4096}$/.test(v) && !/^sk-/i.test(v);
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
  return { userId: String(userId), accessToken, username };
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
  return { key, tokenId: id, balance,
    username: balance.username || '', email: balance.email || '', group: balance.group || '' };
}

export function loginMethods(store, io, fixedSite, providerId = siteProviderId(fixedSite)) {
  async function login(kind, inputs, signal, again) {
    try {
      signal?.throwIfAborted();
      const fixed = await store.site(fixedSite);
      const retry = again ? await store.resolve(again) : null;
      if (retry?.direct) fail('直连账号不能改为面板账号，请添加新账号。');
      const suppliedToken = text(inputs.tokenId);
      if (suppliedToken && !tokenIdOK(suppliedToken)) fail('令牌 ID 格式不正确。');
      const login = kind === 'password' ? await passwordLogin(io, fixed, inputs, signal)
        : { userId: text(inputs.userId), accessToken: text(inputs.accessToken) };
      if (!validId(login.userId) || !validAT(login.accessToken)) fail('请输入有效用户 ID 和系统访问令牌。');
      const uid = identity({ ...fixed, userId: login.userId }).uid;
      if (retry && retry.uid !== uid) fail('账号与所选行不一致，请添加新账号。');
      const primary = String(fixed.userId) === String(login.userId);
      const site = { ...panelSite(fixed, login.userId), ...login };
      validateConfig({ accounts: [site] }, { allowMissingCheckinCredentials: !primary });
      const previous = await store.previous(uid, providerId, fixed);
      const tokenId = suppliedToken || site.tokenId || previous.tokenId;
      const selected = await syncExisting(io, site, { tokenId, signal });
      const latest = await store.site(fixedSite);
      if (latest.providerId !== fixed.providerId || latest.userId !== fixed.userId || latest.proxy !== fixed.proxy || latest.tokenId !== fixed.tokenId) fail('站点配置已变更，请重新登录。');
      if (retry) await store.resolve(again);
      signal?.throwIfAborted();
      if (kind === 'password' && selected.key === modelKey(inputs.password)) fail('站点响应异常，未保存账号。');
      return signInRecord({ ...site,
        username: selected.username || previous.username || site.username,
        email: selected.email || previous.email || site.email,
        group: selected.group || previous.plan,
      }, { ...selected, legacyId: fixed.providerId, managed: !primary });
    } catch (e) { return failed(e); }
  }
  // The host's automatic callback stores only the explicitly constructed result,
  // never the prompt answers (including on hosts that merged API inputs).
  function method(kind, label, prompts) {
    return { type: 'oauth', label, prompts: [...prompts, tokenPrompt],
      authorize: async (inputs = {}, { account } = {}) => ({ method: 'auto', url: '', instructions: '正在核对账号和已有模型令牌…',
        callback: async (_code, { signal } = {}) => login(kind, inputs, signal, account) }) };
  }
  return [
    method('password', '站点账号密码登录', [
      { type: 'text', key: 'username', message: '用户名或邮箱', validate: v => text(v) ? undefined : '请输入账号' },
      hidden('password', '站点密码（仅本次登录使用）'),
    ]),
    method('at', 'AT + 用户 ID 登录', [hidden('accessToken', '系统访问令牌 AT（非模型 key）'),
      { type: 'text', key: 'userId', message: '站点用户 ID', validate: v => validId(text(v)) ? undefined : '请输入有效的数字用户 ID' },
    ]),
  ];
}
