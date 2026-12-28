import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { __test as api } from '../index.mjs';

const quest = {
  providerId: 'birdman', name: 'Birdman', siteUrl: 'https://birdman.us.ci',
  userId: '1059', accessToken: '{{SECRET_6a3i5qvc}}',
  checkinFormat: 'quest', checkinCookie: 'quest_session=abc; new_api_has_session=1',
};
const solver = { enabled: true, baseUrl: 'http://cf-solver:3000', apiKey: 'solver-key', timeoutSeconds: 30 };

const signedPage = '<html><body><div class="deck"><p>已签 $1.50 · 明天零点(北京时间)再来</p></div></body></html>';
const pendingPage = `<html><body><div class="deck">
<form class="js-only" method="post" action="checkin" id="checkin">
  <input type="hidden" name="csrf" value="csrf-1">
  <div class="cf-turnstile" data-sitekey="0x4AAAAAAquest"></div>
  <button disabled="disabled">签到</button>
</form>
</div></body></html>`;
const loginPage = `<html><body><div class="deck"><form class="js-only" method="post" action="site-login" id="site-login">
  <input type="hidden" name="token"><button>用公益站账号登录</button></form></div></body></html>`;

function html(body, status = 200, headers = {}) {
  return new Response(body, { status, headers: { 'Content-Type': 'text/html; charset=utf-8', ...headers } });
}

function withFetch(fn, operation) {
  const original = globalThis.fetch;
  globalThis.fetch = fn;
  return Promise.resolve().then(operation).finally(() => { globalThis.fetch = original; });
}

test('quest check-in reads an already-signed page without solving or posting', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    calls.push(`${opts.method ?? 'GET'} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') return html(signedPage);
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(quest, solver, '2026-12-25');
    assert.equal(result.outcome, 'already');
    assert.equal(result.rewardQuota, 750000);
    assert.deepEqual(calls, ['GET birdman.us.ci/quest/']);
  });
});

test('quest check-in solves Turnstile, posts the form with every hidden field, and confirms the signed page', async () => {
  const calls = [];
  let post = null;
  let solverBody = null;
  let lobbyReads = 0;
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci') {
      assert.ok(String(new Headers(opts.headers).get('cookie') ?? '').includes('quest_session=abc'),
        'the check-in cookie is sent to the check-in site');
      if (u.pathname === '/quest/' && method === 'GET') {
        lobbyReads += 1;
        return html(lobbyReads === 1 ? pendingPage : signedPage);
      }
      if (u.pathname === '/quest/checkin' && method === 'POST') {
        post = { body: String(opts.body), headers: new Headers(opts.headers) };
        return new Response('', { status: 303, headers: { Location: '/quest/' } });
      }
    }
    if (u.host === 'cf-solver:3000') {
      if (u.pathname === '/solve') { solverBody = JSON.parse(String(opts.body)); return Response.json({ token: '1.quest' }); }
      if (u.pathname === '/createTask') return Response.json({ detail: 'Not Found' }, { status: 404 });
    }
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(quest, solver, '2026-12-25');
    assert.equal(result.outcome, 'success');
    assert.equal(result.rewardQuota, 750000);
    assert.deepEqual(solverBody, { url: 'https://birdman.us.ci/quest/', sitekey: '0x4AAAAAAquest', timeout: 30 });
    assert.equal(post?.headers.get('content-type'), 'application/x-www-form-urlencoded');
    assert.equal(post?.headers.get('origin'), 'https://birdman.us.ci');
    assert.equal(post?.headers.get('referer'), 'https://birdman.us.ci/quest/');
    assert.equal(post?.body, 'csrf=csrf-1&cf-turnstile-response=1.quest');
    assert.deepEqual(calls, [
      'GET birdman.us.ci/quest/',
      'POST cf-solver:3000/solve',
      'POST birdman.us.ci/quest/checkin',
      'GET birdman.us.ci/quest/',
    ]);
    assert.ok(!calls.some(c => c.includes('/api/user/checkin')), 'standard API endpoint is never touched');
  });
});

test('quest check-in never posts when no solver is configured', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    calls.push(`${opts.method ?? 'GET'} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') return html(pendingPage);
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(quest, { enabled: false, baseUrl: 'http://cf-solver:3000' }, '2026-12-25');
    assert.equal(result.outcome, 'captcha');
    assert.equal(result.code, 'verify');
    assert.deepEqual(calls, ['GET birdman.us.ci/quest/']);
  });
});

test('quest check-in reports the login wall instead of posting', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    calls.push(`${opts.method ?? 'GET'} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') return html(loginPage);
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(quest, solver, '2026-12-25');
    assert.equal(result.outcome, 'error');
    assert.equal(result.code, 'login');
    assert.deepEqual(calls, ['GET birdman.us.ci/quest/']);
  });
});

test('quest check-in rejects a form action on another origin without posting', async () => {
  const calls = [];
  const crossPage = pendingPage.replace('action="checkin"', 'action="https://evil.example/checkin"');
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    calls.push(`${opts.method ?? 'GET'} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') return html(crossPage);
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(quest, solver, '2026-12-25');
    assert.equal(result.outcome, 'error');
    assert.equal(result.code, 'shape');
    assert.deepEqual(calls, ['GET birdman.us.ci/quest/']);
  });
});

test('quest check-in treats a redirect to another origin as unconfirmed, not success', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/' && method === 'GET') return html(pendingPage);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/checkin' && method === 'POST') {
      return new Response('', { status: 303, headers: { Location: 'https://evil.example/done' } });
    }
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') return Response.json({ token: '1.quest' });
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return Response.json({ detail: 'Not Found' }, { status: 404 });
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(quest, solver, '2026-12-25');
    assert.equal(result.outcome, 'pending');
    assert.equal(result.code, 'verify-pending');
    assert.ok(!calls.some(c => c.includes('evil.example')));
  });
});

test('quest 307/308 responses never resend a possibly accepted form POST', async () => {
  const posts = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/' && method === 'GET') return html(pendingPage);
    if (u.host === 'birdman.us.ci' && u.pathname.startsWith('/quest/checkin') && method === 'POST') {
      posts.push(u.pathname);
      return u.pathname === '/quest/checkin'
        ? new Response('', { status: 307, headers: { Location: '/quest/checkin-again' } })
        : new Response('', { status: 303, headers: { Location: '/quest/' } });
    }
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') return Response.json({ token: '1.quest' });
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return Response.json({ detail: 'Not Found' }, { status: 404 });
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(quest, solver, '2026-12-25');
    assert.equal(result.outcome, 'pending');
    assert.equal(result.code, 'verify-pending');
    assert.deepEqual(posts, ['/quest/checkin']);
  });
});

test('quest POST 401 is not relogged and retried in the same check-in call', async () => {
  const account = { ...quest, checkinUsername: 'fixture-user', checkinPassword: 'fixture-password' };
  let posts = 0, logins = 0;
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/' && method === 'GET') return html(pendingPage);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/checkin' && method === 'POST') {
      posts += 1;
      return new Response('', { status: 401 });
    }
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/status') return json({ success: true, data: { turnstile_site_key: '0x4AAAAAAlogin' } });
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/user/login') { logins += 1; return json({ success: false }); }
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') return Response.json({ token: '1.login' });
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return Response.json({ detail: 'Not Found' }, { status: 404 });
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(account, solver, '2026-12-25');
    assert.equal(result.outcome, 'pending');
    assert.equal(result.code, 'verify-pending');
    assert.equal(posts, 1);
    assert.equal(logins, 0);
  });
});

test('scheduled quest check-in records an unclear post and only verifies status on retry', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-quest-pending-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = api.pathsOf(dir);
  const account = { ...quest, checkinTime: '00:00' };
  const config = { schedule: { time: '00:00', timeZone: 'Asia/Shanghai' }, solver, accounts: [account] };
  await api.writeJsonAtomic(paths.accounts, config);
  let lobbyReads = 0;
  let posts = 0;
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/' && method === 'GET') {
      lobbyReads += 1;
      if (lobbyReads === 1) return html(pendingPage);
      if (lobbyReads === 2) return html('<html><body>今天还没起飞？</body></html>');
      return html(signedPage);
    }
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/checkin' && method === 'POST') {
      posts += 1;
      return new Response('', { status: 303, headers: { Location: '/quest/' } });
    }
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') return Response.json({ token: '1.quest' });
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return Response.json({ detail: 'Not Found' }, { status: 404 });
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const scheduled = { site: account, schedule: config.schedule };
    const first = await api.manualCheckin(paths, 'birdman', null, scheduled);
    assert.equal(first.outcome, 'pending');
    assert.equal(first.code, 'verify-pending');
    const state = await api.readJson(paths.state, null);
    assert.equal(state.accounts.birdman.checkinAttempts.n, 1);
    assert.equal(state.accounts.birdman.checkin.code, 'verify-pending');
    const immediate = await api.manualCheckin(paths, 'birdman', null, scheduled);
    assert.equal(immediate.outcome, 'pending');
    assert.equal(immediate.code, 'verify-pending');
    assert.equal(posts, 1);
    assert.equal((await api.readJson(paths.state)).accounts.birdman.checkinAttempts.n, 1);
    const realNow = Date.now;
    let retry;
    try {
      Date.now = () => realNow() + 16 * 60_000;
      retry = await api.manualCheckin(paths, 'birdman', null, scheduled);
    } finally { Date.now = realNow; }
    assert.equal(retry.outcome, 'already');
    assert.equal(posts, 1);
    assert.equal((await api.readJson(paths.state)).accounts.birdman.checkinAttempts.n, 2);
    assert.deepEqual(calls.filter(call => call.includes('/quest/')).map(call => call.split(' ')[0]), ['GET', 'POST', 'GET', 'GET']);
  });
});

test('quest read-only refresh reports pending without solving or posting', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    calls.push(`${opts.method ?? 'GET'} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') return html(pendingPage);
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(quest, solver, '2026-12-25', { readOnly: true });
    assert.equal(result.outcome, 'pending');
    assert.deepEqual(calls, ['GET birdman.us.ci/quest/']);
  });
});

test('quest signed check wins over a layout login form in the same page', async () => {
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') {
      return html(`<html><body>${signedPage}<form id="site-login"><input name="token"></form></body></html>`);
    }
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(quest, solver, '2026-12-25');
    assert.equal(result.outcome, 'already');
  });
});

test('quest check-in ignores decoy data-* attributes and markers in comments or attributes', async () => {
  const decoy = `<html><body>
<div id="site-login"></div>
<div title="已签 明天零点" data-note="已签 明天零点"></div>
<!-- 已签 明天零点 -->
<form id="checkin" data-action="https://evil.example/x" action="checkin" method="post">
  <input data-name="decoy" name="csrf" value="csrf-1">
  <input name="empty" value="">
  <div class="cf-turnstile" data-sitekey="0x4AAAAAAquest"></div>
</form>
</body></html>`;
  let body = null;
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/' && method === 'GET') return html(decoy);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/checkin' && method === 'POST') {
      body = String(opts.body);
      return html(signedPage, 200);
    }
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') return Response.json({ token: '1.quest' });
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return Response.json({ detail: 'Not Found' }, { status: 404 });
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(quest, solver, '2026-12-25');
    assert.equal(result.outcome, 'success');
    assert.equal(body, 'csrf=csrf-1&empty=&cf-turnstile-response=1.quest');
  });
});

test('quest readOnly reports an unknown page as shape error, not pending', async () => {
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') return html('<html><body>人机验证没加载出来</body></html>');
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(quest, solver, '2026-12-25', { readOnly: true });
    assert.equal(result.outcome, 'error');
    assert.equal(result.code, 'shape');
  });
});

test('quest override sends the cookie only to the check-in site and never to the solver', async () => {
  const pinned = { ...quest, checkinSite: 'https://quest.example' };
  const seen = [];
  let reads = 0;
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    const headers = new Headers(opts.headers ?? {});
    seen.push({ host: u.host, path: u.pathname, method, cookie: headers.get('cookie') });
    if (u.host === 'quest.example' && u.pathname === '/quest/' && method === 'GET') {
      reads += 1;
      return html(reads === 1 ? pendingPage : signedPage);
    }
    if (u.host === 'quest.example' && u.pathname === '/quest/checkin' && method === 'POST') {
      return new Response('', { status: 303, headers: { Location: '/quest/' } });
    }
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') return Response.json({ token: '1.quest' });
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return Response.json({ detail: 'Not Found' }, { status: 404 });
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(pinned, solver, '2026-12-25');
    assert.equal(result.outcome, 'success');
    assert.ok(seen.every(c => c.host !== 'birdman.us.ci'));
    for (const call of seen) {
      if (call.host === 'cf-solver:3000') assert.equal(call.cookie, null);
      else assert.ok(String(call.cookie).includes('quest_session=abc'));
    }
  });
});

test('read-only refresh cannot erase an unresolved quest submission', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-quest-refresh-pending-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = api.pathsOf(dir);
  const account = { ...quest, name: 'Birdman' };
  const today = api.accountDay(account, {});
  await api.writeJsonAtomic(paths.accounts, { accounts: [account] });
  await api.writeJsonAtomic(paths.state, { accounts: { birdman: {
    checkinAttempts: { date: today, n: 1 },
    checkin: { outcome: 'pending', code: 'verify-pending', message: 'submitted; confirmation pending', at: new Date().toISOString() },
  } } });
  await withFetch(async url => {
    const u = new URL(url);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') return html(loginPage);
    throw new Error('unexpected ' + url);
  }, async () => {
    const refreshed = await api.refreshOne(paths, 'birdman');
    assert.equal(refreshed.outcome, 'error');
    assert.equal(refreshed.kept, 'pending');
    const state = await api.readJson(paths.state, null);
    assert.equal(state.accounts.birdman.checkin.code, 'verify-pending');
    assert.equal(state.accounts.birdman.checkinAttempts.n, 1);
  });
});

test('quest check-inStatus reads the quest page instead of /api/user/checkin', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    calls.push(`${opts.method ?? 'GET'} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') return html(signedPage);
    throw new Error('unexpected ' + url);
  }, async () => {
    const res = await api.checkinStatus(quest, '2026-12-25');
    assert.equal(res.result.outcome, 'already');
    assert.deepEqual(calls, ['GET birdman.us.ci/quest/']);
  });
});

test('quest format requires a printable ASCII check-in cookie', () => {
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, checkinCookie: undefined }] }), /check-in cookie/);
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, checkinCookie: '   ' }] }), /check-in cookie/);
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, checkinCookie: 'a\u0001b' }] }), /check-in cookie/);
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, checkinCookie: 'x'.repeat(4097) }] }), /check-in cookie/);
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, checkinFormat: 'form' }] }), /check-in format/);
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, checkinFormat: 'standard' }] }), /requires the quest/);
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, checkinFormat: undefined }] }), /requires the quest/);
  assert.doesNotThrow(() => api.validateConfig({ accounts: [quest] }));
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, checkinFormat: '' }] }), /requires the quest/);
  assert.doesNotThrow(() => api.validateConfig({ accounts: [{ ...quest, checkinFormat: 'standard', checkinCookie: undefined }] }));
});


const loginCreds = { checkinUsername: 'wyf9661', checkinPassword: 'pw-for-test' };
const statusOk = { success: true, data: { turnstile_site_key: '0x4AAAAAAlogin' } };

function jsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

test('quest check-in re-logs in with the account credentials when the cookie expired', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-quest-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = api.pathsOf(dir);
  const expired = { ...quest, ...loginCreds };
  await api.writeJsonAtomic(paths.accounts, { accounts: [expired] });
  const calls = [];
  let loginBody = null;
  let siteLoginBody = null;
  let secondCookie = null;
  let lobbyReads = 0;
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/' && method === 'GET') {
      lobbyReads += 1;
      const cookie = new Headers(opts.headers).get('cookie') ?? '';
      if (cookie.includes('quest=NEW')) { secondCookie = cookie; return html(lobbyReads <= 2 ? pendingPage : signedPage); }
      return html(loginPage);
    }
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/status') return jsonResponse(statusOk);
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/user/login' && method === 'POST') {
      assert.equal(u.searchParams.get('turnstile'), '1.login');
      loginBody = JSON.parse(String(opts.body));
      return jsonResponse({ success: true, data: { access_token: 'panel-at' } });
    }
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/site-login' && method === 'POST') {
      siteLoginBody = String(opts.body);
      assert.equal(new Headers(opts.headers).get('origin'), 'https://birdman.us.ci');
      return new Response('', { status: 303, headers: { Location: '/quest/', 'Set-Cookie': 'quest=NEW; Path=/quest/; HttpOnly; Secure' } });
    }
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/checkin' && method === 'POST') {
      return new Response('', { status: 303, headers: { Location: '/quest/' } });
    }
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') {
      const body = JSON.parse(String(opts.body));
      return Response.json({ token: body.sitekey === '0x4AAAAAAlogin' ? '1.login' : '1.quest' });
    }
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return jsonResponse({ detail: 'Not Found' }, 404);
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(expired, solver, '2026-12-25', { paths });
    assert.equal(result.outcome, 'success');
    assert.equal(loginBody?.username, 'wyf9661');
    assert.equal(loginBody?.['password'], 'pw-for-test');
    assert.equal(siteLoginBody, 'token=panel-at');
    assert.ok(secondCookie?.includes('quest=NEW'));
    const saved = (await api.readJson(paths.accounts)).accounts[0];
    assert.equal(saved.checkinCookie, 'quest=NEW; new_api_has_session=1');
    assert.ok(!JSON.stringify(result).includes('pw-for-test'));
  });
});

test('quest check-in leaves the login error alone when the credentials are rejected', async () => {
  const creds = { ...quest, ...loginCreds };
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') return html(loginPage);
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/status') return jsonResponse(statusOk);
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/user/login') return jsonResponse({ success: false, message: 'bad credentials' });
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') return Response.json({ token: '1.login' });
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return jsonResponse({ detail: 'Not Found' }, 404);
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(creds, solver, '2026-12-25');
    assert.equal(result.outcome, 'error');
    assert.equal(result.code, 'login');
    assert.equal(calls.filter(c => c.endsWith('/quest/')).length, 1, 'does not retry the page after a failed login');
  });
});

test('quest check-in never posts a login without the configured credentials', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    calls.push(`${opts.method ?? 'GET'} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') return html(loginPage);
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(quest, solver, '2026-12-25');
    assert.equal(result.code, 'login');
    assert.deepEqual(calls, ['GET birdman.us.ci/quest/']);
  });
});

test('quest format accepts login credentials in place of a cookie and validates them', () => {
  assert.doesNotThrow(() => api.validateConfig({ accounts: [{ ...quest, checkinCookie: undefined, ...loginCreds }] }));
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, checkinUsername: 'only-user' }] }), /must be set together/);
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, checkinPassword: 'only-pass' }] }), /must be set together/);
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, checkinFormat: 'standard', checkinCookie: undefined, ...loginCreds }] }), /login credentials require the quest/);
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, ...loginCreds, checkinPassword: 'bad\nline' }] }), /invalid check-in login/);
  assert.throws(() => api.validateConfig({ accounts: [{ ...quest, ...loginCreds, checkinUsername: 7 }] }), /invalid check-in login/);
});

test('quest check-in logs in first when only login credentials are configured', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-quest-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = api.pathsOf(dir);
  const bootstrap = { ...quest, checkinCookie: undefined, ...loginCreds };
  await api.writeJsonAtomic(paths.accounts, { accounts: [bootstrap] });
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/' && method === 'GET') {
      const cookie = new Headers(opts.headers).get('cookie') ?? '';
      return html(cookie.includes('quest=NEW') ? signedPage : loginPage);
    }
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/status') return jsonResponse(statusOk);
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/user/login' && method === 'POST') return jsonResponse({ success: true, data: { access_token: 'panel-at' } });
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/site-login' && method === 'POST') {
      return new Response('', { status: 303, headers: { Location: '/quest/', 'Set-Cookie': 'quest=NEW; Path=/quest/; HttpOnly; Secure' } });
    }
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') return Response.json({ token: '1.login' });
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return jsonResponse({ detail: 'Not Found' }, 404);
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(bootstrap, solver, '2026-12-25', { paths });
    assert.equal(result.outcome, 'already');
    const saved = (await api.readJson(paths.accounts)).accounts[0];
    assert.equal(saved.checkinCookie, 'quest=NEW; new_api_has_session=1');
    assert.ok(calls.indexOf('POST birdman.us.ci/quest/site-login') < calls.indexOf('GET birdman.us.ci/quest/'));
  });
});

test('quest 401 re-logs in once, retries the check-in page and keeps the new cookie', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'newapi-quest-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const paths = api.pathsOf(dir);
  const expired = { ...quest, ...loginCreds };
  await api.writeJsonAtomic(paths.accounts, { accounts: [expired] });
  let logins = 0;
  let solves = 0;
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') {
      const cookie = new Headers(opts.headers).get('cookie') ?? '';
      return cookie.includes('quest=NEW2') ? html(signedPage) : html('', 401);
    }
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/status') return jsonResponse(statusOk);
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/user/login') { logins += 1; return jsonResponse({ success: true, data: { access_token: 'at-401' } }); }
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/site-login') {
      return new Response('', { status: 303, headers: { Location: '/quest/', 'Set-Cookie': 'quest=NEW2; Path=/quest/; HttpOnly; Secure' } });
    }
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') { solves += 1; return Response.json({ token: '1.login' }); }
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return jsonResponse({ detail: 'Not Found' }, 404);
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(expired, solver, '2026-12-25', { paths });
    assert.equal(result.outcome, 'already');
    assert.equal(logins, 1);
    assert.equal(solves, 1);
    const saved = (await api.readJson(paths.accounts)).accounts[0];
    assert.equal(saved.checkinCookie, 'quest=NEW2; new_api_has_session=1');
  });
});

test('quest readOnly never logs in, even with credentials and an expired cookie', async () => {
  const creds = { ...quest, ...loginCreds };
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    calls.push(`${opts.method ?? 'GET'} ${u.host}${u.pathname}`);
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') return html(loginPage);
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(creds, solver, '2026-12-25', { readOnly: true });
    assert.equal(result.code, 'login');
    assert.deepEqual(calls, ['GET birdman.us.ci/quest/']);
  });
});

test('quest readOnly reports a missing cookie as login without a request', async () => {
  const bootstrap = { ...quest, checkinCookie: undefined, ...loginCreds };
  const calls = [];
  await withFetch(async (url, opts = {}) => { calls.push(url); throw new Error('unexpected ' + url); }, async () => {
    const result = await api.checkin(bootstrap, solver, '2026-12-25', { readOnly: true });
    assert.equal(result.code, 'login');
    assert.deepEqual(calls, []);
  });
});

test('quest bootstrap failure logs in exactly once and never retries', async () => {
  const bootstrap = { ...quest, checkinCookie: undefined, ...loginCreds };
  let logins = 0;
  let pageReads = 0;
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/status') return jsonResponse(statusOk);
    if (u.host === 'birdman.us.ci' && u.pathname === '/api/user/login') { logins += 1; return jsonResponse({ success: false, message: 'no' }); }
    if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') { pageReads += 1; return html(loginPage); }
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') return Response.json({ token: '1.login' });
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return jsonResponse({ detail: 'Not Found' }, 404);
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(bootstrap, solver, '2026-12-25');
    assert.equal(result.code, 'login');
    assert.equal(logins, 1);
    assert.equal(pageReads, 0);
  });
});

test('quest relogin rejects an empty or cleared quest cookie from site-login', async () => {
  const creds = { ...quest, ...loginCreds };
  const cases = [
    { status: 200, cookie: 'quest=; Max-Age=0; Path=/quest/' },
    { status: 500, cookie: 'quest=NEW3; Path=/quest/' },
    { status: 303, cookie: 'quest=NEW3; Path=/quest/; Max-Age=0' },
    { status: 303, cookie: 'quest=NEW3; Path=/quest/; Expires=Thu, 01 Jan 1970 00:00:00 GMT' },
  ];
  for (const c of cases) {
    let pageReads = 0;
    let logins = 0;
    await withFetch(async (url, opts = {}) => {
      const u = new URL(url);
      if (u.host === 'birdman.us.ci' && u.pathname === '/quest/') { pageReads += 1; return html(loginPage); }
      if (u.host === 'birdman.us.ci' && u.pathname === '/api/status') return jsonResponse(statusOk);
      if (u.host === 'birdman.us.ci' && u.pathname === '/api/user/login') { logins += 1; return jsonResponse({ success: true, data: { access_token: 'at-x' } }); }
      if (u.host === 'birdman.us.ci' && u.pathname === '/quest/site-login') {
        return new Response('', { status: c.status, headers: { 'Set-Cookie': c.cookie } });
      }
      if (u.host === 'cf-solver:3000' && u.pathname === '/solve') return Response.json({ token: '1.login' });
      if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return jsonResponse({ detail: 'Not Found' }, 404);
      throw new Error('unexpected ' + url);
    }, async () => {
      const result = await api.checkin(creds, solver, '2026-12-25');
      assert.equal(result.code, 'login', JSON.stringify(c));
      assert.equal(logins, 1);
      assert.equal(pageReads, 1, 'no retry when site-login did not yield a usable cookie');
    });
  }
});
