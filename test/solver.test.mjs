import test from 'node:test';
import assert from 'node:assert/strict';
import { __test as api } from '../index.mjs';

const account = { providerId: 'sample', name: 'Sample', siteUrl: 'https://site.example', userId: '419', accessToken: 'management-token' };
const solver = { enabled: true, baseUrl: 'http://cf-solver:3000', apiKey: 'solver-key', timeoutSeconds: 30 };

function json(data, status = 200) { return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } }); }

function withFetch(fn, operation) {
  const original = globalThis.fetch;
  globalThis.fetch = fn;
  return Promise.resolve().then(operation).finally(() => { globalThis.fetch = original; });
}

test('Turnstile solver receives the check-in site as the page URL', async () => {
  const calls = [];
  const pinned = { ...account, checkinSite: 'https://checkin.example' };
  let solverBody = null;
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.host}${u.pathname}${u.search}`);
    if (u.host === 'checkin.example') {
      if (u.pathname === '/api/user/checkin' && method === 'GET') return json({ success: true, data: { stats: { checked_in_today: false } } });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && !u.search) return json({ success: false, message: 'Turnstile token 为空' });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && u.searchParams.get('turnstile')) {
        return json({ success: true, data: { quota_awarded: 2000 } });
      }
      if (u.pathname === '/api/status') return json({ success: true, data: { turnstile_site_key: '0x4AAAAAA' } });
    }
    if (u.host === 'cf-solver:3000') {
      if (u.pathname === '/solve') { solverBody = JSON.parse(String(opts.body)); return json({ token: '1.sync' }); }
      if (u.pathname === '/createTask') return json({ detail: 'Not Found' }, 404);
    }
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(pinned, solver, '2026-12-23');
    assert.equal(result.outcome, 'success');
    assert.equal(solverBody?.url, 'https://checkin.example/');
    assert.equal(calls.includes('GET site.example/api/user/checkin'), false);
  });
});

test('Turnstile refusal solves a token through GET /turnstile + /result and retries once', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.host}${u.pathname}${u.search}`);
    if (u.host === 'site.example') {
      if (u.pathname === '/api/user/checkin' && method === 'GET') return json({ success: true, data: { stats: { checked_in_today: false } } });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && !u.search) return json({ success: false, message: 'Turnstile token 为空' });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && u.searchParams.get('turnstile')) {
        return json({ success: true, data: { quota_awarded: 2000 } });
      }
      if (u.pathname === '/api/status') return json({ success: true, data: { turnstile_site_key: '0x4AAAAAA' } });
    }
    if (u.host === 'cf-solver:3000') {
      if (u.pathname === '/solve') return json({ detail: 'Not Found' }, 404);
      if (u.pathname === '/createTask') return json({ detail: 'Not Found' }, 404);
      if (u.pathname === '/turnstile') return json({ errorId: 0, taskId: 'task-1' });
      if (u.pathname === '/result') return json({ errorId: 0, status: 'ready', solution: { token: '1.abc' } });
    }
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(account, solver, '2026-12-23');
    assert.equal(result.outcome, 'success');
    assert.equal(result.rewardQuota, 2000);
    assert.ok(calls.some(c => c === 'POST site.example/api/user/checkin?turnstile=1.abc'));
  });
});

test('Turnstile refusal without a configured solver stays manual', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.pathname}`);
    if (u.pathname === '/api/user/checkin' && method === 'GET') return json({ success: true, data: { stats: { checked_in_today: false } } });
    if (u.pathname === '/api/user/checkin' && method === 'POST') return json({ success: false, message: 'Turnstile token 为空' });
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(account, { enabled: false, baseUrl: 'http://cf-solver:3000' }, '2026-12-23');
    assert.equal(result.outcome, 'captcha');
    assert.equal(result.code, 'verify');
    assert.deepEqual(calls.filter(c => c.startsWith('POST')), ['POST /api/user/checkin']);
  });
});

test('solver failure falls back to manual without a second POST', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.host}${u.pathname}${u.search}`);
    if (u.host === 'site.example') {
      if (u.pathname === '/api/user/checkin' && method === 'GET') return json({ success: true, data: { stats: { checked_in_today: false } } });
      if (u.pathname === '/api/user/checkin' && method === 'POST') return json({ success: false, message: 'Turnstile token 为空' });
      if (u.pathname === '/api/status') return json({ success: true, data: { turnstile_site_key: '0x4AAAAAA' } });
    }
    if (u.host === 'cf-solver:3000') {
      if (u.pathname === '/turnstile') return json({ errorId: 0, taskId: 'task-1' });
      if (u.pathname === '/result') return json({ errorId: 1, errorCode: 'ERROR_CAPTCHA_UNSOLVABLE' });
      return json({ detail: 'Not Found' }, 404);
    }
    throw new Error('unexpected ' + url);
  }, async () => {
    const result = await api.checkin(account, solver, '2026-12-23');
    assert.equal(result.outcome, 'captcha');
    assert.match(result.message, /求解失败/);
    assert.equal(calls.filter(c => c.startsWith('POST site.example/api/user/checkin')).length, 1);
  });
});

test('solver base URL accepts a docker service name over http and rejects a public http host', () => {
  assert.doesNotThrow(() => api.validateConfig({ accounts: [account], solver }));
  assert.doesNotThrow(() => api.validateConfig({ accounts: [account], solver: { ...solver, baseUrl: 'http://127.0.0.1:3000' } }));
  assert.throws(() => api.validateConfig({ accounts: [account], solver: { ...solver, baseUrl: 'http://example.com' } }));
  assert.doesNotThrow(() => api.validateConfig({ accounts: [account], solver: { ...solver, baseUrl: 'https://solver.example.com/' } }));
});

test('sync /solve lane returns a token without falling through', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.host}${u.pathname}${u.search}`);
    if (u.host === 'site.example') {
      if (u.pathname === '/api/user/checkin' && method === 'GET') return json({ success: true, data: { stats: { checked_in_today: false } } });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && !u.search) return json({ success: false, message: 'Turnstile token 为空' });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && u.searchParams.get('turnstile')) return json({ success: true, data: { quota_awarded: 7 } });
      if (u.pathname === '/api/status') return json({ success: true, data: { turnstile_site_key: '0x4AAAAAA' } });
    }
    if (u.host === 'cf-solver:3000') {
      if (u.pathname === '/solve') return json({ token: '1.sync' });
      if (u.pathname === '/createTask') return json({ detail: 'Not Found' }, 404);
    }
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(account, solver, '2026-12-23');
    assert.equal(result.outcome, 'success');
    assert.ok(calls.includes('POST site.example/api/user/checkin?turnstile=1.sync'));
    assert.ok(!calls.some(c => c.includes('/turnstile')));
  });
});

test('createTask + getTaskResult lane returns a token', async () => {
  const calls = [];
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    calls.push(`${method} ${u.host}${u.pathname}${u.search}`);
    if (u.host === 'site.example') {
      if (u.pathname === '/api/user/checkin' && method === 'GET') return json({ success: true, data: { stats: { checked_in_today: false } } });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && !u.search) return json({ success: false, message: 'Turnstile token 为空' });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && u.searchParams.get('turnstile')) return json({ success: true, data: { quota_awarded: 9 } });
      if (u.pathname === '/api/status') return json({ success: true, data: { turnstile_site_key: '0x4AAAAAA' } });
    }
    if (u.host === 'cf-solver:3000') {
      if (u.pathname === '/solve') return json({ detail: 'Not Found' }, 404);
      if (u.pathname === '/createTask') return json({ errorId: 0, taskId: 'cap-1' });
      if (u.pathname === '/getTaskResult') return json({ errorId: 0, status: 'ready', solution: { token: '1.async' } });
      if (u.pathname === '/turnstile') return json({ detail: 'Not Found' }, 404);
    }
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(account, solver, '2026-12-23');
    assert.equal(result.outcome, 'success');
    assert.equal(result.rewardQuota, 9);
    assert.ok(calls.some(c => c === 'POST site.example/api/user/checkin?turnstile=1.async'));
    assert.ok(!calls.includes('GET cf-solver:3000/turnstile'));
  });
});

test('failed Turnstile retry keeps the real status classification', async () => {
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    if (u.host === 'site.example') {
      if (u.pathname === '/api/user/checkin' && method === 'GET') return json({ success: true, data: { stats: { checked_in_today: false } } });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && !u.search) return json({ success: false, message: 'Turnstile token 为空' });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && u.searchParams.get('turnstile')) return json({ success: false, message: 'unauthorized' }, 401);
      if (u.pathname === '/api/status') return json({ success: true, data: { turnstile_site_key: '0x4AAAAAA' } });
    }
    if (u.host === 'cf-solver:3000') {
      if (u.pathname === '/turnstile') return json({ errorId: 0, taskId: 'task-1' });
      if (u.pathname === '/result') return json({ errorId: 0, status: 'ready', solution: { token: '1.abc' } });
      return json({ detail: 'Not Found' }, 404);
    }
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(account, solver, '2026-12-23');
    assert.equal(result.outcome, 'error');
    assert.equal(result.code, 'login');
  });
});

test('solver HTTP failure reports a safe stage and status without echoing response bodies', async () => {
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    if (u.host === 'site.example') {
      if (u.pathname === '/api/user/checkin' && method === 'GET') return json({ success: true, data: { stats: { checked_in_today: false } } });
      if (u.pathname === '/api/user/checkin' && method === 'POST') return json({ success: false, message: 'Turnstile token 为空' });
      if (u.pathname === '/api/status') return json({ success: true, data: { turnstile_site_key: '0x4AAAAAA' } });
    }
    if (u.host === 'cf-solver:3000') {
      if (u.pathname === '/solve') return json({ detail: 'private solver response body' }, 503);
      if (u.pathname === '/createTask' || u.pathname === '/turnstile') return json({ detail: 'private fallback response body' }, 404);
    }
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(account, solver, '2026-12-23');
    assert.equal(result.outcome, 'captcha');
    assert.equal(result.code, 'solver-http');
    assert.match(result.message, /\/solve.*503/);
    assert.doesNotMatch(result.message, /private|solver-key|0x4AAAAAA/);
  });
});

test('site rejection after a solver token is classified separately from solver outage', async () => {
  await withFetch(async (url, opts = {}) => {
    const u = new URL(url);
    const method = opts.method ?? 'GET';
    if (u.host === 'site.example') {
      if (u.pathname === '/api/user/checkin' && method === 'GET') return json({ success: true, data: { stats: { checked_in_today: false } } });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && !u.search) return json({ success: false, message: 'Turnstile token 为空' });
      if (u.pathname === '/api/user/checkin' && method === 'POST' && u.search) return json({ success: false, message: 'Turnstile token 校验失败' });
      if (u.pathname === '/api/status') return json({ success: true, data: { turnstile_site_key: '0x4AAAAAA' } });
    }
    if (u.host === 'cf-solver:3000' && u.pathname === '/solve') return json({ token: 'fixture-solved-token' });
    if (u.host === 'cf-solver:3000' && u.pathname === '/createTask') return json({ detail: 'Not Found' }, 404);
    throw new Error('unexpected ' + method + ' ' + url);
  }, async () => {
    const result = await api.checkin(account, solver, '2026-12-23');
    assert.equal(result.outcome, 'captcha');
    assert.equal(result.code, 'site-rejected');
    assert.match(result.message, /站点拒绝了求解结果/);
    assert.doesNotMatch(result.message, /fixture-solved-token|solver-key/);
  });
});

test('empty solver apiKey is accepted for unauthenticated self-hosted solvers', () => {
  assert.doesNotThrow(() => api.validateConfig({ accounts: [account], solver: { enabled: true, baseUrl: 'http://cf-solver:3000', apiKey: '' } }));
  assert.doesNotThrow(() => api.validateConfig({ accounts: [account], solver: { enabled: true, baseUrl: 'http://cf-solver:3000', apiKey: null } }));
  assert.throws(() => api.validateConfig({ accounts: [account], solver: { enabled: true, baseUrl: 'http://cf-solver:3000', apiKey: 'bad key' } }));
});
