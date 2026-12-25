import test from 'node:test';
import assert from 'node:assert/strict';
import { __test as api } from '../index.mjs';
import { createRouting } from '../routing.mjs';

const account = { siteUrl: 'https://site.example', accessToken: 'fixture-management' };
function streamed(total, byte = 0x78) {
  let sent = 0, cancelled = false;
  const body = new ReadableStream({
    pull(controller) {
      const length = Math.min(4096, total - sent);
      if (!length) return controller.close();
      controller.enqueue(new Uint8Array(length).fill(byte));
      sent += length;
    },
    cancel() { cancelled = true; },
  });
  return { body, wasCancelled: () => cancelled, bytesSent: () => sent, total };
}

test('site management JSON stops and cancels a successful oversized body', async () => {
  const result = streamed(8 * 1024 * 1024);
  const saved = globalThis.fetch;
  globalThis.fetch = async () => new Response(result.body);
  try {
    await assert.rejects(api.siteJson(account, '/api/user/self'), /站点请求未完成/);
    assert.equal(result.wasCancelled(), true);
    assert.ok(result.bytesSent() < result.total);
  } finally { globalThis.fetch = saved; }
});

test('site management errors read at most 16 KiB and cancel the rest', async () => {
  const result = streamed(1024 * 1024);
  const saved = globalThis.fetch;
  globalThis.fetch = async () => new Response(result.body, { status: 502 });
  try {
    const response = await api.siteJson(account, '/api/user/self');
    assert.equal(response.raw.length, 16 * 1024);
    assert.equal(result.wasCancelled(), true);
  } finally { globalThis.fetch = saved; }
});

test('oversized catalogs with a valid prefix never become routable, even without a size header', async t => {
  const saved = globalThis.fetch;
  t.after(() => { globalThis.fetch = saved; });
  const auth = { uid: 'a', site: account, routable: true, key: 'fixture-model-key' };
  const routing = createRouting({ resolve: async a => a }, null, 'a');
  const payload = JSON.stringify({ data: ['obsolete'] });
  const list = () => routing.models({}, { auth });
  globalThis.fetch = async () => new Response(payload.padEnd(4 * 1024 * 1024 + 1));
  assert.deepEqual(await list(), {});
  globalThis.fetch = async () => new Response(payload, { headers: { 'content-length': '9000000' } });
  assert.deepEqual(await list(), {});
  globalThis.fetch = async () => new Response(JSON.stringify({ data: ['small'] }));
  assert.deepEqual(Object.keys(await list()), ['small']);
});

test('error catalogs are cancelled without parsing', async t => {
  const saved = globalThis.fetch;
  t.after(() => { globalThis.fetch = saved; });
  const result = streamed(1024 * 1024);
  globalThis.fetch = async () => new Response(result.body, { status: 503 });
  const auth = { uid: 'a', site: account, routable: true, key: 'fixture-model-key' };
  const routing = createRouting({ resolve: async a => a }, null, 'a');
  assert.deepEqual(await routing.models({}, { auth }), {});
  assert.equal(result.wasCancelled(), true);
});

test('a truncated error prefix is not a complete JSON document', async t => {
  const saved = globalThis.fetch;
  t.after(() => { globalThis.fetch = saved; });
  const prefix = JSON.stringify({ success: true }).padEnd(16 * 1024);
  globalThis.fetch = async () => new Response(prefix + 'not json', { status: 400 });
  assert.equal((await api.siteJson(account, '/api/user/self')).data, null);
});
