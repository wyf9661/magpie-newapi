// Only management and catalog reads use these budgets. Inference responses
// (including SSE) are forwarded untouched, with their original backpressure.
const MANAGEMENT = 2 * 1024 * 1024;
const ERROR = 16 * 1024;
const CATALOG = 4 * 1024 * 1024;

function cancel(stream) {
  stream?.cancel().catch(() => {});
}

export async function readDocument(response, signal, catalog = false) {
  const limit = !response.ok ? ERROR : catalog ? CATALOG : MANAGEMENT;
  if ((catalog && !response.ok) || signal?.aborted ||
      (response.ok && Number(response.headers.get('content-length')) > limit)) {
    cancel(response.body);
    throw new Error('Response unavailable');
  }
  if (!response.body) return { raw: '', data: null };
  const reader = response.body.getReader();
  const abort = () => cancel(reader);
  signal?.addEventListener('abort', abort, { once: true });
  let raw = '', remaining = limit;
  const decoder = new TextDecoder();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      signal?.throwIfAborted();
      if (done) break;
      if (value.byteLength > remaining) {
        cancel(reader);
        if (response.ok) throw new Error('Response too large');
        // Keep a bounded diagnostic prefix, never parse it as a complete reply.
        return { raw: raw + decoder.decode(value.subarray(0, remaining)), data: null };
      }
      raw += decoder.decode(value, { stream: true });
      remaining -= value.byteLength;
    }
    raw += decoder.decode();
  } finally {
    signal?.removeEventListener('abort', abort);
    reader.releaseLock();
  }
  try { return { raw, data: JSON.parse(raw) }; }
  catch { return { raw, data: null }; }
}
