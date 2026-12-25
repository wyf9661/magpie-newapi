// One transport budget, independent caller deadlines. Eviction is synchronous:
// an abort handler may start another request before the old transport settles.
export function flight(timeoutMs, work, publish, discard) {
  const controller = new AbortController();
  const waiters = new Set();
  const timer = setTimeout(cancel, timeoutMs);
  let done = false;

  function settle(error, value) {
    if (done) return;
    done = true;
    clearTimeout(timer);
    if (error) discard();
    else publish(value);
    for (const finish of waiters) finish(error, value);
    waiters.clear();
  }
  function cancel() {
    if (done) return;
    settle(new DOMException('Aborted', 'AbortError'));
    controller.abort();
  }
  function wait(signal) {
    return new Promise((resolve, reject) => {
      const finish = (error, value) => {
        signal?.removeEventListener('abort', leave);
        if (error) reject(error);
        else resolve(value);
      };
      const leave = () => {
        waiters.delete(finish);
        finish(new DOMException('Aborted', 'AbortError'));
        if (!waiters.size) cancel();
      };
      if (signal?.aborted || done) return leave();
      signal?.addEventListener('abort', leave, { once: true });
      waiters.add(finish);
      if (waiters.size === 1) {
        work(controller.signal).then(value => settle(null, value), error => settle(error || new Error('Read failed')));
      }
    });
  }
  return { wait, cancel };
}
