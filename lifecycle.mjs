export function createHostRelistQueue(start, schedule = callback => setTimeout(callback, 2000)) {
  const pending = new Map();
  let scheduled = false;
  return (providerId, uid) => {
    pending.set(providerId, uid);
    if (scheduled) return false;
    scheduled = true;
    schedule(() => {
      scheduled = false;
      const batch = new Map(pending);
      pending.clear();
      start([...batch.keys()], batch);
    });
    return true;
  };
}
