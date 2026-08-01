// Trailing-edge coalescer for event-driven work (WebSocket → invalidateQueries,
// toasts). A SIEM's realtime channels burst — an alert storm or a scanner
// hammering a honeypot can deliver tens of events per second, and refetching a
// 200-row list + firing a toast PER EVENT turns the page into a network and
// render storm exactly when the operator most needs it responsive. Calls within
// `waitMs` collapse into one trailing invocation that receives the number of
// events it absorbed.
export function coalesce(fn: (count: number) => void, waitMs: number): (() => void) & { cancel: () => void } {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let pending = 0;
  const run = () => {
    pending++;
    if (timer) return;
    timer = setTimeout(() => {
      timer = null;
      const n = pending;
      pending = 0;
      fn(n);
    }, waitMs);
  };
  run.cancel = () => {
    if (timer) clearTimeout(timer);
    timer = null;
    pending = 0;
  };
  return run;
}
