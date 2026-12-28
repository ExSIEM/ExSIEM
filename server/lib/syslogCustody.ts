/**
 * Has a listener taken what the syslog port received at start?
 *
 * The UDP port is opened by the first process of the node, before any listener
 * exists, and that process holds what arrives until a listener takes it
 * (server/syslogEarlyIntake.ts). With workers, the API worker can be answering
 * requests while the ingest worker is still starting — so the node said "ready"
 * while nothing was yet processing syslog. Since EXSIEM-SYSLOG-122-01 those
 * lines are on disk and are not lost by a stop; this makes the state itself
 * visible: readiness waits for custody, and detailed health shows the counts.
 *
 * Pure. tests/readiness-waits-for-the-syslog-listener.test.ts
 */
export interface EarlyIntakeView { open: boolean; waiting: number; unacknowledged: number; received?: number; handedOver?: number; overflow?: number; onDisk?: string; error?: string }

/** Why the node is not yet processing what its syslog port received — or null when a listener has it all. */
export function syslogCustodyPending(s: EarlyIntakeView | null | undefined): string | null {
  if (!s) return null;
  if (s.open) return "the syslog port is still held by the process that opened it — no listener has taken it yet";
  // Lines a listener HAS been given and has not yet acknowledged are being
  // processed; what is outstanding is their journal write, which detailed
  // health reports. Only lines nobody has been given keep the node not ready.
  const waiting = Number(s.waiting) || 0;
  if (waiting > 0) return `${waiting} early syslog line(s) have not been given to a listener yet`;
  return null;
}

/**
 * What a worker should conclude from the primary's last word on it. Until the
 * first word arrives the answer is not known: for the first `graceMs` of the
 * worker's life that is read as "not yet", afterwards as "nothing to wait for"
 * — a primary that never reports must not keep a node out of rotation for good.
 */
export function custodyFromPrimary(last: EarlyIntakeView | null, workerUptimeMs: number, graceMs = 30_000): string | null {
  if (last) return syslogCustodyPending(last);
  return workerUptimeMs < graceMs ? "waiting for the primary to say whether a listener has the syslog port" : null;
}
