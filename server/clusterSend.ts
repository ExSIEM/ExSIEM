/**
 * Send a message from the cluster primary to a worker that may be dying.
 *
 * `worker.send()` on a worker whose IPC channel has just closed does NOT throw.
 * Without a callback, Node reports ERR_IPC_CHANNEL_CLOSED by emitting an
 * 'error' event on the worker on the next tick — and an 'error' event with no
 * listener is an uncaught exception. Every broadcast in cluster.ts was wrapped
 * in a try/catch around `w.send(msg)`, which catches nothing
 * of that: when a broadcast timer fired in the instant between a worker being
 * killed and its 'exit' reaching the primary, the PRIMARY died of the uncaught
 * error. No primary, no respawn: one killed worker took the whole node down
 * (seen as "Application Error Channel closed … at broadcastRateSync", then
 * nothing more from the node).
 *
 * Here the send is skipped when the worker is already known to be gone, and
 * always given a callback, so a channel that closes underneath it reports to
 * the callback instead of to nobody.
 */
import type { Worker } from "node:cluster";

/** Returns false when the worker was already gone; true when the send was handed to the channel. */
export function sendToWorker(worker: Worker | undefined | null, message: unknown): boolean {
  if (!worker) return false;
  try {
    if (worker.isDead() || !worker.isConnected()) return false;
    // The callback is what keeps a late channel error from becoming an event.
    worker.send(message as any, () => { /* the worker went away mid-send; its 'exit' handler deals with that */ });
    return true;
  } catch {
    return false;
  }
}

/**
 * Belt and braces: a worker 'error' event must never be the primary's
 * uncaught exception, whatever sent the message.
 */
export function absorbWorkerErrors(worker: Worker, onError?: (err: Error) => void): void {
  worker.on("error", (err: Error) => { try { onError?.(err); } catch { /* reporting must not throw either */ } });
}
