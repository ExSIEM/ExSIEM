import os from "os";
import fs from "fs";
import path from "path";
import { createChildLogger } from "./logger";
import { workerId } from "./cluster";
import { clusterFetch } from "./lib/clusterTls";

const fwdLog = createChildLogger("ingest-forwarder");

// ── In-memory buffer for failed log forwarding ────────────────────────────────

const MAX_BUFFER = 50_000;
// Max logs sent per forward request. A full-buffer flush (up to MAX_BUFFER) in
// one request would blow the manager's 10MB body cap and its per-statement bind
// limit, so a backlog could never drain. Bounded chunks drain over several ticks.
const MAX_FORWARD_CHUNK = 5_000;
const logBufferByTenant = new Map<string, any[]>();
let retryInterval: NodeJS.Timeout | null = null;
let heartbeatInterval: NodeJS.Timeout | null = null;

// Events discarded because the in-memory forward buffer was full. On an INGEST
// node this is the only place valid security logs are lost, and it was visible
// only as a log line: the node-wide SLO series `exsiem_ingest_dropped_total`
// (documented "target: 0 — valid security logs are never dropped") is fed by the
// batchLogWriter, which an ingest node does not use. So a node that could not
// reach its manager silently shed telemetry while the metric that exists to prove
// zero-drop kept reporting 0. Counted here and exported so the loss is alertable.
let forwardBufferDropped = 0;

/** Valid logs discarded by forward-buffer overflow on this worker. */
export function getForwardBufferDropped(): number {
  return forwardBufferDropped;
}

function noteForwardDrop(tid: string, n: number, why: string): void {
  if (n <= 0) return;
  forwardBufferDropped += n;
  fwdLog.warn(`${why} for tenant ${tid}: dropped ${n} logs (forward-buffer total ${forwardBufferDropped})`);
}

// Re-buffer logs whose forward to the manager failed, prepending them ahead of
// anything that arrived during the attempt. Clamps available room to >= 0 so a
// full buffer drops (and counts) the overflow instead of silently discarding the
// entire retry batch via a negative slice length; uses concat rather than
// unshift(...spread) to avoid a stack overflow on large batches.
function requeueFailed(tid: string, toRetry: any[]): void {
  const existing = logBufferByTenant.get(tid) ?? [];
  const room = Math.max(0, MAX_BUFFER - existing.length);
  const keep = toRetry.slice(0, room);
  noteForwardDrop(tid, toRetry.length - keep.length, "Forward buffer full");
  logBufferByTenant.set(tid, keep.concat(existing));
}
let currentNodeId: string | null = null;
// Per-node secret returned by /api/cluster/nodes/register. Required by
// /api/cluster/logs/forward and /api/cluster/nodes/heartbeat — the manager
// now binds the registered node's tenantId to the forwarded logs and
// rejects requests that don't present a matching secret (PRs #5, #10).
let currentNodeSecret: string | null = null;

// ── Durable node identity ─────────────────────────────────────────────────────
// currentNodeId/currentNodeSecret used to live ONLY in process memory, which made
// every restart a permanent authentication loss: the manager deliberately discloses
// a node's secret only to a caller that can already prove ownership by presenting
// it (so CLUSTER_KEY alone can't hijack a node), and the enrollment token that
// would otherwise re-bind the node is single-use and already spent. The restarted
// forwarder therefore had no secret, could not obtain one, and every forward/
// heartbeat 403'd — its share of ingested logs buffered to 50k and then spilled
// over the side. Persisting the pair (0600, per worker) closes that loop: the node
// comes back, presents its secret, and the manager re-confirms it.
const NODE_STATE_DIR = (process.env.EXSIEM_NODE_STATE_DIR ?? "").trim()
  || path.join(process.cwd(), ".cluster-node");

function nodeStateFile(nodeName: string): string {
  // Keyed by HOST, not by worker: the `-wN` suffix is stripped so every worker of
  // one host reads and writes the SAME credential. That is what lets a host consume
  // exactly ONE single-use enrollment token no matter how many workers it starts —
  // the first worker to enroll persists the identity and the rest adopt it, instead
  // of each racing for a token that can only be spent once. Sanitized rather than
  // trusted as a path component.
  const hostKey = String(nodeName ?? "").replace(/-w\d+$/, "");
  return path.join(NODE_STATE_DIR, `${hostKey.replace(/[^A-Za-z0-9._-]/g, "_")}.json`);
}

/** Load a previously-persisted (nodeId, nodeSecret) for this worker, if any. */
function loadNodeIdentity(nodeName: string): void {
  try {
    const raw = fs.readFileSync(nodeStateFile(nodeName), "utf8");
    const st = JSON.parse(raw);
    if (typeof st?.nodeId === "string" && typeof st?.nodeSecret === "string" && st.nodeId && st.nodeSecret) {
      currentNodeId = st.nodeId;
      currentNodeSecret = st.nodeSecret;
      fwdLog.info(`Restored cluster node identity for ${nodeName} from durable state`);
    }
  } catch {
    // No prior state (first boot) or unreadable — fall through to enrollment.
  }
}

/** Persist this worker's node identity 0600 so a restart can re-authenticate. */
function saveNodeIdentity(nodeName: string): void {
  if (!currentNodeId || !currentNodeSecret) return;
  try {
    fs.mkdirSync(NODE_STATE_DIR, { recursive: true, mode: 0o700 });
    // Write-then-rename so a crash mid-write can't leave a truncated credential.
    const file = nodeStateFile(nodeName);
    const tmp = `${file}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({ nodeId: currentNodeId, nodeSecret: currentNodeSecret, nodeName }), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } catch (e: any) {
    fwdLog.warn(`Could not persist cluster node identity (restart will require re-enrollment): ${e?.message ?? String(e)}`);
  }
}

let currentEpsCounter = 0;
let epsForwardedCumulative = 0;
// Wall-clock of the last EPS-counter reset, so the heartbeat can report a true
// per-SECOND rate (counter / elapsed seconds) rather than the raw window sum.
let lastEpsResetAt = Date.now();

// ── Helpers ───────────────────────────────────────────────────────────────────

function getLocalIpAddress(): string {
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    const addresses = ifaces[name];
    if (!addresses) continue;
    for (const addr of addresses) {
      if (addr.family === "IPv4" && !addr.internal) {
        return addr.address;
      }
    }
  }
  return "127.0.0.1";
}

function getManagerUrl(): string {
  return (process.env.EXSIEM_MANAGER_URL ?? "").replace(/\/$/, "");
}

function getClusterKey(): string {
  return process.env.CLUSTER_KEY ?? "";
}

// ── Public API ────────────────────────────────────────────────────────────────

/**
 * Returns true when this node is running in ingest mode and should forward logs
 * to the manager instead of persisting them locally.
 */
export function shouldForwardLogs(): boolean {
  return process.env.EXSIEM_MODE === "ingest";
}

/**
 * Forward a batch of logs to the manager node.
 * On failure, buffers logs in memory and retries every 30 seconds.
 */
export async function forwardLogsToManager(
  logs: any[],
  tenantId: string
): Promise<{ forwarded: number; error?: string }> {
  const managerUrl = getManagerUrl();
  if (!managerUrl) {
    return { forwarded: 0, error: "EXSIEM_MANAGER_URL not configured" };
  }

  // Both the per-node secret AND a registered node ID are required by the
  // manager (PR #5). If we somehow have neither, buffer the logs and let
  // the next heartbeat cycle register us — they'll be replayed then.
  if (!currentNodeId || !currentNodeSecret) {
    // Concat instead of `buf.push(...logs)` — push-spread stack-overflows
    // once logs is in the ~100 k range, which a single forwarded batch
    // absolutely can reach during a write-amplification spike.
    const buf = logBufferByTenant.get(tenantId) ?? [];
    const next = buf.concat(logs);
    // slice(-MAX_BUFFER) keeps the newest and silently discards the oldest —
    // count what it sheds (this is the not-yet-registered path, i.e. exactly the
    // enrollment outage EX25-001 described).
    noteForwardDrop(tenantId, next.length - MAX_BUFFER, "Forward buffer overflow (unregistered)");
    logBufferByTenant.set(tenantId, next.slice(-MAX_BUFFER));
    return { forwarded: 0, error: "not yet registered with manager — buffered" };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);

  try {
    // tenantId in the body is informational only — the manager uses the
    // tenantId bound to the registered node row. We still pass it so
    // older managers (pre-PR #5) accept the request.
    const response = await clusterFetch(`${managerUrl}/api/cluster/logs/forward`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-cluster-key": getClusterKey(),
        "x-node-id": currentNodeId,
        "x-node-secret": currentNodeSecret,
      },
      body: JSON.stringify({ tenantId, logs }),
      signal: controller.signal,
    });

    clearTimeout(timeout);

    if (response.status === 401) {
      // Manager rotated our secret (or wiped its node table). Force a
      // re-register on the next heartbeat cycle and buffer this batch.
      fwdLog.warn("forward 401 — manager doesn't recognize our node secret; re-registering");
      currentNodeId = null;
      currentNodeSecret = null;
    }

    if (!response.ok) {
      const text = await response.text().catch(() => "");
      throw new Error(`Manager returned ${response.status}: ${text}`);
    }

    // Track EPS (per-interval counter and cumulative total)
    currentEpsCounter += logs.length;
    epsForwardedCumulative += logs.length;

    // Only drop the buffer entry when it is EMPTY. Forwarding a fresh batch
    // successfully says nothing about the buffered backlog from earlier
    // failures — deleting it here would discard never-forwarded logs that the
    // retry interval would otherwise replay.
    if ((logBufferByTenant.get(tenantId)?.length ?? 0) === 0) {
      logBufferByTenant.delete(tenantId);
    }

    return { forwarded: logs.length };
  } catch (error: any) {
    clearTimeout(timeout);

    const message = error?.message ?? "Unknown error";
    fwdLog.error(`Failed to forward logs to manager, buffering: ${message}`);

    // Buffer logs per-tenant; cap to MAX_BUFFER, dropping oldest on overflow.
    // Concat instead of push-spread for the same stack-overflow reason as
    // the not-yet-registered path above.
    const incoming = logs;
    const buf = logBufferByTenant.get(tenantId) ?? [];
    const next = buf.concat(incoming);
    // noteForwardDrop already logs the overflow (with the running total), so the
    // separate warn that used to sit here would double-report the same event.
    noteForwardDrop(tenantId, next.length - MAX_BUFFER, "Forward buffer overflow");
    logBufferByTenant.set(tenantId, next.slice(-MAX_BUFFER));

    // Start retry cycle if not already running
    if (!retryInterval) {
      retryInterval = setInterval(() => {
        if (logBufferByTenant.size === 0) return;
        for (const [tid, tenantBuf] of Array.from(logBufferByTenant.entries())) {
          if (tenantBuf.length === 0) { logBufferByTenant.delete(tid); continue; }
          fwdLog.info(`Retrying ${Math.min(tenantBuf.length, MAX_FORWARD_CHUNK)} of ${tenantBuf.length} buffered logs for tenant ${tid}`);
          const toRetry = tenantBuf.splice(0, MAX_FORWARD_CHUNK);
          forwardLogsToManager(toRetry, tid).then(result => {
            if (result.error) {
              // Do NOT requeue here: forwardLogsToManager already re-buffered
              // toRetry in its own catch on failure. Calling requeueFailed too
              // prepended a SECOND copy, roughly doubling the buffer every
              // failed cycle and replaying duplicate events to the manager on
              // recovery. (The .catch below still requeues, for the case where
              // the promise itself rejects and no self-buffering happened.)
            } else {
              if (result.forwarded > 0 && (logBufferByTenant.get(tid)?.length ?? 0) === 0) {
                logBufferByTenant.delete(tid);
              }
              if (logBufferByTenant.size === 0) {
                clearInterval(retryInterval!);
                retryInterval = null;
              }
            }
          }).catch(e => {
            fwdLog.error(`Retry forwarding error: ${(e as any)?.message ?? String((e as any))}`, { stack: (e as any)?.stack });
            requeueFailed(tid, toRetry);
          });
        }
      }, 30_000);
      retryInterval.unref();
    }

    return { forwarded: 0, error: message };
  }
}

/**
 * Start the heartbeat/registration cycle for ingest nodes.
 * Calls register on first run, then switches to heartbeat every 30 seconds.
 */
export function startHeartbeatCycle(): void {
  // Double-start guard: a second call would orphan the prior interval —
  // stopHeartbeatCycle can only clear the most-recent handle.
  if (heartbeatInterval) return;
  if (!shouldForwardLogs()) return;

  const managerUrl = getManagerUrl();
  if (!managerUrl) {
    fwdLog.warn("startHeartbeatCycle: EXSIEM_MANAGER_URL not set, skipping");
    return;
  }

  // Per-worker identity: startHeartbeatCycle() runs in EVERY cluster worker, and
  // all workers receive syslog via SO_REUSEPORT, so all of them must forward.
  // With a shared (hostname, ip) identity only ONE worker won the registration
  // INSERT and got a secret; the others got no secret, could never forward, and
  // silently dropped their share of ingested logs. Append the stable worker slot
  // so each worker registers as its own node and gets its own secret.
  const baseNodeName = process.env.EXSIEM_NODE_NAME || os.hostname();
  const nodeName = `${baseNodeName}-w${workerId()}`;
  // Recover this worker's durable identity BEFORE the first register, so a restart
  // presents its existing secret (the manager only re-confirms a secret to a caller
  // that can already prove ownership) instead of enrolling from scratch against an
  // already-spent single-use token.
  loadNodeIdentity(nodeName);
  const ipAddress = getLocalIpAddress();
  const port = Number(process.env.PORT ?? 5000);
  const clusterKey = getClusterKey();

  const registerOrHeartbeat = async () => {
    try {
      if (!currentNodeId) {
        // Re-check the durable state before every enrollment attempt. On a cold
        // first boot all workers start at once with no state file, so they race for
        // the single-use token: exactly one wins and persists the identity, and the
        // losers land here again on the next tick and ADOPT it rather than retrying
        // a token that can never be spent twice. Without this re-read, the losing
        // workers stayed unregistered forever, their forwards 403'd, and their share
        // of ingest filled the 50k buffer and then spilled over the side — which is
        // the telemetry loss EX25-001 measured.
        loadNodeIdentity(nodeName);
      }
      if (!currentNodeId) {
        // Register (or re-register) with the manager
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10_000);

        // Present our existing secret (when we have one) so the manager
        // can recognize us as the legitimate owner and re-confirm the
        // secret in the response. Without this, a restarted forwarder
        // would call register, the manager would withhold the secret
        // (hardening pass — manager only discloses secrets to provable
        // owners), and we'd be stuck with no way to heartbeat. The
        // header is omitted on first-time registration when we don't
        // have a secret yet, which is exactly when the manager will
        // create a new row and disclose the freshly-minted secret.
        const registerHeaders: Record<string, string> = {
          "Content-Type": "application/json",
          "x-cluster-key": clusterKey,
        };
        if (currentNodeSecret) registerHeaders["x-node-secret"] = currentNodeSecret;
        // EX-001/EX-002: present the superadmin-issued enrollment token so the
        // manager can derive this node's tenant binding from authority-issued
        // state (not caller-asserted data). Set by the installer into the ingest
        // .env. Only needed on first registration (before we have a node id).
        const enrollmentToken = (process.env.EXSIEM_ENROLLMENT_TOKEN ?? "").trim();
        if (enrollmentToken) registerHeaders["x-enrollment-token"] = enrollmentToken;

        const response = await clusterFetch(`${managerUrl}/api/cluster/nodes/register`, {
          method: "POST",
          headers: registerHeaders,
          body: JSON.stringify({
            nodeName,
            nodeType: "ingest",
            ipAddress,
            port,
            version: "1.0.0",
          }),
          signal: controller.signal,
        });

        clearTimeout(timeout);

        if (response.ok) {
          const data = (await response.json()) as { id: string; nodeSecret?: string };
          currentNodeId = data.id;
          // PR #5 added nodeSecret. Older managers may not return it —
          // forwards will fail with 401 until manager is upgraded, but
          // registration still completes so heartbeats can populate
          // the cluster_nodes table for the UI.
          if (data.nodeSecret) currentNodeSecret = data.nodeSecret;
          // Persist immediately: this is the only moment the manager will hand
          // this secret over, so losing it here is what made a restart terminal.
          saveNodeIdentity(nodeName);
          fwdLog.info(`Registered with manager. nodeId=${currentNodeId} secret=${currentNodeSecret ? 'yes' : 'no'}`);
        } else {
          fwdLog.warn(`Registration failed: HTTP ${response.status}`);
        }
      } else {
        // Send heartbeat. Include per-node auth headers when we have them
        // so the manager can attribute metric updates to a specific node
        // (PR #10 made heartbeat respect x-node-id + x-node-secret).
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10_000);

        const heartbeatHeaders: Record<string, string> = {
          "Content-Type": "application/json",
          "x-cluster-key": clusterKey,
        };
        if (currentNodeId && currentNodeSecret) {
          heartbeatHeaders["x-node-id"] = currentNodeId;
          heartbeatHeaders["x-node-secret"] = currentNodeSecret;
        }
        const response = await clusterFetch(`${managerUrl}/api/cluster/nodes/heartbeat`, {
          method: "POST",
          headers: heartbeatHeaders,
          body: JSON.stringify({
            nodeId: currentNodeId,
            // epsCurrent is events per SECOND. currentEpsCounter is the raw count
            // accumulated since the last reset (~30s heartbeat window, longer if
            // heartbeats were failing), so it MUST be divided by the real elapsed
            // seconds — sending the raw sum reported a 30s total as a per-second
            // rate, inflating the fleet's "Total EPS" (SUM(eps_current)) ~30×.
            epsCurrent: Math.round(currentEpsCounter / Math.max(1, (Date.now() - lastEpsResetAt) / 1000)),
            epsForwardedTotal: epsForwardedCumulative,
          }),
          signal: controller.signal,
        });

        clearTimeout(timeout);

        if (!response.ok) {
          fwdLog.warn(`Heartbeat failed: HTTP ${response.status}, will re-register next cycle`);
          // Force re-registration next cycle
          currentNodeId = null;
        } else {
          // Reset per-interval EPS counter after each heartbeat, and stamp the
          // reset time so the next heartbeat's rate divides by the true window.
          currentEpsCounter = 0;
          lastEpsResetAt = Date.now();
        }
      }
    } catch (error: any) {
      fwdLog.error(`Heartbeat/register error: ${error?.message ?? String(error)}`, { stack: error?.stack });
      // Force re-registration on next cycle if we lost contact
      currentNodeId = null;
    }
  };

  // Run immediately, then every 30 seconds
  registerOrHeartbeat().catch((err) =>
    fwdLog.error(`Initial registration error: ${err?.message ?? String(err)}`, { stack: err?.stack })
  );

  heartbeatInterval = setInterval(registerOrHeartbeat, 30_000);
  heartbeatInterval.unref();
  fwdLog.info(`Heartbeat cycle started (30s interval) — node: ${nodeName} @ ${ipAddress}:${port}`);
}

/**
 * Stop all background intervals (retry + heartbeat) for graceful shutdown.
 */
export function stopIngestForwarder(): void {
  if (retryInterval) { clearInterval(retryInterval); retryInterval = null; }
  if (heartbeatInterval) { clearInterval(heartbeatInterval); heartbeatInterval = null; }
}
