import os from "os";
import { createChildLogger } from "./logger";

const fwdLog = createChildLogger("ingest-forwarder");

// ── In-memory buffer for failed log forwarding ────────────────────────────────

const MAX_BUFFER = 50_000;
const logBufferByTenant = new Map<string, any[]>();
let retryInterval: NodeJS.Timeout | null = null;
let heartbeatInterval: NodeJS.Timeout | null = null;
let currentNodeId: string | null = null;
let currentEpsCounter = 0;
let epsForwardedCumulative = 0;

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

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10_000);

  try {
    const response = await fetch(`${managerUrl}/api/cluster/logs/forward`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-cluster-key": getClusterKey(),
      },
      body: JSON.stringify({ tenantId, logs }),
      signal: controller.signal,
    });

    clearTimeout(timeout);

    if (!response.ok) {
      const text = await response.text().catch(() => "");
      throw new Error(`Manager returned ${response.status}: ${text}`);
    }

    // Track EPS (per-interval counter and cumulative total)
    currentEpsCounter += logs.length;
    epsForwardedCumulative += logs.length;

    // If we had buffered logs for this tenant, clear them on success
    if (logBufferByTenant.has(tenantId)) {
      logBufferByTenant.delete(tenantId);
      fwdLog.info("Cleared log buffer after successful forward");
    }

    return { forwarded: logs.length };
  } catch (error: any) {
    clearTimeout(timeout);

    const message = error?.message ?? "Unknown error";
    fwdLog.error(`Failed to forward logs to manager, buffering: ${message}`);

    // Buffer logs per-tenant; cap to MAX_BUFFER, dropping oldest on overflow
    const incoming = logs;
    const buf = logBufferByTenant.get(tenantId) ?? [];
    buf.push(...incoming);
    logBufferByTenant.set(tenantId, buf.slice(-MAX_BUFFER));
    if (buf.length > MAX_BUFFER) {
      fwdLog.warn(`Buffer overflow for tenant ${tenantId}: capped at ${MAX_BUFFER}`);
    }

    // Start retry cycle if not already running
    if (!retryInterval) {
      retryInterval = setInterval(() => {
        if (logBufferByTenant.size === 0) return;
        for (const [tid, tenantBuf] of Array.from(logBufferByTenant.entries())) {
          if (tenantBuf.length === 0) { logBufferByTenant.delete(tid); continue; }
          fwdLog.info(`Retrying ${tenantBuf.length} buffered logs for tenant ${tid}`);
          const toRetry = tenantBuf.splice(0);
          forwardLogsToManager(toRetry, tid).then(result => {
            if (result.error) {
              // Put them back if still failing
              const existing = logBufferByTenant.get(tid) ?? [];
              existing.unshift(...toRetry.slice(0, MAX_BUFFER - existing.length));
              logBufferByTenant.set(tid, existing);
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
            const existing = logBufferByTenant.get(tid) ?? [];
            existing.unshift(...toRetry.slice(0, MAX_BUFFER - existing.length));
            logBufferByTenant.set(tid, existing);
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
  if (!shouldForwardLogs()) return;

  const managerUrl = getManagerUrl();
  if (!managerUrl) {
    fwdLog.warn("startHeartbeatCycle: EXSIEM_MANAGER_URL not set, skipping");
    return;
  }

  const nodeName = process.env.EXSIEM_NODE_NAME || os.hostname();
  const ipAddress = getLocalIpAddress();
  const port = Number(process.env.PORT ?? 5000);
  const clusterKey = getClusterKey();

  const registerOrHeartbeat = async () => {
    try {
      if (!currentNodeId) {
        // Register (or re-register) with the manager
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10_000);

        const response = await fetch(`${managerUrl}/api/cluster/nodes/register`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-cluster-key": clusterKey,
          },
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
          const data = (await response.json()) as { id: string };
          currentNodeId = data.id;
          fwdLog.info(`Registered with manager. nodeId=${currentNodeId}`);
        } else {
          fwdLog.warn(`Registration failed: HTTP ${response.status}`);
        }
      } else {
        // Send heartbeat
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 10_000);

        const response = await fetch(`${managerUrl}/api/cluster/nodes/heartbeat`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-cluster-key": clusterKey,
          },
          body: JSON.stringify({
            nodeId: currentNodeId,
            epsCurrent: currentEpsCounter,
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
          // Reset per-interval EPS counter after each heartbeat
          currentEpsCounter = 0;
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
