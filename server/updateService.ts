import type { Express } from "express";
import { EventEmitter } from "events";
import { spawn } from "child_process";
import { clusterCidrAllows } from "./lib/ssrfGuard";
import { clusterFetch, clusterScheme, enforceClusterTransport, enforceClusterTlsOnly, clusterMtlsSatisfied, type ClusterResponse } from "./lib/clusterTls";
import { timingSafeEqual } from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { isAuthenticated } from "./auth";
import { apiLimiter } from "./security";
import { requireAdmin, requireSuperAdmin, effectiveRoleFor } from "./rbac";
import { requirePlatformSession, refusedForApiKey } from "./middleware/interactiveSession";
import { withSseSessionCheck, platformSseAuth } from "./liveLogBus";
import { storage } from "./storage";
import { DEFAULT_TENANT_ID } from "@shared/schema";
import { createChildLogger } from "./logger";
import {
  LATEST_MANIFEST, NOT_PUBLISHED_NOTE, PRIVATE_BETA_UPDATE_NOTE, RELEASE_DOWNLOADS_OFF_NOTE,
  parseLatestManifest, releaseDownloadsEnabled, releaseFileUrl,
} from "./lib/releaseDownloads";

const log = createChildLogger("update-service");

// ── Types ─────────────────────────────────────────────────────────────────────

interface UpdateStatus {
  currentVersion: string;
  latestVersion: string | null;
  updateAvailable: boolean;
  releaseNotes: string | null;
  releaseUrl: string | null;
  checkedAt: string;
  channel: "stable" | "unknown";
  /** Why no release was checked, in words for the Update Center. */
  note?: string;
}

interface ClusterUpdateResult {
  success: boolean;
  nodes: Array<{
    nodeId: string;
    nodeName: string;
    nodeType: string;
    success: boolean;
    skipped?: boolean;
    error?: string;
  }>;
}

// Build a URL host segment that is valid for an IPv6 literal. Node's URL/fetch
// rejects `http://2001:db8::1:5000/...` (ERR_INVALID_URL) — an IPv6 host MUST be
// bracketed: `http://[2001:db8::1]:5000/...`. IPv4 and hostnames pass through
// unchanged; an already-bracketed literal is left as-is.
function hostForUrl(ip: string): string {
  const h = (ip ?? "").trim();
  if (h.startsWith("[") && h.endsWith("]")) return h;
  // Unbracketed IPv6 literal = contains ':' and is not an IPv4:port (no dots).
  if (h.includes(":") && !h.includes(".")) return `[${h}]`;
  return h;
}

// ── Module-level state ────────────────────────────────────────────────────────

let cachedUpdateStatus: UpdateStatus | null = null;
const updateEmitter = new EventEmitter();
updateEmitter.setMaxListeners(50);

// ── Helper: read current version ──────────────────────────────────────────────

function readCurrentVersion(): string {
  const candidates: string[] = [];

  if (process.env.INSTALL_DIR) {
    candidates.push(path.join(process.env.INSTALL_DIR, "VERSION"));
  }
  candidates.push(path.join(process.cwd(), "VERSION"));

  for (const candidate of candidates) {
    try {
      const content = fs.readFileSync(candidate, "utf8").trim();
      if (content) return content;
    } catch {
      // try next
    }
  }

  return "unknown";
}

// ── Helper: semver comparison ─────────────────────────────────────────────────

function isNewerVersion(latest: string, current: string): boolean {
  const parseParts = (v: string): number[] =>
    v
      .replace(/^v/, "")
      .split(".")
      .map((p) => parseInt(p, 10) || 0);

  const latestParts = parseParts(latest);
  const currentParts = parseParts(current);
  const len = Math.max(latestParts.length, currentParts.length);

  for (let i = 0; i < len; i++) {
    const l = latestParts[i] ?? 0;
    const c = currentParts[i] ?? 0;
    if (l > c) return true;
    if (l < c) return false;
  }
  return false;
}

// ── checkForUpdates ───────────────────────────────────────────────────────────

export async function checkForUpdates(): Promise<UpdateStatus> {
  const currentVersion = readCurrentVersion();
  const checkedAt = new Date().toISOString();

  // Air-gapped / offline installs configure EXSIEM_OFFLINE=true. Skip the
  // outbound version check entirely so install logs don't fill with
  // "Failed to check for updates: fetch failed" once per cycle.
  if (process.env.EXSIEM_OFFLINE === "true") {
    return {
      currentVersion,
      latestVersion: null,
      updateAvailable: false,
      checkedAt,
      releaseNotes: null,
      releaseUrl: null,
      channel: "unknown",
    };
  }

  // Nothing is asked of GitHub when this server has release downloads off.
  if (!releaseDownloadsEnabled()) {
    const status: UpdateStatus = {
      currentVersion, latestVersion: null, updateAvailable: false, checkedAt,
      releaseNotes: null, releaseUrl: null, channel: "unknown", note: RELEASE_DOWNLOADS_OFF_NOTE,
    };
    cachedUpdateStatus = status;
    return status;
  }

  let latestVersion: string | null = null;
  let releaseNotes: string | null = null;
  let releaseUrl: string | null = null;
  let updateAvailable = false;
  let note: string | undefined;

  // From the PUBLIC release repository's newest release — never ExSIEM's own
  // repository, which is private during the beta and answered this check a
  // 404 every six hours (shared/brand.ts). A plain file download, not the
  // releases API, so a fleet behind one address shares no API rate limit.
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);

    let response: Response;
    try {
      response = await fetch(releaseFileUrl(LATEST_MANIFEST), {
        signal: controller.signal,
        headers: { "User-Agent": "ExSIEM-UpdateChecker/3.0" },
      });
    } finally {
      clearTimeout(timer);
    }

    if (response.status === 404) {
      // Not a fault: nothing has been published yet. Said, not logged as one.
      note = NOT_PUBLISHED_NOTE;
    } else if (!response.ok) {
      log.warn(`The public release repository answered ${response.status} for ${LATEST_MANIFEST}`);
    } else {
      const manifest = parseLatestManifest(await response.text());
      if (!manifest) {
        log.warn(`${LATEST_MANIFEST} on the public release repository is not a version manifest — ignored`);
      } else {
        latestVersion = manifest.version;
        releaseNotes = manifest.notes ?? null;
        releaseUrl = manifest.releaseUrl ?? null;
        updateAvailable = currentVersion !== "unknown" && isNewerVersion(latestVersion, currentVersion);
        // The check can see a newer version; fetching it still needs the
        // source, which is private during the beta.
        if (updateAvailable) note = PRIVATE_BETA_UPDATE_NOTE;
      }
    }
  } catch (err: any) {
    log.warn(`Failed to check for updates: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }

  const status: UpdateStatus = {
    currentVersion,
    latestVersion,
    updateAvailable,
    releaseNotes,
    releaseUrl,
    checkedAt,
    channel: latestVersion ? "stable" : "unknown",
    ...(note ? { note } : {}),
  };

  cachedUpdateStatus = status;
  return status;
}

// ── triggerSelfUpdate ─────────────────────────────────────────────────────────

const UPDATE_PATH_UNIT = "/etc/systemd/system/exsiem-update.path";
const UPDATE_MARKER = "/var/lib/exsiem/update.request";
const UPDATE_LOG = "/var/log/exsiem-installer/update.log";
const UPDATE_WAIT_MS = 30 * 60 * 1000;

async function triggerViaPathUnit(onProgress: (line: string) => void): Promise<{ success: boolean; error?: string }> {
  let offset = 0;
  try { offset = fs.statSync(UPDATE_LOG).size; } catch { /* log may not exist yet */ }
  try {
    fs.writeFileSync(UPDATE_MARKER, `${new Date().toISOString()}\n`, { mode: 0o600 });
  } catch (e: any) {
    return { success: false, error: `Could not request the update (write ${UPDATE_MARKER}): ${e?.message ?? String(e)}` };
  }
  onProgress("Update requested; the root helper (exsiem-update.service) is running it. Output follows.");
  const started = Date.now();
  let carry = "";
  return new Promise((resolve) => {
    const timer = setInterval(() => {
      try {
        const st = fs.statSync(UPDATE_LOG);
        if (st.size < offset) offset = 0; // rotated
        if (st.size > offset) {
          const fd = fs.openSync(UPDATE_LOG, "r");
          const buf = Buffer.alloc(st.size - offset);
          fs.readSync(fd, buf, 0, buf.length, offset);
          fs.closeSync(fd);
          offset = st.size;
          const lines = (carry + buf.toString("utf8")).split("\n");
          carry = lines.pop() ?? "";
          for (const line of lines) {
            const t = line.trimEnd();
            if (!t) continue;
            onProgress(t);
            const m = /^\[UPDATE\] EXIT (\d+)/.exec(t);
            if (m) {
              clearInterval(timer);
              const code = Number(m[1]);
              // The helper restarts exsiem.service itself; this process is replaced.
              resolve(code === 0 ? { success: true } : { success: false, error: `Update helper exited with code ${code}` });
              return;
            }
          }
        }
      } catch { /* unreadable this tick */ }
      if (Date.now() - started > UPDATE_WAIT_MS) {
        clearInterval(timer);
        resolve({ success: false, error: "Timed out waiting for the update helper; check /var/log/exsiem-installer/update.log" });
      }
    }, 1000);
    timer.unref?.();
  });
}

export async function triggerSelfUpdate(opts?: {
  onProgress?: (line: string) => void;
}): Promise<{ success: boolean; error?: string }> {
  const onProgress = opts?.onProgress ?? (() => {});

  // Find the update script
  const scriptCandidates = [
    "/usr/local/bin/exsiem-update",
    "/opt/exsiem/exsiem-update.sh",
  ];

  let resolvedScript: string | null = null;
  for (const candidate of scriptCandidates) {
    if (fs.existsSync(candidate)) {
      resolvedScript = candidate;
      break;
    }
  }

  // Installer deployments: the service runs under NoNewPrivileges, so the root
  // helper cannot be spawned (or sudo'd) from here — it exits 1 immediately.
  // install.sh installs a root-owned path unit that runs the helper when this
  // marker appears; progress is read back from the log the unit appends to.
  if (fs.existsSync(UPDATE_PATH_UNIT)) {
    return triggerViaPathUnit(onProgress);
  }

  let spawnArgs: [string, string[]] ;
  if (resolvedScript) {
    spawnArgs = ["bash", [resolvedScript]];
    onProgress(`Using update script: ${resolvedScript}`);
  } else {
    // Fallback: git pull + npm run build
    onProgress("No update script found, falling back to git pull + npm run build");
    spawnArgs = [
      "bash",
      ["-c", "git pull && npm run build"],
    ];
  }

  return new Promise((resolve) => {
    const child = spawn(spawnArgs[0], spawnArgs[1], {
      cwd: process.cwd(),
      env: process.env,
    });

    const handleLine = (data: Buffer) => {
      const lines = data.toString().split("\n");
      for (const line of lines) {
        const trimmed = line.trimEnd();
        if (trimmed) {
          onProgress(trimmed);
        }
      }
    };

    child.stdout.on("data", handleLine);
    child.stderr.on("data", handleLine);

    child.on("close", (code) => {
      if (code === 0) {
        onProgress("Update completed successfully. Restarting in 3 seconds...");
        setTimeout(() => process.exit(0), 3000);
        resolve({ success: true });
      } else {
        const errMsg = `Update script exited with code ${code}`;
        onProgress(`ERROR: ${errMsg}`);
        resolve({ success: false, error: errMsg });
      }
    });

    child.on("error", (err) => {
      const errMsg = `Failed to spawn update process: ${err.message}`;
      onProgress(`ERROR: ${errMsg}`);
      resolve({ success: false, error: errMsg });
    });
  });
}

// ── triggerClusterUpdate ──────────────────────────────────────────────────────

/** One cluster_nodes row as the update pass reads it. */
export interface ClusterNodeRow {
  id: string;
  node_name: string;
  node_type: string;
  ip_address: string;
  port: number;
}

export interface ClusterUpdateOptions {
  onProgress?: (msg: string) => void;
  /**
   * The cluster_nodes id THIS process registered under, or null when it
   * registered none. Defaults to registeredClusterNodeId(). Only the row with
   * this id is "self" (updated locally); every other row is another machine.
   */
  selfNodeId?: string | null;
  /** Seams so the pass can be driven without a database, a network or a spawn. */
  listNodes?: () => Promise<ClusterNodeRow[]>;
  pushUpdate?: (node: ClusterNodeRow, signal: AbortSignal) => Promise<ClusterResponse>;
  selfUpdate?: (opts: { onProgress: (line: string) => void }) => Promise<{ success: boolean; error?: string }>;
}

/**
 * The cluster_nodes id this process registered under, if any.
 *
 * Only an ingest node registers (ingestForwarder → POST /api/cluster/nodes/
 * register, node_type "ingest") and it persists the id it was issued in its
 * node-state file — the same file, by the same name, that ingestForwarder's
 * nodeStateFile() writes (host key = EXSIEM_NODE_NAME or the hostname, worker
 * suffix stripped, sanitised). A manager never registers a row for itself: the
 * fleet views synthesise a "manager" entry (fleetMonitor, fleetRoutes). So on
 * a manager this is null, and a `manager`-type row in cluster_nodes is by
 * definition ANOTHER machine.
 */
export function registeredClusterNodeId(env: NodeJS.ProcessEnv = process.env): string | null {
  if ((env.EXSIEM_MODE || "standalone") !== "ingest") return null;
  const dir = (env.EXSIEM_NODE_STATE_DIR ?? "").trim() || path.join(process.cwd(), ".cluster-node");
  const hostKey = String(env.EXSIEM_NODE_NAME || os.hostname()).replace(/-w\d+$/, "").replace(/[^A-Za-z0-9._-]/g, "_");
  try {
    const st = JSON.parse(fs.readFileSync(path.join(dir, `${hostKey}.json`), "utf8"));
    return typeof st?.nodeId === "string" && st.nodeId ? st.nodeId : null;
  } catch {
    return null; // never registered, or the state file is unreadable
  }
}

async function listOnlineClusterNodes(): Promise<ClusterNodeRow[]> {
  const result = await db.execute(sql`
    SELECT id, node_name, node_type, ip_address, port
    FROM cluster_nodes
    WHERE status = 'online'
    ORDER BY
      CASE node_type
        WHEN 'database' THEN 1
        WHEN 'ingest'   THEN 2
        WHEN 'manager'  THEN 3
        ELSE 4
      END
  `);
  return result.rows as unknown as ClusterNodeRow[];
}

/** Deliver the update trigger to one remote node over the cluster transport. */
async function pushUpdateToNode(node: ClusterNodeRow, signal: AbortSignal): Promise<ClusterResponse> {
  // EX-003: cluster control traffic (the update trigger is effectively remote
  // code execution) goes over the cluster transport — https + CA pinning +
  // mTLS when configured, refused if plaintext is disallowed.
  // The body carries nothing: POST /api/system/update updates the node it runs
  // on and reads no flag (a `selfOnly` it once sent was accepted and ignored).
  return clusterFetch(
    `${clusterScheme()}://${hostForUrl(node.ip_address)}:${node.port}/api/system/update`,
    {
      method: "POST",
      signal,
      headers: {
        "x-cluster-key": process.env.CLUSTER_KEY ?? "",
        "Content-Type": "application/json",
      },
      body: "{}",
    },
  );
}

export async function triggerClusterUpdate(opts: ClusterUpdateOptions): Promise<ClusterUpdateResult> {
  const onProgress = opts.onProgress ?? (() => {});
  const selfUpdate = opts.selfUpdate ?? triggerSelfUpdate;
  const pushUpdate = opts.pushUpdate ?? pushUpdateToNode;
  const results: ClusterUpdateResult["nodes"] = [];

  onProgress("Starting cluster update...");

  // Fetch all online nodes
  let rows: ClusterNodeRow[];
  try {
    rows = await (opts.listNodes ?? listOnlineClusterNodes)();
  } catch (err: any) {
    log.error(`Failed to fetch cluster nodes: ${err?.message ?? String(err)}`, { stack: err?.stack });
    onProgress(`ERROR: Failed to fetch cluster nodes: ${err?.message}`);
    return { success: false, nodes: [] };
  }

  onProgress(`Found ${rows.length} online node(s).`);

  // SSRF guard: only allow numeric IPv4/IPv6, reject private/loopback/metadata ranges
  function isSafeClusterIp(ip: string): boolean {
    const h = ip.toLowerCase();
    if (h === "metadata.google.internal") return false;
    if (/^::ffff:/i.test(h)) return false;
    if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return false;
    // EX-004: permit operator-approved private CIDRs (the documented private
    // deployment topology) — but NEVER cloud-metadata / link-local, which stay
    // hard-blocked regardless of the allowlist.
    if (!/^169\.254\./.test(h) && !/^fe80:/i.test(h) && !/^fe[89ab][0-9a-f]:/i.test(h) && clusterCidrAllows(ip)) return true;
    const BLOCKED = [
      /^127\./, /^10\./, /^192\.168\./,
      /^172\.(1[6-9]|2\d|3[01])\./,
      /^169\.254\./,
      /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
      /^0\.0\.0\.0$/,
      /^::1$/, /^fc[0-9a-f]{2}:/i, /^fd[0-9a-f]{2}:/i, /^fe80:/i,
    ];
    if (BLOCKED.some((r) => r.test(h))) return false;
    const isIPv4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip);
    const isIPv6 = /^[\da-fA-F:]+$/.test(ip) || /^\[[\da-fA-F:]+\]$/.test(ip);
    return isIPv4 || isIPv6;
  }

  // The CLUSTER_KEY (a shared secret that authenticates /api/system/update, which
  // runs `git pull && npm run build` — i.e. RCE) is about to be sent to each
  // node's ip_address. Those IPs come from the cluster_nodes TABLE; a compromised
  // node's self-registration or any DB write could point one at an
  // attacker-controlled host and exfiltrate the key. isSafeClusterIp only blocks
  // private/metadata ranges — it allows any public IP. Restrict delivery to an
  // operator-configured allowlist so an injected row can't harvest the key.
  const allowlist = new Set(
    (process.env.CLUSTER_NODE_ALLOWLIST ?? "")
      .split(",").map((s) => s.trim().toLowerCase()).filter(Boolean)
  );
  const nodeAllowed = (ip: string): boolean => {
    if (allowlist.size === 0) {
      // Fail CLOSED in production: with no allowlist, a compromised or wrongly
      // registered cluster_nodes row could harvest CLUSTER_KEY (which grants RCE on
      // delivery). Require an explicit opt-in to keep the legacy fail-open behavior.
      if (process.env.NODE_ENV === "production" && process.env.EXSIEM_ALLOW_UNPINNED_CLUSTER_NODES !== "true") {
        onProgress(`BLOCKED: CLUSTER_NODE_ALLOWLIST is not set — refusing to deliver CLUSTER_KEY to DB-listed node ${ip} in production. Set CLUSTER_NODE_ALLOWLIST to pin trusted node IPs (or EXSIEM_ALLOW_UNPINNED_CLUSTER_NODES=true to override for a trusted lab).`);
        return false;
      }
      onProgress(`WARNING: CLUSTER_NODE_ALLOWLIST is not set — delivering CLUSTER_KEY to DB-listed node ${ip} without an allowlist. Set CLUSTER_NODE_ALLOWLIST to pin trusted node IPs.`);
      return true; // preserve existing behavior for un-configured non-production deployments
    }
    return allowlist.has(ip.trim().toLowerCase());
  };

  // Which row is THIS machine? Only the one whose id this process registered
  // under — never "every manager-type row". That is what it used to be, so
  // with a second manager registered the second was never contacted yet
  // reported updated, and the local update ran once per row, the second run
  // starting after the first had already scheduled process.exit.
  const selfNodeId = opts.selfNodeId === undefined ? registeredClusterNodeId() : opts.selfNodeId;
  const selfRow = selfNodeId ? rows.find((r) => r.id === selfNodeId) : undefined;
  const remoteRows = rows.filter((r) => r !== selfRow);

  // A remote node is reachable over the update path only if it will ACCEPT a
  // cluster-key update, and POST /api/system/update (below) refuses the key on
  // anything but an ingest node, by design: the shared key is held by every
  // collector, so it must not be able to restart a manager. There is no remote
  // path to another manager, so it is recorded as NOT CONTACTED — not
  // contacted-and-refused, which would also hand that host the key for nothing.
  const pushable = remoteRows.filter((r) =>
    r.node_type !== "manager" && isSafeClusterIp(r.ip_address) && nodeAllowed(r.ip_address));

  // EX-005: nodes filtered out by the SSRF/allowlist guards were previously
  // dropped from the target set with NO result entry — so `results.every()`
  // over the survivors (or an empty array) could report overall success while
  // those nodes were never updated, leaving a silent mixed-version cluster.
  // Record every intended-but-skipped node as an explicit non-success result so
  // it is visible in the report AND cannot be counted as a success below. A
  // manager that is not this machine lands here too, for the same reason.
  const targetedIds = new Set(pushable.map((r) => r.id));
  for (const r of remoteRows) {
    if (targetedIds.has(r.id)) continue;
    const reason = r.node_type === "manager"
      ? "skipped: not contacted — a manager accepts an update only from a superadmin session on that node; run it from that manager's Update Center"
      : !isSafeClusterIp(r.ip_address)
        ? `skipped: address ${r.ip_address} rejected by SSRF guard`
        : `skipped: address ${r.ip_address} not in CLUSTER_NODE_ALLOWLIST`;
    onProgress(`  ⚠ Node ${r.node_name} ${reason}`);
    results.push({ nodeId: r.id, nodeName: r.node_name, nodeType: r.node_type, success: false, skipped: true, error: reason });
  }

  // Update the remote nodes one at a time
  for (const node of pushable) {
    onProgress(`Updating node: ${node.node_name} (${node.node_type}) @ ${node.ip_address}:${node.port}`);

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5 * 60 * 1000); // 5 minutes

      let fetchResponse: ClusterResponse;
      try {
        fetchResponse = await pushUpdate(node, controller.signal);
      } finally {
        clearTimeout(timer);
      }

      if (fetchResponse.ok) {
        const body = (await fetchResponse.json()) as { success?: boolean };
        if (body.success !== false) {
          onProgress(`  ✓ Node ${node.node_name} updated successfully.`);
          results.push({
            nodeId: node.id,
            nodeName: node.node_name,
            nodeType: node.node_type,
            success: true,
          });
        } else {
          const errMsg = "Node returned success:false";
          onProgress(`  ✗ Node ${node.node_name} failed: ${errMsg}`);
          results.push({
            nodeId: node.id,
            nodeName: node.node_name,
            nodeType: node.node_type,
            success: false,
            error: errMsg,
          });
        }
      } else {
        const errMsg = `HTTP ${fetchResponse.status}`;
        onProgress(`  ✗ Node ${node.node_name} failed: ${errMsg}`);
        results.push({
          nodeId: node.id,
          nodeName: node.node_name,
          nodeType: node.node_type,
          success: false,
          error: errMsg,
        });
      }
    } catch (err: any) {
      const errMsg = err?.message ?? "Unknown error";
      onProgress(`  ✗ Node ${node.node_name} failed: ${errMsg}`);
      results.push({
        nodeId: node.id,
        nodeName: node.node_name,
        nodeType: node.node_type,
        success: false,
        error: errMsg,
      });
    }
  }

  // This node, ONCE, last — it restarts the process. Recorded under the row it
  // registered when it has one; a manager registered none (see
  // registeredClusterNodeId), so it is recorded as the synthetic "self".
  // EX-005: the result is captured either way — this used to discard the
  // self-update's success/error, so a failed manager self-update produced no
  // failed entry and could be reported as an overall success.
  onProgress(selfRow ? `Updating this node (self): ${selfRow.node_name}` : "Updating this manager node (self)...");
  const selfResult = await selfUpdate({ onProgress });
  results.push({
    nodeId: selfRow?.id ?? "self",
    nodeName: selfRow?.node_name ?? "manager (self)",
    nodeType: selfRow?.node_type ?? "manager",
    success: selfResult.success,
    error: selfResult.error,
  });

  // EX-005: overall success requires a NON-EMPTY intended target set AND success
  // for every target (skipped/failed nodes are non-success). `[].every()` is
  // true, which is exactly how an all-filtered/empty run used to report success.
  const overallSuccess = results.length > 0 && results.every((r) => r.success);
  const skippedCount = results.filter((r) => r.skipped).length;
  const failedCount = results.filter((r) => !r.success && !r.skipped).length;
  onProgress(
    overallSuccess
      ? "Cluster update complete."
      : results.length === 0
        ? "Cluster update ran against ZERO nodes — nothing was updated (not a success)."
        : `Cluster update finished with issues: ${failedCount} failed, ${skippedCount} skipped.`,
  );

  return { success: overallSuccess, nodes: results };
}

// ── initUpdateChecker ─────────────────────────────────────────────────────────

export function initUpdateChecker(): void {
  const SIX_HOURS = 6 * 60 * 60 * 1000;

  // First check after 30 seconds
  setTimeout(() => {
    checkForUpdates()
      .then((status) => {
        if (status.updateAvailable) {
          log.info(`Update available: ${status.currentVersion} → ${status.latestVersion}`);
        } else {
          log.info(`Running current version: ${status.currentVersion}`);
        }
      })
      .catch((err) => log.error(`Initial update check failed: ${err?.message ?? String(err)}`, { stack: err?.stack }));
  }, 30_000).unref();

  // Then every 6 hours
  if (_updateTimer) return; // don't double-start
  _updateTimer = setInterval(() => {
    checkForUpdates().catch((err) =>
      log.error(`Periodic update check failed: ${err?.message ?? String(err)}`, { stack: err?.stack })
    );
  }, SIX_HOURS);
  _updateTimer.unref?.();

  log.info("Update checker initialized (first check in 30s, then every 6h)");
}

let _updateTimer: NodeJS.Timeout | null = null;
// Stop the periodic checker — lets a demoted cluster leader shut this singleton down.
export function stopUpdateChecker(): void {
  if (_updateTimer) { clearInterval(_updateTimer); _updateTimer = null; }
}

// ── registerUpdateRoutes ──────────────────────────────────────────────────────

export function registerUpdateRoutes(app: Express): void {

  // ── GET /api/system/version ────────────────────────────────────────────────
  app.get("/api/system/version", isAuthenticated, requireAdmin, async (_req: any, res) => {
    try {
      const version = readCurrentVersion();
      const mode = process.env.EXSIEM_MODE ?? "standalone";

      let nodeCount: number | undefined;
      try {
        const result = await db.execute(sql`
          SELECT COUNT(*)::int AS cnt FROM cluster_nodes WHERE status = 'online'
        `);
        const row = (result.rows as Array<{ cnt: number }>)[0];
        nodeCount = row?.cnt ?? 0;
      } catch {
        // not critical
      }

      return res.json({ version, mode, nodeCount });
    } catch (err: any) {
      log.error(`Error in /api/system/version: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // ── GET /api/system/update-status ─────────────────────────────────────────
  app.get("/api/system/update-status", isAuthenticated, requireAdmin, async (_req: any, res) => {
    try {
      const status = cachedUpdateStatus ?? (await checkForUpdates());
      return res.json(status);
    } catch (err: any) {
      log.error(`Error in /api/system/update-status: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Internal server error" });
    }
  });

  // ── POST /api/system/update ────────────────────────────────────────────────
  // Auth: isAuthenticated OR valid x-cluster-key
  // Transport: TLS is enforced here for BOTH auth paths, but the mTLS client-cert
  // leg is applied below only to the cluster-key (node-to-node) branch. Using the
  // full enforceClusterTransport as middleware rejected browsers outright under the
  // installer's default EXSIEM_CLUSTER_MTLS=true — they carry no cluster client
  // cert — so an authenticated admin got 403 and the Update Center could never
  // trigger a local update.
  app.post("/api/system/update", apiLimiter, enforceClusterTlsOnly, async (req: any, res) => {
    // Auth check: cluster key OR session
    const clusterKey = process.env.CLUSTER_KEY;
    const providedKey = req.headers["x-cluster-key"] as string | undefined;
    // Use constant-time comparison to prevent timing side-channel brute-force.
    // Compare BUFFER lengths, not string lengths: a multi-byte character makes
    // the two differ (a 32-char key can be 33+ bytes), so an equal-string-length
    // check would let mismatched buffers reach timingSafeEqual, which throws
    // RangeError inside this async handler — an unauthenticated caller could
    // hang the request (unhandled rejection, no response). Mirrors nodeRegistry.
    const a = providedKey ? Buffer.from(providedKey) : null;
    const b = clusterKey ? Buffer.from(clusterKey) : null;
    const hasValidClusterKey = !!a && !!b && a.length === b.length && timingSafeEqual(a, b);

    if (hasValidClusterKey) {
      // A node is an update TARGET (the manager's cluster-update pushes to it),
      // never an initiator: the shared key is held by every ingest node, so on
      // the manager this branch let any compromised collector restart the
      // manager and pull whatever is on the update source. Only a process
      // running as an ingest node accepts a key-authenticated update.
      if ((process.env.EXSIEM_MODE || "standalone") !== "ingest") {
        log.warn(`Cluster-key update refused on a ${process.env.EXSIEM_MODE || "standalone"} node: ${req.method} ${req.path} from ${req.ip}`);
        return res.status(403).json({ error: "Cluster-key updates are accepted on ingest nodes only; use a superadmin session on the manager." });
      }
      // Node-to-node path keeps the FULL mTLS requirement: a peer authenticating
      // with the shared cluster key must also prove its identity with a client
      // certificate chaining to the pinned cluster CA. Only the browser-admin path
      // below is exempt, and it substitutes an authenticated admin session.
      if (!clusterMtlsSatisfied(req)) {
        log.warn(`Cluster-key update refused (mTLS): ${req.method} ${req.path} from ${req.ip}`);
        return res.status(403).json({ error: "Mutual TLS required: a valid cluster client certificate must be presented." });
      }
    } else {
      // Browser-admin path. This endpoint triggers a system update — effectively
      // remote code execution — and it no longer sits behind the mTLS client-cert
      // check (that gates the node path above), so re-assert the CSRF guard the
      // codebase uses on its other high-value routes. SameSite=lax already blocks
      // cross-site POST cookie attachment; Sec-Fetch-Site is an un-spoofable second
      // signal from the browser. A non-browser client sends no such header, which is
      // why this lives on the session branch only.
      if (req.get?.("sec-fetch-site") === "cross-site") {
        return res.status(403).json({ error: "Cross-site request refused" });
      }
      // Fall through to session auth — require the superadmin role. Pulling a new
      // build and restarting the process is a PLATFORM-operator action: in an
      // MSSP deployment a customer's tenant admin must not be able to restart
      // the shared SIEM (every tenant loses ingest for the restart window) or
      // change what code it runs. The promise resolves false when the auth
      // middleware ends the response itself (it never calls next on a 401), so
      // a refused request no longer leaves a pending closure behind.
      // A synchronous throw from the middleware rejects this promise, and a
      // rejected async handler is a request Express 4 never answers.
      let isAuth: boolean;
      try {
        isAuth = await new Promise<boolean>((resolve) => {
          const done = () => resolve(false);
          res.once?.("finish", done);
          res.once?.("close", done);
          isAuthenticated(req, res, () => resolve(true));
        });
      } catch (e: any) {
        log.error(`update auth check failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
        if (!res.headersSent) return res.status(500).json({ error: "Authentication check failed" });
        return;
      }
      if (!isAuth) {
        // isAuthenticated already sent the response
        return;
      }
      if (effectiveRoleFor(req) !== "superadmin") {
        return res.status(403).json({ error: "Superadmin role required to trigger a system update" });
      }
      // Restarting the platform on new code is a platform action: a signed-in
      // operator, never an API key (the node path above uses the cluster key).
      if (refusedForApiKey(req, res)) return;
    }

    // This endpoint updates the node it runs on and nothing else; the fleet
    // path is POST /api/system/cluster-update, which pushes here node by node.
    // The body is not read: it used to be destructured for a flag whose two
    // branches were byte-for-byte identical, so the flag was accepted and
    // ignored, and the cluster pass no longer sends one.
    res.status(202).json({ started: true });

    // Background update
    const broadcastLine = (line: string) => {
      updateEmitter.emit("line", line);
    };

    triggerSelfUpdate({ onProgress: broadcastLine })
      .then((result) => { updateEmitter.emit("done", result); })
      .catch((err: any) => { updateEmitter.emit("done", { success: false, error: err?.message ?? String(err) }); });
  });

  // ── GET /api/system/update/stream ─────────────────────────────────────────
  // Superadmin-only: streams the live output of a privileged self-update (git
  // pull / npm build) which surfaces filesystem paths, remote URLs and build
  // output for the WHOLE platform. The POST that triggers the update is
  // superadmin-only on the effective role; the stream that shows what it did
  // was gated one rung lower, on the stored role, so a tenant admin — or a
  // switched MSSP admin — could watch the shared SIEM rebuild itself. Expressed
  // as the middleware rather than an inline comparison so an audit of chains
  // sees it (rbac.ts, requireSuperAdmin).
  app.get("/api/system/update/stream", isAuthenticated, requireSuperAdmin, (req: any, res) => {
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache");
    res.setHeader("Connection", "keep-alive");
    res.setHeader("X-Accel-Buffering", "no");
    // Flush the headers and keep the stream alive: with no bytes written until an
    // update produced a line, a stream opened while nothing was running sat at
    // zero bytes, idle-timeout proxies cut it, and EventSource reconnected in a loop.
    res.flushHeaders?.();
    res.write(`: connected\n\n`);

    // `isAuthenticated, requireSuperAdmin` runs ONCE, at connect — and this is a
    // single long-lived request, so nothing re-ran it (audit L-01). Logging the
    // user out, deleting or suspending them, moving them to another tenant, or
    // DEMOTING them left this stream — privileged self-update output: filesystem
    // paths, remote URLs and build output for the whole platform — flowing until
    // the browser closed it. The live-log and threat-map streams already
    // revalidate through withSseSessionCheck; this is the same helper, with the
    // role clause it needs: a demotion does not revoke a session, so session
    // existence alone would not have caught the case that matters most here.
    //
    // Everything platformSseAuth captures is SERVER-derived: the signed session
    // id, the session store, the user id passport put in the session, and the
    // connect-time request's own tenant-switch clamp re-run against the CURRENT
    // database role — never a value the client can set.
    const sseAuth = platformSseAuth(req, "superadmin", (id: string) => storage.getUser(id) as any, DEFAULT_TENANT_ID, effectiveRoleFor);
    const dropStream = (why: string) => {
      log.warn(`update stream closed: ${why}`);
      cleanup();
      try { res.end(); } catch { /* already closing */ }
    };
    const heartbeat = setInterval(() => {
      if (res.writableEnded) return;
      withSseSessionCheck(
        sseAuth,
        () => { if (!res.writableEnded) res.write(`: ping\n\n`); },
        () => dropStream("the session was revoked, or the user was deleted, suspended, re-tenanted or is no longer superadmin"),
      );
    }, 15_000);
    heartbeat.unref?.();

    const sendLine = (line: string) => {
      if (!res.writableEnded) res.write(`data: ${line}\n\n`);
    };

    const sendDone = (result: { success: boolean; error?: string }) => {
      if (result.success) {
        res.write(`data: ${JSON.stringify({ done: true, success: true })}\n\n`);
      } else {
        res.write(
          `data: ${JSON.stringify({ done: true, success: false, error: result.error ?? "Unknown error" })}\n\n`
        );
      }
      res.end();
    };

    updateEmitter.on("line", sendLine);
    updateEmitter.once("done", sendDone);

    const cleanup = () => {
      clearInterval(heartbeat);
      updateEmitter.off("line", sendLine);
      updateEmitter.off("done", sendDone);
    };
    req.on("close", cleanup);
    res.on("close", cleanup);
    res.on("error", cleanup);
  });

  // ── POST /api/system/cluster-update ───────────────────────────────────────
  // Admin-only: cluster update kicks off out-of-band commands on every node.
  // A viewer should never reach this; the inline role check matches the
  // sibling /api/system/update path above (which can also be cluster-key auth).
  app.post("/api/system/cluster-update", isAuthenticated, requirePlatformSession, (req: any, res) => {
    // Superadmin only, on the EFFECTIVE role (an MSSP grant clamps to analyst):
    // this delivers CLUSTER_KEY to every node and restarts each of them.
    if (effectiveRoleFor(req) !== "superadmin") {
      return res.status(403).json({ error: "Superadmin access required to trigger cluster updates" });
    }
    res.status(202).json({ started: true });

    const broadcastLine = (msg: string) => {
      updateEmitter.emit("line", msg);
    };

    triggerClusterUpdate({ onProgress: broadcastLine })
      .then((result) => { updateEmitter.emit("done", { success: result.success }); })
      .catch((err: any) => { updateEmitter.emit("done", { success: false, error: err?.message ?? String(err) }); });
  });

  // ── GET /api/system/update/history ────────────────────────────────────────
  // Superadmin-only: returns the raw self-update/build log verbatim (internal
  // paths, git remotes, build output) — the platform's operational history,
  // not a tenant's. Same gate as the update trigger and the live stream, for
  // the same reason.
  app.get("/api/system/update/history", isAuthenticated, requireSuperAdmin, (_req: any, res) => {
    const logPaths = [
      "/var/log/exsiem-installer/update.log",
      // (/tmp/exsiem-update.log is gone: any local user could plant it and the
      // admin UI showed its contents verbatim.)
    ];

    let logContent: string | null = null;
    for (const logPath of logPaths) {
      try {
        if (fs.existsSync(logPath)) {
          const full = fs.readFileSync(logPath, "utf8");
          const lines = full.split("\n");
          logContent = lines.slice(-200).join("\n");
          break;
        }
      } catch {
        // try next
      }
    }

    return res.json({ log: logContent ?? "" });
  });

  log.info("Update routes registered");
}
