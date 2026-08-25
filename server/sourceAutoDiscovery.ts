/**
 * Syslog log-source auto-discovery.
 *
 * Syslog is the one ingest path where events arrive with no Log Sources row at
 * all: every push-type surface (webhook/cloud_api/agent/kafka/beats) needs a
 * token minted from an existing row, but pointing a firewall at the syslog
 * port just works — and then the Operations dashboard said "Log Sources: 0"
 * forever while tens of thousands of that firewall's events sat in the
 * database. The row registry is also what per-source rate limits, multiline
 * joining and per-source health reporting key on, so an unregistered device
 * was invisible to all of them.
 *
 * This module registers a Log Sources row the first time a device speaks —
 * the way analysts expect a SIEM to behave — under rules that keep the
 * fail-open path safe:
 *
 *   - Only for senders with NO matching configured row (the caller checks the
 *     source-config cache first; a covered device is already represented).
 *   - Never resurrects or re-creates a row an admin disabled or already made
 *     for this device: the existence check spans the whole syslog family for
 *     the (tenant, ip) pair regardless of enabled/status (audit F8: a disabled
 *     source must never light back up because traffic kept arriving).
 *   - Bounded: spoofable UDP source addresses could otherwise mint unlimited
 *     rows, so auto-discovery stops at a per-tenant cap (default 200,
 *     EXSIEM_SYSLOG_AUTODISCOVER_MAX). The events still ingest — only row
 *     creation stops.
 *   - The row's name/description contain ONLY the socket peer address. The
 *     syslog hostname is attacker-controlled message content and never
 *     becomes a stored identity here.
 *   - Concurrent ingest workers race the same first-seen device, so the
 *     insert runs under a per-(tenant,ip) advisory transaction lock — one row,
 *     however many workers saw the first batch.
 *   - Off switch: EXSIEM_SYSLOG_AUTODISCOVER=false (read per call, not at
 *     module load, so setting it actually works — see the WARM_KEEP_RAW and
 *     tenantSweepCap regressions this repo has already had).
 *
 * Strict deployments (SYSLOG_REQUIRE_SOURCE_MATCH=1) drop unmatched traffic
 * before tenant resolution, so discovery never fires there — explicit-config
 * mode keeps meaning explicit config.
 */
import { db } from "./db";
import { logIngestionSources } from "@shared/schema";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("source-autodiscovery");

const SYSLOG_FAMILY = ["syslog_udp", "syslog_tcp", "syslog_tls"] as const;

function autodiscoverEnabled(): boolean {
  return process.env.EXSIEM_SYSLOG_AUTODISCOVER !== "false";
}

function autodiscoverCap(): number {
  const n = Number(process.env.EXSIEM_SYSLOG_AUTODISCOVER_MAX);
  if (!Number.isFinite(n) || n <= 0) return 200;
  return Math.min(Math.floor(n), 10_000);
}

// ── Protocol notes ───────────────────────────────────────────────────────────
// The listeners know which socket a sender used; processBatch (where the
// tenant is resolved) does not. Listeners drop a note here; discovery reads it
// back. Process-local and capped — a worker only ever ingests from sockets it
// owns, so its own notes are exactly the senders it will discover.
const MAX_PROTO_NOTES = 50_000;
const protoBySender = new Map<string, "syslog_udp" | "syslog_tcp" | "syslog_tls">();

export function noteSyslogProtocol(ip: string, proto: "syslog_udp" | "syslog_tcp" | "syslog_tls"): void {
  if (!ip || ip === "unknown") return;
  if (!protoBySender.has(ip) && protoBySender.size >= MAX_PROTO_NOTES) {
    // Evict the oldest note rather than growing without bound under a
    // rotating-IP flood. Map iteration order is insertion order.
    const oldest = protoBySender.keys().next().value;
    if (oldest !== undefined) protoBySender.delete(oldest);
  }
  protoBySender.set(ip, proto);
}

// ── First-seen tracking ──────────────────────────────────────────────────────
// One DB attempt per (tenant, ip) per process lifetime: `seen` remembers
// completed attempts (including "already exists" and "over cap"), `inFlight`
// coalesces the burst of batches that all carry the same first-seen device.
const MAX_SEEN = 100_000;
const seen = new Set<string>();
const inFlight = new Map<string, Promise<void>>();
// Tenants told once (per process) that the cap stopped further discovery.
const capWarned = new Set<string>();

/** Test hook: wait for every in-flight discovery to settle. */
export async function _flushAutoDiscoveryForTest(): Promise<void> {
  await Promise.allSettled(Array.from(inFlight.values()));
}

/** Test hook: forget all process-local state so a fresh scenario can run. */
export function _resetAutoDiscoveryForTest(): void {
  protoBySender.clear();
  seen.clear();
  inFlight.clear();
  capWarned.clear();
}

/**
 * Register a first-seen syslog sender as a Log Sources row.
 *
 * Fire-and-forget from the ingest hot path: never throws, never blocks the
 * batch (the caller does not await), and after the first attempt for a
 * (tenant, ip) it is a Set lookup.
 */
export function autoDiscoverSyslogSource(tenantId: string, sourceIp: string): void {
  if (!autodiscoverEnabled()) return;
  if (!tenantId || !sourceIp || sourceIp === "unknown") return;
  const key = `${tenantId}|${sourceIp}`;
  if (seen.has(key) || inFlight.has(key)) return;
  if (seen.size >= MAX_SEEN) return; // degenerate flood — stop tracking, keep ingesting

  const p = discoverOnce(tenantId, sourceIp, key)
    .catch((err: any) => {
      // A transient DB error must not permanently mark the device as handled —
      // drop the key so a later batch retries.
      seen.delete(key);
      log.warn(`Auto-discovery failed for ${sourceIp}: ${err?.message ?? String(err)}`);
    })
    .finally(() => { inFlight.delete(key); });
  inFlight.set(key, p);
}

async function discoverOnce(tenantId: string, sourceIp: string, key: string): Promise<void> {
  seen.add(key);
  const sourceType = protoBySender.get(sourceIp) ?? "syslog_udp";
  const cap = autodiscoverCap();

  await db.transaction(async (tx: typeof db) => {
    // Serialize racing ingest workers on the same first-seen device. The lock
    // is transaction-scoped and keyed on the (tenant, ip) pair, so unrelated
    // discoveries never queue behind each other.
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${key}))`);

    // The device may already be represented — by an admin-configured row, a
    // row another worker just created, or a row an admin DISABLED. All three
    // must stop the insert, which is why this checks the whole syslog family
    // with no enabled/status filter.
    const [{ existing, autoCount }] = (await tx.execute(sql`
      SELECT
        COUNT(*) FILTER (WHERE source_ip = ${sourceIp})::int             AS existing,
        COUNT(*) FILTER (WHERE parser_config->>'autoDiscovered' = 'true')::int AS "autoCount"
      FROM log_ingestion_sources
      WHERE tenant_id = ${tenantId}
        AND source_type IN (${sql.join(SYSLOG_FAMILY.map((t) => sql`${t}`), sql`, `)})
    `)).rows as any[];

    if (Number(existing) > 0) return;
    if (Number(autoCount) >= cap) {
      if (!capWarned.has(tenantId)) {
        capWarned.add(tenantId);
        log.warn(
          `Auto-discovery cap reached for tenant ${tenantId} (${cap} auto-discovered syslog sources); ` +
          `further senders still ingest but are not registered. Raise EXSIEM_SYSLOG_AUTODISCOVER_MAX to change this.`,
        );
      }
      return;
    }

    await tx.insert(logIngestionSources).values({
      tenantId,
      name: `Auto-discovered syslog (${sourceIp})`,
      description: `Registered automatically on first event from ${sourceIp} over ${sourceType.replace("syslog_", "").toUpperCase()}. Rename or configure it like any other source; deleting it while the device keeps sending will re-register it, disabling it will not.`,
      sourceType,
      sourceIp,
      isEnabled: true,
      // It earned 'active' the honest way: the row exists because an event
      // from this device just arrived.
      status: "active",
      parserConfig: { autoDiscovered: true },
    } as any);
    log.info(`Auto-discovered syslog source ${sourceIp} (${sourceType}) for tenant ${tenantId}`);
  });
}
