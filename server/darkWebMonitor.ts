import { createChildLogger } from "./logger";
const dwlog = createChildLogger("darkweb");
/**
 * ExSIEM Dark Web / Credential Monitoring Engine v0.1.0
 *
 * Monitors domains for credential breaches using:
 *   1. Have I Been Pwned API (free for domain searches)
 *   2. Public breach notification databases
 *   3. Configurable custom threat intel feeds
 *
 * Runs on a periodic timer based on each domain's checkFrequencyHours.
 */

import { db } from "./db";
import { credentialMonitoringDomains, credentialBreaches, tenants } from "@shared/schema";
import { eq, and, sql, lte } from "drizzle-orm";
import { createHash } from "crypto";

// ── Circuit breaker + manual-scan cooldown (genuinely shared) ────────────────
//
// These were module-level `let`s and a module-level Map, under a comment that
// claimed "shared state for HIBP". They were not shared: production runs up to
// CLUSTER_WORKERS_MAX workers (default 8), and `scanDomainNow` is reached from an
// HTTP route, so it runs on whichever worker served the request. Consequences,
// both of which defeat the stated purpose of these guards:
//
//  - The per-domain manual cooldown bounded one scan per minute PER WORKER, so a
//    user looping POST …/scan got ~N scans per minute against the SHARED HIBP
//    API key — the exact abuse its own comment says it exists to stop.
//  - The breaker counted failures per worker. Worker 3 could see five failures
//    and open its own breaker while the other seven, each still at zero, kept
//    calling HIBP. So the fleet needed ~N times as many failures to actually back
//    off, and never backed off completely. The leader-gated automated cycle has
//    its own copy again, so the leader opening its breaker did not stop manual
//    scans anywhere else — precisely the cross-tenant suppression scenario the
//    comments describe.
//
// Both now live in Postgres. The breaker is a single row (one external API key is
// one shared resource, whatever the tenant), and the cooldown is a per-domain
// timestamp on the domain row, so no new table is needed for it.
const HIBP_FAILURE_THRESHOLD = 5;
const HIBP_CIRCUIT_OPEN_MS = 30 * 60 * 1000;
const MANUAL_SCAN_COOLDOWN_MS = 60_000;

let _dwStateReady = false;
let _dwStateInit: Promise<void> | null = null;

export async function ensureDarkWebStateTable(): Promise<void> {
  if (_dwStateReady) return;
  if (!_dwStateInit) {
    _dwStateInit = db.transaction(async (tx: typeof db) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext('exsiem:darkweb_provider_state'))`);
      await tx.execute(sql`
        CREATE TABLE IF NOT EXISTS darkweb_provider_state (
          provider TEXT PRIMARY KEY,
          consecutive_failures INTEGER NOT NULL DEFAULT 0,
          circuit_open_until TIMESTAMPTZ,
          updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
      `);
      // Per-domain manual-scan cooldown, on the row it throttles.
      await tx.execute(sql`ALTER TABLE credential_monitoring_domains ADD COLUMN IF NOT EXISTS last_manual_scan_at TIMESTAMPTZ`);
    }).then(() => { _dwStateReady = true; })
      .catch((e: any) => { _dwStateInit = null; throw e; });
  }
  await _dwStateInit;
}

/** True while the shared breaker is open. Fails CLOSED (allows) if unreadable — a
 *  monitoring outage must not silently stop breach detection for everyone. */
export async function hibpCircuitIsOpen(): Promise<boolean> {
  try {
    await ensureDarkWebStateTable();
    const r: any = await db.execute(sql`
      SELECT circuit_open_until FROM darkweb_provider_state WHERE provider = 'hibp'
    `);
    const until = (r.rows ?? r)[0]?.circuit_open_until;
    return Boolean(until) && new Date(until).getTime() > Date.now();
  } catch {
    return false;
  }
}

/** When the breaker reopens, for operator-facing messages. */
export async function hibpCircuitOpenUntilAt(): Promise<Date | null> {
  try {
    await ensureDarkWebStateTable();
    const r: any = await db.execute(sql`
      SELECT circuit_open_until FROM darkweb_provider_state WHERE provider = 'hibp'
    `);
    const until = (r.rows ?? r)[0]?.circuit_open_until;
    return until ? new Date(until) : null;
  } catch { return null; }
}

/** A successful call: clear the shared failure count. */
async function hibpRecordSuccess(): Promise<void> {
  try {
    await ensureDarkWebStateTable();
    await db.execute(sql`
      INSERT INTO darkweb_provider_state (provider, consecutive_failures, circuit_open_until, updated_at)
      VALUES ('hibp', 0, NULL, now())
      ON CONFLICT (provider) DO UPDATE SET consecutive_failures = 0, circuit_open_until = NULL, updated_at = now()
    `);
  } catch { /* telemetry only — never fail a scan over it */ }
}

/**
 * A failed call. Increments the SHARED counter and opens the breaker once the
 * threshold is crossed, so every worker backs off together. Returns whether the
 * breaker is now open, for logging.
 */
async function hibpRecordFailure(): Promise<boolean> {
  try {
    await ensureDarkWebStateTable();
    const r: any = await db.execute(sql`
      INSERT INTO darkweb_provider_state (provider, consecutive_failures, updated_at)
      VALUES ('hibp', 1, now())
      ON CONFLICT (provider) DO UPDATE SET
        consecutive_failures = darkweb_provider_state.consecutive_failures + 1,
        circuit_open_until = CASE
          WHEN darkweb_provider_state.consecutive_failures + 1 >= ${HIBP_FAILURE_THRESHOLD}
          THEN now() + (${HIBP_CIRCUIT_OPEN_MS} || ' milliseconds')::interval
          ELSE darkweb_provider_state.circuit_open_until END,
        updated_at = now()
      RETURNING consecutive_failures, circuit_open_until
    `);
    const row = (r.rows ?? r)[0];
    return Boolean(row?.circuit_open_until) && new Date(row.circuit_open_until).getTime() > Date.now();
  } catch {
    return false;
  }
}

// ── Breach Check Providers ───────────────────────────────────────────────────

interface BreachResult {
  breachSource: string;
  breachDate?: Date;
  email: string;
  dataTypesExposed: string[];
  passwordIncluded: boolean;
  severity: "critical" | "high" | "medium" | "low";
  // Number of accounts/credentials exposed by this breach (HIBP `PwnCount`). Distinct
  // from the breach *count*: one breach can expose millions of credentials. Undefined
  // when the source does not report it (contributes 0 to totalCredentialsExposed).
  pwnCount?: number;
}

/**
 * Check HaveIBeenPwned API for breaches affecting a domain.
 * The HIBP "breaches" endpoint is free for domain-level queries.
 * Rate limit: 1 request per 1.5 seconds.
 */
async function checkHIBP(domain: string): Promise<BreachResult[]> {
  const results: BreachResult[] = [];
  const apiKey = process.env.HIBP_API_KEY; // Optional — required for email-level lookups

  try {
    // Domain-level breach search (free, no API key needed)
    const response = await fetch(
      `https://haveibeenpwned.com/api/v3/breaches?domain=${encodeURIComponent(domain)}`,
      {
        headers: {
          "User-Agent": "ExSIEM-CredentialMonitor",
          ...(apiKey ? { "hibp-api-key": apiKey } : {}),
        },
        signal: AbortSignal.timeout(15000),
      }
    );

    if (response.status === 404) {
      await hibpRecordSuccess(); // successful (empty) response resets the SHARED counter
      return []; // No breaches found
    }
    if (response.status === 429) {
      if (await hibpRecordFailure()) {
        dwlog.error(`HIBP circuit opened after ${HIBP_FAILURE_THRESHOLD} failures — pausing every worker for 30 min`);
      } else {
        dwlog.warn(" HIBP rate limited, will retry next cycle");
      }
      return [];
    }
    if (!response.ok) {
      if (await hibpRecordFailure()) {
        dwlog.error(`HIBP circuit opened after ${HIBP_FAILURE_THRESHOLD} failures — pausing every worker for 30 min`);
      } else {
        dwlog.warn(`HIBP returned ${response.status} for ${domain}`);
      }
      return [];
    }
    await hibpRecordSuccess(); // reset the SHARED counter on success

    const breaches = await response.json() as any[];

    for (const breach of breaches) {
      const dataTypes = (breach.DataClasses || []) as string[];
      const hasPassword = dataTypes.some((d: string) =>
        /password|hash|credential/i.test(d)
      );

      results.push({
        breachSource: breach.Name || breach.Title || "Unknown Breach",
        breachDate: breach.BreachDate ? new Date(breach.BreachDate) : undefined,
        email: `*@${domain}`, // Domain-level, not specific emails
        dataTypesExposed: dataTypes.map((d: string) => d.toLowerCase().replace(/\s+/g, "_")),
        passwordIncluded: hasPassword,
        severity: hasPassword ? "critical" : dataTypes.length > 3 ? "high" : "medium",
        // HIBP reports the account count in `PwnCount`; carry it so totalCredentialsExposed
        // reflects accounts exposed, not merely the number of breaches.
        pwnCount: typeof breach.PwnCount === "number" ? breach.PwnCount : undefined,
      });
    }
  } catch (err: any) {
    dwlog.error(`HIBP check failed for ${domain}: ${err?.message ?? String(err)}${(err as any)?.cause?.message ? ` | cause: ${(err as any).cause.message}` : ''}`, { stack: err?.stack });
    // A rejected fetch — DNS failure, connection refused, TLS error, or the 15s
    // AbortSignal timeout — is a provider failure just like a 429/5xx, and the
    // most common outage mode. Not counting it here meant the shared breaker
    // never opened for consecutive timeouts, so every worker's cycle kept
    // hammering a dead endpoint at full 15s cost indefinitely.
    if (await hibpRecordFailure()) {
      dwlog.error(`HIBP circuit opened after ${HIBP_FAILURE_THRESHOLD} failures — pausing every worker for 30 min`);
    }
  }

  return results;
}

/**
 * Check public breach aggregator (uses the breach-directory approach).
 * This checks if a domain has appeared in known public breach compilations.
 */
async function checkPublicBreachDatabases(domain: string): Promise<BreachResult[]> {
  const results: BreachResult[] = [];

  // Check common breach notification sources
  const sources = [
    {
      name: "Firefox Monitor",
      url: `https://monitor.firefox.com/api/v1/breaches?domain=${encodeURIComponent(domain)}`,
    },
  ];

  for (const source of sources) {
    try {
      const response = await fetch(source.url, {
        headers: { "User-Agent": "ExSIEM-CredentialMonitor" },
        signal: AbortSignal.timeout(10000),
      });

      if (!response.ok) continue;
      const data = await response.json() as any[];

      for (const breach of (Array.isArray(data) ? data : [])) {
        results.push({
          breachSource: breach.Name || breach.name || source.name,
          breachDate: breach.BreachDate || breach.breach_date ? new Date(breach.BreachDate || breach.breach_date) : undefined,
          email: `*@${domain}`,
          dataTypesExposed: (breach.DataClasses || breach.data_classes || []).map((d: string) => d.toLowerCase()),
          passwordIncluded: false,
          severity: "medium",
        });
      }
    } catch (err: any) {
      dwlog.debug(`Dark web source scan failed (non-fatal): ${err?.message ?? String(err)}`);
    }
  }

  return results;
}

// ── Domain Scanner ───────────────────────────────────────────────────────────

async function scanDomain(domainRecord: any): Promise<number> {
  const domain = domainRecord.domain;
  let newBreachCount = 0;
  let newCredentialsExposed = 0;

  // Gather breaches from all sources
  const allBreaches = [
    ...(await checkHIBP(domain)),
    ...(await checkPublicBreachDatabases(domain)),
  ];

  // Deduplicate in-memory by (breachSource, emailHash) before hitting the DB
  const seen = new Set<string>();
  const deduped: any[] = [];
  for (const breach of allBreaches) {
    const emailHash = createHash("sha256").update(breach.email.toLowerCase()).digest("hex");
    const key = `${breach.breachSource}:${emailHash}`;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push({ emailHash, ...breach });
  }

  // Batch insert all new breaches in one query (N inserts → 1)
  if (deduped.length > 0) {
    const rows = deduped.map(breach => ({
      tenantId: domainRecord.tenantId,
      domainId: domainRecord.id,
      emailHash: breach.emailHash,
      breachSource: breach.breachSource,
      breachDate: breach.breachDate,
      dataTypesExposed: breach.dataTypesExposed,
      passwordIncluded: breach.passwordIncluded,
      severity: breach.severity,
      status: "new",
    } as any));
    // Return the natural key too so exposed-credential counts can be attributed to
    // exactly the rows actually inserted this cycle (onConflictDoNothing drops
    // already-known breaches, so result.length ≤ deduped.length).
    const result = await db.insert(credentialBreaches).values(rows).onConflictDoNothing()
      .returning({ id: credentialBreaches.id, emailHash: credentialBreaches.emailHash, breachSource: credentialBreaches.breachSource });
    newBreachCount = result.length;
    // Sum PwnCount over only the newly-inserted breaches. Previously
    // totalCredentialsExposed was incremented by newBreachCount (the breach *count*),
    // making it identical to totalBreachesFound — a single breach exposing 5M accounts
    // reported 1 credential. Attribute each inserted row's HIBP PwnCount instead;
    // sources that don't report it contribute 0 rather than a bogus 1.
    const pwnByKey = new Map<string, number>(
      deduped.map((b: any) => [`${b.breachSource}:${b.emailHash}`, typeof b.pwnCount === "number" ? b.pwnCount : 0]),
    );
    newCredentialsExposed = result.reduce(
      (sum: number, r: any) => sum + (pwnByKey.get(`${r.breachSource}:${r.emailHash}`) ?? 0), 0);
  }

  // Update domain record
  await db.update(credentialMonitoringDomains).set({
    lastCheckAt: new Date(),
    nextCheckAt: new Date(Date.now() + (domainRecord.checkFrequencyHours || 24) * 60 * 60 * 1000),
    totalBreachesFound: sql`COALESCE(total_breaches_found, 0) + ${newBreachCount}`,
    totalCredentialsExposed: sql`COALESCE(total_credentials_exposed, 0) + ${newCredentialsExposed}`,
    updatedAt: new Date(),
  }).where(and(eq(credentialMonitoringDomains.id, domainRecord.id), eq(credentialMonitoringDomains.tenantId, domainRecord.tenantId)));

  return newBreachCount;
}

// ── Periodic Scanner ─────────────────────────────────────────────────────────

let scanTimer: NodeJS.Timeout | null = null;

export function startDarkWebMonitor(): void {
  // Double-start guard: a second call would orphan the prior interval —
  // stopDarkWebMonitor can only clear the most-recent handle.
  if (scanTimer) return;
  const SCAN_INTERVAL = 15 * 60 * 1000; // Check every 15 minutes for domains due for scan

  async function cycle() {
    // Respect the circuit breaker — don't hammer a down service
    if (await hibpCircuitIsOpen()) {
      const until = await hibpCircuitOpenUntilAt();
      dwlog.warn(`HIBP circuit open — skipping scan cycle${until ? ` (reopens at ${until.toISOString()})` : ""}`);
      return;
    }
    try {
      // Find domains that are due for their next check
      const dueDomains = await db.select().from(credentialMonitoringDomains)
        .where(and(
          eq(credentialMonitoringDomains.isActive, true),
          // Only scan domains whose ownership has been DNS-verified (mirrors the
          // manual path) — never query breach intel for an unverified/unowned domain.
          eq(credentialMonitoringDomains.isVerified, true),
          sql`(${credentialMonitoringDomains.nextCheckAt} IS NULL OR ${credentialMonitoringDomains.nextCheckAt} <= NOW())`,
        ))
        .limit(10); // Process max 10 per cycle to respect rate limits

      for (const domain of dueDomains) {
        try {
          const newBreaches = await scanDomain(domain);
          if (newBreaches > 0) {
            dwlog.info(`${domain.domain}: ${newBreaches} new breaches found`);
          }
        } catch (err: any) {
          dwlog.error(`Scan failed for ${domain.domain}: ${err?.message ?? String(err)}`, { stack: err?.stack });
        }

        // HIBP rate limit: 1.5 seconds between requests
        await new Promise(r => setTimeout(r, 2000));
      }
    } catch (err: any) {
      dwlog.error(" Scan cycle error:", `${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }

  // Initial scan after 60 seconds
  setTimeout(cycle, 60_000).unref();
  scanTimer = setInterval(cycle, SCAN_INTERVAL);
  scanTimer.unref();

  dwlog.info(" Credential monitoring started (15-minute scan cycle)");
}

export function stopDarkWebMonitor(): void {
  if (scanTimer) { clearInterval(scanTimer); scanTimer = null; }
}

/**
 * Claim the manual-scan cooldown window for a domain, atomically.
 *
 * One conditional UPDATE both tests and takes the window, so two concurrent
 * requests — on the same worker or on different ones — cannot both pass. The
 * previous in-memory Map could not do either: it was per-worker (so N workers
 * allowed N scans per window against the SHARED HIBP key, the exact abuse it
 * existed to stop) and check-then-set (so two requests racing on one worker both
 * saw the old timestamp).
 *
 * Returns false when the window is still held.
 */
async function claimManualScanWindow(domainId: string, tenantId: string): Promise<boolean> {
  await ensureDarkWebStateTable();
  const r: any = await db.execute(sql`
    UPDATE credential_monitoring_domains
    SET last_manual_scan_at = now()
    WHERE id = ${domainId}
      AND tenant_id = ${tenantId}
      AND (last_manual_scan_at IS NULL
           OR last_manual_scan_at < now() - (${MANUAL_SCAN_COOLDOWN_MS} || ' milliseconds')::interval)
    RETURNING id
  `);
  return (r.rows ?? r).length > 0;
}

// Test hooks. The breaker mutators and the window claim are internal — they are
// only reachable in production through a live HIBP call — but the whole point of
// the fix is that their state crosses a process boundary, which cannot be
// asserted without driving them directly from two module instances.
export const _testRecordSuccess = hibpRecordSuccess;
export const _testRecordFailure = hibpRecordFailure;
export const _testClaimWindow = claimManualScanWindow;

// Manual trigger for immediate scan
export async function scanDomainNow(domainId: string, callerTenantId: string): Promise<{ newBreaches: number }> {
  // Respect the shared circuit breaker — the manual path previously bypassed it,
  // letting one tenant's failures (and one tenant's abuse) suppress scans for all.
  if (await hibpCircuitIsOpen()) {
    throw Object.assign(new Error("Breach-check provider temporarily unavailable (circuit open); try again shortly"),
      { code: "DARKWEB_CIRCUIT_OPEN" });
  }

  const [domain] = await db.select().from(credentialMonitoringDomains)
    .where(and(
      eq(credentialMonitoringDomains.id, domainId),
      eq(credentialMonitoringDomains.tenantId, callerTenantId),
    ));

  if (!domain) throw new Error("Domain not found");
  // Domain-ownership gate: HIBP domain search is meant for domains you control.
  // Without this a tenant could add someone else's domain (a competitor's,
  // google.com, …) and harvest breach intel about it. Require the DNS-TXT
  // verification the schema already models before any scan.
  if (!domain.isVerified) {
    throw Object.assign(new Error("Domain ownership is not verified; complete DNS verification before scanning"),
      { code: "DARKWEB_DOMAIN_UNVERIFIED" });
  }

  // Claimed AFTER the ownership checks, so a rejected request does not consume
  // the window, and atomically, so concurrent callers cannot both proceed.
  if (!await claimManualScanWindow(domainId, callerTenantId)) {
    throw Object.assign(new Error("This domain was scanned very recently; please wait before scanning again"),
      { code: "DARKWEB_SCAN_COOLDOWN" });
  }

  const newBreaches = await scanDomain(domain);
  return { newBreaches };
}
