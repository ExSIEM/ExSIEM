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

// ── Circuit Breaker (shared state for HIBP) ──────────────────────────────────
let hibpConsecutiveFailures = 0;
let hibpCircuitOpenUntil = 0;
const HIBP_FAILURE_THRESHOLD = 5;
const HIBP_CIRCUIT_OPEN_MS = 30 * 60 * 1000;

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
      hibpConsecutiveFailures = 0; // successful (empty) response resets counter
      return []; // No breaches found
    }
    if (response.status === 429) {
      hibpConsecutiveFailures++;
      if (hibpConsecutiveFailures >= HIBP_FAILURE_THRESHOLD) {
        hibpCircuitOpenUntil = Date.now() + HIBP_CIRCUIT_OPEN_MS;
        dwlog.error(`HIBP circuit opened after ${hibpConsecutiveFailures} failures — pausing for 30 min`);
      } else {
        dwlog.warn(" HIBP rate limited, will retry next cycle");
      }
      return [];
    }
    if (!response.ok) {
      hibpConsecutiveFailures++;
      if (hibpConsecutiveFailures >= HIBP_FAILURE_THRESHOLD) {
        hibpCircuitOpenUntil = Date.now() + HIBP_CIRCUIT_OPEN_MS;
        dwlog.error(`HIBP circuit opened after ${hibpConsecutiveFailures} failures — pausing for 30 min`);
      } else {
        dwlog.warn(`HIBP returned ${response.status} for ${domain}`);
      }
      return [];
    }
    hibpConsecutiveFailures = 0; // reset on success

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
    if (Date.now() < hibpCircuitOpenUntil) {
      dwlog.warn(`HIBP circuit open — skipping scan cycle (reopens at ${new Date(hibpCircuitOpenUntil).toISOString()})`);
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

// Per-domain manual-scan cooldown. The manual path used to call scanDomain with no
// throttle or breaker check, so a user looping POST …/scan fired unbounded HIBP
// requests on the SHARED api key, tripping the module-global circuit breaker and
// halting the automated scan cycle for EVERY tenant (cross-tenant breach-detection
// suppression). Bound one manual scan per domain per cooldown window.
const manualScanCooldown = new Map<string, number>();
const MANUAL_SCAN_COOLDOWN_MS = 60_000;

// Manual trigger for immediate scan
export async function scanDomainNow(domainId: string, callerTenantId: string): Promise<{ newBreaches: number }> {
  // Respect the shared circuit breaker — the manual path previously bypassed it,
  // letting one tenant's failures (and one tenant's abuse) suppress scans for all.
  if (Date.now() < hibpCircuitOpenUntil) {
    throw Object.assign(new Error("Breach-check provider temporarily unavailable (circuit open); try again shortly"),
      { code: "DARKWEB_CIRCUIT_OPEN" });
  }
  const last = manualScanCooldown.get(domainId) ?? 0;
  if (Date.now() - last < MANUAL_SCAN_COOLDOWN_MS) {
    throw Object.assign(new Error("This domain was scanned very recently; please wait before scanning again"),
      { code: "DARKWEB_SCAN_COOLDOWN" });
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

  manualScanCooldown.set(domainId, Date.now());
  if (manualScanCooldown.size > 10_000) manualScanCooldown.clear(); // bound memory
  const newBreaches = await scanDomain(domain);
  return { newBreaches };
}
