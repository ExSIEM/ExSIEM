/**
 * The per-source config cache must not route a device IP claimed by two different
 * tenants to whichever loaded last (server/sourceConfigCache.ts).
 *
 * A raw syslog packet carries only its source IP, so this cache is what ASSIGNS the
 * tenant (syslogServer.ts: `tenantId = srcCfg?.tenantId || getOrResolveTenantId()`).
 * The map was keyed by IP alone with last-wins, so if tenant A registers a Log Source
 * at 10.0.0.5 and tenant B also registers 10.0.0.5 (shared NAT egress, or B claiming
 * A's device IP — nothing enforces uniqueness), every packet from 10.0.0.5 resolved to
 * whichever row loaded last: tenant A's raw logs ingested into tenant B's partition
 * (search/dashboards/offenses) — a cross-tenant data exposure. Fix: detect a device IP
 * (or identical CIDR) claimed by >1 tenant and REFUSE to route it (lookup returns
 * undefined), so ingest falls back to normal tenant resolution / a strict-mode drop
 * instead of misattributing.
 *
 * Pure - no DB. Run: npx tsx tests/source-config-cross-tenant-ip.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://t:t@127.0.0.1:5432/t";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

async function main() {
  const mod = await import("../server/sourceConfigCache");
  const { _setSourceConfigsForTest, lookupSourceConfig, getSourceConfigCacheStats } = mod as any;

  // ── single-tenant IPs still resolve (no regression) ──
  _setSourceConfigsForTest([
    { id: "s1", tenantId: "A", name: "a-fw", sourceIp: "10.0.0.5", parserType: "cef" },
    { id: "s2", tenantId: "B", name: "b-fw", sourceIp: "10.0.0.6", parserType: "json" },
  ]);
  ok(lookupSourceConfig("10.0.0.5")?.tenantId === "A", "an IP owned by one tenant resolves to that tenant (A)");
  ok(lookupSourceConfig("10.0.0.6")?.tenantId === "B", "a distinct IP owned by another tenant resolves to it (B)");
  ok(lookupSourceConfig("10.0.0.5")?.parserType === "cef", "the per-source config (parserType) is served for a non-colliding IP");

  // ── cross-tenant collision: the shared IP resolves to NEITHER tenant ──
  _setSourceConfigsForTest([
    { id: "s1", tenantId: "A", name: "a-fw", sourceIp: "10.0.0.5", parserType: "cef" },
    { id: "s2", tenantId: "B", name: "b-fw", sourceIp: "10.0.0.5", parserType: "json" }, // same IP, different tenant
  ]);
  const collided = lookupSourceConfig("10.0.0.5");
  ok(collided === undefined, "an IP claimed by two tenants resolves to NEITHER (undefined) — no silent last-wins misattribution");
  ok(getSourceConfigCacheStats().ambiguous === 1, "the collision is counted as ambiguous (ops visibility)");

  // order independence: B first then A must also collapse to undefined
  _setSourceConfigsForTest([
    { id: "s2", tenantId: "B", name: "b-fw", sourceIp: "10.0.0.5", parserType: "json" },
    { id: "s1", tenantId: "A", name: "a-fw", sourceIp: "10.0.0.5", parserType: "cef" },
  ]);
  ok(lookupSourceConfig("10.0.0.5") === undefined, "collision is order-independent (B-then-A also refuses to route)");

  // a third same-IP row for a third tenant stays ambiguous (never re-added)
  _setSourceConfigsForTest([
    { id: "s1", tenantId: "A", name: "a", sourceIp: "10.0.0.5", parserType: "cef" },
    { id: "s2", tenantId: "B", name: "b", sourceIp: "10.0.0.5", parserType: "json" },
    { id: "s3", tenantId: "C", name: "c", sourceIp: "10.0.0.5", parserType: "leef" },
  ]);
  ok(lookupSourceConfig("10.0.0.5") === undefined, "a third tenant on the same IP stays refused");

  // ── same-tenant duplicate IP keeps the first entry (not a collision) ──
  _setSourceConfigsForTest([
    { id: "s1", tenantId: "A", name: "a1", sourceIp: "10.0.0.9", parserType: "cef" },
    { id: "s2", tenantId: "A", name: "a2", sourceIp: "10.0.0.9", parserType: "json" },
  ]);
  ok(lookupSourceConfig("10.0.0.9")?.tenantId === "A", "same tenant re-using an IP still resolves to that tenant");
  ok(getSourceConfigCacheStats().ambiguous === 0, "a same-tenant duplicate is NOT counted as ambiguous");

  // ── identical CIDR claimed by two tenants is likewise refused ──
  _setSourceConfigsForTest([
    { id: "s1", tenantId: "A", name: "a-net", sourceIp: "192.168.1.0/24", parserType: "cef" },
    { id: "s2", tenantId: "B", name: "b-net", sourceIp: "192.168.1.0/24", parserType: "json" },
  ]);
  ok(lookupSourceConfig("192.168.1.50") === undefined, "an identical CIDR claimed by two tenants refuses to route");

  console.log("");
  console.log("  Source-config cross-tenant IP: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - a device IP/CIDR claimed by more than one tenant is refused, not silently last-wins routed.");
  process.exit(0);
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
