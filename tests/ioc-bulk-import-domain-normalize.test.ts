/**
 * Bulk IOC import — Domain wildcard / trailing-dot normalization blind spot.
 *
 * DEFECT: POST /iocs/bulk/import (server/routes/socOperations.ts) stored every
 * Domain value VERBATIM — `String(ioc.value).trim().slice(0, 2048)` — without the
 * "*."-wildcard / trailing-"." stripping that the three sibling IOC-ingest paths
 * (mispService.mispAttributeToIoc, storage.createIocEntry, POST /api/ioc) already
 * apply. Threat-report lists routinely use the whole-zone convention "*.evil.com"
 * (and FQDN-root "evil.com."). Stored verbatim those never string-equal a log host:
 * the live matcher (realtimePipeline.buildIocCache / matchDomainIocs) only lowercases
 * the cache key, it does NOT strip these — so a content-dev who bulk-imports a
 * known-bad zone gets an IOC that silently NEVER fires and whose detection_count
 * never moves. A DIFFERENT path than the R400 domain-wildcard fix, same blind spot.
 *
 * This drives the REAL bulk-import row builder (buildBulkIocRows — the exact code the
 * route runs) AND the REAL live cache builder + matcher, proving the imported wildcard
 * zone now matches a subdomain log. Revert the normalize() in buildBulkIocRows and the
 * stored value is "*.evil.com" / "evil.com." again → matchDomainIocs returns null →
 * the asserts below fail. No DB required (pure builder + in-memory matcher).
 *
 * Run:  DATABASE_URL=... SESSION_SECRET=test npx tsx tests/ioc-bulk-import-domain-normalize.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { buildBulkIocRows, normalizeIocValueForStorage } from "../server/routes/socOperations";
import { __setIocCacheForTests, matchDomainIocs } from "../server/realtimePipeline";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const T = "bulk-ioc-tenant";

// ── 1. Pure normalization helper ────────────────────────────────────────────
ok(normalizeIocValueForStorage("Domain", "*.evil.com") === "evil.com", "wildcard '*.evil.com' normalizes to 'evil.com'");
ok(normalizeIocValueForStorage("Domain", "evil.com.") === "evil.com", "trailing-dot 'evil.com.' normalizes to 'evil.com'");
ok(normalizeIocValueForStorage("Domain", "  *.EvilCorp.com  ") === "EvilCorp.com", "trims whitespace, strips wildcard, preserves case/labels");
ok(normalizeIocValueForStorage("Domain", "clean.example.com") === "clean.example.com", "plain domain is unchanged");
// URL / Hash / IP values must NOT be domain-stripped (a URL leads with a scheme, a
// hash is char-significant, an IP has no wildcard convention).
ok(normalizeIocValueForStorage("URL", "http://evil.com/*") === "http://evil.com/*", "URL value untouched (no domain strip)");
ok(normalizeIocValueForStorage("Hash", "ABCDEF0123.") === "ABCDEF0123.", "Hash value untouched (trailing dot kept)");

// ── 2. buildBulkIocRows produces a MATCHABLE stored value ────────────────────
const rows = buildBulkIocRows(
  [
    { type: "Domain", value: "*.evil.com", threatLevel: "high", source: "threat-report" },
    { type: "Domain", value: "root.example.net.", threatLevel: "medium" },
    { type: "IP", value: "203.0.113.9", threatLevel: "high" },
    { type: "Domain", value: "*." },              // degenerate → empty after strip → dropped
    { type: "Bogus", value: "x.y.z" },            // off-enum type → dropped
  ],
  T,
);

const wildcardRow = rows.find((r) => r.type === "Domain" && r.value === "evil.com");
ok(!!wildcardRow, "bulk import stores '*.evil.com' as normalized 'evil.com' (was '*.evil.com')");
ok(!!rows.find((r) => r.value === "root.example.net"), "bulk import strips FQDN-root trailing dot");
ok(!rows.some((r) => r.value === "*.evil.com" || r.value === "*." || r.value.startsWith("*")), "no wildcard-prefixed value survives to storage");
ok(!rows.some((r) => r.type === "Bogus"), "off-enum type is filtered out");
ok(rows.filter((r) => r.type === "Domain").length === 2, "the degenerate '*.' domain (empty after strip) is dropped");

// ── 3. End-to-end: the stored value fires against a real subdomain log ───────
// Load the EXACT rows the bulk route would insert into the REAL live IOC cache,
// then run the REAL matcher against a log mentioning a subdomain of the zone.
__setIocCacheForTests(rows.map((r) => ({
  value: r.value, type: r.type, threatLevel: r.threatLevel, description: null, tenantId: T,
})));

const beaconLog = { tenantId: T, message: "outbound beacon to c2.evil.com:443 detected", application: "" };
const hit = matchDomainIocs(T, beaconLog);
ok(hit !== null, "subdomain 'c2.evil.com' matches the imported '*.evil.com' zone (blind spot closed)");
ok(hit?.ioc.value === "evil.com", "matched IOC resolves to the normalized zone value 'evil.com'");

// Control: an unrelated look-alike zone must NOT match (guards against over-broad fix).
const benignLog = { tenantId: T, message: "visit notevil.com homepage", application: "" };
ok(matchDomainIocs(T, benignLog) === null, "look-alike 'notevil.com' does NOT match (no over-match)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
console.log("ALL PASSED");
process.exit(0);
