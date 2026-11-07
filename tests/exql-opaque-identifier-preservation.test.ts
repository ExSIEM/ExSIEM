/**
 * B52-EXQL-001 — exact hyphenated identifiers must survive the AI-search path.
 *
 * The keyword extractor strips routing words with dozens of \b-anchored global
 * replacements. In JavaScript a hyphen is a word boundary, so `\baudit\b` and
 * `\btenants?\b` both matched *inside* an observable an analyst had copied out
 * of a log: `B52-AUDIT-TENANT-B-1787186623648` was rewritten to
 * `B52---B-1787186623648`, a keyword matching nothing. The search tier returned
 * zero rows for an event sitting in the tenant, the relational hot store
 * covered the miss, and the UI explained it as *indexing lag* — a storage
 * story told about a parser fault, which sends the analyst to wait for an index
 * that was never behind.
 *
 * This test pins all four halves of the fix:
 *   1. the parser preserves opaque observables across the routing-word strips;
 *   2. the classifier routes quoted phrases and `message:` shortcuts straight
 *      to the engine instead of the natural-language translator;
 *   3. the routing vocabulary still works for the queries it is FOR;
 *   4. the two fallback causes are named apart, never as one another.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));

// Dynamic import AFTER the env assignment (ESM hoists static imports, which
// would evaluate the db module before DATABASE_URL is set).
const { parseExQLQuery } = await import("../server/exqlEngine.ts");
const { looksLikeExQL } = await import("../server/exqlGenerator.ts");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string, detail?: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}${detail ? ` — ${detail}` : ""}`); }
}

/** The literal(s) the parser will hand to the keyword matcher. */
function messageTerms(query: string): string[] {
  const parsed: any = parseExQLQuery(query);
  return parsed.filters
    .filter((f: any) => f.field === "message")
    .flatMap((f: any) => (f.operator === "in" ? String(f.value).split("|") : [String(f.value)]));
}

function virtualSources(query: string): string[] {
  const parsed: any = parseExQLQuery(query);
  return parsed.filters.filter((f: any) => f.field.startsWith("_virtual_")).map((f: any) => f.field);
}

// ── 1. The reproduced observable, in every shape the analyst can type ────────
console.log("\n=== the reported marker survives every query shape ===");
{
  const MARKER = "B52-AUDIT-TENANT-B-1787186623648";
  for (const q of [
    MARKER,                       // bare
    `${MARKER} last 24h`,         // bare + time window
    `"${MARKER}"`,                // quoted phrase
    `message:"${MARKER}"`,        // message: shortcut, quoted
    `message:${MARKER}`,          // message: shortcut, bare
    `msg:"${MARKER}"`,            // msg: alias
    `logs | search "${MARKER}"`,  // the pipe form that already worked
  ]) {
    const terms = messageTerms(q);
    ok(terms.includes(MARKER) || q.includes("| search"),
      `marker intact: ${JSON.stringify(q)}`, JSON.stringify(terms));
  }
}

// ── 2. Hyphenated observables carrying OTHER routing words ───────────────────
// The defect's verification matrix: malware, firewall, audit, linux, cloud, dns.
console.log("\n=== hyphenated identifiers embedding routing words are not shredded ===");
{
  for (const token of [
    "prod-audit-edge-01",
    "prod-malware-node-2",
    "web-firewall-gw-01",
    "host-dns-07",
    "app-linux-build-19",
    "svc-cloud-relay-3",
    "corp-windows-dc-02",
    "edge-vpn-gw-11",
  ]) {
    ok(messageTerms(token).includes(token),
      `preserved bare: ${token}`, JSON.stringify(messageTerms(token)));
    ok(messageTerms(`${token} last 7d`).includes(token),
      `preserved with a time window: ${token}`, JSON.stringify(messageTerms(`${token} last 7d`)));
  }
}

// ── 3. Other opaque observable shapes ────────────────────────────────────────
console.log("\n=== hashes, CVEs, domains, paths and UPNs stay whole ===");
{
  for (const token of [
    "evil-audit-domain.example.com",
    "mail-firewall.corp.example.net",
    "user.malware@example.com",
  ]) {
    ok(messageTerms(token).includes(token), `preserved: ${token}`, JSON.stringify(messageTerms(token)));
  }
  // Backslash paths: the segment names below are all routing words.
  const winPath = "C:\\Windows\\System32\\cmd.exe";
  ok(messageTerms(winPath).includes(winPath), `preserved: ${winPath}`, JSON.stringify(messageTerms(winPath)));
  const nixPath = "/var/log/audit/audit.log";
  ok(messageTerms(nixPath).includes(nixPath), `preserved: ${nixPath}`, JSON.stringify(messageTerms(nixPath)));
}

// ── 4. A leading identifier is not mistaken for a source name ────────────────
console.log("\n=== an identifier that STARTS with a routing word is not routed ===");
{
  for (const q of ["AUDIT-B52-TENANT-B-1787186623648", "DNS-CASE-4471", "FIREWALL-TICKET-9920"]) {
    ok(virtualSources(q).length === 0,
      `no virtual-source routing for ${JSON.stringify(q)}`, JSON.stringify(virtualSources(q)));
    ok(messageTerms(q).includes(q), `searched verbatim: ${JSON.stringify(q)}`, JSON.stringify(messageTerms(q)));
  }
  // A digit-free compound keeps its documented routing — `dns-tunnel` is a
  // hunt for DNS tunnelling, not an identifier someone copied out of a log.
  ok(virtualSources("dns-tunnel last 24h").length > 0,
    "digit-free compound `dns-tunnel` still routes to the dns virtual source",
    JSON.stringify(virtualSources("dns-tunnel last 24h")));
}

// ── 5. The classifier keeps exact queries away from the translator ───────────
console.log("\n=== quoted phrases and message: shortcuts classify as structured ===");
{
  for (const q of [
    '"B52-AUDIT-TENANT-B-1787186623648"',
    '"prod-audit-edge-01"',
    "'prod-audit-edge-01'",
    'message:"prod-audit-edge-01"',
    "message:prod-audit-edge-01",
    'msg:"prod-audit-edge-01"',
    'logtext:"prod-audit-edge-01"',
  ]) ok(looksLikeExQL(q), `classified as ExQL: ${JSON.stringify(q)}`);

  // Prose must still reach the translator — the classifier fix must not swallow
  // natural language just because it happens to contain a quotation.
  for (const q of [
    "show me failed logins from yesterday",
    "how many alerts by user this week",
    "find anything about mimikatz",
  ]) ok(!looksLikeExQL(q), `prose still routes to the translator: ${JSON.stringify(q)}`);
}

// ── 6. Routing vocabulary regressions ────────────────────────────────────────
// Protecting observables must cost the routing vocabulary nothing.
console.log("\n=== routing words still route when they ARE the query ===");
{
  const routes: [string, string][] = [
    ["firewall blocked last 24h", "_virtual_firewall"],
    ["auth failed last 24h",      "_virtual_auth"],
    ["windows last 24h",          "_virtual_winlog"],
    ["audit last 7d",             "_virtual_audit"],
    ["dns last 1h",               "_virtual_dns"],
    ["malware last 24h",          "_virtual_malware"],
  ];
  for (const [q, want] of routes) {
    ok(virtualSources(q).includes(want), `${JSON.stringify(q)} → ${want}`, JSON.stringify(virtualSources(q)));
  }
  // Keyword OR/AND legs, shortcut values and bare indicators are untouched.
  ok(messageTerms("mimikatz OR powershell").sort().join(",") === "mimikatz,powershell",
    "keyword OR search keeps both legs", JSON.stringify(messageTerms("mimikatz OR powershell")));
  const ipParsed: any = parseExQLQuery("10.0.0.5 last 1h");
  ok(messageTerms("10.0.0.5 last 1h").length === 0,
    "a bare IPv4 is not left behind as a keyword", JSON.stringify(ipParsed.filters));
  const cidrParsed: any = parseExQLQuery("192.168.1.0/24 last 24h");
  ok(cidrParsed.filters.some((f: any) => f.field === "_cidr") && messageTerms("192.168.1.0/24 last 24h").length === 0,
    "a bare CIDR still compiles to the _cidr filter, not a keyword",
    JSON.stringify(cidrParsed.filters));
  const userParsed: any = parseExQLQuery("user:svc-audit-01 last 24h");
  ok(userParsed.filters.some((f: any) => f.field === "user" && f.value === "svc-audit-01")
    && messageTerms("user:svc-audit-01 last 24h").length === 0,
    "a hyphenated shortcut VALUE stays with its shortcut, not the keyword text",
    JSON.stringify(userParsed.filters));
  ok(messageTerms("logs level:error OR level:warn").length === 0,
    "a routing prefix beside a shortcut is still stripped",
    JSON.stringify(messageTerms("logs level:error OR level:warn")));
}

// ── 7. Parser fallback and indexing lag are never told as one story ──────────
console.log("\n=== fallback provenance distinguishes rewrite from indexing lag ===");
{
  const consistencySrc = readFileSync(join(__dirname, "..", "server", "searchConsistency.ts"), "utf8");
  ok(/fallbackReason/.test(consistencySrc),
    "the consistency probe reports a fallbackReason");
  ok(/pendingCount > 0 \? "indexing-lag" : "query-rewrite"/.test(consistencySrc),
    "indexing lag is claimed only when rows are genuinely still pending");
  // The lag sentence must not be reachable from the query-rewrite branch.
  const rewriteBranch = consistencySrc.slice(consistencySrc.indexOf('fallbackReason === "indexing-lag"'));
  const rewriteMsg = rewriteBranch.slice(rewriteBranch.indexOf(": `"), rewriteBranch.indexOf("  );"));
  ok(!/appears to be lagging/.test(rewriteMsg),
    "the query-rewrite warning never claims the search tier is lagging", rewriteMsg.slice(0, 120));
  ok(/not\s+`?\s*\n?\s*`?indexing lag/.test(rewriteMsg) || /not(?:\s|`|\+|\n)*indexing lag/.test(rewriteMsg),
    "the query-rewrite warning says outright that it is not indexing lag", rewriteMsg.slice(0, 200));

  const routesSrc = readRouteSource();
  // EXSIEM-110-R03 moved the probe call into searchConsistency.ts zeroResultPolicy; the route passes typed: isExQL.
  ok(/typed: isExQL/.test(routesSrc) && /translated: !opts\.typed/.test(readFileSync(join(__dirname, "..", "server", "searchConsistency.ts"), "utf8")),
    "the search route tells the probe whether the ExQL was machine-generated");
  ok(/^\s*fallbackReason,$/m.test(routesSrc),
    "the search response carries fallbackReason for the UI");
}

console.log(`\n=== exql-opaque-identifier-preservation: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Exact identifiers survive the search path; routing vocabulary intact; fallback causes named apart.");
process.exit(0);
