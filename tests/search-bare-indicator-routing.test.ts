/**
 * SOC acceptance audit (2.323.0) F-04 (Medium) — bare-indicator search routing.
 *
 * `203.0.113.241 last 1h` returned 53 unrelated rows (dominated by system metrics)
 * with no warning, while the explicit `source_ip:203.0.113.241 last 1h` returned the
 * exact 5 SSH events. Root cause: `looksLikeExQL` returned true for a bare IP plus a
 * time window (the `last N` weak signal), so the query ran VERBATIM through the ExQL
 * keyword engine — where `203.0.113.241` degrades to a substring keyword match across
 * every field — instead of being rewritten to the documented `ip:` pivot (source AND
 * destination). During rapid triage this looks like a successful broad result rather
 * than an ambiguous/failed one.
 *
 * Fix: a bare IP / file-hash / CVE indicator (with nothing but maybe a time window)
 * is recognized BEFORE the `last N` weak signal and routed to the translator, which
 * rewrites it to the `ip:`/`hash:`/`cve:` pivot. All strong ExQL forms
 * (field:value, pipe, source prefix) still short-circuit to true above this point.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

// Dynamic import AFTER the env assignment above (ESM hoists static imports, which
// would evaluate the db module before DATABASE_URL is set).
const { looksLikeExQL } = await import("../server/exqlGenerator.ts");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== bare indicators route to the translator (looksLikeExQL === false → rewrite) ===");
{
  ok(looksLikeExQL("203.0.113.241 last 1h") === false, "bare IPv4 + time → NL (rewritten to ip: pivot), not verbatim keyword");
  ok(looksLikeExQL("203.0.113.241") === false, "bare IPv4 alone → NL");
  ok(looksLikeExQL("1.2.3.4 failed login last 24h") === false, "IPv4 mixed with NL words → NL");
  ok(looksLikeExQL("fe80::1 last 1h") === false, "compressed IPv6 (::) → NL");
  ok(looksLikeExQL("2001:db8:1:2:3:4:5:6 last 1h") === false, "full IPv6 → NL");
  ok(looksLikeExQL("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef last 1h") === false, "bare sha256 + time → NL (→ hash: pivot)");
  ok(looksLikeExQL("d41d8cd98f00b204e9800998ecf8427e") === false, "bare md5 → NL");
  ok(looksLikeExQL("CVE-2021-44228 last 1h") === false, "bare CVE + time → NL (→ cve: pivot)");
}

console.log("\n=== genuine ExQL is still run verbatim (no regression) ===");
{
  ok(looksLikeExQL("src:10.0.0.1 last 1h") === true, "field:value with an IP value stays ExQL");
  ok(looksLikeExQL("ip:203.0.113.241 last 1h") === true, "ip: shortcut stays ExQL");
  ok(looksLikeExQL("source_ip:203.0.113.241 last 1h") === true, "explicit source_ip: field stays ExQL");
  ok(looksLikeExQL("hash:d41d8cd98f00b204e9800998ecf8427e") === true, "hash: shortcut stays ExQL");
  ok(looksLikeExQL("firewall last 24h") === true, "a source prefix stays ExQL");
  ok(looksLikeExQL("failed logins | stats count") === true, "a pipe stays ExQL");
  ok(looksLikeExQL("severity>3 last 1h") === true, "a field op value stays ExQL");
}

console.log("\n=== SQL-style ExQL classifies as structured (v2.1002 audit DEF-002) ===");
{
  // Bare SELECTs — no WHERE clause — used to fall through to the NL/AI path
  // and burn the 10-per-5-min AI budget instead of the 300/min ExQL budget.
  ok(looksLikeExQL("SELECT * FROM logs LIMIT 10") === true, "SELECT * … LIMIT stays ExQL");
  ok(looksLikeExQL("SELECT COUNT(*) FROM logs") === true, "SELECT COUNT(*) stays ExQL");
  ok(looksLikeExQL("SELECT category, COUNT(*) FROM logs GROUP BY category") === true, "GROUP BY aggregate stays ExQL");
  ok(looksLikeExQL("SELECT * FROM logs ORDER BY timestamp DESC LIMIT 50 OFFSET 50") === true, "ORDER BY/LIMIT/OFFSET stays ExQL");
  ok(looksLikeExQL("select source, count(*) from alerts group by source") === true, "lowercase SQL stays ExQL");
  ok(looksLikeExQL("SELECT * FROM logs WHERE message CONTAINS 'Failed' LIMIT 10") === true, "SELECT with WHERE stays ExQL");
  // Prose that merely uses the words select/from must still hit the translator.
  ok(looksLikeExQL("select all failed logins from last week") === false, "NL sentence with select…from → NL");
  ok(looksLikeExQL("select the top users from yesterday") === false, "NL sentence with select…from (no source) → NL");
}

console.log("\n=== a clock time (HH:MM:SS) must not be mistaken for a bare IPv6 ===");
{
  // 12:30:45 has only two colons — the IPv6 branch requires 3+ hextet groups or a `::`.
  ok(looksLikeExQL("events at 12:30:45 last 1h") === true, "HH:MM:SS + `last N` is still ExQL (not tripped as IPv6)");
}

console.log("\n=== a prose-wrapped time window is a sentence, not a query ===");
{
  // Found live against /api/logs/ai-search (2026-08-26): "any errors in the
  // last 4 hours" matched the weak `last N <unit>` signal — the engine's own
  // time grammar accepts spelled-out units, and the NL guard is verb-based, so
  // a verbless sentence ran VERBATIM: its prose words became keyword filters
  // that no message contains, and a tenant holding 5,264 matching error
  // events answered "no results". The article is the tell: typed ExQL says
  // `last 4h`, a sentence says "in THE last 4 hours". Leading prose
  // quantifiers (any/all) mark a sentence the same way.
  ok(looksLikeExQL("any errors in the last 4 hours") === false, "'any errors in the last 4 hours' → NL (translator)");
  ok(looksLikeExQL("all warnings from the last 7 days") === false, "'all warnings from the last 7 days' → NL");
  ok(looksLikeExQL("errors during the last 24 hours") === false, "'errors during the last 24 hours' → NL");
  // …while every compact typed form keeps its ExQL routing.
  ok(looksLikeExQL("sshd last 1h") === true, "bare keyword + compact window stays ExQL");
  ok(looksLikeExQL("logs last 4h") === true, "source + window stays ExQL");
  ok(looksLikeExQL("level=error last 4h") === true, "field op value stays ExQL");
}

console.log(`\n=== search-bare-indicator-routing: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Bare IP/hash/CVE indicators are rewritten to their field pivots; structured ExQL still runs verbatim.");
process.exit(0);
