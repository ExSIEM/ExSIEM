/**
 * Threat-intel service regressions.
 *
 * Pins fixes across the intel pipeline:
 *  1. URLhaus CSV parsing — quote-aware splitting (quoted URLs/tags contain
 *     commas), URLhaus recognition by feed URL or the file's own commented
 *     header (not just the display name), and malware family taken from the
 *     tags column, not the constant `threat` column.
 *  2. MISP /events/restSearch returns {Event:{...}} wrappers — searchEvents
 *     must unwrap them or the UI renders blank event cards.
 *  3. VirusTotal /urls/{id} takes the unpadded base64url identifier — a
 *     percent-encoded raw URL 404s for every input, reporting known-bad URLs
 *     as clean.
 *  4. AbuseIPDB "whitelisted" is an authoritative clean answer, not the null
 *     that means "transient failure, re-query in 60s".
 *  5. The HIBP circuit breaker must count rejected fetches (DNS/refused/
 *     timeout), not just HTTP 429/5xx.
 *  6. Domain IOC correlation must be chunked like the IP path — one OR-ILIKE
 *     query over up to 100k domains exceeds Postgres's bind-parameter limit.
 *  7. The last_seen refresh in upsertIOCs must match on (tenant, type, value),
 *     the same key as its conflict target.
 *  8. community_shares needs a real unique index — its ON CONFLICT DO NOTHING
 *     clauses were dead, duplicating rows and inflating counters.
 *
 * Usage: npx tsx tests/threat-intel-fixes.test.ts
 */
if (!process.env.DATABASE_URL) {
  process.env.DATABASE_URL = "postgresql://smoke:smoke@localhost:5432/smoke_test";
}
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { parseFeedBody } from "../server/threatIntelHub";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(__dirname, "..", p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== URLhaus CSV parsing (functional) ===");
const urlhausCsv = [
  `# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter`,
  `"3467900","2026-01-01 07:00:07","http://evil.example.com/pay,load.exe","online","2026-01-01","malware_download","elf,mozi","https://urlhaus.abuse.ch/url/3467900/","anon"`,
].join("\n");

// Recognized by feed URL even under a custom display name.
const byUrl = parseFeedBody(
  { type: "abusech", name: "My Custom Feed", url: "https://urlhaus.abuse.ch/downloads/csv_recent/" },
  urlhausCsv,
);
ok(byUrl.length === 1, `custom-named URLhaus feed still parses (got ${byUrl.length} IOCs)`);
ok(byUrl[0]?.value === "http://evil.example.com/pay,load.exe",
  `quoted URL with embedded comma survives intact (got ${JSON.stringify(byUrl[0]?.value)})`);
ok(byUrl[0]?.type === "url", `IOC classified as url (got ${byUrl[0]?.type})`);
ok(byUrl[0]?.malwareFamily === "elf,mozi",
  `malware family comes from the tags column, not the constant threat column (got ${JSON.stringify(byUrl[0]?.malwareFamily)})`);

// Recognized by the file's own commented header when name AND url are opaque.
const byHeader = parseFeedBody(
  { type: "abusech", name: "Mirrored Feed", url: "https://mirror.example.org/feed.csv" },
  urlhausCsv,
);
ok(byHeader.length === 1 && byHeader[0]?.value.startsWith("http://evil.example.com/"),
  "URLhaus layout detected from the commented header alone");

// Single-column feeds (Feodo) still parse parts[0].
const feodo = parseFeedBody(
  { type: "abusech", name: "abuse.ch Feodo Tracker", url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt" },
  "# c2 blocklist\n198.51.100.7\n203.0.113.9\n",
);
ok(feodo.length === 2 && feodo.every(i => i.type === "ip"),
  `single-column Feodo feed still parses as IPs (got ${feodo.length})`);

console.log("\n=== MISP event unwrapping ===");
const misp = read("server/mispService.ts");
ok(/\.map\(\(w\) => \(w as \{ Event: MispEvent \}\)\.Event \?\? \(w as MispEvent\)\)/.test(misp),
  "searchEvents unwraps {Event:{...}} wrappers from /events/restSearch");

console.log("\n=== VirusTotal / AbuseIPDB enrichment ===");
const ioc = read("server/iocEnrichmentService.ts");
ok(/urls\/\$\{Buffer\.from\(indicator, 'utf8'\)\.toString\('base64url'\)\}/.test(ioc),
  "VT url lookups use the unpadded base64url identifier");
ok(!/urls\/\$\{encodeURIComponent\(indicator\)\}/.test(ioc),
  "the percent-encoded (always-404) VT url path is gone");
ok(/tags: \['whitelisted'\]/.test(ioc),
  "AbuseIPDB whitelisted returns a clean success, not a transient-failure null");

console.log("\n=== HIBP circuit breaker counts rejected fetches ===");
const dw = read("server/darkWebMonitor.ts");
const catchBlock = dw.slice(dw.indexOf("HIBP check failed for"), dw.indexOf("HIBP check failed for") + 900);
ok(/hibpRecordFailure\(\)/.test(catchBlock),
  "checkHIBP's catch path records a breaker failure");

console.log("\n=== threatIntelHub correlation + upsert ===");
const hub = read("server/threatIntelHub.ts");
ok(/DOMAIN_BATCH = 100/.test(hub) && /domainBatch\.map\(\(d\) => ilike\(/.test(hub),
  "domain correlation queries are chunked like the IP path");
ok(!/or\(\.\.\.domains\.map\(\(d\) => ilike\(/.test(hub),
  "the single unbatched all-domains OR-ILIKE query is gone");
ok(/eq\(iocEntries\.type, type\), inArray\(iocEntries\.value, values\)/.test(hub),
  "last_seen refresh matches on (tenant, type, value) — the conflict-target key");

console.log("\n=== community_shares has a real conflict arbiter ===");
const ctn = read("server/communityThreatNetwork.ts");
ok(/CREATE UNIQUE INDEX IF NOT EXISTS uq_community_shares_identity/.test(ctn),
  "a unique index arbitrates the ON CONFLICT DO NOTHING inserts");
ok(/DELETE FROM community_shares a\s*\n\s*USING community_shares b/.test(ctn),
  "pre-existing duplicates are removed before the index is created");
ok(/RETURNING id/.test(ctn) && /total_contributed = total_contributed \+ 1/.test(ctn),
  "share inserts return their row so counters track actual inserts");
ok(/total_received = total_received \+ \$\{actuallyReceived\}/.test(ctn),
  "received counter reflects rows actually inserted, not batch size");

console.log(`\n=== threat-intel-fixes: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("FAILURES"); process.exit(1); }
