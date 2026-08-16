/**
 * Regression: a threat-intel feed of malware hashes imported cleanly, displayed
 * as live coverage, and could never fire.
 *
 * DEFECT (server/realtimePipeline.ts). `ioc_entries.type` is
 * `IP | Domain | URL | Hash | Email | Registry | File`, and every one of those
 * imports through the feed pipeline. But the hot-path cache loaded only
 *
 *     .where(and(inArray(iocEntries.type, ["IP", "Domain"]), eq(isActive, true)))
 *
 * and the threatIntelHub backfill gathers only ip/domain as well
 * (`if (ips.length === 0 && domains.length === 0) return 0`). So a Hash indicator
 * was matched by NOTHING — not live, not on backfill. Measured against a real
 * database, five active indicators imported for one tenant:
 *
 *     imported : IP, Domain, Hash, URL, Email      (5)
 *     loaded   : IP, Domain                        (2)
 *     inert    : Hash, URL, Email                  (3)
 *
 * and a log carrying the exact Mimikatz SHA-256 produced **0** matcher hits.
 * A known-bad binary executing is the single most actionable indicator a SOC has,
 * and the platform's own seed data ships Hash IOCs for Mimikatz and LockBit 3.0.
 * The log side was already populated: five EDR parsers write `sha256:<hex>` into
 * the persisted `security_logs.iocs` column, and hashes appear in message text.
 * Only the matcher was missing.
 *
 * FIX: load `Hash` into the cache, extract hash candidates from both the `iocs`
 * array (stripping the parsers' `sha256:` / `sha1:` / `md5:` prefix) and bare hex
 * tokens in the message, and match exactly — mirroring the domain matcher's shape
 * and bounds. `URL` / `Email` / `Registry` / `File` remain unmatchable, so
 * `reportUnmatchableIocs()` now WARNS with the per-type counts rather than leaving
 * an operator to believe an inert feed is protecting them.
 *
 * Verified after the fix, same five indicators: 3 loaded, and the Mimikatz hash in
 * a log matches its indicator ("Mimikatz v2.2.0") while a benign hash does not.
 *
 * Run:
 *   npx tsx tests/ioc-hash-type-never-matched.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { sql, eq } from "drizzle-orm";
import { db } from "../server/db";
import { iocEntries, tenants } from "@shared/schema";
import {
  buildIocCache, matchHashIocs, extractLogHashes, matchIpIocs, matchDomainIocs,
  __setIocCacheForTests, __refreshIocCacheFromDbForTests, MATCHABLE_IOC_TYPES,
} from "../server/realtimePipeline";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(here, "..", p), "utf8");
const strip = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

const MIMIKATZ = "a3b4c5d6e7f8901234567890abcdef1234567890abcdef1234567890abcdef12";
const LOCKBIT  = "deadbeef1234567890abcdef1234567890abcdef1234567890abcdef12345678";
const SHA1     = "1234567890abcdef1234567890abcdef12345678";
const MD5      = "4d1740485713a2ab3a4f5822a01f645f";
const BENIGN   = "f".repeat(64);
const T = "t1";

// ── 1. Source invariants ────────────────────────────────────────────────────
{
  const rp = strip(read("server/realtimePipeline.ts"));

  ok(/inArray\(iocEntries\.type, \["IP", "Domain", "Hash"\]\)/.test(rp),
    "the hot-path cache loads Hash-typed indicators (it loaded only IP and Domain)");
  ok(/export function matchHashIocs\(/.test(rp) && /export function extractLogHashes\(/.test(rp),
    "there is a hash matcher and a hash extractor");
  ok(/if \(iocCacheHasHashes\) \{[\s\S]{0,200}?matchHashIocs\(tenantId, log\)/.test(rp),
    "…wired into the ingest batch loop, gated like the domain matcher");
  ok(/kind: "IP" \| "Domain" \| "Hash"/.test(rp),
    "fireIocAlert accepts the Hash kind, so a hit raises a real alert");
  ok(/hasHashes/.test(rp) && /iocCacheHasHashes = built\.hasHashes/.test(rp),
    "the cache tracks whether any hash is loaded, so extraction cost is skipped when none is");

  // The remaining gap must be loud, not silent — that silence is what hid Hash.
  ok(/export const MATCHABLE_IOC_TYPES/.test(rp) && /async function reportUnmatchableIocs\(/.test(rp),
    "the types this pipeline cannot match are named and counted");
  ok(/cannot match and will never fire/.test(rp),
    "…and reported as a warning, so an inert URL/Email feed is not mistaken for coverage");

  // The log side really does carry hashes — that is what makes the gap reachable.
  // extractHashIocs is a shared parser helper — since the mechanical split of
  // logParsers.ts it lives in server/parsers/common.ts.
  ok(/function extractHashIocs\(/.test(strip(read("server/parsers/common.ts"))),
    "parsers really do extract file hashes into the persisted iocs column");
}

// ── 2. Extraction ───────────────────────────────────────────────────────────
{
  ok(extractLogHashes({ iocs: [`sha256:${MIMIKATZ}`] })[0] === MIMIKATZ,
    "the parsers' `sha256:` prefix is stripped to the bare digest the cache is keyed on");
  ok(extractLogHashes({ iocs: [`md5:${MD5}`] })[0] === MD5, "…and `md5:`");
  ok(extractLogHashes({ iocs: [`sha1:${SHA1}`] })[0] === SHA1, "…and `sha1:`");
  ok(extractLogHashes({ iocs: [MIMIKATZ] })[0] === MIMIKATZ, "a bare digest in the array works too");
  ok(extractLogHashes({ message: `Process created mimikatz.exe SHA256=${MIMIKATZ}` })[0] === MIMIKATZ,
    "a hash in the message text is found");
  ok(extractLogHashes({ message: `hash ${MIMIKATZ.toUpperCase()}` })[0] === MIMIKATZ,
    "an uppercase hash is lowercased to the cache key");
  ok(extractLogHashes({ message: "no hashes here at all" }).length === 0, "a log with no hash yields none");
  ok(extractLogHashes({}).length === 0, "an empty log yields none");
  ok(extractLogHashes({ iocs: "not-an-array" as any }).length === 0, "a non-array iocs field does not throw");
  ok(extractLogHashes({ iocs: [null, undefined, 42, {}] as any }).length === 0,
    "non-string entries are ignored");
  // Only real digest lengths — a 33-char hex string is not a hash.
  ok(extractLogHashes({ iocs: ["a".repeat(33)] }).length === 0, "a 33-char hex string is not treated as a hash");
  ok(extractLogHashes({ iocs: ["z".repeat(64)] }).length === 0, "a 64-char NON-hex string is not a hash");
  // Bounded, like the domain extractor.
  const many = Array.from({ length: 40 }, (_, i) => MIMIKATZ.slice(0, 63) + (i % 10));
  ok(extractLogHashes({ iocs: many }).length <= 8, "candidate extraction is bounded");
}

// ── 3. Matching against the real cache ──────────────────────────────────────
{
  const rows = [
    { value: "203.0.113.66", type: "IP", threatLevel: "critical", description: "Known C2 IP", tenantId: T },
    { value: "evil-c2.example", type: "Domain", threatLevel: "high", description: "Known C2 domain", tenantId: T },
    { value: MIMIKATZ, type: "Hash", threatLevel: "critical", description: "Mimikatz v2.2.0", tenantId: T },
    { value: LOCKBIT, type: "Hash", threatLevel: "critical", description: "LockBit 3.0", tenantId: null },
  ];
  const built = buildIocCache(rows as any);
  ok(built.hasHashes === true, "buildIocCache reports that hashes are present");
  ok(built.hasDomains === true, "…and still reports domains");
  __setIocCacheForTests(rows as any);

  // The exact measured case: a log carrying the malware hash.
  const hit = matchHashIocs(T, {
    message: `Process created: C:\\Users\\x\\mimikatz.exe SHA256=${MIMIKATZ}`,
    iocs: [`sha256:${MIMIKATZ}`],
  });
  ok(hit !== null, "a log carrying the Mimikatz hash MATCHES — it produced 0 hits before the fix");
  ok(hit?.ioc.description === "Mimikatz v2.2.0", "…and resolves to the right indicator");
  ok(hit?.hitValue === MIMIKATZ, "…attributing the hit to the hash found in the log");
  ok(hit?.ioc.severity === "critical", "…carrying the indicator's threat level");

  // Message-only and array-only paths each work alone.
  ok(matchHashIocs(T, { message: `sha256=${MIMIKATZ}` }) !== null, "a hash present only in the message matches");
  ok(matchHashIocs(T, { iocs: [`sha256:${MIMIKATZ}`] }) !== null, "a hash present only in the iocs column matches");

  // A global (tenantId null) hash indicator covers every tenant.
  ok(matchHashIocs("some-other-tenant", { iocs: [LOCKBIT] }) !== null,
    "a global hash indicator matches for any tenant");
  // A tenant-scoped one does not leak.
  ok(matchHashIocs("some-other-tenant", { iocs: [MIMIKATZ] }) === null,
    "a tenant-scoped hash indicator does NOT match another tenant's log");

  // Negatives.
  ok(matchHashIocs(T, { iocs: [BENIGN], message: `explorer.exe ${BENIGN}` }) === null,
    "a benign hash does not match");
  ok(matchHashIocs(T, { message: "no hash here" }) === null, "a log with no hash does not match");

  // No regression in the matchers that already worked.
  ok(matchIpIocs(T, "203.0.113.66", "10.0.0.1").length === 1, "IP matching still works");
  ok(matchDomainIocs(T, { message: "beacon to c2.evil-c2.example/x" }) !== null,
    "Domain matching (including subdomains) still works");
  ok(matchIpIocs(T, "10.0.0.1", "10.0.0.2").length === 0, "a benign IP pair still does not match");
}

// ── 4. The declared matchable set matches what is loaded ────────────────────
{
  ok([...MATCHABLE_IOC_TYPES].sort().join(",") === "Domain,Hash,IP",
    "MATCHABLE_IOC_TYPES is exactly the set the cache query loads");
  const rp = read("server/realtimePipeline.ts");
  for (const t of MATCHABLE_IOC_TYPES) {
    ok(rp.includes(`"${t}"`), `\`${t}\` appears in the loader, so the declared set cannot drift from the query`);
  }
  ok(/NOT IN \('IP', 'Domain', 'Hash'\)/.test(rp),
    "the unmatchable-type report excludes exactly the matchable set");
}

// ── 5. The REAL loader, against the real table ──────────────────────────────
// Sections 3-4 inject rows straight into the cache, which cannot see the defect:
// the exclusion lived in the DATABASE QUERY. Seed ioc_entries and drive the
// production refresh, so this fails if Hash ever drops out of the loader again.
const PT = "___ioc_hash_loader_probe___";

async function main() {
  await db.insert(tenants).values({
    id: PT, name: PT, slug: PT, contactEmail: "probe@ioc.test",
  } as any).onConflictDoNothing();
  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${PT}`);

  const SEED: Array<[string, string, string]> = [
    ["IP", "203.0.113.66", "Known C2 IP"],
    ["Domain", "evil-c2.example", "Known C2 domain"],
    ["Hash", MIMIKATZ, "Mimikatz v2.2.0"],
    ["URL", "http://evil-c2.example/x", "Payload URL"],
    ["Email", "phish@evil-c2.example", "Phishing sender"],
  ];
  for (const [type, value, description] of SEED) {
    await db.insert(iocEntries).values({
      type, value, description, source: "MISP", threatLevel: "critical",
      confidence: 100, isActive: true, tenantId: PT,
    } as any);
  }

  await __refreshIocCacheFromDbForTests();

  // The measured case, now through the production load path.
  const hit = matchHashIocs(PT, {
    message: `Process created: C:\\Users\\x\\mimikatz.exe SHA256=${MIMIKATZ}`,
    iocs: [`sha256:${MIMIKATZ}`],
  });
  ok(hit !== null,
    "a Hash indicator loaded by the PRODUCTION query matches a log carrying it — the query excluded Hash entirely before the fix");
  ok(hit?.ioc.description === "Mimikatz v2.2.0", "…resolving to the seeded indicator");

  // The types that already worked must still work through the same load.
  ok(matchIpIocs(PT, "203.0.113.66", "10.0.0.1").length === 1, "the IP indicator still loads and matches");
  ok(matchDomainIocs(PT, { message: "beacon to c2.evil-c2.example/x" }) !== null,
    "the Domain indicator still loads and matches");

  // Deactivating an indicator must still take it out of play.
  await db.update(iocEntries).set({ isActive: false })
    .where(sql`tenant_id = ${PT} AND type = 'Hash'`);
  await __refreshIocCacheFromDbForTests();
  ok(matchHashIocs(PT, { iocs: [`sha256:${MIMIKATZ}`] }) === null,
    "a DEACTIVATED hash indicator stops matching — the isActive filter still applies to the new type");

  await db.execute(sql`DELETE FROM ioc_entries WHERE tenant_id = ${PT}`);
  await db.delete(tenants).where(eq(tenants.id, PT));

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
