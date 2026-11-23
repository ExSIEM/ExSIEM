/**
 * The free-feed catalogue, and the parser that stops it lying about provenance.
 *
 * The install shipped two feeds, both abuse.ch, and one text parser —
 * parseAbuseCHCSV — which stamps EVERY indicator it produces with
 * `source: "abusech"`, `tags: ["abuse.ch", …]`, `confidence: 80` and
 * `threatLevel: "high"`. Those constants are fine for the two feeds it was
 * written for. Push Blocklist.de or Spamhaus through it and every indicator
 * arrives filed under abuse.ch's name with a confidence nobody assessed — so an
 * analyst filtering by source, or weighing how much an alert is worth, reads a
 * fabricated provenance. In a SIEM the provenance IS the evidence, so adding
 * feeds without fixing that would have been worse than adding none.
 *
 * This pins three things:
 *   1. every catalogue entry is internally coherent and safe to seed;
 *   2. the plain-list parser reports the PUBLISHER, per-feed confidence, and the
 *      comment conventions these specific feeds use;
 *   3. the catalogue never silently degrades — no key-requiring feed is seeded,
 *      no duplicate URLs, and nothing claims a verification that never happened.
 *
 * Run: npx tsx tests/threat-feed-catalogue.test.ts
 */
import {
  FEED_CATALOGUE, catalogueFeed, catalogueFeedByUrl, defaultCatalogueFeeds,
  type CatalogueFeed,
} from "../server/threatFeedCatalogue";

let pass = 0, fail = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { pass++; console.log("  ✓ " + m); }
  else { fail++; fails.push(m); console.log("  ✗ FAIL: " + m); }
};

const VALID_TYPES = new Set(["taxii", "misp", "csv", "json", "abusech", "otx", "plaintext"]);
const VALID_INDICATORS = new Set(["ip", "domain", "url", "hash_md5", "hash_sha1", "hash_sha256", "email", "cve", "cidr"]);
const VALID_LEVELS = new Set(["critical", "high", "medium", "low"]);

console.log("\n=== the catalogue is a real improvement in coverage ===");
{
  ok(FEED_CATALOGUE.length >= 12, `the catalogue offers ${FEED_CATALOGUE.length} feeds (was 2 hard-coded)`);
  ok(defaultCatalogueFeeds().length >= 6, `${defaultCatalogueFeeds().length} are seeded into a new tenant (was 2)`);
  const publishers = new Set(FEED_CATALOGUE.map((f) => f.publisher));
  ok(publishers.size >= 7, `across ${publishers.size} independent publishers — one publisher's outage is not total blindness`);
  const seededPublishers = new Set(defaultCatalogueFeeds().map((f) => f.publisher));
  ok(seededPublishers.size >= 4, `the SEEDED set spans ${seededPublishers.size} publishers, not just abuse.ch`);
  for (const kind of ["ip", "url", "domain"]) {
    ok(defaultCatalogueFeeds().some((f) => f.indicator === kind), `a new install gets ${kind} coverage out of the box`);
  }
}

console.log("\n=== every entry is coherent ===");
{
  const keys = new Set<string>();
  const urls = new Set<string>();
  let bad = 0;
  for (const f of FEED_CATALOGUE) {
    const why: string[] = [];
    if (!f.key || keys.has(f.key)) why.push("key missing or duplicated");
    if (!f.name || !f.publisher) why.push("no name/publisher");
    if (!VALID_TYPES.has(f.type)) why.push(`type ${f.type}`);
    if (!VALID_INDICATORS.has(f.indicator)) why.push(`indicator ${f.indicator}`);
    if (!VALID_LEVELS.has(f.threatLevel)) why.push(`threatLevel ${f.threatLevel}`);
    if (!(f.confidence >= 0 && f.confidence <= 100)) why.push(`confidence ${f.confidence}`);
    if (!Array.isArray(f.tags) || f.tags.length === 0) why.push("no tags");
    if (!f.licence) why.push("no licence recorded");
    if (!f.notes) why.push("no notes");
    let u: URL | null = null;
    try { u = new URL(f.url); } catch { why.push("unparsable url"); }
    if (u && u.protocol !== "https:") why.push("not https");
    if (urls.has(f.url)) why.push("duplicate url");
    keys.add(f.key); urls.add(f.url);
    if (why.length) { bad++; console.log(`      ${f.key}: ${why.join("; ")}`); }
  }
  ok(bad === 0, `all ${FEED_CATALOGUE.length} entries are complete, https, and uniquely keyed`);
}

console.log("\n=== a feed that needs a key is never seeded ===");
{
  // Seeding one would poll, fail authentication, and leave a red feed in every
  // new tenant that nobody asked for.
  const seededNeedingKey = FEED_CATALOGUE.filter((f) => f.seededByDefault && f.requiresKey);
  ok(seededNeedingKey.length === 0, `no key-requiring feed is auto-seeded${seededNeedingKey.length ? ` (${seededNeedingKey.map((f) => f.key).join(", ")})` : ""}`);
}

console.log("\n=== confidence is a judgement per feed, not a constant ===");
{
  const levels = new Set(FEED_CATALOGUE.map((f) => f.confidence));
  ok(levels.size >= 5, `the catalogue uses ${levels.size} distinct confidence values — the old parser gave everything 80`);
  const c2 = catalogueFeed("abusech-feodo-c2");
  const scanners = catalogueFeed("blocklist-de-all");
  ok(!!c2 && !!scanners, "both a curated C2 feed and a broad attacker list are present");
  ok((c2?.confidence ?? 0) > (scanners?.confidence ?? 100),
    `a curated C2 list outranks a high-volume report list (${c2?.confidence} > ${scanners?.confidence})`);

  // Tor is context, not an accusation. Scoring it like malware infrastructure
  // manufactures incidents out of privacy-conscious users.
  const tor = catalogueFeed("tor-exit-nodes");
  ok(!!tor, "the Tor exit list is catalogued");
  ok(tor?.threatLevel === "low" && (tor?.confidence ?? 100) <= 50,
    `…as low-threat context (level=${tor?.threatLevel}, confidence=${tor?.confidence}), not as malicious`);
  ok(!tor?.seededByDefault, "…and is opt-in, so no install starts alerting on Tor by default");
  ok(!(tor?.tags ?? []).some((t) => /malware|c2|botnet/i.test(t)), "…and is not tagged as malware/C2");
}

console.log("\n=== a licence that restricts commercial use is opt-in, never a default ===");
{
  // Detect a RESTRICTION, not the word. CINS publishes "free for commercial and
  // non-commercial use" — permissive — and a naive /non-commercial/ match filed
  // it as restricted, which this gate caught on its first run. A licence test
  // that cannot tell a grant from a limit is worse than none: it would push
  // genuinely free feeds out of the seeded set.
  const RESTRICTED = /BY-NC|commercial use requires|non-commercial use only|free for non-commercial/i;
  const restrictive = FEED_CATALOGUE.filter((f) => RESTRICTED.test(f.licence));
  ok(restrictive.length > 0, `the catalogue records ${restrictive.length} feed(s) with a commercial-use restriction rather than hiding them`);
  ok(!RESTRICTED.test("Free for commercial and non-commercial use, per publisher"),
    "a licence that GRANTS commercial use is not read as restricting it");
  ok(RESTRICTED.test("CC BY-NC-SA 4.0") && RESTRICTED.test("free for non-commercial use; commercial use requires a licence"),
    "…while real restrictions still are");
  const seededRestrictive = restrictive.filter((f) => f.seededByDefault);
  ok(seededRestrictive.length === 0,
    `none is seeded automatically${seededRestrictive.length ? ` (${seededRestrictive.map((f) => f.key).join(", ")})` : ""} — that choice belongs to the operator`);
}

console.log("\n=== nothing claims a verification that did not happen ===");
{
  // `verified: true` says the URL was fetched from this repository's environment
  // and its format confirmed. Most publishers' hosts are refused by the build
  // environment's egress proxy, so most entries are, honestly, unverified.
  //
  // An entry may claim it only with the evidence beside it: the head of the body
  // that was fetched, recorded under tests/fixtures/feed-samples/<key>.txt, which
  // the REAL parser must turn into indicators of exactly the kind the entry says
  // it carries, attributed to its publisher. A flag flipped with no recorded
  // body, or a body the parser reads as something else, fails here.
  const { existsSync, readFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://unused:unused@127.0.0.1:1/unused";
  const { randomBytes } = await import("node:crypto");
  if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
  if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("base64");
  const { parseFeedBody } = await import("../server/threatIntelHub");
  const claiming = FEED_CATALOGUE.filter((f) => f.verified);
  const unclaimed = FEED_CATALOGUE.filter((f) => !f.verified);
  ok(unclaimed.length > 0, `${unclaimed.length} entries still say plainly that they were never fetched here`);
  for (const f of claiming) {
    const sample = join(import.meta.dirname, "fixtures", "feed-samples", `${f.key}.txt`);
    if (!existsSync(sample)) { ok(false, `${f.key} claims verification and has a recorded body  [missing ${sample}]`); continue; }
    const body = readFileSync(sample, "utf8");
    const lines = body.split(/\r?\n/).filter((l) => l.trim() && !/^\s*[#;]/.test(l));
    const iocs = parseFeedBody({ type: f.type, url: f.url, name: f.name }, body);
    ok(lines.length >= 5 && iocs.length === lines.length,
      `${f.key}: the parser reads every line of the recorded body as an indicator  [${iocs.length}/${lines.length}]`);
    ok(iocs.every((i) => i.type === f.indicator), `…all of the kind the entry declares (${f.indicator})  [${[...new Set(iocs.map((i) => i.type))].join(", ")}]`);
    ok(iocs.every((i) => i.source === f.publisher && i.confidence === f.confidence),
      `…attributed to ${f.publisher} at the entry's own confidence`);
  }
  const noEvidence = claiming.filter((f) => !existsSync(join(import.meta.dirname, "fixtures", "feed-samples", `${f.key}.txt`)));
  ok(noEvidence.length === 0, `no entry claims a fetch it has no record of${noEvidence.length ? ` (${noEvidence.map((f) => f.key).join(", ")})` : ""}`);
}

console.log("\n=== URL lookup returns the publisher's own attribution ===");
{
  const feodo = catalogueFeedByUrl("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt");
  ok(feodo?.key === "abusech-feodo-c2", "an exact URL resolves to its catalogue entry");
  ok(catalogueFeedByUrl("https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt/")?.key === "abusech-feodo-c2",
    "a cosmetic trailing slash does not cost an indicator its provenance");
  ok(catalogueFeedByUrl("https://FEODOTRACKER.abuse.ch/downloads/ipblocklist_recommended.txt")?.key === "abusech-feodo-c2",
    "host case does not either");
  ok(catalogueFeedByUrl("https://example.invalid/list.txt") === undefined, "an unknown URL resolves to nothing, not to a wrong publisher");
  ok(catalogueFeedByUrl("") === undefined, "an empty URL resolves to nothing");
  ok(catalogueFeedByUrl("not a url") === undefined, "a malformed URL resolves to nothing");
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
