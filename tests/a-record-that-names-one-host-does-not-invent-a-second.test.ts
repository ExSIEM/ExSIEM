/**
 * A scan finding names one host. It is not a conversation.
 *
 * `parseCensysHost` and `parseNucleiJson` each set `destinationIp` from the
 * scanned host's address, and then — nineteen lines later in one case, three in
 * the other — set `sourceIp` from the SAME expression, under a comment
 * explaining that a finding needs an address to be correlated by. That need was
 * already met by the line above it. The result was that every exposure record
 * and every Nuclei finding claimed the host had connected to itself.
 *
 * That is not a cosmetic duplicate. `sourceIp` and `destinationIp` name the two
 * ends of an observed interaction; a scan finding has one end. Every rule that
 * groups by source->destination got a pair that never existed, every "internal
 * talking to external" view got a self-loop, and an analyst filtering
 * `sourceIp = 10.30.4.11` got findings implying that host initiated something.
 * `nmap-text`, the sibling scanner parser, has always set only `destinationIp`,
 * which is what settled which of the two columns is the right one.
 *
 * `nmap-text` had a smaller version of the same mistake: it took
 * `extractIPs(line)[0]` — the first address in the text — as the destination.
 * For real nmap output that is correct, because a scan report names one host.
 * For a line carrying explicit direction keys it asserted "destination" about a
 * value the document itself labelled `src`.
 *
 * Usage: npx tsx tests/a-record-that-names-one-host-does-not-invent-a-second.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const P = (l: string): any => { try { return parseLogLine(l); } catch { return null; } };

console.log("\na record that names one host does not invent a second\n");

// ── 1. Across the corpus: nobody duplicates an address into both ends ────────
//
// The test is not "src must never equal dst" — plenty of documents genuinely
// repeat an address, and a record that says so twice is reporting, not
// inventing. The line is drawn at whether the DOCUMENT named it more than once.
// If the raw record mentions the address exactly once and the parser filed it
// as both ends, the second end came from the parser.
{
  const dir = join(ROOT, "tests/fixtures/parser-corpus");
  const lines: string[] = [];
  for (const f of readdirSync(dir)) {
    if (!f.endsWith(".json")) continue;
    let j: any; try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    for (const c of (Array.isArray(j) ? j : (j.cases || j.lines || []))) {
      const l = typeof c === "string" ? c : c?.line;
      if (typeof l === "string" && l.trim()) lines.push(l);
    }
  }

  let probed = 0;
  const offenders = new Map<string, string>();
  for (const l of lines) {
    const r = P(l);
    const s = r?.sourceIp, d = r?.destinationIp;
    if (!s || !d) continue;
    probed++;
    if (s !== d) continue;
    // How many times does the raw document actually name this address?
    const mentions = l.split(String(s)).length - 1;
    if (mentions >= 2) continue;          // the record repeats it; that is the vendor's doing
    const pu = String(r?.parserUsed ?? "?");
    if (!offenders.has(pu)) offenders.set(pu, l.slice(0, 100));
  }

  ok(probed >= 150,
    `1: the scan actually ran (probed ${probed} corpus records that carry BOTH addresses)`);
  ok(offenders.size === 0,
    `1: no parser files one address as both ends of an interaction the document names once ` +
    `(${[...offenders.entries()].slice(0, 6).map(([k, v]) => `${k} — ${v}`).join(" | ")})`);
  console.log(`  both-address records: ${probed} probed, ${offenders.size} parsers duplicating`);
}

// ── 2. The two scanner parsers, exactly ──────────────────────────────────────
{
  const censys = P(`{"ip":"203.0.113.42","services":[{"port":22,"service_name":"SSH","transport_protocol":"TCP","source_ip":"167.248.133.42"}],"location":{"country_code":"US"}}`);
  ok(censys?.parserUsed === "censys", `2: the Censys record routes to censys (got ${JSON.stringify(censys?.parserUsed)})`);
  ok(censys?.destinationIp === "203.0.113.42",
    `2: the scanned host is the asset the finding is about (got ${JSON.stringify(censys?.destinationIp)})`);
  ok(censys?.sourceIp == null,
    `2: …and no second party is invented. The only other address in the document is ` +
    `Censys's own scanner, which is not a party to anything in the tenant ` +
    `(got ${JSON.stringify(censys?.sourceIp)})`);

  const nuclei = P(`{"template-id":"CVE-2021-44228","info":{"name":"Log4j RCE","severity":"critical"},"host":"web-01.corp.example","matched-at":"https://10.30.4.11:8443/api","ip":"10.30.4.11","port":"8443","timestamp":"2026-08-06T14:22:31Z"}`);
  ok(nuclei?.parserUsed === "parseNucleiJson", `2: the Nuclei record routes to parseNucleiJson (got ${JSON.stringify(nuclei?.parserUsed)})`);
  ok(nuclei?.destinationIp === "10.30.4.11",
    `2: the scanned host is the destination (got ${JSON.stringify(nuclei?.destinationIp)})`);
  ok(nuclei?.sourceIp == null,
    `2: …and the finding claims no source (got ${JSON.stringify(nuclei?.sourceIp)})`);
  // The address must still be there — the duplicate was removed, not the data.
  ok(nuclei?.hostname === "web-01.corp.example",
    `2: the host NAME is still carried alongside it (got ${JSON.stringify(nuclei?.hostname)})`);
}

// ── 3. nmap: the document's own labels decide ────────────────────────────────
{
  // A line carrying explicit direction keys: the labels win.
  const labelled = P(`2026-08-01T10:00:00 host1 nmap Nmap scan report severity=high msg="test event" src=203.0.113.5 dst=10.0.0.8 user=jdoe status=200 action=blocked`);
  ok(labelled?.destinationIp === "10.0.0.8",
    `3: a labelled destination is the destination, not the first address in the text ` +
    `(got ${JSON.stringify(labelled?.destinationIp)})`);
  ok(labelled?.sourceIp !== labelled?.destinationIp,
    `3: …so the two ends are not the same host (src=${JSON.stringify(labelled?.sourceIp)} ` +
    `dst=${JSON.stringify(labelled?.destinationIp)})`);
}

// ── 4. A record that genuinely repeats an address is left alone ──────────────
//
// Without this, "never let src equal dst" would look like a fix and would be
// wrong: a document that states both ends and gives the same value for each is
// reporting a fact, and the parser's job is to carry it.
{
  const loopback = P(`{"srcIp":"203.0.113.5","dstIp":"203.0.113.5","totBytes":7}`);
  ok(loopback?.sourceIp === "203.0.113.5" && loopback?.destinationIp === "203.0.113.5",
    `4: when the document itself names both ends as the same address, both are kept ` +
    `(got src=${JSON.stringify(loopback?.sourceIp)} dst=${JSON.stringify(loopback?.destinationIp)})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ one host named once stays one host");
