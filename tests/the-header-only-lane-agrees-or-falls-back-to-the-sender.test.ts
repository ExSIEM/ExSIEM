/** ExSIEM — release regression test. */
/**
 * Every shipped parser sample, on both lanes: where is it filed?
 *
 * A node that is parsing header-only — SYSLOG_FAST_LANE, a slow-parse degrade,
 * a quarantined source — reads the syslog header and nothing else. One shape
 * ("<PRI>ISO-timestamp host tag:") was found filed under the sender's address
 * on that lane and under its hostname on the full one, and fixed
 * (tests/a-source-keeps-its-name-when-the-node-parses-header-only.test.ts).
 * This asks the same of every sample in tests/fixtures/parser-corpus.
 *
 * MEASURED: of 3,503 samples, 425 were filed differently on the two lanes. In
 * all but one the header-only lane used the sender's address: the name is in the
 * BODY (a JSON hostname field, CEF dvchost, a Windows event's Computer) or
 * behind a header the header parse does not accept, and only the format parser
 * — which that lane exists to skip — can read it. That is not fixed here.
 * The one: a "<PRI>ISO-timestamp host tag:" line whose BODY also names a host
 * was filed under the header's host on the header-only lane and the body's on
 * the full lane — two names for one device. The header's wins on both now, as
 * it does for every header the parse accepts.
 *
 * WHAT IS PINNED.
 *   1. The header-only lane never files a line under a DIFFERENT NAME than the
 *      full lane: it agrees, or it falls back to the sender's address. (Two
 *      names for one device would be worse than a name and an address.)
 *   2. A line whose syslog header parses is filed the same on both lanes.
 *   3. The number that fall back does not grow, by shape
 *      (tests/fixtures/header-only-lane-fallbacks.json; `--write` after
 *      shrinking it).
 *
 * Run: npx tsx tests/the-header-only-lane-agrees-or-falls-back-to-the-sender.test.ts [--write]
 */
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import worker from "../server/syslogWorker";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const dir = join(import.meta.dirname, "fixtures/parser-corpus");
const BASELINE = join(import.meta.dirname, "fixtures/header-only-lane-fallbacks.json");
const SENDER = "45.83.64.77";

const shape = (l: string) => l.startsWith("{") ? "bare JSON" : /^CEF:/.test(l) ? "bare CEF" : /^LEEF:/.test(l) ? "bare LEEF"
  : /^<\d+>/.test(l) ? "PRI, then a header the header parse does not accept" : /^\w{3}\s+\d+\s[\d:]+\s/.test(l) ? "BSD timestamp, no PRI"
  : /^\d{4}-\d\d-\d\d/.test(l) ? "ISO timestamp first" : /^<\w/.test(l) ? "XML" : "other";

let total = 0, same = 0;
const threw: string[] = [];
const otherName: string[] = [], headerDisagrees: string[] = [];
const fallbacks: Record<string, number> = {};
for (const f of readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
  const cases = JSON.parse(readFileSync(join(dir, f), "utf8"));
  if (!Array.isArray(cases)) continue;
  for (const c of cases) {
    if (typeof c?.line !== "string" || c.line.includes("\n")) continue;
    const full = worker({ lines: [c.line], sourceIp: SENDER })[0], fast = worker({ lines: [c.line], sourceIp: SENDER, fastLane: true })[0];
    if (!full || !fast) continue;
    total++;
    if (full.parseError) threw.push(`${f} ${c.label ?? ""}: ${full.parseError}`);
    if (full.hostname === fast.hostname) { same++; continue; }
    if (fast.hostname !== SENDER) { otherName.push(`${f} ${c.label ?? ""}: full "${full.hostname}", header-only "${fast.hostname}"`); continue; }
    fallbacks[shape(c.line)] = (fallbacks[shape(c.line)] ?? 0) + 1;
  }
}
// A line the header-only lane DID name from its header must be named the same by the full lane.
for (const f of readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
  const cases = JSON.parse(readFileSync(join(dir, f), "utf8"));
  if (!Array.isArray(cases)) continue;
  for (const c of cases) {
    if (typeof c?.line !== "string" || c.line.includes("\n")) continue;
    const full = worker({ lines: [c.line], sourceIp: SENDER })[0], fast = worker({ lines: [c.line], sourceIp: SENDER, fastLane: true })[0];
    if (full && fast && fast.hostname !== SENDER && full.hostname !== fast.hostname) headerDisagrees.push(`${f} ${c.label ?? ""}`);
  }
}

console.log(`\n${total} samples: ${same} filed the same on both lanes, ${total - same} not`);
for (const [k, v] of Object.entries(fallbacks).sort((a, b) => b[1] - a[1])) console.log(`    ${String(v).padStart(4)}  ${k}`);

console.log("\n1. never two names");
ok(total > 3000, `the corpus was read (${total} single-line samples)`);
ok(otherName.length === 0, `the header-only lane never files a line under a different NAME than the full lane (${otherName.length})${otherName.length ? "\n      " + otherName.slice(0, 8).join("\n      ") : ""}`);

// A full parse that THROWS keeps the header's name, which makes the two lanes
// agree — and makes "fewer fallbacks" look like progress. On an ARM64 host this
// gate counted 8 fallbacks against 424 here, and nothing said why. If the format
// parse is failing on this machine, that is the finding, and it is named.
ok(threw.length === 0, `the full lane's format parse threw on no sample (${threw.length})${threw.length ? "\n      " + threw.slice(0, 6).join("\n      ") : ""}`);

console.log("\n2. a header that parses is enough");
ok(headerDisagrees.length === 0, `every line the header-only lane names from its header is named the same by the full lane (${headerDisagrees.length} are not)`);

console.log("\n3. the fallbacks do not grow");
if (process.argv.includes("--write")) {
  writeFileSync(BASELINE, JSON.stringify({ note: "Samples the header-only lane files under the sender's address while the full lane finds a name. Only shrinks. Written by tests/the-header-only-lane-agrees-or-falls-back-to-the-sender.test.ts --write.", total: total - same, byShape: Object.fromEntries(Object.entries(fallbacks).sort()) }, null, 2) + "\n");
  console.log(`  wrote ${BASELINE}`);
} else if (!existsSync(BASELINE)) {
  ok(false, "the baseline exists — run with --write once");
} else {
  const base = JSON.parse(readFileSync(BASELINE, "utf8")) as { total: number; byShape: Record<string, number> };
  const now = total - same;
  ok(now <= base.total, `no more samples fall back to the sender's address than before (${now}, baseline ${base.total})`);
  const grew = Object.entries(fallbacks).filter(([k, v]) => v > (base.byShape[k] ?? 0)).map(([k, v]) => `${k}: ${v} > ${base.byShape[k] ?? 0}`);
  // New samples of a shape that can only be named by its parser raise that shape's count: the total is what must not rise unexplained.
  if (grew.length) console.log(`  - by shape, up since the baseline: ${grew.join("; ")}`);
  ok(now >= base.total, `the baseline is current — fewer fall back now (${now} < ${base.total}): run with --write so the gain cannot be given back`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
