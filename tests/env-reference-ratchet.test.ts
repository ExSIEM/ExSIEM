/**
 * Every environment variable the server reads has an entry in
 * docs/CONFIGURATION.md — or is on the baseline of the ones that do not yet,
 * which may only shrink.
 *
 * CLAUDE.md: "docs/CONFIGURATION.md — The environment-variable reference.
 * Every setting gets an entry here." Nothing enforced it beyond the
 * `[first-run]` sections, and a review of ten files found four settings —
 * DB_MAX_CONNECTIONS, DB_IDLE_TX_TIMEOUT_MS, INGEST_QUEUE_LANES_MAX,
 * INGEST_QUEUE_MAX_DRAIN_MS — that the code reads, the boot log tells the
 * operator to set, and the reference never mentioned. A count of the whole
 * tree put it at 220 of 435. Failing on that number would be a gate nobody
 * can pass, so this is a ratchet in the shape of the lint and module-size
 * ones: a committed baseline of undocumented names, which may only get
 * shorter.
 *
 *   • A name read in server/ with no reference entry and no baseline entry
 *     FAILS: document it in the same change, as the rule says.
 *   • A baseline entry that is now documented, or no longer read, is stale
 *     and FAILS until `--write` records the shorter list. `--write` refuses
 *     to record a longer one.
 *
 * "Read" is `process.env.NAME` or `process.env["NAME"]` in server/**.ts
 * (tests excluded). "Documented" is `NAME` in backticks in the reference —
 * alone or as `NAME=value` — which is how every entry there is written.
 *
 * Usage: npx tsx tests/env-reference-ratchet.test.ts          # gate
 *        npx tsx tests/env-reference-ratchet.test.ts --write  # shrink the baseline
 */
import { readFileSync, writeFileSync, readdirSync, statSync, existsSync } from "fs";
import { dirname, join, relative } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BASELINE = join(ROOT, "tests", "fixtures", "env-reference-baseline.json");
const REFERENCE = join(ROOT, "docs", "CONFIGURATION.md");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

function* walk(dir: string): Generator<string> {
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name.startsWith(".")) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (name.endsWith(".ts") && !/\.(test|spec)\.ts$/.test(name) && !name.endsWith(".d.ts")) yield p;
  }
}

/** name → first file that reads it */
const read = new Map<string, string>();
for (const f of walk(join(ROOT, "server"))) {
  const src = readFileSync(f, "utf8");
  for (const m of src.matchAll(/process\.env\.([A-Z][A-Z0-9_]+)|process\.env\[\s*["']([A-Z][A-Z0-9_]+)["']\s*\]/g)) {
    const name = m[1] ?? m[2];
    if (!read.has(name)) read.set(name, relative(ROOT, f));
  }
}
const reference = readFileSync(REFERENCE, "utf8");
const documented = new Set([...reference.matchAll(/`([A-Z][A-Z0-9_]+)(?:=[^`]*)?`/g)].map((m) => m[1]));
const undocumented = [...read.keys()].filter((n) => !documented.has(n)).sort();

type Baseline = { note: string; undocumented: string[] };

if (process.argv.includes("--write")) {
  const prior: Baseline | null = existsSync(BASELINE) ? JSON.parse(readFileSync(BASELINE, "utf8")) : null;
  const grew = prior ? undocumented.filter((n) => !prior.undocumented.includes(n)) : [];
  if (grew.length && !process.argv.includes("--force")) {
    console.error(`--write refuses to record NEW undocumented settings (the baseline shrinks; it does not grow):\n  ${grew.map((n) => `${n}  (${read.get(n)})`).join("\n  ")}\nGive each an entry in docs/CONFIGURATION.md instead.`);
    process.exit(1);
  }
  const out: Baseline = {
    note: "Written by tests/env-reference-ratchet.test.ts --write. Settings server/ reads that docs/CONFIGURATION.md does not document; this list may only get shorter.",
    undocumented,
  };
  writeFileSync(BASELINE, JSON.stringify(out, null, 2) + "\n");
  console.log(`Wrote ${relative(ROOT, BASELINE)}: ${undocumented.length} undocumented of ${read.size} read.`);
  process.exit(0);
}

console.log(`\n=== env reference ratchet (${read.size} settings read in server/, ${documented.size} names documented) ===`);
ok(read.size >= 300, `the scan finds the settings (${read.size}; a scan that found nothing would prove nothing)`);
ok(documented.size >= 150, `the reference parse finds the entries (${documented.size})`);
ok(read.has("DATABASE_URL") && documented.has("DATABASE_URL"), "…and agrees on the one setting every install has");
ok(existsSync(BASELINE), `baseline exists at ${relative(ROOT, BASELINE)} (run with --write to create it)`);
if (!existsSync(BASELINE)) { console.log(`\n❌ env-reference-ratchet: ${passed} passed, ${failed} failed`); process.exit(1); }
const baseline: Baseline = JSON.parse(readFileSync(BASELINE, "utf8"));
const known = new Set(baseline.undocumented);

const fresh = undocumented.filter((n) => !known.has(n));
ok(fresh.length === 0, fresh.length === 0
  ? "every setting the server reads is documented in docs/CONFIGURATION.md, or was already on the baseline"
  : `${fresh.length} setting(s) read with NO entry in docs/CONFIGURATION.md and not on the baseline — every setting gets an entry (CLAUDE.md):\n      ${fresh.map((n) => `${n}  (${read.get(n)})`).join("\n      ")}`);

const stale = baseline.undocumented.filter((n) => documented.has(n) || !read.has(n));
ok(stale.length === 0, stale.length === 0
  ? `the ${baseline.undocumented.length} baselined settings are all still read and still undocumented`
  : `${stale.length} baseline entry(ies) are stale (now documented, or no longer read) — run --write to lock the gain in:\n      ${stale.join(", ")}`);

console.log(`\n${failed === 0 ? "✅" : "❌"} env-reference-ratchet: ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + failures.join("\n - "));
process.exit(failed === 0 ? 0 : 1);
