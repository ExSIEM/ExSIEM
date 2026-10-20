/** ExSIEM — release regression test. */
/**
 * Every ingest path grades a level the same.
 *
 * Six tables turned a vendor's severity word into the stored `level`: the
 * parsers' normalizeLevel (1,097 parsers), the Go lane's (held to it by
 * tests/loglevel-go-node-parity.test.ts), and four hand-kept copies in the
 * Beats receiver, the HEC formats, the OTLP severityText branch and the
 * auto-normalizer. The four copies disagreed with the parsers and with each
 * other — measured before this change:
 *
 *     word      parsers   Beats   HEC    OTLP   auto-normalizer
 *     notice    warn      warn    warn   info   info
 *     crit      error     error   info   error  error
 *     err       error     error   error  info   error
 *     panic     error     info    info   info   info
 *     warning   warn      warn    warn   warn   "warning"
 *     severe    error     error   error  error  info
 *
 * so the level a record was stored under depended on which listener it came
 * in on, and `level >= warn` gates fired by transport. The four delegate to
 * the parsers' table now; this gate runs the shared vocabulary through every
 * exported table and holds them equal. (The OTLP numeric scale and
 * Check Point's own scale are those formats' own and are not folded.)
 *
 * Run: npx tsx tests/every-ingest-path-grades-a-level-the-same.test.ts   (no database)
 */
process.env.DATABASE_URL ??= "postgresql://test:test@localhost:5432/test";
process.env.SESSION_SECRET ??= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
import { readFileSync } from "node:fs";
import { join } from "node:path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
}

async function main(): Promise<void> {
  const { normalizeLevel } = await import("../server/parsers/common");
  const { levelFrom: beatsLevel } = await import("../server/beatsReceiver");
  const { levelFrom: hecLevel } = await import("../server/hecFormats");
  const { severityToLevel } = await import("../server/otlpIngest");
  const { detectAndNormalize } = await import("../server/autoLogNormalizer");
  const { normalizePushedLevel } = await import("../server/lib/pushIngestRow");

  // The vocabulary the parsers' table knows, plus the words that used to split.
  const words = ["emerg", "emergency", "alert", "crit", "critical", "error", "err", "fatal", "panic", "severe", "disaster", "blocker",
    "warn", "warning", "notice", "notification", "high", "very-high", "major", "important", "average",
    "debug", "trace", "verbose", "info", "informational", "information", "minor", "low", "", "something-no-table-knows", "ERROR", "Warning", "NOTICE"];

  console.log("\n── the receiver tables agree with the parsers' table, word for word ──");
  for (const w of words) {
    const want = normalizeLevel(w);
    ok(beatsLevel(w) === want, `Beats:  "${w}" → ${want}  [got ${beatsLevel(w)}]`);
    ok(hecLevel(w) === want, `HEC:    "${w}" → ${want}  [got ${hecLevel(w)}]`);
    ok(severityToLevel(undefined, w) === want, `OTLP severityText: "${w}" → ${want}  [got ${severityToLevel(undefined, w)}]`);
    ok(normalizePushedLevel(w) === want, `push/batch: "${w}" → ${want}  [got ${normalizePushedLevel(w)}]`);
  }
  console.log("\n── the words that split before, pinned by name ──");
  ok(normalizeLevel("notice") === "warn" && beatsLevel("notice") === "warn" && hecLevel("notice") === "warn" && severityToLevel(undefined, "notice") === "warn", "notice is warn everywhere (it was info over OTLP)");
  ok(hecLevel("crit") === "error", "crit is error over HEC (it was info: the table lacked the abbreviation)");
  ok(severityToLevel(undefined, "err") === "error", "err is error over OTLP (it was info: the regex matched `error` as a substring and nothing shorter)");
  ok(beatsLevel("panic") === "error" && hecLevel("panic") === "error" && severityToLevel(undefined, "panic") === "error", "panic is error on every receiver (it was info on all three)");
  ok(normalizePushedLevel("high") === "warn", "high is warn on the push routes and the batch route (it was info on the push routes and error on the batch route's own table)");
  ok(!/normLvl/.test(readFileSync(join(process.cwd(), "server/routes/socOperations.ts"), "utf8")), "the batch route has no level table of its own");

  console.log("\n── the OTLP numeric scale is still its own ──");
  ok(severityToLevel(21) === "error" && severityToLevel(17) === "error" && severityToLevel(13) === "warn" && severityToLevel(9) === "info" && severityToLevel(5) === "debug", "severityNumber 1–24 buckets unchanged");
  ok(severityToLevel(13, "debug") === "warn", "a severityNumber wins over the text, as before");

  console.log("\n── the auto-normalizer stores the canonical spelling ──");
  const warn = await detectAndNormalize('{"level":"WARNING","message":"disk at 91%","host":"web01"}', "default");
  ok(warn.level === "warn", `a JSON line whose level is WARNING previews as warn, the stored spelling  [got ${JSON.stringify(warn.level)}]`);
  const odd = await detectAndNormalize('{"level":"purple","message":"custom","host":"web01"}', "default");
  ok(odd.level === "info", `an unknown word previews as info, never as itself  [got ${JSON.stringify(odd.level)}]`);
  const crit = await detectAndNormalize('{"severity":"notice","message":"rotated","host":"web01"}', "default");
  ok(crit.level === "warn", `notice previews as warn, as it is stored from every listener  [got ${JSON.stringify(crit.level)}]`);
  const auto = readFileSync(join(process.cwd(), "server/autoLogNormalizer.ts"), "utf8");
  ok(/level: "error" \| "warn" \| "info" \| "debug" \| string;/.test(auto), "the preview type spells the canonical warn");

  console.log("\n── one table: the receivers delegate rather than copy ──");
  for (const [file, re] of [
    ["server/beatsReceiver.ts", /export function levelFrom\([^)]*\)[^{]*\{\s*return normalizeLevel\(v\);\s*\}/],
    ["server/hecFormats.ts", /export function levelFrom\([^)]*\)[^{]*\{\s*return normalizeLevel\(v\);\s*\}/],
    ["server/otlpIngest.ts", /return normalizeLevel\(text \?\? ""\);/],
    ["server/autoLogNormalizer.ts", /return normalizeSharedLevel\(raw\);/],
  ] as const) {
    ok(re.test(readFileSync(join(process.cwd(), file), "utf8")), `${file} delegates to parsers/common normalizeLevel`);
  }
  ok(readFileSync(join(process.cwd(), ".github/workflows/ci.yml"), "utf8").includes("tests/every-ingest-path-grades-a-level-the-same.test.ts"), "wired into ci.yml");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Every ingest path grades a level the same: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { for (const f of fails) console.log("  - " + f); process.exit(1); }
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
