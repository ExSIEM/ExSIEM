/**
 * Runner for the per-rule detection fixtures (tests/rule-fixtures.ts).
 *
 * For each fixture it resolves the named rule to its compiled id, then asserts:
 *   · every `fire` line, run through the REAL parser, makes THAT rule match;
 *   · every `nearMiss` line does NOT make it match.
 *
 * Resolving by name (not "did anything fire?") is the whole point: it pins the
 * specific rule, so a break is caught even when a broader rule still covers the
 * attack. See the header of rule-fixtures.ts for why efficacy alone is blind to
 * this.
 *
 * COVERAGE RATCHET: tests/fixtures/rule-fixture-baseline.json holds the number of
 * distinct rules covered. The run fails if that count drops — coverage can only
 * grow. Bump it with `--update-baseline` after adding fixtures.
 *
 *   DATABASE_URL=…  npx tsx tests/rule-fixtures.test.ts [--update-baseline]
 */

import { readFileSync, writeFileSync, existsSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { ensureRulesLoaded, _fullScanMatchIds, _compiledRulesSnapshot, ruleAppliesTo } from "../server/realtimePipeline";
import { parseLogLine } from "../server/logParsers";
import type { BatchLogEntry } from "../server/batchLogWriter";
import { RULE_FIXTURES } from "./rule-fixtures";
import { RETIRED_RULE_NAMES } from "../server/outOfBoxRules";

const __dirname = dirname(fileURLToPath(import.meta.url));
const BASELINE_PATH = join(__dirname, "fixtures", "rule-fixture-baseline.json");
const UPDATE = process.argv.includes("--update-baseline");

/** Every fixture line is evaluated as an event of this tenant. */
const FIXTURE_TENANT = "default";

/** Parse a raw vendor line the way production ingest does, into a match input. */
function toEvent(line: string): BatchLogEntry {
  const p: any = parseLogLine(line);
  return {
    tenantId: FIXTURE_TENANT,
    source: p?.source ?? "unknown",
    level: p?.level ?? "info",
    category: p?.category ?? "general",
    message: p?.message ?? "",
    sourceIp: p?.sourceIp,
    destinationIp: p?.destinationIp,
    user: p?.user,
    action: p?.action,
    protocol: p?.protocol,
    application: p?.application,
    hostname: p?.hostname,
    port: p?.port,
    rawPayload: { raw: line, parserUsed: p?.parserUsed },
    timestamp: new Date(),
  } as unknown as BatchLogEntry;
}

interface Failure { rule: string; kind: "unknown-rule" | "unseeded-for-tenant" | "should-fire" | "should-not-fire"; detail: string }

async function main(): Promise<void> {
  if (!process.env.DATABASE_URL) {
    console.log("⚠️  DATABASE_URL not set — skipping rule-fixture test.");
    return;
  }
  if (!(await ensureRulesLoaded(60_000))) {
    console.error("  ❌ rules did not load — is the DB seeded?");
    process.exit(1);
  }

  // Build name → set of compiled ids. A name can (accidentally) map to several
  // ids across tenants; a fixture "fires" if the named rule matched under ANY of
  // its ids, and a near-miss fails if it matched under ANY — the strict reading
  // in both directions.
  //
  // Only rules that APPLY to the fixture tenant count (the engine's own strict
  // ruleAppliesTo). A name loaded only under another tenant can never match a
  // "default" event, and counting it here reported every such fixture as "line
  // did NOT match the rule" — which reads as a broken rule. Two triages of this
  // file misread exactly that: the database had the library seeded for
  // freshboot-tenant and 31 AI-security rows for "default", nothing else.
  const idsByName = new Map<string, Set<string>>();
  const tenantsByName = new Map<string, Set<string>>();
  for (const r of _compiledRulesSnapshot()) {
    let t = tenantsByName.get(r.name);
    if (!t) { t = new Set(); tenantsByName.set(r.name, t); }
    t.add(r.tenantId || "<none>");
    if (!ruleAppliesTo(r, FIXTURE_TENANT)) continue;
    let s = idsByName.get(r.name);
    if (!s) { s = new Set(); idsByName.set(r.name, s); }
    s.add(r.id);
  }

  const failures: Failure[] = [];
  const coveredRules = new Set<string>();

  for (const fx of RULE_FIXTURES) {
    // A rule the library RENAMED is still the same detection: outOfBoxRules
    // already records old → new in RETIRED_RULE_NAMES for exactly this reason.
    // Without the redirect a rename read as "coverage regressed", which points
    // the reader at the fixture instead of at the rename that caused it.
    // A null mapping means the rule was deliberately retired with no successor —
    // that IS a real coverage loss and still fails.
    const successor = RETIRED_RULE_NAMES[fx.rule];
    const ruleIds = idsByName.get(fx.rule)
      ?? (typeof successor === "string" ? idsByName.get(successor) : undefined);
    if (!ruleIds || ruleIds.size === 0) {
      const elsewhere = tenantsByName.get(fx.rule)
        ?? (typeof successor === "string" ? tenantsByName.get(successor) : undefined);
      failures.push({ rule: fx.rule, kind: elsewhere ? "unseeded-for-tenant" : "unknown-rule",
        detail: elsewhere
          ? `loaded only for tenant(s) ${[...elsewhere].slice(0, 3).join(", ")} — not for "${FIXTURE_TENANT}", whose events the fixtures are. The database is not seeded for "${FIXTURE_TENANT}" (a booted server seeds every tenant row); this says nothing about the rule itself`
          : "no loaded rule has this exact name — renamed, unseeded, or a fixture typo" });
      continue;
    }
    coveredRules.add(fx.rule);

    const firedBy = (line: string): boolean => {
      const matched = _fullScanMatchIds(toEvent(line));
      for (const id of ruleIds) if (matched.has(id)) return true;
      return false;
    };

    for (const line of fx.fire) {
      if (!firedBy(line)) {
        const p: any = parseLogLine(line);
        failures.push({ rule: fx.rule, kind: "should-fire",
          detail: `line did NOT match the rule. parsed.message="${String(p?.message).slice(0, 90)}"  raw="${line.slice(0, 70)}"` });
      }
    }
    for (const line of fx.nearMiss ?? []) {
      if (firedBy(line)) {
        failures.push({ rule: fx.rule, kind: "should-not-fire",
          detail: `near-miss line WRONGLY matched — the rule is too broad. raw="${line.slice(0, 80)}"` });
      }
    }
  }

  const covered = coveredRules.size;
  const prevBaseline = existsSync(BASELINE_PATH)
    ? JSON.parse(readFileSync(BASELINE_PATH, "utf8")).coveredRules ?? 0 : 0;

  console.log("═══════════════════════════════════════════════════════════");
  console.log(`  Per-rule fixtures: ${RULE_FIXTURES.length} fixtures, ${covered} distinct rules covered`);
  console.log(`  Baseline (ratchet): ${prevBaseline}`);
  console.log("═══════════════════════════════════════════════════════════");

  if (failures.length) {
    console.log(`\n  ❌ ${failures.length} fixture assertion(s) failed:`);
    for (const f of failures) console.log(`   · [${f.kind}] ${f.rule}\n       ${f.detail}`);
  } else {
    console.log("  ✅ every fixture rule fires on its attack lines and ignores its near-misses.");
  }

  if (UPDATE) {
    writeFileSync(BASELINE_PATH, JSON.stringify({ coveredRules: covered }, null, 2) + "\n");
    console.log(`\n  baseline updated → ${covered} covered rules`);
    process.exit(failures.length ? 1 : 0);
  }

  // Ratchet: coverage must never fall. A dropped fixture (or a rule renamed out
  // from under one) shrinks the covered set and fails the run.
  if (covered < prevBaseline) {
    console.log(`\n  ❌ COVERAGE REGRESSED: ${covered} < baseline ${prevBaseline}. A fixture stopped`);
    console.log("     resolving to a real rule. Restore it, or if the rule was intentionally");
    console.log("     removed, run with --update-baseline to lower the ratchet on purpose.");
    process.exit(1);
  }

  if (failures.length) process.exit(1);
  console.log("\n  ✅ rule-fixture net holds.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
