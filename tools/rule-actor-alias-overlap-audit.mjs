/**
 * Actor-alias overlap audit — does one detection raise one critical, or several?
 *
 * THE GAP THIS FILLS. `RETIRED_RULE_NAMES` in server/outOfBoxRules.ts already
 * folds duplicate actor rules into one survivor, and tests/apt-alias-
 * consolidation.test.ts holds that fold for the three families it was written
 * about. Neither stops a NEW pack from shipping another rule for an actor the
 * map already consolidated: the map is a list of names retired in the past, not
 * an invariant about the library's present state.
 *
 * One did exactly that. Build 52 shipped "Midnight Blizzard Russia-Nexus
 * Credential Attack" in pack12 alongside the consolidated "APT29 Cozy Bear TTPs
 * Detected", both enabled, both threshold-one, both CRITICAL, both matching
 * SUNBURST — so a single SolarWinds detection put two identical criticals in
 * the queue under two of the group's names (B52-DET-001). The retirement map
 * predated the pack and could not see it.
 *
 * HOW IT WORKS. For each actor family below, walk its representative indicators
 * through the REAL parser and the REAL compiled-rule matcher — not the source
 * text — and count the enabled threshold-one rules that fire and belong to that
 * family. More than one is a duplicate critical for one event. The families
 * name themselves by an alias pattern, so a rule joining a family by any of the
 * group's names is counted whichever pack it arrives from.
 *
 * WHY THRESHOLD-ONE ONLY. A rule with threshold > 1 needs corroboration before
 * it alerts; it does not put a critical in the queue off one line, so it is not
 * part of the duplication this audit is about.
 *
 * COVERAGE IS ASSERTED WHERE IT WAS PROMISED. Consolidating rules is only safe
 * if the survivor still matches everything the retired ones did, so a family
 * that RETIRED_RULE_NAMES has actually consolidated sets `contract: true` and
 * its indicators must each still fire — a silent coverage hole is the failure
 * mode a careless merge produces, and it fails the audit as loudly as a
 * duplicate. Families with no merge behind them carry no such promise: their
 * indicators are duplicate probes only. An indicator that matches nothing there
 * is reported for information and fails nothing, because whether the library
 * ought to cover it is a content decision this audit has no standing to make.
 *
 *   DATABASE_URL=…  npx tsx tools/rule-actor-alias-overlap-audit.mjs
 *
 * #StumpIndustriesLLC;)
 */
import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
import { randomBytes } from "crypto";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

if (!process.env.DATABASE_URL) {
  console.log("⚠️  DATABASE_URL not set — skipping.");
  process.exit(0);
}

const ROOT = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const rp = await import(ROOT + "/server/realtimePipeline.ts");
const { parseLogLine } = await import(ROOT + "/server/logParsers.ts");

const TENANT = process.env.ALIAS_AUDIT_TENANT || "default";

if (!(await rp.ensureRulesLoaded(60_000))) {
  console.log("  ❌ rules did not load — is the DB seeded?");
  process.exit(1);
}
const meta = new Map();
for (const r of rp._compiledRulesSnapshot()) {
  if ((r.tenantId || "") !== TENANT) continue;
  meta.set(r.id, { name: r.name, sev: r.severity ?? "?", thr: r.threshold ?? 1 });
}
if (meta.size === 0) {
  console.log(`  ❌ no compiled rules for tenant "${TENANT}" — nothing to audit.`);
  process.exit(1);
}

/**
 * Actor families. `alias` matches a RULE NAME into the family; `indicators` are
 * observables walked through the matcher. `contract: true` marks a family whose
 * consolidation is declared in RETIRED_RULE_NAMES — there, every indicator is
 * also a coverage promise the merge made, and losing one is a failure.
 *
 * Adding a family here is cheap and is the right response to any future actor
 * that accumulates a second name in the library.
 */
const FAMILIES = [
  {
    family: "APT29 / Cozy Bear / Midnight Blizzard / NOBELIUM",
    contract: true,
    alias: /APT\s?29|Cozy\s?Bear|Midnight\s?Blizzard|NOBELIUM|UNC2452|Dark\s?Halo/i,
    indicators: [
      // The consolidated survivor's own indicators.
      "SUNBURST", "TEARDROP", "SUNSPOT", "RAINDROP", "EnvyScout", "BEATDROP",
      "BOOMBOX", "avsvmcloud.com", "NOBELIUM", "Midnight Blizzard", "APT29",
      // Folded in from "Midnight Blizzard Russia-Nexus Credential Attack"
      // (retired 2.1062.0). These are the audit's real regression probes: if a
      // future edit trims the survivor's pattern back, they go dark first.
      "UNC2452", "Dark Halo", "MagicWeb", "FOGGYWEB", "GoldMax", "GoldFinder",
    ],
  },
  {
    family: "APT41 / Winnti / Barium / Double Dragon",
    contract: true,
    alias: /APT\s?41|Winnti|Barium|Double\s?Dragon|POISONPLUG/i,
    indicators: ["ShadowPad", "PlugX", "MessageTap", "POISONPLUG", "Winnti", "CROSSWALK"],
  },
  {
    family: "Cobalt Strike",
    contract: true,
    alias: /Cobalt\s?Strike/i,
    indicators: [
      "Cobalt Strike Beacon", "cobaltstrike payload", "artifact.exe",
      "beacon.dll", "malleable C2 profile", "beacon sleep jitter", "msf beacon",
    ],
  },
  {
    family: "Sandworm / VOODOO BEAR",
    contract: false,
    alias: /Sandworm|VOODOO\s?BEAR/i,
    indicators: ["Industroyer2", "CaddyWiper", "HermeticWiper"],
  },
  {
    family: "Lazarus / Hidden Cobra",
    contract: false,
    alias: /Lazarus|Hidden\s?Cobra/i,
    indicators: ["AppleJeus", "BLINDINGCAN"],
  },
];

/** Single-event rules that fire on a raw vendor line, through the real parser. */
function firing(raw) {
  const p = parseLogLine(raw);
  const ev = {
    tenantId: TENANT, source: p?.source ?? "unknown", level: p?.level ?? "info",
    category: p?.category ?? "general", message: p?.message ?? "",
    sourceIp: p?.sourceIp, user: p?.user, action: p?.action,
    rawPayload: { raw }, timestamp: new Date(),
  };
  return [...rp._fullScanMatchIds(ev)]
    .map((id) => meta.get(id))
    .filter(Boolean)
    .filter((m) => m.thr <= 1);
}

const edr = (detect) =>
  `<13>Aug  3 12:00:00 WIN01 CrowdStrike: DetectionSummaryEvent DetectName="${detect}" Severity=Critical ComputerName=FIN-WS-04`;

console.log(`\n  Actor-alias overlap audit — tenant "${TENANT}", ${meta.size} compiled rule(s)\n`);

const duplicates = [];
const uncovered = [];   // a consolidation promised these and no longer keeps it — a failure
const unmatched = [];   // no merge promised these; reported, not enforced
let probes = 0;

for (const { family, alias, indicators, contract } of FAMILIES) {
  // A family with no rule at all is not this audit's business — it means the
  // library simply does not cover that actor, which is a content decision.
  const present = [...meta.values()].filter((m) => alias.test(m.name));
  if (present.length === 0) {
    console.log(`  ○ ${family} — no rules in library, skipped`);
    continue;
  }
  let worst = 0;
  for (const indicator of indicators) {
    probes++;
    const hits = firing(edr(indicator)).filter((f) => alias.test(f.name));
    worst = Math.max(worst, hits.length);
    if (hits.length > 1) {
      duplicates.push({ family, indicator, names: hits.map((h) => h.name) });
    } else if (hits.length === 0) {
      (contract ? uncovered : unmatched).push({ family, indicator });
    }
  }
  const status = worst > 1 ? "✗" : "✓";
  const scope = contract ? "consolidated" : "probe-only";
  console.log(`  ${status} ${family} [${scope}] — ${present.length} rule(s), worst case ${worst} critical(s) per detection`);
}

console.log(`\n  ${probes} indicator probe(s) through the real parser and matcher.`);

if (unmatched.length) {
  console.log(`\n  ℹ ${unmatched.length} probe indicator(s) matched no rule in a family this audit makes no`);
  console.log("    coverage promise about. Not a failure — these rules require their own");
  console.log("    corroborating wording, and whether they should is a content decision:\n");
  for (const u of unmatched) console.log(`      ${u.family}: "${u.indicator}"`);
}

if (uncovered.length) {
  console.log(`\n❌ ${uncovered.length} indicator(s) a consolidation promised raise NO rule — coverage was lost:\n`);
  for (const u of uncovered) console.log(`   ${u.family}\n     "${u.indicator}" matches nothing`);
}

if (duplicates.length) {
  console.log(`\n❌ ${duplicates.length} indicator(s) raise MORE THAN ONE threshold-one rule for one actor:\n`);
  for (const d of duplicates) {
    console.log(`   ${d.family}\n     "${d.indicator}" → ${d.names.length} criticals: ${d.names.join(" + ")}`);
  }
  console.log("\n   One event, one alert. Pick the canonical rule for the family, fold the");
  console.log("   duplicate's unique indicators into it, and declare the retirement in");
  console.log("   RETIRED_RULE_NAMES (server/outOfBoxRules.ts) so existing installs stop");
  console.log("   running the old row. Do not simply delete the source definition — the");
  console.log("   seeder identifies rules by name and the orphan would outlive the fix.");
}

if (duplicates.length || uncovered.length) process.exit(1);

console.log("\n✅ One actor, one threshold-one critical — and every declared indicator still fires.\n");
process.exit(0);
