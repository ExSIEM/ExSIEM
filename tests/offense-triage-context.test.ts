/**
 * A critical offense must not reach an analyst as 0/100, category "other", with
 * no indicators and no MITRE technique.
 *
 * Build 60's simulated SOC handoff produced twenty automatically-correlated
 * offenses. A representative CRITICAL one carried eight linked alerts, a clear
 * description, an SLA clock, AI controls and one-click containment — and showed
 * a risk score of 0/100, category "other", zero IOCs and artifacts, no inferred
 * kill-chain position, and no MITRE ATT&CK techniques. The alert volume was
 * visible; nothing an analyst prioritises on was. The assessment ranked fixing
 * it P0: "Critical offenses should never appear with zero risk without an
 * explicit explanation."
 *
 * Four separate omissions in one INSERT, three of them sharing a root:
 *
 *   MITRE. correlation_rules.mitre_technique_ids is populated across the shipped
 *   library and alerts has a matching column — but the compiled rule never
 *   carried the value and the alert INSERT never wrote it. So correlation alerts
 *   had no techniques, which is simultaneously why the offense showed no MITRE
 *   mapping, why no kill-chain stage could be inferred (tacticsForAlert derives
 *   tactics from exactly that field), and a large part of why the score was low
 *   (SmartScore's mitreProgression, distinctTacticCount and every technique
 *   bonus read it, so all were structurally zero for correlation offenses).
 *
 *   RISK SCORE. Never set at creation, so the column default 0 stood until the
 *   stitching engine's SmartScore sweep happened to pick the offense up — a
 *   best-effort pass over offenses touched in the last FIVE MINUTES. Miss it
 *   once and the offense is never eligible again: 0/100, permanently, on the
 *   incidents that most need attention.
 *
 *   CATEGORY. createAlertFromRule hard-codes alerts.category to the literal
 *   "other" (a rule's outputCategory is a tactic name, not one of that column's
 *   enum values), and the offense read `alert.category || "other"`. The SOAR
 *   trigger path had already been fixed to read rule.outputCategory instead of
 *   that column; the offense path was missed, so every correlation offense was
 *   filed as "other" no matter what was detected.
 *
 *   IOCs. Only STITCHED offenses ever had ioc_count bumped. An offense opened
 *   from a single alert — the common case — displayed "0 IOCs" beside a
 *   description containing the very addresses that caused it.
 *
 * Usage: npx tsx tests/offense-triage-context.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { randomBytes } from "crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

async function main(): Promise<void> {
  const pipeline = read("server/realtimePipeline.ts");
  const stitching = read("server/alertStitchingEngine.ts");
  const pl: any = await import("../server/realtimePipeline");

  console.log("\n=== a correlation alert carries the rule's MITRE techniques ===");
  {
    ok(/mitreTechniqueIds\?: string\[\] \| null;/.test(pipeline),
      "the compiled rule has somewhere to put them");
    // internList keeps ONE copy of a technique list that every tenant's copy of a rule repeats; the values are the row's.
    ok(/mitreTechniqueIds: Array\.isArray\(rule\.mitreTechniqueIds\) \? (internList\()?rule\.mitreTechniqueIds\)? : null,/.test(pipeline) && /const kept = v\.map\(internText\); lists\.set\(k, kept\); return kept;/.test(pipeline),
      "…the refresh loads them off correlation_rules");
    ok(/fingerprint, duplicate_count, tags, mitre_technique_ids/.test(pipeline),
      "…and the alert INSERT names the column");
    ok(/\(rule\.mitreTechniqueIds \?\? \[\]\)\.length[\s\S]{0,220}NULL::text\[\]/.test(pipeline),
      "…writing the array when the rule has techniques and NULL when it does not");

    // The consumers, so the value of carrying them is not hypothetical.
    ok(/for \(const t of \(alert\.mitreTechniqueIds \|\| \[\]\)\)/.test(stitching),
      "control: SmartScore's technique bonuses read exactly this field…");
    ok(/mitreProgression: maxTacticStage/.test(stitching),
      "…as does kill-chain progression, which was therefore always 0 for correlation offenses");
  }

  console.log("\n=== an offense is never born at 0/100 ===");
  {
    ok(typeof pl.seedRiskScore === "function", "creation seeds a score from what is known");
    ok(pl.seedRiskScore("critical") === 30, `critical → ${pl.seedRiskScore("critical")}, not 0`);
    ok(pl.seedRiskScore("high") === 23, `high → ${pl.seedRiskScore("high")}`);
    ok(pl.seedRiskScore("medium") === 15 && pl.seedRiskScore("low") === 8,
      `medium → ${pl.seedRiskScore("medium")}, low → ${pl.seedRiskScore("low")}`);
    ok(pl.seedRiskScore("nonsense") === 15, "an unknown severity lands mid-scale rather than at zero");
    for (const sev of ["critical", "high", "medium", "low", "", "nonsense"]) {
      ok(pl.seedRiskScore(sev) > 0, `    seed for "${sev}" is above zero`);
    }
    ok(/riskScore: seedRiskScore\(alert\.severity\),/.test(pipeline),
      "…and the offense INSERT uses it");

    // The seed is the SAME base term SmartScore uses, so the refined score moves
    // up with evidence instead of jumping when the sweep lands.
    ok(/score \+= factors\.severityWeight \* 30;/.test(stitching),
      "control: SmartScore's base severity term is severityWeight × 30 — the seed is its floor, not a rival number");
  }

  console.log("\n=== …and an unscored one is still reachable after the 5-minute window ===");
  {
    ok(/riskScore\} IS NULL OR \$\{offenses\.riskScore\} = 0/.test(stitching),
      "the rescore sweep also picks up open offenses still sitting at an unscored 0");
    ok(/orderBy\(desc\(offenses\.lastUpdated\)\)/.test(stitching),
      "…newest first, so a backlog of stale zeros cannot starve fresh incidents");
    ok(/lastUpdated\} >= \$\{new Date\(Date\.now\(\) - 5 \* 60 \* 1000\)\}/.test(stitching),
      "…while the five-minute freshness sweep is unchanged");
    ok(/\.limit\(50\)/.test(stitching), "…and the pass stays bounded");
  }

  console.log("\n=== the offense says what was detected, not \"other\" ===");
  {
    ok(typeof pl.canonicalAlertCategory === "function", "detection categories map onto the alerts enum");
    const enumValues = new Set(["malware", "intrusion", "phishing", "dos", "data_exfil", "policy_violation", "reconnaissance", "other"]);
    const cases: Array<[string, string]> = [
      ["Credential Access", "intrusion"], ["Command and Control", "intrusion"],
      ["Brute Force", "intrusion"], ["Initial Access", "intrusion"],
      ["Ransomware", "malware"], ["Malware", "malware"], ["APT", "malware"],
      ["Phishing", "phishing"], ["Denial of Service", "dos"],
      ["Exfiltration", "data_exfil"], ["Data Exfiltration", "data_exfil"], ["Collection", "data_exfil"],
      ["Reconnaissance", "reconnaissance"], ["Discovery", "reconnaissance"],
      ["Policy Violation", "policy_violation"], ["Compliance", "policy_violation"],
    ];
    for (const [input, want] of cases) {
      const got = pl.canonicalAlertCategory(input);
      ok(got === want, `    "${input}" → ${got}`);
    }
    // Case and whitespace come from a free-text DB column, not a literal.
    ok(pl.canonicalAlertCategory("  credential access  ") === "intrusion",
      "the mapping is case- and whitespace-insensitive, because the column is free text");
    // Unmapped names stay honest rather than being guessed at.
    for (const unknown of ["ICS/OT", "Threat Hunting", "", null, undefined]) {
      const got = pl.canonicalAlertCategory(unknown as any);
      ok(got === "other", `    unmapped ${JSON.stringify(unknown)} → "other", not a guess`);
    }
    ok([...cases.map(([, w]) => w), "other"].every((v) => enumValues.has(v)),
      "every mapped value is a member of the alerts.category enum");

    ok(/\$\{canonicalAlertCategory\(rule\.outputCategory\)\},/.test(pipeline),
      "the alert INSERT writes the mapped category instead of the literal \"other\"");
    ok(/category: rule\?\.outputCategory \|\| alert\.category \|\| "other",/.test(pipeline),
      "…and the offense keeps the rule's SPECIFIC detection category, which is what the analyst reads");
    ok(/createOffenseFromAlert\(alert, tenantId, triggerLog, rule\)/.test(pipeline),
      "…which requires the rule to actually reach the offense creator");
  }

  console.log("\n=== indicators in the triggering evidence are counted ===");
  {
    ok(typeof pl.countIocs === "function", "creation counts IOCs from the alert text");
    const desc = 'Rule "SSH brute force" triggered by log from fw (198.51.100.20): failed password for root from 203.0.113.9';
    ok(pl.countIocs(desc) === 2, `two addresses in a real alert description → ${pl.countIocs(desc)}`);
    ok(pl.countIocs("nothing indicator-shaped here") === 0, "prose with no indicator → 0");
    for (const junk of [null, undefined, "", 42]) {
      ok(pl.countIocs(junk as any) === 0, `    ${JSON.stringify(junk)} → 0 rather than a throw`);
    }
    ok(/iocCount: countIocs\(alert\.description\),/.test(pipeline),
      "…and the offense INSERT uses it, so a single-alert offense is no longer stuck at 0 IOCs");
    ok(/ioc_count = COALESCE\(ioc_count, 0\) \+ \$\{newArtifacts\}/.test(stitching),
      "control: the stitch path still adds to it, so seeding does not double-count — it starts the total");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} offense-triage-context: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("FAILURES:\n - " + fails.join("\n - "));
    console.log("\nAn analyst prioritises on risk, category, indicators and technique.");
    console.log("An offense that ships none of them has shown its alert count and nothing else.");
  }
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
