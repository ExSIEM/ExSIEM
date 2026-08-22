/**
 * The front door must count what the product actually ships.
 *
 * README.md's headline is the first factual claim anyone reads — parser count,
 * rule count, cloud rules, SOAR playbooks — and every one of them is a number
 * that moves when content is added or retired. Nothing checked them, so they
 * drifted, all in the flattering direction:
 *
 *   claim              README      actual
 *   Log Parsers        3,903       3,879
 *   Detection Rules    1,802+      1,592
 *   Cloud Rules        50+         49
 *   SOAR Playbooks     400+        52   (+10 builder templates)
 *
 * The SOAR figure was overstated roughly sevenfold. None of it was deception —
 * five releases of duplicate-rule retirement and ordinary content churn moved
 * the real numbers while the README kept its own, exactly as the rule ledger's
 * baseline went stale for the same reason. A number nobody recomputes is a
 * number that only ever gets more wrong.
 *
 * So the counts are recomputed here from the same sources the seeders use, with
 * no database: a rule has to be in the library to be seeded, and a parser
 * identity has to appear in the parser source to exist.
 *
 * WHY EXACT AND NOT "AT LEAST". A floor ("1,500+") cannot catch the direction
 * this drifted — retirement — and a claim that quietly rounds up is the thing
 * being fixed. Exact numbers mean the README is edited whenever the library is,
 * which is the point.
 *
 * Usage: npx tsx tests/readme-claims-match-source.test.ts
 */
import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { randomBytes } from "crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
// The rule and playbook libraries reach server/db, which throws on an unset
// DATABASE_URL at import time. Nothing here queries; no connection is opened.
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

/** Distinct `parserUsed:` identities across the parser sources — how parser-universe counts them. */
function parserIdentityCount(): number {
  const dir = join(ROOT, "server", "parsers");
  let src = read("server/logParsers.ts");
  for (const f of readdirSync(dir)) {
    if (f.endsWith(".ts")) src += readFileSync(join(dir, f), "utf8");
  }
  return new Set([...src.matchAll(/parserUsed: "([^"]+)"/g)].map((m) => m[1])).size;
}

const fmt = (n: number) => n.toLocaleString("en-US");

async function main(): Promise<void> {
  const readme = read("README.md");
  const [oob, cloud, playbooks, agentRules] = await Promise.all([
    import("../server/outOfBoxRules"),
    import("../server/cloudDetectionRules"),
    import("../server/outOfBoxPlaybooks"),
    import("../server/outOfBoxAgentRules"),
  ]) as any[];

  const correlation = oob.OUT_OF_BOX_RULES.length;
  const cloudRules = cloud.ALL_CLOUD_RULES.length;
  const agent = (Object.values(agentRules).find((v) => Array.isArray(v)) as any[])?.length ?? 0;
  const detectionRules = correlation + cloudRules + agent;
  const seededPlaybooks = playbooks.OUT_OF_BOX_PLAYBOOKS.length;
  const parsers = parserIdentityCount();

  console.log("\n=== the libraries loaded, so the numbers below are real ===");
  ok(correlation > 1000, `correlation rules  ${fmt(correlation)}`);
  ok(cloudRules > 20, `cloud rules        ${cloudRules}`);
  ok(agent > 10, `agent rules        ${agent}`);
  ok(seededPlaybooks > 10, `SOAR playbooks     ${seededPlaybooks}`);
  ok(parsers > 1000, `parser identities  ${fmt(parsers)}`);

  console.log("\n=== README.md states those same numbers ===");
  {
    const claims: Array<[string, number, RegExp]> = [
      ["Log Parsers", parsers, /\*\*([\d,]+) Log Parsers/],
      ["Detection Rules", detectionRules, /·\s*([\d,]+) Detection Rules/],
      ["Cloud Rules", cloudRules, /·\s*([\d,]+) Cloud Rules/],
      ["SOAR Playbooks", seededPlaybooks, /·\s*([\d,]+) SOAR Playbooks/],
    ];
    for (const [label, actual, re] of claims) {
      const m = re.exec(readme);
      const stated = m ? Number(m[1].replace(/,/g, "")) : NaN;
      ok(stated === actual,
        m
          ? `the headline says ${fmt(stated)} ${label}, source has ${fmt(actual)}`
          : `the headline states a ${label} count at all (pattern not found — was the banner reworded?)`);
    }

    // The body repeats two of them; a corrected headline over a stale body is
    // still a wrong README.
    const bodyParsers = /\*\*([\d,]+) Log Parsers\*\* covering every major vendor/.exec(readme);
    ok(bodyParsers && Number(bodyParsers[1].replace(/,/g, "")) === parsers,
      `the body's parser count agrees  [${bodyParsers?.[1] ?? "not found"}]`);
    const bodyCloud = /\*\*([\d,]+) Cloud Detection Rules\*\*/.exec(readme);
    ok(bodyCloud && Number(bodyCloud[1].replace(/,/g, "")) === cloudRules,
      `the body's cloud-rule count agrees  [${bodyCloud?.[1] ?? "not found"}]`);
    const bodyPlaybooks = /\*\*([\d,]+) SOAR Playbooks\*\* seeded out of the box/.exec(readme);
    ok(bodyPlaybooks && Number(bodyPlaybooks[1].replace(/,/g, "")) === seededPlaybooks,
      `the body's playbook count agrees  [${bodyPlaybooks?.[1] ?? "not found"}]`);
  }

  console.log("\n=== EVERY claim in the docs, not the handful this gate happened to name ===");
  {
    // Naming individual lines is how the previous pass left six more behind: the
    // headline and three body repeats were corrected, while "In the box: 3,903
    // log parsers · 1,802+ detection rules", the Works Day One bullet, two
    // architecture-diagram labels, the Out-of-Box Detection heading, the Log
    // Parser Coverage paragraph and two files under docs/ kept the old numbers.
    // A per-line gate is a list that must itself be maintained; a sweep is not.
    // So: find every phrasing anywhere in the docs and check them all.
    const docs: Array<[string, string]> = [
      ["README.md", readme],
      ["docs/SUPPORTED_LOG_SOURCES.md", read("docs/SUPPORTED_LOG_SOURCES.md")],
      ["docs/DESIGN-PARTNERS.md", read("docs/DESIGN-PARTNERS.md")],
    ];
    // Each claim: how it is worded, and what it must equal. `\+?` is matched and
    // then rejected below — a floor is the failure mode, not an escape from it.
    //
    // A claim is a THOUSANDS-GROUPED figure or a "N+" floor: "3,879 log
    // parsers", "400+ SOAR playbooks". A bare small integer is not a product
    // claim — "15 parsers added" in a release note, "3 content-dev pages
    // guarded" — and sweeping those in would make the gate cry wolf until
    // someone deleted it. So the number must either carry a comma group or a
    // trailing "+": both spellings a marketing count actually uses, and neither
    // of which a changelog tally does.
    const N = "(\\d{1,3}(?:,\\d{3})+\\+?|\\d+\\+)";
    const claim = (tail: string) => new RegExp(`${N}\\s+${tail}`, "gi");
    const claims: Array<[string, RegExp, number]> = [
      ["log parsers", claim("(?:log\\s+)?parser(?:s| implementations)\\b"), parsers],
      ["correlation rules", claim("(?:out-of-box\\s+)?correlation rules\\b"), correlation],
      ["detection rules", claim("(?:ATT&CK-mapped\\s+)?detection rules\\b"), detectionRules],
      ["cloud rules", claim("cloud (?:detection )?rules\\b"), cloudRules],
      ["SOAR playbooks", claim("SOAR playbooks\\b"), seededPlaybooks],
    ];
    // Release-history entries quote the numbers a past release found WRONG; they
    // are the record of the drift and must not be rewritten to hide it.
    const isHistory = (line: string) => /^>\s/.test(line.trim()) || /^\|\s*\*\*v?[\d.]+/.test(line.trim());

    let swept = 0, wrong = 0;
    const offenders: string[] = [];
    for (const [name, text] of docs) {
      const lines = text.split("\n");
      for (let n = 0; n < lines.length; n++) {
        if (isHistory(lines[n])) continue;
        for (const [label, re, want] of claims) {
          re.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = re.exec(lines[n]))) {
            swept++;
            const raw = m[1];
            const floor = raw.endsWith("+");
            const stated = Number(raw.replace(/[,+]/g, ""));
            if (stated !== want || floor) {
              wrong++;
              offenders.push(`${name}:${n + 1}  ${label}: states ${raw} — source has ${fmt(want)}`);
            }
          }
        }
      }
    }
    ok(swept >= 10, `the sweep actually found claims to check  [${swept} across ${docs.length} files]`);
    ok(wrong === 0, `every swept claim matches the source${wrong ? `:\n      ${offenders.join("\n      ")}` : ""}`);
  }

  console.log("\n=== and states them as counts, not as open-ended floors ===");
  {
    // "400+" survived being seven times too high precisely because a floor
    // reads as true no matter how far the real number falls.
    const headline = /\*\*Version [\d.]+\*\*[^\n]*/.exec(readme)?.[0] ?? "";
    ok(headline.length > 0, "the version headline line is present");
    ok(!/\d\+\s+(Log Parsers|Detection Rules|Cloud Rules|SOAR Playbooks)/.test(headline),
      `no headline count is written as "N+"  [${headline.slice(headline.indexOf("|") + 1).trim().slice(0, 90)}…]`);
  }

  console.log("\n=== the version surfaces agree, so the front door names this build ===");
  {
    const version = read("VERSION").trim();
    ok(new RegExp(`\\*\\*Version ${version.replace(/\./g, "\\.")}\\*\\*`).test(readme),
      `README names the shipped version  [${version}]`);
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} readme-claims-match-source: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("FAILURES:\n - " + fails.join("\n - "));
    console.log("\nThe README is the product's first factual claim. Update it in the same");
    console.log("commit that changes the library, or it drifts in the flattering direction.");
  }
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
