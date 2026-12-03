/**
 * Rule-promise audit — does a rule perform the check its own name advertises?
 *
 * A rule name is a promise to the analyst. This defect class has turned up in
 * every sweep so far and always by accident: "Windows Event 4625 - Account
 * Lockout Spike" matched 4625, a logon failure, not the 4740 lockout its name
 * claims. "Database Schema Modification in Production" read no environment.
 * "Azure Storage Container Made Public" fired on setting a container to `off`,
 * which is the HARDENING action. "Azure AD Privileged Role Assigned" fired on
 * adding somebody to Message Center Reader — at CRITICAL. "Phishing Link Clicked
 * - Multiple Users" counted three CLICKS, so one person clicking the same link
 * three times satisfied it.
 *
 * This checks each promise a name makes against the rule's actual conditions,
 * threshold and fields, so the class stops being found by luck.
 *
 * THIS IS A REPORT, NOT A GATE, AND THAT IS DELIBERATE. Name-matching is a
 * heuristic and its false positives are structural: a rule that expresses
 * "public" as `allUsers` rather than the word, one whose off-hours test is an
 * hour-RANGE regex rather than the word "hour", one whose admin-share test is
 * the name of a tool that only uses admin shares. Every one of those looked
 * like a finding until the check was taught to recognise the real form, and the
 * remainder still contains some. Gating on a heuristic this soft would mean
 * either contorting good rules or disabling the check — so it prints leads and
 * a human decides.
 *
 *   DATABASE_URL=…  npx tsx tools/rule-promise-audit.mjs [SHOW=n]
 *
 * #StumpIndustriesLLC;)
 */
import { runUnderTsx } from "./lib/run-under-tsx.mjs";
runUnderTsx(import.meta.url); // the rule library is TypeScript: under plain `node` this re-runs under tsx
import { randomBytes } from "crypto";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";
if (!process.env.DATABASE_URL) { console.log("⚠️  DATABASE_URL not set — skipping."); process.exit(0); }
const ROOT = new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const rp = await import(ROOT + "/server/realtimePipeline.ts");
await rp.ensureRulesLoaded(60000);
const all = rp._compiledRulesSnapshot().filter((r) => (r.tenantId || "") === "default");

// Strip regex escapes before testing. `\\badmin` in the JSON puts a literal `b`
// immediately before "admin", so a /\badmin/ probe fails on a rule that plainly
// does test for admin — the heuristic was inventing findings.
const blob = (r) => (JSON.stringify(r.conditions ?? []) + " " + JSON.stringify(r.ruleLogic ?? {}))
  .replace(/\\+b/g, " ").replace(/\\+/g, "");
const RANK = { critical: 0, high: 1, medium: 2, low: 3 };

const PROMISES = [
  { name: "a clock", when: /after[\s-]?hours|off[\s-]?hours|out[\s-]?of[\s-]?hours|business hours|\bweekend|\bnight|\b3am|unusual time|odd hours/i,
    // An hour-RANGE regex is the real form: `(19|2[0-3]|0[0-6]):[0-5]\d` reads
    // 19:00-06:59 out of the message timestamp. Looking only for the WORD
    // "hour" missed the rules that actually do the check.
    kept: (r) => /hour|timestamp|\bclock|schedule|weekday/i.test(blob(r))
      || /\d\s*\[?0-5\]?\s*\\?d?\s*:|\(1[89]\||2\[0-3\]|0\[0-6\]|\[0-5\]\\?d/.test(blob(r)) },
  { name: "an environment test", when: /\bin production\b|\bprod\b|\bproduction\b/i,
    kept: (r) => /prod|environment|\benv\b|staging|\btier\b/i.test(blob(r)) },
  { name: "a count above one", when: /\bmultiple\b|\bmass\b|\bbulk\b|\brepeated\b|\bspike\b|\bmany\b|\bnumerous\b|\bburst\b|\d+\s+(failed|attempts|logins|requests)/i,
    // A regex that itself demands "mass"/"bulk"/"multiple" IS asserting the
    // count — from the log line rather than from a window. That is a different
    // concern (whether a product says "mass" about itself) and belongs to the
    // verdict-vocabulary sweep, not here.
    kept: (r) => Number(r.threshold ?? 1) > 1
      || /\bmass\b|\bbulk\b|\bmultiple\b|\brepeated\b|\bspike\b|\d{2,}/i.test(blob(r)) },
  { name: "an external/internet scope", when: /\bexternal\b|\binternet\b|\bpublic\b|\boutbound\b|\bfrom outside\b/i,
    // A cloud rule expresses "public" as the principal the grant names, not as
    // the word: allUsers, allAuthenticatedUsers, public-read, valuesToAdd=all.
    // Without these the audit reported GCP Storage, BigQuery and RDS — all of
    // which DO test it — as missing the check.
    kept: (r) => /external|internet|public|outbound|direction|sourceIp|source_ip|src_ip|destinationIp|0\.0\.0\.0|\bwan\b|allUsers|allAuthenticatedUsers|public-read|valuesToAdd|principal/i.test(blob(r)) },
  { name: "the event id in its name", when: /\b(?:event\s?id|eventid|event)\s*(\d{3,5})\b/i,
    kept: (r) => { const m = /\b(?:event\s?id|eventid|event)\s*(\d{3,5})\b/i.exec(r.name); return !m || blob(r).includes(m[1]); } },
  { name: "a privileged-principal test", when: /\bprivileged\b|\badmin(istrator)?\b|\broot\b|\bdomain admin\b/i,
    kept: (r) => /privileg|\badmin|\broot\b|sudo|elevat|system:masters|uid=0|\bsa\b/i.test(blob(r)) },
  { name: "a distinct-entity count", when: /\bdistinct\b|\bunique\b|\bdifferent\b|\bmultiple (accounts|users|hosts|resources)\b/i,
    kept: (r) => Boolean(r.uniqueField) },
];

const rows = [];
for (const r of all) {
  for (const p of PROMISES) {
    if (!p.when.test(r.name)) continue;
    if (p.kept(r)) continue;
    rows.push({ rule: r.name, sev: r.outputSeverity ?? r.severity ?? "?", promise: p.name,
                cond: JSON.stringify(r.conditions ?? []).slice(0, 130) });
  }
}
rows.sort((a, b) => (RANK[a.sev] ?? 9) - (RANK[b.sev] ?? 9) || a.promise.localeCompare(b.promise));
const byPromise = new Map();
for (const x of rows) byPromise.set(x.promise, (byPromise.get(x.promise) ?? 0) + 1);
console.log(`\n  ${all.length} rules checked against ${PROMISES.length} promises their names make`);
console.log(`  ${rows.length} rules do not perform a check their own name advertises\n`);
for (const [k, v] of [...byPromise.entries()].sort((a, b) => b[1] - a[1]))
  console.log(`    ${String(v).padStart(3)}  missing ${k}`);
console.log("");
const SHOW = Number(process.env.SHOW ?? "30");
for (const x of rows.slice(0, SHOW)) {
  console.log(`  [${x.sev}] ${x.rule}`);
  console.log(`        promises ${x.promise}; conditions: ${x.cond}`);
}
if (rows.length > SHOW) console.log(`\n  … and ${rows.length - SHOW} more`);
console.log("\n───────────────────────────────────────────────────────────────");
console.log("  Read before quoting: these are LEADS. The check is name-matching");
console.log("  and its false positives are structural — a rule can express");
console.log("  \"public\" as `allUsers`, off-hours as an hour-range regex, or an");
console.log("  admin-share test as the name of a tool that only uses admin");
console.log("  shares. Each of those read as a finding until the check learned");
console.log("  the real form, and the remainder still holds some. Nothing here");
console.log("  fails a build; a human decides.");
console.log("───────────────────────────────────────────────────────────────\n");
process.exit(0);
