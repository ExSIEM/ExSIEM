/** ExSIEM — release regression test. */
/**
 * Every shipped alert-triggered playbook can be reached by a shipped rule, and
 * none is reached by accident.
 *
 * checkPlaybookTriggers weighs each playbook's trigger against the alert a rule
 * raises. Until 2026-12-31 it compared:
 *   - categories with the rule's detection category only ("Brute Force",
 *     "Credential Access"), so the bindings written in the alert's category
 *     (alertCategories ["malware"], ["intrusion"], ["dos"] …) matched nothing;
 *   - ruleNames with the alert title, "Correlation: <rule name>", while the
 *     bindings name the titles rules declare ("DCSync Attack Detected"), which
 *     that string never contains;
 *   - names as plain substrings, so the binding "RCE" matched "Brute Fo-rce"
 *     and "Log Sou-rce": every brute-force alert queued the isolate-host
 *     "Critical Vulnerability Patch Response".
 * Fifteen of the shipped alert-triggered playbooks could never run.
 *
 * This replays the engine's matcher (playbookTriggerMatches, the function
 * checkPlaybookTriggers calls) over the alert every shipped rule raises — its
 * severity, detection category, canonical category, title, name and declared
 * title — with no database.
 *
 *   npx tsx tests/shipped-playbooks-trigger-on-shipped-rules.test.ts
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// The modules pull in the storage layer; it needs these set, not reachable.
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.DATABASE_URL = "postgresql://none:none@127.0.0.1:1/none";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); }
};
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (f: string) => readFileSync(join(ROOT, f), "utf8");

const oob: any = await import("../server/outOfBoxRules");
const { isSafeRegexShape } = await import("../server/customParserEngine");
const { ALL_CLOUD_RULES } = await import("../server/cloudDetectionRules");
const { ALL_AI_SECURITY_RULES } = await import("../server/aiSecurityRules");
const { canonicalAlertCategory } = await import("../server/realtimePipeline");
const { OUT_OF_BOX_PLAYBOOKS } = await import("../server/outOfBoxPlaybooks");
const { playbookTriggerMatches, namedIn } = await import("../server/soarEngine");

const asRule = (r: any) => ({
  name: r.name, severity: String(r.outputSeverity ?? r.severity ?? "medium").toLowerCase(),
  category: r.outputCategory ?? r.category ?? null, alertTitle: r.alertTitle ?? null,
});
const rules = [
  ...oob.resolveRuleLibrary(oob.OUT_OF_BOX_RULES, isSafeRegexShape).filter((r: any) => r.isEnabled !== false),
  ...ALL_CLOUD_RULES.filter((r: any) => r.enabled !== false),
  ...ALL_AI_SECURITY_RULES.filter((r: any) => r.enabled !== false),
].map(asRule);
/** The alert a rule raises, as soarContext hands it to the matcher. */
const alertOf = (r: ReturnType<typeof asRule>) => ({
  severity: r.severity, category: r.category, canonicalCategory: canonicalAlertCategory(r.category),
  title: `Correlation: ${r.name}`, ruleName: r.name, ruleAlertTitle: r.alertTitle,
});
const byName = new Map(rules.map((r) => [r.name, r]));
const playbook = (name: string) => OUT_OF_BOX_PLAYBOOKS.find((p: any) => p.name === name);
const fires = (pbName: string, ruleName: string) => {
  const p = playbook(pbName), r = byName.get(ruleName);
  return !!p && !!r && playbookTriggerMatches(p.triggerConditions, alertOf(r));
};

console.log("\n1. names match at a word start, not inside a word");
ok(namedIn("Correlation: VPN Brute Force", "Brute Force") && !namedIn("Correlation: VPN Brute Force", "RCE"),
  `"RCE" is not in "Brute Force"`);
ok(namedIn("LockBit Ransomware Indicators", "Ransomware Indicator") && namedIn("Low-and-Slow Password Spraying", "Password Spray"),
  "a binding still matches the plural and the -ing form of its words");
ok(namedIn("ProxyLogon / Exchange RCE Attempt", "RCE") && !namedIn("NoSQL Injection Attack", "SQL Injection"),
  `"RCE" matches the word RCE; "SQL Injection" is not inside "NoSQL Injection"`);

console.log("\n2. the playbooks that could never run now can");
ok(rules.length > 1000, `the shipped rules were read (${rules.length})`);
const revived: [string, string][] = [
  ["Privileged Account Takeover Response", "DCSync Attack - Directory Replication Request"],
  ["Ransomware Attack Response", "Shadow Copy Deletion"],
  ["Malware Outbreak Response", "Shadow Copy Deletion"],
  ["Compromised Credentials Response", "Service Account Password Spray"],
  ["Cloud IAM Privilege Escalation Response", "Azure Global Administrator Role Assigned"],
  ["Web Application Attack Response", "Web Shell Upload or Access Detected"],
  ["Zero-Day Vulnerability Exploitation Response", "Log4Shell / Log4j Exploit Attempt"],
  ["Lateral Movement Containment", "Pass-the-Hash Detected"],
  ["Threat Hunt — IOC Campaign Sweep", "Threat Intel - IOC Hash Match"],
  ["DDoS Attack Mitigation", "Slowloris / Slow HTTP DoS Attack"],
  ["API Security Incident Response", "SQL Injection Attempt"],
  ["SQL Injection Attack Response", "SQL Injection Attempt"],
  ["Ransomware Rapid Response", "LockBit Ransomware Indicators"],
];
for (const [p, r] of revived) ok(fires(p, r), `"${r}" triggers "${p}"`);

console.log("\n3. and none is triggered by accident");
const bruteForce = rules.filter((r) => /brute force/i.test(r.name));
const misfires = bruteForce.filter((r) => fires("Critical Vulnerability Patch Response", r.name)).map((r) => r.name);
ok(bruteForce.length >= 4 && misfires.length === 0,
  `no brute-force rule queues the isolate-host vulnerability playbook (${bruteForce.length} rules; ${misfires.join("; ") || "none"})`);
ok(!fires("SQL Injection Attack Response", "NoSQL Injection Attack (MongoDB / CouchDB)"), "a NoSQL injection does not run the SQL injection playbook");
ok(fires("Brute Force Response", "Brute Force - 5 Failed Logins in 5 Minutes") && !fires("Brute Force Response", "Shadow Copy Deletion"),
  "a detection-category binding still matches its own rules and only those");

console.log("\n4. every alert-triggered playbook has a rule that reaches it");
// These two are bound to categories no shipped rule produces (container/cloud,
// and policy_violation for cryptomining, which the rules file as Malware). The
// list may only shrink.
const KNOWN_UNREACHABLE = ["Container Security Incident Response", "Cryptomining Resource Abuse Response"];
const alertBased = OUT_OF_BOX_PLAYBOOKS.filter((p: any) => p.triggerType === "alert_based");
const unreachable = alertBased.filter((p: any) => !rules.some((r) => playbookTriggerMatches(p.triggerConditions, alertOf(r)))).map((p: any) => p.name);
ok(alertBased.length >= 35, `the alert-triggered playbooks were read (${alertBased.length})`);
ok(unreachable.every((n: string) => KNOWN_UNREACHABLE.includes(n)),
  `no other playbook is out of every rule's reach (${unreachable.join("; ") || "none"})`);
ok(unreachable.length === KNOWN_UNREACHABLE.length,
  `…and the known two still are — if one became reachable, take it off the list (${unreachable.length})`);

console.log("\n5. the engine uses this matcher, with what it needs");
const engine = read("server/soarEngine.ts"), pipeline = read("server/realtimePipeline.ts"), handoff = read("server/alertSoarContext.ts");
ok(/if \(!playbookTriggerMatches\(playbook\.triggerConditions, entity\)\) continue;/.test(engine),
  "checkPlaybookTriggers decides with playbookTriggerMatches");
ok(/const soarContext = alertSoarContext\(alert, rule, triggerLog\)/.test(pipeline)
  && /canonicalCategory: \(alert as any\)\.category,/.test(handoff) && /ruleName: rule\.name,/.test(handoff) && /ruleAlertTitle: rule\.alertTitle \?\? null,/.test(handoff),
  "the correlation alert hands it the canonical category, the rule's name and its declared title");
ok(/alertTitle: rule\.alertTitle \? internText\(rule\.alertTitle\) : null,/.test(pipeline),
  "the rule cache keeps each rule's declared title");

console.log(`\n${failed === 0 ? "✅" : "❌"} shipped playbooks trigger on shipped rules: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
