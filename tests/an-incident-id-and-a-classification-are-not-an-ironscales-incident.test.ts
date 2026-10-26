/** ExSIEM — release regression test. */
/**
 * An incident id and a classification are not an IRONSCALES incident
 * (EXSIEM-109-005, the 2.1399.0 release assessment, High).
 *
 * 2.1399.0 opened parseIronscalesJson to the shape IRONSCALES actually emits,
 * and required `incident_id` AND a field distinctive to the product. But the
 * list of "distinctive" fields included `classification`, `company_id` and
 * `first_reported_date` — and `classification` is ordinary alert vocabulary.
 * parseIronscalesJson runs well before parseNewRelicSecurityJson and
 * parseBlackpointCyberJson in the JSON chain, so a New Relic incident or a
 * Blackpoint MDR alert carrying `incident_id` and a `classification` was
 * claimed by IRONSCALES and stored as an email incident, its own fields lost.
 * The 2.1399.0 gate could not see it: it called the parser in isolation, and
 * its corpus check counted any line containing `incident_id` as IRONSCALES's.
 *
 * Now only IRONSCALES's own STRUCTURE claims a record beside the incident id,
 * in the type the vendor documents (Google SecOps' IRONSCALES v3.0 Get Incident
 * Details sample): the `affected_mailbox_count` count and the nested
 * `mail_server` and `federation` objects.
 *
 * Every check here goes through parseLogLine — the dispatcher the ingest paths
 * run, with the n-gram pre-gate and every rival parser in front — because a
 * gate is only as good as its order in the chain.
 *
 * Usage: npx tsx tests/an-incident-id-and-a-classification-are-not-an-ironscales-incident.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const { parseNewRelicSecurityJson } = await import("../server/parsers/pack14-more-endpoint-email-security");
const { parseBlackpointCyberJson } = await import("../server/parsers/pack16-batch-33-json-parsers-email-security-pam-ide");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const dispatch = (o: unknown): any => parseLogLine(JSON.stringify(o));
const IRON = "parseIronscalesJson";

console.log("\nan incident id and a classification are not an IRONSCALES incident\n");

/** IRONSCALES's weak vocabulary: documented fields, but not ones only IRONSCALES sends. */
const WEAK = { classification: "Attack", company_id: 9112, first_reported_date: "2026-10-20T14:22:31Z" } as const;

/** A New Relic alert notification (the legacy webhook's default payload). */
const NEW_RELIC = {
  account_id: 1234567, account_name: "Acme Production",
  condition_family_id: 2338990, condition_id: 2338990, condition_name: "Checkout API error rate above 5%",
  current_state: "open", details: "Error percentage > 5.0% for at least 5 minutes on 'checkout-api'",
  duration: 5, event_type: "INCIDENT", incident_id: 48213,
  incident_url: "https://alerts.newrelic.com/accounts/1234567/incidents/48213",
  policy_name: "Checkout SLOs", policy_url: "https://alerts.newrelic.com/accounts/1234567/policies/7",
  severity: "CRITICAL", targets: [{ id: "1", name: "checkout-api", product: "APM", type: "Application" }],
  timestamp: 1760970151000,
};
/** A Blackpoint Cyber MDR webhook alert, in the shape its parser documents. */
const BLACKPOINT = {
  incident_id: "bp-77120", threat_type: "Lateral Movement", endpoint: "FIN-WS-0142",
  severity: "High", status: "Active", ip_address: "10.20.30.40",
};

// ── 1. Another vendor's incident stays that vendor's, whatever IRONSCALES word it carries ──
{
  const vendors: Array<[string, Record<string, unknown>, (o: any) => any, string]> = [
    ["New Relic", NEW_RELIC, parseNewRelicSecurityJson, "parseNewRelicSecurityJson"],
    ["Blackpoint", BLACKPOINT, parseBlackpointCyberJson, "blackpoint-cyber-json"],
  ];
  for (const [who, rec, own, ownName] of vendors) {
    const variants: Array<[string, Record<string, unknown>]> = [
      ["as sent", rec],
      ...Object.entries(WEAK).map(([k, v]) => [`+ ${k}`, { ...rec, [k]: v }] as [string, Record<string, unknown>]),
      ["+ all three", { ...rec, ...WEAK }],
    ];
    for (const [how, obj] of variants) {
      // The fixture really is that vendor's record to that vendor's parser…
      ok(own(obj)?.parserUsed === ownName, `1: ${who} ${how} is accepted by its own parser in isolation`);
      // …and the dispatcher hands it there, not to IRONSCALES.
      const r = dispatch(obj);
      ok(r?.parserUsed === ownName,
        `1: a ${who} incident ${how} reaches ${ownName} through parseLogLine (got ${r?.parserUsed} / ${r?.source})`);
    }
  }
  // The assessor's own two records, verbatim.
  const nrLike = { incident_id: 501, classification: "critical", account_id: 42, policy_name: "CPU alert", condition_name: "high load" };
  const bpLike = { incident_id: 502, classification: "malicious", organization_id: "org-1", event_type: "alert", device_name: "host-7" };
  const a = dispatch(nrLike), b = dispatch(bpLike);
  ok(a?.parserUsed === "parseNewRelicSecurityJson", `1: the assessor's New Relic-like record reaches New Relic (got ${a?.parserUsed})`);
  ok(b?.parserUsed !== IRON && b?.source !== "ironscales", `1: the assessor's Blackpoint-like record is not claimed by IRONSCALES (got ${b?.parserUsed})`);
}

// ── 2. A documented IRONSCALES incident still reaches IRONSCALES, end to end ──
{
  /** Google SecOps' IRONSCALES v3.0 Get Incident Details sample, values replaced. */
  const IRONSCALES_REAL = {
    incident_id: 753277, classification: "Attack", company_id: 9112, company_name: "Example Ltd",
    first_reported_by: "J. Doe", first_reported_date: "2026-10-20T14:22:31Z",
    affected_mailbox_count: 2, sender_reputation: "medium", banner_displayed: true,
    sender_email: "billing@invoices.example.net", reply_to: "billing@invoices.example.net",
    spf_result: "pass", sender_is_internal: false, themis_proba: null, themis_verdict: "Insufficient Data",
    mail_server: { host: "mail-he1eur02.outbound.example.com", ip: "198.51.100.25" },
    federation: { companies_affected: 2, companies_marked_phishing: 2, companies_marked_spam: 0,
      companies_marked_fp: 0, companies_unclassified: 0, phishing_ratio: 1.0 },
  };
  const r = dispatch(IRONSCALES_REAL);
  ok(r?.parserUsed === IRON && r?.source === "ironscales", `2: a documented IRONSCALES incident reaches ${IRON} (got ${r?.parserUsed})`);
  ok(/incident=753277/.test(String(r?.message)) && /verdict=Attack/.test(String(r?.message)),
    `2: …and its incident id and classification are still read (${r?.message})`);
  // Each structural marker is enough on its own beside the incident id.
  for (const k of ["affected_mailbox_count", "mail_server", "federation"] as const) {
    const one = dispatch({ incident_id: 753277, [k]: IRONSCALES_REAL[k] });
    ok(one?.parserUsed === IRON, `2: incident_id + ${k} reaches IRONSCALES through parseLogLine (got ${one?.parserUsed})`);
  }
  ok(dispatch({ incident_id: 753277, affected_mailbox_count: "2" })?.parserUsed === IRON,
    "2: a relay that stringified the mailbox count still reaches IRONSCALES");
  // The synthetic record the parser was first written against still works.
  ok(parseLogLine('{"ironscales_version":"3.2.1","simulation_id":"9001"}')?.parserUsed === IRON,
    "2: the legacy fixture still reaches IRONSCALES");
}

// ── 3. The weak vocabulary does not claim a record on its own ──
{
  for (const [k, v] of Object.entries(WEAK)) {
    const r = dispatch({ incident_id: 1, [k]: v });
    ok(r?.parserUsed !== IRON, `3: incident_id + ${k} is not an IRONSCALES incident (got ${r?.parserUsed})`);
  }
  const all = dispatch({ incident_id: 1, ...WEAK });
  ok(all?.parserUsed !== IRON, `3: incident_id + all three weak fields is not an IRONSCALES incident (got ${all?.parserUsed})`);
}

// ── 4. The structure must have the documented type ──
// `mail_server` and `federation` are objects and the mailbox figure is a count.
// A string server name is any mail product's; a flag is anybody's.
{
  for (const [k, v] of [["mail_server", "mx1.example.com"], ["federation", true], ["federation", ["a"]],
                        ["affected_mailbox_count", "many"], ["mail_server", null]] as Array<[string, unknown]>) {
    const r = dispatch({ incident_id: 1, [k]: v });
    ok(r?.parserUsed !== IRON, `4: incident_id + ${k}: ${JSON.stringify(v)} is not an IRONSCALES incident (got ${r?.parserUsed})`);
  }
}

// ── 5. On every corpus record, IRONSCALES's weak words plus an incident id claim nothing ──
// The corpus is ground truth for "someone else's record": add `incident_id` and
// the three weak fields to every JSON object in it, and IRONSCALES must claim
// none that it did not claim before.
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  let objects = 0, withIncident = 0;
  const stolen: string[] = [];
  let stolenCount = 0;
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json")).sort()) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string" || !line.trimStart().startsWith("{")) continue;
      let obj: any;
      try { obj = JSON.parse(line); } catch { continue; }
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) continue;
      let before: any;
      try { before = parseLogLine(line); } catch { continue; }
      if (before?.parserUsed === IRON) continue;
      objects++;
      if (obj.incident_id !== undefined) withIncident++;
      const mutated = { incident_id: obj.incident_id ?? 4242, ...WEAK, ...obj };
      const after = dispatch(mutated);
      if (after?.parserUsed === IRON && ++stolenCount <= 6) stolen.push(`${f}: ${before?.parserUsed} → ${IRON}: ${line.slice(0, 90)}`);
    }
  }
  console.log(`  corpus: ${objects} JSON objects re-dispatched with incident_id + ${Object.keys(WEAK).join(", ")} (${withIncident} carried an incident_id of their own)`);
  ok(objects > 500, `5: the corpus supplied ${objects} JSON objects (${withIncident} with their own incident_id)`);
  ok(stolenCount === 0, `5: IRONSCALES claims none of them on incident_id + its weak words (${stolenCount} claimed)\n      ${stolen.join("\n      ")}`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ an incident id and a classification are not an IRONSCALES incident");
