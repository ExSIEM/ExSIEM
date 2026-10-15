/**
 * The record said `sign_in_failure`, and the column that answers "did it work"
 * was empty.
 *
 * `outcome` is ECS `event.outcome` — a three-value vocabulary (success /
 * failure / unknown) and the only vendor-neutral way to ask for a failed
 * authentication. Measured over the corpus: 175 records are
 * category=authentication and 145 of them carried NO outcome, while their own
 * action said `sign_in_failure`, `sign_in_success`, `login_success`,
 * `login_failed`, `user_approved`, `user_denied`, `fail` or `block`. The
 * verdict was parsed, normalised through normalizeAction and stored one column
 * away from the question anyone asks of it.
 *
 * WHAT THAT COSTS, measured rather than asserted. 134 corpus records state an
 * authentication failure. The shipped brute-force and password-spray rules
 * match a message regex — `(?i)(\bfailed|\binvalid|\bincorrect)\s+(\blogin|
 * \blogon|\bauth|\bpassword)` — and it matches NINE of them. Azure AD writes
 * "FAILED sign-in", Okta "INVALID_CREDENTIALS", Keycloak "LOGIN_ERROR", Duo
 * "Duo denied", radiusd "Login incorrect"; not one of those is `failed login`.
 * Those rules are enabled and nearly blind, and the reason is that they ask in
 * English what the parser already answered in a column.
 *
 * This change fills the column — 134 auth-failure records go from 66 carrying
 * `outcome=failure` to 118, and corpus-wide the field goes from 219 records to
 * 351. It deliberately does NOT change those rules: a rule change needs the
 * false-positive bench (tools/bench-threshold-false-positives.ts), which writes
 * real security_logs rows and needs a live database this container does not
 * have. Shipping a detection whose false-positive profile has not been measured
 * is the one thing that bench exists to prevent. Section 7 pins the gap as a
 * number instead, so it cannot quietly get worse and does not get forgotten.
 *
 * Usage: npx tsx tests/the-verdict-reaches-the-column-that-answers-did-it-work.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { _deriveOutcome } = await import("../server/parsers/common");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine } = await import("../server/logNormalizer");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nthe verdict reaches the column that answers did it work\n");

// ── 1. The action NAMES the outcome, whatever the event was about ───────────
{
  const CASES: Array<[string, string, string | undefined]> = [
    ["sign_in_failure", "sign_in_failure", "failure"],
    ["sign_in_success", "sign_in_success", "success"],
    ["login_success", "login_success", "success"],
    ["login_failed — the house's own documented value", "login_failed", "failure"],
    ["fail, what normalizeAction folds the failure family to", "fail", "failure"],
    ["a failed quarantine is a failure, not a quarantine", "quarantine_failed", "failure"],
    ["USER.AUTHENTICATION.SUCCESS, dotted", "USER.AUTHENTICATION.SUCCESS", "success"],
    ["a hyphenated spelling", "auth-failure", "failure"],
  ];
  // `category: undefined` on purpose: tier 1 needs no category, because these
  // words are the outcome rather than a decision about traffic.
  for (const [name, action, want] of CASES) {
    ok(_deriveOutcome(action, undefined) === want,
      `1: ${name} -> ${want} (got ${JSON.stringify(_deriveOutcome(action, undefined))})`);
  }
}

// ── 2. The allow/deny family, and ONLY for an authentication record ─────────
// This is the half that matters: outside authentication the same word is a
// control decision, not an outcome. A firewall that blocks a packet performed
// its job successfully AND the connection failed, and ECS does not say which
// one `event.outcome` means — so a firewall deny still carries none.
{
  for (const a of ["block", "deny", "denied", "reject", "invalid", "lockout", "user_denied"]) {
    ok(_deriveOutcome(a, "authentication") === "failure",
      `2: ${a} on an authentication record is a failed authentication (got ${JSON.stringify(_deriveOutcome(a, "authentication"))})`);
    ok(_deriveOutcome(a, "firewall") === undefined,
      `2: …and on a firewall record it is a verdict, not an outcome (got ${JSON.stringify(_deriveOutcome(a, "firewall"))})`);
  }
  for (const a of ["allow", "accept", "permit", "granted", "user_approved"]) {
    ok(_deriveOutcome(a, "authentication") === "success",
      `2: ${a} on an authentication record is a successful authentication (got ${JSON.stringify(_deriveOutcome(a, "authentication"))})`);
    ok(_deriveOutcome(a, "network") === undefined,
      `2: …and on a network record it says nothing about an outcome`);
  }
}

// ── 3. What it refuses ─────────────────────────────────────────────────────
{
  // A prompt is not a terminal outcome — the authentication has not finished.
  ok(_deriveOutcome("challenge", "authentication") === undefined,
    "3: an MFA challenge is not an outcome — the authentication has not finished yet");
  for (const a of ["detect", "quarantine", "deliver", "teardown"]) {
    ok(_deriveOutcome(a, "authentication") === undefined,
      `3: ${a} describes what the product DID, not whether the event worked`);
  }
  // The action names an operation. Office 365 and PingOne write these, and
  // nothing in them says whether it worked.
  for (const a of ["UserLoggedIn", "FileDownloaded", "USER.AUTHENTICATION.SIGN_ON", "mfa_enrolled", "POST"]) {
    ok(_deriveOutcome(a, "authentication") === undefined,
      `3: ${a} is an operation name, not a verdict (got ${JSON.stringify(_deriveOutcome(a, "authentication"))})`);
  }
  // `risky_sign_in_atrisk` is a RISK signal. A risky sign-in that succeeded is
  // still a success, and reading risk as failure would invent the opposite.
  ok(_deriveOutcome("risky_sign_in_atrisk", "authentication") === undefined,
    "3: a risk signal is not an outcome");
  ok(_deriveOutcome("", "authentication") === undefined && _deriveOutcome(undefined, "authentication") === undefined
    && _deriveOutcome(42, "authentication") === undefined && _deriveOutcome(["fail"], "authentication") === undefined,
    "3: a missing or wrongly-typed action yields nothing rather than throwing");
}

// ── 4. A stated outcome is never re-decided ────────────────────────────────
// This fills an empty column. A product that answered the question itself is
// the authority, even when its action points the other way: Elastic's malware
// PREVENTION states `event.outcome: success` — the prevention succeeded — while
// its action is a block.
{
  // The case that actually exercises the guard: an AUTHENTICATION record whose
  // action is a denial — which tier 2 reads as a failed authentication — and
  // whose product states `success`. A conditional-access evaluation that
  // refuses a sign-in is a policy decision the product carried out
  // successfully, and it is the one that knows which it means.
  const line = JSON.stringify({
    "@timestamp": "2026-03-04T11:40:02.004Z",
    event: { kind: "event", category: ["authentication"], action: "denied", outcome: "success" },
    user: { name: "jsmith" }, source: { ip: "203.0.113.9" }, host: { name: "idp-01" },
  });
  const r: any = parseLogLine(line);
  ok(r?.category === "authentication" && r?.fields?.outcome === "success",
    `4: the product's own outcome survives an action that would have been read the other way `
    + `(category=${JSON.stringify(r?.category)}, action=${JSON.stringify(r?.action)}, outcome=${JSON.stringify(r?.fields?.outcome)})`);
  // …and the derivation on its own really would have said failure, so the
  // assertion above is testing the guard and not an accident of the category.
  ok(_deriveOutcome("denied", "authentication") === "failure",
    "4: …and the rule on its own would have said failure, so that is the guard being tested");
  // The product's own value also survives when the action agrees with it,
  // which is what proves nothing in this path rewrites a stated outcome at all.
  const malware = JSON.stringify({
    "@timestamp": "2026-03-04T11:40:02.004Z",
    event: { kind: "alert", category: ["malware"], action: "prevention", type: ["denied"], outcome: "success" },
    process: { name: "cryptor.exe" }, host: { name: "FIN-WS-0094" }, user: { name: "mturner" },
  });
  const m: any = parseLogLine(malware);
  ok(m?.fields?.outcome === "success",
    `4: a malware prevention that the product calls a success stays one (got ${JSON.stringify(m?.fields?.outcome)})`);
}

// ── 5. …and it reaches the ECS field an analyst searches ───────────────────
{
  const CASES: Array<[string, string, string]> = [
    ["an Azure AD failed sign-in",
     '{"category":"SignInLogs","properties":{"userPrincipalName":"jsmith@contoso.com","appDisplayName":"Azure Portal","status":{"errorCode":50126},"clientAppUsed":"Browser","ipAddress":"203.0.113.9"}}',
     "failure"],
    ["a Duo denial",
     '{"access_device":{"ip":"203.0.113.9"},"result":"denied","reason":"user_denied","factor":"duo_push","username":"jsmith","eventtype":"authentication"}',
     "failure"],
  ];
  for (const [name, line, want] of CASES) {
    const r: any = parseLogLine(line);
    const np: any = normalizeParsedLine(r, undefined, line);
    ok(np?.event?.outcome === want,
      `5: ${name} reaches ECS event.outcome = ${want} (parser=${r?.parserUsed}, action=${JSON.stringify(r?.action)}, got ${JSON.stringify(np?.event?.outcome)})`);
  }
}

// ── 6. Measured over the corpus, including a contradiction check ───────────
// The sweep is the point: a per-case gate cannot show that nothing got the
// WRONG answer. Every record carrying success/failure is checked against the
// words in its own message, and the only permitted contradiction is a value the
// PRODUCT stated (section 4's shape), which this count excludes by construction
// because such a record's action is not what produced its outcome.
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  const FAIL_WORD = /\b(fail(ed|ure|s)?|invalid|incorrect|denied|deny|rejected|unauthorized|lockout|locked|error|refused)\b/i;
  const OK_WORD = /\b(success(ful|ly)?|succeeded|granted|approved|accepted|allowed|permitted|logged in|ok)\b/i;
  let records = 0, withOutcome = 0, authRecords = 0, authNoOutcome = 0;
  const contradictions: string[] = [];
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let p: any;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      records++;
      const o = p.fields?.outcome;
      if (o === "success" || o === "failure") withOutcome++;
      if (p.category === "authentication") { authRecords++; if (!o) authNoOutcome++; }
      // Only values this rule could have produced — i.e. where the action alone
      // yields the same answer — are held to the message.
      if ((o === "success" || o === "failure") && _deriveOutcome(p.action, p.category) === o) {
        const m = String(p.message ?? "");
        if (o === "success" && FAIL_WORD.test(m) && !OK_WORD.test(m)) contradictions.push(`success/${p.parserUsed}: ${m.slice(0, 70)}`);
        if (o === "failure" && OK_WORD.test(m) && !FAIL_WORD.test(m)) contradictions.push(`failure/${p.parserUsed}: ${m.slice(0, 70)}`);
      }
    }
  }
  ok(records > 3000, `6: the sweep had a corpus to work on (${records} records)`);
  ok(withOutcome >= 337, `6: the outcome column is populated where the record states it (${withOutcome} records, was 219)`);
  ok(authRecords >= 170 && authNoOutcome <= 38,
    `6: an authentication record without an outcome is now the exception (${authNoOutcome} of ${authRecords}, was 145)`);
  ok(contradictions.length === 0,
    `6: no derived outcome is contradicted by its own message (${contradictions.length}: ${contradictions.slice(0, 3).join(" | ")})`);
}

// ── 7. The gap this used to record as debt, now closed ────────────────────
//
// This section used to read the shipped brute-force rule's message REGEX out
// of the library and count how few of the corpus's authentication failures it
// reached — debt pinned as a number, with the note that closing it "means
// changing a shipped threshold rule, which needs the false-positive bench and
// therefore a database".
//
// It was closed a different way, which needs no bench: the rule now reads the
// COLUMNS this file exists to fill (`event.outcome` and `category`) instead of
// prose, so the false-positive question is the one the normalizer already
// answered rather than a new one. 9 records across 4 parsers -> 94 across 55.
// The reach itself is measured in
// tests/the-brute-force-rule-can-see-a-failed-login.test.ts; what belongs here
// is that the rule no longer asks in English, because that is what made this
// file's work unreachable.
{
  const src = readFileSync(join(ROOT, "server", "rules",
    "pack01-gaps-found-by-sweeping-the-library-for-security.ts"), "utf8");
  const at = src.indexOf('name: "Brute Force - 5 Failed Logins in 5 Minutes"');
  ok(at > 0, "7: the brute-force rule is in the library");
  const blk = src.slice(at, src.indexOf("ruleLogic", at));
  // THE QUESTION, NOT THE FIELD. This forbade `field: "message"` outright, and
  // a later round added two `not_regex` suppressions on message — the Entra
  // Conditional Access codes and the 4625 account-state codes — which is a
  // correct change this assertion called a regression. A POSITIVE operator on
  // message is the rule asking an analyst's sentence, which is the defect; a
  // NEGATION narrows a match the columns already made, and what it excludes has
  // no column of its own. Only the first is forbidden.
  const asked = [...blk.matchAll(/field:\s*"message"\s*,\s*operator:\s*"([a-z_]+)"/g)]
    .map((m) => m[1])
    .filter((op) => !op.startsWith("not_"));
  ok(asked.length === 0,
    `7: …and it asks no question of message, so the outcome column is reachable from it (${asked.join(", ")})`);
  ok(/field:\s*"event\.outcome"/.test(blk) && /field:\s*"category"/.test(blk),
    "7: …it asks the outcome and the category instead");

  // The corpus side of the same claim, measured here rather than assumed: the
  // records this file fills an outcome for are the ones that rule now reaches.
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  let authFailures = 0, haveOutcome = 0;
  for (const f of readdirSync(dir).filter((x) => x.endsWith(".json"))) {
    let j: any;
    try { j = JSON.parse(readFileSync(join(dir, f), "utf8")); } catch { continue; }
    const arr: any[] = Array.isArray(j) ? j : (j.cases || j.samples || []);
    if (!Array.isArray(arr)) continue;
    for (const c of arr) {
      const line = typeof c === "string" ? c : (c?.line ?? c?.raw ?? c?.input);
      if (typeof line !== "string") continue;
      let p: any;
      try { p = parseLogLine(line); } catch { continue; }
      if (!p) continue;
      const msg = String(p.message ?? ""), act = String(p.action ?? "").toLowerCase();
      const isAuth = p.category === "authentication" || /\bauth|logon|login|sign.?in|credential/i.test(msg);
      const saysFailed = /fail|denied|deny|invalid|incorrect|reject|lockout|locked|unauthor/i.test(act)
        || /\b(fail(ed|ure)?|invalid|incorrect|denied|rejected|unauthorized|lockout)\b/i.test(msg);
      if (!isAuth || !saysFailed) continue;
      authFailures++;
      if (p.fields?.outcome === "failure") haveOutcome++;
    }
  }
  ok(authFailures >= 130, `7: the corpus states ${authFailures} authentication failures`);
  ok(haveOutcome >= 110,
    `7: …and ${haveOutcome} of them carry outcome=failure, which is what the rule now reads`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ the verdict the record stated reaches the column that answers it");
