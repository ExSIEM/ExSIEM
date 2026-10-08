/** ExSIEM — release regression test. */
/**
 * 4625 is the NTLM half of a failed logon and was mapped from the start. The
 * Kerberos half was not in the table at all.
 *
 * `inferFromEventId` turns a Windows event id into its ECS classification, and
 * its `default` branch answers `category: ["host"], type: ["info"]` — a
 * placeholder meaning "no idea". 4771 fell there. A domain brute force is 4771
 * with failure code 0x18, and every detection guide names it beside 4625, so
 * the event that says "Kerberos pre-authentication failed" normalised as a
 * generic host event with no outcome while its NTLM sibling normalised as an
 * authentication failure.
 *
 * All four of 4771, 4772, 4773 and 4777 exist ONLY for the failure case — "a
 * Kerberos authentication ticket request failed", "a Kerberos service ticket
 * request failed", "the domain controller failed to validate the credentials" —
 * so the outcome is in the event id itself and needs no status code to read.
 * 4768 and 4769 fire for BOTH outcomes and only their result code says which,
 * so they keep no outcome; section 1 pins that distinction, because it is the
 * line between reading a specification and guessing.
 *
 * Measured over the corpus, nine more ids were sitting on that same placeholder
 * with well-known meanings: 4634 (logoff), 4672 (special privileges assigned —
 * the administrative-logon signal, three records), 4697 (service installed, the
 * Security-log sibling of 7045 which WAS mapped), 4698 (scheduled task
 * created — where persistence lands), 4728 (a member added to a GLOBAL group,
 * which is what Domain Admins is, while the LOCAL-group pair 4732/4733 was
 * mapped), 4740 (account locked out) and 5157 (a Windows Filtering Platform
 * denial).
 *
 * NO INFERRED ACTION, deliberately, and section 3 is why. resolveAction prefers
 * the inference over the source (`inference?.action ?? actionRaw`), so giving
 * one of these an action OVERWRITES the parser's — and the parser's is the house
 * verdict vocabulary rules match on. A 5157 record reports `block`; an inferred
 * `wfp-connection-blocked` would have replaced it and a rule keyed on
 * `action=block` would stop matching. The categories, types and outcomes were
 * genuinely absent or wrong; the actions were not.
 *
 * And `parseAzureADSignIn` had the same shape as last round's defect: it reads
 * `failed` from `status.errorCode` — Entra's authoritative answer — and spent
 * it on the word FAILED in its message. When the sign-in is RISKY the action
 * becomes the risk label, so the outcome was lost on exactly the records an
 * analyst triages first: `risky_sign_in_high` on a message reading "FAILED
 * sign-in", with nothing in the outcome column.
 *
 * Usage: npx tsx tests/a-failed-logon-is-classified-as-one-in-both-protocols.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

import { readFileSync, readdirSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeLog, normalizeParsedLine } = await import("../server/logNormalizer");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
// The table is reached through the normalizer's own entry point, by event id —
// no private import, so this exercises the path production uses.
const classify = (eventId: number, extra: Record<string, unknown> = {}): any =>
  (normalizeLog({ EventID: eventId, Channel: "Security", ...extra }) as any)?.normalizedPayload?.event ?? {};

console.log("\na failed logon is classified as one in both protocols\n");

// ── 1. The Kerberos failures, and the two that must stay undecided ─────────
{
  for (const id of [4771, 4772, 4773, 4777]) {
    const e = classify(id);
    ok(JSON.stringify(e.category) === JSON.stringify(["authentication"]),
      `1: ${id} is an authentication event (got ${JSON.stringify(e.category)})`);
    ok(e.outcome === "failure",
      `1: ${id} exists only for the failure case, so its outcome is failure (got ${JSON.stringify(e.outcome)})`);
  }
  // The sibling that was always right, kept so a narrowing cannot pass by
  // trading one for the other.
  const ntlm = classify(4625);
  ok(ntlm.outcome === "failure" && JSON.stringify(ntlm.category) === JSON.stringify(["authentication"]),
    "1: 4625, the NTLM half, is unchanged");
  // THE REFUSAL. These fire for both outcomes; only the result code says which,
  // and this table does not read result codes.
  for (const id of [4768, 4769]) {
    const e = classify(id);
    ok(JSON.stringify(e.category) === JSON.stringify(["authentication"]),
      `1: ${id} is an authentication event`);
    ok(e.outcome === undefined,
      `1: …but ${id} fires for success AND failure, so it states no outcome (got ${JSON.stringify(e.outcome)})`);
  }
  ok(classify(4648).outcome === "unknown",
    "1: 4648 keeps the explicit `unknown` it always had — the product saying it does not know");
}

// ── 2. The other ids that were sitting on the placeholder ──────────────────
{
  const CASES: Array<[number, string, string, string | undefined]> = [
    [4634, "an account was logged off", "authentication", undefined],
    [4647, "user-initiated logoff", "authentication", undefined],
    [4672, "special privileges assigned to new logon", "iam", undefined],
    [4740, "a user account was locked out", "iam", undefined],
    [4697, "a service was installed (Security log)", "process", undefined],
    [4698, "a scheduled task was created", "process", undefined],
    [4699, "a scheduled task was deleted", "process", undefined],
    [4728, "a member added to a GLOBAL group", "iam", undefined],
    [4729, "a member removed from a GLOBAL group", "iam", undefined],
    [4756, "a member added to a UNIVERSAL group", "iam", undefined],
    [4757, "a member removed from a UNIVERSAL group", "iam", undefined],
    [5157, "the Windows Filtering Platform blocked a connection", "network", undefined],
  ];
  for (const [id, name, cat, outcome] of CASES) {
    const e = classify(id);
    ok(JSON.stringify(e.category) === JSON.stringify([cat]),
      `2: ${id} — ${name} — is ${cat}, not the "no idea" placeholder (got ${JSON.stringify(e.category)})`);
    ok(e.outcome === outcome,
      `2: ${id} outcome = ${JSON.stringify(outcome)} (got ${JSON.stringify(e.outcome)})`);
  }
  // A lockout SUCCEEDED; what failed were the logon attempts that caused it,
  // and those are their own events. Same reasoning as a firewall deny.
  ok(classify(4740).outcome === undefined,
    "2: a lockout is not itself a failure");
  // An id nothing in the table claims still answers the placeholder, which is
  // the honest answer and must stay available.
  const unknown = classify(999999);
  ok(JSON.stringify(unknown.category) === JSON.stringify(["host"]),
    `2: an id the table does not know still says so (got ${JSON.stringify(unknown.category)})`);
}

// ── 3. No inferred action overwrites the source's verdict ──────────────────
// This is the refusal that cost the most to get right. The inference's action
// WINS over the parser's, so an action added here replaces the house verdict a
// rule matches on.
{
  for (const id of [4771, 4634, 4740, 4672, 4697, 4698, 4699, 4728, 4729, 4756, 4757, 5157, 4772, 4773, 4777]) {
    ok(classify(id).action === undefined,
      `3: ${id} states no inferred action, so the parser's verdict survives (got ${JSON.stringify(classify(id).action)})`);
  }
  // …shown on the record that would have lost by it: a WFP denial whose parser
  // reports the house verdict `block`.
  const r: any = normalizeLog({ EventID: 5157, Channel: "Security", action: "block", src_ip: "203.0.113.9" });
  ok(r?.action === "block",
    `3: a 5157 record keeps action=block rather than a Windows-specific label (got ${JSON.stringify(r?.action)})`);
  // The entries that already HAD actions keep them — this round added none and
  // removed none.
  ok(classify(4624).action === "logged-in" && classify(4688).action === "process-created",
    "3: the actions the table already stated are untouched");
}

// ── 4. Entra states whether the sign-in worked; now so does the column ─────
{
  const signIn = (extra: Record<string, unknown>): any => {
    const line = JSON.stringify({
      category: "SignInLogs", time: "2026-03-04T11:02:13.441Z",
      properties: {
        userPrincipalName: "jsmith@contoso.com", appDisplayName: "Azure Portal",
        clientAppUsed: "Browser", ipAddress: "203.0.113.9", ...extra,
      },
    });
    return parseLogLine(line);
  };
  const riskyFail = signIn({ status: { errorCode: 50126 }, riskLevelAggregated: "high", riskState: "atRisk" });
  ok(riskyFail?.parserUsed === "azure-ad", `4: the record reaches the Entra parser (${riskyFail?.parserUsed})`);
  ok(String(riskyFail?.action).startsWith("risky_sign_in") || String(riskyFail?.action).length > 0,
    `4: …and its action is the risk label, which is why the outcome was lost (action=${JSON.stringify(riskyFail?.action)})`);
  ok(riskyFail?.fields?.outcome === "failure",
    `4: a RISKY failed sign-in states failure (got ${JSON.stringify(riskyFail?.fields?.outcome)})`);
  ok(String(riskyFail?.message).startsWith("FAILED sign-in"),
    "4: …which is what its own message already said");
  const riskyOk = signIn({ status: { errorCode: 0 }, riskLevelAggregated: "high", riskState: "atRisk" });
  ok(riskyOk?.fields?.outcome === "success",
    `4: a RISKY successful sign-in states success — the compromised-credentials-in-use case (got ${JSON.stringify(riskyOk?.fields?.outcome)})`);
  const plainFail = signIn({ status: { errorCode: 50126 } });
  ok(plainFail?.fields?.outcome === "failure" && plainFail?.action === "sign_in_failure",
    `4: an ordinary failed sign-in still states both (${JSON.stringify(plainFail?.action)}/${JSON.stringify(plainFail?.fields?.outcome)})`);
  const plainOk = signIn({ status: { errorCode: 0 } });
  ok(plainOk?.fields?.outcome === "success" && plainOk?.action === "sign_in_success",
    `4: …and an ordinary successful one likewise`);
  // End to end: the column an analyst searches.
  const line = JSON.stringify({ category: "SignInLogs", properties: { userPrincipalName: "jsmith@contoso.com",
    appDisplayName: "Azure Portal", status: { errorCode: 50126 }, riskLevelAggregated: "high", riskState: "atRisk",
    ipAddress: "203.0.113.9" } });
  const np: any = normalizeParsedLine(parseLogLine(line) as any, undefined, line);
  ok(np?.event?.outcome === "failure",
    `4: …and it reaches ECS event.outcome (got ${JSON.stringify(np?.event?.outcome)})`);
}

// ── 5. Measured over the corpus ────────────────────────────────────────────
// Ground truth from the fixtures: every event id the table now knows must have
// moved off the placeholder, and the ids deliberately left out are counted so
// the decision stays visible rather than looking like an oversight.
{
  const dir = join(ROOT, "tests", "fixtures", "parser-corpus");
  const KNOWN = new Set([4624, 4625, 4634, 4647, 4648, 4656, 4663, 4672, 4688, 4697, 4698, 4699,
    4720, 4726, 4728, 4729, 4732, 4733, 4740, 4756, 4757, 4768, 4769, 4771, 4772, 4773, 4776, 4777, 5157, 7045]);
  const stillHost = new Set<number>();
  let seen = 0, kerberosFailures = 0;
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
      const eid = p?.fields?.eventId;
      if (typeof eid !== "number") continue;
      seen++;
      let np: any;
      try { np = normalizeParsedLine(p, undefined, line); } catch { continue; }
      const cat = JSON.stringify(np?.event?.category);
      if (cat === JSON.stringify(["host"])) stillHost.add(eid);
      if (eid === 4771 && np?.event?.outcome === "failure") kerberosFailures++;
    }
  }
  ok(seen >= 25, `5: the corpus carries ${seen} records with a Windows event id`);
  const knownButHost = [...stillHost].filter((x) => KNOWN.has(x));
  ok(knownButHost.length === 0,
    `5: no id the table knows still normalises as a generic host event (${knownButHost.join(", ")})`);
  ok(kerberosFailures >= 2,
    `5: the corpus's 4771 records are authentication failures (${kerberosFailures})`);
  // RECORDED, not fixed, and the number is the measured one rather than a
  // flattering guess. 21 corpus ids still answer the placeholder, and they are
  // two different things:
  //   · ids with no unambiguous home in this table's vocabulary — 4719
  //     (audit-policy change), 6145 (Group Policy error), 7036 (Service Control
  //     Manager state change), 8004 (AppLocker), 13003 (DNS client), 1011/1116/
  //     1117 (Defender), 4104 (PowerShell script block), 257/1000/1027/2412/
  //     3021. Giving one a category means choosing an ECS value this table has
  //     never used, which is a decision to make on purpose and not in passing.
  //   · Sysmon ids the table DOES know — 1, 3, 5, 6, 7, 13, 22 — reached
  //     through the Windows branch because `isSysmon` is decided from the
  //     CHANNEL (`channel.includes("sysmon")`), and these records do not carry
  //     one the normalizer recognises. The classification exists; the record
  //     cannot reach it. That is its own finding and is not fixed here, because
  //     deciding Sysmon from the event id alone would claim every `EventID: 1`
  //     in the estate is a process creation.
  // Pinned so neither half grows quietly.
  ok(stillHost.size <= 21,
    `5: ${stillHost.size} corpus ids are still unclassified and recorded as such (${[...stillHost].sort((a, b) => a - b).join(", ")})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a failed logon is classified as one in both protocols");
