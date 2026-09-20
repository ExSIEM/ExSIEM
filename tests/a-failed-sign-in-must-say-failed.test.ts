/**
 * A refused sign-in must not read as an allowed one.
 *
 * Entra states the outcome of a sign-in in two different places depending on
 * how the tenant ships its logs:
 *
 *   Graph / bare shape        status.errorCode   50126   (a number)
 *   Azure Monitor envelope    resultType         "50126" (a string)
 *
 * The parser read only the first. Every failed sign-in arriving through
 * diagnostic settings — which is how an M365 tenant actually exports sign-in
 * logs — therefore composed as:
 *
 *   OK sign-in: jdoe@contoso.com via Office 365
 *
 * with no FAILED, no error code and no reason. Brute force, password spray,
 * lockouts and MFA denials were all indistinguishable from a successful logon
 * on the one field rules read. This is the same defect the Key Vault parser had
 * when it tested for `Failed` and Azure wrote `Failure`: a refusal that looks
 * like an allow is worse than a missing record, because it is evidence pointing
 * the wrong way.
 *
 * The same parser also dropped `clientAppUsed`, which is the field that says
 * whether the client spoke a protocol capable of multi-factor at all. Both are
 * pinned here, on real record shapes, in both envelopes.
 *
 * Usage: npx tsx tests/a-failed-sign-in-must-say-failed.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars";

const { parseLogLine } = await import("../server/logParsers");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const P = (o: unknown): any => { try { return parseLogLine(JSON.stringify(o)); } catch { return null; } };
const msg = (r: any) => String(r?.message ?? "");

console.log("\na failed sign-in must say failed\n");

// ── 1. The Azure Monitor envelope, which is the one that was broken ──────────
{
  const bad = P({
    category: "SignInLogs", operationName: "Sign-in activity",
    properties: {
      userPrincipalName: "jdoe@contoso.com", clientAppUsed: "Browser",
      resultType: "50126", resultDescription: "Invalid username or password",
      ipAddress: "203.0.113.7", appDisplayName: "Office 365",
    },
  });
  ok(bad?.parserUsed === "azure-ad", `1: the diagnostic-settings record reaches the Entra parser (got ${JSON.stringify(bad?.parserUsed)})`);
  ok(/^FAILED sign-in/.test(msg(bad)), `1: …and an invalid password reads as FAILED (got ${JSON.stringify(msg(bad).slice(0, 70))})`);
  ok(/errorCode=50126/.test(msg(bad)), "1: …and states the Entra error code, which is the machine-readable half");
  ok(/Invalid username or password/.test(msg(bad)), "1: …and carries resultDescription as the reason");
  ok(bad?.level === "warn", `1: …and is not filed at info (got ${JSON.stringify(bad?.level)})`);
  ok(bad?.action === "sign_in_failure", `1: …and its verdict field says failure (got ${JSON.stringify(bad?.action)})`);
}

// ── 2. Success in the same envelope is still success ─────────────────────────
//
// The failure mode of this fix is a parser that now calls everything failed —
// `resultType: "0"` is the successful case and it is a STRING, so a truthiness
// test on it would mark every good sign-in as a failure.
{
  const good = P({
    category: "SignInLogs",
    properties: { userPrincipalName: "jdoe@contoso.com", clientAppUsed: "Browser", resultType: "0", ipAddress: "10.0.0.9" },
  });
  ok(/^OK sign-in/.test(msg(good)), `2: resultType "0" is a SUCCESS, not a failure (got ${JSON.stringify(msg(good).slice(0, 60))})`);
  ok(!/errorCode/.test(msg(good)), "2: …and a successful sign-in states no error code");

  const noResult = P({
    category: "SignInLogs",
    properties: { userPrincipalName: "jdoe@contoso.com", clientAppUsed: "Browser", ipAddress: "10.0.0.9" },
  });
  ok(/^OK sign-in/.test(msg(noResult)), "2: …and a record with no outcome field at all is not assumed to have failed");
}

// ── 3. The Graph shape still works, because it was never broken ──────────────
{
  const graph = P({
    userPrincipalName: "jdoe@contoso.com", clientAppUsed: "Browser",
    status: { errorCode: 50053, failureReason: "Account is locked" },
    ipAddress: "203.0.113.7", appDisplayName: "Office 365", createdDateTime: "2026-10-02T09:14:02Z",
  });
  ok(/^FAILED sign-in/.test(msg(graph)), `3: the bare Graph shape still reads as FAILED (got ${JSON.stringify(msg(graph).slice(0, 60))})`);
  ok(/errorCode=50053/.test(msg(graph)), "3: …with its own error code");
}

// ── 4. The protocol the client spoke ─────────────────────────────────────────
//
// IMAP4, POP3, SMTP Auth and "Other clients" have nowhere to put a second
// factor. Entra records the fact on every sign-in; the parser discarded it, so
// `MFA Bypass Using Legacy Authentication Protocol` had nothing to match and
// was reduced to waiting for a log to say `imap.*auth.*mfa.*bypass`.
{
  for (const app of ["IMAP4", "POP3", "SMTP Auth", "Other clients", "Browser"]) {
    const r = P({ category: "SignInLogs", properties: { userPrincipalName: "jdoe@contoso.com", clientAppUsed: app, resultType: "0", ipAddress: "10.0.0.9" } });
    ok(msg(r).includes(`clientApp=${app}`), `4: the message names the protocol the client spoke  [${app}]`);
  }
  // …and says nothing when the record does not carry it, rather than an empty
  // clause. A field the record omits is absent, not blank.
  const none = P({ category: "SignInLogs", properties: { userPrincipalName: "jdoe@contoso.com", conditionalAccessStatus: "success", resultType: "0", ipAddress: "10.0.0.9" } });
  ok(!/clientApp=/.test(msg(none)), `4: …and omits the clause entirely when the record has no clientAppUsed (got ${JSON.stringify(msg(none).slice(0, 70))})`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); fails.forEach((f) => console.log(`  - ${f}`)); process.exit(1); }
console.log("\n✅ a refusal reads as a refusal, and the protocol is on the record");
