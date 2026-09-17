/**
 * DLP over AI conversation content.
 *
 * WHY THE NEGATIVE CASES ARE THE POINT. Every DLP product can match a
 * card-shaped digit run. What decides whether the feed is usable is what it does
 * with the things that LOOK the same: order numbers, tracking numbers, invoice
 * references. A shape-only matcher fires on all of them, the team mutes the
 * channel, and the one real leak arrives inside a muted channel — so the
 * lookalikes are asserted here as hard as the true positives.
 *
 * The validation runs in the scanner rather than a rule because a regex cannot
 * run Luhn or the Social Security Administration range rules.
 */

// A PLACEHOLDER, not a database. Several server modules reach server/db, which
// throws at IMPORT time when DATABASE_URL is unset, and this gate runs in the
// DB-free `typecheck-and-tests` lane. Nothing here opens a connection.
//
// The server imports below are DYNAMIC for the same reason: ESM hoists every
// static import above this assignment, so one static server import is enough to
// reach server/db before the placeholder is set — which is why the line alone
// was not sufficient where it already existed.
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

const { scanForSensitiveData, dlpTokens } = await import("../server/aiContentDlp");
const { normalizeChat } = await import("../server/complianceApiIngest");
const { ALL_AI_SECURITY_RULES } = await import("../server/aiSecurityRules");

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}
const kinds = (t: string) => scanForSensitiveData(t).map((f) => f.kind);

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  AI content DLP");
  console.log("═══════════════════════════════════════════════════════════");

  // ── Validated identifiers: the true positives ───────────────────────────
  ok(kinds("charge card 4242 4242 4242 4242 please").includes("credit_card"),
    "a Luhn-valid card number is detected");
  ok(kinds("employee ssn 123-45-6789 for the form").includes("ssn"),
    "an SSA-valid SSN is detected");

  // ── The lookalikes: what separates a usable feed from a muted one ───────
  ok(!kinds("order number 1234567890123456 shipped").includes("credit_card"),
    "a 16-digit ORDER NUMBER that fails Luhn is not a card");
  ok(!kinds("tracking 9400111899223197428490 arrives Tuesday").includes("credit_card"),
    "a shipping TRACKING number is not a card");
  ok(!kinds("ref 666-45-6789").includes("ssn"), "area 666 is not a valid SSN");
  ok(!kinds("ref 900-45-6789").includes("ssn"), "area 900+ was never issued");
  ok(!kinds("ref 123-00-6789").includes("ssn"), "group 00 is not a valid SSN");
  ok(!kinds("invoice 123456789 is overdue").includes("ssn"),
    "a bare nine-digit INVOICE number is not an SSN — separators are required");

  // ── Credential material: the highest-precision, most actionable class ───
  ok(kinds("use AKIAIOSFODNN7EXAMPLE").includes("aws_access_key"), "AWS access key detected");
  ok(kinds("key sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345").includes("anthropic_key"),
    "Anthropic API key detected");
  ok(kinds("connect postgres://admin:hunter2@db.corp/prod").includes("connection_string"),
    "a database URL carrying a password is detected");
  ok(kinds("-----BEGIN RSA PRIVATE KEY-----").includes("private_key"), "private key block detected");

  // ── Deliberate non-findings ─────────────────────────────────────────────
  ok(kinds("why is 10.0.0.5 refusing connections?").length === 0,
    "a SINGLE internal IP is not a finding — that is what troubleshooting looks like");
  ok(kinds("hosts 10.0.1.1 10.0.1.2 10.0.1.3 10.0.1.4 10.0.2.1 10.0.2.2 10.0.3.1 192.168.5.9 172.16.0.4")
      .includes("internal_network_plan"),
    "…but a BULK set of RFC1918 addresses is an addressing-scheme disclosure");
  ok(kinds("Can you help me draft requirements for the dashboard?").length === 0,
    "an ordinary work conversation is clean");
  ok(kinds("what's the weather today in Chicago?").length === 0,
    "a personal question is clean — off-topic use is not a DLP matter");

  // ── The finding must not become the breach ──────────────────────────────
  const tok = dlpTokens(scanForSensitiveData("use AKIAIOSFODNN7EXAMPLE and postgres://admin:hunter2@db/prod"));
  ok(!/AKIAIOSFODNN7EXAMPLE/.test(tok) && !/hunter2/.test(tok),
    "the matched secret is NEVER reproduced in the finding — only its class and a redacted sample");
  ok(/aws_access_key/.test(tok) && /\*{4,}/.test(tok),
    "…the class and a redacted sample ARE present, so the alert is actionable");

  // ── Direction: who put the data there ───────────────────────────────────
  const mk = (userText: string, asstText: string) => normalizeChat(
    { id: "claude_chat_1", name: "Config", model: "claude-opus-5",
      user: { id: "u1", email_address: "mallory@corp.com" } } as any,
    [{ id: "m1", role: "user", content: [{ type: "text", text: userText }] },
     { id: "m2", role: "assistant", content: [{ type: "text", text: asstText }] }] as any,
  );
  const byUser = mk("here is AKIAIOSFODNN7EXAMPLE", "noted");
  const byModel = mk("what is in the runbook?", "the key is AKIAIOSFODNN7EXAMPLE");
  ok(/dlpDirection=user/.test(byUser.message) && !/dlpDirection=assistant/.test(byUser.message),
    "a user paste is attributed to the user");
  ok(/dlpDirection=assistant/.test(byModel.message) && !/dlpDirection=user/.test(byModel.message),
    "a model echo is attributed to the assistant — a different incident with a different fix");
  ok(byUser.level === "error" && byModel.level === "error",
    "credential material is error-level in both directions");
  ok(mk("draft the dashboard requirements", "here is a draft").level === "info",
    "a clean conversation stays informational");

  // One event per CONVERSATION, not per message: a card pasted once should
  // raise one actionable alert, not one per turn in a fifty-turn thread.
  const many = normalizeChat(
    { id: "c1", name: "T", user: { id: "u", email_address: "a@b.c" } } as any,
    Array.from({ length: 40 }, (_, i) => ({
      id: `m${i}`, role: i % 2 ? "assistant" : "user",
      content: [{ type: "text", text: i === 6 ? "card 4242 4242 4242 4242" : "hello" }],
    })) as any,
  );
  ok(many.dlpKinds.includes("credit_card") && typeof many.message === "string",
    "a 40-message thread with one card yields ONE event carrying the finding");

  // ── The rule actually fires on what this ingest produces ────────────────
  //
  // Everything above asserts what normalizeChat EMITS. Nothing asserted that
  // the shipped rule reading those tokens matches it, and the gap was not
  // theoretical: `Credential or Key Material Pasted Into an AI Chat` is
  // CRITICAL and sat UNTESTED in the verification ledger, because the
  // detection-efficacy harness feeds raw vendor lines through parseLogLine and
  // this event never goes through a parser at all — the ingest sets
  // category "ai-platform" itself. Feeding a real line of this shape to
  // parseLogLine returns category "general", so no scenario in that suite can
  // ever reach this rule.
  //
  // So the loop is closed here instead, where the producer lives: take the
  // event normalizeChat returns and evaluate the SHIPPED conditions against it
  // exactly as the pipeline would — every regex must match, and the category
  // condition is checked against the category field rather than the message.
  {
    const rule = ALL_AI_SECURITY_RULES.find(
      (r: any) => r.name === "Credential or Key Material Pasted Into an AI Chat");
    ok(!!rule, "the AI credential-paste rule is still shipped and was found by name");
    if (rule) {
      const evaluate = (ev: { message: string; category: string }) =>
        (rule as any).conditions.every((c: any) => {
          const hay = c.field === "category" ? ev.category : ev.message;
          const re = new RegExp(String(c.value).replace(/^\(\?i\)/, ""), "i");
          return c.operator === "not_regex" ? !re.test(hay) : re.test(hay);
        });
      ok(evaluate({ message: byUser.message, category: byUser.category }),
        "a user pasting an AWS key into a chat MATCHES the shipped rule end to end");
      // The direction is the whole point of the field: a model echoing a key
      // back is a different incident with a different fix, and this rule is
      // named for the paste.
      ok(!evaluate({ message: byModel.message, category: byModel.category }),
        "…and a model ECHO does not, because the rule reads dlpDirection=user");
      ok(!evaluate({ message: byUser.message, category: "general" }),
        "…and the same message under a non-AI category does not, so the category condition is load-bearing");
    }
    // The ASSISTANT-direction twin, gated the same way and for the same reason:
    // it is critical, it reads the same ingest, and no scenario in the efficacy
    // suite can reach it either. A model echoing a key back into a chat is a
    // different incident from a person pasting one in — the credential is
    // already in the transcript and the fix is rotation plus finding out where
    // the model read it — so the two rules must not fire on each other's event.
    const echoRule = ALL_AI_SECURITY_RULES.find(
      (r: any) => r.name === "AI Response Contained Credential Material");
    ok(!!echoRule, "the AI credential-echo rule is still shipped and was found by name");
    if (echoRule) {
      const evalEcho = (ev: { message: string; category: string }) =>
        (echoRule as any).conditions.every((c: any) => {
          const hay = c.field === "category" ? ev.category : ev.message;
          const re = new RegExp(String(c.value).replace(/^\(\?i\)/, ""), "i");
          return c.operator === "not_regex" ? !re.test(hay) : re.test(hay);
        });
      ok(evalEcho({ message: byModel.message, category: byModel.category }),
        "a model echoing an AWS key MATCHES the credential-echo rule end to end");
      ok(!evalEcho({ message: byUser.message, category: byUser.category }),
        "…and a USER paste does not, so the two directions stay separate incidents");
    }
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  AI content DLP: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
  console.log("\n✅ validated identifiers only; lookalikes stay silent.");
}

main().catch((e) => { console.error(e); process.exit(1); });
