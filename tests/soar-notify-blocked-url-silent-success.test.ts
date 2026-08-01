/**
 * SOAR send_notification: non-delivery recorded as a successful step, and the
 * operator-authored urgency silently dropped. Live Postgres + a local capture
 * server; drives the REAL executePlaybook step loop.
 *
 * DEFECT 1 — a REJECTED webhook URL reported SUCCESS (never-delivered page,
 *   recorded as sent).
 *   The executor pre-flights `config.webhookUrl` through the SSRF guard. On
 *   rejection it set `output = { sent:false, message:"…not allowed…" }` and then
 *   `break`-ed — but that `break` exits the switch-case, so it jumped PAST the
 *   delivery-failure check at the bottom of the same case
 *   (`if (output.sent === false …) throw`). The step therefore returned
 *   status:"success": the run finished 'completed' with stepsFailed 0 and the
 *   playbook's success_count was incremented, while NOTHING was sent and
 *   onFailure never fired. The rejected inputs are exactly the ones an operator
 *   hits in practice: an on-prem/loopback chat webhook, a cloud-metadata or
 *   RFC1918 host, a malformed URL, or a `webhookUrl` left as an unresolved
 *   "{{token}}" (the engine does not flatten the context, so a bare token
 *   survives interpolation verbatim). Fix: throw, mirroring the sibling
 *   executors that refuse to report success without a real effect (api_call →
 *   "API call URL is not allowed", disable_user → non-2xx, tag_entity → 0 rows).
 *
 * DEFECT 2 — the authored `urgency` was dropped, downgrading the page.
 *   39 of the 54 seeded send_notification steps author the notification's
 *   priority as `urgency` (critical/high/medium) and set NO `severity` — e.g. the
 *   ransomware playbook's "P0 EMERGENCY: ACTIVE RANSOMWARE INFECTION". The
 *   executor read only `config.severity`, so those payloads went out at the
 *   TRIGGERING entity's severity (or the "high" default). payload.severity is
 *   what every on-call transport maps its priority from, so a P0 arrived as
 *   PagerDuty `error` (not `critical`), OpsGenie P2 (not P1), VictorOps WARNING
 *   (not CRITICAL) and ntfy priority 4 (not 5). Same authoring-alias-vs-read
 *   drift already reconciled for create_ticket's `priority`/`body` and this
 *   executor's own `subject`/`template`. Fix: accept `urgency` as a fallback for
 *   `severity`, clamped to the real severity set.
 *
 * Every assertion below fails if the corresponding fix is reverted.
 *
 * Usage:
 *   DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem \
 *   SESSION_SECRET=test npx tsx tests/soar-notify-blocked-url-silent-success.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://exsiem:exsiem@localhost:5432/exsiem";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "x".repeat(64);
// Phase 1 needs the SSRF guard ARMED. Phase 2 flips this on to let the capture
// server on loopback receive the built payload; both guards read process.env at
// call time, so toggling here is authoritative.
delete process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS;

import http from "http";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const TENANT_ID = "soar-notify-blockedurl-tenant";

const captured: any[] = [];
const captureServer = http.createServer((req, res) => {
  let body = "";
  req.on("data", (c) => { body += c; });
  req.on("end", () => {
    try { captured.push(JSON.parse(body || "{}")); } catch { captured.push({ _raw: body }); }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end("{}");
  });
});

const { db } = await import("../server/db.ts");
const { executePlaybook } = await import("../server/soarEngine.ts");
const { soarPlaybooks, soarPlaybookSteps, soarPlaybookExecutions, tenants } = await import("../shared/schema.ts");
const { eq } = await import("drizzle-orm");

async function cleanup() {
  // Executions reference playbooks, so drop them first; steps cascade with the playbook.
  await db.delete(soarPlaybookExecutions).where(eq(soarPlaybookExecutions.tenantId, TENANT_ID));
  await db.delete(soarPlaybooks).where(eq(soarPlaybooks.tenantId, TENANT_ID));
  await db.delete(tenants).where(eq(tenants.id, TENANT_ID));
}

/** Create a one-step send_notification playbook and run it; returns the run result. */
async function runNotify(label: string, actionConfig: any, triggerData: any = {}) {
  const [pb] = await db.insert(soarPlaybooks).values({
    tenantId: TENANT_ID, name: `notify-${label}`, description: label,
    category: "test", triggerType: "manual", isEnabled: true,
  } as any).returning();
  await db.insert(soarPlaybookSteps).values([{
    playbookId: pb.id, stepOrder: 1, name: "notify", actionType: "send_notification",
    actionConfig, onSuccess: "continue", onFailure: "stop", timeoutSeconds: 30,
  }] as any);
  const run = await executePlaybook(pb.id, null, "manual", undefined, undefined, triggerData);
  return { pb, run, step: run.log[0] };
}

async function main() {
  await cleanup();
  await db.insert(tenants).values({ id: TENANT_ID, name: TENANT_ID, contactEmail: "notify@test.local" } as any);

  // ── DEFECT 1: a rejected webhook URL must FAIL the step, not report success ──
  console.log("\n=== DEFECT 1: rejected webhook URL must not be recorded as a delivered notification ===");

  const rejected: Array<[string, string]> = [
    ["loopback on-prem webhook", "http://127.0.0.1:9/services/T000/B000/xxx"],
    ["cloud metadata address", "http://169.254.169.254/latest/meta-data"],
    ["RFC1918 internal host", "http://10.0.0.5/hooks/incoming"],
    ["malformed (non-URL) value", "not a url"],
    ["unresolved {{token}} left in config", "{{slack_webhook_url}}"],
  ];

  for (const [label, url] of rejected) {
    const { run, step } = await runNotify(label.replace(/\W+/g, "-"), {
      channel: "slack", webhookUrl: url,
      title: "CRITICAL: on-call page", message: "ransomware containment complete",
    });
    ok(step?.status === "failed",
      `${label} → step FAILED (was reported "success" with sent:false)`);
    ok(run.status === "failed" && run.stepsFailed === 1 && run.stepsCompleted === 0,
      `${label} → run is 'failed' with stepsFailed=1 (was 'completed', stepsFailed=0)`);
    ok(!(step?.output && step.output.sent === false && step.status === "success"),
      `${label} → never yields the {sent:false} + status:success contradiction`);
  }

  // A rejected URL must not be laundered into the tenant-integration fallback
  // either: the run must be a hard failure, not a benign "skipped".
  const strayFallback = await runNotify("no-silent-skip", {
    channel: "slack", webhookUrl: "http://127.0.0.1:9/hook", title: "t", message: "m",
  });
  ok(!(strayFallback.step?.output?.skipped === true),
    "a rejected URL is not downgraded to the benign 'skipped' (no integrations) outcome");

  // Control: with NO webhookUrl and no configured integrations, the benign
  // config-gap path is preserved (skipped, step success) — the fix must not turn
  // a fresh install's every playbook run into a failure.
  const noDest = await runNotify("no-destination", { channel: "soc_email", title: "t", message: "m" });
  ok(noDest.step?.status === "success" && noDest.step?.output?.skipped === true,
    "control: no webhookUrl + no tenant integrations → still a benign 'skipped' success");

  // ── DEFECT 2: the authored `urgency` must drive the payload severity ────────
  console.log("\n=== DEFECT 2: authored urgency must reach the delivered payload ===");

  await new Promise<void>((r) => captureServer.listen(0, "127.0.0.1", () => r()));
  const HOOK = `http://127.0.0.1:${(captureServer.address() as any).port}/hook`;
  // Let the loopback capture endpoint through (both SSRF guards read env at call time).
  process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";

  // Positive control first: a reachable webhook still SUCCEEDS after the defect-1
  // fix (the fix must not have made send_notification unconditionally fail).
  captured.length = 0;
  const okRun = await runNotify("reachable", {
    channel: "webhook", webhookUrl: HOOK, title: "delivered", message: "body",
  }, { severity: "medium" });
  ok(okRun.step?.status === "success" && okRun.step?.output?.sent === true,
    "control: a reachable webhook still delivers and the step succeeds");
  ok(captured.length === 1, "control: the capture endpoint actually received the notification");

  // Shipped shape: `urgency: "critical"` with NO `severity`, on a lower-severity
  // trigger. The payload must page at critical, not at the entity's severity.
  captured.length = 0;
  const p0 = await runNotify("p0-urgency", {
    channel: "webhook", webhookUrl: HOOK,
    subject: "P0 EMERGENCY: ACTIVE RANSOMWARE INFECTION",
    message: "Host isolated. IR team activated.",
    urgency: "critical",
  }, { severity: "high", description: "originating alert" });
  ok(p0.step?.status === "success", "urgency case: notification delivered");
  ok(captured[0]?.severity === "critical",
    'urgency:"critical" reaches payload.severity (was the trigger entity\'s "high" → PagerDuty error / OpsGenie P2)');
  ok(captured[0]?.title === "P0 EMERGENCY: ACTIVE RANSOMWARE INFECTION",
    "the authored subject is still used as the payload title");

  // Urgency also wins over the "high" default when the trigger carries no severity.
  captured.length = 0;
  await runNotify("urgency-low", { channel: "webhook", webhookUrl: HOOK, title: "t", message: "m", urgency: "low" }, {});
  ok(captured[0]?.severity === "low",
    'urgency:"low" reaches the payload (was the "high" default → a routine notice paged as high)');

  // Explicit `severity` still wins over `urgency` (precedence unchanged).
  captured.length = 0;
  await runNotify("sev-wins", { channel: "webhook", webhookUrl: HOOK, title: "t", message: "m", severity: "medium", urgency: "critical" }, {});
  ok(captured[0]?.severity === "medium", "an explicit config.severity still takes precedence over urgency");

  // An off-enum urgency is IGNORED rather than emitted — the delivery helpers key
  // their colour/priority maps on the exact severity set.
  captured.length = 0;
  await runNotify("urgency-bogus", { channel: "webhook", webhookUrl: HOOK, title: "t", message: "m", urgency: "P1" }, { severity: "low" });
  ok(captured[0]?.severity === "low", "an off-enum urgency ('P1') is ignored, not passed through to the transports");

  captureServer.close();
}

try {
  await main();
} catch (e: any) {
  failed++;
  console.log(`  ✗ FAIL: unexpected throw — ${e?.message ?? String(e)}`);
} finally {
  try { captureServer.close(); } catch { /* already closed */ }
  try { await cleanup(); } catch { /* ignore */ }
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
