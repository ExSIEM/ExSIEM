/**
 * V74-AI-002, at execution: a restricted playbook must not deliver, for real.
 *
 * The v74 acceptance criterion is not "the draft looked right" — it is that a
 * configured notification endpoint receives NO request from a policy-restricted
 * playbook, even after approval. That is what this proves, by standing up an
 * actual HTTP listener, registering it as a real tenant notification connector,
 * and running the engine against it twice:
 *
 *   restricted playbook  → the listener must receive ZERO requests
 *   identical playbook, no policy → the listener MUST receive one
 *
 * The second run is the reason the first means anything. "Zero requests" is
 * trivially true if delivery never worked in this environment at all; the
 * positive control is what makes the negative one able to fail. (This is the
 * same lesson as the assertion in this suite's sibling that stayed green while
 * the behaviour it pinned was disabled.)
 *
 * Requires DATABASE_URL. Run: npx tsx tests/v74-soar-policy-execution.test.ts
 */
process.env.NODE_ENV ||= "test";
process.env.SESSION_SECRET ||= "test-only-0123456789abcdef0123456789abcdef";
process.env.DATABASE_URL ||= "postgresql://postgres@127.0.0.1:5432/exsiem_test";
process.env.EXSIEM_OFFLINE ||= "true";
// The connector points at a loopback listener, which the SSRF guard blocks by
// default. Opting in is what makes the positive control a REAL delivery rather
// than a refusal that would look identical to the policy working.
process.env.WEBHOOK_ALLOW_PRIVATE = "true";

import { createServer, type Server } from "node:http";

let pass = 0, fail = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => {
  if (c) { pass++; console.log("  ✓ " + m); }
  else { fail++; fails.push(m); console.log("  ✗ FAIL: " + m); }
};

async function main() {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { executePlaybook } = await import("../server/soarEngine");

  // ── A real endpoint that counts what actually arrives ──────────────────────
  const received: Array<{ path: string; body: string }> = [];
  const server: Server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      received.push({ path: req.url ?? "/", body });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end('{"ok":true}');
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as any).port as number;
  const endpoint = `http://127.0.0.1:${port}/notify`;

  const stamp = Date.now();
  const tenantId = `v74p-t-${stamp}`;

  async function mkPlaybook(id: string, policy: object | null) {
    await db.execute(sql`
      INSERT INTO soar_playbooks (id, name, description, category, trigger_type, is_enabled, requires_approval, execution_policy, tenant_id)
      VALUES (${id}, ${`v74 policy ${id}`}, ${"fixture"}, ${"incident_response"}, ${"manual"}, ${true}, ${false},
              ${policy ? JSON.stringify(policy) : null}::jsonb, ${tenantId})`);
    // Step 1 local (must run), step 2 an un-urled notification (fans out to the
    // tenant's configured integrations — the exact v74 shape).
    await db.execute(sql`
      INSERT INTO soar_playbook_steps (playbook_id, step_order, name, action_type, action_config)
      VALUES (${id}, ${1}, ${"Set a local variable"}, ${"set_variable"}, ${JSON.stringify({ name: "triaged", value: "yes" })}::jsonb),
             (${id}, ${2}, ${"Email the SOC"}, ${"send_notification"}, ${JSON.stringify({ channel: "email", subject: "v74", message: "incident detail" })}::jsonb)`);
  }

  try {
    // server/index.ts applies this at boot; a test database that has never had
    // the server started against it will not have the column yet.
    await db.execute(sql`ALTER TABLE soar_playbooks ADD COLUMN IF NOT EXISTS execution_policy JSONB`);
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${tenantId}, ${"V74 Policy"}, ${"v74p@test.local"}) ON CONFLICT DO NOTHING`);
    await db.execute(sql`
      INSERT INTO integration_connectors (tenant_id, name, connector_type, provider, is_enabled, config, api_endpoint, status)
      VALUES (${tenantId}, ${"v74 test webhook"}, ${"notification"}, ${"custom_webhook"}, ${true},
              ${JSON.stringify({ webhookUrl: endpoint })}::jsonb, ${endpoint}, ${"active"})`);

    const restricted = `v74p-restricted-${stamp}`;
    const permissive = `v74p-permissive-${stamp}`;
    await mkPlaybook(restricted, { allowExternalActions: false, allowNotifications: false, allowContainmentActions: false });
    await mkPlaybook(permissive, null);

    console.log("\n=== positive control: delivery genuinely works here ===");
    {
      received.length = 0;
      const run = await executePlaybook(permissive, null, "manual", undefined, undefined, {});
      await new Promise((r) => setTimeout(r, 300));
      ok(received.length >= 1, `an UNRESTRICTED playbook delivers to the configured endpoint (${received.length} request(s))`);
      ok(received.some((r) => r.body.includes("incident detail")), "…carrying the incident content, which is what makes this a leak when unwanted");
      const notifyStep = (run.log ?? []).find((l: any) => l.stepName === "Email the SOC");
      ok(notifyStep?.status === "success", `…and the step reports success (${notifyStep?.status})`);
      ok(!notifyStep?.output?.policyBlocked, "…and is NOT marked policy-blocked");
    }

    console.log("\n=== the restricted playbook sends nothing, and says so ===");
    {
      received.length = 0;
      const run = await executePlaybook(restricted, null, "manual", undefined, undefined, {});
      await new Promise((r) => setTimeout(r, 300));
      ok(received.length === 0, `ZERO requests reach the configured endpoint (${received.length})`);

      const log = (run.log ?? []) as any[];
      const notifyStep = log.find((l) => l.stepName === "Email the SOC");
      ok(!!notifyStep, "the blocked step still appears in the execution log — withheld, not vanished");
      ok(notifyStep?.status === "skipped", `…recorded as skipped (${notifyStep?.status})`);
      ok(notifyStep?.output?.policyBlocked === true, "…explicitly flagged as blocked by the execution policy");
      ok(notifyStep?.output?.surface === "external_notification", `…naming the surface that was refused (${notifyStep?.output?.surface})`);
      ok(/notifications are disallowed/.test(notifyStep?.output?.reason ?? ""), `…and why (${notifyStep?.output?.reason})`);

      const localStep = log.find((l) => l.stepName === "Set a local variable");
      ok(localStep?.status === "success", "the LOCAL step still runs — a restriction is not a shutdown");
    }

    console.log("\n=== approval is not what stops it ===");
    {
      // Approval governs WHEN a playbook runs. The v74 report is explicit that it
      // must not be mistaken for a control over WHAT it reaches — so run the
      // restricted playbook down the approved-resume path (existingExecutionId),
      // which bypasses the approval gate entirely, and check it still cannot send.
      await db.execute(sql`UPDATE soar_playbooks SET requires_approval = true WHERE id = ${restricted}`);
      const [row]: any = (await db.execute(sql`
        INSERT INTO soar_playbook_executions (playbook_id, trigger_source, status, started_at, total_steps, input_data, tenant_id)
        VALUES (${restricted}, ${"manual"}, ${"running"}, NOW(), ${2}, ${"{}"}::jsonb, ${tenantId}) RETURNING id`) as any).rows ?? [];
      received.length = 0;
      const run = await executePlaybook(restricted, null, "manual", undefined, undefined, {}, row.id);
      await new Promise((r) => setTimeout(r, 300));
      ok(received.length === 0, `an APPROVED restricted run still sends nothing (${received.length} requests)`);
      const notifyStep = ((run.log ?? []) as any[]).find((l) => l.stepName === "Email the SOC");
      ok(notifyStep?.output?.policyBlocked === true, "…and the block is recorded on the approved run too");
    }

    console.log("\n=== a policy added AFTER the fact still binds ===");
    {
      // A playbook saved unrestricted, then restricted later, must obey the new
      // boundary on its next run — the policy is read at execution, not cached
      // from authoring.
      await db.execute(sql`UPDATE soar_playbooks SET execution_policy = ${JSON.stringify({ allowExternalActions: false, allowNotifications: false, allowContainmentActions: false })}::jsonb WHERE id = ${permissive}`);
      received.length = 0;
      await executePlaybook(permissive, null, "manual", undefined, undefined, {});
      await new Promise((r) => setTimeout(r, 300));
      ok(received.length === 0, `the same playbook that delivered a moment ago now sends nothing (${received.length})`);
    }
  } finally {
    await db.execute(sql`DELETE FROM soar_playbook_executions WHERE playbook_id LIKE ${`v74p-%${stamp}`}`);
    await db.execute(sql`DELETE FROM soar_playbook_steps WHERE playbook_id LIKE ${`v74p-%${stamp}`}`);
    await db.execute(sql`DELETE FROM soar_playbooks WHERE id LIKE ${`v74p-%${stamp}`}`);
    await db.execute(sql`DELETE FROM integration_connectors WHERE tenant_id = ${tenantId}`);
    await db.execute(sql`DELETE FROM tenants WHERE id = ${tenantId}`);
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail > 0) console.log("\nFailures:\n  - " + fails.join("\n  - "));
  process.exit(fail > 0 ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
