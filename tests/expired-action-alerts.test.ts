/**
 * A containment the endpoint never collected must not expire in silence.
 *
 * WHAT WAS WRONG. A dispatched response action ends one of three ways, and two
 * of them used to say nothing:
 *
 *   1. The server-side effector cannot reach its integration → guarded since
 *      invariant 681.
 *   2. The agent ran it and it failed → now alerted (containment-failure work).
 *   3. The agent NEVER COLLECTED IT. The 60-second sweep in server/index.ts
 *      flipped the row to 'expired' and `storage.expireStaleAgentActions()`
 *      returned a count that the caller discarded on the same line:
 *      `.catch(() => {})` with the resolved value unused. No alert, no log.
 *
 * The third is the likeliest of the three during a real incident, because the
 * reason an operator is isolating a host is often the same reason its agent has
 * stopped answering. The response an analyst most needed to know had failed was
 * the one that was quietest.
 *
 * WHAT THIS ASSERTS. That the sweep now hands back WHICH action expired on WHICH
 * agent — a bare count cannot name a host — and that an alert is raised per
 * action, with severity following the VERB rather than the fact of expiry. An
 * expired `isolate_host` means a host believed contained is still live; an
 * expired `unisolate_host` leaves a host more restricted than intended, which is
 * a problem for whoever is locked out but not a security exposure, and must not
 * be dressed as critical.
 *
 *   npx tsx tests/expired-action-alerts.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

process.env.SESSION_SECRET ||= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ||= "x".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  An expired containment must not be silent");
  console.log("═══════════════════════════════════════════════════════════════");

  const { alertOnExpiredActions, severityFor, titleFor, descriptionFor } =
    await import("../server/expiredActionAlerts");

  // ── Severity follows the verb ────────────────────────────────────────────
  ok(severityFor("isolate_host") === "critical",
    "an expired isolate_host is CRITICAL — the host is still on the network");
  ok(severityFor("block_ip") === "critical", "an expired block_ip is critical");
  ok(severityFor("kill_process") === "critical", "an expired kill_process is critical");
  ok(severityFor("disable_user") === "critical", "an expired disable_user is critical");
  ok(severityFor("unisolate_host") === "medium",
    "an expired unisolate_host is MEDIUM — the host stays isolated, which is disruptive but not an exposure");
  ok(severityFor("unblock_ip") === "medium", "an expired unblock_ip is medium for the same reason");

  // The distinction is the point. If everything were critical, the grading
  // would be decorative.
  ok(severityFor("isolate_host") !== severityFor("unisolate_host"),
    "control: the two directions of the same verb are graded differently, so the grading is real");

  // ── The alert names the consequence, not the status ──────────────────────
  {
    const d = descriptionFor("isolate_host", "web01", "agent-1");
    ok(/never isolated/.test(d) && /still on the network/.test(d),
      "the description says what the operator LOST, not merely that an action expired");
    ok(/never picked the action up/.test(d) || /offline/.test(d),
      "…and distinguishes 'never collected' from 'ran and failed', which need different responses");
    ok(/web01/.test(titleFor("isolate_host", "web01")),
      "the title names the host");
    ok(!/null|undefined/.test(titleFor("isolate_host", null)),
      "…and reads cleanly when the hostname could not be resolved");
  }

  // ── One alert per expired action, with the right fields ──────────────────
  {
    const created: any[] = [];
    const storage = {
      createAlert: async (a: any) => { created.push(a); return a; },
      getAgentById: async (id: string) => ({ id, hostname: id === "a1" ? "web01" : null }),
    };
    const n = await alertOnExpiredActions(storage as any, [
      { id: "act-1", agentId: "a1", tenantId: "t1", actionType: "isolate_host", status: "expired" },
      { id: "act-2", agentId: "a2", tenantId: "t2", actionType: "unisolate_host", status: "expired" },
    ]);
    ok(n === 2, `raised one alert per expired action (got ${n})`);
    ok(created[0]?.severity === "critical" && created[1]?.severity === "medium",
      "…each graded by its own verb, not by the batch");
    ok(created[0]?.tenantId === "t1" && created[1]?.tenantId === "t2",
      "…and attributed to the right tenant (an alert on the wrong tenant is invisible to its owner)");
    ok(created[0]?.metadata?.outcome === "expired-unexecuted",
      "the metadata distinguishes 'expired without running' from a reported failure");
    ok(created[0]?.metadata?.actionId === "act-1",
      "…and carries the action id so an analyst can find the row");
    ok(/web01/.test(created[0]?.title ?? ""),
      "the resolved hostname reaches the title");
  }

  // ── Empty and hostile inputs ─────────────────────────────────────────────
  {
    const storage = { createAlert: async () => { throw new Error("db down"); }, getAgentById: async () => null };
    ok(await alertOnExpiredActions(storage as any, []) === 0, "nothing expired → no alerts, no error");
    ok(await alertOnExpiredActions(storage as any, null as any) === 0, "a null batch is tolerated");
    // A failing createAlert must not stop the 60s maintenance sweep.
    const n = await alertOnExpiredActions(storage as any,
      [{ id: "x", agentId: "a", tenantId: "t", actionType: "isolate_host", status: "expired" }]);
    ok(n === 0, "an alert-store failure is swallowed rather than thrown into the sweep");
  }

  // ── The sweep actually hands the rows over ───────────────────────────────
  {
    const storageSrc = readFileSync(join(ROOT, "server", "storage.ts"), "utf8");
    ok(/expireStaleAgentActions\(\): Promise<ExpiredAgentAction\[\]>/.test(storageSrc),
      "expireStaleAgentActions returns the ROWS it expired — a count cannot name a host");
    ok(/agentId: agentActions\.agentId/.test(storageSrc) && /actionType: agentActions\.actionType/.test(storageSrc),
      "…and the RETURNING clause carries agent and verb, not just the id");
    // Both implementations, or the in-memory one drifts and the tests that use
    // it stop reflecting production.
    ok((storageSrc.match(/async expireStaleAgentActions\(\): Promise<ExpiredAgentAction\[\]>/g) ?? []).length === 2,
      "both the DB and in-memory implementations return rows");

    const indexSrc = readFileSync(join(ROOT, "server", "index.ts"), "utf8");
    ok(/expireStaleAgentActions\(\)\s*\n?\s*\.then\(\(expired\) => alertOnExpiredActions/.test(indexSrc),
      "the sweep pipes the expired rows into the alerter instead of discarding them");
    ok(!/storage\.expireStaleAgentActions\(\)\.catch\(\(\) => \{\}\);/.test(indexSrc),
      "…and the old fire-and-forget call that threw the result away is gone");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Expired-action alerting: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n  - " + fails.join("\n  - "));
    console.log("\nAn action that expired never ran. If nobody is told, the analyst");
    console.log("believes the host is contained and stops watching it.");
    process.exit(1);
  }
  console.log("\n✅ a response that never ran says so, once, graded by what was lost.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
