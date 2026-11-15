/** ExSIEM — release regression test. */
/**
 * A containment that lands on a protected asset is held for a second person.
 *
 * WHERE THIS CAME FROM. A containment aimed at something that must not be
 * touched casually either ran (the asset was not marked) or was refused with no
 * way forward (asset criticality `critical`, or the SOAR_PROTECTED_TARGETS
 * variable) — and the only list a tenant could edit was that variable. On the
 * day the domain controller IS the compromised host, "refused" sends the analyst
 * out of the product.
 *
 * WHAT IT HOLDS.
 *   1. The list accepts hosts, addresses/networks and accounts, refuses nonsense
 *      (and /0), and matches the spellings a log actually carries.
 *   2. A containment on a listed asset does not run: no agent action is queued,
 *      and a hold is filed that says who asked, from which run and step.
 *   3. Twenty requests for the same action are one hold.
 *   4. The requester cannot approve; someone else can; approving runs that one
 *      action (a signed agent action exists afterwards); a second decision is
 *      refused; another tenant cannot see or decide it; a lapsed hold cannot be
 *      approved.
 *   5. SOAR_PROTECTED_TARGETS stays absolute: refused, with no hold to approve.
 *   6. The override does not leak: the same containment asked for again, after
 *      an approval, is held again.
 *   7. The Response payload carries the holds, and who may approve each.
 *
 * Shown to fail: make dispatchContainment ignore the verdict (skip the
 * `if (verdict)` block) → the isolate is queued unattended and section 2 fails;
 * drop the requester check in decideHeldAction → section 4 fails.
 *
 * Run: npx tsx --env-file=.env tests/protected-assets-hold-containment.test.ts
 */
import "../server/bootTimezone";
import { randomUUID, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("base64");
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));
const src = (rel: string) => readFileSync(join(here, "..", rel), "utf8");

const pa = await import("../server/soarProtectedAssets");

console.log("\n── 1. what the list accepts, and what it matches ──");
{
  const v = pa.validateProtectedEntry;
  ok("value" in v("host", "DC01.corp.example.com") && (v("host", "DC01.corp.example.com") as any).value === "dc01.corp.example.com", "a host name is kept, lower-cased");
  ok((v("ip", "10.20.0.0/24") as any).value === "10.20.0.0/24" && (v("ip", "2001:DB8::1") as any).value === "2001:db8::1", "an address or a network is accepted, v4 and v6");
  ok("error" in v("ip", "0.0.0.0/0") && "error" in v("ip", "10.0.0.0/33") && "error" in v("ip", "dc01"), "/0, an impossible prefix and a non-address are refused");
  ok("error" in v("host", "dc01; rm -rf") && "error" in v("user", "a b") && "error" in v("thing", "x") && "error" in v("host", ""), "nonsense, a list in one entry, an unknown kind and an empty value are refused");
  ok(pa.hostMatches("dc01", "DC01.corp.example.com") && pa.hostMatches("dc01.corp.example.com", "dc01"), "a bare host name and its FQDN are one machine");
  ok(!pa.hostMatches("dc01.corp.example.com", "dc01.lab.example.com") && !pa.hostMatches("dc01", "dc011"), "two different FQDNs, or a longer name, are not");
  ok(pa.userMatches("svc_backup", "CORP\\svc_backup") && pa.userMatches("svc_backup", "svc_backup@corp.example.com"), "a bare account matches its domain spellings");
  ok(!pa.userMatches("ceo@a.example", "ceo@b.example") && pa.userMatches("ceo@a.example", "ceo"), "a qualified entry does not cover the same name in another domain");
  ok(pa.ipMatches("10.20.0.0/24", "10.20.0.7") && !pa.ipMatches("10.20.0.0/24", "10.20.1.7") && pa.ipMatches("10.20.0.5", "10.20.0.5") && !pa.ipMatches("10.20.0.0/24", "not-an-ip"), "a network covers its addresses and nothing else");
  const routes = src("server/routes/responseCenterRoutes.ts");
  ok(/app\.post\("\/api\/soar\/protected-assets", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation/.test(routes)
    && /app\.delete\("\/api\/soar\/protected-assets\/:id", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation/.test(routes),
    "only an administrator changes the list");
  ok(/app\.post\("\/api\/soar\/held-actions\/:id\/decide", apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation/.test(routes), "deciding a hold is analyst-and-up and tenant-isolated");
  const page = src("client/src/pages/response-center.tsx"), comp = src("client/src/components/response/ProtectedAssets.tsx");
  ok(/<HeldActionCard/.test(page) && /<ProtectedAssetsCard canEdit=\{isAdmin\}/.test(page), "the Response page shows the holds and the list");
  ok(/min-h-11/.test(comp) && /Approving runs this one action, once/.test(comp), "the hold card has phone-sized targets and says what approving does");
}

if (!requireLiveDb("protected assets")) { console.log(`\n${passed} passed, ${failed} failed (database part skipped)`); process.exit(failed ? 1 : 0); }

const { db } = await import("../server/db");
const { sql, eq, and } = await import("drizzle-orm");
const { tenants, agents, agentActions, soarPlaybooks, soarPlaybookSteps, soarPlaybookExecutions } = await import("../shared/schema");
const { dispatchContainment } = await import("../server/containmentDispatch");
const { executePlaybook } = await import("../server/soarEngine");
const { buildResponseCenter } = await import("../server/soarResponseCenter");

const RUN = randomUUID().slice(0, 8);
const T = `pa-${RUN}`, OTHER = `pa-other-${RUN}`;
const HOST = `dc01-${RUN}`, FQDN = `${HOST}.corp.example.com`;
const A = randomUUID(), B = randomUUID();

async function cleanup() {
  for (const t of [T, OTHER]) {
    await db.execute(sql`DELETE FROM soar_held_actions WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM soar_protected_assets WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM agent_actions WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM soar_playbook_executions WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM soar_playbooks WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM alerts WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM agent_activity WHERE agent_id IN (SELECT id FROM agents WHERE tenant_id = ${t})`).catch(() => undefined);
    await db.execute(sql`DELETE FROM agents WHERE tenant_id = ${t}`).catch(() => undefined);
    await db.execute(sql`DELETE FROM audit_logs WHERE tenant_id = ${t}`).catch(() => undefined);
  }
  for (const u of [A, B]) await db.execute(sql`DELETE FROM users WHERE id = ${u}`).catch(() => undefined);
  for (const t of [T, OTHER]) await db.execute(sql`DELETE FROM tenants WHERE id = ${t}`).catch(() => undefined);
}
await cleanup();
for (const t of [T, OTHER]) await db.insert(tenants).values({ id: t, name: `protected assets test ${t}`, slug: t, contactEmail: "test@example.com" } as any).onConflictDoNothing();
// Real accounts: an agent action records who asked for it.
for (const [u, first] of [[A, "Ana"], [B, "Ben"]] as const) {
  await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, role, tenant_id, is_active) VALUES (${u}, ${`${u}@example.test`}, ${first}, 'Tester', 'analyst', ${T}, true)`);
}
// A live agent on the protected host, so an approved isolate has somewhere real to go.
const [agent] = await db.insert(agents).values({
  tenantId: T, name: `agent-${RUN}`, hostname: HOST, type: "endpoint", apiKeyHash: "x", status: "active",
  lastSeen: new Date(), lastHeartbeatAt: new Date(), config: { enableActiveResponse: true },
} as any).returning({ id: agents.id });
const queued = async () => db.select().from(agentActions).where(and(eq(agentActions.tenantId, T), eq(agentActions.agentId, agent.id)));

try {
  console.log("\n── 2. a containment on a listed asset is held, not run ──");
  const added = await pa.addProtectedAsset(T, { kind: "host", value: HOST, note: "domain controller" }, A);
  ok("asset" in added, "the host is on the list");
  ok("error" in (await pa.addProtectedAsset(T, { kind: "host", value: HOST.toUpperCase() }, A)), "…and cannot be listed twice, whatever its case");
  ok(!!(await pa.findProtectedAsset(T, "isolate_host", FQDN)), "the host is recognised by its FQDN too");
  const first = await dispatchContainment(T, "isolate_host", HOST, { reason: "test isolate", requestedBy: A, origin: { executionId: null, playbookName: "Contain host", stepName: "Isolate" } });
  ok(first.effected === false && !!first.heldActionId, `the isolate did not take effect and a hold was filed (${first.detail})`);
  ok(/refused: target is on the protected list \(.*domain controller\).*held for a person to approve/.test(first.detail), "…and the caller is told why, and that it is waiting on a person");
  ok((await queued()).length === 0, "…and nothing was queued for the agent");
  const unlisted = await dispatchContainment(T, "isolate_host", `wks-${RUN}`, { reason: "test isolate", requestedBy: A });
  ok(!unlisted.heldActionId && !/^refused:/.test(unlisted.detail), `an unlisted host is not held (${unlisted.detail})`);

  console.log("\n── 3. the same action asked for again is the same hold ──");
  const again = await dispatchContainment(T, "isolate_host", HOST.toUpperCase(), { reason: "test isolate, second alert", requestedBy: null });
  ok(again.heldActionId === first.heldActionId, "one open hold per action and target");
  const listing = await pa.listHeldActions(T);
  ok(listing.open.length === 1 && listing.open[0].playbookName === "Contain host" && listing.open[0].stepName === "Isolate" && listing.open[0].requestedBy === A,
    "the hold records the playbook, the step and who asked");

  console.log("\n── 4. who may decide, and what approving does ──");
  const id = first.heldActionId!;
  const self = await pa.decideHeldAction({ tenantId: T, id, decision: "approve", userId: A });
  ok(!self.ok && self.status === 403, `the requester cannot approve their own request (${!self.ok ? self.message : "approved"})`);
  const foreign = await pa.decideHeldAction({ tenantId: OTHER, id, decision: "approve", userId: B });
  ok(!foreign.ok && foreign.status === 404, "another tenant cannot decide it");
  ok((await pa.listHeldActions(OTHER)).open.length === 0, "…or see it");
  ok((await queued()).length === 0, "nothing has run yet");
  const anon = await pa.decideHeldAction({ tenantId: T, id, decision: "approve", userId: undefined });
  ok(!anon.ok && anon.status === 401, "a decision needs a signed-in person");
  const approved = await pa.decideHeldAction({ tenantId: T, id, decision: "approve", userId: B, note: "confirmed with the DC owner" });
  ok(approved.ok && approved.action.status === "approved" && approved.action.decidedBy === B && approved.action.decisionNote === "confirmed with the DC owner",
    "someone else approves it, and the decision is recorded with their note");
  const acts = await queued();
  ok(approved.ok && approved.action.outcome?.effected === true && acts.length === 1 && acts[0].actionType === "isolate_host",
    `approving ran that one action: ${approved.ok ? approved.action.outcome?.detail : ""}`);
  ok(/approved by/.test(String(acts[0]?.reason ?? "")), `…and the agent action's reason names the approval ("${acts[0]?.reason}")`);
  const twice = await pa.decideHeldAction({ tenantId: T, id, decision: "approve", userId: B });
  ok(!twice.ok && twice.status === 409 && (await queued()).length === 1, "a second approval is refused and runs nothing");

  console.log("\n── 5. SOAR_PROTECTED_TARGETS stays absolute ──");
  process.env.SOAR_PROTECTED_TARGETS = `never-${RUN}`;
  const never = await dispatchContainment(T, "isolate_host", `never-${RUN}`, { reason: "test", requestedBy: A });
  delete process.env.SOAR_PROTECTED_TARGETS;
  ok(never.effected === false && !never.heldActionId && never.detail === "refused: target is listed in SOAR_PROTECTED_TARGETS", "refused, with no hold a second person could approve");

  console.log("\n── 6. an approval unlocks one action, not the asset ──");
  const next = await dispatchContainment(T, "isolate_host", HOST, { reason: "a later alert", requestedBy: B });
  ok(next.effected === false && !!next.heldActionId && next.heldActionId !== id && (await queued()).length === 1, "the next isolate of the same host is held again");
  const rejected = await pa.decideHeldAction({ tenantId: T, id: next.heldActionId!, decision: "reject", userId: B });
  ok(rejected.ok && rejected.action.status === "rejected" && (await queued()).length === 1, "the requester may withdraw it, and nothing runs");

  console.log("\n── networks, accounts, lapsing ──");
  await pa.addProtectedAsset(T, { kind: "ip", value: "10.20.0.0/24", note: "server VLAN" }, A);
  await pa.addProtectedAsset(T, { kind: "user", value: "svc_backup" }, A);
  const ip = await dispatchContainment(T, "block_ip", "10.20.0.7", { reason: "test block", requestedBy: A });
  ok(!!ip.heldActionId && /server VLAN/.test(ip.detail), "blocking an address inside a protected network is held");
  const user = await dispatchContainment(T, "disable_user", "CORP\\svc_backup", { reason: "test disable", requestedBy: A });
  ok(!!user.heldActionId, "disabling a protected account is held, in its domain spelling");
  await db.execute(sql`UPDATE soar_held_actions SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = ${ip.heldActionId!}`);
  const lapsed = await pa.decideHeldAction({ tenantId: T, id: ip.heldActionId!, decision: "approve", userId: B });
  ok(!lapsed.ok && lapsed.status === 409 && /lapsed/.test(lapsed.message), "a lapsed hold cannot be approved");
  const after = await pa.listHeldActions(T);
  ok(after.open.every((h) => h.id !== ip.heldActionId) && after.recent.some((h) => h.id === ip.heldActionId && h.status === "expired"), "…and is listed as lapsed, not as waiting");
  ok(await pa.removeProtectedAsset(T, ("asset" in added ? added.asset.id : "")) && !(await pa.removeProtectedAsset(OTHER, "nope")), "an entry can be removed, only from its own tenant");
  const freed = await dispatchContainment(T, "isolate_host", HOST, { reason: "after removal", requestedBy: A });
  ok(freed.effected === true && !freed.heldActionId, "once off the list, the host is contained without a hold");

  console.log("\n── a playbook step that lands on a protected asset ──");
  await pa.addProtectedAsset(T, { kind: "host", value: HOST, note: "domain controller" }, A);
  const [pb] = await db.insert(soarPlaybooks).values({ tenantId: T, name: `Contain host ${RUN}`, description: "test", category: "test", triggerType: "manual", isEnabled: true } as any).returning();
  await db.insert(soarPlaybookSteps).values([{ playbookId: pb.id, stepOrder: 1, name: "Isolate the host", actionType: "isolate_host", actionConfig: { hostname: HOST }, onSuccess: "continue", onFailure: "stop", timeoutSeconds: 30 }] as any);
  const before = (await queued()).length;
  const run = await executePlaybook(pb.id, null, "manual", undefined, undefined, {});
  const step = run.log[0] as any;
  ok(step?.status === "failed" && /held for a person to approve/.test(String(step?.error ?? JSON.stringify(step?.output))), `the step did not run and says it is held: "${String(step?.error).slice(0, 140)}"`);
  ok((await queued()).length === before, "…and the agent was not told to isolate anything");
  const [stored] = await db.select().from(soarPlaybookExecutions).where(eq(soarPlaybookExecutions.id, run.executionId));
  const fromRun = (await pa.listHeldActions(T)).open.find((h) => h.verb === "isolate_host");
  ok(!!fromRun && fromRun.playbookName === pb.name && fromRun.stepName === "Isolate the host" && fromRun.executionId === stored?.id, "the hold names the playbook, the step and the run it came from");

  console.log("\n── 7. the Response payload ──");
  const asA = await buildResponseCenter(T, A), asB = await buildResponseCenter(T, B);
  const mineA = asA.held.find((h) => h.verb === "disable_user"), mineB = asB.held.find((h) => h.verb === "disable_user");
  ok(!!mineA && mineA.canApprove === false && /someone else/.test(String(mineA.cannotApproveReason)), "the requester sees the hold and why they cannot approve it");
  ok(!!mineB && mineB.canApprove === true && mineB.cannotApproveReason === null, "anyone else may approve it");
  ok(asA.protectedAssets === 3 && asA.heldRecent.some((h) => h.status === "approved") && (await buildResponseCenter(OTHER, B)).held.length === 0, "the list size and recent decisions are there; another tenant sees none of it");
} finally {
  await cleanup();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} protected-assets-hold-containment: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
