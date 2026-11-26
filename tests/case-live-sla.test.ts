/**
 * Live case events + the SLA sweeper + the configurable case SLA policy.
 *
 * Three promises pinned here:
 *
 *   1. LIVE: every case write announces itself (case:created / case:updated /
 *      case:sla-breached over the tenant WebSocket), and the queue + detail
 *      pages subscribe — no more waiting out a 30s poll to see a teammate's
 *      comment or a playbook landing.
 *   2. SWEPT: a case that crosses its SLA deadline is latched by a leader-only
 *      background sweeper — durable sla_breach timeline entry, live event,
 *      per-tenant digest notification — instead of staying invisible until a
 *      human happens to open it. The sweep uses the ONE shared predicate
 *      (SLA_BREACHED_SQL) and latches each case exactly once.
 *   3. CONFIGURABLE: new-case deadlines come from the tenant's SLA policy
 *      (sla_configurations resolution minutes — editable from the SLA button
 *      on the case queue and the /sla-config page), with the original
 *      4h/24h/72h preserved verbatim as the no-policy fallback.
 *
 * Source-invariant throughout; the sweeper's latch-exactly-once behavior is
 * ALSO exercised against a live DB when DATABASE_URL is set (CI provides one),
 * mirroring case-escalate-close's pattern.
 *
 * Usage: npx tsx tests/case-live-sla.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { requireLiveDb } from "./_require-live-db";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const read = (p: string) => readFileSync(join(root, p), "utf8");

const websocket = read("server/websocket.ts");
const caseRoutes = read("server/caseRoutes.ts");
const sweeper = read("server/caseSlaSweeper.ts");
const indexTs = read("server/index.ts");
const siemRoutes = read("server/routes/productionSiem.ts");
const casesPage = read("client/src/pages/cases.tsx");
const caseDetail = read("client/src/pages/case-detail.tsx");

async function main() {
  console.log("\n=== every case write announces itself ===");
  for (const m of ["notifyCaseCreated", "notifyCaseUpdated", "notifyCaseSlaBreached"]) {
    ok(new RegExp(`${m}\\(tenantId: string, kase: any\\) \\{\\s*this\\.broadcastToTenant`).test(websocket),
      `wsManager.${m} exists and broadcasts to the tenant`);
  }
  ok(/broadcastToChannel\(tenantId, "cases", "case:created"/.test(websocket),
    "…and to the \"cases\" channel, like the offense/alert emitters");
  ok(/function emitCaseEvent\(/.test(caseRoutes) && /caseLog\.warn\(`case:\$\{kind\} broadcast failed/.test(caseRoutes),
    "caseRoutes emits through one fail-soft helper — a live-update hiccup never fails the write it announces");
  {
    const emits = (caseRoutes.match(/emitCaseEvent\(/g) ?? []).length;
    ok(emits >= 10,
      `every write path emits (create, PATCH, assign, activities, evidence add/remove, delete, restore, auto-create, SOAR record, create_case) — found ${emits} call sites`);
  }
  ok(/ws\.subscribe\("case:created", invalidate\)/.test(casesPage) && /ws\.subscribe\("case:sla-breached", invalidate\)/.test(casesPage),
    "the case queue subscribes and refreshes on any case event");
  ok(/ws\.subscribe\("case:updated", onEvent\)/.test(caseDetail) && /payload\.id !== caseId/.test(caseDetail),
    "case detail subscribes, scoped to ITS case id");

  console.log("\n=== the sweeper latches breaches nobody was looking at ===");
  ok(/import \{ SLA_BREACHED_SQL \} from "\.\/caseRoutes";/.test(sweeper),
    "the sweeper imports the ONE shared breach predicate — no second drifting copy");
  ok(/WHERE \$\{SLA_BREACHED_SQL\} AND sla_breached = false\s*\n?\s*LIMIT/.test(sweeper.replace(/\r/g, "")) || /\$\{SLA_BREACHED_SQL\} AND sla_breached = false/.test(sweeper),
    "…latching ONLY the false→true transition (each case breaches exactly once)");
  ok(/RETURNING id, tenant_id, title, severity, status, sla_deadline, assigned_to/.test(sweeper),
    "…atomically, via UPDATE … RETURNING (no select-then-update race with the on-read reconcile)");
  ok(/'sla_breach',/.test(sweeper) && /SLA breached — deadline/.test(sweeper),
    "…writing the durable timeline entry with the same wording as the on-read reconcile");
  ok(/notifyCaseSlaBreached\(r\.tenant_id/.test(sweeper),
    "…announcing each breach live");
  ok(/sendNotificationToAllIntegrations\(tenantId, \{/.test(sweeper) && /MAX_TITLES_PER_DIGEST/.test(sweeper),
    "…and ONE capped digest notification per tenant per sweep, not a per-case storm");
  ok(/LIMIT \$\{MAX_FLIPS_PER_SWEEP\}/.test(sweeper) && /if \((?:_watch_case_sla_sweep\.busy\(sweepInFlight\)|sweepInFlight)\) return;/.test(sweeper),
    "bounded per pass, and a slow pass never stacks another behind it");
  ok(/_stagger\(\(\) => startCaseSlaSweeper\(\)\);/.test(indexTs) &&
     /\["caseSlaSweeper",\s+\(\) => stopCaseSlaSweeper\(\)\],/.test(indexTs),
    "leader-only: started in the onBecomeLeader block, stopped on demotion (no split-brain double-latch)");

  console.log("\n=== case SLA deadlines are policy, not hardcode ===");
  ok(/await getCaseSlaMinutes\(tenantId, severity\)/.test(caseRoutes),
    "autoCreateCaseForOffense reads the tenant policy for its deadline");
  ok(!/slaDeadline\.setHours\(slaDeadline\.getHours\(\) \+ 4\)/.test(caseRoutes),
    "…the hardcoded 4h/24h block is gone");
  ok(/critical: 240,/.test(caseRoutes) && /high: 1440,/.test(caseRoutes) && /medium: 4320,/.test(caseRoutes),
    "…with the original 4h/24h/72h preserved verbatim as the no-policy fallback");
  ok(/slaConfigurations\.criticalResolutionMinutes/.test(caseRoutes) && /orderBy\(desc\(slaConfigurations\.isDefault\)/.test(caseRoutes),
    "the policy is the tenant's default sla_configurations row's RESOLUTION minutes — the same row /sla-config edits");
  ok(/invalidateCaseSlaPolicyCache\(tenantId\)/.test(siemRoutes),
    "saving a policy drops the cache, so the next case uses the new deadlines");
  ok(/data-testid="button-sla-settings"/.test(casesPage) && /canAccess\("admin"\)/.test(casesPage),
    "the case queue has an admin-only SLA settings button");
  ok(/CaseSlaSettingsDialog/.test(casesPage) && /ResolutionMinutes`\] = Math\.max\(1, Math\.round\(h \* 60\)\)/.test(casesPage) &&
     /\/api\/siem\/sla-configs/.test(casesPage),
    "…opening a per-severity hours editor backed by /api/siem/sla-configs (PATCH existing, POST first policy)");

  // ── Live half: the latch is exactly-once against a real database ────────────
  if (!requireLiveDb("the SLA sweeper live exercise")) {
    // partial run — requireLiveDb has already said so (and fails in CI)
  } else {
    console.log("\n=== live: the sweep latches exactly once ===");
    const { sql } = await import("drizzle-orm");
    const { db } = await import("../server/db");
    const { sweepCaseSlaBreaches } = await import("../server/caseSlaSweeper");
    const { randomUUID } = await import("crypto");

    const T = "case-live-sla-tenant";
    await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, ${T}, ${T + "@local"}) ON CONFLICT (id) DO NOTHING`);
    await db.execute(sql`DELETE FROM cases WHERE tenant_id = ${T}`);

    const breachedId = randomUUID();
    const fineId = randomUUID();
    const settledId = randomUUID();
    await db.execute(sql`INSERT INTO cases (id, tenant_id, title, status, priority, severity, sla_deadline, sla_breached)
      VALUES (${breachedId}, ${T}, 'past deadline, open',  'open',     'high', 'high', NOW() - INTERVAL '1 hour', false),
             (${fineId},     ${T}, 'future deadline',      'open',     'high', 'high', NOW() + INTERVAL '4 hours', false),
             (${settledId},  ${T}, 'past deadline, resolved', 'resolved', 'high', 'high', NOW() - INTERVAL '1 hour', false)`);

    const first = await sweepCaseSlaBreaches();
    const rows: any = await db.execute(sql`SELECT id, sla_breached FROM cases WHERE tenant_id = ${T}`);
    const flag = (id: string) => (rows.rows as any[]).find((r) => r.id === id)?.sla_breached;
    ok(flag(breachedId) === true, "the open, past-deadline case is latched breached");
    ok(flag(fineId) === false, "a case inside its deadline is untouched");
    ok(flag(settledId) === false, "a resolved case past its old deadline is untouched (terminal statuses are exempt)");

    const act: any = await db.execute(sql`SELECT activity_type, content FROM case_activities WHERE case_id = ${breachedId} AND activity_type = 'sla_breach'`);
    ok(act.rows.length === 1 && /SLA breached — deadline/.test(act.rows[0].content),
      "…with exactly one durable sla_breach timeline entry");

    const second = await sweepCaseSlaBreaches();
    const actAfter: any = await db.execute(sql`SELECT COUNT(*)::int AS n FROM case_activities WHERE case_id = ${breachedId} AND activity_type = 'sla_breach'`);
    ok(Number(actAfter.rows[0].n) === 1,
      `a second sweep latches nothing new for it (flipped ${second.flipped} vs first ${first.flipped}) — exactly once`);

    await db.execute(sql`DELETE FROM cases WHERE tenant_id = ${T}`);
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
