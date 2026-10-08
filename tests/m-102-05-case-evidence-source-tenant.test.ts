/**
 * M-102-05 (Differential Hotfix Assessment, 2026-10-01, severity High) —
 * cross-tenant sweep evidence lacks source-tenant binding.
 *
 * WHAT IT REPRODUCED. A granted MSSP analyst can sweep a tenant they don't
 * normally work (task #186/CC-01's whole point) while a case sits open in
 * their own tenant. client/src/lib/caseEvidenceFromLog.ts's EvidenceSourceLog
 * and the body evidenceFromLog() built carried NO tenant information at all,
 * and server/caseRoutes.ts's POST /api/cases/:id/evidence recorded only the
 * TARGET case's own tenant — never checked or recorded which tenant the log
 * row actually came from. Not a read-access bypass (the row was already
 * visible under the analyst's grant) — a provenance gap: the evidence trail
 * silently lied about its own origin, and nothing stopped it being misused to
 * claim a row came from wherever was convenient.
 *
 * THE FIX:
 *   - client/src/lib/caseEvidenceFromLog.ts: EvidenceSourceLog now REQUIRES
 *     tenantId (every row the search routes return already carries one —
 *     server/routes.ts:8825), and evidenceFromLog() threads it into the body
 *     as sourceTenantId.
 *   - client/src/pages/log-search.tsx: the Attach-to-case mutation passes
 *     log.tenantId through.
 *   - server/caseRoutes.ts: POST /api/cases/:id/evidence accepts
 *     sourceTenantId. Left null (→ same as the case's own tenant) when it's
 *     absent or matches the case's tenant. When it names a DIFFERENT tenant,
 *     the claim is checked against the exact same grant set the sweep route
 *     already trusts (home tenant ∪ user_tenant_grants ∪ superadmin) — fail
 *     closed — then the tenant's existence is verified before it's stored.
 *     New source_tenant_id column: case_evidence pgTable, the boot-time
 *     CREATE TABLE, and the healMissingColumns map (already-provisioned
 *     installs self-heal the column on next boot — this table is
 *     boot-created, not drizzle-managed, per drizzle.config.ts's exclusion
 *     list, so there is no separate migrations/ SQL file for it).
 *
 * This drives the real POST /api/cases/:id/evidence route over HTTP as a
 * granted analyst and as a superadmin, and reads the stored rows back with
 * SQL. Part 6 source-pins the client and server contracts.
 *
 * Run: DATABASE_URL=… npx tsx tests/m-102-05-case-evidence-source-tenant.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { evidenceFromLog } from "../client/src/lib/caseEvidenceFromLog";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = (await import("node:crypto")).randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantHome = randomUUID();
const tenantGranted = randomUUID();
const tenantUngranted = randomUUID();
const analystId = randomUUID();
const superadminId = randomUUID();
const caseId = randomUUID();
const unknownTenantId = randomUUID(); // syntactically valid, never inserted

async function cleanup() {
  // tenantHome first: case_evidence rows created here carry source_tenant_id
  // pointing at tenantGranted/tenantUngranted, and that FK would refuse their
  // own purge while a referencing row (keyed by its OWN tenant_id = tenantHome,
  // so the generic tenant_id-driven purge does not touch it on their pass)
  // still exists.
  for (const t of [tenantHome, tenantGranted, tenantUngranted]) {
    try { await purgeTenant(pool as any, t); } catch { /* best effort */ }
  }
  try { await pool.query(`DELETE FROM users WHERE id = $1`, [superadminId]); } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  await ensureCaseTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6), ($7,$8,$9)`,
      [tenantHome, `m10205-home-${S}`, `home-${S}@example.test`,
       tenantGranted, `m10205-granted-${S}`, `granted-${S}@example.test`,
       tenantUngranted, `m10205-ungranted-${S}`, `ungranted-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ana','Lyst',$3,'analyst')`,
      [analystId, `m10205-analyst-${S}@example.test`, tenantHome]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, role, is_active) VALUES ($1,$2,'Super','Admin','superadmin',true)`,
      [superadminId, `m10205-super-${S}@example.test`]);
    await pool.query(
      `INSERT INTO user_tenant_grants (id, user_id, tenant_id) VALUES ($1,$2,$3)`,
      [randomUUID(), analystId, tenantGranted]);
    await pool.query(
      `INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, assigned_to, triage_score, evidence_count, activity_count)
       VALUES ($1,$2,'MSSP sweep case','d','open','high','high','misc',$3,50,0,0)`,
      [caseId, tenantHome, analystId]);

    async function post(body: unknown, headers: Record<string, string> = {}) {
      const res = await fetch(`http://127.0.0.1:${port}/api/cases/${caseId}/evidence`, {
        method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }
    // A superadmin with no tenant selected defaults to DEFAULT_TENANT_ID, not
    // the aggregate view (server/security.ts) — getCaseWithAccessCheck's
    // superadminReach needs viewAllTenants OR no tenantId at all to cross into
    // a case outside that default. "all" is the one selector that gives both.
    const AS_ALL_TENANTS = { "x-selected-tenant": "all" };
    const evidenceRows = async () =>
      (await pool.query(`SELECT title, source_tenant_id FROM case_evidence WHERE case_id = $1 ORDER BY created_at`, [caseId])).rows;

    console.log("\n=== 1. the pure function threads the row's tenant into the body ===");
    {
      const body = evidenceFromLog(
        { id: `log-${S}`, timestamp: "2026-09-24T21:58:01.000Z", source: "fw01", message: "hit", raw: null, tenantId: tenantGranted },
        null,
      );
      ok(body.sourceTenantId === tenantGranted, `evidenceFromLog() carries the row's tenantId as sourceTenantId  [${body.sourceTenantId}]`);
    }

    console.log("\n=== 2. claiming the case's OWN tenant as source stores no extra claim (null) ===");
    {
      SESSION = { nativeUserId: analystId, loginAt: Date.now() };
      const r = await post({ evidenceType: "log_snippet", title: `same-tenant-${S}`, sourceTenantId: tenantHome });
      ok(r.status === 201, `accepted  [${r.status}: ${JSON.stringify(r.body).slice(0, 200)}]`);
      const rows = await evidenceRows();
      const row = rows.find((x) => x.title === `same-tenant-${S}`);
      ok(!!row && row.source_tenant_id === null, `source_tenant_id is NULL — same as the case's own tenant, nothing to record  [${row?.source_tenant_id}]`);
    }

    console.log("\n=== 3. a GRANTED analyst may name another tenant as the source, and it is recorded ===");
    {
      const r = await post({ evidenceType: "log_snippet", title: `granted-${S}`, sourceTenantId: tenantGranted });
      ok(r.status === 201, `accepted  [${r.status}: ${JSON.stringify(r.body).slice(0, 200)}]`);
      const rows = await evidenceRows();
      const row = rows.find((x) => x.title === `granted-${S}`);
      ok(!!row && row.source_tenant_id === tenantGranted, `source_tenant_id recorded as the granted tenant  [${row?.source_tenant_id}]`);
    }

    console.log("\n=== 4. an UNGRANTED tenant cannot be claimed as the source — refused, nothing stored ===");
    {
      const before = (await evidenceRows()).length;
      const r = await post({ evidenceType: "log_snippet", title: `ungranted-${S}`, sourceTenantId: tenantUngranted });
      ok(r.status === 403, `refused  [${r.status}: ${JSON.stringify(r.body).slice(0, 200)}] — M-102-05's defect let this through unchecked`);
      const after = (await evidenceRows()).length;
      ok(after === before, `nothing was written  [${before} → ${after}]`);
    }

    console.log("\n=== 5. an unknown (never-granted, nonexistent) tenant id is refused the same way — the grant check runs first ===");
    {
      const r = await post({ evidenceType: "log_snippet", title: `unknown-${S}`, sourceTenantId: unknownTenantId });
      ok(r.status === 403, `refused as ungranted, not as a 400/500 on the FK  [${r.status}]`);
    }

    console.log("\n=== 6. a superadmin is not confined to a grant — may name any EXISTING tenant as source ===");
    {
      SESSION = { nativeUserId: superadminId, loginAt: Date.now() };
      const r = await post({ evidenceType: "log_snippet", title: `super-${S}`, sourceTenantId: tenantUngranted }, AS_ALL_TENANTS);
      ok(r.status === 201, `accepted for superadmin despite no grant row  [${r.status}: ${JSON.stringify(r.body).slice(0, 200)}]`);
      const rows = await evidenceRows();
      const row = rows.find((x) => x.title === `super-${S}`);
      ok(!!row && row.source_tenant_id === tenantUngranted, `recorded  [${row?.source_tenant_id}]`);
    }

    console.log("\n=== 7. even a superadmin cannot pin a NONEXISTENT tenant as the source ===");
    {
      const bogus = randomUUID();
      const r = await post({ evidenceType: "log_snippet", title: `bogus-${S}`, sourceTenantId: bogus }, AS_ALL_TENANTS);
      ok(r.status === 400, `refused as an unknown tenant, not stored as garbage  [${r.status}: ${JSON.stringify(r.body).slice(0, 200)}]`);
    }

    console.log("\n=== cleanup ===");
    await cleanup();
    for (const t of [tenantHome, tenantGranted, tenantUngranted]) {
      const residue = await tenantResidue(pool as any, t);
      ok(residue.total === 0, `no residue for ${t}  [${JSON.stringify(residue.byTable)}]`);
    }
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end();
  }

  console.log("\n=== 8. source pins: client and server carry the contract ===");
  {
    const lib = read("client/src/lib/caseEvidenceFromLog.ts");
    ok(/tenantId:\s*string;/.test(lib), "EvidenceSourceLog requires tenantId — a call site cannot silently omit it");
    ok(/sourceTenantId:\s*string;/.test(lib), "LogEvidenceBody carries sourceTenantId");
    ok(/sourceTenantId:\s*log\.tenantId,/.test(lib), "evidenceFromLog() threads the row's tenantId into the body");

    const ls = read("client/src/pages/log-search.tsx");
    ok(/raw: log\.rawPayload\?\.raw == null \? null : String\(log\.rawPayload\.raw\),\s*\n\s*tenantId: log\.tenantId,/.test(ls),
      "the Attach-to-case mutation passes the row's own tenantId, right alongside the raw payload");

    const routes = read("server/caseRoutes.ts");
    // ON DELETE CASCADE like every other tenant reference (tests/tenant-delete-
    // cascades pins that no tenant FK is left NO ACTION): the reference is the
    // binding; the delete rule is the cascade gate's subject, not this one's.
    ok(/sourceTenantId: varchar\("source_tenant_id"\)\.references\(\(\) => tenants\.id, \{ onDelete: "cascade" \}\)/.test(routes),
      "the case_evidence pgTable declares source_tenant_id with a tenants FK");
    ok(/source_tenant_id VARCHAR REFERENCES tenants\(id\)/.test(routes),
      "the boot-time CREATE TABLE for new installs carries the column too");
    ok(/source_tenant_id:\s*"VARCHAR",/.test(routes),
      "healMissingColumns heals the column on an already-provisioned install (case_evidence is boot-created, not drizzle-managed)");
    ok(/getGrantedTenantIds\(userId\)/.test(routes) && /isSuperAdmin/.test(routes),
      "the evidence route validates a claimed source tenant against the same grant set the sweep route trusts");
  }

  console.log(`\n${"═".repeat(60)}\n  m-102-05-case-evidence-source-tenant: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
