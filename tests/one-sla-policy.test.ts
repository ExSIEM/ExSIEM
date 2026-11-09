/**
 * One SLA policy: a new case gets a deadline from it, and offenses carry theirs from the same source.
 *
 * WHAT WAS WRONG. Three clocks ran for one incident. The offense page's
 * SLACountdown hard-coded 8/24/72h from createdAt (offense-detail.tsx);
 * cases read the tenant's sla_configurations row through getCaseSlaMinutes
 * (caseRoutes.ts); alerts used the policy with their own fallbacks. And
 * POST /api/cases stored `slaDeadline: safeDate(slaDeadline)` — null when
 * omitted — so a case created by hand (or from an offense through the API)
 * had no deadline and never reached SLA At Risk.
 *
 * WHAT THIS PINS. Sections 1-3 drive the REAL routes over HTTP against a
 * real database with a tenant whose policy says 90/300/600/1200 minutes:
 * a case created without a deadline gets created + the policy's minutes
 * for its severity (and an explicit deadline is kept as given); every GET
 * /api/offenses path — filtered, uncached default page, cached default page
 * — and GET /api/offenses/:id carry `slaDeadline` = created + the same
 * minutes; a tenant with no policy gets the original fallback. Section 4
 * pins the offense page to the server's field with no constants left.
 *
 * Run: DATABASE_URL=… npx tsx tests/one-sla-policy.test.ts
 *
 * #StumpIndustriesLLC;)
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID(); // has a policy: 90 / 300 / 600 / 1200 minutes
const tenantB = randomUUID(); // no policy: the original fallback
const analystA = randomUUID();
const analystB = randomUUID();
const offenseA = randomUUID();
const offenseB = randomUUID();
const CREATED = new Date("2026-10-06T08:00:00.000Z");
const MIN = 60_000;
const close = (iso: string | null | undefined, expectedMs: number, tolMs = MIN) =>
  !!iso && Math.abs(new Date(iso).getTime() - expectedMs) <= tolMs;

async function cleanup() {
  for (const t of [tenantA, tenantB]) { try { await purgeTenant(pool, t); } catch { /* best effort */ } }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { ensureCaseTables, registerCaseRoutes, CASE_SLA_FALLBACK_MINUTES } = await import("../server/caseRoutes");
  await ensureCaseTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `sla-A-${S}`, `a-${S}@example.test`, tenantB, `sla-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst'), ($4,$5,'Bea','Trix',$6,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA, analystB, `bea-${S}@example.test`, tenantB]);
    await pool.query(
      `INSERT INTO sla_configurations (tenant_id, name, is_default, critical_resolution_minutes, high_resolution_minutes, medium_resolution_minutes, low_resolution_minutes)
       VALUES ($1, 'Gate policy', true, 90, 300, 600, 1200)`, [tenantA]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, created_at)
       VALUES ($1,$2,'Critical in A','d','critical','investigating','authentication','sshd',90,$3),
              ($4,$5,'Critical in B','d','critical','investigating','authentication','sshd',90,$3)`,
      [offenseA, tenantA, CREATED, offenseB, tenantB]);

    async function api(path: string, init?: { method?: string; body?: unknown }) {
      const res = await fetch(`http://127.0.0.1:${port}${path}`, {
        method: init?.method ?? "GET", headers: { "content-type": "application/json" },
        body: init?.body === undefined ? undefined : JSON.stringify(init.body),
      });
      return { status: res.status, body: await res.json().catch(() => ({})) };
    }
    const caseRow = async (id: string) =>
      (await pool.query(`SELECT created_at, sla_deadline FROM cases WHERE id = $1`, [id])).rows[0] as { created_at: Date; sla_deadline: Date | null };

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    console.log("\n=== 1. a case created without a deadline gets one from the tenant policy ===");
    {
      const c = await api("/api/cases", { method: "POST", body: { title: `critical by hand ${S}`, severity: "critical", priority: "high" } });
      ok(c.status === 201 || c.status === 200, `POST /api/cases lands  [${c.status}]`);
      const row = await caseRow(c.body?.id);
      ok(row?.sla_deadline !== null && row?.sla_deadline !== undefined, "…and the row HAS a deadline (it used to be null)");
      ok(row && close(row.sla_deadline?.toISOString(), row.created_at.getTime() + 90 * MIN),
        `…created + the policy's 90 critical minutes  [${row?.sla_deadline?.toISOString()}]`);
      const h = await api("/api/cases", { method: "POST", body: { title: `high by hand ${S}`, severity: "high" } });
      const hr = await caseRow(h.body?.id);
      ok(hr && close(hr.sla_deadline?.toISOString(), hr.created_at.getTime() + 300 * MIN), "a high case gets the policy's 300 minutes");
      const explicit = "2026-12-01T00:00:00.000Z";
      const e = await api("/api/cases", { method: "POST", body: { title: `explicit ${S}`, severity: "critical", slaDeadline: explicit } });
      const er = await caseRow(e.body?.id);
      ok(er?.sla_deadline?.toISOString() === explicit, "…and an explicit deadline is kept as given");
    }

    console.log("\n=== 2. every offense list path and the detail carry the same deadline ===");
    {
      const expected = CREATED.getTime() + 90 * MIN;
      const filtered = await api(`/api/offenses?status=investigating`);
      const fRow = (filtered.body as any[]).find((o) => o.id === offenseA);
      ok(filtered.status === 200 && close(fRow?.slaDeadline, expected, 0), `the filtered list carries slaDeadline = created + 90m  [${fRow?.slaDeadline}]`);
      const first = await api(`/api/offenses`);
      const uRow = (first.body as any[]).find((o) => o.id === offenseA);
      ok(first.status === 200 && close(uRow?.slaDeadline, expected, 0), `the default page (uncached, first read) carries it  [${uRow?.slaDeadline}]`);
      const second = await api(`/api/offenses`);
      const cRow = (second.body as any[]).find((o) => o.id === offenseA);
      ok(second.status === 200 && close(cRow?.slaDeadline, expected, 0), `…and so does the cached read of the same page  [${cRow?.slaDeadline}]`);
      const detail = await api(`/api/offenses/${offenseA}`);
      ok(detail.status === 200 && close(detail.body?.slaDeadline, expected, 0), `GET /api/offenses/:id carries the same  [${detail.body?.slaDeadline}]`);
      ok(typeof detail.body?.slaDeadline === "string", "…as an ISO string, the shape the page and the command center read");
    }

    console.log("\n=== 3. a tenant with no policy gets the original fallback — on both ===");
    {
      SESSION = { nativeUserId: analystB, loginAt: Date.now() };
      const fallback = CASE_SLA_FALLBACK_MINUTES.critical;
      const detail = await api(`/api/offenses/${offenseB}`);
      ok(detail.status === 200 && close(detail.body?.slaDeadline, CREATED.getTime() + fallback * MIN, 0),
        `the offense deadline is created + ${fallback}m  [${detail.body?.slaDeadline}]`);
      const c = await api("/api/cases", { method: "POST", body: { title: `critical in B ${S}`, severity: "critical" } });
      const row = await caseRow(c.body?.id);
      ok(row && close(row.sla_deadline?.toISOString(), row.created_at.getTime() + fallback * MIN), `…and so is a new case's  [${row?.sla_deadline?.toISOString()}]`);
    }

    console.log("\n=== 4. the offense page reads the server's deadline and holds no constants ===");
    {
      const od = read("client/src/pages/offense-detail.tsx");
      ok(/const deadline = offense\.slaDeadline \? new Date\(offense\.slaDeadline\)\.getTime\(\) : NaN;\s*if \(!offense\.slaDeadline \|\| isNaN\(deadline\)\) return null;/.test(od),
        "SLACountdown reads offense.slaDeadline and renders nothing without one");
      ok(!/offense\.severity === "critical" \? 8 : offense\.severity === "high" \? 24 : 72/.test(od), "…the 8/24/72 constants are gone");
      ok(/slaDeadline\?: string \| null;/.test(od), "the Offense interface declares the field");
      const cr = read("server/caseRoutes.ts");
      ok(/slaDeadline: safeDate\(slaDeadline\) \?\? new Date\(now\.getTime\(\) \+ \(await getCaseSlaMinutes\(tenantId, severity \?\? "medium"\)\) \* 60_000\),/.test(cr),
        "POST /api/cases defaults the deadline through getCaseSlaMinutes");
      const sla = read("server/offenseSla.ts");
      ok(/import \{ getCaseSlaMinutes \} from "\.\/caseRoutes";/.test(sla), "the offense deadline is computed from the SAME policy function");
      ok(/\*\*One SLA clock\*\*/.test(read("README.md")), "README says there is one clock");
    }
  } finally {
    server.close();
    await cleanup();
    for (const t of [tenantA, tenantB]) {
      const residue = await tenantResidue(pool, t);
      ok(residue.total === 0, `no residue for ${t.slice(0, 8)}  ${JSON.stringify(residue.byTable)}`);
    }
    await pool.end();
  }

  console.log(`\n=== one-sla-policy: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
