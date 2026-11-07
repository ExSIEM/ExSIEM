/**
 * H-101-01 (Hotfix Bug Assessment, 2026-10-01, severity High, evidence grade
 * code-path-confirmed) — custom tenant sweeps lose per-tenant result
 * reliability and provenance.
 *
 * performAiLogSearch() already builds a canonical per-tenant receipt
 * (executed ExQL, origin, reliability, fallback reason, aggregate fallback
 * evidence) — the custom-sweep branch in POST /api/logs/ai-search kept only
 * `logs`/`totalCount` from it and discarded the rest, then hard-coded the
 * sweep-level rollup as `hotStoreFallback: false, fallbackReason: null`
 * regardless of what actually happened. A superadmin's authorized
 * multi-tenant sweep could show evidence-store substitutes or an
 * unverified aggregate zero as ordinary, trustworthy direct-query output.
 *
 * THE FIX (server/routes.ts, the `rawTenantIds` sweep branch):
 *   1. Each `tenantCounts[i]` now carries the per-tenant receipt: exqlQuery,
 *      queryOrigin, reliability, hotStoreFallback, fallbackReason, and
 *      aggregateFallbackEvidence when present.
 *   2. The sweep-level `reliability`/`hotStoreFallback`/`fallbackReason`
 *      fields are DERIVED from those receipts (worst case across tenants),
 *      never hardcoded.
 *   3. client/src/pages/log-search.tsx renders a tenant-specific amber
 *      marker + tooltip on the sweep digest badges, instead of relying
 *      solely on a sweep-wide banner.
 *
 * This file drives the REAL route (POST /api/logs/ai-search with
 * tenantIds) over HTTP as an authenticated superadmin, against two real
 * tenants with seeded security_logs rows, reproducing all three outcomes
 * the remediation calls for: direct, fallback, and unverified-zero. The
 * mechanism behind each (server/searchConsistency.ts's
 * zeroResultConsistencyCheck) is exercised for real — nothing here mocks
 * the probe or the executor.
 *
 * Section 5 pins the client source for the UI side of the fix.
 *
 * Run: DATABASE_URL=… npx tsx tests/h-101-01-sweep-reliability-receipts.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantDirect = randomUUID();
const tenantFallback = randomUUID();
const superadminId = randomUUID();
// A marker unique to this run, so the probe's keyword scan can never match
// unrelated data left behind by another test.
const MARKER = `SWEEP-FIXTURE-${S}`;

async function cleanup() {
  for (const t of [tenantDirect, tenantFallback]) {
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
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantDirect, `h101-direct-${S}`, `d-${S}@example.test`, tenantFallback, `h101-fallback-${S}`, `f-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, role, is_active) VALUES ($1,$2,'Super','Admin','superadmin',true)`,
      [superadminId, `super-${S}@example.test`]);

    // tenantDirect: a level=error row that the executed query matches directly.
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
       VALUES ($1,$2,NOW(),'sshd','error','auth',$3)`,
      [randomUUID(), tenantDirect, `${MARKER} direct hit`]);

    // tenantFallback: a level=info row — the SAME query (level:error MARKER)
    // misses it directly (level mismatch), but the relational-evidence probe
    // finds it by keyword and serves it as a marked fallback.
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
       VALUES ($1,$2,NOW(),'sshd','info','auth',$3)`,
      [randomUUID(), tenantFallback, `${MARKER} fallback case`]);

    SESSION = { nativeUserId: superadminId, loginAt: Date.now() };

    async function sweep(query: string, tenantIds: string[]) {
      const res = await fetch(`http://127.0.0.1:${port}/api/logs/ai-search`, {
        method: "POST", headers: { "content-type": "application/json" },
        // EXSIEM-110-R03: a typed query's zero is exact unless the analyst opts in to
        // raw-evidence broadening; these receipts are about the opted-in fallback.
        body: JSON.stringify({ query, tenantIds, broadenToRawEvidence: true }),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }

    console.log("\n=== direct + fallback outcomes in ONE sweep call ===");
    {
      const { status, body } = await sweep(`logs level:error ${MARKER}`, [tenantDirect, tenantFallback]);
      ok(status === 200, `the sweep succeeds (got ${status}: ${JSON.stringify(body).slice(0, 300)})`);
      ok(body.sweep === true, "the response is flagged as a sweep");
      const byTenant: Record<string, any> = Object.fromEntries(
        (body.tenantCounts ?? []).map((t: any) => [t.tenantId, t]));

      const d = byTenant[tenantDirect];
      ok(!!d, "the direct tenant's receipt is present");
      ok(d?.reliability === "direct", `direct tenant's receipt says reliability "direct" (got ${d?.reliability})`);
      ok(d?.hotStoreFallback === false, "direct tenant's receipt says hotStoreFallback false");
      ok(d?.count === 1, `direct tenant's count is the real direct hit (got ${d?.count})`);
      ok(typeof d?.exqlQuery === "string" && d.exqlQuery.length > 0, "direct tenant's receipt carries the executed ExQL");

      const f = byTenant[tenantFallback];
      ok(!!f, "the fallback tenant's receipt is present");
      ok(f?.reliability === "fallback", `fallback tenant's receipt says reliability "fallback" (got ${f?.reliability}) — THIS is H-101-01's defect: it used to be silently dropped`);
      ok(f?.hotStoreFallback === true, "fallback tenant's receipt says hotStoreFallback TRUE — the old code hardcoded this false for every tenant in a sweep");
      ok(f?.fallbackReason === "query-rewrite", `fallback tenant's receipt names the fault as "query-rewrite" (got ${f?.fallbackReason}) — the row IS indexed, the executed query's level filter is what missed it`);
      ok(f?.count === 1, `fallback tenant's count is the substituted evidence-store row (got ${f?.count})`);

      // The sweep-LEVEL rollup must reflect this, not the old hardcoded lie.
      ok(body.hotStoreFallback === true,
        `sweep-level hotStoreFallback is TRUE because at least one tenant fell back (got ${body.hotStoreFallback}) — this is the exact field the old code hardcoded to false`);
      ok(body.reliability === "fallback",
        `sweep-level reliability is "fallback" — the worst case across tenants (got ${body.reliability})`);
      ok(body.fallbackReason === "query-rewrite",
        `sweep-level fallbackReason surfaces the actionable fault (got ${body.fallbackReason})`);
    }

    console.log("\n=== unverified-zero outcome: an aggregate presentation with matching raw evidence ===");
    {
      // Reuses tenantFallback's info-level row: the SAME field mismatch now
      // zeroes out an AGGREGATE query instead of a row query — a query
      // fault that must never read as "0 events, low risk".
      const { status, body } = await sweep(`logs level:error ${MARKER} | count by user`, [tenantFallback]);
      ok(status === 200, `the aggregate sweep succeeds (got ${status})`);
      const t = (body.tenantCounts ?? [])[0];
      ok(t?.reliability === "unverified-zero",
        `the tenant's receipt says reliability "unverified-zero" (got ${t?.reliability})`);
      ok(!!t?.aggregateFallbackEvidence && t.aggregateFallbackEvidence.total >= 1,
        `the tenant's receipt carries the aggregate fallback evidence (got ${JSON.stringify(t?.aggregateFallbackEvidence)})`);
      ok(body.reliability === "unverified-zero",
        `sweep-level reliability surfaces "unverified-zero" (got ${body.reliability}) — a reader of only the top-line summary must see this, not a clean "direct"`);
    }

    console.log("\n=== cleanup ===");
    await cleanup();
    for (const t of [tenantDirect, tenantFallback]) {
      const residue = await tenantResidue(pool as any, t);
      ok(residue.total === 0, `no residue for ${t}  [${JSON.stringify(residue.byTable)}]`);
    }
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end();
  }

  console.log("\n=== UI integration: the sweep digest renders a tenant-specific caveat, not a blanket state ===");
  {
    const page = read("client/src/pages/log-search.tsx");
    ok(/reliability\?\s*:\s*"direct"\s*\|\s*"fallback"\s*\|\s*"unverified-zero"\s*\|\s*null/.test(page),
      "TenantHitCount carries its own reliability field");
    ok(/hotStoreFallback\?\s*:\s*boolean/.test(page) && /interface TenantHitCount/.test(page),
      "TenantHitCount carries its own hotStoreFallback field");
    ok(/const unverified = t\.reliability === "unverified-zero"/.test(page),
      "the sweep digest reads each badge's OWN reliability, not the sweep-wide one");
    ok(/const fallback = !!t\.hotStoreFallback/.test(page),
      "the sweep digest reads each badge's OWN hotStoreFallback, not the sweep-wide one");
    ok(/data-testid=\{caveat \? `tenant-badge-caveat-\$\{t\.tenantId\}` : undefined\}/.test(page),
      "a tenant whose own receipt needs a caveat gets its own marked test id");
  }

  console.log(`\n=== h-101-01-sweep-reliability-receipts: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
