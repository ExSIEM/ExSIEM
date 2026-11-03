/**
 * M-102-04 (Differential Hotfix Assessment, 2026-10-01, severity High,
 * evidence grade live-reproduced) — a thrown sweep leg rolls up as "direct"
 * reliability, not as "this tenant was never searched".
 *
 * A tenant leg's own promise rejects (an auth failure, a refused query, a
 * timeout) and the sweep's Promise.all catch turns it into
 * `{ result: null, error }`. tenantCounts[i].reliability for that tenant is
 * then `result ? (result.reliability ?? "direct") : null` — null. The
 * sweep-level worst-case ranking loop tested `if (t.reliability && …)`,
 * which is false for null, so the errored tenant was SKIPPED from the
 * ranking entirely. A sweep where every OTHER tenant was a clean direct hit
 * rolled up as sweep-level reliability "direct" — the one tenant that was
 * never actually searched was invisible to the only signal a reader of the
 * top-line summary sees. The client's aggregate-warning toast had the
 * identical gap: its caveat filter counted only
 * `t.reliability === "unverified-zero" || t.hotStoreFallback`, never
 * `t.error`, so a sweep with a failed tenant could toast a plain
 * "Sweep Completed" with no caveat.
 *
 * THE FIX:
 *   - server/routes.ts: an errored leg now ranks as an explicit "partial"
 *     state, OUTRANKING unverified-zero/fallback/direct (RELIABILITY_RANK).
 *     "Some tenant was never searched" is a worse guarantee than "every
 *     tenant was searched but some result needs scrutiny".
 *   - client/src/pages/log-search.tsx: the toast's sweepCaveatTenants filter
 *     now also counts `t.error`; a dedicated "partial" banner
 *     (data-testid="sweep-partial-banner") renders alongside the existing
 *     unverified-zero one, and the result-strip tone treats "partial" as
 *     red like unverified-zero.
 *
 * This drives the real POST /api/logs/ai-search route (tenantIds) over HTTP
 * as a superadmin against real tenants, forcing a genuine per-leg throw via
 * an unresolvable `in_referenceset` set name (parses fine — the route's
 * upfront validateExQL preflight never touches reference_set_entries — but
 * refuses at execution, exactly like a real auth/timeout failure would).
 * Part 2 source-pins the client fix.
 *
 * Run: DATABASE_URL=… npx tsx tests/m-102-04-sweep-error-leg-reliability.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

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
const tenantDirect = randomUUID();
const tenantBroken = randomUUID();
const tenantUnverified = randomUUID();
const superadminId = randomUUID();
const MARKER = `PARTIAL-SWEEP-${S}`;

async function cleanup() {
  for (const t of [tenantDirect, tenantBroken, tenantUnverified]) {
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
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6), ($7,$8,$9)`,
      [tenantDirect, `m10204-d-${S}`, `d-${S}@example.test`,
       tenantBroken, `m10204-b-${S}`, `b-${S}@example.test`,
       tenantUnverified, `m10204-u-${S}`, `u-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, role, is_active) VALUES ($1,$2,'Super','Admin','superadmin',true)`,
      [superadminId, `m10204-super-${S}@example.test`]);
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
       VALUES ($1,$2,NOW(),'sshd','error','auth',$3)`,
      [randomUUID(), tenantDirect, `${MARKER} direct hit`]);
    // A level mismatch: the fallback probe finds it, so an AGGREGATE
    // presentation over this tenant resolves "unverified-zero" (same recipe
    // as h-101-01's own unverified-zero section).
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message)
       VALUES ($1,$2,NOW(),'sshd','info','auth',$3)`,
      [randomUUID(), tenantUnverified, `${MARKER} unverified case`]);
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

    const brokenQuery = `logs level:error ${MARKER} | where tag in_referenceset "nonexistent-set-${S}"`;

    console.log("\n=== an errored leg outranks a clean direct hit: sweep-level reliability is 'partial', not 'direct' ===");
    {
      const { status, body } = await sweep(brokenQuery, [tenantDirect, tenantBroken]);
      ok(status === 200, `the sweep succeeds at the envelope level (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      const byTenant: Record<string, any> = Object.fromEntries((body.tenantCounts ?? []).map((t: any) => [t.tenantId, t]));
      ok(!!byTenant[tenantBroken]?.error, `the broken tenant's receipt carries its error (got ${JSON.stringify(byTenant[tenantBroken]?.error)})`);
      ok(byTenant[tenantBroken]?.reliability === null || byTenant[tenantBroken]?.reliability === undefined,
        `the broken tenant's own per-tenant reliability is null — it never ran at all (got ${byTenant[tenantBroken]?.reliability})`);
      ok(body.reliability === "partial",
        `sweep-level reliability is "partial" (got "${body.reliability}") — this is M-102-04's defect: it used to stay "direct" because the errored leg was silently skipped in the ranking`);
    }

    console.log("\n=== a genuine unverified-zero tenant, on its own, still resolves correctly (the fixture is real, not vacuous) ===");
    {
      const { status, body } = await sweep(`logs level:error ${MARKER} | count by user`, [tenantUnverified]);
      ok(status === 200, `the sweep succeeds (got ${status}: ${JSON.stringify(body).slice(0, 200)})`);
      const t = (body.tenantCounts ?? [])[0];
      ok(t?.reliability === "unverified-zero",
        `tenantUnverified's own receipt resolves unverified-zero outside the broken sweep (got ${t?.reliability}) — proves it's a real, working fixture`);
      ok(body.reliability === "unverified-zero",
        `…and with no errored leg present, sweep-level reliability is unverified-zero, not partial (got "${body.reliability}")`);
    }

    console.log("\n=== 'partial' outranks 'unverified-zero' too, not just 'direct' (rank constants, source pin) ===");
    {
      // The roll-up moved to shared/sweep.ts (rollUpSweep) when the page began
      // re-deriving it for a merged "search the remaining tenants" run; the
      // route calls it, so the rank lives there now.
      const page = readFileSync(new URL("../shared/sweep.ts", import.meta.url), "utf8");
      const routes = readFileSync(new URL("../server/routes.ts", import.meta.url), "utf8");
      ok(/const sweepRollup = rollUpSweep\(tenantCounts\);/.test(routes) && /reliability: sweepRollup\.reliability/.test(routes),
        "the sweep route rolls its legs up with the shared rollUpSweep");
      const m = page.match(/const RELIABILITY_RANK: Record<string, number> = \{ partial: (\d+), "unverified-zero": (\d+), fallback: (\d+), direct: (\d+) \};/);
      ok(!!m, `the sweep's RELIABILITY_RANK constant is present with the expected four keys (partial/unverified-zero/fallback/direct)`);
      if (m) {
        const [, partial, uz, fb, dir] = m.map(Number);
        ok(partial > uz && uz > fb && fb > dir,
          `the declared rank order is partial(${partial}) > unverified-zero(${uz}) > fallback(${fb}) > direct(${dir})`);
      }
    }

    console.log("\n=== cleanup ===");
    await cleanup();
    for (const t of [tenantDirect, tenantBroken, tenantUnverified]) {
      const residue = await tenantResidue(pool as any, t);
      ok(residue.total === 0, `no residue for ${t}  [${JSON.stringify(residue.byTable)}]`);
    }
  } finally {
    await cleanup().catch(() => {});
    server.close();
    await pool.end();
  }

  console.log("\n=== UI integration: the sweep's aggregate caveat and banner include errored legs, not just fallback/unverified-zero ===");
  {
    const page = readFileSync(new URL("../client/src/pages/log-search.tsx", import.meta.url), "utf8");
    ok(/reliability\?\s*:\s*"direct"\s*\|\s*"fallback"\s*\|\s*"unverified-zero"\s*\|\s*"partial"/.test(page),
      "SearchResult's reliability type carries the new partial state");
    ok(/filter\(\(t\) => t\.reliability === "unverified-zero" \|\| t\.hotStoreFallback \|\| t\.error\)/.test(page),
      "the sweep toast's caveat filter counts t.error, not just reliability/hotStoreFallback");
    ok(/searchResults\.reliability === "unverified-zero" \|\| searchResults\.reliability === "partial" \? "red"/.test(page),
      "the result-strip tone treats partial as severely as unverified-zero (red)");
    ok(/searchResults\.reliability === "partial" &&[\s\S]{0,80}data-testid="sweep-partial-banner"/.test(page),
      "a dedicated partial banner is gated on reliability === \"partial\"");
  }

  console.log(`\n=== m-102-04-sweep-error-leg-reliability: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); void cleanup().finally(() => process.exit(1)); });
