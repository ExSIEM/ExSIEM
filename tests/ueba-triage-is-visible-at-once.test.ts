/**
 * Triaging a UEBA anomaly is visible on the very next read.
 *
 * WHAT WAS WRONG. GET /api/ueba/anomalies serves a 15-second cache. The
 * PATCH that changes an anomaly's status and the feedback route that marks
 * it confirmed / false positive updated the row and cleared nothing, so the
 * page's invalidate-and-refetch right after "Anomaly status updated" was
 * answered from the cache: the row still read "new" with Investigate and
 * False Positive enabled, inviting a second click.
 *
 * WHAT THIS PINS, live: prime the cache with a GET, PATCH the status, GET
 * again → the new status, immediately; the same through the feedback route;
 * and the routes' source clears every cached variant for the tenant.
 *
 * Run: DATABASE_URL=… npx tsx tests/ueba-triage-is-visible-at-once.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 8 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const ada = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, {
      method, headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const json: any = await res.json().catch(() => null);
    return { status: res.status, json };
  };
  const statusOf = async (id: string) => {
    const r = await call("GET", `/api/ueba/anomalies`);
    const rows: any[] = Array.isArray(r.json) ? r.json : (r.json?.anomalies ?? r.json?.items ?? []);
    return { status: r.status, row: rows.find((a) => a.id === id) };
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `ueba-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const profile = randomUUID();
    await pool.query(`INSERT INTO ueba_user_profiles (id, tenant_id, user_id, username) VALUES ($1,$2,$3,$4)`, [profile, tenantA, `mallory-${S}`, `mallory-${S}`]).catch(async () => {
      await pool.query(`INSERT INTO ueba_user_profiles (id, tenant_id, user_id) VALUES ($1,$2,$3)`, [profile, tenantA, `mallory-${S}`]);
    });
    const a1 = randomUUID(), a2 = randomUUID();
    for (const id of [a1, a2]) {
      await pool.query(`INSERT INTO ueba_anomalies (id, tenant_id, user_profile_id, anomaly_type, anomaly_category, severity, description, status) VALUES ($1,$2,$3,'off_hours','timing','medium',$4,'new')`, [id, tenantA, profile, `anomaly ${S}`]);
    }

    console.log("\n=== 1. PATCH, then the list read right after it ===");
    const before = await statusOf(a1);
    ok(before.status === 200 && before.row?.status === "new", `the list (now cached) shows a1 as new  [got ${before.status}, ${before.row?.status}]`);
    const p = await call("PATCH", `/api/ueba/anomalies/${a1}`, { status: "investigating" });
    ok(p.status === 200 && p.json?.status === "investigating", `PATCH answers the new status  [got ${p.status}, ${p.json?.status}]`);
    const after = await statusOf(a1);
    ok(after.row?.status === "investigating", `…and the very next list read shows it (no 15-second stale window)  [got ${after.row?.status}]`);

    console.log("\n=== 2. feedback (false positive), then the list read right after it ===");
    await statusOf(a2);
    const f = await call("POST", `/api/ueba/anomalies/${a2}/feedback`, { verdict: "false_positive" });
    ok(f.status === 200, `feedback answers 200  [got ${f.status}]`);
    const after2 = await statusOf(a2);
    ok(after2.row?.status === "false_positive", `…and the very next list read shows false_positive  [got ${after2.row?.status}]`);

    console.log("\n=== 3. source ===");
    const src = read("server/routes/ueba.ts");
    ok(/const clearAnomalyListCache = \(tenantId: string \| undefined\): void => \{\s*if \(tenantId\) CacheService\.getInstance\(\)\.deletePattern\('query', `\^ueba-anomalies:\$\{tenantId\}:`\);/.test(src), "one helper clears every cached anomaly page for the tenant");
    ok(/const anomaly = await storage\.updateUebaAnomaly\(req\.params\.id, updateData\);[\s\S]{0,400}?clearAnomalyListCache\(tenantId\);\s*res\.json\(anomaly\);/.test(src), "the PATCH route clears it before answering");
    ok(/await storage\.updateUebaAnomaly\(req\.params\.id, \{ status: verdict \} as any\);\s*clearAnomalyListCache\(\(req as any\)\.tenantId\);/.test(src), "…and so does the feedback route");
    ok(/UEBA anomaly triage is visible on the very next read/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 4. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  ueba-triage-is-visible-at-once: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
