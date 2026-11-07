/** ExSIEM — release regression test. */
/**
 * A tenant's local storage directory is the tenant's own — chosen inside an
 * area the SERVER controls, and checked again every time it is used.
 *
 * THE DEFECT (docs/SEMGREP_TRIAGE.md, "Observations outside this item"):
 * POST /api/storage/buckets, PATCH /api/storage/buckets/:id and
 * POST /api/storage/config are tenant-`admin` routes, and they accepted any
 * absolute `basePath` that localStoragePathProblem() did not forbid — and that
 * list is system roots only (/etc, /usr, /tmp, …). So the administrator of ONE
 * customer tenant could point a local bucket at /opt, /home, or ANOTHER
 * tenant's bucket directory under COLD_STORAGE_PATH, and the tiering engine
 * then wrote that tenant's cold exports there, the cold search read objects
 * from there, and the frozen purge unlinked inside it. The two Test routes
 * went further: their write probe CREATES the directory it is given, so they
 * were a mkdir-anywhere for a tenant admin.
 *
 * THE RULE NOW (server/lib/localStoragePath.ts): a local directory must lie
 * strictly inside `<COLD_STORAGE_PATH>/tenants/<tenant id>`, the tenant id
 * taken from the session (create) or the bucket row (edit/use) — lexically,
 * with no `..`, and again after resolving symlinks, so a link inside the area
 * that leads out of it is refused. Nobody configures a directory outside it
 * through the API, superadmin included; a deployment that wants buckets on
 * another disk moves COLD_STORAGE_PATH. And because buckets saved before this
 * rule (or restored from a dump) may already point elsewhere, the rule is
 * applied again at USE: such a bucket is shown as failed with the reason, its
 * Test reports it without probing, an export to it fails (rows stay hot), a
 * cold read skips it and marks the answer partial, a delete refuses — nothing
 * is written, read or unlinked there.
 *
 * WHAT THIS DRIVES: the real routes (registerRoutes) against a real database,
 * as a tenant admin and as a superadmin, then the real tiering cycle, the real
 * cold search and the engine's real delete against a bucket row that points
 * into another tenant's area.
 *
 * RED-ON-REVERT: make tenantLocalStoragePathProblem return
 * localStoragePathProblem(p) (the old rule) and section 1 goes red; make
 * usableLocalBucketDir return path.resolve(row.basePath || fallback) (the old
 * use-time behaviour) and section 3 goes red.
 *
 * Run: DATABASE_URL=… npx tsx tests/local-storage-path-is-the-tenants-own.test.ts
 */
import express from "express";
import pg from "pg";
import { randomBytes, randomUUID } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real storage routes, the tiering cycle and the cold search against a real database.");
  process.exit(1);
}
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.EXSIEM_COLD_MASTER_KEY ||= randomBytes(32).toString("hex");

// Not under /tmp: localStoragePathProblem refuses a directory there by design.
const work = mkdtempSync(join(ROOT, ".tenant-storage-gate-"));
const coldRoot = join(work, "cold");
mkdirSync(coldRoot, { recursive: true, mode: 0o750 });
const jobColdStoragePath = process.env.COLD_STORAGE_PATH;

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenantA = `tsg-a-${S}`;
const tenantB = `tsg-b-${S}`;
const adminA = randomUUID();
const superUser = randomUUID();
let SESSION: Record<string, any> | null = null;

const local = (over: Record<string, unknown> = {}) => ({
  name: `Gate ${S}`, description: "", storageBackend: "local", bucketName: "", bucketRegion: "", basePath: "",
  customEndpoint: "", role: "general", isPrimary: false, encryptionEnabled: true, compressionEnabled: true, retentionDays: null, ...over,
});

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { runTieringCycle, deleteFromBucket } = await import("../server/storageTieringEngine");
  const { searchColdTier } = await import("../server/coldTierQuery");
  await registerRoutes(app as any);
  process.env.COLD_STORAGE_PATH = coldRoot;   // read per call by the routes and the tenant-area check
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (who: string, method: string, path: string, body?: unknown, tenant?: string) => {
    SESSION = { nativeUserId: who, loginAt: Date.now() };
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method,
      headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest", ...(tenant ? { "X-Selected-Tenant": tenant } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, body: (await res.json().catch(() => ({}))) as any };
  };
  const areaA = join(coldRoot, "tenants", tenantA);
  const areaB = join(coldRoot, "tenants", tenantB);
  const bucketRow = async (id: string) => (await pool.query(`SELECT * FROM log_storage_buckets WHERE id=$1`, [id])).rows[0];
  const bucketCount = async () => Number((await pool.query(`SELECT count(*) FROM log_storage_buckets WHERE tenant_id=$1`, [tenantA])).rows[0].count);

  try {
    for (const t of [tenantA, tenantB]) {
      await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `Tenant storage gate ${t}`, `${t}@example.test`]);
    }
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Tenant','Admin',$3,'admin')`, [adminA, `tsg-admin-${S}@example.test`, tenantA]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Platform','Operator',$3,'superadmin')`, [superUser, `tsg-super-${S}@example.test`, tenantA]);

    console.log("\n=== 0. positive controls: the tenant's own area is usable ===");
    const own = await api(adminA, "POST", "/api/storage/buckets", local({ name: `Own ${S}` }));
    ok(own.status === 201 && own.body?.basePath === join(areaA, `own-${S}`), `tenant admin, blank directory → one of its own in the tenant's area  [${own.status} ${own.body?.basePath ?? own.body?.message}]`);
    const typed = await api(adminA, "POST", "/api/storage/buckets", local({ name: `Typed ${S}`, basePath: join(areaA, "typed", "archive") }));
    ok(typed.status === 201 && existsSync(join(areaA, "typed", "archive")), `tenant admin, a directory typed inside the tenant's area → accepted  [${typed.status} ${typed.body?.message ?? ""}]`);
    const sup = await api(superUser, "POST", "/api/storage/buckets", local({ name: `Super ${S}`, basePath: join(areaA, "by-operator") }), tenantA);
    ok(sup.status === 201 && sup.body?.tenantId === tenantA && existsSync(join(areaA, "by-operator")), `superadmin acting on the tenant, a directory inside its area → accepted  [${sup.status} ${sup.body?.message ?? ""}]`);
    const bOwn = await api(superUser, "POST", "/api/storage/buckets", local({ name: `B archive ${S}` }), tenantB);
    const bDir: string = bOwn.body?.basePath;
    ok(bOwn.status === 201 && bDir === join(areaB, `b-archive-${S}`) && existsSync(bDir), `tenant B's bucket gets B's area  [${bOwn.status} ${bDir}]`);

    console.log("\n=== 1. a tenant admin cannot choose a directory outside the tenant's area ===");
    const before = await bucketCount();
    const refused = async (label: string, basePath: string, mustNotExist?: string, re: RegExp = /inside this tenant's storage area/) => {
      const r = await api(adminA, "POST", "/api/storage/buckets", local({ name: `Refused ${label} ${S}`, basePath }));
      ok(r.status === 400 && re.test(r.body?.message ?? "") && (!mustNotExist || !existsSync(mustNotExist)),
        `${label} → 400, nothing created  [${r.status} ${String(r.body?.message ?? "").slice(0, 150)}]`);
    };
    await refused("/opt", `/opt/exsiem-tsg-${S}`, `/opt/exsiem-tsg-${S}`);
    await refused("a directory elsewhere on the server", join(work, "elsewhere"), join(work, "elsewhere"));
    await refused("another tenant's bucket directory", bDir);
    await refused("a new directory inside another tenant's bucket", join(bDir, "mine-now"), join(bDir, "mine-now"));
    await refused("another tenant's area", areaB);
    await refused("the shared pre-tenant buckets directory", join(coldRoot, "buckets", `x-${S}`), join(coldRoot, "buckets", `x-${S}`));
    await refused("the tenant's area itself (a bucket needs its own directory)", areaA);
    await refused("`..` out of the area", `${areaA}/../${tenantB}/dotdot`, join(areaB, "dotdot"), /must not contain '\.\.'/);
    symlinkSync(areaB, join(areaA, "escape"));
    await refused("a symlink inside the area that leads to another tenant", join(areaA, "escape", "stolen"), join(areaB, "stolen"), /symbolic link/);
    symlinkSync(join(work, "nowhere"), join(areaA, "dangling"));
    await refused("a dangling symlink inside the area", join(areaA, "dangling", "x"), join(work, "nowhere"), /symbolic link/);
    ok(await bucketCount() === before, "…and none of the refused buckets was saved");

    const sup2 = await api(superUser, "POST", "/api/storage/buckets", local({ name: `Super out ${S}`, basePath: join(work, "operator-elsewhere") }), tenantA);
    ok(sup2.status === 400 && !existsSync(join(work, "operator-elsewhere")), `superadmin cannot configure a directory outside the area either — that is COLD_STORAGE_PATH's job  [${sup2.status}]`);

    const pB = await api(adminA, "PATCH", `/api/storage/buckets/${own.body?.id}`, { basePath: bDir });
    ok(pB.status === 400 && (await bucketRow(own.body?.id))?.base_path === join(areaA, `own-${S}`), `PATCH a bucket onto another tenant's directory → 400, row unchanged  [${pB.status}]`);
    const remote = await api(adminA, "POST", "/api/storage/buckets", { name: `Remote ${S}`, storageBackend: "s3", bucketName: `remote-${S}`, basePath: "/logs" });
    const sw = await api(adminA, "PATCH", `/api/storage/buckets/${remote.body?.id}`, { storageBackend: "local" });
    ok(remote.status === 201 && sw.status === 400 && (await bucketRow(remote.body?.id))?.storage_backend === "s3",
      `switching a remote bucket to local turns its key prefix (/logs) into a directory → checked, 400  [${remote.status}/${sw.status} ${sw.body?.message ?? ""}]`);
    const cfg = await api(adminA, "POST", "/api/storage/config", { storageBackend: "local", basePath: join(work, "config-elsewhere") });
    ok(cfg.status === 400, `storage config with a local directory outside the area → 400  [${cfg.status}]`);
    for (const route of ["/api/storage/test", "/api/storage/buckets/test"]) {
      const target = join(work, `probe-${route.split("/").length}`);
      const t = await api(adminA, "POST", route, { storageBackend: "local", basePath: target });
      ok(t.body?.success === false && !existsSync(target), `${route} with a directory outside the area → refused, and the probe did not create it  [${t.body?.message ?? t.status}]`);
      const tB = await api(adminA, "POST", route, { storageBackend: "local", basePath: join(bDir, "probe") });
      ok(tB.body?.success === false && !existsSync(join(bDir, "probe")), `${route} inside another tenant's bucket → refused, nothing created there`);
    }
    const tOwn = await api(adminA, "POST", "/api/storage/buckets/test", { storageBackend: "local", basePath: "" });
    ok(tOwn.body?.success === true && String(tOwn.body?.message ?? "").includes(areaA), `pre-save Test with a blank directory probes the tenant's own area  [${tOwn.body?.message}]`);

    console.log("\n=== 2. the tiering cycle archives into an in-area bucket and the row reads back (baseline) ===");
    const cold = await api(adminA, "POST", "/api/storage/buckets", local({ name: `Cold ${S}`, role: "cold", isPrimary: true }));
    const coldDir: string = cold.body?.basePath;
    ok(cold.status === 201 && coldDir?.startsWith(areaA + "/"), `A's cold bucket is in A's area  [${coldDir}]`);
    const old = new Date(Date.now() - 30 * 24 * 3600 * 1000);
    const row1 = `tsg-row1-${S}`;
    await pool.query(`INSERT INTO security_logs (id,timestamp,source,level,message,category,tenant_id,storage_tier,created_at) VALUES ($1,$2,'gate','warn',$3,'firewall',$4,'hot',$2)`,
      [row1, old, `tenant storage gate first row ${S}`, tenantA]);
    await pool.query(`INSERT INTO retention_policies (tenant_id,name,hot_retention_hours,warm_retention_days,cold_retention_days,frozen_retention_days) VALUES ($1,'tsg',1,1,3650,0)`, [tenantA]);
    await runTieringCycle(); await runTieringCycle();
    const ref1 = (await pool.query(`SELECT * FROM log_object_references WHERE tenant_id=$1 AND bucket_id=$2`, [tenantA, cold.body?.id])).rows[0];
    ok(!!ref1 && existsSync(join(coldDir, ref1.object_key)), `the export landed in the in-area bucket  [${ref1?.object_key}]`);

    console.log("\n=== 3. a bucket that ALREADY points outside its area is not used (fail closed) ===");
    // What a bucket saved before the rule looks like: its row names another
    // tenant's directory, and the bytes are there.
    const stolen = join(areaB, `stolen-${S}`);
    cpSync(coldDir, stolen, { recursive: true });
    await pool.query(`UPDATE log_storage_buckets SET base_path=$2 WHERE id=$1`, [cold.body?.id, stolen]);
    const listed = (await api(adminA, "GET", "/api/storage/buckets")).body as any[];
    const shown = listed.find((b) => b.id === cold.body?.id);
    ok(shown?.connectionStatus === "failed" && /not inside its tenant's storage area/.test(shown?.connectionErrorMessage ?? ""),
      `the bucket list shows it failed, with the reason  [${shown?.connectionStatus}: ${String(shown?.connectionErrorMessage ?? "").slice(0, 120)}]`);
    const filesBefore = readdirSync(stolen, { recursive: true }).length;
    const test = await api(adminA, "POST", `/api/storage/buckets/${cold.body?.id}/test`);
    ok(test.body?.success === false && /move its files under/.test(test.body?.message ?? "") && readdirSync(stolen, { recursive: true }).length === filesBefore,
      `Test reports it and does not probe there  [${String(test.body?.message ?? "").slice(0, 120)}]`);

    const res = await searchColdTier({ tenantId: tenantA, limit: 100, maxFiles: 10 });
    ok(!(res.rows as any[]).some((r) => r.id === row1), "the cold search does NOT read the object from the other tenant's directory…");
    ok(Number((res as any).filesFailed ?? 0) >= 1, `…and marks the answer partial  [filesFailed=${(res as any).filesFailed}]`);

    let deleteRefused = false;
    try { await deleteFromBucket(await bucketRow(cold.body?.id).then((r) => ({ ...r, tenantId: r.tenant_id, basePath: r.base_path, storageBackend: r.storage_backend })), ref1.object_key); }
    catch (e: any) { deleteRefused = /not inside its tenant's storage area/.test(e?.message ?? ""); }
    ok(deleteRefused && existsSync(join(stolen, ref1.object_key)), "a delete through it is refused and the file is still there");

    const row2 = `tsg-row2-${S}`;
    await pool.query(`INSERT INTO security_logs (id,timestamp,source,level,message,category,tenant_id,storage_tier,created_at) VALUES ($1,$2,'gate','warn',$3,'firewall',$4,'hot',$2)`,
      [row2, old, `tenant storage gate second row ${S}`, tenantA]);
    await runTieringCycle(); await runTieringCycle();
    const refs2 = (await pool.query(`SELECT object_key FROM log_object_references WHERE tenant_id=$1 AND bucket_id=$2`, [tenantA, cold.body?.id])).rows;
    ok(refs2.length === 1 && readdirSync(stolen, { recursive: true }).length === filesBefore,
      `the tiering cycle writes nothing into the other tenant's directory  [${refs2.length} ref(s), ${readdirSync(stolen, { recursive: true }).length - filesBefore} new file(s)]`);
    const still = (await pool.query(`SELECT id FROM security_logs WHERE id=$1`, [row2])).rows.length;
    ok(still === 1, "…and the row it could not export is still there, not deleted");
  } finally {
    server.close();
    for (const t of [tenantA, tenantB]) { try { await purgeTenant(pool, t); } catch { /* best effort */ } }
    try {
      const residue = (await tenantResidue(pool, tenantA)).total + (await tenantResidue(pool, tenantB)).total;
      ok(residue === 0, `no residue left in the database  [${residue}]`);
    } catch { /* reported by the assertion count */ }
    await pool.end().catch(() => {});
    if (jobColdStoragePath === undefined) delete process.env.COLD_STORAGE_PATH; else process.env.COLD_STORAGE_PATH = jobColdStoragePath;
    rmSync(work, { recursive: true, force: true });
    rmSync(`/opt/exsiem-tsg-${S}`, { recursive: true, force: true });   // only ever created when the gate is red
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} local-storage-path-is-the-tenants-own: ${passed} passed, ${failed} failed`);
    if (failed) console.log("FAILURES:\n - " + failures.join("\n - "));
    process.exit(failed === 0 ? 0 : 1);
  });
