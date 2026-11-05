/** ExSIEM — release regression test. */
/**
 * A local storage bucket can be added, and is usable once it is.
 *
 * BETA REPORT: "Adding a bucket locally is broken." Reproduced on the
 * production bundle: Storage Settings → Add Bucket → Local → Save answered
 * `400 Name, storage backend, and bucket name are required`, for every local
 * bucket. Three things, stacked:
 *
 *   1. The dialog shows no bucket-name field for Local, so it posts
 *      `bucketName: ""`. The create route's fallback to the display name was
 *      `b.bucketName ?? b.bucket ?? b.name` — and `""` is not nullish, so the
 *      fallback never ran and the required-field check refused it.
 *   2. Had it passed, the directory would have been the form's hidden default
 *      `/logs`, which a default install can never write: the service runs as
 *      its own user, under systemd ProtectSystem=strict, writable only under
 *      /var/lib/exsiem, /var/log/exsiem and its install directory. The bucket
 *      would have been saved and the first cold-tier export into it would have
 *      failed days later, in a scheduled job, with EACCES/EROFS in a log.
 *   3. The Test button answered "Local storage is available" for ANY local
 *      bucket without touching the disk.
 *
 * Now a local bucket with no directory gets one of its own in its tenant's
 * area under the cold-storage root (COLD_STORAGE_PATH/tenants/<tenant>,
 * /var/lib/exsiem/cold by default — the directory install.sh creates for the
 * service user; a typed directory must lie inside that area too, see
 * tests/local-storage-path-is-the-tenants-own.test.ts), the directory must
 * take a write before the bucket is saved, an unusable one is refused with a
 * reason an operator can act on, and Test performs the same write.
 *
 * This drives the real routes against a real database with the payload the
 * dialog sends (captured from the browser), then runs the real tiering cycle
 * and reads the archived row back out of the bucket — "usable" in the only
 * sense that matters for a storage bucket.
 *
 * Run: DATABASE_URL=… npx tsx tests/local-storage-bucket-can-be-added.test.ts
 */
import express from "express";
import pg from "pg";
import { spawnSync } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real bucket routes and the real tiering cycle against a real database.");
  process.exit(1);
}
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";

// A default install, in miniature. install.sh creates the cold-storage root for
// the service user and generates EXSIEM_COLD_MASTER_KEY (the dialog's
// "Enable Encryption" is on by default). The scratch tree is NOT under /tmp:
// localStoragePathProblem refuses a bucket there, by design.
const work = mkdtempSync(join(ROOT, ".local-bucket-gate-"));
const coldRoot = join(work, "var-lib-exsiem", "cold");
mkdirSync(coldRoot, { recursive: true, mode: 0o750 });
process.env.EXSIEM_COLD_MASTER_KEY ||= randomBytes(32).toString("hex");
// COLD_STORAGE_PATH is pointed at coldRoot only AFTER the server modules load
// (see main): the bucket routes read it per call, while the tiering engine
// keeps the job's own value. The tiering cycle below runs for every tenant in
// the database, and another tenant's export must not land in a directory this
// gate deletes when it finishes.
const jobColdStoragePath = process.env.COLD_STORAGE_PATH;

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;
const S = randomUUID().slice(0, 8);
const tenant = `local-bucket-gate-${S}`;
const admin = randomUUID();

/** Exactly what Storage Settings → Add Bucket → Local → Save posts (captured from the dialog). */
const dialogPayload = (over: Record<string, unknown> = {}) => ({
  name: `Gate archive ${S}`, description: "", storageBackend: "local", bucketName: "", bucketRegion: "",
  basePath: "", customEndpoint: "", role: "general", isPrimary: false, encryptionEnabled: true,
  compressionEnabled: true, retentionDays: null, gcpServiceAccountJson: "", awsAccessKeyId: "",
  awsSecretAccessKey: "", azureAccountName: "", azureAccountKey: "", azureTenantId: "", azureClientId: "",
  azureClientSecret: "", minioAccessKey: "", minioSecretKey: "", ...over,
});

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { runTieringCycle } = await import("../server/storageTieringEngine");
  const { searchColdTier } = await import("../server/coldTierQuery");
  await registerRoutes(app as any);
  process.env.COLD_STORAGE_PATH = coldRoot;   // the root a blank local directory goes under, read per call
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: res.status, body: (await res.json().catch(() => ({}))) as any };
  };
  const bucketsNow = async () => (await api("GET", "/api/storage/buckets")).body as any[];

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `Local bucket gate ${S}`, `lb-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Local','Bucket',$3,'admin')`,
      [admin, `lb-admin-${S}@example.test`, tenant]);
    SESSION = { nativeUserId: admin, loginAt: Date.now() };

    console.log("\n=== 1. the dialog's own payload for Local is accepted ===");
    const first = await api("POST", "/api/storage/buckets", dialogPayload({ role: "cold" }));
    const tenantArea = join(coldRoot, "tenants", tenant);   // where this tenant's local directories may live
    const expectedDir = join(tenantArea, `gate-archive-${S}`);
    ok(first.status === 201, `Add Bucket → Local → Save is created, not refused  [${first.status} ${first.body?.message ?? ""}]`);
    ok(first.body?.bucketName === `Gate archive ${S}`, `the blank bucket name falls back to the display name  [${first.body?.bucketName}]`);
    ok(first.body?.basePath === expectedDir, `a blank directory becomes one of its own in the tenant's area under COLD_STORAGE_PATH  [${first.body?.basePath}]`);
    ok(first.body?.basePath !== "/logs", "…never /logs, which a default install cannot write");
    ok(existsSync(expectedDir) && (statSync(expectedDir).mode & 0o777) === 0o700,
      `the directory exists and is owner-only, like every cold export  [${existsSync(expectedDir) ? (statSync(expectedDir).mode & 0o777).toString(8) : "missing"}]`);
    ok(existsSync(expectedDir) && readdirSync(expectedDir).length === 0, "the write probe cleaned up after itself");
    ok(first.body?.connectionStatus === "connected", `it was written to before it was saved, and says so  [${first.body?.connectionStatus}]`);

    const second = await api("POST", "/api/storage/buckets", dialogPayload());
    ok(second.status === 201 && second.body?.basePath === `${expectedDir}-2`,
      `a second bucket of the same name gets its own directory, never a shared one  [${second.body?.basePath}]`);

    const chosen = join(tenantArea, "chosen-archive");
    const third = await api("POST", "/api/storage/buckets", dialogPayload({ name: `Chosen ${S}`, basePath: chosen }));
    ok(third.status === 201 && third.body?.basePath === chosen && existsSync(chosen), `a directory the operator types is used as given  [${third.status} ${third.body?.basePath}]`);

    console.log("\n=== 2. a directory the service cannot use is refused, with the reason ===");
    const before = (await bucketsNow()).length;
    mkdirSync(tenantArea, { recursive: true });
    const aFile = join(tenantArea, "a-file");
    writeFileSync(aFile, "not a directory");
    const blocked = await api("POST", "/api/storage/buckets", dialogPayload({ name: `Blocked ${S}`, basePath: join(aFile, "archive") }));
    ok(blocked.status === 400 && blocked.body?.message?.includes(join(aFile, "archive")) && /existing file/.test(blocked.body?.message ?? ""),
      `a path through a file → 400 naming the directory and why  [${blocked.status} ${blocked.body?.message}]`);
    const sys = await api("POST", "/api/storage/buckets", dialogPayload({ name: `System ${S}`, basePath: `/etc/exsiem-gate-${S}` }));
    ok(sys.status === 400 && /must not be under \/etc/.test(sys.body?.message ?? "") && !existsSync(`/etc/exsiem-gate-${S}`),
      `a system directory is refused before anything is created there  [${sys.status} ${sys.body?.message}]`);
    if (typeof process.getuid === "function" && process.getuid() !== 0) {
      const locked = join(tenantArea, "locked");
      mkdirSync(locked, { mode: 0o500 });
      const denied = await api("POST", "/api/storage/buckets", dialogPayload({ name: `Denied ${S}`, basePath: join(locked, "archive") }));
      ok(denied.status === 400 && /is not allowed to create or write/.test(denied.body?.message ?? "") && /uid \d+/.test(denied.body?.message ?? ""),
        `a directory the service user may not write → 400 naming that user  [${denied.status} ${denied.body?.message}]`);
      chmodSync(locked, 0o700);
    } else {
      console.log("  · running as root: the permission-denied case cannot be produced here (root writes anywhere); the file-in-the-path case above covers the refusal");
    }
    ok((await bucketsNow()).length === before, "…and none of the refused buckets was saved");

    // What a default install actually hits: systemd ProtectSystem=strict makes
    // everything outside ReadWritePaths a read-only file system, and Node's
    // recursive mkdir reports THAT as "ENOENT: no such file or directory" — a
    // reason no operator could act on. Reproduced with a read-only bind mount in
    // a private mount namespace (needs root, or passwordless sudo as on CI).
    {
      const priv = typeof process.getuid === "function" && process.getuid() === 0 ? []
        : spawnSync("sudo", ["-n", "true"]).status === 0 ? ["sudo", "-n"] : null;
      const hasUnshare = spawnSync("sh", ["-c", "command -v unshare && command -v mount"]).status === 0;
      if (priv && hasUnshare) {
        const ro = join(tenantArea, "read-only");
        mkdirSync(ro);
        const script = join(work, "probe-ro.mts");
        // sudo resets the environment, so the cold-storage root travels in the script.
        writeFileSync(script, `process.env.COLD_STORAGE_PATH = ${JSON.stringify(coldRoot)};\n` +
          `const m = await import(${JSON.stringify(join(ROOT, "server/lib/localStoragePath.ts"))});\n` +
          `process.stdout.write(JSON.stringify(await m.probeLocalDirectory(${JSON.stringify(join(ro, "data", "archive"))}, ${JSON.stringify(tenant)})));\n`);
        const inner = `mount --bind '${ro}' '${ro}' && mount -o remount,ro,bind '${ro}' '${ro}' && '${process.execPath}' --import tsx '${script}'`;
        const r = spawnSync(priv[0] ?? "unshare", [...priv.slice(1), ...(priv.length ? ["unshare"] : []), "-m", "sh", "-c", inner], { cwd: ROOT, encoding: "utf8" });
        let probe: any = null;
        try { probe = JSON.parse(r.stdout.trim().split("\n").pop() ?? ""); } catch { /* the namespace or the mount was refused */ }
        if (!probe) console.log(`  · this host refused the private mount namespace, so the read-only case was not exercised  [${r.stderr.trim().slice(0, 160)}]`);
        else ok(probe?.success === false && probe?.details?.code === "EROFS" && /read-only to the ExSIEM service/.test(probe?.message ?? "") && /ReadWritePaths/.test(probe?.message ?? ""),
          `a directory on a read-only file system is refused as read-only, naming ReadWritePaths — not as "no such file or directory"  [${probe?.details?.code ?? r.stderr.trim().slice(0, 160)}]`);
      } else {
        console.log("  · no root/sudo or no unshare here: the read-only file-system case was not exercised");
      }
    }

    console.log("\n=== 3. Test writes to the directory instead of assuming ===");
    const id = first.body?.id;
    const t1 = await api("POST", `/api/storage/buckets/${id}/test`);
    ok(t1.status === 200 && t1.body?.success === true && t1.body?.message?.includes(expectedDir), `a usable directory passes  [${t1.body?.message}]`);
    // Break the third bucket's directory behind its back: Test must notice.
    rmSync(chosen, { recursive: true, force: true });
    writeFileSync(chosen, "now a file");
    const t2 = await api("POST", `/api/storage/buckets/${third.body?.id}/test`);
    ok(t2.status === 200 && t2.body?.success === false && /cannot be used as a directory/.test(t2.body?.message ?? ""),
      `a directory that became unusable fails the test with the reason — it used to say "Local storage is available"  [${t2.body?.message}]`);
    const afterTest = (await bucketsNow()).find((b) => b.id === third.body?.id);
    ok(afterTest?.connectionStatus === "failed" && afterTest?.connectionErrorMessage === t2.body?.message, "…and the bucket row records it");
    const preSave = await api("POST", "/api/storage/buckets/test", { storageBackend: "local", basePath: join(aFile, "x") });
    ok(preSave.body?.success === false, "the pre-save test probes too");

    console.log("\n=== 4. editing a local bucket's directory is checked the same way ===");
    const badEdit = await api("PATCH", `/api/storage/buckets/${second.body?.id}`, { basePath: join(aFile, "y") });
    ok(badEdit.status === 400 && /existing file/.test(badEdit.body?.message ?? ""), `an unusable new directory → 400  [${badEdit.status} ${badEdit.body?.message}]`);
    const goodDir = join(tenantArea, "moved-archive");
    const goodEdit = await api("PATCH", `/api/storage/buckets/${second.body?.id}`, { basePath: goodDir });
    ok(goodEdit.status === 200 && goodEdit.body?.basePath === goodDir && existsSync(goodDir), `a usable one is saved  [${goodEdit.status}]`);

    console.log("\n=== 5. the bucket is usable: the tiering cycle archives into it and reads it back ===");
    const ts = new Date(Date.now() - 30 * 24 * 3600 * 1000);
    const rowId = `local-bucket-gate-row-${S}`;
    await pool.query(
      `INSERT INTO security_logs (id,timestamp,source,level,message,category,tenant_id,storage_tier,created_at)
       VALUES ($1,$2,'gate-host','warn',$3,'firewall',$4,'hot',$2)`, [rowId, ts, `archived through a local bucket ${S}`, tenant]);
    await pool.query(
      `INSERT INTO retention_policies (tenant_id,name,hot_retention_hours,warm_retention_days,cold_retention_days,frozen_retention_days)
       VALUES ($1,'local-bucket-gate',1,1,3650,0)`, [tenant]);
    await runTieringCycle();   // hot → warm
    await runTieringCycle();   // warm → cold, into the tenant's cold bucket
    const refs = (await pool.query(`SELECT object_key, bucket_id FROM log_object_references WHERE tenant_id=$1`, [tenant])).rows;
    const ref = refs.find((r: any) => r.bucket_id === id);
    ok(!!ref, `the cold export was written to the local bucket  [${refs.length} object(s): ${refs.map((r: any) => r.bucket_id === id ? "this bucket" : r.bucket_id ?? "default dir").join(", ")}]`);
    ok(!!ref && existsSync(join(expectedDir, ref.object_key)), `…as a file under the bucket's own directory  [${ref?.object_key}]`);
    const cold = await searchColdTier({ tenantId: tenant, limit: 100, maxFiles: 10 });
    ok((cold.rows as any[]).some((r) => r.id === rowId), "…and the archived row reads back out of it");
  } finally {
    server.close();
    try { await purgeTenant(pool, tenant); } catch { /* best effort */ }
    try {
      const residue = await tenantResidue(pool, tenant);
      ok(residue.total === 0, `no residue left in the database  [${residue.total}]`);
    } catch { /* reported by the assertion count */ }
    await pool.end().catch(() => {});
    if (jobColdStoragePath === undefined) delete process.env.COLD_STORAGE_PATH; else process.env.COLD_STORAGE_PATH = jobColdStoragePath;
    rmSync(work, { recursive: true, force: true });
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} local-storage-bucket-can-be-added: ${passed} passed, ${failed} failed`);
    if (failed) console.log("FAILURES:\n - " + failures.join("\n - "));
    process.exit(failed === 0 ? 0 : 1);
  });
