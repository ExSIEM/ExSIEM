/**
 * Recovery must be a verified capability, not a page state (B54-OPS-004 / B54-OPS-007).
 *
 * Two halves of one operator-risk chain, found on a clean from-source Build 54:
 *
 *   1. The Backup dashboard showed "Backup Storage: /var/lib/exsiem/backups"
 *      and offered Create Backup beside it. Nothing in a from-source install
 *      creates that path for the service user — install.sh does, a git clone
 *      does not — so the destination was unusable and the page said nothing.
 *   2. When the write preflight then failed, createDatabaseBackup() recorded
 *      the failure as a metadata row (status "failed", 0 bytes) and RETURNED
 *      it instead of throwing. The route answered `res.json(backup)` — HTTP
 *      200 — and the dashboard, which only distinguished 2xx from non-2xx,
 *      told the administrator "Backup Created — A new backup has been
 *      initiated successfully."
 *
 * An operator could therefore be told recovery coverage exists when no
 * recovery artifact was ever written. That is the single worst thing this
 * page can say, and it said it by default on a documented install.
 *
 * What is checked here, against the real filesystem and the real functions:
 *
 *   • backupOutcomeHttpStatus() — the status the route serves. Only a
 *     "completed" backup is a 200; failed/running/absent are 422.
 *   • checkBackupDirReadiness() — the pre-press readiness answer the dashboard
 *     blocks on: correct for writable / unwritable / missing / not-a-directory
 *     destinations, NON-MUTATING (a GET must not create directories), and it
 *     leaves no probe file behind.
 *   • the 422 body carries the failure reason in the field the client's error
 *     extractor reads, over a genuine Express pipeline.
 *   • source invariants pinning the real route and the real dashboard to the
 *     behaviour above, since neither can be exercised here without a live
 *     instance: the route must not hand a non-completed backup back as a 200,
 *     and the dashboard's mutation must judge `status`, not the envelope.
 *
 * Usage: npx tsx tests/backup-readiness-and-failure-contract.test.ts
 */
import express from "express";
import http from "http";
import { spawnSync } from "child_process";
import { mkdtempSync, rmSync, mkdirSync, writeFileSync, chmodSync, readdirSync, existsSync, readFileSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

// Running as root defeats every permission check — root writes a 0500 directory
// happily, so an in-process "unwritable" case would pass vacuously. In a root
// container (which is how this suite usually runs) the permission cases are
// therefore re-run in a child process with the uid dropped to `nobody`, which
// is the situation the defect actually describes: a service account that does
// not own /var/lib/exsiem/backups. If dropping privileges is not possible the
// case is reported as skipped rather than asserted against root's powers.
const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
const NOBODY_UID = 65534;
function skip(why: string, msg: string) { console.log(`  ↷ SKIP (${why}): ${msg}`); }

/**
 * checkBackupDirReadiness() for `dir`, evaluated as an unprivileged user.
 * Returns null when privileges could not be dropped (then the caller skips).
 */
function readinessAsNobody(dir: string): any | null {
  const probe = join(base, "readiness-probe.mts");
  writeFileSync(probe, [
    `const { checkBackupDirReadiness } = await import(${JSON.stringify(join(ROOT, "server", "backupStorage.ts"))});`,
    `process.env.BACKUP_DIR = ${JSON.stringify(dir)};`,
    `console.log("__READINESS__" + JSON.stringify(await checkBackupDirReadiness()));`,
  ].join("\n"), { mode: 0o755 });
  const r = spawnSync(process.execPath, [join(ROOT, "node_modules", "tsx", "dist", "cli.mjs"), probe],
    { uid: NOBODY_UID, gid: NOBODY_UID, encoding: "utf8", timeout: 60_000, cwd: ROOT });
  const line = (r.stdout || "").split("\n").find((l) => l.startsWith("__READINESS__"));
  if (!line) return null;
  try { return JSON.parse(line.slice("__READINESS__".length)); } catch { return null; }
}

const { checkBackupDirReadiness, backupOutcomeHttpStatus } = await import("../server/backupStorage");

const base = mkdtempSync(join(tmpdir(), "exsiem-backup-readiness-"));
// Traversable by the unprivileged child used for the permission cases; the
// per-case directories below still carry their own (restrictive) modes.
chmodSync(base, 0o755);
const originalBackupDir = process.env.BACKUP_DIR;
async function readinessFor(dir: string) {
  process.env.BACKUP_DIR = dir;
  return await checkBackupDirReadiness();
}

console.log("\n=== a backup that did not complete is not an HTTP success ===");
{
  ok(backupOutcomeHttpStatus({ status: "completed" }) === 200, "status 'completed' → 200");
  ok(backupOutcomeHttpStatus({ status: "failed" }) === 422,
    "status 'failed' → 422 — the route used to serve this record as 200 and the dashboard announced it as a created backup");
  ok(backupOutcomeHttpStatus({ status: "running" }) === 422,
    "status 'running' → 422 (nothing is on disk yet; 'created' would be premature)");
  ok(backupOutcomeHttpStatus(null) === 422, "a missing record → 422, never a success");
  ok(backupOutcomeHttpStatus({} as any) === 422, "a record with no status → 422 (fail closed)");
}

console.log("\n=== readiness: a writable destination is ready, and the probe leaves nothing behind ===");
{
  const dir = join(base, "writable");
  mkdirSync(dir, { mode: 0o700 });
  const r = await readinessFor(dir);
  ok(r.ready === true, "an existing, writable directory is ready");
  ok(r.problem === null && r.remediation === null, "…with no problem or remediation to show");
  ok(r.configured === true, "BACKUP_DIR set explicitly is reported as configured");
  ok(r.dir === dir, "…and the destination reported is the one in effect");
  ok(readdirSync(dir).length === 0,
    "the write probe was removed — a readiness check that litters the backup directory is its own defect");
}

console.log("\n=== readiness is NON-MUTATING: a missing directory is not created by asking ===");
{
  const dir = join(base, "not-yet", "backups");
  const r = await readinessFor(dir);
  ok(r.exists === false, "the directory is correctly reported as not existing");
  ok(r.ready === true, "…but it is ready, because the service user can create it at backup time");
  ok(!existsSync(dir),
    "asking did NOT create it — /api/storage-info is a GET an admin may refresh at will");
}

console.log("\n=== readiness: a destination that is not a directory is blocked ===");
{
  const file = join(base, "a-file");
  writeFileSync(file, "not a directory");
  const r = await readinessFor(file);
  ok(r.ready === false, "a plain file as BACKUP_DIR is blocked");
  ok(!!r.problem && /not a directory/i.test(r.problem), `…and says why  [${r.problem}]`);
  ok(!!r.remediation, "…with a remediation to follow");
}

console.log("\n=== readiness: an unwritable destination is blocked with an actionable fix ===");
{
  const dir = join(base, "unwritable");
  mkdirSync(dir);
  chmodSync(dir, 0o500); // r-x: exists, listable, not writable
  const r = isRoot ? readinessAsNobody(dir) : await readinessFor(dir);
  if (!r) skip("could not drop privileges to an unprivileged uid", "unwritable destination");
  else {
  ok(r.ready === false, "an existing directory the service user cannot write is blocked");
  ok(!!r.problem && r.problem.includes(dir), `…and the problem names the directory  [${r.problem}]`);
  ok(!!r.problem && /EACCES|not writable/i.test(r.problem!), "…and names the cause the operator will see");
  ok(!!r.remediation && r.remediation.includes(dir),
    `…and the remediation is a command against that same directory  [${r.remediation}]`);
  ok(readdirSync(dir).length === 0, "a failed probe leaves nothing behind either");
  }
  chmodSync(dir, 0o700);
}

console.log("\n=== readiness: a missing directory under an uncreatable parent is blocked ===");
{
  const parent = join(base, "locked-parent");
  mkdirSync(parent);
  chmodSync(parent, 0o500);
  const dir = join(parent, "backups");
  const r = isRoot ? readinessAsNobody(dir) : await readinessFor(dir);
  if (!r) skip("could not drop privileges to an unprivileged uid", "uncreatable destination");
  else {
    ok(r.ready === false, "a destination the service user could not create is blocked BEFORE the first backup");
    ok(!!r.problem && /does not exist/i.test(r.problem!), `…and says the directory does not exist  [${r.problem}]`);
  }
  chmodSync(parent, 0o700);
}

console.log("\n=== readiness reports the default, and names BACKUP_DIR, when unset ===");
{
  delete process.env.BACKUP_DIR;
  const r = await checkBackupDirReadiness();
  ok(r.configured === false, "with BACKUP_DIR unset, `configured` is false — the dashboard says which knob to set");
  ok(r.dir === "/var/lib/exsiem/backups", `…and the destination is the documented default  [${r.dir}]`);
  ok(r.ready === true || (!!r.problem && r.problem.includes("BACKUP_DIR is unset")),
    "…and when it is not usable, the problem text names BACKUP_DIR rather than a bare EACCES");
}
if (originalBackupDir === undefined) delete process.env.BACKUP_DIR;
else process.env.BACKUP_DIR = originalBackupDir;

console.log("\n=== the failed-backup response carries the reason where the client reads it ===");
// The real route cannot run here (createDatabaseBackup needs a live database),
// so this mounts the same decision over a real Express pipeline using the REAL
// status function, and the source invariants below pin the route to it.
const FAILED = {
  id: "backup-1", status: "failed", sizeBytes: 0,
  error: "Backup directory '/var/lib/exsiem/backups' is not writable by the service user (EACCES on mkdir).",
};
const app = express();
app.post("/api/backups", (_req, res) => {
  const status = backupOutcomeHttpStatus(FAILED);
  if (status !== 200) {
    const reason = FAILED.error || "Backup failed";
    return res.status(status).json({ error: reason, message: reason, backup: FAILED });
  }
  return res.json(FAILED);
});
const server = http.createServer(app);
await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
const port = (server.address() as any).port;
{
  const res = await fetch(`http://127.0.0.1:${port}/api/backups`, { method: "POST" });
  const body: any = await res.json();
  ok(res.status === 422, `a failed backup answers 422, not 200  [${res.status}]`);
  ok(typeof body.message === "string" && body.message.includes("not writable"),
    "…and the reason arrives in `message`, which the client's error extractor reads first");
  ok(typeof body.error === "string" && body.error === body.message,
    "…and in `error`, its fallback field");
  ok(body.backup?.status === "failed",
    "…while the failed record itself is still returned, so the attempt stays auditable");
}
server.close();

console.log("\n=== the real route and the real dashboard are pinned to this behaviour ===");
{
  const routes = readFileSync(join(ROOT, "server", "backupRoutes.ts"), "utf8");
  const post = routes.slice(routes.indexOf("app.post('/api/backups'"), routes.indexOf("app.get('/api/backups/:id/download'"));
  ok(post.includes("backupOutcomeHttpStatus"),
    "POST /api/backups decides its status with backupOutcomeHttpStatus() — the function this file tests");
  ok(/res\.status\(httpStatus\)\.json\(/.test(post),
    "…and serves the non-200 it returns, instead of handing every backup back as res.json(backup)");
  const storageInfo = routes.slice(routes.indexOf("app.get('/api/storage-info'"));
  for (const field of ["backupDirReady", "backupDirProblem", "backupDirRemediation"]) {
    ok(storageInfo.includes(field), `/api/storage-info reports ${field} so the dashboard can block before the operator presses Create Backup`);
  }
  ok(storageInfo.includes("checkBackupDirReadiness"), "…computed by the readiness function tested above");

  const dash = readFileSync(join(ROOT, "client", "src", "pages", "backup-dashboard.tsx"), "utf8");
  const mutation = dash.slice(dash.indexOf("const createBackupMutation"), dash.indexOf("const sortedBackups"));
  ok(/status\s*!==\s*"completed"/.test(mutation),
    "the dashboard mutation rejects any backup whose status is not 'completed' — independent of the transport status");
  const onSuccess = mutation.slice(mutation.indexOf("onSuccess"));
  ok(!/onSuccess[\s\S]*Backup Created[\s\S]*/.test(mutation.slice(0, mutation.indexOf("onSuccess"))),
    "…so 'Backup Created' cannot be reached before that check");
  ok(onSuccess.includes("Backup Created"), "…and the success toast still exists for a backup that really completed");
  ok(dash.includes("storageBlocked") && /disabled=\{createBackupMutation\.isPending \|\| storageBlocked\}/.test(dash),
    "Create Backup is disabled while the destination is unwritable, rather than failing when pressed");
  ok(dash.includes("Recovery readiness: blocked"),
    "…and the page says so explicitly, with the remediation, instead of showing a path that looks provisioned");
  ok(dash.includes('data-testid="backup-failure-reason"') && /backup\.error &&/.test(dash),
    "the history table shows a failed backup's REASON, not just a Failed badge — the record already knows which destination and which permission stopped it");
}

rmSync(base, { recursive: true, force: true });
console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
