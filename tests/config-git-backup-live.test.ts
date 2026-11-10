/** ExSIEM — release regression test. */
/**
 * The configuration backup to Git, end to end: a real database, the real
 * module, a real git repository.
 *
 * Two probe tenants are given a rule, a notification channel with a secret, a
 * reference set and a playbook; one is backed up to a bare repository on local
 * disk. What is asserted is what an administrator relies on:
 *
 *   - the repository holds THIS tenant's configuration and none of the other's;
 *   - the channel's secret is nowhere in the repository's history;
 *   - a second run with nothing changed makes no commit; a changed rule is a
 *     one-file commit; a deleted rule is a deletion;
 *   - the access token is stored encrypted and never returned, and is not
 *     carried over to a different host;
 *   - two runs of one tenant cannot overlap, and a dead run's claim expires;
 *   - a schedule that is due runs; a failure is recorded as a failure;
 *   - every tenant-scoped table in the LIVE database is classified, including
 *     the ones modules create at runtime that shared/schema.ts never sees;
 *   - deleting the tenant deletes its repository settings and token;
 *   - every route is administrator-only and tenant-scoped.
 *
 * Run: DATABASE_URL=… npx tsx tests/config-git-backup-live.test.ts
 */
import { requireLiveDb } from "./_require-live-db";
if (!requireLiveDb("the Git configuration backup")) process.exit(0);

import fs from "fs";
import os from "os";
import path from "path";
import { execFileSync } from "child_process";
import { fileURLToPath } from "url";
import { sql } from "drizzle-orm";
import { purgeTenantVia } from "./_tenant-cleanup";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const { db } = await import("../server/db");
const m = await import("../server/configGitBackup");
const { CONFIG_SETS, NOT_CONFIGURATION, REDACTED, REVIEWED_NOT_SECRET_COLUMNS, isSecretKey } = await import("../server/lib/configSnapshot");
const { isEncrypted } = await import("../server/security");

let passed = 0;
const failures: string[] = [];
function check(name: string, ok: boolean, detail = "") {
  if (ok) { passed++; console.log(`  ✓ ${name}`); }
  else { failures.push(name); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ""}`); }
}
const rows = (r: any): any[] => r?.rows ?? r ?? [];
const exec = async (text: string) => { await db.execute(sql.raw(text)); };

const tag = `cfggit${process.pid}${Date.now().toString(36)}`;
const A = `test-${tag}-a`, B = `test-${tag}-b`;
const SECRET = `xoxb-${tag}-do-not-leak`;
const sand = fs.mkdtempSync(path.join(os.tmpdir(), "cfggit-live-"));
const remote = path.join(sand, "remote.git");
const g = (...args: string[]) => execFileSync("git", args, { cwd: remote, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();

async function seed(tenant: string, label: string) {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${tenant}, ${"Probe " + label}, ${label + "@example.invalid"})`);
  await db.execute(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions) VALUES (${tenant + "-r1"}, ${tenant}, ${"Rule of " + label}, 'threshold', ${JSON.stringify({ field: "event", owner: label })}::jsonb)`);
  await db.execute(sql`INSERT INTO correlation_rules (id, tenant_id, name, rule_type, conditions) VALUES (${tenant + "-r2"}, ${tenant}, ${"Second rule of " + label}, 'single', '{}'::jsonb)`);
  await db.execute(sql`INSERT INTO notification_channels (id, tenant_id, name, type, config) VALUES (${tenant + "-c1"}, ${tenant}, 'SOC chat', 'slack', ${JSON.stringify({ botToken: SECRET, channel: "#soc-" + label })}::jsonb)`);
  await db.execute(sql`INSERT INTO referencesets (id, tenant_id, name, category, owner) VALUES (${tenant + "-s1"}, ${tenant}, 'Known scanners', 'ip', 'probe')`);
  await db.execute(sql`INSERT INTO reference_set_entries (reference_set_id, tenant_id, value) VALUES (${tenant + "-s1"}, ${tenant}, '10.9.8.7'), (${tenant + "-s1"}, ${tenant}, '10.1.2.3')`);
  await db.execute(sql`INSERT INTO soar_playbooks (id, tenant_id, name, category, trigger_type) VALUES (${tenant + "-p1"}, ${tenant}, 'Isolate host', 'containment', 'manual')`);
  await db.execute(sql`INSERT INTO soar_playbook_steps (playbook_id, step_order, name, action_type, action_config) VALUES (${tenant + "-p1"}, 2, 'notify', 'notify', '{}'::jsonb), (${tenant + "-p1"}, 1, 'isolate', 'isolate_host', '{}'::jsonb)`);
}

try {
  execFileSync("git", ["init", "-q", "--bare", "-b", "main", remote]);
  await m.ensureConfigGitTables();
  await seed(A, "alpha");
  await seed(B, "beta");
  m.__allowLocalRemoteForTests(true);

  console.log("\n── settings ──");
  {
    let refused = "";
    try { await m.saveConfigGitSettings(A, { remoteUrl: "http://git.example.com/x.git", branch: "main", pathPrefix: "exsiem-config", schedule: "manual", isEnabled: true }, "probe"); } catch (e: any) { refused = `${e.name}:${e.field}`; }
    check("a non-https repository is refused when the settings are saved", refused === "ConfigGitInputError:remoteUrl", refused);
    refused = "";
    try { await m.saveConfigGitSettings(A, { remoteUrl: "https://169.254.169.254/x.git", branch: "main", pathPrefix: "exsiem-config", schedule: "manual", isEnabled: true }, "probe"); } catch (e: any) { refused = `${e.name}:${e.field}`; }
    check("a cloud-metadata address is refused", refused === "ConfigGitInputError:remoteUrl", refused);
    refused = "";
    try { await m.saveConfigGitSettings(A, { remoteUrl: "https://github.com/acme/soc.git", branch: "--upload-pack=x", pathPrefix: "exsiem-config", schedule: "manual", isEnabled: true }, "probe"); } catch (e: any) { refused = `${e.name}:${e.field}`; }
    check("a branch that reads as an option is refused", refused === "ConfigGitInputError:branch", refused);
  }
  // The settings rows are written directly for the local remote: the public
  // save path (correctly) accepts only https, which a test cannot serve.
  const TOKEN = `tok-${tag}`;
  const { encryptField, fieldContext } = await import("../server/security");
  const bound = (tenant: string, value: string) => encryptField(value, fieldContext("config_git_backups", "auth_token", tenant));
  await db.execute(sql`INSERT INTO config_git_backups (tenant_id, remote_url, branch, path_prefix, auth_username, auth_token, schedule)
    VALUES (${A}, ${remote}, 'main', ${"exsiem-config/alpha"}, 'probe', ${bound(A, TOKEN)}, 'daily')`);
  {
    const s = await m.getConfigGitSettings(A);
    const raw = rows(await db.execute(sql`SELECT auth_token FROM config_git_backups WHERE tenant_id = ${A}`))[0].auth_token as string;
    check("the token is stored encrypted", isEncrypted(raw) && !raw.includes(TOKEN));
    check("the settings say a token exists and never return it", s?.hasToken === true && !JSON.stringify(s).includes(TOKEN) && !JSON.stringify(s).includes(raw));
    check("another tenant sees no settings", (await m.getConfigGitSettings(B)) === null);
    let moved = "";
    try { await m.saveConfigGitSettings(A, { remoteUrl: "https://github.com/someone-else/repo.git", branch: "main", pathPrefix: "exsiem-config", schedule: "manual", isEnabled: true }, "probe"); } catch (e: any) { moved = `${e.name}:${e.field}`; }
    // The stored row's URL is a local path here, so its origin cannot even be
    // parsed — which must fail closed, not carry the token along.
    check("changing the repository host without re-entering the token is refused", moved === "ConfigGitInputError:authToken", moved);
    const still = rows(await db.execute(sql`SELECT remote_url FROM config_git_backups WHERE tenant_id = ${A}`))[0].remote_url;
    check("…and the stored settings are unchanged by the refused save", still === remote);
    // Stop here if they were not: the next step runs a backup, and it must not be pointed at a real host.
    if (still !== remote) throw new Error("the refused save overwrote the settings — stopping before a run");
  }

  console.log("\n── a run ──");
  const preview = await m.snapshotTenantConfig(A);
  check("the preview counts this tenant's objects", preview.counts["detection/correlation-rules"] === 2 && preview.counts["notifications/channels"] === 1 && preview.redactions >= 1, JSON.stringify(preview.counts));
  const first = await m.runConfigGitBackup(A, "manual", "probe@example.invalid");
  check("the first run pushes", first.status === "pushed" && first.filesChanged === first.filesTotal && first.error === null, JSON.stringify({ ...first, changes: first.changes.length }));
  const files = g("ls-tree", "-r", "--name-only", "main").split("\n");
  check("the repository holds the rule, channel, reference set and playbook under the tenant's folder",
    ["detection/correlation-rules", "notifications/channels", "reference-sets", "response/soar-playbooks"].every((d) => files.some((f) => f.startsWith(`exsiem-config/alpha/${d}/`))) && files.includes("exsiem-config/alpha/manifest.json"), files.slice(0, 12).join(", "));
  const everything = g("log", "-p", "--all");
  check("tenant alpha's rule is in the repository", everything.includes("Rule of alpha"));
  check("tenant beta's is not — the reader is tenant-scoped", !everything.includes("Rule of beta") && !everything.includes("#soc-beta") && !everything.includes(B));
  check("the channel's secret is nowhere in the repository's history", !everything.includes(SECRET) && everything.includes(REDACTED) && everything.includes("#soc-alpha"));
  check("the backup's own access token is not in the repository either", !everything.includes(TOKEN));
  const setFile = files.find((f) => f.startsWith("exsiem-config/alpha/reference-sets/"))!;
  check("the reference set file carries its entries, sorted", JSON.stringify(JSON.parse(g("show", `main:${setFile}`)).entries) === '["10.1.2.3","10.9.8.7"]');
  const pbFile = files.find((f) => f.startsWith("exsiem-config/alpha/response/soar-playbooks/"))!;
  check("the playbook file carries its steps in order", JSON.parse(g("show", `main:${pbFile}`)).steps.map((s: any) => s.name).join(",") === "isolate,notify");
  check("the commit names who asked", /backup requested by probe@example\.invalid/.test(g("log", "-1", "--format=%B", "main")));

  // The engine counting a hit is not a configuration change.
  await db.execute(sql`UPDATE correlation_rules SET trigger_count = 41, last_triggered = now(), updated_at = now() WHERE id = ${A + "-r1"}`);
  const second = await m.runConfigGitBackup(A, "manual", "probe");
  check("a second run with only counters moved makes no commit", second.status === "unchanged" && second.commit === first.commit && g("rev-list", "--count", "main") === "1", JSON.stringify({ ...second, changes: second.changes.length }));

  await db.execute(sql`UPDATE correlation_rules SET is_enabled = false WHERE id = ${A + "-r1"}`);
  await db.execute(sql`DELETE FROM correlation_rules WHERE id = ${A + "-r2"}`);
  const third = await m.runConfigGitBackup(A, "manual", "probe");
  check("a disabled rule and a deleted rule are one commit: one modified, one deleted, manifest updated",
    third.status === "pushed" && third.changes.filter((c) => c.startsWith("M ")).length === 2 && third.changes.filter((c) => c.startsWith("D ")).length === 1 && third.filesChanged === 3, third.changes.join(" | "));
  check("history is linear and kept", g("rev-list", "--count", "main") === "2" && g("rev-parse", "main~1") === first.commit);

  console.log("\n── overlap, schedule, failure ──");
  {
    await db.execute(sql`UPDATE config_git_backups SET running_since = now() WHERE tenant_id = ${A}`);
    const busy = await m.runConfigGitBackup(A, "manual", "probe");
    check("a run while another holds the claim is refused as busy, and pushes nothing", busy.status === "busy" && g("rev-list", "--count", "main") === "2");
    check("…and the settings report it as running", (await m.getConfigGitSettings(A))?.running === true);
    await db.execute(sql`UPDATE config_git_backups SET running_since = now() - interval '2 hours' WHERE tenant_id = ${A}`);
    const taken = await m.runConfigGitBackup(A, "manual", "probe");
    check("a claim left by a process that died is taken over", taken.status === "unchanged");
    check("…and released when the run ends", rows(await db.execute(sql`SELECT running_since FROM config_git_backups WHERE tenant_id = ${A}`))[0].running_since === null);

    check("nothing is due right after a run on a daily schedule", (await m.runDueConfigGitBackups()) === 0);
    await db.execute(sql`UPDATE correlation_rules SET name = 'Rule of alpha (tuned)' WHERE id = ${A + "-r1"}`);
    await db.execute(sql`UPDATE config_git_backups SET next_run_at = now() - interval '1 minute' WHERE tenant_id = ${A}`);
    const ran = await m.runDueConfigGitBackups();
    const after = rows(await db.execute(sql`SELECT next_run_at, last_status FROM config_git_backups WHERE tenant_id = ${A}`))[0];
    check("a due schedule runs and pushes the change", ran === 1 && after.last_status === "pushed" && g("log", "-1", "--format=%B", "main").includes("scheduled backup"));
    check("…and is scheduled again about a day out", new Date(after.next_run_at).getTime() - Date.now() > 23 * 3600_000);
    await db.execute(sql`UPDATE config_git_backups SET is_enabled = false, next_run_at = now() - interval '1 minute' WHERE tenant_id = ${A}`);
    check("a disabled backup is not run by the schedule", (await m.runDueConfigGitBackups()) === 0);
    await db.execute(sql`UPDATE config_git_backups SET is_enabled = true WHERE tenant_id = ${A}`);

    await db.execute(sql`UPDATE config_git_backups SET remote_url = ${path.join(sand, "gone.git")} WHERE tenant_id = ${A}`);
    const failed = await m.runConfigGitBackup(A, "manual", "probe");
    const st = await m.getConfigGitSettings(A);
    check("an unreachable repository is a failed run, with the reason", failed.status === "failed" && /git ls-remote failed/.test(failed.error ?? ""), String(failed.error));
    check("…recorded on the settings, with the last good commit kept and the claim released",
      st?.lastStatus === "failed" && !!st.lastError && st.lastCommit !== null && st.running === false);
    const runs = await m.listConfigGitRuns(A, 50);
    check("every run is in the history with its outcome", runs.length === 6 && runs[0].status === "failed" && runs.filter((r) => r.status === "pushed").length === 3 && runs.every((r) => r.finishedAt !== null),
      runs.map((r) => r.status).join(","));
    check("the history is the tenant's own", (await m.listConfigGitRuns(B, 50)).length === 0);
    check("a tenant with no repository configured is told so", (await m.runConfigGitBackup(B, "manual", "probe")).status === "not_configured");
  }

  console.log("\n── the token belongs to its row ──");
  {
    await db.execute(sql`UPDATE config_git_backups SET remote_url = ${remote} WHERE tenant_id = ${A}`);
    check("with its own token the run works again", (await m.runConfigGitBackup(A, "manual", "probe")).status !== "failed");
    // Someone who can write the table copies in a token that was encrypted for
    // another tenant, then one encrypted for no row in particular.
    await db.execute(sql`UPDATE config_git_backups SET auth_token = ${bound(B, "token-of-tenant-beta")} WHERE tenant_id = ${A}`);
    const foreign = await m.runConfigGitBackup(A, "manual", "probe");
    check("a token encrypted for another tenant's row does not decrypt in this one", foreign.status === "failed" && /access token cannot be read/.test(foreign.error ?? ""), String(foreign.error));
    await db.execute(sql`UPDATE config_git_backups SET auth_token = ${encryptField("an-unbound-token")} WHERE tenant_id = ${A}`);
    const unbound = await m.runConfigGitBackup(A, "manual", "probe");
    check("an unbound ciphertext planted in the column is refused, not used", unbound.status === "failed" && /access token cannot be read/.test(unbound.error ?? ""), String(unbound.error));
    // Test connection reads the token before it dials, so an https URL is safe
    // here: the unreadable token is reported and nothing is contacted.
    await db.execute(sql`UPDATE config_git_backups SET remote_url = 'https://github.com/config-backup-probe/does-not-exist.git' WHERE tenant_id = ${A}`);
    const probe = await m.testConfigGitRemote(A);
    check("…and Test connection reports it instead of failing the request", probe.ok === false && /access token cannot be read/.test(probe.error ?? ""), JSON.stringify(probe));
    await db.execute(sql`UPDATE config_git_backups SET auth_token = ${bound(A, TOKEN)}, remote_url = ${remote} WHERE tenant_id = ${A}`);
  }

  console.log("\n── the live schema ──");
  {
    const live = rows(await db.execute(sql`SELECT table_name FROM information_schema.columns WHERE table_schema = 'public' AND column_name = 'tenant_id'`)).map((r) => r.table_name as string);
    const inSets = new Set(CONFIG_SETS.map((s) => s.table));
    const undecided = live.filter((t) => !inSets.has(t) && !(t in NOT_CONFIGURATION));
    check(`every tenant-scoped table in the database is classified (${live.length} tables)`, live.length > 100 && undecided.length === 0,
      `add to CONFIG_SETS, or to NOT_CONFIGURATION with the reason: ${undecided.join(", ")}`);
    const hasTenant = new Set(live);
    const present = new Set(rows(await db.execute(sql`SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'`)).map((r) => r.table_name as string));
    const broken = CONFIG_SETS.filter((s) => present.has(s.table) && !hasTenant.has(s.table)).map((s) => s.table);
    check("every configuration table that exists has the tenant column the reader filters on", broken.length === 0, broken.join(", "));
    // The secret rule over every REAL column of every configuration table —
    // including tables a module creates at runtime, which shared/schema.ts
    // (and so the database-free gate) never sees.
    const cols = rows(await db.execute(sql`SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'public'`));
    const SECRETISH = /(pass|secret|token|key|cred|auth|cookie|unlock|verification_code|connection_string)/i;
    const unredacted = cols.filter((c) => inSets.has(c.table_name) && SECRETISH.test(c.column_name) && !isSecretKey(c.column_name)
      && !REVIEWED_NOT_SECRET_COLUMNS.has(c.column_name) && !(CONFIG_SETS.find((x) => x.table === c.table_name)!.omit ?? []).includes(c.column_name))
      .map((c) => `${c.table_name}.${c.column_name}`);
    check("every secret-looking column of a configuration table in the database is redacted or reviewed", unredacted.length === 0, unredacted.join(", "));
    const missingChild = CONFIG_SETS.flatMap((s) => (s.children ?? []).filter((c) => !present.has(c.table)).map((c) => c.table));
    check("every child table named exists", missingChild.length === 0, missingChild.join(", "));
  }

  console.log("\n── deleting the tenant ──");
  {
    await purgeTenantVia(exec, A);
    const left = rows(await db.execute(sql`SELECT (SELECT count(*) FROM config_git_backups WHERE tenant_id = ${A})::int AS s, (SELECT count(*) FROM config_git_backup_runs WHERE tenant_id = ${A})::int AS r`))[0];
    check("the repository settings, the token and the run log go with the tenant", left.s === 0 && left.r === 0, JSON.stringify(left));
    const fk = rows(await db.execute(sql`SELECT confdeltype FROM pg_constraint WHERE conrelid = 'config_git_backups'::regclass AND contype = 'f'`));
    check("…because the table cascades from tenants, not because the test cleaned up", fk.length === 1 && fk[0].confdeltype === "c");
  }

  console.log("\n── the routes ──");
  {
    const src = fs.readFileSync(path.join(ROOT, "server", "configGitBackupRoutes.ts"), "utf8");
    const routes = [...src.matchAll(/app\.(get|put|post|delete)\("(\/api\/config-backup\/git[^"]*)",([^\n]*)/g)];
    check("seven routes are registered", routes.length === 7, routes.map((r) => `${r[1]} ${r[2]}`).join(", "));
    check("every one is rate-limited, authenticated, administrator-only and tenant-scoped, in that order, before its handler",
      routes.every((r) => /^ apiLimiter, isAuthenticated, requireAdmin, tenantIsolation, asyncHandler\(/.test(r[3])), routes.map((r) => r[3].slice(0, 70)).join(" | "));
    check("…and the tenant guard is the real one", /const tenantIsolation = asyncHandler\(enforceTenantIsolation\);/.test(src));
    check("no handler takes the tenant from the request body or query", !/req\.(body|query|params)\??\.tenantId/.test(src));
    const index = fs.readFileSync(path.join(ROOT, "server", "index.ts"), "utf8");
    check("the routes and the scheduler are wired into boot and shutdown",
      /registerConfigGitBackupRoutes\(app\);/.test(index) && /startConfigGitBackupScheduler\(\)/.test(index) && (index.match(/stopConfigGitBackupScheduler/g) ?? []).length >= 3);
  }
} finally {
  m.__allowLocalRemoteForTests(false);
  for (const t of [A, B]) { try { await purgeTenantVia(exec, t); } catch (e: any) { console.log(`  (cleanup of ${t}: ${e?.message})`); } }
  fs.rmSync(sand, { recursive: true, force: true });
}

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) { console.log(`✓ config git backup live: ${passed} assertions passed`); process.exit(0); }
console.log(`✗ ${failures.length} failed: ${failures.join("; ")}`);
process.exit(1);
