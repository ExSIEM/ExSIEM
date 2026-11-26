/**
 * Configuration backup to Git.
 *
 * A tenant administrator names a Git repository; ExSIEM commits that tenant's
 * configuration to it — rules, playbooks, parsers, saved searches, reference
 * sets, integrations, settings — on demand or on a schedule. One JSON file per
 * object, so the repository's history is the change history of the SOC's
 * content: who changed which rule, when, and what it said before.
 *
 * What it is not: it is not the database backup (Backup & Recovery holds
 * events, cases and users), and it holds NO SECRETS — server/lib/configSnapshot
 * replaces every credential before a file is written. Restoring an integration
 * from the repository therefore means entering its secret again.
 *
 * Layout: this file owns the tables, the settings, the reader and the
 * scheduler. server/lib/configSnapshot.ts decides what is written (pure);
 * server/lib/gitPush.ts talks to git (no database).
 *
 * Concurrency: a run CLAIMS its tenant's row (`running_since`) in one UPDATE,
 * so two workers, two nodes or a schedule and a button cannot push the same
 * tenant at once; a claim older than CLAIM_STALE_MINUTES belongs to a process
 * that died and is taken over. The scheduler needs no leader for correctness —
 * it is leader-started only so N workers do not all wake to find nothing due.
 */
import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { sql } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";
import { encryptField, decryptField, isEncrypted, fieldContext } from "./security";
import { isPublicFetchUrlSafe, privateOutboundAllowed } from "./lib/ssrfGuard";
import { CONFIG_SETS, buildSnapshot, type ConfigSet, type SnapshotSetInput, type Snapshot } from "./lib/configSnapshot";
import { pushSnapshot, probeRemote, gitVersion, remoteUrlProblem, branchProblem, pathPrefixProblem, GitPushError, type GitPushResult } from "./lib/gitPush";

const log = createChildLogger("config-git-backup");

export const CONFIG_BACKUP_SCHEDULES = { manual: 0, hourly: 60, daily: 60 * 24, weekly: 60 * 24 * 7 } as const;
export type ConfigBackupSchedule = keyof typeof CONFIG_BACKUP_SCHEDULES;

/** Rows read per set. Above it the set is written partially and reported as incomplete — never silently. */
export const SET_ROW_CAP = 20_000;
/** Child rows read per set (reference-set entries are the large one). */
export const CHILD_ROW_CAP = 200_000;
const CLAIM_STALE_MINUTES = 20;
const RUNS_KEPT = 100;
const SWEEP_INTERVAL_MS = 5 * 60 * 1000;

export interface ConfigGitSettings {
  tenantId: string;
  remoteUrl: string;
  branch: string;
  pathPrefix: string;
  authUsername: string | null;
  /** Never the token itself. */
  hasToken: boolean;
  schedule: ConfigBackupSchedule;
  isEnabled: boolean;
  nextRunAt: string | null;
  running: boolean;
  lastRunAt: string | null;
  lastStatus: string | null;
  lastError: string | null;
  lastCommit: string | null;
  lastFilesChanged: number | null;
  updatedAt: string | null;
}

export interface ConfigGitRun {
  id: string;
  trigger: string;
  actor: string | null;
  startedAt: string;
  finishedAt: string | null;
  status: string;
  commit: string | null;
  filesTotal: number | null;
  filesChanged: number | null;
  redactions: number | null;
  incomplete: string[];
  error: string | null;
}

let _ready = false;
let _init: Promise<void> | null = null;

export async function ensureConfigGitTables(): Promise<void> {
  if (_ready) return;
  if (!_init) {
    _init = db.transaction(async (tx: typeof db) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext('exsiem:config_git_backups'))`);
      await tx.execute(sql`
        CREATE TABLE IF NOT EXISTS config_git_backups (
          -- Cascades: deleting a tenant removes its repository settings and the token with them.
          tenant_id VARCHAR PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
          remote_url TEXT NOT NULL,
          branch TEXT NOT NULL DEFAULT 'main',
          path_prefix TEXT NOT NULL DEFAULT 'exsiem-config',
          auth_username TEXT,
          auth_token TEXT,
          schedule TEXT NOT NULL DEFAULT 'manual',
          is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
          next_run_at TIMESTAMPTZ,
          running_since TIMESTAMPTZ,
          last_run_at TIMESTAMPTZ,
          last_status TEXT,
          last_error TEXT,
          last_commit TEXT,
          last_files_changed INTEGER,
          created_by TEXT,
          updated_by TEXT,
          created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
      `);
      await tx.execute(sql`
        CREATE TABLE IF NOT EXISTS config_git_backup_runs (
          id TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
          tenant_id VARCHAR NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
          trigger TEXT NOT NULL,
          actor TEXT,
          started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
          finished_at TIMESTAMPTZ,
          status TEXT NOT NULL DEFAULT 'running',
          commit_sha TEXT,
          files_total INTEGER,
          files_changed INTEGER,
          redactions INTEGER,
          incomplete JSONB NOT NULL DEFAULT '[]'::jsonb,
          error TEXT
        )
      `);
      await tx.execute(sql`CREATE INDEX IF NOT EXISTS idx_config_git_backup_runs_tenant ON config_git_backup_runs (tenant_id, started_at DESC)`);
      await tx.execute(sql`CREATE INDEX IF NOT EXISTS idx_config_git_backups_due ON config_git_backups (next_run_at) WHERE is_enabled AND next_run_at IS NOT NULL`);
    }).then(() => { _ready = true; })
      .catch((e: any) => { _init = null; throw e; });
  }
  await _init;
}

const rowsOf = (r: any): any[] => (r?.rows ?? r ?? []) as any[];
// Two URLs name the same host. Anything unparseable is NOT the same host: this
// decides whether a stored token may be reused, so it fails closed.
function sameOrigin(a: unknown, b: unknown): boolean {
  try { return new URL(String(a)).origin === new URL(String(b)).origin; } catch { return false; }
}
const iso = (v: any): string | null => (v ? new Date(v).toISOString() : null);

function toSettings(r: any): ConfigGitSettings {
  const schedule = (r.schedule in CONFIG_BACKUP_SCHEDULES ? r.schedule : "manual") as ConfigBackupSchedule;
  return {
    tenantId: r.tenant_id,
    remoteUrl: r.remote_url,
    branch: r.branch,
    pathPrefix: r.path_prefix,
    authUsername: r.auth_username ?? null,
    hasToken: !!r.auth_token,
    schedule,
    isEnabled: r.is_enabled !== false,
    nextRunAt: iso(r.next_run_at),
    running: !!r.running_since && Date.now() - new Date(r.running_since).getTime() < CLAIM_STALE_MINUTES * 60_000,
    lastRunAt: iso(r.last_run_at),
    lastStatus: r.last_status ?? null,
    lastError: r.last_error ?? null,
    lastCommit: r.last_commit ?? null,
    lastFilesChanged: r.last_files_changed ?? null,
    updatedAt: iso(r.updated_at),
  };
}

export async function getConfigGitSettings(tenantId: string): Promise<ConfigGitSettings | null> {
  await ensureConfigGitTables();
  const r = rowsOf(await db.execute(sql`SELECT * FROM config_git_backups WHERE tenant_id = ${tenantId}`));
  return r[0] ? toSettings(r[0]) : null;
}

export interface ConfigGitSettingsInput {
  remoteUrl: string;
  branch: string;
  pathPrefix: string;
  authUsername?: string | null;
  /** undefined: keep the stored token. null or "": remove it. A string: replace it. */
  authToken?: string | null;
  schedule: ConfigBackupSchedule;
  isEnabled: boolean;
}

export class ConfigGitInputError extends Error {
  constructor(message: string, readonly field: string) { super(message); this.name = "ConfigGitInputError"; }
}

/**
 * Why this deployment will not talk to a remote, or null. The literal checks
 * run first so their message names the actual problem; then the same
 * resolve-and-recheck every other outbound integration uses, under the same
 * switch (EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS) — a self-hosted Git server on
 * a private address is the common case on-premises, and it is opted into the
 * same way a private webhook is. Cloud metadata addresses are never allowed.
 *
 * Checked when the settings are saved AND before every run: a name that was
 * public on Monday can resolve somewhere else on Tuesday. git resolves the name
 * again itself, so this narrows that window rather than closing it; redirects
 * are refused inside git so the credential cannot be bounced to a second host.
 */
export async function remoteProblem(remoteUrl: string): Promise<string | null> {
  const literal = remoteUrlProblem(remoteUrl);
  if (literal) return literal;
  if (!(await isPublicFetchUrlSafe(remoteUrl))) {
    return privateOutboundAllowed()
      ? "Repository host does not resolve, or resolves to an address that is never allowed (cloud metadata)"
      : "Repository host does not resolve, or resolves to a private address. For a Git server on your own network, set EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true (see docs/CONFIGURATION.md)";
  }
  return null;
}

function nextRun(schedule: ConfigBackupSchedule, enabled: boolean, from = Date.now()): Date | null {
  const minutes = CONFIG_BACKUP_SCHEDULES[schedule];
  return enabled && minutes > 0 ? new Date(from + minutes * 60_000) : null;
}

export async function saveConfigGitSettings(tenantId: string, input: ConfigGitSettingsInput, actor: string | null): Promise<ConfigGitSettings> {
  await ensureConfigGitTables();
  const bp = branchProblem(input.branch);
  if (bp) throw new ConfigGitInputError(bp, "branch");
  const pp = pathPrefixProblem(input.pathPrefix);
  if (pp) throw new ConfigGitInputError(pp, "pathPrefix");
  if (!(input.schedule in CONFIG_BACKUP_SCHEDULES)) throw new ConfigGitInputError("Unknown schedule", "schedule");
  const rp = await remoteProblem(input.remoteUrl);
  if (rp) throw new ConfigGitInputError(rp, "remoteUrl");
  const username = input.authUsername?.trim() || null;
  if (username && (username.length > 200 || /[\s:]/.test(username))) throw new ConfigGitInputError("Username must not contain spaces or ':'", "authUsername");
  if (typeof input.authToken === "string" && input.authToken.length > 4096) throw new ConfigGitInputError("Token is too long", "authToken");

  const existing = rowsOf(await db.execute(sql`SELECT remote_url, auth_token FROM config_git_backups WHERE tenant_id = ${tenantId}`))[0];
  let token: string | null;
  if (input.authToken === undefined) {
    // Keeping the stored token is only safe for the host it was entered for. A
    // changed URL with the old token silently reused would send that token to
    // whatever host the new URL names.
    if (existing?.auth_token && !sameOrigin(existing.remote_url, input.remoteUrl)) {
      throw new ConfigGitInputError("The repository host changed — enter the access token again (the stored one was for the previous host)", "authToken");
    }
    token = existing?.auth_token ?? null;
  } else {
    token = input.authToken ? encryptField(input.authToken, tokenContext(tenantId)) : null;
  }
  const next = nextRun(input.schedule, input.isEnabled);
  const r = rowsOf(await db.execute(sql`
    INSERT INTO config_git_backups (tenant_id, remote_url, branch, path_prefix, auth_username, auth_token, schedule, is_enabled, next_run_at, created_by, updated_by)
    VALUES (${tenantId}, ${input.remoteUrl}, ${input.branch}, ${input.pathPrefix}, ${username}, ${token}, ${input.schedule}, ${input.isEnabled}, ${next}, ${actor}, ${actor})
    ON CONFLICT (tenant_id) DO UPDATE SET
      remote_url = EXCLUDED.remote_url, branch = EXCLUDED.branch, path_prefix = EXCLUDED.path_prefix,
      auth_username = EXCLUDED.auth_username, auth_token = EXCLUDED.auth_token, schedule = EXCLUDED.schedule,
      is_enabled = EXCLUDED.is_enabled, next_run_at = EXCLUDED.next_run_at, updated_by = EXCLUDED.updated_by, updated_at = now()
    RETURNING *
  `));
  return toSettings(r[0]);
}

export async function deleteConfigGitSettings(tenantId: string): Promise<boolean> {
  await ensureConfigGitTables();
  const r = rowsOf(await db.execute(sql`DELETE FROM config_git_backups WHERE tenant_id = ${tenantId} RETURNING tenant_id`));
  // The run log goes with it: it names a repository this tenant no longer backs up to.
  await db.execute(sql`DELETE FROM config_git_backup_runs WHERE tenant_id = ${tenantId}`);
  return r.length > 0;
}

export async function listConfigGitRuns(tenantId: string, limit = 25): Promise<ConfigGitRun[]> {
  await ensureConfigGitTables();
  const n = Math.max(1, Math.min(RUNS_KEPT, Math.floor(limit) || 25));
  const r = rowsOf(await db.execute(sql`SELECT * FROM config_git_backup_runs WHERE tenant_id = ${tenantId} ORDER BY started_at DESC LIMIT ${n}`));
  return r.map((x) => ({
    id: x.id, trigger: x.trigger, actor: x.actor ?? null, startedAt: iso(x.started_at)!, finishedAt: iso(x.finished_at),
    status: x.status, commit: x.commit_sha ?? null, filesTotal: x.files_total ?? null, filesChanged: x.files_changed ?? null,
    redactions: x.redactions ?? null, incomplete: Array.isArray(x.incomplete) ? x.incomplete : [], error: x.error ?? null,
  }));
}

// ── Reading the configuration ───────────────────────────────────────────────

// Identifiers below come ONLY from the CONFIG_SETS constant, never from a
// request; the pattern check is a second lock on that door, not the first.
const IDENT = /^[a-z_][a-z0-9_]*$/;
function ident(name: string): string {
  if (!IDENT.test(name)) throw new Error(`unsafe identifier in CONFIG_SETS: ${name}`);
  return `"${name}"`;
}

async function tableExists(table: string): Promise<boolean> {
  const r = rowsOf(await db.execute(sql`SELECT to_regclass(${"public." + table}) IS NOT NULL AS present`));
  return r[0]?.present === true;
}

async function readSet(set: ConfigSet, tenantId: string): Promise<SnapshotSetInput | null> {
  if (!(await tableExists(set.table))) return null; // a table a module creates on first use, not created yet
  const t = ident(set.table);
  const where = set.where ? sql.raw(` AND (${set.where})`) : sql.raw("");
  const rows = rowsOf(await db.execute(sql`SELECT to_jsonb(t) AS row FROM ${sql.raw(t)} t WHERE t.tenant_id = ${tenantId}${where} LIMIT ${SET_ROW_CAP + 1}`))
    .map((r) => r.row as Record<string, unknown>);
  let truncated = rows.length > SET_ROW_CAP;
  if (truncated) rows.length = SET_ROW_CAP;
  const children: Record<string, Record<string, unknown>[]> = {};
  for (const child of set.children ?? []) {
    if (!(await tableExists(child.table))) continue;
    // Through the parent, so a child table needs no tenant column and cannot be read across tenants.
    const c = rowsOf(await db.execute(sql`
      SELECT to_jsonb(c) AS row FROM ${sql.raw(ident(child.table))} c
      WHERE c.${sql.raw(ident(child.fk))} IN (SELECT t.id FROM ${sql.raw(t)} t WHERE t.tenant_id = ${tenantId}${where})
      LIMIT ${CHILD_ROW_CAP + 1}`)).map((r) => r.row as Record<string, unknown>);
    if (c.length > CHILD_ROW_CAP) { c.length = CHILD_ROW_CAP; truncated = true; }
    children[child.table] = c;
  }
  return { set, rows, children, truncated };
}

let _version: string | null = null;
function exsiemVersion(): string {
  if (_version) return _version;
  const here = dirname(fileURLToPath(import.meta.url));
  for (const p of [process.env.INSTALL_DIR ? join(process.env.INSTALL_DIR, "VERSION") : null, join(process.cwd(), "VERSION"), join(here, "..", "VERSION"), join(here, "VERSION")]) {
    if (!p) continue;
    try { const v = readFileSync(p, "utf8").trim(); if (v) return (_version = v); } catch { /* next */ }
  }
  return (_version = "unknown");
}

/** The tenant's configuration as files. Reads only; no git, no network. */
export async function snapshotTenantConfig(tenantId: string): Promise<Snapshot> {
  const sets: SnapshotSetInput[] = [];
  for (const set of CONFIG_SETS) {
    const s = await readSet(set, tenantId);
    if (s) sets.push(s);
  }
  const tenantRow = rowsOf(await db.execute(sql`SELECT to_jsonb(t) AS row FROM tenants t WHERE t.id = ${tenantId}`))[0]?.row as Record<string, unknown> | undefined;
  return buildSnapshot({
    tenant: { id: tenantId, name: (tenantRow?.name as string) ?? null, settings: tenantRow ?? null },
    exsiemVersion: exsiemVersion(),
    sets,
  });
}

// ── Running ────────────────────────────────────────────────────────────────

export interface ConfigGitRunOutcome {
  status: "pushed" | "unchanged" | "failed" | "busy" | "not_configured";
  commit: string | null;
  filesTotal: number;
  filesChanged: number;
  redactions: number;
  incomplete: string[];
  changes: string[];
  error: string | null;
}

/** Test seam: lets a gate point a run at a local bare repository. Never set outside tests. */
let _allowLocalRemoteForTests = false;
export function __allowLocalRemoteForTests(v: boolean): void { _allowLocalRemoteForTests = v; }

// The token is bound to this table, column and tenant: a ciphertext copied in
// from another tenant's row, or from any other encrypted column, does not
// decrypt here. Anything that is not a bound ciphertext is refused outright —
// this column never held another format worth keeping.
const tokenContext = (tenantId: string) => fieldContext("config_git_backups", "auth_token", tenantId);
function decryptToken(stored: string | null, tenantId: string): string | null {
  if (!stored) return null;
  if (!isEncrypted(stored)) throw new GitPushError("The stored access token cannot be read — enter it again", "credential");
  try { return decryptField(stored, tokenContext(tenantId)); }
  catch { throw new GitPushError("The stored access token cannot be read — enter it again", "credential"); }
}

function commitMessage(tenantName: string | null, trigger: string, actor: string | null, snap: Snapshot): string {
  const total = Object.values(snap.counts).reduce((a, b) => a + b, 0);
  const by = trigger === "schedule" ? "scheduled backup" : `backup requested by ${actor ?? "an administrator"}`;
  return `ExSIEM configuration: ${tenantName ?? "tenant"} (${total} objects)\n\n${by}, ExSIEM ${exsiemVersion()}.` +
    (snap.truncated.length ? `\n\nINCOMPLETE — row cap reached in: ${snap.truncated.join(", ")}` : "");
}

/**
 * Back one tenant's configuration up now. Never throws for an operational
 * failure — the outcome says what happened, and it is recorded either way.
 */
export async function runConfigGitBackup(tenantId: string, trigger: "manual" | "schedule", actor: string | null): Promise<ConfigGitRunOutcome> {
  await ensureConfigGitTables();
  const empty = { commit: null, filesTotal: 0, filesChanged: 0, redactions: 0, incomplete: [] as string[], changes: [] as string[] };
  // Claim. One statement, so two callers cannot both win.
  const claimed = rowsOf(await db.execute(sql`
    UPDATE config_git_backups SET running_since = now()
    WHERE tenant_id = ${tenantId}
      AND (running_since IS NULL OR running_since < now() - make_interval(mins => ${CLAIM_STALE_MINUTES}))
    RETURNING *`))[0];
  if (!claimed) {
    const exists = rowsOf(await db.execute(sql`SELECT 1 FROM config_git_backups WHERE tenant_id = ${tenantId}`)).length > 0;
    return { status: exists ? "busy" : "not_configured", ...empty, error: exists ? "A backup of this tenant is already running" : "No repository is configured" };
  }
  const runId = rowsOf(await db.execute(sql`
    INSERT INTO config_git_backup_runs (tenant_id, trigger, actor) VALUES (${tenantId}, ${trigger}, ${actor}) RETURNING id`))[0].id as string;

  let outcome: ConfigGitRunOutcome;
  try {
    const local = _allowLocalRemoteForTests && claimed.remote_url.startsWith("/");
    if (!local) {
      const rp = await remoteProblem(claimed.remote_url);
      if (rp) throw new GitPushError(rp, "validate");
    }
    const snap = await snapshotTenantConfig(tenantId);
    const tenantName = (JSON.parse(snap.files.get("manifest.json")!) as any).tenant?.name ?? null;
    const token = decryptToken(claimed.auth_token, tenantId);
    const pushed: GitPushResult = await pushSnapshot({
      remoteUrl: claimed.remote_url,
      branch: claimed.branch,
      pathPrefix: claimed.path_prefix,
      files: snap.files,
      auth: token ? { username: claimed.auth_username || "exsiem", token } : null,
      authorName: "ExSIEM",
      authorEmail: "config-backup@exsiem.invalid",
      message: commitMessage(tenantName, trigger, actor, snap),
      allowLocalRemote: local,
    });
    outcome = {
      status: pushed.status, commit: pushed.commit, filesTotal: snap.files.size, filesChanged: pushed.filesChanged,
      redactions: snap.redactions, incomplete: snap.truncated, changes: pushed.changes, error: null,
    };
  } catch (e: any) {
    const message = e instanceof GitPushError ? e.message : `Backup failed: ${String(e?.message ?? e).slice(0, 400)}`;
    if (!(e instanceof GitPushError)) log.error(`config backup for tenant ${tenantId} failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
    outcome = { status: "failed", ...empty, error: message };
  }

  const next = nextRun((claimed.schedule in CONFIG_BACKUP_SCHEDULES ? claimed.schedule : "manual") as ConfigBackupSchedule, claimed.is_enabled !== false);
  await db.execute(sql`
    UPDATE config_git_backup_runs SET finished_at = now(), status = ${outcome.status}, commit_sha = ${outcome.commit},
      files_total = ${outcome.filesTotal}, files_changed = ${outcome.filesChanged}, redactions = ${outcome.redactions},
      incomplete = ${JSON.stringify(outcome.incomplete)}::jsonb, error = ${outcome.error}
    WHERE id = ${runId}`);
  await db.execute(sql`
    UPDATE config_git_backups SET running_since = NULL, last_run_at = now(), last_status = ${outcome.status}, last_error = ${outcome.error},
      last_commit = COALESCE(${outcome.commit}, last_commit), last_files_changed = ${outcome.filesChanged}, next_run_at = ${next}
    WHERE tenant_id = ${tenantId}`);
  await db.execute(sql`
    DELETE FROM config_git_backup_runs WHERE tenant_id = ${tenantId} AND id NOT IN (
      SELECT id FROM config_git_backup_runs WHERE tenant_id = ${tenantId} ORDER BY started_at DESC LIMIT ${RUNS_KEPT})`);
  if (outcome.status === "failed") log.warn(`config backup for tenant ${tenantId} failed: ${outcome.error}`);
  else log.info(`config backup for tenant ${tenantId}: ${outcome.status}`, { commit: outcome.commit, filesChanged: outcome.filesChanged });
  return outcome;
}

/** Prove the saved (or a candidate) remote answers with the given credential. Writes nothing. */
export async function testConfigGitRemote(tenantId: string, candidate?: { remoteUrl: string; branch: string; authUsername?: string | null; authToken?: string | null }): Promise<{ ok: boolean; branchExists: boolean; error: string | null }> {
  await ensureConfigGitTables();
  const stored = rowsOf(await db.execute(sql`SELECT * FROM config_git_backups WHERE tenant_id = ${tenantId}`))[0];
  const remoteUrl = candidate?.remoteUrl ?? stored?.remote_url;
  const branch = candidate?.branch ?? stored?.branch;
  if (!remoteUrl || !branch) return { ok: false, branchExists: false, error: "No repository is configured" };
  const rp = await remoteProblem(remoteUrl);
  if (rp) return { ok: false, branchExists: false, error: rp };
  // The stored token is offered only to the host it was saved for.
  const storedUsable = !!stored && sameOrigin(stored.remote_url, remoteUrl);
  const username = candidate?.authUsername?.trim() || (storedUsable ? stored.auth_username : null) || "exsiem";
  try {
    const token = typeof candidate?.authToken === "string" && candidate.authToken
      ? candidate.authToken
      : storedUsable ? decryptToken(stored.auth_token, tenantId) : null;
    const r = await probeRemote({ remoteUrl, branch, auth: token ? { username, token } : null });
    return { ok: true, branchExists: r.exists, error: null };
  } catch (e: any) {
    return { ok: false, branchExists: false, error: e instanceof GitPushError ? e.message : "Could not reach the repository" };
  }
}

export async function configGitEnvironment(): Promise<{ gitVersion: string | null; privateRemotesAllowed: boolean; sets: { dir: string; label: string }[]; schedules: string[] }> {
  return {
    gitVersion: await gitVersion(),
    privateRemotesAllowed: privateOutboundAllowed(),
    sets: CONFIG_SETS.map((s) => ({ dir: s.dir, label: s.label })),
    schedules: Object.keys(CONFIG_BACKUP_SCHEDULES),
  };
}

// ── Scheduler ──────────────────────────────────────────────────────────────

export async function runDueConfigGitBackups(): Promise<number> {
  await ensureConfigGitTables();
  const due = rowsOf(await db.execute(sql`
    SELECT tenant_id FROM config_git_backups
    WHERE is_enabled AND next_run_at IS NOT NULL AND next_run_at <= now() ORDER BY next_run_at LIMIT 50`));
  let ran = 0;
  for (const { tenant_id } of due) {
    try {
      const o = await runConfigGitBackup(tenant_id, "schedule", null);
      if (o.status !== "busy") ran++;
    } catch (e: any) {
      // One tenant's failure must not stop the sweep.
      log.error(`scheduled config backup for tenant ${tenant_id} threw: ${e?.message ?? String(e)}`, { stack: e?.stack });
    }
  }
  return ran;
}

let _timer: NodeJS.Timeout | null = null;
let _sweeping = false;
/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_config_git_backup = cycleWatch("config-git-backup", { limitMs: LONG_CYCLE_LIMIT_MS });
export function startConfigGitBackupScheduler(): void {
  if (_timer) return;
  const sweep = () => {
    if (_watch_config_git_backup.busy(_sweeping)) return;
    _sweeping = true;
    runDueConfigGitBackups()
      .catch((e: any) => log.error(`config backup sweep failed: ${e?.message ?? String(e)}`, { stack: e?.stack }))
      .finally(() => { _sweeping = false; });
  };
  _timer = setInterval(sweep, SWEEP_INTERVAL_MS);
  _timer.unref?.();
  log.info("Configuration backup to Git: scheduler started (5-minute sweep; each tenant's own schedule decides when it runs)");
}

export function stopConfigGitBackupScheduler(): void {
  if (_timer) { clearInterval(_timer); _timer = null; }
}
