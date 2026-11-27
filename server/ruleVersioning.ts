/**
 * Correlation-rule version history.
 *
 * Every change to a correlation rule's DETECTION SHAPE — the fields that decide
 * what it matches and what it emits — is recorded as an immutable version row
 * with a full snapshot, a field-level diff against the previous version, and
 * who (or what) made the change. The audit log already recorded THAT a rule
 * changed; it could not say what the rule looked like before, so a bad edit on
 * Friday could not be diffed on Monday, and a rule an engine had disabled could
 * not be put back to exactly what it was. Detection content that is "first
 * class" has to be diffable and revertible, like code.
 *
 * What is versioned: name, description, isEnabled, ruleType, conditions,
 * ruleLogic, timeWindowMinutes, outputSeverity, outputCategory, alertTitle,
 * mitreTactics, mitreTechniqueIds. What is NOT: the statistics columns
 * (triggerCount, lastTriggered, falsePositiveCount) and updatedAt — those
 * change on every match and are not a change to the rule.
 *
 * Who writes versions: the authoring API (create / patch / delete / restore),
 * the Sigma importer (`imported`), and the detection engine when it disables a
 * rule the regex safety gate refuses (`auto_disabled`). The out-of-box seeders
 * do not — their content is the shipped library, versioned by the release
 * itself, and a fresh install would otherwise open with thousands of
 * "created" rows that mean nothing to an analyst.
 *
 * Rows are tenant-scoped and cascade with the tenant. They deliberately carry
 * NO foreign key to correlation_rules: a deleted rule's history is exactly what
 * an analyst needs to restore it, so the `deleted` version keeps the final
 * snapshot and `restore` can recreate the rule under its original id.
 *
 * Concurrency: `version` is unique per rule, and writes are serialized per
 * rule by a transaction-scoped advisory lock, so six concurrent PATCHes yield
 * six distinct versions rather than one of them silently going unrecorded.
 *
 * #StumpIndustriesLLC;)
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("rule-versioning");

export type RuleVersionAction =
  | "created"
  | "updated"
  | "enabled"
  | "disabled"
  | "deleted"
  | "restored"
  | "imported"
  | "auto_disabled";

export type RuleVersionActorType = "user" | "api_key" | "system" | "engine";

export interface RuleVersionActor {
  type: RuleVersionActorType;
  /** users.id for a person; a key prefix / source name otherwise. Never a secret. */
  id?: string | null;
  label?: string | null;
}

/** The subset of a correlation_rules row that a version snapshots and diffs. */
export const VERSIONED_RULE_FIELDS = [
  "name",
  "description",
  "isEnabled",
  "ruleType",
  "conditions",
  "ruleLogic",
  "timeWindowMinutes",
  "outputSeverity",
  "outputCategory",
  "alertTitle",
  "mitreTactics",
  "mitreTechniqueIds",
  // Policy propagation (phase 2): whether the rule applies to child tenants, and whether they may opt out.
  "appliesToChildren",
  "childMayDisable",
] as const;
export type VersionedRuleField = (typeof VERSIONED_RULE_FIELDS)[number];

export type RuleSnapshot = Partial<Record<VersionedRuleField, unknown>> & { id?: string };

/** Bound the stored snapshot: a rule's JSON columns are already capped at the
 *  API (conditions, 10 000-char custom expressions), so this is a backstop
 *  against a pathological row, not a working limit. */
const MAX_SNAPSHOT_BYTES = 512 * 1024;
const MAX_DIFF_VALUE_BYTES = 64 * 1024;
const MAX_NOTE_CHARS = 1000;

export function snapshotRule(row: Record<string, unknown>): RuleSnapshot {
  const out: RuleSnapshot = {};
  for (const f of VERSIONED_RULE_FIELDS) {
    if (row[f] !== undefined) (out as any)[f] = row[f];
  }
  if (typeof row.id === "string") out.id = row.id;
  return out;
}

function stableStringify(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(",")}]`;
  const keys = Object.keys(v as Record<string, unknown>).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify((v as any)[k])}`).join(",")}}`;
}

function sameValue(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if ((a === null || a === undefined) && (b === null || b === undefined)) return true;
  return stableStringify(a) === stableStringify(b);
}

function boundedValue(v: unknown): unknown {
  const s = stableStringify(v);
  if (s.length <= MAX_DIFF_VALUE_BYTES) return v;
  return { truncated: true, bytes: s.length, preview: s.slice(0, 2000) };
}

export interface RuleFieldDiff {
  from: unknown;
  to: unknown;
}

/**
 * Field-level diff between two snapshots. `null`/`undefined` compare equal so
 * a field the API omitted and a field stored as NULL do not read as a change.
 */
export function diffRuleSnapshots(prev: RuleSnapshot | null | undefined, next: RuleSnapshot): Record<string, RuleFieldDiff> {
  const out: Record<string, RuleFieldDiff> = {};
  for (const f of VERSIONED_RULE_FIELDS) {
    const a = prev ? (prev as any)[f] : undefined;
    const b = (next as any)[f];
    if (!sameValue(a, b)) out[f] = { from: boundedValue(a ?? null), to: boundedValue(b ?? null) };
  }
  return out;
}

/**
 * When the only versioned change is the enabled flag, say so: "disabled" and
 * "enabled" are what an analyst scans a history for, and burying them among
 * "updated" rows hides the one action that stops a detection.
 */
export function classifyUpdate(diff: Record<string, RuleFieldDiff>): RuleVersionAction {
  const keys = Object.keys(diff);
  if (keys.length === 1 && keys[0] === "isEnabled") {
    return diff.isEnabled.to === true ? "enabled" : "disabled";
  }
  return "updated";
}

let ensured: Promise<void> | null = null;

/**
 * Idempotent DDL for installs that upgrade by restarting: `db:push` creates the
 * table on a fresh install from shared/schema.ts, and migrations/0025 does it
 * for a managed upgrade, but a worker that boots before either has run must
 * not fail its first rule edit. Same shape as the migration, IF NOT EXISTS
 * throughout, so all three paths converge on one table.
 */
export function ensureRuleVersionsTable(): Promise<void> {
  if (ensured) return ensured;
  ensured = (async () => {
    await db.execute(sql.raw(`
      CREATE TABLE IF NOT EXISTS correlation_rule_versions (
        id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id varchar NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
        rule_id varchar NOT NULL,
        version integer NOT NULL,
        action text NOT NULL,
        snapshot jsonb NOT NULL,
        diff jsonb,
        actor_type text NOT NULL DEFAULT 'system',
        actor_id varchar,
        actor_label text,
        note text,
        created_at timestamp NOT NULL DEFAULT now()
      )`));
    await db.execute(sql.raw(`CREATE UNIQUE INDEX IF NOT EXISTS uq_correlation_rule_versions_rule_version ON correlation_rule_versions (rule_id, version)`));
    await db.execute(sql.raw(`CREATE INDEX IF NOT EXISTS idx_correlation_rule_versions_tenant_rule ON correlation_rule_versions (tenant_id, rule_id, version DESC)`));
  })().catch((e: any) => {
    ensured = null;
    throw e;
  });
  return ensured;
}

export interface RecordRuleVersionInput {
  tenantId: string;
  ruleId: string;
  /** The rule as it is AFTER the change (for `deleted`, as it was before). */
  rule: Record<string, unknown>;
  /**
   * The row as it was BEFORE the change. Used only when the rule has no
   * version yet — a seeded rule, or one older than this feature — to capture a
   * baseline first, so the very first recorded change has something to diff
   * against instead of reading as "everything changed from nothing".
   */
  previousRule?: Record<string, unknown> | null;
  action: RuleVersionAction;
  actor: RuleVersionActor;
  note?: string | null;
  /** Skip the diff against the previous version (bulk imports). */
  skipDiff?: boolean;
}

const BASELINE_NOTE = "baseline: the rule predates its version history; captured on first change";

export interface RecordedRuleVersion {
  id: string;
  version: number;
  action: RuleVersionAction;
  changedFields: string[];
}

/**
 * Record one version. Never throws into the caller's request path: a history
 * row failing to write is logged at error and returns null — the rule change
 * itself has already committed and must not be reported as failed because its
 * paper trail did not land. The gate for this module exercises the success
 * path; the failure path is a logged, visible gap, not a silent one.
 */
export async function recordRuleVersion(input: RecordRuleVersionInput): Promise<RecordedRuleVersion | null> {
  const snapshot = snapshotRule(input.rule);
  const snapJson = JSON.stringify(snapshot);
  if (snapJson.length > MAX_SNAPSHOT_BYTES) {
    log.error(`rule ${input.ruleId} snapshot is ${snapJson.length} bytes; not recording version (${input.action})`);
    return null;
  }
  const note = input.note ? String(input.note).slice(0, MAX_NOTE_CHARS) : null;
  const actorType: RuleVersionActorType = input.actor?.type ?? "system";
  const actorId = input.actor?.id ? String(input.actor.id).slice(0, 200) : null;
  const actorLabel = input.actor?.label ? String(input.actor.label).slice(0, 200) : null;

  try {
    await ensureRuleVersionsTable();
    // One transaction per version, serialized PER RULE by a transaction-scoped
    // advisory lock: concurrent writers (six PATCHes, or the timer and a route
    // on another node) queue here, each reads the true previous version after
    // it holds the lock, and each gets its own number. A retry loop on the
    // unique index was the first version of this and lost a row under six-way
    // contention — the last loser in line ran out of attempts.
    const recorded: RecordedRuleVersion | null = await db.transaction(async (tx: any) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${"exsiem:rule_version:" + input.ruleId}))`);
      let diff: Record<string, RuleFieldDiff> | null = null;
      if (!input.skipDiff) {
        const prevRes: any = await tx.execute(sql`
          SELECT snapshot FROM correlation_rule_versions
          WHERE tenant_id = ${input.tenantId} AND rule_id = ${input.ruleId}
          ORDER BY version DESC LIMIT 1`);
        let prev = (prevRes.rows ?? prevRes)[0]?.snapshot ?? null;
        if (!prev && input.previousRule && input.action !== "created" && input.action !== "imported") {
          const baseline = snapshotRule(input.previousRule);
          const baseJson = JSON.stringify(baseline);
          if (baseJson.length <= MAX_SNAPSHOT_BYTES) {
            await tx.execute(sql`
              INSERT INTO correlation_rule_versions
                (tenant_id, rule_id, version, action, snapshot, diff, actor_type, actor_id, actor_label, note)
              SELECT ${input.tenantId}, ${input.ruleId}, COALESCE(MAX(version), 0) + 1, 'created', ${baseJson}::jsonb, NULL,
                     'system', NULL, NULL, ${BASELINE_NOTE}
              FROM correlation_rule_versions WHERE rule_id = ${input.ruleId}`);
            prev = baseline;
          }
        }
        diff = diffRuleSnapshots(prev, snapshot);
      }
      // An "updated" that changed nothing versioned (a PATCH of only statistics,
      // or a re-save of identical content) is not a version; and one that only
      // flipped the enabled flag is recorded as what it is.
      let action: RuleVersionAction = input.action;
      if (diff && action === "updated") {
        if (Object.keys(diff).length === 0) return null;
        action = classifyUpdate(diff);
      }
      const diffJson = diff ? JSON.stringify(diff) : null;
      const ins: any = await tx.execute(sql`
        INSERT INTO correlation_rule_versions
          (tenant_id, rule_id, version, action, snapshot, diff, actor_type, actor_id, actor_label, note)
        SELECT ${input.tenantId}, ${input.ruleId},
               COALESCE(MAX(version), 0) + 1, ${action}, ${snapJson}::jsonb, ${diffJson}::jsonb,
               ${actorType}, ${actorId}, ${actorLabel}, ${note}
        FROM correlation_rule_versions WHERE rule_id = ${input.ruleId}
        RETURNING id, version`);
      const row = (ins.rows ?? ins)[0];
      return {
        id: String(row.id),
        version: Number(row.version),
        action,
        changedFields: diff ? Object.keys(diff) : [],
      };
    });
    // A rule a person just created, enabled or re-pointed is replayed over the
    // past, unasked (server/ruleRetro.ts). Loaded on use: that module reaches
    // the engine, and the engine imports this one.
    if (recorded) {
      try {
        const { retroReasonFor, queueRuleRetro } = await import("./ruleRetro");
        const reason = retroReasonFor(recorded.action, actorType, recorded.changedFields, (input.rule as any)?.isEnabled);
        if (reason) queueRuleRetro(input.tenantId, input.ruleId, reason);
      } catch { /* a replay that cannot be queued must not fail the edit */ }
    }
    return recorded;
  } catch (e: any) {
    log.error(`could not record version for rule ${input.ruleId} (${input.action}): ${e?.message ?? String(e)}`);
    return null;
  }
}

/**
 * Bulk initial versions (the Sigma importer inserts in chunks of 500). One
 * INSERT per chunk; every rule gets version 1 with no diff. Best effort like
 * recordRuleVersion.
 */
export async function recordInitialVersions(
  tenantId: string,
  rules: Array<Record<string, unknown> & { id: string }>,
  action: RuleVersionAction,
  actor: RuleVersionActor,
  note?: string | null,
): Promise<number> {
  if (rules.length === 0) return 0;
  try {
    await ensureRuleVersionsTable();
    const actorType: RuleVersionActorType = actor?.type ?? "system";
    const actorId = actor?.id ? String(actor.id).slice(0, 200) : null;
    const actorLabel = actor?.label ? String(actor.label).slice(0, 200) : null;
    const n = note ? String(note).slice(0, MAX_NOTE_CHARS) : null;
    const rows = rules.map((r) => ({ id: r.id, snap: JSON.stringify(snapshotRule(r)) }))
      .filter((r) => r.snap.length <= MAX_SNAPSHOT_BYTES);
    let written = 0;
    for (let i = 0; i < rows.length; i += 200) {
      const chunk = rows.slice(i, i + 200);
      const payload = JSON.stringify(chunk.map((c) => ({ rule_id: c.id, snapshot: JSON.parse(c.snap) })));
      const res: any = await db.execute(sql`
        INSERT INTO correlation_rule_versions
          (tenant_id, rule_id, version, action, snapshot, diff, actor_type, actor_id, actor_label, note)
        SELECT ${tenantId}, j.rule_id,
               COALESCE((SELECT MAX(v.version) FROM correlation_rule_versions v WHERE v.rule_id = j.rule_id), 0) + 1,
               ${action}, j.snapshot, NULL, ${actorType}, ${actorId}, ${actorLabel}, ${n}
        FROM jsonb_to_recordset(${payload}::jsonb) AS j(rule_id varchar, snapshot jsonb)
        ON CONFLICT (rule_id, version) DO NOTHING`);
      written += Number(res?.rowCount ?? 0);
    }
    return written;
  } catch (e: any) {
    log.error(`could not record ${rules.length} initial versions (${action}): ${e?.message ?? String(e)}`);
    return 0;
  }
}

export interface RuleVersionRow {
  id: string;
  ruleId: string;
  version: number;
  action: RuleVersionAction;
  changedFields: string[];
  diff: Record<string, RuleFieldDiff> | null;
  actorType: RuleVersionActorType;
  actorId: string | null;
  actorLabel: string | null;
  note: string | null;
  createdAt: string;
  snapshot?: RuleSnapshot;
}

export async function listRuleVersions(
  tenantId: string,
  ruleId: string,
  opts: { limit?: number; offset?: number; includeSnapshot?: boolean } = {},
): Promise<{ versions: RuleVersionRow[]; total: number }> {
  await ensureRuleVersionsTable();
  const limit = Math.min(Math.max(opts.limit ?? 50, 1), 200);
  const offset = Math.max(opts.offset ?? 0, 0);
  const totalRes: any = await db.execute(sql`
    SELECT count(*)::int AS total FROM correlation_rule_versions
    WHERE tenant_id = ${tenantId} AND rule_id = ${ruleId}`);
  const total = Number((totalRes.rows ?? totalRes)[0]?.total ?? 0);
  const res: any = await db.execute(sql`
    SELECT id, rule_id, version, action, diff, actor_type, actor_id, actor_label, note,
           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS created_at
           ${opts.includeSnapshot ? sql`, snapshot` : sql``}
    FROM correlation_rule_versions
    WHERE tenant_id = ${tenantId} AND rule_id = ${ruleId}
    ORDER BY version DESC
    LIMIT ${limit} OFFSET ${offset}`);
  const versions = (res.rows ?? res).map((r: any) => ({
    id: String(r.id),
    ruleId: String(r.rule_id),
    version: Number(r.version),
    action: r.action as RuleVersionAction,
    changedFields: r.diff && typeof r.diff === "object" ? Object.keys(r.diff) : [],
    diff: r.diff ?? null,
    actorType: r.actor_type as RuleVersionActorType,
    actorId: r.actor_id ?? null,
    actorLabel: r.actor_label ?? null,
    note: r.note ?? null,
    createdAt: String(r.created_at),
    ...(opts.includeSnapshot ? { snapshot: r.snapshot } : {}),
  }));
  return { versions, total };
}

export async function getRuleVersion(tenantId: string, ruleId: string, version: number): Promise<RuleVersionRow | null> {
  await ensureRuleVersionsTable();
  const res: any = await db.execute(sql`
    SELECT id, rule_id, version, action, snapshot, diff, actor_type, actor_id, actor_label, note,
           to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS created_at
    FROM correlation_rule_versions
    WHERE tenant_id = ${tenantId} AND rule_id = ${ruleId} AND version = ${version}
    LIMIT 1`);
  const r = (res.rows ?? res)[0];
  if (!r) return null;
  return {
    id: String(r.id),
    ruleId: String(r.rule_id),
    version: Number(r.version),
    action: r.action,
    changedFields: r.diff && typeof r.diff === "object" ? Object.keys(r.diff) : [],
    diff: r.diff ?? null,
    actorType: r.actor_type,
    actorId: r.actor_id ?? null,
    actorLabel: r.actor_label ?? null,
    note: r.note ?? null,
    createdAt: String(r.created_at),
    snapshot: r.snapshot,
  };
}

/** The actor for a request: a person, or the API key that acted for one. */
export function actorFromRequest(req: any): RuleVersionActor {
  const u = req?.user;
  if (req?.apiKey || req?.apiKeyId || req?.authMethod === "api_key") {
    return { type: "api_key", id: String(req.apiKeyId ?? req.apiKey?.id ?? "").slice(0, 200) || null, label: req.apiKey?.name ?? null };
  }
  if (u?.id) return { type: "user", id: String(u.id), label: u.email ?? null };
  return { type: "system", id: null, label: null };
}
