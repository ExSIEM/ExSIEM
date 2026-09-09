/**
 * SOAR playbook version history — full snapshots for diff and revert.
 *
 * A snapshot (playbook fields + steps) is written AFTER every meaningful
 * mutation: create, playbook-field edit, step edits, AI generation, AI
 * refinement, and revert itself. Step actionConfigs are stored exactly as
 * persisted — secrets stay ENCRYPTED inside the snapshot, so listing or
 * reverting never round-trips plaintext credentials.
 *
 * Revert restores the chosen snapshot verbatim (a deliberate human action)
 * and then records the result as a new version with changeSource "revert" —
 * history is append-only; reverting never rewrites it.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { soarPlaybooks, soarPlaybookSteps, soarPlaybookVersions } from "@shared/schema";
import { eq, and, asc, desc, lt, sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("soar-versions");

const MAX_VERSIONS_PER_PLAYBOOK = 50;

// The playbook columns worth versioning (identity/counters/timestamps stay out
// so a revert never clobbers execution statistics or ownership).
const VERSIONED_PLAYBOOK_FIELDS = [
  "name", "description", "category", "triggerType", "triggerConditions",
  "isEnabled", "isTemplate", "priority", "estimatedDuration",
  "requiresApproval", "approvalTimeoutMinutes", "maxConcurrentExecutions",
  "cooldownMinutes", "tags", "icon",
] as const;

const VERSIONED_STEP_FIELDS = [
  "stepOrder", "name", "description", "actionType", "actionConfig",
  "onSuccess", "onFailure", "retryCount", "retryDelaySeconds",
  "timeoutSeconds", "isParallel", "conditionLogic", "positionX", "positionY",
] as const;

export type PlaybookChangeSource = "create" | "edit" | "steps_edit" | "ai_generate" | "ai_refine" | "revert";

function pick<T extends Record<string, any>>(obj: T, keys: readonly string[]): Record<string, any> {
  const out: Record<string, any> = {};
  for (const k of keys) if (obj[k] !== undefined) out[k] = obj[k];
  return out;
}

/**
 * Record the CURRENT state of a playbook as its next version. Fire-and-forget
 * safe: failures are logged, never thrown — versioning must not break the
 * mutation it documents.
 */
export async function snapshotPlaybookVersion(
  playbookId: string,
  changeSource: PlaybookChangeSource,
  userId?: string | null,
): Promise<number | null> {
  try {
    const [pb] = await db.select().from(soarPlaybooks).where(eq(soarPlaybooks.id, playbookId)).limit(1);
    if (!pb) return null;
    const steps = await db.select().from(soarPlaybookSteps)
      .where(eq(soarPlaybookSteps.playbookId, playbookId))
      .orderBy(asc(soarPlaybookSteps.stepOrder));

    // MAX+1 then INSERT raced (UI save + step reorder fire two snapshots) and
    // produced duplicate version numbers; revert then picked an arbitrary one.
    // The read and the insert share one transaction under a per-playbook lock.
    const version = await db.transaction(async (tx: any) => {
      await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext(${playbookId}))`);
      const [{ max }] = (await tx.execute(sql`
        SELECT COALESCE(MAX(version), 0) AS max FROM soar_playbook_versions WHERE playbook_id = ${playbookId}
      `)).rows as Array<{ max: number }>;
      const v = Number(max) + 1;
      await tx.insert(soarPlaybookVersions).values({
        playbookId,
        version: v,
        changeSource,
        snapshot: {
          playbook: pick(pb as any, VERSIONED_PLAYBOOK_FIELDS),
          steps: steps.map((s: any) => pick(s, VERSIONED_STEP_FIELDS)),
        },
        createdBy: userId ?? null,
      } as any);
      return v;
    });

    // Prune beyond the cap — oldest first.
    await db.delete(soarPlaybookVersions).where(and(
      eq(soarPlaybookVersions.playbookId, playbookId),
      lt(soarPlaybookVersions.version, version - MAX_VERSIONS_PER_PLAYBOOK + 1),
    ));

    return version;
  } catch (err: any) {
    log.warn(`snapshot failed for playbook ${playbookId}: ${err?.message ?? String(err)}`);
    return null;
  }
}

export async function listPlaybookVersions(playbookId: string): Promise<Array<{
  version: number; changeSource: string; createdBy: string | null; createdAt: Date | null;
  name: string; stepCount: number; isEnabled: boolean;
}>> {
  const rows = await db.select().from(soarPlaybookVersions)
    .where(eq(soarPlaybookVersions.playbookId, playbookId))
    .orderBy(desc(soarPlaybookVersions.version))
    .limit(MAX_VERSIONS_PER_PLAYBOOK);
  return rows.map((r: any) => ({
    version: r.version,
    changeSource: r.changeSource,
    createdBy: r.createdBy,
    createdAt: r.createdAt,
    name: r.snapshot?.playbook?.name ?? "",
    stepCount: Array.isArray(r.snapshot?.steps) ? r.snapshot.steps.length : 0,
    isEnabled: r.snapshot?.playbook?.isEnabled === true,
  }));
}

export async function getPlaybookVersion(playbookId: string, version: number): Promise<any | null> {
  const [row] = await db.select().from(soarPlaybookVersions)
    .where(and(eq(soarPlaybookVersions.playbookId, playbookId), eq(soarPlaybookVersions.version, version)))
    .limit(1);
  return row ?? null;
}

/**
 * Restore a snapshot verbatim (fields + steps; encrypted configs restored
 * as-is), then record the restored state as a NEW version. Returns the new
 * version number, or null when the requested version doesn't exist.
 */
export async function revertPlaybookToVersion(
  playbookId: string,
  version: number,
  userId?: string | null,
): Promise<number | null> {
  const row = await getPlaybookVersion(playbookId, version);
  if (!row) return null;
  const snap = (row as any).snapshot as { playbook: Record<string, any>; steps: Array<Record<string, any>> };

  await db.update(soarPlaybooks)
    .set({ ...pick(snap.playbook ?? {}, VERSIONED_PLAYBOOK_FIELDS), lastModifiedBy: userId ?? null, updatedAt: new Date() } as any)
    .where(eq(soarPlaybooks.id, playbookId));

  await db.delete(soarPlaybookSteps).where(eq(soarPlaybookSteps.playbookId, playbookId));
  const steps = Array.isArray(snap.steps) ? snap.steps : [];
  if (steps.length > 0) {
    await db.insert(soarPlaybookSteps).values(
      steps.map((s, i) => ({ ...pick(s, VERSIONED_STEP_FIELDS), stepOrder: s.stepOrder ?? i + 1, playbookId } as any)),
    );
  }

  return snapshotPlaybookVersion(playbookId, "revert", userId);
}
