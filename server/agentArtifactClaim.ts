/**
 * One collected artifact per collect action, and only while the action is live.
 *
 * POST /api/agents/artifacts checked that the action belonged to the agent and
 * was a collect_file / collect_diagnostics — not that it was still in flight,
 * nor that it had not already been answered. So an agent (or anything holding
 * its key) could replay the same actionId and push an unlimited number of
 * files, each up to the artifact cap, onto the manager's disk, long after the
 * action had completed or expired.
 *
 * The upload now CLAIMS the action first: in one transaction, with the action
 * row locked, it checks the action is pending/sent/acknowledged and has no
 * collected artifact yet, and inserts that artifact's row as `receiving`. A
 * second upload — concurrent or later — finds the row and is refused 409. The
 * row becomes `stored` when the bytes are kept; if they are not (too large, a
 * checksum mismatch, an error) the claim is released so the agent can retry.
 */
import { sql } from "drizzle-orm";
import { db } from "./db";

const IN_FLIGHT = ["pending", "sent", "acknowledged"];

export type ArtifactClaim =
  | { ok: true; rowId: string }
  | { ok: false; status: number; message: string };

export async function claimArtifactUpload(args: {
  actionId: string; tenantId: string; agentId: string; kind: "file" | "diagnostics";
  filename: string; sourcePath: string | null; reason: string | null; requestedBy: string | null;
}): Promise<ArtifactClaim> {
  return db.transaction(async (tx: any) => {
    const locked: any = await tx.execute(sql`SELECT status FROM agent_actions WHERE id = ${args.actionId} FOR UPDATE`);
    const status = String(((locked.rows ?? locked)[0] ?? {}).status ?? "");
    if (!IN_FLIGHT.includes(status)) {
      return { ok: false as const, status: 409, message: `Action is ${status || "gone"}, not in flight — an artifact is accepted only while its action is pending or dispatched` };
    }
    const prior: any = await tx.execute(sql`
      SELECT id, status FROM agent_artifacts WHERE action_id = ${args.actionId} AND kind IN ('file', 'diagnostics') LIMIT 1`);
    const p = (prior.rows ?? prior)[0];
    if (p) return { ok: false as const, status: 409, message: `This action's artifact was already ${p.status === "receiving" ? "being received" : "received"} (${p.id}); one upload per action` };
    const ins: any = await tx.execute(sql`
      INSERT INTO agent_artifacts (tenant_id, agent_id, action_id, kind, source_path, filename, size_bytes, status, reason, requested_by)
      VALUES (${args.tenantId}, ${args.agentId}, ${args.actionId}, ${args.kind}, ${args.sourcePath}, ${args.filename}, 0, 'receiving', ${args.reason}, ${args.requestedBy})
      RETURNING id`);
    return { ok: true as const, rowId: String((ins.rows ?? ins)[0].id) };
  });
}

/** The bytes are kept: the claim becomes the stored artifact. */
export async function completeArtifactUpload(rowId: string, v: { sizeBytes: number; sha256: string; storagePath: string }): Promise<void> {
  await db.execute(sql`
    UPDATE agent_artifacts SET status = 'stored', size_bytes = ${v.sizeBytes}, sha256 = ${v.sha256}, storage_path = ${v.storagePath}
    WHERE id = ${rowId}`);
}

/** Nothing was kept: give the action back so the agent can upload again. */
export async function releaseArtifactUpload(rowId: string): Promise<void> {
  await db.execute(sql`DELETE FROM agent_artifacts WHERE id = ${rowId} AND status = 'receiving'`);
}
