/**
 * ExSIEM audit-trail tamper-evidence.
 *
 * `security_audit_events` is the queryable record an auditor actually asks
 * about — user/role/tenant deletion, MFA disable, retention purge, data export.
 * It was an ordinary table. Anyone reaching the database directly (a stolen DSN,
 * a carelessly-restored backup, a compromised DBA account, an attacker who has
 * already escalated) could edit or delete the rows describing what they did, and
 * nothing anywhere would show it. That is the gap between "we log admin actions"
 * and "we can prove what happened" — NIST AU-9, PCI DSS 10.5.
 *
 * WHY A ROW CHAIN ALONE IS NOT ENOUGH. Hashing each row over its predecessor
 * detects a careless edit, but an attacker who can rewrite one row can recompute
 * every hash after it: the chain needs no key. So the chain is anchored by
 * periodic CHECKPOINTS carrying an HMAC over the chain root, keyed by material
 * that lives in the application environment and NOT in the database. Database
 * write access alone is then insufficient to forge a consistent history — the
 * same lesson forensicExporter.ts already records in its own signing comment.
 *
 * WHAT THIS DETECTS, once a range is sealed:
 *   - modifying any sealed row            → chain root diverges
 *   - deleting any sealed row             → row count and root diverge
 *   - back-dating a row into a sealed range → root diverges
 *   - deleting or reordering a checkpoint  → prev_hash linkage breaks
 *   - forging a checkpoint                 → signature fails (needs the key)
 *
 * WHAT IT DOES NOT COVER, stated plainly: rows written since the last checkpoint
 * are not yet sealed and can still be altered undetectably. That window is
 * inherent to out-of-band sealing (AWS CloudTrail digest files have the same
 * property) and is bounded by AUDIT_SEAL_INTERVAL_MS. Sealing is deliberately
 * NOT done per-insert: that would serialize every audit write across all workers
 * and nodes, putting a lock on the very path that records security events.
 *
 * #StumpIndustriesLLC;)
 */

import crypto from "crypto";
import { sql } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";

const log = createChildLogger("audit-seal");

/** Domain-separated genesis so an audit chain root can never be replayed as a
 *  forensic-bundle chain root (or vice versa). */
const GENESIS = crypto.createHash("sha256").update("EXSIEM-AUDIT-CHAIN-GENESIS").digest("hex");

const _rawSignKey = process.env.FIELD_ENCRYPTION_KEY ?? process.env.SESSION_SECRET;
/** The anchor. Absent → sealing is disabled rather than silently unsigned: an
 *  unsigned checkpoint is worse than none, because it looks like protection. */
const SIGN_KEY: string | null = _rawSignKey && _rawSignKey.length > 0 ? _rawSignKey : null;

const SEAL_INTERVAL_MS = Math.max(
  60_000,
  parseInt(process.env.AUDIT_SEAL_INTERVAL_MS ?? "300000", 10) || 300_000,
);
/** Rows sealed per checkpoint. Bounds memory and keeps a checkpoint verifiable
 *  in one pass without holding the whole table. */
const MAX_ROWS_PER_CHECKPOINT = Math.max(
  100,
  parseInt(process.env.AUDIT_SEAL_MAX_ROWS ?? "10000", 10) || 10_000,
);

let sealTimer: NodeJS.Timeout | null = null;
let sealing = false;

/** Fixed, UTC, microsecond-precision rendering, produced by Postgres itself so
 *  neither the driver's type parsers nor the column's tz-ness can change it. */
const TS_FMT = 'YYYY-MM-DD"T"HH24:MI:SS.US';

function sha256(s: string): string {
  return crypto.createHash("sha256").update(s, "utf8").digest("hex");
}

function hmac(s: string): string {
  return crypto.createHmac("sha256", SIGN_KEY as string).update(s, "utf8").digest("base64");
}

/** Whether tamper-evidence is actually in force. */
export function auditSealEnabled(): boolean {
  return SIGN_KEY !== null;
}

/**
 * Canonical serialization of one audit row.
 *
 * Every field an auditor would rely on is included: flipping `outcome` from
 * failure to success, re-attributing an action to a different user, or blanking
 * the description must all change the hash. Field order is fixed here rather
 * than taken from the row object, so a driver that reorders keys cannot silently
 * change the digest and make an untampered log look tampered.
 */
export function canonicalizeAuditRow(r: Record<string, any>): string {
    // created_at_txt is rendered BY POSTGRES in a fixed format (see TS_FMT). It is
  // deliberately not derived from the driver's own value: this column comes back
  // as a string here and as a Date elsewhere depending on type parsers, and the
  // timestamptz form even carries a "+00" suffix the plain timestamp form lacks.
  // Signing over a driver-dependent rendering makes an untampered log fail
  // verification, which is the one failure mode a tamper alarm must never have.
  const at = String(r.created_at_txt ?? "");
  const details = r.details == null
    ? ""
    : (typeof r.details === "string" ? r.details : JSON.stringify(r.details));
  return [
    r.id, at, r.event_type, r.severity, r.source, r.description ?? "",
    details, r.user_id ?? "", r.tenant_id ?? "", r.ip_address ?? "",
    r.user_agent ?? "", r.resource_type ?? "", r.resource_id ?? "", r.outcome ?? "",
  ].map((v) => String(v ?? "").replace(/\x1f/g, " ")).join("\x1f");
}

/** Fold a set of rows into one chain root, oldest first. */
export function chainRoot(rows: Record<string, any>[]): string {
  let h = GENESIS;
  for (const r of rows) h = sha256(h + "\x1e" + canonicalizeAuditRow(r));
  return h;
}

/** The bytes a checkpoint signature commits to. */
function checkpointPayload(c: {
  seq: number | string; from_created_at: string; to_created_at: string;
  row_count: number; chain_root: string; prev_hash: string;
}): string {
  return [
    "EXSIEM-AUDIT-CHECKPOINT-v1", String(c.seq), c.from_created_at, c.to_created_at,
    String(c.row_count), c.chain_root, c.prev_hash,
  ].join("\x1f");
}

/**
 * Seal every audit row written since the last checkpoint.
 *
 * Returns the checkpoint written, or null when there was nothing new to seal.
 * Safe to call concurrently — a second caller returns immediately rather than
 * racing the watermark and producing two checkpoints over an overlapping range.
 */
export async function sealAuditLog(): Promise<{ seq: number; rowCount: number; chainRoot: string } | null> {
  if (!SIGN_KEY) return null;
  if (sealing) return null;
  sealing = true;
  try {
    const lastRes: any = await db.execute(sql`
      SELECT seq, to_char(to_created_at, ${TS_FMT}) AS to_txt, signature
      FROM audit_checkpoints ORDER BY seq DESC LIMIT 1
    `);
    const last = (lastRes.rows ?? lastRes)[0];
    const nextSeq = last ? Number(last.seq) + 1 : 1;
    const prevHash = last ? sha256(String(last.signature)) : GENESIS;
    // Strictly after the previous watermark, so no row is sealed twice and none
    // is skipped. Ties on created_at are broken by id, matching the read order.
    const since = last ? String(last.to_txt) : "1970-01-01T00:00:00.000000";

    const rowsRes: any = await db.execute(sql`
      SELECT id, to_char(created_at, ${TS_FMT}) AS created_at_txt,
             event_type, severity, source, description, details,
             user_id, tenant_id, ip_address, user_agent, resource_type, resource_id, outcome
      FROM security_audit_events
      WHERE created_at > ${since}::timestamp
      ORDER BY created_at ASC, id ASC
      LIMIT ${MAX_ROWS_PER_CHECKPOINT}
    `);
    const rows: any[] = rowsRes.rows ?? rowsRes;
    if (rows.length === 0) return null;

    const root = chainRoot(rows);
    const from = String(rows[0].created_at_txt);
    const to = String(rows[rows.length - 1].created_at_txt);
    const signature = hmac(checkpointPayload({
      seq: nextSeq, from_created_at: from, to_created_at: to,
      row_count: rows.length, chain_root: root, prev_hash: prevHash,
    }));

    await db.execute(sql`
      INSERT INTO audit_checkpoints (seq, from_created_at, to_created_at, row_count, chain_root, prev_hash, signature)
      VALUES (${nextSeq}, ${from}::timestamp, ${to}::timestamp, ${rows.length}, ${root}, ${prevHash}, ${signature})
    `);
    log.info(`Sealed audit checkpoint #${nextSeq}: ${rows.length} events (${from} → ${to})`);
    return { seq: nextSeq, rowCount: rows.length, chainRoot: root };
  } catch (e: any) {
    log.error(`Audit seal failed: ${e?.message ?? String(e)}`);
    return null;
  } finally {
    sealing = false;
  }
}

export interface AuditVerification {
  ok: boolean;
  enabled: boolean;
  checkpoints: number;
  eventsVerified: number;
  /** First divergence found, in checkpoint order. Empty when ok. */
  failures: { seq: number; reason: string }[];
}

/**
 * Re-derive every checkpoint from the rows still in the table and compare.
 *
 * Reports EVERY divergence rather than stopping at the first: an operator
 * responding to tampering needs the blast radius, not just the earliest symptom.
 */
export async function verifyAuditLog(): Promise<AuditVerification> {
  const out: AuditVerification = { ok: true, enabled: !!SIGN_KEY, checkpoints: 0, eventsVerified: 0, failures: [] };
  if (!SIGN_KEY) return out;

  const cpRes: any = await db.execute(sql`
    SELECT seq, to_char(from_created_at, ${TS_FMT}) AS from_txt,
           to_char(to_created_at, ${TS_FMT}) AS to_txt,
           row_count, chain_root, prev_hash, signature
    FROM audit_checkpoints ORDER BY seq ASC
  `);
  const checkpoints: any[] = cpRes.rows ?? cpRes;
  out.checkpoints = checkpoints.length;

  let expectedPrev = GENESIS;
  let expectedSeq = 1;
  for (const c of checkpoints) {
    const seq = Number(c.seq);
    const from = String(c.from_txt);
    const to = String(c.to_txt);
    const fail = (reason: string) => { out.ok = false; out.failures.push({ seq, reason }); };

    // 1. The signature. Checked FIRST and independently: without the key an
    //    attacker cannot produce this, so a valid signature is what makes the
    //    remaining comparisons meaningful rather than self-consistent forgery.
    const expectedSig = hmac(checkpointPayload({
      seq, from_created_at: from, to_created_at: to,
      row_count: Number(c.row_count), chain_root: String(c.chain_root), prev_hash: String(c.prev_hash),
    }));
    const a = Buffer.from(expectedSig);
    const b = Buffer.from(String(c.signature));
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      fail("checkpoint signature invalid — the checkpoint was forged or altered");
    }

    // 2. Linkage: a removed or reordered checkpoint breaks the next one's prev_hash.
    if (String(c.prev_hash) !== expectedPrev) {
      fail("checkpoint chain broken — a preceding checkpoint was removed, reordered, or altered");
    }
    if (seq !== expectedSeq) {
      fail(`checkpoint sequence gap — expected #${expectedSeq}, found #${seq}`);
    }

    // 3. The rows themselves, re-read and re-hashed.
    const rowsRes: any = await db.execute(sql`
      SELECT id, to_char(created_at, ${TS_FMT}) AS created_at_txt,
             event_type, severity, source, description, details,
             user_id, tenant_id, ip_address, user_agent, resource_type, resource_id, outcome
      FROM security_audit_events
      WHERE created_at >= ${from}::timestamp AND created_at <= ${to}::timestamp
      ORDER BY created_at ASC, id ASC
    `);
    const rows: any[] = rowsRes.rows ?? rowsRes;
    if (rows.length !== Number(c.row_count)) {
      fail(`sealed range holds ${rows.length} events but the checkpoint sealed ${c.row_count} — events were deleted or inserted`);
    } else if (chainRoot(rows) !== String(c.chain_root)) {
      fail("sealed events no longer hash to the sealed root — at least one event was modified");
    }
    out.eventsVerified += rows.length;

    expectedPrev = sha256(String(c.signature));
    expectedSeq = seq + 1;
  }
  return out;
}

/** Start periodic sealing. Caller gates this to ONE worker (leader). */
export function startAuditSealer(): void {
  if (sealTimer) return;
  if (!SIGN_KEY) {
    log.warn("Audit tamper-evidence DISABLED — neither FIELD_ENCRYPTION_KEY nor SESSION_SECRET is set, so checkpoints could not be signed.");
    return;
  }
  sealTimer = setInterval(() => { void sealAuditLog(); }, SEAL_INTERVAL_MS);
  sealTimer.unref();
  log.info(`Audit tamper-evidence active — sealing every ${Math.round(SEAL_INTERVAL_MS / 1000)}s`);
}

export function stopAuditSealer(): void {
  if (sealTimer) { clearInterval(sealTimer); sealTimer = null; }
}
