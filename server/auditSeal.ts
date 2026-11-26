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
 * WHAT A CHECKPOINT COMMITS TO. The SET of rows it sealed — each carrying
 * `security_audit_events.sealed_seq = <that checkpoint's seq>` — and not the
 * (created_at, id) interval those rows happen to span.
 *
 * That distinction is the whole of format v3, and it exists because `created_at`
 * defaults to `NOW()`, which in PostgreSQL is TRANSACTION-START time. A
 * transaction opening at t0 and committing at t2 writes a row stamped t0 that
 * first becomes visible at t2; a seal running at t1 in between cannot see it,
 * puts its upper bound past t0, and the row lands INSIDE an already-sealed
 * interval the moment it commits. Re-reading the interval then found one row
 * more than the checkpoint sealed and reported "events were deleted or
 * inserted" on a completely honest trail — and the transactions that stay open
 * longest are precisely the ones writing the highest-value audit events, a
 * retention purge or a bulk tenant deletion. SETTLE_MS bounds that window; it
 * cannot close it. Reading the sealed SET instead makes the late row what it
 * actually is: an unsealed row, which the next checkpoint seals.
 *
 * WHAT THIS DETECTS, once a set is sealed:
 *   - modifying any sealed row            → chain root diverges
 *   - deleting any sealed row             → row count and root diverge
 *   - clearing or re-pointing sealed_seq  → the same, it drops the row from
 *                                           the set the checkpoint committed to
 *   - back-dating a row into a sealed range → it is stamped before the oldest
 *                                           transaction open at seal time (below)
 *   - deleting or reordering a checkpoint  → prev_hash linkage breaks
 *   - forging a checkpoint                 → signature fails (needs the key)
 *
 * TELLING A SLOW TRANSACTION FROM A FORGERY. Committing to a set rather than an
 * interval would, on its own, have retired the one detection that mattered
 * there: a row back-dated INTO a sealed range stops being a count divergence.
 *
 * v3 tried to recover it from `xmin`, reasoning that an honest late arrival was
 * written by a transaction that had already started before the seal and a
 * forgery by one that started after, and that xmin — assigned by PostgreSQL,
 * not by the INSERT — is the one thing about a row the writer cannot choose.
 * The second half is true. The first is NOT: PostgreSQL assigns a transaction
 * its xid when it first WRITES, not when it begins. An ordinary request opens a
 * transaction, reads, and writes its audit event last, so it carries a
 * created_at from before the seal (created_at defaults to NOW(), which is
 * transaction-START time) and an xmin from after it. v3 called that honest row
 * a forgery, and a clean, non-empty trail on a busy system failed verification.
 * Two consecutive external validations saw it: the second measured it as one
 * 409 on a chain nobody had touched.
 *
 * So xmin cannot answer the question, and nothing else in the row can either —
 * an attacker with database write access chooses every ordinary column. What
 * CAN answer it is a fact about the SERVER at seal time: which transactions
 * were open. A checkpoint records the oldest transaction still in flight when
 * it was cut. An honest late arrival must have been written by a transaction
 * that was already open then, so its created_at cannot precede that bound; a
 * row stamped before it was written into a window that had already closed. That
 * test never fires on a slow writer, however slow, and still catches a row
 * back-dated past every transaction that was running.
 *
 * WHEN THE BOUND IS ABSENT. Observing other backends needs pg_read_all_stats or
 * superuser; without it every other backend's xact_start reads NULL (measured),
 * which would make the bound the sealer's OWN transaction and turn every honest
 * late arrival into an alarm. A row-limited checkpoint has the same problem from
 * the other end: honest unsealed rows can remain inside its range. In both cases
 * the checkpoint records NULL and verification does not judge on this axis — it
 * REPORTS. A tamper alarm that cries wolf is worse than none, so an unprovable
 * case is always reported and never failed.
 *
 * The residual, stated rather than left to be discovered: an attacker who holds
 * a transaction OPEN ACROSS a seal can back-date through it, to no earlier than
 * that transaction's start. That costs them a transaction held open the whole
 * time and buys them one seal interval, not the history.
 *
 * WHAT IT DOES NOT COVER, stated plainly: rows written since the last checkpoint
 * are not yet sealed and can still be altered undetectably. That window is
 * inherent to out-of-band sealing (AWS CloudTrail digest files have the same
 * property) and is bounded by AUDIT_SEAL_INTERVAL_MS + AUDIT_SEAL_SETTLE_MS —
 * the settle lag widens it deliberately, because sealing right up to "now" is
 * unsound (see SETTLE_MS). Sealing is deliberately
 * NOT done per-insert: that would serialize every audit write across all workers
 * and nodes, putting a lock on the very path that records security events.
 *
 * #StumpIndustriesLLC;)
 */

import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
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
/**
 * Settle lag. Only rows at least this old are sealed.
 *
 * Without it, sealing up to "now" is unsound. Row order is (created_at, id), and
 * ids are random UUIDs — so a row inserted a moment LATER that ties the boundary
 * microsecond sorts EARLIER roughly half the time and lands INSIDE an already-
 * sealed range. Verification then finds more rows than the checkpoint sealed and
 * reports tampering on a completely honest trail. A tamper alarm that cries wolf
 * is worse than none: it trains the operator to ignore the one that matters.
 *
 * With the lag, every sealed range is closed to new arrivals: an ordinary
 * NOW()-stamped write is milliseconds old and cannot fall into a window that
 * ended a minute ago. A row that DOES appear inside a sealed range is therefore
 * genuinely back-dated — which is tampering, and is exactly what we want caught.
 *
 * The cost is that the unsealed tail is at least this long. That is the same
 * trade every out-of-band sealing scheme makes.
 */
const SETTLE_MS = Math.max(
  0,
  parseInt(process.env.AUDIT_SEAL_SETTLE_MS ?? "60000", 10) || 60_000,
);

/** Rows sealed per checkpoint. Bounds memory and keeps a checkpoint verifiable
 *  in one pass without holding the whole table. */
const MAX_ROWS_PER_CHECKPOINT = Math.max(
  100,
  parseInt(process.env.AUDIT_SEAL_MAX_ROWS ?? "10000", 10) || 10_000,
);

/**
 * Signature/verification format written by this build.
 *
 * 2 = interval commitment: verification re-read `(created_at, id) BETWEEN from
 *     AND to`. Checkpoints written before the upgrade carry this and are still
 *     verified that way — their rows have no `sealed_seq` and never will, so
 *     re-deriving them under v3 would report an alarm on history the upgrade
 *     cannot reconstruct.
 * 3 = row-set commitment: verification reads `sealed_seq = seq`. Its back-dating
 *     test read `xmin` and was UNSOUND (see the header) — a v3 checkpoint is
 *     still fully verified for modification, deletion and unmarking, but the
 *     back-dating axis it recorded is reported rather than failed, because it
 *     cannot tell an honest slow writer from a forgery.
 * 4 = row-set commitment plus the oldest transaction open at seal time, which
 *     can. Only a v4+ checkpoint fails verification for back-dating.
 * 5 = v4, with an INJECTIVE row serialization (OPS-06). v2–v4 replaced every
 *     unit separator inside a field with a space before joining on it, so
 *     "left right" and "left\x1fright" hashed identically — an edit between the
 *     two was invisible to the chain root. v5 escapes instead (see
 *     canonicalizeAuditRow); a row with neither \x1b nor \x1f in any field
 *     serializes to exactly the same bytes as before. Older checkpoints keep
 *     their own serialization when verified — evidence is never rewritten.
 *
 * The version string is part of the SIGNED payload, so a v2 signature can never
 * be replayed as a v3 one, and flipping `audit_checkpoints.format_version` in
 * the database cannot change how a checkpoint is verified — verification derives
 * the format from whichever signature validates, and trusts the column for
 * nothing.
 */
const CHECKPOINT_FORMAT = 5;

/** Versions this build can verify, newest first. Every one is tried against the
 *  signature; the one that validates says which semantics the checkpoint carries. */
const VERIFIABLE_FORMATS = [5, 4, 3, 2];

/** The first format whose row serialization is injective (OPS-06). */
const INJECTIVE_ROW_FORMAT = 5;

/** Cap on how many late arrivals a verification enumerates. Bounds a report an
 *  operator has to read; `lateArrivalsTruncated` says when it was hit. */
const MAX_LATE_ARRIVALS_REPORTED = 100;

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
/**
 * Can THIS role see other backends' transactions in pg_stat_activity?
 *
 * One text, two readers (EXSIEM-106-010). The sealer asks this inside its own
 * transaction, together with the snapshot xmax and the oldest open transaction,
 * so it cannot call the probe below — but it must not ask a DIFFERENT question
 * either. The answer decides whether a checkpoint records a back-dating bound at
 * all, so a test or a deployment check that re-implements it can drift from what
 * the sealer actually does.
 */
export const BACKEND_OBSERVABILITY_SQL =
  "(pg_has_role(current_user, 'pg_read_all_stats', 'MEMBER')"
  + " OR COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false))";

/**
 * Whether this deployment's audit trail can PROVE an honest late arrival.
 *
 * False means every checkpoint records no back-dating bound, so verification
 * reports rows stamped inside a sealed range rather than judging them — correct,
 * and weaker. `GRANT pg_read_all_stats TO <role>` turns it on; the seal's own
 * header says why, and docs/CONFIGURATION.md says it where an operator looks.
 */
export async function canObserveOtherBackends(): Promise<boolean> {
  const res: any = await db.execute(sql.raw(`SELECT ${BACKEND_OBSERVABILITY_SQL} AS ok`));
  return ((res.rows ?? res)[0] ?? {}).ok === true;
}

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
export function canonicalizeAuditRow(r: Record<string, any>, format: number = CHECKPOINT_FORMAT): string {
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
  ].map((v) => {
    const t = String(v ?? "");
    // v5+: escape, so distinct values stay distinct — \x1b doubles, \x1f
    // becomes \x1b followed by "f". Pre-v5 formats keep the lossy rewrite
    // their signatures were computed over.
    return format >= INJECTIVE_ROW_FORMAT
      ? t.replace(/\x1b/g, "\x1b\x1b").replace(/\x1f/g, "\x1bf")
      : t.replace(/\x1f/g, " ");
  }).join("\x1f");
}

/** Fold a set of rows into one chain root, oldest first, under `format`'s row serialization. */
export function chainRoot(rows: Record<string, any>[], format: number = CHECKPOINT_FORMAT): string {
  let h = GENESIS;
  for (const r of rows) h = sha256(h + "\x1e" + canonicalizeAuditRow(r, format));
  return h;
}

/**
 * The bytes a checkpoint signature commits to.
 *
 * v1 signed the range timestamps only, which let a row tying the boundary
 * microsecond drift in and out of a sealed range. v2 added the range ids. v3
 * changes no field — the chain root already commits to every sealed row's id —
 * but it declares a different MEANING for the same bytes: the checkpoint covers
 * the rows marked with its seq, not the rows now lying between its bounds. The
 * version token is part of the signed bytes precisely so those two meanings can
 * never be confused: a v2 signature cannot be replayed as a v3 one, and a
 * verifier can tell which semantics a checkpoint was written under by asking
 * which version's signature validates.
 */
function checkpointPayload(c: {
  seq: number | string; from_created_at: string; from_id: string;
  to_created_at: string; to_id: string;
  row_count: number; chain_root: string; prev_hash: string;
  seal_xid?: string | null; backdated_count?: number;
  oldest_open_xact?: string | null;
}, version: number): string {
  const body = [
    `EXSIEM-AUDIT-CHECKPOINT-v${version}`, String(c.seq),
    c.from_created_at, c.from_id, c.to_created_at, c.to_id,
    String(c.row_count), c.chain_root, c.prev_hash,
  ];
  // v3 added the seal horizon and the back-dated count. v4 keeps both bytes
  // exactly where they were — so a v3 checkpoint's signature still validates
  // unchanged — and appends the bound that actually decides the question. Every
  // one is SIGNED: moving the bound would let an attacker re-date their own
  // insert onto the honest side of it.
  if (version >= 3) body.push(String(c.seal_xid ?? ""), String(c.backdated_count ?? 0));
  if (version >= 4) body.push(String(c.oldest_open_xact ?? ""));
  return body.join("\x1f");
}

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_audit_seal = cycleWatch("audit-seal", { limitMs: LONG_CYCLE_LIMIT_MS });
/**
 * Seal every audit row written since the last checkpoint.
 *
 * Returns the checkpoint written, or null when there was nothing new to seal.
 *
 * ONE ATOMIC PROTOCOL, WHOEVER CALLS IT. This function has two callers that
 * share no in-process state: the leader's periodic timer, and the admin seal
 * route — which runs on whichever cluster worker or NODE received the request.
 * The `sealing` flag below only stops re-entry inside one process; the
 * protocol itself spans many statements (read the chain head → clear stale
 * marks → sample the horizon → read the rows → write checkpoint + marks), and
 * two callers interleaving across that span both read the same head, both
 * derive the same next seq, and both write — a duplicated seq, or a checkpoint
 * whose prev_hash points at a chain state that no longer exists. Verification
 * then reports "sequence gap" / "chain broken" on a trail nobody touched: a
 * false alarm from the exact control that must never cry wolf (V90-003 is this
 * failure class, observed against the periodic sealer).
 *
 * So the WHOLE protocol runs in one transaction holding
 * pg_advisory_xact_lock: concurrent callers serialize at the database, across
 * processes and nodes alike, and the chain head is only read AFTER the lock is
 * held — so what a seal links to is what is actually there when it commits.
 * The mark-count abort inside stays as the last line of defense; the lock is
 * what makes it unnecessary rather than load-bearing.
 */
export async function sealAuditLog(): Promise<{ seq: number; rowCount: number; chainRoot: string } | null> {
  if (!SIGN_KEY) return null;
  if (_watch_audit_seal.busy(sealing)) return null;
  sealing = true;
  // Test-only latency injection, held between reading the rows to seal and
  // writing the checkpoint — the exact span the advisory lock exists to
  // protect: a sealer that has already chosen its seq and its row set, about
  // to publish. Unset (the only production state) it costs nothing.
  // tests/audit-seal-concurrent-sealers uses it to hold one sealer inside that
  // window while another runs the whole protocol; without the lock that
  // deterministically forges a duplicate seq.
  const testStallMs = parseInt(process.env.AUDIT_SEAL_TEST_STALL_MS ?? "0", 10) || 0;
  try {
    return await db.transaction(async (tx: any) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext('exsiem:audit_seal'))`);
    const lastRes: any = await tx.execute(sql`
      SELECT seq, to_char(to_created_at, ${TS_FMT}) AS to_txt, to_id, signature
      FROM audit_checkpoints ORDER BY seq DESC LIMIT 1
    `);
    const last = (lastRes.rows ?? lastRes)[0];
    const nextSeq = last ? Number(last.seq) + 1 : 1;
    const prevHash = last ? sha256(String(last.signature)) : GENESIS;

    // Marks that no checkpoint can account for.
    //
    // Wiping audit_checkpoints — a restore from a backup taken before the last
    // seals, a test harness, an operator clearing the table — restarts seq at 1
    // while rows in the table still carry marks from the old chain. The new
    // checkpoint #1 would then verify against its own 20 rows PLUS whatever
    // still carried a stale 1, and report tampering on its very first pass.
    //
    // Only marks at or above the seq about to be written are cleared, and only
    // where no checkpoint claims them: a mark BELOW nextSeq whose checkpoint is
    // missing is evidence that a checkpoint was removed, which the prev_hash
    // linkage reports — silently re-sealing those rows would repair the trail's
    // account of its own deletion. The NOT EXISTS also makes this safe against a
    // second node that has just written the checkpoint this one was about to.
    const staleRes: any = await tx.execute(sql`
      UPDATE security_audit_events e SET sealed_seq = NULL
      WHERE e.sealed_seq >= ${nextSeq}
        AND NOT EXISTS (SELECT 1 FROM audit_checkpoints c WHERE c.seq = e.sealed_seq)
    `);
    const stale = staleRes?.rowCount ?? 0;
    // The id of the truncation record THIS transaction wrote, if any. It is
    // selected into the checkpoint by id below, outside the settle bound: inside
    // a transaction LOCALTIMESTAMP is frozen at transaction start, so a row this
    // same transaction writes afterwards can never satisfy
    // `created_at <= LOCALTIMESTAMP - settle` — and the settle lag exists to keep
    // OTHER writers' in-flight rows out, a concern a row we wrote ourselves does
    // not have. Before the protocol ran in one transaction the record went in on
    // a pooled connection and LOCALTIMESTAMP advanced per statement, which only
    // ever worked under a settle lag shorter than the round trip.
    let truncationRowId: string | null = null;
    if (stale > 0) {
      log.warn(`Cleared ${stale} audit row seal mark(s) at or above #${nextSeq} that no checkpoint accounts for — the checkpoint chain was truncated or restored. Those rows will be re-sealed.`);
      // Durable, not just a log line. Re-sealing is self-healing by design (a
      // restore must not be reported as tampering forever), which means someone
      // with DB write access can edit sealed rows, delete the trailing
      // checkpoints, and have the next seal chain cleanly onto the survivor.
      // The one thing that cannot be made to disappear is a record of the
      // truncation INSIDE the chain being re-sealed: this row is written in the
      // seal's own transaction, before the checkpoint, and is covered by it.
      // A failure here fails the seal (the transaction is aborted either way);
      // it is retried on the next interval rather than swallowed.
      const ins: any = await tx.execute(sql`
        INSERT INTO security_audit_events (event_type, severity, source, description, details, user_id, tenant_id, ip_address, user_agent, outcome)
        VALUES ('audit_chain_truncated', 'critical', 'audit-seal',
                ${`Audit checkpoint chain truncated or restored: ${stale} sealed row(s) at or above checkpoint #${nextSeq} had no checkpoint; they are being re-sealed under a new chain`},
                ${JSON.stringify({ staleRows: stale, nextSeq, lastSurvivingSeq: last ? Number(last.seq) : null })}::jsonb,
                'system', NULL, 'internal', 'audit-seal', 'success')
        RETURNING id
      `);
      truncationRowId = String((ins.rows ?? ins)[0]?.id ?? "") || null;
    }

    // The one place a watermark is still needed: rows covered by a PRE-UPGRADE
    // (v2) checkpoint have no sealed_seq and never will, so `sealed_seq IS NULL`
    // alone would re-seal the entire history a v2 checkpoint already covers.
    // Everything at or before the newest v2 checkpoint's bound belongs to the
    // interval-committed era and is excluded; everything after it is selected by
    // set membership alone. On a fresh install there is no such checkpoint and
    // this clause is absent entirely.
    const legacyRes: any = await tx.execute(sql`
      SELECT to_char(to_created_at, ${TS_FMT}) AS to_txt, to_id
      FROM audit_checkpoints WHERE format_version < 3
      ORDER BY seq DESC LIMIT 1
    `);
    const legacy = (legacyRes.rows ?? legacyRes)[0];

    // The transaction-id horizon, taken BEFORE the rows are read. Every row the
    // read can see was written by a transaction that started before this value;
    // every transaction that starts afterwards gets a larger id. That is what
    // separates "committed late" from "written into a window that was already
    // closed", and it is the one piece of evidence about a row that the writer
    // does not choose — PostgreSQL assigns xmin, not the INSERT.
    //
    // Taken before rather than after the read on purpose: a transaction starting
    // in between would be judged to have started AFTER the seal, which is the
    // direction that reports rather than the direction that misses.
    //
    // xid8 is 64-bit and never wraps; `age()` compares 32-bit xids, so the
    // horizon is stored reduced to that width — the same representation the row
    // xmins it will be compared against are in.
    //
    // Sampled together with the bound that actually decides back-dating: the
    // oldest transaction still OPEN right now. An honest late arrival must have
    // been written by a transaction already open at this moment, so its
    // created_at cannot precede this value; a row stamped before it was written
    // into a window that had already closed. Unlike xmin (see the header) this
    // does not depend on WHEN a transaction first wrote.
    //
    // can_observe_backends is load-bearing. Without pg_read_all_stats or
    // superuser, every other backend's xact_start reads NULL and min() collapses
    // to the sealer's OWN transaction — a bound so new that every honest late
    // arrival would fail verification. Measured on a plain app role: 7 backends
    // visible, 6 of them with every column but pid NULL. When the sealer cannot
    // see them it records no bound at all rather than a wrong one.
    const horizonRes: any = await tx.execute(sql`
      SELECT (pg_snapshot_xmax(pg_current_snapshot())::text::numeric % 4294967296)::bigint::text AS seal_xid,
             ${sql.raw(BACKEND_OBSERVABILITY_SQL)} AS can_observe_backends,
             to_char((SELECT min(xact_start) FROM pg_stat_activity WHERE xact_start IS NOT NULL), ${TS_FMT}) AS oldest_open_xact
    `);
    const horizon = (horizonRes.rows ?? horizonRes)[0] ?? {};
    const sealXid = String(horizon.seal_xid ?? "");
    const canObserveBackends = horizon.can_observe_backends === true;
    let oldestOpenXact: string | null =
      canObserveBackends && horizon.oldest_open_xact ? String(horizon.oldest_open_xact) : null;
    if (!canObserveBackends) {
      log.debug("Audit seal: cannot observe other backends (needs pg_read_all_stats or superuser) — this checkpoint records no back-dating bound, so verification will report rather than judge rows stamped inside its range.");
    }
    const legacyBound = legacy
      ? sql`AND (created_at, id) > (${String(legacy.to_txt)}::timestamp, ${String(legacy.to_id)}::varchar)`
      : sql``;

    // Selection is by SET MEMBERSHIP, not by a moving range bound. A row that
    // committed late — stamped inside a range already sealed — still has
    // sealed_seq NULL, so it is picked up here rather than skipped forever. That
    // was the second half of the same defect: under a range watermark the one
    // row verification complained about was also the one row left unprotected.
    const rowsRes: any = await tx.execute(sql`
      SELECT id, to_char(created_at, ${TS_FMT}) AS created_at_txt,
             event_type, severity, source, description, details,
             user_id, tenant_id, ip_address, user_agent, resource_type, resource_id, outcome
      FROM security_audit_events
      WHERE sealed_seq IS NULL
        AND (
          -- LOCALTIMESTAMP, not NOW(): created_at is a plain timestamp (no tz)
          -- written by DEFAULT NOW(), so both sides must sit on the same clock
          -- basis or the lag silently becomes a timezone offset.
          (created_at <= LOCALTIMESTAMP - (${SETTLE_MS} * INTERVAL '1 millisecond')
           ${legacyBound})
          -- …or the truncation record this very transaction wrote (see above).
          OR id = ${truncationRowId}
        )
      ORDER BY created_at ASC, id ASC
      LIMIT ${MAX_ROWS_PER_CHECKPOINT}
    `);
    const rows: any[] = rowsRes.rows ?? rowsRes;
    if (rows.length === 0) return null;
    // The window a concurrent sealer must not be allowed into: seq and row set
    // are chosen, nothing is written yet. See testStallMs above.
    if (testStallMs > 0) await new Promise((r) => setTimeout(r, testStallMs));

    // A row-limited checkpoint leaves honest unsealed rows INSIDE its own range —
    // they were eligible and merely did not fit. Judging back-dating against such
    // a range would report every one of them. Record no bound instead.
    if (rows.length >= MAX_ROWS_PER_CHECKPOINT) {
      oldestOpenXact = null;
      log.warn(`Audit checkpoint #${nextSeq} hit the ${MAX_ROWS_PER_CHECKPOINT}-row limit; it records no back-dating bound because eligible rows remain inside its range. The next checkpoint seals them.`);
    }

    // Which of the rows about to be sealed were written into a window an EARLIER
    // checkpoint had already closed — judged against that checkpoint's own
    // recorded bound, so the test is the same one verification applies.
    //
    // Only a checkpoint that HAS a bound can convict: `oldest_open_xact IS NOT
    // NULL` skips both the pre-v4 checkpoints (whose xmin-based judgement was
    // unsound) and any checkpoint that could not bound itself. A row stamped
    // before that bound cannot have come from a transaction that was open when
    // the window closed, so it was written afterwards.
    //
    // The count goes into the SIGNED payload rather than being recomputed later,
    // because the seal's own UPDATE below rewrites the row and a later reader
    // cannot re-derive which checkpoint was open when it arrived.
    const idsJson = JSON.stringify(rows.map((r) => String(r.id)));
    const backdatedRes: any = await tx.execute(sql`
      SELECT e.id, to_char(e.created_at, ${TS_FMT}) AS created_at_txt, c.seq AS sealed_window
      FROM security_audit_events e
      JOIN audit_checkpoints c
        ON c.oldest_open_xact IS NOT NULL
       AND (e.created_at, e.id) >= (c.from_created_at, c.from_id)
       AND (e.created_at, e.id) <= (c.to_created_at, c.to_id)
      WHERE e.id IN (SELECT jsonb_array_elements_text(${idsJson}::jsonb))
        AND e.created_at < c.oldest_open_xact
      ORDER BY e.created_at ASC, e.id ASC
    `);
    const backdated: any[] = backdatedRes.rows ?? backdatedRes;
    if (backdated.length > 0) {
      log.error(`Audit trail: ${backdated.length} event(s) are stamped before the oldest transaction that was open when an earlier checkpoint closed, and are being sealed now — they were written into a window that had already closed. ` +
        backdated.slice(0, 10).map((r) => `${r.id}@${r.created_at_txt} (inside checkpoint #${r.sealed_window})`).join(", "));
    }

    const root = chainRoot(rows);
    const from = String(rows[0].created_at_txt);
    const fromId = String(rows[0].id);
    const to = String(rows[rows.length - 1].created_at_txt);
    const toId = String(rows[rows.length - 1].id);
    const signature = hmac(checkpointPayload({
      seq: nextSeq, from_created_at: from, from_id: fromId,
      to_created_at: to, to_id: toId,
      row_count: rows.length, chain_root: root, prev_hash: prevHash, seal_xid: sealXid,
      backdated_count: backdated.length, oldest_open_xact: oldestOpenXact,
    }, CHECKPOINT_FORMAT));

    // The checkpoint and the marks it commits to are ONE write — the same
    // transaction that read the chain head and the rows, so the whole protocol
    // commits or vanishes together. Writing the checkpoint without the marks
    // would seal a set that verification reads as empty; writing the marks
    // without the checkpoint would remove those rows from every future
    // checkpoint's selection and leave them permanently unsealed.
    await tx.execute(sql`
      INSERT INTO audit_checkpoints (seq, from_created_at, from_id, to_created_at, to_id, row_count, chain_root, prev_hash, signature, format_version, seal_xid, backdated_count, oldest_open_xact)
      VALUES (${nextSeq}, ${from}::timestamp, ${fromId}, ${to}::timestamp, ${toId}, ${rows.length}, ${root}, ${prevHash}, ${signature}, ${CHECKPOINT_FORMAT}, ${sealXid}, ${backdated.length}, ${oldestOpenXact}::timestamp)
    `);
    // idsJson travels as ONE json parameter. Drizzle expands a bound JS array
    // into a parameter tuple, which ANY() cannot consume, and a
    // delimiter-joined string would depend on no id ever containing the
    // delimiter — the id column is a varchar, not necessarily a uuid.
    const upd: any = await tx.execute(sql`
      UPDATE security_audit_events SET sealed_seq = ${nextSeq}
      WHERE sealed_seq IS NULL
        AND id IN (SELECT jsonb_array_elements_text(${idsJson}::jsonb))
    `);
    const marked = upd?.rowCount ?? (upd?.rows?.length ?? -1);
    if (marked !== rows.length) {
      // Marking fewer rows than were hashed means something claimed one of
      // them between the read and the write. Abort rather than publish a
      // checkpoint whose sealed set does not match what it signed. With the
      // advisory lock above this should be unreachable; it stays as the last
      // line of defense, not the working mechanism.
      throw new Error(`sealed ${rows.length} rows but marked ${marked}`);
    }

    // Late arrivals are visible here for free: a row older than the previous
    // checkpoint's upper bound could only have become visible after that
    // checkpoint was written. Not an error — the ones that ARE are counted above
    // and reported separately — but an operator reading a verification report
    // that mentions late arrivals should be able to correlate it with something.
    if (last) {
      const lateCount = rows.filter((r) => String(r.created_at_txt) <= String(last.to_txt)).length - backdated.length;
      if (lateCount > 0) {
        log.warn(`Audit checkpoint #${nextSeq} sealed ${lateCount} row(s) stamped inside checkpoint #${last.seq}'s already-sealed range — transactions that outlived the seal.`);
      }
    }
    log.info(`Sealed audit checkpoint #${nextSeq}: ${rows.length} events (${from} → ${to})`);
    return { seq: nextSeq, rowCount: rows.length, chainRoot: root };
    });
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
  /** True when only the newest `maxCheckpoints` were re-derived (see verifyAuditLog). */
  partial: boolean;
  /** First checkpoint seq that was re-derived (the one before it is the trusted anchor). */
  verifiedFromSeq: number | null;
  /** First divergence found, in checkpoint order. Empty when ok. */
  failures: { seq: number; reason: string }[];
  /**
   * Rows stamped inside a sealed checkpoint's range that were NOT part of the
   * set it sealed — an honest transaction that outlived the seal, or a
   * back-dated write. Reported, never a failure: the two are indistinguishable
   * from the data alone, and a tamper alarm that cannot tell them apart trains
   * the operator to ignore it. `sealedBy` is the checkpoint that eventually
   * sealed the row, or null while it is still unsealed.
   */
  lateArrivals: {
    seq: number; id: string; createdAt: string; sealedBy: number | null;
    /**
     * How much the trail can actually say about this row.
     *
     * "in-flight-at-seal" — it is stamped at or after the oldest transaction
     *   that was open when the checkpoint was cut, so an ordinary slow writer
     *   accounts for it completely.
     * "unprovable" — the checkpoint recorded no bound (pre-v4, insufficient
     *   privilege to observe backends, or row-limited), so nothing here
     *   distinguishes a slow writer from a back-dated write. Reported, never
     *   failed: an alarm that cannot tell the two apart trains the operator to
     *   ignore the one that matters.
     */
    provenance: "in-flight-at-seal" | "unprovable";
  }[];
  /** True when more late arrivals exist than MAX_LATE_ARRIVALS_REPORTED. */
  lateArrivalsTruncated: boolean;
  /**
   * Late arrivals the trail cannot vouch for, across all checkpoints. Not a
   * failure — but an operator watching integrity should watch this number, and
   * a deployment that grants the sealer pg_read_all_stats drives it to zero for
   * every checkpoint written afterwards.
   */
  unprovableLateArrivals: number;
}

/**
 * Re-derive every checkpoint from the rows still in the table and compare.
 *
 * Reports EVERY divergence rather than stopping at the first: an operator
 * responding to tampering needs the blast radius, not just the earliest symptom.
 *
 * Which rows a checkpoint covers depends on the format it was SIGNED under, not
 * on what the database says it is: v3 reads the set marked with the checkpoint's
 * seq, v2 re-reads the (created_at, id) interval as it always did. A checkpoint
 * whose `format_version` column has been edited therefore verifies exactly as it
 * did before the edit — the column is a hint for the sealer and nothing else.
 */
/** Checkpoints re-derived by GET /api/admin/audit/verify unless `?full=true`. */
export const AUDIT_VERIFY_DEFAULT_CHECKPOINTS = 2000;

export async function verifyAuditLog(opts: { maxCheckpoints?: number } = {}): Promise<AuditVerification> {
  const out: AuditVerification = {
    ok: true, enabled: !!SIGN_KEY, checkpoints: 0, eventsVerified: 0,
    partial: false, verifiedFromSeq: null,
    failures: [], lateArrivals: [], lateArrivalsTruncated: false,
    unprovableLateArrivals: 0,
  };
  if (!SIGN_KEY) return out;

  // Bounded by default. The full pass loads every checkpoint and re-hashes every
  // row each of them sealed — at one seal per five minutes that is ~100k
  // checkpoints after a year, run inline in one HTTP request holding a pool
  // connection for minutes. A window of the newest N still proves everything
  // that matters about recent history: each checkpoint's signature is
  // re-checked against its rows, and the chain is anchored on the signature of
  // the checkpoint just before the window (prev_hash linkage), so the window
  // cannot be spliced onto a different past. The one thing a window cannot
  // detect is an edit to a row sealed BEFORE it — run ?full=true for that,
  // ideally as a scheduled job rather than on a dashboard refresh.
  const max = Number.isFinite(opts.maxCheckpoints) && (opts.maxCheckpoints as number) > 0
    ? Math.floor(opts.maxCheckpoints as number) : null;
  const cpRes: any = max === null
    ? await db.execute(sql`
        SELECT seq, to_char(from_created_at, ${TS_FMT}) AS from_txt, from_id,
               to_char(to_created_at, ${TS_FMT}) AS to_txt, to_id,
               row_count, chain_root, prev_hash, signature, format_version, seal_xid, backdated_count,
               to_char(oldest_open_xact, ${TS_FMT}) AS oldest_open_xact_txt
        FROM audit_checkpoints ORDER BY seq ASC
      `)
    : await db.execute(sql`
        SELECT * FROM (
          SELECT seq, to_char(from_created_at, ${TS_FMT}) AS from_txt, from_id,
                 to_char(to_created_at, ${TS_FMT}) AS to_txt, to_id,
                 row_count, chain_root, prev_hash, signature, format_version, seal_xid, backdated_count,
                 to_char(oldest_open_xact, ${TS_FMT}) AS oldest_open_xact_txt
          FROM audit_checkpoints ORDER BY seq DESC LIMIT ${max + 1}
        ) newest ORDER BY seq ASC
      `);
  let checkpoints: any[] = cpRes.rows ?? cpRes;

  let expectedPrev = GENESIS;
  let expectedSeq = 1;
  if (max !== null && checkpoints.length > max) {
    // The oldest row fetched is the anchor, not part of the window: its
    // signature is what the first windowed checkpoint's prev_hash must equal.
    const anchor = checkpoints[0];
    checkpoints = checkpoints.slice(1);
    expectedPrev = sha256(String(anchor.signature));
    expectedSeq = Number(anchor.seq) + 1;
    out.partial = true;
  }
  out.checkpoints = checkpoints.length;
  out.verifiedFromSeq = checkpoints.length > 0 ? Number(checkpoints[0].seq) : null;
  for (const c of checkpoints) {
    const seq = Number(c.seq);
    const from = String(c.from_txt);
    const fromId = String(c.from_id);
    const to = String(c.to_txt);
    const toId = String(c.to_id);
    const fail = (reason: string) => { out.ok = false; out.failures.push({ seq, reason }); };

    // 1. The signature. Checked FIRST and independently: without the key an
    //    attacker cannot produce this, so a valid signature is what makes the
    //    remaining comparisons meaningful rather than self-consistent forgery.
    //    It also decides the FORMAT — every accepted version is tried, and the
    //    one that validates says which semantics the checkpoint was written
    //    under. Every candidate is compared (no early exit) so the comparison
    //    cost does not depend on which version matched.
    const body = {
      seq, from_created_at: from, from_id: fromId, to_created_at: to, to_id: toId,
      row_count: Number(c.row_count), chain_root: String(c.chain_root), prev_hash: String(c.prev_hash),
      seal_xid: c.seal_xid == null ? "" : String(c.seal_xid),
      backdated_count: Number(c.backdated_count ?? 0),
      oldest_open_xact: c.oldest_open_xact_txt == null ? "" : String(c.oldest_open_xact_txt),
    };
    const sigBuf = Buffer.from(String(c.signature));
    let signedVersion = 0;
    for (const v of VERIFIABLE_FORMATS) {
      const expected = Buffer.from(hmac(checkpointPayload(body, v)));
      if (expected.length === sigBuf.length && crypto.timingSafeEqual(expected, sigBuf)) signedVersion = v;
    }
    if (signedVersion === 0) {
      fail("checkpoint signature invalid — the checkpoint was forged or altered");
    }
    // An unverifiable checkpoint has already failed; fall back to the column
    // only so the row read below has some defined shape to report against.
    const effectiveVersion = signedVersion || Number(c.format_version ?? 2);
    const rowSetCommitted = effectiveVersion >= 3;
    // Only a v4 checkpoint carries a bound that can convict. A v3 checkpoint's
    // xmin-based judgement could not tell an honest slow writer from a forgery,
    // so it is reported and never failed — including the count it already wrote.
    const boundedAt: string | null =
      effectiveVersion >= 4 && c.oldest_open_xact_txt != null ? String(c.oldest_open_xact_txt) : null;

    // 2. Linkage: a removed or reordered checkpoint breaks the next one's prev_hash.
    if (String(c.prev_hash) !== expectedPrev) {
      fail("checkpoint chain broken — a preceding checkpoint was removed, reordered, or altered");
    }
    if (seq !== expectedSeq) {
      fail(`checkpoint sequence gap — expected #${expectedSeq}, found #${seq}`);
    }

    // 3. The rows themselves, re-read and re-hashed. v3 reads the SET the
    //    checkpoint sealed; v2 re-reads the interval it was signed over.
    const rowsRes: any = rowSetCommitted
      ? await db.execute(sql`
          SELECT id, to_char(created_at, ${TS_FMT}) AS created_at_txt,
                 event_type, severity, source, description, details,
                 user_id, tenant_id, ip_address, user_agent, resource_type, resource_id, outcome
          FROM security_audit_events
          WHERE sealed_seq = ${seq}
          ORDER BY created_at ASC, id ASC
        `)
      : await db.execute(sql`
          SELECT id, to_char(created_at, ${TS_FMT}) AS created_at_txt,
                 event_type, severity, source, description, details,
                 user_id, tenant_id, ip_address, user_agent, resource_type, resource_id, outcome
          FROM security_audit_events
          WHERE (created_at, id) >= (${from}::timestamp, ${fromId}::varchar)
            AND (created_at, id) <= (${to}::timestamp, ${toId}::varchar)
          ORDER BY created_at ASC, id ASC
        `);
    const rows: any[] = rowsRes.rows ?? rowsRes;
    if (rows.length !== Number(c.row_count)) {
      fail(rowSetCommitted
        ? `the checkpoint sealed ${c.row_count} events but ${rows.length} still carry its seal — events were deleted, or unmarked to hide them`
        : `sealed range holds ${rows.length} events but the checkpoint sealed ${c.row_count} — events were deleted or inserted`);
    } else if (chainRoot(rows, effectiveVersion) !== String(c.chain_root)) {
      fail("sealed events no longer hash to the sealed root — at least one event was modified");
    }
    out.eventsVerified += rows.length;

    // 3b. What the sealer saw while the evidence still existed. Signed, so
    //     clearing the column breaks the signature rather than the finding.
    //
    //     Gated on v4: a v3 checkpoint's count came from the xmin test, which
    //     called an ordinary slow writer a forgery. Failing on it would keep
    //     raising the very false alarm this format exists to stop, on history
    //     already written. It is surfaced below instead.
    const backdatedCount = Number(c.backdated_count ?? 0);
    if (effectiveVersion >= 4 && backdatedCount > 0) {
      fail(`${backdatedCount} of the events this checkpoint sealed are stamped BEFORE the oldest transaction that was open when an earlier checkpoint closed — they were written into a window that had already closed, which no slow writer can produce.`);
    } else if (rowSetCommitted && backdatedCount > 0) {
      out.unprovableLateArrivals += backdatedCount;
    }

    // 4. Rows stamped inside this checkpoint's range that are not in the set it
    //    sealed. Under v2 these were already counted above — which is the false
    //    alarm v3 exists to stop — so this only applies to a set commitment.
    //
    //    Two very different things look identical by timestamp: a transaction
    //    that was already open when the checkpoint was cut and committed after,
    //    and a forged record dropped into a window that had already closed. The
    //    signed seal horizon tells them apart. `age(xmin)` is how old the
    //    INSERTING TRANSACTION is, assigned by PostgreSQL rather than by the
    //    writer, so a row whose transaction began after the seal is a back-dated
    //    write and fails, exactly as it did under v2. A row whose transaction
    //    began before it merely committed late and is reported, not failed.
    //
    //    Two limits, stated rather than implied. A row frozen by vacuum reports
    //    age as if it were ancient, so it reads as an honest arrival — the
    //    direction that under-reports, never the one that cries wolf. And an
    //    attacker who holds a transaction OPEN ACROSS a seal can still back-date
    //    through it; that window is one seal interval wide, not the whole
    //    history, and it costs them a transaction open the entire time.
    //
    //    Rows marked by an EARLIER checkpoint are excluded: once late arrivals
    //    exist, ranges overlap, and an earlier checkpoint's row legitimately
    //    sits inside a later one's span.
    if (rowSetCommitted) {
      // The bound, not xmin. A row stamped at or after the oldest transaction
      // open at seal time is exactly what a slow writer produces, however slow;
      // one stamped before it could not have come from a transaction that was
      // still open, so the window had already closed when it was written.
      //
      // Unlike the xmin test this replaces, the comparison does not care whether
      // the row has since been sealed — created_at is not rewritten by the
      // sealer's UPDATE the way xmin is — so a row is judged the same before and
      // after it is marked.
      const backdatedHere = boundedAt
        ? sql`created_at < ${boundedAt}::timestamp`
        : sql`false`;
      const lateRes: any = await db.execute(sql`
        SELECT id, to_char(created_at, ${TS_FMT}) AS created_at_txt, sealed_seq,
               ${backdatedHere} AS before_bound
        FROM security_audit_events
        WHERE (created_at, id) >= (${from}::timestamp, ${fromId}::varchar)
          AND (created_at, id) <= (${to}::timestamp, ${toId}::varchar)
          AND (sealed_seq IS NULL OR sealed_seq > ${seq})
        ORDER BY created_at ASC, id ASC
        LIMIT ${MAX_LATE_ARRIVALS_REPORTED + 1}
      `);
      for (const r of (lateRes.rows ?? lateRes) as any[]) {
        if (r.before_bound === true) {
          fail(`an event stamped ${String(r.created_at_txt)} inside this checkpoint's sealed range is older than the oldest transaction open when it was sealed — it was written into a window that had already closed`);
          continue;
        }
        // No bound means no claim either way. Counted so the ambiguity is
        // visible rather than silently filed as an honest arrival.
        const provenance = boundedAt ? "in-flight-at-seal" as const : "unprovable" as const;
        if (provenance === "unprovable") out.unprovableLateArrivals++;
        if (out.lateArrivals.length >= MAX_LATE_ARRIVALS_REPORTED) { out.lateArrivalsTruncated = true; break; }
        out.lateArrivals.push({
          seq, id: String(r.id), createdAt: String(r.created_at_txt),
          sealedBy: r.sealed_seq == null ? null : Number(r.sealed_seq),
          provenance,
        });
      }
    }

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
