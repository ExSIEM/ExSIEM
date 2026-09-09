-- A slow transaction is not tampering.
--
-- 0014 sealed an INTERVAL of audit rows and verified it by re-reading that
-- interval. 0015 fixed the boundary case — a row tying the last microsecond —
-- by making the bound composite. Neither closed the case where the late row is
-- strictly INSIDE the interval, which `NOW()` guarantees will happen:
--
--   `security_audit_events.created_at` defaults to NOW(), and in PostgreSQL
--   NOW() is TRANSACTION-START time. A transaction that opens at t0 and commits
--   at t2 writes a row stamped t0 that first becomes visible at t2. A seal
--   running at t1 in between cannot see it, seals an interval whose upper bound
--   is later than t0, and the row lands inside that already-sealed interval the
--   moment it commits. Verification then found one row more than the checkpoint
--   sealed and reported
--
--       "sealed range holds 14 events but the checkpoint sealed 13 —
--        events were deleted or inserted"
--
--   on a completely honest audit trail. AUDIT_SEAL_SETTLE_MS bounds the window
--   but cannot close it: any transaction outstanding longer than the settle lag
--   (60s by default) reproduces it — and the transactions that run longest are
--   exactly the ones writing the highest-value audit events, a retention purge
--   or a bulk tenant deletion.
--
-- The fix is to commit to the SET of rows sealed rather than to the interval
-- they span. `sealed_seq` records which checkpoint took each row; verification
-- reads that set. A row appearing inside a sealed interval afterwards was, by
-- construction, not in the set — so it is neither a deleted nor an inserted
-- sealed row. It is an unsealed row, and the next checkpoint seals it.
--
-- Detection is unchanged where it matters: deleting a sealed row still drops the
-- count, editing one still diverges the root, and clearing sealed_seq to hide a
-- row from the set does the same as deleting it. All three are HMAC-anchored, so
-- database write access alone still cannot produce a consistent forgery.
--
-- Existing checkpoints are KEPT, not cleared as 0015 cleared v1. Their rows have
-- no sealed_seq and never will, so they keep the interval semantics they were
-- signed under: format_version 2 verifies by range, 3 by set. The version is
-- part of the signed payload, so a v2 signature cannot be replayed as a v3 one
-- and flipping this column cannot change how a checkpoint is verified.
--
-- #StumpIndustriesLLC;)

ALTER TABLE security_audit_events ADD COLUMN IF NOT EXISTS sealed_seq bigint;

ALTER TABLE audit_checkpoints
  ADD COLUMN IF NOT EXISTS format_version integer NOT NULL DEFAULT 2;

-- The transaction-id horizon at seal time, so that "arrived late" and
-- "back-dated after the fact" stay distinguishable.
--
-- Committing to a set rather than an interval means a row appearing inside a
-- sealed window is no longer a count divergence — which would also have retired
-- the one detection that mattered there: a forged "this was always authorised"
-- record dropped into last month. It does not, because the two cases differ in
-- evidence the writer does not control. An honest late arrival was written by a
-- transaction that had ALREADY STARTED when the checkpoint was cut; a forgery
-- was written by one that started afterwards. The row's system `xmin` records
-- which, and unlike any ordinary column it is assigned by PostgreSQL, not by
-- whoever wrote the row.
--
-- So a checkpoint stores the snapshot's first-unassigned xid, and verification
-- compares it against `age(xmin)`. A row stamped inside a sealed range whose
-- transaction began after the seal is reported as tampering, as it was before.
-- One stamped inside it whose transaction began before is reported as a late
-- arrival and fails nothing. The residual — an attacker who holds a transaction
-- open ACROSS a seal and back-dates through it — is bounded by the seal
-- interval, and is stated in auditSeal.ts rather than left to be discovered.
--
-- NULL on pre-upgrade checkpoints, which keep interval semantics and never
-- reach this check.
ALTER TABLE audit_checkpoints ADD COLUMN IF NOT EXISTS seal_xid text;

-- Marking a row sealed is an UPDATE, and an UPDATE rewrites the row's xmin with
-- the SEALER's transaction id — destroying, one seal interval after the fact,
-- the very evidence that told a back-dated write from a slow one. So the
-- judgement is made while it is still there: the sealer classifies each row it
-- is about to mark, and records how many had been written into a window an
-- earlier checkpoint had already closed. That count is part of the signed
-- payload, so it cannot be cleared by anyone who lacks the key, and a non-zero
-- value fails verification for as long as the checkpoint exists.
--
-- Rows not yet sealed are still judged live from their own xmin, so a back-dated
-- write is caught immediately as well as permanently.
ALTER TABLE audit_checkpoints
  ADD COLUMN IF NOT EXISTS backdated_count integer NOT NULL DEFAULT 0;

-- CONCURRENTLY, because security_audit_events is one of the largest tables on a
-- live install and a plain CREATE INDEX takes a SHARE lock — which blocks every
-- write to the audit trail for the duration of the build. On a SIEM that is an
-- upgrade that silently stops recording. The applier runs a file containing
-- CONCURRENTLY statement-by-statement in autocommit, so this file is no longer
-- all-or-nothing; every statement above is IF NOT EXISTS, so a partial apply is
-- re-runnable, and the applier refuses to record the file until it completes.
--
-- One index serves both halves. The sealer scans `sealed_seq IS NULL ORDER BY
-- created_at, id` — one contiguous btree group, already in that order, covering
-- only the unsealed tail. The verifier reads `sealed_seq = N ORDER BY
-- created_at, id`, the same shape one group along.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_events_seal
  ON security_audit_events (sealed_seq, created_at, id);
