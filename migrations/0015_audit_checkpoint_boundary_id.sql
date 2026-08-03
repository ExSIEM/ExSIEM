-- Fix a boundary bug in 0014: the checkpoint range was a bare timestamp, but the
-- rows are ordered by (created_at, id).
--
-- Two audit rows can share a created_at — 8 workers inserting concurrently
-- produce microsecond collisions routinely, and a caller may supply an explicit
-- timestamp. When one of them tied a checkpoint's upper bound, both failure
-- modes were bad:
--
--   1. FALSE TAMPER ALARM. Verification re-read the range as
--      `created_at BETWEEN from AND to`, which swept in the tying row that the
--      checkpoint never sealed, so the count diverged and a CLEAN audit trail
--      was reported as tampered with. A tamper alarm that cries wolf is worse
--      than none: it trains the operator to ignore it.
--   2. PERMANENTLY UNSEALED ROW. The next seal resumed at `created_at > to`,
--      which skips the tying row forever — so the one row the alarm was
--      complaining about was also the one row left unprotected.
--
-- The boundary must be the same composite the ordering uses. Both ends are now
-- (timestamp, id) pairs compared with PostgreSQL row-value comparison, which is
-- exact: `(created_at, id) > (to_created_at, to_id)`.
--
-- Existing checkpoints are cleared rather than migrated. They were signed over
-- the v1 payload, which has no id in it, so they cannot be re-verified under the
-- v2 format — and a checkpoint that cannot be verified is indistinguishable from
-- a forged one. No audit data is lost: security_audit_events is untouched, and
-- the next seal simply re-seals from the beginning.
--
-- #StumpIndustriesLLC;)

ALTER TABLE audit_checkpoints ADD COLUMN IF NOT EXISTS from_id varchar;
ALTER TABLE audit_checkpoints ADD COLUMN IF NOT EXISTS to_id   varchar;

-- v1 checkpoints cannot carry these; drop them so the next seal regenerates a
-- fully-verifiable chain from the audit rows, which are themselves untouched.
DELETE FROM audit_checkpoints WHERE from_id IS NULL OR to_id IS NULL;

ALTER TABLE audit_checkpoints ALTER COLUMN from_id SET NOT NULL;
ALTER TABLE audit_checkpoints ALTER COLUMN to_id   SET NOT NULL;

-- Resume and range scans both walk (created_at, id); the 0014 index on
-- security_audit_events (created_at, id) already serves them.
