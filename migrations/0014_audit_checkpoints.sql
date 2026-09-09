-- Tamper-evidence for the compliance audit trail.
--
-- security_audit_events is the queryable record of the events an auditor asks
-- about: user/role/tenant deletion, MFA disable, retention purge, data export.
-- It was an ordinary table. Anyone who reached the database directly — a stolen
-- DSN, a backup restored somewhere careless, a compromised DBA account, an
-- attacker who has already escalated — could edit or delete the rows describing
-- what they did, and nothing anywhere would show it. That is the difference
-- between "we log admin actions" and "we can prove what happened", and it is
-- what AU-9 (Protection of Audit Information) and PCI DSS 10.5 are about.
--
-- Design note, because the obvious approach does not actually work: chaining the
-- rows to each other is NOT sufficient on its own. An attacker who can rewrite a
-- row can recompute every hash after it — the chain needs no key. So the chain
-- is anchored by periodic CHECKPOINTS carrying an HMAC over the chain root,
-- keyed by FIELD_ENCRYPTION_KEY/SESSION_SECRET, which live in the application
-- environment and NOT in the database. Database write access is then no longer
-- enough to forge a consistent history. This mirrors the pattern already proven
-- in forensicExporter.ts, whose own comment records the same lesson.
--
-- Deliberately NOT a per-insert chain: that would serialize every audit write
-- across all workers and nodes, putting a lock on the path that records security
-- events. Sealing runs out-of-band instead, so the insert path is untouched.
--
-- #StumpIndustriesLLC;)

CREATE TABLE IF NOT EXISTS audit_checkpoints (
  id               varchar PRIMARY KEY DEFAULT gen_random_uuid(),
  -- Monotonic position in the checkpoint chain. A gap is itself evidence.
  seq              bigint      NOT NULL,
  -- Half-open range of audit rows this checkpoint seals, ordered by
  -- (created_at, id). Stored explicitly so verification re-reads exactly the
  -- same set the sealer hashed, rather than inferring it.
  from_created_at  timestamp   NOT NULL,
  to_created_at    timestamp   NOT NULL,
  row_count        integer     NOT NULL,
  -- Chain root over the sealed rows: H(H(...H(GENESIS || row1) || row2...) || rowN).
  chain_root       text        NOT NULL,
  -- Links this checkpoint to its predecessor, so a checkpoint cannot be removed
  -- or reordered without breaking the next one.
  prev_hash        text        NOT NULL,
  -- HMAC over (seq, range, row_count, chain_root, prev_hash). Requires the
  -- application signing key, which is NOT in this database.
  signature        text        NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_checkpoints_seq ON audit_checkpoints (seq);
CREATE INDEX IF NOT EXISTS idx_audit_checkpoints_range ON audit_checkpoints (to_created_at);

-- Verification and sealing both scan security_audit_events in (created_at, id)
-- order over a bounded window; without this the seal walks the table.
CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_events_created_id
  ON security_audit_events (created_at, id);
