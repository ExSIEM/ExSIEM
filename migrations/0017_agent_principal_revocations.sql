-- Revocation by owning principal for EXTERNAL agents (the Agent Identity Service).
--
-- The instance and agent-type scopes answer "this agent is bad" and "this build
-- is bad". Neither answers the scope an incident responder reaches for most
-- often: a person's account is compromised, so everything spawned under it must
-- stop — including agents nobody has enumerated, and agents spawned AFTER the
-- revocation lands.
--
-- A standing record rather than a one-off sweep over agent_identities, because a
-- sweep only stops what exists when it runs: an attacker holding the account
-- registers a fresh agent a second later. This is checked on every verify.
--
-- Applied idempotently by tools/db-push.cjs.

CREATE TABLE IF NOT EXISTS agent_principal_revocations (
  id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id varchar NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  principal text NOT NULL,
  reason text,
  revoked_by varchar,
  revoked_at timestamp NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_principal_revocations_uniq
  ON agent_principal_revocations(tenant_id, principal);
