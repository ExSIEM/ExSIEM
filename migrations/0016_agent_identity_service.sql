-- Agent Identity Service (AIS) registry.
--
-- ExSIEM plays the Agent Identity Service for external AI agents: it holds the
-- PUBLIC half of a key pair the agent generated at spawn, issues short-lived
-- attestations signed with its own derived key, verifies request signatures
-- against the registered public key, and revokes an instance (or a whole type)
-- with instant effect. The private key never lands here — the agent holds it,
-- which is what makes a verified request signature meaningful.
--
-- Applied idempotently by tools/db-push.cjs. Kept as raw SQL because the tables
-- are pure additions; drizzle-kit's interactive table-resolver prompt cannot run
-- headless.

CREATE TABLE IF NOT EXISTS agent_identities (
  id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id varchar NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  agent_type text NOT NULL,
  agent_config_hash text,
  instance_id varchar NOT NULL,
  public_key text NOT NULL,
  owner_user_id varchar,
  owner_principal text,
  allowed_capabilities jsonb NOT NULL,
  policy_hash text NOT NULL,
  session_context text,
  status text NOT NULL DEFAULT 'active',
  issued_at timestamp NOT NULL DEFAULT now(),
  expires_at timestamp NOT NULL,
  last_attested_at timestamp,
  revoked_at timestamp,
  revoked_reason text,
  created_at timestamp NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_agent_identities_tenant ON agent_identities(tenant_id);
CREATE INDEX IF NOT EXISTS idx_agent_identities_status ON agent_identities(tenant_id, status);
CREATE INDEX IF NOT EXISTS idx_agent_identities_type ON agent_identities(tenant_id, agent_type);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_identities_instance_uniq ON agent_identities(tenant_id, instance_id);

CREATE TABLE IF NOT EXISTS agent_type_revocations (
  id varchar PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id varchar NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  agent_type text NOT NULL,
  reason text,
  revoked_by varchar,
  revoked_at timestamp NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_type_revocations_uniq ON agent_type_revocations(tenant_id, agent_type);
