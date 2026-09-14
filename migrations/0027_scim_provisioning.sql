-- SCIM 2.0 provisioning (server/scimRoutes.ts).
--
-- The third of the three schema paths this repository has to keep converged:
-- shared/schema.ts covers a fresh install's `db:push`, ensureScimSchema() at
-- boot covers a worker that restarts onto new code, and this file covers the
-- managed upgrade that tools/apply-sql-migrations.cjs drives. All three must
-- agree, so this is the same DDL ensureScimSchema() runs, verbatim.
--
-- scim_tokens is deliberately NOT an api_keys row. An API key authenticates AS
-- its owner and reaches the whole /api surface; a SCIM token authenticates as
-- nobody — bound to one tenant, reaching only /scim/v2, and carrying a
-- provisionable ceiling (max_role) above which the identity provider can
-- neither create nor promote a user. Only the SHA-256 of the token is stored.
-- Revocation is a timestamp, not a delete, so the audit trail keeps the row.
CREATE TABLE IF NOT EXISTS scim_tokens (
  id           varchar PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id    varchar NOT NULL,
  name         text NOT NULL,
  token_hash   text NOT NULL,
  token_prefix text NOT NULL,
  max_role     text NOT NULL DEFAULT 'analyst',
  created_by   varchar,
  created_at   timestamp NOT NULL DEFAULT now(),
  last_used_at timestamp,
  revoked_at   timestamp,
  CONSTRAINT scim_tokens_tenant_id_tenants_id_fk FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scim_tokens_tenant ON scim_tokens (tenant_id);
CREATE UNIQUE INDEX IF NOT EXISTS scim_tokens_hash_uniq ON scim_tokens (token_hash);

-- scim_managed marks a row an identity provider created, or took over: the
-- account's lifecycle is the IdP's from then on, and it was created with NO
-- password. scim_external_id is the IdP's own identifier, which Okta and Entra
-- send as `externalId` and later use to look the user up.
ALTER TABLE users ADD COLUMN IF NOT EXISTS scim_managed boolean NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS scim_external_id text;
