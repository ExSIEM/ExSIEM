-- Per-tenant SSO identity links (server/ssoIdentityLinks.ts, review D-06).
--
-- The managed-upgrade path for the table. Fresh installs get it from
-- shared/schema.ts via db:push, a worker restarting onto new code gets it from
-- the boot DDL in server/index.ts, and tools/apply-sql-migrations.cjs runs
-- this. All three carry the same column and index names, so db:push has
-- nothing left to add or drop afterwards.
--
-- (config_id, subject) is the IdP-side identity: config_id is the sso_configs
-- row, or "env:saml" / "env:oidc" for the process-wide environment
-- configuration, and subject is the SAML NameID or the OIDC `sub`. Once a link
-- exists, a login through that configuration binds to the linked account BY
-- SUBJECT and the asserted e-mail is never consulted again — so an address
-- edited at the identity provider can no longer be pointed at a different
-- ExSIEM account. The UNIQUE index is what makes that binding a fact rather
-- than a convention.
CREATE TABLE IF NOT EXISTS sso_identity_links (
  id            varchar PRIMARY KEY DEFAULT gen_random_uuid(),
  config_id     text NOT NULL,
  tenant_id     varchar NOT NULL,
  protocol      text NOT NULL,
  subject       text NOT NULL,
  user_id       varchar NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at    timestamp DEFAULT now(),
  last_login_at timestamp
);

CREATE UNIQUE INDEX IF NOT EXISTS sso_identity_links_config_subject_uniq ON sso_identity_links (config_id, subject);
CREATE INDEX IF NOT EXISTS sso_identity_links_user_idx ON sso_identity_links (user_id);
