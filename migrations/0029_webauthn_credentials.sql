-- Passkeys / WebAuthn credentials (server/passkeys.ts).
--
-- The managed-upgrade path. Fresh installs get the table from shared/schema.ts
-- via db:push and a restarting worker from ensurePasskeySchema() at boot; all
-- three carry the same column and index names so db:push has nothing left to
-- add or drop afterwards.
--
-- Only the PUBLIC half of the key pair is stored. This table is therefore not a
-- credential store the way a password-hash table is: nothing in it can be
-- replayed, and a full dump of it authenticates nobody.
--
-- credential_id is UNIQUE across the whole install, and that is load-bearing
-- rather than tidy: a discoverable ("resident") credential is presented with no
-- username, so the credential id is what resolves the account. Two users
-- claiming one id would make a login ambiguous.
--
-- counter is the authenticator's signature counter, stored so a value that goes
-- BACKWARDS can be recognised as two things signing with the same key — a
-- cloned authenticator — and refused. Many platform authenticators (Touch ID,
-- Windows Hello, iCloud Keychain) always report 0; that is not a regression and
-- the login path does not treat it as one.
CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id            varchar PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       varchar NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  tenant_id     varchar,
  credential_id text NOT NULL,
  public_key    text NOT NULL,
  counter       integer NOT NULL DEFAULT 0,
  transports    jsonb DEFAULT '[]'::jsonb,
  device_type   text,
  backed_up     boolean NOT NULL DEFAULT false,
  name          text,
  created_at    timestamp DEFAULT now(),
  last_used_at  timestamp
);

CREATE UNIQUE INDEX IF NOT EXISTS webauthn_credentials_credential_id_uniq ON webauthn_credentials (credential_id);
CREATE INDEX IF NOT EXISTS webauthn_credentials_user_idx ON webauthn_credentials (user_id);
