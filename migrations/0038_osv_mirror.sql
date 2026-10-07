-- Local OSV mirror (server/osvMirrorStore.ts, osvMirrorSync.ts, osvMirrorLookup.ts):
-- the distribution advisories OSV publishes, kept on the manager so a Linux
-- host's vulnerability scan is answered from this database instead of one
-- api.osv.dev round trip per package. Before these tables the scanner had no
-- local copy of anything: every scan was a live lookup, so an air-gapped
-- manager assessed nothing and a connected one re-asked the same questions
-- every day.
--
-- GLOBAL tables, not tenant data: an advisory is public and identical for every
-- tenant, like the parser and rule catalogues.
--
-- The managed-upgrade path. Fresh installs get the tables from shared/schema.ts
-- via db:push and a restarting worker from ensureOsvMirrorSchema() at boot; all
-- three carry the same column, index and constraint names so db:push has nothing
-- left to add or drop afterwards. Indexes stay plain (not CONCURRENTLY) because
-- this file creates the tables they index.
CREATE TABLE IF NOT EXISTS osv_mirror_advisories (
  id           text PRIMARY KEY,
  archive      text NOT NULL,
  modified     timestamp NOT NULL,
  summary      text,
  details      text,
  cve_ids      text[] NOT NULL DEFAULT '{}'::text[],
  severity     jsonb,
  db_severity  text
);

CREATE INDEX IF NOT EXISTS osv_mirror_advisories_archive_modified_idx ON osv_mirror_advisories (archive, modified);

CREATE TABLE IF NOT EXISTS osv_mirror_affected (
  id            bigserial PRIMARY KEY,
  advisory_id   text NOT NULL,
  ecosystem     text NOT NULL,
  package_name  text NOT NULL,
  ranges        jsonb NOT NULL,
  versions      jsonb,
  -- Named as drizzle names them, so a db:push after this file finds the
  -- constraint it expects instead of proposing to drop and recreate it.
  CONSTRAINT osv_mirror_affected_advisory_id_osv_mirror_advisories_id_fk FOREIGN KEY (advisory_id) REFERENCES osv_mirror_advisories(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS osv_mirror_affected_pkg_idx ON osv_mirror_affected (package_name, ecosystem);
CREATE INDEX IF NOT EXISTS osv_mirror_affected_advisory_idx ON osv_mirror_affected (advisory_id);

CREATE TABLE IF NOT EXISTS osv_mirror_state (
  archive             text PRIMARY KEY,
  synced_at           timestamp,
  attempted_at        timestamp,
  watermark           timestamp,
  mode                text,
  prefixes            text[] NOT NULL DEFAULT '{}'::text[],
  advisory_count      integer NOT NULL DEFAULT 0,
  affected_count      integer NOT NULL DEFAULT 0,
  last_error          text,
  upstream_modified   text
);
