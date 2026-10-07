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
-- An advisory is identified by (archive, id), NOT by id alone: OSV publishes the same
-- record in more than one bucket (its `SUSE` and `openSUSE` buckets share 4,104
-- records, each carrying both ecosystems' entries), and each archive keeps only the
-- entries for the prefixes it is asked for. Keyed by id alone, importing the second
-- bucket replaced the first's copy of a shared record and deleted its entries —
-- measured on the real archives: 27,576 SUSE entries gone.
CREATE TABLE IF NOT EXISTS osv_mirror_advisories (
  id           text NOT NULL,
  archive      text NOT NULL,
  modified     timestamp NOT NULL,
  summary      text,
  details      text,
  cve_ids      text[] NOT NULL DEFAULT '{}'::text[],
  severity     jsonb,
  db_severity  text,
  CONSTRAINT osv_mirror_advisories_archive_id_pk PRIMARY KEY (archive, id)
);

CREATE INDEX IF NOT EXISTS osv_mirror_advisories_archive_modified_idx ON osv_mirror_advisories (archive, modified);
-- A scan looks an advisory up by id alone (it learns the id from an entry).
CREATE INDEX IF NOT EXISTS osv_mirror_advisories_id_idx ON osv_mirror_advisories (id);

CREATE TABLE IF NOT EXISTS osv_mirror_affected (
  id            bigserial PRIMARY KEY,
  archive       text NOT NULL,
  advisory_id   text NOT NULL,
  ecosystem     text NOT NULL,
  package_name  text NOT NULL,
  ranges        jsonb NOT NULL,
  versions      jsonb,
  -- Named explicitly (drizzle's generated name for a composite key is longer than
  -- Postgres keeps) and the same in all three places, so a db:push after this file
  -- finds the constraint it expects instead of proposing to drop and recreate it.
  CONSTRAINT osv_mirror_affected_advisory_fk FOREIGN KEY (archive, advisory_id) REFERENCES osv_mirror_advisories(archive, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS osv_mirror_affected_pkg_idx ON osv_mirror_affected (package_name, ecosystem);
CREATE INDEX IF NOT EXISTS osv_mirror_affected_advisory_idx ON osv_mirror_affected (archive, advisory_id);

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
