-- NVD product cache (server/nvdStore.ts): one row per curated product, holding
-- every CVE NVD lists for it, so the installed-software matcher
-- (server/nvdFeed.ts) has something to read after a restart and when NVD is
-- unreachable or EXSIEM_OFFLINE=true. Before this table the only copy of that
-- data was an in-memory map that every restart emptied: a first scan of a large
-- estate re-read NVD at 5 requests per 30 seconds, and an air-gapped manager
-- had nothing to match against at all.
--
-- It holds the products in server/nvdFeed.ts's CPE_MAP and nothing else — the
-- matcher never looks anything up that is not in that map, so mirroring the
-- rest of NVD would be storage nobody reads. The key is `vendor:product`, the
-- same string the matcher uses for its in-memory cache.
--
-- Global, not tenant data: NVD is public, every tenant matches against the same
-- documents, and a tenant_id would only store the same rows once per tenant.
-- That is why this table has no tenant_id and no foreign key to tenants.
--
-- The managed-upgrade path. Fresh installs get the table from shared/schema.ts
-- via db:push and a restarting worker from ensureNvdProductCacheSchema() in
-- server/nvdStore.ts; all three carry the same column and constraint names so
-- db:push has nothing left to add or drop afterwards.
--
-- source is 'network' (read from NVD by this manager) or 'import' (seeded from
-- a file an operator carried in — importNvdProductDocs). fetched_at is when the
-- DATA was read from NVD, not when this row was written: an import keeps the
-- time its source machine read it, so a months-old file is reported as months
-- old. There is no secondary index — the table holds one row per curated
-- product, and every read is by primary key or a scan of those few rows.
-- Column and constraint names match shared/schema.ts and
-- ensureNvdProductCacheSchema() exactly.
CREATE TABLE IF NOT EXISTS nvd_product_cache (
  product_key text PRIMARY KEY,
  doc         jsonb NOT NULL,
  fetched_at  timestamp NOT NULL,
  cve_count   integer NOT NULL,
  pages       integer NOT NULL,
  source      text NOT NULL
);
