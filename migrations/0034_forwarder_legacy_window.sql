-- Forwarder secrets are required by default; tenants that already exist get a
-- dated window (2.1313.0 audit, H-02).
--
-- Until now a tenant with no forwarder secret ingested on the URL-path agent
-- identifier alone, indefinitely, unless an operator set
-- EXSIEM_REQUIRE_FORWARDER_SECRET=true fleet-wide. The identifier is not a
-- secret — it is in proxy access logs, browser history, support bundles and
-- every tenant API read — so anyone holding it could submit arbitrary events
-- into the tenant's evidence store. The default is now to refuse.
--
-- Compatibility is tenant-scoped and EXPIRING rather than a global switch:
--
--   * `forwarder_legacy_until` is the instant identifier-only ingest stops for
--     that tenant. NULL, or in the past, means refuse.
--   * This file grants 30 days to every tenant that exists at upgrade time and
--     has no secret, so the upgrade does not silently stop a deployed collector
--     — that silence is exactly why the open-ended window existed. The grant is
--     guarded on `forwarder_legacy_until IS NULL`, so a window that has already
--     run out is never re-opened by a re-run, and the ledger records this file
--     as applied so it runs once. A tenant created after the upgrade gets no
--     window: it has no deployed collector to protect.
--   * POST /api/tenants/:id/forwarder-legacy-window grants at most 90 days for
--     the collector that genuinely cannot be reconfigured yet, audited;
--     GET /api/admin/forwarder-auth-inventory lists every tenant still inside
--     one. The column is mirrored in shared/schema.ts (tenants.forwarderLegacyUntil).
--
-- No index: the column is read from the tenant row the ingest routes already
-- fetch by identifier, never searched.
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS forwarder_legacy_until TIMESTAMP;

UPDATE tenants
   SET forwarder_legacy_until = NOW() + INTERVAL '30 days'
 WHERE forwarder_secret_hash IS NULL
   AND forwarder_legacy_until IS NULL;
