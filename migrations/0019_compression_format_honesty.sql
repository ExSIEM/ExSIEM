-- security_logs.compression_format defaulted to 'zstd' while the ingest path
-- writes NULL, so the column asserted a compression that never happened.
--
-- Measured on a 583k-event instance: heap+TOAST 384 MB for events averaging
-- ~234 bytes on the wire, message column saving -0.9% and raw_payload -3.3%
-- (TOAST only compresses values past ~2 KB, and log lines are 100-400 bytes,
-- so they are stored verbatim). Every row inserted without an explicit value
-- still claimed 'zstd'. An operator reading the column — or a report built on
-- it — would conclude the hot tier was compressed. It is not.
--
-- The column stays: the cold/object tier does compress, and rows written there
-- set it truthfully. The default becomes NULL so "compressed" is a fact a
-- writer states, never a default nobody checked.
ALTER TABLE security_logs ALTER COLUMN compression_format DROP DEFAULT;

-- Existing hot-tier rows that only ever carried the default are corrected.
UPDATE security_logs
   SET compression_format = NULL
 WHERE compression_format = 'zstd'
   AND storage_tier = 'hot';
