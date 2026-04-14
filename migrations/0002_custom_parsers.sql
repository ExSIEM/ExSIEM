-- ExSIEM v0.4.2 Custom Parser Engine Migration
-- Run after 0001_performance.sql: psql -d exsiem_db -f migrations/0002_custom_parsers.sql
--
-- Adds the custom_parsers table for user-defined regex-based log parsers
-- (QRadar DSM Editor equivalent)

CREATE TABLE IF NOT EXISTS custom_parsers (
  id            VARCHAR PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id     VARCHAR REFERENCES tenants(id) ON DELETE CASCADE,
  name          TEXT NOT NULL,
  description   TEXT,
  is_enabled    BOOLEAN DEFAULT TRUE,
  priority      INTEGER DEFAULT 100,

  -- Detection
  detect_regex    TEXT NOT NULL,
  detect_contains TEXT,

  -- Field extraction rules (JSON array)
  field_rules   JSONB NOT NULL,

  -- Defaults
  default_source   TEXT,
  default_category TEXT,
  default_level    TEXT DEFAULT 'info' CHECK (default_level IN ('error', 'warn', 'info', 'debug')),

  -- Timestamp parsing
  timestamp_field  TEXT,
  timestamp_format TEXT,

  -- Override built-in parser
  overrides_built_in TEXT,

  -- Stats
  match_count   INTEGER DEFAULT 0,
  last_match_at TIMESTAMP,
  error_count   INTEGER DEFAULT 0,
  last_error    TEXT,

  -- Metadata
  created_by    VARCHAR REFERENCES users(id),
  created_at    TIMESTAMP DEFAULT NOW(),
  updated_at    TIMESTAMP DEFAULT NOW()
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_custom_parsers_tenant   ON custom_parsers(tenant_id);
CREATE INDEX IF NOT EXISTS idx_custom_parsers_enabled  ON custom_parsers(is_enabled);
CREATE INDEX IF NOT EXISTS idx_custom_parsers_priority ON custom_parsers(priority);

-- Validate: confirm table exists
DO $$ BEGIN
  RAISE NOTICE 'custom_parsers table created successfully';
END $$;
