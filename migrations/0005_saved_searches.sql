-- Migration: Add saved_searches table for persistent ExQL query storage
CREATE TABLE IF NOT EXISTS "saved_searches" (
  "id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "tenant_id" varchar NOT NULL REFERENCES "tenants"("id") ON DELETE CASCADE,
  "name" text NOT NULL,
  "query" text NOT NULL,
  "description" text,
  "schedule" text,
  "is_enabled" boolean NOT NULL DEFAULT true,
  "alert_on_results" boolean NOT NULL DEFAULT false,
  "alert_severity" text NOT NULL DEFAULT 'medium',
  "alert_min_results" integer NOT NULL DEFAULT 1,
  "tags" text[] NOT NULL DEFAULT ARRAY[]::text[],
  "created_by" varchar,
  "run_count" integer NOT NULL DEFAULT 0,
  "last_run_at" timestamp,
  "last_run_results" integer,
  "last_run_ms" integer,
  "created_at" timestamp NOT NULL DEFAULT now(),
  "updated_at" timestamp NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS "idx_saved_searches_tenant" ON "saved_searches" ("tenant_id");
CREATE INDEX IF NOT EXISTS "idx_saved_searches_tenant_enabled" ON "saved_searches" ("tenant_id", "is_enabled");
