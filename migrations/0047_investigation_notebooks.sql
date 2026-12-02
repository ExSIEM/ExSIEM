-- Investigation notebooks (server/notebooks.ts): an analyst's ordered notes and
-- ExQL query cells, each query cell keeping a snapshot of what it returned.
-- Mirrors shared/schema.ts investigationNotebooks; drizzle-kit push creates the
-- same table, this file makes the migration-only paths agree.
CREATE TABLE IF NOT EXISTS "investigation_notebooks" (
  "id" varchar PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
  "tenant_id" varchar NOT NULL REFERENCES "tenants"("id") ON DELETE CASCADE,
  "title" text NOT NULL,
  "case_id" varchar,
  "cells" jsonb NOT NULL DEFAULT '[]'::jsonb,
  "created_by" varchar,
  "updated_by" varchar,
  "created_at" timestamp NOT NULL DEFAULT now(),
  "updated_at" timestamp NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS "idx_inv_notebooks_tenant_updated" ON "investigation_notebooks" ("tenant_id", "updated_at");
CREATE INDEX IF NOT EXISTS "idx_inv_notebooks_case" ON "investigation_notebooks" ("case_id");
