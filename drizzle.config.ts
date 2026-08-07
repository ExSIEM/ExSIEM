import { defineConfig } from "drizzle-kit";

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL, ensure the database is provisioned");
}

export default defineConfig({
  out: "./migrations",
  schema: "./shared/schema.ts",
  dialect: "postgresql",
  dbCredentials: {
    url: process.env.DATABASE_URL,
  },
  // The SQL-migration applier (tools/apply-sql-migrations.cjs) keeps its ledger
  // in schema_migrations, which is deliberately NOT in shared/schema.ts. Without
  // this filter, every db:push after the first sees a table the schema doesn't
  // declare and proposes to DROP it — a data-loss prompt on what should be a
  // no-op re-run, which the non-TTY guard in tools/db-push.cjs turns into a hard
  // failure on every upgrade.
  tablesFilter: ["!schema_migrations"],
});
