/** ExSIEM — release regression test. */
/**
 * An AI model's `name` is the provider's own id for it ("llama3:8b"). It used to
 * be UNIQUE across the installation, so the first tenant to register a model
 * owned its name — a second tenant with the same model on its own server could
 * not add it, and one tenant's second server could not offer a model the first
 * already did. It is unique now per (tenant, name, endpoint).
 *
 * Runs against a real PostgreSQL through the real storage layer.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sql } from "drizzle-orm";
import { db } from "../server/db";
import { storage } from "../server/storage";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const root = join(import.meta.dirname, "..");
const run = Date.now().toString(36);
const A = `aimodel-uniq-a-${run}`, B = `aimodel-uniq-b-${run}`;
const NAME = `gate-model-${run}:8b`;
const rows = async (q: ReturnType<typeof sql>) => ((await db.execute(q)) as any).rows as any[];
const base = { displayName: "gate", modelType: "ollama" as const };

async function main() {
  console.log("=== 1. what the database enforces ===");
  const idx = await rows(sql`SELECT indexdef FROM pg_indexes WHERE tablename = 'ai_models' AND indexname = 'ai_models_tenant_name_endpoint_uniq'`);
  const def = String(idx[0]?.indexdef ?? "");
  ok(/CREATE UNIQUE INDEX/.test(def), "ai_models_tenant_name_endpoint_uniq exists and is UNIQUE");
  ok(/COALESCE\(tenant_id/i.test(def) && /\bname\b/.test(def) && /COALESCE\(endpoint/i.test(def), "…over (tenant, name, endpoint), with NULL tenant and NULL endpoint folded so they still collide");
  const old = await rows(sql`SELECT conname FROM pg_constraint WHERE conrelid = 'ai_models'::regclass AND contype = 'u'`);
  ok(old.length === 0, `no installation-wide UNIQUE constraint is left on ai_models (${old.map(r => r.conname).join(", ") || "none"})`);

  for (const t of [A, B]) await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${t}, ${t + "@gate.invalid"}) ON CONFLICT (id) DO NOTHING`);
  try {
    console.log("\n=== 2. two tenants, the same model ===");
    const a1 = await storage.createAiModel({ ...base, name: NAME, tenantId: A, endpoint: "http://a-1:11434" } as any);
    let b1: any = null, bErr = "";
    try { b1 = await storage.createAiModel({ ...base, name: NAME, tenantId: B, endpoint: "http://b-1:11434" } as any); } catch (e: any) { bErr = e?.message ?? String(e); }
    ok(!!b1, `a second tenant can register the name the first already has${bErr ? ` (refused: ${bErr})` : ""}`);
    ok(!!b1 && b1.id !== a1.id && b1.tenantId === B && b1.endpoint === "http://b-1:11434", "…and gets its OWN row, not the first tenant's");

    console.log("\n=== 3. one tenant, two servers ===");
    let a2: any = null;
    try { a2 = await storage.createAiModel({ ...base, name: NAME, tenantId: A, endpoint: "http://a-2:11434" } as any); } catch { /* reported below */ }
    ok(!!a2 && a2.id !== a1.id && a2.endpoint === "http://a-2:11434", "the same tenant can offer the same model from a second endpoint");

    console.log("\n=== 4. a real duplicate is still one row ===");
    const again = await storage.createAiModel({ ...base, name: NAME, tenantId: A, endpoint: "http://a-1:11434" } as any);
    ok(again.id === a1.id, "same tenant, name and endpoint returns the row that is already there");
    const n = await rows(sql`SELECT count(*)::int AS n FROM ai_models WHERE name = ${NAME}`);
    ok(n[0].n === 3, `exactly three rows carry the name — A/server 1, A/server 2, B (found ${n[0].n})`);
    // Same endpoint on both sides: the only thing separating the rows is the tenant.
    const bSame = await storage.createAiModel({ ...base, name: NAME, tenantId: B, endpoint: "http://a-1:11434" } as any);
    ok(bSame.tenantId === B && bSame.id !== a1.id, "a tenant naming the same endpoint as another is never handed the other tenant's row");

    console.log("\n=== 5. NULL tenant and NULL endpoint still collide with themselves ===");
    const pName = `gate-platform-${run}`;
    const p1 = await storage.createAiModel({ ...base, name: pName } as any);
    const p2 = await storage.createAiModel({ ...base, name: pName } as any);
    ok(p1.id === p2.id, "a platform-wide model (no tenant, no endpoint) registered twice is one row");
    let raw = "";
    try { await db.execute(sql`INSERT INTO ai_models (name, display_name, model_type) VALUES (${pName}, 'gate', 'ollama')`); } catch (e: any) { raw = String(e?.cause?.code ?? e?.code ?? e?.message); }
    ok(/23505|duplicate/.test(raw), `…and the database itself refuses the duplicate (${raw || "accepted"})`);
    await db.execute(sql`DELETE FROM ai_models WHERE name = ${pName}`);
  } finally {
    await db.execute(sql`DELETE FROM ai_models WHERE name = ${NAME}`);
    await db.execute(sql`DELETE FROM tenants WHERE id IN (${A}, ${B})`);
  }

  console.log("\n=== 6. how an existing install gets there ===");
  const mig = readFileSync(join(root, "migrations/0046_ai_models_name_scoped_unique.sql"), "utf8").replace(/^--.*$/gm, "");
  const iCreate = mig.search(/CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ai_models_tenant_name_endpoint_uniq/);
  const iDrop = mig.search(/DROP CONSTRAINT IF EXISTS ai_models_name_unique/);
  ok(iCreate >= 0 && iDrop > iCreate, "the migration builds the new index BEFORE it drops the old constraint — never a moment with neither");
  const schema = readFileSync(join(root, "shared/schema.ts"), "utf8");
  const tbl = schema.slice(schema.indexOf('pgTable("ai_models"'), schema.indexOf("export const modelConfigurations"));
  ok(!/name: text\("name"\)[^\n]*\.unique\(\)/.test(tbl) && /ai_models_tenant_name_endpoint_uniq/.test(tbl), "the schema declares the same index and no .unique() on name, so a push does not put the old constraint back");
  for (const f of ["server/localAiDiscovery.ts", "server/ollamaDiscovery.ts", "server/storage.ts"]) {
    ok(!/globally unique|GLOBAL unique/i.test(readFileSync(join(root, f), "utf8")), `${f} no longer describes the name as unique across the installation`);
  }

  console.log(`\n=== ai-model-names-are-unique-per-tenant: ${passed} passed, ${failed} failed ===`);
  process.exit(failed ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
