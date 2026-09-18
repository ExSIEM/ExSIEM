/**
 * An anonymous request must not be able to make the server decrypt its way
 * through every stored secret.
 *
 * `POST /api/federated/search` is registered BEFORE session auth, by design: a
 * peer instance authenticates with a key in the body, not a cookie. The handler
 * used to resolve that key by loading every active `federated_instances` row and
 * AES-256-GCM-decrypting each stored key until one matched. So any caller who
 * could reach the route made the server do N decryptions per attempt — whatever
 * they sent, including nothing recognisable — and N is the number of federation
 * partners the operator configured, which is exactly the deployment that has
 * most to lose. The early `plain.length === apiKey.length` guard in front of the
 * constant-time compare also made the set of stored key LENGTHS observable.
 *
 * Now the plaintext also carries a keyed digest, indexed, so a match is one
 * indexed read and a wrong key costs one lookup that finds nothing.
 *
 * The live half measures the difference against a real database rather than
 * asserting it.
 *
 * Run: DATABASE_URL=... npx tsx tests/federated-key-lookup.test.ts
 */
import { readFileSync } from "fs";
import { resolve } from "path";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

const src = readFileSync(resolve(process.cwd(), "server", "federatedSearch.ts"), "utf8");

console.log("\n── the inbound route resolves a key by index, not by decrypting ──");
{
  // The handler body, so a match elsewhere in the file cannot stand in for it.
  const h = src.slice(src.indexOf('"/api/federated/search"'));
  const handler = h.slice(0, h.indexOf("// ── Local data query"));
  ok(/eq\(federatedInstances\.apiKeyLookup, presented\)/.test(handler),
    "it looks the instance up by the presented key's digest");
  // Every read of the table in this handler must be NARROWED — by the digest, or
  // by the bounded not-yet-backfilled predicate. An `isActive` filter on its own
  // is the scan this fix removed, whatever follows it.
  ok(!/\.where\(eq\(federatedInstances\.isActive, true\)\)/.test(handler),
    "…and never reads the table filtered by isActive alone, which is the scan");
  ok(/typeof apiKey !== "string"/.test(handler),
    "…and refuses a non-string apiKey before anything hashes or compares it");
  ok(/LEGACY_SCAN_LIMIT/.test(handler) && /api_key_lookup IS NULL/.test(handler),
    "…the pre-backfill fallback is bounded and touches only rows without a digest");
  ok(/timingSafeEqual\(plain, given\)/.test(handler),
    "…and the ciphertext still authenticates: the digest only finds the row");
}

console.log("\n── the digest is keyed, derived, and written wherever the key is ──");
{
  ok(/hkdfSync\("sha256", getEncryptionKey\(\), "", LOOKUP_KEY_INFO, 32\)/.test(src),
    "the lookup key is DERIVED from the master, not the master itself");
  ok(/createHmac\("sha256", lookupKey\(\)\)/.test(src),
    "…and the digest is an HMAC, so a database read alone cannot confirm a guess offline");
  ok(/apiKeyLookup: apiKeyLookup\(apiKey\),/.test(src), "creating an instance writes the digest");
  ok(/updates\.apiKey = encryptApiKey\(apiKey\);\s*\n\s*updates\.apiKeyLookup = apiKeyLookup\(apiKey\);/.test(src),
    "…and changing the key rewrites both, never one without the other");
  ok(/CREATE INDEX IF NOT EXISTS idx_fed_instances_key_lookup/.test(src) &&
     /ADD COLUMN IF NOT EXISTS api_key_lookup/.test(src),
    "…the column and its index reach an existing install, not just a fresh one");
  ok(/await backfillApiKeyLookups\(\);/.test(src), "…and existing rows are backfilled at boot, once");
}

async function live() {
  if (!requireLiveDb("the federated key-lookup proof")) return;
  const fed: any = await import("../server/federatedSearch");
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const TENANT = "fedlookup-tenant";
  try {
    console.log("\n── measured: what an anonymous attempt used to cost ──");
    await db.execute(sql`CREATE TABLE IF NOT EXISTS federated_instances (
      id varchar PRIMARY KEY DEFAULT gen_random_uuid(), tenant_id varchar NOT NULL,
      name text NOT NULL, description text, base_url text NOT NULL, api_key text NOT NULL,
      api_key_lookup text, is_active boolean DEFAULT true, last_seen_at timestamp,
      last_ping_ms integer, version text, instance_tenant_id text, tags jsonb,
      created_at timestamp DEFAULT now(), updated_at timestamp DEFAULT now())`);
    await db.execute(sql`ALTER TABLE federated_instances ADD COLUMN IF NOT EXISTS api_key_lookup text`);
    await db.execute(sql`DELETE FROM federated_instances WHERE tenant_id = ${TENANT}`);

    // Enough rows that the scan's cost is the rows, not the round trip: at 200
    // keys the two paths were within a couple of milliseconds of each other and
    // a single cold measurement on a shared CI runner read 4.5 ms vs 6.7 ms —
    // the indexed path had paid the first-statement cost and the assertion
    // failed on a commit that touched neither. 1,000 keys, both paths warmed
    // once, each timed five times, best of five compared: what is being proved
    // is that one path decrypts every stored key and the other reads one row.
    const N = 1000;
    const keys: string[] = [];
    for (let i = 0; i < N; i++) keys.push(`fedkey-${i}-${"x".repeat(40)}`);
    for (let i = 0; i < N; i += 100) {
      const chunk = keys.slice(i, i + 100);
      const values = chunk.map((k, j) => sql`(${TENANT}, ${"inst" + (i + j)}, 'https://example.test', ${fed.encryptApiKey(k)}, ${fed.apiKeyLookup(k)}, true)`);
      await db.execute(sql`INSERT INTO federated_instances (tenant_id, name, base_url, api_key, api_key_lookup, is_active) VALUES ${sql.join(values, sql`, `)}`);
    }

    // The old path in full — the unfiltered SELECT of every active row AND the
    // decryption of each stored key. A key that matches NOTHING is the worst
    // case, and it is the one an attacker sends.
    const oldPath = async () => {
      const all: any = await db.execute(sql`SELECT * FROM federated_instances WHERE is_active = true`);
      for (const r of (all.rows ?? all)) { try { fed.decryptApiKey(r.api_key as string); } catch { /* ignore */ } }
    };
    // The new path: one digest, one indexed read.
    const probe = fed.apiKeyLookup("not-a-real-key");
    let miss: any = { rows: [] };
    const newPath = async () => {
      miss = await db.execute(sql`SELECT id FROM federated_instances WHERE is_active = true AND api_key_lookup = ${probe} LIMIT 1`);
    };
    const bestOf = async (fn: () => Promise<void>, runs: number): Promise<number> => {
      await fn(); // warm: statement plan, connection, page cache
      let best = Infinity;
      for (let i = 0; i < runs; i++) {
        const t = process.hrtime.bigint();
        await fn();
        best = Math.min(best, Number(process.hrtime.bigint() - t) / 1e6);
      }
      return best;
    };
    const oldMs = await bestOf(oldPath, 5);
    const newMs = await bestOf(newPath, 5);

    console.log(`     ${N} stored keys — read-all-and-decrypt ${oldMs.toFixed(2)} ms vs one indexed lookup ${newMs.toFixed(2)} ms (best of 5, after a warm-up)`);
    ok((miss.rows ?? miss).length === 0, "a wrong key matches nothing");
    ok(newMs * 3 < oldMs, `…and the whole attempt costs a fraction of reading and decrypting the set (${newMs.toFixed(2)} ms vs ${oldMs.toFixed(2)} ms)`);

    console.log("\n── the digest finds the right row, and only that row ──");
    const hit: any = await db.execute(
      sql`SELECT name FROM federated_instances WHERE api_key_lookup = ${fed.apiKeyLookup(keys[7])}`);
    const hits = hit.rows ?? hit;
    ok(hits.length === 1 && hits[0].name === "inst7", "the digest of a real key finds exactly its instance");
    ok(fed.apiKeyLookup(keys[7]) !== fed.apiKeyLookup(keys[8]), "…different keys give different digests");
    ok(fed.apiKeyLookup(keys[7]) === fed.apiKeyLookup(keys[7]), "…and the same key always gives the same one");
    ok(!fed.apiKeyLookup(keys[7]).includes(keys[7]), "…and the stored digest does not contain the key");

    console.log("\n── the backfill fills a pre-upgrade row, and only what it can read ──");
    await db.execute(sql`UPDATE federated_instances SET api_key_lookup = NULL WHERE tenant_id = ${TENANT} AND name = 'inst3'`);
    // A row whose ciphertext cannot be decrypted must not stop the others.
    await db.execute(sql`INSERT INTO federated_instances (tenant_id, name, base_url, api_key, is_active)
      VALUES (${TENANT}, 'broken', 'https://example.test', ${"RUZLMQ" + "!!!not-base64-gcm!!!"}, true)`);
    const filled = await fed.backfillApiKeyLookups();
    ok(filled >= 1, `the backfill filled the pre-upgrade row (${filled})`);
    const back: any = await db.execute(
      sql`SELECT api_key_lookup FROM federated_instances WHERE tenant_id = ${TENANT} AND name = 'inst3'`);
    ok((back.rows ?? back)[0].api_key_lookup === fed.apiKeyLookup(keys[3]),
      "…with the digest of the key that row actually holds");
  } finally {
    await db.execute(sql`DELETE FROM federated_instances WHERE tenant_id = ${TENANT}`).catch(() => undefined);
  }
}

await live();
console.log(`\nFederated key lookup: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
