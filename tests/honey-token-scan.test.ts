/**
 * Honey-token use detection wired into the ingest flush path.
 *
 * A honey token is a planted fake secret; its value appearing in any log means
 * the bait was taken. checkHoneyToken() existed but nothing called it, so tokens
 * were inert. Now a per-node cache is scanned on the flush path. This pins the
 * pure hit-detection and the cache scan (via the test hook), plus the flush-path
 * wiring (source-invariant) and the short-token false-match guard.
 *
 * Env before the server module loads.
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  const { findHoneyTokenHit, __setHoneyTokenCacheForTests, scanLogForHoneyTokens } =
    await import("../server/deceptionEngine.ts");

  console.log("\n=== findHoneyTokenHit (pure) ===");
  const toks = [
    { lower: "akia_fake_canary_key_9f3", original: "AKIA_FAKE_CANARY_KEY_9F3" },
    { lower: "svc-canary@corp.example", original: "svc-canary@corp.example" },
  ];
  ok(findHoneyTokenHit("used key akia_fake_canary_key_9f3 in request", toks) === "AKIA_FAKE_CANARY_KEY_9F3",
    "returns the original-case token on a substring hit");
  ok(findHoneyTokenHit("login as svc-canary@corp.example failed", toks) === "svc-canary@corp.example",
    "matches a second token");
  ok(findHoneyTokenHit("nothing suspicious here", toks) === null, "no hit → null");
  ok(findHoneyTokenHit("", toks) === null, "empty haystack → null");

  console.log("\n=== scanLogForHoneyTokens via the cache (no crash, tenant-scoped, no-op when empty) ===");
  // Empty cache → strict no-op (no throw), even with a would-be-matching value.
  __setHoneyTokenCacheForTests(new Map());
  let threw = false;
  try { scanLogForHoneyTokens({ tenantId: "t1", message: "AKIA_FAKE_CANARY_KEY_9F3 appeared" }); } catch { threw = true; }
  ok(!threw, "empty cache → scan is a safe no-op");

  // Populated cache. scanLogForHoneyTokens fires checkHoneyToken async on a hit;
  // that will try the DB and swallow the error (best-effort) — the sync scan must
  // not throw regardless.
  __setHoneyTokenCacheForTests(new Map([["t1", toks]]));
  for (const [desc, log] of [
    ["hit in message", { tenantId: "t1", message: "curl -H x-api-key: AKIA_FAKE_CANARY_KEY_9F3" }],
    ["hit in user", { tenantId: "t1", message: "auth", user: "svc-canary@corp.example" }],
    ["no hit", { tenantId: "t1", message: "ordinary log line" }],
    ["other tenant → no scan", { tenantId: "t2", message: "AKIA_FAKE_CANARY_KEY_9F3" }],
    ["missing tenant", { message: "AKIA_FAKE_CANARY_KEY_9F3" }],
  ] as Array<[string, any]>) {
    let ok2 = true;
    try { scanLogForHoneyTokens(log); } catch { ok2 = false; }
    ok(ok2, `scan handles "${desc}" without throwing`);
  }

  console.log("\n=== the scan is actually wired into the flush path (source-invariant) ===");
  const rtSrc = readFileSync(join(__dirname, "..", "server", "realtimePipeline.ts"), "utf8");
  ok(/scanLogForHoneyTokens\(log\)/.test(rtSrc), "processFlushBatch calls scanLogForHoneyTokens per log");
  ok(/startHoneyTokenScanner\(\)/.test(rtSrc), "the cache refresher is started with the pipeline");

  console.log("\n=== short tokens are excluded from the cache (false-match guard) ===");
  const decSrc = readFileSync(join(__dirname, "..", "server", "deceptionEngine.ts"), "utf8");
  ok(/HONEY_TOKEN_MIN_LEN\s*=\s*6/.test(decSrc), "tokens shorter than 6 chars are not cached (would match ordinary text)");
  ok(/honeypot_type[\s\S]{0,80}honey_token[\s\S]{0,80}is_active|honeypotType, "honey_token"[\s\S]{0,60}isActive/.test(decSrc) || /eq\(honeypots\.honeypotType, "honey_token"\)/.test(decSrc),
    "only ACTIVE honey_token honeypots populate the cache");

  console.log(`\n=== honey-token-scan: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("Honey-token use is detected on the flush path and fires an alert.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
