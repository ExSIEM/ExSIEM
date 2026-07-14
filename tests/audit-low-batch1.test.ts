/**
 * Audit LOW-tier cleanups (batch 1).
 *
 *  L7 — aiModelProvider SDK-client caches never evicted expired entries, so they
 *       grew unbounded with many models / rotating keys. pruneClientCache now
 *       reaps expired entries and enforces a hard cap.
 *  L4 — sendScheduledReportEmail put all recipients in `to`, exposing the whole
 *       distribution list to every recipient. It now bcc's a >1-recipient list
 *       behind a neutral To (mirroring the maintenance-alert path).
 *  L5 — the operations-dashboard card `trend` was a hard-coded "+0%" the client
 *       only rendered for up/down, so the indicator was permanently dead. The
 *       field is removed on both sides.
 *
 * Usage: npx tsx tests/audit-low-batch1.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@127.0.0.1:1/t";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (p: string) => readFileSync(join(__dirname, "..", p), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

async function main() {
  console.log("\n=== L7: pruneClientCache bounds the SDK-client cache ===");
  const { pruneClientCache } = await import("../server/aiModelProvider.ts");
  const now = 1_000_000;
  // Expired entries are reaped.
  const c1 = new Map<string, { client: any; expiry: number }>([
    ["a", { client: {}, expiry: now - 1 }],   // expired
    ["b", { client: {}, expiry: now + 10_000 }], // live
    ["c", { client: {}, expiry: now - 50 }],   // expired
  ]);
  pruneClientCache(c1 as any, now);
  ok(c1.size === 1 && c1.has("b"), "expired entries are evicted, live entries kept");

  // Hard cap: 600 live entries → capped to 500, oldest-first eviction.
  const c2 = new Map<string, { client: any; expiry: number }>();
  for (let i = 0; i < 600; i++) c2.set(`k${i}`, { client: {}, expiry: now + 60_000 });
  pruneClientCache(c2 as any, now);
  ok(c2.size === 500, "the cache is hard-capped at 500 entries");
  ok(!c2.has("k0") && c2.has("k599"), "oldest entries evicted first (insertion order), newest retained");

  // Called on the insert path in both client factories.
  const amp = read("server/aiModelProvider.ts");
  ok((amp.match(/pruneClientCache\((openai|anthropic)ClientCache\)/g) || []).length === 2,
    "pruneClientCache runs before both the OpenAI and Anthropic cache inserts");

  console.log("\n=== L4: scheduled-report email bcc's a distribution list ===");
  const email = read("server/emailService.ts");
  ok(/const envelope = to\.length > 1 \? \{ to: from, bcc: to \} : \{ to \}/.test(email),
    "sendScheduledReportEmail uses bcc (neutral To) for >1 recipient, plain To for one");
  ok(!/mailService\.send\(\{\s*\n?\s*to,\s*\n\s*from: process\.env\.EMAIL_FROM/.test(email),
    "the raw multi-recipient `to` array is no longer passed directly to the scheduled-report send");

  console.log("\n=== L5: the dead operations-dashboard trend indicator is removed ===");
  const server = read("server/routes/productionSiem.ts");
  const cards = server.slice(server.indexOf("cards: ["), server.indexOf("cards: [") + 700);
  ok(!/trend:\s*["']\+0%["']/.test(cards), "the server no longer emits a hard-coded trend: \"+0%\" on the summary cards");
  const client = read("client/src/pages/operations-dashboard.tsx");
  ok(!/card\.trend/.test(client), "the client no longer reads card.trend (the always-dead up/down branch is gone)");
  ok(!/\btrend:\s*string/.test(client), "the client card interface dropped the trend field");
  ok(!/TrendingUp|TrendingDown/.test(client), "the now-unused trend icons are no longer imported");

  console.log(`\n=== audit-low-batch1: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) { console.log("FAILURES"); process.exit(1); }
  console.log("LOW-tier cleanups: bounded AI client cache, bcc'd report recipients, removed dead trend UI.");
  process.exit(0);
}

main().catch((e) => { console.error("FATAL", e); process.exit(1); });
