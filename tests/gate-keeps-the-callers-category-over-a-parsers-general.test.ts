/** ExSIEM — release regression test. */
/**
 * The log gate runs every stored line through the parsers, and when a parser
 * labels a line with a catch-all category the CALLER's category must survive:
 * the receiver knows what it is shipping (an HEC sourcetype, an agent's event
 * class, a query pack's 'agent_query_pack'); the parser only saw the text.
 *
 * On 2026-11-03 the deferral list was raw/unknown/generic/other — and the
 * key=value parser labels every line it reads 'general'. A query-pack event
 * ("… new processes on host: name=ncat user=root") matched it, and the category
 * the pack had set was stored as 'general'; nothing keyed on 'agent_query_pack'
 * could find it. A parser that assigns no category at all lost the caller's the
 * same way.
 *
 * Pins:
 *   1. a key=value line the generic parser reads keeps the caller's category;
 *   2. a line no parser reads keeps it too;
 *   3. a parser's SPECIFIC category still wins (a Windows 4625 is 'authentication',
 *      whatever the caller said);
 *   4. the deferral list names 'general' and an absent category defers.
 *
 * Shown to fail: drop 'general' from GENERIC_CATS in server/logGate.ts — pins 1
 * and 4 go red.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

let passed = 0;
let failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); }
}
const { gateLog } = await import("../server/logGate");
const here = dirname(fileURLToPath(import.meta.url));

console.log("\n── 1–3. the caller's category survives a catch-all parse, not a specific one ──");
{
  const kv = await gateLog("[query pack Ports] new processes on probe-host: name=ncat user=root", "probe-host", "error", "agent_query_pack");
  ok(kv.action === "store" && kv.category === "agent_query_pack", `a key=value line keeps the caller's category (stored as "${kv.category}", ${kv.reason})`);
  const plain = await gateLog("[query pack Ports] new listening_ports on probe-host: 4444/tcp", "probe-host", "warn", "agent_query_pack");
  ok(plain.action === "store" && plain.category === "agent_query_pack", `a line no parser reads keeps it too ("${plain.category}", ${plain.reason})`);
  const win = await gateLog("An account failed to log on. EventID: 4625 Account Name: bob Workstation Name: WS01 Source Network Address: 10.0.0.5", "WS01", "warn", "agent_query_pack");
  ok(win.action === "store" && win.category === "authentication",
    `a parser's specific category still wins over the caller's (a Windows 4625 stored as "${win.category}", ${win.reason})`);
}

console.log("\n── 4. the deferral rule in source ──");
{
  const src = readFileSync(join(here, "..", "server", "logGate.ts"), "utf8");
  ok(/const GENERIC_CATS = new Set\(\[[^\]]*'general'[^\]]*\]\);/.test(src), "GENERIC_CATS names 'general'");
  ok(/\(!parsed\.category \|\| GENERIC_CATS\.has\(parsed\.category\)\) \? \(category \|\| parsed\.category\) : parsed\.category/.test(src), "an absent parser category defers to the caller's");
}

console.log(`\n${failed ? "❌" : "✅"} gate-keeps-the-callers-category-over-a-parsers-general: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
