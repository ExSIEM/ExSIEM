/**
 * Live-query result callback: terminal-state guard + bounded failed payload
 * (WS/live-query audit F1, F2).
 *
 *  F1 (MEDIUM) — updateAgentActionStatus guards its terminal transition (only
 *  advances a row still in {pending,sent,acknowledged}), but the sibling
 *  updateAgentQueryStatus wrote unconditionally. So a query the TTL sweep already
 *  flipped to "expired" could be silently RESURRECTED to "completed" by a
 *  late/replayed result (the HMAC covers only agentId|type|params|createdAt — not
 *  the rows or status, and there is no nonce), and a compromised agent transport
 *  could overwrite the result repeatedly. updateAgentQueryStatus now mirrors the
 *  action guard.
 *
 *  F2 (LOW) — the failed-query error blob was stored verbatim under only the 10 MB
 *  body cap (the completed path runs boundResult). The failed path now caps the
 *  serialized payload.
 *
 * Source-invariant on storage.ts + routes.ts.
 *
 * Usage: npx tsx tests/live-query-result-guard.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const storage = readFileSync(join(__dirname, "..", "server", "storage.ts"), "utf8");
const routes = readRouteSource();

console.log("F1 — updateAgentQueryStatus has the terminal-state guard (storage.ts):");
// Target the DatabaseStorage implementation (the one that uses db.update(agentQueries)).
const fnIdx = storage.indexOf("async updateAgentQueryStatus(id: string, status: string, result?: any, rowCount?: number): Promise<AgentQuery> {\n    const patch");
const fnBody = storage.slice(fnIdx, fnIdx + 1900);
ok(fnIdx !== -1, "DatabaseStorage.updateAgentQueryStatus located");
ok(
  /isTerminal\s*=\s*status === "completed" \|\| status === "failed"/.test(fnBody),
  "computes an isTerminal flag",
);
ok(
  /isTerminal[\s\S]{0,120}?inArray\(agentQueries\.status,\s*\["pending",\s*"sent"\]\)/.test(fnBody),
  "a terminal transition only advances a query still in {pending,sent}",
);
ok(
  !/\.where\(eq\(agentQueries\.id, id\)\)\s*\.returning\(\);\s*\n\s*return updated;/.test(fnBody),
  "the old unconditional .where(eq(id)).returning() write is gone",
);
ok(
  /select\(\)\.from\(agentQueries\)\.where\(eq\(agentQueries\.id, id\)\)[\s\S]{0,40}?return current/.test(fnBody),
  "when the guarded update matches nothing, the current row is returned",
);

console.log("\nF2 — failed-query payload is size-bounded (routes.ts):");
const rIdx = routes.indexOf('if (status === "failed")');
const rBody = routes.slice(rIdx, rIdx + 900);
ok(rIdx !== -1, "failed-status branch located");
ok(
  /FAILED_PAYLOAD_CAP\s*=\s*\d+/.test(rBody) && /serialized\.length\s*>\s*FAILED_PAYLOAD_CAP/.test(rBody),
  "the failed error blob is capped by serialized size",
);
ok(
  /truncated:\s*true/.test(rBody),
  "an over-cap payload is truncated with a flag",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
