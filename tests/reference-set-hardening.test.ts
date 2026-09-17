/**
 * Reference-set membership hardening (dashboards/refset audit F1, F3, F4).
 *
 *  F1 (MEDIUM, cross-tenant) — the detection pipeline builds its membership cache
 *  from getAllReferenceSetValues(), which took a flat `LIMIT 1000000` across ALL
 *  tenants with NO ordering. Once total entries exceeded the cap the truncation
 *  dropped an arbitrary, nondeterministic subset — including OTHER tenants'
 *  entries — silently disabling their in_referenceset detections (a cross-tenant
 *  detection bypass one tenant could trigger by bulk-loading its own sets). Now
 *  capped PER TENANT via ROW_NUMBER() PARTITION BY tenant_id, so one tenant's
 *  growth can only ever truncate its own tail.
 *
 *  F3 (LOW-MED) — reference-set values had no per-value length cap; every value is
 *  held in the in-process membership Set on every node, so multi-MB values were a
 *  memory-pressure DoS. addReferenceSetEntries now caps each value to 1 KiB.
 *
 *  F4 (LOW) — create accepted an arbitrary `owner` from the body and passed
 *  `isPublic` through; both are now server-controlled / dropped.
 *
 * Source-invariant on storage.ts + routes.ts.
 *
 * Usage: npx tsx tests/reference-set-hardening.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts): the reference-set routes
// moved to server/routes/referenceSets.ts and a read of routes.ts alone missed them.
import { readRouteSource } from "./_route-source";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const storage = readFileSync(join(__dirname, "..", "server", "storage.ts"), "utf8");
const routes = readRouteSource();

console.log("F1 — membership cache is capped PER TENANT (storage.ts):");
const fnIdx = storage.indexOf("async getAllReferenceSetValues");
const fnBody = storage.slice(fnIdx, fnIdx + 1400);
ok(fnIdx !== -1, "getAllReferenceSetValues located");
ok(
  !/\.limit\(1000000\)/.test(fnBody),
  "the flat global LIMIT 1000000 is gone",
);
ok(
  /ROW_NUMBER\(\)\s*OVER\s*\(\s*PARTITION BY rse\.tenant_id/i.test(fnBody),
  "uses ROW_NUMBER() PARTITION BY tenant_id (per-tenant cap)",
);
ok(
  /ORDER BY rse\.created_at/i.test(fnBody),
  "orders deterministically so truncation hits the tenant's own tail",
);
ok(
  /rn\s*<=\s*\$\{PER_TENANT_CAP\}/.test(fnBody) && /PER_TENANT_CAP\s*=\s*\d+/.test(fnBody),
  "a per-tenant cap bounds each tenant independently",
);

console.log("\nF3 — per-value length cap (storage.ts):");
const addIdx = storage.indexOf("async addReferenceSetEntries");
const addBody = storage.slice(addIdx, addIdx + 700);
ok(
  /MAX_VALUE_LEN\s*=\s*1024/.test(addBody) && /\.slice\(0,\s*MAX_VALUE_LEN\)/.test(addBody),
  "each value is truncated to 1 KiB before storage/cache",
);

console.log("\nF4 — owner/isPublic not client-controlled (routes.ts):");
const postIdx = routes.indexOf('app.post("/api/reference-sets"');
const postBody = routes.slice(postIdx, routes.indexOf("app.patch", postIdx));
ok(
  /owner:\s*userId/.test(postBody) && !/owner:\s*req\.body\.owner/.test(postBody),
  "owner is forced to the creator (not an arbitrary body value)",
);
ok(
  /delete refSetData\.isPublic/.test(postBody),
  "isPublic is dropped on create (no defined cross-tenant semantics)",
);
const patchIdx = routes.indexOf('app.patch("/api/reference-sets/:id"');
const patchBody = routes.slice(patchIdx, patchIdx + 900);
ok(
  !/updateData\.isPublic\s*=\s*isPublic/.test(patchBody),
  "isPublic is not accepted on PATCH either",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
