/**
 * Cloud/log-source create is tenant-pinned for non-superadmins (cloud-connector
 * audit F1, HIGH).
 *
 * POST /api/siem/log-sources took its target tenant from `req.body.tenantId ||
 * req.tenantId` for EVERYONE. requireAdmin admits an ordinary tenant-level admin,
 * and enforceTenantIsolation evaluates `?tenantId OR body.tenantId` with the QUERY
 * winning — so a tenant-A admin could POST `?tenantId=<own>` (satisfying the
 * isolation guard) with body `{tenantId:<victim>}`, creating an ingest source
 * OWNED BY the victim tenant. The response returns a valid webhook ingest token
 * for that source → cross-tenant log injection / data poisoning (bury an
 * intrusion, fabricate evidence, burn the victim's quota).
 *
 * The fix mirrors the compliance-report and EDR-create routes: only a superadmin's
 * body.tenantId is honored; a regular admin is pinned to their session tenant.
 *
 * Source-invariant on productionSiem.ts.
 *
 * Usage: npx tsx tests/log-source-tenant-pin.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readFileSync(join(__dirname, "..", "server", "routes", "productionSiem.ts"), "utf8");

const rIdx = src.indexOf('router.post("/log-sources"');
const body = src.slice(rIdx, src.indexOf("logSourceCreateSchema.safeParse", rIdx));
ok(rIdx !== -1, "POST /log-sources handler located");

console.log("Tenant target is pinned for non-superadmins:");

// The old unconditional `body.tenantId || req.tenantId` derivation is gone.
ok(
  !/const tenantId = \(req\.body\?\.tenantId as string\) \|\| \(req as any\)\.tenantId;/.test(body),
  "the unconditional body.tenantId-wins derivation is removed",
);

// The new derivation gates body.tenantId behind isSuperAdmin.
ok(
  /isSuperAdmin\s*\?\s*\(\(req\.body\?\.tenantId as string\)\s*\|\|\s*\(req as any\)\.tenantId\)\s*:\s*\(req as any\)\.tenantId/.test(body),
  "body.tenantId is honored ONLY for a superadmin; a regular admin uses req.tenantId",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
