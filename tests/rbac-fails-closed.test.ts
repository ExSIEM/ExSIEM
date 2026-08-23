/**
 * An unreadable role table must not grant permissions.
 *
 * `resolvePermissions` caught every database error with an EMPTY catch block and
 * fell through to `BUILTIN_PERMISSIONS[roleName]`. The comment defended it:
 * "fail-safe, not fail-open: the built-in set is the same privilege the hierarchy
 * would have granted."
 *
 * It is not the same privilege. `BUILTIN_PERMISSIONS.admin` carries `backups:*`
 * and `agents:*`; NEITHER seeder grants them (`seedDefaultRoles.ts`,
 * `fullIntegrationSeeder.ts` both stop at `ai:*`). So on a **stock install with
 * no role customization at all**, a role-table error handed an admin two
 * permission families their persisted row never contained — and the docstring
 * claiming the built-ins "mirror seedDefaultRoles" was simply wrong.
 *
 * Three conditions were collapsing onto one `perms === undefined` check:
 *   query succeeded, no row      → built-in set is CORRECT (backward compat)
 *   query succeeded, row found   → the row governs
 *   query THREW                  → we do not know, and must deny
 *
 * Two aggravators, both fixed here:
 *   • The fabricated set was CACHED for 30s, so one transient blip elevated
 *     privilege across subsequent healthy requests.
 *   • `requirePermission`'s catch comments "On an unexpected error, fail CLOSED"
 *     — but it was unreachable for the case it was written for, because
 *     `resolvePermissions` swallowed the error itself. The guarantee was written
 *     down and not delivered.
 *
 * The state machine mirrors `server/aiAclState.ts`, which had already learned
 * this for the AI ACL: an unanswered authorization question denies.
 *
 * Behavioural, not source-regex: the role query is forced to throw and the real
 * exported functions are asked what they decide.
 *
 * Run: npx tsx tests/rbac-fails-closed.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgres://u:p@localhost:5432/db";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "x".repeat(64);

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const { db } = await import("../server/db");
const rbac = await import("../server/rbac");
const { userHasPermission, userPermissionDecision, invalidatePermissionCache, requirePermission } = rbac as any;

const ADMIN = { role: "admin", tenantId: "t-rbac-probe" };
const realSelect = (db as any).select;
const boom = () => { throw new Error("forced role-table outage"); };

async function withOutage<T>(fn: () => Promise<T>): Promise<T> {
  (db as any).select = boom;
  invalidatePermissionCache();
  try { return await fn(); } finally { (db as any).select = realSelect; invalidatePermissionCache(); }
}

console.log("\n=== an unreadable role table grants nothing ===");
{
  // The audit's own probe, run against the real functions.
  const r = await withOutage(async () => ({
    integrationsDelete: await userHasPermission(ADMIN, "integrations:delete"),
    usersDelete: await userHasPermission(ADMIN, "users:delete"),
    aiUse: await userHasPermission(ADMIN, "ai:use"),
  }));
  ok(r.integrationsDelete === false, "integrations:delete is denied during a role-table outage");
  ok(r.usersDelete === false, "…as is users:delete");
  ok(r.aiUse === false, "…as is ai:use");

  // The two families that make this reproduce on a STOCK install: they are in
  // BUILTIN_PERMISSIONS.admin and in neither seeder.
  const stock = await withOutage(async () => ({
    backups: await userHasPermission(ADMIN, "backups:delete"),
    agents: await userHasPermission(ADMIN, "agents:delete"),
  }));
  ok(stock.backups === false,
    "backups:* is denied — it is in the built-in admin set and in NO seeder, so granting it was an expansion on a default install");
  ok(stock.agents === false, "…and agents:* likewise");
}

console.log("\n=== 'could not determine' is distinct from 'refused' ===");
{
  const decision = await withOutage(() => userPermissionDecision(ADMIN, "integrations:delete"));
  ok(decision === "unavailable",
    `the outage reports \`unavailable\`, not \`denied\` — an operator must be able to tell an outage from a misconfigured role  [${decision}]`);

  // …and the middleware turns that into 503, not 403.
  const mw = requirePermission("integrations:delete");
  let status = 0; let body: any = null;
  const res: any = { status(c: number) { status = c; return res; }, json(b: any) { body = b; return res; } };
  let nexted = false;
  await withOutage(() => mw({ user: ADMIN } as any, res, () => { nexted = true; }));
  ok(!nexted, "requirePermission does not admit the request during an outage");
  ok(status === 503, `…it answers 503, not 403  [${status}]`);
  ok(body?.error === "permission_state_unavailable", "…with a machine-readable unavailable state");
}

console.log("\n=== a superadmin and a genuine denial are unchanged ===");
{
  const su = await withOutage(() => userHasPermission({ role: "superadmin", tenantId: "t" }, "users:delete"));
  ok(su === true, "superadmin is short-circuited before any lookup and is unaffected");

  // A real (non-outage) resolution still denies what it should. No DB here, so
  // this exercises the no-row → builtin path, which must survive.
  invalidatePermissionCache();
  const viewerDecision = await userPermissionDecision({ role: "viewer", tenantId: null }, "users:delete");
  ok(viewerDecision === "denied",
    `a viewer is DENIED users:delete through the ordinary path, not reported unavailable  [${viewerDecision}]`);
  const viewerRead = await userPermissionDecision({ role: "viewer", tenantId: null }, "logs:read");
  ok(viewerRead === "granted",
    `…and still granted what the built-in set does carry, so the no-row backward-compatibility path survives  [${viewerRead}]`);
}

console.log("\n=== an unavailable answer is never cached ===");
{
  // Cache the outage answer, restore the DB, and ask again. If "unavailable" had
  // been cached the second answer would still be unavailable; if the FABRICATED
  // built-in set had been cached (the original defect) the second answer would be
  // a stale grant. Either way the cache must not carry a non-answer forward.
  invalidatePermissionCache();
  (db as any).select = boom;
  await userPermissionDecision(ADMIN, "logs:read");
  (db as any).select = realSelect;
  const second = await userPermissionDecision(ADMIN, "logs:read");
  ok(second !== "unavailable",
    `once the role table is readable again the next decision is re-resolved, not served from a cached non-answer  [${second}]`);
  invalidatePermissionCache();

  const src = readFileSync(join(ROOT, "server", "rbac.ts"), "utf8");
  const fn = src.slice(src.indexOf("async function resolvePermissions"), src.indexOf("export function invalidatePermissionCache"));
  const body = fn.replace(/\/\*[\s\S]*?\*\//g, "").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
  ok(/return \{ status: "unavailable"/.test(body) && body.indexOf('return { status: "unavailable"') < body.indexOf("permCache.set"),
    "…structurally: the unavailable branch returns BEFORE permCache.set, so it cannot be written to the cache at all");
  ok(!/\} catch \{\s*\n\s*\}/.test(body) && !/\} catch \{\s*\}/.test(body),
    "the empty catch block that swallowed every role-table error is gone");
}

console.log("\n=== a real driver rejection is the same answer as a synchronous throw ===");
{
  // `boom` above throws synchronously from db.select(). A real outage does not:
  // the query builder is constructed fine and the AWAIT rejects, which is a
  // different path through resolvePermissions' try. Verified against a genuine
  // failed query too — renaming the roles table out from under a live server
  // produces this shape — but the cheap version belongs in the gate.
  const rejecting = () => ({
    from: () => ({ where: () => Promise.reject(new Error("terminating connection due to administrator command")) }),
  });
  invalidatePermissionCache();
  (db as any).select = rejecting;
  try {
    const decision = await userPermissionDecision(ADMIN, "integrations:delete");
    ok(decision === "unavailable", `an awaited query rejection also reports unavailable  [${decision}]`);
    ok((await userHasPermission(ADMIN, "backups:delete")) === false,
      "…and still grants nothing from the built-in set");
  } finally {
    (db as any).select = realSelect;
    invalidatePermissionCache();
  }
}

console.log("\n=== the built-ins are not quietly reconciled to the seeders ===");
{
  // The honest fix is to stop reaching the built-in set on error — NOT to widen
  // the seeders so the two agree. If a future change grants backups:*/agents:* in
  // a seeder, that is a real privilege decision and should not be made silently
  // to make this test pass.
  const seed = readFileSync(join(ROOT, "server", "seedDefaultRoles.ts"), "utf8");
  const adminSeed = seed.slice(seed.indexOf("name: 'admin'") >= 0 ? seed.indexOf("name: 'admin'") : 0, seed.indexOf("analyst"));
  ok(!/backups:\*/.test(adminSeed) && !/agents:\*/.test(adminSeed),
    "the seeded admin role still does NOT carry backups:* / agents:* — the divergence is documented, not papered over");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
