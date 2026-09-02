/**
 * A tenant selection binds every role, and a missing tenant must never widen a
 * query.
 *
 * WHAT WAS WRONG THE FIRST TIME. main's tenancy sweep made requestTenantId()
 * return `string | null` and passed the result straight to `eq(column, tenantId)`
 * on NOT NULL columns, guarded only by an earlier `if (!isSuperAdmin &&
 * !tenantId) return 400`. TypeScript cannot carry that guard through the later
 * ternary, so five call sites failed to compile. The quick repair — drop the
 * clause when tenantId is null and let `and()` ignore the undefined — compiles,
 * and converts a type error into a tenant-isolation break.
 *
 * WHAT WAS WRONG THE SECOND TIME, AND WHY THIS FILE WAS RENAMED. The helper that
 * fixed it took `isSuperAdmin` and returned undefined for ANY superadmin, and
 * THIS TEST ASSERTED THAT AS INTENDED — "superadmin: no tenant predicate
 * (unscoped by design)". It is the aggregate-view behaviour, and it is only
 * correct when the operator actually asked for the aggregate view. `isSuperAdmin`
 * is a role; the aggregate view is a SELECTION, and the helper could not tell
 * them apart. So with "Audit Tenant Alpha" showing in the top bar, the Build 57
 * extended audit found the source list returning seven Default Organization
 * sources and 11,110,554 events that belong to another tenant (XTEN-001) — and
 * nine by-id routes behind it where a superadmin could read, edit, DELETE or
 * rotate the ingest token of another tenant's source by pasting its id.
 *
 * A gate that pins the wrong invariant is worse than no gate: it makes the
 * defect look deliberate. The rule is the one assertTenantAccess() has enforced
 * since B50-UI-003 — a superadmin's reach follows their WORKSPACE, not their
 * role alone, and cross-tenant reach lives in the explicit "All tenants" view.
 *
 * WHAT THIS ASSERTS. That workspacePredicate's outcomes are the right ones:
 * scoped for a normal user, scoped for a superadmin with a tenant SELECTED,
 * unscoped only for the explicit aggregate view, and a THROW — never a silent
 * undefined — when there is no tenant to be had.
 */
// A PLACEHOLDER, not a database. Several server modules reach server/db, which
// throws at IMPORT time when DATABASE_URL is unset, and this gate runs in the
// DB-free `typecheck-and-tests` lane. Nothing here opens a connection.
//
// The server imports below are DYNAMIC for the same reason: ESM hoists every
// static import above this assignment, so one static server import is enough to
// reach server/db before the placeholder is set — which is why the line alone
// was not sufficient where it already existed.
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { eq } from "drizzle-orm";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

process.env.SESSION_SECRET ||= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ||= "x".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";

// The shapes enforceTenantIsolation actually produces, named for the selection
// the operator made in the top-bar switcher.
const asUser = (tenantId: string) => ({ isSuperAdmin: false, tenantId, user: { tenantId } });
const asSuperadminViewing = (tenantId: string) => ({ isSuperAdmin: true, tenantId, user: { tenantId: "superadmin-home" } });
const asSuperadminAllTenants = () => ({ isSuperAdmin: true, tenantId: null, viewAllTenants: true, user: { tenantId: "superadmin-home" } });
const asNobody = () => ({ isSuperAdmin: false, tenantId: null, user: {} });

const boundValues = (p: any): string[] =>
  (p?.queryChunks ?? []).flatMap((c: any) => (c && typeof c === "object" && "value" in c ? [String(c.value)] : []));

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  A selection binds every role; a missing tenant fails closed");
  console.log("═══════════════════════════════════════════════════════════════");

  const { workspacePredicate } = await import("../server/routes/productionSiem");
  const { logIngestionSources } = await import("@shared/schema");
  const col = (logIngestionSources as any).tenantId;

  console.log("\n=== a selected tenant scopes the query, whatever the role ===");
  {
    const scoped = workspacePredicate(col, asUser("tenant-a"));
    ok(scoped !== undefined, "normal user: a tenant predicate is returned");
    ok(boundValues(scoped).includes("tenant-a"), "…binding the tenant they are in");

    // THE ONE XTEN-001 WAS. A superadmin with Alpha selected is an Alpha
    // workspace, not an unscoped one.
    const sup = workspacePredicate(col, asSuperadminViewing("tenant-alpha"));
    ok(sup !== undefined,
      "superadmin with a tenant SELECTED: still scoped — the top bar said Alpha, so the query must say Alpha");
    ok(boundValues(sup).includes("tenant-alpha"),
      "…binding the tenant that is selected, not the superadmin's own");
    ok(!boundValues(sup).includes("superadmin-home"),
      "…and specifically NOT falling back to their own tenant, which is what requestTenantId() would do here");

    const other = workspacePredicate(col, asUser("tenant-b"));
    ok(boundValues(other).includes("tenant-b") && !boundValues(other).includes("tenant-a"),
      "control: a different tenant produces a different bound value (the argument is actually used)");
  }

  console.log("\n=== the explicit aggregate view is the one unscoped case ===");
  {
    // Cross-tenant reach is a deliberate feature, reached by choosing "All
    // tenants" — never a side effect of holding a role.
    ok(workspacePredicate(col, asSuperadminAllTenants()) === undefined,
      "superadmin in the explicit All-tenants view: unscoped, as designed");
    ok(workspacePredicate(col, { isSuperAdmin: true, tenantId: null, user: {} }) === undefined,
      "…and a null selection without the flag is treated the same way");
    ok(workspacePredicate(col, { isSuperAdmin: false, tenantId: null, viewAllTenants: true, user: { tenantId: "tenant-a" } }) !== undefined,
      "a NON-superadmin cannot reach the aggregate view by sending the flag — the role still gates it");
  }

  console.log("\n=== no tenant at all fails closed, and loud ===");
  {
    // Returning undefined here would drop the tenant clause and hand a
    // tenant-less caller every tenant's rows.
    let threw = false;
    let returned: unknown = "not-called";
    try { returned = workspacePredicate(col, asNobody()); } catch { threw = true; }
    ok(threw, "non-superadmin with NO tenant: throws — it must not return undefined and silently unscope the query");
    ok(returned === "not-called", "…and returns nothing at all (no fall-through value)");
  }

  console.log("\n=== the call sites use it, and the superseded helper is gone ===");
  {
    const { readFileSync } = await import("fs");
    const { join } = await import("path");
    const src = readFileSync(join(process.cwd(), "server/routes/productionSiem.ts"), "utf8");

    ok(!/export function tenantPredicate\(/.test(src),
      "the role-only helper is deleted, not merely unused — an unused one is the next route's footgun");
    const raw = src.match(/isSuperAdmin\s*\n?\s*\?\s*eq\([a-zA-Z]+\.id/g) ?? [];
    ok(raw.length === 0,
      `no call site branches on isSuperAdmin to build a where clause by hand (found ${raw.length})`);
    const sites = (src.match(/workspacePredicate\(/g) ?? []).length;
    ok(sites >= 10, `every by-id site goes through the helper (${sites} occurrences: 9 call sites + the definition)`);

    // XTEN-001 itself: the LIST route must scope on the selection, and must not
    // reach for requestTenantId() to decide whether the aggregate view is on.
    const list = src.slice(src.indexOf('router.get("/log-sources"'), src.indexOf('router.get("/log-sources"') + 2500);
    ok(/viewAllTenants/.test(list),
      "the source list decides the aggregate view from the middleware's own flag");
    ok(/conditions\.push\(eq\(logIngestionSources\.tenantId/.test(list),
      "…and otherwise constrains the query to the selected tenant");
    ok(!/if \(tenantId\) \{\s*conditions\.push/.test(list),
      "…rather than `if (tenantId)`, which is never false for a superadmin and would silently shrink All-tenants to one tenant");
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Workspace predicate: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n  - " + fails.join("\n  - "));
    console.log("\nA dropped tenant clause does not look like a bug in the response —");
    console.log("it looks like more data.");
    process.exit(1);
  }
  console.log("\n✅ a selection binds every role, and a missing tenant fails closed.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
