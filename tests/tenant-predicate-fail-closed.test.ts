/**
 * A missing tenant must never widen a query.
 *
 * WHAT WAS WRONG. main's tenancy sweep made requestTenantId() return
 * `string | null` and then passed the result straight to `eq(column, tenantId)`
 * on NOT NULL columns, guarded only by an earlier `if (!isSuperAdmin &&
 * !tenantId) return 400`. TypeScript cannot carry that guard through the later
 * ternary, so five call sites in server/routes/productionSiem.ts failed to
 * compile — `tsc` exited non-zero on main, which fails the build.
 *
 * WHY THE OBVIOUS FIX IS THE DANGEROUS ONE. The quick repair is to make the
 * tenant clause optional: drop it when tenantId is null and let `and()` ignore
 * the undefined. That compiles, and it converts a type error into a tenant-
 * isolation break — a user with no tenant context would receive an UNFILTERED
 * query returning every tenant's rows.
 *
 * WHAT THIS ASSERTS. Not that the helper exists. That its three outcomes are the
 * right three: unscoped for a superadmin (deliberate), scoped for a normal user,
 * and a THROW — never a silent undefined — when a non-superadmin arrives with no
 * tenant. The throw is unreachable while the route guards stand; it is what
 * makes removing one of them fail loudly instead of quietly.
 */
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

async function main(): Promise<void> {
  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log("  A missing tenant must never widen a query");
  console.log("═══════════════════════════════════════════════════════════════");

  const { tenantPredicate } = await import("../server/routes/productionSiem");
  const { logIngestionSources } = await import("@shared/schema");
  const col = (logIngestionSources as any).tenantId;

  // A superadmin is unscoped ON PURPOSE — that is the feature the sweep added.
  ok(tenantPredicate(col, true, "tenant-a") === undefined,
    "superadmin: no tenant predicate (unscoped by design)");
  ok(tenantPredicate(col, true, null) === undefined,
    "superadmin with no tenant: still unscoped, not an error");

  // A normal user is scoped, and the predicate is a real one.
  const scoped = tenantPredicate(col, false, "tenant-a");
  ok(scoped !== undefined, "normal user: a tenant predicate is returned");
  ok(String((scoped as any)?.queryChunks ?? scoped).length > 0,
    "…and it is a real SQL predicate, not an empty object");

  // Control: the helper can tell two tenants apart, so "returns something" is
  // not the same as "returns the right thing".
  // Compare the bound PARAMETERS, not the object graph: a Drizzle SQL node holds
  // a back-reference to its table, so JSON.stringify on it is circular.
  const boundValues = (p: any): string[] =>
    (p?.queryChunks ?? []).flatMap((c: any) => (c && typeof c === "object" && "value" in c ? [String(c.value)] : []));
  const other = tenantPredicate(col, false, "tenant-b");
  ok(boundValues(scoped).includes("tenant-a"), "control: the predicate binds the tenant it was given");
  ok(boundValues(other).includes("tenant-b") && !boundValues(other).includes("tenant-a"),
    "control: a different tenant produces a different bound value (the argument is actually used)");

  // THE ONE THAT MATTERS. Returning undefined here would drop the tenant clause
  // and hand a tenant-less user every tenant's rows.
  let threw = false;
  let returned: unknown = "not-called";
  try { returned = tenantPredicate(col, false, null); } catch { threw = true; }
  ok(threw, "non-superadmin with NO tenant: throws — it must not return undefined and silently unscope the query");
  ok(returned === "not-called", "…and returns nothing at all (no fall-through value)");

  // And the call sites use it rather than reintroducing the raw ternary.
  const { readFileSync } = await import("fs");
  const { join } = await import("path");
  const src = readFileSync(join(process.cwd(), "server/routes/productionSiem.ts"), "utf8");
  const raw = src.match(/isSuperAdmin\s*\n?\s*\?\s*eq\([a-zA-Z]+\.id/g) ?? [];
  ok(raw.length === 0,
    `no call site still branches on isSuperAdmin to build a where clause by hand (found ${raw.length})`);
  ok((src.match(/tenantPredicate\(/g) ?? []).length >= 6,
    "every fixed site goes through the helper (5 call sites + the definition)");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Tenant predicate: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n  - " + fails.join("\n  - "));
    console.log("\nA dropped tenant clause does not look like a bug in the response —");
    console.log("it looks like more data.");
    process.exit(1);
  }
  console.log("\n✅ a missing tenant fails closed and loud.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
