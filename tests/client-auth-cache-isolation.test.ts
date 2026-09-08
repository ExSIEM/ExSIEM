/**
 * The React Query cache must be dropped whenever the authenticated identity
 * changes — otherwise one analyst's tenant leaks to the next on a shared machine.
 *
 * The `QueryClient` is a MODULE SINGLETON (`client/src/lib/queryClient.ts`)
 * mounted above the auth gate in `App.tsx`, so it never remounts:
 *
 *     <QueryClientProvider client={queryClient}>  …  <Router />
 *
 * and every cache key is the request URL alone — `queryKey.join("/")` — with no
 * user id and no tenant. Nothing in the app ever cleared it: `queryClient.clear()`,
 * `removeQueries()` and `resetQueries()` appeared NOWHERE in client/src. Login only
 * ran `invalidateQueries({ queryKey: ["/api/auth/user"] })` followed by a wouter
 * `setLocation("/")` — a pushState, not a document load.
 *
 * The leak, on the shared SOC workstation this product is built for:
 *   1. Analyst A (Tenant Acme) browses /offenses, /users, /cases. Responses cache.
 *   2. A's session ends server-side (idle/absolute expiry, a restart dropping the
 *      session store, an admin killing sessions). The next navigation refetches
 *      `["/api/auth/user"]`, gets 401 → null, and the login card renders IN PLACE.
 *      No reload, cache fully intact.
 *   3. Analyst B (Tenant Contoso) signs in on that same tab.
 *   4. With `staleTime: 5 * 60 * 1000` and `refetchOnWindowFocus: false`, AppShell's
 *      `["/api/branding"]` and `["/api/offenses"]` and any page B opens are served
 *      from A's cache with NO network request — and are exportable under B's
 *      session (log-search and the audit-log page both serialise cached rows to a
 *      downloaded file). Re-focusing the tab does not correct it.
 *
 * The cache is now cleared on every identity transition — including the one to
 * signed-out, which is the EARLIEST safe point (step 2, before B ever appears).
 *
 * Also pinned here:
 *   - `setSelectedTenant` must CLEAR, not `invalidateQueries`. Invalidation keeps
 *     the data and refetches, so a superadmin switching tenant keeps rendering the
 *     previous tenant's rows until each refetch lands — and the keys carry no
 *     tenant, so the same key means different data after the switch.
 *   - EulaModal's "Decline & Logout" must AWAIT the logout before navigating. It
 *     set `window.location.href` first, so the un-awaited, non-keepalive fetch was
 *     cancelled on unload and `req.session.destroy()` + `clearCookie` never ran:
 *     the user was bounced to "/" still authenticated and just saw the EULA again.
 *
 * Usage: npx tsx tests/client-auth-cache-isolation.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const qcSrc = readFileSync(join(root, "client", "src", "lib", "queryClient.ts"), "utf8");
const authSrc = readFileSync(join(root, "client", "src", "hooks", "useAuth.ts"), "utf8");
const appSrc = readFileSync(join(root, "client", "src", "App.tsx"), "utf8");
const eulaSrc = readFileSync(join(root, "client", "src", "components", "EulaModal.tsx"), "utf8");

console.log("\n=== the conditions that make this necessary still hold ===");
ok(/export const queryClient = new QueryClient\(/.test(qcSrc),
  "the QueryClient is still a module singleton");
ok(/<QueryClientProvider client=\{queryClient\}>/.test(appSrc),
  "…mounted above the router, so it never remounts on an auth change");
ok(/queryKey\.join\("\/"\)/.test(qcSrc),
  "…and cache keys are still the URL alone (no user id, no tenant)");
ok(/staleTime: 5 \* 60 \* 1000/.test(qcSrc) && /refetchOnWindowFocus: false/.test(qcSrc),
  "…served for 5 minutes without a refetch, and not corrected on window focus");

console.log("\n=== the cache is cleared on an identity change ===");
ok(/export function syncAuthIdentity\(/.test(qcSrc), "syncAuthIdentity is defined");
ok(/queryClient\.clear\(\);/.test(qcSrc), "…and calls queryClient.clear()");
ok(/syncAuthIdentity\(user \?\? null\)/.test(authSrc) && /useEffect\(/.test(authSrc),
  "useAuth observes every auth result and reports the identity");
ok(/if \(!isLoading\) syncAuthIdentity/.test(authSrc),
  "…only once the auth query has settled, so a loading tick is not read as a sign-out");

console.log("\n=== behavioural: drive the real syncAuthIdentity ===");
// Import the real module and count clears by swapping the method on the real
// client. No DOM needed — localStorage access in this module is try/catch-guarded.
const qc = await import("../client/src/lib/queryClient");
const { syncAuthIdentity, identityOf, queryClient, _resetObservedIdentity } = qc as any;

let clears = 0;
(queryClient as any).clear = () => { clears++; };

const A = { id: "user-a", tenantId: "acme" };
const B = { id: "user-b", tenantId: "contoso" };

const reset = () => { _resetObservedIdentity(); clears = 0; };

// 1. First observation only seeds — clearing here would cancel the initial load.
reset();
syncAuthIdentity(A);
ok(clears === 0, "the FIRST observation seeds without clearing (initial page load is not disrupted)");

// 2. Repeated observations of the same user are a no-op (the auth query refetches
//    often, and each refetch yields a new object identity).
syncAuthIdentity({ ...A });
syncAuthIdentity({ ...A });
ok(clears === 0, "re-observing the same identity never clears (refetches must not thrash the cache)");

// 3. THE HEADLINE: the session ends. This is where the leak was created.
syncAuthIdentity(null);
ok(clears === 1, "the transition to signed-out clears the cache — before the next analyst can ever see it");

// 4. A different analyst signs in on the same tab.
syncAuthIdentity(B);
ok(clears === 2, "signing in as a different user clears again");

// 5. Direct A → B with no signed-out step in between.
reset();
syncAuthIdentity(A);
syncAuthIdentity(B);
ok(clears === 1, "a direct user-to-user switch clears");

// 6. Same user id, DIFFERENT tenant — the superadmin tenant-switch shape.
reset();
syncAuthIdentity({ id: "root", tenantId: "acme" });
syncAuthIdentity({ id: "root", tenantId: "contoso" });
ok(clears === 1, "the same user in a different tenant is a different identity and clears");

// 7. Same user re-authenticating still clears — role/tenant membership may have
//    changed while the session was gone.
reset();
syncAuthIdentity(A);
syncAuthIdentity(null);
syncAuthIdentity({ ...A });
ok(clears === 2, "a same-user re-authentication clears too (permissions may have changed)");

// 8. Repeated signed-out observations do not clear over and over.
reset();
syncAuthIdentity(A);
syncAuthIdentity(null);
const afterFirstNull = clears;
syncAuthIdentity(null);
syncAuthIdentity(null);
ok(clears === afterFirstNull, "repeated signed-out observations clear only once");

console.log("\n=== identityOf covers the payload shapes the server returns ===");
ok(identityOf(null) === null && identityOf(undefined) === null, "no user → null identity");
ok(identityOf({ id: "u1", tenantId: "t1" }) === "u1|t1", "native login shape (id + tenantId)");
ok(identityOf({ claims: { sub: "oidc-sub" }, tenantId: "t1" }) === "oidc-sub|t1",
  "OIDC/SAML shape (claims.sub) — the passport user carries the subject there");
ok(identityOf({ id: "u1", tenantId: "t1" }) !== identityOf({ id: "u1", tenantId: "t2" }),
  "the tenant is part of the identity");
ok(identityOf({ id: "u1", tenantId: "t1" }) !== identityOf({ id: "u2", tenantId: "t1" }),
  "the user is part of the identity");
ok(identityOf({ id: "u1", tenantId: "t1" }) === identityOf({ id: "u1", tenantId: "t1", name: "changed" }),
  "unrelated profile fields do not change the identity (no spurious clears)");

console.log("\n=== a superadmin tenant switch DROPS the previous tenant's data ===");
const setTenantBlock = qcSrc.slice(qcSrc.indexOf("export function setSelectedTenant"), qcSrc.indexOf("/** Adds the selected-tenant header"));
ok(setTenantBlock.length > 100, "located setSelectedTenant");
ok(/queryClient\.removeQueries\(\{ predicate: \(q\) => String\(q\.queryKey\[0\] \?\? ""\) !== "\/api\/auth\/user" \}\);/.test(setTenantBlock),
  "setSelectedTenant drops every cached query except the auth identity (which is user-scoped, and whose removal unmounted the whole app)");
ok(/queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/auth\/user"\] \}\);/.test(setTenantBlock),
  "…and refetches the auth identity so the effective role for the new tenant lands");
ok(!/queryClient\.invalidateQueries\(\);/.test(setTenantBlock),
  "…rather than invalidateQueries, which keeps rendering the OLD tenant's rows until each refetch lands");

console.log("\n=== EulaModal 'Decline & Logout' awaits the logout before navigating ===");
const declineBlock = eulaSrc.slice(Math.max(0, eulaSrc.indexOf("/api/auth/logout") - 600), eulaSrc.indexOf("/api/auth/logout") + 300);
ok(/await fetch\("\/api\/auth\/logout", \{ method: "POST" \}\)/.test(declineBlock),
  "the logout request is awaited");
ok(declineBlock.indexOf("await fetch(\"/api/auth/logout\"") < declineBlock.indexOf('window.location.href = "/"'),
  "…BEFORE the document navigation (an un-awaited fetch is cancelled on unload)");
ok(!/setTimeout\(\(\) => window\.location\.reload\(\), 500\)/.test(eulaSrc),
  "the unreachable post-navigation reload is gone");
// The sibling that already had it right must not regress.
const shell = readFileSync(join(root, "client", "src", "components", "AppShell.tsx"), "utf8");
ok(/await fetch\("\/api\/auth\/logout", \{ method: "POST" \}\)[\s\S]{0,80}window\.location\.href = "\/"/.test(shell),
  "the sidebar logout in AppShell keeps the same ordering (parity holds)");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
