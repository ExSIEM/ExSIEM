/**
 * The legacy forwarder endpoints authenticated on a value they also published.
 *
 * `POST /api/bindplane/logs/:agentId` and `/api/fluentbit/logs/:agentId`
 * validated that the path segment looked like a UUID and then looked up the
 * tenant that owned it. That was the whole check. There was no header secret,
 * no HMAC, no nonce, no mTLS, and nothing hashed at rest — and every tenant read
 * (`GET /api/tenants`, `/current`, `/:id`) returned the value to any
 * authenticated user, while the UI rendered it as copyable text. So anyone who
 * could read tenant metadata held a credential that submits forged events into
 * that tenant's evidence store, and a SIEM whose evidence can be forged is not
 * evidence.
 *
 * Guessing was never the threat, which is why "it's a UUID, it's unguessable"
 * was never an answer. A credential carried in a URL PATH leaks by design:
 * reverse proxies and load balancers log the full path, browsers keep history,
 * screenshots and support bundles capture it, and operators paste it into
 * tickets. Disclosure and replay needed no cleverness at all.
 *
 * The fix keeps the agent ID as a non-secret IDENTIFIER and moves the credential
 * into a header, storing only sha256(secret) and comparing in constant time.
 *
 * THE LEGACY WINDOW IS THE HARD PART, and this gate pins its exact shape.
 * Requiring the header immediately would break every deployed forwarder the
 * moment an operator upgraded — silently, on the one component whose job is to
 * not lose events. The first cut of this fix therefore let a tenant with NO
 * secret keep ingesting on the identifier alone, indefinitely, until
 * EXSIEM_REQUIRE_FORWARDER_SECRET=true closed the window fleet-wide. The
 * 2.1313.0 audit rated that default a release blocker (H-02): by default, a
 * leaked path identifier was still enough to inject events into a tenant.
 *
 * So the default is now to REFUSE, and compatibility is tenant-scoped and
 * DATED: `tenants.forwarder_legacy_until`. Inside its window a tenant ingests on
 * the identifier and is warned; outside it, or with no window, it is refused
 * with the two endpoints that fix it in the message. migrations/0034 grants
 * thirty days to tenants that exist at upgrade time, so the upgrade itself
 * stops no collector; an admin can grant at most ninety more, audited and
 * inventoried; setting a secret ends it for good; the fleet cut-off still
 * overrides every window. Each of those edges is asserted here directly,
 * because "configured means required" and "unconfigured means refused unless
 * dated" are the two properties that make this a window and not a bypass.
 *
 * Verified live against a booted server on PostgreSQL: 401 with no header, 403
 * with a wrong secret, 201 with the correct one, and 201 plus the deprecation
 * warning while no secret is set.
 *
 * Usage: npx tsx tests/forwarder-credential.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { createHash, randomBytes } from "crypto";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
delete process.env.EXSIEM_REQUIRE_FORWARDER_SECRET;

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

async function main(): Promise<void> {
  const fa: any = await import("../server/forwarderAuth");
  // Comments stripped, as the file's own readCode() did before the corpus: a
  // mention in a comment must not satisfy a wiring assertion.
  const routes = readRouteSource().replace(/\/\*[\s\S]*?\*\//g, "").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
  const schema = read("shared/schema.ts");

  console.log("\n=== the secret is high-entropy, prefixed, and never stored raw ===");
  {
    const { rawSecret, secretHash } = fa.generateForwarderSecret();
    ok(rawSecret.startsWith("exsfwd_"), `prefixed so it is recognisable in a config file and greppable in a leak  [${rawSecret.slice(0, 11)}…]`);
    ok(rawSecret.length >= 40, `at least 32 bytes of entropy  [${rawSecret.length} chars]`);
    ok(secretHash === createHash("sha256").update(rawSecret).digest("hex"),
      "the stored value is sha256 of the raw secret");
    ok(!secretHash.includes(rawSecret), "…and does not contain it");
    const second = fa.generateForwarderSecret();
    ok(second.rawSecret !== rawSecret, "two generations differ (it is not derived from the tenant)");
    ok(/forwarderSecretHash: text\("forwarder_secret_hash"\)/.test(schema),
      "the column stores a hash, by name");
  }

  console.log("\n=== a configured tenant REQUIRES the header ===");
  {
    const { rawSecret, secretHash } = fa.generateForwarderSecret();
    const tenant = { id: "t1", forwarderSecretHash: secretHash };
    const call = (headers: any) => fa.authenticateForwarder({ headers } as any, tenant, "fluentbit");

    const none = call({});
    ok(none.ok === false && none.status === 401,
      `the path UUID alone is refused once a secret exists  [${none.status}]`);
    const wrong = call({ "x-api-key": "exsfwd_not_it" });
    ok(wrong.ok === false && wrong.status === 403, `a wrong secret is refused  [${wrong.status}]`);
    ok(call({ "x-api-key": rawSecret }).ok === true, "the correct secret is accepted via X-API-Key");
    ok(call({ authorization: `Bearer ${rawSecret}` }).ok === true, "…and via Authorization: Bearer");
    ok(call({ "x-api-key": rawSecret }).mode === "secret", "…and reports that it authenticated on the secret");
    // Case and padding come off a real HTTP header.
    ok(call({ "x-api-key": `  ${rawSecret}  ` }).ok === true, "surrounding whitespace on the header is tolerated");
    ok(call({ authorization: `bearer ${rawSecret}` }).ok === true, "…and the scheme is matched case-insensitively");
    // A near-miss must not pass — the comparison is on the full digest.
    ok(call({ "x-api-key": rawSecret.slice(0, -1) }).ok === false, "a truncated secret is refused");
    ok(call({ "x-api-key": rawSecret + "x" }).ok === false, "…as is an extended one");
  }

  console.log("\n=== the default is to refuse an unconfigured tenant ===");
  {
    const unset = { id: "t2", forwarderSecretHash: null, forwarderLegacyUntil: null };
    const call = (headers: any, tenant: any = unset) => fa.authenticateForwarder({ headers } as any, tenant, "bindplane");
    fa._resetForwarderWarnThrottle();

    const refused = call({});
    ok(refused.ok === false && refused.status === 401 && refused.reason === "no_window",
      `a tenant with no secret and no window is REFUSED — the identifier alone is not a credential  [${refused.status} ${refused.reason}]`);
    ok(/forwarder-secret/.test(refused.message ?? "") && /forwarder-legacy-window/.test(refused.message ?? ""),
      "…naming both the endpoint that fixes it and the dated exception");
    ok(/\b90\b/.test(refused.message ?? "") && fa.MAX_LEGACY_WINDOW_DAYS === 90,
      "…and the cap on that exception, which is ninety days");
    ok(call({ "x-api-key": "exsfwd_anything" }).ok === false,
      "a presented secret changes nothing when the tenant has none to check it against");
    ok(fa.forwarderAuthMode(unset) === "refusing", "the inventory reports the same verdict: refusing");
  }

  console.log("\n=== a dated legacy window admits the identifier — until it closes ===");
  {
    const inWindow = { id: "t5", forwarderSecretHash: null, forwarderLegacyUntil: new Date(Date.now() + 10 * 86_400_000) };
    const call = (headers: any, tenant: any) => fa.authenticateForwarder({ headers } as any, tenant, "bindplane");
    fa._resetForwarderWarnThrottle();

    const legacy = call({}, inWindow);
    ok(legacy.ok === true && legacy.mode === "legacy-identifier-only",
      "inside its window a tenant with no secret still ingests — an upgrade does not silently stop a deployed collector");
    ok(legacy.mode !== "secret",
      "…and the mode says so plainly, rather than reporting an authentication that did not happen");
    ok(legacy.windowEndsAt instanceof Date && legacy.windowEndsAt.getTime() === inWindow.forwarderLegacyUntil.getTime(),
      "…and carries the instant it stops being true");
    ok(fa.forwarderAuthMode(inWindow) === "legacy-window", "the inventory reports it as legacy-window");
    // The column comes back from Postgres as a Date, but a cached or serialized
    // row may carry a string; both must mean the same thing.
    ok(call({}, { ...inWindow, forwarderLegacyUntil: inWindow.forwarderLegacyUntil.toISOString() }).ok === true,
      "an ISO-string end date is honoured the same as a Date");

    const expired = call({}, { id: "t6", forwarderSecretHash: null, forwarderLegacyUntil: new Date(Date.now() - 1000) });
    ok(expired.ok === false && expired.status === 401 && expired.reason === "window_expired",
      `a window in the past refuses, and says it expired  [${expired.status} ${expired.reason}]`);
    ok(call({}, { id: "t7", forwarderSecretHash: null, forwarderLegacyUntil: "not a date" }).ok === false,
      "an unparseable end date is no window at all (fail closed)");

    process.env.EXSIEM_REQUIRE_FORWARDER_SECRET = "true";
    const closed = call({}, inWindow);
    ok(closed.ok === false && closed.status === 401 && closed.reason === "fleet_cutoff",
      "…and the fleet cut-off refuses even a tenant inside its window");
    ok(/forwarder-secret/.test((closed as any).message ?? ""),
      "…naming the endpoint that fixes it");
    ok(fa.forwarderAuthMode(inWindow) === "refusing", "…which the inventory reflects");
    delete process.env.EXSIEM_REQUIRE_FORWARDER_SECRET;

    // The property that makes it a WINDOW and not a permanent bypass.
    const { secretHash } = fa.generateForwarderSecret();
    const configured = call({}, { id: "t3", forwarderSecretHash: secretHash, forwarderLegacyUntil: new Date(Date.now() + 10 * 86_400_000) });
    ok(configured.ok === false && configured.reason === "secret_missing",
      "once a secret exists there is NO path back to identifier-only ingest — an open window does not reopen it");
    ok(call({}, { id: "t4", forwarderSecretHash: "", forwarderLegacyUntil: inWindow.forwarderLegacyUntil }).ok === true,
      "an empty-string hash is treated as unset, not as a secret nothing can match");
  }

  console.log("\n=== the upgrade grants existing tenants a dated window; new tenants get none ===");
  {
    const mig = read("migrations/0034_forwarder_legacy_window.sql");
    const stmts = mig.split("\n").filter((l) => !/^\s*--/.test(l)).join("\n");
    ok(/ALTER TABLE tenants ADD COLUMN IF NOT EXISTS forwarder_legacy_until TIMESTAMP/i.test(stmts),
      "the migration adds the column re-runnably");
    ok(/UPDATE tenants[\s\S]*SET forwarder_legacy_until = NOW\(\) \+ INTERVAL '30 days'/i.test(stmts),
      "…and grants thirty days, not an open-ended window");
    ok(/WHERE forwarder_secret_hash IS NULL/i.test(stmts) && /AND forwarder_legacy_until IS NULL/i.test(stmts),
      "…only to tenants with no secret and no window yet, so a re-run cannot reopen one that ran out");
    ok(/forwarderLegacyUntil: timestamp\("forwarder_legacy_until"\)/.test(schema),
      "the column is mirrored in shared/schema.ts so a fresh push and an upgrade converge");
  }

  console.log("\n=== the exception is admin-granted, capped, audited, and refused once a secret exists ===");
  {
    const grant = routes.slice(routes.indexOf('app.post("/api/tenants/:id/forwarder-legacy-window"'));
    ok(/isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation/.test(grant.slice(0, 200)),
      "granting a window requires an authenticated admin inside the tenant boundary");
    ok(/if \(!isSuper && id !== \(req as any\)\.tenantId\) return res\.status\(403\)/.test(grant.slice(0, 900)),
      "…and a non-superadmin cannot grant one for another tenant");
    ok(/forwarderSecretHash\)[\s\S]{0,120}return res\.status\(409\)/.test(grant.slice(0, 1400)),
      "…and it is refused with 409 once the tenant has a secret (no downgrade path)");
    ok(/days > MAX_LEGACY_WINDOW_DAYS/.test(grant.slice(0, 1600)),
      "…and the length is capped by the same constant the authenticator advertises");
    ok(/auditLog\(SecurityEvents\.CONFIG_CHANGED[\s\S]{0,200}forwarder_legacy_window_granted/.test(grant.slice(0, 2600)),
      "…and every grant is recorded in the durable audit trail");
    const close = routes.slice(routes.indexOf('app.delete("/api/tenants/:id/forwarder-legacy-window"'));
    ok(/forwarder_legacy_window_closed/.test(close.slice(0, 2000)), "closing a window early is audited too");
    const inv = routes.slice(routes.indexOf('app.get("/api/admin/forwarder-auth-inventory"'));
    ok(/isAuthenticated, apiLimiter, requireSuperAdmin/.test(inv.slice(0, 200)),
      "the inventory is platform-wide, so it is superadmin only");
    ok(/forwarderAuthMode\(t, now\)/.test(inv.slice(0, 1200)) && !/forwarderSecretHash/.test(inv),
      "…reports the authenticator's own verdict per tenant, and never touches the hash");
    ok(/fleetCutoff: forwarderSecretRequired\(\)/.test(inv.slice(0, 1800)) && !/EXSIEM_REQUIRE_FORWARDER_SECRET/.test(inv.slice(0, 1800)),
      "…and reports the fleet cut-off by asking the authenticator, not through a second copy of its regex that could drift");
  }

  console.log("\n=== both ingest routes authenticate, and separately from lookup ===");
  {
    for (const fwd of ["fluentbit", "bindplane"]) {
      ok(new RegExp(`authenticateForwarder\\(req, tenant as any, "${fwd}"\\)`).test(routes),
        `the ${fwd} route calls the authenticator`);
    }
    ok((routes.match(/if \(!auth\.ok\) return res\.status\(auth\.status\)/g) ?? []).length === 2,
      "…and both refuse on its verdict rather than logging it");
    // Ordering: the lookup resolves the tenant, then the check runs. A check
    // placed after the write would be theatre.
    for (const [lookup, fwd] of [["getTenantByFluentbitAgentId", "fluentbit"], ["getTenantByBindplaneAgentId", "bindplane"]] as const) {
      const li = routes.indexOf(lookup);
      const ai = routes.indexOf(`authenticateForwarder(req, tenant as any, "${fwd}")`);
      const wi = routes.indexOf("createUploadedFile", li);
      ok(li > 0 && ai > li && (wi < 0 || ai < wi),
        `${fwd}: lookup → authenticate → write, in that order`);
    }
  }

  console.log("\n=== the credential never comes back out of the API ===");
  {
    ok(/const \{ forwarderSecretHash: _hash, \.\.\.rest \} = tenant as any;/.test(routes),
      "the hash is stripped from every tenant response, at every role");
    ok(/forwarderSecretConfigured: typeof _hash === "string" && _hash\.length > 0/.test(routes),
      "…replaced by a boolean, which is all a UI needs");
    ok(/bindplaneAgentId: mask\(base\.bindplaneAgentId\)/.test(routes),
      "the identifiers are still masked below admin (they remain an ingest target)");
    ok(/secret: rawSecret,/.test(routes) && /it is not recoverable/.test(routes),
      "the raw secret is returned exactly once, at generation, and says so");
    // There must be no route that can hand it back later.
    const getters = [...routes.matchAll(/app\.get\([^)]*forwarder-secret/g)];
    ok(getters.length === 0, "no GET route can retrieve an existing secret");
  }

  console.log("\n=== rotation is audited and admin-gated ===");
  {
    const route = routes.slice(routes.indexOf('app.post("/api/tenants/:id/forwarder-secret"'));
    ok(/isAuthenticated, apiLimiter, requireAdmin, enforceTenantIsolation/.test(route.slice(0, 200)),
      "generation requires an authenticated admin inside the tenant boundary");
    ok(/if \(!isSuper && id !== \(req as any\)\.tenantId\) return res\.status\(403\)/.test(route.slice(0, 900)),
      "…and a non-superadmin cannot mint one for another tenant");
    ok(/auditLog\(SecurityEvents\.CONFIG_CHANGED[\s\S]{0,200}forwarder_secret_rotated/.test(route.slice(0, 2200)),
      "…and every mint is recorded in the durable audit trail");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} forwarder-credential: ${passed} passed, ${failed} failed`);
  if (failed) {
    console.log("FAILURES:\n - " + fails.join("\n - "));
    console.log("\nA credential in a URL path is a credential in every access log that");
    console.log("ever saw the request.");
  }
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
