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
 * THE DEPRECATION WINDOW IS THE HARD PART, and this gate pins its exact shape.
 * Requiring the header immediately would break every deployed forwarder the
 * moment an operator upgraded — silently, on the one component whose job is to
 * not lose events. So a tenant with NO secret still ingests on the identifier
 * alone and says so in the log; setting a secret makes it mandatory for that
 * tenant from the next request, with no fallback once one exists;
 * EXSIEM_REQUIRE_FORWARDER_SECRET=true closes the window fleet-wide. A window
 * that a caller can re-enter is not a window, so "configured means required" is
 * asserted here directly.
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

  console.log("\n=== the deprecation window, and its edges ===");
  {
    const unset = { id: "t2", forwarderSecretHash: null };
    const call = (headers: any) => fa.authenticateForwarder({ headers } as any, unset, "bindplane");
    fa._resetForwarderWarnThrottle();

    const legacy = call({});
    ok(legacy.ok === true && legacy.mode === "legacy-identifier-only",
      "a tenant with no secret still ingests — an upgrade does not silently break deployed forwarders");
    ok(legacy.mode !== "secret",
      "…and the mode says so plainly, rather than reporting an authentication that did not happen");

    process.env.EXSIEM_REQUIRE_FORWARDER_SECRET = "true";
    const closed = call({});
    ok(closed.ok === false && closed.status === 401,
      "…until the operator closes the window fleet-wide, which refuses unconfigured tenants");
    ok(/forwarder-secret/.test((closed as any).message ?? ""),
      "…naming the endpoint that fixes it");
    delete process.env.EXSIEM_REQUIRE_FORWARDER_SECRET;

    // The property that makes it a WINDOW and not a permanent bypass.
    const { secretHash } = fa.generateForwarderSecret();
    const configured = fa.authenticateForwarder({ headers: {} } as any, { id: "t3", forwarderSecretHash: secretHash }, "bindplane");
    ok(configured.ok === false,
      "once a secret exists there is NO path back to identifier-only ingest");
    ok(fa.authenticateForwarder({ headers: {} } as any, { id: "t4", forwarderSecretHash: "" }, "bindplane").ok === true,
      "an empty-string hash is treated as unset, not as a secret nothing can match");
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
