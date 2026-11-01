/**
 * Every GET route this server serves must be a DECISION about API-key scope —
 * either classified in READ_SENSITIVE_PATH_RULES, or written down here as
 * deliberately unclassified with a reason.
 *
 * `keyAllowsReadToPath` ends with `return true`. That default is not wrong on its
 * own: flipping it to deny would break every long-tail integration at once. What
 * is wrong is that the list it falls through is HAND-MAINTAINED, so "not yet
 * classified" and "deliberately public" are the same state, and nothing tells
 * them apart. Four separate audits have now found the same shape by hand:
 *
 *   /api/security-logs        — the identical rows /api/logs gates, ungated
 *   /api/backups/:id/download — the whole tenant, ungated
 *   /api/soar                 — playbooks carrying endpoint URLs and auth headers
 *   /api/data-export, /api/agents, /api/security-brief  (Build 62)
 *
 * Each was reported as its own defect. Each was one route family missing from a
 * list nobody had inventoried. When that inventory was finally run, 246 of 533
 * GET routes were unclassified — the audits had found three.
 *
 * So this gate is the inventory, run on every commit:
 *
 *   1. The set of unclassified GET routes must EXACTLY equal the baseline below.
 *      A new unclassified route fails. A baseline entry that has since been
 *      classified, or that no longer exists, also fails — the baseline is
 *      shrink-only and may not rot.
 *   2. Every baseline entry carries a written reason. "Add it to the baseline"
 *      is allowed; adding it silently is not.
 *   3. Every advertised `read:` scope must govern at least one path. read:rules
 *      ("View correlation, detection, Sigma, and suppression/gate rules") and
 *      read:search ("Execute ExQL queries and run saved searches") were both sold
 *      in the key-creation UI and mapped nothing at all.
 *   4. The alias mounts collapse. socOperations is mounted at /api, /api/v1 and
 *      /api/soc; a rule written once must hold at all three.
 *
 * Route enumeration is the same source scan scripts/generate-openapi.ts publishes
 * the API reference from (scripts/routeSourceScan.ts), so the gate and the docs
 * cannot disagree about what exists.
 *
 * Usage: npx tsx tests/read-scope-inventory.test.ts
 */
process.env.SESSION_SECRET ||= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ||= "y".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://u:u@127.0.0.1:1/unused";

// Dynamic: the env assignments above must run BEFORE server/db.ts is evaluated,
// and a static import would be hoisted above them.
const { scanSource } = await import("../scripts/routeSourceScan");
const {
  API_KEY_SCOPES,
  VALID_SCOPE_IDS,
  classifyReadPath,
  canonicalScopePath,
  keyAllowsReadToPath,
  keyAllowsWriteToPath,
} = await import("../server/apiKeyService");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

/**
 * GET routes deliberately left outside READ_SENSITIVE_PATH_RULES.
 *
 * Every entry needs a reason, and the reason has to survive being read back: the
 * test is "would an API key scoped to something unrelated learn anything about
 * this tenant it was not granted?" Liveness, the caller's own session, and the
 * pre-login surface all answer no.
 */
const UNCLASSIFIED_BASELINE: Record<string, string> = {
  "/api/health": "Liveness for load balancers; served before authentication exists.",
  "/api/exnorm": "The ExNorm field model (names, aliases, types, categories) — product schema identical for every tenant; authenticated, holds no tenant data.",
  "/api/exnorm/resolve": "Resolves one spelling against that same model; same product-schema read, no tenant data.",
  "/api/health/detailed": "Component liveness; deliberately withholds version and build detail.",
  "/api/liveness": "Orchestrator liveness probe.",
  "/api/readiness": "Orchestrator readiness probe.",
  "/api/hec/services/collector/health": "Splunk-HEC compatibility health; authenticated by HEC token, not by an API key.",
  "/api/hec/services/collector/health/1.0": "Same, versioned spelling required by Splunk forwarders.",
  "/api/login": "Pre-login. No session exists yet.",
  "/api/logout": "Ends the caller's own session.",
  "/api/callback": "OIDC redirect target; consumed by the browser mid-login.",
  "/api/mcp": "Answers 405 by design: ExSIEM speaks MCP over POST only, and the GET exists to say so (server/routes/mcp.ts). It reads nothing; the POST beside it is scoped use:ai / manage:ai in apiKeyService.ts.",
  "/api/auth/user": "The caller's own identity — exactly what the key already authenticated as.",
  "/api/me/notifications": "The caller's own inbox — rows addressed to the principal the key already authenticated as (an API key reads as its owner), never another user's.",
  "/api/auth/me": "Alias of /api/auth/user — the caller's own identity.",
  "/api/user": "Alias of /api/auth/user — the caller's own identity.",
  "/api/auth/mfa-config": "The CALLER's own MFA state (storage.getUser on req.user), not tenant policy.",
  "/api/auth/mfa-status": "The caller's own MFA state.",
  "/api/auth/mfa/status": "Alias of /api/auth/mfa-status — the caller's own MFA state.",
  "/api/auth/sso/providers": "The provider buttons the login page renders; needed before any session exists.",
  "/api/auth/passkeys/support": "Whether this install does passkeys and which relying-party id it is configured for \u2014 read by the login page before any session exists, and disclosing only what the ceremony is about to tell every browser anyway.",
  "/api/auth/passkeys": "The caller's OWN registered passkeys, narrowed by req.user.id.",
  "/api/auth/sso/start": "Begins a per-tenant SSO login by redirecting to the IdP; no session exists yet, and the tenant comes from the stored config named by ?config=, never from the request.",
  "/api/auth/sso/:configId/callback": "The IdP's redirect target, consumed by the browser mid-login. The assertion must name THIS config's ACS or it is refused, so it discloses nothing to a caller who does not already hold a valid assertion for it.",
  "/api/auth/sso/:configId/metadata": "SP metadata for one stored config \u2014 entity id, ACS URL and SP certificate \u2014 fetched by the customer's IdP administrator before any account exists, and all of it about to be handed to that IdP anyway.",
  "/api/auth/setup-status": "Whether a first admin exists; needed by the pre-login bootstrap screen.",
  "/api/setup/status": "Alias of /api/auth/setup-status — whether a first admin exists.",
  "/api/onboarding/progress": "The caller's own onboarding checklist.",
  "/api/notifications": "The caller's own notifications.",
  "/api/push/status": "The caller's own push-subscription state.",
  "/api/push/vapid-public-key": "A public key, by definition.",
  "/api/demo/status": "Whether demo data is loaded — a build-mode flag, not tenant data.",
  "/api/support/status": "Whether a support bundle is being produced; no bundle content.",
  // The tenant hierarchy (phases 1–3): session-only — every one of these routes
  // refuses an API key outright (denyApiKey), so no read scope could ever
  // admit a key to them. What they return is the caller's own estate (names
  // and link switches of the tenants below their home), never another's.
  "/api/tenant-hierarchy": "Session-only (API keys refused): the caller's own estate — their home tenant and the tenants below it.",
  "/api/tenant-hierarchy/tree": "Session-only (API keys refused): the same estate, nested.",
  "/api/tenant-hierarchy/switchable": "Session-only (API keys refused): what the caller's own tenant switcher offers.",
  "/api/tenant-hierarchy/aggregation-scope": "Session-only (API keys refused): which tenants aggregate to the caller's home tenant.",
  "/api/tenant-hierarchy/propagation": "Session-only (API keys refused): the caller's workspace's own place in policy propagation — counts of what it propagates and inherits, per kind.",
};

// ── The inventory ───────────────────────────────────────────────────────────
const getRoutes = [...new Set(scanSource().filter((r: any) => r.method === "GET").map((r: any) => r.path))].sort();
const unclassified = getRoutes.filter((p) => classifyReadPath(p) === null);

console.log(`\nRead-scope inventory: ${getRoutes.length} GET /api routes, ${unclassified.length} unclassified\n`);

console.log("1. Unclassified set matches the baseline exactly");
const baselineKeys = new Set(Object.keys(UNCLASSIFIED_BASELINE));
const newlyUnclassified = unclassified.filter((p) => !baselineKeys.has(p));
ok(newlyUnclassified.length === 0,
  `no NEW unclassified GET route${newlyUnclassified.length ? ` — found ${newlyUnclassified.length}: ${newlyUnclassified.join(", ")}. ` +
  "Add a rule to READ_SENSITIVE_PATH_RULES, or add it to UNCLASSIFIED_BASELINE with a reason." : ""}`);

const stale = [...baselineKeys].filter((p) => !unclassified.includes(p));
const gone = stale.filter((p) => !getRoutes.includes(p));
const nowClassified = stale.filter((p) => getRoutes.includes(p));
ok(nowClassified.length === 0,
  `no baseline entry has since been classified${nowClassified.length ? ` — remove from UNCLASSIFIED_BASELINE: ${nowClassified.join(", ")}` : ""}`);
ok(gone.length === 0,
  `no baseline entry names a route that no longer exists${gone.length ? ` — remove: ${gone.join(", ")}` : ""}`);

console.log("\n2. Every baseline entry carries a reason");
const unreasoned = Object.entries(UNCLASSIFIED_BASELINE).filter(([, why]) => !why || why.trim().length < 20);
ok(unreasoned.length === 0,
  `every deliberately-unclassified route explains itself${unreasoned.length ? ` — missing: ${unreasoned.map(([p]) => p).join(", ")}` : ""}`);

console.log("\n3. Every advertised read: scope actually governs something");
const scopesInUse = new Set<string>();
for (const p of getRoutes) for (const s of classifyReadPath(p) ?? []) scopesInUse.add(s);
for (const scope of API_KEY_SCOPES.map((s) => s.id).filter((id) => id.startsWith("read:"))) {
  ok(scopesInUse.has(scope), `${scope} governs at least one route (it is sold in the key UI as if it does)`);
}

console.log("\n4. Every scope named in a rule is a real scope id");
const bogus = [...scopesInUse].filter((s) => !VALID_SCOPE_IDS.has(s));
ok(bogus.length === 0, `no rule names a scope that does not exist${bogus.length ? ` — ${bogus.join(", ")}` : ""}`);

console.log("\n5. The /api/v1 and /api/soc alias mounts collapse onto /api");
ok(canonicalScopePath("/api/soc/offenses/abc/export") === "/api/offenses/abc/export", "/api/soc/… collapses");
ok(canonicalScopePath("/api/v1/backups/secure/history") === "/api/backups/secure/history", "/api/v1/… collapses");
ok(canonicalScopePath("/api/soc-metrics/leaderboard") === "/api/soc-metrics/leaderboard", "/api/soc-metrics is NOT an alias mount and is left alone");
ok(canonicalScopePath("/api/siem/logs") === "/api/siem/logs", "/api/siem is a different router, not an alias");
for (const alias of ["", "/soc", "/v1"]) {
  ok(keyAllowsReadToPath(["read:logs"], `/api${alias}/offenses/x/export`) === false,
    `read:logs is denied /api${alias}/offenses/:id/export`);
  ok(keyAllowsReadToPath(["read:offenses"], `/api${alias}/offenses/x/export`) === true,
    `read:offenses is allowed /api${alias}/offenses/:id/export`);
  // The WRITE floor had the same gap: /api/soc/alerts and /api/soc/offenses were
  // hand-listed there, /api/v1/alerts and /api/v1/cases were not, and its default
  // is the coarse any-write-scope pass — so an ingest-only key reached the
  // spellings nobody remembered.
  ok(keyAllowsWriteToPath(["write:logs"], `/api${alias}/alerts/x/acknowledge`) === false,
    `an ingest-only write:logs key is denied POST /api${alias}/alerts/:id/acknowledge`);
  ok(keyAllowsWriteToPath(["write:alerts"], `/api${alias}/alerts/x/acknowledge`) === true,
    `write:alerts is allowed POST /api${alias}/alerts/:id/acknowledge`);
  ok(keyAllowsWriteToPath(["write:logs"], `/api${alias}/iocs`) === false,
    `an ingest-only write:logs key is denied POST /api${alias}/iocs`);
}

console.log("\n6. The families Build 62 reported are denied to unrelated scopes");
const UNRELATED = [["read:logs"], ["read:alerts"], ["read:analytics"], ["read:ai"]];
const REPORTED: Array<{ path: string; grants: string[]; note: string }> = [
  { path: "/api/data-export/webhooks", grants: ["read:config", "manage:config"], note: "B62-CODE-008 webhook destinations" },
  { path: "/api/data-export/hec/config", grants: ["read:config", "manage:config"], note: "B62-CODE-008 Splunk HEC endpoint/index" },
  { path: "/api/data-export/otlp", grants: ["read:config", "manage:config"], note: "B62-CODE-008 OTLP collector endpoint" },
  { path: "/api/agents", grants: ["read:agents", "manage:config"], note: "B62-CODE-007 fleet list" },
  { path: "/api/agents/summary", grants: ["read:agents", "manage:config"], note: "B62-CODE-007 fleet summary" },
  { path: "/api/agents/abc-123", grants: ["read:agents", "manage:config"], note: "B62-CODE-007 fleet detail" },
  { path: "/api/security-brief", grants: ["read:analytics", "manage:reports"], note: "B62-CODE-004 security brief" },
];
for (const { path, grants, note } of REPORTED) {
  for (const scopes of UNRELATED) {
    if (grants.some((g) => scopes.includes(g))) continue; // that scope is the intended grant
    ok(keyAllowsReadToPath(scopes, path) === false, `${scopes[0]} is denied ${path} (${note})`);
  }
  ok(grants.every((g) => keyAllowsReadToPath([g], path) === true), `${grants.join("/")} is allowed ${path}`);
}
ok(keyAllowsReadToPath(null, "/api/data-export/webhooks") === true, "an unrestricted key is unaffected (the owner's role governs)");
ok(keyAllowsReadToPath(["admin"], "/api/agents") === true, "an admin-scoped key is unaffected");

console.log("\n7. Namespaces whose disclosure is the point of the product");
const MUST_BE_CLASSIFIED: Array<[string, string]> = [
  ["/api/sso-configs", "SSO configuration — outside the /api/sso rule written to cover it"],
  ["/api/suppression-rules", "a written list of what this deployment ignores"],
  ["/api/siem/suppression-rules", "same, on the SIEM router"],
  ["/api/detection-rules", "detection logic"],
  ["/api/deception", "honeypot placement"],
  ["/api/azure-collectors", "cloud ingest credentials and subscriptions"],
  ["/api/firewall-connectors", "syslog bindings"],
  ["/api/federated/instances", "peer instance endpoints"],
  ["/api/meta/routes", "the server's own route map"],
  ["/api/dark-web-mentions", "credential-exposure intelligence"],
  ["/api/mobile/offenses", "an alias of a governed read"],
  ["/api/files/anything", "stored evidence content"],
];
for (const [path, why] of MUST_BE_CLASSIFIED) {
  ok(classifyReadPath(path) !== null, `${path} is classified (${why})`);
}

console.log(`\n${failed === 0 ? "PASS" : "FAIL"}: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
process.exit(0);
