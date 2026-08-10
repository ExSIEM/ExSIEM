/**
 * Security regression gate — fast, static invariant checks over server source
 * that FAIL if a previously-fixed security defect is reintroduced. No DB, no
 * network; pure source assertions so it can gate every PR cheaply.
 *
 * Each check encodes an invariant established by a shipped fix (see CHANGELOG
 * 2.44.0–2.50.0). When one of these trips, a regression has landed — read the
 * message, it names the fix that broke.
 *
 * Run:  npx tsx tests/security-regression.test.ts
 */
import { readFileSync, existsSync, readdirSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { otlpLogsToEntries, otlpMetricsToEntries, otlpTracesToEntries, countOtlpMetricDataPoints, countOtlpSpans } from "../server/otlpIngest";
import { decodeOtlpLogs, decodeOtlpMetrics, decodeOtlpTraces } from "../server/otlpProtobuf";
import { resolveRuleLibrary, OUT_OF_BOX_RULES } from "../server/outOfBoxRules";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const stripComments = (s: string) =>
  s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/[^\n]*/g, "$1"); // block + line comments (keep http://)

// Line-comment-only strip. Unlike stripComments' block-comment regex, this can never
// over-strip: a naive `/* … */` regex mis-pairs when a stray `/*` sits inside a
// string/regex literal (routes.ts has several — SSE payloads, regex sources), and can
// delete hundreds of KB of genuine code, producing false-negative invariant failures.
// For checks that look for a concrete code string (a thrown-error message, a SQL
// fragment, a call argument) — which never legitimately appear commented-out — line-
// only stripping is both safe (per-line, no span) and sufficient. Use this for the
// large, literal-heavy routes.ts protection checks; keep full stripComments elsewhere.
const stripLineComments = (s: string) =>
  s.replace(/(^|[^:])\/\/[^\n]*/g, "$1");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) { passed++; } else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

// ── 1. IdP claims.role/tenant_id must not be trusted for authorization ─────────
{
  const sec = stripComments(read("server/security.ts"));
  ok(!/user\.claims\?\.role/.test(sec),
    "security.ts: enforceTenantIsolation must not read user.claims.role (IdP claim) for authz");
  ok(!/user\.claims\?\.tenant_id/.test(sec),
    "security.ts: enforceTenantIsolation must not resolve tenant from user.claims.tenant_id");

  // No authz site may read the IdP claim BEFORE the DB-backed role (claims-first).
  for (const f of ["server/routes.ts", "server/routes/missingRoutes.ts"]) {
    const src = stripComments(read(f));
    ok(!/claims\?\.role\s*\?\?\s*[^;]*\.role/.test(src) && !/claims\?\.role\s*\|\|\s*[^;]*\.role/.test(src),
      `${f}: authorization must not read claims.role before the DB-backed user.role`);
  }

  // OIDC session must stamp a server-controlled role (fail-closed), never rely on the claim.
  const auth = read("server/auth.ts");
  ok(/user\.role\s*=\s*dbUser\.role/.test(auth),
    "auth.ts: OIDC verify must stamp user.role from the DB user");
  ok(/if \(!user\.role\) user\.role = "viewer"/.test(auth),
    "auth.ts: OIDC session must fail-closed to 'viewer' when no DB role resolved");
}

// ── 2. Every outbound integration dispatch must use the connect-time SSRF guard ─
{
  const svc = read("server/integrationService.ts");
  // Dispatch moved from `fetch(..., redirect:'error')` (pre-flight-resolve + global
  // fetch, which leaves a DNS-rebinding TOCTOU) to safeFetchJson, whose connect-time
  // guardedLookup pins the checked IP to the connected IP AND refuses redirects.
  // Requiring redirect:'error' on a bare fetch is therefore obsolete; the stronger
  // contract is "no bare fetch — all dispatch via safeFetchJson".
  ok(/safeFetchJson/.test(svc) && (svc.match(/await fetch\(/g) || []).length === 0,
    "integrationService.ts: outbound dispatch must go through safeFetchJson (connect-time SSRF guard), not bare fetch");
  // Chat senders must escape attacker-controlled content
  ok(/escapeSlackMrkdwn\(/.test(svc) && /escapeChatMarkdown\(/.test(svc),
    "integrationService.ts: chat senders must escape message/source (mrkdwn + markdown)");
}

// ── 3. Secure backup must not dump the tenants table cross-tenant ──────────────
{
  const bk = stripComments(read("server/secureBackupService.ts"));
  ok(/name === "tenants"/.test(bk) && /where\(eq\(tenants\.id, tenantId\)\)/.test(bk),
    "secureBackupService.ts: the tenants table must be scoped to the caller's own row");
}

// ── 4. Detection engine: correct reserved-word column + response-action gating ─
{
  const rt = stripComments(read("server/realtimePipeline.ts"));
  ok(!/user_field/.test(rt),
    "realtimePipeline.ts: must not reference the nonexistent `user_field` column (use quoted \"user\")");
  const ai = stripComments(read("server/agenticAI.ts"));
  ok(/allowResponseActions/.test(ai) && /sideEffect/.test(ai),
    "agenticAI.ts: state-changing response actions must be gated behind allowResponseActions");
}

// ── 5. exQL must use the hardened ReDoS guard, not the adjacent-quantifier hack ─
{
  const exql = stripComments(read("server/exqlEngine.ts"));
  ok(/isSafeRegex\(/.test(exql),
    "exqlEngine.ts: safeRegex must delegate to the hardened isSafeRegex (nested-quantifier walker)");
}

// ── 6. SAML must not auto-link SSO onto a password-based local account ──────────
{
  const saml = stripComments(read("server/samlAuth.ts"));
  const guards = (saml.match(/existing\[0\]\.passwordHash/g) || []).length;
  ok(guards >= 2,
    "samlAuth.ts: both SP- and IdP-initiated paths must refuse to link SSO onto a passwordHash account");
}

// ── 7. IOC enrichment cache must be tenant-scoped ──────────────────────────────
{
  const ioc = stripComments(read("server/iocEnrichmentService.ts"));
  ok(/\$\{tenantId \?\? "global"\}:\$\{indicator\}/.test(ioc),
    "iocEnrichmentService.ts: enrichment cache key must include tenantId");
}

// ── 8. State-changing / install-wide routes must carry a role gate ─────────────
{
  const pt = stripComments(read("server/purpleTeamRoutes.ts"));
  ok(/"\/api\/purple-team\/run"[\s\S]{0,120}requireAnalyst/.test(pt),
    "purpleTeamRoutes.ts: POST /run (injects attack telemetry) must gate on requireAnalyst");
  const lic = stripComments(read("server/licenseRoutes.ts"));
  ok(/license\/activate"[\s\S]{0,80}requireRole\("superadmin"\)/.test(lic),
    "licenseRoutes.ts: install-wide license activate must gate on superadmin");
}

// ── 9. External-service poll credentials must be encrypted at rest ─────────────
{
  const psiem = stripComments(read("server/routes/productionSiem.ts"));
  ok(/encryptPollCredentials\(/.test(psiem),
    "productionSiem.ts: cloud-API pollCredentials must be encrypted on write (encryptPollCredentials)");
  const poller = stripComments(read("server/cloudApiPoller.ts"));
  ok(/decryptPollCredentials\(/.test(poller),
    "cloudApiPoller.ts: pollCredentials must be decrypted on read (decryptPollCredentials)");
}

// ── 10. Frozen retention purge must not delete the DB ref without deleting bytes ─
{
  const tier = stripComments(read("server/storageTieringEngine.ts"));
  // The reference delete must be guarded (bytesGone) — never unconditional after
  // a swallowed unlink. Assert the guard variable gates the delete.
  ok(/if \(!bytesGone\) continue;/.test(tier),
    "storageTieringEngine.ts: frozen purge must only delete the reference once bytes are confirmed gone");
}

// ── 11. Agent REMOTE_CONFIG_KEYS must not carry integrity secrets/pins ─────────
{
  // The agent distrusts the config channel; letting the server push the HMAC
  // self-update signing secret (updateVerifyToken) or the verify-before-spawn
  // sidecar integrity pin (kernelTelemetrySidecarSha256/Path) over that same
  // channel would be fleet-wide RCE as root. These must be local-only.
  const agent = stripComments(read("agent/exsiem-agent.js"));
  const keysMatch = agent.match(/REMOTE_CONFIG_KEYS\s*=\s*(?:new Set\()?\[([\s\S]*?)\]/);
  const keysBlock = keysMatch ? keysMatch[1] : "";
  ok(keysMatch && !/updateVerifyToken/.test(keysBlock),
    "exsiem-agent.js: updateVerifyToken must NOT be a server-pushable REMOTE_CONFIG_KEY (fleet-wide RCE)");
  ok(keysMatch && !/kernelTelemetrySidecarSha256/.test(keysBlock),
    "exsiem-agent.js: kernelTelemetrySidecarSha256 integrity pin must NOT be a REMOTE_CONFIG_KEY");
  ok(keysMatch && !/kernelTelemetrySidecarPath/.test(keysBlock),
    "exsiem-agent.js: kernelTelemetrySidecarPath must NOT be a REMOTE_CONFIG_KEY");
  // …and NOT by proxy either. kernelTelemetryAutoProvision was pushable, and turning it
  // on makes provisionKTelemetry() fetch the server's addons manifest and write ITS
  // path + sha256 into the two pinned fields above, then spawn the result as root — so a
  // server that could set this flag obtained exactly the capability the pin denies
  // (fleet-wide root RCE), defeating the three assertions above by indirection.
  ok(keysMatch && !/kernelTelemetryAutoProvision/.test(keysBlock),
    "exsiem-agent.js: kernelTelemetryAutoProvision must NOT be a REMOTE_CONFIG_KEY (it writes the sidecar path+pin from a server-supplied manifest — the pin bypass, by proxy)");
  // The waiver of the manifest-signature requirement is the same class as
  // updateVerifyToken: a server able to set it would be waiving the very check that
  // exists to protect against that server.
  // TOTP/SAML single-use must be backed by the SHARED store, not a per-process Map:
  // ExSIEM runs multi-worker/multi-node, so an in-memory guard lets a captured code or
  // assertion be replayed against a different worker inside its validity window.
  {
    const la = stripComments(read("server/localAuth.ts"));
    const sa = stripComments(read("server/samlAuth.ts"));
    ok(/claimOnce\(`totp:/.test(la) && !/const _totpUsed = new Map/.test(la),
      "localAuth.ts: TOTP single-use must use the shared claimOnce guard, not a per-process Map");
    ok(/claimOnce\(`saml:/.test(sa) && !/const seenAssertionIds = new Map/.test(sa),
      "samlAuth.ts: SAML assertion single-use must use the shared claimOnce guard, not a per-process Map");
  }
  ok(keysMatch && !/kernelTelemetryAllowUnsignedManifest/.test(keysBlock),
    "exsiem-agent.js: kernelTelemetryAllowUnsignedManifest must NOT be a REMOTE_CONFIG_KEY (a server could waive its own signature check)");
  // …and the requirement must actually be enforced: an absent token fails closed.
  const ktf = stripComments(read("agent/exsiem-ktelfetch.js"));
  ok(/if \(!token\) \{\s*\n\s*if \(!allowUnsigned\(\)\) \{/.test(ktf)
    && /return \{ status: "verify-failed", reason: "no-verify-token" \};/.test(ktf),
    "exsiem-ktelfetch.js: a missing manifest verification token must FAIL CLOSED (unsigned root-binary delivery is not a default)");
}

// ── 12. Agent active-response NAME_RE must reject mid-string $ (shell expansion) ─
{
  // Params flow into /bin/sh -c; a mid-string $ (e.g. root$IFS) enables shell
  // expansion. $ is allowed ONLY as a single trailing char (Windows MACHINE$).
  const actions = read("agent/exsiem-actions.js"); // keep regex literal intact
  ok(/NAME_RE\s*=\s*\/\^\[[^\]]*\]\+\\\$\?\$\//.test(actions),
    "exsiem-actions.js: NAME_RE must allow $ only as a single trailing char (no mid-string $IFS expansion)");
}

// ── 13. Deleting a user must revoke their live sessions ────────────────────────
{
  // OIDC/SSO sessions cache role/tenant and are not re-read per request; a
  // hard-deleted SSO user otherwise keeps full access until token expiry.
  const rt = stripComments(read("server/routes.ts"));
  ok(/deleteUser\(id\);[\s\S]{0,600}DELETE FROM sessions/.test(rt),
    "routes.ts: DELETE /api/users/:id must revoke the deleted user's sessions");
}

// ── 14. Privileged self-update read routes must be admin-gated ──────────────────
{
  const upd = stripComments(read("server/updateService.ts"));
  ok(/update\/stream"[\s\S]{0,200}roleAtLeast\([^,]+,\s*"admin"\)/.test(upd),
    "updateService.ts: GET /api/system/update/stream must require admin (leaks build output)");
  ok(/update\/history"[\s\S]{0,200}roleAtLeast\([^,]+,\s*"admin"\)/.test(upd),
    "updateService.ts: GET /api/system/update/history must require admin (leaks build log)");
}

// ── 15. bulk-import must validate the CSV URL before the ACL side-effect ────────
{
  const rt = stripComments(read("server/routes.ts"));
  // The isAllowedFetchUrl(csvUrl) check must precede trySetObjectEntityAclPolicy
  // so an internal /objects/<id> path or private address can't reach the
  // owner-stamping side-effect.
  ok(/CSV URL and import type are required[\s\S]{0,400}isAllowedFetchUrl\(csvUrl\)[\s\S]{0,600}trySetObjectEntityAclPolicy/.test(rt),
    "routes.ts: /api/assets/bulk-import must validate csvUrl before trySetObjectEntityAclPolicy");
}

// ── 16. MaxMind offline load must confine fromFile to the import dir ───────────
{
  const mm = stripComments(read("server/maxmindService.ts"));
  ok(/GEOIP_IMPORT_DIR[\s\S]{0,200}startsWith\(baseDir \+ path\.sep\)/.test(mm),
    "maxmindService.ts: fromFile must be confined to GEOIP_IMPORT_DIR (no arbitrary host-file read)");
}

// ── 17. Creating a tenant must be superadmin-only ─────────────────────────────
{
  const rt = stripComments(read("server/routes.ts"));
  // POST /api/tenants fans out heavy per-tenant seeding; a plain tenant admin
  // creating tenants is an authz asymmetry + resource-amplification DoS.
  ok(/post\("\/api\/tenants"[\s\S]{0,400}isSuperAdmin[\s\S]{0,120}Superadmin access required/.test(rt),
    "routes.ts: POST /api/tenants must require superadmin (not any tenant admin)");
}

// ── 18. Notification-channel webhook test must use the connect-time SSRF guard ─
{
  const rt = stripComments(read("server/routes.ts"));
  // The webhook *test* branch must deliver through safeFetchJson (connect-time IP
  // pinning), matching the real alert-delivery path. A pre-flight
  // isPublicFetchUrlSafe + global fetch() re-resolves the host at connect
  // (DNS-rebinding TOCTOU); safeFetchJson closes it and refuses redirects.
  ok(/config\.webhookUrl \|\| config\.url[\s\S]{0,400}await safeFetchJson\(webhookUrl/.test(rt),
    "routes.ts: notification-channel webhook test must deliver through safeFetchJson (connect-time SSRF pin), not a pre-flight check + global fetch()");
}

// ── 19. exQL in-memory ilike must be a linear matcher, NOT a regex (ReDoS) ─────
{
  const exql = stripComments(read("server/exqlEngine.ts"));
  // ilike/not_ilike must use the linear-time ilikeMatch (greedy two-pointer),
  // not translate the pattern into a RegExp. The old `%`→`.*` translation
  // produced `^.*a.*a.*…$` shapes that backtrack super-linearly against a
  // non-matching subject — a whole-process event-loop DoS from one query.
  ok(/function ilikeMatch\(/.test(exql),
    "exqlEngine.ts: must define the linear ilikeMatch helper");
  ok(/case "ilike":[\s\S]{0,200}ilikeMatch\(/.test(exql),
    "exqlEngine.ts: ilike must use ilikeMatch, not a RegExp translation");
  ok(!/replace\(\/%\/g, "\.\*"\)/.test(exql),
    "exqlEngine.ts: must not translate ilike % into .* (ReDoS)");
}

// ── 20. exQL in-memory filter must handle not_regex (fail closed) ─────────────
{
  const exql = stripComments(read("server/exqlEngine.ts"));
  ok(/case "not_regex":[\s\S]{0,220}!f\._userRegex\.test/.test(exql),
    "exqlEngine.ts: applyInMemoryFilter must implement not_regex (else exclusion silently voids)");
}

// ── 21. Compliance-report write/generate routes must be RBAC-gated ────────────
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  ok(/"\/compliance-reports"[\s\S]{0,80}requireContentDev/.test(ps),
    "productionSiem.ts: POST /compliance-reports must require contentDev (viewer must not create)");
  ok(/"\/compliance-reports\/:id\/generate"[\s\S]{0,80}requireAnalyst/.test(ps),
    "productionSiem.ts: POST /compliance-reports/:id/generate must require analyst");
}

// ── 22. Ingest-forward endpoint must chunk its bulk insert ────────────────────
{
  const nr = stripComments(read("server/nodeRegistry.ts"));
  ok(/INSERT_CHUNK/.test(nr) && /rows\.slice\(i, i \+ INSERT_CHUNK\)/.test(nr),
    "nodeRegistry.ts: forward-endpoint insert must be chunked (bind-param limit / poison-pill)");
  ok(/isNaN\(ts\.getTime\(\)\)/.test(nr),
    "nodeRegistry.ts: forwarded timestamp must be Invalid-Date-guarded");
}

// ── 23. Forwarder retry must send bounded chunks, not the whole buffer ─────────
{
  const fw = stripComments(read("server/ingestForwarder.ts"));
  ok(/splice\(0, MAX_FORWARD_CHUNK\)/.test(fw) && !/splice\(0\)/.test(fw),
    "ingestForwarder.ts: retry must splice bounded MAX_FORWARD_CHUNK, not the whole buffer");
}

// ── 24. IOC enrichment-stats must scope topMalicious to the tenant ────────────
{
  const ioc = stripComments(read("server/iocEnrichmentService.ts"));
  ok(/topMalicious[\s\S]{0,200}startsWith\(`\$\{tenantId/.test(ioc),
    "iocEnrichmentService.ts: getEnrichmentStats topMalicious must filter by tenant prefix");
}

// ── 25. WebSocket broadcasts must cap outbound send-buffer (OOM DoS) ──────────
{
  const ws = stripComments(read("server/websocket.ts"));
  ok(/MAX_BUFFERED_BYTES/.test(ws) && /bufferedAmount >\s*WebSocketManager\.MAX_BUFFERED_BYTES/.test(ws),
    "websocket.ts: broadcasts must terminate a client whose send backlog exceeds MAX_BUFFERED_BYTES");
  ok(!/tenantClients\.forEach\(\(client\) => \{[\s\S]{0,120}client\.send\(messageStr\)/.test(ws),
    "websocket.ts: broadcastToTenant must route through safeSend, not raw client.send");

  // ── 25b. Broadcasts must reach every WORKER, not just the producer's ─────────
  // `clients` is process-local and each worker runs its own WebSocketServer, while
  // production runs up to 8 workers. startRealtimePipeline() runs on every worker
  // and the singleton engines (UEBA/breach/threat-intel/source-health) only on
  // worker 1 — so an analyst received ~1/N of alerts and NONE of the worker-1
  // engine events, with the socket connected and the dashboard looking live.
  const cl2 = stripComments(read("server/cluster.ts"));
  for (const [fn, kind] of [
    ["broadcastToTenant", "tenant"],
    ["broadcastToChannel", "channel"],
    ["broadcastToAll", "all"],
  ] as const) {
    const start = ws.indexOf(`  ${fn}(`);
    const body = start > 0 ? ws.slice(start, ws.indexOf("\n  }", start)) : "";
    ok(new RegExp(`this\\.relayBroadcast\\(\\{ msgType: "${kind}"`).test(body),
      `websocket.ts: ${fn} must fan out to the other cluster workers (msgType "${kind}")`);
  }
  ok(/if \(msg\?\.type === "WS_BROADCAST"\) \{/.test(cl2) &&
     /w\.process\.pid !== worker\.process\.pid/.test(cl2),
    "cluster.ts: the primary must relay WS_BROADCAST to every worker except the sender");
  {
    const apply = ws.slice(ws.indexOf("applyRelayedBroadcast(msg: any)"), ws.indexOf("private deliverToTenant"));
    ok(apply.length > 0 && !/relayBroadcast/.test(apply),
      "websocket.ts: a relayed broadcast must be applied LOCALLY only — re-relaying would loop and multiply traffic by N per hop");
  }
}

// ── 25c. Expensive AI artifacts must not live in a per-process Map ────────────
{
  const ai = stripComments(read("server/autonomousInvestigator.ts"));
  const ir = stripComments(read("server/investigatorRoutes.ts"));
  // An investigation report is the output of a full LLM pipeline (the routes gate
  // it behind aiSearchLimiter because it costs real money) and is evidence on an
  // incident. Held in a module-level Map, GET /api/investigate/report/:id returned
  // 404 for ~(N-1)/N of requests — the retrieving worker was almost never the one
  // that produced it — and every restart discarded them all.
  ok(!/const reportStore = new Map/.test(ai) && !/reportStore\.get\(/.test(ai),
    "autonomousInvestigator.ts: reports must not be held in a per-process Map (a different worker cannot read it, and a restart loses it)");
  ok(/CREATE TABLE IF NOT EXISTS investigation_reports/.test(ai) &&
     /pg_advisory_xact_lock\(hashtext\('exsiem:investigation_reports'\)\)/.test(ai),
    "autonomousInvestigator.ts: reports must be persisted, with the lazily-created table serialized across workers");
  ok(/WHERE id = \$\{id\} AND tenant_id = \$\{tenantId\}/.test(ai),
    "autonomousInvestigator.ts: report retrieval must be tenant-scoped in the QUERY, not only compared after the fetch");
  // The same per-process assumption made the 409 guard and the running list wrong.
  ok(/investigationInFlight\(tenantId, "alert", alertId\)/.test(ir) &&
     /investigationInFlight\(tenantId, "offense", offenseId\)/.test(ir),
    "investigatorRoutes.ts: the already-in-progress guard must be cluster-wide (a per-process Set let every worker start its own paid LLM run for the same trigger)");
  ok(/getRunningInvestigations\(tenantId\)/.test(ir),
    "investigatorRoutes.ts: /investigate/running must report the CLUSTER's in-flight set, not this worker's");
  ok(/status = 'running' AND created_at >= \$\{cutoff\}/.test(ai),
    "autonomousInvestigator.ts: a 'running' row must age out, so a worker killed mid-investigation cannot wedge the trigger forever");
}

// ── 25d. Remote detection content must not fire without human review ──────────
{
  const dch = stripComments(read("server/detectionContentHub.ts"));
  const si = stripComments(read("server/sigmaImporter.ts"));
  const dcr = stripComments(read("server/detectionContentRoutes.ts"));
  // A correlation rule is EXECUTABLE content: it creates alerts, which drive
  // offenses, notifications and SOAR playbooks. Anything pulled from the internet
  // on a timer must be reviewed before it can fire, so the scheduled path imports
  // disabled and the opt-in is explicit and per-source.
  ok(/isEnabled: source\.autoEnableRules === true/.test(dch),
    "detectionContentHub.ts: scheduled imports must inherit the source's explicit opt-in, not default to enabled");
  ok(/auto_enable_rules BOOLEAN NOT NULL DEFAULT FALSE/.test(dch),
    "detectionContentHub.ts: autoEnableRules must default FALSE in the schema, so a source added without thought imports inert rules");
  ok(/isEnabled: options\.isEnabled !== false/.test(si),
    "sigmaImporter.ts: the enabled state must be caller-controlled (the interactive paste path stays enabled; the scheduled path does not)");
  ok(/autoEnableRules: z\.boolean\(\)\.default\(false\)/.test(dcr),
    "detectionContentRoutes.ts: the API default for autoEnableRules must be false");
  // Provenance: community detections carry per-rule licences that are not all
  // mutually compatible, and content is imported at runtime rather than vendored.
  ok(/if \(options\.provenance\) ruleLogic\.provenance = options\.provenance;/.test(si),
    "sigmaImporter.ts: an imported rule must record its provenance (source + licence), so redistribution terms stay answerable");
  ok(/licence: source\.licence \?\? null/.test(dch),
    "detectionContentHub.ts: the source's licence must travel onto each imported rule");
  // The source URL is operator-supplied and fetched BY THE SERVER.
  // The guard lives in fetchOne, which every fetch goes through — so it covers
  // the source URL AND each file URL named by a directory listing, meaning a
  // hostile listing cannot redirect the fetch at internal space either.
  ok(/async function fetchOne\(url: string[\s\S]{0,200}if \(!isAllowedFetchUrl\(url\)\)/.test(dch),
    "detectionContentHub.ts: every fetched URL must be SSRF-checked at POLL time, not only when the source was added (DNS can be repointed afterwards)");
  ok(/return fetchOne\(source\.url, source\.apiKey\)/.test(dch) && /docs\.push\(await fetchOne\(fileUrl, source\.apiKey\)\)/.test(dch),
    "detectionContentHub.ts: …including each file a directory listing names");
  ok(/if \(!isAllowedFetchUrl\(src\.url\)\)/.test(dch),
    "detectionContentHub.ts: …and rejected at write time too, so a bad URL fails where the operator can see it");
  ok(/SOURCE_MAX_BYTES/.test(dch) && /Source body exceeds/.test(dch),
    "detectionContentHub.ts: the fetch must be byte-budgeted so a hostile endpoint cannot exhaust memory");
  // The stored credential must not come back out.
  ok(/apiKey \? encryptField\(src\.apiKey\)/.test(dch),
    "detectionContentHub.ts: a source credential must be encrypted at rest");
  ok(/const \{ apiKey, \.\.\.rest \} = s;/.test(dch) && /toSafeSource/.test(dcr),
    "detectionContentHub.ts: …and stripped before a source is returned over the API");

  // The curated catalogue exists so an operator can subscribe with one toggle.
  // That toggle must be able to turn the SOURCE on, and never its rules.
  const setCat = dch.slice(dch.indexOf("export async function setCatalogEnabled"), dch.indexOf("// ── Poll"));
  ok(setCat.length > 0 && /autoEnableRules: false,/.test(setCat) && !/autoEnableRules: true/.test(setCat),
    "detectionContentHub.ts: enabling a curated source must create it with autoEnableRules FALSE — subscribing is not consent for remote rules to fire");
  const dcp = stripComments(read("client/src/pages/detection-content.tsx"));
  ok(!/autoEnableRules/.test(dcp),
    "detection-content.tsx: the UI must not be able to set autoEnableRules — the toggle is source on/off only");
  ok(/z\.object\(\{ isEnabled: z\.boolean\(\) \}\)\.parse\(req\.body\)/.test(dcr),
    "detectionContentRoutes.ts: the catalogue toggle must accept ONLY isEnabled, so no extra field can ride along");
  // A listing whose shape is not the documented one must import NOTHING rather
  // than guess — the GitHub contents API could not be reached to verify live.
  ok(/if \(!Array\.isArray\(parsed\)\) return \[\];/.test(dch) &&
     /if \(!\/\\\.ya\?ml\$\/i\.test\(name\) \|\| !url\) continue;/.test(dch),
    "detectionContentHub.ts: an unexpected directory-listing shape must yield no URLs (fail loud and empty, never import something unintended)");
  ok(/MAX_DIR_FILES/.test(dch),
    "detectionContentHub.ts: a directory poll must be bounded in file count");
}

// ── 25e. The breach-likelihood trend must not live only on the leader ─────────
{
  const bl = stripComments(read("server/breachLikelihoodEngine.ts"));
  // scoreHistory is a module-level Map filled by a scheduler that runs under
  // onBecomeLeader, so it existed on exactly ONE worker of ONE node. The history
  // route read it directly with no fallback and nothing persisted it — so the
  // 24h trend was empty on ~7 of 8 workers, empty on every non-leader node, and
  // erased entirely by any restart.
  ok(/const history = await getScoreHistory\(tenantId\);/.test(bl),
    "breachLikelihoodEngine.ts: /breach-likelihood/history must read the DB, not the process-local scoreHistory Map");
  ok(/CREATE TABLE IF NOT EXISTS breach_likelihood_scores/.test(bl) &&
     /pg_advisory_xact_lock\(hashtext\('exsiem:breach_likelihood_scores'\)\)/.test(bl),
    "breachLikelihoodEngine.ts: scores must be persisted, with the lazily-created table serialized across workers");
  ok(/await persistScore\(tenantId, score\)/.test(bl),
    "breachLikelihoodEngine.ts: every computed score must be persisted, not only cached in-process");
  ok(/tenant_id = \$\{tenantId\} AND computed_at >= \$\{cutoff\}/.test(bl),
    "breachLikelihoodEngine.ts: the trend query must be tenant-scoped and time-windowed");
  ok(/DELETE FROM breach_likelihood_scores/.test(bl) && /HISTORY_RETENTION_HOURS/.test(bl),
    "breachLikelihoodEngine.ts: …under age-based retention so the table cannot grow without bound");
  // The "Top Driving Factors" panel ranks and shows each factor's contribution.
  // The score (applyTimeDecay) weights every feature by a freshness DECAY and
  // normalises by the ceiling; buildDrivingFactors used to omit both, so it ranked
  // by a pre-decay product — naming dwell time (×0.7) the #1 driver over the ×3
  // fresh IOC/escalation signals and printing a percent the model never used. Both
  // must share ONE decay source and buildDrivingFactors must divide by the ceiling.
  ok(/const BREACH_DECAY_MAP\b/.test(bl) && /const breachDecay = \(name: string\)/.test(bl),
    "breachLikelihoodEngine.ts: the time-decay map is shared (one source) between the score and the driving factors");
  ok(/weight:\s*ceiling > 0 \? \(feat\.maxWeight \* feat\.normValue \* breachDecay\(feat\.name\)\) \/ ceiling/.test(bl),
    "breachLikelihoodEngine.ts: buildDrivingFactors weights each factor by the SAME decay+ceiling as the score (true fractional contribution, correct ranking)");
}

// ── 26. Alert-email dispatch must HTML-escape (route through sendEmailNotification) ──
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/case "email":[\s\S]{0,700}sendEmailNotification\(/.test(rp),
    "realtimePipeline.ts: email alert dispatch must use sendEmailNotification (HTML-escaped)");
  ok(!/html:\s*`<h2>\$\{payload\.title\}/.test(rp),
    "realtimePipeline.ts: must not interpolate raw payload.title/message into email html");
}

// ── 27. Correlation-rule regex must use canonical isSafeRegex on the hot path ──
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/isSafeRegex/.test(rp) && !/const REDOS_CHECKS =/.test(rp),
    "realtimePipeline.ts: safeRegex must use canonical isSafeRegex, not the weak local REDOS_CHECKS");
  const sig = stripComments(read("server/sigmaImporter.ts"));
  ok(/isSafeRegex\(/.test(sig),
    "sigmaImporter.ts: |re modifier must be isSafeRegex-validated before storing");
}

// ── 28. Rule-backtest ~* sink must be isSafeRegex-guarded ─────────────────────
{
  const rt = stripComments(read("server/routes.ts"));
  ok(/isSafeRegex\(val\)[\s\S]{0,80}Unsafe or oversized regex/.test(rt),
    "routes.ts: correlation-rule backtest ~* must reject unsafe/oversized regex");
}

// ── 29. logGate hot-path regex must use canonical isSafeRegex ─────────────────
{
  const lg = stripComments(read("server/logGate.ts"));
  ok(/isSafeRegex/.test(lg) && !/const REDOS_CHECKS =/.test(lg),
    "logGate.ts: gate-rule regex compile must use canonical isSafeRegex, not a local REDOS_CHECKS");
  const rt = stripLineComments(read("server/routes.ts"));
  ok(/not a safe regex \(ReDoS risk/.test(rt),
    "routes.ts: POST /api/gate-rules must reject unsafe regex fields at write time");
  // The ReDoS write-guard must check the REAL columns compiled onto the hot path
  // (pattern/source/category via safeGateRegex in logGate.ts), not the phantom
  // sourceFilter/categoryFilter names the handlers once used — those keys hit no
  // column, so an unsafe source/category regex slipped past validation and the
  // runtime guard then voided the filter, widening what a drop rule matched.
  ok(/\["pattern",\s*"source",\s*"category"\]/.test(rt),
    "routes.ts: gate-rule ReDoS guard must check pattern/source/category (the real columns), not *Filter aliases");
  // `sourceFilter` was unique to the buggy gate-rule handlers (the SSE
  // /api/logs/live endpoint legitimately uses a local `categoryFilter`, so that
  // token alone is not a reliable marker). Its absence proves the PUT no longer
  // writes phantom columns.
  ok(!/sourceFilter/.test(rt),
    "routes.ts: gate-rule handlers must not reference the non-column sourceFilter (PUT silently dropped source/category writes)");
}

// ── 30. Agent predetect/logpipe must reject catastrophic-backtracking regex ───
{
  const pd = read("agent/exsiem-predetect.js");
  ok(/catastrophic backtracking/.test(pd) && /\\\(\[\^\)\]\*\[\+\*\]/.test(pd),
    "exsiem-predetect.js: server-pushed rule regex must be backtracking-guarded before compile");
  const lp = read("agent/exsiem-logpipe.js");
  ok(/catastrophic backtracking/.test(lp),
    "exsiem-logpipe.js: server-pushed pipeline regex must be backtracking-guarded");
  // IPv4-mapped IPv6 (::ffff:a.b.c.d) is how the kernel presents EVERY IPv4 peer
  // of a dual-stack listener. classifyIp's IPv6 branch only inspects the first
  // group ("0" here), so without an explicit fold, loopback/RFC1918 peers scored
  // `external` — inverting the module's contract and handing a local user a
  // sensor-flooding primitive against the per-cycle new-connection cap.
  const nmon = read("agent/exsiem-netmon.js");
  ok(/function embeddedIpv4\(/.test(nmon) && /const v4 = embeddedIpv4\(s\);/.test(nmon),
    "exsiem-netmon.js: classifyIp must fold IPv4-mapped IPv6 before the IPv6 scope guards");
  ok(/function mappedGroupsToIpv4\(/.test(nmon) && /const v4 = mappedGroupsToIpv4\(g\);/.test(nmon),
    "exsiem-netmon.js: decodeHexAddress must render the embedded IPv4 of a mapped address");
  // ufw's "To" column is `[<dest> ]<port>[/<proto>][ on <iface>]`. An unanchored
  // port match returned the first IP octet for a dest-IP rule (10.0.0.5 8080/tcp
  // -> port "10"), collapsing every such rule onto one key so a newly-added
  // inbound allow rule was deduped away and emitted NO event.
  const fw = read("agent/exsiem-fwmon.js");
  ok(/function parseUfwTo\(/.test(fw) && /const \{ proto, port, dest \} = parseUfwTo\(to\);/.test(fw),
    "exsiem-fwmon.js: the ufw To column must be split by parseUfwTo, not an unanchored port regex");
  ok(!/const portM = to\.match\(/.test(fw),
    "exsiem-fwmon.js: the unanchored ufw port match must not return");
  ok(/\$\{rec\.source \|\| "any"\}\|\$\{rec\.dest \|\| "any"\}/.test(fw),
    "exsiem-fwmon.js: the rule key must include the destination so distinct destinations do not collide");
}

// ── 30b. Every agent test suite must be wired into CI ────────────────────────
// tests/agent-fwmon.test.ts existed but was never registered, so a parser defect
// in a shipped agent module went uncaught. Coverage that CI does not run is not
// coverage — assert the whole family is referenced by the workflow.
{
  const ci = read(".github/workflows/ci.yml");
  const suites = readdirSync(join(ROOT, "tests")).filter((f) => /^agent-.*\.test\.ts$/.test(f));
  const missing = suites.filter((f) => !ci.includes(`tests/${f}`));
  ok(suites.length > 40, `found the agent test family (${suites.length} suites)`);
  ok(missing.length === 0,
    `every tests/agent-*.test.ts must be registered in .github/workflows/ci.yml (unregistered: ${missing.join(", ") || "none"})`);
}

// ── 30i. Honeypot routes must propagate to every cluster worker ─────────────
// The dispatcher decides whether to trap a request from a PROCESS-LOCAL map that
// was populated at boot and thereafter only in whichever worker served the write.
// Production runs up to 8 workers, so a new/re-pathed trap fired on ~1/8 of
// touches while the UI reported it active — and deactivation was already
// cluster-safe (honeypotDispatch re-queries the DB), so the asymmetry was exactly
// backwards for a detection control.
{
  const de = read("server/deceptionEngine.ts");
  const cl = read("server/cluster.ts");
  ok(/function broadcastRouteInvalidation\(\): void \{/.test(de) &&
     /process\.send\?\.\(\{ type: "DECEPTION_ROUTES_INVALIDATE" \}\)/.test(de),
    "deceptionEngine: a honeypot mutation must fan a route invalidation out to the other workers");
  ok((de.match(/broadcastRouteInvalidation\(\);/g) || []).length >= 3,
    "deceptionEngine: create, deactivate AND reconcile must all broadcast (any un-broadcast mutation is a trap that only fires on 1/N workers)");
  ok(/if \(msg\?\.type === "DECEPTION_ROUTES_INVALIDATE"\)/.test(de) &&
     /export async function reloadActiveRoutes\(/.test(de) && /activeRoutes\.clear\(\);/.test(de),
    "deceptionEngine: workers must reload and REBUILD the registry from the DB, so a missed message still converges");
  ok(/if \(msg\?\.type === "DECEPTION_ROUTES_INVALIDATE"\) \{/.test(cl),
    "cluster.ts: the primary must relay DECEPTION_ROUTES_INVALIDATE to every worker (same shape as LICENSE_CACHE_INVALIDATE)");
}

// ── 30h. Live-query globs must match in LINEAR time ─────────────────────────
// globToRegExp compiled each '*' of a caller-supplied namePattern into an
// unbounded quantifier over an overlapping class, so N stars gave catastrophic
// backtracking. Measured on the real function: 16 stars vs an 18-char
// non-matching name = 44,888 ms for ONE test(), run against EVERY filename in the
// walk, on a root agent with a single event loop — and reachable fleet-wide via
// the 1000-target broadcast, which also kills active-response intake.
{
  const alq = read("agent/exsiem-livequery.js");
  ok(!/new RegExp\(re \+ "\$"\)/.test(alq),
    "exsiem-livequery.js: the filename glob must NOT be compiled into a RegExp (catastrophic backtracking)");
  ok(/function globToMatcher\(pattern\)/.test(alq) &&
     /const matchName = globToMatcher\(String\(params\.namePattern\)\);/.test(alq),
    "exsiem-livequery.js: find_file must use the linear two-pointer matcher");
  ok(/const MAX_NAME_PATTERN_WILDCARDS = 8;/.test(alq),
    "exsiem-livequery.js: the agent must cap the wildcard count in a namePattern");
  ok(/const deadline = started \+ wallClockMs;/.test(alq) && /if \(now\(\) > deadline\)/.test(alq),
    "exsiem-livequery.js: the documented wallClockMs budget must actually be enforced (it was declared and never referenced)");
  const slq = read("server/liveQuery.ts");
  ok(/MAX_NAME_PATTERN_WILDCARDS = 8/.test(slq) && /namePattern may contain at most/.test(slq),
    "liveQuery.ts: the server schema must cap wildcards too, so the payload is rejected at the door");
}

// ── 30g. Session advisory locks must be held on a PINNED connection ──────────
// pg_advisory_lock binds to the CONNECTION that took it. Taking it through the
// pooled db.execute() meant the paired unlock ran on a different backend, returned
// false (Postgres only warns), and the lock stayed held forever by an idle pooled
// connection — so the next boot/node blocked on pg_advisory_lock indefinitely and
// leaked a pool slot. Measured: lock on pid 12347, unlock on 12354 -> false, still
// held. Ban the shape repo-wide; pg_advisory_XACT_lock is fine (released at
// commit, and the transaction pins the connection).
{
  const offenders: string[] = [];
  const walkDir = (dir: string) => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) { walkDir(p); continue; }
      if (!e.name.endsWith(".ts")) continue;
      const src = readFileSync(p, "utf8").replace(/pg_advisory_xact_lock/g, "SAFE");
      if (/(?:db|readDb\(\))\.execute\([^)]*pg_advisory_(?:un)?lock\s*\(/.test(src)) {
        offenders.push(p.slice(ROOT.length + 1));
      }
    }
  };
  walkDir(join(ROOT, "server"));
  ok(offenders.length === 0,
    `no server file may take a SESSION advisory lock through the pool — it can never be released (offenders: ${offenders.join(", ") || "none"})`);
  for (const [f, key] of [["server/outOfBoxRules.ts", 15204669], ["server/outOfBoxAgentRules.ts", 15204670], ["server/outOfBoxPlaybooks.ts", 15204671]] as const) {
    const src = read(f);
    ok(new RegExp(`_lockClient\\.query\\("SELECT pg_try_advisory_lock\\(\\$1\\) AS ok", \\[${key}\\]\\)`).test(src) &&
       new RegExp(`_lockClient\\.query\\("SELECT pg_advisory_unlock\\(\\$1\\)", \\[${key}\\]\\)`).test(src),
      `${f}: seeding must take AND release advisory lock ${key} on the same pinned client`);
  }
}

// ── 30f. A disabled AI task assignment must stop routing ─────────────────────
// getClientForTask checked model.isEnabled but never assignment.isEnabled, and
// selection is sort(by priority)[0] — so a DISABLED priority-1 row shadowed an
// enabled priority-2 one and kept shipping offence/log content to a model the
// operator had switched off. Filtered at the consumer, NOT in storage: the admin
// list and by-id routes share storage.getAiTaskAssignments and must still see a
// disabled row, or it could never be re-enabled.
{
  const amp = read("server/aiModelProvider.ts");
  const sel = amp.slice(amp.indexOf("const assignments = (await storage.getAiTaskAssignments"), amp.indexOf("const modelTenantOk"));
  ok(sel.length > 100 && /\.filter\(\(a: any\) => a\?\.isEnabled !== false\)/.test(sel),
    "aiModelProvider: getClientForTask must skip assignments whose own isEnabled is false");
  ok(sel.indexOf("isEnabled !== false") < sel.indexOf("sort((a, b) => (a.priority"),
    "aiModelProvider: the filter must run BEFORE the priority sort, else a disabled row still shadows an enabled one");
  const st = read("server/storage.ts");
  const memFn = st.slice(st.indexOf("async getAiTaskAssignments(tenantId: string, taskType?: string): Promise<AiTaskAssignment[]>"),
                         st.indexOf("async getAiTaskAssignment(id: string): Promise<AiTaskAssignment | undefined>"));
  ok(memFn.length > 100 && !/if \(!a\.isEnabled\) return false;/.test(memFn),
    "storage: MemStorage must not filter isEnabled either — that divergence from DatabaseStorage hid this bug from the unit tests");
}

// ── 30e. Client cache must not outlive an authenticated identity ─────────────
// The QueryClient is a module singleton above the auth gate and every cache key is
// the request URL alone — no user, no tenant. Login only invalidated
// ["/api/auth/user"] and pushState'd, so on a shared workstation the next analyst
// signing in was served the previous one's tenant data from cache with no network
// request (staleTime 5m, refetchOnWindowFocus false) — and could export it.
{
  const qc = read("client/src/lib/queryClient.ts");
  const ua = read("client/src/hooks/useAuth.ts");
  ok(/export function syncAuthIdentity\(/.test(qc) && /export function identityOf\(/.test(qc),
    "queryClient.ts: must expose an identity-change cache reset");
  ok(/syncAuthIdentity\(user \?\? null\)/.test(ua),
    "useAuth: must report every auth observation so an identity change drops the cache");
  const setTenant = qc.slice(qc.indexOf("export function setSelectedTenant"), qc.indexOf("/** Adds the selected-tenant header"));
  ok(/queryClient\.clear\(\);/.test(setTenant) && !/queryClient\.invalidateQueries\(\);/.test(setTenant),
    "queryClient.ts: a superadmin tenant switch must CLEAR the cache, not invalidate (invalidation keeps rendering the old tenant's rows)");
  // Logout must land before the document navigation, or session.destroy never runs.
  const eula = read("client/src/components/EulaModal.tsx");
  ok(/await fetch\("\/api\/auth\/logout", \{ method: "POST" \}\)/.test(eula) &&
     eula.indexOf('await fetch("/api/auth/logout"') < eula.indexOf('window.location.href = "/"'),
    "EulaModal: Decline & Logout must await the logout BEFORE navigating (an un-awaited fetch is cancelled on unload)");
}

// ── 30d. AI inference-time SSRF: trust the ENDPOINT, never the modelType ─────
// callAIForAnalysis passed allowPrivateExceptMetadata to guardedFetch whenever the
// stored modelType was ollama/vllm/local/…, regardless of hostname — re-opening
// the DNS-rebinding TOCTOU the connect-time IP pin exists to close. The sibling
// aiModelProvider.shouldPinEndpoint already gates on a LOOPBACK LITERAL and its
// comment names this exact bug; the same stored model was safe there and unsafe
// here. The OLLAMA_BASE_URL check was also a raw string prefix, so a userinfo URL
// (http://localhost:11434@evil.net) or a sibling domain of a port-less base
// satisfied it while resolving somewhere else entirely.
{
  const ai = read("server/aiService.ts");
  const blk = ai.slice(ai.indexOf("let trustedLocal = false;"), ai.indexOf("const headers: Record<string, string>"));
  ok(blk.length > 200, "aiService: located the trusted-local decision");
  ok(!/localBypassTypes/.test(ai) && !/trustedByType/.test(ai),
    "aiService: no modelType may grant private-network reach (localBypassTypes/trustedByType must be gone)");
  ok(/trustedLocal = isLoopbackLiteral \|\| trustedByHost \|\| trustedByBase;/.test(blk),
    "aiService: trust must be exactly loopback-literal OR an operator-named host OR the configured base ORIGIN");
  ok(!/endpoint\.toLowerCase\(\)\.startsWith\(trustedBase\)/.test(ai) &&
     /new URL\(rawBase\)\.origin\.toLowerCase\(\) === u\.origin\.toLowerCase\(\)/.test(blk),
    "aiService: OLLAMA_BASE_URL must be compared as a parsed ORIGIN, never as a string prefix");
  ok(/\}, \{ allowPrivateExceptMetadata: trustedLocal \}\);/.test(ai),
    "aiService: the request must still route through guardedFetch with the endpoint-derived trust flag");
  const prov = read("server/aiModelProvider.ts");
  ok(/return !!endpoint && !this\.isLoopbackLiteralEndpoint\(endpoint\) && isAllowedFetchUrl\(endpoint, modelType\);/.test(prov),
    "aiModelProvider: shouldPinEndpoint must keep gating on a loopback literal (parity with aiService)");
}

// ── 30c. Threat-intel feeds must really be fetched, with the key encrypted ───
// pollFeed never fetched anything: it re-correlated pre-existing IOCs and wrote
// back status "active" with iocCount = <existing count>, returning that same
// number as `ingested`. The three parsers were dead code and the stored per-feed
// apiKey — the only integration credential kept in PLAINTEXT — was never sent.
{
  const ti = read("server/threatIntelHub.ts");
  ok(/const body = await \(deps\.fetchBody \?\? fetchFeedBody\)\(feed\);/.test(ti) &&
     /const parsed = parseFeedBody\(feed, body\);/.test(ti),
    "threatIntelHub: pollFeed must fetch the feed URL and parse the response");
  ok(!/this would fetch the actual feed URL/.test(ti),
    "threatIntelHub: the 'would fetch the actual feed URL' placeholder must be gone");
  for (const fn of ["parseSTIXBundle", "parseAbuseCHCSV", "parseOTXPulse"]) {
    ok((ti.match(new RegExp(`\\b${fn}\\(`, "g")) || []).length >= 2,
      `threatIntelHub: ${fn} must actually be called, not dead code`);
  }
  ok(/if \(!isAllowedFetchUrl\(feed\.url\)\)/.test(ti),
    "threatIntelHub: the SSRF guard must be re-applied at FETCH time, not only at registration");
  ok(/apiKey: feed\.apiKey \? encryptField\(feed\.apiKey\) : null/.test(ti) &&
     /function safeDecryptKey\(/.test(ti) && /async function migratePlaintextKeys\(/.test(ti),
    "threatIntelHub: the feed apiKey must be encrypted at rest, decrypted on read, and legacy plaintext rows migrated");
  ok(/isOffline\(\)/.test(ti) && /Not polled: EXSIEM_OFFLINE=true/.test(ti),
    "threatIntelHub: an air-gapped install must report that feeds were not polled, never 'active'");
  ok(/FEED_MAX_BYTES/.test(ti) && /FEED_FETCH_TIMEOUT_MS/.test(ti) && /FEED_MAX_IOCS/.test(ti),
    "threatIntelHub: the feed fetch must be bounded by a timeout, a body-size cap and a per-poll indicator cap");
  ok(/function isPlausibleIndicator\(/.test(ti),
    "threatIntelHub: parsed indicators must be sanity-filtered so a broken feed cannot inject bogus IOCs");
}

// ── 31. Log-source webhook tokens must be hashed at rest ─────────────────────
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  ok(/function hashSourceToken\(/.test(ps) && /"sha256:" \+ createHash\("sha256"\)/.test(ps),
    "productionSiem.ts: must define hashSourceToken storing sha256, not plaintext");
  ok(/webhookToken: webhookToken \? hashSourceToken\(webhookToken\)/.test(ps),
    "productionSiem.ts: log-source mint must store the hashed webhook token");
  ok(/set\(\{ webhookToken: hashSourceToken\(newToken\)/.test(ps),
    "productionSiem.ts: log-source token rotate must store the hashed token");
  ok(!/eq\(logIngestionSources\.webhookToken, token as string\)/.test(ps),
    "productionSiem.ts: ingest must verify token by hash, not a plaintext-equality DB lookup");
}

// ── 32. Bulk offense update must honor the terminal-state guard ───────────────
{
  const rt = stripLineComments(read("server/routes.ts"));
  ok(/bulkUpdateOffenses[\s\S]{0,600}NOT IN \('closed','false_positive'\)/.test(rt),
    "routes.ts: bulkUpdateOffenses must exclude terminal offenses (no reopen via bulk)");
  const soc = stripComments(read("server/routes/socOperations.ts"));
  ok(/NOT IN \('closed','false_positive'\)/.test(soc),
    "socOperations.ts: bulk offense update must honor the terminal-state guard");
}

// ── 33. Offense assignee must be validated to the caller's tenant ─────────────
{
  const rt = stripComments(read("server/routes.ts"));
  ok(/user is not in this tenant/.test(rt),
    "routes.ts: offense PATCH must validate assignedTo is in the caller's tenant");
  const soc = stripComments(read("server/routes/socOperations.ts"));
  ok(/assignedTo does not reference a valid user in this tenant/.test(soc),
    "socOperations.ts: bulk offense assignee must be validated to the caller's tenant");
}

// ── 34. Compliance evidence must not mask a query error into a false pass ─────
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  // The open-offenses evidence query drives incident-response controls where
  // count===0 → PASS; a `.catch(() => [{ n: 0 }])` would turn a DB error into a
  // false-green attestation. It must NOT swallow the error to a zero count.
  ok(!/status IN \('open', 'investigating', 'escalated'\)[\s\S]{0,80}catch\(\(\) => \[\{ n: 0 \}\]\)/.test(ps),
    "productionSiem.ts: open-offenses evidence query must not catch errors into a 0 count (false-pass attestation)");
  // A tenant with no logs AND no rules must FAIL continuous-monitoring, not partial.
  ok(/logEvents30d === 0 && enabledRules === 0\) return "fail"/.test(ps),
    "productionSiem.ts: hasMonitoring must fail (not partial) when there is no monitoring at all");
}

// ── 35. UEBA profile build + causality cycle must be race/error hardened ──────
{
  const ueba = stripComments(read("server/uebaEngine.ts"));
  // The profile-build persist must acquire the per-tenant advisory lock and then
  // insert via the transaction handle (tx.insert), so the read-then-insert is
  // atomic and can't produce duplicate (tenant, username) profile rows.
  ok(/pg_advisory_xact_lock\(\$\{tenantLockKey\}\)[\s\S]{0,900}tx\.insert\(uebaUserProfiles\)/.test(ueba),
    "uebaEngine.ts: buildUserProfiles persist must insert under the per-tenant advisory lock (no duplicate profiles)");
  const caus = stripComments(read("server/causalityEngine.ts"));
  ok(/for \(const tenant of targetTenants\)[\s\S]{0,120}try \{/.test(caus),
    "causalityEngine.ts: per-tenant loop body must be wrapped in try/catch (one tenant's error can't starve the rest)");
}

// ── 36. MISP import must coerce malformed feed dates (no import-tail drop) ─────
{
  const rt = stripComments(read("server/routes.ts"));
  // safeDate now lives in ./lib/dates (shared across route files); routes.ts imports it.
  ok(/import \{ safeDate \} from "\.\/lib\/dates"/.test(rt) &&
     /safeDate\(iocData\.lastSeen\)/.test(rt) && !/new Date\(iocData\.lastSeen\)/.test(rt),
    "routes.ts: MISP import must use safeDate() for feed first/last-seen (Invalid Date must not abort the batch)");
}

// ── 37. IOC bulk import + CSV export must be hardened against poisoned feed ────
{
  const soc = stripComments(read("server/routes/socOperations.ts"));
  ok(/IOC_TYPES\.has\(ioc\.type\)/.test(soc),
    "socOperations.ts: bulk IOC import must validate type against the enum (no garbage-type rows)");
  ok(/typeof ioc === "object"/.test(soc),
    "socOperations.ts: bulk IOC import must guard non-object array elements (one bad element can't 500 the batch)");
  ok(/\/\^\[=\+\\-@\\t\\r\]\/\.test\(s\)/.test(soc),
    "socOperations.ts: IOC CSV export must defang spreadsheet formula-injection");
}

// ── 38. Remote CSV import must be admin-only and byte-capped (no OOM / priv-esc)
{
  const rt = stripComments(read("server/routes.ts"));
  ok(/app\.post\(\s*['"]\/api\/assets\/bulk-import['"][^)]*requireAdmin/.test(rt),
    "routes.ts: /api/assets/bulk-import must require admin (a viewer must not create assets via csvUrl)");
  ok(/MAX_CSV_BYTES\s*=\s*10\s*\*\s*1024\s*\*\s*1024/.test(rt) && /received > MAX_CSV_BYTES/.test(rt),
    "routes.ts: processCsvImport must cap the remote fetch body with a streaming byte limit (no memory exhaustion)");
}

// ── 39. Auth-event audit records must use the DB-backed tenant, not the claim ──
{
  const auth = stripComments(read("server/auth.ts"));
  ok(/function resolveAuditTenantId\(/.test(auth) && /storage\.getUser\(userId\)/.test(auth),
    "auth.ts: auth-event audit writes must resolve tenant from the DB, not the untrusted claims.tenant_id");
  ok(!/tenantId:\s*claims\?\.tenant_id\s*\|\|\s*""/.test(auth),
    "auth.ts: no audit/login write may attribute events by the raw IdP claims.tenant_id");
  const local = stripComments(read("server/localAuth.ts"));
  ok(!/outcome:\s*'(?:success|failure)'\s*\}\)\.catch\(\(\)\s*=>\s*\{\}\)/.test(local),
    "localAuth.ts: audit-event write failures must be logged, not silently swallowed");
}

// ── 40. Integration write/toggle responses must mask the apiEndpoint secret ────
{
  const ir = stripComments(read("server/integrationRoutes.ts"));
  // create / patch / toggle must echo through sanitizeConnector (which masks the
  // apiEndpoint webhook secret), not the raw {...row, config: sanitizeConfig(...)}.
  ok(!/json\(\{\s*\.\.\.(?:connector|updated),\s*config:\s*sanitizeConfig\(/.test(ir),
    "integrationRoutes.ts: create/patch/toggle must use sanitizeConnector (raw ...row spread leaks the apiEndpoint webhook secret)");
  // PATCH now guards the SSRF re-check with !isEncrypted (an unchanged, mask-restored
  // apiEndpoint is ciphertext at rest — validated as plaintext at its original write).
  ok(/data\.apiEndpoint && !isAllowedWebhookUrl\(/.test(ir) && /validation\.data\.apiEndpoint && !isEncrypted\(String\(validation\.data\.apiEndpoint\)\) && !isAllowedWebhookUrl\(/.test(ir),
    "integrationRoutes.ts: apiEndpoint must be public-URL validated at write time (SSRF defense-in-depth)");
}

// ── 41. Cold-tier search must clamp caller-supplied limit/maxFiles (no OOM) ─────
{
  const ct = stripComments(read("server/coldTierQuery.ts"));
  ok(/Math\.min\(Math\.max\(1, input\.limit[^)]*\), 50_000\)/.test(ct) &&
     /Math\.min\(Math\.max\(1, input\.maxFiles[^)]*\), 5_000\)/.test(ct),
    "coldTierQuery.ts: searchColdTier must clamp caller limit/maxFiles to bound cold-tier scan memory");
}

// ── 42. Parquet cold-read per-row tenant check must fail closed ────────────────
{
  const pr = stripComments(read("server/parquetColdReader.ts"));
  ok(/if \(q\.tenantId && row\.tenant_id !== q\.tenantId\) continue;/.test(pr),
    "parquetColdReader.ts: row-tenant guard must fail closed (a row missing tenant_id must not pass when a tenant filter is set)");
  ok(!/q\.tenantId && row\.tenant_id && row\.tenant_id !== q\.tenantId/.test(pr),
    "parquetColdReader.ts: the fail-open row-tenant guard (requiring truthy row.tenant_id) must not return");
}

// ── 43. WS session-cookie signature must be HMAC-verified (not trusted raw) ─────
{
  const ws = stripComments(read("server/websocket.ts"));
  ok(/cookieSignature\.unsign\(/.test(ws),
    "websocket.ts: extractSessionId must HMAC-verify the signed session cookie (cookieSignature.unsign), not trust the embedded id");
}

// ── 44. TOTP secret must be encrypted at rest (dual-read + backfill) ────────────
{
  const rt = stripComments(read("server/routes.ts"));
  ok(/mfaSecret:\s*encryptField\(base32Secret\)/.test(rt),
    "routes.ts: mfa-generate must store the TOTP seed encrypted at rest (encryptField)");
  ok(!/secret:\s*OTPAuth\.Secret\.fromBase32\(user\.mfaSecret\)/.test(rt),
    "routes.ts: every TOTP read must decrypt the seed via decryptMfaSecret (no raw user.mfaSecret)");
  const la = stripComments(read("server/localAuth.ts"));
  ok(/fromBase32\(decryptMfaSecret\(user\.mfaSecret\)\)/.test(la),
    "localAuth.ts: login-time TOTP verify must decrypt the seed via decryptMfaSecret");
  ok(/!isEncrypted\(user\.mfaSecret\)/.test(la) && /encryptField\(user\.mfaSecret\)/.test(la),
    "localAuth.ts: a legacy plaintext TOTP seed must be lazily re-encrypted on successful verify");
  const sec = stripComments(read("server/security.ts"));
  ok(/export function decryptMfaSecret\(/.test(sec) && /isEncrypted\(stored\) \? decryptField\(stored\) : stored/.test(sec),
    "security.ts: decryptMfaSecret must dual-read (decrypt ciphertext, pass legacy plaintext through)");
}

// ── 45. AI-endpoint SSRF guard must decode integer/hex IP hosts (no metadata) ──
{
  const sec = stripComments(read("server/security.ts"));
  ok(/intHost >>> 24/.test(sec) && !/\|\| \/\^0x\[0-9a-f\]\+\$\/i\.test\(h\)\) return !isLocalModelType \? false : true/.test(sec),
    "security.ts: isAllowedFetchUrl must DECODE integer/hex IP hosts and range-check them, not wave them through for local model types (metadata SSRF)");
}

// ── 46. Syslog worker queue must be bounded (no unbounded-queue OOM) ───────────
{
  const ss = stripComments(read("server/syslogServer.ts"));
  ok(!/maxQueue:\s*Infinity,/.test(ss) && /SYSLOG_MAX_QUEUE/.test(ss),
    "syslogServer.ts: Piscina maxQueue must be bounded (SYSLOG_MAX_QUEUE), not Infinity");
  // 2.420.0: shedding became two-tier weighted (soft threshold sheds only heavy
  // sources; hard threshold sheds anyone) — the invariant follows the stronger
  // shape: depth is still compared against the soft threshold, drops still land
  // in queueOverflowDropped (now via the per-source attribution helper).
  ok(/depth >= SYSLOG_QUEUE_SHED_AT/.test(ss) && /queueOverflowDropped/.test(ss),
    "syslogServer.ts: processBatch must shed + count when the worker queue is deep (backpressure)");
}

// ── 47. Kafka broker connection must support TLS/SASL ──────────────────────────
{
  const kc = stripComments(read("server/kafkaClient.ts"));
  ok(/KAFKA_SSL/.test(kc) && /KAFKA_SASL_USERNAME/.test(kc) && /sasl \? \{ sasl \}/.test(kc),
    "kafkaClient.ts: broker client must support optional TLS + SASL (no plaintext-only broker auth)");
}

// ── 48. Web-push must not log the generated VAPID private key ───────────────────
{
  const wp = stripComments(read("server/webPushService.ts"));
  ok(!/VAPID_PRIVATE_KEY:\s*keys\.privateKey/.test(wp),
    "webPushService.ts: the generated VAPID private key must never be written to logs");
}

// ── 49. Alert enrichment must cap the attacker-controlled IP set (no DoS) ──────
{
  const ep = stripComments(read("server/alertEnrichmentPipeline.ts"));
  ok(/MAX_ENRICH_IPS\s*=\s*20/.test(ep) && /\.slice\(0, MAX_ENRICH_IPS\)/.test(ep),
    "alertEnrichmentPipeline.ts: extracted IP set must be capped (a crafted alert can't expand into a giant IN/ILIKE query)");
  ok(/ips\.length > 0 \? await db/.test(ep),
    "alertEnrichmentPipeline.ts: related-alerts query must be gated on a non-empty IP set (no empty `AND ()`)");
}

// ── 50. Cold-tier local writes must be path-traversal guarded ──────────────────
{
  const st = stripComments(read("server/storageTieringEngine.ts"));
  ok(/function coldLocalPath\(/.test(st) && !/path\.join\(COLD_EXPORT_DIR, objectKey\)/.test(st),
    "storageTieringEngine.ts: local cold writes must resolve via the traversal-guarded coldLocalPath, not raw path.join");
}

// ── 51. COPY iocs serializer must CSV-quote the whole array literal ────────────
{
  const sg = stripComments(read("server/storage.ts"));
  ok(/const literal = '\{' \+ arr\.map/.test(sg) && /return '"' \+ literal\.replace\(\/"\/g, '""'\) \+ '"';/.test(sg),
    "storage.ts: csvIocs must CSV-quote the whole Postgres array literal (inter-element commas must not break COPY column framing)");
}

// ── 52. Batch flush must quarantine an uninsertable row, not lose the batch ────
{
  const sg = stripComments(read("server/storage.ts"));
  ok(/const insertBisect = async/.test(sg) && /dead-lettering uninsertable row/.test(sg),
    "storage.ts: createSecurityLogBatch final tier must bisect-quarantine a poison row (no whole-batch evidence loss)");
}

// ── 53. Only an optional, signed, expiring SUPPORT grant may validate ─────────
// Was: "the static override key must have no in-source default". The override is
// now gone outright, which is strictly stronger — a key-shaped bypass has nothing
// to bypass today, but would be a live backdoor the moment anything is gated.
{
  const ls = stripComments(read("server/licenseService.ts"));
  ok(!/EXSIEM_STATIC_KEY/.test(ls),
    "licenseService.ts: the EXSIEM_STATIC_KEY override must stay removed (it minted a perpetual license with no signature check)");
  ok(!/EXS1-/.test(ls) && !/legacyHmac/.test(ls) && !/EXSIEM_LICENSE_LEGACY_SECRET/.test(ls),
    "licenseService.ts: the symmetric EXS1 HMAC scheme must stay removed (its verifying secret was also the signing secret)");
  ok(/if \(payload\.type !== "support"\)[\s\S]{0,120}valid: false, type: "none"/.test(ls),
    "licenseService.ts: a validly-signed key of any non-support type must report as no active grant, not as a tier");
  ok(/if \(expiresAt && Date\.now\(\) > expiresAt\.getTime\(\)\)[\s\S]{0,120}valid: false/.test(ls),
    "licenseService.ts: an expired support grant must be refused (a support grant always ends)");
  for (const tier of ["enterprise", "professional", "starter", "airgap"]) {
    ok(!new RegExp(`"${tier}"`).test(ls),
      `licenseService.ts: the removed "${tier}" tier must not come back (nothing ever enforced it)`);
  }
  for (const field of ["features", "maxTenants", "maxEps"]) {
    ok(!new RegExp(`\\b${field}\\b`).test(ls),
      `licenseService.ts: the entitlement field '${field}' must stay removed (it was a promise the code did not keep)`);
  }
  const mintTool = stripComments(read("tools/mint-license.cjs"));
  ok(/const MAX_SUPPORT_HOURS = 168;/.test(mintTool) && !/--type/.test(mintTool),
    "mint-license.cjs: the tool must only issue support grants, capped at 7 days");

  // A support key unlocks nothing, so the DURABLE record that a third party was
  // granted the operator's consent to look at this deployment is the only thing
  // it does. The docs and code comments promised this trail before it existed.
  const lr2 = stripComments(read("server/licenseRoutes.ts"));
  const sec2 = stripComments(read("server/security.ts"));
  ok(/auditLog\(SecurityEvents\.SUPPORT_ACCESS_GRANTED,/.test(lr2) &&
     /auditLog\(SecurityEvents\.SUPPORT_ACCESS_REVOKED,/.test(lr2) &&
     /auditLog\(SecurityEvents\.SUPPORT_ACCESS_REJECTED,/.test(lr2),
    "licenseRoutes.ts: granting, revoking and refusing support access must each write an audit entry");
  {
    const durable = sec2.slice(sec2.indexOf("const DURABLE_AUDIT_EVENTS"), sec2.indexOf("export const auditLog"));
    ok(/'support_access_granted'/.test(durable) && /'support_access_revoked'/.test(durable) &&
       /'support_access_rejected'/.test(durable),
      "security.ts: support-access events must be DURABLE (security_audit_events), not winston-only — a rotating file is not a compliance answer");
  }
  {
    // The key must never reach the audit record; a refusal records a prefix only.
    const grant = lr2.slice(lr2.indexOf("SUPPORT_ACCESS_GRANTED"), lr2.indexOf("Support access activated"));
    ok(!/\bkey\b(?!Prefix)/.test(grant),
      "licenseRoutes.ts: the grant audit record must not log the support key itself");
    ok(/keyPrefix: key\.trim\(\)\.slice\(0, 5\)/.test(lr2),
      "licenseRoutes.ts: a refused key is recorded by 5-char prefix only");
  }
  // Consent must be withdrawable, install-wide and superadmin-gated like the grant.
  ok(/app\.delete\("\/api\/license\/activate",[\s\S]{0,180}requireRole\("superadmin"\)/.test(lr2),
    "licenseRoutes.ts: revoking support access must exist and be superadmin-only");
  const deact = ls.slice(ls.indexOf("export async function deactivateLicense"), ls.indexOf("export function invalidateLicenseCache"));
  ok(/\.delete\(systemSettings\)[\s\S]{0,200}eq\(systemSettings\.key, "license_key"\)/.test(deact),
    "licenseService.ts: revocation must delete the stored key, scoped to license_key");
  ok(/process\.send\?\.\(\{ type: "LICENSE_CACHE_INVALIDATE" \}\)/.test(deact),
    "licenseService.ts: revocation must fan the cache invalidation across the cluster (else other workers report it live for up to 5 minutes)");
  ok(/envKeyStillSet: Boolean\(process\.env\.EXSIEM_LICENSE_KEY\?\.trim\(\)\)/.test(lr2),
    "licenseRoutes.ts: a revoke must report an env-supplied key as still set — it must not merely LOOK complete");
}

// ── 54. Correlation rules must not match across tenants via empty tenantId ─────
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/ne\(correlationRules\.tenantId, ""\)/.test(rp),
    "realtimePipeline.ts: rule refresh must exclude empty-string tenantId (a '' rule would match every tenant)");
  ok(!/if \(rule\.tenantId && rule\.tenantId !== \(log\.tenantId \|\| ""\)\)/.test(rp) &&
     /\(rule\.tenantId \|\| ""\) !== \(log\.tenantId \|\| ""\)/.test(rp),
    "realtimePipeline.ts: rule-vs-log tenant guard must be strict equality (empty-tenant rule ≠ all tenants)");
}

// ── 55. Deception honeypot path must be a literal (no global catch-all route) ──
{
  const dr = stripComments(read("server/deceptionRoutes.ts"));
  // honeypotPath is now z.preprocess("" → undefined, z.string().max().regex(...).refine().optional())
  // — the literal-path regex must still be present inside the wrapper.
  ok(/honeypotPath = z\.preprocess\([\s\S]*z\.string\(\)[\s\S]*regex\(\/\^\\\/\[A-Za-z0-9/.test(dr) && /path: honeypotPath/.test(dr),
    "deceptionRoutes.ts: honeypot path must be validated as a literal absolute path (reject wildcard/param/regex)");
  const de = stripComments(read("server/deceptionEngine.ts"));
  ok(/LITERAL_PATH_RE\.test\(honeypot\.path\)/.test(de),
    "deceptionEngine.ts: registerHoneypotRoute must refuse a non-literal path (no cross-tenant catch-all)");
}

// ── 56. Ingest keyword scan must bound the attacker-controlled message length ──
{
  const its = stripComments(read("server/ingestThreatScoring.ts"));
  ok(/log\.message\.slice\(0, 8192\)\.toLowerCase\(\)/.test(its),
    "ingestThreatScoring.ts: keyword scan must cap the scanned message prefix (CPU-amplification)");
}

// ── 57. Supply-chain typosquat must bound the candidate name length (DoS) ──────
{
  const sc = stripComments(read("server/supplyChainMonitor.ts"));
  ok(/MAX_PKG_NAME_LEN/.test(sc) && /packageName\.length > MAX_PKG_NAME_LEN/.test(sc),
    "supplyChainMonitor.ts: isTyposquat must reject an over-long candidate before Levenshtein (unbounded-name CPU/OOM DoS)");
}

// ── 58. Breach engine must bound active-chain scan + single-pass max ───────────
{
  const be = stripComments(read("server/breachLikelihoodEngine.ts"));
  ok(!/Math\.max\(\s*\.\.\.chains\.map/.test(be) && /\.limit\(10_000\)/.test(be),
    "breachLikelihoodEngine.ts: active-chain read must be bounded + single-pass max (no spread RangeError crash)");
  ok(/\.offset\(offset\)/.test(be),
    "breachLikelihoodEngine.ts: breach scheduler must paginate over ALL tenants (no silently-dropped tenants)");
}

// ── 59. Attack-chain analyzer must paginate over all tenants ───────────────────
{
  const ac = stripComments(read("server/attackChainPredictor.ts"));
  ok(/\.offset\(offset\)/.test(ac) && !/from\(tenants\)\.limit\(100\)/.test(ac),
    "attackChainPredictor.ts: analyzer cycle must paginate over all tenants (no capped tenant subset)");
  // Same class, one level down: the chain-dedup lookup used to fetch an
  // UNORDERED page of 50 active chains and scan them in JS. Past 50 open chains
  // the owning chain could be outside the page, so a duplicate chain was created
  // for an intrusion already tracked — and with no ORDER BY, whether that
  // happened varied run to run.
  ok(!/\.limit\(50\)/.test(ac),
    "attackChainPredictor.ts: the chain-dedup lookup must not page over a capped subset of active chains");
  ok(/jsonb_array_elements_text\(\$\{attackChains\.alertIds\}\)/.test(ac) &&
     /\.orderBy\(desc\(attackChains\.lastActivityAt\), attackChains\.id\)/.test(ac),
    "attackChainPredictor.ts: chain dedup must test alert-id containment in SQL, with a total ordering so the merge target is deterministic");
}

// ── 60. IOC indicator must be control-char-stripped before logging ─────────────
{
  const ie = stripComments(read("server/iocEnrichmentService.ts"));
  ok(/indicator = indicator\.replace\(\/\[\\u0000-\\u001f\\u007f\]\/g, ""\)/.test(ie),
    "iocEnrichmentService.ts: indicator must be control-char-stripped (log-forging via CR/LF in a URL IOC)");
}

// ── 707. IP reputation must not fabricate a verdict from a hardcoded prefix list ─
{
  // iocEnrichmentService already deleted its SUSPICIOUS_PREFIXES list (an unsourced
  // '185.220.'/'45.142.' string-startsWith match that manufactured a malicious
  // verdict). ipReputationEngine carried the identical KNOWN_BAD_RANGES list, adding
  // +40 — enough on its own to return 'suspicious' to analysts. It must be gone: a
  // reputation verdict is what an analyst pivots and blocks on.
  const ipr = stripComments(read("server/ipReputationEngine.ts"));
  ok(!/KNOWN_BAD_RANGES\s*=/.test(ipr) && !/'185\.220\.'/.test(ipr),
    "ipReputationEngine: no hardcoded KNOWN_BAD_RANGES prefix list manufacturing a reputation score");
  ok(!/heuristicCategories\.push\('suspicious-range'\)/.test(ipr),
    "…and nothing stamps a 'suspicious-range' verdict from a string-prefix guess");
}

// ── 61. Active-response name arg must reject a leading dash (flag injection) ────
{
  const ar = stripComments(read("server/activeResponse.ts"));
  ok(/regex\(\/\^\(\?!-\)\[A-Za-z0-9\._\\-\\\\\$@\]\+\$\//.test(ar),
    "activeResponse.ts: username/process name must reject a leading '-' (argument/flag injection into the endpoint command)");
}

// ── 62. Agent-action terminal transition must be state-machine guarded ─────────
{
  const st = stripComments(read("server/storage.ts"));
  ok(/inArray\(agentActions\.status, \["pending", "sent", "acknowledged"\]\)/.test(st),
    "storage.ts: a terminal agent-action transition must only advance an in-flight action (no replay/status-downgrade of a terminal/expired action)");
}

// ── 63. Cold-tier blobs must bind tenant/object as GCM AAD ─────────────────────
{
  const ce = stripComments(read("server/coldTierEncryption.ts"));
  ok(/cipher\.setAAD\(/.test(ce) && /decipher\.setAAD\(/.test(ce) && /aes-256-gcm-aad/.test(ce),
    "coldTierEncryption.ts: must bind tenant/object context as GCM AAD (blocks cross-tenant cold-blob swap)");
  const st = stripComments(read("server/storageTieringEngine.ts"));
  // The cold encrypt now routes through encryptColdForWrite(blob, aad) (direct OR
  // envelope). The call sites must still pass the tenant:objectKey AAD, and the helper
  // must forward it to BOTH the direct and envelope encryptors.
  ok(/encryptColdForWrite\([^)]*`\$\{tenantId\}:\$\{objectKey\}`\)/.test(st),
    "storageTieringEngine.ts: cold encrypt must pass the tenant:objectKey AAD (via encryptColdForWrite)");
  ok(/encryptColdBlobEnvelope\(blob, aad\)/.test(st) && /encryptColdBlob\(blob, aad\)/.test(st),
    "storageTieringEngine.ts: encryptColdForWrite must forward the AAD to both the envelope and direct encryptors");
}

// ── 64. ORI API token must bind tenant as GCM AAD ──────────────────────────────
{
  const ori = stripComments(read("server/oriService.ts"));
  ok(/cipher\.setAAD\(Buffer\.from\(tenantId/.test(ori) && /decipher\.setAAD\(Buffer\.from\(tenantId/.test(ori),
    "oriService.ts: token encrypt/decrypt must bind tenantId as GCM AAD (blocks cross-tenant token swap)");
}

// ── 65. MISP response body must be byte-capped (no OOM from a hostile feed) ─────
{
  const ms = stripComments(read("server/mispService.ts"));
  // The DNS-rebinding SSRF fix routed all 6 MISP calls through safeFetchJson,
  // which reads the body under an explicit maxBytes cap — replacing the bespoke
  // readJsonCapped streamer. The OOM protection is preserved (a hostile/MITM'd
  // MISP can't OOM the process), just enforced in the helper. Require every MISP
  // call to pass an explicit maxBytes cap, and forbid a bare uncapped global fetch.
  ok(/maxBytes:\s*64 \* 1024 \* 1024/.test(ms) &&
     /safeFetchJson/.test(ms) &&
     !/await fetch\(/.test(ms),
    "mispService.ts: MISP responses must be read under an explicit maxBytes cap via safeFetchJson (no unbounded OOM, connect-time SSRF-safe)");
}

// ── 66. assertTenantAccess must not treat a null-tenant resource as public ─────
{
  const sec = stripComments(read("server/security.ts"));
  ok(/if \(resourceTenantId && resourceTenantId === req\.tenantId\) return true;/.test(sec) &&
     !/if \(!resourceTenantId \|\| resourceTenantId === req\.tenantId\) return true;/.test(sec),
    "security.ts: assertTenantAccess must require a concrete matching tenant (a null-tenant resource must not be public to non-superadmins)");
}

// ── 67. Audit actor must record server-stamped role/tenant, never IdP claims ────
{
  const sec = stripComments(read("server/security.ts"));
  // The audit actor block must use bare server fields for role/tenantId. Combined with
  // invariant #1 (no user.claims?.role / user.claims?.tenant_id anywhere in security.ts),
  // this guarantees the audit trail records the enforced authz identity, not IdP claims.
  ok(/tenantId: user\.tenantId,/.test(sec) && /role: user\.role,/.test(sec),
    "security.ts: audit actor must record the server-stamped role/tenantId (never IdP claims)");
}

// ── 68. Case evidence create must validate the evidenceType enum ────────────────
{
  const cr = stripComments(read("server/caseRoutes.ts"));
  ok(/VALID_EVIDENCE_TYPES/.test(cr) && /!VALID_EVIDENCE_TYPES\.has\(evidenceType\)/.test(cr),
    "caseRoutes.ts: evidence create must validate evidenceType against the enum");
}

// ── 69. ExQL tenants-source scope must be unconditional (name filter is additive) ─
{
  const eq = stripComments(read("server/exqlEngine.ts"));
  // The own-tenant predicate must NOT sit behind an `else if` of the _tenant_name
  // filter — a `tenant:<name>` shortcut must never widen scope past the caller's tenant.
  ok(!/if \(tenantNameFilter\) \{\s*conditions\.push\(ilike\(tenants\.name[^]*?\} else if \(tenantId\) \{\s*conditions\.push\(eq\(tenants\.id, tenantId\)\)/.test(eq),
    "exqlEngine.ts: tenants-source own-tenant scope must not be bypassed when a _tenant_name filter is present (no cross-tenant enumeration)");
}

// ── 70. AI-model endpoint create/update must apply the DNS-resolving SSRF guard ──
{
  const rt = stripComments(read("server/routes.ts"));
  // Both the create and update handlers must resolve+re-check the endpoint (not just
  // the URL literal), so a hostname pointing at an internal/metadata IP can't be
  // stored as an SSRF endpoint. The resolving check must be gated on a loopback
  // LITERAL (isLoopbackEndpoint) — NOT on the request-supplied modelType, which a
  // caller could set to a local type to skip the check (SSRF read-oracle bypass).
  const dnsGuards = rt.match(/!isLoopbackEndpoint\(req\.body\.endpoint\)\s*&&\s*\n?\s*!\(await isPublicFetchUrlSafe\(req\.body\.endpoint\)\)/g) || [];
  ok(dnsGuards.length >= 2,
    "routes.ts: AI-model create AND update must DNS-resolve the endpoint via isPublicFetchUrlSafe, gated on a loopback literal (not the modelType)");
  // The old attacker-controllable bypass must be gone: no isPublicFetchUrlSafe
  // call may be gated on LOCAL_AI_MODEL_TYPES.has(modelType).
  ok(!/LOCAL_AI_MODEL_TYPES\.has\([^)]*\)\s*&&\s*\n?\s*!\(await isPublicFetchUrlSafe\(/.test(rt),
    "routes.ts: the AI-model DNS-resolving SSRF check is not gated on the attacker-supplied modelType");
}

// ── 71. isAllowedFetchUrl must not allow RFC-1918 for local model types ─────────
{
  const sec = stripComments(read("server/security.ts"));
  // Local types get loopback only; a request-supplied local modelType must never open
  // a path to 10./192.168./172.16-31. (internal-network SSRF).
  ok(!/isLocalModelType && \(\/\^10\\\.\/\.test\(h\)/.test(sec),
    "security.ts: isAllowedFetchUrl must NOT permit RFC-1918 addresses for local model types (loopback only)");
}

// ── 72. SOAR set_variable must reject prototype-polluting context keys ──────────
{
  const soar = stripComments(read("server/soarEngine.ts"));
  ok(/PROTECTED_CONTEXT_KEYS = new Set\(\[[^\]]*"__proto__"[^\]]*"constructor"[^\]]*"prototype"/.test(soar),
    "soarEngine.ts: set_variable must block __proto__/constructor/prototype context keys");
}

// ── 73. UEBA profile-builder advisory lock must match the anomaly-writer key ────
{
  const ueba = stripComments(read("server/uebaEngine.ts"));
  // Both tenantLockKey computations must apply the same `% 9007199254740991` reduction,
  // or the two profile writers take different locks and never serialize.
  const reduced = (ueba.match(/\.slice\(0, 15\), 16\s*\)\s*% 9007199254740991/g) || []).length;
  ok(reduced >= 2,
    "uebaEngine.ts: both UEBA advisory-lock keys must apply the % 9007199254740991 reduction (shared lock)");
}

// ── 74. SOC secure-backup admin gate must not fall back to the IdP claim role ───
{
  const soc = stripComments(read("server/routes/socOperations.ts"));
  ok(!/user\?\.role \?\? user\?\.claims\?\.role/.test(soc),
    "socOperations.ts: role gates must use the server-stamped user.role, never the untrusted claims.role fallback");
}

// ── 75. logNormalizer DOMAIN_RE must bound the label group (no quadratic ReDoS) ─
{
  const ln = stripComments(read("server/logNormalizer.ts"));
  // The domain-label group must use a bounded {1,127} quantifier, not an unbounded `+`,
  // or a hostile many-dotted-label line stalls the ingest hot path (O(n²) backtracking).
  ok(/\)\?\\\.\)\{1,127\}\[a-zA-Z\]\{2,\}/.test(ln) &&
     !/\)\?\\\.\)\+\[a-zA-Z\]\{2,\}/.test(ln),
    "logNormalizer.ts: DOMAIN_RE label group must be bounded {1,127}, not unbounded + (ReDoS on ingest)");
}

// ── 76. normalize-auto / identify array paths must cap per-line length ──────────
{
  // Read raw (not stripComments): stripComments' block-comment pass can swallow this
  // region of routes.ts via a false /* … */ span, so match against the raw source.
  const rt = read("server/routes.ts");
  // Both the /normalize-auto and /identify lines[] paths must reject an over-64KB line
  // before it reaches the normalizers (the single-line paths already cap; the array
  // path must too, or one huge line drives the quadratic key=value parser).
  const caps = (rt.match(/lines\.some\(\(l: string\) => l\.length > 65536\)/g) || []).length;
  ok(caps >= 2,
    "routes.ts: /logs/normalize-auto and /logs/identify array paths must cap per-line length at 64 KB");
}

// ── 77. vulnScanner OSV caches must be size-bounded (attacker-keyed OOM) ────────
{
  const vs = stripComments(read("server/vulnScanner.ts"));
  // batchCache keys are attacker-controlled package strings with lazy-only eviction;
  // cacheSet must enforce a max-entry ceiling with FIFO eviction or the maps grow to OOM.
  ok(/MAX_CACHE_ENTRIES/.test(vs) && /map\.size >= MAX_CACHE_ENTRIES/.test(vs) && /map\.delete\(oldest\)/.test(vs),
    "vulnScanner.ts: cacheSet must bound cache size (attacker-controlled keys must not grow the maps without limit)");
}

// ── 78. Source rate limiter must be tenant-keyed and size-bounded ──────────────
{
  const srl = stripComments(read("server/sourceRateLimiter.ts"));
  ok(/checkSourceRate\(source: string, tenantId\?: string\)/.test(srl) &&
     /\(tenantId \|\| ''\)/.test(srl) && /MAX_SOURCES/.test(srl),
    "sourceRateLimiter.ts: checkSourceRate must key on (tenantId, source) and enforce a MAX_SOURCES cap");
  const lg = stripComments(read("server/logGate.ts"));
  ok(!/checkSourceRate\((?:entry\.source|source)\)/.test(lg),
    "logGate.ts: checkSourceRate call sites must pass tenantId (no tenant-agnostic rate key)");
}

// ── 79. logGate NTP noise pattern must not use overlapping greedy stars (ReDoS) ─
{
  const lg = stripComments(read("server/logGate.ts"));
  ok(/ntpd\?\\\[\[\^\\\]\]\*\\\]/.test(lg) && !/ntpd\?\\\[\.\*\\\]/.test(lg),
    "logGate.ts: NTP noise pattern must bound the first star ([^\\]]*, not .*) to avoid O(n²) ReDoS");
}

// ── 80. purpleTeam scenarioIds must be length-capped and deduped ────────────────
{
  const pr = stripComments(read("server/purpleTeamRoutes.ts"));
  ok(/\.max\(500\)/.test(pr) && /Array\.from\(new Set\(scenarioIds\)\)/.test(pr),
    "purpleTeamRoutes.ts: scenarioIds must be length-capped and deduped (no telemetry-amplification DoS)");
}

// ── 81. SOC gamification MTTR must be clamped (no NaN/negative average poison) ──
{
  const sg = stripComments(read("server/socGamificationRoutes.ts"));
  ok(/Number\.isFinite\(rawMttr\) && rawMttr >= 0/.test(sg),
    "socGamificationRoutes.ts: client-reported mttrMinutes must be clamped finite/non-negative before it feeds the running average");
}

// ── 82. NetFlow per-exporter template map bounded + safe Date construction ──────
{
  const nf = stripComments(read("server/netflowCollector.ts"));
  ok(/tplMap\.size >= 1024/.test(nf) && /function safeDate/.test(nf) && !/flowStartAt: new Date\(epochMs/.test(nf),
    "netflowCollector.ts: per-exporter template map must be size-bounded and switched-time Dates must go through safeDate");
}

// ── 83. EDR IP regex must be length-capped before test (ReDoS) ──────────────────
{
  const edr = stripComments(read("server/edrCollectors.ts"));
  ok(/EDR_IP_MAX_LEN/.test(edr) && /s\.length <= EDR_IP_MAX_LEN && EDR_IP_RE\.test/.test(edr),
    "edrCollectors.ts: EDR_IP_RE must be guarded by a length cap before .test() (quadratic ReDoS on ':'-heavy input)");
}

// ── 84. Teams card must escape title + metadata (markdown/phishing injection) ───
{
  const is = stripComments(read("server/integrationService.ts"));
  ok(/activityTitle: `\$\{emoji\} \$\{escapeChatMarkdown\(payload\.title\)\}`/.test(is) &&
     /name: escapeChatMarkdown\(name\), value: escapeChatMarkdown\(String\(value\)\)/.test(is),
    "integrationService.ts: Teams activityTitle and metadata facts must be escapeChatMarkdown'd (link-injection)");
}

// ── 85. Integration credentials must be encrypted at rest on write ─────────────
{
  const ir = stripComments(read("server/integrationRoutes.ts"));
  ok(/function encryptConfigSecrets/.test(ir) &&
     /config: encryptConfigSecrets\(data\.config\)/.test(ir) &&
     // PATCH passes the existing config as a 2nd arg so a resubmitted mask
     // sentinel restores the stored secret instead of overwriting it, and the
     // result is MERGED over the stored config (Round 364) rather than
     // full-replacing it — require the update-side encryption call in that form.
     /encryptConfigSecrets\(validation\.data\.config, existingCfg\)/.test(ir),
    "integrationRoutes.ts: connector config secrets must be encrypted on create AND update");
}

// ── 86. Integration credentials must be decrypted at the dispatch/test boundary ─
{
  const is = stripComments(read("server/integrationService.ts"));
  ok(/function decryptConfigSecrets/.test(is) &&
     /const config = decryptConfigSecrets\(connector\.config/.test(is) &&
     /config: decryptConfigSecrets\(connector\.config\)/.test(is),
    "integrationService.ts: connector config secrets must be decrypted at the send dispatch and test boundaries");
}

// ── 87. AI-model apiKey must be encrypted at rest (storage) + decrypted on read ─
{
  const st = stripComments(read("server/storage.ts"));
  ok(/function encryptAiKey/.test(st) && /function decryptAiKey/.test(st) &&
     /model = encryptAiKey\(model\)/.test(st) && /return decryptAiKey\(result\)/.test(st),
    "storage.ts: AI-model apiKey must be encrypted on write and decrypted (dual-read) on read");
  // The direct logGate read path must also dual-read decrypt the key before use.
  const lg = stripComments(read("server/logGate.ts"));
  ok(/isEncrypted\(model\.apiKey\)/.test(lg) && /decryptField\(model\.apiKey\)/.test(lg),
    "logGate.ts: getActiveModel must dual-read decrypt the AI apiKey before authenticating");
}

// ── 88. Active-response routes must enforce the respond:actions API-key scope ────
{
  const soc = stripComments(read("server/routes/socOperations.ts"));
  const scoped = (soc.match(/requireScope\("respond:actions"\)/g) || []).length;
  ok(scoped >= 5,
    "socOperations.ts: block-ip/unblock-ip/isolate-host/watch-user/unwatch-user must carry requireScope('respond:actions') (a coarse write scope must not authorize active response)");
}

// ── 89. Breach calculator must reject non-finite revenue / negative record counts ─
{
  const bc = stripComments(read("server/breachCalculator.ts"));
  ok(/Number\.isFinite\(_rawRevenue\) && _rawRevenue > 0/.test(bc),
    "breachCalculator.ts: annualRevenue must be finite/positive-guarded (no Infinity poisoning of the fine math)");
  ok(/Math\.max\(0, Math\.trunc\(Number\(body\.estimatedRecordsAffected\)/.test(bc),
    "breachCalculator.ts: estimatedRecordsAffected must be clamped to a non-negative integer");
}

// ── 90. OTLP AnyValue decode must be depth-bounded (stack-overflow guard) ───────
{
  const ot = stripComments(read("server/otlpIngest.ts"));
  ok(/OTLP_MAX_DEPTH/.test(ot) && /depth > OTLP_MAX_DEPTH/.test(ot),
    "otlpIngest.ts: anyValueToJs must cap recursion depth (a deeply-nested payload must not stack-overflow)");
}

// ── 91. Cloud-API integration test fetch must use the IP-pinned SSRF guard ───────
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  // The reachability fetch must go through guardedFetch, NOT raw global fetch. The
  // pre-flight isAllowedCloudApiUrl does a one-shot DNS lookup and returns, so a raw
  // global fetch re-resolves at connect time and a low-TTL name can rebind to an
  // internal/metadata target between check and connect (DNS-rebinding TOCTOU).
  // guardedFetch installs the guard's resolver as the socket's own lookup (connected
  // IP == checked IP) and never follows a redirect to an internal host — strictly
  // stronger than the old redirect:"error" on a rebindable raw fetch.
  ok(/guardedFetch\(\s*testUrl\s*,/.test(ps) && !/[^.\w]fetch\(\s*testUrl\b/.test(ps),
    "productionSiem.ts: the integration-test reachability fetch must use guardedFetch (IP-pinned, no raw fetch — closes DNS-rebind SSRF)");
}

// ── 92. OIDC per-request auth must re-stamp role/tenant from the DB (fail-closed) ─
{
  const au = stripComments(read("server/auth.ts"));
  // The valid-token branch must re-read the DB user and fail closed, so a downgraded/
  // deprovisioned OIDC user does not keep stale (superadmin/cross-tenant) access.
  ok(/if \(now <= user\.expires_at\) \{[^]*?const dbUser = await storage\.getUser\(userId\)[^]*?\)\.role = dbUser\.role \|\| "viewer"/.test(au),
    "auth.ts: OIDC valid-token branch must re-stamp role/tenant from the DB every request (no frozen-session privilege)");
}

// ── 93. Syslog worker NTP noise pattern must not use overlapping greedy stars ────
{
  const sw = stripComments(read("server/syslogWorker.ts"));
  ok(/ntpd\?\\\[\[\^\\\]\]\*\\\]/.test(sw) && !/ntpd\?\\\[\.\*\\\]/.test(sw),
    "syslogWorker.ts: NTP noise pattern must bound the first star ([^\\]]*) to avoid O(n²) ReDoS (parallel copy of the logGate fix)");
}

// ── 94. UDP source-IP rate-limiter map must be size-bounded (spoofed-IP OOM) ─────
{
  const ss = stripComments(read("server/syslogServer.ts"));
  ok(/UDP_IP_MAP_MAX/.test(ss) && /_udpIpCounters\.size >= UDP_IP_MAP_MAX/.test(ss),
    "syslogServer.ts: the UDP per-source-IP counter map must have a hard size cap (spoofable UDP IPs must not OOM the map)");
}

// ── 95. Correlation-rule regex eval must cap input length (ReDoS on ingest) ─────
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/regexTest\(cond\.regex, fieldValue\.length > 4096 \? fieldValue\.slice\(0, 4096\)/.test(rp),
    "realtimePipeline.ts: rule regex eval must cap the field value to 4 KB (backstop for patterns the prefilter can't analyse)");
  // The cap ALONE is not sufficient — unanchored degree-2 shapes are O(n³), so even a
  // 4 KB input costs ~11 s. Both eval paths must go through the required-literal
  // prefilter, which proves the non-match in O(n) instead of running the regex.
  ok(/import \{ regexTest \} from "\.\/lib\/regexPrefilter"/.test(rp),
    "realtimePipeline.ts: must import the required-literal prefilter");
  // Pinned on the BEHAVIOUR (regexTest + the 4 KB input cap) rather than one
  // exact spelling of the check, so the positive path may read the combined
  // message+raw search surface — but it must still go through the prefilter and
  // still cap the input.
  ok(/case "regex": \{[\s\S]{0,900}?return regexTest\(rx, s\.length > 4096 \? s\.slice\(0, 4096\) : s\);/.test(rp),
    "realtimePipeline.ts: the COMPILED regex path (the one that actually runs) must use regexTest");
  ok(!/cond\.regex\?\.test\(/.test(rp) && !/rx\?\.test\(/.test(rp),
    "realtimePipeline.ts: no raw un-prefiltered .test() remains on a rule-eval path");
}

// ── 96. matchMitrePatterns must cap input length ────────────────────────────────
{
  const ml = stripComments(read("server/mitreAttackLibrary.ts"));
  ok(/message\.length > 4096 \? message\.slice\(0, 4096\)/.test(ml) &&
     !/\/email\.\*\\b\(quarantine\|block\|reject\)\.\*/.test(ml),
    "mitreAttackLibrary.ts: matchMitrePatterns must cap input to 4 KB and use bounded (not `.*X.*Y`) email/click patterns");
}

// ── 97. UEBA detectors must cap the message before regex tests ──────────────────
{
  const ue = stripComments(read("server/uebaEngine.ts"));
  ok(!/const msg = \(l\.message \|\| ""\)\.toLowerCase\(\);/.test(ue),
    "uebaEngine.ts: detector msg must be length-capped (slice) before lowercasing/regex (ReDoS on log content)");
}

// ── 98. Seeded su/EXEC correlation rules must not use bracket-stacked `\\[.*\\].*` ─
{
  const ob = read("server/outOfBoxRules.ts"); // raw: matching inside JSON string values
  ok(!/su\\\\\[\.\*\\\\\]\.\*Successful/.test(ob) && !/EXEC\.\*\\\\\[\.\*\\\\\]/.test(ob),
    "outOfBoxRules.ts: the su/EXEC correlation rules must use bounded spans, not the O(n²) `\\[.*\\].*` shape");
}

// ── 99. Update/cluster admin gates must not fall back to the IdP claims.role ─────
{
  for (const f of ["server/updateService.ts", "server/nodeRegistry.ts"]) {
    const src = stripComments(read(f));
    ok(!/claims\?\.role/.test(src),
      `${f}: admin/superadmin gates must read the server-stamped user.role only, never claims.role`);
  }
}

// ── 100. Agent live-query isSafeName must reject a leading '-' (flag injection) ──
{
  const lq = read("agent/exsiem-livequery.js"); // keep regex/guard literal intact
  ok(/n\[0\] !== "-"/.test(lq),
    "exsiem-livequery.js: isSafeName must reject a leading '-' (macOS service_status runs `launchctl list ${name}` unquoted → flag injection)");
}

// ── 101. Agent SCA must contain server-pushed policy names to sca-policies/ ──────
{
  const ag = stripComments(read("agent/exsiem-agent.js"));
  // scaPolicies is remote-pushable; an absolute/`..` name would load an arbitrary on-disk
  // JSON policy whose `c:` rules run as root. The loader must reject absolute/traversal.
  ok(/Ignoring unsafe policy name/.test(ag) && !/path\.isAbsolute\(filename\) \? filename : path\.join\(SCA_POLICIES_DIR/.test(ag),
    "exsiem-agent.js: scanSca must reject absolute/traversal policy names (contain to sca-policies/)");
}

// ── 102. Agent HTTP response body must be size-capped (OOM from a rogue server) ──
{
  const ag = stripComments(read("agent/exsiem-agent.js"));
  ok(/MAX_RES_BYTES/.test(ag) && /total > MAX_RES_BYTES/.test(ag),
    "exsiem-agent.js: doRequest must cap the response body size (no unbounded buffering from a compromised/MITM server)");
}

// ── 103. POST /api/users must strip client-supplied roleId (privilege escalation) ─
{
  const rt = stripComments(read("server/routes.ts"));
  // roleId overrides `role` via COALESCE(roles.name, users.role) in getUser, so a
  // body roleId pointing at a superadmin/admin role would escalate past the role guard.
  ok(/delete bodyForSchema\.roleId;/.test(rt),
    "routes.ts: POST /api/users must delete client-supplied roleId (mass-assignment → superadmin escalation)");
}

// ── 104. Role creation must reserve the privileged built-in role names ───────────
{
  const mr = stripComments(read("server/routes/missingRoutes.ts"));
  ok(/RESERVED_ROLE_NAMES/.test(mr) && /"superadmin", "admin"/.test(mr),
    "missingRoutes.ts: POST /roles must reject reserved role names (superadmin/admin) — COALESCE(roles.name,...) escalation");
}

// ── 105. Account-lockout counter must be an ATOMIC increment (no brute-force race) ─
{
  const st = stripComments(read("server/storage.ts"));
  const la = stripComments(read("server/localAuth.ts"));
  // storage must expose the atomic UPDATE …login_attempts+1…RETURNING helper, and the
  // login/MFA failure paths must use it — never the racy read-modify-write.
  ok(/registerAuthFailure/.test(st) && /login_attempts = COALESCE\(login_attempts, 0\) \+ 1/.test(st),
    "storage.ts: registerAuthFailure must atomically increment login_attempts in one UPDATE");
  ok(/storage\.registerAuthFailure\(user\.id\)/.test(la) && !/const attempts = \(user\.loginAttempts \|\| 0\) \+ 1/.test(la),
    "localAuth.ts: login + MFA failure must use the atomic registerAuthFailure (no read-modify-write lockout race)");
}

// ── 106. MFA re-enroll must be refused while MFA is already enabled (no rebind) ──
{
  const rt = stripComments(read("server/routes.ts"));
  ok(/MFA is already enabled\. Disable it first/.test(rt),
    "routes.ts: mfa-generate must refuse re-enrollment while MFA is enabled (no step-up-less second-factor rebind)");
}

// ── 107. Enterprise-MFA + AI-model test fetches must use the DNS-resolving SSRF guard ─
{
  const rt = stripComments(read("server/routes.ts"));
  // The Okta/Duo domain and the AI-model test endpoint are user-supplied; they must go
  // through isPublicFetchUrlSafe (DNS-resolving), not the literal-only isAllowedFetchUrl.
  ok(/isPublicFetchUrlSafe\(oktaUrl\)/.test(rt) && /isPublicFetchUrlSafe\(duoHost\)/.test(rt),
    "routes.ts: enterprise-MFA Okta/Duo test must DNS-resolve the domain via isPublicFetchUrlSafe (SSRF)");
}

// ── 108. SOAR storeAs alias write must share the set_variable proto guard ────────
{
  const soar = stripComments(read("server/soarEngine.ts"));
  // The playbook-authored storeAs alias writes into the shared context; it must be
  // guarded by PROTECTED_CONTEXT_KEYS exactly like set_variable (consistency + DiD).
  ok(/storeAs && !PROTECTED_CONTEXT_KEYS\.has\(storeAs\)/.test(soar),
    "soarEngine.ts: the storeAs context write must be guarded by PROTECTED_CONTEXT_KEYS (same as set_variable)");
}

// ── 109. Forensic bundle HMAC signature must be compared in constant time ────────
{
  const fe = stripComments(read("server/forensicExporter.ts"));
  ok(/crypto\.timingSafeEqual\(expBuf, gotBuf\)/.test(fe) && !/expectedSig !== bundle\.signatureB64/.test(fe),
    "forensicExporter.ts: verifyBundleIntegrity must compare the HMAC signature with timingSafeEqual (no timing-forge oracle)");
}

// ── 110. SOAR execution approval must enforce separation of duties ──────────────
{
  const rt = stripComments(read("server/routes.ts"));
  ok(/existing\.triggeredBy === userId/.test(rt) && /separation of duties/i.test(rt),
    "routes.ts: SOAR execution approval must reject self-approval (requester !== approver)");
}

// ── 111. Causality analyze routes must carry a role gate (not viewer-triggerable) ─
{
  const fr = stripComments(read("server/routes/featureRoutes.ts"));
  ok(/"\/causality\/analyze", apiLimiter, isAuthenticated, requireAnalyst/.test(fr) &&
     /"\/causality\/offense\/:offenseId", apiLimiter, isAuthenticated, requireAnalyst/.test(fr),
    "featureRoutes.ts: causality analyze/offense routes must require analyst (heavy tenant-wide compute)");
}

// ── 112. Autonomous-investigation LLM routes must carry the AI rate limiter ──────
{
  const ir = stripComments(read("server/investigatorRoutes.ts"));
  const guarded = (ir.match(/aiSearchLimiter, apiLimiter, isAuthenticated, requireAnalyst/g) || []).length;
  ok(guarded >= 2,
    "investigatorRoutes.ts: /investigate/alert and /investigate/offense must carry aiSearchLimiter (LLM cost abuse)");
}

// ── 113. Custom-parser ReDoS guard must reject the degree-≥3 greedy-star class ───
{
  const cpe = stripComments(read("server/customParserEngine.ts"));
  ok(/function broadUnboundedQuantifierCount/.test(cpe) &&
     /broadUnboundedQuantifierCount\(pattern\) >= 3/.test(cpe),
    "customParserEngine.ts: isSafeRegex must reject non-adjacent greedy stars at degree ≥3 (`.*X.*Y.*Z` catastrophic ReDoS)");
}

// ── 114. Event-queue dead-letter queue must be size-capped (no unbounded OOM) ────
{
  const eq = stripComments(read("server/eventQueueService.ts"));
  ok(/maxDeadLetterSize/.test(eq) &&
     /this\.deadLetterQueue\.length > this\.config\.maxDeadLetterSize/.test(eq) &&
     !/this\.deadLetterQueue\.push\(/.test(eq.replace(/private pushDeadLetter[\s\S]*?\n  \}/, "")),
    "eventQueueService.ts: dead-letter queue must be bounded via pushDeadLetter (drop-oldest), not raw .push");
}

// ── 115. Export webhook/HEC test fetches must use the connect-time SSRF guard ────
{
  const de = stripComments(read("server/dataExportRoutes.ts"));
  // Dispatch moved from `fetch(..., redirect:'error')` (pre-flight-resolve +
  // global fetch, which re-resolves the host at connect → DNS-rebinding TOCTOU
  // to metadata) to safeFetchJson, which PINS the socket to the guard-resolved
  // IP AND refuses redirects. Requiring redirect:'error' on a bare fetch is
  // therefore obsolete; the stronger invariant is that both test senders go
  // through safeFetchJson and no bare fetch()/pre-flight-only check remains.
  const safeCalls = (de.match(/await safeFetchJson\(/g) || []).length;
  ok(safeCalls >= 2,
    "dataExportRoutes.ts: sendWebhookTest and sendHecTest must dispatch through safeFetchJson (connect-time IP pin), not a pre-flight check + global fetch()");
  ok(!/await fetch\(/.test(de),
    "dataExportRoutes.ts: no bare global fetch() may remain in the export test senders (DNS-rebind TOCTOU)");
  ok(!/isPublicFetchUrlSafe/.test(de),
    "dataExportRoutes.ts: the obsolete one-shot pre-flight isPublicFetchUrlSafe check must be gone (superseded by safeFetchJson's socket pin)");
}

// ── 116. Fleet-monitor node-address guard must canonicalize IPs (no expanded-IPv6 bypass) ─
{
  const fm = stripComments(read("server/fleetMonitor.ts"));
  ok(/ipaddr\.process\(stripped\)/.test(fm) && /addr\.range\(\) !== "unicast"/.test(fm),
    "fleetMonitor.ts: isValidNodeAddress must canonicalize via ipaddr and reject non-unicast (expanded-IPv6 loopback/ULA SSRF)");
}

// ── 117. WebSocket sessions must be periodically re-validated post-handshake ─────
{
  const ws = stripComments(read("server/websocket.ts"));
  ok(/revalidateSession\(client\)/.test(ws) && /this\.sessionStore\.get\(client\.sessionId/.test(ws),
    "websocket.ts: heartbeat must re-validate the backing session and drop logged-out/revoked sockets");
  // At CONNECT the OIDC/SSO branch trusted the login-frozen session user.id/tenantId
  // and never re-derived from the DB — so unlike the native branch it skipped the
  // isActive check and the tenant re-derivation. A suspended/re-tenanted SSO user
  // could open a socket streaming the (stale) tenant feed until the ~5-min
  // revalidation sweep. Both connect branches must re-derive active-status + tenant.
  ok(/else if \(userId\) \{[\s\S]{0,600}?storage\.getUser\(userId\)[\s\S]{0,400}?isActive === false/.test(ws),
    "websocket.ts: the OIDC/SSO connect path re-derives isActive + tenant from the DB, not the login-frozen session (matches the native branch)");
}

// ── 125. Correlation hot path must use the SHAPE gate, not the strict user-parser gate ─
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  // The trusted, 4KB-capped correlation engine must gate rule regexes with
  // isSafeRegexShape (catastrophe-shape only). Using the strict isSafeRegex here
  // false-rejected ~1,700 vendor alternation rules → regex undefined → rule never
  // fires → silent detection blackout. Guard against regressing to strict.
  ok(/isSafeRegexShape\(cleaned\)/.test(rp) && !/[^A-Za-z]isSafeRegex\(cleaned\)/.test(rp),
    "realtimePipeline.ts: correlation safeRegex must use isSafeRegexShape (shape gate), not the strict isSafeRegex (which blacked out ~1,700 vendor rules)");
}

// ── 126. broadUnboundedQuantifierCount must be alternation-aware ─────────────────
{
  const cpe = stripComments(read("server/customParserEngine.ts"));
  // The greedy-degree counter must take MAX across `|` branches (recursive
  // parseAlt/parseConcat), or big vendor/user alternations are wrongly rejected.
  ok(/const parseAlt = \(\): number =>/.test(cpe) && /Math\.max\(best, parseConcat\(\)\)/.test(cpe),
    "customParserEngine.ts: broadUnboundedQuantifierCount must be alternation-aware (max across | branches, sum within concat)");
}

// ── 118. Machine-ingest Bearer path must call the real storage method ───────────
{
  const rt = stripComments(read("server/routes.ts"));
  ok(!/getLogAgentConfigsByTokenHash/.test(rt) && /getAgentByTokenHash\?\.\(hash\)/.test(rt),
    "routes.ts: Bearer machine-ingest must resolve tenant via getAgentByTokenHash (getLogAgentConfigsByTokenHash does not exist → silent 401)");
}

// ── 119. Ingest API-key authorization must require the write:logs scope ─────────
{
  const rt = stripComments(read("server/routes.ts"));
  ok(/keyHasScope\(key\.scopes, "write:logs"\)/.test(rt) &&
     !/if \(!keyAllowsWrite\(key\.scopes\)\)/.test(rt),
    "routes.ts: authorizeIngestApiKey must require write:logs (not any write-ish scope) for least-privilege ingest");
}

// ── 120. Session + passport middleware must be initialized exactly once ──────────
{
  const au = stripComments(read("server/auth.ts"));
  // setupAuth must NOT re-mount the session/passport stack (index.ts owns it).
  ok(!/app\.use\(getSession\(\)\)/.test(au) &&
     !/app\.use\(passport\.initialize\(\)\)/.test(au),
    "auth.ts: setupAuth must not re-mount getSession()/passport (double session+passport per request)");
}

// ── 121. Demo seeder must reconcile playbook executionCount with seeded runs ─────
{
  const ds = stripComments(read("server/demoSeeder.ts"));
  // After inserting soarPlaybookExecutions, the parent playbook rollup counters
  // must be bumped, or the UI shows 0 executions while the history tab has rows.
  ok(/insert\(soarPlaybookExecutions\)/.test(ds) &&
     /update\(soarPlaybooks\)\.set\(\{[\s\S]*executionCount:/.test(ds),
    "demoSeeder.ts: seeding soar executions must also update soarPlaybooks.executionCount (UI/history consistency)");
}

// ── 122. Health probe must not report an unconfigured ClickHouse as green "ok" ──
{
  const mm = stripComments(read("server/maintenanceMonitor.ts"));
  // Not-configured ClickHouse must be a distinct non-alerting "disabled" state,
  // and reconcile must treat "disabled" as non-alerting (like ok).
  ok(/!clickhouse\.isEnabled\) return \{ status: "disabled"/.test(mm) &&
     /r\.status === "ok" \|\| r\.status === "disabled"/.test(mm),
    "maintenanceMonitor.ts: unconfigured ClickHouse must report status 'disabled' (non-alerting), not a green 'ok'");
  // Maintenance/escalation alerts carry platform-internal detail and must not go to
  // a DEACTIVATED operator (getAllUsers applies no isActive filter, and deactivation
  // is meant to cut off all access). The operator target set must exclude isActive===false.
  ok(/u\.role === "superadmin" && u\.isActive !== false/.test(mm),
    "maintenanceMonitor.ts: operatorTargets excludes deactivated superadmins (no maintenance alerts to an offboarded account)");
}

// ── 123. ClickHouse must be wired into the deploy production stack ───────────────
{
  const dc = read("deploy/docker-compose.yml");
  ok(/clickhouse:\s*\n\s*image: clickhouse\/clickhouse-server/.test(dc) &&
     /CLICKHOUSE_URL=http:\/\/clickhouse:8123/.test(dc),
    "deploy/docker-compose.yml: must include a ClickHouse service and wire CLICKHOUSE_URL into the app");
}

// ── 124. ClickHouse DDL column clauses must put DEFAULT before CODEC ─────────────
{
  const ch = read("server/clickhouseClient.ts");
  // `col Type CODEC(...) DEFAULT ...` is a ClickHouse SYNTAX ERROR (DEFAULT must
  // precede CODEC). Because initSchema() swallows errors as non-fatal, an invalid
  // CREATE TABLE means security_logs is never created and every cold-tier insert
  // silently fails — the ClickHouse tier is dead. Verified against the real engine.
  ok(!/CODEC\([^)]*\)\s+DEFAULT/.test(ch),
    "clickhouseClient.ts: column DDL must not place CODEC before DEFAULT (ClickHouse syntax error → security_logs never created)");
}

// ── 127. Fleet routes (cross-tenant infra) must be superadmin-gated ──────────────
{
  const fr = read("server/fleetRoutes.ts");
  ok(!/requireAdmin/.test(fr) && /requireSuperAdmin/.test(fr) &&
     /"\/api\/fleet\/overview", isAuthenticated, requireSuperAdmin/.test(fr),
    "fleetRoutes.ts: fleet/cluster routes must require superadmin (cross-tenant node inventory/alerts), not tenant-scoped admin");
}

// ── 128. ExQL dedup DISTINCT ON must be row-capped (no unbounded stream) ─────────
{
  const eq = stripComments(read("server/exqlEngine.ts"));
  ok(/selectDistinctOn\(\[dedupCol\]\)[\s\S]{0,160}\.limit\(50000\)/.test(eq),
    "exqlEngine.ts: dedup selectDistinctOn must have .limit() (unbounded DISTINCT ON is a multi-tenant OOM/DoS)");
}

// ── 129. Default NDJSON cold export must persist the full investigative field set ─
{
  const st = stripComments(read("server/storageTieringEngine.ts"));
  ok(/action: log\.action/.test(st) && /threatScore: log\.threatScore/.test(st) && /iocs: log\.iocs/.test(st),
    "storageTieringEngine.ts: NDJSON cold export must include user/action/protocol/port/threatScore/hostname/application/iocs (PG rows are deleted after export)");
}

// ── 130. Correlation count-clause must not translate a JS regex to Postgres ~* ────
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(!/~\* \$\{firstCond\.regex\.source\}/.test(rp) &&
     /op === "regex" \|\| op === "not_regex"\) return sql``/.test(rp),
    "realtimePipeline.ts: regex/not_regex first-condition count clause must not use PG ~* (silent detection miss on JS-only regex)");
}

// ── 131. Mobile playbook execute must go through the engine (approval + counters) ─
{
  const mr = stripComments(read("server/mobileRoutes.ts"));
  ok(/executePlaybook\(id, user\.id, "mobile"/.test(mr) &&
     !/set\(\{\s*executionCount: sql`\$\{soarPlaybooks\.executionCount\} \+ 1`/.test(mr),
    "mobileRoutes.ts: /playbooks/:id/execute must call executePlaybook (enforces approval + maintains counters), not a manual counter bump");
  // /device-register validated the token, logged it, and returned success:true —
  // but never wrote the mobile_devices row, so the handset could never receive a
  // push. success must mean the token was persisted.
  ok(/storage\.registerMobileDevice\(\{/.test(mr),
    "mobileRoutes.ts: /device-register actually persists the token (not a bare success:true with the token dropped)");
  // And the persist must be idempotent on the token: a re-register that inserts a
  // second row would fan out a duplicate push to the same device for every send.
  const st = stripComments(read("server/storage.ts"));
  ok(/registerMobileDevice[\s\S]{0,600}?eq\(mobileDevices\.deviceToken, device\.deviceToken\)[\s\S]{0,400}?db\.update\(mobileDevices\)/.test(st),
    "storage.registerMobileDevice upserts on the device token (a re-register updates, it does not duplicate the row)");
}
// ── 725. Per-user AI model ACL must not be bypassed by the env-key fallback ──────
{
  const mp = stripComments(read("server/aiModelProvider.ts"));
  // A restricted user (non-null allowlist) with no usable allowed model must be
  // denied BEFORE the process-level ANTHROPIC/OPENAI env fallbacks.
  ok(/if \(allowed\) return null;/.test(mp) &&
     mp.indexOf("if (allowed) return null;") < mp.indexOf("process.env.ANTHROPIC_API_KEY"),
    "aiModelProvider.ts: restricted user is denied before the env-key fallback (ACL bypass)");
}

// ── 726. OIDC token-refresh must re-stamp role/tenant from the DB (fail-closed) ──
{
  const au = stripComments(read("server/auth.ts"));
  // Both the valid-token branch and the refresh branch must re-stamp from the DB;
  // require at least two getUser→role re-stamps so refresh isn't left stale.
  const restamps = (au.match(/const dbUser = await storage\.getUser\(userId\)/g) || []).length;
  ok(restamps >= 2 && /refreshTokenGrant/.test(au),
    "auth.ts: OIDC refresh path re-stamps role/tenant from DB (deprovisioned user can't linger)");
}

// ── 727. Forensic bundle signature must bind the whole envelope, not just evidence ─
{
  const fe = stripComments(read("server/forensicExporter.ts"));
  ok(/function bundleSignaturePayload/.test(fe) &&
     /hashChain:/.test(fe) && /createdBy:/.test(fe) &&
     /hmacSha256B64\(bundleSignaturePayload\(/.test(fe),
    "forensicExporter.ts: HMAC signs the full bundle envelope (chain-of-custody + attribution), not only evidenceHash");
}

// ── 728. Role checks must not fall back to the untrusted IdP claims.role ─────────
{
  for (const f of ["fleetRoutes.ts", "netflowRoutes.ts", "supportRoutes.ts", "supplyChainRoutes.ts"]) {
    const src = stripComments(read("server/" + f));
    ok(!/role\s*(\|\||\?\?)\s*[^\n;]*claims\?\.role/.test(src),
      `${f}: role check must not fall back to the untrusted IdP claims.role`);
  }
}

// ── 132. Cold→frozen must NOT rewrite objectKey (breaks GCM AAD → data loss) ─────
{
  const st = stripComments(read("server/storageTieringEngine.ts"));
  // The AAD binds ciphertext to `${tenantId}:${objectKey}`; renaming the key on the
  // frozen copy (without re-encrypting) makes the read-side AAD mismatch → every
  // encrypted frozen object becomes permanently undecryptable.
  ok(!/\.replace\(\s*["']cold\/["']\s*,\s*["']frozen\/["']\s*\)/.test(st),
    "storageTieringEngine.ts: cold→frozen must not rewrite the objectKey prefix (GCM AAD is bound to objectKey; renaming makes encrypted objects unreadable)");
}

// ── 133. Encrypted cold export must abort (throw) if encryption metadata can't persist ─
{
  const st = stripComments(read("server/storageTieringEngine.ts"));
  // The encryption-metadata UPDATE must NOT be a swallowed best-effort .catch():
  // failing it silently, then hard-deleting the warm source, loses data (ciphertext
  // on disk but ref says plaintext). It must throw BEFORE the DELETE.
  ok(/Refusing to delete warm source rows/.test(st) &&
     !/SET encryption_algorithm[\s\S]{0,400}?\`\)\.catch\(/.test(st),
    "storageTieringEngine.ts: encryption-metadata persist must throw on failure (abort before source DELETE), not swallow the error");
}

// ── 134. Honeypot paths must not shadow real application routes ──────────────────
{
  const de = stripComments(read("server/deceptionEngine.ts"));
  const dr = stripComments(read("server/deceptionRoutes.ts"));
  ok(/export function isReservedHoneypotPath/.test(de) &&
     /if \(isReservedHoneypotPath\(honeypot\.path\)\)/.test(de) &&
     /isReservedHoneypotPath/.test(dr),
    "deception: reserved-path guard must reject honeypots on real namespaces (/api, /downloads, …) at both registration and route validation (route-shadow DoS)");

  // ── 134b. A script-capable decoy body needs a SUPERADMIN author ─────────────
  // Trap responses carry no distinguishing headers (the old `sandbox` CSP made
  // every canary identifiable from one HEAD request), so a text/html or XML body
  // executes in the REAL shared origin against every tenant's session. That is a
  // privilege a per-tenant admin must not have; a superadmin already owns the
  // deployment, so for them it is not an escalation.
  ok(!/applyTrapSecurityHeaders/.test(de) && !/sandbox/.test(de),
    "deceptionEngine.ts: a trap response must not set trap-only security headers — they fingerprint every canary");
  ok(/if \(ACTIVE_TRAP_CONTENT_TYPES\.has\(base\) && activeApproved\) return base;/.test(de),
    "deceptionEngine.ts: a script-capable content type may only be served on a row flagged activeContentApproved");
  ok(/activeContentApproved: boolean\("active_content_approved"\)\.notNull\(\)\.default\(false\)/.test(de) &&
     /ALTER TABLE honeypots ADD COLUMN IF NOT EXISTS active_content_approved BOOLEAN NOT NULL DEFAULT FALSE/.test(de),
    "deceptionEngine.ts: the approval column must default CLOSED and be added additively, so an existing tenant HTML decoy degrades to text/plain rather than gaining script");
  ok(/role !== "superadmin"/.test(dr) && /function authorizeTrapBody\(/.test(dr),
    "deceptionRoutes.ts: authoring a script-capable decoy body must require superadmin, decided from the server-side session role");
  ok(!/activeContentApproved: z\./.test(dr),
    "deceptionRoutes.ts: the approval flag must never be part of a request schema (it is granted server-side or not at all)");
}

// ── 135. Cloud poller must use the connect-time SSRF guard, not bare fetch ───────
{
  const cp = stripComments(read("server/cloudApiPoller.ts"));
  const sg = stripComments(read("server/lib/ssrfGuard.ts"));
  ok(/safeFetchJson/.test(cp) && !/await fetch\(/.test(cp) &&
     /export async function safeFetchJson/.test(sg) && /lookup: guardedLookup/.test(sg),
    "cloudApiPoller.ts: outbound poll/validate fetches must go through safeFetchJson (connect-time SSRF guard closes DNS-rebinding), not bare fetch");
}

// ── 136. Backup redaction lists must name REAL integration_connectors columns ───
{
  const bs = stripComments(read("server/backupService.ts"));
  const sb = stripComments(read("server/secureBackupService.ts"));
  // The old lists named credentials/apiKey/apiSecret — columns that don't exist on
  // integration_connectors (real: config, credentialSecretId) — so redaction/
  // encryption was a silent no-op. Require the real columns and forbid the phantoms.
  ok(/integration_connectors:\s*\["config", "credentialSecretId"\]/.test(bs) &&
     /integrationConnectors:\s*\["config", "credentialSecretId"\]/.test(sb) &&
     !/\["credentials", "apiKey", "apiSecret"\]/.test(bs + sb),
    "backup redaction/encryption field lists must reference real integration_connectors columns (config, credentialSecretId), not non-existent ones");
}

// ── 136b. Backup files must be written owner-only, with the mode set at CREATION ─
{
  const bs = stripComments(read("server/backupService.ts"));
  const sb = stripComments(read("server/secureBackupService.ts"));
  const st = stripComments(read("server/backupStorage.ts"));
  // A backup is the whole tenant in one file (offenses, alerts, security_logs,
  // login history, audit trail) — the secure path field-encrypts five credential
  // columns, everything else is plaintext in BOTH paths. Default modes made it
  // 0644 in a 0755 directory on any deployment the installer did not pre-create.
  ok(/writeBackupFile\(storagePath, jsonData\)/.test(bs) && !/fs\.writeFile\(storagePath/.test(bs),
    "backupService.ts: the backup must be written via writeBackupFile, not a default-mode fs.writeFile (0644 = every local account reads the tenant's security history)");
  ok(/writeBackupFile\(storagePath, jsonData\)/.test(sb) && !/fs\.writeFile\(storagePath/.test(sb),
    "secureBackupService.ts: same — its plaintext operational data is just as readable");
  ok(/mode: BACKUP_FILE_MODE/.test(st) && /BACKUP_FILE_MODE = 0o600/.test(st),
    "backupStorage.ts: the file mode must be set at CREATION — a chmod after the write leaves it world-readable for the whole write");
  ok(!/await fs\.chmod\(storagePath, 0o600\)/.test(sb),
    "secureBackupService.ts: the old write-then-chmod must stay gone (an fd opened during the window survives the chmod)");
  ok(/if \(mode & 0o007\) await fs\.chmod\(dir, mode & 0o770\)/.test(st),
    "backupStorage.ts: the directory must have its WORLD bits stripped only — an operator's deliberate 0750 group grant (install.sh's default) must survive");
}

// ── 137. Backup history must be shared (DB-backed), not a per-worker array ───────
{
  const bs = stripComments(read("server/backupService.ts"));
  const sb = stripComments(read("server/secureBackupService.ts"));
  // A per-process array makes list/download/delete return per-worker views under
  // clustering (create on worker 2 → 404 from worker 3). Require the shared table.
  ok(/CREATE TABLE IF NOT EXISTS backup_records/.test(bs) &&
     !/const backupHistory:\s*BackupMetadata\[\]\s*=\s*\[\]/.test(bs) &&
     !/const secureBackupHistory:\s*SecureBackupMetadata\[\]\s*=\s*\[\]/.test(sb) &&
     /backup_records/i.test(sb),
    "backup history must be persisted in the shared backup_records table (cluster-safe), not an in-process array");
}

// ── 138. API-key write-floor must be resource-aware (not just "any write scope") ─
{
  const au = stripComments(read("server/auth.ts"));
  const ak = stripComments(read("server/apiKeyService.ts"));
  // Must call keyAllowsWriteToPath with the FULL path (baseUrl+path), not the
  // mount-relative req.path — inside sub-mounted routers (/api/siem, /api/soc)
  // Express strips the mount prefix, so req.path alone matched no full-path rule
  // and silently fell back to the coarse write-floor, defeating key confinement.
  ok(/keyAllowsWriteToPath\(apiKey\.scopes, fullWritePath\)/.test(au) &&
     /fullWritePath\s*=\s*\(req\.baseUrl\b/.test(au) &&
     /export function keyAllowsWriteToPath/.test(ak) && /WRITE_PATH_RULES/.test(ak),
    "auth.ts must enforce the resource-aware write-floor (keyAllowsWriteToPath) with the mount-safe full path so a scope can't mutate unrelated resources");

  // ── 138b. Bulk export must be confined by BOTH floors ────────────────────────
  // /api/backups and /api/exports were unmapped by both, and both are lenient for
  // unmapped paths. So an ingest-only ["write:logs"] key could POST /api/backups
  // (coarse write floor: any write-ish scope), list it, then GET
  // /api/backups/:id/download — the ENTIRE tenant, every table. And a ["read:logs"]
  // key could GET /api/exports/security_audit_events, dumping the audit trail. That
  // single route defeats every other rule in the read floor at once.
  ok(/\{ prefixes: \["\/api\/backups", "\/api\/exports"\], scopes: \["export:data"\] \}/.test(ak),
    "apiKeyService.ts: /api/backups and /api/exports must be mapped in BOTH floors to export:data (a full-tenant dump is not covered by any data-type read scope)");
  ok((ak.match(/\{ prefixes: \["\/api\/backups", "\/api\/exports"\], scopes: \["export:data"\] \}/g) || []).length === 2,
    "apiKeyService.ts: …mapped on the WRITE floor too — minting a backup must not fall through to the coarse any-write-scope floor");
  ok(/id: "export:data"/.test(ak),
    "apiKeyService.ts: export:data must be a real, grantable scope (a rule referencing an unmintable scope would deny everyone but admin)");
  {
    // A key that manages configuration must not thereby be able to dump the DB.
    const exportRules = ak.match(/scopes: \["export:data"\]/g) || [];
    ok(exportRules.length === 2 && !/["']\/api\/backups["'][^\]]*\]\s*,\s*scopes: \[[^\]]*manage:config/.test(ak),
      "apiKeyService.ts: bulk export must NOT be folded into manage:config");
  }
}

// ── 139. Leader failover must stop singleton engines (no split-brain) ──────────
{
  const le = stripComments(read("server/leaderElection.ts"));
  const ix = stripComments(read("server/index.ts"));
  // On losing the pinned session, tryAcquire must fire the lost-leadership hook —
  // otherwise a demoted ex-leader keeps its engines running and double-writes
  // shared tenant tables against the newly-elected leader (split-brain).
  ok(/export function onLoseLeader/.test(le) && /function fireLost\(\)/.test(le) &&
     /_leader\s*=\s*false;[\s\S]*?fireLost\(\);/.test(le),
    "leaderElection.ts: losing the leader session must call fireLost() so demoted-leader engines stop");
  // fireElected must NOT clear the callback registry (re-promotion after failover
  // must re-fire), and fireLost must reset the latch so it can.
  ok(/_electedFired\s*=\s*false;/.test(le),
    "leaderElection.ts: fireLost() must reset _electedFired so a re-promotion re-fires the engine-start hook");
  // index.ts must register the demotion handler that stops singleton engines.
  ok(/onLoseLeader\(/.test(ix) && /stopSingletonEngines\(\)/.test(ix),
    "index.ts: must register onLoseLeader → stopSingletonEngines so a demoted node stops cluster-singleton work");
}

// ── 140. SOAR send_notification must surface delivery failures ─────────────────
{
  const se = stripComments(read("server/soarEngine.ts"));
  // The delivery helpers return { success:false } (they don't throw) and the
  // plain-webhook branch sets { sent: resp.ok }; executeStep only fails a step on
  // a throw. Without this check a failed page was recorded as a SUCCESSFUL step —
  // onFailure never fired and the on-call was silently never notified.
  ok(/output\.sent === false \|\| output\.success === false/.test(se) &&
     /case "send_notification"/.test(se),
    "soarEngine.ts: send_notification must throw on failed delivery (sent/success===false) so the step isn't falsely marked success");
}

// ── 141. ExQL long-range fan-out must gate on the warm-retention boundary ───────
{
  const eq = stripComments(read("server/exqlEngine.ts"));
  const st = stripComments(read("server/storageTieringEngine.ts"));
  // PG physically retains only ~warmRetentionDays of logs (warm→cold DELETEs
  // older rows), so gating the cold/CH fan-out on a fixed 30d constant left a
  // [warmRetention, 30d] window served by NEITHER tier — silent data loss. The
  // fan-out boundary must be driven by the tenant's warm-retention days.
  ok(/getWarmRetentionDays/.test(eq) && /fanoutBoundaryDays\s*=\s*Math\.min/.test(eq),
    "exqlEngine.ts: long-range fan-out must gate on min(CH_FANOUT_DAYS, warmRetentionDays), not a fixed constant");
  ok(/export async function getWarmRetentionDays/.test(st),
    "storageTieringEngine.ts: must export getWarmRetentionDays for the read-path fan-out gate");
}

// ── 142. Deactivated accounts (isActive=false) must be blocked at every auth path ─
{
  const sch = stripComments(read("shared/schema.ts"));
  ok(/isActive:\s*boolean\("is_active"\)/.test(sch),
    "schema.ts: users table must have an is_active column backing the deactivation control");
  const la = stripComments(read("server/localAuth.ts"));
  // Both the password login and the MFA-verify step must fail closed on isActive===false.
  const laHits = (la.match(/isActive === false/g) || []).length;
  ok(laHits >= 2,
    "localAuth.ts: both password login and mfa-login-verify must reject isActive===false");
  const au = stripComments(read("server/auth.ts"));
  // OIDC verify, native session, and API-key branch must each re-check isActive.
  const auHits = (au.match(/isActive === false/g) || []).length;
  ok(auHits >= 3,
    "auth.ts: OIDC, native-session, and API-key auth must each reject a deactivated user (isActive===false)");
}

// ── 143. Untrusted-regex gate must reject adjacent overlapping greedy quantifiers ─
{
  const cpe = stripComments(read("server/customParserEngine.ts"));
  // isSafeRegex (the STRICT gate for user custom-parser / Sigma |re patterns) must
  // reject `\d+\d+…`, `\w+\w+`, `[a-z]+[a-z]+` etc. — positive-shorthand/class runs
  // that broadUnboundedQuantifierCount skips but which still backtrack polynomially
  // (a hot-path ReDoS DoS). The adjacency check must be wired into isSafeRegex.
  ok(/function hasAdjacentOverlapQuantifiers/.test(cpe) &&
     /if \(hasAdjacentOverlapQuantifiers\(pattern\)\) return false;/.test(cpe),
    "customParserEngine.ts: isSafeRegex must reject adjacent overlapping greedy quantifiers (ReDoS)");
}

// ── 729. Integration + SOAR outbound dispatch must use the connect-time SSRF guard ─
{
  const isvc = stripComments(read("server/integrationService.ts"));
  const soar = stripComments(read("server/soarEngine.ts"));
  // A pre-flight isAllowed*Url check + global fetch() leaves a DNS-rebinding TOCTOU
  // (validated public IP at check time, internal/metadata IP at connect time). All
  // outbound dispatch must go through safeFetchJson (connect-time lookup pins the
  // checked IP to the connected IP). Forbid bare `await fetch(` in these files.
  ok(/safeFetchJson/.test(isvc) && !/await fetch\(/.test(isvc),
    "integrationService.ts: notification/webhook dispatch must use safeFetchJson (connect-time SSRF guard), not bare fetch");
  ok(/safeFetchJson/.test(soar) && !/await fetch\(/.test(soar),
    "soarEngine.ts: playbook api_call/send_notification/disable_user must use safeFetchJson, not bare fetch");
}

// ── 144. EDR collector baseUrl must pass the DNS-resolving SSRF guard ───────────
{
  const edr = stripComments(read("server/edrCollectors.ts"));
  // The poll-time baseUrl check must resolve DNS (isPublicFetchUrlSafe) — the old
  // literal-hostname regex let a public name that RESOLVES to 169.254.169.254 /
  // an RFC1918 host through, so a poller could read cloud IAM metadata into logs.
  ok(/isPublicFetchUrlSafe/.test(edr) &&
     /c\.baseUrl && !\(await isPublicFetchUrlSafe\(c\.baseUrl\)\)/.test(edr),
    "edrCollectors.ts: runCollectorPoll must validate baseUrl with the DNS-resolving isPublicFetchUrlSafe guard");
}

// ── 145. EDR collector fetches must be connect-time SSRF-safe (rebind-proof) ────
{
  const edr = stripComments(read("server/edrCollectors.ts"));
  // Pollers call a module-scoped `fetch` indirection (shadowing the global) whose
  // production impl is `rebindSafeFetch`, which routes through `safeFetchJson` —
  // connect-time guardedLookup pins the SSRF-checked IP to the socket, defeating
  // DNS-rebinding (a validated public IP can't swing to metadata/RFC1918 at connect)
  // and refusing redirects. This replaced the earlier per-call `redirect:'error'`
  // count once the pollers were routed through the wrapper. Assert the wrapper is
  // wired and backed by safeFetchJson, and that baseUrl still passes the DNS guard.
  ok(/async function rebindSafeFetch/.test(edr) &&
     /safeFetchJson\(/.test(edr) &&
     /=\s*rebindSafeFetch;/.test(edr) &&
     /c\.baseUrl && !\(await isPublicFetchUrlSafe\(c\.baseUrl\)\)/.test(edr),
    "edrCollectors.ts: pollers must route through the safeFetchJson-backed rebindSafeFetch wrapper (connect-time SSRF guard) with the DNS-resolving baseUrl check");
}

// ── 730. SOAR resume must fail-closed: status + tenant + playbook scoped ─────────
{
  const soar = stripComments(read("server/soarEngine.ts"));
  // The existingExecutionId resume update must not trust id alone; require the row
  // to be in a legitimate *pre-execution* state (approved — after the approve route's
  // CAS — or running — pre-inserted by checkPlaybookTriggers) AND belong to this
  // playbook + tenant, so a replayed/arbitrary/cross-tenant id promotes zero rows
  // (throws). Crucially the scope must NOT accept 'waiting_approval': resuming that
  // state directly would run a requiresApproval playbook without the human gate — and
  // scoping to waiting_approval alone (as an earlier revision did) matched neither real
  // resume state, silently breaking every approved + auto-triggered execution.
  ok(/inArray\(soarPlaybookExecutions\.status,\s*\[\s*["']approved["']\s*,\s*["']running["']\s*\]\)/.test(soar) &&
     !/eq\(soarPlaybookExecutions\.status,\s*["']waiting_approval["']\)/.test(soar) &&
     /eq\(soarPlaybookExecutions\.playbookId,\s*playbookId\)/.test(soar) &&
     /eq\(soarPlaybookExecutions\.tenantId,\s*playbook\.tenantId\)/.test(soar),
    "soarEngine.ts: resume update must be scoped by status IN ('approved','running') + playbookId + tenantId — never waiting_approval (drives both real resume paths while staying fail-closed)");
}

// ── 731. Reference-set by-id storage methods must accept a tenant scope ──────────
{
  const st = stripComments(read("server/storage.ts"));
  ok(/async getReferenceSet\(id: string, tenantId\?: string\)/.test(st) &&
     /async updateReferenceSet\(id: string, refSet: Partial<ReferenceSet>, tenantId\?: string\)/.test(st) &&
     /async deleteReferenceSet\(id: string, tenantId\?: string\)/.test(st),
    "storage.ts: getReferenceSet/updateReferenceSet/deleteReferenceSet must accept a tenantId to scope by-id access (latent cross-tenant primitive)");
}

// ── 146. SOAR add_to_watchlist upsert must target the real unique index ──────────
{
  const soar = stripComments(read("server/soarEngine.ts"));
  // ioc_entries' only unique index is (tenant_id, type, value); an ON CONFLICT
  // (tenant_id, value) target matches no constraint → 42P10 every call, swallowed by
  // the surrounding catch, so the watchlist IOC was never persisted while the step
  // reported success. The conflict target must include `type`.
  ok(/ON CONFLICT \(tenant_id, type, value\)/.test(soar) &&
     !/ON CONFLICT \(tenant_id, value\)/.test(soar),
    "soarEngine.ts: add_to_watchlist ON CONFLICT must target (tenant_id, type, value) — the real ioc_entries unique index — so the IOC actually persists");
}

// ── 147. IP-reputation internal offense count must query a real linkage ──────────
{
  const ipr = stripComments(read("server/ipReputationEngine.ts"));
  // The offenses table has no source_ip / raw_data column; an IP is tied to an
  // offense via offense_artifacts (artifact_type='ip_address'). The old query hit
  // non-existent columns (42703, swallowed), zeroing the highest-weighted scoring
  // signal. It must join offense_artifacts and must not reference offenses.source_ip.
  ok(/JOIN offense_artifacts/.test(ipr) &&
     /artifact_type = 'ip_address'/.test(ipr) &&
     !/raw_data->>'sourceIp'/.test(ipr),
    "ipReputationEngine.ts: internal offense count must join offense_artifacts (artifact_type='ip_address'), not reference non-existent offenses.source_ip/raw_data");
}

// ── 732. Network-segment parent must be validated to the segment's tenant ────────
{
  const rt = stripComments(read("server/routes.ts"));
  // POST/PATCH /api/network-segments accept a parentSegmentId; without validating
  // it belongs to the caller's/segment's tenant, an admin could parent a segment
  // under another tenant's segment (cross-tenant reference). Require the guard.
  ok(/parentSegmentId does not reference a network segment in your tenant/.test(rt) &&
     (rt.match(/parentSegmentId does not reference a network segment in your tenant/g) || []).length >= 2,
    "routes.ts: network-segment create AND update must validate parentSegmentId is in the same tenant (cross-tenant parent reference)");
}

// ── 148. Storage-bucket PATCH must encrypt credentials at rest ───────────────────
{
  const r = stripComments(read("server/routes.ts"));
  // The create path encrypts every cloud secret via encryptField; the update path
  // previously stored them raw, so editing a bucket silently persisted plaintext
  // AWS/GCP/Azure/MinIO secrets to the DB. The PATCH handler must encrypt with parity.
  ok(/updateData\.awsSecretAccessKey = encryptField\(/.test(r) &&
     /updateData\.gcpServiceAccountKey = encryptField\(/.test(r) &&
     /updateData\.azureClientSecret = encryptField\(/.test(r) &&
     /updateData\.minioSecretKey = encryptField\(/.test(r) &&
     !/updateData\.awsSecretAccessKey = awsSecretAccessKey;/.test(r),
    "routes.ts: storage-bucket PATCH must encrypt credentials at rest via encryptField (parity with create), never store them raw");
}

// ── 149. auditLog must be called (event, details, req), never actor-first ────────
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  // auditLog's string-first branch is (event, details, req). Passing the actor
  // (userId/'webhook') first records the actor as the event name, drops the details
  // object, captures no actor, and skips security-event classification.
  ok(!/auditLog\(userId,/.test(ps) &&
     !/auditLog\('webhook',\s*SecurityEvents/.test(ps),
    "productionSiem.ts: auditLog must be called (event, details, req) — never with the actor (userId/'webhook') as the first positional arg");
}

// ── 150. Performance-alert persistence must set the NOT-NULL tenantId ────────────
{
  const pm = stripComments(read("server/middleware/performance-monitoring.ts"));
  // The onAlert handler guards `if (!alert.tenantId) return`, then inserts into the
  // NOT-NULL-tenantId alerts table — omitting tenantId made every insert throw a
  // swallowed NOT-NULL violation, so the whole persist-to-SIEM feature was dead.
  ok(/db\.insert\(schema\.alerts\)\.values\(\{[\s\S]*?tenantId: alert\.tenantId,/.test(pm),
    "performance-monitoring.ts: performance-alert insert must include tenantId (alerts.tenantId is NOT NULL)");
}

// ── 733. MISP outbound calls must use the connect-time SSRF guard, not bare fetch ─
{
  const misp = stripComments(read("server/mispService.ts"));
  // A tenant-configured MISP url validated with a pre-flight isPublicFetchUrlSafe
  // then fetched with global fetch() leaves a DNS-rebinding TOCTOU (validated
  // public IP at check time → 169.254.169.254 at connect). All 6 MISP requests
  // must route through safeFetchJson (connect-time guardedLookup pins the checked
  // IP to the connected IP + refuses redirects). Same class as the EDR/cloud
  // poller and integration/SOAR dispatch fixes.
  ok(/safeFetchJson/.test(misp) && !/await fetch\(/.test(misp),
    "mispService.ts: MISP outbound calls must go through safeFetchJson (connect-time SSRF guard closes DNS-rebinding), not bare fetch");
}

// ── 734. Asset-risk scheduler must paginate tenants + cap per-cycle assets ───────
{
  const are = stripComments(read("server/assetRiskEngine.ts"));
  // (a) The scheduler must iterate ALL tenants, not a hardcoded LIMIT 1000 (which
  // silently skipped scoring for every tenant beyond the cap). (b) Per-tenant asset
  // accumulation must be capped so an inflated (attacker-spoofed) inventory can't
  // OOM the scoring cycle via a multi-MB PG array literal.
  ok(!/SELECT id FROM tenants LIMIT 1000/.test(are) &&
     /ORDER BY id LIMIT \$\{PAGE\} OFFSET \$\{tOffset\}/.test(are) &&
     /MAX_ASSETS_PER_CYCLE/.test(are) &&
     /allAssets\.length >= MAX_ASSETS_PER_CYCLE/.test(are),
    "assetRiskEngine.ts: scheduler must paginate all tenants (no LIMIT 1000) and cap per-cycle asset accumulation (OOM guard)");

  // ── 149b. The risk score must rank by risk, not by log volume ────────────────
  // The counts come from security_logs bucketed by LOG LEVEL, where `low` is the
  // COALESCE default that every routine info/debug line falls into. Scoring it
  // linearly meant 498 info lines (16.6/day) pegged an asset at 100/"critical",
  // so every asset scored 100 — and a host with 20 real critical events scored 40,
  // BELOW a silent box that merely logged. The sort was inverted.
  ok(!/breakdown\.low \* 1/.test(are) && !/breakdown\.medium \* 3 \+ breakdown\.low/.test(are),
    "assetRiskEngine.ts: informational log volume must not contribute to the risk score");
  ok(!/Math\.min\(100, Math\.round\(rawScore \/ 5\)\)/.test(are),
    "assetRiskEngine.ts: the linear score that saturated at 498 info lines must stay gone");
  ok(/Math\.log1p\(effective\) \/ Math\.log1p\(RISK_SATURATION_POINTS\)/.test(are),
    "assetRiskEngine.ts: the response to event counts must stay logarithmic, so the 0-100 band is actually used");
  ok(/if \(points <= 0\) return 0;/.test(are),
    "assetRiskEngine.ts: an asset with no severity-bearing events must score 0 however loud it is");
  ok((are.match(/computeAssetRiskScore\(breakdown, criticalityWeight, exposureMultiplier\)/g) || []).length === 2,
    "assetRiskEngine.ts: the single-asset and batch paths must share one scoring function (they carried two copies that had already drifted)");

  // The score reaches the client as 0-100 via /api/network-assets. Reading it as
  // 0-10 made every scored asset "high risk" and rendered "Risk: 100/10".
  const nh = stripComments(read("client/src/pages/network-hierarchy.tsx"));
  ok(!/riskScore > 7|riskScore > 4/.test(nh),
    "network-hierarchy.tsx: the 0-100 asset risk score must not be thresholded as if it were 0-10");
}

// ── 152. Log-storage bucket creds must be decrypted before use ───────────────────
{
  const lss = stripComments(read("server/logStorageService.ts"));
  // Bucket creds are stored encrypted at rest (invariant #148 storage-bucket PATCH).
  // The reader must decrypt before feeding them to JSON.parse (GCS) / SigV4 signing
  // (S3/MinIO); omitting this fed ciphertext into signing and failed all remote
  // cold-tier I/O.
  ok(/from ["']\.\/security["']/.test(lss) &&
     /decryptField/.test(lss) &&
     /this\.dec\(/.test(lss),
    "logStorageService.ts: bucket credentials must be decrypted (decryptField, guarded by isEncrypted) before use in GCS/S3/MinIO clients");
}

// ── 153. write:logs must not authorize destructive log-admin routes ──────────────
{
  const aks = stripComments(read("server/apiKeyService.ts"));
  // The /api/logs namespace hosts both ingestion (write:logs) and destructive admin
  // routes (emergency-cleanup/archive/cleanup). A higher-priority rule must map the
  // destructive ones to manage:config so a narrow write:logs key can't wipe logs.
  ok(/prefixes:\s*\[\s*["']\/api\/logs\/emergency-cleanup["'][\s\S]{0,160}scopes:\s*\[\s*["']manage:config["']/.test(aks),
    "apiKeyService.ts: destructive log-admin routes (emergency-cleanup/archive/cleanup) must require manage:config, not be reachable by a write:logs ingestion key");
}

// ── 154. All auth paths must reject a deactivated user every request ──────────────
{
  const auth = stripComments(read("server/auth.ts"));
  // Native-session, API-key, AND both OIDC re-read paths (valid token + post-refresh)
  // must 401 a user whose isActive===false, so a surviving session can't outlast
  // account deactivation until token expiry.
  ok((auth.match(/isActive === false/g) || []).length >= 5,
    "auth.ts: native, api-key, and both OIDC (valid + refresh) paths must reject isActive===false every request");
}

// ── 151. LDAP group→role mapping must be exact per-DN, not substring ─────────────
{
  const ls = stripComments(read("server/ldapSync.ts"));
  // memberOf must be matched per-value with case-insensitive whole-DN equality.
  // The old attrAll joined all group DNs into one space-separated string and
  // substring-matched adminGroupDn — a short/prefix configured DN (e.g. "cn=admin")
  // then matched a different membership ("cn=admin-readonly,…") and wrongly granted
  // admin (and a case-mismatched DN denied a legit admin). Require dnEquals + .some,
  // and forbid the substring `.includes(config.adminGroupDn)` form.
  ok(/const dnEquals =/.test(ls) &&
     /memberOf\.some\(\(g\) => dnEquals\(g, config\.adminGroupDn/.test(ls) &&
     !/memberOf\.includes\(config\.adminGroupDn\)/.test(ls),
    "ldapSync.ts: group→role mapping must use exact case-insensitive per-DN match (dnEquals + .some), not substring on a joined memberOf string (privilege-mapping bug)");
}

// ── 155. Webhook notification delivery must go through the connect-time SSRF guard ─
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  // The automated alert-delivery webhook path must use safeFetchJson (connect-time
  // IP pinning), never a pre-flight isPublicFetchUrlSafe + global fetch() which
  // re-resolves the host at connect (DNS-rebinding TOCTOU → blind SSRF to internal
  // services / cloud metadata).
  ok(/case "webhook":[\s\S]{0,400}safeFetchJson\(/.test(rp) &&
     !/case "webhook":[\s\S]{0,400}await fetch\(/.test(rp),
    "realtimePipeline.ts: webhook notification delivery must use safeFetchJson (connect-time SSRF pin), not a pre-flight check + global fetch()");
}

// ── 156. Retention/erasure must purge the ClickHouse mirror, not just Postgres ────
{
  const re = stripComments(read("server/retentionEngine.ts"));
  const ch = stripComments(read("server/clickhouseClient.ts"));
  // Logs are dual-written to ClickHouse and read back for long-range queries. If
  // retention only deletes the Postgres rows + cold objects, a tenant told "N logs
  // purged" (or a GDPR erasure) still has a queryable ClickHouse copy until the
  // fixed 90-day TTL — an incomplete-erasure/compliance defect. The engine must
  // call a tenant-scoped ClickHouse delete keyed on the same cutoff.
  ok(/deleteLogsOlderThan/.test(ch) &&
     /ALTER TABLE security_logs DELETE[\s\S]{0,120}tenant_id = \{tenantId:String\}/.test(ch) &&
     /clickhouse\.deleteLogsOlderThan\(tenantId, securityLogsCutoff\)/.test(re),
    "retentionEngine.ts: must delete expired logs from the ClickHouse mirror (clickhouse.deleteLogsOlderThan, tenant+cutoff-scoped), not leave them queryable until the 90-day TTL");
}

// ── 157. Object-store customEndpoint must be SSRF-validated at config time ─────────
{
  const rt = stripComments(read("server/routes.ts"));
  // customEndpoint becomes the S3/MinIO fetch host in the background tiering job.
  // Every route that persists or tests it must reject a private/loopback/metadata
  // endpoint via isPublicFetchUrlSafe so an admin can't point the object-store
  // client at 169.254.169.254 / an internal service (blind SSRF).
  const guardCount = (rt.match(/customEndpoint && !\(await isPublicFetchUrlSafe\(/g) || []).length;
  ok(guardCount >= 4,
    "routes.ts: storage customEndpoint must be validated with isPublicFetchUrlSafe on every persist/test route (found " + guardCount + ", need >=4)");
}

// ── 158. Correlation-rule ruleLogic.conditions must be regex-safety refined ────────
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  // The persisted rule takes conditions ?? ruleLogic.conditions, so guarding only
  // the top-level array let a ReDoS pattern smuggle through ruleLogic.conditions
  // and compile onto the shared ingest hot path (cross-tenant DoS). Both arrays
  // must run the isSafeRegex refinement.
  ok(/const refineRegexConditions =/.test(ps) &&
     (ps.match(/superRefine\(refineRegexConditions\)/g) || []).length >= 2,
    "productionSiem.ts: both conditions and ruleLogic.conditions must run the isSafeRegex refinement (refineRegexConditions), else a ReDoS pattern bypasses via ruleLogic.conditions");
}

// ── 159. Sigma-import dedup key must be a bounded walk, not JSON.stringify(DAG) ────
{
  const si = stripComments(read("server/sigmaImporter.ts"));
  // detection comes from yaml.loadAll, which resolves anchors/aliases as SHARED
  // object references; JSON.stringify expands them exponentially → a few-hundred-
  // byte "anchor bomb" freezes the event loop for seconds (cross-tenant DoS from
  // the content-dev role). The id-less dedup key must use the budgeted boundedKey
  // walk, never JSON.stringify on the raw detection object.
  ok(/function boundedKey\(/.test(si) &&
     /boundedKey\(sigma\.detection/.test(si) &&
     !/JSON\.stringify\(sigma\.detection/.test(si),
    "sigmaImporter.ts: id-less dedup key must use the bounded boundedKey walk, not JSON.stringify(sigma.detection) (YAML alias-expansion DoS)");
}

// ── 160. Duo poll params must be sorted for the HMAC signature to verify ──────────
{
  const edr = stripComments(read("server/edrCollectors.ts"));
  // Duo's Admin API canonicalization sorts query params alphabetically before signing
  // and re-sorts to verify; the signed string must use sorted params (limit < mintime)
  // or every Duo poll 401s and the auth-log collector ingests nothing.
  ok(/const params\s*=\s*`limit=1000&mintime=\$\{mintimeMs\}`/.test(edr),
    "edrCollectors.ts: Duo poll params must be sorted (limit before mintime) so the HMAC signature matches Duo's canonicalization");
}

// ── 161. Log-source create must return the RAW webhook token, not the hash ────────
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  // Only the token HASH is persisted; the create response is the one chance to show
  // the raw token. Returning the DB row's hashed value means a device configured with
  // the shown value can never authenticate — push ingestion for that source is dead.
  ok(/res\.status\(201\)\.json\(\{ \.\.\.safeCreatedSource, webhookToken \}\)/.test(ps),
    "productionSiem.ts: log-source create must return the RAW webhookToken (override the persisted hash), else push sources can never authenticate");
}

// ── 162. Forensic report's printed verify recipe must bind the full envelope ──────
{
  const fe = stripComments(read("server/forensicExporter.ts"));
  // The court-facing HTML report prints a self-verification recipe. It must reconstruct
  // the full signed envelope (evidence hash + chain + attribution + scope), not HMAC
  // evidenceHash alone — the latter reports TAMPERED on authentic bundles and would
  // "pass" a bundle with a forged custody chain.
  ok(/const envelope = JSON\.stringify\(\{[\s\S]{0,200}hashChain,/.test(fe) &&
     !/crypto\.createHmac\('sha256', SESSION_SECRET\)[\s\S]{0,80}\.update\(evidenceHash/.test(fe),
    "forensicExporter.ts: printed verification recipe must HMAC over the full envelope digest, not evidenceHash alone");
}

// ── 163. Offense-artifact GET/PATCH/DELETE tenant scope must be fail-closed ────────
{
  const rt = stripComments(read("server/routes.ts"));
  // A user-added artifact's own tenantId is null, so the linked offense is the
  // authoritative tenant scope. The check must REQUIRE a positive same-tenant
  // offense match (deny if offense missing/other-tenant), not merely allow access
  // unless an explicit mismatch — the old form failed open on a null-tenant offense
  // or an offenseId-less artifact. Require the fail-closed pattern on all three
  // by-id handlers and forbid the old allow-unless-mismatch form.
  const failClosed = (rt.match(/if \(!offense \|\| \(offense as any\)\.tenantId !== tenantId\)/g) || []).length;
  ok(failClosed >= 3 &&
     !/if \(tenantId && offense\?\.tenantId && offense\.tenantId !== tenantId\)/.test(rt),
    "routes.ts: offense-artifact GET/PATCH/DELETE must scope by a positive same-tenant linked-offense match (fail-closed), not allow-unless-explicit-mismatch (found " + failClosed + " fail-closed checks, need >=3)");
}

// ── 164. Federated search peer fetches must use the connect-time SSRF guard ────────
{
  const fs = stripComments(read("server/federatedSearch.ts"));
  // Federated peer baseUrls are admin-configured and fanned out to (search, ping,
  // connection-test). A pre-flight isAllowedFederatedUrl + global fetch() re-resolves
  // the host at connect and follows redirects — a peer host that rebinds public→internal
  // (or 302s to 169.254.169.254) yields blind SSRF from the SIEM host. All peer requests
  // must go through safeFetchJson (connect-time IP pin + no redirects); no global fetch.
  ok(/safeFetchJson/.test(fs) &&
     !/await fetch\(/.test(fs),
    "federatedSearch.ts: peer requests (search/ping/connection-test) must use safeFetchJson (connect-time SSRF pin), not a pre-flight check + global fetch()");
}

// ── 165. Alert-feedback route must carry requireAnalyst like its sibling writes ───
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  // POST /alerts/:id/feedback sets alerts.status to false_positive/resolved and
  // bumps the rule FP counter — the same state change /alerts/:id/resolve makes.
  // The router applies no global role gate, so it must carry requireAnalyst inline
  // or any authenticated viewer can dismiss alerts and poison FP tuning.
  ok(/router\.post\("\/alerts\/:id\/feedback", isAuthenticated, requireAnalyst,/.test(ps),
    "productionSiem.ts: POST /alerts/:id/feedback must require requireAnalyst (matches sibling /resolve, /acknowledge)");
}

// ── 166. API-key write-scope path map must cover the real alert/IOC mounts ────────
{
  const ak = stripComments(read("server/apiKeyService.ts"));
  // The canonical alert-mutation handlers mount at /api/siem/alerts, and socOperations
  // (IOC bulk-import) is also mounted at /api/soc and /api/v1. If the WRITE_PATH_RULES
  // prefixes miss those spellings, a key lacking write:alerts / write:ioc slips through
  // the coarse "holds any write scope" floor at the unmapped mount.
  ok(/\/api\/siem\/alerts/.test(ak) && /\/api\/soc\/iocs/.test(ak) && /\/api\/v1\/iocs/.test(ak),
    "apiKeyService.ts: WRITE_PATH_RULES must map /api/siem/alerts and /api/soc|/api/v1 IOC mounts so write:alerts/write:ioc are enforceable there");
}

// ── 167. Offense severity is a 4-value enum; writes must reject other values ──────
{
  const so = stripComments(read("server/routes/socOperations.ts"));
  const rt = stripComments(read("server/routes.ts"));
  // offenses.severity is a 4-value enum (critical/high/medium/low). "informational"
  // is alert-only. The bulk-update whitelist must not accept it, and the single
  // PATCH must validate severity against the enum before writing it straight through.
  ok(!/VALID_SEVERITIES = \[[^\]]*"informational"/.test(so) &&
     /severity\s+!== undefined && \["critical", "high", "medium", "low"\]\.includes\(severity\)/.test(rt),
    "offense severity writes must be constrained to the 4-value enum (no 'informational'; PATCH validates before write)");
}

// ── 168. Go syslog-3164 app-name class must exclude '[' so PID is stripped ─────────
{
  const gp = read("go-processor/internal/parser/parser.go");
  // With [^\s:]+ the RFC-3164 tag class swallowed "sshd[22795]" whole (the optional
  // (?:\[\d+\])? PID group matched empty), leaking a distinct Source/Application per
  // PID. The class must exclude '[' so the PID group can strip it.
  ok(/reSys3164 = regexp\.MustCompile\(`[^`]*\(\[\^\\s:\\\[\]\+\)\(\?:\\\[\\d\+\\\]\)\?/.test(gp),
    "go-processor parser.go: reSys3164 app-name class must exclude '[' ([^\\s:\\[]+) so the PID group strips [pid]");
}

// ── 169. Go extractKV must slice values by key position, not \S+ (space truncation) ─
{
  const gp = read("go-processor/internal/parser/parser.go");
  // A `\S+` value pattern truncated CEF/LEEF "msg=worm stopped" to "worm". The value
  // must be sliced up to the next "key=" boundary (TS-reference parity), so reKV is a
  // key-only matcher and extractKV walks match indices.
  ok(/reKV = regexp\.MustCompile\(`\\b\(\\w\+\)=`\)/.test(gp) &&
     /FindAllStringSubmatchIndex/.test(gp) &&
     !/reKV = regexp\.MustCompile\(`\(\\w\+\)=\("/.test(gp),
    "go-processor parser.go: extractKV must slice values to the next key= boundary (key-position walk), not stop at the first space via \\S+");
  // LEEF extension splitting must match the Node reference (server/logParsers.ts): a
  // LEEF 2.0 line with an EXPLICIT delimiter field (6-header) splits on that delimiter,
  // and 5-header extensions split on tab-or-pipe — NOT via extractKV, which would leave
  // the delimiter glued to each value (src=1.2.3.4^ / src=1.2.3.4|) and diverge from
  // Node on the firehose lane, silently defeating identity-field detection.
  ok(/reLEEF2\s*=\s*regexp\.MustCompile\(`\^LEEF:\(2\(\?:\\\.\\d\+\)\?\)/.test(gp),
    "parser.go: must define reLEEF2 (6-header LEEF 2.0 with explicit delimiter, version pinned to 2.x)");
  ok(/func splitKVDelim\(/.test(gp) && /kv = splitKVDelim\(m2\[7\], delim\)/.test(gp),
    "parser.go: parseLEEF must split the LEEF 2.0 extensions on the explicit delimiter via splitKVDelim");
  ok(/if !strings\.Contains\(m\[6\], "\\t"\) \{\s*delim = "\|"/.test(gp),
    "parser.go: the 5-header LEEF path must split extensions on tab-or-pipe (not extractKV), matching Node");
  // Suricata EVE alert level must bucket by alert.severity (Node parseSuricataEVE:
  // <=1 error, ==2 warn, else/ABSENT info) — the old branch hard-coded warn for every
  // alert, so a Priority-1 malware alert was error→warn and a severity-3/absent alert
  // info→warn on the Go lane only. Must NOT reintroduce the blanket `level = "warn"`.
  ok(/case sev <= 1:\s*level = "error"/.test(gp) && /case sev <= 2:\s*level = "warn"/.test(gp) &&
     !/if et == "alert" \{\s*level = "warn"/.test(gp),
    "parser.go: Suricata alert level must bucket by alert.severity, not hard-code warn (Go↔Node parity)");
  ok(/Port: jsonNumField\(obj, "dest_port"\)/.test(gp),
    "parser.go: Suricata must populate Port from dest_port (matches Node), not leave it 0");
}

// ── 170. Sigma OR-collapse must expand contains_any members, not escape the JSON ──
{
  const si = stripComments(read("server/sigmaImporter.ts"));
  // A same-field value-list can fold into ONE contains_any (JSON-array value) before
  // reaching combineOrBranches → orCollapseToRegex. That function must expand the
  // members; escaping the JSON text as a literal made every member dead (silent
  // detection loss). Require the contains_any expansion branch and flatMap.
  ok(/operator === 'contains_any'\s*\?\s*\(JSON\.parse\(c\.value\)[\s\S]{0,40}\.map\(escapeRegex\)/.test(si) &&
     /conds\.flatMap\(expand\)/.test(si),
    "sigmaImporter.ts: orCollapseToRegex must expand contains_any members (JSON.parse+escapeRegex), not escape the JSON array as a literal");
}

// ── 171. Threshold-fire path must not pre-increment the correlation alert counter ──
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  // createAlertFromRule counts only a real INSERT (past suppression + dedup). The
  // threshold-fire block used to also increment alertsCreated the moment the DB gate
  // fired, double-counting genuine alerts and over-counting suppressed/deduped fires.
  // The increment must no longer sit inside the `if (fired) { … createAlertFromRule }`
  // block (i.e. not immediately before markGroupFired / createAlertFromRule).
  ok(!/pipelineStats\.alertsCreated\+\+;\s*(?:if \(rule\.groupByField|await createAlertFromRule)/.test(rp),
    "realtimePipeline.ts: the threshold-fire block must not increment alertsCreated before createAlertFromRule (double-count)");
}

// ── 172. IOC detectType domain regex must accept hyphen/digit in every label ───────
{
  const io = stripComments(read("server/iocEnrichmentService.ts"));
  // The old DOMAIN_RE only allowed hyphens/digits in the leftmost label and matched
  // later labels with [a-zA-Z]{2,}, so subdomains like login.evil-corp.com failed
  // detectType and enrichIndicator bailed before caching/calling any feed. Must use
  // the multi-label form (every label may contain hyphen/digit; TLD letters-only),
  // matching the sibling in threatIntelHub.ts.
  ok(/DOMAIN_RE = \/\^\(\[a-zA-Z0-9\]\(\[a-zA-Z0-9\\-\]\{0,61\}\[a-zA-Z0-9\]\)\?\\\.\)\+\[a-zA-Z\]\{2,\}\$\//.test(io),
    "iocEnrichmentService.ts: DOMAIN_RE must accept hyphen/digit in every label (multi-label form), matching threatIntelHub.ts");
}

// ── 173. S3/MinIO custom-endpoint I/O must be path-style ({endpoint}/{bucket}/{key}) ─
{
  const ls = stripComments(read("server/logStorageService.ts"));
  // On a custom endpoint (every MinIO bucket, and S3-compatible stores) the request
  // must be path-style and include the bucket; the old code emitted {endpoint}/{key},
  // reading the first key segment as the bucket → NoSuchBucket → cold tiering broke.
  // The SigV4 canonical path MUST equal the request path, so both use canonicalPath.
  const cp = (ls.match(/const canonicalPath = endpoint \? `\/\$\{bucketName\}\/\$\{objectKey\}` : `\/\$\{objectKey\}`;/g) || []).length;
  ok(cp >= 3 &&
     !/const url = `\$\{baseUrl\}\/\$\{objectKey\}`;/.test(ls) &&
     /`(?:PUT|GET|DELETE)\\n\$\{canonicalPath\}\\n/.test(ls),
    "logStorageService.ts: writeToS3Bucket/readFromS3Bucket/deleteFromS3Bucket must use path-style canonicalPath (bucket in URL + SigV4 path) for custom endpoints (found " + cp + " canonicalPath, need >=3)");
}

// ── 174. SOAR disable_user must fail the step on a non-2xx IdP response ─────────────
{
  const se = stripComments(read("server/soarEngine.ts"));
  // executeStep only marks a step failed when it throws. disable_user is a containment
  // action; a non-2xx from the IdP (bad token / unknown user / 5xx) must throw like the
  // api_call sibling, not be recorded as user_disabled:ok — else a failed disable is a
  // silent no-op the analyst believes succeeded.
  ok(/disable_user API returned \$\{resp\.status\}/.test(se) &&
     /if \(!resp\.ok\) \{[\s\S]{0,120}throw new Error\(`disable_user API returned/.test(se),
    "soarEngine.ts: disable_user must throw on a non-2xx IdP response (mirror api_call), not record success");
}

// ── 175. API-key write-map must cover offense/log socOperations alt-mounts ─────────
{
  const ak = stripComments(read("server/apiKeyService.ts"));
  // socOperations mounts at /api, /api/soc AND /api/v1; its state-changing offense
  // bulk-update and log ingest-batch routes carry no inline requireScope, so the
  // WRITE_PATH_RULES prefixes must list the /api/soc and /api/v1 spellings or a key
  // lacking write:offenses / write:logs escapes confinement via the alternate mount.
  ok(/\/api\/soc\/offenses/.test(ak) && /\/api\/v1\/offenses/.test(ak) &&
     /\/api\/soc\/logs/.test(ak) && /\/api\/v1\/logs/.test(ak),
    "apiKeyService.ts: WRITE_PATH_RULES must map /api/soc|/api/v1 offense and log mounts so write:offenses/write:logs are enforceable there");
}

// ── 176. Custom webhook must apply the operator's authHeader credential ────────────
{
  const is = stripComments(read("server/integrationService.ts"));
  // The custom_webhook connector stores its outbound credential in `authHeader` (an
  // encrypted secret field), not `headers`. sendCustomWebhook must fold authHeader into
  // the Authorization header, or every dispatch goes out unauthenticated → 401 →
  // silently dropped security alerts.
  ok(/config\.authHeader/.test(is) &&
     /rawHeaders\['Authorization'\] = config\.authHeader/.test(is),
    "integrationService.ts: sendCustomWebhook must apply config.authHeader as the Authorization header");
}

// ── 177. HIPAA likely fine must be clamped to max (min ≤ likely ≤ max) ─────────────
{
  const bc = stripComments(read("server/breachCalculator.ts"));
  // The prior-violations 1.5× multiplier pushed the HIPAA likely fine above calcMax
  // (guaranteed in Tier 4 where calcMin==calcMax); clamping only to annualCap missed it.
  // likelyFine must be Math.min(calcMax, …) like the CCPA/SHIELD siblings.
  ok(/const likelyFine = Math\.min\(calcMax, Math\.round\(\(calcMin \+ calcMax\) \/ 2 \* \(a\.hasPriorViolations \? 1\.5 : 1\.0\)\)\)/.test(bc),
    "breachCalculator.ts: HIPAA likelyFine must be clamped to calcMax so likely never exceeds max");
}

// ── 178. Paginated limit params must clamp a lower bound (no negative LIMIT → 500) ──
{
  const mr = stripComments(read("server/mobileRoutes.ts"));
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  // parseInt("-1")||N keeps -1 (negative is truthy), and a bare Math.min ceiling passes
  // it to Drizzle .limit(-1) → Postgres "LIMIT must not be negative" → 500. Every limit
  // must floor at >=1 (Math.max) like the hardened sibling handlers.
  ok(!/Math\.min\(parseInt\(req\.query\.limit as string\) \|\| 20, 50\)/.test(mr) &&
     /Math\.min\(Math\.max\(parseInt\(req\.query\.limit as string\) \|\| 20, 1\), 50\)/.test(mr) &&
     !/Math\.min\(parseInt\(req\.query\.limit as string\) \|\| 50, 200\)/.test(ps),
    "mobileRoutes.ts / productionSiem.ts: paginated limit must clamp a lower bound (Math.max(...,1)) so a negative ?limit can't reach a negative SQL LIMIT");
}

// ── 179. Data-export webhook PUT must validate format like POST ────────────────────
{
  const de = stripComments(read("server/dataExportRoutes.ts"));
  // POST validates format ∈ {json,cef,leef}; the PUT applied format via COALESCE without
  // the check, so a bad value hit the DDL CHECK → 500 instead of a clean 400. Both the
  // create and update handlers must carry the whitelist (>=2 occurrences).
  const checks = (de.match(/!\["json", "cef", "leef"\]\.includes\(format\)/g) || []).length;
  ok(checks >= 2,
    "dataExportRoutes.ts: both POST and PUT must validate format against the json/cef/leef whitelist (found " + checks + ", need >=2)");
}

// ── 180. AI model-pool GPU classifier must not use the collapsed !x===false test ────
{
  const as = stripComments(read("server/aiAnalysisSampler.ts"));
  // `!m.endpoint.includes("localhost") === false` parses as `(!x)===false` ⇒ plain x, so
  // only literal-"localhost" endpoints were GPU (a 127.0.0.1/LAN GPU host went to CPU and
  // task routing inverted). A local ollama/vllm/llamafile endpoint must classify as GPU.
  ok(!/!m\.endpoint\.includes\("localhost"\) === false/.test(as) &&
     /\(m\.modelType === "ollama" \|\| m\.modelType === "vllm" \|\| m\.modelType === "llamafile"\) &&\s*!!m\.endpoint/.test(as),
    "aiAnalysisSampler.ts: buildModelPool GPU classifier must treat any local ollama/vllm/llamafile endpoint as GPU, not the collapsed !x===false test");
}

// ── 181. Staggered singleton starts must be leadership-gated + cancellable ─────────
{
  const ix = stripComments(read("server/index.ts"));
  // onBecomeLeader schedules ~27 engine starts up to ~108s out. A node demoted
  // mid-stagger runs onLoseLeader→stopSingletonEngines, but the pending timers would
  // still fire and re-launch engines on the demoted node (persistent split-brain, no
  // further onLoseLeader). The stagger must guard at fire time (isClusterLeader) AND
  // push handles that stopSingletonEngines clears.
  ok(/if \(!isClusterLeader\(\)\) return;/.test(ix) &&
     /_staggerTimers\.push\(h\)/.test(ix) &&
     /for \(const h of _staggerTimers\.splice\(0\)\)/.test(ix),
    "index.ts: staggered singleton starts must be leadership-gated at fire time and cancelled by stopSingletonEngines");
}

// ── 182. Shared-write singleton starters must be idempotent (no orphaned intervals) ─
{
  const re = stripComments(read("server/retentionEngine.ts"));
  const st = stripComments(read("server/storageTieringEngine.ts"));
  const ue = stripComments(read("server/uebaEngine.ts"));
  // start* assigns a new setInterval without clearing the old one, and stop* clears
  // only the most-recent handle — a re-promotion flap orphans the prior interval
  // (duplicate cycles forever). Each starter must early-return if its timer is live.
  ok(/startRetentionEnforcement\(\): void \{[\s\S]{0,160}if \(retentionTimer\) return;/.test(re) &&
     /startStorageTiering\(\): void \{[\s\S]{0,160}if \(tieringTimer\) return;/.test(st) &&
     /startUebaEngine\(\): void \{[\s\S]{0,160}if \(cycleTimer\) return;/.test(ue),
    "retention/storageTiering/ueba start* must be idempotent (early-return if timer live) so a flap can't orphan an interval");
}

// ── 183. Windows-update scan must match the agent's os.type() "Windows_NT" string ──
{
  const vs = stripComments(read("server/vulnScanner.ts"));
  // The agent emits Node's os.type() ("Windows_NT 10.0.19045"); a trailing \b after
  // "windows" never matches because "_" is a word char, so runWindowsUpdateScan
  // skipped every real Windows agent. The classifier must not require a trailing \b.
  ok(/\/\\bwin\(\?:dows\|32\|64\)\/i\.test\(os\)/.test(vs) &&
     !/\/\\b\(windows\|win32\|win64\)\\b\/i\.test\(os\)/.test(vs),
    "vulnScanner.ts: runWindowsUpdateScan must classify the agent's 'Windows_NT …' os.type() string as Windows (no trailing \\b)");
}

// ── 184. Agent inventory must describe a Linux distro so OSV ecosystem maps ─────────
{
  const inv = read("agent/exsiem-inventory.js");
  // On Linux os.type() is just "Linux" (no distro) → mapOsToEcosystem returns null and
  // agent hosts never get OSV CVE correlation. The agent must read /etc/os-release
  // PRETTY_NAME so operatingSystem carries the distro (e.g. "Ubuntu 22.04.3 LTS").
  ok(/\/etc\/os-release/.test(inv) && /PRETTY_NAME/.test(inv) &&
     /operatingSystem: osDescription\(\)/.test(inv),
    "exsiem-inventory.js: collectInventory must report a Linux distro (/etc/os-release PRETTY_NAME) so mapOsToEcosystem can pick an OSV ecosystem");
}

// ── 185. Flush must not double-count eventsReceived for endpoint-counted sources ────
{
  const bw = stripComments(read("server/batchLogWriter.ts"));
  // webhook/cloud_api increment eventsReceived per source id at ingest time; the flush
  // health update (keyed by tenant+sourceType) must NOT also bump it for those types or
  // it double-counts and fans the count across sibling sources. It must split the update
  // so only non-endpoint-counted lanes (syslog/agent/…) accrue eventsReceived.
  ok(/ENDPOINT_COUNTED = new Set\(\["webhook", "cloud_api"\]\)/.test(bw) &&
     /sourceTypes\.filter\(\(t\) => !ENDPOINT_COUNTED\.has\(t\)\)/.test(bw) &&
     /sourceTypes\.filter\(\(t\) => ENDPOINT_COUNTED\.has\(t\)\)/.test(bw),
    "batchLogWriter.ts: flush must not bump eventsReceived for endpoint-counted (webhook/cloud_api) sources — split into counted vs liveness-only updates");
}

// ── 186. mobile/enterprise mounts must not double-apply enforceTenantIsolation ──────
{
  const rt = read("server/routes.ts"); // raw: match the code mount lines, not stripped
  // Both routers self-apply isAuthenticated + enforceTenantIsolation; applying them at
  // the mount too ran enforceTenantIsolation twice → tenantQuotaMiddleware bucket.count++
  // twice → every request burned 2 quota tokens. Mount with apiLimiter only.
  ok(/app\.use\('\/api\/mobile', apiLimiter, mobileRoutes\)/.test(rt) &&
     /app\.use\('\/api\/enterprise', apiLimiter, enterpriseRoutes\)/.test(rt) &&
     !/app\.use\('\/api\/mobile', apiLimiter, isAuthenticated, enforceTenantIsolation/.test(rt),
    "routes.ts: /api/mobile and /api/enterprise must mount with apiLimiter only (routers self-apply auth+isolation) to avoid 2× tenant-quota consumption");
}

// ── 187. ClickHouse DSN must split userinfo/host on the LAST '@' (password may hold @) ─
{
  const ch = read("go-processor/internal/writer/clickhouse.go");
  // A host cannot contain '@', so userinfo must split on the last '@' of the authority;
  // splitting on the first '@' mis-parsed any password containing '@' (wrong host AND
  // password → Ping fails → startup aborts). All DSN parsers now go through dsnParts,
  // which uses lastIndexOf(authority, "@").
  ok(/func dsnParts\(dsn string\)/.test(ch) &&
     /lastIndexOf\(authority, "@"\)/.test(ch) &&
     !/if idx := indexOf\(dsn, "@"\); idx >= 0 \{\s*after = dsn\[idx\+1:\]/.test(ch),
    "clickhouse.go: DSN parsing must split userinfo/host on the LAST '@' (via dsnParts) so a password containing '@' parses correctly");
}

// ── 188. CloudTrail message must surface requestParameters markers for SG/RDS rules ─
{
  const lp = read("server/logParsers.ts"); // raw: file has regex literals stripComments mangles
  // Rules cloud-aws-009 (needs "22") and cloud-aws-012 (needs "restore") match on
  // message tokens that live in requestParameters, which parseCloudTrail did not surface
  // — the rules were permanently inert. parseCloudTrail must append cloudTrailReqMarkers
  // for the relevant events.
  ok(/AuthorizeSecurityGroupIngress"?, "RevokeSecurityGroupIngress/.test(lp) &&
     /function cloudTrailReqMarkers/.test(lp) &&
     /\$\{cloudTrailReqMarkers\(obj\)\}/.test(lp),
    "logParsers.ts: parseCloudTrail must surface requestParameters markers so the AuthorizeSecurityGroupIngress/ModifyDBSnapshotAttribute rules can fire");
}

// ── 189. Zeek dispatch must accept log-type-marker-prefixed lines ──────────────────
{
  const lp = read("server/logParsers.ts"); // raw: regex literals break stripComments
  // parseZeek has a marker-offset branch for syslog-forwarded lines (`dns\t<epoch>\t…`),
  // but the dispatch gate only matched a leading float, so that branch was dead and
  // marked Zeek events fell through to raw/syslog (dst/port/query lost). The gate must
  // also accept a leading Zeek log-type token.
  ok(/\(\?:conn\|dns\|ssl\|http\|x509\|files\|weird\|notice\)\\t\\d\+/.test(lp) &&
     /const parsed = parseZeek\(trimmed\)/.test(lp),
    "logParsers.ts: Zeek dispatch must also match a leading log-type marker (dns\\t<epoch>) so parseZeek's marker branch is reachable");
}

// ── 190. CVSS scope-changed test must assert the version-correct value (v3.1=10.0) ──
{
  const vt = read("tests/vuln-scanner.test.ts");
  // The scope-changed vector scores 10.0 under the v3.1 modified-impact formula (Round 77)
  // and 9.9 under v3.0; the test previously asserted the stale v3.0 value for a v3.1 vector.
  ok(/scope-changed vector \(v3\.1\) → 10\.0/.test(vt) &&
     /\(v3\.0 exponent\) → 9\.9/.test(vt),
    "vuln-scanner.test.ts: scope-changed CVSS assertion must be version-correct (v3.1 → 10.0, v3.0 → 9.9)");
}

// ── 191. SOAR api_call/run_script must read the editor's config.target field ────────
{
  const se = stripComments(read("server/soarEngine.ts"));
  // The visual playbook builder writes the "Endpoint URL" / "Script Path" value into
  // config.target (block_ip/isolate_host were reconciled to read it; api_call/run_script
  // were not, so UI-authored steps failed on arrival). Both executors must fall back to
  // config.target.
  ok(/const url = config\.url \|\| config\.target;/.test(se) &&
     /config\.scriptName \|\| config\.target/.test(se),
    "soarEngine.ts: api_call and run_script must fall back to config.target (the editor's field) so UI-authored steps run");
}

// ── 192. SmartScore recompute must not bump offense.lastUpdated ─────────────────────
{
  const as = stripComments(read("server/alertStitchingEngine.ts"));
  // updateSmartScores is a background rescore; bumping lastUpdated pinned offense
  // freshness so it never aged out of the 5-min rescore window and defeated the 24h
  // correlation-dedup guard. The scorer's write must set riskScore only (no lastUpdated),
  // guarded by an actual-change check.
  ok(/if \(score !== \(offense\.riskScore \?\? -1\)\)/.test(as) &&
     /db\.update\(offenses\)\.set\(\{ riskScore: score \}\)/.test(as),
    "alertStitchingEngine.ts: updateSmartScores must write riskScore only (not lastUpdated) and only when changed, so offense aging/dedup isn't defeated");
}

// ── 193. Boot seeders must hold DISTINCT advisory-lock keys (no needless serialize) ─
{
  const rules = stripComments(read("server/outOfBoxRules.ts"));
  const agent = stripComments(read("server/outOfBoxAgentRules.ts"));
  const pb = stripComments(read("server/outOfBoxPlaybooks.ts"));
  // The three independent boot seeders (correlation rules / agent rules / playbooks)
  // must use distinct pg_advisory_lock keys so they don't serialize against each other
  // at startup. A shared key (the playbook seeder previously reused the agent-rule key)
  // contradicts the "distinct key" invariant and needlessly stalls boot.
  // The key now travels as a bound parameter on a PINNED client (see invariant
  // 30g — a session lock taken through the pool can never be released), so read it
  // from the pg_try_advisory_lock argument array rather than an inline literal.
  const grab = (s: string) => (s.match(/pg_try_advisory_lock\(\$1\) AS ok",\s*\[(\d+)\]/) || [])[1];
  const k1 = grab(rules), k2 = grab(agent), k3 = grab(pb);
  ok(!!k1 && !!k2 && !!k3 && new Set([k1, k2, k3]).size === 3,
    `boot seeders must use distinct advisory-lock keys (rules=${k1}, agentRules=${k2}, playbooks=${k3}); a collision serializes independent seeders at boot`);
}

// ── 194. Entity-sighting confidence is 0-100; UI must not multiply by 100 ───────────
{
  const ep = read("client/src/pages/entity-profiling.tsx");
  // entity_sightings.confidence is a 0-100 integer (schema) and the server writes 0-100;
  // the UI rendered `confidence * 100` → "5000%". It must render the value directly.
  ok(/conf: \{\(s\.confidence \?\? 0\)\.toFixed\(0\)\}%/.test(ep) &&
     !/\(s\.confidence \?\? 0\) \* 100\)\.toFixed/.test(ep),
    "entity-profiling.tsx: sighting confidence is 0-100 and must be rendered directly, not ×100");
}

// ── 195. Attack-path kill-chain panel must use the MITRE tactics the server stores ──
{
  const ap = read("client/src/pages/attack-path.tsx");
  // killChainPhases is persisted as title-cased MITRE tactic names (causalityEngine
  // CATEGORY_TO_TACTIC). The old Lockheed list + lowercase/underscore transform never
  // matched (different taxonomy + case-sensitive includes), leaving the panel always
  // empty. Must compare includes(phase) directly against the MITRE tactic list.
  ok(/"Command and Control"/.test(ap) && /"Lateral Movement"/.test(ap) &&
     /killChainPhases\?\.includes\(phase\)/.test(ap) &&
     !/phase\.toLowerCase\(\)\.replace\(\/ & \/g/.test(ap),
    "attack-path.tsx: kill-chain panel must display+compare the MITRE tactic names the server stores (no Lockheed list / lowercase transform)");
}

// ── 196. API-key rules must map /api/mobile mounts and not over-grant via use:ai ────
{
  const ak = stripComments(read("server/apiKeyService.ts"));
  // mobileRoutes' offense/alert/playbook mutations carry no inline requireScope, so the
  // /api/mobile spellings must be mapped or a coarse-floor key bypasses confinement. And
  // use:ai/manage:ai must NOT sit in the alerts/offenses BASE scopes (that let a use:ai-only
  // key mutate alerts/offenses) — AI_ACTION_RE adds them only for genuine AI sub-actions.
  ok(/\/api\/mobile\/offenses/.test(ak) && /\/api\/mobile\/alerts/.test(ak) && /\/api\/mobile\/playbooks/.test(ak) &&
     /prefixes: \["\/api\/alerts"[^\]]*\], scopes: \["write:alerts"\] \}/.test(ak) &&
     /prefixes: \["\/api\/offenses"[^\]]*\], scopes: \["write:offenses"\] \}/.test(ak) &&
     /AI_ACTION_RE\.test\(p\)\) \{ accepted\.add\("use:ai"\)/.test(ak),
    "apiKeyService.ts: WRITE_PATH_RULES must map /api/mobile offense/alert/playbook mounts and must not list use:ai/manage:ai in the alerts/offenses base scopes");
}

// ── 197. Exfil-volume detector must score bytes, not be a connection-count clone ────
{
  const ue = stripComments(read("server/uebaEngine.ts"));
  // detectUnusualOutboundVolume (Exfiltration/T1048) scored the connection COUNT against
  // outboundConnsPerHour — a byte-for-byte clone of detectConnectionSpike that
  // double-charged risk and missed low-connection/high-volume exfil. It must z-score the
  // data VOLUME against a dedicated outboundBytesPerHour baseline.
  ok(/existing\.baselines\.outboundBytesPerHour = buildBaseline/.test(ue) &&
     /detectUnusualOutboundVolume[\s\S]{0,900}baselines\.outboundBytesPerHour/.test(ue) &&
     /detectUnusualOutboundVolume[\s\S]{0,1100}const scaledVolume = volume \* \(60/.test(ue),
    "uebaEngine.ts: detectUnusualOutboundVolume must z-score outbound byte VOLUME against outboundBytesPerHour, not connection count against outboundConnsPerHour");
}

// ── 198. Purple Team must fetch per-scenario results from the run-detail endpoint ───
{
  const pt = read("client/src/pages/purple-team.tsx");
  // The /runs list endpoint returns summaries without `results`; the per-scenario grid
  // must read from a /runs/:id detail query (and poll runs while the newest run is still
  // running, since a "Run All" 202 leaves activeRun null).
  ok(/api\/purple-team\/runs\/\$\{latestRun!\.id\}/.test(pt) &&
     /runDetail\?\.results \?\? latestRun\?\.results/.test(pt) &&
     /query\.state\.data as \{ runs\?: SimulationRun\[\] \}/.test(pt),
    "purple-team.tsx: per-scenario results must come from the /runs/:id detail query, and the list poll must watch runs[0].status");
}

// ── 199. License activate must return 200 {valid:false} for a rejected key ──────────
{
  const lr = stripComments(read("server/licenseRoutes.ts"));
  // apiRequest throws on any non-2xx, so a 422 made the client's data.valid===false
  // "Invalid key" branch dead code (generic "422:" toast instead). A well-formed but
  // rejected key must be 200 {valid:false}; a malformed request is still 400.
  ok(/if \(!status\.valid\) \{[\s\S]{0,400}return res\.json\(\{ message: "Invalid or expired support key", \.\.\.status \}\)/.test(lr) &&
     !/status\(422\)\.json\(\{ message: "Invalid or expired support key"/.test(lr),
    "licenseRoutes.ts: /license/activate must return 200 {valid:false} for a rejected key (not 422), matching the client's data.valid handling");
  // ExSIEM is GPLv2 and fully functional with no key: the status route must say so
  // rather than implying the deployment is running a purchasable tier.
  ok((lr.match(/edition: "community"/g) || []).length >= 2,
    "licenseRoutes.ts: /license/status must report edition 'community' on BOTH the admin and non-admin branch");
}

// ── 200. Network-baseline empty state must match the server's 404 message ──────────
{
  const nb = read("client/src/pages/network-baseline.tsx");
  // apiJson throws Error(extractMessage) with NO status prefix, so /message.includes("404")/
  // never matched and the friendly empty-state was dead. Must match the server body.
  ok(/message\?\.includes\("No baseline"\)/.test(nb),
    "network-baseline.tsx: empty-state must match the server's 'No baseline' 404 message (apiJson has no status prefix)");
}

// ── 201. SOC leaderboard 'monthly' must query the requested period, not all_time ────
{
  const sg = stripComments(read("server/socGamificationRoutes.ts"));
  // The monthly branch hard-coded periodType='all_time', so "This Month" silently showed
  // all-time standings. It must query safePeriod (with an all_time fallback), like the
  // daily/weekly path — no special-case monthly block.
  ok(/eq\(socAnalystMetrics\.periodType, safePeriod as any\)/.test(sg) &&
     !/if \(safePeriod === "monthly"\)/.test(sg),
    "socGamificationRoutes.ts: leaderboard must query the requested periodType (no monthly→all_time special-case)");
}

// ── 202. Billing usage must return reportsGenerated (tile was permanently 0) ────────
{
  const mr = stripComments(read("server/routes/missingRoutes.ts"));
  ok(/reportsGenerated: reportCount\?\.count \|\| 0/.test(mr) &&
     /\.from\(reports\)/.test(mr),
    "missingRoutes.ts: /billing/usage must return reportsGenerated so the billing tile isn't stuck at 0");
}

// ── 203. Fleet-query batch poll must stop at a terminal rollup status ───────────────
{
  const fq = read("client/src/pages/fleet-query.tsx");
  // activeBatchId is never cleared, so a fixed interval hammered the batch-detail endpoint
  // forever on immutable data. The poll must stop once the batch is terminal.
  ok(/\["completed", "failed", "expired", "partial"\]\.includes\(s\)/.test(fq) &&
     /refetchInterval: \(q\) =>/.test(fq),
    "fleet-query.tsx: batch-detail poll must stop at a terminal rollup status, not poll immutable data forever");
}

// ── 204. API-key write-map must cover productionSiem's /api/siem-only mutation mounts ─
{
  const ak = stripComments(read("server/apiKeyService.ts"));
  // integrations/sla-configs/sigma/suppression-rules/data-fields/ai-*/compliance-reports
  // mount ONLY under /api/siem (productionSiem) with no inline requireScope, so each must
  // be mapped or a coarse-floor key mutates them (e.g. create a connector that exfiltrates
  // notifications) at the /api/siem spelling.
  ok(/\/api\/siem\/integrations/.test(ak) && /\/api\/siem\/sla-configs/.test(ak) &&
     /\/api\/siem\/sigma/.test(ak) && /\/api\/siem\/suppression-rules/.test(ak) &&
     /\/api\/siem\/data-fields/.test(ak) && /\/api\/siem\/ai-task-assignments/.test(ak) &&
     /\/api\/siem\/ai-token-budget/.test(ak) && /\/api\/siem\/compliance-reports/.test(ak),
    "apiKeyService.ts: WRITE_PATH_RULES must map productionSiem's /api/siem-only mutation mounts (integrations/sla/sigma/suppression/data-fields/ai/compliance) so scope confinement holds there");
}

// ── 205. Sigma import must FAIL LOUD on conditions the flat-AND engine can't represent ─
{
  const si = stripComments(read("server/sigmaImporter.ts"));
  // Parenthesized conditions and "1 of … and not 1 of …" resolve to a partial/dead rule in
  // the flat-AND model. The importer must throw (→ recorded in importSigmaRules' errors[])
  // rather than persist an enabled rule that fires wrong or never fires.
  ok(/if \(\/\[\(\)\]\/\.test\(conditionExpr\)\)/.test(si) &&
     /throw new Error\(`Parenthesized Sigma condition not supported/.test(si) &&
     /resolved\.length === 0 && Object\.keys\(selections\)\.length > 0/.test(si),
    "sigmaImporter.ts: parseDetection must throw on parenthesized / resolves-to-nothing conditions (fail-loud into errors[]), not import a wrong/dead enabled rule");
}

// ── 206. IOC list must filter type/threatLevel in SQL, not just client-side ─────────
{
  const st = stripComments(read("server/storage.ts"));
  const rt = stripComments(read("server/routes.ts"));
  // The client sends ?type/?threatLevel and re-filters locally, but its re-filter can only
  // narrow the capped rows it received — matches beyond the 5000/2000 cap were dropped.
  // getIocEntries/searchIocEntries must accept and apply the filters in SQL, and the
  // handler must not serve the unfiltered cache for a filtered request.
  ok(/getIocEntries\(tenantId\?: string, limit = 5000, offset = 0, filters\?/.test(st) &&
     /filters\?\.type\) conds\.push\(eq\(iocEntries\.type/.test(st) &&
     /storage\.getIocEntries\(tenantId, limit, offset, iocFilters\)/.test(rt) &&
     /const isDefaultPage = limit === 5000 && offset === 0 && !iocFilters/.test(rt),
    "IOC list must apply type/threatLevel filters in SQL (before the row cap) and bypass the cache for filtered requests");
}

// ── 207. Offense forensic export must fetch the HTML as a blob, not parse it as JSON ─
{
  const od = read("client/src/pages/offense-detail.tsx");
  // The server streams text/html; apiJson short-circuits non-JSON to null, so the report
  // was discarded and nothing was delivered. Must fetch a blob and open it.
  ok(/export-forensic\?format=html`, \{\s*method: "POST"/.test(od) &&
     /const blob = await res\.blob\(\)/.test(od) &&
     /URL\.createObjectURL\(blob\)/.test(od),
    "offense-detail.tsx: forensic export must fetch the HTML report as a blob (not apiJson JSON, which discards it)");
}

// ── 208. Go parser must not misroute nftables / non-numeric-severity CEF, and must set port ─
{
  const gp = read("go-processor/internal/parser/parser.go");
  // Fidelity vs the TS reference: (a) generic netfilter LOG lines (IN=…DPT=) reach the
  // iptables parser, (b) CEF string severities (High/…) don't get dumped to raw (severity
  // captured as [^|]*), (c) port is extracted for CEF/LEEF/iptables.
  ok(/\\bIN=\\S\+\.\*\\bDPT=/.test(gp) &&
     /\^CEF:\\d\+\\\|\(\[\^\|\]\*\)\\\|\(\[\^\|\]\*\)\\\|\(\[\^\|\]\*\)\\\|\(\[\^\|\]\*\)\\\|\(\[\^\|\]\*\)\\\|\(\[\^\|\]\*\)\\\|\(\.\*\)\$/.test(gp) &&
     /func atoiPort\(s string\) int/.test(gp) &&
     /Port:\s+atoiPort\(kv\["DPT"\]\)/.test(gp),
    "parser.go: must route generic netfilter (IN=…DPT=), accept CEF string severities, and populate Port (atoiPort)");
}

// ── 209. API-key write-map must cover /api/data-export (webhook/HEC exfil channels) ─
{
  const ak = stripComments(read("server/apiKeyService.ts"));
  // dataExportRoutes (/api/data-export/webhooks, /hec/config) are admin-role-gated but carry
  // NO inline requireScope — same outbound-forwarding-with-stored-secrets class as notification
  // connectors. Without a WRITE_PATH_RULES entry, an admin-minted write:logs key slips through
  // the coarse write-floor and can register an attacker-owned webhook that streams every
  // alert/offense/log/ioc/audit event out. The prefix must map to manage:config.
  const rule = /\{ prefixes: \[[^\]]*"\/api\/data-export"[^\]]*\], scopes: \[[^\]]*"manage:config"[^\]]*\] \}/;
  ok(rule.test(ak),
    "apiKeyService.ts: WRITE_PATH_RULES must map /api/data-export to manage:config so a coarse-floor write key can't register event-exfiltration webhooks/HEC forwarders");
}

// ── 210. iptables/UFW verdict mapping must cover REJECT/DENY (blocked) and ALLOW/PERMIT ─
{
  const gp = read("go-processor/internal/parser/parser.go");
  // parseIPTables only recognized BLOCK/DROP→blocked and ACCEPT→allowed, so an iptables
  // "-j REJECT" verdict and UFW's own "[UFW ALLOW]" prefix both fell to action="unknown"
  // (and REJECT to level="info"), under-alerting a blocked firewall event. The verdict
  // detector must include REJECT/DENY (blocked) and ALLOW/PERMIT (allowed); actionFromKV
  // (CEF/LEEF) must likewise map "reject" → blocked so both paths normalize identically.
  ok(/case strings\.Contains\(up, "BLOCK"\)[\s\S]*?strings\.Contains\(up, "REJECT"\)[\s\S]*?strings\.Contains\(up, "DENY"\)/.test(gp) &&
     /case strings\.Contains\(up, "ACCEPT"\)[\s\S]*?strings\.Contains\(up, "ALLOW"\)[\s\S]*?strings\.Contains\(up, "PERMIT"\)/.test(gp) &&
     /strings\.Contains\(act, "reject"\)/.test(gp),
    "parser.go: iptables/UFW verdict mapping must treat REJECT/DENY as blocked and ALLOW/PERMIT as allowed, and actionFromKV must map reject→blocked");
}

// ── 211. Correlation in/not_in count clause must build a real PG array, not a param list ─
{
  // raw read: realtimePipeline.ts contains regex literals that stripComments mangles.
  const rp = read("server/realtimePipeline.ts");
  // Drizzle expands an interpolated JS array as `ANY(($1,$2,$3))` — a row expression,
  // not an array — so `= ANY(${parts})` throws "requires array on right side", the
  // count UPDATE fails, the error is swallowed, and the alert never persists: a silent
  // detection blackout for any first-condition in/not_in rule with threshold > 1. The
  // clause must build ARRAY[...]::text[] (parametrized per element), like contains_any.
  ok(/lower\(\$\{col\}\) = ANY\(ARRAY\[\$\{sql\.join\(parts\.map\(p => sql`\$\{p\}`\), sql`, `\)\}\]::text\[\]\)/.test(rp) &&
     !/= ANY\(\$\{parts\}\)/.test(rp),
    "realtimePipeline.ts: in/not_in count clause must use ANY(ARRAY[...]::text[]), not ANY(${parts}) which Drizzle emits as an invalid row-expression → count query throws → detection blackout");
}

// ── 212. operations-dashboard skeleton must gate on OR of the parallel query loaders ─
{
  const od = read("client/src/pages/operations-dashboard.tsx");
  // summary and health are independent queries feeding always-rendered cards. `&&`
  // dismisses the skeleton when the FASTER resolves, flashing "System Issues Detected"
  // with 0% CPU/uptime until health arrives. Must be `||`.
  ok(/const isLoading = summaryLoading \|\| healthLoading;/.test(od) &&
     !/const isLoading = summaryLoading && healthLoading;/.test(od),
    "operations-dashboard.tsx: isLoading must be summaryLoading || healthLoading (not &&), else the health card false-alarms during cold load");
}

// ── 213. observability AI-budget Progress must clamp usagePercent to 100 ─
{
  const ob = read("client/src/pages/observability.tsx");
  // The server returns an UNCAPPED usagePercent (e.g. "150.0" when over budget), so the
  // bar overflows its track (and NaN if non-numeric). Every sibling Progress here clamps
  // with Math.min(100, …); this one must too.
  ok(/value=\{Math\.min\(100, parseFloat\(data\.budget\.usagePercent\) \|\| 0\)\}/.test(ob),
    "observability.tsx: AI token-budget Progress must clamp with Math.min(100, parseFloat(usagePercent)||0) — server usagePercent is uncapped");
}

// ── 214. dashboard cards must not flash the "environment is secure" empty state during load ─
{
  const db = read("client/src/pages/dashboard.tsx");
  // dashboard-stats query must expose isLoading; a first-fetch `undefined` computes
  // total=0 → "No threats detected / Your environment is secure" under a Live badge.
  // The severity / threat-feed / system-overview cards must gate on a `loading` prop.
  ok(/isLoading: dashboardStatsLoading/.test(db) &&
     /const dashboardStatsPending = dashboardStatsLoading && !dashboardStats/.test(db) &&
     /<SeverityDistributionCard stats=\{dashboardStats\} loading=\{dashboardStatsPending\}/.test(db) &&
     /<LiveThreatFeed stats=\{dashboardStats\} loading=\{dashboardStatsPending\}/.test(db) &&
     /<NetworkStatusCard stats=\{dashboardStats\} loading=\{dashboardStatsPending\}/.test(db),
    "dashboard.tsx: severity/threat-feed/system-overview cards must receive a loading prop (dashboardStatsPending) so the first-fetch window shows a spinner, not a false 'environment is secure' empty state");
  // attackPatterns is a GROUP BY with no inherent order; a bare slice(0,N) shows an
  // ARBITRARY subset as the "top" threat vectors and can omit the largest category.
  // The Threat Radar and Attack Vectors charts must sort by count desc BEFORE slice.
  const sortedSlice = /Object\.entries\(dashboardStats\.attackPatterns\)\s*\n\s*\.sort\(\(a, b\) => \(b\[1\] as number\) - \(a\[1\] as number\)\)\s*\n\s*\.slice\(0, [56]\)/g;
  ok((db.match(sortedSlice) || []).length >= 2,
    "dashboard.tsx: Threat Radar + Attack Vectors sort attackPatterns by count desc before slicing (real top-N, not an arbitrary subset)");
  ok(!/Object\.entries\(dashboardStats\.attackPatterns\)\.slice\(0, [56]\)/.test(db),
    "…and neither takes a bare unsorted slice");
  const rt = stripComments(read("server/routes.ts"));
  ok(/GROUP BY COALESCE\(category,'Unknown'\)\s*\n\s*ORDER BY n DESC/.test(rt),
    "routes.ts: the attackPatterns category rollup is ORDER BY n DESC, so every top-N consumer gets the real top N");
}

// ── 215. SOAR onSuccess must honor the builder's "stop" token as a halt (== "end") ─
{
  const se = stripComments(read("server/soarEngine.ts"));
  // The visual builder's "On Success" dropdown only emits continue|stop|skip_next.
  // The engine's success-path handler checked only "end", so a builder-authored
  // "stop" (the analyst's halt token) matched no branch and fell through to
  // "continue" — running the destructive block_ip/isolate_host steps the operator
  // meant to gate off. onSuccess "stop" must halt (finalStatus completed), mirroring
  // the failure path where onFailure "stop" already halts.
  ok(/if \(onSuccess === "end" \|\| onSuccess === "stop"\)/.test(se),
    "soarEngine.ts: onSuccess must treat the builder-emitted \"stop\" token as a halt (synonym for \"end\"), or a triage step set to stop before destructive actions is ignored");
}

// ── 216. UEBA failedAuthRate baseline must be per-HOUR (match detectBruteForce's window) ─
{
  // raw read: uebaEngine.ts has regex literals that stripComments mangles.
  const ue = read("server/uebaEngine.ts");
  // detectBruteForce z-scores the 10-min cycle failure rate against this baseline.
  // A per-DAY baseline averages a burst into a full day → tiny low-variance mean →
  // the "selective, only-when-extreme" tier bump fired unconditionally, turning every
  // 10-failure "medium" into a "high" (spurious alert + BLADE offense). Must bucket
  // per hour (like errorRate) so the baseline scale matches the observation.
  ok(/const failedByHour = new Map<number, \{ failed: number; total: number \}>\(\)/.test(ue) &&
     /existing\.baselines\.failedAuthRate = buildBaseline\(hourlyFailRates\)/.test(ue) &&
     !/const failedByDay = new Map/.test(ue),
    "uebaEngine.ts: failedAuthRate baseline must be per-HOUR (not per-day) so detectBruteForce's cycle-rate z-score is on a comparable scale and the tier bump stays selective");
}

// ── 217. UEBA dnsQueriesPerHour baseline population must match detectAbnormalDNS's numerator ─
{
  const ue = read("server/uebaEngine.ts");
  // The volume-spike numerator counts category/protocol==="dns" OR a dns/nxdomain
  // message match; the baseline must count the SAME population or the observed count
  // is persistently a multiple of the baseline mean → sustained z inflation → false
  // dns_volume_spike (T1071.004). The baseline builder must include the message match.
  ok(/const dnsLogs = epLogs\.filter\(l => l\.category === "dns" \|\| l\.protocol === "dns" \|\| \/\\bdns\\b\|nxdomain\/i\.test\(l\.message \|\| ""\)\)/.test(ue),
    "uebaEngine.ts: dnsQueriesPerHour baseline must use the same predicate (incl. dns/nxdomain message match) as detectAbnormalDNS's numerator, or the volume-spike z inflates and false-fires");
}

// ── 218. User-added offense artifacts must be stamped with tenantId at creation ─
{
  const rt = read("server/routes.ts");
  const st = read("server/storage.ts");
  // POST /api/offense-artifacts omitted tenantId → NULL-tenant rows the tenant-scoped
  // delete/list queries never match: the artifact was undeletable (DELETE no-op'd but
  // still decremented artifact_count → drift) and invisible in tenant views. Stamp the
  // tenant at creation, and gate the count decrement on an actual row removal.
  ok(/tenantId: \(offense as any\)\.tenantId \?\? callerTenantId/.test(rt) &&
     /or\(eq\(offenseArtifacts\.tenantId, tenantId\), isNull\(offenseArtifacts\.tenantId\)\)/.test(st) &&
     /const removed = \(del\?\.rowCount \?\? del\?\.count \?\? 0\) > 0/.test(st),
    "offense artifacts: POST must stamp tenantId, and deleteOffenseArtifact must match NULL-tenant rows + only decrement artifact_count when a row was actually removed");
}

// ── 219. MITRE coverage uncoveredTechniques must select the columns it labels with ─
{
  const ps = read("server/routes/productionSiem.ts");
  // The /mitre/coverage select fetched only id+tacticIds but the uncovered list mapped
  // t.name (never selected) and t.tactics (not a column) → every entry serialized with
  // name/tactics = undefined. Select name+tacticNames and map from the real columns.
  ok(/name: mitreAttackTechniques\.name,[\s\S]*?tacticNames: mitreAttackTechniques\.tacticNames,/.test(ps) &&
     /map\(\(t: any\) => \(\{ techniqueId: t\.id, name: t\.name, tactics: t\.tacticNames \}\)\)/.test(ps),
    "productionSiem.ts: /mitre/coverage must select name+tacticNames and label uncoveredTechniques from those real columns (not the unselected t.name / nonexistent t.tactics)");
}

// ── 220. Saved-search cron parser must handle the hour-interval preset (N */H * * *) ─
{
  const ss = read("server/savedSearches.ts");
  // The app's own "Every 6 hours" schedule preset emits "0 */6 * * *". parseCronMinutes
  // handled */N only in the MINUTE field, so an interval on the HOUR field fell through
  // to null and the scheduler skipped the (enabled) search forever. It must parse a
  // fixed-minute + */H hour into H*60 minutes.
  ok(/const everyH = hour\.match\(\/\^\\\*\\\/\(\\d\+\)\$\/\)/.test(ss) &&
     /\/\^\\d\+\$\/\.test\(minute\) && everyH && dom === "\*" && month === "\*" && dow === "\*"/.test(ss) &&
     /return parseInt\(everyH\[1\], 10\) \* 60/.test(ss),
    "savedSearches.ts: parseCronMinutes must handle an hour-interval cron (N */H * * *, e.g. the 'Every 6 hours' preset '0 */6 * * *') → H*60 min, else that enabled saved search never runs");
}

// ── 221. Ingest-node heartbeat epsCurrent must be a per-second RATE, not the window sum ─
{
  const inf = read("server/ingestForwarder.ts");
  // currentEpsCounter accumulates the raw event count over the ~30s heartbeat window
  // (longer if heartbeats fail). Sending it verbatim as epsCurrent reported a 30s total
  // as a per-SECOND rate → the manager's fleet "Total EPS" (SUM(eps_current)) was ~30×
  // inflated. It must divide by the real elapsed seconds since the last counter reset.
  ok(/epsCurrent: Math\.round\(currentEpsCounter \/ Math\.max\(1, \(Date\.now\(\) - lastEpsResetAt\) \/ 1000\)\)/.test(inf) &&
     /lastEpsResetAt = Date\.now\(\)/.test(inf),
    "ingestForwarder.ts: heartbeat epsCurrent must be normalized to a per-second rate (counter / elapsed seconds), not the raw ~30s window sum, or fleet Total EPS is ~30x inflated");
}

// ── 222. parseAzureLog must pass obj.level INTO normalizeLevel, not use it as a gate ─
{
  // raw read: logParsers.ts has regex literals that stripComments mangles.
  const lp = read("server/logParsers.ts");
  // Precedence bug: `normalizeLevel(obj.level || a === b ? "warn" : "info")` parsed
  // obj.level as a truthiness gate, so normalizeLevel only ever saw "warn"/"info" and
  // every Azure event (which always carries a level string) collapsed to "warn" — a
  // Critical delete downgraded out of the HIGH lane. obj.level must flow INTO
  // normalizeLevel, with the result-based value parenthesized as the fallback.
  // The failure test moved into _azureFailed() because resultType is NOT always the
  // word "Failure" — Azure writes a numeric error code string for sign-in-shaped
  // records ("0" success, "50126" bad password). What this invariant protects is
  // unchanged: obj.level is passed INTO normalizeLevel, not used as a truthiness gate.
  ok(/normalizeLevel\(obj\.level \|\| \(_azureFailed\(obj\) \? "warn" : "info"\)\)/.test(lp)
     && /function _azureFailed\(obj: any\): boolean/.test(lp),
    "logParsers.ts parseAzureLog: obj.level must be passed into normalizeLevel (parenthesized fallback), not used as a truthiness gate that collapses every Azure severity to warn");
}

// ── 223. parseAWSELB must read elb_status_code from [8] and the request from the quote ─
{
  const lp = read("server/logParsers.ts");
  // ALB layout: [7] is response_processing_time (a float), [8] is elb_status_code,
  // [11] is sent_bytes, [12..] is the quoted "METHOD url proto". Reading status from
  // [7] (→parseInt 0 →200) and request from [11] mis-labeled every 4xx/5xx as
  // info/allow and produced a garbage method/URL. Status must come from [8]; the
  // request from the quoted uppercase-method field.
  ok(/const status = parseInt\(fields\[8\]\) \|\| 200/.test(lp) &&
     /const request = line\.match\(\/"\(\[A-Z\]\+\\s\+\[\^"\]\*\)"\/\)\?\.\[1\] \|\| ""/.test(lp),
    "logParsers.ts parseAWSELB: status must be elb_status_code (fields[8]) and request the quoted METHOD-url field, not response_processing_time (fields[7]) / sent_bytes (fields[11])");
}

// ── 224. The "Phishing Link Clicked" rule must not gate on the inert category "phishing" ─
{
  const ob = read("server/outOfBoxRules.ts");
  // No parser emits category "phishing" (web/proxy→"web"/"proxy", email→"email"),
  // and correlation conditions are AND-ed with no message fallback, so an
  // `equals category "phishing"` condition made the rule un-fireable. It must be gone.
  ok(!/operator: "equals", value: "phishing"/.test(ob),
    "outOfBoxRules.ts: the Phishing-Link-Clicked rule must not gate on category 'phishing' (no parser emits it → rule is inert)");
}

// ── 225. roles.tsx Users tab must label the full role set, not collapse to Analyst ─
{
  const rl = read("client/src/pages/roles.tsx");
  // The badge mapped anything != 'admin' to "Analyst", so viewer/content_developer/
  // superadmin all showed as "Analyst" on the access-audit page. Mirror users.tsx.
  ok(/\(user as any\)\.role === 'superadmin' \? 'Super Admin'/.test(rl) &&
     /\(user as any\)\.role === 'content_developer' \? 'Content Dev'/.test(rl) &&
     /\(user as any\)\.role === 'viewer' \? 'Viewer'/.test(rl),
    "roles.tsx: the Users-tab role badge must label superadmin/content_developer/viewer distinctly, not collapse every non-admin role to 'Analyst'");
}

// ── 226. Retention-policy create must honor a target tenantId ONLY for a superadmin ─
{
  const rt = read("server/routes.ts");
  // The per-tenant "Quick Assign" now sends the target tenantId. The server must
  // scope the policy to it only when the caller is a superadmin; a per-tenant admin
  // must be pinned to their own context tenant (no cross-tenant policy injection).
  ok(/const \{ retentionDays, tenantId: bodyTenantId, \.\.\.rest \} = req\.body/.test(rt) &&
     /bodyTenantId && \(req as any\)\.isSuperAdmin \? String\(bodyTenantId\) : tenantId/.test(rt),
    "routes.ts POST /api/retention-policies: an explicit body tenantId must be honored only for a superadmin (else the requester's own context tenant), preventing cross-tenant policy assignment");
}

// ── 227. SOAR create_ticket must honor the authored priority/body aliases ─
{
  const se = read("server/soarEngine.ts");
  // All 46 out-of-box create_ticket steps author `priority` + `body` (0 use
  // severity/description). The executor read only severity/description, so a P1
  // step (priority:"critical") persisted at the clamped default "high" with a
  // generic description — under-ranking critical offenses and dropping forensic
  // body. Accept the aliases (same drift class as target / subject/template).
  ok(/const sevSource = config\.severity \?\? config\.priority/.test(se) &&
     /config\.description \|\| config\.body \|\|/.test(se) &&
     /config\.durationSeconds \|\| config\.seconds \|\| 30/.test(se) &&
     /config\.channelType \|\| config\.channel \|\| "webhook"/.test(se),
    "soarEngine.ts: create_ticket must honor priority/body (and wait `seconds`, send_notification `channel`) authoring aliases, or seeded P1 tickets persist at 'high' with a generic description");
}

// ── 228. Ori GPU cost cap must be live, and only running instances billed ─
{
  const or = read("server/oriService.ts");
  // currentMonthlySpend is a dead column (set to 0, never incremented), so the
  // deploy guard was always 0>=limit → cap never fired. It must compute live spend.
  // calculateUptimeHours billed anything != "stopped", so paused/pending instances
  // accrued unbounded wall-clock cost; it must bill running-only and clamp to the
  // current calendar month.
  ok(/const \{ currentMonth \} = await this\.getCostSummary\(tenantId\)/.test(or) &&
     /if \(currentMonth >= config\.monthlyCostLimit\)/.test(or) &&
     /if \(status !== "running"\) return 0/.test(or) &&
     /Date\.UTC\(now\.getUTCFullYear\(\), now\.getUTCMonth\(\), 1\)/.test(or),
    "oriService.ts: the GPU monthly cost cap must gate on live current-month spend (not the dead currentMonthlySpend column), and calculateUptimeHours must bill running-only within the current calendar month");
}

// ── 229. Agent telemetry ingest must honor enqueue()'s drop return, not report accepted ─
{
  const rt = read("server/routes.ts");
  // enqueue() returns false when the lane is saturated and the spool is off (default) —
  // the event is DROPPED. The agent-telemetry path counted `accepted++` unconditionally,
  // so dropped compliance/FIM/SCA evidence was reported as persisted (201) and the agent
  // never retried — silent loss. It must branch on the boolean like the HTTP/gated paths.
  ok(/if \(batchLogWriter\.enqueue\(\{[\s\S]{0,400}?\} as any\)\) \{\s*accepted\+\+;\s*\} else \{\s*dropped\+\+;/.test(rt),
    "routes.ts POST /api/agents/logs: telemetry enqueue must honor the false (dropped) return — count dropped, not accepted — or silently-dropped compliance/FIM evidence is reported persisted and never retried");
}

// ── 230. batchLogWriter flush must not double-count eventsReceived for /ingest source types ─
{
  const bw = read("server/batchLogWriter.ts");
  // The /api/siem/log-sources/:id/ingest endpoint counts eventsReceived per-source at
  // ingest and tags entries with sourceAgentType = the exact sourceType. The flush only
  // excluded webhook/cloud_api, so beats/kafka/file_watch/agent ingesting via that
  // endpoint were counted a SECOND time (and fanned across siblings). Self-counted KEYS
  // must be liveness-only at flush, while the fan-out keys (direct_api/syslog) keep the
  // per-sourceType ENDPOINT_COUNTED split (so direct_api's legitimate agent count survives).
  ok(/const SELF_COUNTED_KEYS = new Set\(\["webhook", "cloud_api", "agent", "kafka", "beats", "file_watch"\]\)/.test(bw) &&
     /const selfCounted = SELF_COUNTED_KEYS\.has\(agentType\)/.test(bw) &&
     /const counted = selfCounted \? \[\] : sourceTypes\.filter\(\(t\) => !ENDPOINT_COUNTED\.has\(t\)\)/.test(bw),
    "batchLogWriter.ts: flush must treat concrete /ingest sourceType KEYS (webhook/cloud_api/agent/kafka/beats/file_watch) as self-counted (liveness-only) to avoid double-counting eventsReceived, while keeping the per-sourceType split for direct_api/syslog");
}

// ── 231. Federated alert search must query the real `title` column, not `name` ─
{
  const fs = read("server/federatedSearch.ts");
  // The alerts table has title/description, NOT name. `name ILIKE` raised Postgres
  // 42703, swallowed by the function-level try/catch → federated ALERT search
  // silently returned zero results for every query. Must filter on `title`.
  ok(/from\(alerts\)[\s\S]{0,700}?sql`title ILIKE/.test(fs) &&
     !/sql`name ILIKE/.test(fs),
    "federatedSearch.ts: the alerts branch must filter on the real `title` column (not the non-existent `name`, which 42703s and silently returns zero results)");
}

// ── 232. IPFIX enterprise element id must NOT be masked into the IANA key space ─
{
  const nc = read("server/netflowCollector.ts");
  // Masking 0x8000|id → id folded a vendor-private enterprise element into the IANA
  // namespace, so one whose 15-bit id overlaps a standard id the record mapper reads
  // (0x800C → 12 = destinationIPv4Address) overwrote that field with vendor data. The
  // enterprise high bit must be preserved (type pushed verbatim) so those fields stay
  // out of the mapper's read set while still reserving their stride width.
  ok(/fields\.push\(\{ type: fType, length: fLen \}\)/.test(nc) &&
     !/type: isEnterprise \? \(fType & 0x7fff\) : fType/.test(nc),
    "netflowCollector.ts: IPFIX enterprise fields must keep the high bit (type pushed verbatim), not be masked into the IANA id space where they overwrite standard flow fields (e.g. dstIp)");
}

// ── 233. Fleet node ping must require superadmin, not a tenant-scoped admin ─
{
  const fr = read("server/fleetRoutes.ts");
  // cluster_nodes is cross-tenant provider infrastructure (no per-tenant column) and
  // every sibling fleet route uses requireSuperAdmin, as the file header mandates. The
  // ping route used an inline ["admin","superadmin"].includes check, letting a
  // tenant-scoped admin poll/act on arbitrary nodes and read their metrics. It must
  // use the requireSuperAdmin middleware, and the inline admin bypass must be gone.
  ok(/app\.post\("\/api\/fleet\/nodes\/:nodeId\/ping", isAuthenticated, requireSuperAdmin,/.test(fr) &&
     !/\["admin", "superadmin"\]\.includes\(userRole\)/.test(fr),
    "fleetRoutes.ts: POST /nodes/:nodeId/ping must gate on requireSuperAdmin (cross-tenant fleet infra), not an inline admin check that admits a tenant-scoped admin");
}

// ── 234. Firewall-over-syslog must delegate to parseIPTables, not be shadowed by syslog3164 ─
{
  const gp = read("go-processor/internal/parser/parser.go");
  // Kernel UFW/iptables logs forwarded over syslog carry an RFC3164 <PRI>+header
  // envelope, so they match reSys3164 BEFORE reIPTables in Parse()'s dispatch and were
  // parsed as opaque syslog — dropping SRC/DST/DPT/PROTO/action and deriving level from
  // the PRI (a blocked event mislabeled info). parseSyslog3164 must delegate to
  // parseIPTables when the payload carries the netfilter signature.
  ok(/if len\(m\) > 5 && reIPTables\.MatchString\(m\[5\]\) \{[\s\S]{0,120}?parseIPTables\(line\)/.test(gp),
    "parser.go: parseSyslog3164 must delegate a netfilter-signature payload to parseIPTables, or firewall-over-syslog lines lose all firewall fields and are mis-leveled");
}

// ── 235. Out-of-box cloud/k8s rules must gate on parser-emitted source tokens, not dead ones ─
{
  const ob = read("server/outOfBoxRules.ts");
  // 27 rules AND-ed a `source contains "<VendorToken>"` guard whose value no parser
  // emits (CloudTrail/AzureAD/GCP/Kubernetes), so the whole rule was inert (e.g. AWS
  // root-console-login never alerted). Parsers emit source = eventSource
  // (…amazonaws.com) / serviceName (…googleapis.com) / kube-apiserver|k8s-audit. The
  // dead tokens must be gone; the AWS/GCP real ones present.
  //
  // AAD-AUDIT rules are the exception: source="azure-ad" is emitted ONLY by the
  // sign-in parser (parseAzureADSignIn), while AAD *audit* events (role adds, OAuth
  // consent, conditional-access) go through parseAzureLog → source=resourceId
  // (`/tenants/.../Microsoft.aadiam`, no "azure-ad"). So a `source contains "azure-ad"`
  // guard on an audit rule is ALSO inert. Round 356 re-gated the OAuth-consent /
  // CA-policy audit rules on `category contains "AuditLogs"`; Round 395 completed the
  // set by re-gating the "Azure Global Administrator Role Assigned" audit rule the same
  // way (its azure-ad guard was the last one, now correctly gone). Azure real-token
  // coverage is therefore asserted by the category-"AuditLogs" family below (§579), not
  // by an azure-ad presence proxy here.
  const dead = /operator: "contains", value: "(CloudTrail|AzureAD|GCP|Kubernetes)"/.test(ob);
  ok(!dead &&
     /operator: "contains", value: "amazonaws\.com"/.test(ob) &&
     /operator: "contains", value: "googleapis\.com"/.test(ob) &&
     // No AAD-audit rule may resurrect the inert `source contains "azure-ad"` guard.
     !/operator: "contains", value: "azure-ad"/.test(ob),
    "outOfBoxRules.ts: cloud rule source guards must use parser-emitted tokens (amazonaws.com/googleapis.com; k8s guard dropped), not the dead CloudTrail/AzureAD/GCP/Kubernetes values or the inert AAD-audit `azure-ad` guard that make the rules never fire");
}

// ── 236. CrowdStrike Falcon severity must use the numeric value, not a truthiness gate ─
{
  const lp = read("server/logParsers.ts");
  // Same operator-precedence class as the Azure fix: Number(ev.Severity || name==="…" ? 4 : …)
  // used ev.Severity only as a gate, pinning sev=4 → level "error" for every detection that
  // carries a numeric Severity (i.e. all of them), routing Low/Informational into the HIGH
  // lane. Number(ev.Severity) must be the value, with the name-mapping parenthesized as fallback.
  ok(/const sev = Number\(ev\.Severity\) \|\| \(ev\.SeverityName === "Critical" \? 4 :/.test(lp),
    "logParsers.ts parseCrowdStrikeFalconJson: sev must be Number(ev.Severity) with the SeverityName mapping as a parenthesized fallback — not a truthiness gate that pins every detection to sev=4/error");
}

// ── 237. Self-rescheduling leader singletons must not re-arm after stop (split-brain) ─
{
  const ac = read("server/attackChainPredictor.ts");
  const bl = read("server/breachLikelihoodEngine.ts");
  // These two setTimeout-self-rescheduling cluster singletons re-armed a fresh timer
  // at the END of their async cycle. A leader demotion landing mid-cycle ran stop()
  // (a no-op clearTimeout on the already-fired timer), then the running cycle re-armed
  // AFTER stop — a demoted ex-leader kept writing shared attack_chains / pushing breach
  // WS broadcasts forever, racing the real leader with no self-heal. Both must carry the
  // stop-flag guard before re-arm (as fleetMonitor/ingestQueueDrain/stagingFlusher do).
  ok(/let analyzerStopped = false/.test(ac) && /if \(analyzerStopped\) return;/.test(ac) &&
     /analyzerStopped = true/.test(ac) &&
     /let schedulerStopped = false/.test(bl) && /if \(schedulerStopped\) return;/.test(bl) &&
     /schedulerStopped = true/.test(bl),
    "attackChainPredictor.ts / breachLikelihoodEngine.ts: the self-rescheduling cycle must guard the re-arm with a stop-flag so a demoted ex-leader doesn't keep running (split-brain)");
}

// ── 238. Alert-stitching offense creation must enqueue the AI incident narrative ─
{
  const as = read("server/alertStitchingEngine.ts");
  // Every other offense creator (REST, threat-loop, correlation, AI-batch, BLADE)
  // enqueues the AI narrative for high/critical offenses, but the stitching engine —
  // the PRIMARY automated offense generator — omitted it, so auto-stitched high/
  // critical offenses had a permanently empty "AI Incident Narrative". Its new-offense
  // branch must enqueue the narrative under the same severity guard as causality.
  ok(/const \{ enqueueNarrativeGeneration \} = await import\("\.\/incidentNarrativeEngine"\)/.test(as) &&
     /enqueueNarrativeGeneration\(offense\.id, alert\.tenantId \|\| ""\)/.test(as),
    "alertStitchingEngine.ts: the new-offense branch must enqueueNarrativeGeneration for high/critical offenses, matching every other offense creator");
}

// ── 239. F5 AFM & Rapid7 Nexpose parsers must pass severity's VALUE into mapSeverity ─
{
  const lp = read("server/logParsers.ts");
  // Same operator-precedence class as parseAzureLog/parseCrowdStrikeFalconJson:
  // mapSeverity(obj.severity || cond ? a : b) used obj.severity only as a gate, so
  // every F5-AFM event collapsed to "high"→warn and every Nexpose event with a
  // severity string was forced to "error"/HIGH lane. Both must parenthesize the
  // fallback so obj.severity's value flows into mapSeverity.
  ok(/mapSeverity\(obj\.severity \|\| \(obj\.action === "drop" \? "high" : "info"\)\)/.test(lp) &&
     /mapSeverity\(obj\.severity \|\| \(obj\.risk_score >= 9 \? "error" :/.test(lp) &&
     !/mapSeverity\(obj\.severity \|\| obj\.action === "drop" \? "high" : "info"\)/.test(lp),
    "logParsers.ts: parseF5AFMB205Json and parseRapid7NexposeJson must pass obj.severity's value into mapSeverity (parenthesized fallback), not use it as a truthiness gate");
}

// ── 240. /siem/sla-metrics must compute compliance from timestamps, not dead columns ─
{
  const ps = read("server/routes/productionSiem.ts");
  // slaResponseMet/slaResolutionMet are declared in the schema but NEVER written by any
  // code path, so reading them made the SLA dashboard report 0% compliant / 100%
  // breached for every tenant. Compliance must be derived from acknowledgedAt/resolvedAt
  // vs createdAt against per-severity thresholds, and breached must be genuinely-overdue.
  // Now computed via a SQL GROUP BY aggregation (no 10k row truncation) that still derives
  // compliance from the ack/resolve TIMESTAMPS vs createdAt, not the dead boolean columns.
  ok(/EXTRACT\(EPOCH FROM \(\$\{alerts\.acknowledgedAt\} - \$\{alerts\.createdAt\}\)\)/.test(ps) &&
     /EXTRACT\(EPOCH FROM \(\$\{alerts\.resolvedAt\} - \$\{alerts\.createdAt\}\)\)/.test(ps) &&
     /metrics\.breached = totalBreached/.test(ps) &&
     !/if \(alert\.slaResponseMet\) ackMet\+\+/.test(ps),
    "productionSiem.ts /siem/sla-metrics: SLA compliance must be computed from ack/resolve timestamps (not the never-written slaResponseMet/slaResolutionMet columns, which always yielded 0% compliant / 100% breached)");
}

// ── 241. network-hierarchy asset form must write the schema status vocabulary ─
{
  const nh = read("client/src/pages/network-hierarchy.tsx");
  // The page's getStatusColor + "Online Assets" count/filter key on the schema set
  // (active/inactive/maintenance/decommissioned). The form wrote online/offline/unknown,
  // so a saved asset was never counted as active or colored. Form must emit the schema set.
  ok(/<SelectItem value="active">/.test(nh) && /<SelectItem value="decommissioned">/.test(nh) &&
     /status: asset\?\.status \|\| "active"/.test(nh) &&
     !/<SelectItem value="online">/.test(nh),
    "network-hierarchy.tsx: the asset status form must write the schema vocabulary (active/inactive/maintenance/decommissioned), not online/offline/unknown that the page can't read");
}

// ── 242. DashboardWidget data query key must include the config fields the URL uses ─
{
  const dw = read("client/src/components/DashboardWidget.tsx");
  // The queryFn builds the URL from configuration.limit/severity/timeRange, so those
  // must be in the key — else editing a widget's config serves the previous filter's
  // cached data (same widget.id key) for up to the 5-min default staleTime.
  // Pinned on the PROPERTY names rather than one exact spelling of the config
  // expression, so aliasing `widget.configuration` to a local is fine but dropping
  // a field from the key is not.
  const dwKey = (dw.match(/queryKey: \[`\/api\/dashboard-data\/[^\n]*\n/) || [""])[0];
  ok(/refreshKey\]/.test(dwKey) &&
     /\blimit\b/.test(dwKey) && /\bseverity\b/.test(dwKey) && /\btimeRange\b/.test(dwKey),
    "DashboardWidget.tsx: the data query key must include configuration.limit/severity/timeRange (the fields the request URL uses), or an edited widget shows stale data");
  // The Recent-Alerts widget and the MITRE-tactic heatmap both consume /api/offenses,
  // whose items carry `title` (not `name`). Reading `.name` was always undefined —
  // the alert headline fell back to the verbose description, and the tactic keyword
  // match missed every keyword living in the title. Must read `title`.
  ok(/alert\.title \|\| alert\.name \|\| alert\.description/.test(dw),
    "DashboardWidget RecentAlertsWidget: headline prefers offense `title` (not the always-undefined `name`)");
  ok(/\$\{o\.category \|\| ""\} \$\{o\.description \|\| ""\} \$\{o\.title \|\| ""\}/.test(dw),
    "DashboardWidget MITRE tactic match: reads offense `title` (not `name`), so title keywords are counted");
}

// ── 243. detectUnusualCredentialUse must score against a per-HOUR distinct-IP baseline ─
{
  const ue = read("server/uebaEngine.ts");
  // The detector observes distinct auth source IPs over the 10-min analysis window but
  // scored them against a per-DAY baseline (~144× the observation's time base), so it
  // needed 8-15+ distinct IPs in one window before firing — a systematic false negative
  // on credential-abuse bursts (T1078). It must build and read distinctIpsPerHour.
  ok(/existing\.baselines\.distinctIpsPerHour = buildBaseline/.test(ue) &&
     /const baseline = profile\?\.baselines\.distinctIpsPerHour/.test(ue) &&
     !/const baseline = profile\?\.baselines\.distinctIpsPerDay/.test(ue),
    "uebaEngine.ts detectUnusualCredentialUse: must score the per-window distinct-IP observation against a per-HOUR baseline (distinctIpsPerHour), not the per-DAY one that requires ~144x the count to fire");
}

// ── 244. Anthropic inference branches must pass temperature (not silently drop it) ─
{
  const mp = read("server/aiModelProvider.ts");
  // The Anthropic messages.create calls omitted temperature, so a caller's explicit low
  // value (BLADE triage 0.1, tuning 0, narratives 0.2) was dropped and the API defaulted
  // to 1.0 — running deterministic JSON tasks hot on Anthropic-model tenants (the OpenAI
  // branch passes it). Both Anthropic branches must pass temperature.
  // Now routed through clampTemperature(..., "anthropic") (Round 185) — still passes the
  // caller's temperature, additionally clamped to Anthropic's [0,1] so an OpenAI-range
  // value (e.g. 1.5) doesn't 400. Both Anthropic branches must pass a (clamped) temperature.
  const anthropicTempCount = (mp.match(/temperature: clampTemperature\(options\?\.temperature \?\? config\.temperature, "anthropic"\)/g) || []).length
    + (mp.match(/temperature: clampTemperature\(options\?\.temperature \?\? model\.temperature \?\? 0\.3, "anthropic"\)/g) || []).length;
  ok(anthropicTempCount >= 2,
    "aiModelProvider.ts: both Anthropic messages.create branches (invokeOnce + chatWithModel) must pass temperature, or the caller's determinism is dropped and Anthropic defaults to 1.0");
}

// ── 245. Go dispatch: web-log before iptables; normalizeLevel covers alert/panic/emergency ─
{
  const gp = read("go-processor/internal/parser/parser.go");
  // reIPTables matches the bare words "iptables"/"nftables" anywhere, so a web access
  // log whose request path contains them was misrouted to the firewall parser (client
  // IP/user/status dropped). reWebLog is strongly anchored, so it must be dispatched
  // FIRST. And normalizeLevel dropped alert/panic/emergency to info; they must map to error.
  ok(/reWebLog\.MatchString\(line\)[\s\S]{0,120}?parseWebLog\(line\)[\s\S]{0,120}?reIPTables\.MatchString\(line\)/.test(gp) &&
     /case "error", "err", "critical", "crit", "fatal", "emerg", "emergency", "alert", "panic":/.test(gp),
    "parser.go: reWebLog must be dispatched before reIPTables (bare-word over-match shadows web logs), and normalizeLevel must map alert/panic/emergency → error");
}

// ── 246. Integration test must find per-provider URL keys; PATCH must merge config ─
{
  const ps = read("server/routes/productionSiem.ts");
  // (a) The connector Test read only baseUrl/url/endpoint/host, so webhook-based
  // providers (slack/teams→webhookUrl, servicenow→instanceUrl, splunk→hecUrl,
  // elastic→elasticsearchUrl) failed the test, were flagged 'error', and — Test being
  // the only configuring→active promotion — never received an alert. (b) The connector
  // PATCH full-replaced the config jsonb, and the edit form sends config:{} on a
  // name-only change, wiping stored webhookUrl/apiKey/etc. Test must check the provider
  // URL keys; PATCH must MERGE config onto the existing row.
  // webhookUrl / apiEndpoint are bearer secrets encrypted at rest, so the Test read now
  // wraps them in decryptWebhookEndpoint (dual-read) — the per-provider key resolution is
  // unchanged otherwise.
  ok(/const testUrl = decryptWebhookEndpoint\(config\.webhookUrl\) \|\| config\.instanceUrl \|\| config\.hecUrl \|\| config\.elasticsearchUrl/.test(ps) &&
     /patchData\.config = \{ \.\.\.\(existing\.config as Record<string, unknown> \?\? \{\}\), \.\.\.\(validation\.data\.config as Record<string, unknown>\) \}/.test(ps),
    "productionSiem.ts: integration Test must resolve the per-provider URL keys (webhookUrl/instanceUrl/hecUrl/elasticsearchUrl) so webhook connectors can activate, and PATCH must MERGE the config jsonb (not full-replace, which wipes credentials on a name-only edit)");
}

// ── 247. SOAR cooldown throttle must count completed_with_errors (+ failed/cancelled) ─
{
  const se = stripComments(read("server/soarEngine.ts"));
  // The auto-trigger cooldown re-check (MAX(created_at) … WHERE status IN (…)) is the
  // anti-storm throttle. Round 126 added the `completed_with_errors` terminal status
  // for partial-failure runs; if the cooldown IN-list omits it, a partial run (a
  // step failed but onFailure:continue still fired block_ip/isolate_host) becomes
  // invisible to the throttle and the playbook re-fires on every alert for the rest
  // of the window (action storm). Require the cooldown query to count it.
  ok(/last_exec[\s\S]{0,220}status IN \([^)]*'completed_with_errors'[^)]*\)/.test(se) &&
     !/status IN \('running', 'completed'\)\s*\n?\s*`\s*\)?;?\s*\n\s*const lastExec/.test(se),
    "soarEngine.ts: the cooldown MAX(created_at) query must include 'completed_with_errors' (and failed/cancelled) in its status filter, else a partial-failure run defeats the anti-storm cooldown throttle");
}

// ── 248. Auto-created offenses that enqueue a narrative must set a non-null author ─
{
  const as = stripComments(read("server/alertStitchingEngine.ts"));
  const rp = stripComments(read("server/realtimePipeline.ts"));
  // The incident-narrative engine early-returns when authorId (createdBy ?? assignedTo)
  // is null — offense_notes.author_id is NOT NULL. So any offense creator that calls
  // enqueueNarrativeGeneration is INERT unless it also sets createdBy. Two automated
  // creators build their insert row inline and previously omitted it: the alert-
  // stitching engine (the PRIMARY auto-offense generator) and the realtimePipeline
  // AI-batch path (saveAIInsights). Both must attribute the offense to "system" so the
  // enqueued narrative actually generates, matching the correlation-engine + BLADE paths.
  ok(/source: "alert_stitching"[\s\S]{0,400}createdBy: "system"/.test(as),
    "alertStitchingEngine.ts: the auto-stitched offense insert must set createdBy so its enqueueNarrativeGeneration is not inert (narrative engine skips null-author offenses)");
  ok(/source: `ai\/\$\{modelName\}`[\s\S]{0,220}createdBy: "system"/.test(rp),
    "realtimePipeline.ts: the AI-batch offense rows (saveAIInsights) must set createdBy so their enqueueNarrativeGeneration is not inert (narrative engine skips null-author offenses)");
}

// ── 249. Startup must seed the "system" actor that engine offenses attribute to ─
{
  const idx = stripComments(read("server/index.ts"));
  // offenses.created_by and offense_notes.author_id are BOTH FK-constrained to
  // users(id). Every engine offense creator (correlation, alert-stitching,
  // BLADE/UEBA, AI-batch, REST auto-offense) sets createdBy: "system", and the
  // narrative engine sets the note author to that same value. If no users row
  // with id='system' exists, every one of those inserts FK-violates at runtime
  // and is swallowed — silently killing engine offense creation AND its
  // narrative. Startup must seed the "system" user so the convention is valid.
  ok(/INSERT INTO users[\s\S]{0,120}VALUES \('system'/.test(idx),
    "index.ts: startup must idempotently seed a users row id='system' — engine offenses (created_by) and narrative notes (author_id) are FK-constrained to users(id), so without it those inserts FK-violate and engine offense creation silently fails");
}

// ── 250. Retention engine must enforce offense/ioc/report retention (not just read it) ─
{
  const re = stripComments(read("server/retentionEngine.ts"));
  // retention_policies exposes offense_retention_days / ioc_retention_days /
  // report_retention_days (settable via the retention-policy API), but for a long
  // time NO engine read them — a tenant that lowered offenseRetentionDays for GDPR
  // still kept offense/IOC/report PII forever (dead-knob class, like the SLA
  // dead-column). The engine must both READ the columns and issue the purges.
  ok(/offenseDays: posDays\(policy\?\.offenseRetentionDays/.test(re) &&
     /iocDays: posDays\(policy\?\.iocRetentionDays/.test(re) &&
     /reportDays: posDays\(policy\?\.reportRetentionDays/.test(re),
    "retentionEngine.ts: resolveRetention must read offense/ioc/report retention days from the policy (they were configurable but never read)");
  // alerts.offense_id is a FOREIGN KEY and Postgres does NOT auto-index FK columns.
  // Every other offense_id FK in the schema is indexed; alerts — the highest-churn
  // of them — was the exception, and the two migrations that defined it are inert
  // because db:push AND db:migrate both run `drizzle-kit push` (a diff against
  // shared/schema.ts), with _journal.json registering only 0000.
  {
    const sch = read("shared/schema.ts");
    // Anchored on the table declaration, not on a particular index. The previous
    // anchor was index("idx_alerts_tenant_status"), which has since been dropped as
    // prefix-redundant — indexOf returned -1 and the slice silently inspected the
    // wrong region, failing an invariant whose subject was perfectly intact.
    const alertsIdx = sch.slice(sch.indexOf('export const alerts = pgTable("alerts"'), sch.indexOf("export const alertNotes"));
    ok(/index\("idx_alerts_offense_tenant"\)[\s\S]{0,120}\.on\(table\.offenseId, table\.tenantId\)/.test(alertsIdx),
      "shared/schema.ts: alerts must declare idx_alerts_offense_tenant — an unindexed offense_id FK seq-scans alerts for every offense-scoped lookup");
    const dbopt = read("server/dbOptimize.ts");
    ok(/CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_offense_tenant ON alerts \(offense_id, tenant_id\)/.test(dbopt),
      "dbOptimize.ts: must create idx_alerts_offense_tenant under the SAME name for databases that never ran db:push");
  }
  ok(/DELETE FROM offenses[\s\S]{0,200}status IN \('resolved', 'closed', 'false_positive'\)/.test(re) &&
     /DELETE FROM ioc_entries[\s\S]{0,120}is_active = false/.test(re) &&
     /DELETE FROM reports[\s\S]{0,120}generated_at < /.test(re),
    "retentionEngine.ts: must purge offenses (closed-out only), inactive ioc_entries, and expired reports per the configured retention — else the offense/ioc/report retention knobs are inert");
  // Offense purge must detach the 3 non-cascade FK references (alerts, ueba_anomalies
  // via linked_offense_id, cases) before deleting, or the DELETE FK-violates.
  ok(/UPDATE alerts SET offense_id = NULL WHERE offense_id IN/.test(re) &&
     /UPDATE ueba_anomalies SET linked_offense_id = NULL/.test(re) &&
     /UPDATE cases SET offense_id = NULL WHERE offense_id IN/.test(re),
    "retentionEngine.ts: offense retention must detach alerts/ueba_anomalies/cases (non-cascade FKs) before deleting the offense, else the purge FK-violates");

  // EVERY destructive engine must agree on the same two gates: auto-delete opted
  // in AND no legal-hold/WORM. artifactLifecycle deleted offense_artifacts — the
  // forensic evidence attached to each offense — with no tenant lookup at all, so
  // a tenant under litigation hold had two engines log "purge SKIPPED, data
  // retained" while a third destroyed its evidence in the same hour.
  ok(/export function purgeAllowedForPolicy\(/.test(re) &&
     /ret\.autoDelete === true && ret\.legalHold !== true/.test(re) &&
     /export async function purgeableTenantIds\(/.test(re),
    "retentionEngine.ts: must export the shared purge gate (auto-delete AND no legal hold) so no engine can drift out of agreement");
  const alc = stripComments(read("server/artifactLifecycle.ts"));
  ok(/const allowedTenants = await purgeableTenantIds\(\);/.test(alc),
    "artifactLifecycle.ts: the artifact purge must resolve its eligible tenants from the shared gate");
  const artifactDeletes = alc.match(/DELETE FROM offense_artifacts[\s\S]*?LIMIT/g) || [];
  ok(artifactDeletes.length >= 2 && artifactDeletes.every((d) => /tenantIn\("tenant_id"\)/.test(d)),
    "artifactLifecycle.ts: EVERY offense_artifacts DELETE must be scoped to purge-eligible tenants (forensic evidence under legal hold must survive)");
  ok(!/WHERE o\.artifact_count > 0/.test(alc),
    "artifactLifecycle.ts: artifact_count must not be re-derived for every offense in every tenant on each cycle");
}

// ── 251. Custom-parser timestampFormat must actually be used to parse event times ─
{
  const cpe = stripComments(read("server/customParserEngine.ts"));
  // timestampFormat was compiled into the parser but executeParser built the event
  // time with a bare new Date(...) and never consulted it — so a non-ISO format
  // (DD/MM/YYYY, MMM D HH:mm:ss, epoch) collapsed to ingest-time now(), corrupting
  // event ordering/retention/correlation. executeParser must apply the format (with
  // a fail-safe native-Date fallback so it can only improve accuracy).
  ok(/export function parseTimestampWithFormat\(/.test(cpe),
    "customParserEngine.ts: must define parseTimestampWithFormat to parse configured timestamp formats");
  ok(/if \(parser\.timestampFormat\) ts = parseTimestampWithFormat\(/.test(cpe),
    "customParserEngine.ts: executeParser must use parser.timestampFormat via parseTimestampWithFormat (it was compiled but never consulted, so non-ISO event times collapsed to now())");
}

// ── 252. SOAR approvalTimeoutMinutes must actually expire stale pending approvals ─
{
  const se = stripComments(read("server/soarEngine.ts"));
  const idx = stripComments(read("server/index.ts"));
  // approval_timeout_minutes was configurable + shown in the UI but nothing read it —
  // a queued requiresApproval playbook sat in waiting_approval forever, and a late
  // approval could still fire stale containment actions. A leader-gated sweep must
  // cancel executions whose approval window lapsed (opt-out at 0), and startup must
  // schedule it.
  ok(/export async function expireStalePendingApprovals\(/.test(se) &&
     /status\s*=\s*'waiting_approval'/.test(se) &&
     /COALESCE\(p\.approval_timeout_minutes, 60\)[\s\S]{0,60}INTERVAL '1 minute'/.test(se),
    "soarEngine.ts: expireStalePendingApprovals must cancel waiting_approval executions past their playbook's approval_timeout_minutes window (the knob was configurable but never enforced)");
  ok(/expireStalePendingApprovals\(\)/.test(idx),
    "index.ts: startup must schedule expireStalePendingApprovals so the approval-timeout knob is actually enforced");
}

// ── 253. System-lockdown must generate + verify a break-glass emergency code ─
{
  const st = stripComments(read("server/storage.ts"));
  // enable stored NO code and disable IGNORED the supplied one — the "emergency unlock
  // code" was pure theater (any admin could unlock). enable must now hash+store a
  // generated code; disable must verify it constant-time with a failed-attempt cooldown,
  // and allow a superadmin bypass so a lost code can't permanently brick a tenant.
  ok(/emergencyUnlockCode = await bcrypt\.hash\(/.test(st),
    "storage.ts: enableSystemLockdown must generate + bcrypt-hash an emergency unlock code");
  ok(/bcrypt\.compare\(candidate, existing\.emergencyUnlockCode\)/.test(st),
    "storage.ts: disableSystemLockdown must verify the emergency code constant-time (bcrypt.compare)");
  ok(/LOCKDOWN_MAX_ATTEMPTS/.test(st) && /lockdownUntil: new Date\(now \+ COOLDOWN_MS\)/.test(st),
    "storage.ts: disableSystemLockdown must enforce a failed-attempt cooldown (lockdownUntil) rather than permanently bricking");
  ok(/if \(bypass\) \{[\s\S]{0,120}updateSystemSecurity/.test(st),
    "storage.ts: disableSystemLockdown must support a superadmin bypass as the recovery path");
}

// ── 254. parseCortexXDR sourceIp must not fall back to a username ─
{
  const lp = read("server/logParsers.ts");
  // sourceIp is IP-typed; the `|| obj.actor_primary_username` fallback stuffed a
  // USERNAME into it on the alert-export shape (no action_remote_ip), corrupting
  // IP-based correlation/GeoIP/threat-intel. The identity is captured on `user`.
  // The expression is now funnelled through safeIp(), which additionally rejects any
  // non-IP-shaped value — the no-fallback guarantee below is a floor, not the whole
  // protection.
  // Pinned by INTENT, not by literal text, for the same reason as check 258:
  // the fallback chain may legitimately grow (host_ip was added later, and it
  // IS IP-typed), and anchoring on one expression made a correct extension read
  // as a regression while permitting a wrong one written beside it.
  const XDR_IP_TYPED = new Set(["action_remote_ip", "action_local_ip", "local_ip", "host_ip", "remote_ip"]);
  const xdrBody = lp.slice(lp.indexOf("function parseCortexXDR(obj: any)")).split("\nfunction ")[0];
  const xdrChain = xdrBody.match(/sourceIp: ([\s\S]*?),\n\s{4}hostname:/)?.[1] ?? "";
  const xdrFields = [...new Set([...xdrChain.matchAll(/obj\.([A-Za-z0-9_]+)/g)].map((m) => m[1]))];
  ok(xdrChain.length > 0 && xdrFields.length > 0 && xdrFields.every((f) => XDR_IP_TYPED.has(f)),
    "logParsers.ts parseCortexXDR: every field sourceIp falls back to must be IP-typed — a username or hash there corrupts correlation/GeoIP"
    + (xdrFields.length ? ` [chain: ${xdrFields.join(" / ")}]` : ""));
  // Cortex's alert export emits host_ip as a REPEATED field (["10.44.2.117"]),
  // so it must be unwrapped before safeIp or the alert loses its IP anyway.
  ok(!xdrFields.includes("host_ip") || /Array\.isArray\(obj\.host_ip\) \? obj\.host_ip\[0\]/.test(xdrBody),
    "logParsers.ts parseCortexXDR: host_ip is repeated in the Cortex alert export, so it must be unwrapped before it reaches safeIp");
}

// ── 255. /storage/tiers must source cold/frozen from object refs, not deleted logs ─
{
  const mr = read("server/routes/missingRoutes.ts");
  // transitionWarmToCold hard-DELETEs rows from security_logs past warm retention, so
  // an age-bucketed COUNT over security_logs returned 0 for the cold (7-30d) and frozen
  // (30d+) tiers for every tiering-enabled tenant regardless of real archived volume.
  // Cold/frozen must come from log_object_references (row_count/file_size_bytes).
  ok(/FROM log_object_references WHERE \$\{tenantWhere\} AND storage_tier IN \('cold','frozen'\)/.test(mr) &&
     !/COUNT\(\*\) FILTER \(WHERE timestamp <  NOW\(\) - INTERVAL '30 days'\) AS frozen/.test(mr),
    "missingRoutes.ts /storage/tiers: cold/frozen tiers must be sourced from log_object_references (rows are deleted from security_logs after warm retention, so the age-bucketed query reported 0)");
}

// ── 256. GuardDuty high-severity rule must gate on level, not a "severity" message regex ─
{
  const ob = read("server/outOfBoxRules.ts");
  // All three GuardDuty parsers emit `sev=8.0` and encode high/critical into the level
  // field (sev>=7 → "error"), never the word "severity", so the rule's
  // `message ~ severity.*7-10` was permanently inert. It must gate on level="error".
  ok(/\{ field: "source", operator: "contains", value: "GuardDuty" \},[\s\S]{0,500}?\{ field: "level", operator: "equals", value: "error" \},[\s\S]{0,240}?alertTitle: "AWS GuardDuty High\/Critical Finding"/.test(ob) &&
     !/severity\.\*\(7\\\\\.\[0-9\]/.test(ob),
    "outOfBoxRules.ts: the GuardDuty High-Severity rule must gate on level='error' (all 3 GuardDuty parsers set that for sev>=7), not the never-emitted 'severity' message token");
}

// ── 257. IP allow/block rules must actually be enforced (checkIpAccess was dead) ─
{
  const st = stripComments(read("server/storage.ts"));
  const se = stripComments(read("server/security.ts"));
  const ak = stripComments(read("server/apiKeyRoutes.ts"));
  // storage.checkIpAccess had zero callers — allow/block rules never enforced. It must
  // now use CIDR/IPv6-aware matching (ipAllowed) + honor expiresAt, and enforceTenantIsolation
  // must call the gate (post-auth, tenant-scoped) with lockout guardrails.
  ok(/export function evaluateIpAccessRules\(/.test(st) && /ipAllowed\(patterns, clientIp\)/.test(st),
    "storage.ts: evaluateIpAccessRules must do CIDR/IPv6-aware matching via ipAllowed (not exact string equality)");
  ok(/!r\.expiresAt \|\| new Date\(r\.expiresAt\)\.getTime\(\) > now/.test(st),
    "storage.ts: getActiveIpAccessRules must drop expired rules (expiresAt was ignored)");
  ok(/passesIpAccessGate\(req, userTenantId\)/.test(se) &&
     /req\.path\.startsWith\("\/api\/ip-access-rules"\)/.test(se) &&
     /IP_ACCESS_RULES_ENFORCE/.test(se),
    "security.ts: enforceTenantIsolation must enforce IP access rules with self-recovery + kill-switch guardrails");
  ok(/isLoopbackOrPrivateIp\(ip\)\) return true/.test(se),
    "security.ts: the IP gate must exempt loopback/private client IPs (console/tunnel recovery)");
  ok(/isValidIpOrCidr\(ipAddress\)/.test(ak),
    "apiKeyRoutes.ts: IP-access-rule creation must validate ipAddress is a real IP/CIDR (enforcement now acts on these rows)");
}

// ── 258. parseCortexXDREnrichedJson sourceIp must not fall back to a process MD5 ─
{
  const lp = read("server/logParsers.ts");
  // The enriched Cortex parser's localIp (→ sourceIp) fell back to
  // actor_process_image_md5 (a process HASH) when a file/process detection had no
  // local_ip, stuffing a 32-char MD5 into the IP-typed field. Fall back only to
  // IP-typed Cortex fields (sibling to the parseCortexXDRJson username fix).
  // Pinned by INTENT, not by literal text: the chain may legitimately grow
  // (host_ip was added later, and it is IP-typed), but every link in it must
  // name an IP-typed Cortex field. Anchoring on one exact expression made a
  // correct extension look like a regression while still permitting a wrong
  // one to be written on the next line.
  const IP_TYPED = new Set(["local_ip", "action_local_ip", "host_ip", "action_remote_ip", "remote_ip"]);
  // Scope to THIS parser: `const localIp` appears in three unrelated functions,
  // and matching the first one graded a different parser entirely.
  const cortexBody = lp.slice(lp.indexOf("function parseCortexXDREnrichedJson"))
    .split("\nfunction ")[0];
  const chain = cortexBody.match(/const localIp = ([^;]+);/)?.[1] ?? "";
  // A link may be a local (rawHostIp) rather than obj?.X — resolve it back to
  // the object field it was built from, so indirection cannot launder a hash in.
  const resolve = (expr: string): string[] => [
    ...[...expr.matchAll(/obj\?\.([A-Za-z0-9_]+)/g)].map((m) => m[1]),
    ...[...expr.matchAll(/(?<!\.)\b([a-z][A-Za-z0-9]*)\b/g)]
      .map((m) => m[1])
      .filter((id) => new RegExp(`const ${id} = `).test(cortexBody) && id !== "localIp")
      .flatMap((id) => resolve(cortexBody.match(new RegExp(`const ${id} = ([^;]+);`))?.[1] ?? "")),
  ];
  const referenced = [...new Set(resolve(chain))];
  ok(chain.length > 0 && referenced.length > 0 && referenced.every((f) => IP_TYPED.has(f)),
    "logParsers.ts parseCortexXDREnrichedJson: every field sourceIp (localIp) falls back to must be IP-typed — a hash or hostname in an IP-typed field corrupts correlation/GeoIP"
    + (referenced.length ? ` [chain: ${referenced.join(" ?? ")}]` : ""));
  // host_ip is an ARRAY in parts of the Cortex API; taking element 0 must
  // happen BEFORE safeIp, or safeIp rejects the array and the alert loses its
  // IP exactly as it did before host_ip was read at all.
  // Checked against the RESOLVED field set, not the chain text: host_ip usually
  // reaches localIp through a local, so testing the literal expression let the
  // unwrap be deleted without the gate noticing.
  ok(!referenced.includes("host_ip") || /Array\.isArray\(obj\?\.host_ip\)\s*\?\s*obj\.host_ip\[0\]/.test(cortexBody),
    "logParsers.ts parseCortexXDREnrichedJson: host_ip is repeated in the Cortex API, so it must be unwrapped before it reaches safeIp");
}

// ── 259. Scheduled compliance reports must actually be dispatched ─
{
  const cs = stripComments(read("server/complianceReportScheduler.ts"));
  const idx = stripComments(read("server/index.ts"));
  // compliance_reports.isScheduled/scheduleFrequency/nextScheduledRun were persisted +
  // shown in the UI but nothing read them — a "scheduled monthly" report never generated
  // or emailed. A leader-gated sweep must claim due rows atomically (advancing
  // next_scheduled_run so a second node can't double-send), generate + email, and startup
  // must wire it as a cluster singleton.
  ok(/UPDATE compliance_reports[\s\S]{0,200}next_scheduled_run = \$\{next\}[\s\S]{0,200}WHERE id = \$\{r\.id\} AND is_scheduled = true AND next_scheduled_run <= NOW\(\)/.test(cs),
    "complianceReportScheduler.ts: the sweep must atomically claim due reports by advancing next_scheduled_run only while still due (double-send guard)");
  ok(/addMonthsUTC/.test(cs) && /Math\.min\(day, lastDay\)/.test(cs),
    "complianceReportScheduler.ts: month/quarter/year advance must clamp to month-end (calendar arithmetic), not overflow");
  ok(/initComplianceReportScheduler\(\)/.test(idx) && /onLoseLeader\(\(\) => stopComplianceReportScheduler\(\)\)/.test(idx),
    "index.ts: the compliance report scheduler must be started leader-gated (cluster singleton) and stopped on demotion");
}

// ── 260. Configurable ueba_risk_rules must actually be evaluated by the engine ─
{
  const ue = stripComments(read("server/uebaEngine.ts"));
  // ueba_risk_rules (admin CRUD + UI) let operators author behavioral detections, but
  // uebaEngine never read the table — authoring/tuning a rule did nothing. The engine
  // must load the tenant's rules, evaluate them, merge anomalies into the pipeline, and
  // update trigger bookkeeping. Rule anomalies must honor the authored riskScoreImpact.
  ok(/from\(uebaRiskRules\)\.where\(eq\(uebaRiskRules\.tenantId, tenantId\)\)/.test(ue) &&
     /evaluateRiskRules\(rules, recentLogs/.test(ue),
    "uebaEngine.ts: the analysis cycle must load + evaluate the tenant's ueba_risk_rules (they were never read)");
  ok(/anomaly\.riskContributionOverride \?\? riskContribution\(anomaly\.severity\)/.test(ue),
    "uebaEngine.ts: a rule anomaly must apply the authored riskScoreImpact (riskContributionOverride), not just the severity-derived contribution");
  ok(/set\(\{ triggerCount: sql`COALESCE\(\$\{uebaRiskRules\.triggerCount\}, 0\) \+ 1`, lastTriggeredAt: new Date\(\) \}\)/.test(ue),
    "uebaEngine.ts: firing a risk rule must update its triggerCount + lastTriggeredAt (were never written)");
}

// ── 261. SmartScore must not clobber the risk of an alert-less offense ─
{
  const se = read("server/alertStitchingEngine.ts");
  // BLADE/UEBA (createBladeOffense) and the AI-batch path create offenses directly
  // with an engine-assigned riskScore (90/70) and link evidence via logOffenseMapping,
  // never alerts.offenseId. updateSmartScores selects open+recent offenses regardless
  // of source; with zero linked alerts every data factor collapses and only base
  // severity survives (~30), permanently overwriting the engine score downward. The
  // loop MUST skip offenses with no linked alerts before recomputing/writing.
  ok(/relatedAlerts\.length === 0\)\s*\{\s*scored\+\+;\s*continue;/.test(se),
    "alertStitchingEngine.ts updateSmartScores: must `continue` on relatedAlerts.length === 0 so SmartScore never clobbers a source-engine risk score (e.g. BLADE critical 90 → 30) it has no alerts to recompute");
}

// ── 262. live-logs category filter values must be lowercase (match server vocab) ─
{
  const ll = read("client/src/pages/live-logs.tsx");
  // liveLogBus filters with an exact case-sensitive compare and every emitted
  // category is lowercase. Title-case SelectItem values matched nothing → any
  // category selection silently dropped 100% of the live stream.
  ok(/value="authentication"/.test(ll) && /value="firewall"/.test(ll) &&
     !/value="Authentication"/.test(ll) && !/value="Firewall"/.test(ll),
    "live-logs.tsx: category filter SelectItem values must be lowercase (authentication/firewall/…) to match liveLogBus's case-sensitive category compare");
}

// ── 263. Dark-web credentials-exposed metric must count accounts, not breaches ─
{
  const dw = read("server/darkWebMonitor.ts");
  // totalCredentialsExposed was incremented by newBreachCount (identical to
  // totalBreachesFound), so a breach exposing millions of accounts reported 1
  // credential. It must be incremented by summed HIBP PwnCount of the newly-inserted
  // breaches, never by the breach count.
  ok(/totalCredentialsExposed: sql`COALESCE\(total_credentials_exposed, 0\) \+ \$\{newCredentialsExposed\}`/.test(dw) &&
     !/totalCredentialsExposed: sql`COALESCE\(total_credentials_exposed, 0\) \+ \$\{newBreachCount\}`/.test(dw),
    "darkWebMonitor.ts scanDomain: totalCredentialsExposed must accumulate summed PwnCount (newCredentialsExposed), not the breach count (newBreachCount)");
}

// ── 264. ExQL multi-value enum shortcuts must honor NOT negation ─
{
  const eq = read("server/exqlEngine.ts");
  // The multi-match branches of severity:/category:/level: shortcuts ignored NOT and
  // emitted a positive filter, so `NOT severity:low NOT severity:info` returned ONLY the
  // excluded values (inverted). Each multi branch must compute the negation flag and emit
  // the exclusion operator, and not_or_contains must exist as a NULL-inclusive complement.
  ok(/sevNegated \? "not_in" : "in"/.test(eq),
    "exqlEngine.ts: multi-value severity: shortcut must emit not_in when negated");
  ok(/catNegated \? "not_or_contains" : "or_contains"/.test(eq),
    "exqlEngine.ts: multi-value category: shortcut must emit not_or_contains when negated");
  ok(/levelNegated \? "not_in" : "in"/.test(eq),
    "exqlEngine.ts: multi-value level: shortcut must emit not_in when negated");
  ok(/case "not_or_contains":/.test(eq),
    "exqlEngine.ts: not_or_contains operator must be handled (NULL-inclusive exclude-any) in both SQL and in-memory paths");
}

// ── 265. entityProfilingRoutes must not double-apply auth/isolation middleware ─
{
  const rt = read("server/routes.ts");
  const ep = read("server/entityProfilingRoutes.ts");
  // The router applies isAuthenticated + enforceTenantIsolation via router.use. The /api
  // mount must NOT re-apply them, or enforceTenantIsolation runs twice per request
  // (double-incrementing the per-tenant quota bucket → 429 at half rate) and isAuthenticated
  // an extra time (inflating API-key usage_count + tripping the per-key rate limit early).
  ok(/app\.use\('\/api', apiLimiter, entityProfilingRoutes\);/.test(rt),
    "routes.ts: entityProfilingRoutes must be mounted with only apiLimiter (router owns isAuthenticated + enforceTenantIsolation) — re-applying them double-counts the tenant quota");
  ok(/router\.use\(isAuthenticated\);/.test(ep) && /router\.use\(enforceTenantIsolation\);/.test(ep) &&
     !/router\.(get|post|patch|delete)\([^\n]*isAuthenticated/.test(ep),
    "entityProfilingRoutes.ts: auth/isolation applied once via router.use; individual routes must not re-list isAuthenticated (redundant per-request API-key usage counting)");
}

// ── 266. SOAR add_to_watchlist must honor authored IOC confidence, not hardcode 80 ─
{
  const se = read("server/soarEngine.ts");
  // The executor hardcoded confidence 80 in the INSERT and the ON CONFLICT GREATEST,
  // so playbooks authoring confidence 90/95/75 all persisted as 80 — mis-ranking
  // watchlisted IOCs (IOC enrichment orders by confidence DESC). Must read
  // config.confidence (clamped) and bind it.
  ok(/const iocConfidence = Math\.min\(100, Math\.max\(0, Math\.round\(Number\(config\.confidence\)\) \|\| 80\)\)/.test(se) &&
     // Domain values are normalized (strip `*.`/trailing-`.`) into iocValue before the
     // INSERT so a watchlisted "*.evil.com" zone actually matches the live matcher.
     /VALUES \(gen_random_uuid\(\), \$\{context\.tenantId\}, \$\{iocValue\}, \$\{iocType\}, \$\{iocConfidence\}/.test(se) &&
     /confidence = GREATEST\(ioc_entries\.confidence, \$\{iocConfidence\}\)/.test(se),
    "soarEngine.ts add_to_watchlist: IOC confidence must come from config.confidence (clamped), not a hardcoded 80, in both the INSERT and the ON CONFLICT GREATEST");
}

// ── 267. AI config endpoints must require manage:ai, not use:ai ─
{
  const ak = read("server/apiKeyService.ts");
  // The scope catalog separates use:ai (invoke) from manage:ai (configure). AI config
  // endpoints (task-assignments/token-budget/models) were mapped with a scope set that
  // accepted use:ai, so an invoke-only key could zero the token budget / re-route AI
  // tasks. They must map to manage:ai only.
  ok(/prefixes:\s*\[[\s\S]*?"\/api\/siem\/ai-task-assignments"[\s\S]*?"\/api\/siem\/ai-token-budget"[\s\S]*?"\/api\/siem\/ai-models"[\s\S]*?\],\s*scopes:\s*\["manage:ai"\]/.test(ak),
    "apiKeyService.ts: /api/siem/ai-task-assignments|ai-token-budget|ai-models (AI config) must require manage:ai, not use:ai");
  // And the broader AI-invocation namespaces must no longer carry those config prefixes.
  ok(!/prefixes: \["\/api\/ai", "\/api\/harness", "\/api\/agentic", "\/api\/siem\/ai-task-assignments"/.test(ak),
    "apiKeyService.ts: AI config prefixes must be split out of the use:ai-accepting invocation rule");
}

// ── 268. CEF/RDS parsers must not put a hostname in the IP-typed sourceIp field ─
{
  const lp = read("server/logParsers.ts");
  // CEF shost/dhost are Source/Dest Host Name; they fed sourceIp/destinationIp AHEAD of
  // the real sourceAddress/destinationAddress, so a hostname overwrote the IP. They must
  // only feed `hostname`.
  // Both expressions are now funnelled through safeIp(), which additionally rejects any
  // non-IP-shaped value — the no-fallback guarantee below is a floor, not the whole
  // protection.
  ok(/sourceIp: (?:safeIp\()?extensions\.src \|\| extensions\.srcip \|\| extensions\.sourceAddress[,)]/.test(lp) &&
     !/extensions\.src \|\| extensions\.srcip \|\| extensions\.shost/.test(lp),
    "logParsers.ts CEF: sourceIp must not fall back to shost (a hostname) — corrupts the IP-typed field");
  ok(/destinationIp: (?:safeIp\()?extensions\.dst \|\| extensions\.dstip \|\| extensions\.destinationAddress[,)]/.test(lp) &&
     !/extensions\.dst \|\| extensions\.dstip \|\| extensions\.dhost/.test(lp),
    "logParsers.ts CEF: destinationIp must not fall back to dhost (a hostname)");
  // Windows RDS ClientName is a NetBIOS host name; it must not fall back into sourceIp.
  ok(!/sourceIp: ipAddr \?\? clientName/.test(lp),
    "logParsers.ts Windows RDS: sourceIp must be IP-only (ipAddr), not fall back to clientName (a NetBIOS hostname)");
}

// ── 269. IPv6 ULA (fc00::/7) must be classified private in asset risk + discovery ─
{
  const are = read("server/assetRiskEngine.ts");
  const ad = read("server/assetDiscovery.ts");
  // Both PRIVATE_IP_PATTERNS omitted IPv6 ULA, so an internal fd../fc.. host was scored
  // internet-exposed (2x exposure multiplier) and auto-discovered as a "public" asset.
  ok(/\/\^f\[cd\]\[0-9a-f\]\{2\}:\/i/.test(are),
    "assetRiskEngine.ts: PRIVATE_IP_PATTERNS must include IPv6 ULA fc00::/7 (fc/fd) so internal IPv6 hosts aren't scored internet-exposed");
  ok(/\/\^f\[cd\]\[0-9a-f\]\{2\}:\/i/.test(ad),
    "assetDiscovery.ts: PRIVATE_IP_PATTERNS must include IPv6 ULA fc00::/7 so internal IPv6 hosts aren't auto-discovered as public assets");
}

// ── 270. Email/Jira senders must accept the UI catalog field names (else zero delivery) ─
{
  const is = read("server/integrationService.ts");
  // UI-created email connectors carry fromEmail/toEmails; Jira connectors carry baseUrl.
  // The senders read only from/to and instanceUrl, so those connectors showed "active"
  // (Test probes a different field) but delivered zero alerts. Senders must accept both.
  ok(/const toValue = config\.to \?\? config\.toEmails;/.test(is) &&
     /const fromValue = config\.from \?\? config\.fromEmail;/.test(is),
    "integrationService.ts sendEmailNotification: must accept toEmails/fromEmail (UI catalog field names), not only to/from — else UI email connectors deliver nothing");
  ok(/const instanceUrl = config\.instanceUrl \?\? config\.baseUrl;/.test(is) &&
     /safeFetchJson\(`\$\{instanceUrl\}\/rest\/api\/3\/issue`/.test(is),
    "integrationService.ts sendJiraNotification: must accept baseUrl (UI catalog field) as instanceUrl — else UI Jira connectors create zero issues");
}

// ── 271. IPFIX header synthesis must not throw on a malformed length field ─
{
  const nc = read("server/netflowCollector.ts");
  // A length field < 16 made `readUInt16BE(2) - 16` negative → writeUInt16BE RangeError →
  // the whole (otherwise-parseable) IPFIX datagram was dropped. Clamp to >= 0.
  ok(/writeUInt16BE\(Math\.max\(0, buf\.readUInt16BE\(2\) - 16\), 2\)/.test(nc),
    "netflowCollector.ts parseIpfix: synthesised v9 count must be clamped to >=0 (Math.max) so a malformed IPFIX length can't throw and drop the datagram");
}

// ── 272. Anthropic threat-analysis request must pin temperature (not default to 1.0) ─
{
  const ai = read("server/aiService.ts");
  // The Anthropic branch of callAIForAnalysis omitted temperature, so it ran at the API
  // default 1.0 while OpenAI/Google branches pinned 0.2 — high-variance/malformed
  // structured threat output. Must set a low temperature like the siblings.
  // Anthropic branch: from the api.anthropic.com POST to the user message, a
  // temperature: 0.2 must appear (the request body between them).
  ok(/api\.anthropic\.com\/v1\/messages[\s\S]{0,1500}temperature: 0\.2,[\s\S]{0,120}messages: \[\{ role: "user", content: prompt \}\]/.test(ai),
    "aiService.ts callAIForAnalysis: the Anthropic request body must include temperature: 0.2 (Messages API defaults to 1.0 when omitted)");
}

// ── 273. PATCH /api/tenants/:id must accept apiQuotaPerMinute (settable at create) ─
{
  const rt = read("server/routes.ts");
  // apiQuotaPerMinute was accepted at create + shown in the UI but dropped from the PATCH
  // whitelist, so editing a tenant's quota silently no-op'd behind a false 200. It must be
  // whitelisted + validated (non-negative int or null) and written to updateData.
  ok(/const \{ name, contactEmail, alertThreshold, emailEnabled, autoOffenseThreshold, apiQuotaPerMinute \} = req\.body;/.test(rt) &&
     /updateData\.apiQuotaPerMinute = q;/.test(rt),
    "routes.ts PATCH /tenants/:id: apiQuotaPerMinute must be in the whitelist and written to updateData (was silently dropped → false 200, quota uneditable)");
}

// ── 274. recordSuppressionHit must not invalidate the rule cache (hot-path perf) ─
{
  const se = stripComments(read("server/suppressionEngine.ts"));
  // recordSuppressionHit fires per suppressed alert and only bumps hit_count/last_hit_at
  // (not used in matching). It must NOT ruleCache.delete — that forced a per-alert DB
  // re-query during suppression storms. Cache invalidation stays on create/update/delete.
  const fnBody = se.slice(se.indexOf("export function recordSuppressionHit"),
                         se.indexOf("export function recordSuppressionHit") + 500);
  ok(!/ruleCache\.delete/.test(fnBody),
    "suppressionEngine.ts recordSuppressionHit: must not invalidate ruleCache (hit_count/last_hit_at don't affect matching; per-alert invalidation defeats the hot-path cache)");
}

// ── 275. Forensic bundle must flag truncated AI insights + order deterministically ─
{
  const fe = read("server/forensicExporter.ts");
  // The AI-insight window was unordered (non-reproducible signed artifact) and the 50-cap
  // was silent (partial set presented as complete). Must order by createdAt desc and carry
  // an aiInsightsTruncated flag inside the signed evidence.
  ok(/\.orderBy\(desc\(aiInsights\.createdAt\)\)/.test(fe),
    "forensicExporter.ts: AI-insight candidate window must be ordered (desc createdAt) so a signed bundle re-derives deterministically");
  ok(/aiInsightsTruncated = relevant\.length > 50 \|\| candidates\.length >= 500/.test(fe) &&
     /aiInsightsTruncated,/.test(fe),
    "forensicExporter.ts: must compute + include aiInsightsTruncated in the (signed) bundle so a capped AI-analysis set isn't presented as complete");
}

// ── 276. Leader-gated SOAR approval-expiry sweep must be stopped on demotion ─
{
  const idx = stripComments(read("server/index.ts"));
  // The 5-min approval-expiry setInterval was a local const with no module-scoped handle,
  // so stopSingletonEngines couldn't clear it on leader loss — it kept firing on the
  // demoted node. Must be hoisted + registered in the stop list like the agent sweep.
  ok(/_approvalSweepTimer = setInterval/.test(idx) &&
     /\["approvalExpirySweep",\s*\(\) => stopApprovalExpirySweep\(\)\]/.test(idx),
    "index.ts: the leader-gated approval-expiry sweep must use a module-scoped timer and be registered in stopSingletonEngines so it stops on demotion");
}

// ── 277. Honeypot HTTP traps must dispatch via an early map middleware, not per-path app.all ─
{
  const de = read("server/deceptionEngine.ts");
  const idx = stripComments(read("server/index.ts"));
  // The per-path app.all() layers were appended after the SPA catch-all and never fired.
  // A single dispatcher consulting activeRoutes must be mounted BEFORE registerRoutes +
  // the catch-all, and registerHoneypotRoute must no longer register app.all.
  ok(/export function mountHoneypotDispatcher\(app: Express\)/.test(de) &&
     /if \(!activeRoutes\.has\(req\.path\)\)/.test(de),
    "deceptionEngine.ts: must export mountHoneypotDispatcher that intercepts activeRoutes paths via a single app.use middleware");
  ok(!/app\.all\(honeypot\.path,/.test(de),
    "deceptionEngine.ts: registerHoneypotRoute must NOT register a per-path app.all layer (those append after the SPA catch-all and never fire)");
  ok(/mountHoneypotDispatcher\(app\);/.test(idx) &&
     idx.indexOf("mountHoneypotDispatcher(app)") < idx.indexOf("await registerRoutes(app)"),
    "index.ts: mountHoneypotDispatcher(app) must be called before registerRoutes so decoy paths are intercepted ahead of the SPA catch-all");
}

// ── 278. Sigma import must fail loud on unsupported field modifiers (not silent contains) ─
{
  const si = read("server/sigmaImporter.ts");
  // |cidr, |base64, |gt, … fell through to a literal `contains` on the raw value → an
  // enabled rule that never matches. Must throw so importSigmaRules records it in errors[].
  ok(/const KNOWN_MODIFIERS = new Set\(\['all', 'any', 'contains', 'startswith', 'endswith', 're'\]\)/.test(si) &&
     /if \(unsupported\.length > 0\) \{[\s\S]{0,120}throw new Error/.test(si),
    "sigmaImporter.ts parseFieldModifier: must throw on any modifier outside {all,any,contains,startswith,endswith,re} rather than silently emitting a dead `contains`");
}

// ── 279. tenant-health + bulk-alert lifecycle must use the full active status vocab ─
{
  const rt = read("server/routes.ts");
  // /api/tenants/health counted only status='open', hiding a critical offense under
  // active `investigating` (tenant shows "healthy"). And bulkUpdateAlerts never cleared
  // resolvedAt on ack/escalate, so a re-opened alert stayed "resolved-within-SLA".
  ok(/FILTER \(WHERE o\.status IN \('open','investigating'\)\)\s+AS open_offenses/.test(rt),
    "routes.ts /tenants/health: open/critical offense counts must include 'investigating', not only 'open'");
  // Round 355 changed the resolve/close branch from `new Date()` to
  // COALESCE(resolvedAt, now()) to preserve the FIRST resolution (MTTR integrity);
  // the `: null` clear-on-reopen branch this invariant guards is unchanged.
  ok(/resolvedAt: \(status === "resolved" \|\| status === "closed"\) \? sql`COALESCE\(\$\{alertsTable\.resolvedAt\}, now\(\)\)` : null/.test(rt),
    "routes.ts bulkUpdateAlerts: resolvedAt must be cleared (null) on non-resolve/close statuses so MTTR/SLA doesn't count a re-opened alert as resolved");
}

// ── 280. MITRE technique→tactic lookups must normalize case ─
{
  const acp = read("server/attackChainPredictor.ts");
  const kc = read("server/lib/killChain.ts");
  // Case-sensitive lookups dropped/mislabeled a lowercase technique id (t1190 →
  // TA0002 Execution instead of TA0001 Initial Access). Uppercase before lookup.
  ok(/const baseId = tech\.split\("\."\)\[0\]\.toUpperCase\(\)/.test(acp) &&
     /const baseId = techId\.split\("\."\)\[0\]\.toUpperCase\(\)/.test(acp),
    "attackChainPredictor.ts: MITRE technique base id must be uppercased before TECHNIQUE_TACTIC_MAP lookup");
  ok(/const id = String\(techniqueId\)\.toUpperCase\(\)/.test(kc),
    "killChain.ts tacticForTechnique: technique id must be uppercased before TECHNIQUE_TO_TACTIC lookup");
}

// ── 281. Manual hunt run must raise the alert on threshold like the scheduler ─
{
  const hw = read("server/huntWorkbenchRoutes.ts");
  // POST /api/hunts/:id/run persisted `triggered` but never inserted the alert /
  // broadcast that runHunt() does, so alertOnResults fired on scheduled runs but not on
  // a manual "Run now". The manual handler must mirror runHunt's alert block.
  ok(/Hunt alert created \(manual run\)/.test(hw) &&
     /wsManager\.broadcastToTenant\(hunt\.tenantId, "hunt_alert"/.test(hw),
    "huntWorkbenchRoutes.ts POST /:id/run: a threshold-crossing manual hunt run must raise the alert + WS broadcast, matching the scheduler's runHunt");
}

// ── 282. Seeders must not write a non-existent alerts.sourceIp / seed evidence-less offenses ─
{
  const ds = read("server/demoSeeder.ts");
  const fis = read("server/fullIntegrationSeeder.ts");
  // demoSeeder wrote alerts.sourceIp (no such column — Drizzle silently drops it); the IP
  // now lives in the description like real alerts. fullIntegrationSeeder's enhancement pass
  // mapped off_hours/dns_tunnel to [] → offenses with zero linked evidence; now populated.
  ok(!/status: "new",\n\s*category: "(intrusion|malware)",\n\s*sourceIp:/.test(ds),
    "demoSeeder.ts: alert inserts must not set a top-level sourceIp (no such column; the IP belongs in the description)");
  ok(!/\["off_hours", \[\]\], \["dns_tunnel", \[\]\]/.test(fis) &&
     /\["off_hours", ohAttack\.logs\], \["dns_tunnel", dnsTunnel\.logs\]/.test(fis),
    "fullIntegrationSeeder.ts runEnhancementPass: off_hours/dns_tunnel offenses must be seeded with their real logs, not empty arrays");
}

// ── 283. Alert-report download must not query a nonexistent alerts.source_ip column ─
{
  const rt = read("server/routes.ts");
  // The /reports/:id/download alert branch selected `source_ip` from alerts, which has no
  // such column → Postgres error → HTTP 500 for every "alert"-type report. Source it from
  // metadata->>'sourceIp' (where alerts actually keep it).
  ok(/SELECT id, title, severity, category, status, metadata->>'sourceIp' AS "sourceIp", created_at AS "createdAt"\s+FROM alerts/.test(rt) &&
     !/source_ip AS "sourceIp"\s+FROM alerts/.test(rt),
    "routes.ts /reports/:id/download alert branch: must not SELECT alerts.source_ip (no such column → 500); read metadata->>'sourceIp'");
}

// ── 284. Tenant PATCH alertThreshold must validate the severity vocabulary, not coerce to a number ─
{
  const rt = read("server/routes.ts");
  // alertThreshold is a TEXT column (critical|high|medium|low). The old handler did
  // Number(alertThreshold) and rejected anything outside 0-100, so every severity string
  // (e.g. "high") became NaN → HTTP 400 and the setting could never be saved.
  ok(/alertThreshold !== undefined\)\s*\{[\s\S]{0,220}\["critical", ?"high", ?"medium", ?"low"\]\.includes\(alertThreshold\)/.test(rt) &&
     !/alertThreshold !== undefined\)\s*\{\s*const at = Number\(alertThreshold\)/.test(rt),
    "routes.ts tenant PATCH: alertThreshold must be validated against critical|high|medium|low, not Number()-coerced");
}

// ── 285. OneLogin parsers must flag failed authentication (event_type_id 6) as warn ─
{
  const lp = read("server/logParsers.ts");
  // parseOneLogin previously tested a non-existent string field (obj.event_type); OneLogin
  // only emits numeric event_type_id, so every failed login (id 6) was scored "info".
  // The condition gained a `notes` test (the Events API puts the human-readable
  // description there and sends no event_type string at all); the event_type_id 6
  // guarantee this invariant exists for is unchanged.
  ok(/Number\(obj\.event_type_id\) === 6/.test(lp)
     && /\/fail\|denied\|locked\|mfa_denied\/i\.test\(String\(obj\.event_type \?\? ""\)\)/.test(lp)
     && /\? "warn" : "info"/.test(lp),
    "logParsers.ts parseOneLogin: failed auth (event_type_id 6) must map to level warn");
  // parseOneLoginJson had an inverted map (5 & 8 as fail); 5=success, 6=fail, 8=logout.
  ok(/const isFail = typeId === 6 \|\| \/fail\|denied\|error\/i\.test\(typeName\)/.test(lp) &&
     !/const isFail = typeId === 5 \|\| typeId === 8/.test(lp),
    "logParsers.ts parseOneLoginJson: isFail must key off event_type_id 6, not the inverted 5/8");
}

// ── 286. JumpCloud parser must not fall back an OS string into the sourceIp field ─
{
  const lp = read("server/logParsers.ts");
  // parseJumpCloudB234Json used `obj.src_ip || obj.source_ip || obj.useragent?.os`, so a
  // useragent OS string ("Windows") corrupted the IP-typed sourceIp field.
  // The expression is now funnelled through safeIp(), which additionally rejects any
  // non-IP-shaped value — the guarantee below is a floor, not the whole protection.
  ok(/sourceIp: (?:safeIp\()?obj\.src_ip \|\| obj\.source_ip[,)]/.test(lp) &&
     !/obj\.src_ip \|\| obj\.source_ip \|\| obj\.useragent\?\.os/.test(lp),
    "logParsers.ts parseJumpCloudB234Json: sourceIp must not fall back to useragent.os (an OS string, not an IP)");
}

// ── 287. SOAR block_ip must honor config.ipList (multi-source blocks) ─
{
  const se = read("server/soarEngine.ts");
  // DDoS / DNS-hijack / API-abuse playbooks author `ipList` (top-N sources). The
  // executor never read it, so it blocked at most one fallback IP while reporting
  // success — the real attack sources went unblocked.
  ok(/const listRaw = config\.ipList/.test(se),
    "soarEngine.ts block_ip: must read config.ipList so multi-source blocks are not silently no-op'd");
}

// ── 288. Twilio must have a real delivery adapter; dead stix_taxii provider removed ─
{
  const svc = read("server/integrationService.ts");
  ok(/export async function sendTwilioNotification/.test(svc) && /case 'twilio':/.test(svc),
    "integrationService.ts: twilio connector must have a real adapter + dispatcher case (was falling to 'Unsupported provider')");
  const ir = read("server/integrationRoutes.ts");
  const ps = read("server/routes/productionSiem.ts");
  // stix_taxii had no adapter — a connector you could create + 'Test' green while it
  // dropped 100% of alerts. Removed from both provider enums until implemented.
  ok(!/'stix_taxii'/.test(ir) && !/'stix_taxii'/.test(ps),
    "stix_taxii (no delivery adapter) must not be an accepted provider in the integration create schemas");
}

// ── 289. Integration Test must not promote a connector to active on 401/403/404 ─
{
  const ps = read("server/routes/productionSiem.ts");
  // Only 'active' connectors receive alerts; a revoked token (401/403) or wrong URL
  // (404) flagged healthy would silently drop every dispatch.
  ok(/resp\.status < 500 && resp\.status !== 401 && resp\.status !== 403 && resp\.status !== 404/.test(ps),
    "productionSiem.ts integration Test: auth-failure/not-found responses must fail the reachability test, not activate the connector");
}

// ── 290. ExQL alerts source must filter sourceIp/destinationIp via metadata JSONB, not 1=1 ─
{
  const eq = read("server/exqlEngine.ts");
  // buildAlertCondition had no IP case → fell to `1=1`, so `alerts ip:X` returned
  // EVERY alert. alerts keep IPs in metadata->>'sourceIp'/'destinationIp'.
  ok(/\$\{alerts\.metadata\}->>\$\{key\}/.test(eq),
    "exqlEngine.ts buildAlertCondition: sourceIp/destinationIp must map to alerts.metadata JSONB, not fall through to 1=1");
}

// ── 291. ExQL offenses where_or must not emit a non-existent IP column (500) ─
{
  const eq = read("server/exqlEngine.ts");
  // `offenses | where sourceIp = .. OR ..` routed through generic buildCondition,
  // emitting `"sourceIp" = ..` → column-does-not-exist → 500. A field-aware mapper
  // now routes IP fields to the description/title text match instead.
  ok(/const buildOffenseFieldCond = /.test(eq) &&
     /group\.map\(f => buildOffenseFieldCond\(f\)\)/.test(eq),
    "exqlEngine.ts offenses where_or: IP fields must route through buildOffenseFieldCond, not emit a non-existent column");
}

// ── 292. UEBA credential-use baseline must be built over authentication logs only ─
{
  const ue = read("server/uebaEngine.ts");
  // distinctIpsPerHour was built over ALL categories but the detector observes
  // auth-only IPs → the network-chatter-inflated mean/stddev suppressed T1078.
  ok(/if \(l\.category !== "authentication" \|\| !l\.sourceIp\) continue;/.test(ue),
    "uebaEngine.ts: distinctIpsPerHour baseline must filter to category==authentication (same predicate as detectUnusualCredentialUse)");
}

// ── 293. BLADE alert/offense category must map from the MITRE tactic name, not compare tokens ─
{
  const ue = read("server/uebaEngine.ts");
  // `["reconnaissance","data_exfil"].includes(anomaly.mitreTactic)` was always false
  // (mitreTactic is a tactic NAME like "Discovery"/"Exfiltration") → every alert was
  // "intrusion", every offense "anomalous_behavior". Use an explicit tactic→category map.
  ok(/const BLADE_TACTIC_TO_CATEGORY: Record<string, string> = \{[\s\S]{0,120}"Discovery": "reconnaissance"/.test(ue) &&
     !/\["reconnaissance", "data_exfil"\]\.includes\(anomaly\.mitreTactic\)/.test(ue),
    "uebaEngine.ts: BLADE category must map from MITRE tactic name (BLADE_TACTIC_TO_CATEGORY), not the always-false token includes");
}

// ── 294. Cloud-API poller must credit accepted events, not the raw (re-fetched) page size ─
{
  const cp = read("server/cloudApiPoller.ts");
  // Crediting entries.length counted shed events and re-counted accepted ones on every
  // held-cursor re-fetch, inflating events_received/events_last_hour.
  ok(/const accepted = entries\.length - enqueueDropped;/.test(cp) &&
     /eventsReceived: sql`COALESCE\(events_received, 0\) \+ \$\{accepted\}`/.test(cp),
    "cloudApiPoller.ts: eventsReceived/eventsLastHour must credit accepted (entries.length - dropped), not the re-fetched page size");
}

// ── 295. ExQL ClickHouse long-range totalCount must not over-count under residual filters ─
{
  const eq = read("server/exqlEngine.ts");
  // chTotal counts only the pushed-down predicates; with residual filters (action/port/…)
  // Math.max(pgTotal, chTotal) reported the entire window. Use pgTotal + filtered CH rows.
  // The condition also admits `|| chTotal < 0`: the count is now SKIPPED on exactly
  // that branch (withTotal:false — its answer was discarded anyway), and -1 marks
  // "not computed", so the guard keeps the sentinel out of a reported total even if
  // the two conditions ever drift.
  // The condition may be written inline or hoisted to a name (it now is, because
  // the floor-detection below reuses it). Either spelling is fine; it must be
  // THIS condition selecting THIS pair of expressions. Pinning the inline form
  // failed on a pure rename, which tests the text rather than the invariant.
  const eqCode = eq.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  const hoisted = eqCode.match(/const (_\w+) = tierResidualFilters\.length > 0 \|\| chTotal < 0;/);
  const condToken = hoisted ? hoisted[1] : "tierResidualFilters\\.length > 0(?: \\|\\| chTotal < 0)?";
  ok(new RegExp(`totalCount = (?:${condToken})\\s*\\?\\s*pgTotal \\+ chFiltered\\.length\\s*:\\s*Math\\.max\\(pgTotal, chTotal\\)`).test(eqCode),
    "exqlEngine.ts CH long-range: totalCount must use pgTotal + residual-filtered CH count when residual filters exist, not Math.max(pgTotal, chTotal)");

  // …and that sum is a FLOOR whenever the CH page came back full, because
  // chFiltered.length counts matches within the PAGE, not within the range. It
  // must be labelled: "1,247 results" for a query with half a million matches is
  // a number an analyst closes an investigation on.
  ok(/_totalIsFloor = _residualTotal && chRows\.length >= _chFetchCap/.test(eqCode)
    && /totalCountIsLowerBound: true, incomplete: true/.test(eqCode),
    "exqlEngine.ts CH long-range: a page-capped total is flagged totalCountIsLowerBound + incomplete, not reported as an exact count");
}

// ── 296. Sigma list-of-maps selection must OR its sub-maps, not AND (silent dead rule) ─
{
  const si = read("server/sigmaImporter.ts");
  // Flattening a list-of-maps selection AND'd the alternatives, so a rule like
  // `- Image|endswith: \net.exe` / `- Image|endswith: \net1.exe` required BOTH
  // strings in one event and never fired. Route through the OR combinator.
  // Round 359 extended the branch to also map bare-string list-items to keyword
  // conditions, but object items still route through parseSelectionBlock and the
  // whole list still goes through combineOrBranches (never a flat AND).
  ok(/parseSelectionBlock\(item as Record<string, unknown>\)/.test(si) &&
     /selections\[key\] = combineOrBranches\(branches\);/.test(si) &&
     !/const branches = value\s*\n\s*\.filter\(\(item\) => typeof item === 'object'/.test(si),
    "sigmaImporter.ts: list-of-maps selection must route through combineOrBranches (OR), not flatten into an AND");
}

// ── 297. Agent register form must not send a `status` the strict server schema rejects ─
{
  const ag = read("client/src/pages/agents.tsx");
  // POST /api/agents uses a .strict() schema without `status`; a defaultValues.status
  // made every Register-Agent request 400. It must not be in the create defaults.
  ok(!/defaultValues:\s*\{[\s\S]{0,400}status:\s*"active"/.test(ag),
    "agents.tsx: Register form defaultValues must not include `status` (server POST schema is .strict() and rejects it → 400)");
}

// ── 298. Role create must accept and persist the user-entered displayName ─
{
  const mr = read("server/routes/missingRoutes.ts");
  ok(/displayName: z\.string\(\)\.max\(100\)\.optional\(\)/.test(mr) &&
     /displayName: parsed\.data\.displayName \?\? parsed\.data\.name/.test(mr),
    "missingRoutes.ts: roleCreateSchema must accept displayName and store it (fall back to name only when absent)");
}

// ── 299. Integration Connector Type dropdown must use the server enum, not source/destination/bidirectional ─
{
  const it = read("client/src/pages/integrations.tsx");
  ok(!/<SelectItem value="destination">/.test(it) && !/<SelectItem value="bidirectional">/.test(it) &&
     /<SelectItem value="threat_intel">/.test(it),
    "integrations.tsx: connectorType options must match the server enum (ticketing/notification/…), not source/destination/bidirectional");
}

// ── 300. Log-source schema must accept a blank apiEndpoint and persist sourceIp ─
{
  const ps = read("server/routes/productionSiem.ts");
  // A bare .url() rejected the client's "" for non-cloud sources → create/edit 400'd.
  ok(/apiEndpoint: z\.preprocess\(\(v\) => \(v === "" \? undefined : v\), z\.string\(\)\.url\(\)/.test(ps),
    "productionSiem.ts logSourceCreateSchema: blank apiEndpoint ('') must be treated as unset, not fail .url()");
  // sourceIp was stripped (absent from schema) so the device IP silently vanished.
  ok(/sourceIp: z\.string\(\)\.max\(255\)\.optional\(\)\.nullable\(\),/.test(ps),
    "productionSiem.ts logSourceCreateSchema: must include sourceIp so the device IP/CIDR is persisted");
}

// ── 301. Cloud-API source Test must read parse fields from pollCredentials, not phantom columns ─
{
  const ps = read("server/routes/productionSiem.ts");
  // eventsPath/timestampField/messageField live in pollCredentials (JSONB); reading
  // source.eventsPath (undefined) made Test always report 0 events for a healthy source.
  ok(/eventsPath: _creds\?\.eventsPath,/.test(ps) &&
     !/eventsPath: source\.eventsPath as any,/.test(ps),
    "productionSiem.ts log-source Test: cloud_api probe must read eventsPath/timestampField/messageField from pollCredentials, not non-existent top-level columns");
}

// ── 302. Cloudflare EDR collector must read the real HTTP-method field ─
{
  const ec = read("server/edrCollectors.ts");
  ok(/event\.ClientRequestMethod as string \| undefined/.test(ec),
    "edrCollectors.ts Cloudflare: HTTP method must read ClientRequestMethod (the phantom ClientRequestHTTPMethodName left method blank)");
}

// ── 303. GitHub audit EDR collector must extract the actor source IP ─
{
  const ec = read("server/edrCollectors.ts");
  ok(/sourceIp: \(event\.actor_ip as string \| undefined\) \?\? undefined,/.test(ec),
    "edrCollectors.ts GitHub audit: must extract actor_ip into sourceIp (was dropped, breaking IP correlation)");
}

// ── 304. Dashboard offense stats must bucket false_positive as resolved (total = open + resolved) ─
{
  const rt = read("server/routes.ts");
  ok(/r\.status === 'resolved' \|\| r\.status === 'closed' \|\| r\.status === 'false_positive'/.test(rt),
    "routes.ts dashboard offense stats: false_positive must count as resolved (matches the sibling metrics query) so total = open + resolved");
}

// ── 305. Data-export webhook whitelist must accept the granular event ids the UI emits ─
{
  const de = read("server/dataExportRoutes.ts");
  // The UI emits alert.created/offense.created/log.critical/log.warning; the old
  // whitelist held only base categories → every selection filtered to [] and the
  // webhook saved with no events (user's choice silently discarded).
  ok(/"alert\.created", "offense\.created", "log\.critical", "log\.warning"/.test(de),
    "dataExportRoutes.ts: VALID_EVENTS must include the granular ids the UI sends, or webhooks save with zero events");
}

// ── 306. AI log search must honor the Category/Source dropdown filters ─
{
  const rt = read("server/routes.ts");
  ok(/const \{ query, timeRange, startDate, endDate, logLevel, category, source, tenantId \} = req\.body;/.test(rt) &&
     /_prefix\.push\(`category:\$\{_cat\}`\)/.test(rt),
    "routes.ts /api/logs/ai-search: category/source must be read from the body and applied to the query (were silently ignored)");
}

// ── 307. Sigma preview UI must guard on a missing `converted` (error rules) ─
{
  const sr = read("client/src/pages/sigma-rules.tsx");
  ok(/!preview\.converted \? \(/.test(sr),
    "sigma-rules.tsx: preview map must guard on !preview.converted (server returns {sigma,error} for unconvertible rules → white-screen crash)");
}

// ── 308. Alert investigate/enrich must be exempt from the /api/alerts→/api/siem/alerts rewrite ─
{
  const rt = read("server/routes.ts");
  ok(/from === "\/api\/alerts" && \/\^\\\/api\\\/alerts\\\/\[\^\/\]\+\\\/\(investigate\|enrich\)\$\/\.test\(path\)/.test(rt),
    "routes.ts prefix rewriter: /api/alerts/:id/{investigate,enrich} must be exempted so they reach their handlers, not 404 in the siem router");
}

// ── 309. Report Generator must offer only server-supported formats (csv/json) ─
{
  const rg = read("client/src/components/ReportGenerator.tsx");
  // The server supports csv/json only and silently coerced pdf/excel → csv.
  ok(/useState\("csv"\)/.test(rg) && !/onClick=\{\(\) => setFormat\("pdf"\)\}/.test(rg),
    "ReportGenerator.tsx: export format buttons must be csv/json (server produces those), not pdf/excel which silently became csv");
}

// ── 310. Offense AI-summary must not present a failed AI call as a "no threats" result ─
{
  const rt = read("server/routes.ts");
  // callAIForAnalysis returns success:false WITHOUT throwing (unsupported modelType,
  // SSRF-blocked endpoint); the route turned its empty threats into a reassuring
  // "no threats identified" summary on a real offense. Must fall back to the template.
  ok(/if \(!result\.success \|\| result\.isRuleBased\) \{[\s\S]{0,700}aiResponse = generateOffenseTemplate\(offense, summaryType\);/.test(rt),
    "routes.ts offense ai-summary: a failed/rule-based AI result must fall back to generateOffenseTemplate, not a false 'no threats' summary");
}

// ── 311. Only a superadmin may edit the platform-wide (null-tenant) default retention policy ─
{
  const st = read("server/storage.ts");
  // The old unconditional `OR tenantId IS NULL` let a tenant admin edit the global
  // default → cross-tenant premature deletion (every tenant without its own policy
  // falls back to it). Gate the NULL branch on isSuperAdmin.
  ok(/updateRetentionPolicyWithTenantCheck\(id: string, tenantId: string, policy: Partial<RetentionPolicy>, isSuperAdmin = false\)/.test(st) &&
     /isSuperAdmin\s*\?\s*sql`\(\$\{retentionPolicies\.tenantId\} = \$\{tenantId\} OR \$\{retentionPolicies\.tenantId\} IS NULL\)`/.test(st),
    "storage.ts updateRetentionPolicyWithTenantCheck: the null-tenant (platform default) branch must be gated on isSuperAdmin");
  const rt = read("server/routes.ts");
  ok(/updateRetentionPolicyWithTenantCheck\(req\.params\.id, tenantId, validation\.data, !!\(req as any\)\.isSuperAdmin\)/.test(rt),
    "routes.ts PATCH /api/retention-policies/:id must pass isSuperAdmin to the tenant-checked update");
}

// ── 312. Tenant create must range-validate apiQuotaPerMinute (no negative lockout) ─
{
  const rt = read("server/routes.ts");
  // A negative apiQuotaPerMinute makes `count > -1` true every request → the tenant
  // is 429-locked out of the whole API from creation. Mirror the PATCH validation.
  ok(/tenantData\.apiQuotaPerMinute != null && \(!Number\.isInteger\(tenantData\.apiQuotaPerMinute\) \|\| tenantData\.apiQuotaPerMinute < 0\)/.test(rt),
    "routes.ts POST /api/tenants: apiQuotaPerMinute must be validated as a non-negative integer on create");
}

// ── 313. Direct HTTP ingest must normalize malformed timestamps (no Invalid Date) ─
{
  const rt = read("server/routes.ts");
  // new Date("bad") → Invalid Date → RangeError at the DB insert → 500 + poisoned
  // batch flush. Both the JSON and RFC3164 branches must route through safeDate.
  ok(/const safeDate = \(v\?: any\): Date =>/.test(rt) &&
     /timestamp: safeDate\(item\.timestamp \?\? item\["@timestamp"\]\)/.test(rt) &&
     /timestamp: safeDate\(`\$\{rfc3164\[2\]\} \$\{new Date\(\)\.getFullYear\(\)\}`\)/.test(rt),
    "routes.ts /api/logs/ingest: JSON and RFC3164 timestamps must go through safeDate (isNaN → now), not raw new Date()");
}

// ── 314. Cluster update delivery must fail closed in production without an allowlist ─
{
  const us = read("server/updateService.ts");
  // An unset CLUSTER_NODE_ALLOWLIST let CLUSTER_KEY (RCE-on-delivery) go to any
  // DB-listed node IP. In production, refuse unless an explicit override is set.
  ok(/process\.env\.NODE_ENV === "production" && process\.env\.EXSIEM_ALLOW_UNPINNED_CLUSTER_NODES !== "true"/.test(us) &&
     /return false;/.test(us),
    "updateService.ts: cluster key delivery must fail closed in production when CLUSTER_NODE_ALLOWLIST is unset");
}

// ── 315. VERSION file must match package.json AND the README banner (no drift) ─
{
  const pkg = JSON.parse(read("package.json"));
  const versionFile = read("VERSION").trim();
  ok(pkg.version === versionFile,
    `VERSION (${versionFile}) must match package.json version (${pkg.version}) — updateService reports currentVersion from VERSION`);
  // F-010: the README banner drifted (said 2.343.0 while VERSION/package.json were
  // 2.344.0). The banner is the first thing an operator reads to identify the
  // release, so pin it to the same source of truth.
  const readme = read("README.md");
  const banner = readme.match(/\*\*Version (\d+\.\d+\.\d+)\*\*/);
  ok(!!banner, "README.md must carry a **Version X.Y.Z** banner");
  ok(banner?.[1] === pkg.version,
    `README banner version (${banner?.[1]}) must match package.json/VERSION (${pkg.version}) — F-010 stale-banner guard`);
}

// ── 316. Postgres quick wins: connection budget, N+1 rollup, index dedup ─
{
  const dbts = read("server/db.ts");
  // DB_POOL_MAX default lowered to 50 (was 100 = server max_connections, no headroom).
  ok(/DB_POOL_MAX\s*\?\?\s*"50"/.test(dbts),
    "db.ts POOL_TOTAL_MAX must default to 50, not the server's own max_connections");
  // Copy-pool floor is a true share (4), not the old 8 that broke divide-across-workers.
  ok(/(?:const|let) COPY_POOL_SIZE = Math\.max\(\s*4,/.test(dbts) && !/(?:const|let) COPY_POOL_SIZE = Math\.max\(\s*8,/.test(dbts),
    "db.ts COPY_POOL_SIZE floor must be 4 (a true per-worker share), not 8");
  // Boot-time combined-budget check errors when the cluster total exceeds the ceiling.
  ok(/clusterTotal > DB_MAX_CONNECTIONS/.test(dbts) && /connection budget/.test(dbts),
    "db.ts must log the combined connection budget and error if it exceeds DB_MAX_CONNECTIONS");

  const st = read("server/storage.ts");
  // Batched status rollup exists (kills the per-batch N+1).
  ok(/getAgentQueryStatusesByBatch\(tenantId: string, batchIds: string\[\]\)/.test(st) &&
     /inArray\(agentQueries\.queryBatchId, batchIds\)/.test(st),
    "storage.ts must expose getAgentQueryStatusesByBatch using a single inArray query");
  const rt = read("server/routes.ts");
  ok(/getAgentQueryStatusesByBatch\(tenantId, batches\.map/.test(rt) &&
     !/for \(const b of batches\)[\s\S]{0,400}getAgentQueries\(tenantId, \{ queryBatchId: b\.id/.test(rt),
    "routes.ts /api/agents/queries/batches must batch the status rollup, not call getAgentQueries per batch");

  const opt = read("server/dbOptimize.ts");
  // Duplicate index CREATEs removed; their DROPs added so existing installs shed them.
  ok(!/CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_alerts_dashboard /.test(opt) &&
     /DROP INDEX CONCURRENTLY IF EXISTS idx_alerts_dashboard/.test(opt),
    "dbOptimize.ts must not re-create idx_alerts_dashboard (dup of idx_alerts_tenant_status_sev) and must drop it");
  ok(!/CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_log_offense_map_offense /.test(opt) &&
     /DROP INDEX CONCURRENTLY IF EXISTS idx_log_offense_map_offense/.test(opt),
    "dbOptimize.ts must not re-create idx_log_offense_map_offense (dup of schema idx_log_offense_mapping_offense) and must drop it");
  // The three verified missing indexes are present.
  ok(/idx_offenses_tenant_updated ON offenses \(tenant_id, last_updated DESC, id DESC\)/.test(opt) &&
     /idx_attack_paths_offense ON attack_paths \(offense_id, created_at DESC\)/.test(opt) &&
     /idx_webhook_logs_webhook_created ON webhook_logs \(webhook_id, created_at DESC\)/.test(opt),
    "dbOptimize.ts must create the three query-verified indexes (offenses list sort, attack_paths by offense, webhook_logs history)");

  // security_logs is the 500k-EPS ingest table, so a redundant index there is
  // write amplification on the hottest write in the product. Two were measured
  // redundant against a live 627k-row table:
  //   (tenant_id, timestamp)  ==  (tenant_id, timestamp DESC)  — a btree is
  //     scanned BACKWARD at no cost (EXPLAIN confirms "Index Scan Backward"), so
  //     with the leading column pinned by equality the two are interchangeable.
  //   (source_ip)  is a strict PREFIX of  (source_ip, category, timestamp).
  // Both must be gone from BOTH declaration sites — schema.ts (db:push) and
  // dbOptimize (boot) — or one silently recreates what the other drops.
  const sch = read("shared/schema.ts");
  ok(!/index\("idx_security_logs_tenant_timestamp"\)/.test(sch)
     && /DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_tenant_timestamp/.test(opt),
    "security_logs (tenant_id, timestamp) is not declared in schema.ts and IS dropped at boot (redundant with the DESC twin)");
  ok(!/index\("idx_security_logs_source_ip"\)\.on\(table\.sourceIp\)/.test(sch)
     && /DROP INDEX CONCURRENTLY IF EXISTS idx_security_logs_source_ip/.test(opt),
    "security_logs (source_ip) is not declared in schema.ts and IS dropped at boot (prefix of source_ip_category_ts)");
  // …and the index each drop RELIES on must still be created, or the drop turns
  // a redundant index into a missing one.
  ok(/idx_security_logs_tenant_ts ON security_logs \(tenant_id, timestamp DESC\)/.test(opt),
    "…the surviving (tenant_id, timestamp DESC) index is still created");
  ok(/index\("idx_security_logs_source_ip_category_ts"\)/.test(sch),
    "…the surviving (source_ip, category, timestamp) index is still declared");
  // Orphans: in deployed databases but declared nowhere in code (rename leftovers).
  for (const orphan of ["idx_soar_executions_status", "idx_soar_playbooks_tenant_enabled"]) {
    ok(new RegExp(`DROP INDEX CONCURRENTLY IF EXISTS ${orphan}`).test(opt)
       && !new RegExp(`CREATE INDEX[^\\n]*${orphan} `).test(opt) && !sch.includes(`"${orphan}"`),
      `orphan index ${orphan} is dropped at boot and declared nowhere`);
  }
  // The ratchet that re-derives all of the above from pg_index, so the two
  // declaration sites can never silently drift back apart.
  const audit = read("tools/pg-index-audit.mjs");
  ok(/GROUP BY tbl, cols, amname, pred, exprs, indisunique/.test(audit),
    "pg-index-audit groups duplicates by ACCESS METHOD too (a btree and a GIN on one column are not duplicates)");
  ok(/a\.cols = b\.cols\[1:array_length\(a\.cols, 1\)\]/.test(audit),
    "…and detects prefix redundancy, not just exact duplicates");
  ok(JSON.parse(read("package.json")).scripts?.["verify:pg-indexes"]?.includes("pg-index-audit.mjs"),
    "…and is exposed as npm run verify:pg-indexes");

  // PostgreSQL does NOT index a foreign key automatically, so every DELETE of a
  // PARENT row scans the whole child table, per FK, to prove nothing references
  // it. correlation_rules is 74 MB / 76,734 rows and grows with every tenant, so
  // deleting a user (offboarding, the cleanup tools) was a Parallel Seq Scan of
  // 9,413 buffers / 60 ms on 4 workers — measured 9,413 -> 2 buffers and
  // 60.6 ms -> 0.007 ms once indexed, with the hot last_triggered UPDATE path
  // showing NO regression (created_by never changes, so those stay HOT updates).
  ok(/idx_correlation_rules_created_by ON correlation_rules \(created_by\)/.test(opt),
    "dbOptimize indexes correlation_rules.created_by (a user delete no longer seq-scans 74 MB of rules)");
  // The attack_path_edges FKs are ON DELETE CASCADE, so the scan is on the delete
  // path itself and the causality engine expires paths continuously.
  for (const col of ["attack_path_id", "source_node_id", "target_node_id"]) {
    ok(new RegExp(`ON attack_path_edges \\(${col}\\)`).test(opt),
      `dbOptimize indexes attack_path_edges.${col} (ON DELETE CASCADE must locate children)`);
  }
  // …and the audit detects the class, with the deliberate non-additions recorded
  // as judgements rather than silently ignored (an index is a write cost too).
  ok(/UNINDEXED_FK_SQL/.test(audit) && /FK_ACCEPTED/.test(audit),
    "pg-index-audit detects unindexed foreign keys and records the deliberate exceptions with reasons");
  ok(/array_length\(c\.conkey, 1\) = 1/.test(audit),
    "…restricted to single-column FKs (a composite FK needs a leading-column match, which is a judgement)");
}

// ── 317. UI must not hardcode the app version (display drift v2.0.0 vs 2.29x) ─
{
  const shell = read("client/src/components/AppShell.tsx");
  const brand = read("client/src/pages/branding.tsx");
  // The header showed a stale hardcoded "v2.0.0"; it must render the injected
  // build-time __APP_VERSION__ (single source of truth = package.json).
  ok(/v\{__APP_VERSION__\}/.test(shell) && !/>v2\.0\.0</.test(shell) &&
     /v\{__APP_VERSION__\}/.test(brand) && !/>v2\.0\.0</.test(brand),
    "client version header must render __APP_VERSION__, not a hardcoded v2.0.0");
}

// ── 318. Vite must inject __APP_VERSION__ from package.json at build time ─
{
  const vc = read("vite.config.ts");
  ok(/__APP_VERSION__: JSON\.stringify\(appVersion\)/.test(vc) &&
     /readFileSync\(path\.resolve\(import\.meta\.dirname, "package\.json"\)/.test(vc),
    "vite.config.ts must define __APP_VERSION__ from package.json so the UI version stays in sync");
}

// ── 319. vite.config version read must not throw at bundled-server boot ─
{
  const vc = read("vite.config.ts");
  // server/index.ts imports vite.config (for setupVite), so it is bundled into
  // dist/index.js. The top-level readFileSync(import.meta.dirname/package.json)
  // resolves to dist/ (no package.json) in production → threw ENOENT and crashed
  // the server at boot. The read MUST be wrapped so it falls back instead of throwing.
  ok(/let appVersion = "0\.0\.0";\s*\n\s*try \{[\s\S]{0,240}readFileSync\(\s*path\.resolve\(import\.meta\.dirname, "package\.json"\)/.test(vc) &&
     /\} catch \{/.test(vc),
    "vite.config.ts: the package.json version read must be wrapped in try/catch (bundled into dist/index.js; dist has no package.json → boot crash)");
}

// ── 320. Boot-time index optimization must be leader-gated AND serialized (no PG deadlock) ─
{
  const ix = read("server/index.ts");
  // optimizeDatabase() + optimizeBrinIndexes() both issue CREATE/DROP INDEX
  // CONCURRENTLY on security_logs; running them as parallel un-awaited promises
  // (and on every node, not leader-gated) deadlocked at the PG level.
  ok(/onBecomeLeader\(\(\) => \{\s*optimizeDatabase\(\)\s*\.then\(\(\) => optimizeBrinIndexes\(\)\)/.test(ix) &&
     !/optimizeDatabase\(\)\.catch\([\s\S]{0,80}optimizeBrinIndexes\(\)\.catch\(/.test(ix),
    "index.ts: DB index optimization must be leader-gated and chained (serialized), not two concurrent un-awaited promises");
}

// ── 321. Graceful shutdown must stop accepting new connections (server.close) ─
{
  const ix = read("server/index.ts");
  ok(/const gracefulShutdown = async[\s\S]{0,900}server\.close\(\)/.test(ix),
    "index.ts gracefulShutdown: must call server.close() to drain, not sever in-flight requests at process.exit");
}

// ── 322. health VERSION read must resolve from cwd, not the bundled module dir ─
{
  const h = read("server/routes/health.ts");
  // __dirname-relative read resolved to dist/../../VERSION in the bundled prod
  // server → ENOENT → stale '2.0.0'. Read from process.cwd()/VERSION (+ INSTALL_DIR).
  ok(/join\(process\.cwd\(\), 'VERSION'\)/.test(h) &&
     !/join\(__dirname, '\.\.\/\.\.', 'VERSION'\)/.test(h),
    "health.ts: _appVersion must read VERSION from process.cwd(), not __dirname (bundled into dist/ → wrong path)");
}

// ── 323. Forensic HTML report must render from JSON-normalized evidence (verify parity) ─
{
  const fe = read("server/forensicExporter.ts");
  // Date columns rendered differently on export (Date) vs verify (ISO string from
  // re-parsed JSON) → verifyBundleIntegrity falsely reported real bundles TAMPERED.
  ok(/const reportHtml = buildHtmlReport\(JSON\.parse\(JSON\.stringify\(evidenceForExport\)\), bundle\)/.test(fe),
    "forensicExporter.ts: reportHtml must render from a JSON-normalized evidence copy so export matches the verify regeneration");
}

// ── 324. Go ClickHouse DSN parser must strip ?query from the authority (no /db needed) ─
{
  const cg = read("go-processor/internal/writer/clickhouse.go");
  ok(/if q := indexOf\(authority, "\?"\); q >= 0 \{\s*authority = authority\[:q\]\s*\}/.test(cg),
    "clickhouse.go dsnParts: must strip a trailing ?query from the authority even without a /db path (else hostPort keeps the query and Open fails)");
}

// ── 325. IOC enrichment worker query must be valid Postgres (DISTINCT ON, not DISTINCT+ORDER BY) ─
{
  const ie = read("server/iocEnrichmentService.ts");
  // `SELECT DISTINCT source_ip ... ORDER BY timestamp` throws 42P10 on every tick
  // (ORDER BY expr not in the select list) and the .catch swallowed it → the
  // background enrichment worker was permanently inert. DISTINCT ON is valid and
  // keeps the newest row per source_ip.
  ok(/SELECT DISTINCT ON \(source_ip\) source_ip, timestamp[\s\S]{0,400}ORDER BY source_ip, timestamp DESC/.test(ie),
    "iocEnrichmentService.ts: recent-source-ip scan must use DISTINCT ON (source_ip) with a matching ORDER BY prefix (a plain SELECT DISTINCT + ORDER BY timestamp is invalid Postgres 42P10)");
}

// ── 326. ROI "Threats Blocked" must count only resolved offenses, never false positives ─
{
  const rt = read("server/routes.ts");
  // false_positive offenses were determined NOT to be threats; folding them into
  // threatsBlocked inflated the security-value card (they are already surfaced as
  // falsePositivesReduced). Every dollar figure in the handler excludes FPs.
  ok(/threatsBlocked: resolvedOffenses\.length,/.test(rt),
    "routes.ts ROI metrics: threatsBlocked must be resolvedOffenses.length only (must NOT add falsePositiveOffenses.length)");
  ok(!/threatsBlocked: resolvedOffenses\.length \+ falsePositiveOffenses\.length/.test(rt),
    "routes.ts ROI metrics: threatsBlocked must not fold in falsePositiveOffenses.length");
}

// ── 327. dashboard-stats DB-error fallback must count false_positive as resolved (parity with primary path) ─
{
  const rt = read("server/routes.ts");
  // The primary aggregate path counts false_positive as resolved; the catch
  // fallback dropped it, so total != open+resolved when the aggregate query failed.
  ok(/if \(o\.status === 'open' \|\| o\.status === 'investigating'\) open\+\+;[\s\S]{0,400}else if \(o\.status === 'resolved' \|\| o\.status === 'closed' \|\| o\.status === 'false_positive'\) resolved\+\+;/.test(rt),
    "routes.ts dashboard-stats fallback: the in-memory tally must count false_positive as resolved, mirroring the primary aggregate path");
}

// ── 328. Dependency scan must only resolve findings for ecosystems actually assessed this run ─
{
  const vs = read("server/vulnScanner.ts");
  // An ecosystem never scanned (all deps filtered out as unsupported/version-less)
  // is absent from incompleteEcos, so its open findings would fall through to
  // resolved. A malicious agent submitting a junk-ecosystem dep list could clear
  // all its own app-dep vuln findings — a visibility evasion. Guard on scannedEcos.
  ok(/const scannedEcos = new Set\(byEcosystem\.keys\(\)\);/.test(vs),
    "vulnScanner.ts runDependencyScan: must compute scannedEcos from byEcosystem.keys() (ecosystems actually assessed)");
  ok(/if \(!scannedEcos\.has\(feco\) \|\| incompleteEcos\.has\(feco\)\) continue;/.test(vs),
    "vulnScanner.ts runDependencyScan: resolve loop must skip ecosystems not assessed this run (a non-scan is not a clean bill of health)");
}

// ── 329. Go RFC5424 syslog must delegate firewall payloads to parseIPTables ─
{
  const pg = read("go-processor/internal/parser/parser.go");
  // reSys5424 is dispatched before reSys3164, so without this a UFW/iptables log
  // forwarded over RFC5424 was parsed as plain syslog and every netfilter field
  // (SRC/DST/DPT/PROTO/action) dropped — the same class Round 123 fixed for 3164.
  ok(/if len\(m\) > 8 && reIPTables\.MatchString\(m\[8\]\) \{[\s\S]{0,80}parseIPTables\(line\)/.test(pg),
    "parser.go parseSyslog5424: must delegate netfilter payloads (m[8]) to parseIPTables, mirroring the RFC3164 path");
}

// ── 330. Integration test switch must cover every dispatched provider (twilio etc.) ─
{
  const is = read("server/integrationService.ts");
  // testIntegrationConnection is the ONLY path that flips a connector to 'active';
  // a provider missing here hit the default → status 'error' → never dispatched.
  // twilio is in the create-schema enum, so SMS alerting was fully unusable.
  ok(/case 'twilio':\s*\n\s*return sendTwilioNotification/.test(is),
    "integrationService.ts testIntegrationConnection: must have a twilio case (else the connector can never reach 'active')");
  ok(/case 'google_chat':[\s\S]{0,400}case 'splunk_hec':/.test(is),
    "integrationService.ts testIntegrationConnection: must also cover google_chat/victorops/splunk_on_call/splunk_hec (dispatched providers)");
}

// ── 331. Off-hours/geo correlation rules must ship disabled (unimplemented ruleLogic keys) ─
{
  const ob = read("server/outOfBoxRules.ts");
  // These rules' real selectivity lives in ruleLogic.timeCondition/geoFilter, which
  // have no reader; with threshold:1 they fired on every benign login/RDP session.
  ok(/isEnabled: rule\.isEnabled \?\? true/.test(ob),
    "outOfBoxRules.ts: the seed insert must honor a per-rule isEnabled flag (default true)");
  ok(/geoFilter: "unusual_country" \}[\s\S]{0,700}isEnabled: false/.test(ob),
    "outOfBoxRules.ts: the RDP-unusual-country rule (geoFilter, no engine reader) must ship isEnabled:false");
  ok(/timeCondition: "outside_business_hours" \}[\s\S]{0,700}isEnabled: false/.test(ob),
    "outOfBoxRules.ts: the off-hours rule (timeCondition, no engine reader) must ship isEnabled:false");
}

// ── 332. entity-profiling sightings must read seenAt (the real column), not timestamp ─
{
  const ep = read("client/src/pages/entity-profiling.tsx");
  // entity_sightings has no `timestamp` column (seenAt/createdAt); the route returns
  // raw rows, so `s.timestamp` was always undefined → the date always rendered "—".
  ok(/new Date\(s\.seenAt\)/.test(ep) && !/s\.timestamp/.test(ep),
    "entity-profiling.tsx: sighting date must read s.seenAt (there is no timestamp column)");
}

// ── 333. Update-center history must unwrap the JSON { log } response, not read res.text() ─
{
  const uc = read("client/src/pages/update-center.tsx");
  // The endpoint returns application/json { log: "..." }; res.text() rendered the
  // JSON-escaped blob on one line and defeated the empty-state check.
  ok(/const json = await res\.json\(\)[\s\S]{0,120}json\?\.log/.test(uc),
    "update-center.tsx: history queryFn must parse JSON and unwrap json.log (not res.text())");
}

// ── 334. data-fields sampleValues must not be double-encoded before the jsonb column ─
{
  const ps = read("server/routes/productionSiem.ts");
  // Drizzle serializes jsonb; pre-stringifying stored a JSON string and broke the
  // client's Array.isArray re-population on edit. Pass the array through raw.
  ok(!/sampleValues: validatedData\.sampleValues \? JSON\.stringify/.test(ps),
    "productionSiem.ts data-fields: must NOT JSON.stringify sampleValues before the jsonb column (double-encode)");
}

// ── 335. observability budget card must read the fields the server emits (remaining/over) ─
{
  const ob = read("client/src/pages/observability.tsx");
  // Server budget object emits token accounting only; costUsed/costLimit/alerts were
  // never returned, so the cost card rendered a bare "$" and alerts were always empty.
  ok(!/data\.budget\.costUsed|data\.budget\.costLimit|data\.budget\.alerts/.test(ob),
    "observability.tsx: budget card must not read costUsed/costLimit/alerts (server never emits them)");
  ok(/data\.budget\.remaining/.test(ob) && /data\.budget\.over/.test(ob),
    "observability.tsx: budget card must render the server's remaining/over token fields");
}

// ── 336. SOAR execution status badge must replace ALL underscores ─
{
  const sp = read("client/src/pages/soar-playbooks.tsx");
  // .replace("_", " ") only hit the first underscore, so completed_with_errors
  // rendered as "completed with_errors".
  ok(/execution\.status\.replace\(\/_\/g, " "\)/.test(sp),
    "soar-playbooks.tsx: execution status badge must use replace(/_/g, ' ') so multi-underscore statuses render fully");
}

// ── 337. network-hierarchy create form must send the required segmentType + schema securityZone enum ─
{
  const nh = read("client/src/pages/network-hierarchy.tsx");
  // segment_type is NOT NULL with no default → the form must include it or the
  // insert 400s; securityZone must use the schema enum (the old dmz/internal/secure
  // vocab never validated and made every badge gray).
  ok(/segmentType: segment\?\.segmentType \|\| "internal"/.test(nh),
    "network-hierarchy.tsx: create form must include segmentType (schema column is NOT NULL, no default)");
  ok(/case "trusted":[\s\S]{0,400}case "restricted":/.test(nh),
    "network-hierarchy.tsx: getSecurityZoneColor must switch on the schema securityZone enum (trusted/untrusted/restricted/public/guest)");
  ok(!/value="secure"/.test(nh),
    "network-hierarchy.tsx: securityZone Select must not offer the non-schema value 'secure'");
}

// ── 338. ai-models must not emit the non-enum modelType "azure" ─
{
  const am = read("client/src/pages/ai-models.tsx");
  // "azure" is not in the aiModels.modelType enum, so every Azure model creation
  // 400'd. Azure OpenAI is OpenAI-compatible and the inference path detects it from
  // the endpoint, so map to custom_api.
  ok(!/azure: "azure"/.test(am),
    "ai-models.tsx: providerToModelType must not map azure→'azure' (not in the modelType enum)");
  ok(/azure: "custom_api"/.test(am),
    "ai-models.tsx: Azure provider must map to custom_api (OpenAI-compatible; endpoint-detected)");
}

// ── 339. AI task-assignment schema enum must cover every advertised AI_TASK_TYPE ─
{
  const sc = read("shared/schema.ts");
  // AI_TASK_TYPES advertises these four, but the aiTaskAssignments.taskType enum
  // lacked them → assigning a model to those tasks 400'd (Test path accepted them,
  // so Test and Create disagreed).
  ok(/"correlation_rule_generation"/.test(sc) && /"compliance_checking"/.test(sc) &&
     /"vulnerability_assessment"/.test(sc) && /"forensic_analysis"/.test(sc),
    "schema.ts aiTaskAssignments.taskType: enum must include correlation_rule_generation/compliance_checking/vulnerability_assessment/forensic_analysis (advertised by AI_TASK_TYPES)");
}

// ── 340. ExQL residual filter must handle in_numeric/not_in_numeric (cold-tier port lists) ─
{
  const ex = read("server/exqlEngine.ts");
  // Multi-value port filters (port:22,3389) emit in_numeric/not_in_numeric. The
  // in-memory residual applyInMemoryFilter had no case → default:true → every
  // cold/CH-tier row matched (over-inclusive; NOT-form was a detection-evasion gap).
  ok(/case "in_numeric":[\s\S]{0,600}case "not_in_numeric":/.test(ex),
    "exqlEngine.ts applyInMemoryFilter: must handle in_numeric and not_in_numeric (else multi-port filters match every cold-tier row)");
  ok(/case "not_in_numeric":[\s\S]{0,500}rawVal === null \|\| rawVal === undefined\) return true/.test(ex),
    "exqlEngine.ts applyInMemoryFilter: not_in_numeric must be NULL-inclusive (matches the SQL path)");
}

// ── 341. PUT /api/scheduled-reports/:id must persist recipient updates ─
{
  const rt = read("server/routes.ts");
  // The PUT read `recipients` but the SET clause omitted it, so a recipient-list
  // update returned 200 yet the report kept emailing the old list forever.
  ok(/recipients  = COALESCE\(\$\{recipientPg\}::text\[\], recipients\)/.test(rt),
    "routes.ts PUT /scheduled-reports/:id: SET clause must update recipients (COALESCE so an omitted field is untouched)");
}

// ── 342. Report download dispatch must materialize the 'compliance' type (UI default) ─
{
  const rt = read("server/routes.ts");
  // 'compliance' is the scheduled-reports UI default type; omitting it from the
  // download dispatch regex dropped those reports to the metadata fallback (a
  // single row of report-table metadata instead of the tenant's data).
  ok(/\/incident\|summary\|offense\|executive\|weekly\|monthly\|threat\|compliance\/\.test\(type\)/.test(rt),
    "routes.ts report download: dispatch regex must include 'compliance' so the default report type materializes real data");
}

// ── 343. UEBA per-cycle anomaly cap must collapse duplicates BEFORE slicing ─
{
  const ue = read("server/uebaEngine.ts");
  // Several detectors emit one anomaly per matching log (same entityId+detectorName).
  // Slicing the pre-dedup list let one noisy entity's duplicates consume the whole
  // MAX_ANOMALIES_PER_CYCLE budget and drop DISTINCT detections. Collapse first.
  ok(/const collapsedAnomalies = new Map<string, DetectedAnomaly>\(\);[\s\S]{0,700}const toWrite = \[\.\.\.collapsedAnomalies\.values\(\)\]\.slice\(0, CONFIG\.MAX_ANOMALIES_PER_CYCLE\)/.test(ue),
    "uebaEngine.ts: the per-cycle anomaly cap must be applied to duplicates collapsed on (entityId, detectorName), not to the raw pre-dedup list");
}

// ── 344. UEBA persistence detector must word-bound event 7045 with a context gate ─
{
  const ue = read("server/uebaEngine.ts");
  // Bare `7045` matched any substring (e.g. "17045 files") → false persistence
  // anomaly. Require it word-bounded AND a service/event context token, mirroring
  // the evt1102 gate in detectLogClearing.
  ok(/const evt7045 = \/\\b7045\\b\/\.test\(msg\) && \/\(service\|event\|scm\|install\)\/i\.test\(msg\)/.test(ue),
    "uebaEngine.ts detectPersistenceMechanisms: event 7045 must be word-bounded (\\b7045\\b) and gated on a service/event context token");
  ok(!/scheduled\.\*task\.\*create\|schtasks\.\*\\\/create\|service\.\*install\|7045\|new-service/.test(ue),
    "uebaEngine.ts detectPersistenceMechanisms: the raw unbounded `7045` alternation must be removed");
}

// ── 345. AI inference endpoint pin must gate on loopback-literal, not modelType ─
{
  const amp = read("server/aiModelProvider.ts");
  // A local-typed model (ollama/vllm) can hold a public HOSTNAME endpoint
  // (LOCAL_AI_ENDPOINTS=http://gpu-box:port); keying the guardedFetch pin skip on
  // modelType left that hostname on the SDK's native fetch — an inference-time
  // DNS-rebind SSRF. Gate on the endpoint being a loopback literal instead.
  ok(/return !!endpoint && !this\.isLoopbackLiteralEndpoint\(endpoint\) && isAllowedFetchUrl\(endpoint, modelType\)/.test(amp),
    "aiModelProvider.shouldPinEndpoint: must pin any non-loopback custom endpoint (gate on isLoopbackLiteralEndpoint, not LOCAL_MODEL_TYPES)");
  ok(!/return !!endpoint && !LOCAL_MODEL_TYPES\.has\(modelType\) && isAllowedFetchUrl/.test(amp),
    "aiModelProvider.shouldPinEndpoint: the old modelType-keyed pin skip must be gone (it left local-typed remote endpoints unpinned)");
}

// ── 346. AI stream classifier must clamp category/recommendedAction to declared enums ─
{
  const sc = read("server/aiStreamClassifier.ts");
  // Hallucinated/injected model output (category:"whatever") otherwise persisted
  // verbatim to Kafka/ClickHouse; clamp to the prompt's enums like threatScore.
  ok(/ALLOWED_CATEGORIES\.has\(cat\) \? cat : "informational"/.test(sc),
    "aiStreamClassifier: category must be clamped to ALLOWED_CATEGORIES (fallback informational)");
  ok(/ALLOWED_ACTIONS\.has\(act\) \? act : "ignore"/.test(sc),
    "aiStreamClassifier: recommendedAction must be clamped to ALLOWED_ACTIONS (fallback ignore)");
}

// ── 347. Offense AI-summary must record token usage only on the real-model path ─
{
  const rt = read("server/routes.ts");
  // Recording usage before the `!result.success || result.isRuleBased` branch
  // charged the tenant's budget for a rule-based/SSRF-blocked fallback that never
  // reached a model. The aiRecordUsage call must sit inside the else (real-AI) path.
  ok(/Only a real model call spends tokens — record usage on this path only\.\s*\n\s*aiRecordUsage\(tenantId, aiEstimateTokens\(aiPrompt\) \+ 256\)/.test(rt),
    "routes.ts offense ai-summary: aiRecordUsage must be inside the real-model success branch, not before the rule-based fallback check");
}

// ── 348. Causality attackZone must filter placeholder IPs the same way chain linking does ─
{
  const ce = read("server/causalityEngine.ts");
  // The attackZone collection used NON_ENTITY_IPS.has (compact literals only) while
  // linking uses isNonEntityIp (normalizes ::ffff:127.0.0.1 / expanded IPv6), so a
  // loopback slipped in and was persisted as a "compromised" attack_path_nodes row.
  ok(/if \(sip && !isNonEntityIp\(sip\)\) ips\.add\(sip\);/.test(ce) && /if \(dip && !isNonEntityIp\(dip\)\) ips\.add\(dip\);/.test(ce),
    "causalityEngine attackZone: must use isNonEntityIp(sip/dip), matching extractEntities, so IPv6 loopbacks aren't persisted as compromised nodes");
}

// ── 349. Cloud poller must surface a non-advancing cursor as an error, not silently stall ─
{
  const cp = read("server/cloudApiPoller.ts");
  // A page of events with no derivable cursor left status "active" and re-fetched
  // the same page forever (silent stall + unbounded re-ingestion). Must flag it.
  ok(/const cursorStalled = ingestedEvents\.length > 0 && newCursor === null && enqueueDropped === 0;/.test(cp),
    "cloudApiPoller: must detect the non-advancing-cursor stall (events returned but newCursor null, nothing shed)");
  ok(/status: cursorStalled \? "error" : "active"/.test(cp),
    "cloudApiPoller: a cursor stall must set source status to 'error' (not silently stay 'active')");
}

// ── 350. Suppression must not over-suppress on an empty match value ─
{
  const se = read("server/suppressionEngine.ts");
  // contains/startsWith "" match every alert; empty regex compiles to /(?:)/ (matches all).
  // A rule of only such conditions would silence the tenant's alerting — fail closed.
  ok(/case "contains":[\s\S]{0,200}n === "" \? false/.test(se),
    "suppressionEngine: `contains` with an empty needle must never match (over-suppression guard)");
  ok(/case "startsWith":[\s\S]{0,200}n === "" \? false/.test(se),
    "suppressionEngine: `startsWith` with an empty needle must never match");
  ok(/if \(!cond\.value \|\| String\(cond\.value\)\.trim\(\) === ""\) \{[\s\S]{0,400}cond\._regex = null;/.test(se),
    "suppressionEngine: an empty/whitespace regex must compile to null (never matches), not /(?:)/ that matches all");
  const ps = read("server/routes/productionSiem.ts");
  ok(/operator "\$\{emptyMatch\.operator\}" requires a non-empty value/.test(ps),
    "productionSiem: create-suppression-rule must reject an empty value for contains/startsWith/regex");
}

// ── 351. SOAR tag_entity `tags` column must exist on alerts & offenses (schema + boot migration) ─
{
  const sc = read("shared/schema.ts");
  ok((sc.match(/tags: jsonb\("tags"\)\.default\(\[\]\)/g) || []).length >= 2,
    "schema.ts: both alerts and offenses must declare a jsonb `tags` column for the SOAR tag_entity action");
  const idx = read("server/index.ts");
  ok(/ALTER TABLE alerts ADD COLUMN IF NOT EXISTS tags JSONB DEFAULT '\[\]'::jsonb/.test(idx) &&
     /ALTER TABLE offenses ADD COLUMN IF NOT EXISTS tags JSONB DEFAULT '\[\]'::jsonb/.test(idx),
    "index.ts: boot migration must backfill the `tags` column on alerts & offenses for existing DBs");
}

// ── 352. Custom-parser timestampFormat must be length-capped AND isSafeRegex-guarded (ReDoS) ─
{
  const pe = read("server/customParserEngine.ts");
  ok(/parseTimestampWithFormat[\s\S]{0,700}if \(value\.length > 100\) return null;/.test(pe),
    "customParserEngine: parseTimestampWithFormat must cap input length (timestampFormat regex bypasses isSafeRegex)");
  ok(/if \(!isSafeRegex\(regexStr\)\) return null;/.test(pe),
    "customParserEngine: the assembled timestampFormat regex must pass isSafeRegex before compilation");
}

// ── 353. Custom-parser map lookup must be own-keys only (no prototype-chain corruption) ─
{
  const pe = read("server/customParserEngine.ts");
  ok(/hasOwn\.call\(rule\.map, value\) \? rule\.map\[value\][\s\S]{0,80}hasOwn\.call\(rule\.map, lower\) \? rule\.map\[lower\]/.test(pe),
    "customParserEngine: rule.map lookup must guard with hasOwnProperty so 'constructor'/'__proto__' can't corrupt a field");
  ok(/const groupIdx = rule\.group \?\? 1;/.test(pe),
    "customParserEngine: capture-group index must use `?? 1` (not `|| 1`) so group:0 is honored");
}

// ── 354. Supply-chain build_tool_anomaly must have a live detector (was dead) ─
{
  const sc = read("server/supplyChainMonitor.ts");
  // The riskType was declared/UI-wired/demo-seeded but no detector emitted it.
  ok(/const BUILD_TOOL_REGEXES/.test(sc) && /riskType: "build_tool_anomaly"/.test(sc),
    "supplyChainMonitor: build_tool_anomaly must be emitted by a real detector (BUILD_TOOL_REGEXES loop), not just declared");
  ok(/if \(!SAFE_REGISTRIES\.has\(destHostname\) && !customAllowlist\.has\(destHostname\)\)[\s\S]{0,120}buildToolAnomalies\.push/.test(sc),
    "supplyChainMonitor: the build-tool detector must filter through SAFE_REGISTRIES + customAllowlist (no registry-fetch false positives)");
}

// ── 355. SOAR playbook PATCH must clamp priority to 1-10 ─
{
  const rt = read("server/routes.ts");
  // CREATE already validates min(1)/max(10); the PATCH copied priority through
  // unchecked, so an out-of-range value skewed the priority-ordered trigger sweep.
  ok(/if \(updateData\.priority !== undefined\) \{[\s\S]{0,200}Math\.max\(1, Math\.min\(10, Math\.round\(p\)\)\)/.test(rt),
    "routes.ts SOAR playbook PATCH: priority must be clamped to 1-10 (matching the CREATE validation)");
}

// ── 356. Offense AI-summary cache key must use the real active model, not the client string ─
{
  const rt = read("server/routes.ts");
  // Keying on the ignored client aiModel served a stale prior-model answer for 24h
  // after a tenant switched its active model. Key on activeModel?.name instead.
  ok(/const cacheModelKey = activeModel\?\.name \?\? "template";/.test(rt),
    "routes.ts offense ai-summary: cache key must derive from the resolved activeModel, not the client-supplied aiModel");
}

// ── 357. AI task-assignment systemPrompt must be non-empty ─
{
  const sc = read("shared/schema.ts");
  ok(/systemPrompt: z\.string\(\)\.trim\(\)\.min\(1/.test(sc),
    "schema.ts insertAiTaskAssignmentSchema: systemPrompt must reject empty/whitespace (z.string().trim().min(1))");
}

// ── 358. SOAR step canvas positions must be persisted (schema + boot migration) ─
{
  const sc = read("shared/schema.ts");
  ok(/positionX: integer\("position_x"\)/.test(sc) && /positionY: integer\("position_y"\)/.test(sc),
    "schema.ts soarPlaybookSteps: must declare position_x/position_y so the visual-builder layout persists");
  const idx = read("server/index.ts");
  ok(/ALTER TABLE soar_playbook_steps ADD COLUMN IF NOT EXISTS position_x INTEGER/.test(idx) &&
     /ALTER TABLE soar_playbook_steps ADD COLUMN IF NOT EXISTS position_y INTEGER/.test(idx),
    "index.ts: boot migration must backfill soar_playbook_steps position_x/position_y for existing DBs");
}

// ── 359. CH raw TTL must be a single authoritative constant (DDL + MODIFY TTL reconcile) ─
{
  const cc = read("server/clickhouseClient.ts");
  ok(/export const CH_RAW_TTL_DAYS = parseInt\(process\.env\.CH_RAW_TTL_DAYS \?\? "90", 10\);/.test(cc),
    "clickhouseClient: CH_RAW_TTL_DAYS must be a single exported constant (the CH horizon source of truth)");
  // The TTL is driven by the EFFECTIVE horizon, which starts at CH_RAW_TTL_DAYS
  // and may be RAISED (never lowered) to cover a tenant whose logRetentionDays
  // is longer. ClickHouse holds the only copy of the raw log line after the warm
  // window, so a global TTL shorter than a tenant's policy silently destroyed
  // evidence the console said was retained. CH_RAW_TTL_DAYS is now the FLOOR.
  ok(/TTL toDateTime\(timestamp\) \+ INTERVAL \$\{_chEffectiveTtlDays\} DAY/.test(cc),
    "clickhouseClient: the security_logs DDL TTL is driven by the effective horizon variable, not a bare literal");
  ok(/let _chEffectiveTtlDays = CH_RAW_TTL_DAYS;/.test(cc),
    "clickhouseClient: …and that horizon is initialised from CH_RAW_TTL_DAYS, so the env var remains the floor and the single configured source");
  ok(/if \(want <= _chEffectiveTtlDays\) return false;/.test(cc),
    "clickhouseClient: …and it is raise-only — silently shortening the safety net beneath per-tenant deletion is how evidence disappears");
  ok(/ALTER TABLE security_logs MODIFY \$\{_chTtlClause\(\)\} SETTINGS materialize_ttl_after_modify = 0/.test(cc),
    "clickhouseClient: initSchema must reconcile an existing table's TTL via _chTtlClause() (CREATE TABLE IF NOT EXISTS won't)");
  ok(/return `TTL toDateTime\(timestamp\) \+ INTERVAL \$\{_chEffectiveTtlDays\} DAY`;/.test(cc),
    "clickhouseClient: _chTtlClause() bottoms out at the effective-horizon single-DELETE TTL (S3 tiering off)");
  // The three ROLLUP tables (eps_counters / source_hourly / threat_hourly) had
  // hardcoded 30/90/90-day TTLs while the raw table's is operator-configurable, so
  // raising CH_RAW_TTL_DAYS left the rollups expiring FIRST — a dashboard reading
  // them shows less history than the raw store can still serve. A rollup is orders
  // of magnitude smaller than the table it summarizes, so it must never have the
  // shorter horizon. And, like security_logs, it needs a MODIFY TTL reconcile:
  // CREATE TABLE IF NOT EXISTS is a no-op once the table exists, so without it a
  // changed horizon only ever reached FRESH installs.
  ok(/const _chRollupTtl = \(envVar: string, historicalDefault: number\)/.test(cc)
     && /return Math\.max\(historicalDefault, CH_RAW_TTL_DAYS\);/.test(cc),
    "clickhouseClient: rollup TTLs floor at CH_RAW_TTL_DAYS (a rollup never expires before its raw table)");
  for (const [tbl, env] of [
    ["eps_counters", "CH_EPS_TTL_DAYS"],
    ["source_hourly", "CH_SOURCE_HOURLY_TTL_DAYS"],
    ["threat_hourly", "CH_THREAT_HOURLY_TTL_DAYS"],
  ]) {
    ok(new RegExp(`INTERVAL \\$\\{_chRollupTtl\\("${env}", \\d+\\)\\} DAY`).test(cc),
      `clickhouseClient: ${tbl} DDL TTL is derived (_chRollupTtl), not a bare literal`);
  }
  ok(/ALTER TABLE \$\{table\} MODIFY TTL \$\{col\} \+ INTERVAL \$\{days\} DAY SETTINGS materialize_ttl_after_modify = 0/.test(cc),
    "clickhouseClient: initSchema reconciles the ROLLUP TTLs on an existing table too (upgrade path)");
  // queryLogs' count is an UNBOUNDED scan of the filtered range (the whole message
  // column when `search` is set) while the rows query stops early at LIMIT. Measured
  // on a 200k-row corpus: the count is LIMIT-independent (72ms) and cost 3.3x the
  // LIMIT-100 rows fetch it accompanied. It must be skippable when discarded.
  ok(/withTotal\?: boolean;/.test(cc) && /const wantTotal = opts\.withTotal !== false;/.test(cc),
    "clickhouseClient.queryLogs: the count scan is opt-out via withTotal");
  ok(/let total = -1;/.test(cc),
    "…and a skipped count reports -1 (not computed), never a fake 0 a caller could trust");
}

// ── 360. ExQL fan-out must gap-fill the (CH_RAW_TTL_DAYS, retention] window from cold tier ─
{
  const ee = read("server/exqlEngine.ts");
  ok(/import \{ clickhouse, CH_RAW_TTL_DAYS \} from "\.\/clickhouseClient";/.test(ee),
    "exqlEngine: must import CH_RAW_TTL_DAYS (the authoritative CH horizon)");
  ok(/const chHorizon = new Date\(Date\.now\(\) - CH_RAW_TTL_DAYS \* 86_400_000\);/.test(ee),
    "exqlEngine useFanout: must compute the CH horizon from CH_RAW_TTL_DAYS");
  // With residual filters the fan-out recomputes the total as pgTotal +
  // chFiltered.length and DISCARDS chTotal — so requesting CH's exact count there
  // paid for a full-range scan whose answer was thrown away, on exactly the common
  // SOC shapes (`action:denied last 60d`). Ask for the count only when it is used,
  // and never let the -1 "not computed" sentinel reach a reported total.
  ok(/withTotal: tierResidualFilters\.length === 0,/.test(ee),
    "exqlEngine fan-out: requests CH's count only when it will actually be used (no discarded full scan)");
  ok(/tierResidualFilters\.length > 0 \|\| chTotal < 0/.test(ee),
    "…and the total guards against the -1 sentinel so the two conditions cannot drift apart");
  // Cold read must be capped at the CH horizon so CH and cold never overlap (no double count).
  ok(/const coldEnd = qEnd && qEnd < chHorizon \? qEnd : chHorizon;/.test(ee),
    "exqlEngine gap-fill: the cold read window must be capped at the CH horizon (no overlap with the CH window)");
  // Asserts the PROPERTY — all three tiers are reported when all three served —
  // not one spelling of it. It previously pinned the literal assignment, so
  // making the list conditional on whether ClickHouse actually ANSWERED failed
  // the gate, while a change that silently dropped a tier to a different
  // expression would have passed. Same lesson as the carbonblack cmdline pin.
  ok(/queryPlan\.tiers = [\s\S]{0,120}\["hot_warm", "clickhouse", "cold_parquet"\]/.test(ee),
    "exqlEngine gap-fill: when cold serves the older slice the query plan reports all three tiers");
}

// ── 361. First-install user count must exclude the seeded 'system' user (both count sites) ─
{
  const la = read("server/localAuth.ts");
  // The boot path seeds a hidden 'system' user (server/index.ts), so an unfiltered
  // count is always ≥1 and a genuinely-fresh install would report firstInstall=false,
  // permanently closing /api/auth/register. Both count sites must exclude it.
  ok(/import \{[^}]*\bne\b[^}]*\} from ['"]drizzle-orm['"];/.test(la),
    "localAuth: must import `ne` to exclude the seeded system user from the install-state count");
  const systemExclusions = (la.match(/\.from\(users\)\.where\(ne\(users\.id,\s*['"]system['"]\)\)/g) || []).length;
  ok(systemExclusions >= 2,
    "localAuth: BOTH isFirstInstall() and the register transaction must count users with .where(ne(users.id,'system')) — a divergent count reopens the first-install bug");
}

// ── 362. UEBA must canonicalize usernames at the analysis-cycle load boundary (merge principal variants) ─
{
  const ue = read("server/uebaEngine.ts");
  // jsmith / jsmith@CORP.LOCAL / CORP\jsmith are one principal; if they key as three
  // entities the risk score fragments. Normalize once at each log-load site so every
  // downstream detector (l.user is the entity key) sees the canonical form.
  ok(/export function canonicalUser\(/.test(ue),
    "uebaEngine: canonicalUser() must exist to fold NetBIOS/UPN/case username variants into one principal");
  // Strip DOMAIN\ prefix and @realm suffix, lowercase.
  ok(/replace\(\/\^\[\^\\\\\/\]\*\[\\\\\/\]\/,\s*""\)[\s\S]{0,40}replace\(\/@\.\*\$\/,\s*""\)/.test(ue),
    "uebaEngine canonicalUser: must strip the DOMAIN\\ prefix and the @realm suffix before lowercasing");
  // Both load sites in runAnalysisCycle must apply it in place on l.user.
  const normSites = (ue.match(/if \(l\.user\) \(l as any\)\.user = canonicalUser\(l\.user\);/g) || []).length;
  ok(normSites >= 2,
    "uebaEngine runAnalysisCycle: both the baselineLogs and the fallback recentLogs load paths must canonicalize l.user in place");
}

// ── 363. SOAR metrics must count completed_with_errors as a failure (match engine accounting) ─
{
  const rt = read("server/routes.ts");
  // The engine routes a completed_with_errors run through failure_count++ (soarEngine
  // ~1207) and the cooldown throttle; the /api/soar/metrics tally must agree or a
  // tenant with silently-failing containment steps sees failedExecutions:0.
  ok(/case "completed_with_errors":\s*\n\s*case "failed":\s*failedExecutions\+\+;/.test(rt),
    "routes /api/soar/metrics: completed_with_errors must fall through to the failed bucket");
}

// ── 364. Integration delivery counters must use atomic SQL increment (no lost-update race) ─
{
  const is = read("server/integrationService.ts");
  ok(/successCount: sql`COALESCE\(\$\{integrationConnectors\.successCount\}, 0\) \+ 1`/.test(is),
    "integrationService: successCount must be an atomic COALESCE(...)+1, not read-modify-write on the loop snapshot");
  ok(/errorCount: sql`COALESCE\(\$\{integrationConnectors\.errorCount\}, 0\) \+ 1`/.test(is),
    "integrationService: errorCount must be an atomic COALESCE(...)+1");
}

// ── 365. Threshold detection integrity: accurate in-memory count + precise grouping (F-001/F-002/F-008) ─
{
  const rp = read("server/realtimePipeline.ts");
  // F-001: the window count must be computed by evaluating the COMPLETE rule against
  // the candidate rows in memory (all conditions, incl. regex) — NOT an approximate
  // single-condition SQL predicate that dropped to a tenant-wide count-all for
  // regex/unmapped fields.
  ok(/\.map\(hydrateThresholdRow\)\.filter\(\(c\) => evaluateRule\(c, rule\)\)/.test(rp),
    "realtimePipeline: threshold count must evaluate the full compiled rule in memory over candidates (F-001, no count-all)");
  ok(/const countGate = skipCountGate \? sql`TRUE` : \(thresholdMet \? sql`TRUE` : sql`FALSE`\);/.test(rp),
    "realtimePipeline: the fire gate must consume the accurate in-memory decision (thresholdMet), not an SQL count subquery");
  // F-002: the group value must be resolved from a column OR the payload, and a rule
  // that can't attribute the event to a group must FAIL CLOSED (never count tenant-wide).
  // The group value is resolved via resolveGroupKey (resolveEntryField + case-fold — a
  // case-rotated username must not split a brute-force/spray threshold count), and an
  // unresolvable group still FAILS CLOSED (never a tenant-wide count).
  ok(/groupVal = resolveGroupKey\(log, rule\.groupByField\);[^\n]*\n\s*if \(!groupVal\) return;/.test(rp),
    "realtimePipeline: payload/column group value resolved via resolveGroupKey (case-folded); unresolvable → fail closed (F-002)");
  ok(/export function resolveGroupKey\(entry: any, field: string\): string \{\s*\n\s*return resolveEntryField\(entry, field\)\.toLowerCase\(\);/.test(rp),
    "realtimePipeline: resolveGroupKey folds case over resolveEntryField (the payload/column resolver)");
  ok(/const inScope = rule\.groupByField\s*\n?\s*\? survivors\.filter\(\(c\) => resolveGroupKey\(c, rule\.groupByField!\) === groupVal\)/.test(rp),
    "realtimePipeline: survivors are grouped by the case-folded group value (per-group count, not tenant-wide)");
  // F-002 must NOT reintroduce the old ungrouped tenant-wide count-all fallback.
  ok(!/fall back to an UNGROUPED tenant-wide count-all/.test(rp),
    "realtimePipeline: the old payload-only 'ungrouped tenant-wide count-all' fallback must be gone");
  // Username synonyms must alias to the real user column for precise per-user grouping.
  ok(/account_name: "user", admin_user: "user"/.test(rp),
    "realtimePipeline: username synonyms (account_name/admin_user/…) must alias to the user column");
  // F-008: evidence must be the exact in-memory survivors (no loose 500-row re-query).
  ok(/const contributingLogIds: string\[\] \| undefined = skipCountGate \? undefined : survivorIds;/.test(rp),
    "realtimePipeline: threshold evidence must be the exact matching survivors (F-008, no 500-row truncation)");
  // Count window must be upper-bounded at the trigger event's own time (in the fetch).
  ok(/fetchThresholdCandidates\(tenantId, countWindowStart, evtEnd/.test(rp),
    "realtimePipeline: the candidate window must be [countWindowStart, evtEnd] (event-time cap, no backfill over-count)");
}

// ── 366. Offense-note PATCH must persist the full editable field set, not just content/isPrivate ─
{
  const rt = read("server/routes.ts");
  ok(/insertOffenseNoteSchema\.pick\(\{[\s\S]{0,160}noteType: true, priority: true, tags: true,[\s\S]{0,60}aiAccessible: true,[\s\S]{0,20}\}\)\.partial\(\)/.test(rt),
    "routes PATCH /api/offense-notes/:id: must partial-validate+apply title/noteType/priority/tags/aiAccessible, not silently drop them");
}

// ── 367. Offense-note priority enum must include 'critical' (client offers it) ─
{
  const sc = read("shared/schema.ts");
  ok(/priority: text\("priority", \{ enum: \["critical", "high", "medium", "low"\] \}\)/.test(sc),
    "schema offenseNotes.priority: must include 'critical' so the client's Critical option isn't rejected with a 400");
}

// ── 368. Agent/HTTP ingest must carry parsed hostname/application into rawPayload (syslog parity) ─
{
  const rt = read("server/routes.ts");
  ok(/hostname:[^\n]*gate\.parsedFields\.hostname[\s\S]{0,200}application:[^\n]*gate\.parsedFields\.application/.test(rt),
    "routes processIngestedLogs: parsed hostname/application must be stashed in rawPayload (no dedicated column), matching the syslog path");
}

// ── 369. Agent-detection alert fingerprint must fold in an event-time window ─
{
  const ad = read("server/agentDetectionAlerts.ts");
  // Without a time bucket in the fingerprint, a recurring endpoint detection
  // (attacker re-runs the same credential-access/persistence/rootcheck action)
  // collides with the original all-time fingerprint and is deduped forever — no
  // alert/SOAR/offense/notification on the recurrence. The bucket must be in the key.
  ok(/const bucket = Math\.floor\(eventMs \/ AGENT_DETECTION_DEDUP_WINDOW_MS\)/.test(ad) &&
     /const eventMs = Number\.isFinite\(rawMs\) \? rawMs : Date\.now\(\)/.test(ad),
    "agentDetectionAlerts: fingerprint must derive an event-time bucket (safe fallback to now)");
  ok(/fingerprintKey = \[[\s\S]{0,160}discriminator,\s*\n\s*bucket,\s*\n\s*\]\.join\("\|"\)/.test(ad),
    "agentDetectionAlerts: the time bucket must be part of fingerprintKey (else recurrences dedup forever)");
}

// ── 370. Every agent REMOTE_CONFIG_KEYS entry must exist in updateAgentConfigSchema ─
{
  const agent = read("agent/exsiem-agent.js");
  const schema = read("shared/schema.ts");
  const m = agent.match(/REMOTE_CONFIG_KEYS\s*=\s*\[([\s\S]*?)\]/);
  ok(!!m, "agent must define REMOTE_CONFIG_KEYS");
  const keys = m ? [...m[1].matchAll(/"([a-zA-Z0-9_]+)"/g)].map(x => x[1]) : [];
  const body = (schema.match(/updateAgentConfigSchema = z\.object\(\{([\s\S]*?)\}\)\.strict\(\);/) || [])[1] || "";
  const schemaKeys = new Set([...body.matchAll(/^\s*([a-zA-Z0-9_]+):/gm)].map(x => x[1]));
  const missing = keys.filter(k => !schemaKeys.has(k));
  // updateAgentConfigSchema is .strict(), so a push containing a key the schema
  // doesn't define is rejected wholesale (400) — dropping the other valid keys
  // and leaving the capability uncontrollable. Every agent-pushable key must be defined.
  ok(missing.length === 0,
    `updateAgentConfigSchema (.strict()) must define every agent REMOTE_CONFIG_KEYS entry — missing: ${missing.join(", ") || "none"}`);
}

// ── 371. AI model-registry writes must require manage:ai, not use:ai (canonical /api/ai-models) ─
{
  const ak = read("server/apiKeyService.ts");
  const rt = read("server/routes.ts");
  // The manage:ai write-floor rule must list the canonical top-level /api/ai-models
  // (and the sibling config paths), not only the /api/siem/* spellings — else
  // /api/ai-models falls through to the broad /api/ai rule that accepts use:ai, so an
  // invoke-only key could repoint a model's endpoint/credentials at an attacker host.
  ok(/prefixes:\s*\[[^\]]*"\/api\/ai-models"[^\]]*\],\s*scopes:\s*\["manage:ai"\]/.test(ak),
    "apiKeyService: the manage:ai write-floor rule must include the canonical /api/ai-models prefix");
  // Defense-in-depth: the three model-registry mutation routes must also carry an
  // inline requireScope("manage:ai") (survives path/alias rewriting).
  const inlineGuards = (rt.match(/"\/api\/ai-models[^"]*", isAuthenticated, apiLimiter, requireAdmin, requireScope\("manage:ai"\)/g) || []).length;
  ok(inlineGuards >= 3,
    "routes: POST/PATCH /api/ai-models and /api/ai-models/:id/test must each carry inline requireScope(\"manage:ai\")");
}

// ── 372. Analyst investigate routes must thread userId so the per-user model ACL is enforced ─
{
  const rt = read("server/routes.ts");
  // getAllowedModelIds(undefined) returns null → the modelUserOk gate passes
  // unconditionally. Both investigate routes must pass userId in the chat() options,
  // or a model-restricted analyst is served a model outside their grant.
  const threaded = (rt.match(/userId: \(req as any\)\.user\?\.id \?\? \(req as any\)\.user\?\.claims\?\.sub, taskType: "threat_analysis_high"/g) || []).length;
  ok(threaded >= 2,
    "routes: both /api/alerts/:id/investigate and /api/offenses/:id/investigate must thread userId into aiModelProvider.chat()");
}

// ── 373. Provider temperature must be clamped to the target provider's accepted range ─
{
  const mp = read("server/aiModelProvider.ts");
  ok(/export function clampTemperature\(t: number \| null \| undefined, modelType\?: string \| null\): number/.test(mp),
    "aiModelProvider: clampTemperature() must exist (Anthropic [0,1], OpenAI [0,2])");
  ok(/const max = modelType === "anthropic" \? 1 : 2;/.test(mp),
    "aiModelProvider clampTemperature: Anthropic must cap at 1, others at 2");
  // All four dispatch sites must route temperature through the clamp.
  const clamped = (mp.match(/temperature: clampTemperature\(/g) || []).length;
  ok(clamped >= 4,
    "aiModelProvider: every provider dispatch (invokeOnce ×2 + chatWithModel ×2) must clamp temperature before send");
}

// ── 374. CSV export must quote fields containing CR (RFC 4180) to prevent row-splitting ─
{
  const bs = read("server/backupService.ts");
  // A bare mid-field \r was emitted unquoted; Excel/many parsers treat a lone \r as a
  // record terminator, so a crafted log field split one row into two (forged-row
  // injection into forensic/compliance CSVs). The quoting condition must test \r too.
  ok(/safe\.includes\(','\) \|\| safe\.includes\('"'\) \|\| safe\.includes\('\\n'\) \|\| safe\.includes\('\\r'\)/.test(bs),
    "backupService CSV export: the quoting decision must include \\r, not only \\n (RFC 4180 row-split injection)");
}

// ── 375. Threat-map SSE stream must enforce a per-tenant connection cap + rate limit ─
{
  const rt = read("server/routes.ts");
  // Each accepted stream runs a 3s interval doing a GROUP BY + up to 100 reputation
  // lookups; without a cap, N scripted EventSource connections amplify DB/CPU load.
  ok(/const threatMapSseByTenant = new Map<string, number>\(\);/.test(rt),
    "routes threat-map SSE: must track per-tenant stream count");
  ok(/app\.get\("\/api\/stream\/threat-map", apiLimiter, isAuthenticated/.test(rt),
    "routes threat-map SSE: must be rate-limited (apiLimiter)");
  ok(/if \(_curStreams >= THREAT_MAP_MAX_SSE\)[\s\S]{0,120}status\(429\)/.test(rt),
    "routes threat-map SSE: must reject past the per-tenant cap with 429");
}

// ── 376. Supply-chain destination-oriented risks must key identity on the destination ─
{
  const sc = read("server/supplyChainMonitor.ts");
  // ci_cd_compromise / build_tool_anomaly / compromised_dependency emit one risk per
  // destination but were keyed on the shared process/tool name, so the (riskType,
  // affectedComponent) batch+24h dedup collapsed distinct C2 hosts into one (secondary
  // endpoints silently dropped). affectedComponent must fold in the destination.
  ok(/affectedComponent: `\$\{events\[0\]\.process\} → \$\{dest\}`/.test(sc),
    "supplyChain ci_cd_compromise: affectedComponent must include the destination");
  ok(/affectedComponent: `\$\{events\[0\]\.tool\} → \$\{dest\}`/.test(sc),
    "supplyChain build_tool_anomaly: affectedComponent must include the destination");
  ok(/affectedComponent: `\$\{data\.process\} → \$\{hostname\}`/.test(sc),
    "supplyChain compromised_dependency: affectedComponent must include the destination host");
}

// ── 377. CLF-bracket-date parsers must normalize before new Date (no ingest-time stamping) ─
{
  const lp = read("server/logParsers.ts");
  // "06/Feb/2019:00:00:38 +0000" is Invalid Date for `new Date` as-is → downstream
  // clamps to ingest time. S3 access + nginx-ingress (batch-delivered late) stamped
  // every event at ingest time, breaking time-series/retention/correlation. Both must
  // apply the parseWebAccessLog transform (slashes → spaces, first colon → space).
  ok(/timestamp: new Date\(m\[3\]\.replace\(\/\\\/\/g, " "\)\.replace\(":", " "\)\), source: "s3-access"/.test(lp),
    "logParsers parseS3AccessLog: must normalize the CLF bracket date before new Date");
  ok(/timestamp: new Date\(m\[3\]\.replace\(\/\\\/\/g, " "\)\.replace\(":", " "\)\),\s*\n\s*source: "nginx-ingress"/.test(lp),
    "logParsers parseNginxIngress: must normalize the CLF bracket date before new Date");
}

// ── 378. Threshold window-count must handle reference-set ops (not ILIKE the set name) ─
{
  const rp = read("server/realtimePipeline.ts");
  // firstConditionCountClause had no case for in_referenceset/not_in_referenceset,
  // so a first-condition reference-set threshold rule fell through to
  // `default: ILIKE '%<set-name>%'` — matching ~0 real rows → the window count
  // never reached threshold → the rule SILENTLY NEVER FIRED. It must resolve the
  // set's members from the cache and emit a real membership count.
  ok(/case "in_referenceset":\s*\n\s*case "not_in_referenceset":/.test(rp),
    "realtimePipeline firstConditionCountClause must handle in_referenceset/not_in_referenceset (not fall through to an ILIKE on the set name)");
  ok(/referenceSetCache\.get\(tenantId\)\?\.get\(setNameLower\)/.test(rp) &&
     /members\.size > REFSET_COUNT_INLINE_CAP\) return sql``/.test(rp),
    "realtimePipeline reference-set count must resolve members from the per-tenant cache with a size-capped count-all fallback (never-miss)");
  // The threshold count is now computed by the in-memory evaluator, which resolves
  // reference-set membership against the LOG's tenant (not an SQL-inlined set count).
  ok(/referenceSetHas\(String\(\(log as any\)\.tenantId \?\? ""\)/.test(rp),
    "realtimePipeline: reference-set membership is resolved in-memory against the log's tenant (evaluateCondition)");
}

// ── 379. Warm→cold cutover must be atomic (ref insert + source delete in one tx) ─
{
  const st = read("server/storageTieringEngine.ts");
  // Previously the log_object_references INSERT and the security_logs DELETE
  // auto-committed separately, so a DELETE failure left an orphan reference →
  // the next cycle re-exported the same rows to a SECOND cold object → duplicate
  // cold rows / double-counted rollups. They must run in ONE db.transaction, and
  // a rollback must best-effort delete the orphaned cold blob.
  ok(/await db\.transaction\(async \(tx: any\) => \{[\s\S]*?tx\.insert\(logObjectReferences\)[\s\S]*?DELETE FROM security_logs[\s\S]*?\}\);/.test(st),
    "storageTieringEngine transitionWarmToCold: the log_object_references insert and security_logs DELETE must be in ONE db.transaction (atomic cutover)");
  ok(/deleteFromBucket\(coldBucket, objectKey\)[\s\S]{0,160}fs\.unlink\(coldLocalPath\(objectKey\)\)[\s\S]{0,160}throw err;/.test(st),
    "storageTieringEngine transitionWarmToCold: a cutover-transaction failure must best-effort delete the orphaned cold blob and rethrow");
}

// ── 380. missingRoutes handlers must not silently swallow errors (no bare catch{}) ─
{
  const mr = read("server/routes/missingRoutes.ts");
  // A bare `} catch {` here returned a success body (empty/zero fallback) on a DB
  // fault with NO logging — real backend failures were invisible to ops, and
  // /soc/overview reported "0 offenses" / /audit-events an empty audit trail (a
  // false all-clear on a security dashboard). Every catch must log; the two
  // security-critical readouts must fail visibly (5xx), not fabricate a clean state.
  ok(!/}\s*catch\s*\{/.test(mr),
    "missingRoutes.ts must have no bare `} catch {` (every handler must log its error, not silently swallow it)");
  ok(/GET \/soc\/overview failed:[\s\S]{0,120}res\.status\(500\)/.test(mr),
    "missingRoutes /soc/overview must log + return 500 on failure, not a fabricated {openOffenses:0}");
  ok(/GET \/audit-events failed:[\s\S]{0,120}res\.status\(500\)/.test(mr),
    "missingRoutes /audit-events must log + return 500 on failure, not a fabricated empty audit trail");
}

// ── 381. Mutation date fields must route through safeDate (no unguarded new Date) ─
{
  // Building `new Date(userValue)` from a request field yields an Invalid Date on
  // a malformed string, which RangeErrors at Drizzle's .toISOString() → a
  // misleading 500. Every user-supplied date on these mutation endpoints must go
  // through the shared safeDate (malformed → null), and offense-artifact
  // retentionDays (an integer column) must be range-validated.
  const dates = read("server/lib/dates.ts");
  ok(/export function safeDate\(v: any\): Date \| null/.test(dates) && /isNaN\(d\.getTime\(\)\) \? null : d/.test(dates),
    "lib/dates safeDate must coerce a malformed value to null");
  const cr = read("server/caseRoutes.ts");
  ok(/slaDeadline: safeDate\(slaDeadline\)/.test(cr) && /updates\.slaDeadline = safeDate\(slaDeadline\)/.test(cr) &&
     !/slaDeadline.*\? new Date\(slaDeadline\)/.test(cr),
    "caseRoutes slaDeadline (create+update) must use safeDate, not an unguarded new Date");
  const ak = read("server/apiKeyRoutes.ts");
  ok(/expiresAt: safeDate\(expiresAt\)/.test(ak) && /expiresAt: safeDate\(expiresAt\) \}/.test(ak) &&
     !/expiresAt ? \? new Date\(expiresAt\)/.test(ak) && !/expiresAt \? new Date\(expiresAt\)/.test(ak),
    "apiKeyRoutes ip-access-rule expiresAt (create+update) must use safeDate, not an unguarded new Date");
  // Rotation grace window may only SHORTEN the retired secret's life. Overwriting
  // expiresAt with an unconditional now+graceHours EXTENDED any source key whose
  // policy expiry fell inside the window (1h key + graceHours=168 → six extra days),
  // turning a containment action into a silent credential-lifetime grant.
  ok(/export function rotationRetireAt/.test(ak) && /rotationRetireAt\(\s*row\.expiresAt/.test(ak) &&
     !/expiresAt:\s*new Date\(Date\.now\(\)\s*\+\s*graceHours/.test(ak),
    "apiKeyRoutes rotate must retire the old secret via rotationRetireAt (min of policy expiry and grace end), never an unconditional now+graceHours");
  const rt = read("server/routes.ts");
  ok(/updateData\.resolvedAt\s+= safeDate\(resolvedAt\)/.test(rt) &&
     /updateData\.firstSeen   = safeDate\(firstSeen\)/.test(rt) &&
     /updateData\.lastUpdated = safeDate\(lastUpdated\)/.test(rt),
    "routes.ts offense PATCH resolvedAt/firstSeen/lastUpdated must use safeDate");
  ok(/updateData\.expiresAt   = safeDate\(expiresAt\)/.test(rt) &&
     /expiresAt: expiresAt === undefined \? undefined : safeDate\(expiresAt\)/.test(rt),
    "routes.ts IOC PATCH + offense-artifact PATCH expiresAt must use safeDate");
  ok(/retentionDays must be an integer between 1 and 3650/.test(rt),
    "routes.ts offense-artifact PATCH must range-validate retentionDays (integer column)");
}

// ── 382. Attack-paths offenseId lookup must be tenant-scoped (no cross-tenant IDOR) ─
{
  const st = read("server/storage.ts");
  // getAttackPaths(offenseId, tenantId): the offenseId branch previously ignored
  // tenantId, so a caller could read another tenant's attack paths with a known
  // offense UUID. Both DatabaseStorage copies must AND the tenant predicate.
  const scoped = (st.match(/tenantId \? and\(eq\(attackPaths\.offenseId, offenseId\), eq\(attackPaths\.tenantId, tenantId\)\) : eq\(attackPaths\.offenseId, offenseId\)/g) || []).length;
  ok(scoped >= 2,
    "storage.getAttackPaths: BOTH copies must tenant-scope the offenseId lookup (cross-tenant IDOR)");
}

// ── 383. Offense PATCH must not let a body resolvedAt override the status-derived value ─
{
  const rt = read("server/routes.ts");
  // The status block sets/clears resolvedAt authoritatively (resolve stamps, reopen
  // clears — MTTR consistency). A full-object PATCH carries a stale resolvedAt; honoring
  // it unconditionally undid that. Gate the direct assignment on status being absent.
  ok(/if \(resolvedAt !== undefined && status === undefined\) updateData\.resolvedAt = safeDate\(resolvedAt\);/.test(rt),
    "routes PATCH /api/offenses/:id: a client resolvedAt must only apply when status is not being changed");
}

// ── 384. Per-source ingest must select hourlyWindowStart (rolling-hour EPS accounting) ─
{
  const ps = read("server/routes/productionSiem.ts");
  // Without hourlyWindowStart in the projected select it is undefined at runtime →
  // windowAge Infinity → resetHourly always true → eventsLastHour pinned to the last
  // batch and the window reset every request → dashboard EPS ~lastBatch/60.
  ok(/hourlyWindowStart: logIngestionSources\.hourlyWindowStart,\s*\n\s*\}\)\.from\(logIngestionSources\)/.test(ps),
    "productionSiem /ingest: the source projection must include hourlyWindowStart for the rolling-hour EPS window");
}

// ── 385. IOC PATCH must persist the source field (honored on create, was dropped on edit) ─
{
  const rt = read("server/routes.ts");
  ok(/const \{ type, value, description, severity, threatLevel, confidence, tags, tlp, expiresAt, isActive, source \} = req\.body;/.test(rt),
    "routes PATCH /api/iocs/:id: source must be destructured from the body");
  ok(/if \(source\s+!== undefined\) updateData\.source\s+= source;/.test(rt),
    "routes PATCH /api/iocs/:id: source must be applied to updateData (silent single-field data loss otherwise)");
}

// ── 386. NetFlow timeline fill must bucket in UTC to match the SQL date_trunc grid ─
{
  const nf = read("server/netflowRoutes.ts");
  // SQL buckets in UTC (date_trunc + EXTRACT minute); local setMinutes made the JS key
  // diverge on non-whole-hour TZ offsets (+5:30/+5:45) → every timeline bar read 0.
  ok(/t\.setUTCMinutes\(Math\.floor\(t\.getUTCMinutes\(\) \/ 5\) \* 5, 0, 0\);/.test(nf),
    "netflowRoutes timeline: the fill bucket must round in UTC (setUTCMinutes) to match the SQL grid");
}

// ── 387. Deception honeypot path schema must coerce empty string to undefined ─
{
  const dr = read("server/deceptionRoutes.ts");
  // The Add-Trap form always sends path from state (""). For honey_token the path is
  // hidden, so "" reached the leading-"/" regex → 400 before the handler's per-type
  // "path is required" check could run. Coerce "" → undefined so the handler decides.
  ok(/const honeypotPath = z\.preprocess\(\s*\n\s*\(v\) => \(typeof v === "string" && v\.trim\(\) === "" \? undefined : v\)/.test(dr),
    "deceptionRoutes honeypotPath: must preprocess empty/whitespace path to undefined (honey_token 400)");
}

// ── 388. Branding must alias companyName ↔ platformName (client field has no column) ─
{
  const rt = read("server/routes.ts");
  // The branding table column is platformName; the client reads/writes companyName.
  // POST must map companyName → platformName before the non-strict zod parse (else the
  // unknown key is silently stripped and nothing persists), and GET must echo it back.
  ok(/_bodyIn\.platformName = _bodyIn\.companyName;/.test(rt),
    "routes POST /api/branding: must map companyName onto platformName before validation");
  ok(/companyName: \(branding as any\)\.platformName/.test(rt),
    "routes /api/branding: read responses must expose platformName under companyName for the client");
}

// ── 389. Credential-breach PATCH must validate/whitelist the body (no raw spread) ─
{
  const rt = read("server/routes.ts");
  ok(/insertCredentialBreachSchema\.partial\(\)\.omit\(\{ tenantId: true \}\)\.safeParse\(req\.body\)/.test(rt),
    "routes PATCH /api/credential-breaches/:id: must partial-validate the body, not spread req.body into the DB update");
}

// ── 390. API-key respond:actions scope must NOT be able to author SOAR playbooks ─
{
  const ak = stripComments(read("server/apiKeyService.ts"));
  // The SOAR write-path rule base scope is manage:soar ONLY. respond:actions ("active
  // response") authorizes FIRING a playbook, not authoring one — a prefix-only rule that
  // accepted respond:actions for the whole /api/soar namespace let a "block IPs only" key
  // POST /api/soar/playbooks (or /import) an attacker-controlled playbook and execute it.
  ok(/prefixes: \["\/api\/soar",[^\]]*\], scopes: \["manage:soar"\]/.test(ak),
    "apiKeyService SOAR rule: base scope must be manage:soar only (no respond:actions for playbook authoring)");
  // respond:actions is re-added ONLY for the execute/trigger sub-action paths.
  ok(/const SOAR_TRIGGER_RE = /.test(ak),
    "apiKeyService: SOAR_TRIGGER_RE must exist to scope respond:actions to execute/trigger paths");
  ok(/SOAR_TRIGGER_RE\.test\(p\)\) accepted\.add\("respond:actions"\)/.test(ak),
    "apiKeyService keyAllowsWriteToPath: respond:actions must be granted only when the path is a SOAR execute/trigger action");
}

// ── 391. Dark Web Monitoring admin-only domain controls must be role-gated in the UI ─
{
  const dw = read("client/src/pages/dark-web-monitoring.tsx");
  // POST/DELETE /api/credential-monitoring/domains require admin server-side; showing the
  // Add/Delete controls to the analyst role the page admits produces guaranteed-403 dead UI.
  ok(/AdminOnly/.test(dw) && /<AdminOnly><Dialog open=\{isAddDomainOpen\}/.test(dw),
    "dark-web page: Add Domain dialog must be wrapped in AdminOnly (server requires admin)");
  ok(/<AdminOnly>[\s\S]{0,300}deleteDomainMutation\.mutate/.test(dw),
    "dark-web page: domain Delete button must be wrapped in AdminOnly (server requires admin)");
}

// ── 392. Community Intel admin-only participation/sync controls must be role-gated ─
{
  const ci = read("client/src/pages/community-intel.tsx");
  // opt-in/opt-out/sync all require admin server-side (communityRoutes). The Settings tab,
  // Sync button and Join CTAs are admin-gated so a non-admin never sees a control that 403s.
  ok(/<AdminOnly>\s*<TabsTrigger value="settings"/.test(ci),
    "community-intel: Settings tab trigger must be wrapped in AdminOnly (opt-in/out require admin)");
  ok(/<AdminOnly>[\s\S]{0,200}syncMutation\.mutate/.test(ci),
    "community-intel: Sync button must be wrapped in AdminOnly (POST /api/community/sync requires admin)");
  ok(/<AdminOnly><TabsContent value="settings"/.test(ci),
    "community-intel: Settings tab content must be wrapped in AdminOnly (defense in depth)");
}

// ── 393. IOC Management reference-set create/edit must be content-developer-gated ─
{
  const im = read("client/src/pages/ioc-management.tsx");
  // POST/PATCH /api/reference-sets require content_developer; the Create/Edit controls must
  // match (siblings IOC/MISP controls on the same page already use ContentDevOnly).
  ok(/<ContentDevOnly>\s*<Button onClick=\{\(\) => \{ setEditingRefSet\(null\)/.test(im),
    "ioc-management: Create Reference Set button must be wrapped in ContentDevOnly");
  ok(/<ContentDevOnly>[\s\S]{0,200}setEditingRefSet\(refSet\)/.test(im),
    "ioc-management: per-set Edit button must be wrapped in ContentDevOnly");
  ok(/<ContentDevOnly>[\s\S]{0,200}setEditingRefSet\(viewingRefSet\)/.test(im),
    "ioc-management: view-dialog Edit button must be wrapped in ContentDevOnly");
}

// ── 394. Agent-origin logs must preserve the enrolled agent UUID (FIND-01) ─
{
  const rt = read("server/routes.ts");
  // processIngestedLogs must carry a sourceAgentId onto the stored entry, and the
  // /api/agents/logs handler must supply agent.id on BOTH the gate-bypassed telemetry
  // enqueue and the gated processIngestedLogs call — else every agent event lands with
  // source_agent_id=NULL and analysts cannot pivot event -> enrolled endpoint (chain-of-custody).
  ok(/sourceAgentId\?: string;/.test(rt),
    "routes IngestableLog: must declare sourceAgentId for agent attribution");
  ok(/sourceAgentId: \(log as any\)\.sourceAgentId \?\? sourceAgentId,/.test(rt),
    "routes processIngestedLogs: stored entry must carry the agent UUID (sourceAgentId)");
  ok(/sourceAgentId: agent\.id,/.test(rt),
    "routes /api/agents/logs telemetry enqueue: must stamp sourceAgentId: agent.id");
  ok(/processIngestedLogs\(gatedEntries, agent\.tenantId, randomUUID\(\), "agent", agent\.id\)/.test(rt),
    "routes /api/agents/logs gated path: must pass agent.id into processIngestedLogs");
}

// ── 395. Windows Event Log Cleared rule must not fire on EventID 4104 (FIND-03) ─
{
  const ob = read("server/outOfBoxRules.ts");
  // The rule must match 104/1102 with a digit boundary (EventID\D*(?:1102|104)\b) so a
  // normal PowerShell ScriptBlock event (EventID 4104) does NOT trigger a high-severity
  // anti-forensic "log cleared" false positive. The unbounded EventID.*104 substring-matched 4104.
  ok(/\(\?:1102\|104\)/.test(ob),
    "outOfBoxRules Event Log Cleared: EventID match must be digit-boundaried (no 4104 false positive)");
  ok(!/EventID\.\*104/.test(ob),
    "outOfBoxRules: no unbounded EventID.*104 substring match may remain (would match 4104)");
}

// ── 396. Manual agent HTTPS config must default to certificate verification (FIND-09) ─
{
  const ag = read("agent/exsiem-agent.js");
  // applyServerTls must default rejectUnauthorized=true for https when no CA/fingerprint/
  // tlsVerify is set, requiring an explicit TLS_INSECURE_SKIP_VERIFY opt-out — closing the
  // manual-config MITM gap where the agent trusted ANY certificate by default.
  ok(/tlsInsecure: getBool\("TLS_INSECURE_SKIP_VERIFY", "tlsInsecure", false\)/.test(ag),
    "agent: TLS_INSECURE_SKIP_VERIFY opt-out flag must exist");
  ok(/if \(!config\.tlsInsecure\) \{\s*options\.rejectUnauthorized = true;/.test(ag),
    "agent applyServerTls: must default to verification unless tlsInsecure is explicitly set");
}

// ── 397. Generic BSD syslog must not be mislabeled as authentication (FIND-10) ─
{
  const lp = read("server/logParsers.ts");
  // The last-resort BSD catch must gate parseAuthLog (which forces category=authentication)
  // on an auth/session daemon program tag; non-auth tags get a generic syslog category.
  ok(/const isAuthTag = \/\^\(sshd\|sudo\|su\|login/.test(lp),
    "logParsers last-resort catch: must gate parseAuthLog on an auth-daemon program tag");
  ok(/parserUsed: "syslog3164-bsd"/.test(lp) && /category: "syslog",[\s\S]{0,400}parserUsed: "syslog3164-bsd"/.test(lp),
    "logParsers: a non-auth BSD line must fall to a generic syslog category, not authentication");
}

// ── 398. AI narrative no-model condition must be throttled, not per-offense ERROR (FIND-11) ─
{
  const ne = read("server/incidentNarrativeEngine.ts");
  // A deliberately model-free deployment must not emit one ERROR+stack per high/critical
  // offense; the no-model case is downgraded to a once-per-interval WARN.
  ok(/no ai model \(available\|configured\)/.test(ne) && /_lastNoModelWarnAt/.test(ne),
    "incidentNarrativeEngine: no-model narrative failure must be a throttled WARN, not a per-offense ERROR");
}

// ── 399. Offense evidence: unique (log_id, offense_id) mapping constraint (FIND-02) ─
{
  const sch = read("shared/schema.ts");
  const opt = stripComments(read("server/dbOptimize.ts"));
  // The unique index is what makes ON CONFLICT DO NOTHING a real dedup so log_count
  // can count unique mapped logs, not once-per-alert.
  // Whitespace-tolerant: the declaration is a multi-line chain since it gained the
  // `.where(…)` that keeps it in step with dbOptimize's partial definition.
  ok(/uniqueIndex\("uq_log_offense_mapping_log_offense"\)\s*\.on\(table\.logId, table\.offenseId\)/.test(sch),
    "schema: log_offense_mapping must have a unique (log_id, offense_id) index");
  ok(/CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS uq_log_offense_mapping_log_offense/.test(opt),
    "dbOptimize: must build the unique log_offense_mapping index at boot");
  ok(/DELETE FROM log_offense_mapping a[\s\S]{0,120}USING log_offense_mapping b/.test(opt),
    "dbOptimize: must dedup existing duplicate mappings before building the unique index");
}

// ── 400. Offense evidence module: mapping-based log_count + FK-race reconciliation (FIND-02/04) ─
{
  const oe = read("server/offenseEvidence.ts");
  // Insert with ON CONFLICT DO NOTHING and count only rows that actually insert (RETURNING),
  // so log_count reflects unique mapped evidence.
  ok(/export async function recordOffenseLogMappings/.test(oe) && /export async function drainPendingOffenseMappings/.test(oe),
    "offenseEvidence: must export recordOffenseLogMappings + drainPendingOffenseMappings");
  ok(/onConflictDoNothing\(\)[\s\S]{0,60}\.returning\(/.test(oe),
    "offenseEvidence: mappings must insert ON CONFLICT DO NOTHING and count only newly-inserted rows");
  ok(/log_count = COALESCE\(log_count, 0\) \+ \$\{n\}/.test(oe),
    "offenseEvidence: log_count must be incremented only by newly-mapped unique logs");
  // Only map logs that already exist; queue the rest (pre-persist FK race) for reconciliation.
  ok(/existingLogIds/.test(oe) && /pending\.push/.test(oe),
    "offenseEvidence: not-yet-persisted logs must be queued for reconciliation, not FK-inserted");
}

// ── 401. createOffenseFromAlert must not FK-abort on pre-write logs / flat-count (FIND-02/04) ─
{
  const rp = read("server/realtimePipeline.ts");
  // No flat +1 per alert anywhere; mapping is done via the reconciler-backed helper OUTSIDE
  // the offense transaction; the flush path drains the reconciliation queue.
  ok(!/log_count = COALESCE\(log_count, 0\) \+ 1/.test(rp),
    "realtimePipeline: offense log_count must not be a flat +1 per alert (use unique-mapping count)");
  ok(/recordOffenseLogMappings\(mapLogIds, targetOffenseId/.test(rp),
    "realtimePipeline createOffenseFromAlert: must map source logs via recordOffenseLogMappings (post-tx)");
  ok(/drainPendingOffenseMappings\(\)/.test(rp),
    "realtimePipeline processFlushBatch: must drain the FK-race mapping reconciliation queue after flush");
}

// ── 402. Alert-stitching offense counting must be unique-mapping based (FIND-02) ─
{
  const as = read("server/alertStitchingEngine.ts");
  ok(!/log_count = COALESCE\(log_count, 0\) \+ 1/.test(as),
    "alertStitchingEngine: stitch must not flat +1 log_count per alert");
  ok(/recordOffenseLogMappings\(stitchLogIds/.test(as) && /recordOffenseLogMappings\(sourceLogIds/.test(as),
    "alertStitchingEngine: both stitch and new-offense paths must map source logs via recordOffenseLogMappings");
}

// ── 403. Fleet live-query broadcast must bulk-insert queries (no per-item N+1 / partial fan-out) ─
{
  const rt = read("server/routes.ts");
  // The broadcast handler used to INSERT one agent_queries row + UPDATE one agent
  // per target in a serial loop (~2N round-trips); a failure mid-loop left a
  // PARTIAL fan-out (batch claimed totalTargets=N but only a prefix had queries).
  // It must build all rows then bulk-insert them (atomic) and bump config once.
  ok(/await storage\.createAgentQueries\(queryRows as any\)/.test(rt) &&
     !/for \(const agent of targets\) \{[\s\S]{0,400}await storage\.createAgentQuery\(/.test(rt),
    "routes.ts broadcast: must bulk-insert queries via createAgentQueries, not one createAgentQuery per agent in a loop");
  ok(/await storage\.bumpAgentsConfig\(tenantId, targets\.map/.test(rt),
    "routes.ts broadcast: must bump config_updated_at for the whole target set in one bumpAgentsConfig call");
  const st = read("server/storage.ts");
  ok(/async createAgentQueries\(queries: InsertAgentQuery\[\]\): Promise<AgentQuery\[\]>/.test(st) &&
     /db\.insert\(agentQueries\)\.values\(queries as any\)\.returning\(\)/.test(st),
    "storage.createAgentQueries must bulk-insert in one statement (atomic — no partial fan-out)");
  ok(/async bumpAgentsConfig\(tenantId: string, agentIds: string\[\]\): Promise<void>/.test(st) &&
     /and\(eq\(agents\.tenantId, tenantId\), inArray\(agents\.id, agentIds\)\)/.test(st),
    "storage.bumpAgentsConfig must be a single tenant-scoped UPDATE over the id set");
}

// ── 404. ai_inference_events must have a (tenant_id, created_at) index for the metrics dashboard ─
{
  const opt = read("server/dbOptimize.ts");
  // The AI-harness metrics dashboard filters WHERE tenant_id=? AND created_at >= since
  // (~6 aggregates) plus WHERE tenant_id=? ORDER BY created_at DESC LIMIT 50. The
  // existing (tenant_id, task_type) / (tenant_id, escalated, selected_model) indexes
  // carry no created_at, so each load scanned + sorted the tenant's whole partition.
  ok(/idx_ai_inference_tenant_created ON ai_inference_events \(tenant_id, created_at DESC\)/.test(opt),
    "dbOptimize must create idx_ai_inference_tenant_created (tenant_id, created_at DESC) for the AI metrics dashboard");
}

// ── 405. Agent-poll paths must batch (no per-row status flip / per-author N+1) + connectors index ─
{
  const rt = read("server/routes.ts");
  // The pending-actions/queries poll used to flip pending→sent one UPDATE per row
  // on every poll of every agent; offense-notes enrichment resolved authors one
  // getUser per id. Both must batch.
  ok(/await storage\.markAgentActionsSent\(pending\.filter/.test(rt) &&
     /await storage\.markAgentQueriesSent\(pending\.filter/.test(rt),
    "routes.ts pending polls must bulk-flip pending→sent via markAgent{Actions,Queries}Sent, not one update per row");
  ok(/await storage\.getUsersByIds\(authorIds/.test(rt) &&
     !/authorIds\.map\(async \(aid: any\) => \{[\s\S]{0,120}storage\.getUser\(aid\)/.test(rt),
    "routes.ts offense-notes must resolve authors via getUsersByIds, not one getUser per author");
  const st = read("server/storage.ts");
  ok(/async markAgentActionsSent\(ids: string\[\]\): Promise<void>/.test(st) &&
     /inArray\(agentActions\.id, ids\), eq\(agentActions\.status, "pending"\)/.test(st),
    "storage.markAgentActionsSent must be one guarded (status='pending') bulk UPDATE");
  ok(/async getUsersByIds\(ids: string\[\]\): Promise<User\[\]>/.test(st) &&
     /db\.select\(\)\.from\(users\)\.where\(inArray\(users\.id, ids\)\)/.test(st),
    "storage.getUsersByIds must be a single inArray query");
  const opt = read("server/dbOptimize.ts");
  ok(/idx_integration_connectors_tenant_active ON integration_connectors \(tenant_id\) WHERE is_enabled AND status = 'active'/.test(opt),
    "dbOptimize must index integration_connectors for the per-alert notification hot path");
}

// ── 406. Production dependency advisories cleared: patched versions pinned + resolved (FIND-05) ─
{
  const pkg = JSON.parse(read("package.json"));
  const lock = JSON.parse(read("package-lock.json"));
  const floor = (r: any): number[] => String(r ?? "0.0.0").replace(/^[\^~>=vV\s]+/, "").split("-")[0].split(".").map((n: string) => parseInt(n, 10) || 0);
  const atLeast = (r: any, min: number[]): boolean => { const [x, y, z] = floor(r); const [a, b, c] = min; return x > a || (x === a && (y > b || (y === b && z >= c))); };
  const resolved = (p: string): string | undefined => lock.packages?.[`node_modules/${p}`]?.version;
  // The three direct HIGH advisories — pinned range AND lockfile-resolved version.
  ok(atLeast(pkg.dependencies["multer"], [2, 2, 0]) && atLeast(resolved("multer"), [2, 2, 0]),
    "multer must be >= 2.2.0 (DoS via deeply nested field names)");
  ok(atLeast(pkg.dependencies["piscina"], [5, 2, 0]) && atLeast(resolved("piscina"), [5, 2, 0]),
    "piscina must be >= 5.2.0 (prototype-pollution gadget -> RCE)");
  ok(atLeast(pkg.dependencies["@dsnp/parquetjs"], [1, 8, 8]) && atLeast(resolved("@dsnp/parquetjs"), [1, 8, 8]),
    "@dsnp/parquetjs must be >= 1.8.8 (pulls patched thrift 0.23)");
  // The two transitive HIGH advisories — closed via resolution + override floor.
  ok(atLeast(resolved("thrift"), [0, 23, 0]),
    "thrift must resolve >= 0.23.0 (uncontrolled recursion / path traversal)");
  ok(atLeast(resolved("form-data"), [4, 0, 6]),
    "form-data must resolve >= 4.0.6 (CRLF injection)");
  ok(atLeast(pkg.overrides?.["form-data"], [4, 0, 6]),
    "package.json overrides must pin form-data >= 4.0.6");
}

// ── 407. MISP config description must persist; integration connectorType must honor the client ─
{
  // FIND-12: the MISP config `description` was destructured out (`description: _desc`)
  // and had no backing column, so a field the UI wrote+rendered always round-tripped
  // empty. FIND-13: the from-provider create discarded the client's connectorType and
  // always stored the provider-derived value, making the dialog dropdown misleading.
  const sch = read("shared/schema.ts");
  ok(/mispConfigurations = pgTable\("misp_configurations"[\s\S]{0,400}description: text\("description"\)/.test(sch),
    "shared/schema misp_configurations must define a description column");
  const rt = read("server/routes.ts");
  ok(!/description: _desc/.test(rt) && /if \(description  !== undefined\) updateData\.description  = description;/.test(rt),
    "routes.ts MISP create must not drop description, and PATCH must whitelist it");
  const opt = read("server/dbOptimize.ts");
  ok(/ALTER TABLE misp_configurations ADD COLUMN IF NOT EXISTS description text/.test(opt),
    "dbOptimize must backfill the misp_configurations.description column on existing installs");
  const ps = read("server/routes/productionSiem.ts");
  ok(/CONNECTOR_TYPES\.includes\(\(req\.body as any\)\.connectorType\)\) \{\s*\n\s*connectorType = \(req\.body as any\)\.connectorType;/.test(ps),
    "productionSiem from-provider must honor an explicit valid client connectorType (not always derive)");
}

// ── 408. SOC audit FIND-07/12/13/14: installer offline mode + test-tooling hygiene ─
{
  const inst = read("install.sh");
  // FIND-07: --offline must be a TRUE air-gapped mode (gates apt/node/pm2), with --no-phone-home
  // as the phone-home-only alias.
  ok(/NETWORK_OFFLINE=true/.test(inst) && /--no-phone-home\)/.test(inst),
    "install.sh: --offline must set NETWORK_OFFLINE and --no-phone-home must exist");
  ok(/if \[\[ "\$NETWORK_OFFLINE" == "true" \]\]; then[\s\S]{0,160}skipping apt update\/upgrade/.test(inst),
    "install.sh update_system: must skip apt update/upgrade in true-offline mode");
  ok(/Offline mode: no compatible Node\.js 22\+ found and network installation is disabled/.test(inst),
    "install.sh install_nodejs: must fail fast (no network download) in offline mode");

  // exsiem-update / exsiem-rollback run as ROOT. Their snapshot root must never be
  // a path the (deliberately sandboxed) service user can write: owning the parent
  // grants rename/delete on children, so the exsiem account could swap in its own
  // snapshot dir or pre-seed files as symlinks that root's redirects write through.
  ok(/^UPDATE_STATE_DIR="\$\{EXSIEM_UPDATE_STATE_DIR:-\/var\/backups\/exsiem\}"/m.test(inst) &&
     /chown root:root "\$UPDATE_STATE_DIR"/.test(inst) && /chmod 700 "\$UPDATE_STATE_DIR"/.test(inst),
    "install.sh: update/rollback snapshots must live in a root-only UPDATE_STATE_DIR (root:root 0700)");
  ok(!/BACKUP_ROOT="\\?\$\{INSTALL_DIR%\/\}-backups"/.test(inst) &&
     (inst.match(/BACKUP_ROOT="\$\{UPDATE_STATE_DIR\}"/g) || []).length === 2,
    "install.sh: neither root helper may derive BACKUP_ROOT from the service-user-writable INSTALL_DIR");
  ok(!/\/tmp\/exsiem-last-update-timestamp/.test(inst),
    "install.sh: the rollback pointer must not live in world-writable /tmp (any local user could steer a bare `sudo exsiem-rollback`)");
  ok(/TIMESTAMP" =~ \^\[0-9\]\{8\}_\[0-9\]\{6\}\$/.test(inst),
    "install.sh: exsiem-rollback must validate the timestamp before pasting it into a path (traversal otherwise)");
  ok(!/cp "\$BACKUP_DIR\/\.env" "\$INSTALL_DIR\/\.env"/.test(inst) &&
     (inst.match(/_safe_restore "\$BACKUP_DIR\/\.env" "\$INSTALL_DIR\/\.env"/g) || []).length === 2,
    "install.sh: .env restores must go through _safe_restore — a plain cp follows a destination symlink the service user can plant in INSTALL_DIR");
  ok((inst.match(/^_assert_root_only_dir\(\) \{/gm) || []).length === 2 &&
     (inst.match(/^_assert_root_only_dir "\$BACKUP_ROOT"/gm) || []).length === 2,
    "install.sh: both root helpers must define AND call _assert_root_only_dir before touching the snapshot root");

  // The generated Windows agent installer registers a SYSTEM scheduled task that
  // runs exsiem-agent.js out of C:\ExSIEM-Agent. A dir created directly under C:\
  // inherits the drive-root DACL (Users get RX + create-folders, CREATOR OWNER
  // gets F), so a standard user can pre-create it and own the SYSTEM agent — and
  // agent-config.json, which holds the apiKey, was world-readable. Linux/macOS/
  // .deb all chmod 600 that same file; Windows had no equivalent.
  const ains = read("server/agentInstaller.ts");
  ok(/function Initialize-SecureInstallDir\(\$path\)/.test(ains) &&
     /^Initialize-SecureInstallDir \$InstallDir$/m.test(ains),
    "agentInstaller.ts: the Windows installer must define AND call Initialize-SecureInstallDir");
  ok(/icacls \$path \/inheritance:r \/grant:r/.test(ains) &&
     /\$sysSid\s*=\s*"S-1-5-18"/.test(ains) && /\$adminSid\s*=\s*"S-1-5-32-544"/.test(ains),
    "agentInstaller.ts: the install dir DACL must break inheritance and grant only SYSTEM+Administrators, by well-known SID");
  ok(ains.indexOf("Initialize-SecureInstallDir $InstallDir") < ains.indexOf("$nodePath = Ensure-Node"),
    "agentInstaller.ts: the install dir must be hardened BEFORE anything is written into it");
  ok(/throw "\$path already exists and is owned by/.test(ains),
    "agentInstaller.ts: a pre-created directory owned by an unprivileged account must be refused, not adopted");

  // FIND-12: the regression test must terminate cleanly (exit 0 on success), not hang.
  const rf = read("tests/recent-fixes-regression.test.ts");
  ok(/main\(\)\.then\(\(\) => process\.exit\(0\)\)/.test(rf),
    "recent-fixes-regression: must exit 0 on success (deterministic teardown, no open-handle hang)");

  // FIND-13: stale assertions updated to match secured behavior.
  const sw = read("tests/soar-watchlist-honest.test.ts");
  ok(/action: "added_to_watchlist",\[\^\}\]\*persisted: true/.test(sw),
    "soar-watchlist: success assertion must tolerate intervening fields (behavior, not adjacency)");
  const uiT = read("tests/ui-integration.test.ts");
  ok(/\\\(req\\\.session as any\\\)\\\.\\w\+/.test(uiT),
    "ui-integration auth scanner: must recognize the (req.session as any).X guard form");
  const tf = read("test-features-integration.ts");
  ok(/!emailResult\.success && \/not configured\/i\.test/.test(tf),
    "test-features: disabled-email must assert an honest failure, not a false no-op success");
  const e2e = read("full_e2e_test.sh");
  ok(/INGEST\(\) \{/.test(e2e) && /X-API-Key: \$\{INGEST_KEY/.test(e2e),
    "full_e2e: machine ingest must use an API key (X-API-Key), not the browser session");
  ok(/fresh_totp\(\)/.test(e2e) && !/TOTP2=\$\(python3/.test(e2e),
    "full_e2e: each MFA verify must use a fresh TOTP window (no replay of a consumed code)");

  // FIND-14: feature_check.sh parameterized (no hardcoded endpoint/creds).
  const fc = read("feature_check.sh");
  ok(/BASE="\$\{BASE_URL:-http:\/\/localhost:5000\}"/.test(fc) && /ADMIN_EMAIL="\$\{ADMIN_EMAIL:-/.test(fc),
    "feature_check.sh: BASE_URL and credentials must be env-overridable (not hardcoded)");
}

// ── 409. SOAR send_notification must route a named channel to tenant integrations ─
{
  const se = stripComments(read("server/soarEngine.ts"));
  // The out-of-box playbook pack authors send_notification with a named `channel`
  // (email/slack/soc_email/pagerduty) and NO webhookUrl; without a fallback to the tenant's
  // configured integrations, every seeded "notify SOC" step threw and the notification was dropped.
  ok(/sendNotificationToAllIntegrations/.test(se),
    "soarEngine send_notification: must fall back to the tenant's configured integrations when no webhookUrl");
  ok(/output\.skipped/.test(se),
    "soarEngine send_notification: a no-integrations-configured tenant must be a benign skip, not a hard failure");
}

// ── 410. Threat-intel domain backfill must match on domain boundaries, not substrings ─
{
  const ti = stripComments(read("server/threatIntelHub.ts"));
  // A raw msg.includes(domain) over-matches on label boundaries — IOC `update.net` would
  // spuriously match `windowsupdate.net` and fire a high-severity "Threat Intel Match" alert
  // on benign traffic. The matcher must be label-aligned (mirrors the live exact-token path).
  ok(/const domainBoundaryMatch = /.test(ti) && /domainBoundaryMatch\(msg, lc\)/.test(ti),
    "threatIntelHub domain backfill: must use a domain-boundary matcher, not a raw substring includes()");
  ok(!/if \(!domainToLog\.has\(raw\) && msg\.includes\(lc\)\)/.test(ti),
    "threatIntelHub domain backfill: the raw substring msg.includes(lc) match must be gone");
}

// ── 411. v12 audit triage: IOC detection counter, TLS-cert false-OK, MITRE stat source ─
{
  // FIND (IOC): ioc_entries.detection_count was never incremented on a match, so
  // the IOC UI always showed "Detections: 0" even for indicators that fired alerts.
  const rp = read("server/realtimePipeline.ts");
  ok(/UPDATE ioc_entries[\s\S]{0,120}detection_count = COALESCE\(detection_count, 0\) \+ 1[\s\S]{0,240}lower\(value\) = \$\{\(matchedIoc\.value \|\| ""\)\.toLowerCase\(\)\} AND is_active = true/.test(rp),
    "realtimePipeline fireIocAlert must increment ioc_entries.detection_count on a match (keyed on the matched IOC's stored value, tenant- + active-scoped)");
  // FIND (TLS): a set-but-missing SSL_CERT_PATH returned status 'ok' (probe skipped),
  // a false-OK that hid a broken TLS config. ENOENT must be critical.
  const mm = read("server/maintenanceMonitor.ts");
  ok(/e\?\.code === "ENOENT"\)\s*\n\s*return \{ status: "critical", title: "TLS certificate missing"/.test(mm),
    "maintenanceMonitor TLS check: a missing cert at a configured SSL_CERT_PATH must be critical, not ok");
  // FIND (MITRE): the correlation-rules stat counted the global reference library
  // (empty → 0) instead of the rules' own mitre_technique_ids.
  const ps = read("server/routes/productionSiem.ts");
  ok(/SELECT UNNEST\(mitre_technique_ids\) AS t\s*\n\s*FROM correlation_rules/.test(ps) &&
     /res\.json\(\{ total: Number\(totalRes\.count\), active: Number\(activeRes\.count\), mitreTechniques \}\)/.test(ps),
    "productionSiem correlation-rules/stats must return distinct mitre_technique_ids count");
  const cr = read("client/src/pages/correlation-rules.tsx");
  ok(/\{rulesStats\?\.mitreTechniques \?\? 0\}/.test(cr) && !/queryKey: \['\/api\/siem\/mitre-techniques'\]/.test(cr),
    "correlation-rules page must render the rules' mitreTechniques stat, not the reference-library length");
}

// ── 412. ExQL top/rare must not be corrupted by the ClickHouse count fan-out ─
{
  const eq = stripComments(read("server/exqlEngine.ts"));
  // top/rare carry no args.fn, so the count-only fan-out guard let them through. The
  // fan-out's mergeGroupCounts always sorts DESC and applies no N cap, so `rare N` over a
  // long range (ClickHouse enabled) came back inverted (most-frequent first) and unbounded
  // (up to CH's 5000-row slice) instead of the rarest N. The fan-out must bail for top/rare,
  // returning the correct PG-side partial (right order + N, coverage warning intact).
  ok(/if \(ctx\.aggPipe\.type === "top" \|\| ctx\.aggPipe\.type === "rare"\) return result;/.test(eq),
    "exqlEngine fanoutCountAggregation: must bail for top/rare so the DESC/no-limit merge cannot invert order or drop the N cap");
  // The bail must sit inside fanoutCountAggregation (before the grouped countBy merge).
  ok(/fanoutCountAggregation[\s\S]{0,900}ctx\.aggPipe\.type === "top" \|\| ctx\.aggPipe\.type === "rare"/.test(eq),
    "exqlEngine: the top/rare fan-out bail must live in fanoutCountAggregation, ahead of the CH countBy merge");
}

// ── 413. LEEF 2.0 hex-notation delimiter (x09/0x09) must be decoded before splitting ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // The LEEF 2.0 delimiter field may be a hex escape (x09 / 0x09 = tab). Used verbatim as
  // the split string it never matches the actual tab, collapsing every extension into one
  // field — src/dst IP, port, user all lost or corrupted. It must be hex-decoded first.
  ok(/if \(\/\^0\?x\[0-9a-fA-F\]\{2\}\$\/\.test\(sep\)\) sep = String\.fromCharCode\(parseInt\(sep\.replace\(\/\^0\?x\/i, ""\), 16\)\);/.test(lp),
    "logParsers LEEF 2.0: the explicit delimiter must be hex-decoded (x09/0x09 -> tab) before splitting extensions");
}

// ── 414. Sigma importer must translate value wildcards (* / ?), not store dead contains ─
{
  const si = stripComments(read("server/sigmaImporter.ts"));
  // In Sigma, `*`/`?` in a bare value are wildcards (`Image: '*\powershell.exe'` = endswith).
  // Stored verbatim in a `contains` the literal `*` never appears in a real log, so the rule
  // imports enabled but can never fire. The importer must glob->regex the value instead.
  ok(/function sigmaGlobToRegex\(/.test(si) && /function hasSigmaGlob\(/.test(si),
    "sigmaImporter: must provide a glob->regex translation for Sigma value wildcards");
  ok(/hasSigmaGlob\(strVal\)/.test(si) && /operator: 'regex', value: rx/.test(si),
    "sigmaImporter: a default-branch value with an unescaped wildcard must become a validated regex, not a literal contains");
}

// ── 415. Storage bucket PATCH must honor storageBackend (re-provisioning an existing bucket) ─
{
  const rt = stripComments(read("server/routes.ts"));
  // The create path accepts provider/backend aliases for storageBackend, but PATCH dropped
  // the field, so switching a bucket's provider on edit silently no-op'd. PATCH must map it
  // (enum-validated) like the create path.
  ok(/const storageBackend = storageBackendRaw \?\? provider \?\? backend;/.test(rt) &&
     /new Set\(\["local","gcs","s3","azure_blob","minio"\]\)\.has\(storageBackend\)/.test(rt) &&
     /updateData\.storageBackend = storageBackend;/.test(rt),
    "routes storage bucket PATCH: must accept + enum-validate storageBackend so a provider change on edit persists");
}

// ── 416. MISP test-connection must expose the server version under `version` ─
{
  const rt = stripComments(read("server/routes.ts"));
  // testMispConnection returns the version under `mispVersion`, but the client toast reads
  // `version`, so it always showed "version Unknown". The route must alias it.
  ok(/res\.json\(\{ \.\.\.testResult, version: \(testResult as any\)\.version \?\? \(testResult as any\)\.mispVersion \}\)/.test(rt),
    "routes MISP test: must expose `version` (aliasing mispVersion) so the client shows the real MISP version");
}

// ── 417. AI log-search must surface AI-unavailable (heuristic fallback), not degrade silently ─
{
  // performAiLogSearch already falls back to a keyword heuristic when no AI model
  // is configured, but the UI only showed a banner for the "ai"/"learned-cache"
  // origins — a natural-language query that fell back to "heuristic" gave no signal
  // that AI was unavailable. The server must flag natural-language input and the UI
  // must show an AI-unavailable note for a heuristic natural-language search.
  const rt = read("server/routes.ts");
  ok(/naturalLanguage: !isExQL,/.test(rt),
    "performAiLogSearch must return naturalLanguage (so the UI can tell NL-fallback from raw-ExQL input)");
  const ls = read("client/src/pages/log-search.tsx");
  ok(/searchResults\.queryOrigin === "heuristic" && searchResults\.naturalLanguage/.test(ls) &&
     /AI model unavailable — used keyword search/.test(ls),
    "log-search must show an 'AI model unavailable — used keyword search' note for a heuristic natural-language query");
}

// ── 418. ExQL count fan-out must keep the coverage warning past ClickHouse's TTL horizon ─
{
  const eq = stripComments(read("server/exqlEngine.ts"));
  // CH's raw store is TTL-capped at CH_RAW_TTL_DAYS; a range reaching past that horizon has a
  // (CH_RAW_TTL_DAYS, since] cold-only window the count fan-out never counts. Stripping the
  // coverage warning there presents an undercount as authoritative — it must only strip when
  // the whole range is within CH's TTL horizon.
  ok(/const stripIfComplete = \(res: ExQLResult\): ExQLResult =>\s*\n?\s*ctx\.sinceMs >= chHorizonMs \? stripWarning\(res, ctx\.coverageWarning\) : res;/.test(eq),
    "exqlEngine fanoutCountAggregation: must gate the coverage-warning strip on the CH TTL horizon (stripIfComplete)");
  ok(!/return stripWarning\(result, ctx\.coverageWarning\);/.test(eq) &&
     !/return stripWarning\(\{ \.\.\.result, rows \}, ctx\.coverageWarning\);/.test(eq),
    "exqlEngine fanoutCountAggregation: the unconditional stripWarning calls must be replaced by stripIfComplete");
}

// ── 419. On-demand report run must honor the schedule's configured format ─
{
  const rs = stripComments(read("server/reportScheduler.ts"));
  // runReportNow's SELECT omitted `format`, so persistReportArtifact saw undefined and always
  // fell back to csv even for a json-configured report. The SELECT must fetch format.
  // Pin the COLUMN, not the exact list — the list legitimately grows (`schedule`
  // was added when the report period started coming from the cadence).
  ok(/SELECT id, name, report_type, framework, format, recipients, tenant_id[^\n]*FROM scheduled_reports/.test(rs),
    "reportScheduler runReportNow: SELECT must include format so an on-demand run honors the configured format");
}

// ── 420. WS addClient must not strand a socket that closed during async auth ─
{
  const ws = stripComments(read("server/websocket.ts"));
  // authenticateFromSession awaits a DB round-trip before addClient; a disconnect in that window
  // fires close before the insert, stranding a closed socket in the tenant map. addClient must
  // skip a non-OPEN socket.
  ok(/if \(ws\.readyState !== WebSocket\.OPEN\) \{\s*\n?\s*this\.removeClient\(ws\);\s*\n?\s*return;\s*\n?\s*\}/.test(ws),
    "websocket addClient: must skip (and clean up) a socket that is no longer OPEN after async auth");
}

// ── 421. v13 F-001: cluster workers capped + DB pool budget enforced (not just logged) ─
{
  const cl = stripComments(read("server/cluster.ts"));
  ok(/Math\.min\(os\.cpus\(\)\.length,/.test(cl) && /CLUSTER_WORKERS_MAX/.test(cl),
    "cluster.ts: production auto worker count must be capped (min(cpus, CLUSTER_WORKERS_MAX)) — F-001");
  const dbts = stripComments(read("server/db.ts"));
  ok(/POOL_PER_WORKER\s*=\s*Math\.max\(1,\s*Math\.floor\(POOL_PER_WORKER\s*\*\s*scale\)\)/.test(dbts) &&
     /COPY_POOL_SIZE\s*=\s*Math\.max\(1,\s*Math\.floor\(COPY_POOL_SIZE\s*\*\s*scale\)\)/.test(dbts),
    "db.ts: connection budget must CLAMP the per-worker pools to fit DB_MAX_CONNECTIONS, not only warn — F-001");
}

// ── 422. v13 F-002: agent pre-detection alert/offense must carry source-log evidence ─
{
  const rt = stripComments(read("server/routes.ts"));
  // IngestableLog carries an optional caller-assigned id, and processIngestedLogs honors it.
  ok(/const logId = log\.id \?\? randomUUID\(\);/.test(rt),
    "routes.ts: processIngestedLogs must honor a caller-assigned log id (log.id ?? randomUUID) — F-002");
  ok(/detectionEntries\.push\(\{[\s\S]*?logId: preLogId/.test(rt),
    "routes.ts: agent detection entries must carry the pre-minted persisted log id — F-002");
  const ad = stripComments(read("server/agentDetectionAlerts.ts"));
  ok(/entry\.logId \? sql`ARRAY\[\$\{entry\.logId\}\]::text\[\]` : sql`ARRAY\[\]::text\[\]`/.test(ad),
    "agentDetectionAlerts.ts: promoted alert source_log_ids must use the persisted log id — F-002");
  ok(/const minimalLog: any = \{\s*\n?\s*id: entry\.logId,/.test(ad),
    "agentDetectionAlerts.ts: offense minimalLog must pass the persisted log id for log_offense_mapping — F-002");
}

// ── 423. v13 F-003: overlapping rules on one source log must stitch to ONE offense ─
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/a\.source_log_ids && \$\{sql`ARRAY\[\$\{primaryLogId\}\]::text\[\]`\}/.test(rp) &&
     /INTERVAL '15 minutes'/.test(rp),
    "realtimePipeline.ts: createOffenseFromAlert must stitch same-source-log alerts into one offense (F-003)");
}

// ── 424. v13 F-004: adm-zip patched + compressed-archive cap before parse ─
{
  const pkg = JSON.parse(read("package.json"));
  const adm = pkg.dependencies?.["adm-zip"] ?? "";
  ok(/\^?0\.(6|[7-9]|\d{2,})\./.test(adm) || /\^?[1-9]/.test(adm),
    `package.json: adm-zip must be >= 0.6.0 (patched), got ${adm} — F-004`);
  const mm = stripComments(read("server/maxmindService.ts"));
  ok(/zipBuf\.length > MAX_ZIP_ARCHIVE_BYTES/.test(mm),
    "maxmindService.ts: must cap compressed archive size BEFORE AdmZip parse — F-004");
}

// ── 425. v13 F-005: install.sh --offline must not apt-get PostgreSQL ─
{
  const inst = read("install.sh");
  // Both install_postgresql and setup_database_node must guard on NETWORK_OFFLINE
  // before any apt-get, and fail fast if PostgreSQL is missing.
  ok(/install_postgresql\(\)\s*\{[\s\S]*?if \[\[ "\$NETWORK_OFFLINE" == "true" \]\][\s\S]*?DEBIAN_FRONTEND=noninteractive apt-get install -y postgresql/.test(inst),
    "install.sh: install_postgresql must check NETWORK_OFFLINE before apt-get (F-005)");
}

// ── 426. v13 F-006: db:push must bootstrap required PG extensions (pg_trgm) ─
{
  const pkg = JSON.parse(read("package.json"));
  ok(/db-push\.cjs/.test(pkg.scripts?.["db:push"] ?? ""),
    "package.json: db:push must run the bootstrap wrapper (creates pg_trgm) — F-006");
  const wrap = read("tools/db-push.cjs");
  ok(/CREATE EXTENSION IF NOT EXISTS \$\{ext\}/.test(wrap) && /pg_trgm/.test(wrap),
    "tools/db-push.cjs: must CREATE EXTENSION IF NOT EXISTS pg_trgm before drizzle push — F-006");
}

// ── 427. v13 F-007: agent-relayed syslog must be canonically normalized (transport parity) ─
{
  const sw = stripComments(read("server/syslogWorker.ts"));
  ok(/export function normalizeRelayedSyslog\(/.test(sw),
    "syslogWorker.ts: must export normalizeRelayedSyslog for transport parity — F-007");
  const rt = stripComments(read("server/routes.ts"));
  ok(/normalizeRelayedSyslog\(rawForParse,/.test(rt),
    "routes.ts: agent syslog entries must be routed through normalizeRelayedSyslog — F-007");
}

// ── 428. v13 F-008: world-atlas asset must be vendored + checksum-pinned ─
{
  ok(existsSync(join(ROOT, "client/public/world-atlas-countries-110m.json")),
    "client/public/world-atlas-countries-110m.json must be committed (air-gapped map) — F-008");
  const fa = read("tools/fetch-world-atlas.cjs");
  ok(/PINNED_SHA256\s*=/.test(fa) && /checksum verified/.test(fa),
    "fetch-world-atlas.cjs: must verify a pinned SHA-256 of the atlas — F-008");
}

// ── 429. v13 F-011: installer disk preflight must validate df output (no overflow sentinel) ─
{
  const inst = read("install.sh");
  ok(/free_gb" =~ \^\[0-9\]\+\$ && "\$free_gb" -le 1048576/.test(inst),
    "install.sh: disk preflight must validate df value is numeric + credible before use — F-011");
}

// ── 430. v13 F-012: HTTP integration test must not depend on public DNS ─
{
  const t = read("tests/integration-http.test.ts");
  ok(!/endpoint: "https:\/\/api\.openai\.com/.test(t) && /endpoint: "https:\/\/1\.1\.1\.1/.test(t),
    "integration-http.test.ts: AI-model create must use a literal public IP endpoint (DNS-independent) — F-012");
}

// ── 431. Enterprise-scalability evidence: ingestion benchmark + HA runbook present ─
{
  ok(existsSync(join(ROOT, "tests/ingestion-load.bench.ts")),
    "tests/ingestion-load.bench.ts (capacity benchmark) must exist — Enterprise-scalability evidence");
  const bench = read("tests/ingestion-load.bench.ts");
  ok(/batchLogWriter\.enqueue\(/.test(bench) && /flushAll\(\)/.test(bench) && /no silent loss/.test(bench),
    "ingestion-load.bench.ts must drive the real COPY writer and assert no silent loss");
  ok(existsSync(join(ROOT, "docs/HA_AND_RECOVERY.md")),
    "docs/HA_AND_RECOVERY.md (HA + recovery runbook) must exist — documented recovery procedures");
  const ci = read(".github/workflows/ci.yml");
  ok(/tests\/ingestion-load\.bench\.ts/.test(ci),
    "ci.yml must run the ingestion capacity benchmark in the DB-backed job");
}

// ── 432. v14 F-001: no telemetry accepted before correlation rules are loaded ─
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/export function areRulesReady\(\)/.test(rp) && /export async function ensureRulesLoaded\(/.test(rp),
    "realtimePipeline.ts must expose areRulesReady() + ensureRulesLoaded() — F-001 fresh-install detection gate");
  ok(/if \(nextRules\.length > 0\) rulesReady = true;/.test(rp),
    "realtimePipeline.ts must latch rulesReady once ≥1 rule is loaded — F-001");
  const idx = stripComments(read("server/index.ts"));
  ok(/await ensureRulesLoaded\(\)/.test(idx),
    "index.ts must await ensureRulesLoaded() before binding syslog/netflow listeners — F-001");
  const h = stripComments(read("server/routes/health.ts"));
  ok(/if \(!areRulesReady\(\)\)/.test(h) && /rules_loading/.test(h),
    "readiness probe must return not_ready (rules_loading) until rules are loaded — F-001");
}

// ── 433. v14 F-002: offline installer validates prerequisites before any host mutation ─
{
  const inst = read("install.sh");
  ok(/offline_preflight\(\)\s*\{/.test(inst),
    "install.sh must define offline_preflight() — F-002");
  // It must be called BEFORE tune_os (the sysctl/limits mutation) in main().
  ok(/offline_preflight[\s\S]*?update_system[\s\S]*?tune_os/.test(inst),
    "install.sh main() must run offline_preflight before update_system/tune_os (fail before host mutation) — F-002");
}

// ── 434. v14 F-003: agent-relayed syslog uses the full canonical parse (transport parity) ─
{
  const sw = stripComments(read("server/syslogWorker.ts"));
  ok(/export interface RelayedSyslogNorm/.test(sw) && /parserUsed:/.test(sw) && /facility:/.test(sw),
    "syslogWorker.ts normalizeRelayedSyslog must return the full canonical parse (parserUsed/facility/…) — F-003");
  const rt = stripComments(read("server/routes.ts"));
  ok(/syslog\?: \{/.test(rt) && /sc\?\.category \?\? gate\.category/.test(rt),
    "routes.ts processIngestedLogs must prefer the canonical syslog fields over gate re-derivation — F-003");
  ok(/timestamp = canonical\.timestamp/.test(rt),
    "routes.ts agent path must apply the syslog header timestamp (not now()) — F-003");
}

// ── 435. v14 F-004: offense-stitch test seeds its own 'system' actor (CI isolation) ─
{
  const t = read("tests/offense-stitch-and-evidence.test.ts");
  ok(/INSERT INTO users[\s\S]*?'system'/.test(t),
    "offense-stitch test must seed the 'system' user itself (schema-only fresh DB isolation) — F-004");
}

// ── 436. v14 F-005: production dependency tree free of the esbuild/tsx advisory ─
{
  const pkg = JSON.parse(read("package.json"));
  ok(pkg.overrides?.tsx?.esbuild != null,
    "package.json must pin tsx's esbuild via overrides (>=0.28.1) — F-005 dev-server advisory");
}

// ── 437. v14 XSS-1: case free-text is length/type-bounded (store-raw + escape-at-sink) ─
{
  const cr = stripComments(read("server/caseRoutes.ts"));
  ok(/title\.length > 500/.test(cr),
    "caseRoutes.ts must bound case title length on create/update — XSS-1 input hardening");
}

// ── 438. Acceptance harness exists and covers all five acceptance-spec checks ──
{
  ok(existsSync(join(ROOT, "scripts/acceptance.sh")),
    "scripts/acceptance.sh (one-command acceptance run) must exist");
  ok(existsSync(join(ROOT, "tests/acceptance-e2e.test.ts")),
    "tests/acceptance-e2e.test.ts (in-process items 1-3) must exist");
  const e2e = stripComments(read("tests/acceptance-e2e.test.ts"));
  // Item 1 drives the REAL readiness handler; items 2-3 drive the REAL pipeline.
  ok(/readinessCheck/.test(e2e) && /ensureRulesLoaded/.test(e2e),
    "acceptance-e2e must exercise the real readinessCheck + ensureRulesLoaded (item 1)");
  ok(/fireIfThresholdMet/.test(e2e) && /log_offense_mapping/.test(e2e),
    "acceptance-e2e must drive the real fire path and assert the evidence mapping (item 2)");
  ok(/normalizeRelayedSyslog/.test(e2e) && /parserUsed parity/.test(e2e),
    "acceptance-e2e must assert direct-vs-agent syslog forensic parity (item 3)");
  const sh = read("scripts/acceptance.sh");
  ok(/npm audit --omit=dev/.test(sh),
    "acceptance.sh must run the production dependency audit (item 5)");
  ok(/NOTHING has been changed/.test(sh),
    "acceptance.sh must assert the installer's no-host-change message (item 4)");
}

// ── 439. install.sh --offline makes ZERO outbound calls in preflight_checks ────
{
  const inst = stripComments(read("install.sh"));
  // The base-tool apt-install must be gated on online mode: in --offline it must
  // NOT apt-get (that is an outbound call AND a host mutation before the offline
  // preflight's no-change guarantee). Regression = an unguarded apt-get install
  // of the base tools.
  ok(/NETWORK_OFFLINE" == "true"[\s\S]{0,220}not installing/.test(inst),
    "install.sh preflight_checks must skip apt-get for missing base tools in --offline mode");
  // offline_preflight must itself account for the base tools it can no longer apt.
  ok(/offline_preflight\(\)\s*\{[\s\S]*?command -v rsync[\s\S]*?command -v ss/.test(inst),
    "install.sh offline_preflight must report missing base tools (git/rsync/curl/ss) — offline can't apt them");
}

// ── 440. v15 F-001: threshold detections preserve ALL contributing events ──────
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/createAlertFromRule\(rule, log, groupVal, contributingLogIds\)/.test(rp),
    "fireIfThresholdMet must pass the gathered contributing log ids to createAlertFromRule — F-001");
  ok(/const contributingLogIds: string\[\] \| undefined = skipCountGate \? undefined : survivorIds;/.test(rp),
    "fireIfThresholdMet threshold evidence must be the exact in-memory survivors (F-001/F-008; no loose 500-row re-query)");
  ok(/const evidenceLogIds = \[\.\.\.new Set/.test(rp),
    "createAlertFromRule must build the full evidence-log id set (not just the trigger log) — F-001");
  ok(/source_log_ids = \(\s*SELECT ARRAY\(SELECT DISTINCT/.test(rp),
    "createAlertFromRule ON CONFLICT must UNION new contributing logs into source_log_ids — F-001");
}

// ── 441. v15 F-002/F-003: BLADE offense is single-authority + maps evidence ────
{
  const ue = stripComments(read("server/uebaEngine.ts"));
  ok(/async function createBladeOffense\(anomaly: any, triage: any \| null, tenantId: string, alertId\?: string\)/.test(ue),
    "createBladeOffense must accept the alert id so it can link the alert to its offense — F-002");
  ok(/UPDATE alerts SET offense_id = \$\{offenseId\} WHERE id = \$\{alertId\} AND offense_id IS NULL/.test(ue),
    "createBladeOffense must link the BLADE alert to the offense (stops the stitching engine duplicating it) — F-002");
  ok(/EXISTS \(\s*SELECT 1 FROM log_offense_mapping m/.test(ue),
    "createBladeOffense must attach to an existing incident sharing the same source logs (cross-engine) — F-002");
  ok(!/log_count = COALESCE\(log_count,0\)\+1/.test(ue),
    "createBladeOffense must NOT bump log_count without mapping evidence (bare increment removed) — F-003");
  ok(/\.returning\(\{ id: alerts\.id \}\)/.test(ue) && /createBladeOffense\(anomaly,[\s\S]*?tenantId, alertId\)/.test(ue),
    "BLADE alert insert must capture the id and pass it into createBladeOffense — F-002");
}

// ── 442. v15 F-004: only CONTENT-HASHED files may be cached immutably ───────────
{
  const vite = stripComments(read("server/vite.ts"));
  // Originally this pinned an index.html-only exemption. That was too narrow and
  // the gap was worse than the original bug: `/register-sw.js` and `/sw.js` also
  // have stable names with changing contents, and they were served
  // `max-age=31536000, immutable` — so a browser that once loaded a broken
  // service-worker BOOTSTRAP kept it for a year and no deploy could replace it.
  // That is how a reload loop in register-sw.js became a blank page that
  // survived reinstalling the product. The rule is now general: immutable only
  // for the hashed asset directory, revalidate everything else.
  ok(/const isHashedAsset = rel\.startsWith\("assets\/"\)/.test(vite),
    "vite.ts must decide immutability by CONTENT-HASHED path, not by filename special-case — F-004");
  ok(/if \(!isHashedAsset\) \{[\s\S]{0,120}no-cache, must-revalidate/.test(vite),
    "vite.ts: every non-hashed static file (index.html, sw.js, register-sw.js, manifest) must revalidate — F-004");
  ok(!/if \(filePath\.endsWith\("index\.html"\)\)/.test(vite),
    "…and the old index.html-only exemption is gone (it missed the service-worker bootstrap)");
}

// ── 443. v15 F-006: detection-e2e seeds the system actor + asserts the offense ──
{
  const t = read("tests/detection-e2e.test.ts");
  ok(/INSERT INTO users[\s\S]*?'system'/.test(t),
    "detection-e2e must seed the 'system' actor so the offense FK path is actually exercised — F-006");
  ok(/JOIN alerts a ON a\.offense_id = o\.id/.test(t) && /log_offense_mapping WHERE offense_id/.test(t),
    "detection-e2e must assert offense creation + source-log mapping (not just alert counts) — F-006");
}

// ── 444. Honey token must be trimmed on write so the trimmed cache matches the confirmation query ─
{
  const de = stripComments(read("server/deceptionEngine.ts"));
  // refreshHoneyTokenCache trims the token, but checkHoneyToken confirms with an EXACT match on
  // the raw DB value — a whitespace-padded token was scanned as its trimmed form yet never
  // confirmed (a tripped token that silently fires no alert). createHoneypot must trim on write.
  ok(/tokenValue: typeof data\.tokenValue === "string" \? data\.tokenValue\.trim\(\) : data\.tokenValue,/.test(de),
    "deceptionEngine createHoneypot: must trim tokenValue on write so the cache and confirmation query agree");
}

// ── 445. SLA metrics must aggregate the full window in SQL, not truncate at 10k rows ─
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  // The /sla-metrics alias fetched alerts with a hard .limit(10000) (no ORDER BY) and counted in
  // JS, so any tenant with >10k alerts in the window got an arbitrary subset — breaches and
  // compliance were silently low-balled (a false-green dashboard). It must aggregate in SQL.
  ok(!/\.where\(and\(eq\(alerts\.tenantId, tenantId\), sql`\$\{alerts\.createdAt\} >= \$\{startDate\}\`\)\)\s*\n?\s*\.limit\(10000\);/.test(ps),
    "productionSiem /sla-metrics: the 10k-row truncating fetch must be gone");
  ok(/breached: sql<number>`COUNT\(CASE WHEN/.test(ps) && /\.groupBy\(alerts\.severity\);/.test(ps),
    "productionSiem /sla-metrics: must compute total/ackMet/resolveMet/breached via a SQL GROUP BY aggregation over the full window");
}

// ── 446. v16 F-008: SOAR playbook create defaults step_order (NOT NULL) ────────
{
  const rt = stripComments(read("server/routes.ts"));
  ok(/stepOrder: step\.stepOrder \?\? i \+ 1, playbookId: playbook\.id \}/.test(rt),
    "POST /api/soar/playbooks must default stepOrder on create (step_order is NOT NULL) — F-008");
}

// ── 447. v16 F-011: admin user creation enforces the password policy ──────────
{
  const rt = stripComments(read("server/routes.ts"));
  // The bare `password.length < 8` this used to pin was replaced by the shared
  // validatePasswordStrength() (server/passwordPolicy.ts), which still enforces
  // the 8-character minimum and additionally rejects the most-breached
  // passwords — POST /api/users accepted "12345678" and "password" before it.
  // Pin the invariant (a strength check gates the hash) rather than the old
  // expression, and pin the minimum inside the policy itself.
  ok(/if \(bodyForSchema\.password\)[\s\S]{0,300}validatePasswordStrength\([\s\S]{0,320}hashPassword\(/.test(rt),
    "POST /api/users (admin create) must run the password strength policy before hashing — F-011");
  const pp = stripComments(read("server/passwordPolicy.ts"));
  ok(/PASSWORD_MIN_LENGTH = 8/.test(pp) && /password\.length < PASSWORD_MIN_LENGTH/.test(pp),
    "passwordPolicy.ts must keep the 8-character minimum — F-011");
  ok(/BREACHED/.test(pp) && /"password"/.test(pp) && /"12345678"/.test(pp),
    "passwordPolicy.ts must reject the most-breached passwords — F-011");
}

// ── 448. v16 F-013: public /api/health body is minimal (no infra recon leak) ───
{
  const h = stripComments(read("server/routes/health.ts"));
  ok(/res\.status\(statusCode\)\.json\(\{ status: healthData\.status, timestamp: healthData\.timestamp \}\)/.test(h),
    "healthCheck must return a minimal {status,timestamp} public body — F-013 (no version/env/db/memory leak)");
}

// ── 449. v16 F-014: offense delete archives evidence + restore path exists ─────
{
  const st = stripComments(read("server/storage.ts"));
  ok(/insert\(offenseDeletions\)\.values\(/.test(st),
    "deleteOffense must snapshot the offense into the deletion archive before delete — F-014");
  ok(/async restoreOffense\(/.test(st) && /jsonb_populate_record\(NULL::offenses/.test(st),
    "storage must expose restoreOffense that rebuilds the offense from its archived snapshot — F-014");
  // The snapshot MUST be captured as snake_case column JSON (to_jsonb), not a Drizzle
  // select() — jsonb_populate_record matches snake_case column names, so a camelCase
  // snapshot NULLs tenant_id/log_count/… on restore (orphans the offense from its tenant).
  ok(/SELECT to_jsonb\(o\) AS j FROM offenses o/.test(st),
    "deleteOffense must snapshot the offense via to_jsonb (snake_case) so restore round-trips every column — F-014");
  const sc = read("shared/schema.ts");
  ok(/export const offenseDeletions = pgTable\("offense_deletions"/.test(sc),
    "shared/schema.ts must define the offense_deletions archive table — F-014");
  const rt = stripComments(read("server/routes.ts"));
  ok(/app\.get\("\/api\/offenses\/deleted"/.test(rt) && /app\.post\("\/api\/offenses\/:id\/restore"/.test(rt),
    "routes must expose the recycle-bin list + restore endpoints (admin) — F-014");
  // The /deleted list route must be registered BEFORE the /:id route or ':id' captures it.
  ok(rt.indexOf('app.get("/api/offenses/deleted"') < rt.indexOf('app.get("/api/offenses/:id"'),
    "GET /api/offenses/deleted must be registered before GET /api/offenses/:id — F-014 route ordering");
}

// ── 450. SSO must NOT auto-link onto a password account (OIDC/SAML account-takeover) ──
// storage.upsertUser's email-collision path rewrites users.id to the caller's id while
// keeping the existing row's role/tenant. Without the passwordHash guard, an OIDC login
// (sub=attacker, email=victim) rebinds a password account — incl. the bootstrap
// superadmin — to the attacker, granting superadmin and bypassing password/MFA. Both SSO
// paths must refuse the merge onto a password account.
{
  const st = stripComments(read("server/storage.ts"));
  ok(/if \(\(existing\[0\] as any\)\.passwordHash\)[\s\S]{0,220}SSO_LINK_REFUSED/.test(st),
    "storage.upsertUser must refuse the email-merge onto a password account (OIDC account-takeover guard)");
  const saml = stripComments(read("server/samlAuth.ts"));
  ok(/passwordHash/.test(saml) && /auto-link is not permitted/.test(saml),
    "samlAuth must refuse SSO auto-link onto a password account (parity with OIDC)");
  const auth = stripComments(read("server/auth.ts"));
  ok(/claims\["email_verified"\] === false/.test(auth),
    "OIDC upsert must refuse an explicitly IdP-unverified email");
}

// ── 451. UEBA brute-force baseline bump must be HIGH-side only (zScore is absolute) ─
{
  const ue = stripComments(read("server/uebaEngine.ts"));
  // zScore() returns an ABSOLUTE deviation, so escalating detectBruteForce severity on
  // baselineZ alone also fires for accounts failing auth far BELOW their own baseline
  // (a repaired service account) — a spurious critical alert + BLADE offense. The bump
  // must be gated on the high side (cycleRate > baseline.mean), like every sibling detector.
  ok(/if \(baselineZ >= CONFIG\.HIGH_SEVERITY_ZSCORE && cycleRate > baseline!?\.mean\)/.test(ue),
    "uebaEngine detectBruteForce: baseline severity bump must require cycleRate > baseline.mean (high-side only)");
}

// ── 452. GET /api/cases pagination must survive a non-numeric limit/offset ─
{
  const cr = stripComments(read("server/caseRoutes.ts"));
  // `?? "100"` only covers a missing param; ?limit=abc parses to NaN which poisons
  // Math.min/max and reaches .limit(NaN) → Postgres 500. Must fall back on non-finite input.
  ok(/Number\.isFinite\(rawLimit\) \? rawLimit : 100/.test(cr) && /Number\.isFinite\(rawOffset\) \? rawOffset : 0/.test(cr),
    "caseRoutes GET /api/cases: limit/offset must fall back on non-finite (NaN) input, not reach .limit(NaN)");
}

// ── 453. GET /api/netflow/flows page must be floored to >= 1 (no negative OFFSET) ─
{
  const nf = stripComments(read("server/netflowRoutes.ts"));
  // An unfloored ?page=0/negative yields a NEGATIVE OFFSET, which Postgres rejects → 500.
  ok(/const page\s+= Math\.max\(1, parseIntOrUndef\(req\.query\.page\) \?\? 1\);/.test(nf),
    "netflowRoutes GET /flows: page must be floored to >= 1 so OFFSET can't go negative");
}

// ── 454. Tenant create must coerce blank agent IDs to null (UNIQUE-constraint collision) ─
{
  const rt = stripComments(read("server/routes.ts"));
  // bindplane_agent_id / fluentbit_agent_id are UNIQUE + nullable; the create form sends ""
  // for a blank id, so a second blank-id tenant collided on the unique constraint (23505).
  // POST /api/tenants must coerce empty/whitespace to null so blanks store as NULL, not "".
  ok(/for \(const k of \["bindplaneAgentId", "fluentbitAgentId"\] as const\)/.test(rt) &&
     /\(tenantData as any\)\[k\]\.trim\(\) === ""[\s\S]{0,80}\(tenantData as any\)\[k\] = null;/.test(rt),
    "routes POST /api/tenants: must coerce blank bindplane/fluentbit agent IDs to null to avoid a UNIQUE collision");
}

// ── 455. auditd parser must not store the literal "?" as sourceIp/hostname ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // auditd emits addr=? / hostname=? for local (non-network) events; the literal "?" used to
  // land in sourceIp/hostname, polluting IP correlation/enrichment. Must treat "?" as absent.
  ok(/const auditAddr = fields\.addr && fields\.addr !== "\?" \? fields\.addr : undefined;/.test(lp) &&
     /sourceIp: (?:safeIp\()?auditAddr \|\| auditHost[,)]/.test(lp),
    "logParsers auditd: addr=?/hostname=? must be treated as absent, not stored as the literal '?'");
}

// ── 456. Microsoft DHCP parser column mapping (Date/Time are separate columns) ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // The DhcpSrvLog CSV is ID,Date,Time,Description,IP,Host,MAC — fields start at index 3.
  // The prior mapping was shifted one left, dropping destinationIp and mislabeling action.
  ok(/const desc = parts\[3\]\?\.trim\(\);\s*\n\s*const ip\s+= parts\[4\]\?\.trim\(\);\s*\n\s*const host = parts\[5\]\?\.trim\(\);\s*\n\s*const mac\s+= parts\[6\]\?\.trim\(\);/.test(lp),
    "logParsers microsoft-dhcp: desc/ip/host/mac must map to indices 3/4/5/6 (Date and Time are separate columns)");
}

// ── 457. Multi-event threshold: batch dedup anchors on the LATEST burst event ──
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  // fireIfThresholdMet caps the window count at the trigger's evtEnd, so the batch
  // dedup MUST keep the latest-timestamp match per (rule,group) — anchoring on the
  // first/earliest excludes later same-batch events and a threshold-N rule never fires.
  ok(/const prev = dedup\.get\(key\);\s*\n\s*if \(!prev \|\| ts\(m\) > ts\(prev\)\) dedup\.set\(key, m\);/.test(rp),
    "processFlushBatch dedup must keep the latest-timestamp match per group (burst-in-one-batch fires) — sweep R236");
  ok(!/if \(!dedup\.has\(key\)\) dedup\.set\(key, m\);/.test(rp),
    "processFlushBatch must NOT keep the first (earliest) match — that misses same-batch bursts");
}

// ── 458. EXQL eval string builders are output-length capped (no OOM DoS) ───────
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  ok(/const EXQL_MAX_EVAL_STR =/.test(ex),
    "exqlEngine must define an output-length cap for eval string builders — DoS guard");
  ok(/EXQL_MAX_EVAL_STR \/ base\.length/.test(ex) && /padStart\(Math\.min\([\s\S]*?EXQL_MAX_EVAL_STR\)/.test(ex) && /padEnd\(Math\.min\([\s\S]*?EXQL_MAX_EVAL_STR\)/.test(ex),
    "exqlEngine repeat/padleft/padright must cap output length by EXQL_MAX_EVAL_STR (worker-OOM guard)");
  ok(!/case 'repeat': return s0\(\)\.repeat\(Math\.max\(0, Number\(args\[1\]\) \|\| 0\)\);/.test(ex),
    "exqlEngine 'repeat' must not use the uncapped count form");
}

// ── 459. Asset-discovery trigger is admin-gated + tenant-scoped (2.366.0) ───────
{
  const rt = stripComments(read("server/routes.ts"));
  ok(/app\.post\('\/api\/network-assets\/discover', apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation/.test(rt),
    "POST /api/network-assets/discover must be requireAdmin (mutates asset inventory) — sweep R236");
  ok(/discoverFromLogs\(24 \* 60 \* 60 \* 1000, tenantId\)/.test(rt),
    "the manual asset-discovery scan must be scoped to the caller's tenant");
  const ad = stripComments(read("server/assetDiscovery.ts"));
  ok(/export async function discoverFromLogs\(lookbackMs: number = 5 \* 60 \* 1000, tenantId\?: string\)/.test(ad) &&
     /if \(tenantId\) conditions\.push\(eq\(securityLogs\.tenantId, tenantId\)\)/.test(ad),
    "discoverFromLogs must honor an optional tenantId filter for the scoped manual scan");
}

// ── 460. CloudTrail parser must surface semantic markers so the AWS cloud rules fire ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // The IAM-privesc / S3-public / Lambda-backdoor / EBS-shared / SCP-removed rules match on
  // tokens (AdministratorAccess, AllUsers, lambda, add+userId, SCP) that live in
  // requestParameters — not in message. Without these markers appended to message the 5 rules
  // were permanently inert. The message template must call cloudTrailSemanticMarkers(obj).
  ok(/function cloudTrailSemanticMarkers\(obj: any\): string/.test(lp),
    "logParsers: cloudTrailSemanticMarkers() must exist to surface AWS rule tokens from requestParameters");
  ok(/\$\{cloudTrailSemanticMarkers\(obj\)\}/.test(lp),
    "logParsers parseCloudTrail: message must append cloudTrailSemanticMarkers(obj)");
  // The discriminating tokens each rule regex pivots on must be emitted by the marker fn.
  ok(/m\.push\("AdministratorAccess"\)/.test(lp) && /m\.push\("lambda"\)/.test(lp) &&
     /m\.push\("add"\); m\.push\("userId"\)/.test(lp) && /m\.push\("SCP"\); m\.push\("organizations"\)/.test(lp),
    "logParsers cloudTrailSemanticMarkers: must emit AdministratorAccess / lambda / add+userId / SCP+organizations tokens");
  // The markers are gated on the specific privileged eventName so benign same-service events
  // (GetFunction, ReadOnlyAccess attach, remove-permission) do not over-fire the critical rules.
  ok(/ev === "AttachUserPolicy"/.test(lp) && /ev === "ModifySnapshotAttribute" && \/"add"\/\.test\(rpStr\) && \/userId\/\.test\(rpStr\)/.test(lp),
    "logParsers cloudTrailSemanticMarkers: tokens must be gated on the privileged eventName + value predicate (no over-fire)");
}

// ── 461. GCP audit parser must surface primitive-role / open-firewall / impersonation markers ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // GCP-PrimitiveIAM / GCP-Firewall / GCP-SA-Impersonation rules pivot on roles/owner|editor,
  // 0.0.0.0/0 + allowed, and service-account — all of which live in protoPayload.request or are
  // implied by methodName, not in the bare "methodName status" message. Gated on methodName so
  // benign SetIamPolicy(viewer) / internal-CIDR firewall / ListServiceAccounts do not over-fire.
  ok(/if \(\/SetIamPolicy\/i\.test\(method\)\)/.test(lp) &&
     /reqMarkers\.push\("roles\/owner"\)/.test(lp) && /reqMarkers\.push\("roles\/editor"\)/.test(lp),
    "logParsers parseGCPAuditLog: SetIamPolicy must surface roles/owner|roles/editor markers");
  ok(/if \(\/firewalls\\\.\(insert\|patch\)\/i\.test\(method\)\)/.test(lp) &&
     /reqMarkers\.push\("0\.0\.0\.0\/0"\)/.test(lp) && /reqMarkers\.push\("allowed"\)/.test(lp),
    "logParsers parseGCPAuditLog: firewalls.insert|patch must surface CIDR + allowed markers");
  ok(/if \(\/generateAccessToken\|generateIdToken\|signBlob\|signJwt\/i\.test\(method\)\)/.test(lp) &&
     /reqMarkers\.push\("service-account"\)/.test(lp),
    "logParsers parseGCPAuditLog: token-mint methods must surface a service-account marker");
}

// ── 462. ExQL where: a parenthesized OR group at the top OR level must re-split ─
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  // "(A OR B) OR C" split the outer OR into ["(A OR B)","C"]; the first part, after
  // stripping parens, had no top-level AND so "A OR B" was handed WHOLE to
  // parseWhereClause and became one filter (value "A OR B") matching nothing — the
  // A/B alternatives were silently dropped (under-inclusive detection gap). Each OR
  // part must be re-split on OR so every alternative becomes its own group.
  ok(/for \(const sub of parenAwareSplit\(inner, "OR"\)\) \{\s*\n\s*const subInner = sub\.trim\(\)\.replace\(\/\^\\\(\|\\\)\$\/g, ""\)\.trim\(\);/.test(ex),
    "exqlEngine where top-OR branch: each OR part must be re-split on OR (parenthesized inner OR group not dropped)");
}

// ── 463. ExQL stats: arbitrary percentile p<N> must compute a percentile, not count ─
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  // The tokenizer accepts p\d{1,3} and the in-memory path computes any p<N>, but the two
  // SQL aggregation switches only special-cased p50/p90/p95/p99 — p25/p75/p80/… fell to
  // `default → count(*)` labeled "count", silently returning row counts. Both SQL paths
  // and the in-memory path must derive percentile_cont from the p<N> number generically.
  ok((ex.match(/const pMatch2? = \/\^p\(\\d\{1,3\}\)\$\/\.exec\((?:fn2|aggFn)\);/g) || []).length === 2,
    "exqlEngine: both SQL aggregation paths must generically handle p<N> percentiles (not default to count)");
  ok(/const pm = \/\^p\(\\d\{1,3\}\)\$\/\.exec\(fn\);\s*\n\s*row\[alias\] = pm \? percentileCont\(sorted, Math\.min\(1, Math\.max\(0, Number\(pm\[1\]\) \/ 100\)\)\) : arr\.length;/.test(ex),
    "exqlEngine in-memory multistats: the default branch must compute p<N> percentiles generically");
}

// ── 464. SonicWall pri= is a syslog severity (lower = more severe), not higher-worse ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // normalizeLevel treats digits as a higher-is-worse 0-10 scale; SonicWall pri= is a
  // syslog SEVERITY (0=Emergency…7=Debug), so feeding it straight in inverted the level
  // (pri=1 Alert → "debug"). Must route through parseSeverityFromPRI (severity = pri & 7).
  ok(/source: "sonicwall",\s*\n\s*level: \(\(\) => \{ const p = parseInt\(fields\.pri \?\? "", 10\); return Number\.isFinite\(p\) \? parseSeverityFromPRI\(p\)\.level : "info"; \}\)\(\),/.test(lp),
    "logParsers parseSonicWall: pri must map via parseSeverityFromPRI (syslog severity), not normalizeLevel");
  ok(!/source: "sonicwall", level: normalizeLevel\(fields\.pri/.test(lp),
    "logParsers parseSonicWall: must NOT feed syslog-severity pri into the higher-is-worse normalizeLevel");
}

// ── 465. Sigma keyword lists are OR semantics — collapse to one alternation regex ─
{
  const si = stripComments(read("server/sigmaImporter.ts"));
  // The flat correlation engine ANDs a rule's conditions[]; pushing one `contains` per
  // keyword required ALL keywords in a single log, so keywords: [mimikatz, sekurlsa] never
  // fired on a log carrying only one. A multi-keyword list must OR-collapse to one regex.
  ok(/if \(kwConds\.length > 1\) \{\s*\n\s*conditions\.push\(orCollapseToRegex\('message', kwConds\)\);/.test(si),
    "sigmaImporter parseSelectionBlock: a multi-keyword list must OR-collapse to one message regex (not N ANDed contains)");
}

// ── 466. Compliance report must NOT honor a body.tenantId override (cross-tenant leak) ─
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  // enforceTenantIsolation checks `req.query.tenantId || req.body.tenantId` (first truthy
  // wins), so a regular user passing ?tenantId=<own> + body.tenantId=<victim> sails past the
  // cross-tenant check. The compliance-report route used `bodyTenantId || tenantId`, scoping
  // the report to the victim tenant — a cross-tenant data leak. It must scope strictly to
  // the middleware-resolved req.tenantId (which already folds in a superadmin's selection).
  ok(/const effectiveTenant = tenantId;/.test(ps) && !/const effectiveTenant = bodyTenantId \|\| tenantId;/.test(ps),
    "productionSiem compliance/report: effectiveTenant must be req.tenantId only, never a body.tenantId override");
  ok(!/tenantId: bodyTenantId \} = req\.body/.test(ps),
    "productionSiem compliance/report: must not destructure body.tenantId (no cross-tenant override surface)");
}

// ── 467. Terminal offense (closed/false_positive) is frozen to ALL field mutations ─
{
  const rt = stripComments(read("server/routes.ts"));
  // The per-status transition guard only runs when `status` is supplied, so a severity-only
  // PATCH used to mutate a terminal offense AND spawn a fresh open, SLA-bound case via
  // autoCreateCaseForOffense (escalation to critical/high) for an already-closed incident.
  // A pre-whitelist guard must reject any field change on a terminal offense when status is
  // absent — before updateData is built and before the auto-case trigger can fire.
  ok(/const terminalStates = \["closed", "false_positive"\];\s*\n\s*if \(terminalStates\.includes\(existingOffense\.status \?\? ""\) && status === undefined\) \{\s*\n\s*return res\.status\(400\)/.test(rt),
    "offense PATCH: a terminal offense must reject a statusless field mutation before updateData/auto-case (no case spawned on a closed offense)");
}

// ── 468. Vuln-scan reconcile must read the FULL host-scoped set (not the 1000 cap) ─
{
  const vs = stripComments(read("server/vulnScanner.ts"));
  const st = stripComments(read("server/storage.ts"));
  // getVulnerabilityFindings hard-limited 1000 (display cap). runAssetScan reuses it to load
  // the `existing` active set it reconciles against — so on a host with >1000 active findings,
  // overflow rows were never flipped to resolved when patched (permanent false positives) and
  // still-present matches beyond the window were re-inserted as duplicates (no unique key).
  // Both reconcile reads must pass limit:0 (unbounded), and storage must honor it.
  ok((vs.match(/status: "active",\s*\n\s*source: [^\n]*,\s*\n\s*(?:\/\/[^\n]*\n\s*)*limit: 0,/g) || []).length === 2,
    "vulnScanner: both reconcile reads (osv + dep) must request the full active set via limit:0");
  // Paging (offset) was added for the vulnerabilities page in 2.710.0; the
  // limit:0 → UNBOUNDED contract the reconcile depends on must survive it, so the
  // `max > 0` branch caps and the fallthrough returns the query with no .limit().
  ok(/const max = filters\?\.limit \?\? 1000;/.test(st) &&
     /if \(max > 0\) return await \(off > 0 \? q\.limit\(max\)\.offset\(off\) : q\.limit\(max\)\);\s*\n\s*return off > 0 \? await q\.offset\(off\) : await q;/.test(st),
    "storage getVulnerabilityFindings: limit defaults to 1000 but limit:0 reads unbounded (reconcile completeness)");
}

// ── 469. /api/siem integrations must mask Twilio authToken + webhook apiEndpoint ─
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  // maskConnectorSecrets (the /api/siem masker the UI uses) omitted `authToken` and never
  // masked the top-level apiEndpoint column, so GET /api/siem/integrations echoed a Twilio
  // account secret and a Slack/Discord/etc incoming-webhook URL in cleartext to ANY
  // authenticated tenant user (incl. read-only viewers) — matching the hardened sibling
  // integrationRoutes.sanitizeConfig/sanitizeConnector.
  ok(/const SENSITIVE = \[[^\]]*"authToken"\]/.test(ps),
    "productionSiem maskConnectorSecrets: SENSITIVE must include authToken (Twilio account secret)");
  ok(/const WEBHOOK_SECRET_PROVIDERS = new Set\(\["slack", "discord", "teams", "mattermost", "custom_webhook"\]\)/.test(ps) &&
     /if \(out\.apiEndpoint && WEBHOOK_SECRET_PROVIDERS\.has\(out\.provider\)\) \{\s*\n\s*out = \{ \.\.\.out, apiEndpoint: "••••••••" \};/.test(ps),
    "productionSiem maskConnectorSecrets: must mask apiEndpoint for chat/webhook providers (endpoint is a bearer secret)");
}

// ── 470. EDR collector extraConfig secrets (AWS secret key) must be encrypted at rest ─
{
  const ec = stripComments(read("server/edrCollectors.ts"));
  // The AWS Security Hub collector reads its SECRET access key from extraConfig (JSONB),
  // which was persisted in cleartext — bypassing the AES-256-GCM-at-rest the client_secret/
  // api_token columns get. Secret-named extraConfig keys must be encrypted on write and
  // decrypted on read.
  // The at-rest encryption key-set must be the SHARED, exported EXTRA_CONFIG_SECRET_KEY_RE
  // and must be the FULL secret set (identical to the response mask) — the old narrow
  // /secret|password|token|privatekey/ left private_key/api_key/passphrase/credential/
  // access_key masked-but-cleartext. routes.ts's redactExtraConfig imports this same const.
  ok(/export const EXTRA_CONFIG_SECRET_KEY_RE = \/secret\|token\|password\|passphrase\|credential\|private\[_-\]\?key\|access\[_-\]\?key\|api\[_-\]\?key\/i;/.test(ec),
    "edrCollectors: must export the shared, full-secret-set EXTRA_CONFIG_SECRET_KEY_RE");
  ok(/EXTRA_CONFIG_SECRET_KEY_RE\.test\(k\) && typeof v === "string" && v && !isEncrypted\(v\)\) \? encryptField\(v\) : v/.test(ec),
    "edrCollectors encryptExtraConfig: secret-named keys must be encryptField'd (non-secret keys pass through)");
  const rtEc = stripLineComments(read("server/routes.ts"));
  ok(/EXTRA_CONFIG_SECRET_KEY_RE\.test\(k\)/.test(rtEc),
    "routes.ts redactExtraConfig must mask via the SAME shared EXTRA_CONFIG_SECRET_KEY_RE (mask/encrypt can't drift)");
  ok(/JSON\.stringify\(encryptExtraConfig\(data\.extraConfig\)\)/.test(ec) &&
     /extra_config = \$\$\{vals\.push\(JSON\.stringify\(encryptExtraConfig\(data\.extraConfig\)\)\)\}::jsonb/.test(ec),
    "edrCollectors: both create and update must encrypt extraConfig before persisting");
  ok(/extraConfig: decryptExtraConfig\(row\.extra_config as Record<string, string> \| null\)/.test(ec),
    "edrCollectors rowToCollector: extraConfig must be decrypted on read");
}

// ── 471. Tenant API quota (fair-share/DoS control) is superadmin-only to change ─
{
  const rt = stripComments(read("server/routes.ts"));
  // PATCH /api/tenants/:id is requireAdmin, which a regular per-tenant admin passes. The
  // apiQuotaPerMinute field is a cross-tenant fair-share control (0 = unlimited sentinel);
  // a tenant admin editing their own tenant must NOT be able to self-grant it (the sibling
  // POST is superadmin-locked for the same reason). The write must be superadmin-gated.
  ok(/if \(apiQuotaPerMinute !== undefined\) \{[\s\S]{0,400}?if \(!isSuper\) \{\s*\n\s*return res\.status\(403\)/.test(rt),
    "routes PATCH /api/tenants: changing apiQuotaPerMinute must be rejected (403) for non-superadmins");
}

// ── 472. Admin AI probe-endpoint must connect-time-pin (guardedFetch) — DNS-rebind close ─
{
  const ld = stripComments(read("server/localAiDiscovery.ts"));
  const rt = stripLineComments(read("server/routes.ts"));
  // /api/ai/probe-endpoint pre-flight-validates the user URL with isPublicFetchUrlSafe, then
  // fetched with unpinned global fetch — a DNS-rebind between the resolve and the fetch could
  // reach loopback/metadata (internal read-oracle). probeAnyEndpoint takes a guardPublic opt
  // that routes every probe strategy through guardedFetch (socket pinned to the validated
  // public IP); the route must pass it. Env-var auto-discovery keeps plain fetch (trusted).
  ok(/const doFetch: typeof fetch = opts\.guardPublic\s*\n\s*\? \(\(input: any, init\?: any\) => guardedFetch\(input, init\)/.test(ld),
    "localAiDiscovery probeAnyEndpoint: guardPublic must route probes through guardedFetch (connect-time pin)");
  ok(!/await fetch\(`\$\{withV1\(base\)\}\/models`/.test(ld) && !/await fetch\(`\$\{base\}\/api\/tags`/.test(ld),
    "localAiDiscovery probeAnyEndpoint: the three probe strategies must use doFetch, not raw fetch");
  ok(/probeAnyEndpoint\(url, \{ guardPublic: true \}\)/.test(rt),
    "routes /api/ai/probe-endpoint: must call probeAnyEndpoint with guardPublic:true");
}

// ── 473. EXQL mvexpand/split row-multiplication is capped (no worker OOM) ───────
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  ok(/const EXQL_MAX_MV_ROWS =/.test(ex),
    "exqlEngine must define a row ceiling for row-multiplying pipes — mvexpand OOM guard");
  ok(/if \(expanded\.length >= EXQL_MAX_MV_ROWS\) break outer;/.test(ex),
    "exqlEngine mvexpand must stop at EXQL_MAX_MV_ROWS (cartesian row-explosion OOM guard)");
  ok(/\.split\(delim\)\.slice\(0, EXQL_MAX_MV_ROWS\)/.test(ex),
    "exqlEngine split must cap the produced array length so it can't later cartesian-explode");
}

// ── 474. EXQL eventstats/computed-where pool is bounded to 50k rows ────────────
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  ok(!/statsWithComputedWherePool \|\| eventstatsWherePool \|\| computedWheresNoStats\s*\n\s*\?\s*200000/.test(ex),
    "exqlEngine eventstats pool must not materialize 200k rows (memory-pressure DoS surface)");
}

// ── 475. Offense log-linking is tenant-scoped (cross-tenant log-read guard) ────
{
  const st = stripComments(read("server/storage.ts"));
  // Read guard (authoritative): getLogsByOffense must join securityLogs on the offense's tenant.
  ok(/innerJoin\(securityLogs, and\(eq\(logOffenseMapping\.logId, securityLogs\.id\), eq\(securityLogs\.tenantId, offenses\.tenantId\)\)\)/.test(st),
    "storage.getLogsByOffense must scope returned logs to the offense's tenant (cross-tenant read guard)");
  // Write guard (defense-in-depth): linkLogsToOffense must only map same-tenant logs.
  ok(/const scopedIds = uniqueIds\.filter\(id => allowed\.has\(id\)\);/.test(st) &&
     /eq\(securityLogs\.tenantId, own\.tenantId\)/.test(st),
    "storage.linkLogsToOffense must only link logs belonging to the offense's tenant (cross-tenant write guard)");
  // The kill-chain endpoint's mappedLogs join must carry the SAME tenant guard —
  // a bare logId join would surface a foreign tenant's log (via a legacy/bad
  // mapping) in this tenant's kill-chain view. Mirrors getLogsByOffense.
  const rt = stripComments(read("server/routes.ts"));
  ok(/\.innerJoin\(securityLogs, and\(\s*eq\(logOffenseMapping\.logId, securityLogs\.id\),\s*eq\(securityLogs\.tenantId, \(offense as any\)\.tenantId as string\),?\s*\)\)/.test(rt),
    "routes /offenses/:id/kill-chain: mappedLogs join scopes securityLogs to the offense's tenant (no cross-tenant log leak)");
}

// ── 710. Monthly threat chart label carries the year (no boundary-month collision) ─
{
  const rt = stripComments(read("server/routes.ts"));
  // GROUP BY date_trunc('month') buckets by (year, month); a 12-month window spans
  // ~13 calendar months, so a bare 'Mon' label rendered two identically-labeled
  // bars for the boundary month. The label — and the empty-state fallback — must
  // include the year.
  ok(/to_char\(date_trunc\('month', timestamp\), 'Mon YY'\) as month_label/.test(rt),
    "routes /chart/cost-reduction: monthly label includes the year ('Mon YY'), disambiguating the boundary month");
  ok(/month: 'short', year: '2-digit'/.test(rt),
    "…and the empty-state fallback uses the same Mon-YY format");
}

// ── 476. Case by-id helper must not be a cross-tenant existence oracle ─────────
{
  const cr = stripComments(read("server/caseRoutes.ts"));
  // getCaseWithAccessCheck fetches a case without a tenant filter (the by-id
  // routes need superadmin cross-tenant reads), then must answer a cross-tenant
  // id with the SAME 404 as a nonexistent id — never assertTenantAccess's 403,
  // which would let a tenant-A user distinguish "exists in tenant B" (403) from
  // "no such case" (404). The tenant mismatch must fold into the not-found path.
  ok(/if \(!row \|\| \(!req\.isSuperAdmin && \(!row\.tenantId \|\| row\.tenantId !== req\.tenantId\)\)\) \{\s*\n\s*res\.status\(404\)\.json\(\{ error: "Case not found" \}\);/.test(cr),
    "caseRoutes.getCaseWithAccessCheck must return a uniform 404 on a cross-tenant id (no 403 existence oracle)");
  ok(!/assertTenantAccess\(req, res, rows\[0\]\.tenantId, "Case"\)/.test(cr),
    "caseRoutes.getCaseWithAccessCheck must not surface assertTenantAccess's 403 (which reveals cross-tenant existence)");
}

// ── 708. Case timeline rows must be written AFTER the case row changes ─────────
{
  const cr = stripComments(read("server/caseRoutes.ts"));
  // logActivity commits a case_activities timeline row AND bumps activityCount.
  // PATCH /api/cases/:id used to emit the status_change/assignment rows BEFORE the
  // db.update(cases), so a failed update left the forensic timeline permanently
  // asserting a transition that never happened (and an inflated count). The two
  // logActivity calls must be gated on captured booleans and emitted after the
  // write — matching the sla_breach / evidence / assign paths (write-then-log).
  const patchBody = cr.slice(cr.indexOf("const statusChanged ="), cr.indexOf('res.json(updated[0])'));
  ok(/const statusChanged =/.test(cr) && /const assignmentChanged =/.test(cr),
    "caseRoutes PATCH captures statusChanged/assignmentChanged instead of logging inside the pre-update branches");
  const updIdx = patchBody.indexOf("db.update(cases).set(updates)");
  const statusLogIdx = patchBody.indexOf('"status_change"');
  const assignLogIdx = patchBody.indexOf('"assignment"');
  ok(updIdx >= 0 && statusLogIdx > updIdx && assignLogIdx > updIdx,
    "caseRoutes PATCH: the status_change and assignment timeline rows are logged AFTER db.update(cases) (write-then-log, no phantom transitions on a failed write)");
}

// ── 709. PATCH endpoints must validate enum columns like their POST siblings ────
{
  // The severity/category/type/threatLevel/tlp columns are text({enum}) — the enum
  // is TypeScript-only, so Postgres accepts any string and the storage update does a
  // bare .set(...). Several PATCH handlers validated on create but forwarded the raw
  // body on update, persisting off-enum values no dashboard/filter matches (and, for
  // IOC type, breaking the live matcher which keys on the canonical group).
  const rt = stripComments(read("server/routes.ts"));
  // detection-rules PATCH: validate against the same schema as POST.
  ok(/insertDetectionRuleSchema\.partial\(\)\.safeParse\(rawUpdate\)/.test(rt),
    "routes PATCH /api/detection-rules: validates the body against insertDetectionRuleSchema.partial() (no off-enum severity/category/ruleType)");
  // threat-rules PATCH: the row severity must pass VALID_SEVERITIES before write.
  ok(/const sev = req\.body\.severity\.toLowerCase\(\);\s*\n\s*if \(!VALID_SEVERITIES\.has\(sev\)\)/.test(rt),
    "routes PATCH /api/threat-rules: severity must pass VALID_SEVERITIES (maps to a real agent log level)");
  // iocs PATCH: canonicalize type + validate enums like POST.
  ok(/normalizeIocType\(type\)/.test(rt) && /insertIocEntrySchema\.partial\(\)\.safeParse\(updateData\)/.test(rt),
    "routes PATCH /api/iocs: canonicalizes type and validates type/threatLevel/tlp against insertIocEntrySchema.partial()");
  // The shared IOC normalizers must exist (one source for POST + PATCH).
  ok(/const normalizeIocType = /.test(rt) && /const normalizeIocValue = /.test(rt),
    "routes: IOC type/value normalizers are shared so POST and PATCH canonicalize identically");
}

// ── 477. Go LEEF parser must surface the `msg` attribute, not the numeric EventID ─
{
  const gp = read("go-processor/internal/parser/parser.go");
  // parseLEEF set Message to m[5] (the header EventID) and never read kv["msg"], unlike
  // parseCEF — so every LEEF event's Message was a numeric code and the descriptive text
  // survived only in RawLine. Must prefer kv["msg"], falling back to the EventID.
  ok(/msg := kv\["msg"\]\s*\n\s*if msg == "" \{\s*\n\s*msg = m\[5\]\s*\n\s*\}[\s\S]{0,400}?Message:\s+msg,/.test(gp),
    "go parseLEEF: Message must prefer kv[\"msg\"] over the header EventID (CEF-parity)");
}

// ── 478. ExQL where: NOT (compound) must De Morgan-distribute, not match-all ─
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  // parseWhereClause parses a single leaf, so `NOT (A AND B)` was handed whole and mis-parsed
  // into a match-all `!=` (value "A AND B") — INCLUDING the rows the analyst meant to exclude
  // (detection-evasion). The where handler must distribute the NOT: NOT(A AND B)=(NOT A)OR(NOT B),
  // NOT(A OR B)=(NOT A)AND(NOT B).
  ok(/const ng = body\.trim\(\)\.match\(\/\^NOT\\s\*\\\(\(\.\+\)\\\)\$\/i\);/.test(ex) &&
     /const joiner = orP\.length > 1 \? " AND " : " OR ";/.test(ex) &&
     /body = leaves\.map\(l => `NOT \$\{l\}`\)\.join\(joiner\)/.test(ex),
    "exqlEngine where: NOT (compound) must De Morgan-distribute the negation over the group");
}

// ── 479. ExQL multistats numeric aggs must exclude null, not coerce to 0 ─
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  // `Number(v) || 0` counted a null value as a real 0, so avg/min/median over [50,80,null]
  // gave 43.33/0/spurious-0 while every sibling path (computeAgg, SQL avg) excludes nulls.
  // Must filter null/blank/non-numeric BEFORE coercion (Number(null)===0 passes isFinite).
  ok(/\.filter\(\(v: any\) => v !== null && v !== undefined && String\(v\)\.trim\(\) !== "" && Number\.isFinite\(Number\(v\)\)\)\s*\n\s*\.map\(\(v: any\) => Number\(v\)\)/.test(ex),
    "exqlEngine multistats: numeric view must drop null/blank/non-numeric before Number() (not coerce to 0)");
}

// ── 480. Microsoft Defender EDR severity enum must map, not fall through to info ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // Defender Severity is Informational|Low|Medium|High, not a syslog severity; normalizeLevel
  // only handled "high" and let Medium/Low fall through to "info" (under-triage). Map explicitly.
  ok(/const defenderLevel:[^\n]*\n\s*dsev === "high" \? "error"\s*\n\s*: dsev === "medium" \? "warn"/.test(lp),
    "logParsers parseEDRJson(defender): Severity Medium→warn / High→error (not normalizeLevel fall-through to info)");
}

// ── 481. Go raw-parser block-keyword override must ONLY escalate, never lower error ─
{
  const gp = stripComments(read("go-processor/internal/parser/parser.go"));
  // reBlocked (reject|deny|drop|…) co-occurs with real errors ("ERROR: token rejected").
  // The override must be gated on `level == "info"` so it escalates info→warn but never
  // clobbers an error/warn inferLevel already derived (which would silently under-alert).
  ok(/if level == "info" && reBlocked\.MatchString\(strings\.ToLower\(line\)\) \{/.test(gp),
    "go parseRaw: block-keyword escalation must be gated on level=='info' (never downgrade error→warn)");
}

// ── 482. SOAR checkAndTriggerPlaybooks must enforce the category contract, not always-true eventTypes ─
{
  const rt = stripComments(read("server/routes.ts"));
  // The seeded playbooks trigger on alertCategory/alertCategories/alertTitle (the engine's
  // checkPlaybookTriggers contract) — NOT `eventTypes`. Matching only on `!conditions.eventTypes`
  // was always true, so any critical event fired EVERY alert_based playbook (isolate_host/block_ip).
  ok(/const catList: string\[\] = conditions\.alertCategories\?\.length/.test(rt) &&
     /const hasTypeConstraint =\s*\n\s*!!conditions\.eventTypes \|\| catList\.length > 0 \|\| !!conditions\.alertTitle;/.test(rt),
    "routes checkAndTriggerPlaybooks: must match alertCategory/alertCategories/alertTitle, not only eventTypes");
}

// ── 483. Sigma |contains/|startswith/|endswith must honor embedded wildcards (no dead literal) ─
{
  const si = stripComments(read("server/sigmaImporter.ts"));
  // A wildcard inside a modifier value (`CommandLine|contains: 'Invoke-*Expression'`) is still a
  // Sigma wildcard; escapeRegex/literal-contains froze it into a permanently-dead rule an attacker
  // evades. All three modifier branches must route glob-bearing values through globAwareCondition.
  ok(/function globAwareCondition\(/.test(si) &&
     /isStartsWith\)[\s\S]{0,600}?globAwareCondition\(exsiemField, strVal, 'start'\)/.test(si) &&
     /isEndsWith\)[\s\S]{0,400}?globAwareCondition\(exsiemField, strVal, 'end'\)/.test(si) &&
     /isContains\)[\s\S]{0,400}?globAwareCondition\(exsiemField, strVal, 'contains'\)/.test(si),
    "sigmaImporter: contains/startswith/endswith modifiers must honor embedded Sigma wildcards via globAwareCondition");
}

// ── 484. /api/storage/usage must read the real fileSizeBytes column, not phantom size fields ─
{
  const rt = stripComments(read("server/routes.ts"));
  // log_object_references stores bytes in file_size_bytes (fileSizeBytes) — there is no
  // compressedSize/originalSize column, so the old `(ref as any).compressedSize || ...` always
  // resolved to 0 and the endpoint reported 0 bytes for every tenant.
  ok(/const size = Number\(\(ref as any\)\.fileSizeBytes\) \|\| 0;/.test(rt) &&
     !/\(ref as any\)\.compressedSize/.test(rt),
    "routes /api/storage/usage: must sum fileSizeBytes (not the non-existent compressedSize/originalSize)");
}

// ── 485. Trend Micro / Sophos EDR severity enums must map explicitly (not normalizeLevel fall-through) ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // Both are EDR word-enums (Trend: Critical|High|Medium|Low|Informational; Sophos: low|medium|high)
  // that normalizeLevel under-triages (medium→info). Map explicitly like the Defender/SentinelOne paths.
  ok(/const trendLevel:[^\n]*\n\s*tmSevRaw === "critical" \|\| tmSevRaw === "high" \? "error"\s*\n\s*: tmSevRaw === "medium" \? "warn"/.test(lp),
    "logParsers trendmicro: Severity enum High/Critical→error, Medium→warn (not normalizeLevel fall-through)");
  ok(/const sophosLevel:[^\n]*\n\s*sophosSev === "high" \? "error"\s*\n\s*: sophosSev === "medium" \? "warn"/.test(lp),
    "logParsers sophos-central: severity enum high→error, medium→warn (not normalizeLevel fall-through)");
}

// ── 486. Bomgar privileged-access level must escalate denied/failed to warn (no dead ternary) ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // The old ternary returned "info" on BOTH arms, so a denied privileged-remote-access attempt was
  // tagged like a routine session. A denied/failed/blocked/unauthorized event must be warn.
  ok(/level: \/denied\|failed\|blocked\|unauthorized\/i\.test\(evType \|\| ""\) \? "warn" : "info"/.test(lp),
    "logParsers bomgar: denied/failed privileged-access → warn (dead both-arms-info ternary removed)");
}

// ── 487. ExQL CIDR containment must use <<= (contained-or-equal), not << (strict) ─
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  // `host::inet << host/32::inet` is FALSE in PostgreSQL (equal networks aren't
  // STRICTLY contained), so an exact-host CIDR (203.0.113.5/32 — a standard single-host
  // feed representation) matched nothing. Must use <<= so /32 (and every exact-net) hits.
  ok(/securityLogs\.sourceIp}::inet <<= /.test(ex) &&
     /securityLogs\.destinationIp}::inet <<= /.test(ex) &&
     !/::inet << \$\{/.test(ex),
    "exqlEngine CIDR: use <<= (contained-or-equal), never << (strict) — else /32 host CIDR matches nothing");
}

// ── 488. ExQL CIDR filter must handle IPv6 and fail closed on an unvalidatable CIDR ─
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  // The parser routes IPv6 CIDRs to _cidr too; the old IPv4-only validator dropped them,
  // emitting NO predicate → the query returned EVERY row as if it matched the subnet.
  // Must validate IPv6 (validV6) AND fail closed (1=0) rather than silently return all rows.
  ok(/const validV6 = /.test(ex) &&
     /v6m\[1\]\.includes\(":"\) && parseInt\(v6m\[2\]\) <= 128/.test(ex) &&
     /conditions\.push\(sql`1=0`\)/.test(ex),
    "exqlEngine CIDR: IPv6 CIDR must be validated+applied, and an unvalidatable CIDR must fail closed (1=0), not drop the predicate");
}

// ── 489. Ingest-queue enqueue counter must count admitted rows, not ON-CONFLICT no-ops ─
{
  const iq = stripComments(read("server/ingestQueue.ts"));
  // The INSERT is ON CONFLICT (id) DO NOTHING; counting rows.length inflated _enqueuedTotal
  // on idempotent source resends, so capacityMonitor's enqueueRate overstated intake and
  // could spuriously flip the backing-up/critical clauses. Count the INSERT's real rowCount.
  ok(/const admitted = insertRes\.rowCount \?\? rows\.length;/.test(iq) &&
     /_enqueuedTotal \+= admitted;/.test(iq) &&
     !/_enqueuedTotal \+= rows\.length;/.test(iq),
    "ingestQueue: _enqueuedTotal must count admitted (insertRes.rowCount), not rows.length incl. ON-CONFLICT no-ops");
}

// ── 490. Synchronous stitch path must roll offense severity UP + refresh last_updated ─
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  // The F-003 same-log and per-rule stitch branches re-point an alert onto an existing
  // offense; without rolling severity up (like alertStitchingEngine does), a critical
  // alert stitched onto a lower-severity offense stays hidden below its true severity
  // (SmartScore/triage read the STORED severity) and the offense never re-enters the
  // rescore window. A shared rollupOffenseSql must run before BOTH re-points.
  ok(/const rollupOffenseSql = \(existingId: string\) => sql`/.test(rp) &&
     /severity = CASE\s*\n\s*WHEN \(CASE severity WHEN 'critical' THEN 4/.test(rp) &&
     (rp.match(/await tx\.execute\(rollupOffenseSql\(existingId\)\)/g) || []).length >= 2,
    "realtimePipeline stitch: both stitch branches must roll offense severity up + bump last_updated before re-pointing the alert");
}

// ── 491. /alerts/sla/metrics must read the default SLA config row, not a phantom severity column ─
{
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  // sla_configurations has NO `severity` column — per-severity targets are COLUMNS on
  // one isDefault row. Keying a map on `c.severity` was always empty, collapsing every
  // threshold to the hardcoded fallback and ignoring the tenant's configured SLA targets.
  ok(/const slaConfig: any = slaConfigs\.find\(\(s: any\) => s\.isDefault\) \?\? slaConfigs\[0\] \?\? \{\};/.test(ps) &&
     !/for \(const c of slaConfigs\) \{ if \(c\.severity\) cfgBySev\.set/.test(ps),
    "/alerts/sla/metrics: must read the isDefault SLA config row's per-severity columns, not a non-existent c.severity");
}

// ── 492. Go syslog parsers must delegate CEF/LEEF-over-syslog, not swallow it ─
{
  const gp = stripComments(read("go-processor/internal/parser/parser.go"));
  // CEF/LEEF forwarded inside a syslog envelope is caught by parseSyslog5424/3164
  // (checked before the bare-prefix CEF/LEEF dispatch); without delegation every
  // security field + the CEF severity is lost and level comes from the syslog PRI.
  // Both syslog parsers must delegate on the CEF:/LEEF: marker substring.
  ok((gp.match(/if idx := strings\.Index\(line, "CEF:"\); idx >= 0 \{\s*\n\s*if p := parseCEF\(line\[idx:\]\); p != nil \{/g) || []).length >= 2 &&
     (gp.match(/if idx := strings\.Index\(line, "LEEF:"\); idx >= 0 \{\s*\n\s*if p := parseLEEF\(line\[idx:\]\); p != nil \{/g) || []).length >= 2,
    "go parseSyslog5424/3164: must delegate CEF/LEEF-over-syslog to parseCEF/parseLEEF (both parsers)");
}

// ── 493. Threat-hunt IOC-sweep ILIKE must escape LIKE metacharacters ─
{
  const th = stripComments(read("server/threatHuntingRoutes.ts"));
  // The raw analyst query goes into an ILIKE pattern; an unescaped `\` in a Windows
  // path IOC collapses under Postgres's ILIKE escape char → the core IOC-sweep returns
  // 0 rows (false negative), and `_`/`%` over-match. Every other ILIKE site escapes.
  ok(/import \{ escapeLike \} from "\.\/storage"/.test(th) &&
     !/ilike\(securityLogs\.message, `%\$\{query\}%`\)/.test(th) &&
     /ilike\(securityLogs\.message, `%\$\{escapeLike\(query\)\}%`\)/.test(th),
    "threatHuntingRoutes executeHuntQuery: IOC/keyword ILIKE must wrap the term in escapeLike");
}

// ── 494. WebSocket auth must fail closed on a deactivated (isActive===false) account ─
{
  const ws = stripComments(read("server/websocket.ts"));
  // The WS path was the lone auth entrypoint that never re-checked isActive — a
  // suspended user whose session wasn't revoked could keep streaming the live feed.
  ok(/if \(\(dbUser as any\)\.isActive === false\) \{ try \{ ws\.terminate\(\); \} catch \{\} resolve\(\); return; \}/.test(ws),
    "websocket authenticateFromSession: must terminate when dbUser.isActive === false");
}

// ── 495. SOAR condition equals/not_equals must coerce (string compare), not strict === ─
{
  const se = stripComments(read("server/soarEngine.ts"));
  // The visual builder authors `value` as a string; entity fields are numeric/boolean.
  // Strict `actual === value` made `3 === "3"` never hold, misrouting every UI numeric/
  // boolean equals-branch (and not_equals was always true → double-fired guards).
  ok(/case "equals": match = String\(actual\) === String\(value\); break;/.test(se) &&
     /case "not_equals": match = String\(actual\) !== String\(value\); break;/.test(se),
    "soarEngine condition equals/not_equals: must String()-coerce both sides, not strict ===");
}

// ── 496. MSSP tenant-health activeUsers must count only is_active users ─
{
  const rt = stripComments(read("server/routes.ts"));
  // The field is surfaced as `activeUsers` but the sub-select had no is_active filter,
  // so deactivated accounts were counted as active.
  ok(/FROM users u WHERE u\.tenant_id = t\.id AND u\.is_active = true\)\s*AS active_users/.test(rt),
    "routes tenant-health: active_users sub-select must filter u.is_active = true");
}

// ── 497. A single shared statistical aggregator (computeStatValue) covers all fns ─
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  // The deferred-ioclookup and in-memory single-stats paths only implemented
  // count/avg/sum/min/max and fell through to a GROUP ROW COUNT for every other fn
  // (dc/median/stddev/variance/pN/…). One shared helper now implements them all
  // (null-excluding, percentileCont for median/pN), agreeing with the SQL path.
  ok(/function computeStatValue\(fn: string, arr: any\[\]\): number \| string \| null \{/.test(ex) &&
     /case "median":  return percentileCont\(sorted, 0\.50\);/.test(ex) &&
     /case "stddev": case "std":/.test(ex) &&
     /case "dc": case "distinct": return new Set\(arr\.filter\(\(v: any\) => v != null\)\.map\(\(v: any\) => String\(v\)\)\)\.size;/.test(ex),
    "exqlEngine: computeStatValue must implement median/stddev/dc(null-excluded)/pN, not fall through to a row count");
}

// ── 498. Deferred-ioclookup aggregator must route through computeStatValue ─
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  // Was: `default: aggVal = g.length` / `rows.length` — a median/dc silently returned
  // the group row count. Both grouped + total deferred paths now call the shared helper.
  ok(/const aggVal = computeStatValue\(fn, fnField \? g\.map\(r => r\[fnField\]\) : g\);/.test(ex) &&
     /const aggVal = computeStatValue\(fn, fnField \? rows\.map\(r => r\[fnField\]\) : rows\);/.test(ex) &&
     !/default:     aggVal = g\.length;/.test(ex),
    "exqlEngine deferred-ioclookup stats: grouped + total must use computeStatValue, not g.length/rows.length");
}

// ── 499. In-memory single-stats computeAgg must route through computeStatValue ─
{
  const ex = stripComments(read("server/exqlEngine.ts"));
  // Was: `default: return rows.length` and `new Set(rows.map(r => r[fnField])).size` (dc
  // counted null). Now delegates to computeStatValue (null-excluding, all fns).
  ok(/const computeAgg = \(rows: any\[\]\): number \| string \| null =>\s*\n\s*computeStatValue\(fn, fnField \? rows\.map\(r => r\[fnField\]\) : rows\);/.test(ex) &&
     !/case "dc": case "distinct": return new Set\(rows\.map\(r => r\[fnField\]\)\)\.size;/.test(ex),
    "exqlEngine in-memory stats: computeAgg must delegate to computeStatValue (all fns, null-excluded dc)");
}

// ── 500. Live-query dispatch must require an audit reason (parity with actions) ─
{
  const rt = stripComments(read("server/routes.ts"));
  // Action dispatch (POST /api/agents/:id/actions) requires a `reason` (min 3)
  // for the audit trail. Live query reads sensitive host state (process list,
  // connections, files, users) off endpoints — the same class of privileged
  // fleet interrogation — and both the single-agent and fleet-broadcast query
  // routes must enforce the SAME reason so an analyst can't interrogate hosts
  // with no accountability record.
  const single = rt.slice(rt.indexOf('app.post("/api/agents/:id/queries"'),
                          rt.indexOf('app.get("/api/agents/:id/queries"'));
  ok(/const \{ queryType, params, reason, ttlSecs \} = req\.body/.test(single) &&
     /typeof reason !== "string" \|\| reason\.trim\(\)\.length < 3/.test(single),
    "routes single-agent live query must require an audit reason (min 3 chars)");
  const broadcast = rt.slice(rt.indexOf('app.post("/api/agents/queries/broadcast"'),
                             rt.indexOf('app.post("/api/agents/queries/broadcast"') + 6500);
  ok(/const \{ queryType, params, target, reason, ttlSecs \} = req\.body/.test(broadcast) &&
     /typeof reason !== "string" \|\| reason\.trim\(\)\.length < 3/.test(broadcast),
    "routes fleet-broadcast live query must require an audit reason (min 3 chars)");
}

// ── 501. Offense/case free-text is output-encoded at every HTML sink (stored-XSS) ─
{
  // ExSIEM stores offense/case titles & descriptions raw (they are incident
  // evidence that legitimately contains `<script>`-like captured attacker
  // payloads; stripping on write would corrupt evidence and break exact-match
  // search). Safety therefore comes from ENCODING AT EVERY SINK — this invariant
  // locks that encoding so an auditor's "stored verbatim" finding stays a false
  // positive and a future edit can't silently open a real DOM-XSS.
  const fe = stripComments(read("server/forensicExporter.ts"));
  ok(/function esc\(v: unknown\): string/.test(fe) &&
     /replace\(\/<\/g, "&lt;"\)/.test(fe) && /replace\(\/>\/g, "&gt;"\)/.test(fe),
    "forensicExporter (text/html export) must define an esc() that entity-encodes < and >");
  const es = stripComments(read("server/emailService.ts"));
  ok(/function escapeHtml\(str: string \| null \| undefined\): string/.test(es) &&
     /replace\(\/<\/g, '&lt;'\)/.test(es),
    "emailService (HTML email) must define escapeHtml() that entity-encodes <");
  // The three client dangerouslySetInnerHTML sinks that carry user/offense/alert
  // text must apply the escape BEFORE injecting — never raw interpolation.
  const aip = read("client/src/components/AiInvestigationPanel.tsx");
  ok(/__html: escapeHtml\(/.test(aip),
    "AiInvestigationPanel dangerouslySetInnerHTML must inject escapeHtml(...) output, not raw text");
  const sa = read("client/src/pages/siem-alerts.tsx");
  ok(/__html: _escapeHtml\(/.test(sa),
    "siem-alerts dangerouslySetInnerHTML must inject _escapeHtml(...) output, not raw text");
}

// ── 502. Session cookie Secure defaults to 'auto' (works over plain-HTTP Quick Start) ─
{
  const au = stripComments(read("server/auth.ts"));
  // The default (COOKIE_SECURE unset) MUST be 'auto', not `NODE_ENV === 'production'`.
  // The Quick Start Docker runs NODE_ENV=production over plain HTTP; a static
  // secure:true made express-session SUPPRESS Set-Cookie over http, so login
  // "succeeded" but no cookie was issued and every request 401'd. 'auto' keys the
  // Secure flag off the actual connection (via `trust proxy` + `proxy:true`), so it
  // is ON behind a TLS terminator and OFF over plain HTTP.
  ok(/\? false\s*\n?\s*: 'auto';/.test(au) && /secure: cookieSecure,/.test(au),
    "auth.getSession: default cookie Secure must be 'auto' (the ternary else) so plain-HTTP installs still get a Set-Cookie");
  ok(/proxy: true,/.test(au),
    "auth.getSession: session must set proxy:true so 'auto' honors X-Forwarded-Proto behind a TLS terminator");
}

// ── 503. SOAR create-with-steps coerces legacy `params` → actionConfig (no 500) ─
{
  const rt = stripComments(read("server/routes.ts"));
  // action_config is NOT NULL; the create schema's actionConfig: z.any() accepted
  // undefined, so a legacy `params`-only step inserted NULL → 500. The schema must
  // accept `params` and the mapping must coerce actionConfig := actionConfig ?? params ?? {}.
  ok(/actionConfig: z\.any\(\)\.optional\(\),\s*\n\s*params: z\.any\(\)\.optional\(\),/.test(rt),
    "routes SOAR create: step schema must accept a legacy `params` alias (so Zod doesn't strip it)");
  // The coercion may be wrapped by encryptActionConfigSecrets(...) (step-secret
  // encryption at rest) — the inner `actionConfig ?? params ?? {}` default is what
  // this invariant guards (never insert NULL → no 500).
  ok(/const \{ params, \.\.\.rest \} = step;\s*\n\s*return \{ \.\.\.rest, actionConfig: (?:encryptActionConfigSecrets\()?step\.actionConfig \?\? params \?\? \{\}/.test(rt),
    "routes SOAR create: step mapping must coerce params→actionConfig and default {} (never insert NULL → no 500)");
}

// ── 504. Production dependency overrides pin axios/body-parser above the vuln floor ─
{
  // npm audit --omit=dev flagged axios 1.16.1 (HIGH: prototype-pollution + DoS,
  // pulled transitively via @sendgrid + @slack) and body-parser 1.20.5 (LOW: DoS on
  // an invalid limit). package.json `overrides` must keep both on the fixed line so a
  // transitive bump can't silently reintroduce the vulnerable range (F-003).
  const pkg = JSON.parse(read("package.json"));
  const ov = pkg.overrides || {};
  ok(typeof ov.axios === "string" && /^\^?1\.(1[89]|[2-9]\d)\./.test(ov.axios),
    "package.json overrides must pin axios >= 1.18.x (above the 1.0.0–1.17.0 vuln range)");
  ok(typeof ov["body-parser"] === "string" && /^\^?1\.20\.([6-9]|\d\d)/.test(ov["body-parser"]),
    "package.json overrides must pin body-parser >= 1.20.6 (invalid-limit DoS fix)");
}

// ── 505. PRI-prefixed RFC3164 auth lines get user/action normalization (F-006) ──
{
  const lp = stripComments(read("server/logParsers.ts"));
  // parseSyslog3164 must dispatch auth-daemon program tags (sshd/sudo/pam/…) to the
  // auth normalizer so a `<PRI>… sshd: Failed password …` line isn't stamped as a
  // generic category:"syslog" with user/action NULL (weakening brute-force detection).
  ok(/const AUTH_PROGRAM_RE = \/\^\(sshd\|sudo/.test(lp),
    "logParsers: an AUTH_PROGRAM_RE must classify auth-daemon program tags");
  ok(/if \(app && AUTH_PROGRAM_RE\.test\(app\)\) \{[\s\S]{0,400}?parseAuthLog\(/.test(lp) &&
     /parserUsed: "syslog3164_auth"/.test(lp),
    "logParsers parseSyslog3164: a PRI-prefixed auth line must be dispatched to parseAuthLog (F-006)");
}

// ── 506. Non-systemd start pre-owns the log files to the service user (F-004) ──
{
  // The init.d start() redirect runs AS the service user; the installer's initial
  // direct start creates exsiem.log via a ROOT-shell redirect. Without a touch+chown
  // of the FILES (not just the dir), the first `/etc/init.d/exsiem restart` reopens a
  // root-owned exsiem.log as the service user → EACCES → the service never comes back.
  const inst = read("install.sh");
  ok(/for _lf in exsiem\.log mock-ai\.log; do/.test(inst) &&
     /chown "\\\$SERVICE_USER":"\\\$SERVICE_USER" "\\\$LOG_DIR\/\\\$_lf"/.test(inst),
    "install.sh init.d start(): must touch+chown the log FILES to the service user (F-004 restart EACCES)");
  ok(/touch \/var\/log\/exsiem\/exsiem\.log[\s\S]{0,160}?chown "\$SERVICE_USER":"\$SERVICE_USER" \/var\/log\/exsiem\/exsiem\.log/.test(inst),
    "install.sh initial direct start: must pre-create exsiem.log owned by the service user so the first restart can write it (F-004)");
}

// ── 507. --offline makes npm strictly offline (zero registry calls) (F-005) ──
{
  const inst = read("install.sh");
  // `--prefer-offline` still falls back to the registry — the audit's exact complaint.
  // Air-gapped mode must pass `--offline` to every npm invocation so a missing package
  // fails fast instead of silently phoning home.
  ok(/local _npm_offline=""/.test(inst) &&
     /\[\[ "\$NETWORK_OFFLINE" == "true" \]\] && _npm_offline="--offline"/.test(inst),
    "install.sh: an _npm_offline flag must be '--offline' in air-gapped mode");
  ok(/npm ci --no-audit --no-fund \$_npm_offline/.test(inst) &&
     /npm install --no-audit --no-fund \$_npm_offline/.test(inst),
    "install.sh setup_application: the full-install npm ci/install must pass $_npm_offline (F-005)");
  ok(/npm install "\$\{_npm_offline:---prefer-offline\}" --ignore-scripts/.test(inst),
    "install.sh: the .bin rebuild must be strictly --offline in air-gapped mode (F-005)");
}

// ── 508. nginx does not duplicate the app's security headers (F-007) ──
{
  const ngx = read("deploy/nginx.conf");
  // The app (securityHardening.ts) is the single authoritative source; nginx `add_header`
  // only APPENDS, so re-adding these emits duplicate/conflicting copies to the browser
  // (e.g. app `X-XSS-Protection: 0` vs a stale nginx `1; mode=block`).
  ok(!/add_header\s+(X-Frame-Options|X-XSS-Protection|Content-Security-Policy|Referrer-Policy|Strict-Transport-Security)\b/.test(ngx),
    "nginx.conf must NOT add_header any app-owned security header (F-007 duplicate/conflicting headers)");
  ok(/One authoritative layer per header/.test(ngx),
    "nginx.conf must document that the app is the single authoritative security-header layer (F-007)");
}

// ── 509. validate-install.sh resolves user/port from the real install, not hardcodes (F-009) ──
{
  const vi = read("tools/validate-install.sh");
  ok(/SERVICE_USER="\$\{EXSIEM_SERVICE_USER:-\$\{_unit_user:-exsiem\}\}"/.test(vi),
    "validate-install.sh: SERVICE_USER must derive from the systemd unit's User= / env, not a bare 'exsiem'");
  ok(/APP_PORT="\$\{APP_PORT:-\$\{_env_port:-5000\}\}"/.test(vi),
    "validate-install.sh: APP_PORT must derive from the install .env PORT (F-009)");
  ok(/if \[\[ "\$owner" == "\$SERVICE_USER" \]\]; then/.test(vi) &&
     !/if \[\[ "\$owner" == "exsiem" \]\]; then/.test(vi),
    "validate-install.sh §10: the log-dir owner check must compare against $SERVICE_USER, never a hardcoded 'exsiem' (F-009)");
}

// ── 510. OS/Node requirement docs match the installer's single source of truth (F-010) ──
{
  const dep = read("docs/UBUNTU_DEPLOYMENT.md");
  ok(/Node\.js 22 \(application runtime\)/.test(dep) && !/Node\.js 20 \(application runtime\)/.test(dep),
    "docs/UBUNTU_DEPLOYMENT.md must state Node.js 22 (matches install.sh node_22.x), not 20 (F-010)");
  const compat = read("docs/UBUNTU_24_COMPATIBILITY.md");
  ok(/Node\.js 22/.test(compat) && !/Node\.js 20 LTS \(upgraded from 18\)/.test(compat),
    "docs/UBUNTU_24_COMPATIBILITY.md must state Node.js 22, not the stale Node 20 LTS (F-010)");
  ok(/Ubuntu 24\.04 LTS or newer/.test(compat) && !/Ubuntu 20\.04\+ through 24\.04/.test(compat),
    "docs/UBUNTU_24_COMPATIBILITY.md must require Ubuntu 24.04+ (matches check_ubuntu), not 20.04+ (F-010)");
}

// ── 511. Agent README states TLS verification is ON by default (F-012) ──
{
  const rme = read("agent/README.md");
  ok(/verifies the SIEM's TLS certificate by default/.test(rme) &&
     !/The agent uses `rejectUnauthorized: false` to support self-signed/.test(rme),
    "agent/README.md must state TLS verification is ON by default (the code defaults rejectUnauthorized:true) — F-012");
}

// ── 512. Parser-affinity memo: structural-gates-first, miss-falls-through, bounded ──
{
  // Per-source sticky parser cache: remembers which parser claims each source's
  // lines and tries it first. The contract that keeps it a pure optimization —
  // results NEVER differ from cold dispatch — is enforced structurally here.
  const lp = read("server/logParsers.ts"); // raw read: some anchors live in comments
  // (a) The memo consult sits AFTER the custom hook + structural gates
  // (JSON/CEF/LEEF/syslog) and BEFORE the vendor chain (Sysmon is vendor gate #6a).
  const iHook = lp.indexOf("_customParserHook(trimmed, tenantId)");
  const iSyslog3164 = lp.indexOf("parseSyslog3164(trimmed)");
  const iConsult = lp.indexOf("Parser-affinity consult");
  const iSysmon = lp.indexOf("6a. Windows Sysmon");
  ok(iHook > 0 && iSyslog3164 > 0 && iConsult > 0 && iSysmon > 0 &&
     iHook < iConsult && iSyslog3164 < iConsult && iConsult < iSysmon,
    "logParsers: affinity consult must sit after custom hook + structural syslog gates and before the vendor chain");
  // (b) The memoized call runs in its own try/catch (an exception degrades to a
  // miss, never to the outer parse_error catch).
  ok(/try \{ _affHit = _affEntry\.fn\(trimmed\); \} catch \{/.test(lp),
    "logParsers: memoized parser call must be wrapped in its own try/catch (exception = miss)");
  // (c) A miss falls through: return happens ONLY on a truthy hit; the stale
  // entry is deleted so the full chain re-records the winner.
  ok(/if \(_affHit\) \{ _affinityStats\.hits\+\+; return _affHit; \}\s*\n\s*_affinityStats\.misses\+\+;\s*\n\s*_affinityMemo\.delete\(_currentSourceKey\);/.test(lp),
    "logParsers: memo miss must fall through to the full chain (delete stale entry, no early return)");
  // (d) Bounded cache with eviction.
  ok(/_AFFINITY_MAX = Math\.max\(/.test(lp) && /_affinityStats\.evictions\+\+/.test(lp),
    "logParsers: affinity memo must be bounded (_AFFINITY_MAX) with eviction accounting");
  // (e) Depth-0 only: all syslog-envelope recursion goes through _parseInner
  // (which nulls the source key), never bare parseLogLineInternal.
  ok((lp.match(/const (?:specific|fallback) = parseLogLineInternal\(/g) || []).length === 0 &&
     (lp.match(/= _parseInner\(/g) || []).length >= 4,
    "logParsers: syslog recursion sites must use _parseInner (inner payloads never record/consult the memo)");
  // (f) The raw fallback (#31) is never memoized — it can't return null, so a
  // raw memo could permanently claim a source. kv-generic IS memoized (its
  // greedy-shadow risk is covered by the sampled verifier).
  const rawBlock = lp.slice(lp.indexOf("// 31. Fallback — raw line"), lp.indexOf('parserUsed: "raw",', lp.indexOf("// 31. Fallback — raw line")));
  ok(rawBlock.length > 0 && !rawBlock.includes("_memoHit"),
    "logParsers: the raw fallback must NOT be memoized (never returns null → would stick forever)");
  ok(/return _memoHit\(_parseKvGenericFallback, kvParsed\);/.test(lp),
    "logParsers: kv-generic fallback must be memoized via _memoHit (biggest steady-format win)");
  // (g) The codemod actually covered the vendor chain: ≥1,170 dispatch sites
  // return through _memoHit (1,169 uniform sites + Sysmon hand-edit).
  ok((lp.match(/return _memoHit\(/g) || []).length >= 1170,
    "logParsers: the full vendor dispatch chain must return through _memoHit (codemod coverage)");
  // (h) Callers pass a per-source key on both hot paths.
  const sw = read("server/syslogWorker.ts");
  const lg = read("server/logGate.ts");
  ok((sw.match(/parseLogLine\(\s*(?:syslog|parsed)\.raw,\s*undefined,/g) || []).length >= 2,
    "syslogWorker: both parseLogLine call sites must pass a sourceKey (worker + relay normalizer)");
  ok(/parsed = parseLogLine\(text, undefined, `\$\{tenantId \?\? ""\}/.test(lg),
    "logGate: gateLog must pass the tenant+source key to parseLogLine");
  ok(/parserAffinity: getParserAffinityStats\(\)/.test(lg),
    "logGate: getGateStats must expose the parser-affinity counters");
}

// ── 513. Universal normalization: the ECS tree is built on EVERY ingest path ──
{
  // normalized_payload used to be NULL outside the two /api/siem push endpoints,
  // so schema-based detection grouping silently degraded to bare columns for the
  // bulk of traffic. Lock the wiring on every path + the escape hatch.
  const ln = read("server/logNormalizer.ts");
  ok(/export function normalizeParsedLine\(/.test(ln) && /NORMALIZE_HOT_PATH/.test(ln),
    "logNormalizer: normalizeParsedLine must exist with the NORMALIZE_HOT_PATH escape hatch");
  ok(/skipIocScan/.test(ln),
    "logNormalizer: hot-path callers must skip the duplicate IOC re-scan (parser already extracted IOCs)");
  const lg = read("server/logGate.ts");
  ok(/normalizedPayload: normalizeParsedLine\(parsed as any, undefined, text\)/.test(lg),
    "logGate: the store branch must attach the ECS tree to GateResult");
  const sw = read("server/syslogWorker.ts");
  ok(/normalizedPayload = normalizeParsedLine\(p as any, undefined, syslog\.raw\)/.test(sw),
    "syslogWorker: the parse-ok branch must build the ECS tree worker-side");
  const rt = read("server/routes.ts");
  ok((rt.match(/normalizedPayload: gate\.normalizedPayload/g) || []).length >= 2,
    "routes: processIngestedLogs AND /api/logs/ingest must attach gate.normalizedPayload to the entry");
  const ss = read("server/syslogServer.ts");
  ok((ss.match(/normalizedPayload: e\.normalizedPayload/g) || []).length >= 2,
    "syslogServer: batch builders must carry the worker's normalizedPayload to storage");
  // The detection payoff: newly universal ECS fields must be groupable.
  const rp = read("server/realtimePipeline.ts");
  ok(/command_line: \["process\.command_line"\]/.test(rp) && /event_id: \["winlog\.event_id"/.test(rp),
    "realtimePipeline: PAYLOAD_FIELD_PATHS must expose the newly universal fields (command_line, event_id, …)");
  // winlog{} must not be fabricated from a bare hostname (every syslog line has one).
  ok(/eventIdRaw !== undefined \|\| channel \|\| logonTypeRaw !== undefined\) \{\s*\n\s*np\.winlog = \{/.test(read("server/logNormalizer.ts")),
    "logNormalizer: winlog section requires a REAL Windows signal, never just a hostname");
}

// ── 514. Parser health: attribution recorded on both gate paths + drift wired ──
{
  const lg = read("server/logGate.ts");
  ok((lg.match(/recordParse\(/g) || []).length >= 2,
    "logGate: recordParse must run on BOTH gateLog and gateLogSync");
  const ph = read("server/parserHealth.ts");
  ok(/FALLBACK_PARSERS = new Set\(\[\s*\n?\s*"raw", "raw-oversized-token", "kv-generic"/.test(ph),
    "parserHealth: fallback set must classify raw/kv-generic as not-understood");
  ok(/MAX_SOURCES = 10_000/.test(ph) && /totals\.evictions\+\+/.test(ph),
    "parserHealth: source map bounded with eviction accounting");
  const shm = read("server/sourceHealthMonitor.ts");
  ok(/sweepParserDrift\(\)/.test(shm) && /Parse Degraded|fallback-spike/.test(shm),
    "sourceHealthMonitor: the drift sweep must raise alerts through the normal alert pipeline");
  const rt = read("server/routes.ts");
  ok(/api\/system\/parser-health/.test(rt) && /getSourceRateStats\(\)/.test(rt),
    "routes: parser-health endpoint registered and the per-source EPS stats wired (was dead code)");
  ok(/gateStats\.aiPromoted\+\+/.test(lg),
    "logGate: aiPromoted counter must actually increment on promotion (was dead)");
}

// ── 515. Queue fairness: weighted shed + poison quarantine ──
{
  const ss = read("server/syslogServer.ts");
  ok(/SYSLOG_QUEUE_SHED_HARD = Math\.floor\(SYSLOG_MAX_QUEUE \* 0\.9\)/.test(ss),
    "syslogServer: two-tier shed thresholds (soft 75% / hard 90%) must exist");
  ok(/depth >= SYSLOG_QUEUE_SHED_AT && srcEps > SYSLOG_FAIR_EPS/.test(ss),
    "syslogServer: the soft threshold must shed ONLY heavy sources (fair-EPS weighted victim selection)");
  ok(/_attributeShed\(sourceIp, rawLines\.length\)/.test(ss),
    "syslogServer: shed drops must be attributed per source (bounded top-N map)");
  ok(/_isQuarantined\(sourceIp\)/.test(ss) && /_dur \/ rawLines\.length > POISON_MS_PER_LINE/.test(ss),
    "syslogServer: poison quarantine must wall-clock batches per line and quarantine repeat offenders");
  ok(/runWorkers\(rawLines, sourceIp, _quar/.test(ss) && /forceFastLane = false/.test(ss),
    "syslogServer: quarantined sources parse header-only (fast lane) — events keep flowing, CPU is protected");
}

// ── 516. Custom parser runtime budget (catches what static ReDoS checks miss) ──
{
  const cpe = read("server/customParserEngine.ts");
  ok(/_noteParserCpu\(parser, performance\.now\(\) - _t0\)/.test(cpe),
    "customParserEngine: every executeParser call must be wall-clock metered");
  ok(/isEnabled: false,\s*\n\s*lastError: `Auto-disabled/.test(cpe),
    "customParserEngine: a parser over the ms/line budget must be auto-disabled with an explanatory lastError");
  ok(/BUDGET_MIN_SAMPLES = 200/.test(cpe),
    "customParserEngine: budget verdicts require a meaningful sample window (no single-line disables)");
}

// ── 517. RFC3164 timestamps: deterministic UTC, never server-local ──
{
  const lp = read("server/logParsers.ts");
  // The UTC construction now lives in the shared year-less helper that
  // _parseRfc3164Utc delegates to; the guarantee is unchanged — the instant is
  // built from numeric UTC components, never by parsing a date STRING (which V8
  // reads in the server's local timezone).
  ok(/export function _parseRfc3164Utc\(/.test(lp)
     && /export function _yearlessUtcMs\(/.test(lp)
     && /Date\.UTC\(y, mon, day, hh, mi, ss, ms\)/.test(lp)
     && /_yearlessUtcMs\(\s*\n?\s*mon,/.test(lp),
    "logParsers: RFC3164 parse must go through Date.UTC (deterministic), not new Date(string) local-tz");
  ok(/SYSLOG_TZ_OFFSET_MINUTES/.test(lp),
    "logParsers: device-local fleets must have the SYSLOG_TZ_OFFSET_MINUTES override");
  ok(!/new Date\(`\$\{m!\[2\]\} \$\{new Date\(\)\.getFullYear\(\)\}`\)/.test(lp) &&
     !/new Date\(`\$\{m\[1\]\} \$\{new Date\(\)\.getFullYear\(\)\}`\)/.test(lp),
    "logParsers: the legacy local-tz RFC3164 template parses must be gone (syslog3164 + auth paths)");
  const sw = read("server/syslogWorker.ts");
  ok(/_parseRfc3164Utc\(m\[2\]/.test(sw),
    "syslogWorker: the header parser must use the same deterministic UTC interpretation");
}

// ── 518. AI auto-promotion: extraction regexes, never static sample values ──
{
  const lg = read("server/logGate.ts");
  ok(/if \(!verdict\.detectPattern \|\| !isSafeRegex\(verdict\.detectPattern\)\) return;/.test(lg),
    "logGate: the AI's detect pattern is untrusted regex — must pass isSafeRegex before insertion");
  ok(/export function _aiExtractionRule\(/.test(lg) && /if \(!m \|\| m\[1\] !== sampleValue\) return null;/.test(lg),
    "logGate: promoted field rules must be generalized extraction regexes that self-verify on the sample");
  ok(!/fieldRules\.push\(\{ field: 'sourceIp',\s*value:/.test(lg),
    "logGate: the old static-value field rules (stamping every line with the sample's IP) must be gone");
}

// ── 519. Per-source config ENFORCED + multi-line + header-CSV (Round 277) ──
{
  // log_ingestion_sources.parserType/parserConfig/rate limits were schema/UI-only;
  // the runtime now consults them (matched by device IP/CIDR), fail-open.
  const scc = read("server/sourceConfigCache.ts");
  ok(/export function lookupSourceConfig\(/.test(scc) && /MAX_CIDR_ENTRIES/.test(scc),
    "sourceConfigCache: IP/CIDR device matching must exist with a bounded CIDR scan");
  ok(/keep serving the previous snapshot/i.test(scc),
    "sourceConfigCache: refresh failure must fail-open (never drop traffic over a config read)");
  const ss = read("server/syslogServer.ts");
  ok(/const srcCfg = lookupSourceConfig\(sourceIp\)/.test(ss) &&
     /sourceEnforcementStats\.perSourceRateDropped/.test(ss),
    "syslogServer: per-source maxEventsPerSecond/burstLimit must be enforced at ingest");
  ok(/runWorkers\(rawLines, sourceIp, _quar, srcCfg\?\.tzOffsetMinutes\)/.test(ss),
    "syslogServer: per-source timezone must be threaded to the worker header parse");
  ok(/_validateParserPin\(srcCfg, entries, sourceIp\)/.test(ss),
    "syslogServer: parser pins must be validated (mismatches counted + warned)");
  ok(/_joinMultiline\(rawLines, srcCfg, sourceIp\)/.test(ss) && /flushMs/.test(ss),
    "syslogServer: opt-in multi-line joining with a flush timer (trailing event never lost)");
  // Per-source tz override in the shared RFC3164 parser, bounded.
  const lp = read("server/logParsers.ts");
  ok(/tzOffsetMinutes !== undefined && Number\.isFinite\(tzOffsetMinutes\) && Math\.abs\(tzOffsetMinutes\) <= 14 \* 60/.test(lp),
    "logParsers: per-source tz override must be range-validated before use");
  // Header-CSV: header row binds columns; refusal heuristics prevent data rows
  // from being mistaken for headers.
  ok(/_detectCsvHeader\(/.test(lp) && /parserUsed: "csv-header"/.test(lp) && /if \(known < 2\) return null;/.test(lp),
    "logParsers: parseLogFile must bind headered CSVs with known-field + shape refusal heuristics");
  // Agent joiner: bounded, flush-timed, opt-in.
  const ml = read("agent/exsiem-multiline.js");
  ok(/MULTILINE_MAX_LINES = 50/.test(ml) && /MULTILINE_MAX_BYTES/.test(ml) && /setTimeout\(complete, flushMs\)/.test(ml),
    "agent multiline joiner: bounded (lines/bytes) with a flush timer");
  ok(/multilineJoin: getBool\("MULTILINE_JOIN", "multilineJoin", false\)/.test(read("agent/exsiem-agent.js")),
    "agent: multi-line joining is OPT-IN (changes event counts — never a silent default)");
}

// ── 520. Extraction depth + residual field harvest (Round 278) ──
{
  // "Parsers extract the majority of the data" is measurable and self-correcting:
  // residual k=v pairs land in ECS labels; parser health tracks depth per source.
  const ln = read("server/logNormalizer.ts");
  ok(/labels\?: Record<string, string>;/.test(ln) && /_RESIDUAL_MAX = 24/.test(ln),
    "logNormalizer: residual harvest into ECS labels must exist, bounded at 24 pairs");
  ok(/_RESIDUAL_SKIP/.test(ln) && /rawText\.length <= 16_384/.test(ln),
    "logNormalizer: harvest must skip first-class keys and bound the scanned text");
  const ph = read("server/parserHealth.ts");
  ok(/depthTokens/.test(ph) && /extractionDepthPct/.test(ph) && /depthTokens >= 20/.test(ph),
    "parserHealth: extraction depth aggregated per source, reported only with a meaningful sample");
  const lg = read("server/logGate.ts");
  ok(/tokens >= 4 && parsed/.test(lg) && /recordParse\(tenantId, source, parsed\?\.parserUsed \?\? "unparsed", depth\)/.test(lg),
    "logGate: depth computed for structured lines and passed to recordParse");
  ok(/normalizeParsedLine\(parsed as any, undefined, text\)/.test(lg),
    "logGate: raw text threaded to the normalizer so the residual harvest runs on stored rows");
}

// ── 521. ClickHouse insert durability + wire-format contract (Round 280) ──
{
  // Two invariants that make the CH dual-write trustworthy: (a) async inserts
  // must WAIT for the durable flush or a resolved insert can still lose the
  // batch; (b) best_effort input format or every ISO-Z timestamp insert throws
  // on a stock server and the dual-write silently degrades to PG-only forever.
  const ch = read("server/clickhouseClient.ts");
  ok(/wait_for_async_insert: 1/.test(ch),
    "clickhouseClient: wait_for_async_insert must be 1 (ack only after durable flush)");
  ok(/date_time_input_format: "best_effort"/.test(ch),
    "clickhouseClient: date_time_input_format=best_effort (ISO-Z inserts parse on stock servers)");
}

// ── 522. ClickHouse timezone exactness on params and read-back (Round 280) ──
{
  // Strict {x:DateTime64} param casts reject ISO-Z strings (Code 457) → every
  // time-bounded CH query failed and the fan-out silently served zero CH rows.
  // Naive read-back strings got parsed in the Node process's local zone. Time
  // must cross the wire as explicit-UTC in BOTH directions.
  const ch = read("server/clickhouseClient.ts");
  const chCode = ch.split("\n").filter(l => !/^\s*(\/\/|\*|\/\*)/.test(l)).join("\n");
  ok(!/\{\w+:DateTime/.test(chCode),
    "clickhouseClient: no strict {x:DateTime…} typed params (ISO-Z rejected by the cast)");
  ok(/parseDateTime64BestEffort\(\{since:String\}, 3\)/.test(ch),
    "clickhouseClient: time bounds parsed server-side with parseDateTime64BestEffort");
  ok(/toUnixTimestamp64Milli\(timestamp\) AS timestamp_ms/.test(ch) && /new Date\(Number\(timestamp_ms\)\)\.toISOString\(\)/.test(ch),
    "clickhouseClient: queryLogs returns epoch-ms and normalizes to ISO-8601 UTC (no local-zone parse)");
}

// ── 523. ExQL ClickHouse tier gating + provenance (Round 280) ──
{
  // The CH fan-out only fires when CH is actually enabled; CH-primary mode may
  // only WIDEN the trigger to time-bounded queries (never un-time-bounded), and
  // CH-served rows must be labeled with their real storage tier.
  const ex = read("server/exqlEngine.ts");
  // Since 2.570.0 the gate is additionally guarded by rowsAreRawLogRows: fan-out
  // is only sound while `rows` still holds raw log rows (skipDbAgg in-memory
  // aggregations / pooled dedup / ioclookup transform rows and used to fall
  // through here, concatenating raw tier rows onto aggregate buckets).
  // The gate is now composed from a named condition, because the tenant
  // requirement below reuses it. Assert the composition rather than one literal
  // line — the previous form failed on a pure rename while every property it
  // cared about still held.
  ok(/const _fanoutWanted = rowsAreRawLogRows && \(isLongRange \|\| \(_CH_PRIMARY_ON && since != null\)\) && clickhouse\.isEnabled;/.test(ex),
    "exqlEngine: fan-out gate = raw-rows AND (long-range OR CH-primary-with-time-bound) AND clickhouse.isEnabled");
  // …and one condition more than it used to have. queryLogs ALWAYS carries
  // `tenant_id = {tenantId:String}` and the call site passes `tenantId ?? ""`,
  // so a cross-tenant query asked ClickHouse for a value no row can hold, got
  // zero rows, and the plan still listed clickhouse among the tiers that
  // answered — a superadmin's 90-day search served from Postgres's 7 days and
  // presented as complete.
  ok(/const useFanout = _fanoutWanted && !!tenantId;/.test(ex),
    "exqlEngine: the fan-out additionally requires a tenant id — it is tenant-scoped, and running it without one silently returns nothing");
  ok(/_fanoutNeedsTenant\)[\s\S]{0,900}?degraded: \[\{ tier: "clickhouse"[\s\S]{0,300}?incomplete: true/.test(ex),
    "exqlEngine: …and skipping it for a cross-tenant query is reported as a DEGRADED, INCOMPLETE tier rather than passing silently");
  ok(/storageTier: r\.storage_tier \?\? r\.storageTier \?\? "clickhouse",/.test(ex),
    "exqlEngine: CH-tier rows default storageTier to \"clickhouse\" (honest provenance in the UI)");
  ok(/const _CH_PRIMARY_ON = \/\^\(1\|on\|true\)\$\/i\.test\(process\.env\.EXQL_CH_PRIMARY \?\? ""\);/.test(ex),
    "exqlEngine: CH-primary is an explicit opt-in env flag, off by default");
}

// ── 524. ClickHouse mutations stay tenant-scoped (Round 280) ──
{
  // Enrichment updates and retention deletes are ALTER mutations — they must
  // carry the tenant predicate so a colliding/forged id can never let one
  // tenant's job touch another tenant's rows.
  const ch = read("server/clickhouseClient.ts");
  ok(/AND tenant_id = \{tenantId:String\}/.test(ch) && /WHERE id IN \{ids:Array\(String\)\}\$\{tenantPredicate\}/.test(ch),
    "clickhouseClient: updateAIEnrichment mutation carries the tenant predicate");
  ok(/ALTER TABLE security_logs DELETE\s+WHERE tenant_id = \{tenantId:String\}/.test(ch),
    "clickhouseClient: retention delete is tenant-scoped");
}

// ── 525. Every parser is reachable — zero dead parse functions (Round 281) ──
{
  // An audit found 1,635 of 3,898 parse* functions were NEVER CALLED (whole
  // authored vendor batches missing dispatch sites + 34 Dup duplicates) while
  // the README counted them all. The duplicates were deleted and every parser
  // wired (late-chain, before kv-generic — adds coverage, can never steal).
  // This invariant re-runs the reachability scan so dead parsers can never
  // silently accumulate again: a parser that isn't dispatched doesn't exist.
  const lp = read("server/logParsers.ts");
  const defs = [...lp.matchAll(/^function (parse\w+)\(/gm)].map(m => m[1]);
  const callCounts: Record<string, number> = {};
  for (const m of lp.matchAll(/\b(parse\w+)\(/g)) callCounts[m[1]] = (callCounts[m[1]] ?? 0) + 1;
  const deadNow = defs.filter(n => (callCounts[n] ?? 0) <= 1);
  ok(deadNow.length === 0,
    `logParsers: every parse* function has a call site (dead: ${deadNow.length}${deadNow.length ? " — " + deadNow.slice(0, 5).join(", ") : ""})`);
  ok(!/Dup\d+\(/.test(lp), "logParsers: no Dup-suffixed duplicate parsers remain");
  ok(/Late-chain batch dispatch \(Round 281/.test(lp),
    "logParsers: the late-chain batch dispatch block exists (wired parsers stay wired)");
}

// ── 526. Greedy JSON/kv gates stay tightened (Round 281 shadowing fixes) ──
{
  // Five documented parser-shadowing collisions: each generic-shape gate now
  // requires a vendor-distinctive signal, and the specific-vendor Microsoft
  // batch dispatches BEFORE the generic SIEM/ITSM alert batches.
  const lp = read("server/logParsers.ts");
  ok(!/action=\(DROP\|ALLOW\|DISCARD\|REFUSE\)\/i\.test\(line\)\) return null;\n\s+if \(!\/src_ip=/.test(lp)
     && /forcepoint|stonesoft|\\bSMC\\b|NodeId=|situation=/.test(lp),
    "forcepoint: bare action=DROP/ALLOW no longer claims — vendor token required");
  ok(/const laceworkish = /.test(lp) && /const opsgenieish = /.test(lp),
    "lacework/opsgenie: generic {alertId,severity,status} shapes no longer claim");
  ok(/!obj\?\.user\?\.userName && !obj\?\.resolveTime && !obj\?\.IP\?\.address/.test(lp),
    "mcas: gate requires MCAS-distinctive object shapes, not bare policyId");
  ok(/Batch 29 moved ABOVE the Batch 70-72/.test(lp),
    "dispatch order: specific-vendor Microsoft batch runs before generic alert batches");
  ok(/%ASA-\S+\.test\(line\) && \/\\bfor\\s\+/.test(lp.replace(/\n/g, " ")) || /Decline just that\s*\n\s*\/\/ shape/.test(lp),
    "cisco: generic parser declines ASA connection lines for the dedicated parser");
}

// ── 527. Go firehose lane: punt, never mis-claim (Round 281) ──
{
  // The PB-scale division of labor: the Go lane parses structural formats at
  // firehose rates and PUNTS unparseable lines to the Node full chain — it
  // must never store raw when a punt topic is configured, and Node's consumer
  // must run punted lines through the SAME processIngestedLogs path as every
  // other ingest surface. tools/parity-go-node.mjs enforces the field-level
  // never-contradict contract over the CI corpus.
  const goMain = read("go-processor/main.go");
  ok(/parsed\.ParserUsed == "raw" && p\.cfg\.PuntTopic != ""/.test(goMain),
    "go-processor: raw-parsed lines punt when PUNT_TOPIC is set");
  ok(/if err := p\.producer\.WriteMessages\(ctx, kafka\.Message\{\s*Topic: p\.cfg\.PuntTopic/.test(goMain)
     && /return false/.test(goMain),
    "go-processor: punt produce failure falls back to storing raw (defer fidelity, never lose data)");
  const pc = read("server/puntConsumer.ts");
  ok(/PUNT_CONSUMER/.test(pc) && /kafka\.subscribeAndConsume\(PUNT_GROUP, PUNT_TOPIC/.test(pc),
    "puntConsumer: opt-in consumer on the punt topic exists");
  ok(/startPuntConsumer\(processIngestedLogs as any\)/.test(read("server/routes.ts")),
    "routes: punted lines flow through processIngestedLogs (same gate/UUID/dual-write path)");
  ok(/MIS-CLAIMS/.test(read("tools/parity-go-node.mjs")),
    "parity harness exists (Go may punt, never mis-claim vs the Node chain)");
}

// ── 528. Go lane vendor coverage stays claimed (Round 282) ──
{
  // The firehose lane claims the real-world volume kings (Cisco ASA/FTD/IOS,
  // sshd/sudo auth, Palo Alto CSV, FortiGate, SonicWall, Juniper, Meraki) with
  // Node-mirrored identity extraction, and CEF/LEEF gates are CONTAINS (syslog
  // headers in front of CEF: no longer force a punt). Removing any of these
  // would silently re-inflate the punt rate at PB volumes.
  const gv = read("go-processor/internal/parser/vendors.go");
  for (const fn of ["parseCiscoIOS", "parseAuthLogLine", "parsePaloAltoCSV", "parseFortiGateKV", "parseSonicWallKV", "parseJuniperFlow", "parseMerakiLine"]) {
    ok(gv.includes(`func ${fn}(`), `go vendors.go: ${fn} present`);
  }
  const gp = read("go-processor/internal/parser/parser.go");
  ok(/parseVendorLine\(line\)/.test(gp), "go parser: Parse() dispatches parseVendorLine");
  ok(/strings\.Index\(line, "CEF:"\)/.test(gp) && /strings\.Index\(line, "LEEF:"\)/.test(gp),
    "go parser: CEF/LEEF matched by contains (syslog-headered CEF/LEEF no longer punt)");
  ok(/DstPort preferred over SrcPort|port := kv\["DstPort"\]/.test(gv),
    "go cisco: DstPort preferred over SrcPort (service port, matching Node)");
}

// ── 529. PB benchmark harness: zero-drop is CHECKED, never assumed (Round 283) ──
{
  // The published-numbers strategy only works if the harness can't lie:
  // loadgen counts only Kafka-ACKed events (produce errors are excluded from
  // the produced count), and measure.sh fails loudly when ClickHouse holds
  // fewer rows than were produced.
  const lg = read("go-processor/cmd/loadgen/main.go");
  ok(/parseErrors\.Add\(int64\(len\(batch\)\)\)/.test(lg) && /do not count them/.test(lg),
    "loadgen: failed produces are excluded from the produced count (honest zero-drop accounting)");
  ok(/-seed fixes the sequence|deterministic line-sequence seed/i.test(lg),
    "loadgen: runs are seed-deterministic (reproducible by skeptics)");
  const ms = read("bench/pb-harness/measure.sh");
  ok(/DROP DETECTED/.test(ms) && /exit 1/.test(ms),
    "measure.sh: a stalled drain fails loudly as a detected drop");
  ok(/CODEC\(DoubleDelta, ZSTD\(1\)\)/.test(read("bench/pb-harness/clickhouse-init/01-schema.sql")),
    "harness ClickHouse schema mirrors the production table (codecs included) — no benchmark specials");
  ok(/exsiem-loadgen/.test(read("go-processor/Dockerfile")),
    "processor image ships the loadgen binary (harness is self-contained)");
}

// ── 530. ClickHouse HA posture + pivot projections (Round 290) ──
{
  const ch = read("server/clickhouseClient.ts");
  // Replication is an explicit opt-in that ONLY changes the engine — the
  // {shard}/{replica} macros are the standard per-node config contract, and
  // no query/insert code may depend on the engine choice.
  ok(/const _CH_REPLICATED = \/\^\(1\|on\|true\)\$\/i\.test\(process\.env\.CH_REPLICATED \?\? ""\);/.test(ch)
     && /ReplicatedMergeTree\('\/clickhouse\/tables\/\{shard\}\/security_logs', '\{replica\}'\)/.test(ch),
    "clickhouseClient: CH_REPLICATED opt-in switches ONLY the table engine (Keeper macros standard)");
  // Pivot projections: cover exactly the queryLogs column set (planner only
  // uses a projection that covers every referenced column) and exclude
  // raw_line (the fattest column, never selected by queryLogs).
  ok(/ADD PROJECTION IF NOT EXISTS proj_by_source_ip/.test(ch)
     && !/ADD PROJECTION IF NOT EXISTS proj_by_user/.test(ch)
     && /DROP PROJECTION IF EXISTS proj_by_user/.test(ch),
    "clickhouse: the source_ip pivot is created and the user pivot is DROPPED — nothing filters ClickHouse on `user`, so it was a second sorted copy of 20 of 22 columns maintained on every write and merge for a query shape that cannot occur")
  ok(!/_PROJECTION_COLS[\s\S]{0,400}raw_line/.test(ch),
    "clickhouseClient: projections exclude raw_line (storage cost bounded; queryLogs never selects it)");
  ok(/CH_PIVOT_PROJECTIONS/.test(ch),
    "clickhouseClient: projections have an env off-switch");
  // HA harness variant exists with Keeper + 2 replicas.
  const hay = read("bench/pb-harness/docker-compose.ha.yml");
  ok(/clickhouse-keeper/.test(hay) && /clickhouse-1:/.test(hay) && /clickhouse-2:/.test(hay),
    "pb-harness: HA compose variant (Keeper + 2 ClickHouse replicas) exists");
  ok(/ReplicatedMergeTree/.test(read("bench/pb-harness/clickhouse-init-ha/01-schema.sql")),
    "pb-harness: HA init schema uses ReplicatedMergeTree");
}

// ── 531. Generic BSD-syslog catch runs AFTER the late-chain vendor block (Round 295) ──
{
  // The late-chain batch dispatch (Round 281) wired ~1,601 previously-dead vendor
  // parsers into parseLogLine. Many gate on a syslog-body keyword (e.g.
  // parseSemperisADFRSyslog on "SemperisADFR"), and their real-world lines arrive
  // BSD-syslog-framed ("Mon DD HH:MM:SS host tag: msg"). The generic syslog3164-bsd
  // catch-all matches that exact shape and returns immediately — so when it sat
  // BEFORE the late-chain block it claimed those lines as the generic
  // "syslog3164-bsd" and the specific vendor parser (with the vendor's category,
  // fields, and detection routing) was never reached. A generic catch-all must run
  // AFTER every specific vendor gate, INCLUDING the late-chain block, and still
  // BEFORE the kv-generic fallback. Lock that ordering so no future edit re-hoists
  // the catch above the late-chain vendors and silently re-shadows them.
  const lp = stripComments(read("server/logParsers.ts"));
  const firstLate = lp.indexOf("_memoHit(parseHAProxyLog, parsed)");   // first late-chain dispatch
  const semperis  = lp.indexOf("_memoHit(parseSemperisADFRSyslog");    // representative shadowed vendor
  const bsdCatch  = lp.indexOf('parserUsed: "syslog3164-bsd"');        // the generic BSD catch return
  const kvFall    = lp.indexOf("_parseKvGenericFallback(trimmed");     // kv-generic fallback call
  ok(firstLate > 0 && semperis > 0 && bsdCatch > 0 && kvFall > 0,
    "logParsers: late-chain dispatch, Semperis vendor gate, syslog3164-bsd catch, and kv-generic fallback all present");
  ok(bsdCatch > firstLate,
    "logParsers: syslog3164-bsd catch runs AFTER the late-chain vendor block (no generic-catch shadowing of wired vendors)");
  ok(bsdCatch > semperis,
    "logParsers: syslog3164-bsd catch runs AFTER parseSemperisADFRSyslog (the representative previously-shadowed late-chain vendor)");
  ok(kvFall > bsdCatch,
    "logParsers: syslog3164-bsd catch still runs BEFORE the kv-generic fallback (generic framing preferred over key=value guesswork)");
}

// ── 532. Continuous detection validation: silent-break alerting (Round 296) ──
{
  // The point of continuous validation is catching a detection that SILENTLY
  // stops firing. That transition (detected → missed) must raise a high-severity
  // detection-tampering alert, deduped, and must NOT fire on still-broken or
  // never-detected scenarios (no fatigue). The scheduler is opt-in + leader-only.
  const dv = read("server/detectionValidation.ts");
  ok(/export function diffRegressions\(/.test(dv)
     && /!s\.detected && prevById\.get\(s\.scenarioId\)\?\.detected === true/.test(dv),
    "detectionValidation: a regression is exactly detected→missed (not still-broken, not never-detected)");
  ok(/Detection Coverage Regression:/.test(dv) && /severity: "high"/.test(dv)
     && /mitreTechniqueIds: \["T1562\.001", sc\.mitreId\]/.test(dv),
    "detectionValidation: regression raises a high-severity T1562.001 alert tagged with the origin technique");
  ok(/NOW\(\) - interval '6 hours'/.test(dv) && /if \(existing\.length > 0\) return;/.test(dv),
    "detectionValidation: regression alerts are cross-node deduped (6h window)");
  ok(/const VALIDATION_ON = \/\^\(1\|on\|true\)\$\/i\.test\(process\.env\.DETECTION_VALIDATION/.test(dv)
     && /never faster than hourly/.test(dv),
    "detectionValidation: scheduler is opt-in and rate-limited (real logs injected each cycle)");
  // Wired into the leader-only singleton lifecycle (start + both stop paths).
  const idx = read("server/index.ts");
  ok(/startDetectionValidation\(\)/.test(idx) && (idx.match(/stopDetectionValidation/g) || []).length >= 2,
    "index: detection validation started leader-only and stopped on demotion + shutdown");
}

// ── 533. Detection coverage history is DURABLE + restart-safe (Round 297) ──
{
  // Coverage snapshots persist to detection_coverage_snapshots so the time
  // series survives restarts. Critically, the diff baseline is HYDRATED from
  // the table before comparing — otherwise a restart between a good run and a
  // break would reset the baseline and SUPPRESS the very regression the feature
  // exists to catch. Persistence and hydration are both best-effort (an
  // un-migrated DB degrades to in-memory, never breaks the live path).
  const dv = read("server/detectionValidation.ts");
  ok(/detectionCoverageSnapshots/.test(read("shared/schema.ts")),
    "schema: detection_coverage_snapshots table defined");
  ok(/await hydrate\(tenantId\);/.test(dv) && /orderBy\(desc\(detectionCoverageSnapshots\.createdAt\)\)/.test(dv),
    "detectionValidation: diff baseline hydrated from the durable table before comparing (restart-safe)");
  ok(/await db\.insert\(detectionCoverageSnapshots\)\.values\(/.test(dv),
    "detectionValidation: each snapshot persisted to the durable table");
  ok(/Coverage snapshot persist skipped/.test(dv) && /Coverage history hydrate skipped/.test(dv),
    "detectionValidation: persistence + hydration are best-effort (un-migrated DB degrades, never breaks)");
}

// ── 534. Historical reparse is safe: dry-run default, in-place, no-downgrade (Round 299) ──
{
  // Retroactively applying a parser fix to stored logs must NEVER: (a) write in
  // dry-run mode, (b) re-ingest (duplicate) rows — it updates in place by id,
  // (c) downgrade a good vendor parse to a generic one when the raw text is
  // gone, or (d) touch another tenant's rows. And the destructive `apply` path
  // is admin-gated + audited.
  const re = read("server/reparseEngine.ts");
  ok(/const apply = opts\.apply === true;/.test(re) && /dryRun: !apply/.test(re),
    "reparseEngine: dry-run is the default (apply must be explicitly true)");
  ok(/db\.update\(securityLogs\)\.set\(patch as any\)\.where\(eq\(securityLogs\.id, row\.id\)\)/.test(re),
    "reparseEngine: updates rows IN PLACE by id (no re-ingest / duplication)");
  ok(/if \(wasSpecific && nowGeneric\) continue;/.test(re),
    "reparseEngine: never downgrades a real vendor parse to a generic one");
  ok(/eq\(securityLogs\.tenantId, tenantId\)/.test(re) && /Math\.min\(opts\.limit \?\? 1000, MAX_ROWS\)/.test(re),
    "reparseEngine: tenant-scoped and row-bounded");
  const rt = read("server/routes.ts");
  ok(/app\.post\("\/api\/logs\/reparse", apiLimiter, isAuthenticated, requireAdmin, enforceTenantIsolation/.test(rt),
    "routes: /api/logs/reparse is admin-gated + tenant-isolated");
  ok(/action: "logs_reparse_apply"/.test(rt),
    "routes: an applied reparse is written to the audit trail");
}

// ── 535. Purple-team scoring attributes alerts by evidence, not a raw window (Round 301) ──
{
  // The detection-VALIDATION tool scores a scenario "detected" only when an alert
  // that fired ON THE LOGS IT INJECTED matches an expected pattern. It must NOT
  // count any tenant alert in the +Ns window whose title merely contains a generic
  // token ("powershell", "rdp", "ntlm") — that would inflate coverage on a live
  // tenant with background traffic, the exact failure a validation tool cannot
  // have. Attribution is by source_log_ids (populated by the correlation engine)
  // intersected with the scenario's pre-minted injected log ids; it must NOT use
  // mitreTechniqueIds, which createAlertFromRule never populates (dead attribution).
  const pt = stripComments(read("server/purpleTeamEngine.ts"));
  ok(/injectedLogIds\.add\(id\)/.test(pt) && /const id = randomUUID\(\);/.test(pt),
    "purpleTeam: each injected log carries a pre-minted id collected into injectedLogIds");
  ok(/const scenarioAlerts = firedAlerts\.filter\(\s*\(a\) =>\s*\(a\.sourceLogIds \?\? \[\]\)\.some\(\(id\) => injectedLogIds\.has\(id\)\)/.test(pt),
    "purpleTeam: scenarioAlerts attributes fired alerts by source_log_ids ∩ injectedLogIds");
  ok(/const matchedAlerts = scenarioAlerts\.filter\(/.test(pt),
    "purpleTeam: matchedAlerts (the detected path) is scoped to attributable scenarioAlerts, not all firedAlerts");
  const idxScenario = pt.indexOf("const scenarioAlerts = firedAlerts.filter");
  const idxMatched  = pt.indexOf("const matchedAlerts = scenarioAlerts.filter");
  ok(idxScenario > 0 && idxMatched > idxScenario,
    "purpleTeam: attribution (scenarioAlerts) is computed before pattern-matching (matchedAlerts)");
  ok(!/mitreTechniqueIds \?\? \[\]/.test(pt),
    "purpleTeam: scoring no longer keys on the never-populated alerts.mitreTechniqueIds");
  ok(/sourceLogIds: alerts\.sourceLogIds/.test(pt),
    "purpleTeam: the alert scan selects source_log_ids for attribution");
}

// ── 735. ClickHouse reparse: same safety contract as PG, apply-capped (Round 300) ──
{
  // Reparse over the at-scale ClickHouse store must obey the SAME safety rules
  // as the PG path (dry-run default, in-place by id, no-downgrade, tenant-
  // scoped) AND cap the apply count harder because CH mutations are heavy.
  const re = read("server/reparseEngine.ts");
  ok(/export async function reparseClickHouse\(/.test(re),
    "reparseEngine: reparseClickHouse exists (the at-scale tier)");
  ok(/if \(downgrade \|\| changes\.length === 0 \|\| !parsed\) continue;/.test(re),
    "reparseEngine(CH): no-downgrade + no-op-skip guard shared with the PG path");
  ok(/apply && result\.applied < CH_APPLY_MAX/.test(re) && /REPARSE_CH_APPLY_MAX/.test(re),
    "reparseEngine(CH): apply count capped (CH mutations are heavy)");
  const ch = read("server/clickhouseClient.ts");
  ok(/WHERE id = \{id:String\} AND tenant_id = \{tenantId:String\}/.test(ch),
    "clickhouseClient: reparse mutation is scoped to id AND tenant (in-place, tenant-safe)");
  ok(/tier === "clickhouse"\s*\n?\s*\? await reparseClickHouse/.test(read("server/routes.ts")),
    "routes: /api/logs/reparse dispatches tier=clickhouse to reparseClickHouse");
}

// ── 536. Purple-team simulated alerts don't page, act, or pollute metrics (Round 303) ──
{
  // Detection-validation injects attack telemetry into the REAL pipeline so real
  // rules fire — but the resulting alert is a DRILL. It must be tagged "simulated",
  // must NOT page the SOC (dispatchAlertNotifications), must NOT execute SOAR
  // response actions (block_ip/isolate), and must NOT auto-create an offense
  // (which would inflate offense counts / SLA timers / compliance metrics).
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/const isSimulated = triggerLog\.source === "purple-team-simulator"\s*\|\|\s*\(triggerLog\.rawPayload as any\)\?\.simulatedAttack === true;/.test(rp),
    "realtimePipeline: createAlertFromRule detects purple-team simulated triggers");
  ok(/isSimulated \? sql`'\["simulated"\]'::jsonb` : sql`'\[\]'::jsonb`/.test(rp),
    "realtimePipeline: a simulated alert is tagged 'simulated' at insert");
  // The guard also carries the event-level response dedup (below), so match the
  // BEHAVIOUR — !isSimulated gates both the SOAR trigger and the SOC page —
  // rather than the exact conjunction text.
  ok(/if \(!isSimulated(?: &&[\s\S]{0,200})?\) \{[\s\S]{0,400}checkPlaybookTriggers\("alert"[\s\S]{0,400}dispatchAlertNotifications\(alert/.test(rp),
    "realtimePipeline: simulated alerts skip SOAR triggers AND SOC notifications");
  ok(/if \(!isSimulated && \(rule\.severity === "critical" \|\| rule\.severity === "high"\)\)/.test(rp),
    "realtimePipeline: simulated alerts never auto-create an offense (no metric pollution)");
  ok(/const _isSimulated = Array\.isArray\(_tags\)[\s\S]{0,160}if \(_isSimulated\) return;/.test(rp),
    "realtimePipeline: dispatchAlertNotifications has a defense-in-depth simulated-tag short-circuit");
  // The alert row's category is hard-coded "other" (createAlertFromRule), so the
  // SOAR soarContext must carry the rule's DETECTION category (output_category)
  // for category-based playbook triggers to match — otherwise alertCategory
  // triggers (the out-of-box "Brute Force"/"C2 Communication" packs) compare
  // against "other" and the primary auto-containment path never fires.
  ok(/category: rule\.outputCategory \|\| \(alert as any\)\.category/.test(rp),
    "realtimePipeline: soarContext.category = rule.outputCategory (detection category), not the synthetic 'other' — so category-based playbook triggers fire");
  // The compiled rule must carry outputCategory from the DB for the above to work.
  ok(/outputCategory\?: string \| null;/.test(rp) && /outputCategory: rule\.outputCategory \?\? null/.test(rp),
    "realtimePipeline: CompiledRule threads output_category through from the DB");
}

// ── 537. SmartScore never re-scores a self-scoring engine offense (Round 306) ──
{
  // BLADE/UEBA create offenses directly with an authoritative riskScore (90/70,
  // source "blade_engine"). The F-002 hardening made BLADE link its single
  // behavioral alert to the offense, which defeated the old alert-less skip-guard
  // (relatedAlerts.length===0), so the 5-min SmartScore rescore recomputed from
  // that one alert and clobbered 90 → ~35, mis-prioritizing critical behavioral
  // incidents. The guard must be by SOURCE, and must sit BEFORE the alert-less
  // skip and the recompute.
  const as = stripComments(read("server/alertStitchingEngine.ts"));
  ok(/if \(offense\.source === "blade_engine"\) \{ scored\+\+; continue; \}/.test(as),
    "alertStitchingEngine: SmartScore skips blade_engine (self-scoring engine) offenses");
  const idxSrcGuard = as.indexOf('offense.source === "blade_engine"');
  const idxAlertless = as.indexOf("relatedAlerts.length === 0");
  const idxRecompute = as.indexOf("const score = calculateSmartScore");
  ok(idxSrcGuard > 0 && idxAlertless > idxSrcGuard,
    "alertStitchingEngine: source guard runs before the alert-less skip");
  ok(idxRecompute > idxSrcGuard,
    "alertStitchingEngine: source guard runs before the SmartScore recompute");
}

// ── 538. Impossible-travel detector gets a window wide enough for its own gap logic (Round 306) ──
{
  // detectImpossibleTravel compares two logins up to 30 min apart, but the 10-min
  // analysis window can never hold a pair >10 min apart — the 11-30 min band was
  // structurally invisible (a real NYC→Tokyo pair 20 min apart was silently
  // missed). Like beaconing, it must be dispatched with a wider window built from
  // the in-memory baseline logs.
  const ue = stripComments(read("server/uebaEngine.ts"));
  ok(/TRAVEL_WINDOW_MINUTES:\s*60/.test(ue),
    "uebaEngine: a dedicated TRAVEL_WINDOW_MINUTES (60) covers the 30-min gap + cycle jitter");
  ok(/const travelLogs[\s\S]{0,200}CONFIG\.TRAVEL_WINDOW_MINUTES/.test(ue)
     || /travelWindowStart = Date\.now\(\) - CONFIG\.TRAVEL_WINDOW_MINUTES/.test(ue),
    "uebaEngine: travelLogs is built over the travel window from baseline logs");
  ok(/detector\.name === "impossible_travel"\s*\?\s*detector\.fn\(tenantId, travelLogs\)/.test(ue),
    "uebaEngine: impossible_travel is dispatched with travelLogs (not the 10-min recentLogs)");
}

// ── 539. ClickHouse S3 cold tiering: opt-in, off-path unchanged, tenant-safe ──
{
  // CH_S3_TIER=on ages parts to an S3 volume via a two-expression TTL while the
  // OFF path must emit the exact same single-DELETE TTL and no storage_policy —
  // so single-node / chdb deployments are byte-for-byte unchanged. The move
  // helpers must be gated on the flag and the force-move route admin-gated.
  const ch = read("server/clickhouseClient.ts");
  // Off path: plain single-DELETE TTL, no storage_policy setting appended.
  ok(/if \(_CH_S3_TIER && _CH_S3_TIER_DAYS < _chEffectiveTtlDays\)/.test(ch),
    "clickhouseClient: TTL move-clause only when S3 tiering on AND move horizon < the effective delete horizon");
  ok(/return `TTL toDateTime\(timestamp\) \+ INTERVAL \$\{_chEffectiveTtlDays\} DAY`;/.test(ch),
    "clickhouseClient: OFF path emits the unchanged single-DELETE TTL");
  ok(/const _chStorageSetting = _CH_S3_TIER \? `, storage_policy = '\$\{_CH_STORAGE_POLICY\}'` : "";/.test(ch),
    "clickhouseClient: storage_policy only appended when S3 tiering on (off = empty)");
  ok(/TO VOLUME '\$\{_CH_S3_VOLUME\}'/.test(ch),
    "clickhouseClient: ON path installs the TO VOLUME move rule");
  // moveColdPartitionsToS3 must no-op when the flag is off (never issue a MOVE).
  ok(/if \(!this\.client \|\| !_CH_S3_TIER\) return \{ moved: \[\] \};/.test(ch),
    "clickhouseClient: moveColdPartitionsToS3 no-ops unless CH_S3_TIER=on");
  ok(/ALTER TABLE security_logs MOVE PARTITION '\$\{p\}' TO VOLUME '\$\{_CH_S3_VOLUME\}'/.test(ch),
    "clickhouseClient: force-move issues MOVE PARTITION TO VOLUME");
  // Storage-tier breakdown reads system.parts per disk (the $/PB observability).
  ok(/FROM system\.parts WHERE database = currentDatabase\(\) AND table = 'security_logs' AND active/.test(ch),
    "clickhouseClient: getStorageTierBreakdown reads active parts from system.parts per disk, SCOPED to this database — `table =` alone matches that table in every database on the server, so a shared ClickHouse summed unrelated installs into one operator-facing storage figure");
  const rt = read("server/routes.ts");
  ok(/app\.get\("\/api\/clickhouse\/storage-tiers", apiLimiter, isAuthenticated, requireAdmin/.test(rt),
    "routes: /api/clickhouse/storage-tiers is admin-gated");
  ok(/app\.post\("\/api\/clickhouse\/move-cold", apiLimiter, isAuthenticated, requireAdmin/.test(rt),
    "routes: /api/clickhouse/move-cold is admin-gated");
  ok(/CH_S3_TIER=on required/.test(rt) && /action: "clickhouse_move_cold"/.test(rt),
    "routes: move-cold rejects when tiering off AND audits the force-move");
}

// ── 540. Long-uptime memory bounds: no unbounded per-request / per-event maps (Round 308) ──
{
  // Root cause of the "runs for hours then every page blanks" outage: a worker's
  // heap slowly climbs to the ~2GB V8 cap, OOM-crashes, respawns, crashes again,
  // and the cluster supervisor gives up forking. Two structures grew without
  // bound and must stay capped forever.
  const pm = read("server/middleware/performance-monitoring.ts");
  // (a) apiMetrics key-space: unmatched routes bucket into one key (not raw
  // req.path), and the Map is LRU-capped.
  ok(/MAX_TRACKED_ENDPOINTS\s*=\s*\d+/.test(pm),
    "performance-monitoring: apiMetrics has an explicit MAX_TRACKED_ENDPOINTS cap");
  ok(/`\$\{req\.method\} <unmatched>`/.test(pm),
    "performance-monitoring: unmatched routes bucket into a single <unmatched> key (no high-cardinality req.path keys)");
  ok(/this\.apiMetrics\.size >= this\.MAX_TRACKED_ENDPOINTS/.test(pm) && /this\.apiMetrics\.delete\(oldest\)/.test(pm),
    "performance-monitoring: recordAPIMetrics evicts the LRU endpoint at the cap");
  ok(!/this\.normalizeRoute\(req\.route\?\.path \|\| req\.path\)/.test(pm),
    "performance-monitoring: the old unbounded `req.route?.path || req.path` key is gone");
  // (b) AI classifier queue: capped with shed-to-heuristic backpressure.
  const ai = read("server/aiStreamClassifier.ts");
  ok(/private readonly maxQueue\s*=/.test(ai),
    "aiStreamClassifier: pending-enrichment queue has a maxQueue cap");
  ok(/if \(this\.queue\.length >= this\.maxQueue\)/.test(ai) && /this\.stats\.dropped\+\+/.test(ai),
    "aiStreamClassifier: enqueue paths shed (drop + count) at the cap instead of growing memory");
  ok(/queueDepth: this\.queue\.length/.test(ai),
    "aiStreamClassifier: getStats surfaces live queueDepth for backlog observability");
}

// ── 541. Cluster can never go permanently blank: heap-recycle + never-zero-workers (Round 311) ──
{
  // The catastrophic part of the outage was the SUPERVISOR: on a crash-loop it
  // permanently `return`ed and left ZERO workers → blank forever. These
  // invariants guarantee the platform can always recover on its own.
  const cl = read("server/cluster.ts");
  // (a) Proactive heap recycle before a leak can hard-OOM a worker.
  ok(/function startHeapGuard\(\)/.test(cl) && /WORKER_HEAP_RECYCLE_PCT/.test(cl),
    "cluster: startHeapGuard recycles a worker before it hits the V8 heap limit");
  ok(/heap_size_limit/.test(cl) && /process\.exit\(EXIT_HEAP_RECYCLE\)/.test(cl),
    "cluster: heap guard measures the real V8 limit and exits with the recycle code");
  ok(/startHeapGuard\(\);/.test(cl),
    "cluster: the heap guard is actually armed in the worker startup path");
  // (b) A planned recycle respawns immediately with no crash-loop penalty.
  ok(/if \(code === EXIT_HEAP_RECYCLE\)/.test(cl) && /respawning immediately/.test(cl),
    "cluster: a memory recycle is treated as a healthy restart, not a crash");
  // (c) A worker that ran healthily then died does not count as a startup crash-loop.
  ok(/if \(aliveMs >= RESTART_WINDOW_MS\)/.test(cl) && /restartHistory\.delete\(slot\)/.test(cl),
    "cluster: a long-lived worker that dies resets its restart history (OOM-after-hours != crash-loop)");
  // (d) NEVER give up to zero — the old permanent `return` is gone; crash-loops
  //     back off to a long retry that keeps trying.
  ok(/GIVEUP_RETRY_MS/.test(cl) && /never drops to zero/.test(cl),
    "cluster: a crash-loop backs off to a long self-heal retry instead of giving up to zero workers");
  ok(!/giving up to prevent crash loop\.\s*Reduce CLUSTER_WORKERS or fix the startup error\.`\s*\);\s*return;/.test(cl),
    "cluster: the old permanent give-up-to-zero path is removed");
}

// ── 542. "Dies after hours" reliability audit fixes: pool budget, socket guards, FD/tmp cleanup (Round 314) ──
{
  // Five confirmed long-uptime failure modes found by an adversarial reliability
  // audit, each of which independently produces "all pages fail/blank after hours".
  // (A1) Session store must use a BUDGETED db.ts pool, never a `conString` (which
  // spins up its own uncounted per-worker pg.Pool that can overflow
  // max_connections). It now runs on the dedicated INTERACTIVE pool (still
  // budgeted, gate #630) so the session lookup — on every authed request — is
  // isolated from analytics main-pool contention and doesn't 500 every page under
  // sustained ingest.
  const au = read("server/auth.ts");
  ok(/import \{ interactivePool \} from "\.\/db";/.test(au),
    "auth: imports a budgeted db.ts pool (the dedicated interactive pool)");
  ok(/new pgStore\(\{\s*pool: interactivePool,/.test(au) && !/new pgStore\(\{\s*conString:/.test(au),
    "auth: session store runs on the budgeted interactive pool (no uncounted per-worker pg pool that overflows max_connections)");
  // (C1) WebSocket upgrade must guard the raw socket BEFORE the async auth window.
  const ws = read("server/websocket.ts");
  ok(/socket\.on\("error", \(\) => \{ try \{ socket\.destroy\(\); \} catch/.test(ws)
     && ws.indexOf('socket.on("error"') < ws.indexOf("checkSessionAuth(request)"),
    "websocket: raw upgrade socket has an 'error' guard before the async checkSessionAuth (no worker crash on a reset during auth)");
  // (C2 backstop) Transient socket faults are never fatal at process level.
  const ix = read("server/index.ts");
  ok(/ECONNRESET\|EPIPE\|ECONNABORTED/.test(ix),
    "index: uncaughtException recoverable-patterns include transient socket errors (never kill a worker)");
  ok(/server\.on\("error", \(err: any\) =>/.test(ix) && /EADDRINUSE/.test(ix),
    "index: HTTP server has an 'error' handler with EADDRINUSE bind-retry (no boot crash-loop)");
  // (B1) Aborted downloads must destroy the source stream (FD-leak → EMFILE).
  const os2 = read("server/objectStorage.ts");
  ok(/res\.on\("close", _cleanup\)/.test(os2) && /res\.on\("error", _cleanup\)/.test(os2),
    "objectStorage: download destroys the source read stream on client abort (no FD leak → EMFILE)");
  // (B2) Cold-tier decrypt tmp cleanup must run in a finally (disk + plaintext hygiene).
  const ct = read("server/coldTierQuery.ts");
  ok(/\} finally \{[\s\S]{0,600}fs\.rm\(d, \{ recursive: true, force: true \}\)/.test(ct),
    "coldTierQuery: /tmp decrypted-segment cleanup runs in a finally (no /tmp fill on the error path)");
}

// ── 543. Service-worker registration must be CSP-compliant + version-busted (Round 313) ──
{
  // The app CSP is `script-src 'self'` (no unsafe-inline / nonce / hash), so an
  // INLINE service-worker registration was refused on EVERY page load — a
  // browser that had a worker registered under an older build could never update
  // it, so a stale SW served dead content-hashed chunks (ChunkLoadErrors,
  // "pages don't load") across the whole UI. The registration must be an
  // external same-origin file, and must version the SW so each deploy purges the
  // old cache.
  const html = read("client/index.html");
  ok(!/navigator\.serviceWorker\.register/.test(html),
    "index.html: NO inline serviceWorker.register (would be CSP-blocked on every page)");
  ok(/<script src="\/register-sw\.js">/.test(html),
    "index.html: SW registration is loaded from an external same-origin file (CSP-compliant)");
  const reg = read("client/public/register-sw.js");
  ok(/navigator\.serviceWorker\s*\.register\('\/sw\.js\?v='/.test(reg),
    "register-sw.js: registers /sw.js with a per-build version query (so CACHE_NAME changes per deploy)");
  ok(/index-\(\[A-Za-z0-9_-\]\+\)\\\.js/.test(reg) || /index-.*\.js/.test(reg),
    "register-sw.js: derives the version from the hashed main bundle (changes every build)");
  // sw.js must keep deriving its cache name from that version and purging old caches.
  const sw = read("client/public/sw.js");
  ok(/searchParams\.get\("v"\)/.test(sw) && /CACHE_NAME = "exsiem-" \+ SW_VERSION/.test(sw),
    "sw.js: CACHE_NAME is derived from the ?v= version (not a constant that never purges)");
}

// ── 544. /roles security controls are wired or honestly disabled — never dead (Round 314) ──
{
  // A UI/button audit found the entire /roles MFA/Sessions/Audit tab was a static
  // mockup: switches with defaultChecked and no onCheckedChange, buttons with no
  // onClick. For a SECURITY product that is deceptive — an admin toggling "Require
  // MFA for all users" or clicking "Terminate session" believed a control applied
  // when nothing happened. Every flagged control must now either invoke a real
  // action (backend exists) or be rendered disabled (honest) — never a bare,
  // handler-less interactive control.
  const rp = read("client/src/pages/roles.tsx");
  // Wired to real backends / actions:
  ok(/onCheckedChange=\{\(v\) => mfaPolicyMutation\.mutate\(\{ mfaRequired: v \}\)\}[\s\S]{0,110}switch-mfa-all-users/.test(rp),
    "roles: MFA-required switch calls /api/admin/mfa-policy");
  ok(/onCheckedChange=\{\(v\) => mfaPolicyMutation\.mutate\(\{ allowBackupCodes: v \}\)\}[\s\S]{0,110}switch-backup-codes/.test(rp),
    "roles: backup-codes switch calls /api/admin/mfa-policy (allowBackupCodes)");
  ok(/onClick=\{exportAuditCsv\}[\s\S]{0,40}button-export-audit/.test(rp) && /const exportAuditCsv =/.test(rp),
    "roles: Export Log runs a real client-side CSV export");
  ok(/onClick=\{refreshSessions\}[\s\S]{0,40}button-refresh-sessions/.test(rp),
    "roles: Refresh re-fetches the sessions query");
  ok(/onClick=\{\(\) => revokeSessionMutation\.mutate\(session\.sessionId\)\}/.test(rp)
     && /api\/security\/sessions\/\$\{sessionId\}\/revoke/.test(rp),
    "roles: Terminate revokes the real session via /api/security/sessions/:id/revoke");
  ok(/queryKey: \["\/api\/security\/sessions\/tenant"\]/.test(rp)
     && /\(activeSessions as any\[\]\)\.map/.test(rp),
    "roles: Active Sessions table renders the REAL tenant session list, not a users placeholder");
  // Session policy card is now wired to the real /api/security/session-policy backend
  // (FEAT-006..009): IP-binding switch + Save button invoke real actions.
  ok(/<Switch checked=\{ipBinding\} onCheckedChange=\{setIpBinding\} data-testid="switch-ip-binding"/.test(rp),
    "roles: IP-binding switch is wired to the session-policy state");
  ok(/data-testid="button-save-session-settings"[\s\S]{0,200}onClick=\{\(\) => sessionPolicyMutation\.mutate/.test(rp)
     && /apiJson\("\/api\/security\/session-policy", "PUT"/.test(rp),
    "roles: Save Session Settings PUTs the real /api/security/session-policy");
  // Enterprise IdP setup buttons route to the real SSO configuration surface
  // (Okta/Azure/Duo all federate via SAML) with a provider hint (FEAT-002..004).
  ok(/onClick=\{\(\) => setLocation\('\/sso-config\?provider=okta'\)\}[\s\S]{0,60}button-configure-okta/.test(rp),
    "roles: Configure Okta opens /sso-config?provider=okta");
  ok(/onClick=\{\(\) => setLocation\('\/sso-config\?provider=duo'\)\}[\s\S]{0,60}button-configure-duo/.test(rp),
    "roles: Configure Duo opens /sso-config?provider=duo");
  ok(/onClick=\{\(\) => setLocation\('\/sso-config\?provider=azure'\)\}[\s\S]{0,60}button-configure-azure/.test(rp),
    "roles: Configure Azure AD opens /sso-config?provider=azure");
  // Honestly disabled where no backend exists yet (no longer deceptive):
  for (const t of ["switch-totp-enabled"]) {
    ok(new RegExp(`disabled[\\s\\S]{0,120}${t.replace(/[-]/g, "\\-")}`).test(rp) || new RegExp(`${t}[\\s\\S]{0,4}disabled`).test(rp),
      `roles: ${t} is honestly disabled (no backend) rather than a dead control`);
  }
  // The old dead forms are gone.
  ok(!/<Switch data-testid="switch-mfa-all-users" \/>/.test(rp) && !/<Switch defaultChecked data-testid="switch-totp-enabled" \/>/.test(rp),
    "roles: the bare handler-less switch forms are removed");
}

// ── 545. SOAR cooldown throttle serializes across distinct entities (Round 315) ──
{
  // The auto-trigger cooldown check reads MAX(created_at) to decide whether the
  // playbook already ran inside its cooldown window. The per-entity advisory lock
  // (keyed on entity.id) does NOT serialize two alerts with DIFFERENT entity ids,
  // so both read the same pre-commit MAX and both fire — double containment despite
  // the cooldown. The playbook-level lock (concLockKey) must be acquired
  // UNCONDITIONALLY and BEFORE the cooldown read (not lazily inside the
  // maxConcurrentExecutions>0 branch, which is where it used to live) so every
  // entity of the playbook serializes on the throttle.
  const soar = stripComments(read("server/soarEngine.ts"));
  const lockIdx = soar.indexOf("pg_advisory_xact_lock(${concLockKey})");
  const coolIdx = soar.indexOf("MAX(created_at) AS last_exec");
  const maxConcIdx = soar.indexOf("if (maxConc > 0)");
  ok(lockIdx > 0 && coolIdx > 0 && lockIdx < coolIdx,
    "soarEngine.ts: the playbook-level concLockKey lock must be acquired BEFORE the cooldown MAX(created_at) read");
  // And it must be acquired unconditionally — not gated behind `if (maxConc > 0)`.
  ok(lockIdx > 0 && maxConcIdx > 0 && lockIdx < maxConcIdx,
    "soarEngine.ts: concLockKey acquisition must not sit inside the `if (maxConc > 0)` branch (cooldown must serialize even with no concurrency cap)");
}

// ── 546. ExQL `tail N` returns the OLDEST N (opposite end from head), not newest (Round 315) ──
{
  // The logs hot path fetched N rows in newest-first order then did rows.slice(-N),
  // a no-op on an N-length array — so `tail N` silently returned the SAME newest N
  // as `head N`. `tail` must select the OTHER end: reverse the fetch order so the DB
  // returns the oldest N directly (bounded), then restore newest-first in memory.
  const eq = stripComments(read("server/exqlEngine.ts"));
  ok(/(let|const)\s+tailOnlyPlain\s*=/.test(eq),
    "exqlEngine.ts: the tail-only-plain end-selection branch must exist");
  ok(/orderBy\(plainOrderCol,\s*plainTiebreak\)/.test(eq),
    "exqlEngine.ts: the plain logs fetch must use the tail-aware plainOrderCol/plainTiebreak");
  // Since 2.570.0 the reverse is skipped when an in-memory computed-field sort
  // already re-ordered the rows into the REQUESTED order (reversing then would
  // flip `| risk | sort riskScore desc | tail 5` into ascending order).
  ok(/if\s*\(tailOnlyPlain && !\(sortPipe && !sortFieldIsDB && rawSortField\)\)\s*rows\.reverse\(\)/.test(eq),
    "exqlEngine.ts: the tail-only fetch must restore newest-first ordering after slicing (except after a computed-field sort)");
}

// ── 547. Batch threshold dedup resolves the group with the SAME resolver as the count (Round 316) ──
{
  // The per-batch dedup that decides which matches get a fireIfThresholdMet call
  // must key on the group value resolved by resolveEntryField (ECS payload paths,
  // e.g. host→host.name) — the SAME resolver fireIfThresholdMet uses. A flat
  // m.log[groupByField] read returns undefined for payload-only group fields
  // (host/hostname/url/…), collapsing every match in the batch to one key so only
  // the newest-timestamp group survives — a second host's ransomware burst in the
  // same flush produced NO alert.
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/groupVal = m\.rule\.groupByField \? resolveGroupKey\(m\.log, m\.rule\.groupByField\)/.test(rp),
    "realtimePipeline.ts: batch threshold dedup must resolve the group via resolveGroupKey (payload-aware + case-folded), not a flat m.log[field] read");
}

// ── 548. Batch ingest honors the writer's backpressure/drop signal (Round 316) ──
{
  // The /api/logs/ingest/batch handler must inspect batchLogWriter.enqueue()'s
  // boolean return: false = lane saturated + spool off = the event was DROPPED. It
  // must be counted as `dropped` (not `accepted`) so the shipper retries instead of
  // being told the batch fully succeeded and silently losing the events (matches the
  // routes.ts / productionSiem / syslogServer ingest paths).
  const so = stripComments(read("server/routes/socOperations.ts"));
  ok(/const stored = batchLogWriter\.enqueue\(/.test(so) && /return stored \? 'store' : 'writer_drop'/.test(so),
    "socOperations.ts: batch ingest must honor enqueue()'s return (writer_drop), not always report 'store'");
  ok(/r === 'drop' \|\| r === 'writer_drop'/.test(so),
    "socOperations.ts: writer_drop entries must be tallied into `dropped`");
}

// ── 549. UEBA dedup lookback is per-detector-window, not a flat 10min (Round 316) ──
{
  // Beaconing (240m window) and impossible_travel (60m window) keep seeing the same
  // source events long after a flat ANALYSIS_WINDOW (10m) dedup record expires, so a
  // 10m lookback let them re-emit the identical anomaly every ~3rd cycle (dup
  // anomalies, an alert per re-fire, pinned/never-decaying risk). Each anomalyType
  // must dedup against its OWN detector window.
  const ue = stripComments(read("server/uebaEngine.ts"));
  ok(/function dedupWindowMinutesFor\(/.test(ue) &&
     /anomalyType === "beaconing"\) return CONFIG\.BEACON_WINDOW_MINUTES/.test(ue) &&
     /anomalyType === "impossible_travel"\) return CONFIG\.TRAVEL_WINDOW_MINUTES/.test(ue),
    "uebaEngine.ts: dedupWindowMinutesFor must widen the lookback for beaconing/impossible_travel");
  // Both dedup reads (pre-filter + authoritative) must apply the per-type window filter.
  ok((ue.match(/dedupWindowMinutesFor\(r\.type\) \* 60 \* 1000/g) || []).length >= 2,
    "uebaEngine.ts: both the pre-filter and authoritative dedup reads must filter by the per-type dedup window");
}

// ── 550. Go Kafka producer routes per-message (no writer-level Topic) (Round 317) ──
{
  // The shared kafka.Writer serves TWO topics — detections and the punt lane — and
  // every message sets its own msg.Topic. kafka-go v0.4.47 REJECTS a message when
  // BOTH Writer.Topic and msg.Topic are set, so a writer-level Topic made BOTH
  // WriteMessages calls fail synchronously: detections dropped and every punt fell
  // through to a silent raw store (statPunted never incremented, no forward to the
  // Node full-parse lane).
  const go = stripComments(read("go-processor/main.go"));
  ok(!/kafka\.Writer\{[^}]*Topic:/.test(go),
    "go-processor/main.go: the shared kafka.Writer must NOT set a writer-level Topic (per-message routing only)");
  ok(/Topic:\s*p\.cfg\.PuntTopic/.test(go) && /Topic:\s*"exsiem\.detections"/.test(go),
    "go-processor/main.go: punt and publishDetection must each set msg.Topic");
}

// ── 551. Notification-channel dispatch inspects the sender result (Round 317) ──
{
  // The channel senders return {success:false}/{ok:false} WITHOUT throwing, so the
  // dispatch loop's try/catch never saw a non-2xx / revoked-webhook failure — a
  // dropped security alert with zero trace. The outcome must be inspected after the
  // switch and a failure logged.
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/chResult\.success === false \|\| chResult\.ok === false/.test(rp),
    "realtimePipeline.ts: notification-channel dispatch must inspect the sender result (success/ok) and log failures");
  // Strengthened in the round that wired sms/push: a sender that produced NO result
  // (an unrouted type, an unusable config) is a failure too, not a silent success.
  ok(/if \(!chResult \|\| chResult\.success === false/.test(rp),
    "…and a missing sender result counts as a failure rather than a silent drop");
}

// ── 552. Page-capped EDR pollers must not silently lose the window tail (Round 318) ──
{
  // Pollers that watermark to max(event ts) over [cursor, now] with a hard page cap
  // skip un-returned older events forever UNLESS the API returns ascending order.
  // Splunk's default search must sort ascending by _time (not head, which is
  // newest-first); and all three page-capped pollers with no ascending guarantee
  // (Splunk custom, Umbrella, Cloudflare) must surface an overflow warning so the
  // loss is never silent.
  const edr = stripComments(read("server/edrCollectors.ts"));
  ok(/splunkSearch \?\? "search index=main earliest=-5m";/.test(edr) &&
     /const search   = `\$\{rawSearch\} \| sort 200 _time`;/.test(edr),
    "edrCollectors.ts: Splunk search must sort ascending by _time (default AND custom, not `| head 200`)");
  ok((edr.match(/hit the \d+.*page cap/g) || []).length >= 3,
    "edrCollectors.ts: Splunk, Umbrella, and Cloudflare must warn when the page cap is hit (non-silent watermark loss)");
}

// ── 553. ISO A.12.4.1 compliance status matches the window its evidence cites (Round 318) ──
{
  // The control keyed status on hasLogs() (a 30-day check) while its evidence and
  // recommendation describe the 90-day window — a self-contradictory report row
  // (status="fail" beside "N events logged in the last 90 days (event logging
  // active)"). Key status on logEvents90d and return "partial" for logs-present
  // (collection verified, retention unverified — matching hardened HIPAA §164.312(b)).
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  ok(/controlId: "A\.12\.4\.1"[\s\S]{0,400}status: evidence\.logEvents90d > 0 \? "partial" : "fail"/.test(ps),
    "productionSiem.ts: ISO A.12.4.1 status must be keyed on logEvents90d (partial/fail), consistent with its 90-day evidence");
}

// ── 554. Live IOC cache indexes IP indicators under all canonical IPv6 forms (Round 319) ──
{
  // The hot-path IOC matcher does a byte-exact Map.get on the log's IP, but an IPv6
  // address has many equal-value spellings (2001:db8::1 vs 2001:db8:0:0:0:0:0:1).
  // Indexing each IP IOC under only one textual form meant an IPv6 IOC silently
  // missed a log that stored the same address differently — while the threatIntelHub
  // backfill matcher (canonicalIpVariants) caught it. Build the live cache under
  // every canonical form too.
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/import \{ canonicalIpVariants \} from "\.\/threatIntelHub"/.test(rp),
    "realtimePipeline.ts: must import canonicalIpVariants for IPv6 IOC canonicalization");
  ok(/r\.type === "IP" \? canonicalIpVariants\(v\) : \[v\]/.test(rp),
    "realtimePipeline.ts: refreshIocCache must index IP IOCs under all canonical variants");
}

// ── 555. SOAR Visual Builder must not loop node-change → steps → rebuild (Round 320, UI hang) ──
{
  // The rebuild effect sets fresh un-measured ReactFlow nodes; ReactFlow then fires
  // `dimensions` changes on measurement. The node-change handler must NOT write those
  // back to steps (a new array identity re-runs the rebuild → re-measure → forever,
  // freezing the tab on open). Sync to steps ONLY on a settled drag-end position move.
  const sp = read("client/src/pages/soar-playbooks.tsx");
  ok(/c\.type === "position" && c\.dragging === false && !!c\.position/.test(sp),
    "soar-playbooks.tsx: handleNodesChange must persist to steps only on a settled (drag-end) position change");
  ok(!/onNodesChange\(changes\);\s*\n\s*\/\/ Persist position changes to steps\s*\n\s*const updatedSteps = steps\.map/.test(sp),
    "soar-playbooks.tsx: the unconditional write-back-to-steps that caused the render loop must be gone");
}

// ── 556. Update-center live log buffer is bounded (Round 320, UI hang) ──
{
  // The SSE update terminal renders every line unvirtualized and smooth-scrolls on
  // each change; an unbounded append during a long/chatty cluster update froze the
  // tab. The buffer must be capped (matching the slice(-N) convention).
  const uc = read("client/src/pages/update-center.tsx");
  ok(/const MAX_UPDATE_LOG_LINES = \d+/.test(uc) &&
     (uc.match(/\.slice\(-MAX_UPDATE_LOG_LINES\)/g) || []).length >= 2,
    "update-center.tsx: the SSE updateLog buffer must be capped at MAX_UPDATE_LOG_LINES on every append");
}

// ── 557. Attack-path graph caps node/edge volume before ReactFlow (Round 321, UI hang) ──
{
  // A noisy tenant's attack path can carry hundreds of nodes and ~500 edges;
  // ReactFlow lays out every node synchronously and re-renders every animated edge
  // per frame + a live MiniMap, so an uncapped path locked the tab. Cap volume and
  // disable per-edge animation past a threshold; bound the payload server-side too.
  const ap = read("client/src/components/AttackPathGraph.tsx");
  ok(/const MAX_GRAPH_NODES = \d+/.test(ap) && /const MAX_GRAPH_EDGES = \d+/.test(ap) &&
     /cappedNodes\.map\(/.test(ap) && /cappedEdges\.map\(/.test(ap),
    "AttackPathGraph.tsx: must build ReactFlow nodes/edges from capped arrays, not the raw props");
  ok(/animated: animateEdges && confidencePct > 70/.test(ap),
    "AttackPathGraph.tsx: edge animation must be gated on a bounded edge count");
  const st = stripComments(read("server/storage.ts"));
  ok((st.match(/from\(attackPathNodes\)[\s\S]{0,120}\.limit\(\d+\)/g) || []).length >= 1 &&
     (st.match(/from\(attackPathEdges\)[\s\S]{0,120}\.limit\(\d+\)/g) || []).length >= 1,
    "storage.ts: getAttackPath{Nodes,Edges} must LIMIT the payload");
}

// ── 558. IOC management list is render-capped (Round 321, UI hang) ──
{
  // /api/iocs returns up to 5,000 rows (2,000 on search) and each IOC renders as a
  // heavy Card; mapping thousands at once with no virtualization froze the page.
  // Render a capped slice with a "showing N of M" notice.
  const ioc = read("client/src/pages/ioc-management.tsx");
  ok(/const MAX_RENDERED_IOCS = \d+/.test(ioc) &&
     /const visibleIOCs = filteredIOCs\.slice\(0, MAX_RENDERED_IOCS\)/.test(ioc) &&
     /visibleIOCs\.map\(/.test(ioc),
    "ioc-management.tsx: the IOC list must render a capped slice (visibleIOCs), not all filteredIOCs");
}

// ── 559. Data-fields list is render-capped (Round 322, UI hang) ──
{
  // /api/siem/data-fields returns up to 2,000 rows and each renders as a heavy Radix
  // row (controlled Switch + 3 Buttons + Badges) — mounting the whole set in one
  // commit is ~50k DOM nodes and blocked the main thread on open. Render a capped
  // slice before grouping, with a "showing N of M" notice.
  const df = read("client/src/pages/data-fields.tsx");
  ok(/const MAX_RENDERED_FIELDS = \d+/.test(df) &&
     /const filteredFields = allFilteredFields\.slice\(0, MAX_RENDERED_FIELDS\)/.test(df),
    "data-fields.tsx: the field list must render a capped slice (filteredFields from allFilteredFields), not the full set");
}

// ── 560. SOAR entity-targeting executors ignore unresolved {{token}} literals (Round 323) ──
{
  // The exec context isn't flattened, so a bare {{username}}/{{sourceIp}} in a step
  // config survives as the literal string. `config.x || triggerData.y` then picks the
  // truthy literal over the real entity — wrong-entity containment / garbage IOCs that
  // report success. block_ip/isolate_host guard inline with !startsWith("{{"); the
  // sibling executors must route their target through the shared resolvedTarget().
  const soar = stripComments(read("server/soarEngine.ts"));
  ok(/function resolvedTarget\(/.test(soar) && /!s\.startsWith\("\{\{"\)/.test(soar),
    "soarEngine.ts: resolvedTarget must treat an unresolved {{token}} literal as absent");
  for (const site of [
    /const username = resolvedTarget\(config\.username\)/,          // disable_user
    /const ioc = resolvedTarget\(config\.ioc\) \|\| context\.triggerData\?\.sourceIp/, // add_to_watchlist
    /const target = resolvedTarget\(config\.target\)/,              // collect_evidence
    /const ioc = resolvedTarget\(config\.ioc\) \|\| fieldTarget/,   // enrichment
    /const entityId = resolvedTarget\(config\.entityId\)/,          // tag_entity
    /const ip = resolvedTarget\(config\.ip\)/,                      // rate_limit
  ]) {
    ok(site.test(soar), `soarEngine.ts: an entity-targeting executor must route its target through resolvedTarget (${site})`);
  }
}

// ── 561. Causality analyzeOffense returns the timeline in chronological order (Round 324) ──
{
  // collectEvents concatenates three newest-first blocks (alerts/anomalies/logs), so
  // the filtered relevantEvents are non-chronological. The two early-return fallbacks
  // (< MIN_EVENTS_FOR_CHAIN, or no chains) surfaced that raw order to the `timeline`
  // API field — effects before causes. relevantEvents must be sorted ascending by
  // timestamp before those returns (the chain path re-sorts inside buildChains).
  const ce = stripComments(read("server/causalityEngine.ts"));
  ok(/relevantEvents\.sort\(\(a, b\) => a\.timestamp\.getTime\(\) - b\.timestamp\.getTime\(\)\)/.test(ce),
    "causalityEngine.ts: analyzeOffense must sort relevantEvents chronologically before the fallback timeline returns");
}

// ── 562. /api/hunts coerces alertThreshold before the NOT-NULL int write (Round 325) ──
{
  // alertThreshold is an integer NOT-NULL column; a raw string/float/overflow from the
  // request body binds straight to the int param and 500s the write (invalid syntax /
  // out of range). Both POST and PUT must coerce it to a bounded positive integer.
  const hw = stripComments(read("server/huntWorkbenchRoutes.ts"));
  ok(/function coerceAlertThreshold\(/.test(hw) &&
     /Number\.isFinite\(n\) \? Math\.max\(1, Math\.min\(1_000_000, Math\.floor\(n\)\)\) : 1/.test(hw),
    "huntWorkbenchRoutes.ts: coerceAlertThreshold must bound alertThreshold to a positive int");
  ok(/alertThreshold: coerceAlertThreshold\(alertThreshold\)/.test(hw),
    "huntWorkbenchRoutes.ts: POST /api/hunts must coerce alertThreshold before insert");
  ok(/"alertThreshold" in updates\) updates\.alertThreshold = coerceAlertThreshold/.test(hw),
    "huntWorkbenchRoutes.ts: PUT /api/hunts (sanitizeHuntUpdates) must coerce alertThreshold before update");
}

// ── 563. Windows auth-event watcher drains bursts oldest-first, no tail/head drop (Round 327) ──
{
  // pollWindowsEvents queried /rd:true (newest-first) with a /c:500 cap and then
  // advanced the cursor to wall-clock (polledAt). A burst larger than the cap
  // (a 4625 password-spray) returned only the newest 500 and the cursor skipped
  // the rest — permanently dropping the START of the spray. The fix reads
  // oldest-first (/rd:false) so the cap keeps the oldest events, and advances the
  // cursor to the newest event ACTUALLY returned (UTC SystemTime from /f:xml),
  // so the remainder drains on the following polls instead of being lost.
  const ag = stripComments(read("agent/exsiem-agent.js"));
  ok(/\/rd:false/.test(ag) && !/\/rd:true/.test(ag),
    "exsiem-agent.js: Windows event query must read oldest-first (/rd:false) so the /c cap keeps the oldest burst events");
  ok(/\/f:xml/.test(ag),
    "exsiem-agent.js: Windows event query must use /f:xml so the cursor advances from UTC SystemTime, not local-time text Date");
  ok(/SystemTime=\['"\]/.test(ag) && /lastWinEventTime = maxSystemTime/.test(ag),
    "exsiem-agent.js: cursor must advance to the newest returned event's SystemTime (drains bursts), not to wall-clock polledAt");
  ok(!/lastWinEventTime = polledAt/.test(ag),
    "exsiem-agent.js: must not advance the Windows event cursor to wall-clock (skips the un-returned tail of a capped burst)");
}

// ── 564. Dead-UI-control audit: previously handler-less buttons across 14 pages are now wired (Round 314) ──
{
  // An external feature/button audit found rendered controls with NO click
  // handler (dead/deceptive buttons). The /roles cluster is handled separately;
  // these lock the fixes across the other pages so they can't silently regress.
  const has = (file: string, re: RegExp, msg: string) => ok(re.test(read(file)), msg);
  has("client/src/pages/dashboard.tsx", /navigate\("\/notifications"\)/,
    "dashboard: Notifications button navigates to /notifications");
  has("client/src/pages/breach-calculator.tsx", /setLocation\("\/cases"\)/,
    "breach-calculator: Create Compliance Case navigates to /cases");
  has("client/src/pages/breach-calculator.tsx", /onClick=\{handleExportPdf\}/,
    "breach-calculator: Export as PDF is wired");
  has("client/src/pages/billing-dashboard.tsx", /onClick=\{handleExportReport\}/,
    "billing: Export Report is wired");
  has("client/src/pages/billing-dashboard.tsx", /handleDownloadInvoice\(/,
    "billing: per-row Download invoice is wired");
  has("client/src/pages/log-search.tsx", /setLocation\(`\/offenses\/\$\{selectedOffense\.id\}`\)/,
    "log-search: View Full Offense navigates to the offense");
  has("client/src/pages/dark-web-monitoring.tsx", /invalidateQueries\(\{ queryKey: \["\/api\/credential-breaches"\]/,
    "dark-web-monitoring: Refresh breach data refetches");
  has("client/src/pages/attack-chains.tsx", /setLocation\(`\/offenses\/\$\{chain\.offenseId\}`\)/,
    "attack-chains: View Offense navigates to the chain's offense");
  // The Templates tab now maps over the tenant's real template-flagged playbooks
  // instead of six hardcoded names, so the handler is multi-line and the name is
  // suffixed "(copy)". Pin the behaviour — prefill from the template, then open
  // the create dialog — rather than the previous single-line source shape.
  has("client/src/pages/soar-playbooks.tsx", /setNewPlaybook\(\{[\s\S]{0,200}?name: `\$\{template\.name\} \(copy\)`/,
    "soar-playbooks: Use Template prefills the create form from the template");
  has("client/src/pages/soar-playbooks.tsx", /setNewPlaybook\(\{[\s\S]{0,600}?\}\);\s*setIsCreateOpen\(true\);/,
    "soar-playbooks: Use Template opens the create dialog after prefilling");
  // AgentCard is a memoized module-level component, so the row's button calls the
  // handler prop and the page supplies openLiveQueryDialog. Both halves must hold —
  // either one alone leaves the button inert.
  has("client/src/pages/agents.tsx", /onClick=\{\(\) => onLiveQuery\(agent\)\}/,
    "agents: the Live Query button on an agent row invokes its handler");
  has("client/src/pages/agents.tsx", /onLiveQuery=\{openLiveQueryDialog\}/,
    "agents: View Activity opens the agent live-query dialog");
}

// ── 565. ExQL long-range fan-out honors ip:/net:/cidr: IP filters on historical tiers (Round 329) ──
{
  // The tier fan-out (CH/cold) only pushes a few equality fields down and re-applies
  // the rest in memory via filterTierRows. Two IP-filter defects lived there:
  //  (1) `ip:X` pushes a sourceIp==X AND destinationIp==X *pair* (means "X as source
  //      OR destination"). Residual AND dropped every historical row where X was only
  //      one side, and pushing sourceIp=X to CH fetched ONLY source-side matches — so
  //      a long-range `ip:X` hunt returned nothing from the historical tiers (silent
  //      false-negative / missed detection).
  //  (2) `_cidr` (net:/cidr:/ip:X/N) was never applied to tier rows (not a safe field,
  //      never pushed down) — a long-range `net:10.0.0.0/24` returned EVERY historical
  //      row regardless of subnet (false positives + inflated totals).
  const eq = stripComments(read("server/exqlEngine.ts"));
  // In-memory CIDR containment helper exists and filterTierRows applies _cidr + the ip pair.
  ok(/function ipInCidr\(/.test(eq),
    "exqlEngine.ts: must have an in-memory ipInCidr() to re-apply CIDR filters to historical-tier rows");
  ok(/const cidrFilters = filters\.filter\(f => f\.field === "_cidr"\)/.test(eq),
    "exqlEngine.ts: filterTierRows must collect and apply _cidr filters (net:/cidr:/ip:X/N)");
  ok(/const srcIdx = safe\.findIndex\(f => f\.field === "sourceIp"/.test(eq) &&
     /String\(r\.destinationIp \?\? ""\)\.toLowerCase\(\) !== ipEither/.test(eq),
    "exqlEngine.ts: filterTierRows must OR the ip:X source/dest pair (not AND) on tier rows");
  // The source_ip push-down must be suppressed for the ip:X pair (else dest-side matches never fetched).
  ok(/const _ipEitherPair = !!_srcIpEq && !!_dstIpEq && _srcIpEq\.value === _dstIpEq\.value/.test(eq),
    "exqlEngine.ts: must detect the ip:X either-side pair before tier push-down");
  ok((eq.match(/_ipEitherPair \? undefined : parsed\.filters\.find\(f => f\.field === "sourceIp"/g) || []).length >= 3,
    "exqlEngine.ts: all three tier push-down sites (CH, gap-fill, cold) must suppress source_ip for the ip:X pair");
}

// ── 566. Webhook ingest records dropped events + error status on writer saturation (Round 329) ──
{
  // POST /api/siem/log-sources/:id/webhook guarded its source-health UPDATE on
  // `accepted > 0` and never wrote eventsDropped, so a saturated webhook source read
  // as healthy with zero drops in GET /log-sources[/health] — diverging from the
  // sibling /ingest handler. Mirror it: update on accepted OR dropped, record drops,
  // flip to 'error' when fully shed.
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  ok((ps.match(/eventsDropped: dropped > 0\s*\?\s*sql`COALESCE\(\$\{logIngestionSources\.eventsDropped\}, 0\) \+ \$\{dropped\}`/g) || []).length >= 2,
    "productionSiem.ts: BOTH the webhook and /ingest handlers must record eventsDropped on writer saturation");
  ok((ps.match(/dropped > 0 && accepted === 0 \? 'error' : 'active'/g) || []).length >= 2,
    "productionSiem.ts: BOTH handlers must flip source status to 'error' when the writer sheds every event");
}

// ── 567. ExQL long-range fan-out re-sorts the tier merge by the requested order (Round 330) ──
{
  // The fan-out concatenates PG rows (sorted by orderCol) with CH/cold rows (always
  // fetched timestamp DESC) then slices — WITHOUT re-sorting. So `sort threatScore
  // desc` put a score-5 PG row ahead of a score-100 cold row, and `sort timestamp
  // asc` cut the genuinely-oldest rows at the slice boundary (CH fetched newest-first
  // while PG filled the page). Fix: re-sort the merge by the requested DB sort field
  // before every slice, and fetch CH oldest-first when the sort is `timestamp asc`.
  const eq = stripComments(read("server/exqlEngine.ts"));
  ok(/const sortMergedTierRows = \(arr: any\[\]\): any\[\] =>/.test(eq),
    "exqlEngine.ts: must define sortMergedTierRows to re-order the PG+tier merge");
  ok((eq.match(/sortMergedTierRows\(rows\.concat\(/g) || []).length >= 3,
    "exqlEngine.ts: all three tier merge sites (CH, gap-fill, cold) must re-sort before slicing");
  ok(/orderDir: \(tierFetchOldestFirst && sortField === "timestamp"\) \? "ASC" : "DESC"/.test(eq),
    "exqlEngine.ts: CH fan-out must fetch oldest-first for a timestamp-ascending sort (via tierFetchOldestFirst)");
  ok(/const tierFetchOldestFirst = tierReadsOldestFirst\(tailOnlyPlain, tierSortAsc\)/.test(eq),
    "exqlEngine.ts: tierFetchOldestFirst = tierReadsOldestFirst(tailOnlyPlain, tierSortAsc) — reads oldest-first for a plain timestamp-asc sort, correctly refined for tail queries");
}

// ── 568. Correlation threshold recount matches the compiled trigger on absent fields (Round 331) ──
{
  // The live trigger uses the compiled matcher (compileRule.lcVal: an absent field
  // resolves to ""). The threshold-window recount uses the interpreted
  // evaluateCondition, which fell back to log.message for an absent field — so a
  // condition on a sometimes-NULL non-message field (e.g. `user`) diverged: negation
  // ops under-counted (dropped detections) and positive ops over-counted (spurious
  // offenses + unrelated evidence). evaluateCondition must resolve `String(raw ?? "")`
  // (no message fallback), and numeric ops must read `Number(raw)` (absent → NaN, not
  // Number("")===0) to match compileRule.
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/const fieldValue = String\(raw \?\? ""\);/.test(rp),
    "realtimePipeline.ts: evaluateCondition must resolve String(raw ?? '') — no log.message fallback (matches compileRule)");
  ok(!/String\(raw \?\? log\.message \?\? ""\)/.test(rp),
    "realtimePipeline.ts: evaluateCondition must NOT fall back to log.message for an absent field");
  ok(/case "gt":\s*\{ const a = Number\(raw\), b = Number\(cond\.value\)/.test(rp),
    "realtimePipeline.ts: evaluateCondition numeric ops must read Number(raw) so an absent field is NaN, not 0");
}

// ── 569. Live IOC matcher attributes the hit to the matched address + bumps the right row (Round 332) ──
{
  // refreshIocCache indexes an IP IOC under ALL canonical variants but stores a single
  // spelling in `.value`. The attribution ternary `srcIp === ipIoc.value ? srcIp : dstIp`
  // therefore mis-fired for IPv6: a source hit on a variant key (log spelled differently
  // than the stored IOC) fell through to the DESTINATION (a benign IP, or "" when the log
  // had only a source). And the detection_count UPDATE keyed on that log spelling, which
  // for an IPv6 variant matched no row → the counter stayed 0. Fix: attribute by WHICH
  // lookup hit (srcIoc), and key the UPDATE on the matched IOC's own stored value.
  // Realigned (deferred item #208): the batch loop no longer short-circuits via
  // `srcIoc || lookupIoc(dstIp)` — that dropped the dst-side indicator's alert +
  // detection_count whenever the src side ALSO matched. matchIpIocs now returns
  // BOTH distinct indicators (deduping one indicator matched on both sides via
  // the shared canonical .value); attribution-by-matched-lookup is preserved
  // inside it (hitValue is the log's own address for that side).
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/const srcIoc = lookupIoc\(tenantId, srcIp\);\s*\n\s*const dstIoc = lookupIoc\(tenantId, dstIp\);/.test(rp) &&
     /if \(srcIoc\) hits\.push\(\{ hitValue: srcIp, ioc: srcIoc \}\);/.test(rp) &&
     /if \(dstIoc && dstIoc\.value !== srcIoc\?\.value\) hits\.push\(\{ hitValue: dstIp, ioc: dstIoc \}\);/.test(rp),
    "realtimePipeline.ts: matchIpIocs must fire BOTH sides' distinct indicators, attributed by which lookup matched, deduped on canonical value");
  ok(/for \(const hit of matchIpIocs\(tenantId, srcIp, dstIp\)\)/.test(rp) &&
     /fireIocAlert\(log, tenantId, hit\.hitValue, "IP", hit\.ioc\)/.test(rp),
    "realtimePipeline.ts: batch loop must fire an IOC alert for EVERY matchIpIocs hit");
  ok(!/srcIoc \|\| lookupIoc\(tenantId, dstIp\)/.test(rp),
    "realtimePipeline.ts: must not short-circuit the dst-side IOC lookup when the src side matches (dst indicator under-count)");
  ok(!/srcIp === ipIoc\.value \? srcIp : dstIp/.test(rp),
    "realtimePipeline.ts: must not attribute the IOC hit via string-equality against the single stored spelling");
  ok(/lower\(value\) = \$\{\(matchedIoc\.value \|\| ""\)\.toLowerCase\(\)\}/.test(rp),
    "realtimePipeline.ts: detection_count UPDATE must key on matchedIoc.value (the stored spelling), not the log's variant hitValue");
}

// ── 570. Agent file-tail drains the old inode on rotation (no lost trailing lines) (Round 333) ──
{
  // startFileTail re-opened `filePath` every 2s tick and reset position=0 on inode
  // change, so on a rename-rotation (logrotate default) the bytes written to the OLD
  // file since the last read-to-EOF — its trailing ≤2s of lines — were never read:
  // silent loss on essentially every rotation. Fix: hold one fd across ticks, drain
  // the held inode to ITS fstat EOF, and only THEN switch to the rotated path.
  const ag = stripComments(read("agent/exsiem-agent.js"));
  ok(/const drainTo = \(endSize\) => \{/.test(ag) &&
     /let heldSize;[\s\S]{0,80}fs\.fstatSync\(fd\)\.size/.test(ag),
    "exsiem-agent.js: file-tail must drain the held inode to its fstat EOF each tick (persistent fd)");
  ok(/if \(pathStat\.ino !== inode\) \{[\s\S]{0,220}position = 0;[\s\S]{0,80}pending = "";/.test(ag),
    "exsiem-agent.js: file-tail must switch to the rotated inode only AFTER draining the old one");
  ok(/const closeFd = \(\) =>/.test(ag) && /if \(watcher\.close\) watcher\.close\(\)/.test(ag),
    "exsiem-agent.js: file-tail must close its held descriptor on watcher shutdown (no fd leak)");
}

// ── 571. ExQL dateadd/datediff handle month ('M') and year units (Round 336) ──
{
  // dateadd/datediff blanket-lowercased the unit and took unit[0], collapsing
  // 'M'/"month" onto 'm' (minute) and having no month/year entry — so
  // dateadd("month",1,…) added ONE MINUTE and datediff("month",…) returned MINUTES.
  // Resolve month/year explicitly (calendar-aware add; boundary-crossing diff),
  // preserving 'M'≠'m' like the bin/bucket span parser already does.
  const eq = stripComments(read("server/exqlEngine.ts"));
  ok(/rawUnit === "M" \|\| lu === "month" \|\| lu === "months"/.test(eq),
    "exqlEngine.ts: dateadd/datediff must resolve month ('M'/'month') distinctly from minute ('m')");
  ok(/d\.setUTCMonth\(d\.getUTCMonth\(\) \+ n\)/.test(eq),
    "exqlEngine.ts: dateadd month must be calendar-aware (setUTCMonth), not a fixed-minute add");
  ok(/\(d1\.getUTCFullYear\(\) \* 12 \+ d1\.getUTCMonth\(\)\) - \(d2\.getUTCFullYear\(\) \* 12 \+ d2\.getUTCMonth\(\)\)/.test(eq),
    "exqlEngine.ts: datediff month must count month-boundary crossings, not minutes");
}

// ── 572. SOAR Data-Exfiltration playbook blocks the DESTINATION, not the victim source (Round 336) ──
{
  // The seeded "Block Destination IP" step supplied no target key, so block_ip fell
  // through to context.sourceIp — blocking the internal victim host while the exfil
  // endpoint stayed reachable, yet reported success. It must carry field:"destinationIp".
  const pb = stripComments(read("server/outOfBoxPlaybooks.ts"));
  ok(/name: "Block Destination IP"[\s\S]{0,320}field: "destinationIp"/.test(pb),
    "outOfBoxPlaybooks.ts: Data-Exfiltration 'Block Destination IP' step must target field:'destinationIp' (not fall through to sourceIp)");
}

// ── 573. Splunk poller forces ascending _time on custom searches too (no burst loss) (Round 338) ──
{
  // The default search carried `| sort 200 _time` (ascending → cap keeps oldest →
  // watermark drains), but a user-supplied `splunkSearch` was sent verbatim. A
  // newest-first custom search returned the NEWEST 200 and the watermark jumped to
  // ~now, permanently skipping the older tail of any >200 window. Force the ascending
  // sort on EVERY search by appending it to the raw search.
  const ec = stripComments(read("server/edrCollectors.ts"));
  ok(/const rawSearch = c\.extraConfig\?\.splunkSearch \?\? "search index=main earliest=-5m";/.test(ec) &&
     /const search   = `\$\{rawSearch\} \| sort 200 _time`;/.test(ec),
    "edrCollectors.ts: pollSplunk must append `| sort <cap> _time` to the custom splunkSearch (ascending drain), not send it verbatim");
}

// ── 574. cloud_api poller maps NUMERIC severity (not just words) to the level enum (Round 338) ──
{
  // A numeric severity (severity: 9) stringified to "9", matched no word branch, and
  // silently became "info" — misrouting the whole warn/error band to the LOW lane.
  // Map numerics on the 0–10 higher-worse scale (like the generic-JSON normalizeLevel),
  // and don't let a falsy numeric 0 be dropped by `||`.
  const cp = stripComments(read("server/cloudApiPoller.ts"));
  ok(/const numSev = \/\^\(\\d\|10\)\$\/\.test\(rawSeverity\) \? Number\(rawSeverity\) : NaN;/.test(cp) &&
     /numSev >= 8 \? "error" : numSev >= 4 \? "warn" : numSev <= 1 \? "debug" : "info"/.test(cp),
    "cloudApiPoller.ts: numeric severity must map on the 0–10 scale, not collapse to info");
  ok(/const sevRaw = \(evt\.severity \?\? ""\) !== "" \? evt\.severity : \(evt\.level \?\? "info"\);/.test(cp),
    "cloudApiPoller.ts: numeric severity 0 must be preserved (not dropped by ||), falling through only when truly absent");
}

// ── 575. ExQL `entity` field resolves to the real `user` column, not a phantom `username` (Round 339) ──
{
  // normalizeField mapped `entity` → "username", which is NOT a column on
  // security_logs (username/account/uname all map to the real column "user"). So a
  // generic `logs entity="admin"` emitted `WHERE "username" = 'admin'` and the query
  // FAILED (`column "username" does not exist`). Map `entity` → "user" like its
  // siblings; the UEBA blade branches match f.field === "user" so they still resolve.
  const eq = stripComments(read("server/exqlEngine.ts"));
  ok(/\bentity: "user",/.test(eq) && !/\bentity: "username",/.test(eq),
    "exqlEngine.ts: normalizeField must map `entity` to the real `user` column, not the phantom `username`");
}

// ── 576. Report download surfaces truncation (no capped export masquerades as complete) (Round 340) ──
{
  // GET /api/reports/:id/download caps its row sets (offenses 500, alerts/logs/iocs
  // 5000) but surfaced the cap NOWHERE — a compliance/incident export delivered a
  // capped subset as HTTP 200 with no signal, so an auditor read it as the complete
  // period. Surface truncation via X-Export-Truncated / X-Export-Row-Count + a JSON
  // `truncated` flag (mirrors backupRoutes).
  const rt = stripComments(read("server/routes.ts"));
  ok(/res\.setHeader\("X-Export-Truncated", String\(truncated\)\)/.test(rt) &&
     /res\.setHeader\("X-Export-Row-Count", String\(rows\.length\)\)/.test(rt),
    "routes.ts: report download must surface truncation via X-Export-Truncated/X-Export-Row-Count headers");
  // The offense branch now windows on first_seen in SQL (LIMIT 5000) instead of
  // fetching getOffenses() (500 by last_updated) and JS-filtering — so truncation is
  // computed from that 5000 cap. (Fix: a >500-offense tenant's monthly/compliance
  // report silently dropped in-period offenses that fell outside the last_updated page.)
  ok(/truncated = rows\.length >= 5000;/.test(rt) &&
     /rowCount: projected\.length,\s*truncated,/.test(rt),
    "routes.ts: report download must compute truncation from the fetch cap and include it in the JSON body");
}

// ── 577. Bulk IOC / offense-evidence exports emit a DATA_EXPORT audit event (Round 340) ──
{
  // The tenant-wide IOC export and the offense-evidence export are bulk egress
  // points but left NO audit trail, unlike every other bulk export (backup/forensic).
  const so = stripComments(read("server/routes/socOperations.ts"));
  ok(/auditLog\(SecurityEvents\.DATA_EXPORT, \{ action: "iocs_exported"/.test(so),
    "socOperations.ts: GET /iocs/export must emit a DATA_EXPORT audit event");
  ok(/auditLog\(SecurityEvents\.DATA_EXPORT, \{ action: "offense_evidence_exported"/.test(so),
    "socOperations.ts: GET /offenses/:id/export must emit a DATA_EXPORT audit event");
}

// ── 578. parseAzureLog surfaces AAD audit modifiedProperties into the message (Round 341) ──
{
  // AAD audit events (consent scopes, conditional-access state, role names) carry the
  // security signal in properties.targetResources[].modifiedProperties — but the
  // normalized message was only "<operationName> <result>", so content rules that
  // regex for a granted scope / disabled state could never match. Surface them.
  const lp = stripComments(read("server/logParsers.ts"));
  ok(/modifiedProperties\) \? tr\.modifiedProperties : \[\]\)/.test(lp) &&
     /\$\{mp\?\.displayName \?\? ""\}=\$\{mp\?\.newValue \?\? mp\?\.oldValue \?\? ""\}/.test(lp),
    "logParsers.ts: parseAzureLog must fold modifiedProperties (changed values) into the normalized message");
}

// ── 579. Azure OAuth-consent + CA-policy rules gate on category "AuditLogs" (Round 341 → 356) ──
{
  // Round 341 switched these two rules from the inert `source contains "azure-ad"` to
  // `source contains "azure"`, but that was still wrong: parseAzureLog sets source =
  // `obj.resourceId || "azure"`, and AAD audit logs via Azure Monitor diagnostics carry
  // a resourceId (`/tenants/.../Microsoft.aadiam`) that contains no "azure" — so the
  // rules fired only for the rarer resourceId-less shape. Round 356 re-gated both on
  // `category contains "AuditLogs"`, which the parser emits for consent AND
  // conditional-access events across both export shapes. Runtime-proven: both rules
  // fire on a resourceId-bearing consent/CA log.
  const ob = stripComments(read("server/outOfBoxRules.ts"));
  ok(/name: "Azure Suspicious OAuth Application Consent"[\s\S]{0,700}field: "category", operator: "contains", value: "AuditLogs" \}/.test(ob),
    "outOfBoxRules.ts: OAuth-consent rule must gate on category 'AuditLogs' (not the broken source 'azure')");
  ok(/name: "Azure AD Conditional Access Policy Disabled"[\s\S]{0,700}field: "category", operator: "contains", value: "AuditLogs" \}/.test(ob),
    "outOfBoxRules.ts: CA-policy-disabled rule must gate on category 'AuditLogs' (not the broken source 'azure')");
  // Round 395: the "Azure Global Administrator Role Assigned" rule was the last AAD-audit
  // rule still on the inert `source contains "azure-ad"` guard (source=azure-ad is a
  // sign-in-only token; the role-add event goes through parseAzureLog → source=resourceId).
  // Re-gated on the same runtime-proven `category contains "AuditLogs"` discriminator.
  ok(/name: "Azure Global Administrator Role Assigned"[\s\S]{0,900}field: "category", operator: "contains", value: "AuditLogs" \}/.test(ob),
    "outOfBoxRules.ts: Global-Admin-role-assigned rule must gate on category 'AuditLogs' (not the inert source 'azure-ad')");
}

// ── 580. proctree/credguard Windows pollers use oldest-first XML (no burst data-loss) (Round 342) ──
{
  // The two sibling Windows event pollers used /f:text /rd:true /c:40 and advanced
  // the cursor to wall-clock now(): a burst larger than the cap returned only the
  // NEWEST /c and the cursor jumped past the rest, PERMANENTLY dropping the oldest
  // (start-of-attack) events. Mirror the Round 327 startWindowsEventWatcher fix:
  // /rd:false oldest-first so the cap drains across polls, + /f:xml for the UTC
  // SystemTime cursor, advancing to the newest event ACTUALLY returned.
  for (const f of ["agent/exsiem-proctree.js", "agent/exsiem-credguard.js"]) {
    const s = stripComments(read(f));
    ok(/\/f:xml \/rd:false \/c:200/.test(s),
      `${f}: Windows poll must request /f:xml /rd:false (oldest-first) so a burst > /c drains across polls`);
    ok(!/\/f:text \/rd:true/.test(s),
      `${f}: Windows poll must not use the data-losing /f:text /rd:true form`);
    ok(/@SystemTime > '\$\{cursor\}'/.test(s),
      `${f}: Windows poll must filter strict > on the per-channel cursor`);
    ok(/if \(maxSystemTime\) winCursors\.set\(scanKey, maxSystemTime\)/.test(s),
      `${f}: cursor must advance to the newest event actually returned, per channel (not wall-clock now())`);
    ok(!/lastWinEventTime = new Date\(now\(\)\)\.toISOString\(\);\s*$/m.test(s),
      `${f}: cursor must not blanket-advance to wall-clock now() after scanning`);
  }
}

// ── 581. proctree/credguard event parsers accept wevtutil /f:xml <Data Name> fields (Round 342) ──
{
  // Switching the pollers to /f:xml means the field extractors must read
  // `<Data Name='X'>v</Data>` (and unescape XML entities) — not only the legacy
  // `Label : v` text render — or every parsed field would come back null and the
  // events would be silently dropped despite being fetched.
  const pt = stripComments(read("agent/exsiem-proctree.js"));
  ok(/<Data Name=/.test(pt) && /function unescapeXml/.test(pt),
    "exsiem-proctree.js: parsers must extract XML <Data Name> fields and unescape entities");
  const cg = stripComments(read("agent/exsiem-credguard.js"));
  ok(/<Data Name=/.test(cg) && /function unescapeXml/.test(cg),
    "exsiem-credguard.js: makeFieldGetter must extract XML <Data Name> fields and unescape entities");
  // The 4656/4663 handle-access parser must COMBINE the readable AccessList and the
  // hex AccessMask (not `||`-shortcircuit) so the VM_READ hex reaches the danger check
  // under /f:xml, where AccessList renders as opaque %%NNNN codes.
  ok(/field\("Access Mask", "AccessMask"\)/.test(cg) && /\.filter\(Boolean\)\.join\(" "\)/.test(cg),
    "exsiem-credguard.js: parseLsassHandleAccess must combine AccessList + hex AccessMask for the read-access check");
}

// ── 582. ExQL `tail N | head M` selects the oldest-N region, not the newest N (Round 343) ──
{
  // A `tail`-before-`head` chain must engage the oldest-first fetch (tailOnlyPlain).
  // Previously tailOnlyPlain was disabled whenever ANY head pipe existed, so
  // `tail N | head M` fell to the display path — which caps the DB fetch at the
  // tail's N *newest* rows and returned the M globally-newest rows instead of the
  // newest-M of the oldest-N region. Only a head BEFORE the tail may force the
  // display path. Verified end-to-end against live Postgres (100 rows):
  // `tail 20 | head 5` → the newest 5 of the oldest 20 (not the 5 globally-newest).
  const eng = stripComments(read("server/exqlEngine.ts"));
  ok(/const firstTailIdx = parsed\.pipes\.findIndex\(p => p\.type === "tail"\)/.test(eng),
    "exqlEngine.ts: tail-selection must key off the first tail pipe index");
  ok(/const headBeforeTail = firstTailIdx >= 0 &&/.test(eng) &&
     /p\.type === "head" && i < firstTailIdx/.test(eng),
    "exqlEngine.ts: only a head BEFORE the tail may force the display-order path");
  ok(/tailOnlyPlain = !needsPool && !aggPipe && !skipDbAgg\s*&&\s*firstTailIdx >= 0\s*&&\s*!headBeforeTail/.test(eng),
    "exqlEngine.ts: tailOnlyPlain must allow a tail followed by head (tail N | head M)");
  // The oldest-first fetch must be reversed to display order BEFORE the head/tail
  // loop, so `tail N | head M` head-selects within the correct (display) order.
  // Since 2.569.0 the pipe loop lives AFTER the tier-merge fan-out (applying it
  // before let the merge's slice-to-N override the chain — `tail 50 | head 10`
  // returned up to 50 rows), so assert ordering by position, not adjacency:
  // reverse < all tier merges < the single head/tail application loop.
  {
    const revIdx = eng.indexOf("if (tailOnlyPlain && !(sortPipe && !sortFieldIsDB && rawSortField)) rows.reverse();");
    const loopRe = /for \(const pipe of parsed\.pipes\) \{\s*if \(pipe\.type === "head"\)/g;
    const loops = [...eng.matchAll(loopRe)].map(m => m.index ?? -1);
    const lastMergeIdx = eng.lastIndexOf("sliceTierSelection(sortMergedTierRows(");
    ok(revIdx >= 0 && loops.length === 1,
      "exqlEngine.ts: exactly one head/tail application loop (no premature pre-merge copy)");
    ok(loops.length === 1 && revIdx < loops[0] && lastMergeIdx < loops[0],
      "exqlEngine.ts: tailOnlyPlain reverse and all tier merges must precede the head/tail application loop");
  }
}

// ── 583. parseDuo severity-maps Duo v2 lowercase result (failure/denied/fraud → warn) (Round 344) ──
{
  // Duo Admin API v2 emits `result` LOWERCASE (success/failure/denied/fraud/error),
  // as the sibling v2 poller in edrCollectors.ts already normalizes. parseDuo used
  // an uppercase compare ("FAILURE"/"FRAUD") that never matched real v2 input AND
  // omitted `denied`, so failed/denied/fraudulent MFA auths were tagged `info` like a
  // routine success — below the `warn` floor MFA-fraud / auth-failure detection keys
  // on. Must lowercase-fold and include denied/failure/fraud. Runtime-proven via
  // parseLogLine (12/12): lowercase fraud/failure/denied → warn, success/error → info.
  const lp = stripComments(read("server/logParsers.ts"));
  ok(/const resultLc = String\(obj\.result \|\| ""\)\.toLowerCase\(\);/.test(lp) &&
     /resultLc === "failure" \|\| resultLc === "fraud" \|\| resultLc === "denied" \? "warn" : "info"/.test(lp),
    "logParsers.ts: parseDuo must lowercase-fold Duo v2 result and warn on failure/denied/fraud");
}

// ── 584. Telegram MarkdownV2 escaper includes the backslash (no silent alert-delivery loss) (Round 345) ──
{
  // Telegram MarkdownV2 uses `\` as the escape char, so it must itself be escaped;
  // the old class omitted it, so a `\<reserved>` sequence (Windows paths / service
  // accounts, embedded from the ingested log line) produced an unbalanced entity →
  // HTTP 400 → the security alert was silently never delivered. Runtime-proven
  // (via the escape-pairing validator, 18/18): every escaped Windows-path input is
  // valid MarkdownV2, and the pre-fix class fails the same cases.
  const is = stripComments(read("server/integrationService.ts"));
  ok(/function escapeMarkdown\(text: string\): string \{[\s\S]*?text\.replace\(\/\[\\\\_\*\[\\\]/.test(is),
    "integrationService.ts: escapeMarkdown class must include the backslash (MarkdownV2 escape char)");
}

// ── 585. users-list cache invalidation sweeps the paged buckets (no stale admin directory) (Round 345) ──
{
  // The users list is cached under `users:${tenant}:${limit}:${offset}` but was
  // invalidated with exact-key delete('query', `users:${tenant}`) — which never
  // matched a real key — so the admin directory served stale rows for the full
  // 5-min TTL after any user add/remove/role-change. All mutation sites must use
  // deletePattern('^users:'). Runtime-proven against the real CacheService.
  const rt = stripComments(read("server/routes.ts"));
  ok(!/getInstance\(\)\.delete\('query', `users:/.test(rt),
    "routes.ts: no exact-key users-list cache delete (never matches the paged key)");
  ok((rt.match(/deletePattern\('query', '\^users:'\)/g) || []).length >= 3,
    "routes.ts: user mutations must invalidate the users-list cache via deletePattern('^users:')");
}

// ── 586. AI output JSON extraction skips leading bracketed prose (no false-invalid) (Round 347) ──
{
  // extractJsonString took the FIRST `[`/`{` and paired it with the LAST matching
  // closer, so a model reply prefixed with a bracketed citation — e.g.
  // `Mapped to [T1059]: {…}` — captured `[ … ]` through a `]` inside the real
  // object, JSON.parse threw, and a valid reply was rejected → needless
  // escalation + schema retry (and, if the model keeps citing brackets, ultimately
  // failed validation of good output). The extractor must scan each opener and
  // return the first STRING-AWARE balanced span that actually parses. Runtime-proven
  // via validateOutput (10/10): `[T1059] … {json}` now validates; the pre-fix code
  // rejected it; a bracket-only reply with no JSON stays invalid (no false-accept).
  const av = stripComments(read("server/aiOutputValidator.ts"));
  ok(/try \{ JSON\.parse\(candidate\); return candidate; \} catch/.test(av),
    "aiOutputValidator.ts: extractJsonString must return the first opener whose balanced span parses as JSON");
  ok(/if \(c === '"'\) \{ inStr = true; continue; \}/.test(av),
    "aiOutputValidator.ts: extractJsonString balanced scan must be string-aware (skip brackets inside strings)");
}

// ── 587. threat-map SSE registers teardown before the awaited first frame (no slot-leak DoS) (Round 347/348) ──
{
  // GET /api/stream/threat-map incremented the per-tenant slot counter, then ran
  // an AWAITED first frame (GROUP BY + up to 100 reputation lookups, seconds) and
  // only registered the close/error cleanup handlers AFTER it. A disconnect during
  // that await fired before any listener existed (EventEmitter doesn't buffer
  // 'close'), so the slot leaked permanently — after THREAT_MAP_MAX_SSE such leaks
  // every threat-map stream for the tenant 429s until restart (trivially
  // weaponizable: N connect-then-abort requests). Handlers must attach BEFORE the
  // await, and the interval must not start if cleanup already ran. Runtime-proven
  // (6/6): the fixed ordering releases the slot on mid-await disconnect; the old
  // ordering leaks all 50 slots.
  // Raw read (not stripComments): the ordering being asserted is code-only, and
  // stripComments collapses this span of routes.ts.
  const rt = read("server/routes.ts");
  const s = rt.indexOf('"/api/stream/threat-map"');
  const slice = rt.slice(s, rt.indexOf("authUserHandler", s)); // code anchor after the route
  const attachIdx = slice.indexOf('req.on("close", cleanup)');
  const awaitIdx = slice.indexOf("await sendEvents()");
  ok(attachIdx > 0 && awaitIdx > 0 && attachIdx < awaitIdx,
    "routes.ts: threat-map SSE must register close/error cleanup BEFORE the awaited first frame");
  // The interval callback is now `tick` (wraps sendEvents + a periodic session
  // revalidation so a revoked/deactivated user's stream stops); the !cleaned guard —
  // the property this invariant protects — is unchanged.
  ok(/if \(!cleaned\) interval = setInterval\(tick, 3000\)/.test(slice),
    "routes.ts: threat-map SSE interval must not start if the client already disconnected");
}

// ── 588. Go parsePaloAltoCSV level/category matches Node parsePaloAlto (THREAT → error/threat) (Round 348) ──
{
  // The Go firehose and the TS pipeline can each ingest the SAME raw PAN-OS line;
  // Go mapped THREAT → warn/firewall while Node maps THREAT → error/threat, so a
  // detected vulnerability/malware event under-alerted on any level-keyed
  // retention/alert gate whenever the Go lane parsed it. Go-tested
  // (TestPaloAltoThreatLevelParity) + verified against Node source.
  const vg = read("go-processor/internal/parser/vendors.go");
  ok(/if f\[3\] == "THREAT" \{\s*level = "error"\s*category = "threat"/.test(stripComments(vg)),
    "vendors.go: parsePaloAltoCSV must map THREAT → level error / category threat (Node parity)");
}

// ── 589. Offense resolvedAt preserved across resolved→closed (no MTTR inflation) (Round 349) ──
{
  // MTTR = resolvedAt − createdAt measures time to *resolve*. Both status write
  // paths stamped resolvedAt = now() for BOTH the resolved AND closed
  // transitions, so closing an already-resolved offense hours later overwrote the
  // original resolution time and inflated the MTTR sample (resolved@10:30 then
  // closed@14:00 read as 240min instead of 30min). The first resolution must be
  // preserved: single-item PATCH stamps `existingOffense.resolvedAt ?? new Date()`;
  // the bulk path uses `COALESCE(resolved_at, now())` per row. Runtime-proven
  // against live Postgres (7/7).
  const rt = stripComments(read("server/routes.ts"));
  ok(/updateData\.resolvedAt = existingOffense\.resolvedAt \?\? new Date\(\)/.test(rt),
    "routes.ts: single-item resolve/close must preserve an existing resolvedAt (first resolution)");
  const soc = stripComments(read("server/routes/socOperations.ts"));
  ok(/updates\.resolvedAt =[\s\S]{0,120}COALESCE\(\$\{offenses\.resolvedAt\}, now\(\)\)/.test(soc),
    "socOperations.ts: bulk resolve/close must COALESCE(resolved_at, now()) to preserve the first resolution");
}

// ── 590. Bulk log/report exports emit a DATA_EXPORT audit event (Round 350) ──
{
  // GET /api/logs/export (up to 10k raw security logs) and GET /api/reports/:id/
  // download (materialized tenant offenses/alerts/logs/IOCs) are bulk data-egress
  // points, but — unlike every sibling export (forensic bundle, IOC export,
  // offense-evidence export) — they emitted NO DATA_EXPORT audit event, so a full
  // log/report pull left no queryable accountability record. Both must audit.
  // Runtime-proven: both events persist to security_audit_events as `data_export`.
  const rt = stripComments(read("server/routes.ts"));
  ok(/auditLog\(SecurityEvents\.DATA_EXPORT, \{\s*export: "logs_export"/.test(rt),
    "routes.ts: /api/logs/export must emit a DATA_EXPORT audit event");
  ok(/export: "report_download"/.test(rt) &&
     /auditLog\(SecurityEvents\.DATA_EXPORT, \{[\s\S]{0,120}export: "report_download"/.test(rt),
    "routes.ts: /api/reports/:id/download must emit a DATA_EXPORT audit event");
}

// ── 591. Splunk EDR poller severity map is case-insensitive + covers CIM high/medium (Round 351) ──
{
  // Splunk's CIM `severity` field is LOWERCASE (critical/high/medium/low/
  // informational). pollSplunk compared it exact-uppercase (== "ERROR"/"CRITICAL"/…)
  // and never mapped high/medium, so the ENTIRE CIM vocabulary — incl. critical/high
  // — collapsed to "info", persisting a critical Splunk notable to the LOW lane (EDR
  // poller levels are authoritative, no downstream normalizeLevel). Must be
  // case-insensitive and include the CIM tiers, like the sibling Elastic poller.
  // Runtime-proven (15/15): critical/high→error, medium→warn, low/informational→info.
  const edr = stripComments(read("server/edrCollectors.ts"));
  const si = edr.indexOf('source:    "splunk"');
  const region = edr.slice(Math.max(0, si - 900), si);
  ok(/\/crit\|high\|error\|fatal\|emerg\|alert\/i\.test\(rawLevel\)/.test(region),
    "edrCollectors.ts: Splunk poller must map critical/high (CIM) case-insensitively to error");
  ok(/\/warn\|medium\/i\.test\(rawLevel\)/.test(region),
    "edrCollectors.ts: Splunk poller must map medium/warn (CIM) case-insensitively to warn");
  ok(!/rawLevel === "CRITICAL"/.test(region),
    "edrCollectors.ts: Splunk poller must not use the case-sensitive uppercase-exact severity compare");
}

// ── 592. ExQL eventstats/streamstats route every fn through computeStatValue (Round 352) ──
{
  // eventstats and streamstats each carried their OWN inline switch that implemented
  // only sum/avg/min/max and fell through `default` to the group/running ROW COUNT —
  // so dc/median/stddev/variance/pN/values/list/mode silently returned a count (a
  // median masquerading as a count), the exact class the maintainers already fixed
  // everywhere else (multistats, in-memory single-stats, deferred-ioclookup) by
  // routing through the shared computeStatValue. Both inline switches also collected
  // only NUMERIC values, so `dc(sourceIp)` over a string field returned the row count
  // too. Both must route through computeStatValue over RAW field values.
  // Runtime-proven vs live Postgres: eventstats/streamstats dc(destination_ip)=5,
  // median(threat_score)=30, stddev=14.1421 (pre-fix all returned the row count 5).
  const eng = stripComments(read("server/exqlEngine.ts"));
  const esIdx = eng.indexOf('"eventstats" && !preAppliedPipes.has(pipe)');
  const esRegion = eng.slice(esIdx, esIdx + 900);
  ok(/computeStatValue\(fn \|\| "count", vals\)/.test(esRegion),
    "exqlEngine.ts: eventstats must route through computeStatValue (not an inline sum/avg/min/max-only switch)");
  ok(!/case "sum":\s+stat = vals\.reduce/.test(esRegion),
    "exqlEngine.ts: eventstats must not carry the old inline switch that fell through to the group row count");
  // streamstats now delegates to the INCREMENTAL computeStreamStats (Round: ReDoS/DoS
  // hardening) — the old code re-ran computeStatValue over the growing per-group window
  // every row (O(n²)/O(n² log n), an authenticated event-loop-stall DoS). The real
  // statistic per fn must still be computed (no count-masquerade); computeStreamStats
  // keeps O(1) exact accumulators for the cumulative fns and a bounded sorted/raw window
  // for median/pN/values/list.
  const ssIdx = eng.indexOf('(pipe.type as string) === "streamstats"');
  const ssRegion = eng.slice(ssIdx, ssIdx + 400);
  ok(/result = computeStreamStats\(result, \{ fn, fnField, as: asName, byField \}\)/.test(ssRegion),
    "exqlEngine.ts: streamstats must delegate to the incremental computeStreamStats (not an O(n²) per-row rescan)");
  ok(!/const running = new Map<string, any\[\]>\(\)/.test(ssRegion),
    "exqlEngine.ts: streamstats must not carry the old per-row growing-window rescan loop");
  const csIdx = eng.indexOf('export function computeStreamStats');
  const csRegion = eng.slice(csIdx, csIdx + 3200);
  ok(/case "dc": case "distinct": v = a\.distinct\.size/.test(csRegion)
    && /case "stddev": case "std":/.test(csRegion)
    && /case "values": case "list": v = computeStatValue\(fn, a\.rawWindow\)/.test(csRegion)
    && /percentileCont\(a\.sortedNums, pFrac\)/.test(csRegion),
    "exqlEngine.ts: computeStreamStats computes the real statistic for dc/stddev/values/list/median|pN (no fall-through to row count)");
}

// ── 593. false_positive offenses are treated as a terminal SLA state in the client (Round 352) ──
{
  // SLACountdown's terminal-state branch listed only resolved/closed, but
  // `false_positive` is ALSO terminal server-side (routes.ts treats
  // ["closed","false_positive"] as terminal). A dismissed offense (resolvedAt=null)
  // fell through to the live `now - createdAt` clock and rendered a spurious red
  // "SLA Breached" badge on an offense whose clock had already stopped. The terminal
  // branch must include false_positive so it renders "SLA Met" instead.
  const od = read("client/src/pages/offense-detail.tsx");
  ok(/offense\.status === "resolved" \|\| offense\.status === "closed" \|\| offense\.status === "false_positive"/.test(od),
    "offense-detail.tsx: SLACountdown terminal-state branch must include false_positive");
}

// ── 594. Go Suricata gate requires a corroborating field, not event_type alone (Round 353) ──
{
  // Go's parseJSON claimed ANY JSON with an `event_type` string as Suricata EVE,
  // but Duo/Box/Malwarebytes/PingFederate/JumpCloud also emit `event_type` — so
  // those vendor lines were mis-claimed source=suricata / category=ids / level=info
  // (parserUsed="suricata" ⇒ stored, not punted), and any filter/retention gate
  // keyed on source/category/level saw the wrong value. The Node reference
  // (parseSuricataEVE) already guards with `event_type AND (src_ip|dest_ip|alert|
  // proto|flow_id)`; the Go port dropped the second condition. Go must mirror it.
  // Proven: a Duo auth-denied JSON no longer claims suricata; a real Suricata
  // alert/flow still does.
  const gp = read("go-processor/internal/parser/parser.go");
  ok(/func suricataCorroborated\(obj map\[string\]interface\{\}\) bool/.test(gp),
    "parser.go: must define suricataCorroborated mirroring the Node parseSuricataEVE guard");
  ok(/obj\["event_type"\]\.\(string\); ok && suricataCorroborated\(obj\)/.test(gp),
    "parser.go: Suricata gate must require event_type AND a corroborating field (not event_type alone)");
  ok(/obj\["flow_id"\]/.test(gp) && /obj\["proto"\]/.test(gp) && /obj\["alert"\]/.test(gp),
    "parser.go: suricataCorroborated must check the Suricata-specific fields (alert/proto/flow_id)");
}

// ── 595. normalizeLevel maps `very-high` to warn in BOTH Go and Node (Round 353) ──
{
  // `very-high` is the TOP CEF/ArcSight string severity. Go's normalizeLevel mapped
  // it → warn, but Node's normalizeLevel regex omitted it, so it fell through to the
  // default "info" — a Very-High CEF/LEEF line was `warn` in the Go firehose but
  // `info` in the Node lane (a top-severity collapse, the exact class Node's own
  // comment guards against). The two functions are meant to be in lockstep.
  // Runtime-proven: a "Very-High" CEF line now parses to level=warn (pre-fix info).
  const lp = read("server/logParsers.ts");
  ok(/\/\^\(warn\|warning\|notice\|notification\|high\|very-high\|7\|6\|5\|4\)\$\//.test(lp),
    "logParsers.ts: normalizeLevel warn-tier regex must include very-high (lockstep with Go)");
  const gp2 = read("go-processor/internal/parser/parser.go");
  // Go warn-case must include very-high AND notification (FortiOS/syslog sev-5) —
  // notification was `warn` in Node but fell through to `info` in the Go firehose, so
  // the same FortiGate line was leveled differently depending on which lane claimed it.
  ok(/case "warn", "warning", "notice", "notification", "high", "very-high":/.test(gp2),
    "parser.go: normalizeLevel must map very-high AND notification to warn (lockstep with Node)");
  // panic (Go/kernel/app fatal) must be error in BOTH — Go had it, Node didn't.
  ok(/case "error",[^:]*"panic":/.test(gp2) && /emerg\|emergency\|alert\|crit\|critical\|error\|err\|fatal\|panic\|/.test(lp),
    "normalizeLevel: panic must map to error in both Go and Node");
}

// ── 596. Anthropic fallback token estimate charges the full message array (Round 354) ──
{
  // When an Anthropic / Anthropic-compatible endpoint returns no `usage` object, the
  // per-tenant budget is charged an ESTIMATE. Both Anthropic branches (invokeOnce +
  // chatWithModel) estimated only `systemContent + output` — but the request sends
  // `system: systemContent` PLUS `messages: nonSystemMessages`, so the entire
  // user-message input (e.g. the full anomaly evidence JSON in a BLADE triage call)
  // was dropped from the tenant's budget. The OpenAI siblings in the same functions
  // correctly estimate over the full array (JSON.stringify(finalMessages/
  // lockedMessages)). Both Anthropic branches must too.
  // Logic-proven: for a 200-event evidence payload the pre-fix estimate was 23
  // tokens vs 8058 post-fix (~7118 user-evidence tokens previously dropped).
  const amp = stripComments(read("server/aiModelProvider.ts"));
  ok(!/used \|\| estimateTokens\(systemContent \?\? ''\) \+ estimateTokens\(content\)/.test(amp),
    "aiModelProvider.ts: no Anthropic fallback may estimate only systemContent (drops the user-message input)");
  ok(/used \|\| estimateTokens\(JSON\.stringify\(finalMessages\)\) \+ estimateTokens\(content\)/.test(amp),
    "aiModelProvider.ts: invokeOnce Anthropic fallback must estimate over the full finalMessages array");
  ok(/used \|\| estimateTokens\(JSON\.stringify\(lockedMessages\)\) \+ estimateTokens\(content\)/.test(amp),
    "aiModelProvider.ts: chatWithModel Anthropic fallback must estimate over the full lockedMessages array");
}

// ── 597. Bulk offense/alert close preserves the first resolvedAt (MTTR integrity) (Round 355) ──
{
  // The single-item PATCH (routes.ts) and the SOC bulk path (socOperations.ts) both
  // preserve an existing first-resolution timestamp on resolve/close via COALESCE —
  // but the two routes.ts bulk helpers (bulkUpdateOffenses / bulkUpdateAlerts) set
  // `resolvedAt: … ? new Date() : null`, OVERWRITING it. Their WHERE clauses admit
  // already-`resolved` rows, so a bulk-close of a resolved offense/alert after its
  // SLA window overwrote resolvedAt with now() — inflating every MTTR consumer that
  // reads `resolved_at − created_at` (ROI dashboard, reportGenerator,
  // executiveRiskRoutes for offenses; productionSiem avgResMin + per-severity
  // resCompliant for alerts, which do NOT key purely on `resolvedAt IS NOT NULL`).
  // Both bulk helpers must COALESCE to keep the first resolution.
  // Runtime-proven vs live Postgres: a resolved-at-10:30 offense bulk-closed at 14:00
  // keeps 10:30 (MTTR 30m) under COALESCE vs 14:00 (MTTR 240m) under the old now().
  const rt = stripLineComments(read("server/routes.ts"));
  ok(/resolvedAt: \(status === "resolved" \|\| status === "closed"\) \? sql`COALESCE\(\$\{offensesTable\.resolvedAt\}, now\(\)\)` : null/.test(rt),
    "routes.ts: bulkUpdateOffenses must COALESCE(resolvedAt, now()) on resolve/close (preserve first resolution)");
  ok(/resolvedAt: \(status === "resolved" \|\| status === "closed"\) \? sql`COALESCE\(\$\{alertsTable\.resolvedAt\}, now\(\)\)` : null/.test(rt),
    "routes.ts: bulkUpdateAlerts must COALESCE(resolvedAt, now()) on resolve/close (preserve first resolution)");
}

// ── 598. Snort fast.log timestamp is parsed as event time, not ingest time (Round 356) ──
{
  // parseSnort called extractTimestamp(line), which has no branch for Snort's yearless
  // `MM/DD-HH:MM:SS.ffffff` fast.log timestamp, so a directly-ingested alert fell
  // through to new Date() (ingest time), breaking time-ordering/correlation windows.
  // parseSnort must parse the leading fast.log timestamp locally (UTC, year inferred),
  // falling back to extractTimestamp. Runtime-proven: `07/20-10:15:30.123456` → event
  // time 2026-07-20T10:15:30.123Z (not ingest time).
  const lp = stripComments(read("server/logParsers.ts"));
  ok(/const fastTs = line\.match\(\/\^\(\\d\{2\}\)\\\/\(\\d\{2\}\)-/.test(lp),
    "logParsers.ts: parseSnort must parse the fast.log MM/DD-HH:MM:SS timestamp locally");
  ok(/timestamp = isNaN\(d\.getTime\(\)\) \? extractTimestamp\(line\) : d\.toISOString\(\)/.test(lp),
    "logParsers.ts: parseSnort fast.log timestamp must fall back to extractTimestamp on parse failure");
}

// ── 599. cloud_api word-severity map covers the full error-tier vocabulary (Round 357) ──
{
  // The cloud_api poller writes `level` authoritatively (no downstream re-normalize).
  // Its word-severity branch recognized only critical/high/error → error, so `fatal`
  // (log4j top level), `alert` (security webhooks), and the RFC5424 synonyms
  // err/crit/emerg/emergency all fell through to "info" — collapsing the HIGHEST
  // severity band to the LOW lane. The canonical normalizeLevel (autoLogNormalizer.ts)
  // maps ERROR/ERR/ALERT/EMERGENCY/EMERG/CRIT/CRITICAL/FATAL → error; the cloud_api
  // error branch must include the same synonyms (keeping the intentional cloud
  // `high` = error). Logic-proven: fatal/alert/emergency/emerg/err/crit → error
  // post-fix (pre-fix info); numeric + medium/warn mappings unchanged.
  const cap = read("server/cloudApiPoller.ts");
  ok(/\["critical", "high", "error", "err", "crit", "fatal", "alert", "emergency", "emerg"\]\.includes\(rawSeverity\) \? "error"/.test(cap),
    "cloudApiPoller.ts: cloud_api error-tier word map must include err/crit/fatal/alert/emergency/emerg (not just critical/high/error)");
}

// ── 600. ExQL user:/action: field shortcuts honor a NOT prefix (Round 358) ──
{
  // Every field shortcut (port/proto/sev/category/level) detects a leading NOT and
  // flips to a negated operator, but the user: and action: shortcuts had NO negation
  // check — they pushed a POSITIVE filter and the trailing NOT token was stripped
  // un-applied. So `NOT user:svc` returned ONLY svc's rows and `NOT action:allow`
  // returned ONLY the allowed traffic — a full inversion / detection-evasion gap.
  // Runtime-proven vs live Postgres: NOT user:alice → the bob rows (not alice);
  // NOT action:allow → the deny/block rows (not allow); positive forms unaffected.
  const eng = stripComments(read("server/exqlEngine.ts"));
  ok(/const userNegated = \/\\bNOT\\s\+user:\/i\.test\(baseSegment\)/.test(eng) &&
     /operator: userNegated \? "!=" : "="/.test(eng) &&
     /operator: userNegated \? "not_in" : "in"/.test(eng),
    "exqlEngine.ts: user: shortcut must flip to negated operators under a NOT prefix");
  ok(/const actionNegated = \/\\bNOT\\s\+action:\/i\.test\(baseSegment\)/.test(eng) &&
     /operator: actionNegated \? "!=" : "="/.test(eng) &&
     /operator: actionNegated \? "not_in" : "in"/.test(eng),
    "exqlEngine.ts: action: shortcut must flip to negated operators under a NOT prefix");
}

// ── 601. Go firewall parsers derive level from the explicit severity field — Node parity (Round 358→361) ──
{
  // SonicWall: level was hardcoded "info", ignoring the bare 0-7 `pri=` (Round 358).
  // FortiGate: Round 358 mirrored parseFortiGateSyslog (action+subtype keywords), but
  // the LIVE Node reference is parseFortinet (dispatched first for logid=/devname=
  // lines), which reads the explicit `level`/`severity`/`pri` field — so a
  // `level=alert` IPS hit was warn in Go but error in Node. Round 361 reads the
  // explicit severity (level→severity→pri, default "notice"), mirroring parseFortinet.
  // Both are Go↔Node level parity fixes, proven via go test.
  const v = read("go-processor/internal/parser/vendors.go");
  ok(/sev := kv\["level"\][\s\S]{0,200}sev = kv\["severity"\][\s\S]{0,120}sev = kv\["pri"\][\s\S]{0,120}level := normalizeLevel\(sev\)/.test(v),
    "vendors.go: FortiGate level must derive from the explicit level/severity/pri field (parseFortinet parity), not action keywords");
  ok(/if pr, err := strconv\.Atoi\(kv\["pri"\]\); err == nil \{\s*level = priToLevel\(pr\)/.test(v),
    "vendors.go: SonicWall level must derive from pri= via priToLevel (not hardcoded info)");
}

// ── 602. Sigma importer accepts keyword string-lists + single-selection `1 of` (Round 359) ──
{
  // Two representable Sigma rules were rejected on import (thrown into errors[], rule
  // never deployed — a detection-coverage loss). (a) A top-level list-valued
  // identifier of bare strings (`keywords: ['mimikatz','password dump']` /
  // `condition: keywords`) had its string elements filtered out (objects-only), so it
  // resolved to zero conditions and threw. (b) `1 of them` / `1 of sel` where only ONE
  // multi-condition selection matches is a plain AND, but combineOrBranches fell
  // through to the same-field-collapse guard and threw. Runtime-proven: the keyword
  // list imports as a message regex; the single-selection `1 of them` imports as the
  // two ANDed conditions (both threw pre-fix).
  const si = stripComments(read("server/sigmaImporter.ts"));
  ok(/if \(nonEmpty\.length === 1\) return nonEmpty\[0\];/.test(si),
    "sigmaImporter.ts: combineOrBranches must return a lone branch as-is (single-selection `1 of` = plain AND)");
  ok(/\[\{ field: 'message', operator: 'contains', value: String\(item\) \}\]/.test(si),
    "sigmaImporter.ts: a bare string list-item must become a message keyword condition (not be dropped)");
}

// ── 603. Honeypot PATCH re-runs the cross-tenant path guard on reactivation (Round 360) ──
{
  // assertHoneypotPathAvailable stops two tenants owning an active custom decoy on the
  // same global path (else honeypotDispatch attributes ALL hits to the lexicographically
  // -smallest tenantId — cross-tenant hit mis-attribution). The PATCH handler ran it
  // ONLY when `body.path` was present, so a PATCH {isActive:true} with no `path`
  // reactivated a decoy onto a path another tenant had since taken, bypassing the guard.
  // The guard must run whenever the honeypot will be active after the update, on the
  // effective (new-or-current) path. Runtime-proven: the guard throws
  // HONEYPOT_PATH_TAKEN on a reactivation colliding with another tenant's active decoy.
  const dr = stripComments(read("server/deceptionRoutes.ts"));
  ok(/const willBeActive = body\.isActive !== false;/.test(dr) &&
     /if \(body\.path !== undefined \|\| willBeActive\) \{\s*await assertHoneypotPathAvailable\(effectivePath, tenantId\);/.test(dr),
    "deceptionRoutes.ts: PATCH must re-run assertHoneypotPathAvailable whenever the honeypot will be active (reactivation), not only on path change");
}

// ── 604. Go CloudTrail/Windows/Meraki parsers derive level from event content — Node parity (Round 361) ──
{
  // CloudTrail: hardcoded level:"info" (a denied/failed AWS API call was info in Go vs
  // warn in Node) and gated on `eventSource` present-as-string (claimed non-AWS records
  // like Jira Cloud with eventSource:""). Windows eventIDToLevel omitted 4740 (account
  // lockout → error) and 4672 (privileges → warn). Meraki had no IDS branch (a
  // security_event/ids-alert was info/firewall vs warn/ids in Node). All Go↔Node level
  // parity fixes; proven via go test.
  const pg = read("go-processor/internal/parser/parser.go");
  ok(/obj\["eventName"\]\.\(string\); ok && name != "" && cloudTrailCorroborated\(obj\)/.test(pg),
    "parser.go: CloudTrail must require eventName + AWS corroboration (not eventSource present-as-string)");
  ok(/if errCode != "" \|\| cloudTrailConsoleLoginFailed\(obj\)\s*\{\s*level = "warn"/.test(pg),
    "parser.go: CloudTrail level must be warn on an errorCode / failed ConsoleLogin (Node parity)");
  // 4740 (lockout) → error and 4672 (privileges) → warn. R366 moved 4771 into the
  // error case and dropped 4688/4776 from warn, so match the current tiering.
  ok(/case "1102", "4649", "4740", "4771":/.test(pg) && /case "4625", "4648", "4672", "4720", "4728", "4732", "4756":/.test(pg),
    "parser.go: eventIDToLevel must map 4740→error (lockout) and 4672→warn (privileges)");
  const v = read("go-processor/internal/parser/vendors.go");
  ok(/strings\.Contains\(line, "ids-alerts"\) \|\| strings\.Contains\(line, "security_event"\) \|\| strings\.Contains\(line, "air_marshal"\)/.test(v) &&
     /p\.Category = "ids"\s*\n\s*p\.Level = "warn"/.test(v),
    "vendors.go: Meraki must set category=ids/level=warn on an IDS/security event (Node parity)");
}

// ── 605. proctree/credguard audit.log tailers hold an fd and drain the old inode on rotation (Round 363) ──
{
  // Both collectors tailed /var/log/audit.log by re-open-by-PATH each tick and reset
  // tailPos=0 on inode change — the R333 class, reintroduced. On auditd's default
  // rename-rotation (max_log_file_action=ROTATE) the un-read tail of the rotated-away
  // inode — including T1003 credential-dumping records (ptrace/process_vm_readv/etc-shadow
  // for credguard, exec records for proctree) — was silently dropped. Fix mirrors
  // exsiem-agent.js (R333): hold a tailFd across ticks, fstat the HELD fd, drain the held
  // inode (capped per tick), and switch to a rotated inode ONLY once tailPos >= heldSize.
  for (const f of ["agent/exsiem-proctree.js", "agent/exsiem-credguard.js"]) {
    const s = stripComments(read(f));
    ok(/let tailFd = null;/.test(s),
      `${f}: audit tailer must hold a persistent fd (tailFd) across ticks`);
    ok(/heldSize = deps\.fstatSync\(tailFd\)\.size/.test(s),
      `${f}: audit tailer must size the HELD inode via fstat(tailFd), not stat-by-path`);
    ok(/if \(tailPos >= heldSize\) \{[\s\S]{0,220}st\.ino !== tailIno[\s\S]{0,160}tailPos = 0;/.test(s),
      `${f}: audit tailer must switch to a rotated inode ONLY after the held inode is fully drained`);
    ok(/function closeTailFd\(\)/.test(s) && (s.match(/closeTailFd\(\);/g) || []).length >= 2,
      `${f}: audit tailer must define closeTailFd and call it (drain-guard + teardown, no fd leak)`);
  }
}

// ── 606. PATCH /api/integrations/:id MERGES the config jsonb, not full-replace (Round 364) ──
{
  // The API-key surface `/api/integrations/:id` PATCH did a blind `.set({ config })`,
  // full-replacing the jsonb column. A partial PATCH that omitted webhookUrl (masked
  // on read, but NOT in INTEGRATION_SECRET_KEYS so encryptConfigSecrets never restores
  // it) silently WIPED the stored delivery URL — the connector then failed all
  // notification delivery while still showing status:'active'. The sibling
  // productionSiem /api/siem/integrations PATCH was already fixed to merge; this one
  // was not. Fix: layer the encrypted incoming config over the existing config, and
  // restore a resubmitted masked webhookUrl/apiEndpoint sentinel before the SSRF check.
  const ir = stripComments(read("server/integrationRoutes.ts"));
  ok(/\{\s*\.\.\.existingCfg,\s*\.\.\.\(encryptConfigSecrets\(validation\.data\.config, existingCfg\) as any\)\s*\}/.test(ir),
    "integrationRoutes.ts: PATCH must merge incoming config over the stored config (no blind full-replace)");
  ok(/\(validation\.data\.config as any\)\.webhookUrl === ['“]?•{8}['”]?/.test(ir) &&
     /validation\.data\.apiEndpoint === ['“]?•{8}['”]?/.test(ir),
    "integrationRoutes.ts: PATCH must restore a resubmitted masked webhookUrl/apiEndpoint sentinel from the stored row");
}

// ── 607. ExQL/saved-search reads exposed over POST are read-scope governed, not write floor (Round 365) ──
{
  // ExQL log search (/api/logs/ai-search + the /api/logs/search, /api/log-search,
  // /api/siem/logs/search aliases that 307→it) and saved-search execution
  // (/api/saved-searches/:id/run) are READS whose query is in the POST body. The
  // API-key write floor governs every POST and these prefix-match the /api/logs
  // ingestion write rule (write:logs). So read:logs/read:search keys were DENIED
  // (their advertised purpose — search is POST-only — was dead) while a write:logs
  // ingest key was ALLOWED to read/exfiltrate every log via search (confused deputy).
  // Fix: keyAllowsWriteToPath recognizes these read-via-POST paths and authorizes
  // them against SEARCH read scopes (read:logs/read:search/manage:search), checked
  // BEFORE the write rules so the ingestion rule can't capture the search path.
  const ak = stripComments(read("server/apiKeyService.ts"));
  ok(/function isReadViaPostSearchPath\(/.test(ak) &&
     /\/api\/logs\/ai-search/.test(ak) &&
     /saved-searches\\\/\[\^\/\]\+\\\/run/.test(ak),
    "apiKeyService.ts: must recognize ExQL/saved-search reads exposed over POST (ai-search + /:id/run)");
  ok(/SEARCH_READ_SCOPES = new Set\(\["read:logs", "read:search", "manage:search"\]\)/.test(ak),
    "apiKeyService.ts: search reads must be authorized by read:logs/read:search/manage:search");
  // The carve-out must run inside keyAllowsWriteToPath before the WRITE_PATH_RULES loop.
  const body = ak.slice(ak.indexOf("export function keyAllowsWriteToPath"));
  ok(body.indexOf("isReadViaPostSearchPath(p)") !== -1 &&
     body.indexOf("isReadViaPostSearchPath(p)") < body.indexOf("for (const rule of WRITE_PATH_RULES)"),
    "apiKeyService.ts: the read-via-POST search carve-out must precede the write-path rules (else /api/logs captures the search path)");
}

// ── 608. Go Windows level (4771/4688/4776) + FortiGate/SonicWall category parity vs Node (Round 366) ──
{
  // Go actively mis-claimed level/category vs the Node reference on lines it claims
  // (parity CI checks only identity fields, so these were uncaught): (1) eventIDToLevel
  // had 4771 (Kerberos pre-auth failed → error, a brute-force indicator) in the warn
  // case (under-alert), and 4688 (new process — highest-volume event) + 4776 (DC NTLM
  // validation) in warn but Node maps both to info (over-alert); (2) parseFortiGateKV
  // hardcoded category "firewall" vs Node FORTINET_CATEGORIES[subtype||type] (ips→ids,
  // virus→malware, …); (3) parseSonicWallKV hardcoded "firewall" vs Node's id=sslvpn→vpn.
  const pg = read("go-processor/internal/parser/parser.go");
  ok(/case "1102", "4649", "4740", "4771":\s*\n\s*return "error"/.test(pg),
    "parser.go: eventIDToLevel must map 4771 (Kerberos pre-auth failed) to error (Node parity)");
  ok(!/"4688"/.test(pg.slice(pg.indexOf("func eventIDToLevel"), pg.indexOf("func eventIDToLevel") + 700)) &&
     !/"4776"/.test(pg.slice(pg.indexOf("func eventIDToLevel"), pg.indexOf("func eventIDToLevel") + 700)),
    "parser.go: eventIDToLevel must NOT warn-tier 4688/4776 (Node maps both to info)");
  const vg = read("go-processor/internal/parser/vendors.go");
  ok(/fortinetCategories = map\[string\]string\{/.test(vg) &&
     /"ips": "ids"/.test(vg) && /"virus": "malware"/.test(vg) &&
     /fortinetCategories\[strings\.ToLower\(kv\["subtype"\]\)\]/.test(vg),
    "vendors.go: FortiGate category must derive from FORTINET_CATEGORIES[subtype||type] (Node parity)");
  ok(/if kv\["id"\] == "sslvpn" \{\s*\n\s*category = "vpn"/.test(vg),
    "vendors.go: SonicWall category must be vpn for id=sslvpn (Node parity)");
}

// ── 609. Honey-token PATCH trims tokenValue so the tripped canary confirms (Round 367) ──
{
  // createHoneypot trims tokenValue at write time because the scanner cache trims
  // (refreshHoneyTokenCache) but checkHoneyToken confirms with an EXACT DB match — so a
  // value stored with surrounding whitespace is scanned in its trimmed form yet never
  // confirms: a tripped canary that silently fires no alert. The PATCH route bypassed
  // createHoneypot and wrote body.tokenValue verbatim (schema is z.string(), no trim),
  // reintroducing that hazard on update. The handler must trim tokenValue before .set().
  const dr = stripComments(read("server/deceptionRoutes.ts"));
  ok(/if \(typeof body\.tokenValue === "string"\) body\.tokenValue = body\.tokenValue\.trim\(\);/.test(dr),
    "deceptionRoutes.ts: PATCH must trim tokenValue (mirror createHoneypot) so the scanned/confirmed values agree");
}

// ── 610. SOAR wait-step timeout is floored for EVERY wait step so an IR pause can elapse (Round 368) ──
{
  // A `wait` step's duration is an intentional pause. The step-timeout floor
  // (stepTimeoutMs = max(stepTimeoutMs, waitMs + margin)) let it elapse, but it was
  // gated on `!step.timeoutSeconds` — and the seeder writes `timeoutSeconds ||
  // 300` for steps that omit it, so the shipped Malware/Ransomware IR wait steps
  // (durationSeconds 900/600, no timeoutSeconds) got timeoutSeconds=300 = MAX_WAIT_MS/1000.
  // The wait (capped to 300s) and the 300s step-timeout then race; the timeout,
  // armed first, wins → the intentional pause is recorded as a FAILED step and the
  // run as completed_with_errors. Fix: apply the floor to every wait step (Math.max
  // still respects a larger explicit timeout; the wait is bounded by MAX_WAIT_MS).
  const se = stripComments(read("server/soarEngine.ts"));
  ok(/if \(step\.actionType === "wait"\) \{/.test(se) &&
     !/step\.actionType === "wait" && !step\.timeoutSeconds/.test(se),
    "soarEngine.ts: the wait-step timeout floor must apply to EVERY wait step (not only those lacking an explicit timeout)");
  ok(/stepTimeoutMs = Math\.max\(stepTimeoutMs, waitMs \+ 5_000\)/.test(se),
    "soarEngine.ts: a wait step's timeout must be floored at its (capped) duration + margin so the pause can elapse");
}

// ── 611. Go auditd/Cisco/web-log category+level+source parity vs Node (Round 370) ──
{
  // Three more Go firehose parsers actively mis-claimed category/level/source vs the
  // Node reference on lines they claim (parity CI checks only identity fields):
  // (1) parseAuditd hardcoded category "audit" + inferred level from the body → auth/
  // exec records filed as generic "audit" and AVC/USER_ERR downgraded to info;
  // (2) parseCiscoIOS left category "network" and only flipped to firewall on a keyword
  // → SEC/AAA auth, BGP/OSPF routing, LINK link-state all "network", and Built/permit
  // over-claimed as firewall; (3) parseWebLog emitted source "web"/category "web" for
  // every line → 401/403 auth failures not category "authentication", source ≠ webserver.
  const pg = read("go-processor/internal/parser/parser.go");
  ok(/reAuditAuthType = regexp\.MustCompile\(`USER_AUTH\|USER_LOGIN\|USER_ACCT\|CRED_ACQ\|USER_ERR`\)/.test(pg) &&
     /reAuditWarnType = regexp\.MustCompile\(`USER_ERR\|ANOM\|AVC\|SELINUX_ERR`\)/.test(pg) &&
     /category = "authentication"[\s\S]{0,120}category = "process"/.test(pg),
    "parser.go: parseAuditd must derive category/level from the record type (Node parity)");
  ok(/if status == 401 \|\| status == 403 \{\s*\n\s*category = "authentication"/.test(pg) &&
     /Source:     "webserver"/.test(pg),
    "parser.go: parseWebLog must set category=authentication for 401/403 and source=webserver (Node parity)");
  const vg = read("go-processor/internal/parser/vendors.go");
  ok(/reCiscoAuthFac  = regexp\.MustCompile\(`\^\(SEC\|AAA\|AUTH\|LOGIN\|SSH\)`\)/.test(vg) &&
     /reCiscoRouteFac = regexp\.MustCompile\(`\^\(BGP\|OSPF\|EIGRP\|ISIS\|RIP\)`\)/.test(vg) &&
     /case reCiscoRouteFac\.MatchString\(facUp\):\s*\n\s*category = "routing"/.test(vg),
    "vendors.go: parseCiscoIOS must derive category from facility/mnemonic family (auth/routing/network_link) — Node parity");
}

// ── 612. Single-alert PATCH stamps resolvedAt on close (COALESCE-preserving) for MTTR (Round 371) ──
{
  // The single-alert PATCH (productionSiem.ts) stamped resolvedAt only on
  // status='resolved' and set closedAt (not resolvedAt) on 'closed'. Since the alert
  // SLA/MTTR aggregation computes avgResMin + per-severity resolve-compliance from
  // resolvedAt − createdAt, a direct new→closed transition left resolvedAt NULL,
  // dropping the alert from MTTR and — past its window — counting it as an SLA breach
  // despite being closed on time. The bulk path (bulkUpdateAlerts) already
  // COALESCE-stamps on close; the single path must too (`existingAlert.resolvedAt ??
  // new Date()`), while a reopen still clears it.
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  ok(/if \(validation\.data\.status === 'resolved' \|\| validation\.data\.status === 'closed'\) \{\s*\n\s*updateData\.resolvedAt = existingAlert\.resolvedAt \?\? new Date\(\);/.test(ps),
    "productionSiem.ts: single-alert PATCH must stamp resolvedAt on resolve OR close, preserving the first resolution (COALESCE)");
}

// ── 613. Slack notification channels deliver (webhook key) and their webhook is masked (Round 372) ──
{
  // The notifications UI Slack form writes the webhook under config.slackWebhook, but
  // every server sender read only config.webhookUrl → a UI-created Slack channel
  // resolved to undefined and silently delivered NOTHING (HIGH), and maskChannelSecrets
  // masked webhookUrl but not slackWebhook, so GET /api/notification-channels
  // (isAuthenticated, not admin) leaked the Slack webhook — a bearer credential — in
  // cleartext (MED). Both senders must accept config.slackWebhook, and it must be masked.
  const rt = stripComments(read("server/realtimePipeline.ts"));
  ok(/sendSlackNotification\(config\.webhookUrl \|\| config\.slackWebhook \|\|/.test(rt),
    "realtimePipeline.ts: the slack sender must accept the UI's config.slackWebhook key (else UI Slack channels never deliver)");
  const rr = stripComments(read("server/routes.ts"));
  ok(/sendSlackNotification\(config\.webhookUrl \|\| config\.slackWebhook \|\|/.test(rr),
    "routes.ts: the Slack test-send must accept config.slackWebhook");
  ok(/const SENSITIVE = \[[^\]]*"slackWebhook"[^\]]*\]/.test(rr),
    "routes.ts: maskChannelSecrets must mask slackWebhook (a bearer credential leaked in cleartext on GET)");
}

// ── 614. Secure-backup create/delete emit a DATA_EXPORT audit event (Round 373) ──
{
  // The secure-backup routes write the tenant's ENTIRE dataset — incl. encrypted
  // credential material (users.passwordHash/mfaSecret, apiKeys.keyHash,
  // integrationConnectors.config) — to disk, but emitted NO queryable audit event,
  // unlike every sibling egress path (plain backup, forensic bundle, IOC/offense
  // export). An admin could repeatedly dump the whole tenant with only a winston line
  // (not the audit trail). Both routes must emit SecurityEvents.DATA_EXPORT (a durable
  // event → security_audit_events), mirroring backupRoutes.ts.
  const so = stripComments(read("server/routes/socOperations.ts"));
  ok(/auditLog\(SecurityEvents\.DATA_EXPORT, \{ action: "secure_backup_created"/.test(so),
    "socOperations.ts: secure-backup create must emit a DATA_EXPORT audit event (full-tenant snapshot egress)");
  ok(/auditLog\(SecurityEvents\.DATA_EXPORT, \{ action: "secure_backup_deleted"/.test(so),
    "socOperations.ts: secure-backup delete must emit a DATA_EXPORT audit event (chain-of-custody)");
}

// ── 615. OTLP metrics receiver flattens every data-point kind, labels/source intact (OTLP feature) ──
{
  // Elastic-Agent-style OTLP receiver expansion beyond logs. A Sum/Gauge must carry
  // its numeric value into the message and rawPayload.value; a Histogram/Summary must
  // carry count(+sum); source resolves from resource service.name; sourceIp/user pull
  // from resource+data-point attributes; aggregationTemporality/isMonotonic must be
  // preserved (else a running total is misread as a rate). If any of this regresses,
  // security-relevant counters land mislabeled or valueless.
  const m = otlpMetricsToEntries({ resourceMetrics: [{
    resource: { attributes: [
      { key: "service.name", value: { stringValue: "auth-svc" } },
      { key: "client.address", value: { stringValue: "10.1.2.3" } } ] },
    scopeMetrics: [{ scope: { name: "authn" }, metrics: [
      { name: "auth.failures", unit: "1", sum: { isMonotonic: true, aggregationTemporality: 2,
        dataPoints: [{ timeUnixNano: "1700000000000000000", asInt: "42",
          attributes: [{ key: "user.name", value: { stringValue: "bob" } }] }] } },
      { name: "http.duration", unit: "ms", histogram: { dataPoints: [
        { timeUnixNano: "1700000000000000000", count: "7", sum: 1234.5 }] } } ] }] }] });
  ok(m.length === 2 && m[0].message === "auth.failures = 42 1" && m[0].rawPayload.value === 42 &&
     m[0].source === "auth-svc" && m[0].sourceIp === "10.1.2.3" && m[0].user === "bob" &&
     m[0].rawPayload.isMonotonic === true && m[0].rawPayload.aggregationTemporality === 2,
    "otlpIngest: OTLP metrics Sum must carry value/labels/source and preserve monotonic+temporality");
  ok(m[1].message === "http.duration count=7 sum=1234.5 ms" && m[1].rawPayload.metricType === "histogram",
    "otlpIngest: OTLP metrics Histogram must summarize count(+sum) in the message");
  ok(countOtlpMetricDataPoints({ resourceMetrics: 5 }) === 0 && otlpMetricsToEntries({}).length === 0,
    "otlpIngest: OTLP metrics counters/flatteners must guard non-array shapes (clean 400, not 500)");
}

// ── 616. OTLP traces receiver: ERROR span → level=error, BigInt-precise duration (OTLP feature) ──
{
  // Each span becomes one entry. A status.code=2 (ERROR) — or the proto-JSON enum-name
  // form — must surface as level=error so failed calls light up like a log line, and
  // traceId/spanId/parentSpanId/kind must be preserved for causality stitching. Span
  // duration MUST be computed with BigInt: nanosecond epochs exceed 2^53, so a Number
  // subtraction rounds a 250 ms span down to 249 ms (a real bug caught pre-ship).
  const t = otlpTracesToEntries({ resourceSpans: [{
    resource: { attributes: [{ key: "service.name", value: { stringValue: "cart" } }] },
    scopeSpans: [{ scope: { name: "http" }, spans: [
      { traceId: "abc", spanId: "s1", parentSpanId: "p0", name: "POST /checkout", kind: 2,
        startTimeUnixNano: "1700000000000000000", endTimeUnixNano: "1700000000250000000",
        status: { code: 2, message: "declined" },
        attributes: [{ key: "enduser.id", value: { stringValue: "u-77" } }] }] }] }] });
  ok(t.length === 1 && t[0].level === "error" && t[0].message === "POST /checkout [ERROR] — declined" &&
     t[0].rawPayload.traceId === "abc" && t[0].rawPayload.parentSpanId === "p0" &&
     t[0].rawPayload.kind === "server" && t[0].user === "u-77",
    "otlpIngest: OTLP ERROR span must map to level=error and preserve trace/span identity");
  ok(t[0].rawPayload.durationMs === 250,
    "otlpIngest: OTLP span duration must be BigInt-precise (Number subtraction rounds ns epochs → 249 ms)");
  const en = otlpTracesToEntries({ resourceSpans: [{ scopeSpans: [{ spans: [
    { name: "x", kind: "SPAN_KIND_SERVER", status: { code: "STATUS_CODE_ERROR" } }] }] }] });
  ok(en[0].rawPayload.kind === "server" && en[0].level === "error" && countOtlpSpans({ resourceSpans: 5 }) === 0,
    "otlpIngest: OTLP traces must tolerate proto-JSON enum-name kind/status and guard non-array shapes");
}

// ── 617. OTLP metrics + traces receivers are wired into routes with the same guards as logs (OTLP feature) ──
{
  // The three OTLP signal endpoints must exist and each must: reject protobuf with 415
  // (JSON-only for now), authenticate via resolveIngestTenant (agent token or X-API-Key,
  // never an open ingest), cap per-request work, and route through processIngestedLogs.
  const r = stripComments(read("server/routes.ts"));
  ok(/\["\/v1\/metrics", "\/api\/v1\/metrics", "\/api\/otlp\/v1\/metrics"\]/.test(r),
    "routes.ts: OTLP metrics endpoint (/v1/metrics + aliases) must be registered");
  ok(/\["\/v1\/traces", "\/api\/v1\/traces", "\/api\/otlp\/v1\/traces"\]/.test(r),
    "routes.ts: OTLP traces endpoint (/v1/traces + aliases) must be registered");
  // Both new handlers must count+cap per-request work before flattening (the count
  // runs over the resolved `body`, which is JSON or protobuf-decoded — see #620).
  ok((r.match(/countOtlpMetricDataPoints\(body\)/g) || []).length >= 1 &&
     (r.match(/countOtlpSpans\(body\)/g) || []).length >= 1,
    "routes.ts: metrics/traces handlers must count+cap per-request work before flattening");
}

// ── 618. OTLP protobuf decoder round-trips real OTel-serialized bytes (OTLP feature) ──
{
  // The three OTLP endpoints accept application/x-protobuf (the OTel exporter
  // DEFAULT wire form) in addition to JSON. otlpProtobuf.ts is a dependency-free,
  // GPL-clean protobuf reader (the upstream opentelemetry-proto is Apache-2.0, which
  // is FSF-incompatible with this repo's GPL-2.0-only license, so it is NOT vendored).
  // These fixtures were serialized by the OFFICIAL @opentelemetry/otlp-transformer
  // ProtobufSerializer (used as a dev-only oracle, not a runtime/committed dependency)
  // and captured as base64. The decoder must reproduce the same entries the JSON path
  // produces — a regression here means a real OTLP exporter's protobuf export decodes
  // wrong (mis-typed value, dropped attribute, truncated 64-bit timestamp).
  const TRACES_PB = "CsoBChoKFgoMc2VydmljZS5uYW1lEgYKBGNhcnQQABKrAQoLCgRodHRwEgMxLjASmwEKEAr3ZRkWzUPdhEjrIRyAMZwSCLeta3FpIDMxIgiqqqqqqqqqqioOUE9TVCAvY2hlY2tvdXQwAjkAACo2/pyXF0GAshBF/pyXF0oUCgplbmR1c2VyLmlkEgYKBHUtNzdKHwoOY2xpZW50LmFkZHJlc3MSDQoLMjAzLjAuMTEzLjlQAGAAcAB6DBIIZGVjbGluZWQYAoUBAQEAAA==";
  const LOGS_PB = "CpgBChoKFgoMc2VydmljZS5uYW1lEgYKBGNhcnQQABJ6CgsKBGh0dHASAzEuMBJrCQAAKjb+nJcXEBEaBUVSUk9SKhoKGGRpc2sgZmFpbHVyZSBvbiAvZGV2L3NkYTISCgl1c2VyLm5hbWUSBQoDYm9iMhwKDmNsaWVudC5hZGRyZXNzEgoKCDEwLjkuOS45OABZAAAqNv6clxc=";
  const METRICS_PB = "CvQBChoKFgoMc2VydmljZS5uYW1lEgYKBGNhcnQQABLVAQoLCgRodHRwEgMxLjASSQoNYXV0aC5mYWlsdXJlcxoBMTo1Ci8RAAAqNv6clxcZgLIQRf6clxcxKgAAAAAAAAA6EgoJdXNlci5uYW1lEgUKA2JvYhACGAESewoNaHR0cC5kdXJhdGlvbhoCbXNKZgpiEQAAKjb+nJcXGYCyEEX+nJcXIQcAAAAAAAAAKQAAAAAASpNAMhgBAAAAAAAAAAIAAAAAAAAABAAAAAAAAAA6EAAAAAAAAFlAAAAAAABAf0BZAAAAAAAA8D9hAAAAAAAgjEAQAg==";
  const b = (s: string) => Buffer.from(s, "base64");

  const te = otlpTracesToEntries(decodeOtlpTraces(b(TRACES_PB)));
  ok(te.length === 1 && te[0].level === "error" && te[0].message === "POST /checkout [ERROR] — declined" &&
     te[0].source === "cart" && te[0].sourceIp === "203.0.113.9" && te[0].user === "u-77" &&
     te[0].rawPayload.traceId === "0af7651916cd43dd8448eb211c80319c" &&
     te[0].rawPayload.parentSpanId === "aaaaaaaaaaaaaaaa" && te[0].rawPayload.kind === "server" &&
     te[0].rawPayload.durationMs === 250,
    "otlpProtobuf: an OTel-serialized ERROR span (protobuf) must decode+flatten identically to the JSON path");

  const le = otlpLogsToEntries(decodeOtlpLogs(b(LOGS_PB)));
  ok(le.length === 1 && le[0].level === "error" && le[0].message === "disk failure on /dev/sda" &&
     le[0].source === "cart" && le[0].user === "bob" && le[0].sourceIp === "10.9.9.9" &&
     le[0].rawPayload.severityNumber === 17,
    "otlpProtobuf: an OTel-serialized error LogRecord (protobuf) must decode+flatten with severity/attrs intact");

  const me = otlpMetricsToEntries(decodeOtlpMetrics(b(METRICS_PB)));
  ok(me.length === 2 && me[0].message === "auth.failures = 42 1" && me[0].rawPayload.value === 42 &&
     me[0].source === "cart" && me[0].user === "bob" && me[0].rawPayload.isMonotonic === true &&
     me[0].rawPayload.aggregationTemporality === 2 &&
     me[1].message === "http.duration count=7 sum=1234.5 ms" &&
     JSON.stringify(me[1].rawPayload.bucketCounts) === JSON.stringify(["1", "2", "4"]),
    "otlpProtobuf: an OTel-serialized Sum+Histogram (protobuf) must decode with value/monotonic/buckets intact");
}

// ── 619. A truncated/hostile OTLP protobuf body throws (→ 400), never loops (OTLP feature) ──
{
  // The reader guards every varint/fixed/length read against running off the buffer,
  // so a truncated or adversarial body raises rather than spinning or reading OOB.
  // The route handler catches this and returns a clean 400, not a 500 or a hang.
  let threw = false;
  try { decodeOtlpTraces(Buffer.from([0x0a, 0xff, 0xff, 0xff, 0xff, 0x7f])); } catch { threw = true; }
  ok(threw, "otlpProtobuf: a length-prefix that overruns the buffer must throw (handler → 400), not read OOB");
  // A valid-but-empty message decodes to an empty signal set (no throw).
  ok(decodeOtlpTraces(Buffer.alloc(0)).resourceSpans.length === 0,
    "otlpProtobuf: an empty body decodes to zero spans (clean full-success, not an error)");
}

// ── 620. OTLP routes accept protobuf (raw body) alongside JSON (OTLP feature) ──
{
  // Each of the three OTLP endpoints must register express.raw for the protobuf
  // content-types BEFORE express.json, and branch on Buffer.isBuffer(body) to decode.
  // If the raw parser or the Buffer branch is dropped, protobuf bodies arrive as {} and
  // silently ingest nothing — the exact failure the JSON-only version had.
  const r = stripComments(read("server/routes.ts"));
  ok(/OTLP_PROTOBUF_TYPES = \["application\/x-protobuf", "application\/protobuf", "application\/octet-stream"\]/.test(r),
    "routes.ts: OTLP protobuf content-types (x-protobuf/protobuf/octet-stream) must be captured as raw");
  ok((r.match(/express\.raw\(\{ type: OTLP_PROTOBUF_TYPES/g) || []).length >= 3,
    "routes.ts: all three OTLP endpoints must register express.raw(OTLP_PROTOBUF_TYPES) for protobuf bodies");
  ok(/Buffer\.isBuffer\(body\)[\s\S]*?decodeOtlpLogs\(body\)/.test(r) &&
     /Buffer\.isBuffer\(body\)[\s\S]*?decodeOtlpMetrics\(body\)/.test(r) &&
     /Buffer\.isBuffer\(body\)[\s\S]*?decodeOtlpTraces\(body\)/.test(r),
    "routes.ts: each OTLP handler must decode a Buffer body via the matching decoder before flattening");
}

// ── 621. Cluster-control audit fixes: update accounting, IPv6 URLs, private-CIDR allowlist (2.646 audit EX-004/005/007) ──
{
  const us = read("server/updateService.ts");
  // EX-005: overall success requires a non-empty target set AND all-success —
  // the old `results.every(...)` alone is true for [] (false success).
  ok(/results\.length > 0 && results\.every\(\(r\) => r\.success\)/.test(us),
    "updateService: cluster-update success requires a non-empty target set (no empty-array false success)");
  // EX-005: filtered-out nodes get an explicit skipped result entry (accounted, not vanished).
  ok(/skipped: true/.test(us) && /targetedIds\.has\(r\.id\)/.test(us),
    "updateService: SSRF/allowlist-filtered nodes are recorded as skipped results, not silently dropped");
  // EX-005: the no-manager self-update result is captured, not discarded.
  ok(/nodeName: "manager \(self\)"[\s\S]{0,120}success: selfResult\.success/.test(us),
    "updateService: the no-manager self-update result is recorded (not discarded)");
  // EX-007: IPv6 hosts are bracketed for valid URLs.
  ok(/function hostForUrl\(/.test(us) && /hostForUrl\(node\.ip_address\)/.test(us),
    "updateService: node URLs bracket IPv6 literals via hostForUrl");
  ok(/\[\$\{node\.ip\}\]/.test(read("server/fleetMonitor.ts")) && /\[\$\{node\.ip_address\}\]/.test(read("server/fleetRoutes.ts")),
    "fleetMonitor/fleetRoutes: IPv6 node addresses are bracketed in constructed URLs");
  // EX-004: operator private-CIDR allowlist exists and is wired into all 3 validators,
  // and never re-permits metadata/link-local.
  const sg = read("server/lib/ssrfGuard.ts");
  ok(/export function clusterCidrAllows\(/.test(sg) && /EXSIEM_CLUSTER_PRIVATE_CIDRS/.test(sg),
    "ssrfGuard: clusterCidrAllows(EXSIEM_CLUSTER_PRIVATE_CIDRS) helper exists");
  ok(/clusterCidrAllows\(/.test(us) && /clusterCidrAllows\(/.test(read("server/fleetRoutes.ts")) && /clusterCidrAllows\(/.test(read("server/fleetMonitor.ts")),
    "cluster validators: private-CIDR allowlist wired into updateService + fleetRoutes + fleetMonitor");
  ok(/!\/\^169\\\.254\\\.\/\.test\([^)]*\)[\s\S]{0,80}clusterCidrAllows/.test(us),
    "updateService: the allowlist bypass still hard-blocks 169.254 metadata/link-local");
}

// ── 622. Cluster node tenant binding is authority-issued via enrollment tokens (2.646 audit EX-001/EX-002) ──
{
  // EX-002 (HIGH): the register endpoint used to accept a caller-supplied tenantId,
  // so any CLUSTER_KEY holder could bind a node to an arbitrary victim tenant.
  // EX-001 (CRITICAL): a default install that sent no tenantId produced a NULL-tenant
  // node whose forwarded logs were 403'd forever (silent telemetry loss).
  // The fix: tenant identity is derived from a superadmin-issued, single-use,
  // expiring enrollment token (x-enrollment-token) — never from request data.
  const nr = stripComments(read("server/nodeRegistry.ts"));
  // The single-use consume is an atomic UPDATE guarded on unused + unexpired,
  // returning the bound tenant_id — the race guard AND the tenant source.
  ok(/UPDATE cluster_enrollment_tokens[\s\S]*?SET used_at = NOW\(\)[\s\S]*?WHERE token =[\s\S]*?used_at IS NULL AND expires_at > NOW\(\)[\s\S]*?RETURNING tenant_id/.test(nr),
    "nodeRegistry: enrollment token is consumed atomically (unused+unexpired) and yields the bound tenant_id");
  // Register derives tenant from the token, and a token that fails to consume is a 403.
  ok(/consumeEnrollmentToken\(enrollmentToken, nodeName\)/.test(nr) &&
     /Invalid, expired, or already-used enrollment token/.test(nr),
    "nodeRegistry: register derives tenant from the token; an invalid/expired/used token is rejected (403)");
  // A caller-asserted tenantId WITHOUT a token is rejected unless the legacy
  // migration opt-in is explicitly set — this is the EX-002 close.
  ok(/EXSIEM_ALLOW_LEGACY_CLUSTER_ENROLLMENT === "true"/.test(nr) &&
     /An enrollment token is required to bind a node to a tenant/.test(nr),
    "nodeRegistry: caller-asserted tenantId without a token is refused unless the legacy opt-in is set (EX-002)");
  // The mint endpoint is superadmin-only and NEVER trusts a role claim from the IdP.
  ok(/app\.post\("\/api\/cluster\/enrollment-tokens"/.test(nr) &&
     /req\.user\?\.role[\s\S]{0,40}!==[\s\S]{0,10}"superadmin"/.test(nr),
    "nodeRegistry: POST /api/cluster/enrollment-tokens exists and is superadmin-gated (server DB role)");
  // Tokens are time-bounded (TTL clamp) and issuance is audited.
  ok(/Math\.min\(Math\.max\(parseInt\(String\(ttlMinutes/.test(nr) &&
     /cluster_enrollment_token_issued/.test(nr),
    "nodeRegistry: enrollment tokens are TTL-clamped and issuance emits a CONFIG_CHANGED audit event");
  // The ingest forwarder presents the installer-provided token on registration.
  const fwd = stripComments(read("server/ingestForwarder.ts"));
  ok(/EXSIEM_ENROLLMENT_TOKEN/.test(fwd) && /registerHeaders\["x-enrollment-token"\] = enrollmentToken/.test(fwd),
    "ingestForwarder: the ingest node sends EXSIEM_ENROLLMENT_TOKEN as x-enrollment-token on register");
}

// ── 623. Cluster transport is TLS + mutual-TLS with no insecure fallback (2.646 audit EX-003) ──
{
  // Inter-node cluster traffic (log forwarding, register/heartbeat, fleet polling,
  // the update trigger = remote code execution) carried the shared CLUSTER_KEY and
  // per-node secrets over plaintext HTTP (CWE-319). The fix routes every cluster
  // call through clusterFetch (CA-pinned https + client cert) and enforces the
  // transport server-side; plaintext is refused when required — no auto fallback.
  const ct = stripComments(read("server/lib/clusterTls.ts"));
  // Outbound: a plaintext cluster URL is REFUSED when TLS is required — this is
  // the audit's "do not permit an automatic insecure fallback".
  ok(/clusterTlsRequired\(\)/.test(ct) && /Refusing plaintext cluster request/.test(ct),
    "clusterTls: clusterFetch refuses a plaintext cluster URL when TLS is required (no insecure fallback)");
  // Outbound https pins the operator CA (rejectUnauthorized stays true) and can
  // present a client cert for mutual TLS.
  ok(/rejectUnauthorized:\s*true/.test(ct) && /opts\.ca = _caCache/.test(ct) && /opts\.cert = _certCache/.test(ct),
    "clusterTls: outbound agent pins the cluster CA (rejectUnauthorized:true) and presents a client cert for mTLS");
  // Inbound server: requestCert asks for a client cert without breaking certless
  // browser clients (rejectUnauthorized:false); the cluster CA validates client certs.
  ok(/requestCert:\s*true/.test(ct) && /rejectUnauthorized:\s*false/.test(ct),
    "clusterTls: server TLS requests a client cert but does not reject certless clients at the handshake (browsers still work)");
  // Enforcement middleware: reject non-TLS when required; reject unauthorized peer
  // (cert must chain to the cluster CA) when mTLS is required.
  ok(/clusterTlsRequired\(\) && !requestIsTls\(req\)/.test(ct) &&
     /req\.socket\?\.authorized === true/.test(ct),
    "clusterTls: enforceClusterTransport refuses plaintext (when required) and refuses a peer whose cert does not chain to the cluster CA (when mTLS)");
  // The server becomes HTTPS when a serving cert is configured.
  const rt = stripComments(read("server/routes.ts"));
  ok(/getClusterServerTlsOptions\(\)/.test(rt) && /createHttpsServer\(tlsOptions, app\)/.test(rt),
    "routes.ts: the HTTP server is created as HTTPS when a cluster serving cert is configured");
  // Every cluster call site goes through clusterFetch — no bare fetch to a peer.
  for (const [file, marker] of [
    ["server/ingestForwarder.ts", "clusterFetch(`${managerUrl}/api/cluster/logs/forward`"],
    ["server/updateService.ts", "clusterFetch(\n          `${clusterScheme()}://"],
    ["server/fleetRoutes.ts", "return await clusterFetch(url"],
    ["server/fleetMonitor.ts", "return await clusterFetch(url"],
  ] as const) {
    ok(read(file).includes(marker), `${file}: cluster traffic goes through clusterFetch (marker: ${marker.slice(0, 32)}…)`);
  }
  // The three node-facing endpoints + the node-side update enforce the transport.
  const nr2 = stripComments(read("server/nodeRegistry.ts"));
  ok((nr2.match(/enforceClusterTransport/g) || []).length >= 4,
    "nodeRegistry: register/heartbeat/forward carry the enforceClusterTransport middleware");
  // /api/system/update accepts EITHER a cluster key (node-to-node) OR an admin
  // session (Update Center). Enforcing the full enforceClusterTransport as route
  // middleware ran BEFORE that choice, so under the installer's default
  // EXSIEM_CLUSTER_MTLS=true a browser — which carries no cluster client cert —
  // was 403'd before its valid admin session was considered (2.749 review
  // EX25-005). The policy is now split, so assert the PROPERTY rather than one
  // middleware name: a TLS floor on the route, mTLS still required on the
  // cluster-key branch, and a CSRF guard on the session branch that replaced it.
  const us2 = stripComments(read("server/updateService.ts"));
  ok(/app\.post\("\/api\/system\/update"[^)]*(enforceClusterTransport|enforceClusterTlsOnly)/.test(us2),
    "updateService: /api/system/update carries a cluster TLS transport floor");
  ok(/hasValidClusterKey\)\s*\{[\s\S]{0,400}?clusterMtlsSatisfied\(req\)/.test(us2),
    "updateService: the cluster-key (node) branch still requires mTLS");
  ok(/sec-fetch-site["']\)\s*===\s*["']cross-site/.test(us2),
    "updateService: the browser-session branch refuses cross-site requests (CSRF)");
  // Installer provisions the PKI: cluster CA + manager server cert + node-cert helper.
  const sh = read("install.sh");
  ok(/setup_cluster_pki\(\)/.test(sh) && /CN=ExSIEM Cluster CA/.test(sh) && /issue-node-cert\.sh/.test(sh),
    "install.sh: generates a cluster CA + manager cert and an issue-node-cert helper");
  ok(/EXSIEM_CLUSTER_TLS_CERT=.*manager\.crt/.test(sh) && /EXSIEM_CLUSTER_MTLS=true/.test(sh),
    "install.sh: the manager .env is wired to the serving cert and mutual TLS when cluster TLS is enabled");
}

// ── 624. Dark-web throttles must be cluster-wide, not per worker (Round 358) ──
{
  const dwm = stripComments(read("server/darkWebMonitor.ts"));
  // The HIBP circuit breaker and the per-domain manual-scan cooldown lived in
  // module-level `let`s and a Map, under a comment claiming "shared state for
  // HIBP". `scanDomainNow` is reached from an HTTP route, so it runs on whichever
  // of the (default 8) workers served the request: the cooldown allowed one scan
  // per domain per minute PER WORKER against the SHARED HIBP key — the exact
  // abuse its own comment says it exists to stop — and the breaker needed ~N
  // times as many failures before the fleet backed off at all.
  ok(!/let hibpConsecutiveFailures/.test(dwm) && !/let hibpCircuitOpenUntil/.test(dwm) &&
     !/const manualScanCooldown = new Map/.test(dwm),
    "darkWebMonitor.ts: neither the HIBP breaker nor the manual-scan cooldown may live in per-process module state");
  ok(/CREATE TABLE IF NOT EXISTS darkweb_provider_state/.test(dwm) &&
     /pg_advisory_xact_lock\(hashtext\('exsiem:darkweb_provider_state'\)\)/.test(dwm),
    "darkWebMonitor.ts: the shared breaker row is lazily created under an advisory lock, so concurrent workers cannot race the migration");
  ok(/consecutive_failures = darkweb_provider_state\.consecutive_failures \+ 1/.test(dwm),
    "darkWebMonitor.ts: the failure count increments in SQL, so two workers failing at once cannot lose an increment");
  ok(/UPDATE credential_monitoring_domains[\s\S]{0,400}last_manual_scan_at < now\(\)[\s\S]{0,200}RETURNING id/.test(dwm),
    "darkWebMonitor.ts: the manual-scan window is test-and-set in ONE conditional UPDATE (the old check-then-set let concurrent callers both through)");
  ok(/AND tenant_id = \$\{tenantId\}/.test(dwm),
    "darkWebMonitor.ts: …and the claim is tenant-scoped, so one tenant cannot consume another's window");
  // Ordering: the window must be claimed only after ownership+verification pass,
  // otherwise a rejected request burns the caller's own cooldown.
  ok(dwm.indexOf("DARKWEB_DOMAIN_UNVERIFIED") < dwm.indexOf("if (!await claimManualScanWindow("),
    "darkWebMonitor.ts: scanDomainNow claims the cooldown window AFTER the ownership/verification checks");
  ok(/if \(await hibpCircuitIsOpen\(\)\)/.test(dwm) && /DARKWEB_CIRCUIT_OPEN/.test(dwm),
    "darkWebMonitor.ts: the manual scan path still honours the (now shared) circuit breaker");
}

// ── 625. Product and vendor identity are distinct, and both are pinned (Round 359) ──
{
  // "ExSIEM" names the software; "Stump Industries, LLC" names the company that
  // publishes it. The vendor appeared in exactly one file — LICENSE — and every
  // field whose spec means "the organisation that makes this product" carried
  // the PRODUCT name, so ExSIEM announced itself downstream as its own vendor.
  const brand = read("shared/brand.ts");
  ok(/export const BRAND_PRODUCT = "ExSIEM"/.test(brand) &&
     /export const BRAND_VENDOR = "Stump Industries, LLC"/.test(brand),
    "shared/brand.ts: product and vendor are declared once, as two separate constants");
  ok(read("LICENSE").includes("Copyright (C) 2024-2026 Stump Industries, LLC"),
    "LICENSE carries the copyright notice the brand module pins to (extending the range means editing both)");

  const ocsf = stripComments(read("server/ocsf.ts"));
  ok(/product: \{ name: BRAND_PRODUCT, vendor_name: BRAND_VENDOR \}/.test(ocsf),
    "ocsf.ts: OCSF metadata.product carries the product as name and the COMPANY as vendor_name");

  const otlp = stripComments(read("server/otlpExporter.ts"));
  // CEF:Version|Device Vendor|Device Product|… and LEEF:Version|Vendor|Product|…
  ok(/\["CEF:0", cefHeader\(BRAND_VENDOR\), cefHeader\(BRAND_PRODUCT\)/.test(otlp),
    "otlpExporter.ts: the CEF Device Vendor field is the company, escaped like any other header field");
  ok(/\["LEEF:1\.0", leefHeader\(BRAND_VENDOR\), leefHeader\(BRAND_PRODUCT\)/.test(otlp),
    "otlpExporter.ts: the LEEF Vendor field is the company, escaped like any other header field");
  ok(!/"ExSIEM", "ExSIEM"/.test(otlp),
    "…and neither interchange header names the product twice where a vendor belongs");

  // The UI copyright belongs to a legal entity, not to a product.
  const footer = stripComments(read("client/src/components/BrandFooter.tsx"));
  ok(/brandCopyright\(currentYear\)/.test(footer) && !/© \{currentYear\} ExSIEM/.test(footer),
    "BrandFooter.tsx: the copyright line names the publisher, rendered from the shared helper");
  // GPLv2 §1 expects a distributed copy to carry an appropriate copyright notice;
  // the Free Software Notice is the copy the user is actually shown.
  const eula = read("client/src/components/EulaModal.tsx");
  ok(/\$\{brandCopyright\(\)\}\. \$\{BRAND_PRODUCT\} is published by \$\{BRAND_VENDOR\}\./.test(eula),
    "EulaModal.tsx: the Free Software Notice names the copyright holder");
  ok(/export const EULA_VERSION = "2\.0"/.test(eula),
    "…and EULA_VERSION is unchanged — acceptance is keyed on it, so attribution must not re-prompt every user");

  const pkg = JSON.parse(read("package.json"));
  ok(pkg.author === "Stump Industries, LLC" && pkg.license === "GPL-2.0-only",
    "package.json names the publisher as author and the GPLv2 as licence");

  // The house tag rides in the source headers and the UI chrome, and must stay
  // out of the two places where it stops being a joke: fields a customer's SIEM
  // parses, and legal text. Both are proven against RENDERED output in
  // tests/brand-identity.test.ts; pinned here so a refactor can't quietly move it.
  ok(/export const BRAND_HASHTAG = "#StumpIndustriesLLC;\)"/.test(brand),
    "shared/brand.ts: the house tag is declared once, like the other two names");
  ok(!read("LICENSE").includes("#StumpIndustriesLLC"),
    "LICENSE carries no house tag — a copyright notice is not the place for a joke");
  const eulaSrc = read("client/src/components/EulaModal.tsx");
  ok(!eulaSrc.slice(eulaSrc.indexOf("const EULA_TEXT"), eulaSrc.indexOf("export function")).includes("#StumpIndustriesLLC"),
    "the Free Software Notice carries no house tag");
  ok(!/#StumpIndustriesLLC/.test(otlp.replace(/^\s*\*.*$/gm, "")) &&
     !/#StumpIndustriesLLC/.test(ocsf.replace(/^\s*\*.*$/gm, "")),
    "no house tag in executable export code — CEF/LEEF/OCSF are parsed downstream (header comments excepted)");
}

// ── 626. Fleet alert aggregation reports completeness — no false all-clear (2.646 audit EX-006) ──
{
  // GET /api/fleet/alerts used to return a bare 200 array, silently dropping
  // nodes that were SSRF-filtered (unsafe address) or unreachable (timeout/auth).
  // An operator reads an empty/short list as a fleet-wide "no alerts" all-clear —
  // a false negative during an outage or active interference (CWE-392/CWE-755).
  // The response now carries a completeness envelope and the UI refuses to show a
  // green all-clear when coverage is partial.
  const fr = stripComments(read("server/fleetRoutes.ts"));
  // Response is an envelope { alerts, coverage } — not a bare array.
  ok(/res\.json\(\{ alerts: allAlerts\.slice\(0, 100\), coverage \}\)/.test(fr),
    "fleetRoutes: /api/fleet/alerts returns an { alerts, coverage } envelope, not a bare array");
  // Unsafe nodes are recorded as skipped (accounted, not silently dropped).
  ok(/status: "skipped", reason: "address failed SSRF\/routability guard"/.test(fr),
    "fleetRoutes: SSRF-filtered nodes are recorded as skipped with a reason (not dropped)");
  // Failed fetches are recorded with their reason.
  ok(/status: "failed",\s*reason,/.test(fr) && /result\.reason as Error/.test(fr),
    "fleetRoutes: unreachable/failed nodes are recorded as failed with the error reason");
  // partial is true whenever any online node was not successfully queried.
  ok(/partial:\s*skippedNodes \+ failedNodes > 0/.test(fr) &&
     /requestedNodes: onlineNodes\.length/.test(fr) && /queriedNodes: safeNodes\.length/.test(fr),
    "fleetRoutes: coverage.partial is set when any node is skipped/failed; requested/queried counts reported");
  // The UI never shows a green all-clear under partial coverage.
  const fd = stripComments(read("client/src/pages/fleet-dashboard.tsx"));
  ok(/coverage\?\.partial/.test(fd) && /not a fleet-wide all-clear/.test(fd),
    "fleet-dashboard: an empty alert list under partial coverage renders a warning, not a green all-clear");
  ok(/function CoverageBanner\(/.test(fd) && /Partial coverage —/.test(fd),
    "fleet-dashboard: a partial-coverage banner surfaces the skipped/failed nodes to the operator");
}

// ── 736. Installer must rebuild when the source VERSION changes (Round 360) ──
{
  const ish = read("install.sh");
  // The rebuild gate compared file mtimes, and sync_source_tree uses `rsync -a`,
  // which preserves them. A source tree from an archive or a backup can carry
  // mtimes OLDER than the dist already on the box, so the gate reported
  // "current", skipped the build, and left dist/public serving the PREVIOUS
  // release's client bundle — how a pre-2.639 bundle, whose removed activation
  // screen no key can satisfy, survives an upgrade to code that has no screen.
  ok(/build_source_stamp\(\)/.test(ish) && /_src_stamp="\$\(build_source_stamp\)"/.test(ish),
    "install.sh: the rebuild decision is gated on a source version stamp, not only on mtimes");
  ok(/\[\[ "\$_dist_stamp" != "\$_src_stamp" \]\]/.test(ish) && /elif \[\[ -z "\$_dist_stamp" \]\]/.test(ish),
    "install.sh: both a stamp mismatch and an absent stamp force a rebuild");
  ok(ish.indexOf('[[ "$_dist_stamp" != "$_src_stamp" ]]') < ish.indexOf('-newer "$INSTALL_DIR/dist/index.js"'),
    "install.sh: the version comparison is evaluated BEFORE the mtime fallback");
  {
    const blk = ish.slice(ish.indexOf('if [[ "$_needs_build" == true ]]'),
                          ish.indexOf('if [[ "$_needs_build" == true ]]') + 900);
    ok(blk.indexOf("npm run build") < blk.indexOf('> "$_stamp_file"'),
      "install.sh: the build stamp is written only AFTER a successful build (an interrupted build must not suppress the next rebuild)");
  }
  // ExSIEM is GPLv2 with no feature gating, so there is no install-time key to
  // ask for — and an installer appearing to want one asks for the impossible.
  const prompts = [...ish.matchAll(/read -rp\s+"([^"]*)"/g)].map((m) => m[1]);
  ok(prompts.length > 0 && !prompts.some((p) => /licen[cs]e|activat|product key/i.test(p)),
    "install.sh: no interactive prompt asks for a licence or activation key");
}

// ── 627. Installer must name the version it installs, and not downgrade silently (Round 361) ──
{
  const ish = read("install.sh");
  // resolve_source_root() prefers a local tree, by design: it is what makes an
  // air-gapped or private-repo install work with no network. But the installer
  // printed only the PATH, so re-running it from an old download reinstalled
  // that old code with nothing on screen saying so — how an install kept showing
  // the licence-activation screen deleted in 2.639.0 across repeated
  // uninstall/reinstall cycles. Rebuilding cannot fix a stale SOURCE.
  ok(/^tree_version\(\) \{/m.test(ish) && /^version_cmp\(\) \{/m.test(ish),
    "install.sh: the source tree's version is read and comparable");
  ok(/print_status "Installing ExSIEM \$\{_src_ver\} from local source \(no network\): \$src_root"/.test(ish),
    "install.sh: the install line names the VERSION being installed, not only the path");
  ok(/if \[\[ "\$_cmp" == "older" \]\]/.test(ish) && /DOWNGRADE: installing \$\{_src_ver\} over \$\{_inst_ver\}/.test(ish),
    "install.sh: a source older than the installed version is reported as a downgrade");
  // Better than reporting it: fix it. A stale local tree makes the installer
  // fetch the latest release itself, so an operator who does not yet know their
  // download is old is not required to discover a flag.
  ok(/Fetching the latest release instead/.test(ish) &&
     /if \[\[ "\$NETWORK_OFFLINE" != "true" \]\] && command -v git/.test(ish),
    "install.sh: a detected downgrade self-corrects by fetching latest — except under --offline");
  ok(/if \[\[ "\$\(version_cmp "\$_new_ver" "\$_src_ver"\)" == "newer" \]\]/.test(ish),
    "install.sh: …and only switches to the fetched tree when it is genuinely newer");
  ok(/read -rp "  Continue and DOWNGRADE to/.test(ish) && /\[\[ "\$ASSUME_YES" != "true" \]\]/.test(ish),
    "install.sh: …and stops for confirmation, while --yes still runs unattended");
  ok(/--pull\)\s+FORCE_PULL=true/.test(ish) &&
     /if \[\[ "\$FORCE_PULL" == "true" && -n "\$src_root" \]\]; then[\s\S]{0,220}src_root=""/.test(ish),
    "install.sh: --pull clears a local source tree so the latest code is fetched instead");
  ok(ish.indexOf('if [[ "$FORCE_PULL" == "true" && -n "$src_root" ]]') <
     ish.indexOf('print_status "Installing ExSIEM ${_src_ver} from local source'),
    "install.sh: --pull is evaluated BEFORE the local-source branch it suppresses");
  // The default must not change: a local tree still wins without --pull.
  ok(/# Order matters: a local source the operator already has ALWAYS wins/.test(ish),
    "install.sh: a local source still wins by default (air-gapped installs keep working)");
}

// ── 628. A fresh install must require no licence key, anywhere (Round 362) ──
{
  // ExSIEM is GPLv2 with no feature gating: the whole first-run path — installer,
  // login, first-admin setup, onboarding, dashboard — is reachable with no key.
  // The pre-existing no-license-wall guard reads App.tsx ALONE, so it could not
  // catch a gate in login/onboarding, a server 402, or the case that actually
  // happened: clean source, stale BUNDLE still rendering the activation screen.
  const WALL = ["Activate ExSIEM", "unlock full UI access", "Air-gapped deployments", "Activate License"];
  for (const f of ["client/src/pages/login.tsx", "client/src/pages/onboarding.tsx",
                   "client/src/pages/license.tsx", "client/src/App.tsx"]) {
    const body = read(f);
    ok(!WALL.some((w) => body.includes(w)), `${f}: carries no licence-wall copy`);
  }
  ok(!/licen[cs]e/i.test(read("client/src/pages/login.tsx")) &&
     !/licen[cs]e/i.test(read("client/src/pages/onboarding.tsx")),
    "login and onboarding — the only screens before the app — never mention a licence");
  const gateBody = (() => { const g = read("server/middleware/licenseGate.ts"); return g.slice(g.indexOf("export async function licenseGate")); })();
  ok(/next\(\);/.test(gateBody) && !/res\.(status|json|send)/.test(gateBody),
    "licenseGate stays a pass-through: it never answers a request");

  // The CI workflow must remain parseable, and every step name must survive the
  // parse intact. An unquoted "': '" ends the key early and an unquoted " #"
  // starts a comment — the latter silently TRUNCATED a step name (the brand
  // step, at "the #StumpIndustriesLLC;) tag…"), which reads as a rename in the
  // Actions UI and hides what the step actually checks.
  const ci = read(".github/workflows/ci.yml");
  const badNames = ci.split("\n")
    .map((l) => /^\s*- name:\s+(.*)$/.exec(l)?.[1])
    .filter((v): v is string => !!v && !/^['"]/.test(v) && (v.includes(": ") || v.includes(" #")));
  ok(badNames.length === 0,
    `every CI step name is quoted when it contains ": " or " #"${badNames.length ? ` (${badNames.length} unquoted)` : ""}`);
}

// ── 629. Backend reliability/perf under sustained ingest load (load-test hardening) ──
{
  // A real high-EPS load test surfaced services "dying/hanging". Root causes, each
  // fixed below and pinned here so they cannot silently regress.

  // (a) The out-of-box seeders (run fire-and-forget on EVERY registration) leaked
  // a main-pool connection when the advisory-lock query threw — a few transient
  // failures exhausted the small per-worker pool and every later DB query hung.
  for (const f of ["server/outOfBoxRules.ts", "server/outOfBoxPlaybooks.ts", "server/outOfBoxAgentRules.ts"]) {
    const s = stripComments(read(f));
    ok(/const _lockClient = await[\s\S]{0,120}\.pool\.connect\(\);\s*let _got[\s\S]{0,400}catch \(e\) \{[\s\S]{0,200}_lockClient\.release\(\);\s*throw e;/.test(s),
      `${f}: the seeder releases the pooled client if the advisory-lock query throws (no pool leak → no worker DB hang)`);
  }

  // (b) The AI-analysis sampler dedup window is TTL-swept AND hard-size-capped, so
  // a burst of high-cardinality messages can't grow it to millions of entries and
  // trigger a heap-recycle (it previously had a TTL sweep but no size cap).
  {
    const s = stripComments(read("server/aiAnalysisSampler.ts"));
    ok(/const DEDUP_MAX = Math\.max\(/.test(s) && /dedupWindow\.size >= DEDUP_MAX/.test(s),
      "aiAnalysisSampler: the dedup window has a hard size cap with eviction (bounded memory under burst)");
  }

  // (c) The HTTP ingest path processes each batch in bounded chunks and yields to
  // the macrotask queue, so a large batch can't freeze the worker's event loop and
  // starve health/session/dashboard requests.
  {
    const s = stripComments(read("server/routes.ts"));
    ok(/INGEST_PARSE_CHUNK/.test(s) && /setImmediate\(r\)/.test(s) && /logs\.slice\(_ci, _ci \+ INGEST_CHUNK\)/.test(s),
      "routes.ts: /api/logs/ingest chunks the batch and setImmediate-yields between chunks (event-loop fairness)");
  }

  // (d) Offense creation is concurrency-bounded so an alert flood contending on the
  // per-rule advisory lock can't pin the whole pool in lock-waits (the measured
  // convoy: 9 concurrent advisory_xact_lock waits at ~1.7s each).
  {
    const s = stripComments(read("server/realtimePipeline.ts"));
    ok(/OFFENSE_STITCH_MAX/.test(s) && /_acquireOffenseSlot\(\)/.test(s) && /_releaseOffenseSlot\(\)/.test(s),
      "realtimePipeline: createOffenseFromAlert is concurrency-bounded (advisory-lock convoy can't exhaust the pool)");
  }

  // (e) Two worker-death vectors under load are contained: a synchronous throw from
  // a leader singleton start, and process.send throwing ERR_IPC_CHANNEL_CLOSED
  // during an IPC-channel teardown — neither may reach uncaughtException.
  {
    const s = stripComments(read("server/index.ts"));
    ok(/try \{\s*fn\(\);\s*\} catch/.test(s),
      "index.ts: a leader singleton start that throws synchronously is caught (does not kill the leader worker)");
    // Bound widened from 400: the reported payload grew (spool counters, the
    // notification-suppression counter). The STRUCTURE is what matters here —
    // the call sits inside a try/catch — not how many fields it sends.
    ok(/try \{[\s\S]{0,120}batchLogWriter\.getStats\(\)[\s\S]{0,400}reportWorkerStats\([\s\S]{0,900}\} catch/.test(s),
      "index.ts: the worker-stats IPC report is guarded (ERR_IPC_CHANNEL_CLOSED can't kill the worker)");
  }
}

// ── 630. Session + health run on a dedicated interactive DB pool, isolated from analytics ──
{
  // The load test showed the session lookup (on EVERY authed request) and the
  // /api/health DB ping share the analytics main pool; under sustained ingest
  // that pool's query queue backs up for seconds, so a session read times out and
  // every page 500s ("all pages failing to load") and health flaps 503. A
  // dedicated, budgeted interactive pool keeps auth + health responsive no matter
  // how saturated the analytics pool is (verified: auth/user + health stay <20ms
  // under a load that pushed the main pool to multi-second latency).
  const dbsrc = stripComments(read("server/db.ts"));
  ok(/let INTERACTIVE_POOL_SIZE = Math\.max\(2,/.test(dbsrc),
    "db.ts: a dedicated interactive pool size is defined (floored so it is never starved)");
  ok(/POOL_PER_WORKER \* replicaFactor \+ COPY_POOL_SIZE \+ INTERACTIVE_POOL_SIZE/.test(dbsrc),
    "db.ts: the interactive pool is counted in the F-001 connection budget (not an uncounted extra pool)");
  ok(/export \{ pool, db, copyPool, replicaPool, interactivePool, interactiveDb \}/.test(dbsrc),
    "db.ts: the interactive pool + drizzle instance are exported");
  ok(/interactivePool\.on\?\.\("error"/.test(dbsrc),
    "db.ts: the interactive pool has an idle-error listener (a DB restart can't crash the worker via it)");
  // The session store uses the interactive pool, not the analytics main pool.
  const authsrc = stripComments(read("server/auth.ts"));
  ok(/import \{ interactivePool \} from "\.\/db"/.test(authsrc) && /pool: interactivePool/.test(authsrc),
    "auth.ts: the session store runs on the dedicated interactive pool (isolated from analytics contention)");
  // Health/readiness DB pings use the interactive pool.
  const hsrc = stripComments(read("server/routes/health.ts"));
  ok(/interactiveDb/.test(hsrc) && !/\bdb\.execute\(sql`SELECT 1`\)/.test(hsrc),
    "health.ts: the health/readiness DB pings run on the interactive pool (probes don't flap under ingest)");
}

// ── 631. The per-request auth user re-check is cached (short TTL) + invalidated on user change ──
{
  // isAuthenticated re-fetched the user from the MAIN (analytics) pool on EVERY
  // authenticated request; under sustained ingest that read queued behind
  // correlation/dashboard queries and every authed request stalled 1-4s (load
  // test). A short-TTL cache eliminates the per-request query. Security: the
  // deactivation/role-change control stays correct — the user-PATCH handler
  // revokes sessions AND invalidates this cache, so a change takes effect at once.
  const a = stripComments(read("server/auth.ts"));
  ok(/AUTH_USER_CACHE_TTL_MS/.test(a) && /async function getAuthUserCached\(/.test(a),
    "auth.ts: a short-TTL cache wraps the per-request user re-check (getAuthUserCached)");
  // The hot per-request paths use the cache, not a raw storage.getUser.
  ok(/getAuthUserCached\(nativeUserId\)/.test(a) && /getAuthUserCached\(claims\.sub\)/.test(a) && /getAuthUserCached\(apiKey\.userId\)/.test(a),
    "auth.ts: the native / OIDC / API-key per-request re-checks all go through the cache");
  // A bounded cache with an explicit invalidation hook.
  ok(/AUTH_USER_CACHE_MAX/.test(a) && /export function invalidateAuthUserCache\(/.test(a),
    "auth.ts: the auth-user cache is size-bounded and exposes invalidateAuthUserCache");
  // Role/deactivation changes invalidate the cache so they can't be masked by TTL.
  const r = stripComments(read("server/routes.ts"));
  ok(/invalidateAuthUserCache\(id\)/.test(r) && /storage\.updateUser\(id, updateData\)/.test(r),
    "routes.ts: the user-PATCH handler invalidates the auth-user cache on update (role/deactivation propagate immediately)");
}

// ── 632. A transient DB error during the native session re-check must NOT log the user out ──
{
  // isAuthenticated's native path re-fetches the user on every request. The old
  // code let a THROWN transient error (pool-acquire timeout under load, a brief
  // DB blip) fall through to `nativeUserId = undefined`, which SAVES the session
  // without it — permanently logging out every active user after a momentary
  // spike (observed under load: users 401'd for good). The catch must fail
  // CLOSED-to-retry: return a retryable 503 and leave the session intact; the
  // session is cleared ONLY on a genuine falsy dbUser (user truly gone).
  const a = stripComments(read("server/auth.ts"));
  // The native-path catch returns a 503 (retryable) rather than falling through.
  ok(/Native session user lookup failed[\s\S]{0,200}?return res\.status\(503\)/.test(a),
    "auth.ts: a transient error in the native session re-check returns a retryable 503 (does not clear the session)");
  // The 503 return sits BEFORE the nativeUserId-clearing line, so a thrown error
  // can never reach the clear (which only runs on the fall-through user-not-found path).
  const clearIdx = a.lastIndexOf("nativeUserId = undefined");
  const nativeCatchIdx = a.indexOf("Native session user lookup failed");
  ok(nativeCatchIdx > 0 && clearIdx > nativeCatchIdx,
    "auth.ts: the transient-error 503 return precedes the session-clear, so a DB blip cannot end the session");
}

// ── 633. Grouped threshold checks have an expression index (no full-window scan under load) ──
{
  // fireIfThresholdMet narrows the candidate fetch with `lower(source_ip) = groupVal`.
  // A btree on raw source_ip can't serve `lower(source_ip)`, so without a matching
  // expression index the query heap-filters the whole tenant/time window; under
  // sustained ingest that dense window is scanned per flush batch per rule,
  // concurrently, and saturates the shared pool — making auth/dashboard/health hang.
  // The index must exist BOTH in the schema (db:push, fresh installs) and via a
  // startup ensure (existing installs), and the ensure must be CONCURRENTLY (never
  // lock ingest at boot) + IF NOT EXISTS (idempotent across cluster workers).
  const sch = stripComments(read("shared/schema.ts"));
  ok(/idx_security_logs_tenant_lower_src_ip_ts["']\)\.on\([\s\S]{0,80}?sql`lower\(source_ip\)`/.test(sch),
    "schema.ts: an expression index on (tenant_id, lower(source_ip), timestamp) is declared for db:push");
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_security_logs_tenant_lower_src_ip_ts/.test(rp),
    "realtimePipeline.ts: a startup ensure creates the threshold index CONCURRENTLY + IF NOT EXISTS (covers existing installs)");
  // The ensure is actually invoked from pipeline startup (not dead code).
  ok(/export function ensureThresholdIndexes\(/.test(rp) && /_pipelineStarted[\s\S]*?ensureThresholdIndexes\(\)/.test(rp),
    "realtimePipeline.ts: ensureThresholdIndexes is called from startRealtimePipeline");
}

// ── 634. Rule builders offer populated fields + the full operator set the engines implement ──
{
  // The suppression rule builder shipped a blank free-text Field box and only 4
  // operators; the correlation builder offered 4 of the ~20 operators its engine
  // implements. Fields/operators/value-suggestions now come from one shared module
  // so the UI stays in lock-step with the engines. This pins: (a) the suppression
  // ENGINE understands the expanded operator set, (b) it fails toward alerting on a
  // degenerate empty value, (c) both builders source options from the shared module,
  // and (d) the client-side rule tester mirrors the engine (unknown op → fail closed).
  const se = stripComments(read("server/suppressionEngine.ts"));
  ok(/case "notContains"/.test(se) && /case "endsWith"/.test(se) && /case "in"/.test(se) &&
     /operator === "notExists"/.test(se) && /case "gte"/.test(se),
    "suppressionEngine.ts: matchCondition implements the expanded operator set (notContains/endsWith/in/notExists/gte)");
  // Fail toward alerting: an empty string-op value must never match (blanket-suppress).
  ok(/n === ""\s*\?\s*false/.test(se),
    "suppressionEngine.ts: an empty string-op value fails toward alerting (never blanket-suppresses)");
  const rbo = stripComments(read("client/src/lib/ruleBuilderOptions.ts"));
  ok(/SUPPRESSION_OPERATORS/.test(rbo) && /CORRELATION_OPERATORS/.test(rbo) &&
     /SUPPRESSION_FIELDS/.test(rbo) && /CORRELATION_FIELDS/.test(rbo) && /FIELD_VALUE_SUGGESTIONS/.test(rbo),
    "ruleBuilderOptions.ts: shared field/operator/value-suggestion lists exist for all rule builders");
  const sup = stripComments(read("client/src/pages/suppression-rules.tsx"));
  ok(/from "@\/lib\/ruleBuilderOptions"/.test(sup) && /ComboboxInput/.test(sup) && /SUPPRESSION_FIELDS/.test(sup),
    "suppression-rules.tsx: the Field/Value inputs use the populated ComboboxInput sourced from the shared options");
  const cor = stripComments(read("client/src/pages/correlation-rules.tsx"));
  ok(/CORRELATION_OPERATORS\.map/.test(cor) && /CORRELATION_FIELDS/.test(cor),
    "correlation-rules.tsx: the operator/field pickers render the full shared option lists");
  const rtd = stripComments(read("client/src/components/RuleTesterDialog.tsx"));
  ok(/case "starts_with"/.test(rtd) && /case "ends_with"/.test(rtd) && /case "not_equals"/.test(rtd),
    "RuleTesterDialog.tsx: the client tester evaluates the expanded operator set (matches the engine)");
}

// ── 737. OTel resource attributes must be searchable, not only stored (Round 363) ──
{
  const oi = read("server/otlpIngest.ts");
  // Semconv attribute names ALWAYS contain dots (service.namespace,
  // deployment.environment.name, k8s.namespace.name, …) and ExQL turns every dot
  // in an rp./np. path into a JSONB path separator — so the flat, dotted keys in
  // rawPayload.resource were unaddressable, and the path guard rejects a literal
  // dot so they could not even be expressed. Captured, and permanently unqueryable.
  ok(/export function otelProjection/.test(oi),
    "otlpIngest.ts: a dot-free projection of the semconv resource attributes exists");
  ok(/\["service_namespace", \["service.namespace"\]\]/.test(oi) &&
     /\["deployment_environment", \["deployment.environment.name", "deployment.environment"\]\]/.test(oi),
    "…covering service.namespace and BOTH spellings of the deployment environment");
  ok((oi.match(/otel: otelProjection\(resourceAttrs\)/g) || []).length >= 3,
    "…and it is emitted by all three flatteners (logs, metrics, traces)");
  ok(/Object\.keys\(otelProjection\(resourceAttrs\)\)\.length \?/.test(oi),
    "…only when something is present, so an absent attribute never becomes an empty value");
  ok(/resource: resourceAttrs,/.test(oi),
    "…while the verbatim dotted map is still stored unchanged (the mirror adds, it does not move)");

  // security_logs has carried a `bindplane` source_agent_type all along with
  // nothing setting it, so BindPlane telemetry was indistinguishable from any
  // other OTLP producer.
  ok(/export function detectCollectorDistro/.test(oi) && /telemetry\.distro\.name/.test(oi),
    "otlpIngest.ts: the producing collector is identified from the semconv distro attribute");
  ok(/processIngestedLogs\(withIp, tenantId, batchId, distro \?\? "otlp"\)/.test(read("server/routes.ts")),
    "routes.ts: the OTLP batch is labelled with the detected distro, falling back to 'otlp' rather than guessing");
}

// ── 635. Every client request is bounded by a timeout (no infinite spinner) ──
{
  // The default query function + apiJson/apiRequest used a bare fetch() with no
  // timeout and the query client sets retry:false, so a backend that accepted the
  // connection but never responded (blocked event loop, request queued behind a
  // saturated pool, hung worker) left a page's query stuck in isLoading FOREVER —
  // the reported "pages spinning, nothing happening". Every request must now be
  // bounded so a stuck backend surfaces a retryable error instead of an eternal
  // spinner, and the page-data query function must pass through React Query's
  // cancellation signal so an unmount/tenant-switch still cancels cleanly.
  const qc = stripComments(read("client/src/lib/queryClient.ts"));
  ok(/function fetchWithTimeout\(/.test(qc) && /new AbortController\(\)/.test(qc) && /setTimeout\(\(\) => controller\.abort\(\)/.test(qc),
    "queryClient.ts: fetchWithTimeout aborts a request that exceeds the timeout");
  ok(/fetchWithTimeout\([\s\S]{0,120}QUERY_TIMEOUT_MS,\s*signal\)/.test(qc),
    "queryClient.ts: the default query function uses fetchWithTimeout and forwards React Query's cancellation signal");
  ok(/const res = await fetchWithTimeout\([\s\S]{0,200}MUTATION_TIMEOUT_MS\)/.test(qc),
    "queryClient.ts: apiJson/apiRequest are bounded by a mutation timeout");
  // A caller-driven cancellation must not be reported as a timeout error.
  ok(/err\?\.name === "AbortError" && !callerSignal\?\.aborted/.test(qc),
    "queryClient.ts: only a timeout abort (not a caller cancel) becomes a user-visible timeout error");
  // The lazy chunk import is ALSO bounded: a hung dynamic import (never settles)
  // leaves React.lazy suspended forever until a manual refresh; a timeout converts
  // it into the bounded self-heal reload instead.
  const lz = stripComments(read("client/src/lib/lazyWithReload.ts"));
  ok(/CHUNK_IMPORT_TIMEOUT_MS/.test(lz) && /withImportTimeout\(factory\(\)/.test(lz),
    "lazyWithReload.ts: a hung dynamic import is bounded by a timeout (auto-recovers instead of spinning until refresh)");
  // The stale-chunk auto-reload budget is a ROLLING WINDOW, not a tab-lifetime cap:
  // a tab-lifetime cap disabled auto-reload forever after 2 failures, so every
  // later stale-chunk ChunkLoadError hit the ErrorBoundary and the user had to
  // manually refresh every time. The window still caps a tight loop but lets an
  // occasional stale chunk (post-deploy) self-heal.
  ok(/RELOAD_WINDOW_MS/.test(lz) && /export function activeReloadCount\(/.test(lz) && /now - t > windowMs/.test(lz),
    "lazyWithReload.ts: the chunk-reload budget is a rolling time window (stale chunks self-heal, loop still capped)");
}

// ── 636. Transient query failures self-heal; no page bounces to login during auth-load ──
{
  // Two causes of "the IOC / intelligence pages need a refresh every time":
  // (a) the query client set retry:false, so ANY transient failure (timeout, 5xx,
  //     network blip) left the page stuck until a manual refresh; and
  // (b) several pages ran a per-page `if (!user) → /api/login` effect that fired
  //     during the auth-loading window (user briefly undefined) and bounced the
  //     page — redundant, because App.tsx already gates every route on auth.
  const qc = stripComments(read("client/src/lib/queryClient.ts"));
  ok(/retry: queryRetry/.test(qc) && /function queryRetry\(/.test(qc),
    "queryClient.ts: queries use a retry policy (transient failures self-heal instead of needing a manual refresh)");
  ok(/failureCount < 2/.test(qc) && /return false;[\s\S]{0,400}failureCount < 2/.test(qc),
    "queryClient.ts: the retry policy is bounded and fails fast on client (4xx) errors");
  // The premature per-page auth redirect is gone from the affected pages.
  for (const f of ["ioc-management", "ip-access-rules", "network-hierarchy", "notifications"]) {
    const src = read(`client/src/pages/${f}.tsx`);
    ok(!/if \(!user\)\s*\{[\s\S]{0,120}\/api\/login/.test(src),
      `${f}.tsx: no premature 'if (!user) → /api/login' redirect (App.tsx's global gate handles auth)`);
  }
}

// ── 637. Agent deploy: the OS is chosen, never assumed; capabilities are declared ──
{
  console.log("\n[637] Agent deploy — OS picked up front, capabilities backed by shipped modules");
  const page = read("client/src/pages/agents.tsx");
  // Strip comments: the page documents the removed default at length, and
  // matching that prose would pass this invariant while the bug was back.
  const pageCode = page.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

  // The install dialog hard-coded "windows" on entry AND reset to "windows" on
  // close, so the dropdown looked like it never took. A Mac admin who missed
  // the buried select downloaded a PowerShell script.
  ok(!/setInstallOs\(\s*["']windows["']\s*\)/.test(pageCode),
    "agents: no code path forces the installer OS back to a hard-coded 'windows'");
  ok(/detectAgentOs\(/.test(pageCode),
    "…the initial OS is detected from the browser instead");
  ok(/disabled=\{quickDeployMutation\.isPending \|\| !installOs\}/.test(pageCode),
    "…and Download is disabled until an OS is actually chosen, rather than downloading the wrong one");

  // detectAgentOs must refuse to guess rather than map a mobile UA onto a
  // desktop installer — Android and CrOS both say "Linux", iOS says "Mac OS X".
  const inst = read("shared/agentInstallers.ts");
  ok(/export function detectAgentOs/.test(inst) && /Android\|CrOS/.test(inst),
    "agentInstallers: detectAgentOs rejects platforms with no installer instead of guessing one");

  // The capability table is what lets the UI answer "what does it send back".
  // A capability with no module behind it is a promise the agent cannot keep.
  const caps = read("shared/agentCapabilities.ts");
  ok(/export const AGENT_CAPABILITIES/.test(caps) && /sends:/.test(caps),
    "agentCapabilities: every capability declares what it watches AND what it sends back");
  const modules = Array.from(caps.matchAll(/module: "([^"]+)"/g)).map((m) => m[1]);
  const missingModules = Array.from(new Set(modules)).filter((m) => !existsSync(join(ROOT, "agent", m)));
  ok(modules.length >= 25 && missingModules.length === 0,
    `…and each one names a module that exists in agent/ (${modules.length} declared${missingModules.length ? `, MISSING: ${missingModules.join(", ")}` : ""})`);
  ok(/capabilitiesUnavailableOn/.test(read("client/src/components/AgentCapabilityMatrix.tsx")),
    "…and the matrix shows per-OS gaps as explicitly unavailable rather than hiding them");
}

// ── 638. Security pages fail CLOSED on a load error (no false all-clear) ──
{
  // A security tool must not render an "all clear" / "disabled" state when the
  // status merely FAILED TO LOAD. The MFA-setup page must not show "MFA is
  // Disabled / Vulnerable" on a status-load error, and the UEBA page must not
  // show "No Anomalies Detected" on an anomalies-load error — both now branch on
  // an explicit error state before the reassuring empty state.
  const mfa = stripComments(read("client/src/pages/mfa-setup.tsx"));
  ok(/mfaStatusError/.test(mfa) && /if \(mfaStatusError\)/.test(mfa),
    "mfa-setup.tsx: a status-load error renders an error state, not the 'MFA disabled/vulnerable' UI");
  const ueba = stripComments(read("client/src/pages/ueba.tsx"));
  ok(/anomaliesError/.test(ueba) && /anomaliesError \?/.test(ueba),
    "ueba.tsx: an anomalies-load error renders an error state, not 'No Anomalies Detected'");
  // Rules-of-Hooks: support.tsx's error early-return must sit AFTER the mutation
  // hook (a return before it changed the hook count → crash on status error).
  const sup = stripComments(read("client/src/pages/support.tsx"));
  const mutIdx = sup.indexOf("registerMutation");
  const retIdx = sup.indexOf("if (statusError) return");
  ok(mutIdx > 0 && retIdx > mutIdx,
    "support.tsx: the statusError early-return follows all hooks (no Rules-of-Hooks crash)");
}

// ── 639. Offense/IOC counts come from a server aggregate, not the capped list ──
{
  // The sidebar critical badge (EVERY page), the home KPIs, the offenses stat
  // cards and the SOC command center used to fetch the offense LIST (capped at
  // 500) and reduce it client-side — wasteful app-wide and WRONG past the cap
  // (the tally under-reported). They now read `/api/offenses/counts`, which
  // aggregates in SQL. Same for the Threat-Intel IOC total (`/api/iocs/count`).
  const routes = stripComments(read("server/routes.ts"));
  ok(/app\.get\("\/api\/offenses\/counts"/.test(routes) && /GROUP BY 1, 2/.test(routes),
    "routes.ts: /api/offenses/counts aggregates offenses in SQL (single grouped query)");
  ok(/delete\('query', `offenses:counts:/.test(routes),
    "routes.ts: the offense-counts cache is invalidated on offense create/update");
  ok(/app\.get\("\/api\/iocs\/count"/.test(routes),
    "routes.ts: /api/iocs/count returns the IOC total without loading the list");
  // The always-mounted shell badge reads the count, not the full offense list.
  const shell = stripComments(read("client/src/components/AppShell.tsx"));
  ok(/queryKey: \["\/api\/offenses\/counts"\]/.test(shell) && /activeCritical/.test(shell) &&
     !/queryKey: \["\/api\/offenses"\]/.test(shell),
    "AppShell.tsx: the sidebar critical badge reads /api/offenses/counts, not the offense list");
  // Home and the offenses page source their KPI/stat numbers from the counts.
  ok(/\/api\/offenses\/counts/.test(read("client/src/pages/home.tsx")) &&
     /\/api\/offenses\/counts/.test(read("client/src/pages/offenses.tsx")),
    "home.tsx & offenses.tsx: KPI/stat cards read the counts aggregate");
  ok(/\/api\/iocs\/count/.test(read("client/src/pages/threat-intel.tsx")),
    "threat-intel.tsx: the IOC total reads /api/iocs/count, not the full IOC list");
}

// ── 640. Offenses page paginates server-side (thousands don't crash the page) ──
{
  // The offenses table loaded one 500-row slice and filtered client-side, so a
  // tenant with thousands of active offenses both truncated at 500 AND couldn't
  // page past it. /api/offenses now accepts status/severity/search filters +
  // limit/offset with a FILTERED X-Total-Count, and the page renders one page at
  // a time with Prev/Next driven by that total.
  const routes = stripComments(read("server/routes.ts"));
  ok(/const hasFilters =/.test(routes) && /ilike\(offensesTable\.title/.test(routes) && /inArray\(offensesTable\.status, \["open", "investigating"\]\)/.test(routes),
    "routes.ts: /api/offenses supports server-side status/severity/search filtering with a filtered total count");
  ok(/\$\{offensesTable\.id\}::text ILIKE/.test(routes),
    "routes.ts: offense search also matches the offense ID (full UUID or short prefix)");
  const off = stripComments(read("client/src/pages/offenses.tsx"));
  ok(/OFFENSES_PAGE_SIZE/.test(off) && /offset=\$\{|offset", String\(offensePage/.test(off) && /X-Total-Count/.test(off),
    "offenses.tsx: the table fetches one page at a time (limit/offset) and reads the total from X-Total-Count");
  ok(/setOffensePage/.test(off) && /Page \{offensePage \+ 1\} of/.test(off),
    "offenses.tsx: Prev/Next pagination controls page through the full filtered set");
}

// ── 641. /metrics reports the NODE, not whichever worker answered the scrape ──
{
  console.log("\n[641] Prometheus /metrics — node-wide totals, not one arbitrary worker's");
  const m = read("server/routes/metrics.ts");
  const cl = read("server/cluster.ts");

  // Every worker serves /metrics and the kernel load-balances the scrape, so
  // rendering batchLogWriter.getStats() raw published one worker's counters as
  // the node's. The zero-drop SLO could report 0 while a sibling worker shed.
  ok(/getFleetIngestTotals/.test(m) && /"counter", nodeDropped\)/.test(m),
    "metrics.ts: exsiem_ingest_dropped_total renders the fleet-wide total, not this worker's");
  ok(/fleet\.available \?/.test(m),
    "…falling back to local stats in single-process mode rather than publishing zeros");
  ok(/exsiem_cluster_workers/.test(m),
    "…and publishes how many workers the totals are assembled from");

  // Counters must sum over stale workers too: excluding one that missed a
  // heartbeat makes the series dip and recover, which Prometheus reads as a
  // counter reset and turns into a bogus rate spike.
  ok(/export function aggregateFleetIngest/.test(cl) && /sumAll\("totalDropped"\)/.test(cl),
    "cluster.ts: counters aggregate over every known worker (stale included — no phantom resets)");
  ok(/sumFresh\("eps"\)/.test(cl),
    "…while gauges count only fresh workers, so a dead worker's throughput isn't claimed as live");
  ok(/Number\(msg\.totalSpooled\) \|\| 0/.test(cl),
    "…and the IPC payload is coerced, so an older worker mid-rolling-restart can't make a total NaN");

  // ingest_queue is ONE shared Postgres table; summing each worker's read of it
  // multiplies the backlog by the worker count.
  ok(/"gauge", m\.queueDepth\)/.test(m) && /shared table — not per-worker/.test(m),
    "metrics.ts: queue depth is NOT summed across workers (shared table), and says why");
}

// ── 641a. An ingest node's forward-buffer loss reaches the zero-drop SLO ──
{
  console.log("\n[641a] Ingest-node forward-buffer overflow is counted, not just logged");
  const m  = read("server/routes/metrics.ts");
  const cl = read("server/cluster.ts");
  const fw = stripComments(read("server/ingestForwarder.ts"));
  const ix = stripComments(read("server/index.ts"));

  // An ingest node forwards to the manager and never touches batchLogWriter, so
  // every counter feeding exsiem_ingest_dropped_total was blind to the ONE place
  // an ingest node actually loses data: its 50k in-memory forward buffer
  // overflowing while the manager is unreachable. The metric documented as the
  // zero-drop SLO read 0 while telemetry was being shed — invisible data loss.
  ok(/forwardBufferDropped/.test(fw) && /export function getForwardBufferDropped/.test(fw),
    "ingestForwarder.ts: forward-buffer overflow increments a counter, it is not merely warn-logged");
  ok(/function noteForwardDrop/.test(fw) && (fw.match(/noteForwardDrop\(/g) || []).length >= 4,
    "…and every drop site funnels through it (no unaccounted shed path)");

  // Per-worker module state cannot feed a fleet-wide series: /metrics is served
  // by whichever worker the kernel picks, so the value would jitter between
  // scrapes and Prometheus would read each dip as a counter reset.
  ok(/forwardDropped:\s+sumAll\("forwardDropped"\)/.test(cl),
    "cluster.ts: forward drops are summed over the whole fleet like every other counter");
  ok(/Number\(msg\.forwardDropped\) \|\| 0/.test(cl),
    "…with the IPC payload coerced, so a worker mid-rolling-restart can't NaN the total");
  ok(/forwardDropped:\s+getForwardBufferDropped\(\)/.test(ix),
    "index.ts: each worker actually reports its forward-drop count to the primary");

  // Folded into the headline SLO series so an existing zero-drop alert fires on
  // an ingest node too, AND published separately so the cause is identifiable.
  ok(/const fwdDropped = fleet\.available \? fleet\.forwardDropped : getForwardBufferDropped\(\)/.test(m),
    "metrics.ts: the forward-drop total is fleet-summed, falling back to local only in single-process mode");
  ok(/const nodeDropped\s*=\s*batchDropped \+ fwdDropped/.test(m),
    "…and is part of exsiem_ingest_dropped_total, so the zero-drop alert covers ingest nodes");
  ok(/exsiem_forward_buffer_dropped_total/.test(m),
    "…while also having its own series, so the cause is identifiable and not just visible");
}

// ── 641b. An ingest node's backlog is durable — overflow AND restart ──
{
  console.log("\n[641b] Ingest-node forward backlog survives overflow and restart");
  const fw = stripComments(read("server/ingestForwarder.ts"));

  // HA_AND_RECOVERY.md promises INGEST_SPOOL_ENABLED=true gives "zero-loss ingest
  // across node crashes". That flag only ever reached batchLogWriter, which an
  // ingest node never touches — so on the one role whose job is to hold logs until
  // the manager returns, overflow was shed and a restart vaporised the WHOLE
  // in-memory backlog. Same env flag, same proven spool, so the documented
  // guarantee is actually in force for this role too.
  ok(/createIngestSpool/.test(fw) && /INGEST_SPOOL_ENABLED/.test(fw),
    "ingestForwarder.ts: the forward buffer is backed by the durable spool, under the documented env flag");
  ok(/workerSpoolDir\(/.test(fw),
    "…in a per-worker directory, so two SO_REUSEPORT workers never race one segment file");

  // Overflow must try disk BEFORE counting a loss, and must still count what disk
  // genuinely could not hold — a spool that silently swallowed failures would be
  // worse than the drop it replaced.
  ok(/function shedOverflow/.test(fw) && /if \(appended > 0\)/.test(fw) && /noteForwardDrop\(tid, dropped,/.test(fw),
    "…overflow spills to disk first and counts only what disk could not hold (cap eviction stays visible)");

  // The restart case: without a shutdown flush the in-memory buffer — up to
  // MAX_BUFFER per tenant — dies with the process, unrecorded.
  ok(/function flushBufferToSpool/.test(fw) && /flushBufferToSpool\(\)/.test(fw.split("export function stopIngestForwarder")[1] ?? ""),
    "…and shutdown flushes the in-memory backlog to disk, so a redeploy mid-outage resumes it");

  // Replay must be at-least-once and must not double-buffer.
  ok(/function drainForwardSpool/.test(fw) && /batch\.ack\(\)/.test(fw),
    "…replay acks only a fully-delivered batch (at-least-once: a crash re-sends, never loses)");
  ok(/async function postForward/.test(fw),
    "…via a NON-buffering send, so a failed replay can't also queue a second copy in memory");
  // A restart leaves the buffer empty, so the failure-driven retry interval never
  // starts — the always-on heartbeat is what has to resume the backlog.
  ok(/await drainForwardSpool\(\)/.test(fw.split("const registerOrHeartbeat")[1] ?? ""),
    "…and the heartbeat cycle drives recovery, so a post-restart backlog is not stranded on disk");
}

// ── 641c. The forward buffer is bounded across ALL tenants, and shed fairly ──
{
  console.log("\n[641c] Forward buffer is globally bounded, with max-min fair eviction");
  const fw = stripComments(read("server/ingestForwarder.ts"));

  // MAX_BUFFER is PER-TENANT and logBufferByTenant grows an entry per tenant, so
  // residency was 50,000 × (tenants shipping during an outage) with no bound. A
  // manager outage on a busy multi-tenant collector ended in an OOM kill instead
  // of a graceful shed — which loses EVERY tenant's buffer, stops collection, and
  // (being a kill, not a drop) never reaches the drop counter either.
  ok(/MAX_BUFFER_TOTAL/.test(fw) && /function enforceGlobalCap/.test(fw),
    "ingestForwarder.ts: a cap bounds total residency across all tenants, not just within each one");
  ok(/enforceGlobalCap\(\)/.test(fw.split("function capBuffer")[1] ?? ""),
    "…enforced on the path that adds to the buffer, so it holds continuously");
  ok(/Math\.max\(\s*MAX_BUFFER,/.test(fw),
    "…and can never be configured BELOW the per-tenant cap (which would silently break single-tenant behaviour)");

  // Eviction policy is the whole point on a multi-tenant collector: evict-oldest
  // deletes the quiet tenant's telemetry when a neighbour floods, and
  // evict-largest-outright empties a merely-big tenant to spare incumbents.
  ok(/tied > 1/.test(fw) && /Math\.ceil\(excess \/ tied\)/.test(fw),
    "…eviction shares the excess evenly when holders are tied (max-min fair, not winner-take-all)");
  ok(/Math\.max\(secondLen, victimLen - excess\)/.test(fw),
    "…and otherwise shaves the leader only down to the runner-up, so no tenant is drained to spare others");
  ok(/guard\+\+ < 10_000/.test(fw),
    "…under a loop bound, so a policy bug degrades to under-enforcement rather than spinning in the ingest path");
}

// ── 641e. The audit trail can prove it was not rewritten ──
{
  console.log("\n[641e] Audit-trail tamper-evidence (AU-9 / PCI 10.5)");
  const a = stripComments(read("server/auditSeal.ts"));
  const r = stripComments(read("server/routes.ts"));
  const i = stripComments(read("server/index.ts"));

  // security_audit_events is the record an auditor asks about — user/role/tenant
  // deletion, MFA disable, retention purge, data export. It was an ordinary
  // table: anyone reaching the DB could edit or delete the rows describing what
  // they did and nothing would show it.
  ok(/createHmac/.test(a) && /FIELD_ENCRYPTION_KEY \?\? process\.env\.SESSION_SECRET/.test(a),
    "auditSeal.ts: checkpoints are HMAC'd with application key material, not merely hashed");

  // THE load-bearing property. A keyless row-chain is not tamper-evidence: an
  // attacker who rewrites a row can recompute every hash after it. Only a key
  // that is NOT in the database makes DB write access insufficient.
  // Assert the PROPERTY, not source proximity: the key is derived once, from the
  // environment, and never reassigned — so there is no path by which a value
  // read out of the database could become the signing key.
  ok(/const _rawSignKey = process\.env\.FIELD_ENCRYPTION_KEY \?\? process\.env\.SESSION_SECRET;/.test(a) &&
     (a.match(/SIGN_KEY\s*[:=]\s*[^=]/g) || []).length === 1,
    "…that key is derived once from the environment and never reassigned, so DB access alone cannot forge a checkpoint");
  ok(/if \(!SIGN_KEY\)/.test(a) && /DISABLED/.test(read("server/auditSeal.ts")),
    "…with no key configured it disables loudly rather than writing unsigned checkpoints that merely look like protection");

  // Verification must re-derive from the rows still present, and must check the
  // signature in constant time (it is compared against attacker-controlled bytes).
  ok(/export async function verifyAuditLog/.test(a) && /timingSafeEqual/.test(a),
    "…verification re-derives every checkpoint and compares signatures in constant time");
  ok(/prev_hash/.test(a) && /sequence gap/.test(read("server/auditSeal.ts")),
    "…checkpoints are chained and sequenced, so removing or reordering one is itself detected");

  // Sealing must NOT be on the insert path: that would put a lock on the very
  // path that records security events.
  ok(/setInterval/.test(a) && !/security_audit_events[\s\S]{0,80}INSERT/.test(a),
    "…sealing runs out-of-band, so recording a security event is never serialized behind it");

  // Boundary soundness. Rows order by (created_at, id) with RANDOM uuids, so a
  // row written moments later that ties the boundary microsecond sorts earlier
  // about half the time. With a bare-timestamp bound it landed INSIDE an already
  // sealed range (false tamper alarm on an honest trail) and the next seal's
  // `created_at > to` skipped it forever (permanently unsealed row).
  ok(/\(created_at, id\) > \(/.test(a) && /\(created_at, id\) >= \(/.test(a) && /\(created_at, id\) <= \(/.test(a),
    "…range bounds are the COMPOSITE (created_at, id), matching the ordering — no row is skipped at a boundary tie");
  ok(/SETTLE_MS/.test(a) && /created_at <= LOCALTIMESTAMP/.test(a),
    "…and only settled rows are sealed, so an honest concurrent write cannot fall into a closed range and cry wolf");
  ok(/LOCALTIMESTAMP/.test(a) && !/created_at <= NOW\(\)/.test(a),
    "…compared on the same clock basis as the column, so the settle lag cannot silently become a timezone offset");
  ok(/EXSIEM-AUDIT-CHECKPOINT-v2/.test(a) && !/EXSIEM-AUDIT-CHECKPOINT-v1/.test(a),
    "…with the payload version in the signed bytes, so a v1 signature can never be replayed as a v2 one");

  // Provisioning parity. CI and many installs create schema with `drizzle-kit
  // push` from shared/schema.ts, NOT from migrations/*.sql — so anything that
  // exists only in the raw SQL is absent there. The audit gate FAILS (by design)
  // when the table is missing, and the (created_at, id) index is what keeps
  // verification off an external merge sort during a burst.
  const sch = read("shared/schema.ts");
  ok(/pgTable\("audit_checkpoints"/.test(sch) && /fromId: varchar\("from_id"\)\.notNull\(\)/.test(sch) && /toId: varchar\("to_id"\)\.notNull\(\)/.test(sch),
    "shared/schema.ts: audit_checkpoints is in the drizzle schema with BOTH composite-boundary ids, so a push-provisioned install is not missing the table the gate requires");
  ok(/index\("idx_security_events_created_id"\)\.on\(table\.createdAt, table\.id\)/.test(sch),
    "…and the (created_at, id) index is in the schema too, not only in migrations/*.sql");

  // Source shape is not behaviour. These invariants and the ones above all pass
  // against a server where the singleton is present but never started, so the
  // wiring is ALSO driven live: boot the server, call the routes, tamper in the
  // database, and wait for the unprompted seal.
  ok(/tests\/audit-seal-live-wiring\.test\.ts/.test(read(".github/workflows/ci.yml")),
    "ci.yml: the live-wiring gate runs, so the sealer is proven to actually run rather than merely be referenced");

  // Discoverability. A gate only reachable by typing a full tsx path is a gate
  // nobody runs. These follow the verify:* convention main established.
  const pkg = read("package.json");
  ok(/"verify:db":/.test(pkg) && /"verify:audit":/.test(pkg) && /"verify:ingest-node":/.test(pkg),
    "package.json: the database-backed gates are exposed as verify:* scripts, not just as CI-only paths");
  const dbg = read("tools/verify-db-gates.mjs");
  ok(/process\.exit\(2\)/.test(dbg) && /DATABASE_URL is not set/.test(dbg),
    "verify-db-gates: a missing/unreachable DATABASE_URL fails FAST — three children each skipping and exiting 0 would look like a pass");
  ok(/results\.every\(\(\[, p\]\) => p\)/.test(dbg),
    "…and the runner exits 0 only if every gate passed, so it is CI-usable");

  // Self-cleaning, on the same principle verify:live was built around. A leaked
  // test TENANT is not inert — seedOutOfBoxRules tops every tenant up on boot,
  // and the acceptance gate boots two nodes per run. Measured on a real database
  // before this existed: 30 api_keys, 16,352 security_logs and 3,029
  // correlation_rules accumulated onto a tenant that should not have survived
  // run one. It was also making the gate itself flaky, since every boot carried
  // the leaked seed.
  const acc = read("tests/ingest-node-live-acceptance.test.ts");
  ok(/purgeTenant\(client, TENANT\)/.test(acc) && /tenantResidue\(client, TENANT\)/.test(acc),
    "ingest acceptance: teardown goes through the SHARED helper, not copy-pasted SQL");
  ok(/every row this gate created is gone/.test(acc),
    "…and it ASSERTS zero residue, because a cleanup nobody checks is how the leak got established");
  ok(/the admin and audit rows this gate created are gone/.test(read("tests/audit-seal-live-wiring.test.ts")),
    "audit live-wiring: also asserts zero residue (it minted one stray admin per run)");

  // The teardown is SHARED, so a fourth gate does not re-invent it (and does not
  // re-make the mistake: my first hand-written version enumerated seven tables
  // and died on an unknown FK). And the repo-wide leak is now MEASURABLE rather
  // than invisible — 65 test files create tenants and most never delete them.
  const helper = read("tests/_tenant-cleanup.ts");
  ok(/export async function purgeTenant/.test(helper) && /export async function tenantResidue/.test(helper),
    "tests/_tenant-cleanup.ts: teardown is a shared helper, not copy-pasted SQL per test");
  ok(/information_schema\.columns/.test(helper) && /format\('DELETE FROM public\.%I/.test(helper),
    "…catalog-driven and identifier-quoted, so it cannot rot as tables are added");
  ok(/"verify:leaks":/.test(read("package.json")),
    "package.json: npm run verify:leaks reports leaked test tenants, so the compounding leak is measurable");

  ok(/_stagger\(\(\) => startAuditSealer\(\)\)/.test(i) && /stopAuditSealer/.test(i),
    "index.ts: the sealer is a leader-gated singleton and stops on demotion (no overlapping checkpoint ranges)");
  ok(/app\.get\("\/api\/admin\/audit\/verify", apiLimiter, isAuthenticated, requireAdmin/.test(r),
    "routes.ts: an auditor can actually run the integrity check, authenticated and admin-gated");
  ok(/result\.ok \? 200 : 409/.test(r),
    "…returning 409 on tampering, so a status-code monitor alarms rather than seeing a cheerful 200");
}

// ── 641d. Spool replay never runs concurrently with itself ──
{
  console.log("\n[641d] Spool replay is serialized (overlap = duplicate delivery + skipped events)");
  const fw = stripComments(read("server/ingestForwarder.ts"));
  const bw = stripComments(read("server/batchLogWriter.ts"));

  // IngestSpool.nextBatch() reads at the cursor but does NOT advance it — only
  // ack() does, which is what makes replay at-least-once. So two overlapping
  // replays hand the SAME events to the writer twice and then both ack, jumping
  // the cursor by two batch-widths and skipping everything between before the
  // segment is deleted. Duplicate delivery AND silent loss from one race.
  //
  // Both paths have independent, mutually-invisible callers: boot replay
  // (unbounded) vs the capacity monitor's 5s tick; and the forwarder's 30s retry
  // interval vs its 30s heartbeat, where one drain can run for minutes.
  ok(/replayInFlight/.test(bw) && /replayFromSpoolInner/.test(bw),
    "batchLogWriter.ts: replayFromSpool serializes against itself");
  ok(/finally\s*\{\s*this\.replayInFlight = false;/.test(bw),
    "…releasing the guard in a finally, so a throwing write cannot lock out every later replay");
  ok(/let draining = false/.test(fw) && /drainForwardSpoolInner/.test(fw),
    "ingestForwarder.ts: drainForwardSpool serializes against itself");
  ok(/finally\s*\{\s*draining = false;/.test(fw),
    "…also released in a finally, for the same reason");

  // The guard belongs in the shared function, not in each caller — a future
  // third caller must be safe by construction rather than by remembering.
  ok(!/_replayInFlight/.test(stripComments(read("server/index.ts"))),
    "index.ts: boot replay does not hand-roll its own guard — serialization lives in replayFromSpool");
}

// ── 642. A configured rate limit is the limit in force, not limit × workers ──
{
  console.log("\n[642] Rate limits are cluster-wide, not per-worker");
  const crl = read("server/clusterRateLimiter.ts");
  const quotas = read("server/tenantQuotas.ts");

  // Every limiter counted into a module-level Map, so each of up to
  // CLUSTER_WORKERS (default cap 8) workers enforced its own private copy of
  // the operator's number. The API-key throttle is a security control whose
  // value is shown in the UI; the tenant quota is the isolation control; the
  // AI cap is a spend control. All three were up to 8x.
  ok(/export function admits/.test(crl) && /c\.peers/.test(crl),
    "clusterRateLimiter: admission is against the FLEET headroom, split among measured peers");
  ok(/Math\.max\(1, c\.peers\)/.test(crl) && /Math\.max\(1, Math\.floor\(headroom \/ peers\)\)/.test(crl),
    "…with a floor of 1, so integer division can never wedge a key at zero throughput");
  for (const f of ["server/apiKeyService.ts", "server/tenantQuotas.ts", "server/aiAnalysisSampler.ts"]) {
    ok(/new ClusterRateLimiter\(/.test(read(f)), `${f}: counts through the cluster limiter, not a private Map`);
  }

  // peers must be MEASURED. Counting workers that exist rather than workers
  // using the key degenerates into blind division, which throttles a client
  // pinned to one worker (a keep-alive connection) to limit/N.
  ok(/if \(n <= 0\) continue;/.test(crl) && /zero usage is not a peer/.test(crl),
    "clusterRateLimiter: an idle worker is not counted as a peer");

  // Windows must align across workers or the counts are not comparable.
  ok(/export function alignWindow/.test(crl) && /Math\.floor\(nowMs \/ windowMs\) \* windowMs/.test(crl),
    "clusterRateLimiter: windows are absolute-time aligned, so every worker rolls together");

  // The sync must actually run, and must be a no-op single-process.
  const cl = read("server/cluster.ts");
  ok(/export function startRateSync/.test(cl) && /startRateSync\(\);/.test(read("server/index.ts")),
    "cluster.ts/index.ts: the fleet sync is started at worker boot");
  ok(/if \(!cluster\.worker\) return null;/.test(cl),
    "…and is a no-op in single-process mode, where the local count is already exact");

  // The rationale that kept this bug alive was factually wrong; it must not
  // come back, or the next reader will accept the overshoot again.
  ok(!/Worker count is small \(4 typically\)/.test(quotas) && /SO_REUSEPORT/.test(quotas),
    "tenantQuotas: the false 'sticky LB / 4 workers' rationale is replaced with the real mechanism");
}

// ── 643. Cases / vulnerabilities / audit logs paginate + filter server-side ──
{
  // Same class as #640: these pages fetched one capped slice and filtered or
  // paginated it in the browser, so rows past the cap were unreachable and the
  // totals under-reported. Each now returns a FILTERED total and pages server-side.
  const caseRoutes = stripComments(read("server/caseRoutes.ts"));
  ok(/X-Total-Count/.test(caseRoutes) && /count\(\*\)::int/.test(caseRoutes),
    "caseRoutes.ts: GET /api/cases returns a filtered X-Total-Count for pagination");
  ok(/\$\{cases\.id\}::text ILIKE/.test(caseRoutes),
    "caseRoutes.ts: case search also matches the case ID (full UUID or short prefix)");
  const cases = stripComments(read("client/src/pages/cases.tsx"));
  ok(/CASES_PAGE_SIZE/.test(cases) && /setCasePage/.test(cases) && /debouncedSearch/.test(cases),
    "cases.tsx: server-side paging with Prev/Next and a debounced search (no query per keystroke)");

  const storage = stripComments(read("server/storage.ts"));
  ok(/getVulnerabilityFindingSummary/.test(storage) && /count\(DISTINCT/.test(storage),
    "storage.ts: the vulnerability summary is aggregated in SQL over the whole filtered set, not the returned page");
  const vulns = stripComments(read("client/src/pages/vulnerabilities.tsx"));
  ok(/VULN_PAGE_SIZE/.test(vulns) && /setVulnPage/.test(vulns),
    "vulnerabilities.tsx: findings paginate server-side while the summary cards stay whole-set accurate");

  // The audit list and its count must share ONE predicate builder, or a page and
  // its total can disagree about what "filtered" means.
  ok(/private buildAuditEventConditions\(/.test(storage) &&
     (storage.match(/this\.buildAuditEventConditions\(/g) || []).length >= 2,
    "storage.ts: the audit-event list and count share one predicate builder (page and total always agree)");
  ok(/getSecurityAuditEventFacets/.test(storage),
    "storage.ts: audit filter facets come from the whole table, not a loaded page");
  const secRoutes = stripComments(read("server/securityRoutes.ts"));
  ok((secRoutes.match(/X-Total-Count/g) || []).length >= 2,
    "securityRoutes.ts: both audit-events and login-events return a filtered X-Total-Count");
  const audit = stripComments(read("client/src/pages/security-audit-logs.tsx"));
  ok(/eventsParams\.set\("offset"/.test(audit) && /debouncedSearch/.test(audit) && !/filteredEvents/.test(audit),
    "security-audit-logs.tsx: filtering/searching/paging are server-side (no client-side slice of a capped fetch)");
}

// ── 644. The notification fan-out cap bounds real spend and never hides ──
{
  console.log("\n[644] Notification cap — fleet-wide budget, and suppression is never silent");
  const rp = stripComments(read("server/realtimePipeline.ts"));

  // Counted per worker, so a 60/min cap on PagerDuty pages / billed SMS was
  // really up to 60 x CLUSTER_WORKERS.
  ok(/new ClusterRateLimiter\("notify", 60_000\)/.test(rp) && !/_notifyRateWindow/.test(rp),
    "realtimePipeline: the notification budget is shared across the fleet, not per worker");

  // The old report only fired when the NEXT notification arrived in a LATER
  // window, so a burst that suppressed and then stopped was never reported.
  ok(/setInterval\(flushNotificationSuppression, 60_000\)/.test(rp),
    "…suppression is reported on a timer, so a storm that ENDS is still reported");
  ok(!/if \(w && w\.suppressed > 0\)/.test(rp),
    "…and the report-only-if-it-happens-again branch is gone");

  // A control that withholds pages must be a number, not only a log line.
  const met = read("server/routes/metrics.ts");
  ok(/exsiem_notifications_suppressed_total/.test(met) && /fleet\.available \? fleet\.notifySuppressed/.test(met),
    "/metrics: withheld notifications are a node-wide counter");

  // Both safety properties survive the rewrite.
  ok(/=== "critical"\) return false/.test(rp),
    "…CRITICAL still bypasses the cap, so a real page is never withheld for budget");
  ok(/limit <= 0\) return false/.test(rp),
    "…and the cap is still default-off");
}

// ── 645. Fleet/entity/offense-log lists page server-side ──
{
  console.log("\n[645] Agents, entity profiles and offense logs page against the WHOLE set");
  const st = stripComments(read("server/storage.ts"));

  // Each paged list must have a count built from the SAME predicate builder, or
  // "page 3 of 12" and the rows on it can disagree.
  ok(/buildAgentConditions\(tenantId: string/.test(st) && /async getAgentCount\(/.test(st) &&
     /async getAgentCount\([^)]*\): Promise<number> \{\s*const conditions = this\.buildAgentConditions\(tenantId, filters\);/.test(st),
    "storage: agent list + count share one predicate builder");
  ok(/buildEntityProfileConditions\(tenantId: string/.test(st) && /async getEntityProfileCount\(/.test(st),
    "storage: entity-profile list + count share one predicate builder");
  ok(/async getLogsByOffenseCount\(/.test(st),
    "storage: offense-log pagination has a matching count");

  // "Offline" must include agents that have NEVER checked in — the dangerous case.
  // An `lt(lastHeartbeatAt, cutoff)` alone silently drops every NULL heartbeat.
  ok(/or\(\s*lt\(agents\.lastHeartbeatAt, filters\.heartbeatCutoff\),\s*isNull\(agents\.lastHeartbeatAt\),\s*\)/.test(st),
    "…and an agent that has never reported counts as OFFLINE, not as missing");

  const rt = stripComments(read("server/routes.ts"));
  ok(/app\.get\("\/api\/agents\/summary"/.test(rt),
    "/api/agents/summary exists, so the fleet tiles count the fleet and not one page");

  const ag = stripComments(read("client/src/pages/agents.tsx"));
  ok(/p\.set\("offset"/.test(ag) && /X-Total-Count/.test(ag) && !/const visibleAgents = \[\.\.\.agents\]\.filter/.test(ag),
    "agents.tsx: search/filter/paging are server-side, not a client slice of a capped fetch");
}

// ── 646. A load failure never renders as a clean bill of health ──
{
  console.log("\n[646] Failed fetches surface as errors, not as empty/'0' security state");
  // "No breaches found" / "0 providers" on a failed request is the worst possible
  // lie a security console can tell: it reads as an all-clear.
  const dw = stripComments(read("client/src/pages/dark-web-monitoring.tsx"));
  ok(/breachesLoading \?/.test(dw) && /mentionsLoading \?/.test(dw),
    "dark-web-monitoring: breaches/mentions show loading before the empty state");
  ok(/breachesError \?/.test(dw) && /mentionsError \?/.test(dw),
    "…and an error state instead of 'No Breaches Found'");

  const integ = stripComments(read("client/src/pages/integrations.tsx"));
  ok(/providersError \?/.test(integ) && !/\{providers\.length\}/.test(integ),
    "integrations: a failed provider load is not rendered as '0 available providers'");
}

// ── 647. Dates and numbers never render as 'Invalid Date' or 'NaN' ──
{
  console.log("\n[647] Unparseable timestamps degrade to a placeholder");
  const sd = stripComments(read("client/src/lib/safeDate.ts"));
  // `new Date(garbage).toLocaleString()` is the literal string "Invalid Date",
  // which an analyst reads as a value rather than as a missing one.
  ok(/Number\.isFinite\(d\.getTime\(\)\) \? d : null/.test(sd),
    "safeDate.parseDate returns null rather than an Invalid Date");
  ok(/export function safeNumber/.test(sd) && /Number\.isFinite\(n\) \? n : fallback/.test(sd),
    "safeDate.safeNumber keeps NaN out of formatted metrics");

  const cm = stripComments(read("client/src/pages/cluster-management.tsx"));
  // Node type/status come off the wire; a switch with no default rendered nothing.
  ok((cm.match(/default:/g) || []).length >= 3,
    "cluster-management: node-type/status maps have defaults for unknown values");
}

// ── 648. Rule-builder rows keep their identity across edits ──
{
  console.log("\n[648] Condition editors key on a stable id, not the array index");
  // With an index key, deleting condition #1 makes React reuse its DOM node for
  // #2 — focus, caret and the operator dropdown land on the wrong condition, so
  // an operator silently ends up on a rule the analyst never edited.
  for (const f of ["suppression-rules", "correlation-rules"]) {
    const src = stripComments(read(`client/src/pages/${f}.tsx`));
    ok(/key=\{cond\._key \?\? idx\}/.test(src),
      `${f}.tsx: condition rows are keyed on a stable id`);
  }
  // The editor-only key must never reach the server.
  const cr = stripComments(read("client/src/pages/correlation-rules.tsx"));
  ok(/stripConditionKeys/.test(cr) && /ruleLogic: \{ \.\.\.data\.ruleLogic, conditions \}/.test(cr),
    "correlation-rules: _key is stripped from BOTH the top-level and ruleLogic copies");
  const sr = stripComments(read("client/src/pages/suppression-rules.tsx"));
  ok(/conditions: formData\.conditions\.map\(\(\{ _key, \.\.\.rest \}\) => rest\)/.test(sr),
    "suppression-rules: _key is stripped before POST");
}

// ── 649. An optimistic acknowledge is reverted when the write fails ──
{
  console.log("\n[649] Mobile ACK rolls back — a rejected acknowledge never eats an alert");
  const md = stripComments(read("client/src/pages/mobile-dashboard.tsx"));
  // The row used to hide itself in local state with no rollback, so a failed
  // acknowledge silently removed a CRITICAL alert from the responder's screen.
  ok(/onMutate: \(alertId: string\)/.test(md) && /next\.delete\(alertId\)/.test(md),
    "mobile-dashboard: optimistic ACK state is reverted on error");
  ok(!/const \[dismissed, setDismissed\] = useState\(false\)/.test(md),
    "…and the un-rollback-able per-row dismissal is gone");
}

// ── 650. The rate-limit sync cadences cannot silently undo the limiter ──
{
  console.log("\n[650] Cluster rate limiter — grant, broadcast and window cadences agree");
  const crl = stripComments(read("server/clusterRateLimiter.ts"));
  const cl = read("server/cluster.ts");

  // The since-sync grant is re-armed ONLY when a snapshot arrives. Zeroing it
  // in collectReport (the first shipped version) re-granted a fresh share on
  // every 1s report against totals that refreshed every 10s — share x workers
  // x 10 admissions between snapshots, nearly the per-worker bug again.
  const collectBody = crl.slice(crl.indexOf("collectReport("), crl.indexOf("applyClusterState("));
  ok(!/sinceSync = 0/.test(collectBody),
    "clusterRateLimiter: reporting does not re-arm the grant");
  const applyBody = crl.slice(crl.indexOf("applyClusterState("), crl.indexOf("private evict"));
  ok(/sinceSync = 0/.test(applyBody),
    "…the grant renews with the snapshot, so grant and totals move together");

  // The primary folds+broadcasts at report cadence. On the 10s stats timer, a
  // window shorter than 10s never received a live snapshot — the limiter
  // (correctly) discarded stale windows and silently fell back to per-worker
  // counting: the exact bug being fixed, wearing the fix as a disguise.
  ok(/setInterval\(broadcastRateSync, RATE_SYNC_MS\)/.test(cl),
    "cluster.ts: snapshots go out on their own RATE_SYNC_MS timer");
  ok(!/broadcastRateSync/.test(cl.slice(cl.indexOf("_statsTimer = setInterval"), cl.indexOf("}, 10_000)"))),
    "…not on the 10s stats timer");
  ok(/AI_RATE_WINDOW_MS = 10_000/.test(read("server/aiAnalysisSampler.ts")),
    "…and the AI spend cap's window outlasts the sync round-trip (10s, cap scaled to match)");

  // The window-start hole: until the first snapshot of a window lands, every
  // worker was in the full-limit local fallback — workers x limit through in
  // one sync period, at the top of EVERY window. Last window's measured peer
  // count now splits the fresh headroom for any key with history.
  ok(/i\.windowStart - i\.windowMs/.test(crl) && /prev\.peers/.test(crl),
    "clusterRateLimiter: a previous-window snapshot still contributes its measured peer count");
  ok(/v\.windowStart >= windowStart - this\.windowMs/.test(crl),
    "…and applyClusterState carries recent peer counts across the empty first fold of a new window");
}

// ── 651. List endpoints on growing tables stay bounded ──
{
  console.log("\n[651] No GET route ships an unbounded (or full-row 10k) result set");

  // breach_assessments rows carry several jsonb blobs; the getter was a bare
  // SELECT * ... ORDER BY with no LIMIT, growing without bound per assessment run.
  const bc = stripComments(read("server/breachCalculator.ts"));
  ok(/getBreachAssessments\(tenantId: string, limit = 200\)/.test(bc) && /\.limit\(Math\.min\(Math\.max\(limit, 1\), 1000\)\)/.test(bc),
    "breachCalculator: assessments are capped newest-first");

  // playbook_executions is one row per automation run — the fastest-growing table
  // behind any GET route, and BOTH storage impls were unbounded.
  const st = stripComments(read("server/storage.ts"));
  const execImpls = st.match(/async getPlaybookExecutions\(playbookId: string, limit = 500\)/g) || [];
  ok(execImpls.length >= 2 && /from\(playbookExecutions\)[\s\S]{0,200}?\.limit\(Math\.min\(Math\.max\(limit, 1\), 2000\)\)/.test(st),
    "storage: playbook executions are capped in every implementation");

  // The SLA-breach scan pulled 10k FULL alert rows (jsonb iocs/metadata included)
  // to read seven scalar fields, in arbitrary order — so when the cap bound, WHICH
  // overdue alerts got reported was arbitrary too. Narrow projection, oldest-first:
  // the cap can then only under-report warnings, never hide the worst breaches.
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  ok(/const openAlerts = await db\.select\(\{\s*id: alerts\.id,/.test(ps) &&
     /acknowledgedAt: alerts\.acknowledgedAt,[\s\S]{0,600}?\.orderBy\(alerts\.createdAt\)\s*\.limit\(10000\)/.test(ps),
    "SLA breach scan projects only the fields it reads, oldest-first");

  // Pages that receive a 1-2k row payload must not map every row into the DOM.
  const art = stripComments(read("client/src/pages/artifacts.tsx"));
  ok(/MAX_RENDERED_ARTIFACTS = 100/.test(art) && /visibleArtifacts\.map\(/.test(art) && !/\{filteredArtifacts\.map\(/.test(art),
    "artifacts.tsx renders a capped slice with a 'showing N of M' note");
  const dwm = stripComments(read("client/src/pages/dark-web-monitoring.tsx"));
  ok(/visibleBreaches\.map\(/.test(dwm) && /visibleMentions\.map\(/.test(dwm) &&
     !/\{breaches\.map\(/.test(dwm) && !/\{mentions\.map\(/.test(dwm),
    "dark-web-monitoring.tsx renders capped slices on both tabs");
}

// ── 652. The live cluster harness exists (the only artifact that exercises real IPC) ──
{
  console.log("\n[652] Live cluster verification harness present");
  // Every fleet-aggregation and cluster-rate-limit property in this gate is
  // proven against models and source text. tests/cluster-rate-live.mjs is the
  // one artifact that runs the real cluster.fork() IPC chain end to end —
  // deleting it would leave a wiring mistake (unstarted timer, unregistered
  // message type) invisible to all of the above. First live run 2026-08-01:
  // 3 workers, phase 1 60/60 (cold-start bound 90), phase 2 0/60 admitted.
  ok(existsSync(join(ROOT, "tests/cluster-rate-live.mjs")),
    "tests/cluster-rate-live.mjs exists");
  const live = read("tests/cluster-rate-live.mjs");
  ok(/exsiem_cluster_workers/.test(live) && /phase 2/.test(live) && /Connection: 'close'/.test(live),
    "…and asserts fleet metrics + fleet-gated admission over fresh (kernel-spread) connections");
}

// ── 653. Leadership loss can never strand the advisory lock in the pool ──
{
  console.log("\n[653] Leader election — a demoted leader destroys its session, never pools it");
  const le = stripComments(read("server/leaderElection.ts"));

  // A failed SELECT 1 does not prove the pinned session is dead. Returning a
  // LIVE session to the pool keeps its advisory lock held; from then on every
  // pg_try_advisory_lock in the cluster returns false and the pool's reuse of
  // the stranded session keeps it alive — a permanently LEADERLESS cluster
  // (retention, UEBA, tiering, SOAR schedulers silently stopped on every node,
  // each process believing a peer is leading). Witnessed against real Postgres
  // in tests/leader-lock-stranding.test.ts.
  const demote = le.slice(le.indexOf("Leader session lost"), le.indexOf("copyPool.connect()"));
  ok(/_client\.release\(true\)/.test(demote) && !/_client\.release\(\)/.test(demote),
    "leaderElection: liveness failure DESTROYS the pinned session so PG frees the lock");
  ok(/catch \(e: any\) \{[\s\S]{0,400}?client\.release\(true\)/.test(le),
    "…an acquisition error destroys its connection too (a grant could be stranded mid-error)");
  ok(/finally\(\(\) => \{ try \{ c\.release\(true\); \} catch \{\} \}\)/.test(le),
    "…and shutdown destroys the pinned connection even when the explicit unlock fails");
  ok(existsSync(join(ROOT, "tests/leader-lock-stranding.test.ts")),
    "…with the real-Postgres witness checked in");
}

// ── 654. The Closed Offenses tab sees closed offenses at any scale ──
{
  console.log("\n[654] Multi-status offense filter is validated; the artifacts tab uses it");

  // /api/offenses?status=a,b,c must validate every value against the real
  // vocabulary — an unvalidated split would let a junk value drop the predicate
  // and silently widen the filter to ALL offenses.
  const rt = stripComments(read("server/routes.ts"));
  ok(/statusParam\.includes\(","\)/.test(rt) &&
     /OFFENSE_STATUSES\.includes\(v\)/.test(rt) &&
     /if \(statuses\.length\) conds\.push\(inArray\(offensesTable\.status, statuses\)\)/.test(rt),
    "routes: comma-separated status lists are validated before hitting the query");

  // The artifacts page's Closed Offenses tab must ask the server for closed rows.
  // Filtering the default newest-500-of-any-status page client-side made closed
  // offenses vanish once a tenant carried enough open ones.
  const art = stripComments(read("client/src/pages/artifacts.tsx"));
  ok(/status=resolved,closed,false_positive/.test(art) &&
     !/offenses\.filter\(\(o: Offense\) => closedStatuses\.includes/.test(art),
    "artifacts.tsx: the closed tab queries closed statuses server-side");

  // api-coverage must be able to authenticate against a POPULATED database, or
  // the serial suite can never run it green and the 353-endpoint sweep silently
  // stops guarding anything.
  const cov = stripComments(read("tests/api-coverage.test.ts"));
  ok(/async function provisionAdminUser/.test(cov) &&
     /ON CONFLICT ON CONSTRAINT users_email_unique DO UPDATE/.test(cov) &&
     /login\.status !== 200 && !process\.env\.EXSIEM_TEST_EMAIL/.test(cov),
    "api-coverage self-provisions its admin when the DB already has users");
}

// ── 655. Every parser's output is a legal event, and coverage only grows ──
{
  console.log("\n[655] Parser universe — dispatch-level shape guarantees + coverage ratchet");
  const lp = read("server/logParsers.ts");

  // Dozens of parsers returned the vendor's raw ISO STRING as `timestamp` —
  // NormalizedLog.timestamp was a type lie at runtime, and the first consumer
  // to call .getTime()/.toISOString() owned the crash instead of the parser
  // that caused it. The clamp in parseLogLine now coerces every in-range
  // timestamp to the Date it already computed, fixing all ~3,838 parsers
  // (tested and untested alike) at the one place they all pass through.
  ok(/Coerce the TYPE, not just the range/.test(lp) && /result\.timestamp = ts;/.test(lp),
    "logParsers: the dispatch clamp coerces string/number timestamps to a real Date");

  // The universe harness is the only thing executing all ~3,838 gates under
  // adversarial input and validating the shape of everything claimed.
  ok(existsSync(join(ROOT, "tests/parser-universe.test.ts")),
    "tests/parser-universe.test.ts exists (crash battery + shape sweep + ratchet)");
  const pu = read("tests/parser-universe.test.ts");
  ok(/const FLOOR = \d+;/.test(pu) && /exercised\.length >= FLOOR/.test(pu),
    "…and pins claim-coverage with a ratchet floor that can only be raised");
  ok(existsSync(join(ROOT, "tests/fixtures/parser-coverage-gaps.txt")),
    "…with the uncovered-parser backlog checked in as a trackable artifact");
}

// ── 656. No parser emits a NaN or out-of-range port (systemic safePort) ──
{
  console.log("\n[656] Parser port fields are NaN/range-safe across the universe");
  const lp = read("server/logParsers.ts");
  // netflow-json shipped `parseInt(dst_port || 0)` — NaN on an empty or
  // service-name port, which flow collectors emit routinely, poisoning range
  // queries and the ClickHouse UInt16 column. The fuzz found 12 more parsers
  // with the same class; the fix wrapped ~88 port sites in safePort().
  // safePort is the single funnel; count its use as evidence the systemic wrap
  // is in place (was ~46 sites, now ~134). The FUZZ below is the real proof
  // that no bad value survives — a regex can't prove absence, a fuzz can.
  const safeCount = (lp.match(/port: safePort\(/g) || []).length;
  ok(safeCount >= 120,
    `logParsers: port values funnel through safePort at ~every site (${safeCount} — was 46 before the systemic wrap)`);
  // The universe harness fuzzes this permanently.
  ok(/numeric-field fuzz/.test(read("tests/parser-universe.test.ts")),
    "…and the numeric-field fuzz in parser-universe keeps it enforced");
}

// ── 657. The parser dispatch prefilter is present and sound ──
{
  console.log("\n[657] Parser dispatch prefilter — necessary-literal 3-gram index");
  const lp = read("server/logParsers.ts");
  // Two linear chains (~2,741 vendor sites + ~800 object-parser sites) ran
  // EVERY gate on a line matching no vendor: 736 lines/sec measured. Each site
  // now carries a necessary-literal precheck against a per-line 3-gram index.
  ok(/function _ng3\(/.test(lp) && /const NG = /.test(lp)
     && /_ng3\(trimmed\.toLowerCase\(\)\)/.test(lp),
    "logParsers: the 3-gram dispatch index exists and is built per line");
  const sites = (lp.match(/NG\.has\(/g) || []).length;
  ok(sites >= 2000,
    `…and guards the dispatch at scale (${sites} prefilter checks across both chains)`);

  // SOUNDNESS is the whole risk: the prefilter must be a NECESSARY condition,
  // never a sufficient one — the original gate still runs on every candidate.
  ok(/NECESSARY condition, never a sufficient one/.test(lp),
    "…documented as necessary-only, so nobody 'optimises' it into a replacement gate");
  // The index is built at first use, not at entry: JSON/CEF/LEEF/syslog lines
  // return from the generic parsers above and must not pay for it.
  ok(/Built HERE, not at the top/.test(lp),
    "…and is built lazily at first use, so generically-claimed lines don't pay for it");

  ok(existsSync(join(ROOT, "tests/parser-throughput.bench.mjs")),
    "…with the throughput benchmark checked in so a re-linearisation is visible");
}

// ── 658. Parser identity fields hold real values, not placeholders ──
{
  console.log("\n[658] Parser field quality — IP / user funnels");
  const lp = read("server/logParsers.ts");
  // source_ip / destination_ip are text columns, so a non-address flows into
  // storage silently and poisons every IP-keyed feature at once: threat intel,
  // geo, correlation, UEBA entities, watchlists. And a placeholder username
  // ("N/A", "unknown", "") INVENTS an entity UEBA will baseline. Both are now
  // funnelled through one guard each, covering the untested long tail too.
  ok(/export function safeIp\(/.test(lp) && /export function safeUser\(/.test(lp),
    "logParsers: safeIp and safeUser exist as the single funnels");
  const ipSites = (lp.match(/(?:sourceIp|destinationIp): safeIp\(/g) || []).length;
  const userSites = (lp.match(/user: safeUser\(/g) || []).length;
  ok(ipSites >= 4000 && userSites >= 1500,
    `…and every identity field flows through them (${ipSites} IP sites, ${userSites} user sites)`);
  ok(/A 6-group MAC has neither/.test(lp),
    "…with MACs explicitly rejected (Zeek dhcp.log put one in destinationIp)");

  // Zeek TSV logs do not share one column layout; a positional read of dhcp /
  // files / weird records wrote a MAC, a UID and a weird-name into IP/protocol.
  ok(/const connShaped =/.test(lp) && /protoToken/.test(lp),
    "logParsers: parseZeek verifies conn shape before trusting positional columns");

  ok(/curated vendor lines carry meaningful values/.test(read("tests/parser-universe.test.ts")),
    "…and the field-quality audit keeps it enforced on every curated vendor line");
}

// ── 659. Year-less timestamps infer the most recent year, never a future one ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // RFC-3164 (and Snort fast-alert, and klog) carry no year. Stamping the CURRENT
  // year is wrong whenever the month/day is later in the year than today — an
  // "Oct 15" line read on Aug 1 is from LAST October. The old rule special-cased
  // only December-in-January, so every other backdated month landed months in the
  // FUTURE: sorted to the top of every time-ordered view, outside every retention
  // window, unjoinable by any time-windowed correlation rule. One shared helper
  // now decides the year for every year-less format in the file.
  ok(/export function _yearlessUtcMs\(/.test(lp),
    "logParsers: one shared helper infers the year for every year-less timestamp format");
  ok(/_YEARLESS_FUTURE_TOLERANCE_MS/.test(lp) && /_YEARLESS_STALE_MS/.test(lp),
    "…with an explicit device-clock-skew tolerance and a stale-archive guard, not a bare month comparison");
  // The three ad-hoc year-inference sites must be gone: two of them also built the
  // date from a STRING ("Oct 15 14:22:31 2026"), which V8 reads in the SERVER's
  // local timezone — the exact off-by-offset bug _parseRfc3164Utc exists to prevent.
  ok(!/new Date\(`\$\{[^}]*\} \$\{new Date\(\)\.getFullYear\(\)\}`\)/.test(lp),
    "logParsers: no year-less timestamp is built by string-concatenating the current year (reads in server-local time)");
  ok(!/Date\.UTC\(new Date\(\)\.getUTCFullYear\(\)/.test(lp),
    "logParsers: no parser pins the current year directly — all go through _yearlessUtcMs");
  // Both lanes must agree, or the same raw line is dated differently depending on
  // which pipeline handled it.
  const gp = read("go-processor/internal/parser/parser.go");
  ok(/func yearlessUTC\(/.test(gp) && /yearlessFutureTolerance/.test(gp) && /yearlessStale/.test(gp),
    "go-processor: the Go lane mirrors the same year-less inference (lane parity on timestamps)");
  ok(/all 12 RFC-3164 months infer the most recent occurrence/.test(read("tests/parser-universe.test.ts")),
    "…and every month is exercised so the guarantee holds whatever date CI runs on");
}

// ── 660. `source` stays a low-cardinality origin label ───────────────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  // `source` is a groupBy dimension on the analytics endpoints (routes.ts
  // ?groupBy=source). The Azure parser emitted the full ARM resource path — a
  // ~120-char per-VM/per-vault/per-tenant string — so every Azure resource became
  // its own group: "top sources" degenerated into a list of one-event resources
  // and the aggregate "azure produced N events" was unreachable.
  ok(!/source: obj\.resourceId/.test(lp),
    "logParsers azure: the ARM resource path must not be used as `source` (unbounded groupBy cardinality)");
  ok(/source: "azure",/.test(lp),
    "…azure emits a short vendor token like every other parser");
}

// ── 661. The JSON dispatch prefilter must not be defeated by a \u-escaped key ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // The JSON lane is the one place where the prefilter and the real gate read
  // DIFFERENT text: the gates inspect the PARSED object, the 3-gram index is
  // built from the RAW line. JSON permits any key character as a \u escape,
  // which JSON.parse resolves — so the gate sees the key, the index does not,
  // and a parser that would have claimed the line is skipped. Escaping one
  // character of one key across the corpus reproduced this 225 times, including
  // lines routed to the WRONG parser, not merely dropped to the generic handler.
  // When an escape is present the index answers "maybe" to everything.
  ok(/function _ng3Json\(/.test(lp) && /_NG_ANY/.test(lp),
    "logParsers: the JSON prefilter index falls back to match-everything when the line carries a \\u escape");
  ok(/const NG = _ng3Json\(line\);/.test(lp),
    "…and parseJSON uses that guarded index, not the raw _ng3");
  // A TEXT line's gates match the same raw text the index is built from, so they
  // fail on an escaped form too and the unguarded index is correct — and cheaper.
  // A JSON DOCUMENT reaching this chain is different: the *Json parsers here read
  // the PARSED object, where an escaped key is present though the raw-text index
  // never saw it. Guarded index for JSON documents, unguarded for text.
  ok(/const NG = trimmed\.charCodeAt\(0\) === 123[\s\S]{0,80}\? _ng3Json\(trimmed\)[\s\S]{0,40}: _ng3\(trimmed\.toLowerCase\(\)\);/.test(lp),
    "…while the vendor text chain uses the guarded index only for JSON documents, keeping the cheap one for text");
  ok(/escaped-key mutations route exactly as the unescaped line does/.test(read("tests/parser-universe.test.ts")),
    "…with every corpus line's escaped-key mutations checked against its plain routing");
}

// ── 662. Windows specialist parsers must not be shadowed by the generic one ──
{
  const lp = stripComments(read("server/logParsers.ts"));
  // Dispatch is source-ordered. parseWindowsEventLog sits near the TOP of the chain
  // and claims ANY line carrying a recognizable EventID; every richer Windows parser
  // is defined thousands of lines later, so for text/XML input they were structurally
  // unreachable. A 4104 arrived as a flat info-level "Windows Event 4104" with the
  // deobfuscated script body discarded — PowerShell script-block logging is among the
  // highest-value Windows telemetry there is — and a 4662 carrying the
  // DS-Replication-Get-Changes GUID (DCSync) was indistinguishable from routine
  // directory access.
  ok(/const WIN_SPECIALIST: Record<string, \(line: string\) => NormalizedLog \| null>/.test(lp),
    "logParsers: parseWindowsEventLog hands owned Event IDs to their specialist parser");
  ok(/const specialist = WIN_SPECIALIST\[eid\];/.test(lp) && /if \(sp\) \{/.test(lp),
    "…and falls through to the generic path when the specialist declines");
  // The hand-off must not lose what the generic path already extracted — the
  // specialists stamp their own timestamp/hostname and would otherwise drop the
  // envelope fields.
  ok(/timestamp: time \? winTs : sp\.timestamp/.test(lp) && /sourceIp: sp\.sourceIp \?\? srcIp/.test(lp),
    "…backfilling the envelope fields the specialist does not parse itself");
  // The DCSync property GUIDs are the detection; without them a 4662 is inert.
  ok(/DCSYNC_GUIDS/.test(lp) && /1131f6aa-9c07-11d1-f79f-00c04fc2dcd2/.test(lp),
    "logParsers: 4662 surfaces the DS-Replication-Get-Changes GUIDs (DCSync)");
  // Fields that ARE the detection for their event and were previously dropped.
  for (const [needle, why] of [
    ["LogonType", "4624/4625 LogonType — the most-used Windows detection predicate"],
    ["SubStatus", "4625 SubStatus — the real failure reason, not the generic Status"],
    ["TicketEncryptionType", "4769 RC4 ticket encryption — Kerberoasting"],
    ["ServiceFileName", "4697/7045 service image path — the persistence payload"],
    ["RelativeTargetName", "5145 SMB relative target — the accessed path"],
  ] as const) {
    ok(new RegExp(needle).test(lp), `logParsers: Windows parser extracts ${why}`);
  }
  ok(/specialist reachable, payload field and event time survive/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block asserting each payload field survives end-to-end");
}

// ── 663. Protocol is normalised to one canonical spelling on BOTH lanes ──────
{
  const lp = stripComments(read("server/logParsers.ts"));
  // Every parser passed the vendor's raw protocol token through, so the same
  // protocol was stored as "tcp", "TCP" and "Tcp", and FortiGate/CEF/LEEF/OPNsense
  // stored the raw IANA number ("6"). A rule written `protocol=tcp` matched only
  // the sources that happened to use that exact spelling.
  ok(/export function safeProto\(/.test(lp) && /_IANA_PROTO/.test(lp),
    "logParsers: protocol values go through a normalising funnel with an IANA number map");
  const wrapped = (lp.match(/protocol: safeProto\(/g) || []).length;
  ok(wrapped >= 90, `…applied across the parser universe (${wrapped} sites)`);
  ok(!/protocol: "[^"]*[A-Z]/.test(lp),
    "…and no parser hardcodes an upper-case protocol literal");
  // The Go lane must fold identically or the same raw line yields "tcp" on one
  // pipeline and "6" on the other.
  const gp = read("go-processor/internal/parser/parser.go");
  ok(/func normProto\(/.test(gp) && /ianaProto/.test(gp),
    "go-processor: the Go lane mirrors the same protocol normalisation");
  // The parity harness compared sourceIp/destIp/port/user only, which is exactly
  // why the lanes were able to drift on protocol unnoticed.
  ok(/\["protocol", \(r\) => r\.protocol\]/.test(read("tools/parity-go-node.mjs")),
    "…and protocol is part of the enforced Go/Node identity contract");
  ok(/protocol values in one canonical spelling/.test(read("tests/parser-universe.test.ts")),
    "…with every curated corpus line checked for casing and raw IANA numbers");
}

// ── 664. Identity: a failed sign-in must not be shaped like a successful one ──
{
  const lp = stripComments(read("server/logParsers.ts"));
  // Azure AD writes resultType as a NUMERIC error-code string ("0" success,
  // "50126" bad password); comparing it against the literal "Failure" never
  // matched, so every sign-in — success and failure alike — came out info with
  // action "Sign-in activity". The 0-is-falsy trap on properties.status.errorCode
  // is the same bug in numeric form and is compared explicitly.
  ok(/function _azureFailed\(obj: any\): boolean/.test(lp) && /if \(typeof ec === "number"\) return ec !== 0;/.test(lp),
    "logParsers azure: failure is decided by numeric resultType/errorCode, not a string compare (0 is a SUCCESS, not falsy)");
  // The dedicated sign-in parser is defined later in the file than parseAzureLog,
  // so source-ordered dispatch meant it never ran for Azure Monitor sign-in exports.
  ok(/_AAD_SIGNIN_CATEGORIES/.test(lp) && /const signIn = parseAzureADSignIn\(obj\);/.test(lp),
    "logParsers azure: sign-in categories are handed to the dedicated sign-in parser");
  // Okta target[] was read only for an AppInstance displayName, discarding the
  // target USER — the entire signal for an admin deactivating someone else's MFA.
  ok(/const targetUsers = Array\.isArray\(obj\.target\)/.test(lp) && /otherTargets/.test(lp),
    "logParsers okta: the target USER is surfaced, and only when it differs from the actor");
  // OneLogin's Events API sends a numeric event_type_id and puts the description
  // in `notes`; it sends no event_type string, so the message rendered as " by unknown".
  ok(/obj\.notes \|\| ""/.test(lp),
    "logParsers onelogin: the API's `notes` description reaches the message");
  ok(/failures evident, target identity preserved/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block asserting failure and success are distinguishable");
}

// ── 665. Vendor gates must not key on universal field names ─────────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  // `Type` and `HostName` are universal field names, not One Identity markers.
  // Accepting them meant any JSON carrying Type + User was claimed as Safeguard —
  // observed on a real CyberArk PAS record, which was filed under the wrong PAM
  // product with its Safe / TargetUser / ActionType dropped. Mis-attributed
  // telemetry is worse than unparsed telemetry: it looks trustworthy.
  ok(!/const eventType = obj\.EventType \?\? obj\.event_type \?\? obj\.Type/.test(lp),
    "logParsers oneIdentity: a bare `Type` must not qualify a record as One Identity Safeguard");
  ok(/!obj\.Asset && !obj\.AssetName && !obj\.TicketNumber/.test(lp),
    "…the gate requires a field actually distinctive of Safeguard");
  ok(/cyberark and one-identity each claim their own records/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block proving neither vendor steals the other's records");
}

// ── 666. Shorthand object properties must not bypass the identity funnels ────
{
  const lp = stripComments(read("server/logParsers.ts"));
  // The safeIp/safeUser/safePort/safeProto funnels were applied to the
  // `field: expression` form only. JavaScript shorthand — a bare `user,` meaning
  // `user: user` — looks nothing like that pattern, so 199 emission sites inside
  // real parser results were never funnelled. parseDatabricksJson was one of them
  // and emitted a NUMERIC user (obj.userId is numeric in Databricks audit logs),
  // which breaks identity correlation and every string operation downstream. Found
  // only once corpus coverage reached that parser — inspection had missed it twice.
  const shorthand = (lp.match(/\n\s*(?:user|sourceIp|destinationIp|port|protocol),(?=\s*\n)/g) || [])
    .length;
  // A few shorthand uses remain in NON-parser helper objects, which must not be
  // wrapped; what matters is that none survive inside a parser result.
  const results = lp.split("return {").filter((b) => b.includes("parserUsed:"));
  const leaked = results.filter((b) => /\n\s*(?:user|sourceIp|destinationIp|port|protocol),(?=\s*\n)/.test(b.slice(0, 2000)));
  ok(leaked.length === 0,
    `logParsers: no parser result emits an identity field via un-funnelled shorthand (${shorthand} shorthand uses remain outside parser results)`);
  ok(/user: safeUser\(user\)/.test(lp),
    "…the shorthand form is rewritten to pass through the funnel");
}

// ── 667. EDR: the process command line must reach the event ─────────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  // `endpoint_id` was listed as a Sophos-distinctive marker. It is Cortex XDR's
  // PRIMARY field, and parseSophosCentral sits ~47,000 lines ahead of
  // parseCortexXDR, so every Cortex telemetry record was claimed as Sophos —
  // wrong vendor, endpoint_id written into hostname, user/IP/command line dropped.
  ok(/const sophosType = typeof obj\.type === "string" && obj\.type\.startsWith\("Event::"\)/.test(lp),
    "logParsers sophos: the gate uses the Sophos Event:: type namespace, not the shared endpoint_id");
  ok(!/if \(!obj\.endpoint_type && !obj\.endpoint_id && !obj\.customer_id/.test(lp),
    "…a bare endpoint_id no longer qualifies a record as Sophos Central");
  // The command line is what nearly every process-execution rule matches on.
  ok(/obj\.ProcessCommandLine \|\| obj\.InitiatingProcessCommandLine/.test(lp),
    "logParsers defender: ProcessCommandLine reaches the message");
  // Asserts the PROPERTY — the command line reaches the message — rather than
  // one spelling of it. This previously pinned the literal `obj.process_cmdline
  // || ""`, so a refactor that kept the behaviour and added a length cap failed
  // the gate while a change that silently dropped the field to a different
  // expression would have passed. An invariant that tracks syntax instead of
  // meaning teaches people to restore the syntax.
  ok(/obj\.process_cmdline/.test(lp),
    "logParsers carbonblack: endpoint-event records build a real message, not a raw JSON dump");
  // CB Cloud's `reason` is a generic sentence ("The process was detected by a
  // watchlist"). It must not SUPPRESS the process context the way an `||` chain
  // did — the one field with no discriminating content was hiding every field
  // that had some.
  ok(!/message: obj\.reason \|\| obj\.alert_type\s*\n?\s*\|\|/.test(lp),
    "…and `reason` is additive, never an || chain that suppresses the process and command line");
  ok(/obj\.ioc_hit/.test(lp),
    "…while WATCHLIST alerts carry ioc_hit, where their only evidence lives");
  ok(/obj\.process_username/.test(lp),
    "…and process_username reaches the user field");
  ok(/obj\.agentRealtimeInfo\?\.agentComputerName/.test(lp),
    "logParsers sentinelone: the v2.1 threats API nests the endpoint under agentRealtimeInfo");
  ok(/defender \/ cortex \/ carbonblack \/ sentinelone \/ sophos each keep their payload/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block proving each vendor keeps its payload and its own records");
}

// ── 668. Product gates must require a marker of THAT product ────────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  // Four gates claimed on shapes that many products share, so a single
  // BeyondTrust ProcessLaunch denial was in turn rendered as Carbon Black App
  // Control, then Jamf, then Prisma Cloud — each time under the wrong vendor with
  // that vendor's own fields empty. A certificate parser must require a
  // certificate, an Apple-device parser an Apple device id, a cloud-posture parser
  // a cloud resource.
  ok(/!obj\.CertificateGuid && !obj\.Serial && !obj\.Thumbprint/.test(lp),
    "logParsers venafi: requires a certificate-shaped field, not the generic EventType+Result");
  ok(/!obj\.fileCatalogId && !obj\.installerFileName/.test(lp),
    "logParsers cbAppControl: requires file state / enforcement level, not a bare policyName");
  ok(/const jamfMarker = obj\.jssID/.test(lp),
    "logParsers jamf: requires an Apple device id or Jamf marker, not a bare policyName");
  ok(/A Prisma Cloud alert ALWAYS names a cloud resource/.test(read("server/logParsers.ts")),
    "logParsers prismaCloud: requires a cloud resource, not policyName+status");
  ok(/const jcUser = obj\?\.username \|\| obj\?\.initiated_by\?\.username \|\| obj\?\.initiated_by\?\.email/.test(lp),
    "logParsers jumpcloud: Directory Insights names the principal initiated_by.email");
  ok(/delinea \/ venafi \/ jumpcloud each claim their own records/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block proving each vendor keeps its own records and loses none");
}

// ── 669. The test runner's timeout kills the whole process TREE ──────────────
{
  console.log("\n[669] run-tests timeout takes down the spawned tree, not just the wrapper");
  const rt = stripComments(read("tools/run-tests.cjs"));
  // spawn("npx", …) interposed a shell: the 300s killer SIGKILLed npx, the real
  // node grandchild survived at 100% CPU holding the inherited stdio pipes, so
  // `close` never fired and the runner hung on the very test the timeout was
  // meant to skip (observed: 72 minutes on a wedged prefilter test).
  ok(!/spawn\("npx"/.test(rt), "runner no longer spawns through npx's shell chain");
  ok(/detached: true/.test(rt) && /process\.kill\(-child\.pid, "SIGKILL"\)/.test(rt),
    "…the child runs in its own process group and timeout kills the GROUP");
  ok(/child\.on\("exit"/.test(rt) && /TIMEOUT/.test(rt),
    "…and a leaked-pipe straggler can no longer block the runner (exit fallback + TIMEOUT label)");

  // Leaked test tenants are not inert: seedOutOfBoxRules tops EVERY tenant up
  // to the full pack on boot, so leaks compound into ~100k correlation_rules.
  ok(/looksLikeTestTenant/.test(stripComments(read("tools/cleanup-test-tenants.cjs"))),
    "cleanup-test-tenants tool exists for the tenant-leak failure mode");

  // Both cleanup tools must FAIL CLOSED: never delete on a guess. Each requires
  // (a) a hard KEEP allowlist and (b) a positive test-shape match; a subject that
  // is neither is reported and left alone. And each defaults to a dry run — the
  // destructive path is gated behind an explicit --delete.
  const tenantTool = stripComments(read("tools/cleanup-test-tenants.cjs"));
  const userTool = stripComments(read("tools/cleanup-test-users.cjs"));
  ok(/const KEEP = new Set\(/.test(tenantTool) && /const KEEP = new Set\(/.test(userTool),
    "both cleanup tools have a hard KEEP allowlist");
  ok(/loadadmin@test\.local/.test(userTool) && /system@exsiem\.local/.test(userTool),
    "cleanup-test-users allowlists the shared tooling admin + the system account");
  ok(/looksLikeTestUser/.test(userTool) && /left alone/.test(userTool),
    "cleanup-test-users requires a positive test-shape match, else leaves the user alone");
  for (const [name, t] of [["tenants", tenantTool], ["users", userTool]]) {
    ok(/--delete/.test(t) && /Dry run/.test(t),
      `cleanup-test-${name} defaults to a dry run (destructive path behind --delete)`);
  }
  // A NOT NULL FK to a deleted user can't be nulled — its child row must be
  // deleted, or the user delete fails and leaks. The user tool honors nullability.
  ok(/attnotnull/.test(userTool) && /SET \$\{col\} = NULL/.test(userTool),
    "cleanup-test-users detaches nullable references and deletes NOT NULL child rows");
}

// ── 670. A security control's BLOCK must never be stored as a success ───────
{
  const lp = stripComments(read("server/logParsers.ts"));
  // The worst thing a parser can do is record a block as a success: the alert
  // never fires, and the event that IS recorded says the traffic was allowed.
  ok(/\/DENIED\|DENY\/i\.test\(m\[3\]\)/.test(lp),
    "logParsers squid: the verdict comes from the result code, not from the HTTP method");
  // Salesforce's success sentinel LITERALLY CONTAINS the word ERROR, so a
  // substring test marks every successful login as a failure.
  ok(/LOGIN_NO_ERROR\|SUCCESS\|OK/.test(lp) && /const isSuccess =/.test(lp),
    "logParsers salesforce: LOGIN_NO_ERROR is matched as SUCCESS before any /error/ test");
  // Cloud Armor and Firewall Rules Logging state the verdict outside protoPayload.
  ok(/function _gcpVerdict\(obj: any\)/.test(lp)
     && /jsonPayload\?\.enforcedSecurityPolicy\?\.outcome/.test(lp)
     && /obj\?\.jsonPayload\?\.disposition/.test(lp),
    "logParsers gcp: Cloud Armor outcome and firewall disposition both reach action/level");
  ok(/obj\.httpRequest\?\.remoteIp/.test(lp),
    "…and the load-balancer client IP is read, so a WAF block can be pivoted to its host");
  // auditd SYSCALL success=no is the whole point of the audit rule.
  ok(/const auditFailed = typeof auditSuccess === "string"/.test(lp),
    "logParsers auditd: SYSCALL success=no raises level and is marked in the message");
  ok(/const UNSET = "4294967295";/.test(lp),
    "…and the uid=4294967295 UNSET sentinel is never emitted as a username");
  ok(/squid \/ gcp-armor \/ gcp-firewall \/ auditd \/ salesforce: verdict preserved/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block pairing each BLOCK against its ALLOW and requiring them to differ");
}

// ── 671. Shadowed specialists must be reachable and keep their payload ──────
{
  const lp = stripComments(read("server/logParsers.ts"));
  // objectRef.subresource is what separates a routine API call from the dangerous
  // one: `kubectl exec` is verb=create on pods/EXEC, a token mint is
  // serviceaccounts/TOKEN. Dropping it made both byte-identical to a pod create.
  ok(/const sub = obj\.objectRef\?\.subresource;/.test(lp),
    "logParsers k8s: objectRef.subresource reaches the message and the action");
  ok(/const imp = obj\.impersonatedUser\?\.username;/.test(lp),
    "logParsers k8s: impersonatedUser is surfaced — a call authorised as system:masters must not show only the human");
  // Zscaler's feeds share the envelope but NOT the key names inside it.
  ok(/e\.ClientIP \|\| e\.clientpublicIP/.test(lp),
    "logParsers zscaler: the NSS envelope branch reads the WEB feed's key names, not only the firewall's");
  // NSG flow records carry resourceId + category, so parseAzureLog claimed them.
  ok(/const nsg = parseAzureNSGFlowJson\(obj\);/.test(lp),
    "logParsers azure: NSG flow records are handed to the flow parser, not swallowed by the generic Azure path");
  // Azure Monitor ships diagnostics inside {"records":[…]}.
  ok(/Array\.isArray\(obj\.records\) && obj\.records\.length === 1/.test(lp),
    "logParsers: the single-record Azure Monitor envelope is unwrapped");
  ok(/a multi-record blob is genuinely N/.test(read("server/logParsers.ts")),
    "…and the multi-record case is left to the ingest path rather than silently taking records[0]");
  ok(/k8s-audit \/ zscaler-web \/ azure-nsg reach their own parser/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block proving each specialist runs and keeps its payload");
}

// ── 672. Cloud audit must keep the OTHER party, not just the actor ──────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  // `user` is the ACTOR. Without the TARGET, CreateAccessKey for a backdoor
  // principal is indistinguishable from a user rotating their own key, and a
  // cross-account AssumeRole shows only the caller.
  ok(/function cloudTrailTargetMarkers\(obj: any\): string/.test(lp),
    "logParsers cloudtrail: the target principal of an identity mutation reaches the message");
  ok(/crossAccount=\$\{caller\}->\$\{target\}/.test(lp),
    "…and a role assumption into a DIFFERENT account is flagged as the hop it is");
  // GuardDuty EKS findings use a third action shape.
  ok(/const k8sCall = obj\.service\?\.action\?\.kubernetesApiCallAction;/.test(lp),
    "logParsers guardduty: the Kubernetes action shape is read (actor, remote IP, cluster)");
  ok(/const dnsReq = obj\.service\?\.action\?\.dnsRequestAction;/.test(lp),
    "…and DNS_REQUEST / PORT_PROBE name the indicator rather than the victim's own address");
  ok(/cloudtrail target\/cross-account and guardduty EKS actor preserved/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block that also proves a SAME-account assumption is not falsely flagged");
}

// ── 738. PostgreSQL resilience: self-heal in dev, systemd hardening in prod ──
{
  console.log("\n[670] PostgreSQL comes back on its own after a kill");

  // Dev containers checkpoint/restore with a SIGKILL to the postmaster, and a
  // background watchdog dies with the same event it guards against. The heal
  // must be a stateless, idempotent script (wired to harness hooks) that no-ops
  // fast when healthy and degrades silently where PostgreSQL is absent.
  const ep = read("tools/ensure-postgres.sh");
  ok(/pg_isready -q 2>\/dev\/null && exit 0/.test(ep),
    "ensure-postgres: healthy path is a single probe, then exit");
  ok(/command -v pg_ctlcluster >\/dev\/null 2>&1 \|\| exit 0/.test(ep),
    "…and it is inert on machines without PostgreSQL");
  ok(/auto-restart FAILED/.test(ep),
    "…and a failed heal is reported, never silent");

  // Production: the install path must guarantee the database restarts after an
  // OOM-kill AND survives long WAL replay — systemd's default 90s
  // TimeoutStartSec kills PostgreSQL mid-recovery and crash-loops it.
  const pt = read("scripts/pg-tune.sh");
  ok(/Restart=always/.test(pt) && /RestartSec=5/.test(pt),
    "pg-tune: systemd drop-in guarantees restart after any kill");
  ok(/TimeoutStartSec=600/.test(pt),
    "…with recovery headroom so WAL replay is never killed mid-flight");

  // wal_compression compresses FULL-PAGE IMAGES, so it must be version-aware: the
  // `zstd`/`lz4` method names only exist from PG 15, and an unrecognised value
  // makes the server REFUSE TO START. A tuning script must never be able to
  // produce a config that won't boot, so the major version is detected and the
  // pre-15 path falls back to the boolean form.
  ok(/PG_MAJOR=/.test(pt) && /if \[\[ "\$PG_MAJOR" -ge 15 \]\]; then WAL_COMPRESSION="zstd"; else WAL_COMPRESSION="on"; fi/.test(pt),
    "pg-tune: wal_compression is version-aware (zstd only on PG 15+, never a value that stops the server booting)");
  ok(/wal_compression = \$\{WAL_COMPRESSION\}/.test(pt),
    "…and is actually emitted into the config");
  // Measured, and recorded so the asymmetry cannot be forgotten: it does ~nothing
  // for append-only INSERT (new pages carry no FPI) and ~55% for UPDATE.
  ok(/0\.1% — no benefit/.test(pt) && /55% less/.test(pt),
    "…with the measured INSERT-vs-UPDATE asymmetry recorded at the setting");

  // pg_stat_statements: postmaster-context, so it needs the restart pg-tune
  // already performs; the extension itself is created by dbOptimize at boot.
  ok(/shared_preload_libraries = 'pg_stat_statements'/.test(pt),
    "pg-tune: preloads pg_stat_statements (without it, 'which query is slow' is guesswork)");
  ok(/CREATE EXTENSION IF NOT EXISTS pg_stat_statements/.test(read("server/dbOptimize.ts")),
    "…and dbOptimize creates the extension at boot (skipped harmlessly when not preloaded)");
}

// ── 673. Database logs must distinguish a failed logon from a successful one ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  // Oracle's STATUS is the return code (0 success, 1017 invalid credentials).
  ok(/const oraFailed = !!oraStatus && oraStatus !== "0";/.test(lp),
    "logParsers oracle: STATUS decides the outcome — a failed SYSDBA logon must not look like a success");
  // The Enterprise Audit plugin nests status under connection_data, not connection.
  ok(/obj\.connection_data\?\.status \?\? obj\.connection\?\.status/.test(lp),
    "logParsers mysql: status is read from connection_data (the key the plugin actually emits)");
  ok(/obj\.login\?\.ip \|\| obj\.account\?\.host/.test(lp),
    "…and the client address is read, so a brute-force source can be identified");
  // users[] is EMPTY on a failed auth; the attempted principal is param.user.
  ok(/obj\.users\?\.\[0\]\?\.user \|\| obj\.param\?\.user/.test(lp),
    "logParsers mongodb: the ATTEMPTED principal is kept, so sprayed usernames are distinguishable");
  // csvlog is CSV, and the statement column contains commas and doubled quotes.
  ok(/function _pgCsvSplit\(line: string\)/.test(lp) && /function parsePostgreSQLCsvlog/.test(lp),
    "logParsers postgres: csvlog is parsed as RFC-4180 CSV, not split on commas");
  ok(/sqlState === "28P01" \|\| sqlState === "28000"/.test(lp),
    "…and the authentication sqlstates are recognised as auth failures");
  ok(/oracle \/ mysql \/ mongodb \/ postgres-csvlog keep the outcome and the principal/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block pairing each failure against its success");
}

// ── 674. Mail/DLP: the verdict, the payload and every recipient ─────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  // `route` is inbound/outbound — a DIRECTION. Testing it before `status` meant a
  // policy-HELD message was indistinguishable from a delivered one.
  ok(/reject\|held\|bounce\|block\|quarantin\/i\.test\(String\(obj\.status \?\? ""\)\)/.test(lp),
    "logParsers mimecast: the STATUS decides the verdict, not the inbound/outbound route");
  // malwareScore is the reason TAP exists.
  ok(/const ppMalware = Number\(obj\.malwareScore \?\? 0\);/.test(lp),
    "logParsers proofpoint: malwareScore is read — a MALWARE-blocked message must not be info");
  ok(/obj\.recipient\.slice\(0, 10\)/.test(lp),
    "…and every recipient is surfaced, not just element 0 (the blast radius of a phishing wave)");
  // A bare IncidentId is not a Defender marker; M365 DLP carries one too.
  ok(/const isDlpRecord = typeof obj\.Operation === "string" && \/\^Dlp\/i\.test\(obj\.Operation\);/.test(lp),
    "logParsers defender: a Purview/DLP record is never claimed as an EDR alert");
  // The pairing now also excludes Trellix DLP, whose gate this one was a
  // literal superset of — so the expression carries a !DetectionDate term.
  ok(/obj\.IncidentId && !obj\.DetectionDate/.test(lp)
     && /\(obj\.ViolatedRuleName \|\| obj\.PolicyName \|\| obj\.MachineName/.test(lp),
    "…and a bare IncidentId no longer qualifies a record as Defender");
  // The DLP payload is entirely inside PolicyDetails.
  ok(/SensitiveInformationTypeName/.test(lp) && /dlpAction=/.test(lp),
    "logParsers o365: the DLP policy, rule, enforcement action and sensitive-info type reach the message");
  ok(/mimecast \/ proofpoint \/ m365-dlp keep verdict and payload; defender keeps its own/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block that also proves a clean message is NOT escalated and Defender keeps its own alerts");
}

// ── 675. A database outage degrades the node — it never crashes it or hides ──
{
  console.log("\n[675] DB outage: workers survive, health fails CLOSED, recovery is transparent");

  // Every pool must carry an 'error' listener: node-postgres emits 'error' on
  // the Pool when an IDLE backend dies (SIGKILLed postmaster, failover), and an
  // unhandled 'error' event kills the worker — one DB restart would crash the
  // whole cluster. Live-drilled: postmaster SIGKILLed under a running 4-worker
  // cluster; all workers survived and recovered with no restart.
  const dbts = read("server/db.ts");
  const handlers = (dbts.match(/\.on\?\.\("error", \(err: any\) =>/g) || []).length;
  ok(handlers >= 4, `db.ts: all pools have idle-error listeners (found ${handlers}, need main/copy/interactive/replica)`);

  // The health probe must fail CLOSED on a dead database: a 200 during an
  // outage keeps the load balancer routing traffic to a node that cannot serve
  // it. Live-drilled: /api/health returned 503 {"status":"degraded"} during the
  // kill and 200 again after the heal, with zero process restarts.
  const h = stripComments(read("server/routes/health.ts"));
  ok(/dbStatus = 'unhealthy';/.test(h) &&
     /status: dbStatus === 'healthy'[\s\S]{0,120}?: 'degraded'/.test(h) &&
     /healthData\.status === 'healthy' \? 200 : 503/.test(h),
    "healthCheck: DB down → status degraded → HTTP 503 (fail closed)");
  ok(/await interactiveDb\.execute\(sql`SELECT 1`\)/.test(h),
    "…probed on the isolated interactive pool, so saturation can't fake an outage");
}

// ── 697. The live-verification suite is one command, self-cleaning, honest ───
{
  console.log("\n[697] verify:live chains the value paths, preflights the server, and fails loud");
  // The unit/gate/smoke suites prove pieces in isolation with no live server.
  // verify-live is the complementary "does the product actually work, right now,
  // on this box" gate: it drives ingest→alert→offense, ingest→search, and the
  // reported-broken UI flows against a running server. It must exist and be
  // wired to npm so it is discoverable and runnable the same way as the others.
  const pkg = JSON.parse(read("package.json"));
  for (const s of ["verify:e2e", "verify:search", "verify:ui", "verify:ui-sweep", "verify:live"]) {
    ok(!!pkg.scripts?.[s], `package.json exposes the ${s} script`);
  }
  // The DB-authoritative tools read DATABASE_URL, but neither npm nor node loads
  // .env on its own. Run as documented (`npm run verify:live`) the DB checks would
  // silently become false failures AND the cleanup would no-op — leaking the probe
  // rows. Every verify:* script must load .env exactly as the server's start does.
  for (const s of ["verify:e2e", "verify:search", "verify:ui", "verify:ui-sweep", "verify:live"]) {
    ok(/--env-file-if-exists=\.env/.test(pkg.scripts[s]),
      `${s} loads .env so DATABASE_URL is present (else DB checks false-fail and cleanup leaks)`);
  }
  const vl = read("tools/verify-live.mjs");
  // Preflight: a dead server must fail with one clear message, not three
  // confusing per-child auth errors — the failure mode observed before this.
  ok(/\/api\/health/.test(vl) && /Server not reachable/.test(vl),
    "verify-live preflights /api/health and says the server is down rather than letting each child mis-fail on login");
  ok(/process\.exit\(allGreen \? 0 : 1\)/.test(vl),
    "…and the runner's exit code reflects whether every live check passed (CI-usable)");
  ok(/--env-file-if-exists=\.env/.test(vl),
    "…and it spawns its children with .env loaded, so `node tools/verify-live.mjs` works directly too");
  // Every step it runs must be a self-cleaning tool — the tenant-leak lesson.
  // ui-flow-tests must wait for the Cases 'New Case' button to actually render
  // rather than betting on a fixed delay, which flaked under load.
  const uf = read("tools/ui-flow-tests.mjs");
  ok(/newCaseBtn\.waitFor\(\{ state: "visible"/.test(uf),
    "ui-flow-tests waits for the Cases create button to render (no fixed-delay race)");
  // The DB tools must refuse to run without DATABASE_URL rather than silently
  // degrade into false failures + leaked rows.
  const e2e = read("tools/e2e-ingest-to-detection.mjs");
  const srch = read("tools/e2e-search-investigation.mjs");
  ok(/if \(!process\.env\.DATABASE_URL\)/.test(e2e) && /if \(!process\.env\.DATABASE_URL\)/.test(srch),
    "e2e + search fail loud when DATABASE_URL is unset (DB-authoritative + self-cleaning; no silent skip)");
  // The alert check must be gated to THIS run — an ungated match on a prior run's
  // failed-login alert produced a false "alert ✅ / offense ❌" split.
  ok(/RUN_START_ISO/.test(e2e) && /new Date\(ts\)\.toISOString\(\) >= RUN_START_ISO/.test(e2e),
    "e2e correlation check is gated to this run's start (no false pass on a stale alert)");
}

// ── 739. Web proxies must keep the request AND the verdict ──────────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  // ELFF splits the URL across cs-uri-scheme / cs-host / cs-uri-path /
  // cs-uri-query, so a regex hunting for "https?://…" can never match it.
  ok(/const elff = \(\(\) => \{/.test(lp) && /const uriQuery = elff\?\.\[18\]/.test(lp),
    "logParsers bluecoat: the positional ELFF columns are read, including the query string");
  // OBSERVED is a monitoring disposition, not an allow.
  ok(/OBSERVED is a monitoring disposition, not an allow/.test(read("server/logParsers.ts")),
    "…and the verdict comes from sc-filter-result / status, not a keyword scan that matches OBSERVED");
  // Envoy's access-log field names are operator-chosen; there is no vendor tag.
  ok(/const envoyShape = \(obj\.downstream_remote_address !== undefined/.test(lp),
    "logParsers envoy: the access-log shape is recognised without a vendor tag");
  ok(/behind a load balancer the true/.test(read("server/logParsers.ts")),
    "…and the true client is taken from the FIRST x-forwarded-for entry");
  // ClientRequestURI carries the query; ClientRequestPath does not.
  ok(/obj\.ClientRequestURI \|\| obj\.ClientRequestPath/.test(lp),
    "logParsers cloudflare: the request URI (with query string) is preferred over the bare path");
  // "-" is a legal CLF bytes value on HEAD / 304 / 204.
  ok(/\\s\+\(\\d\+\)\\s\+\(\\d\+\|-\)/.test(lp),
    "logParsers webaccess: a '-' response-size field still parses as a web log");
  ok(/bluecoat \/ envoy \/ cloudflare \/ apache-CLF keep request and verdict/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block pairing a 403 DENIED against a 200");
}

// ── 676. Duplicate rule names must be RESOLVED, never silently dropped ───────
{
  console.log("\n[676] Out-of-box rules: duplicate names are resolved, no strategy is dropped");

  // The seeder keys uniqueness on rule NAME. For years it seeded the first
  // definition of a duplicated name and discarded the rest — and every collision
  // was a DIFFERENT detection (different regex/threshold/type), so each dropped
  // copy was a real strategy that never protected a customer. resolveRuleLibrary
  // fixes that by merging same-shape copies and re-naming divergent ones. These
  // invariants ensure the fix stays: the resolved library must have UNIQUE names
  // and must never contain FEWER rules than there are distinct raw names (which
  // would mean a strategy was lost, not recovered).
  const raw = OUT_OF_BOX_RULES;
  const resolved = resolveRuleLibrary(raw); // default (always-safe) gate — deterministic, no DB
  const names = resolved.map((r) => r.name);
  const distinctResolved = new Set(names).size;
  const distinctRaw = new Set(raw.map((r) => r.name)).size;

  ok(distinctResolved === names.length,
    `resolveRuleLibrary output must have unique names (got ${names.length - distinctResolved} collision(s))`);
  ok(resolved.length >= distinctRaw,
    `resolveRuleLibrary must not drop a strategy: resolved ${resolved.length} < ${distinctRaw} distinct raw names`);
  // And it must actually be exercised by the seeder — a resolver nothing calls is
  // a resolver that will rot. Both the refresh map and the insert loop must read
  // the resolved list, not the raw array.
  const oob = read("server/outOfBoxRules.ts");
  ok(/getResolvedRules\(\)/.test(oob) && /RESOLVED_RULES\.map\(r => \[r\.name/.test(oob) && /for \(const rule of RESOLVED_RULES\)/.test(oob),
    "outOfBoxRules: the seeder's refresh map AND insert loop must use RESOLVED_RULES, not raw OUT_OF_BOX_RULES");

  // The generated names are DERIVED, and that has a consequence nobody declares.
  // Whether a duplicate pair merges or is kept as "X (variant 2)" depends on
  // whether their UNIONED regex passes the shape gate. Edit either pattern and
  // that answer can flip — so "X (variant 2)" stops being generated while the row
  // it created lives on in every seeded database. The refresh pass skips it (its
  // name is not in the built-in map, so it reads as customer-authored) and it
  // keeps obsolete logic forever. That is how a Tor rule was found sitting
  // enabled with a regex the shape gate rejects, matching nothing.
  //
  // Pinned on BEHAVIOUR: the seeder must withdraw such rows, must recognise them
  // by the generated-suffix shape with a base name that is still a built-in
  // (so a customer's own "X (EU offices)" is never touched), and must respect the
  // same untouched-since-creation guard the retirement map uses.
  ok(/orphaned[- ]variant/i.test(oob),
    "outOfBoxRules: the seeder must sweep variant rows the library no longer generates");
  const sweep = oob.slice(oob.search(/── Orphaned generated-variant rows/));
  ok(/builtinNames\.has\(row\.name\)/.test(sweep) && /builtinNames\.has\(m\[1\]\)/.test(sweep),
    "orphan sweep: must require the base name to still be a built-in, so customer-named variants are never deleted");
  ok(/updated - created > 2000/.test(sweep),
    "orphan sweep: must leave customer-modified rows alone, like the retirement map does");

  // ── Sequences written as single-event ANDs ────────────────────────────────
  // The engine ANDs every condition against ONE log line (`conditions.every`),
  // and `ruleType` is not read by the pipeline at all — so declaring
  // `ruleType: "sequence"` buys nothing, and two conditions describing events
  // from different systems make a rule that cannot fire. Two shipped rules were
  // exactly that: "Ransomware Kill Chain Sequence" wanted a phishing click AND a
  // shadow-copy deletion in one line; "Kill Chain Indicator" wanted an
  // initial-access alert AND a lateral-movement alert. Each half was probed
  // against a real vendor record and fired the RIGHT existing rule while the
  // kill-chain rule stayed silent, so both were withdrawn losing no coverage.
  ok(/"Ransomware Kill Chain Sequence":\s*null/.test(oob) &&
     /"Kill Chain Indicator - Multi-Stage Attack Detected":\s*null/.test(oob) &&
     !/name: "Ransomware Kill Chain Sequence"/.test(oob),
    "the two kill-chain rules that could never fire stay withdrawn");
  // The engine property that made them dead. If a real sequence correlator is
  // ever added, this assertion is the thing to revisit — deliberately, not by
  // accident.
  const rt = stripComments(read("server/realtimePipeline.ts"));
  ok(/rule\.conditions\.every\(/.test(rt),
    "correlation: rule conditions are ANDed against a SINGLE log — a multi-condition rule is not a sequence");

  // "Impossible Travel" was the same shape and IS a real detection, so it was
  // rewritten rather than withdrawn: one condition on the identity provider's
  // own verdict. Probing it found an Okta velocity behaviour raised NO alert
  // from any rule in the library, so this closed a gap as well as a dead rule.
  ok(/impossible\[ _-\]\?travel/.test(oob) && /New Geo-Location/.test(oob),
    "impossible-travel reads the provider verdict (Azure riskEventType, Okta behaviours), not a login+verdict AND");

  // ── Rules must read OBSERVATIONS, not conclusions ─────────────────────────
  // Eleven rules this session carried a technique's name and could not match that
  // technique's log, all the same way: the pattern waited for a word that names a
  // JUDGEMENT — "hijack", "unauthorized", "suspicious", "coerce" — in a log
  // written by a switch, a domain controller or a CA. None of those editorialise.
  // tools/rule-vocabulary-audit.mjs turns that from a hand-find into a sweep, and
  // these pin the specific fixes on BEHAVIOUR so a revert is caught.
  ok(/DHCP_SNOOPING/.test(oob),
    "rogue DHCP reads the switch's own snooping message, not the word \"rogue\"");
  ok(oob.includes("cloudflare-dns") && oob.includes("dns-query"),
    "DoH tunnelling reads the resolver hostnames and the /dns-query endpoint, not \"DoH.*C2.*tunnel\"");
  ok(/gPCFileSysPath/.test(oob) && /msDS-KeyCredentialLink/.test(oob) && /\bsan:/.test(oob),
    "AD and ADCS rules read the attributes those systems actually write");
  // A CONNECT is not an event. `TCP_TUNNEL.*CONNECT` matched every HTTPS request
  // through the proxy and raised a medium on each; one benign template exposed it
  // at 100/100. What is anomalous is the PORT or a raw-IP destination.
  ok(oob.includes("[a-z0-9.-]{1,80}:(?!443"),
    "proxy tunnelling alerts on a non-standard port or a raw IP, not on CONNECT itself");

  // ── Benign-corpus template ids must be unique ─────────────────────────────
  // A batch of sixteen routine templates was added and one reused an existing
  // id, "printer-job". Nothing failed: the per-template report keys on id, so
  // one silently masked the other, and the older parameterised version was the
  // one the report NAMED while the new hardcoded-user version was the one that
  // filled a threshold window. The bench blamed the rule. The rule was fine.
  const corpus = read("tests/fixtures/benign-corpus.ts");
  const ids = [...corpus.matchAll(/\bid:\s*"([^"]+)"/g)].map((m) => m[1]);
  const dupes = ids.filter((v, i) => ids.indexOf(v) !== i);
  ok(dupes.length === 0,
    `benign corpus has duplicate template id(s): ${[...new Set(dupes)].join(", ")} — ` +
    `the per-template report keys on id, so a duplicate hides one template's result behind another`);
  ok(ids.length > 100, `expected the benign corpus to be intact, found only ${ids.length} templates`);

  // ── The suite must KNOW which rules have been tested ──────────────────────
  // Every other rule gate answers a question about the library as a whole. None
  // of them could say whether a NAMED rule had ever been shown a log line, and
  // 90% of the library never had been — indistinguishable, in the console and in
  // a green CI run, from a library that worked. The ledger is what closed that,
  // and these invariants keep it honest rather than decorative.
  const ledger = read("tests/fixtures/rule-verification-ledger.json");
  const led = JSON.parse(ledger);
  ok(typeof led?.summary?.untested === "number" && Object.keys(led.byRule ?? {}).length > 1000,
    "the checked-in rule ledger carries a per-rule status for the whole library, so a status change is visible in review");
  ok(led.summary.dead === 0 && led.summary.noisy === 0,
    "the baseline ledger records zero DEAD and zero NOISY rules — a baseline that accepts either would let them ship");
  const rv = read("tests/rule-verification.test.ts");
  // Ratchets in BOTH directions. Only requiring "nothing is broken" would have
  // stayed green through every defect found this month; the pair that actually
  // bites is proof-cannot-fall and debt-cannot-grow.
  ok(/summary\.proven >= b\.proven/.test(rv) && /summary\.untested <= b\.untested/.test(rv),
    "rule verification ratchets both ways: PROVEN cannot fall and UNTESTED cannot grow");
  ok(/summary\.dead === 0/.test(rv) && /summary\.noisy === 0/.test(rv),
    "rule verification fails on any DEAD or NOISY rule");
  ok(/summary\.rules > 1000/.test(rv),
    "rule verification guards ITSELF — an empty ledger would satisfy every assertion above vacuously");
  const lt = read("tools/rule-verification-ledger.mjs");
  // NOISY is single-event only. The first ledger called 8 threshold rules NOISY
  // while the false-positive bench correctly reported 0.00%; a status that
  // contradicts a correct measurement is worse than no status.
  ok(/cleanHits\.length && !isThreshold/.test(lt),
    "ledger: NOISY is reserved for single-event rules, so it cannot contradict the false-positive bench");
  ok(/accumulatesOnBenign/.test(lt) && /accumulatesOnBenign <= b\.accumulatesOnBenign/.test(rv),
    "ledger: threshold rules that count BENIGN traffic toward their window are flagged and ratcheted");
}

// ── 677. A rejected VPN credential must be attributable ─────────────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // openvpn-server's real credential-failure lines carry none of the tokens the
  // dispatch gate looked for, so every failed VPN login reached the raw parser.
  ok(/AUTH-PAM\\b/.test(lp) && /Auth Username\\\/Password verification failed/.test(lp),
    "logParsers openvpn: the AUTH-PAM / TLS-Auth-Error credential-failure shapes reach the VPN parser");
  ok(/AUTH-PAM is the shape that carries the REJECTED username/.test(raw),
    "…and the quoted rejected account is extracted, so the attempt can be attributed");
  // "Login failed" is Pulse/Ivanti wording too; MSSQL's own phrasing names the user.
  ok(/Login failed for user\/i\.test\(line\)/.test(lp),
    "logParsers mssql: the gate requires SQL Server's own phrasing, not the bare words 'Login failed'");
  ok(/The native Pulse\/Ivanti syslog format is POSITIONAL/.test(raw),
    "logParsers pulse-secure: the positional username is read, not only the kv field");
  // Four Cisco shapes each name the actor and nothing else does.
  ok(/\\bUname:\\s\*\(\[\\w\.@\\\\-\]\+\)/.test(lp) && /\\bUsername\\s\*=\\s\*\(\[\\w\.@\\\\-\]\+\)/.test(lp)
     && /\\bfor\\s\+user\\s\+\(\[\\w\.@\\\\-\]\+\)/.test(lp),
    "logParsers cisco: ASA 611102 Uname, ASA 113019 Username and IOS AAA 'for user' each yield the actor");
  ok(/a REJECTED CREDENTIAL at level "info"/.test(raw),
    "…and a failed authentication is never levelled info just because the device stamped severity 6");
  // subtype=vpn was absent, so SSL-VPN events fell back to the TYPE ("system").
  ok(/"vpn": "vpn", "user": "authentication"/.test(lp),
    "logParsers fortinet: subtype=vpn maps to the vpn category instead of falling back to type=event");
  ok(/openvpn \/ pulse \/ cisco\(4 shapes\) \/ fortigate ssl-vpn attribute the failure/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block that also proves a genuine MSSQL login failure still routes to mssql");
}

// ── 678. Forwarded Linux host telemetry must normalize like local files ─────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // The inner re-parse exists to rescue a GENERIC envelope. Letting it override
  // an already-specialised outer parse discarded the auth normalization.
  ok(/if \(parsed\.parserUsed === "syslog3164"\) \{/.test(lp),
    "logParsers dispatch: only a generic syslog3164 envelope may be replaced by the inner re-parse");
  ok(/const inner = parsed\.parserUsed === "syslog5424" \? \(parsed as any\)\.message\?\.trim\(\) : null;/.test(lp),
    "…and the same holds for the 5424 branch, whose auth hand-off is equally specialised");
  // RFC5424 is what rsyslog/syslog-ng emit for TLS relay forwarding.
  ok(/parserUsed: "syslog5424_auth"/.test(lp) && /const _MONTH_ABBR = \[/.test(lp),
    "logParsers syslog5424: auth-daemon lines are handed to parseAuthLog, mirroring the 3164 hand-off");
  ok(/never let it become the event time/.test(raw),
    "…and the reconstructed 3164-shaped stamp is never stored as the event time");
  // EXECVE argv is the executed command line; auditd hex-encodes anything with a space.
  ok(/function _auditHexDecode\(v: string\)/.test(lp) && /const argRe = \/\\ba\(\\d\{1,3\}\)=/.test(lp),
    "logParsers auditd: EXECVE argv is reconstructed in index order, decoding auditd's hex form");
  ok(/filed into fields\.userAgent/.test(raw),
    "…and populating `fields` stops the extractor filing that command line as a user agent");
  // parseAuditd is dispatch step 10; parseSELinuxAVC is step 230.
  ok(/if \(\/\^AVC\$\/i\.test\(typeMatch\[1\]\) && \/avc:\\s\+\(\?:denied\|granted\)\/i\.test\(line\)\) return null;/.test(lp),
    "logParsers auditd: native AVC records are declined so parseSELinuxAVC is reachable for its primary source");
  ok(/const scontext = line\.match\(\/\\bscontext=\(\\S\+\)\/\)/.test(lp) && /targetContext: tcontext/.test(lp),
    "logParsers selinux-avc: the confining domain and target type — what every AVC rule keys on — are emitted");
  ok(/sudo-over-syslog \/ rfc5424 auth \/ execve argv \/ selinux avc all normalize/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block pairing each forwarded form against its locally-read equivalent");
}

// ── 679. SaaS collaboration events must name the object and the recipient ───
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // change/from/to is the triple that says WHAT changed on a GitLab audit event.
  ok(/const change = obj\?\.change \?\? d\.change;/.test(lp) && /previousValue: String\(from\)/.test(lp),
    "logParsers gitlab: the change/from/to triple is read, so a repo made Public differs from a rename");
  // The REST API nests everything under `details` — the only route on gitlab.com.
  ok(/const d = obj\?\.details && typeof obj\.details === "object" \? obj\.details : \{\};/.test(lp),
    "logParsers gitlab: the audit_events REST shape is accepted, not left to the generic JSON parser");
  ok(/breaks entity pivoting and enrichment/.test(raw),
    "…and target_details/entity_path name the object instead of a bare numeric id");
  // Box puts a file's name in source.item_name; only a USER source has .name.
  ok(/const itemName = obj\.source\?\.item_name \|\| obj\.source\?\.name;/.test(lp),
    "logParsers box: the target file name is read from source.item_name");
  ok(/action: obj\.event_type,/.test(lp) && /overwrote it with allow\/deny/.test(raw),
    "…and the event type survives as the action, so a SHARE is distinguishable from a preview");
  ok(/const publicLink = \/\^\(\?:open\|company\)\$\/i\.test/.test(lp),
    "…and an open shared link — a public unauthenticated URL — is not level info");
  // parseOffice365 sits ~44,000 lines before parseSharePointAudit in source order.
  ok(/if \(\(obj\.Workload === "SharePoint" \|\| obj\.Workload === "OneDrive"\) && obj\.ObjectId\) \{/.test(lp),
    "logParsers office365: SharePoint/OneDrive file audit is handed to parseSharePointAudit, which is otherwise unreachable");
  ok(/const target = obj\.TargetUserOrGroupName;/.test(lp) && /external_recipient/.test(lp),
    "logParsers sharepoint-audit: the shared file and the external recipient — the exfiltration destination — are emitted");
  ok(/gitlab\(log\+REST\) \/ box \/ sharepoint \/ onedrive keep the object and the change/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block that also proves a non-SharePoint unified-audit record still routes to office365");
}

// ── 680. Falco alerts must identify the workload and the far end ────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // Falco's k8saudit plugin names its actor under ka.*, and none of it was read.
  ok(/const kaUser = fields\["ka\.user\.name"\];/.test(lp)
     && /fields\["ka\.target\.namespace"\]/.test(lp),
    "logParsers falco: the k8saudit actor and target namespace are read");
  ok(/could not be pivoted to an identity/.test(raw),
    "…so the primary Kubernetes runtime detection source is attributable");
  // hostname was the container name, which is not a host.
  ok(/hostname: fields\["k8s\.node\.name"\] \|\| obj\.hostname \|\| containerName,/.test(lp),
    "logParsers falco: hostname is the NODE, not the container — per-node baselining and host joins are correct");
  ok(/containerId: String\(containerId\)/.test(lp) && /podName: String\(pod\)/.test(lp),
    "…and container id, pod and namespace are surfaced so the workload can be identified and contained");
  // fd.rip is the REMOTE endpoint; writing it to sourceIp inverts the connection.
  ok(/const isOutbound = \/connect\/i\.test\(String\(fields\["evt\.type"\] \?\? ""\)\);/.test(lp)
     && /destinationIp: safeIp\(isOutbound \? remoteIp : undefined\)/.test(lp),
    "logParsers falco: an outbound connection's remote endpoint reaches destinationIp, not sourceIp");
  ok(/a hunt for "who talked to\s+\/\/ this IP" found nothing/.test(raw),
    "…so threat-intel enrichment and egress correlation can key on the destination");
  ok(/falco k8s_audit actor \/ node vs container \/ outbound destination all resolved/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block asserting the container's own address is still recorded as the source");
}

// ── 681. Flow records keep the 5-tuple; NDR alerts keep their identity ──────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // nfdump's DEFAULT output puts Proto BEFORE the arrow; the gate demanded it after.
  ok(/&& trimmed\.includes\("->"\)\s*\n\s*&& \/\\b\(\?:TCP\|UDP\|ICMP\|GRE\|ESP\)\\b\/i\.test\(trimmed\)\) \{/.test(lp),
    "logParsers dispatch: the NetFlow text gate requires the three tokens, not their order");
  ok(/was dead code and every NetFlow/.test(raw),
    "…so nfdump's default -o line export no longer falls through to the raw fallback");
  // Nested netflow.* is the Logstash codec / Filebeat netflow module shape.
  ok(/const nf = obj\.netflow && typeof obj\.netflow === "object" \? obj\.netflow : \{\};/.test(lp)
     && /nf\.ipv4_src_addr/.test(lp) && /nf\.l4_dst_port/.test(lp),
    "logParsers netflow-json: the nested netflow.* fields it gates on are the ones it reads");
  ok(/strictly worse\s*\n\s*\/\/ than not claiming/.test(raw),
    "…so a claimed flow is never emitted as a completely empty event");
  // Zeek sets Notice::ACTION_LOG on essentially every notice.
  ok(/\|\| \(path === "notice" \? obj\.note : undefined\)/.test(lp),
    "logParsers corelight: on a notice the notice NAME is the action, not the constant Notice::ACTION_LOG");
  ok(/obj\.msg \? `msg=\$\{String\(obj\.msg\)\.slice\(0, 300\)\}` : ""/.test(lp),
    "…and `msg`, which carries the indicator that actually hit, reaches the message");
  ok(/obj\.src_ip \|\| obj\.src;/.test(lp) && /obj\.dst_ip \|\| obj\.dst;/.test(lp),
    "…and notice.log's flattened src/dst endpoints are read, not just the conn tuple");
  // Darktrace's /modelbreaches API puts the model under model.then / model.now.
  ok(/obj\.model\?\.then\?\.name \|\| obj\.model\?\.now\?\.name \|\| obj\.threat\?\.name/.test(lp),
    "logParsers darktrace: the model name is read from model.then/model.now, not the absent threat.name");
  ok(/destinationIp: safeIp\(obj\.destinationIp \|\| obj\.destination_ip\)/.test(lp),
    "…and the breach destination is emitted so a destination pivot can run");
  ok(/nfdump\(both orders\) \/ nested netflow json \/ zeek notice \/ darktrace all resolve/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block that also proves the alternate nfdump order and a Zeek conn_state still work");
}

// ── 683. One event drives ONE automated response, not one per matching rule ──
{
  // Measured: a single mimikatz execution matches 5 shipped rules (all critical)
  // and an SSH brute-force burst matches 6. alertFingerprint() hashes the ruleId,
  // so each is a distinct alert — correct, they are distinct detections. But
  // checkPlaybookTriggers("alert", …) fires per ALERT, so one keystroke could
  // drive five isolate_host/block_ip runs and five SOC pages. Offenses already
  // collapse on the advisory lock; response did not. Dedup is by EVENT.
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/function responseAlreadyDispatched\(tenantId: string, eventKey: string \| null, severity: string\)/.test(rp),
    "realtimePipeline: response dispatch is deduped per (tenant, event), not per alert");
  ok(/if \(!eventKey\) return false;/.test(rp),
    "…a log with no event identity is NEVER suppressed (fail-open on the detection side)");
  ok(/if \(prev && now - prev\.at < RESPONSE_DEDUP_TTL_MS && prev\.rank >= rank\) return true;/.test(rp),
    "…and suppression is escalation-aware: a critical is not swallowed by a preceding medium");
  ok(/const key = `\$\{tenantId\}:\$\{eventKey\}`/.test(rp),
    "…the dedup key is tenant-scoped, so one tenant cannot mute another's response");
  ok(/RESPONSE_DEDUP_MAX\b/.test(rp) && /_responseDispatched\.clear\(\)/.test(rp),
    "…the dedup map is bounded (TTL sweep + hard clear), so it cannot grow without limit");
  // The alert row itself must STILL be written for every matching rule — dedup
  // suppresses the repeat response, never the detection record.
  const idxInsert = rp.indexOf("'[\"simulated\"]'::jsonb");
  const idxDedup = rp.indexOf("responseAlreadyDispatched(tenantId, _eventKey");
  ok(idxInsert > 0 && idxDedup > idxInsert,
    "…and the dedup gate sits AFTER the alert insert: every rule's alert is still recorded");
  ok(/One event drives one automated response/.test(read("tests/response-dedup.test.ts")),
    "…with a behavioural test covering suppression, escalation and tenant isolation");
}

// ── 682. EDR: the command line, the device and the prevention verdict ───────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // `(?:\b|")CommandLine` cannot match inside ProcessCommandLine — no word
  // boundary between "Process" and "CommandLine" — so each vendor spelling must
  // be listed in full or it is simply never found.
  ok(/"ProcessCommandLine", "actor_process_command_line", "process_cmdline"/.test(lp),
    "logParsers _extractDetectionFields: the prefixed command-line keys MDE / Carbon Black / Cortex actually emit are listed");
  ok(/"InitiatingProcessCommandLine", "parent_cmdline"/.test(lp),
    "…with the initiating parent only as a fallback, never ahead of the acting process");
  ok(/worse than\s*\n\s*\/\/ no match at all/.test(raw),
    "…because a rule that matches the parent when it meant the child is worse than no match");
  ok(/"actor_process_image_name", "os_actor_process_image_name"/.test(lp)
     && /"InitiatingProcessFileName", "parent_name"/.test(lp),
    "…and the same holds for the process and parent-process key lists");
  // The /api/alerts payload names the machine computerDnsName.
  ok(/\?\? obj\.computerDnsName \?\? obj\.machineId \?\? "";/.test(lp),
    "logParsers mdefender-xdr: the /api/alerts device name is read, so the alert names a host to isolate");
  ok(/const evIocs: string\[\] = \[\];/.test(lp) && /evIocs\.push\(`sha256:\$\{e\.sha256\}`\)/.test(lp),
    "…and evidence[] hashes become IOCs, which the message-only sweep could never reach");
  // parseEDRJson sits ~46,000 lines ahead of the CrowdStrike specialist.
  ok(/const fal = parseCrowdStrikeFalconJson\(obj\);\s*\n\s*if \(fal\) return fal;/.test(lp),
    "logParsers edr-json: a DetectionSummaryEvent is handed to the CrowdStrike parser that understands its fields");
  ok(/disposition: String\(ev\.PatternDispositionDescription\)/.test(lp),
    "…so the prevention verdict survives and a block is distinguishable from a detect-only alert");
  ok(/\{ mitreTechniqueId: String\(ev\.Technique\) \}\s*\n\s*: \{ mitreTechnique: String\(ev\.Technique\)/.test(lp),
    "…and a technique NAME is never stored in the technique ID field");
  // BeyondTrust writes "Denied"; /deny/ does not match it.
  ok(/den\(\?:y\|ied\|ies\)\|block\|reject\|fail\|refus\|prevent/.test(lp),
    "logParsers beyondtrust: 'Denied' is recognised as a denial, so a blocked privileged launch is not level info");
  ok(/const user = obj\.user \?\? obj\.User \?\? obj\.username \?\? obj\.UserName;/.test(lp),
    "…and a record with no user is not attributed to the literal principal 'unknown'");
  ok(/defender \/ carbonblack \/ cortex \/ mde-alerts \/ crowdstrike \/ beyondtrust all complete/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block pairing a denial against an elevation and the acting process against its parent");
}

// ── 684. Cloud audit and NDR keep the object, the caller and the destination ─
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // Flat dotted keys are the ONLY shape <cluster>_audit.json is written in.
  ok(/const evtType = obj\["event\.action"\] \|\| obj\["event\.type"\]/.test(lp)
     && /const esUser = obj\["user\.name"\]/.test(lp),
    "logParsers elasticsearch: the flat dotted keys the product actually emits are read, not just the nested paths");
  ok(/parser-health counted them as successfully parsed/.test(raw),
    "…so an audit record is no longer an empty event that still counts as parsed");
  // A bare eventId claims any JSON that carries an event identifier.
  ok(/\(obj\.eventId != null\s*\n\s*&& \(obj\.eventName \|\| obj\.processId != null \|\| obj\.hostName \|\| obj\.argsNum != null\)\)/.test(lp),
    "logParsers tracee: a bare eventId no longer claims the record — Oracle OCI reaches its own parser");
  // Alibaba ActionTrail is CloudTrail-shaped but spells the field differently.
  ok(/sourceIp: safeIp\(obj\.sourceIPAddress \?\? obj\.sourceIpAddress\)/.test(lp),
    "logParsers cloudtrail: Alibaba ActionTrail's sourceIpAddress casing is accepted, so the caller IP survives");
  // S3 data events are the primary telemetry for cloud data exfiltration.
  ok(/bits\.push\(`bucket=\$\{rp\.bucketName\}`\)/.test(lp) && /bits\.push\(`objectKey=/.test(lp),
    "logParsers cloudtrail: S3 data events name the bucket and the object key");
  // Vectra exposes destinations only under grouped_details[].
  ok(/const gd = Array\.isArray\(obj\.grouped_details\) \? obj\.grouped_details : \[\];/.test(lp)
     && /Array\.isArray\(g\?\.dst_ips\) \? g\.dst_ips\[0\] : g\?\.dst_ip/.test(lp),
    "logParsers vectra: the destination the detection is about is read from grouped_details[]");
  // The SIEM API response always sends all four collection keys.
  ok(/\.find\(\(a: any\) => Array\.isArray\(a\) \? a\.length > 0 : !!a\);/.test(lp),
    "logParsers proofpoint-tap: the first NON-EMPTY collection is taken, so an empty messagesDelivered cannot shadow messagesBlocked");
  ok(/&& !Array\.isArray\(obj\?\.threatsInfoMap\)\) return null;/.test(lp),
    "…and a per-message record, whose verdict lives in threatsInfoMap[], passes the gate the envelope recurses into");
  ok(/elasticsearch \/ oci \/ alibaba \/ cloudtrail-s3 \/ vectra \/ proofpoint all resolve/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block that also proves a genuine Tracee event still reaches the Tracee parser");
}

// ── 685. Exchange message tracking names the sender and every recipient ─────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // MSGTRK is a positional 25-column schema; the message-trace CSV is not.
  ok(/function _isMsgtrkRow\(line: string\): boolean \{/.test(lp)
     && /const _MSGTRK_EVENTS = new Set\(/.test(lp) && /const _MSGTRK_SOURCES = new Set\(/.test(lp),
    "logParsers: an Exchange message-tracking row is identified by its own event-id and source vocabularies");
  ok(/if \(_isMsgtrkRow\(line\)\) return null;/.test(lp),
    "logParsers messagetrace-csv: it declines MSGTRK rows instead of reading them with the wrong column heuristic");
  ok(/which in MSGTRK is column 10, the RFC-5322/.test(raw),
    "…because that heuristic took the first '@' field, which is the Message-ID, as the sender");
  // Quoted recipient/subject columns contain commas and semicolons.
  ok(/function _msgtrkSplit\(line: string\): string\[\] \| null \{/.test(lp)
     && /return out\.length >= 23 \? out : null;/.test(lp),
    "logParsers exchange: the row is split RFC-4180-aware, so a quoted recipient list cannot shift later columns");
  ok(/const sender = cols\?\.\[19\] \|\|/.test(lp) && /const recipList = \(cols\?\.\[12\] \|\| ""\)\.split\(";"\)/.test(lp),
    "…and sender-address and the semicolon-separated recipient-address column are read positionally");
  ok(/looked for an address inside CURLY BRACES, which\s*\n\s*\/\/ Exchange message tracking never emits/.test(raw),
    "…replacing a recipient regex that could never match, which left every row reading to=?");
  ok(/msgtrk DELIVER\/FAIL\/RECEIVE keep sender \+ recipients; message-trace CSV unaffected/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block that also proves the Exchange Online message-trace CSV still routes to its own parser");
}

// ── 686. No parser gate may rest on a universal field name alone ────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // The two that were reachable and provably mis-attributing.
  ok(/const trellixUser = obj\?\.source_user \?\? obj\?\.SourceUser;/.test(lp)
     && /&& !\(policyName && \(obj\?\.trellix \|\| obj\?\.mcafee \|\| obj\?\.epo_event/.test(lp),
    "logParsers trellix-dlp: policy_name and a bare `user` no longer qualify on their own");
  ok(/labelled Trellix DLP, with MCAS's own fields/.test(raw),
    "…so a Defender for Cloud Apps alert is not attributed to Trellix");
  ok(/&& !\(obj\?\.policy_name && \(obj\?\.incident_id \|\| obj\?\.detection_server/.test(lp),
    "logParsers symantec-dlp: policy_name + a blocked action — the shape of EVERY DLP product — no longer qualifies");
  ok(/claimed a real Trellix DLP incident/.test(raw),
    "…so a Trellix incident is not attributed to Symantec");
  // The fifteen latent ones. Each must now require a second, product-specific key.
  const PAIRS: [string, RegExp][] = [
    ["akeyless",        /!\(obj\.itemName && \(obj\.itemType \|\| obj\.akeylessUser/],
    ["arbor",           /!\(obj\.alert_id && \(obj\.alert_class \|\| obj\.alert_type/],
    ["aws api gateway", /!\(obj\.requestId && \(obj\.stage \|\| obj\.httpMethod/],
    ["beyondtrust epm", /!\(obj\.policy_name && \(obj\.application \|\| obj\.elevation_type/],
    ["centrify",        /!\(obj\.session_id && \(obj\.privilege \|\| obj\.centrify_event/],
    ["cyberark epm",    /!\(obj\.policyName && \(obj\.agentId \|\| obj\.epmEvent/],
    ["digital shadows", /!\(obj\.alert_id && \(obj\.risk_type \|\| obj\.incident_type/],
    ["exabeam",         /!\(obj\.session_id && \(obj\.risk_score !== undefined/],
    ["falco audit",     /!\(obj\.rule && \(obj\.priority \|\| obj\.output_fields/],
    ["boundary",        /!\(obj\.session_id && \(obj\.target_id \|\| obj\.scope_id/],
    ["defender cloud apps", /!\(obj\.policy_name && \(obj\.appName \|\| obj\.mcas/],
    ["orca",            /!\(obj\.alert_id && \(obj\.asset_type \|\| obj\.orca_score/],
    ["ping identity",   /!\(obj\.policy_name && \(obj\.pingone \|\| obj\.environment_id/],
    ["sysdig falco",    /!\(obj\.rule && \(obj\.priority \|\| obj\.output_fields \|\| obj\.workload_id/],
  ];
  for (const [name, re] of PAIRS) {
    ok(re.test(lp), `logParsers ${name}: its universally-named gate key now requires a product-specific companion`);
  }
  ok(/mis-attributed telemetry is worse than unparsed telemetry/i.test(raw),
    "…with the reason recorded at the call site, so the pattern is not reintroduced");
  ok(/trellix \/ symantec \/ mcas each land correctly; 5 foreign shapes unclaimed/.test(read("tests/parser-universe.test.ts")),
    "…and a behavioural block proves each vendor's own record still lands while five foreign shapes go unclaimed");
  // The structural item this round measured has since been FIXED — the dispatch
  // comment now records how, including the two attempts that were rightly rejected.
  ok(/This took three attempts, and the first two were right to be rejected/.test(raw),
    "logParsers dispatch: the JSON short-circuit's history is recorded at the call site, rejections included");
}

// ── 687. A threshold rule's uniqueField must be REACHABLE, or it never fires ──
{
  // fireIfThresholdMet computes the window count as
  //   new Set(inScope.map(c => resolveEntryField(c, uniqueField)).filter(Boolean)).size
  // so a uniqueField the resolver cannot reach makes EVERY candidate resolve to
  // "", the distinct count 0, and `0 >= threshold` false — forever. Nine shipped
  // rules were in that state (a port-scan distinct-port counter plus eight
  // SaaS/app rules keyed on vendor attributes). Same silent-blackout class as a
  // ReDoS-rejected regex, and just as invisible: the rule reads "enabled".
  const rp = stripComments(read("server/realtimePipeline.ts"));
  ok(/port: \["destination\.port", "source\.port"\]/.test(rp) && /cve: \["vulnerability\.id"\]/.test(rp),
    "realtimePipeline: port and CVE id are first-class resolvable entities");
  ok(/function resolveFromLabels\(np: any, field: string, mapped: string\)/.test(rp),
    "…and vendor attributes with no ECS home resolve from the ECS labels harvest");
  ok(/return resolveFromLabels\(np, field, mapped\);/.test(rp),
    "…as the LAST fallback, so a label can never shadow a real column or ECS path");
  ok(/function scalarKey\(v: unknown\): string/.test(rp),
    "…and only a scalar becomes an entity key");
  // "[object Object]" as a group key is worse than "": every entry collapses into
  // ONE group, so a distinct count reads 1 instead of N.
  ok(/if \(t === "string"\) return v as string;/.test(rp) && /Number\.isFinite\(v as number\) \? String\(v\) : ""/.test(rp),
    "…so an object/array/NaN can never be stringified into a bogus shared key");
  // The rawPayload fallback indexed a RULE-SUPPLIED key with a bare bracket read,
  // so uniqueField:"constructor" resolved to the inherited function.
  ok(/const s = scalarKey\(ownGet\(rp as Record<string, unknown>, k\)\);/.test(rp),
    "…and the rawPayload fallback is own-property only (no Object.prototype walk)");

  // The DHCP starvation rule counts DISTINCT client MACs — the parser must emit one.
  const lp = stripComments(read("server/logParsers.ts"));
  ok(/const clientMac = \[m\[2\], m\[3\]\]\.find/.test(lp),
    "logParsers dhcp: the client MAC is extracted from BOTH wire shapes (DISCOVER from / ACK to)");
  ok(/\.replace\(\/\\bnetwork\\s\+/.test(lp),
    "…and a 'network 10.0.0.0/24' clause is never mistaken for the client's host IP");
  // Scanners write the CVE as bare text, not cve=.
  ok(/rawText\.toUpperCase\(\)\.includes\("CVE-"\)/.test(read("server/logNormalizer.ts")),
    "logNormalizer: a bare-text CVE id is lifted into vulnerability.id so it can be counted");

  ok(/an unresolvable uniqueField fails closed/.test(read("tests/detection-e2e.test.ts")),
    "…with an e2e test proving distinct-entity counting AND the fail-closed direction");
  ok(/Every shipped uniqueField can be resolved off a real log/.test(read("tests/unique-field-resolution.test.ts")),
    "…and a resolution test walking raw vendor line → parser → ECS → entity");
}

// ── 690. Suppression equals/notEquals compare string to string ──────────────
{
  const se = stripComments(read("server/suppressionEngine.ts"));
  const raw = read("server/suppressionEngine.ts");
  // `conditions` is jsonb: a rule authored with a number or boolean reaches
  // matchCondition as a number or boolean, while `val` is always String(raw).
  ok(!/case "equals":\s*return val === cond\.value;/.test(se)
     && !/case "notEquals":\s*return val !== cond\.value;/.test(se),
    "suppressionEngine: equals/notEquals no longer compare String(raw) against the raw jsonb value");
  ok(/case "equals":\s*return cond\.value == null \? false : val === String\(cond\.value\);/.test(se)
     && /case "notEquals":\s*return cond\.value == null \? false : val !== String\(cond\.value\);/.test(se),
    "…both normalise with String(), and a null value is degenerate → never match");
  ok(/blanket over-suppression that silently drops real detections/.test(raw),
    "…because a mismatched notEquals suppressed the very alerts the rule exempted");
  // One rule with a non-string value threw inside getSuppressionRules' map,
  // whose catch returns [] — disabling every rule for the tenant.
  ok(/cond\._lowerValue = String\(cond\.value \?\? ""\)\.toLowerCase\(\)/.test(se),
    "suppressionEngine: compileCondition String()-normalises, so a numeric value cannot throw and blank the rule set");
  ok(/notEquals 5 does NOT suppress threatScore=5/.test(read("tests/suppression-equals-type-coercion.test.ts")),
    "…with a behavioural block driving the real shouldSuppress over the measured inversions");
}

// ── 688. No parser claims a line and stores an empty message ────────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  ok(/function _msgOrSummary\(obj: any\): string \{/.test(lp)
     && /const _MSG_DIRECT = \[/.test(lp) && /const _MSG_PRIORITY = \[/.test(lp),
    "logParsers: a shared message-of-last-resort renders the record's own fields when the conventional keys are absent");
  ok(/strictly worse than declining the\s*\n\/\/ line/.test(raw),
    "…with the reason recorded: a blank row is marked parsed, so nothing retries it");
  ok(/invisible to the\s*\n\/\/ post-parse IOC sweep/.test(raw),
    "…including that the IOC sweep scans `message` and so finds nothing to scan");
  // The literal that caused it must be gone from the file entirely.
  const blanks = (read("server/logParsers.ts")
    .match(/message: obj\.message \|\| obj\.msg \|\| obj\.description \|\| "",/g) || []).length;
  ok(blanks === 0,
    `logParsers: the "|| \\"\\"" message boilerplate is gone from every parser (${blanks} left)`);
  ok(/message: _msgOrSummary\(obj\),/.test(lp),
    "…replaced by the shared helper");
  ok(/✓ \$\{checked\} claimed lines, 0 blank messages/.test(read("tests/parser-universe.test.ts"))
     || /claimed corpus lines carry a non-empty message/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block asserting it over every claimed corpus line");
  // The 4672 privilege list, on the ingest hot path with attacker-influenced input.
  ok(/const run = line\.match\(\/\\bPrivileges\?\\s\*\[=:\]\?\\s\*\(Se\[A-Za-z\\s,\]\{1,2000\}\)\/i\)/.test(lp),
    "logParsers 4672: the privilege list is matched with a single bounded quantifier, not a quantifier inside a quantifier");
  ok(/catastrophic-backtracking shape the ReDoS\s*\n\s*\/\/ scanner flags/.test(raw),
    "…and the reason is recorded so the natural nested spelling is not reintroduced");
}

// ── 689. A built-in rule rename must not orphan the old definition ──────────
{
  // The out-of-box seeder identifies a rule by NAME — that is how it decides what
  // a tenant is missing and how the upgrade refresh finds the row to repair. A
  // rename in source therefore left EVERY existing install running BOTH the old
  // broken definition (now unreachable by the refresh, forever) and the repaired
  // one. Observed live while fixing "SSH Brute Force Attack", a threshold-1 rule
  // that paged HIGH on one mistyped password.
  const ob = stripComments(read("server/outOfBoxRules.ts"));
  ok(/export const RETIRED_RULE_NAMES: Record<string, string \| null>/.test(ob),
    "outOfBoxRules: renames/withdrawals are declared (a rename cannot be inferred from a diff)");
  const idxRetire = ob.indexOf("const retirements = Object.entries(RETIRED_RULE_NAMES)");
  const idxSnapshot = ob.indexOf("const existingByTenant = new Map<string, Set<string>>()");
  ok(idxRetire > 0 && idxSnapshot > idxRetire,
    "…applied BEFORE the existing-names snapshot, so the new name is not inserted a second time");
  ok(/SET name = \$\{newName\}, updated_at = o\.created_at/.test(ob),
    "…renaming IN PLACE, so the row id survives and alerts already linked to it resolve");
  ok(/EXTRACT\(EPOCH FROM \(COALESCE\(updated_at, created_at\) - created_at\)\) <= 2/.test(ob),
    "…and a customer-tuned row is never renamed or deleted out from under them");

  // Two libraries seed the same table and neither can see the other's names.
  const cd = stripComments(read("server/cloudDetectionRules.ts"));
  ok(/name = \$\{rule\.name\}/.test(cd) && /OR name IS DISTINCT FROM \$\{rule\.name\}/.test(cd),
    "cloudDetectionRules: the refresh carries the name, so a rename reaches existing installs");
  ok(/Rule names are unique across every seeded library/.test(read("tests/rule-library-collision.test.ts")),
    "…with a gate proving no name is defined in both libraries");

  // A rule whose name claims an outcome must test for that outcome. PutBucketAcl
  // is the API call for opening AND closing a bucket, so matching the call alone
  // fired a CRITICAL "S3 Bucket Made Public" on the remediation that made it private.
  ok(/AllUsers\|AuthenticatedUsers/.test(cd),
    "…and the S3 rule requires a PUBLIC grantee, so tightening a bucket cannot raise it");

  // Two measured criticals on routine traffic, both fixed.
  ok(/\\bHTTP\/\[0-9\]/.test(ob),
    "outOfBoxRules: 'Command Injection in Web Request' actually requires a web request");
  ok(/\(\?!\\\\s\*=\)/.test(ob),
    "…and a shell metacharacter followed by NAME= is a key/value pair, not a chained command (sudo's '; PWD=')");
}

// ── 691. ONE retention policy governs a tenant, chosen the same way everywhere ─
{
  const res = read("server/retentionPolicyResolution.ts");
  const engine = stripComments(read("server/retentionEngine.ts"));
  const tiering = stripComments(read("server/storageTieringEngine.ts"));
  const store = stripComments(read("server/storage.ts"));
  const routes = stripComments(read("server/routes.ts"));
  // retention_policies has no unique constraint on tenant_id or is_default, and
  // POST /api/retention-policies is a plain INSERT — so several rows per tenant
  // are legal and exactly one must govern. Heap order is not a selection rule.
  ok(/DESC NULLS LAST/.test(res) && /export function outranksPolicy\(/.test(res)
     && /export function pickPolicyPerTenant\(/.test(res),
    "retentionPolicyResolution: one precedence rule — newest wins, id breaks a tie, NULLS LAST");
  ok(!/for \(const p of .*tenantPolicyRows[\s\S]{0,120}?\.set\(p\.tenantId, p/.test(engine)
     && !/for \(const p of _tenantPolicyRows[\s\S]{0,120}?_policyByTenant\.set/.test(tiering),
    "…and neither engine resolves its tenant→policy map by last-row-wins any more");
  ok(/pickPolicyPerTenant\(/.test(engine) && /pickPolicyPerTenant\(/.test(tiering),
    "…both engines collapse the bulk fetch through the shared resolver");
  for (const [label, src, min] of [
    ["retentionEngine", engine, 2], ["storageTieringEngine", tiering, 2],
    ["storage", store, 2], ["routes", routes, 1],
  ] as const) {
    ok((src.match(/orderBy\(POLICY_PRECEDENCE_SQL\)/g) ?? []).length >= min,
      `${label}: every single-row retention-policy lookup is ordered by the shared precedence`);
  }
  ok(!/isDefault, true\)\)\s*\.limit\(1\)/.test(engine) && !/isDefault, true\)\)\s*\.limit\(1\)/.test(store),
    "…including the platform-wide default, which has no unique constraint either");
  ok(/purgeableTenantIds EXCLUDES the held tenant/.test(read("tests/retention-policy-precedence.test.ts")),
    "…with a behavioural block driving the real shared purge gate against a reproduced heap inversion");
}

// ── 694. One threat actor gets ONE rule, not one per alias ──────────────────
{
  // The library modelled the same actor under several names as separate rules,
  // so one detection raised several identical criticals. Measured against the
  // real loaded library: a SUNBURST hit fired "APT29 Cozy Bear TTP Cluster" +
  // "APT29 Cozy Bear TTPs Detected" + "Midnight Blizzard" — three criticals, and
  // those are three names for ONE group. ShadowPad fired three APT41 rules;
  // Cobalt Strike fired three Cobalt Strike rules. Event-level response dedup
  // already collapses the automated RESPONSE, but the analyst still saw N
  // identical criticals in the queue.
  const ob = stripComments(read("server/outOfBoxRules.ts"));
  const gone = [
    "APT41 Dual-Use Tool Activity", "APT41 Double Dragon - POISONPLUG Malware",
    "APT29 Cozy Bear TTP Cluster", "Midnight Blizzard (Russian APT) Tactics",
    "Cobalt Strike Beacon Activity", "Cobalt Strike Beacon Detected",
  ];
  const obRaw = read("server/outOfBoxRules.ts");
  for (const n of gone) {
    ok(!ob.includes(`name: "${n}"`), `outOfBoxRules: alias-duplicate "${n}" is no longer shipped`);
    // Substring, not regex: these names carry (), - and other metacharacters.
    ok(obRaw.includes(`"${n}":`),
      `…and "${n}" is declared in RETIRED_RULE_NAMES, so existing installs stop running it`);
  }
  // The survivors absorbed the UNION of their family's indicators. A merge that
  // quietly dropped an IOC would be strictly worse than the duplication it fixed.
  // Compared as substrings of the SOURCE text, so the backslashes are literal.
  const carries = (frags: string[]) => frags.every((f) => ob.includes(f));
  ok(carries(["\\\\bpoisonplug\\\\b", "\\\\bwinnti\\\\b", "\\\\bcrosswalk\\\\b", "\\\\bmessagetap\\\\b"]),
    "…and the surviving APT41 rule carries the indicators folded into it");
  ok(carries(["\\\\braindrop\\\\b", "\\\\bnobelium\\\\b", "\\\\bbeatdrop\\\\b", "midnight[^\\\\n]{0,20}blizzard"]),
    "…the surviving APT29 rule carries Midnight Blizzard's and the TTP cluster's indicators");
  ok(carries(["artifact\\\\.exe", "msf[^\\\\n]{0,20}beacon", "malleable[^\\\\n]{0,20}c2"]),
    "…and the surviving Cobalt Strike rule carries both retired rules' indicators");
  ok(/One actor, one rule — and no indicator was lost folding them together/.test(read("tests/apt-alias-consolidation.test.ts")),
    "…with a behavioural gate proving all 23 folded-in indicators still fire, and the duplicates do not");
}

// ── 695. A text parser never claims a JSON document ─────────────────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  ok(/function _isJsonDoc\(line: string\): boolean \{\s*\n\s*return line\.charCodeAt\(0\) === 123/.test(lp),
    "logParsers: a shared guard identifies a JSON document by its opening brace");
  ok(/`\{` only: `\[` is NOT a usable marker/.test(raw),
    "…and `[` is explicitly excluded, because bracketed-timestamp text logs are common");
  ok(/guarding on `\[` sent ten corpus lines to the raw fallback/.test(raw),
    "…with the measured consequence recorded, so the wider guard is not reintroduced");
  ok(/whose \*Syslog\s*\n\/\/ parsers intercepted their own vendors' JSON records/.test(raw),
    "…and the observed case — Akeyless and Digital Shadows syslog parsers taking their own vendor's JSON — is recorded");
  ok(/defence-in-depth rather than a live fix/.test(raw),
    "…honestly scoped: parseJSON still short-circuits, so this is the prerequisite, not the cure");
  ok(/1936\/\$\{textParsers\} text parsers guarded/.test(read("tests/parser-universe.test.ts"))
     || /raw-line text parsers decline a JSON document/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block that enumerates every raw-line text parser and requires the guard in each");
  // Completes the universal-field-name gate set from the previous round.
  ok(/!\(obj\.risk_score !== undefined && \(obj\.rf_id \|\| obj\.entity/.test(lp),
    "logParsers recorded-future: `risk_score` is a universal telemetry field and no longer qualifies alone");
  ok(/filed a privileged-access alert as threat intel/.test(raw),
    "…which is what it did to a CyberArk PTA record carrying risk_score");
}

// ── 693. Every offered notification channel has a sender, or it says so ─────
{
  const pipe = stripComments(read("server/realtimePipeline.ts"));
  const routes = stripComments(read("server/routes.ts"));
  const push = stripComments(read("server/webPushService.ts"));
  // The settings UI offers SMS and Mobile Push; the dispatch switch had no case
  // for either and no default, so those channels read "Enabled" and paged nobody
  // with no log line at all.
  ok(/<SelectItem value="sms">/.test(read("client/src/pages/notifications.tsx"))
     && /case "sms":/.test(pipe) && /case "push":/.test(pipe),
    "realtimePipeline: the sms and push channel types the UI offers actually have senders");
  ok(/sendTwilioNotification\(/.test(pipe) && /broadcastToTenant\(tenantId,/.test(pipe),
    "…routed to the Twilio and web-push senders that already existed for the connector path");
  ok(/default: \{[\s\S]{0,400}?no sender is wired for channel type/.test(pipe),
    "…and an unrouted channel type fails LOUD rather than falling through the switch");
  ok(/if \(!chResult \|\| chResult\.success === false \|\| chResult\.ok === false\)/.test(pipe),
    "…with a null sender result counted as a failure, so a new branch cannot reintroduce a silent drop");
  ok(/email channel has no recipient configured/.test(pipe) && /webhook channel has no URL configured/.test(pipe),
    "…and an unusable channel config is reported instead of skipped in silence");
  ok(/export interface PushBroadcastResult/.test(push) && /web push not initialised/.test(push),
    "webPushService: a broadcast reports what it delivered, so 'sent' is falsifiable");
  // "Send Test" must not certify a channel it never exercised.
  ok(!/result = \{ success: true, message: "Email test: check your configured email provider" \}/.test(routes)
     && /case "email": \{[\s\S]{0,900}?await sendEmailNotification\(/.test(routes),
    "POST /api/notification-channels/:id/test performs a real email send instead of a hardcoded success");
  ok(/channel "\$\{name\}" \(\$\{type\}\) leaves a trace/.test(read("tests/notification-channel-silent-drop.test.ts")),
    "…with a behavioural block dispatching a real alert across seven channel types");
}

// ── 701. Gate distinctiveness is measured, not judged by eye ────────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // Suricata EVE's event_type vocabulary is closed; membership is the discriminator.
  ok(/const _SURICATA_EVENT_TYPES = new Set\(\[/.test(lp)
     && /if \(!_SURICATA_EVENT_TYPES\.has\(String\(obj\.event_type\)\.toLowerCase\(\)\)\) return null;/.test(lp),
    "logParsers suricata: EVE membership is a HARD requirement, so {event_type, src_ip} alone no longer claims a Zeek record");
  ok(/A HARD requirement, not an alternative/.test(raw),
    "…and the reason is recorded: as one alternative among others it bought nothing");
  // GitLab's security report nests scanner/location/identifiers as structures.
  ok(/const glScanner = obj\?\.scanner && typeof obj\.scanner === "object" \? obj\.scanner : null;/.test(lp),
    "logParsers gitlab-security: a bare string `scanner` no longer qualifies");
  ok(/attributing another\s*\n\s*\/\/ product's scan result to GitLab/.test(raw),
    "…which is what it did to a Tenable finding");
  // The nine latent gates found by the same measurement.
  const PAIRS: [string, RegExp][] = [
    ["nozomi",      /!\(obj\?\.alert_id && \(obj\?\.nozomi \|\| obj\?\.zone_name/],
    ["armis",       /!\(obj\?\.alert_id && \(obj\?\.armis \|\| obj\?\.activity_uuid/],
    ["ntopng",      /!\(obj\?\.alert_type && \(obj\?\.ntopng \|\| obj\?\.ifid/],
    ["scoutsuite",  /!\(obj\?\.rule && \(obj\?\.flagged_items !== undefined/],
    ["nexpose",     /!\(obj\?\.severity && \(obj\?\.vulnerability \|\| obj\?\.solution/],
    ["beyondtrust", /!\(\(obj\?\.policy_name \|\| obj\?\.PolicyName\)\s*\n?\s*&& \(obj\?\.session_id/],
    ["asimily",     /!\(obj\?\.alert_type && \(obj\?\.asimily \|\| obj\?\.device_type/],
    ["tracee-b285", /!\(\(obj\.eventName \|\| obj\.eventId\) && \(obj\.processName \|\| obj\.hostName/],
    ["graylog",     /!\(obj\.actor && \(obj\.graylog \|\| obj\.node_id/],
  ];
  for (const [n, re] of PAIRS) {
    ok(re.test(lp), `logParsers ${n}: its widely-read gate key now requires a vendor-specific companion`);
  }
  ok(/Each alternative here is a key many other parsers also read/.test(raw),
    "…with the measurement's reasoning recorded at the call sites");
  ok(/every parser has at least one distinctive guard/.test(read("tests/parser-universe.test.ts")),
    "…and a ratchet in parser-universe recomputes the measure from the file, so the class cannot regrow");
}

// ── 699. The JSON short-circuit no longer makes 800 parsers dead code ───────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // Only a GENERIC parseJSON result may be displaced; a specific vendor branch
  // still returns immediately.
  ok(/if \(parsed && parsed\.parserUsed !== "json"\) return _memoHit\(parseJSON, parsed\);/.test(lp)
     && /_jsonGeneric = parsed;/.test(lp),
    "logParsers dispatch: a bare generic JSON result is held so the rest of the chain gets its turn");
  ok(/if \(_jsonGeneric\) return _memoHit\(parseJSON, _jsonGeneric\);/.test(lp),
    "…and it is still used at the end when nothing more specific claims the line, never falling to raw");
  ok(/made all 800 dead code for the only input shape they can\s*\n\s*\/\/ ever receive/.test(raw),
    "…with the defect it fixes recorded: 800 chain-dispatched JSON parsers were unreachable");
  // The two prerequisites, without which the reroute measured as a regression.
  ok(/function _isJsonDoc\(line: string\): boolean/.test(lp),
    "…resting on the text-parser guard, without which text parsers intercept the JSON");
  ok(/every parser has at least one distinctive guard/.test(read("tests/parser-universe.test.ts")),
    "…and on the distinctiveness ratchet, without which newly-reachable over-broad gates mis-attribute");
  // The evidence base is corpus fixtures, so reverting degrades rather than hides.
  const fx = read("tests/fixtures/parser-corpus/shadowed_json_parsers.json");
  const labels = (fx.match(/"label"/g) || []).length;
  ok(labels >= 15,
    `…and ${labels} realistic vendor records for previously-shadowed parsers are corpus fixtures (>= 15)`);
  for (const p of ["parseCyberArkPTAJson", "parseCentrifyPrivilegeJson", "parseAkeylessVaultJson",
                   "parseHashicorpBoundaryJson", "parseAWSKMSJson", "parseAppOmniJson",
                   "parseAdaptiveShieldJson", "parseAzurePimJson", "parseBeyondIdentityJson"]) {
    ok(lp.includes(`parserUsed: "${p}"`) || lp.includes(`"${p}"`),
      `…including one that reaches ${p}, which was dead code for brace-leading input`);
  }
}

// ── 696. One attack must not fill the queue with duplicate alerts ───────────
{
  // bench-false-positives asks how often the library alerts on traffic with no
  // attack. This is the other half: when a REAL attack lands, how many separate
  // alerts must an analyst read and correlate before realising it is ONE thing?
  // Measured at mean 2.52 / worst 6 before consolidation. A library that fires
  // five criticals on one mimikatz has not detected five times better — it has
  // made the queue five times deeper at the worst possible moment.
  const bm = read("tools/bench-alert-multiplicity.ts");
  ok(/const single = hits\.filter\(\(h\) => h\.thr <= 1\)/.test(bm),
    "bench-alert-multiplicity counts only SINGLE-EVENT rules (a threshold rule has not fired from one event)");
  ok(/seedOutOfBoxRules\(\)/.test(bm) && /seedCloudDetectionRules\(TENANT\)/.test(bm),
    "…and it reseeds first, so the number describes the source tree and not a stale database");
  ok(/if \(fewerDetected\)/.test(bm) && /never by detecting less/.test(bm),
    "…and the ratchet pins DETECTED-event count too, so multiplicity cannot be bought by detecting less");
  ok(/alert-multiplicity-baseline\.json/.test(bm),
    "…against a committed baseline, so a new rule cannot quietly raise it");

  // The corpus is shared with the efficacy gate: two numbers about ONE corpus,
  // which cannot drift apart into flattering each other.
  ok(/from "\.\/detection-efficacy\.scenarios"/.test(read("tests/detection-efficacy.test.ts")),
    "detection-efficacy and the multiplicity bench measure the SAME scenario corpus");

  // Dual-use tooling is not an actor indicator. The Scattered Spider rule listed
  // anydesk/teamviewer/screenconnect/rclone as bare literals, so every sanctioned
  // helpdesk session and nightly backup raised a CRITICAL — 300/300 measured.
  const ob = stripComments(read("server/outOfBoxRules.ts"));
  const ss = ob.slice(ob.indexOf('name: "Scattered Spider / UNC3944 Tactics"'),
                      ob.indexOf("\n  },", ob.indexOf('name: "Scattered Spider / UNC3944 Tactics"')));
  ok(!/anydesk|teamviewer|screenconnect/i.test(ss),
    "outOfBoxRules: the Scattered Spider rule no longer treats sanctioned RMM tools as actor indicators");
  ok(ob.includes('name: "Remote-Access Tool Deployed From an Unusual Location"'),
    "…the capability moves to a rule that also requires an unusual delivery path");
  ok(/remote-support-anydesk/.test(read("tests/fixtures/benign-corpus.ts")),
    "…and the benign corpus carries the routine support session that exposed it");
}

// ── 740. The platform must never FABRICATE a result and present it as real ──
{
  console.log("\n[681] No fabricated outcomes: containment, geolocation, threat intel");

  const rt = stripComments(read("server/routes.ts"));

  // A response action that does nothing but records success is the most
  // dangerous lie a SIEM can tell: the analyst believes the host is isolated.
  // /api/soar/execute used to build a message ("Disabled user account X in
  // Active Directory"), write status:"success", and run no code at all. It must
  // dispatch through the real containment path and report what actually happened.
  ok(/dispatchContainment\(tenantId, actionType, trimmedTarget/.test(rt),
    "routes /api/soar/execute: containment verbs dispatch through dispatchContainment, not a canned message");
  ok(/status = outcome\.effected \? "success" : "failed"/.test(rt),
    "…and an unreachable effector is recorded as FAILED, never downgraded to success");
  ok(/has no configured integration in this deployment/.test(rt),
    "…and verbs with no implemented effector fail closed instead of claiming success");
  ok(!/Simulate action execution/.test(rt),
    "…the simulated-execution branch is gone");

  // A guessed map coordinate is indistinguishable from a real one once plotted.
  ok(!/lat: 37\.1 \+ \(Math\.random/.test(rt),
    "routes threat-map: un-geolocatable sources no longer get an invented US-scatter position");
  ok(/lat: null,\s*\n\s*lng: null,\s*\n\s*located: false/.test(read("server/routes.ts")),
    "…they report no position at all, and the client skips them");

  // Synthetic threat intelligence must be OPT-IN. Defaulting it on meant every
  // production install carried invented IOCs that an operator could block on.
  const ctn = stripComments(read("server/communityThreatNetwork.ts"));
  ok(/COMMUNITY_SIMULATE_FEED === "true"/.test(ctn),
    "communityThreatNetwork: the simulated feed is opt-IN (=== 'true'), not opt-out");
  // The freshness/seen-count fabrication used to run BEFORE the gate, so it
  // executed even in real-data-only mode.
  ok(/if \(simulationEnabled\(\)\) \{[\s\S]{0,400}community_latest_seen = NOW\(\)/.test(ctn),
    "…and the latest-seen / seen-count fabrication runs INSIDE the simulation gate");

  // The community feed's own defence was that synthetic rows are flagged
  // is_simulated and "the UI badges these so analysts don't act on synthetic
  // data". The API sent the flag; the client never read it, so the badge did not
  // exist and sample IOCs were indistinguishable from real peer intelligence.
  const ci = read("client/src/pages/community-intel.tsx");
  ok(/ioc\.isSimulated &&/.test(ci) && /SAMPLE/.test(ci),
    "community-intel UI: simulated IOCs are visibly badged SAMPLE, making the API's honesty flag real");

  // A country-attribution chart built from a hardcoded distribution.
  const cr = stripComments(read("server/communityRoutes.ts"));
  ok(!/country: "Russia",\s*flag/.test(cr),
    "communityRoutes: the hardcoded Russia/China/US geographic-origin split is gone");
  ok(/const geoData: Array<\{ country: string; flag: string; count: number \}> = \[\]/.test(cr),
    "…and geographic origin returns empty (community_shares stores no location) rather than inventing one");

  // "Test Connection" on a BACKUP destination must contact the store. Three
  // copies used to check only that fields were non-empty and return success.
  ok(!/connection configured \(credentials validated\)/.test(rt),
    "routes: no object-store test claims 'credentials validated' without contacting the store");
  ok((rt.match(/probeObjectStore\(/g) || []).length >= 3,
    "…all three object-store test handlers route through the real probeObjectStore");
  const osp = read("server/objectStoreProbe.ts");
  ok(/HeadBucketCommand/.test(osp),
    "objectStoreProbe: the S3/MinIO path actually issues HeadBucket");
  ok(/NOT VERIFIED/.test(osp),
    "…and a backend it cannot test reports NOT VERIFIED instead of looking like a pass");

  // The SOC response API had the same fake containment as /api/soar/execute:
  // isolate-host inserted an alert and returned {success:true, isolatedAt:<now>}.
  const soc = stripComments(read("server/routes/socOperations.ts"));
  ok(/dispatchContainment\(tenantId, "isolate_host", target/.test(soc),
    "socOperations /response/isolate-host actually dispatches containment");
  ok(/dispatchContainment\(tenantId, "block_ip", ip/.test(soc),
    "socOperations /response/block-ip enforces, not just records an indicator");
  ok(/NOT ISOLATED —/.test(soc),
    "…and an unreachable effector says NOT ISOLATED rather than returning isolatedAt");
  // unblock-ip was the asymmetric twin: block-ip installs a real perimeter rule
  // (dispatchFirewallBlock), but unblock-ip only flipped the local IOC to inactive
  // and returned {success:true, unblockedAt:<now>} — so the firewall kept dropping
  // the address while the analyst was told it was cleared. It must LIFT the block.
  ok(/dispatchFirewallBlock\(tenantId, ip, \{\s*unblock: true/.test(soc),
    "socOperations /response/unblock-ip actually lifts the perimeter block, not just deactivates the IOC");
  ok(!/success: true, ip, unblockedAt: new Date\(\)/.test(soc)
     && /outcome\.effected \? 200 : 502/.test(soc),
    "…and it reports the real outcome (enforced/502), never an unconditional success:true/unblockedAt:<now>");

  // Compliance scores are screenshotted for auditors; they were invented from
  // magic formulas over the open-offense count (ISO 27001 was a literal 92) and
  // stamped lastAssessed = now on every page load.
  const mr = stripComments(read("server/routes/missingRoutes.ts"));
  ok(!/score: Math\.max\(60, 100 - open \* 4\)/.test(mr),
    "missingRoutes compliance: the invented offense-count score formula is gone");
  ok(/computeCoverageMatrix/.test(mr),
    "…replaced by the real control-to-rule coverage matrix");
  ok(!/used: totalBytes/.test(mr) && /pg_total_relation_size/.test(mr),
    "missingRoutes storage: real on-disk size from Postgres, not row_count * 512");
  ok(/capacityKnown: false/.test(mr),
    "…and unknowable filesystem capacity is reported as unknown, not max(used*10, 10GB)");

  // A dashboard that hardcodes "healthy" reports health during an outage — the
  // exact defect invariant #675 fixed on the sibling /api/health endpoint.
  const ps = stripComments(read("server/routes/productionSiem.ts"));
  ok(!/health: \{ status: "healthy", uptime: uptimeSec \}/.test(ps),
    "productionSiem dashboard: health is no longer the literal string 'healthy'");
  ok(/dbHealthy \? "healthy" : "degraded"/.test(ps),
    "…it derives from a live database probe");

  // Executive ROI dollars were invented from magic constants ($75/hr analyst,
  // 2h saved per response, $500/day platform cost, "15% of resolved offenses
  // each drew a $30,000 fine") and shipped as calculated_from_platform_data.
  ok(!/const avgHourlyRate = 75/.test(rt) && !/Math\.floor\(resolvedOffenses\.length \* 0\.15\) \* 30000/.test(rt),
    "routes ROI: the hardcoded analyst rate and fabricated fines-prevented formula are gone");
  ok(/ROI_ANALYST_HOURLY_USD/.test(rt) && /assumptionsConfigured/.test(rt),
    "…dollar conversions come from operator configuration, and the payload says whether they are set");
  ok(!/dataSource: "calculated_from_platform_data"/.test(rt),
    "…and the payload no longer labels invented money as calculated from platform data");

  // Features must not claim AI they do not perform.
  const ads = read("server/aiDashboardService.ts");
  ok(!/import \{ callAIForAnalysis \}/.test(ads),
    "aiDashboardService: the imported-but-never-called AI symbol is gone");
  ok(/generatedBy: "rule-based"/.test(ads) && /modelInvoked: false/.test(ads),
    "…and the result states plainly that no model was invoked");
  // stripComments so the explanatory note naming the old tag doesn't self-trip.
  ok(!/'ai-generated'/.test(stripComments(ads)),
    "…and dashboards are no longer tagged 'ai-generated' to the end user");
  ok(!/relevanceScore: logs\.length > 0 \? 0\.9 : 0\.1/.test(read("server/routes/productionSiem.ts")),
    "productionSiem log search: the fake 'relevanceScore' (0.9 if any rows) is gone");

  // A fabricated community network size shown when the API returned nothing.
  ok(!/globalInstallations \?\? 47293/.test(ci),
    "community-intel UI: the invented network-size fallback (47293) is gone");

  // A connectivity test that reports success without connecting.
  ok(!/For other commercial APIs, simulate success/.test(rt),
    "routes testAiModel: the simulate-success arm is gone");
  ok(/untestable-configuration/.test(rt),
    "…an untestable provider reports that it cannot be tested, rather than passing");

  // Onboarding progress was a literal object nobody ever read back.
  ok(/storage\.getOnboardingProgress\(userId\)/.test(rt),
    "routes onboarding: progress is read from the real table, not rebuilt as a literal");

  // Unsourced IP-prefix verdicts.
  const ioe = stripComments(read("server/iocEnrichmentService.ts"));
  ok(!/const SUSPICIOUS_PREFIXES/.test(ioe),
    "iocEnrichmentService: hardcoded IP prefixes no longer mint a 'malicious, 60% confidence' verdict");

  // A share endpoint that always claimed success.
  ok(/outcome\.status === "shared"/.test(cr),
    "communityRoutes /share: reports the real outcome instead of a constant success message");
  ok(/Promise<ShareOutcome>/.test(ctn),
    "…and shareIOC returns a discriminated result rather than void");

  // MFA setup ran a real probe then stored nothing, while replying "configured
  // successfully" with enabled:true.
  ok(!/In production, store encrypted credentials in database/.test(rt),
    "routes mfa-enterprise-setup: the store-nothing placeholder comment is gone");
  ok(/persisted: false/.test(rt) && /MFA was NOT enabled/.test(rt),
    "…and it reports credentials verified but NOT enabled, instead of claiming configuration");

  // A decoratively-async 'AI' generator inventing a token count.
  ok(!/tokensUsed: Math\.floor\(prompt\.length \* 0\.2\)/.test(rt),
    "routes dashboard generator: the invented token count for inference that never ran is gone");
  ok(/generatedBy: 'rule-based'/.test(rt),
    "…and it declares itself rule-based");

  // Values that were asserted rather than measured.
  ok(!/affectedAssets: 1,/.test(rt),
    "routes threat feed: affectedAssets is counted, not hardcoded to 1");
  ok(!/averageResponseTime: 0,/.test(rt),
    "routes log analytics: unmeasured response time is null, not a measured-looking 0");

  // A pending Zero Trust placeholder rendered as a real score of 0.
  const zt = read("client/src/pages/zero-trust.tsx");
  ok(/assessment\.pending \?/.test(zt) && /Assessment running/.test(zt),
    "zero-trust UI: a pending placeholder is shown as pending, not as a score of zero");

  // A URL-less transport (PagerDuty/Telegram/Opsgenie) cannot be probed, so
  // "Connection test successful" was asserted from a non-empty config string.
  ok(/verified: false,[\s\S]{0,200}NOT verified/.test(ps),
    "productionSiem integration test: an unprobeable transport reports NOT verified, not success");
  ok(/\.\.\.\(verified \? \{ lastSyncAt: new Date\(\) \} : \{\}\)/.test(ps),
    "…and lastSyncAt is only stamped when the vendor was actually contacted");

  // A "per-source" breakdown that was one synthetic row named "all".
  ok(!/source: "all",/.test(mr),
    "missingRoutes /metrics/sources: the single synthetic 'all' row is gone");
  ok(/groupBy\(securityLogs\.source\)/.test(mr),
    "…replaced by a real per-source aggregate");
  ok(!/\* 0\.002\); \/\/ ~2KB per log avg/.test(mr),
    "missingRoutes usage: the 2 KB-per-log storage guess is gone");

  // A fixed template that claimed a confidence.
  ok(!/confidence: 0\.7,/.test(rt),
    "routes offense template: the deterministic fallback no longer reports an invented confidence");
  ok(/generatedBy: "template"/.test(rt),
    "…it declares itself a template with modelInvoked:false");

  // A qualifier the UI never reads is the same lie from the other direction: the
  // server computes the honest value and the client shows the qualified number
  // unqualified. This bit three times (is_simulated, pending, verified).
  const bill = read("client/src/pages/billing-dashboard.tsx");
  ok(!/storageUsedMB \?\? 0/.test(bill),
    "billing dashboard: unmeasurable storage is no longer coerced to '0 GB used' on a billing tile");
  ok(/storageUsedGb == null \? "—"/.test(bill),
    "…it renders as unknown instead");
  const lm = read("client/src/pages/log-management.tsx");
  ok(/notComputed\?\.includes\("averageResponseTime"\)/.test(lm),
    "log management: 'not tracked' is distinguished from a measured zero");

  // A FABRICATED IOC is the same lie aimed at the detection engine instead of
  // the analyst. Hex strings are not self-describing: a JA3/JA3S TLS
  // fingerprint is 32 hex characters, exactly like an MD5, and Suricata emits
  // one on every TLS session. Filing it as `md5:` would send a TLS client
  // fingerprint to be compared against FILE-hash intel feeds, where a
  // coincidental hit reads as "known malware on this host". Only the label
  // distinguishes them.
  const lp = stripComments(read("server/logParsers.ts"));
  ok(/ja3s\?\\\\s\*\[=:\]/.test(lp) || /ja3s\?/.test(lp),
    "logParsers IOC sweep: JA3/JA3S fingerprints are excluded from md5 IOC extraction");
  // The same rule for the audit that HUNTS dropped hashes: a bare hex run also
  // spells a Docker container id, an AWS request id and a ServiceNow sys_id.
  // Reporting those as dropped hashes invites a "fix" that manufactures IOCs.
  const apf = stripComments(read("tools/audit-parser-fidelity.ts"));
  ok(/sha256\|sha_\?256\|sha1/.test(apf),
    "parser-fidelity audit: a hex run only counts as a hash when the line labels it one");
}

// ── 698. A log source that NEVER worked must be as visible as one that stopped ─
{
  const mon = stripComments(read("server/sourceHealthMonitor.ts"));
  // `last_event_at` is NULL until the first event ever arrives, so requiring
  // IS NOT NULL made a source that was never successfully onboarded permanently
  // invisible to the monitor whose whole job is catching a dark source.
  ok(!/isNotNull\(logIngestionSources\.lastEventAt\)/.test(mon)
     && /source\.lastEventAt \?\? source\.createdAt/.test(mon),
    "sourceHealthMonitor: a source that has never delivered an event is still monitored, clocked from created_at");
  ok(/Log Source Never Reported: \$\{source\.name\}/.test(mon),
    "…under its own alert title, so the title-keyed cross-node dedup cannot conflate it with DEAD");
  ok(/newStatus = silentForMs >= DEAD_THRESHOLD_MS \? "never" : null/.test(mon)
     && /if \(newStatus === null\) continue/.test(mon),
    "…with an onboarding grace period, and 'no opinion yet' neither alerting nor counting as recovery");
  // The opposite failure: paging about sources the operator deliberately paused.
  ok(/IS DISTINCT FROM 'paused'/.test(mon) && !/ne\(logIngestionSources\.status, ["\']paused["\']\)/.test(mon),
    "sourceHealthMonitor: an operator-paused source stops paging — via IS DISTINCT FROM, so a null status stays monitored");
  ok(/statusMutation\.mutate\(\{ id: source\.id, status: 'paused' \}\)/.test(read("client/src/pages/log-sources.tsx")),
    "…and that Pause button really exists, which is what made the noise reachable");
  ok(/wsManager\.broadcastToTenant\(source\.tenantId, "alert_created", \{ title: alertTitle, severity \}\)/.test(mon),
    "…with the dashboard toast reusing the alert's own title instead of rebuilding it");
  ok(/it was invisible to the monitor before the fix/.test(read("tests/source-health-never-reported.test.ts")),
    "…and a behavioural block running the real check over six source states");
}

// ── 700. A generic result code is not a threat-actor attribution ───────────
{
  // Azure AD resultType 500121 is "strong authentication required/denied" — the
  // GENERIC code emitted whenever anyone denies or times out an MFA prompt. TWO
  // nation-state attribution rules listed it as a bare indicator, so one ordinary
  // MFA denial raised two CRITICALs naming two unrelated actors: a small business
  // told that Russian APT29 AND Scattered Spider were in their network because
  // someone tapped "Deny" on their phone.
  const ob = stripComments(read("server/outOfBoxRules.ts"));
  ok(!/500121/.test(ob.slice(ob.indexOf('name: "Midnight Blizzard Russia-Nexus Credential Attack"'),
       ob.indexOf("\n  },", ob.indexOf('name: "Midnight Blizzard Russia-Nexus Credential Attack"')))),
    "outOfBoxRules: the Midnight Blizzard rule no longer attributes a generic MFA-denial code");
  ok(!/500121/.test(ob.slice(ob.indexOf('name: "Scattered Spider / UNC3944 Tactics"'),
       ob.indexOf("\n  },", ob.indexOf('name: "Scattered Spider / UNC3944 Tactics"')))),
    "…nor does the Scattered Spider rule");
  // …and the signal is not lost: it moves to the rule whose THRESHOLD makes it
  // meaningful. Removing it from the actor rules alone would have left Azure MFA
  // fatigue undetected, because the fatigue rules could only read prose
  // ("mfa denied") and every cloud IdP reports a denial as a numeric code.
  const mfa = ob.slice(ob.indexOf('name: "MFA Bypass or OTP Fatigue Attack"'),
                       ob.indexOf("\n  },", ob.indexOf('name: "MFA Bypass or OTP Fatigue Attack"')));
  ok(/500121/.test(mfa) && /50074/.test(mfa),
    "…the IdP result codes move to the MFA-fatigue threshold rule, where volume makes them meaningful");
  ok(/threshold: 5, groupBy: "userId"/.test(mfa),
    "…which counts per user, so one denial is never an alert");

  // Consolidations from this round. Retiring "…Modified to Allow Inbound" also
  // removed a false positive: it matched AuthorizeSecurityGroupIngress alone, so
  // a routine grant of 443 to 10.0.0.0/8 raised a HIGH.
  for (const n of ["Cloud Security Group Overly Permissive Inbound", "AWS Security Group Opened to Internet",
                   "AWS Security Group Modified to Allow Inbound", "DNS Tunneling Detected",
                   "DNS Tunneling or Exfiltration Detected", "Directory Traversal Attack Detected",
                   "MFA Fatigue Attack (Push Bombing)"]) {
    ok(!ob.includes(`name: "${n}",`), `outOfBoxRules: duplicate "${n}" is no longer shipped`);
    ok(read("server/outOfBoxRules.ts").includes(`"${n}":`),
      `…and "${n}" is declared in RETIRED_RULE_NAMES`);
  }

  // `contains "22"` matched the digits ANYWHERE in a CloudTrail record — an
  // account id like 122334455667 made a benign 443-to-10.0.0.0/8 grant raise a
  // HIGH "SSH Port 22 Opened to Internet".
  const cd = stripComments(read("server/cloudDetectionRules.ts"));
  ok(/\(from\|to\)Port/.test(cd),
    "cloudDetectionRules: the port-22 rule reads the port as a PORT, not as a substring");
  // Substring, not regex: this fragment is nothing but backslashes and slashes.
  ok(cd.includes("(0\\\\.0\\\\.0\\\\.0/0|::/0)"),
    "…and requires the 'to the internet' its own name claims");
}

// ── 702. One definition of "SLA breached", shared by every reader and writer ─
{
  const cr = stripComments(read("server/caseRoutes.ts"));
  // `cases.sla_breached` is a cache with no background sweeper. It was flipped in
  // exactly one place — GET /api/cases/:id — and never cleared, so the metric
  // depended on whether an analyst had opened the case.
  ok(/export function isSlaBreached\(/.test(cr)
     && /sla_deadline IS NOT NULL AND sla_deadline < NOW\(\) AND status NOT IN \('resolved', 'closed'\)/.test(cr),
    "caseRoutes: one breach predicate, with a SQL twin so the stats tile cannot drift from the list");
  ok(!/sla_breached = true\s*\n?\s*OR \(sla_deadline/.test(cr) && /AND \$\{SLA_BREACHED_SQL\}/.test(cr),
    "…the tile no longer ORs a bare `sla_breached = true` that carried no status filter");
  ok(/slaBreached: isSlaBreached\(r\.slaDeadline, r\.status, now\)/.test(cr)
     && !/slaBreached: r\.slaBreached \|\|/.test(cr),
    "…and the list reports the live predicate instead of OR-ing the stale cache");
  ok(/updates\.slaBreached = isSlaBreached\(deadlineToCheck, statusToCheck\)/.test(cr),
    "caseRoutes PATCH assigns the predicate, so extending a deadline clears the flag it could only ever set");
  ok(/const wasBreached = isSlaBreached\(prev\.slaDeadline, prev\.status\)/.test(cr)
     && /"sla_breach"/.test(cr),
    "…and a breach is recorded durably in the case timeline, including one discovered as the case is resolved");
  ok(/tile and list AGREE on/.test(read("tests/case-sla-breach-derivation.test.ts")),
    "…with a behavioural block executing BOTH predicates over the same seeded rows");
}

// ── 704. A CRITICAL alert must carry a level the platform can rank ──────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // Only error/warn/info/debug are legal. Fifteen parsers mapped critical ->
  // "critical", so the HIGHEST-severity record each of those sources emits was
  // stored with a level nothing downstream can rank, filter or alert on.
  const illegal = (read("server/logParsers.ts").match(/critical: "critical"/g) || []).length;
  ok(illegal === 0,
    `logParsers: no severity map emits the illegal level "critical" (${illegal} left)`);
  ok(/"critical" is NOT one of the four legal levels/.test(raw),
    "…with the reason recorded, so the mapping is not reintroduced");
  ok(/Found by a new corpus fixture for a Dragos OT threat alert/.test(raw),
    "…and how it was found: a realistic record for a previously-unexercised parser");
  // The three gates whose over-broad markers claimed other products' records.
  ok(/Kyverno is a KUBERNETES admission controller/.test(raw)
     && /!\(obj\?\.policy && \(obj\?\.kind \|\| obj\?\.apiVersion \|\| obj\?\.namespace/.test(lp),
    "logParsers kyverno: a bare `policy` no longer claims DLP and CASB incidents");
  ok(/`framework` is generic COMPLIANCE vocabulary/.test(raw)
     && /!\(obj\?\.framework && \(obj\?\.resourceID \|\| obj\?\.apiVersion/.test(lp),
    "logParsers kubescape: a bare `framework` no longer claims a Drata SOC 2 control failure");
  ok(/!\(\(obj\.policyId \|\| obj\.ruleName\)\s*\n?\s*&& \(obj\.sysdig \|\| obj\.containerId/.test(lp),
    "logParsers sysdig-cnapp: a bare `ruleName` no longer claims a Purview DLP block");
  // Key frequency alone could not have caught the Kubescape case.
  ok(/Key-frequency alone did not catch this: few\s*\n\s*\/\/ parsers in this file read `framework`, but the wider world does/.test(raw),
    "…and the limit of the frequency measure is recorded: rarity in THIS file is not distinctiveness in the world");
}

// ── 705. A parser must emit the payload its detection rules match on ────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // Zeek's per-log-type payload IS the detection value.
  ok(/obj\.ja3 \? `ja3=\$\{String\(obj\.ja3\)/.test(lp)
     && /obj\.server_name \? `sni=/.test(lp)
     && /obj\.validation_status \? `validation=/.test(lp),
    "logParsers corelight: an ssl record carries its JA3 fingerprint, SNI and certificate verdict");
  ok(/obj\.query \? `query=/.test(lp) && /obj\.uri \? `uri=/.test(lp) && /obj\.sha256 \? `sha256=/.test(lp),
    "…and dns queries, http host/URI and file hashes reach the message too");
  ok(/the classic C2 indicator/.test(raw),
    "…with the reason recorded, so the per-log-type payload is not dropped again");
  // On a CASB the object and the recipient are the finding.
  ok(/On a CASB the OBJECT and the RECIPIENT are the finding/.test(raw)
     && /obj\.fileName \|\| obj\.file_name \? `file=/.test(lp),
    "logParsers mvision-casb: the shared file, recipient, app and policy survive, not just the verdict");
  // Generic MDM vocabulary must not attribute one vendor to another.
  ok(/`complianceState` is generic MDM vocabulary/.test(raw)
     && /!\(obj\?\.complianceState !== undefined && \(obj\?\.device\?\.udid \|\| obj\?\.billingId/.test(lp),
    "logParsers maas360: a bare complianceState no longer claims another vendor's MDM record");
  // An auth method name is not a principal.
  ok(/is the AUTH METHOD for token auth/.test(raw)
     && /\^\(\?:token\|approle\|cert\|userpass\|ldap\|aws\|kubernetes\|jwt\|oidc\)\$/.test(lp),
    "logParsers vault: the auth method name is never stored as the principal");
  ok(/zeek ssl\/dns\/http payloads, casb object\+recipient, mdm attribution, vault principal/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block covering all four, and the reverse check that a real MaaS360 record still lands");
}

// ── 703. A scheduled report's period comes from its CADENCE, and its URL resolves ─
{
  const sched = stripComments(read("server/reportScheduler.ts"));
  const routes = stripComments(read("server/routes.ts"));
  const gen = stripComments(read("server/reportGenerator.ts"));
  // `report_type` is the KIND of report (compliance/executive/threat in the UI) —
  // never "weekly" — so `report_type === "weekly" ? 7 : 30` was dead code and
  // EVERY scheduled report covered 30 days, daily ones included.
  ok(!/report_type === "weekly" \? 7 : 30/.test(sched)
     && /export function periodDaysForSchedule\(/.test(sched),
    "reportScheduler: the report period is derived from the schedule cadence, not from report_type");
  ok((sched.match(/periodDaysForSchedule\(sched\.schedule\)/g) ?? []).length >= 2
     && /recipients, tenant_id, schedule FROM scheduled_reports/.test(sched),
    "…on both the cron and on-demand paths, with `schedule` actually SELECTed so it is not undefined");
  ok(/periodDays: number;/.test(gen) && /export function periodLabel\(/.test(gen),
    "reportGenerator: the `7 | 30` union that made a correct daily period unrepresentable is widened");
  // persistReportArtifact stores AND emails /download.pdf for a pdf-format schedule.
  ok(/download:ext\(\.csv\|\.json\|\.pdf\)\?/.test(routes) && /\["csv", "json", "pdf"\]\.includes/.test(sched),
    "the report download route accepts every extension the scheduler stores — a pdf schedule emailed a 404 link");
  ok(!/const periodDays: 7 \| 30 =/.test(routes),
    "…and an archived report renders its ACTUAL span instead of being bucketed to 7-or-30");
  ok(/tiles rather than overlaps/.test(read("tests/scheduled-report-period-and-pdf-url.test.ts")),
    "…with a behavioural block requiring consecutive runs to tile the timeline");
  // A saved report's PDF must cover the SAME window as its CSV/JSON. The PDF branch
  // anchored collectMetrics to Date.now() (via periodDays only), so a historical
  // report's PDF described [now-span, now] while the CSV filtered the stored
  // [from, to] — often a non-overlapping period. collectMetrics must accept the
  // stored end and bound the window to it; the download route must pass it.
  ok(/async function collectMetrics\(tenantId: string, periodDays: number, periodEnd\?: Date\)/.test(gen)
     && /const endAt = periodEnd \?\? new Date\(\)/.test(gen)
     && (gen.match(/<= \$\{endAt\}/g) ?? []).length >= 4,
    "reportGenerator.collectMetrics anchors to the stored window end and bounds every windowed query by it");
  ok(/periodEnd\?: Date;/.test(gen) && /collectMetrics\(config\.tenantId, config\.periodDays, config\.periodEnd\)/.test(gen),
    "reportGenerator: ReportConfig carries periodEnd and generateReport threads it to collectMetrics");
  ok(/periodEnd,\s*\n\s*generatedBy:/.test(routes) || /periodEnd,/.test(routes),
    "routes: the /reports/:id/download PDF branch passes the stored window end (periodEnd) so the PDF matches the CSV");
  // Cosmetic-but-board-facing: the visible cover/header period labels go through
  // periodLabel, so a daily report reads "24 hours", not "Last 1 Days".
  ok(!/Last \$\{config\.periodDays\} Days/.test(gen) && /Last \$\{periodLabel\(config\.periodDays\)\}/.test(gen),
    "reportGenerator: the cover/header period labels use periodLabel (no 'Last 1 Days')");
}

// ── 706. A rule must not claim an attack it has no evidence for ────────────
{
  const ob = stripComments(read("server/outOfBoxRules.ts"));

  // "Local File Inclusion (LFI) Attempt" listed /etc/shadow and /proc/self as
  // BARE literals, so an auditd type=PATH record and a monitoring agent reading
  // /proc/self/status raised a HIGH LFI alert — sending the analyst to hunt a web
  // attack that never happened. `\.\.\\.` was equally loose: it matched "..\m"
  // inside a rundll32 command line. An LFI needs a traversal SEQUENCE, an encoded
  // one, a null byte, or the sensitive path arriving as a REQUEST PARAMETER.
  const lfi = ob.slice(ob.indexOf('name: "Local File Inclusion (LFI) Attempt"'),
                       ob.indexOf("\n  },", ob.indexOf('name: "Local File Inclusion (LFI) Attempt"')));
  ok(!/\|\/etc\/shadow\|/.test(lfi) && !/\|\/proc\/self\|/.test(lfi),
    "outOfBoxRules: the LFI rule no longer fires on a bare sensitive PATH with no traversal or parameter");
  ok(lfi.includes("(file|page|template|include|path|doc|document|folder|root)="),
    "…the parameter branch is present…");
  ok(lfi.includes("=(\\\\.\\\\.|/[a-z]|%2e|%2f)"),
    "…and anchors on the value's FIRST characters, so \"?page=2 HTTP/1.1\" cannot match it");

  // Five IAM rules on one event; the survivor adds two cases none of them caught.
  // Retiring "AWS IAM Privilege Escalation" also removed a false positive: it
  // matched DetachUserPolicy, so REVOKING admin raised a CRITICAL "privilege
  // escalation" — remediation paging the remediator.
  for (const n of ["AWS IAM Policy Privilege Escalation via AttachUserPolicy", "AWS IAM Admin Policy Attached",
                   "AWS IAM Privilege Escalation", "LOLBin - BITSAdmin Download",
                   "BITS Job Used for Download/Persistence", "BITS Job Used for Download and Persistence",
                   "LOLBin - Certutil Download", "CertUtil Used for Download or Decode"]) {
    ok(!ob.includes(`name: "${n}",`), `outOfBoxRules: duplicate "${n}" is no longer shipped`);
    ok(read("server/outOfBoxRules.ts").includes(`"${n}":`), `…and "${n}" is declared in RETIRED_RULE_NAMES`);
  }
  ok(ob.includes("CreatePolicyVersion|SetDefaultPolicyVersion"),
    "…the surviving IAM rule covers every privesc API, not just AttachUserPolicy");
  ok(ob.includes("New-BitsTransfer"),
    "…the surviving BITS rule covers the PowerShell cmdlet none of its family matched");
  ok(ob.includes("-verifyctl"),
    "…and the surviving certutil rule covers a download primitive all three missed");

  // The cloud IAM rule said "may grant elevated privileges" and tested for none,
  // so attaching ReadOnlyAccess to a new hire raised a HIGH.
  const cd = stripComments(read("server/cloudDetectionRules.ts"));
  ok(cd.includes("AdministratorAccess|PowerUserAccess|IAMFullAccess"),
    "cloudDetectionRules: policy attachment alerts require an actually-privileged policy");
}

// ── 742. Endpoint and asset vocabulary is not a vendor identity ─────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  // `processName`/`containerName` alone are generic endpoint vocabulary.
  ok(/\(obj\.processName && \(obj\.eventName \|\| obj\.processId != null \|\| obj\.hostName/.test(lp),
    "logParsers tracee: processName alone no longer claims the record — it needs the syscall or pid alongside");
  ok(/an Acronis Active Protection ransomware BLOCK/.test(raw),
    "…which is what it did to an Acronis ransomware block, filing it as a syscall event");
  // `siteName` + `alertType` is OT/ICS vocabulary as much as MSP vocabulary.
  ok(/Claroty, Nozomi, Armis and\s*\n\s*\/\/ most OT\/ICS platforms name a site and an alert type too/.test(raw),
    "logParsers datto: a site plus an alert type is not a Datto envelope");
  ok(/  if \(!device\) return null;\n  if \(!alertType\) return null;/.test(lp),
    "…so Datto's own asset namespace is required, not the site alone");
  // `ruleName || severity` is every alerting product.
  ok(/!obj\["kibana\.alert\.rule\.name"\] && !obj\["kibana\.alert\.severity"\] && !obj\.kibana/.test(lp),
    "logParsers elastic-security: Elastic's own envelope is required alongside the generic rule/severity pair");
  ok(/a Shodan\s*\n\s*\/\/ Monitor exposure alert was filed as Elastic Security/.test(raw),
    "…which is what it did to a Shodan Monitor exposure alert");
  // Both directions are corpus fixtures, so a re-broadening degrades them.
  const fx = read("tests/fixtures/parser-corpus/security_gap_batch4.json");
  for (const r of ["reverse-tracee", "reverse-datto", "reverse-elastic-sec"]) {
    ok(fx.includes(r), `…with a corpus fixture proving a real record still lands (${r})`);
  }
}

// ── 741. Every IOC type the platform imports is either matched or declared inert ─
{
  const rp = stripComments(read("server/realtimePipeline.ts"));
  // ioc_entries.type is IP|Domain|URL|Hash|Email|Registry|File and all of them
  // import, but the hot-path cache loaded only ["IP","Domain"] and the
  // threatIntelHub backfill gathers only ip/domain — so a malware-hash feed
  // imported cleanly, displayed as live coverage, and could never fire.
  ok(/inArray\(iocEntries\.type, \["IP", "Domain", "Hash"\]\)/.test(rp)
     && /export function matchHashIocs\(/.test(rp),
    "realtimePipeline: Hash-typed indicators are loaded AND matched, not silently inert");
  ok(/if \(iocCacheHasHashes\) \{[\s\S]{0,200}?matchHashIocs\(tenantId, log\)/.test(rp)
     && /kind: "IP" \| "Domain" \| "Hash"/.test(rp),
    "…wired into the ingest loop and able to raise a real alert");
  ok(/export const MATCHABLE_IOC_TYPES/.test(rp) && /cannot match and will never fire/.test(rp),
    "…and the types still unmatchable (URL/Email/Registry/File) are WARNED about rather than left silent");
  ok(/NOT IN \('IP', 'Domain', 'Hash'\)/.test(rp),
    "…with that report's exclusion list matching the loader's set exactly");
  ok(/a Hash indicator loaded by the PRODUCTION query matches a log carrying it/.test(read("tests/ioc-hash-type-never-matched.test.ts")),
    "…with a behavioural block driving the real DB loader, not an injected cache");
}

// ── 712. A malware-family name must be anchored, and remediation is not attack ─
{
  const ob = stripComments(read("server/outOfBoxRules.ts"));

  // UNANCHORED "emotet" is a substring of "CreateRemoteThread" —
  // Creat-eRemoteT-hread. Every process-injection event on every Windows host,
  // the single most common Sysmon detection there is, raised a CRITICAL naming a
  // specific banking trojan. A family name asserts attribution; it must anchor.
  // Four backslashes: the SOURCE holds `\\bemotet\\b` inside its own string literal.
  ok(ob.includes("\\\\bemotet\\\\b") && ob.includes("\\\\btrickbot\\\\b"),
    "outOfBoxRules: malware-family names are word-anchored, so they cannot match inside CreateRemoteThread");
  ok(!/\|emotet\|/.test(ob),
    "…and no bare unanchored family literal remains in an alternation");

  // THIRD rule found firing on remediation, after an S3 rule that fired on making
  // a bucket private and an IAM rule on revoking admin: "ingress" also matched
  // RevokeSecurityGroupIngress, so CLOSING an exposed port raised a HIGH saying
  // it had been opened.
  ok(ob.includes("(Revoke|Delete|Remove)"),
    "…the security-group rule distinguishes a GRANT from a REVOKE");

  // "lsass\.exe.*Temp" matched "procdump -ma lsass.exe C:\Windows\Temp\l.dmp":
  // lsass is the TARGET and Temp is the dump OUTPUT path. Nothing masquerades.
  ok(ob.includes("(image|process|sourceimage|newprocessname)"),
    "…and masquerading requires the system-process name to be the IMAGE being run");

  // `contains "Root"` matched the substring anywhere in a CloudTrail record, so
  // "RootDeviceName" and an S3 key "RootFolder/report.csv" raised CRITICALs while
  // an actual root API call identified by arn:…:root was MISSED — wrong in both
  // directions.
  //
  // This used to be pinned on cloudDetectionRules.ts. That file's root rule was a
  // DUPLICATE of "AWS Root Account Usage Detected" — one root API call raised two
  // criticals — and has been withdrawn, so the property is now pinned on the
  // survivor. Pinned on the BEHAVIOUR (a principal-shaped match), not the file it
  // happens to live in, so the next consolidation does not fail this again.
  // Matched on the literal text, not on quoting: the source escapes its own
  // quotes (`\\"userIdentity\\"`), so a pattern that assumed a bare `"` fails on
  // a rule that is perfectly correct.
  ok(/arn:aws:iam::[^"]*root/i.test(ob) && /userIdentity/.test(ob),
    "outOfBoxRules: the surviving root-account rule reads the root PRINCIPAL, not the substring \"Root\"");
  const cd = stripComments(read("server/cloudDetectionRules.ts"));
  ok(!/name:\s*"AWS Root Account Used"/.test(cd),
    "cloudDetectionRules: the duplicate root-account rule stays withdrawn (its regex was a strict subset of the survivor's)");

  for (const n of ["Log4Shell Exploitation Attempt", "Log4Shell Exploitation Attempt (CVE-2021-44228)",
                   "Process Hollowing or Injection Detected", "Remote Thread Creation in Sensitive Process",
                   "AWS Root Account Login", "AWS Root Account Login Detected"]) {
    ok(!ob.includes(`name: "${n}",`), `outOfBoxRules: duplicate "${n}" is no longer shipped`);
    ok(read("server/outOfBoxRules.ts").includes(`"${n}":`), `…and "${n}" is declared in RETIRED_RULE_NAMES`);
  }
  ok(ob.includes("NtCreateThreadEx") && ob.includes("QueueUserAPC"),
    "…the surviving injection rule covers APIs none of its family matched");
  ok(ob.includes("%24%7bjndi") && ob.includes("CVE-2021-45046"),
    "…and the surviving Log4Shell rule covers the encoded form and the follow-up CVE");
}

// ── 714. The empty-message class is closed at a choke point, not per parser ──
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  ok(/if \(result\.parserUsed !== "raw" && !String\(result\.message \?\? ""\)\.trim\(\)\) \{/.test(lp),
    "logParsers: a claimed line with a blank message is rescued after parsing, whatever expression produced it");
  ok(/Chasing expressions cannot close a\s*\n\s*\/\/ class — this single choke point can/.test(raw),
    "…with the reason recorded: the per-parser fix replaced one exact expression and variants survived");
  ok(/it runs BEFORE the IOC sweep so a\s*\n\s*\/\/ rescued message is still swept/.test(raw),
    "…and it runs before the IOC sweep, so a rescued message still yields its hashes, URLs and CVEs");
  ok(/no message expression in the file can produce a blank claimed row/.test(read("tests/parser-universe.test.ts")),
    "…with a behavioural block firing shapes designed to defeat every message expression in the file");
}

// ── 713. A typosquat list is exact names, never substrings ─────────────────
{
  // tools/rule-substring-audit.mjs finds rule literals that match ONLY inside a
  // longer word, by scanning 2,876 real vendor and benign lines. It is a TRIAGE
  // tool, not a gate: of 33 candidates, 24 were another condition saving the rule
  // and 7 of the remaining 9 were stemming doing its job (a Wazuh FIM alert on
  // /etc/passwd, an EDR "Webshell_Dropper", "Volatility3"). Two were real, and
  // both are pinned here.
  const ob = stripComments(read("server/outOfBoxRules.ts"));
  const ts = ob.slice(ob.indexOf('name: "Typosquatted Package Installed"'),
                      ob.indexOf("\n  },", ob.indexOf('name: "Typosquatted Package Installed"')));
  // Unanchored, "boto" matched boto3 — the actual AWS SDK, one of the most
  // installed Python packages there is — so every CI build that installs it
  // raised a HIGH "Typosquatted Package Installed". "loging" likewise matched
  // "CloudActivityLogIngestion" in a Lacework alert.
  ok(!/\|boto\|/.test(ts) && !/\(boto\|/.test(ts),
    "outOfBoxRules: the typosquat list no longer contains bare \"boto\", which matches the real boto3");
  // Substrings, not regexes: the source holds `\\b` inside its own string literal.
  ok(ts.includes("\\\\b(requersts") && ts.includes(")\\\\b"),
    "…and every typosquat name is word-anchored, so no legitimate package can contain one");

  // The audit itself must stay honest about what it counts.
  const au = read("tools/rule-substring-audit.mjs");
  ok(/A LITERAL matching is not the same as a RULE firing/.test(au),
    "rule-substring-audit separates a firing RULE from a merely-dead literal");
  ok(/A threshold>1 rule has NOT fired from one line/.test(au),
    "…and exempts threshold rules, which one line cannot fire");
}

// ── 710. Coverage means the data source is live, not that a rule exists ──────
{
  const mc = stripComments(read("server/mitreCoverageRoutes.ts"));
  // /api/mitre-coverage and its compliance CSV called a technique COVERED on
  // `ruleCount > 0` alone. Measured on a tenant with 3 enabled rules and ZERO
  // logs: the CSV said "Covered: Yes" for T1003/T1486/T1059 while
  // detectionCoverage said BLIND with realCoveragePercent 0.
  ok(!/const covered = s\.ruleCount > 0 \|\| s\.alertCount > 0;/.test(mc)
     && /export function isTechniqueCovered\(/.test(mc),
    "mitreCoverageRoutes: one coverage decision, and it is not `a rule is mapped to it`");
  ok((mc.match(/isTechniqueCovered\(s, verdict, technique\.id\)/g) ?? []).length === 3,
    "…shared by the heatmap, the gap list and the CSV export, so they cannot disagree");
  ok(/if \(stat\.alertCount > 0\) return true;/.test(mc)
     && /verdict\.verified \? verdict\.statusById\.get\(techniqueId\) === "COVERED" : naive/.test(mc),
    "…a fired alert still counts; a mapped rule counts only when its data source is arriving");
  ok(/Covered,Status,Missing Data Sources/.test(mc)
     && /verdict\.verified \? \(status \?\? "UNMONITORED"\) : "UNVERIFIED"/.test(mc),
    "the auditor-facing CSV carries the verdict and its missing sources, not a bare Yes");
  ok(/telemetryVerified: verdict\.verified/.test(mc) && /may overstate it/.test(mc),
    "…and an unreadable telemetry inventory is labelled, never presented as verified coverage");
  ok(/Onboard telemetry — rule exists but its data source is not ingesting/.test(mc),
    "a BLIND technique is told to onboard telemetry, not to write a rule it already has");
  ok(/the fix removes only UNEARNED green, never manufactures a red/.test(read("tests/mitre-coverage-telemetry-verified.test.ts")),
    "…with a behavioural block carrying a positive control against over-correction");
}

// ── 716. Emission-derived self-routing is a standing measurement ────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  const uni = read("tests/parser-universe.test.ts");
  ok(/emission-derived records: does each parser claim its own shape/.test(uni),
    "parser-universe: every object parser is given a record built from the fields it READS, and must claim it back");
  ok(/Deriving from the EMISSION is the point/.test(uni),
    "…with the reason recorded: gate-derived fixtures encode the guard's bug as a contract");
  ok(/const CEILING = 313;/.test(uni) && /may only fall/.test(uni),
    "…and cross-claims are ratcheted, so the number can only fall");
  // The two over-broad gates the sweep found.
  ok(/const duoEventType = typeof obj\.event_type === "string"/.test(lp),
    "logParsers duo: a record merely CARRYING an event_type is no longer claimed as Duo");
  ok(/Rapid7 InsightIDR, Jamf and KnowBe4 records were all claimed/.test(raw),
    "…which is what it did, emitting them as \"Duo blocked:  via \" with every Duo field empty");
  ok(/!\(alertName && \(obj\.session_id \|\| obj\.nwe_callback_id \|\| obj\.netwitness/.test(lp),
    "logParsers netwitness: rule_name plus an address no longer claims the record");
  ok(/claimed Palo Alto Panorama, Check Point Infinity, ntopng and Varonis records/.test(raw),
    "…which is what it did to four other vendors' records");
  ok(/duo \/ netwitness correct in both directions/.test(uni),
    "…with both asserted in both directions");
  // The synthesiser is a repo tool, not a scratch script.
  ok(read("tools/synth-emission-records.mjs").includes("Gate-derived synthesis is what produced"),
    "tools/synth-emission-records.mjs: the sweep is reproducible outside the test run");
}

// ── 715. An agent that NEVER started is as visible as one that stopped ──────
{
  const ah = stripComments(read("server/agentHealth.ts"));
  // `lastHeartbeatAt` is NULL until the FIRST heartbeat ever arrives, so
  // `if (!lastHb) return "unknown"` + the sweep's `continue` made an agent whose
  // installer failed permanently invisible to the silent-agent watcher.
  ok(!/if \(!lastHb\) return "unknown";/.test(ah) && /const enrolled = agent\?\.createdAt/.test(ah),
    "agentHealth: an agent that never heartbeated is clocked from enrolment, not skipped as 'unknown'");
  ok(/return now\.getTime\(\) - enrolled > graceMs \? "never_reported" : "unknown";/.test(ah)
     && /export const NEVER_REPORTED_GRACE_SECS/.test(ah),
    "…with a named grace window, so a slow install stays quiet and a failed one does not");
  ok(/Agent never reported: \$\{agent\.name\}/.test(ah) && /onboarding failure, not a live outage/.test(ah),
    "…under its own alert title and body — a different failure with a different remedy");
  ok(/prevAlerted === "never_reported"/.test(ah)
     && /desired !== "stale" && desired !== "never_reported"/.test(ah),
    "…recovery fires when it finally checks in, and auto-quarantine is skipped for a never-reachable agent");
  ok(/it produced NOTHING before the fix/.test(read("tests/agent-never-reported.test.ts")),
    "…with a behavioural block running the real sweep over a five-agent fleet");
  // Same shape as the log-source blind spot: a monitor keyed on "last activity"
  // cannot see something that was never active.
  ok(/source\.lastEventAt \?\? source\.createdAt/.test(stripComments(read("server/sourceHealthMonitor.ts"))),
    "…and the log-source monitor still carries the same fallback for the same reason");
}

// ── 718. Benign VOLUME must not fill a threshold window ────────────────────
{
  // bench-false-positives measures single-event precision and says so: "Threshold
  // rules are excluded — one benign event cannot fire them." True, and it leaves
  // the obvious follow-up unanswered. A threshold rule does not need an attack, it
  // needs VOLUME. "10 failed logins from one IP in 5 minutes" is a brute force; it
  // is also a Monday after a password reset. Nothing here had ever checked which
  // shipped threshold rules a quiet week would set off.
  const b = read("tools/bench-threshold-false-positives.ts");
  ok(/fireIfThresholdMet\(r as any, last as any\)/.test(b),
    "bench-threshold-false-positives drives the REAL fire path, not a re-implementation");
  ok(/POSITIVE CONTROL — RUNS LAST, ON PURPOSE/.test(b),
    "…and proves the instrument can detect a textbook brute force, so a zero means something");
  ok(/its own control as a threshold false positive/.test(b),
    "…with the control AFTER the count, because running it first made the bench report itself");
  ok(/clean AND policy/.test(b),
    "…over both corpus buckets: excluding failed logins excluded the very traffic that fills a window");
  ok(/THE RATE IS AN ASSUMPTION, AND IT IS STATED/.test(b),
    "…and the simulated rate is printed with the result, because there is no universal benign volume");

  // What it found. Password spraying is ONE SOURCE against MANY DISTINCT
  // ACCOUNTS — both sibling rules encode exactly that. This one had the entities
  // INVERTED, counting distinct source IPs against one account at threshold 3,
  // so an ordinary person mistyping a password on laptop, phone and VPN raised a
  // HIGH "Password Spraying".
  const ob = stripComments(read("server/outOfBoxRules.ts"));
  const lns = ob.slice(ob.indexOf('name: "Low-and-Slow Password Spraying"'),
                       ob.indexOf("\n  },", ob.indexOf('name: "Low-and-Slow Password Spraying"')));
  ok(/groupBy: "sourceIp", uniqueField: "user"/.test(lns),
    "outOfBoxRules: low-and-slow spraying counts DISTINCT ACCOUNTS per source, like its siblings");
  ok(!/groupBy: "user", uniqueField: "sourceIp"/.test(lns),
    "…not distinct sources per account, which is a different technique entirely");
  ok(/threshold: 10/.test(lns) && /timeWindowMinutes: 60/.test(lns),
    "…and stays 'low and slow' through the WINDOW, not through a threshold of 3");
}

// ── 717. AI security pack: reachable ingest, honest coverage ────────────────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const ai = read("server/aiSecurityRules.ts");

  // THE DEFECT THIS REPLACED. Every previous "AI platform" parser was gated on
  // an INVENTED id prefix — `account_id=BDR-`, `resource_id=AOA-`,
  // `project_id=VAI-`, `org_id=OAI-` — that no platform emits. The parsers
  // could only ever fire on the synthetic corpus stubs written to exercise
  // them, so the product listed AI-platform support it did not have: a genuine
  // Bedrock ModelInvocationLog fell through to the generic `json` fallback.
  // These assert the REAL discriminators are what the recognizer keys on.
  ok(/ModelInvocationLog/.test(lp),
    "AI ingest: AWS Bedrock is recognised by its real schemaType, not an invented account-id prefix");
  ok(/COGNITIVESERVICES/.test(lp),
    "AI ingest: Azure OpenAI is recognised by the Cognitive Services provider in the real resourceId");
  ok(/aiplatform\\?\.googleapis/.test(lp),
    "AI ingest: Vertex AI is recognised by its real audit-log serviceName");
  ok(/\^audit_log\[-_\]/.test(lp),
    "AI ingest: OpenAI org audit logs are recognised by their real id prefix");
  ok(/jsonrpc.{0,20}2\.0/.test(lp) && /sampling\//.test(lp),
    "AI ingest: MCP is parsed from the real JSON-RPC wire protocol, including server-initiated sampling");

  // An address is not an identity. Falling back to callerIpAddress would make
  // every "which identity called this model" answer quietly wrong.
  ok(/an address is not an\s*\n?\s*\/\/ identity|Deliberately NOT falling back to callerIpAddress/.test(read("server/logParsers.ts")),
    "AI ingest: the Azure branch never substitutes a caller IP for a principal");

  // The AI parsers run BEFORE the generic cloud parsers on purpose — otherwise
  // parseAzureLog/parseGCPAuditLog claim their vendor's AI records and reduce
  // them to a bare operation name.
  ok(/parseAIControlPlaneJson\(obj\);[\s\S]{0,120}parseMCPJson\(obj\);[\s\S]{0,200}parseAzureLog\(obj\)/.test(lp),
    "AI ingest: the AI control plane is dispatched ahead of the generic cloud-audit parsers");

  // HONESTY. Prompt/completion-content rules cannot fire on metadata-only
  // ingest. They ship disabled WITH A REASON rather than presenting coverage
  // the platform does not have — the same contract as the cloud pack.
  ok(/enabled: false/.test(ai) && /disabledReason:/.test(ai),
    "AI rules: content-dependent rules ship disabled rather than as silent non-coverage");
  const aiCode = stripComments(ai);
  const disabledCount = (aiCode.match(/enabled: false/g) ?? []).length;
  const reasonCount = (aiCode.match(/disabledReason:/g) ?? []).length;
  ok(disabledCount > 0 && disabledCount === reasonCount,
    `AI rules: every disabled rule states why (${disabledCount} disabled, ${reasonCount} reasons)`);
  ok(/aiRuleCoverage/.test(ai) && /shippedDisabled/.test(ai),
    "AI rules: coverage reports ACTIVE separately from shipped-disabled");

  // Vendor-independence: the pack keys off the normalized ai_* fields, not a
  // hard-coded provider list. That is the lesson from the EDR rule whose vendor
  // allowlist silently stopped covering products.
  ok(!/provider=(?:aws-bedrock|azure-openai|vertex-ai)\|/.test(ai),
    "AI rules: no hard-coded provider allowlist — rules read the normalized fields");
}

// ── 719. The AI investigator's authority is per-action, bounded and recorded ─
{
  const ag = stripComments(read("server/agenticAI.ts"));
  const rt = stripLineComments(read("server/routes.ts"));
  const id = stripComments(read("server/aiAgentIdentity.ts"));
  // One `allowResponseActions` boolean used to authorise block_ip, isolate_host,
  // create_ticket AND run_playbook together — ambient authority over a plan a
  // model produces, which attacker-authored text pasted into the query can steer.
  ok(!/if \(action\.sideEffect && !context\.allowResponseActions\)/.test(ag)
     && /(checkCapability|authorizeAgentAction)\(context\.agentRun, step\.action\)/.test(ag),
    "agenticAI: side-effecting actions are authorised PER ACTION against this run's grant");
  ok(/\{ allowed: false as const, reason: "no capability grant for this run" \}/.test(ag),
    "…failing closed when the run carries no grant at all");
  ok(/export function checkCapability\(/.test(id) && /reason: "agent run grant has expired"/.test(id)
     && /reason: "capability grant does not match its policy hash"/.test(id),
    "aiAgentIdentity: a grant expires with the run and cannot be widened after issue");
  ok(/allowResponseActions no longer grants actions on its own/.test(id),
    "…and the legacy ambient flag grants nothing, telling the caller how to migrate");
  // Every attempt is bound to a signed, tamper-evident record.
  ok(/context\.recordProvenance\(buildActionProvenance\(/.test(ag)
     && /decision\.allowed \? "allowed" : "refused"/.test(ag),
    "…and every side-effecting attempt, permitted OR refused, produces a provenance record");
  ok(/paramsHash: createHash\("sha256"\)/.test(id),
    "…with parameters HASHED, never embedded — they can carry attacker-authored text");
  ok(/ai_agent_action_refused/.test(rt) && /severity: p\.decision === "allowed" \? "medium" : "high"/.test(rt),
    "…reaching the security audit trail, a refusal at the higher severity (it is the steering signal)");
  // The scope of the signature must stay honestly stated.
  ok(/does NOT attest the model runtime/i.test(read("server/aiAgentIdentity.ts")),
    "…and the module states what the server-key HMAC does not prove, rather than implying attestation");
  ok(/one flag used to authorise all four at once/.test(read("tests/ai-agent-capability-provenance.test.ts")),
    "…with a behavioural block driving the real capability and provenance decisions");
}

// ── 720. Minimal-distinctive self-routing: the sharper of the two sweeps ────
{
  const lp = stripComments(read("server/logParsers.ts"));
  const raw = read("server/logParsers.ts");
  const tool = read("tools/synth-distinctive-records.mjs");
  // The first sweep built 24-key grab-bags, which legitimately look like several
  // products at once — so its 330 cross-claims mixed signal with artifact. This
  // one builds each candidate from the parser's OWN keys (those <= 3 parsers
  // read) plus only what its gate demands, which makes a cross-claim meaningful.
  ok(/A 24-key grab-bag legitimately looks like several products at once/.test(tool),
    "tools/synth-distinctive-records.mjs: candidates are built from each parser's own distinctive keys");
  ok(/keyFns/.test(tool) && /<=\s*3/.test(tool),
    "…with distinctiveness measured as how few other parsers read the key");
  // The two gates it found.
  ok(/`vxlan_vni` and `vpc_id` are STANDARD PROTOCOL fields, not Cisco markers/.test(raw),
    "logParsers cisco-nexus: a standard protocol field no longer attributes Arista telemetry to Cisco");
  ok(/!\(\(obj\?\.vpc_id \|\| obj\?\.vxlan_vni\) && \(obj\?\.nxos \|\| obj\?\.cisco/.test(lp),
    "…requiring NX-OS's own marker or a Cisco context alongside it");
  ok(/`actor_id` and `application_id` are universal audit vocabulary/.test(raw),
    "logParsers logsentinel: universal audit vocabulary no longer claims Symantec CloudSOC and RSA Archer records");
  ok(/!\(\(obj\?\.actor_id \|\| obj\?\.application_id\) && \(obj\?\.entry_type \|\| obj\?\.signature/.test(lp),
    "…requiring LogSentinel's own marker alongside the pair");
}

// ── 743. Identity hygiene, and admin tooling is not an attack ──────────────
{
  // `(user=svc_backup)` parsed to the username `svc_backup)` — the closing paren
  // included. Not cosmetic: `user` is a GROUPING entity, so a source emitting
  // both spellings splits one person into two groups and a threshold rule
  // counting "N events for one account" never reaches its bar. Same
  // detection-loss shape as the case-folding bug already fixed in resolveGroupKey.
  // Normalised once at the end of parseLogLine so every one of the ~900 parsers
  // inherits it, including ones added later.
  const lp = stripComments(read("server/logParsers.ts"));
  ok(/const stripEdges = \(v: unknown\): string \| undefined/.test(lp),
    "logParsers: extracted identities are stripped of wrapping punctuation once, centrally");
  ok(/for \(const k of \["user", "targetUser", "hostname"\] as const\)/.test(lp),
    "…across every identity field a rule can group by");
  ok(/Interior characters\s*\n\s*\/\/ are never touched/.test(read("server/logParsers.ts")),
    "…and only the EDGES, so CORP\\\\bob and bob@corp.com survive intact");

  const ob = stripComments(read("server/outOfBoxRules.ts"));
  // Reading an admin share is what every Windows backup product, SCCM push and
  // remote admin tool does. 100/100 on the benign corpus, at HIGH, threshold 1.
  const smb = ob.slice(ob.indexOf('name: "SMB Lateral Movement with Admin Shares"'),
                       ob.indexOf("\n  },", ob.indexOf('name: "SMB Lateral Movement with Admin Shares"')));
  ok(/psexec/.test(smb) && /crackmapexec/.test(smb),
    "outOfBoxRules: the threshold-1 SMB rule keeps the unambiguous remote-EXECUTION tools");
  ok(!/\|smb\.\*admin\.share\|/.test(smb),
    "…and no longer fires on bare admin-share access, which a backup agent does all night");

  // "pg_dump --file=/backups/app.dump" is a CLI flag, not a request parameter.
  const lfi = ob.slice(ob.indexOf('name: "Local File Inclusion (LFI) Attempt"'),
                       ob.indexOf("\n  },", ob.indexOf('name: "Local File Inclusion (LFI) Attempt"')));
  ok(lfi.includes("[?&](file|page|template|include|path|doc|document|folder|root)="),
    "…and the LFI parameter branch requires a QUERY-STRING marker");

  // The threshold benchmark must state how little of the library it reached.
  const b = read("tools/bench-threshold-false-positives.ts");
  ok(/COVERAGE, stated up front/.test(b) && /never exercised/.test(b),
    "bench-threshold-false-positives prints what fraction of threshold rules saw traffic");
  ok(/Policy-triggered fires are\s*\n\s*\/\/ measured and shown, never in the rate/.test(b),
    "…and splits policy from clean, so the corpus cannot choose the number");
}

// ── 745. A rule-based result must not be presented as an AI one ─────────────
{
  // FOURTH recurrence of one pattern: the server computes the honest qualifier
  // and the client ignores it (is_simulated, pending, verified — now
  // modelInvoked). The dashboard generator says `generatedBy: "rule-based"`,
  // `modelInvoked: false`, and a reasoning string ending "No language model was
  // used." The modal read NONE of it and told the user six times that AI had
  // built their dashboard — including labelling that very sentence "AI
  // Reasoning".
  const svc = stripComments(read("server/aiDashboardService.ts"));
  ok(/modelInvoked: false/.test(svc) && /generatedBy: "rule-based"/.test(svc),
    "aiDashboardService: the deterministic path declares itself rule-based with no model invoked");

  const modal = read("client/src/components/DashboardCreationModal.tsx");
  ok(/generatedBy: result\.generatedBy/.test(modal) && /modelInvoked: result\.modelInvoked/.test(modal),
    "dashboard modal: the honesty flags are carried into component state, not dropped");
  ok(/modelInvoked === false/.test(modal),
    "…and are actually branched on rather than merely stored");
  ok(/no language model was used/i.test(modal),
    "…with the method stated explicitly when no model ran");
  // The specific contradiction: "AI Reasoning:" printed directly above a
  // sentence saying no model was used.
  ok(!/<strong>AI Reasoning:<\/strong>/.test(modal),
    "dashboard modal: the rule-based explanation is no longer labelled 'AI Reasoning' unconditionally");
  ok(!/AI is analyzing your request/.test(modal),
    "…and the in-flight message does not claim AI before the path is known");
}

// ── 722. A universal field name is not a vendor marker ─────────────────────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // Eight gates, one shape: a parser keyed on a word every product in its
  // category emits, so it claimed its neighbours' records and re-sourced them.
  // Mis-attributed telemetry is worse than unparsed telemetry — it is wrong
  // with the authority of a parse — so each now needs the vendor's own marker,
  // or the shared word alongside a vendor context.

  // `mac`/`ap`/`site_id` are wireless/NAC vocabulary, not Ubiquiti's.
  ok(/UNIVERSAL wireless\/NAC vocabulary, not\s*\n?\s*\/\/ UniFi markers/.test(raw),
    "unifi: nine other vendors' AP and NAC records no longer enter the Ubiquiti inventory");
  ok(/obj\.key === "string" && obj\.key\.startsWith\("EVT_"\)/.test(lp),
    "…keyed on the UniFi controller event id, with the generic fields needing a UniFi subsystem");

  // `rule_id` is not even a Semgrep field — Semgrep emits `check_id`.
  ok(/`rule_id` is not a Semgrep field at all/.test(raw)
     && /!\(obj\?\.rule_id && \(obj\?\.extra \|\| obj\?\.semgrep/.test(lp),
    "semgrep: another scanner's finding is no longer reported under Semgrep's name");

  // `Operation` is not Microsoft's word.
  ok(/Entrust nShield\s*\n?\s*\/\/ HSM key-operation record carries `Operation`/.test(raw)
     && /obj\.RecordType !== undefined \|\| obj\.CreationTime \|\| obj\.OrganizationId/.test(lp),
    "office365: a record needs the Unified Audit Log envelope, not just an Operation");

  // The worst of the eight: a WAF verdict leaving the security domain.
  ok(/filed under `category: "chaos-engineering"`/.test(raw)
     && /!\(obj\.attack_type && \(obj\.command_type \|\| obj\.impact_type/.test(lp),
    "gremlin: `attack_type` no longer files a blocked injection under chaos-engineering");

  ok(/no more Splunk-distinctive than `event_id` was/.test(raw)
     && /const splunkCtx = obj\._time \|\| obj\.splunk/.test(lp),
    "splunk-notable: `rule_id` is accepted only inside a Splunk-shaped record");
  ok(/\/\^CKV\\d\?_\/\.test\(obj\.check_id\)/.test(lp),
    "checkov: a Pingdom uptime result is no longer an infrastructure-as-code finding");
  ok(/`applicationName` names an application, not a vendor/.test(raw)
     && /obj\.tierName \|\| obj\.nodeName/.test(lp)
     && !/obj\.applicationName && \(obj\.applicationId/.test(lp),
    "appdynamics: the tier/node/transaction vocabulary is required — applicationId is not distinctive either, Sonatype IQ names its app the same way");
  ok(/most universal word in security telemetry/.test(raw)
     && /obj\.deployment_namespace \|\| obj\.policy_severity \|\| obj\.lifecycle_stage/.test(lp),
    "stackrox: a managed Mac and an encryption appliance stay out of the Kubernetes inventory");
}

// ── 721. A coverage percentage must carry its own provenance ────────────────
{
  // The server is careful here and the page threw it away. computeCoverage
  // falls back to a naive count-the-mapped-rules figure when the telemetry
  // inventory is unreadable, and attaches telemetryVerified:false plus a
  // warning saying the number "may overstate" coverage. It ALSO reports, even
  // on the verified path, what the naive figure would have been and how many
  // techniques have a rule but no telemetry feeding it.
  //
  // Measured on live data while wiring this: verified 50%, naive 71%, a
  // 21-point overstatement, 61 blind techniques. The page rendered "50%" and
  // none of the rest — and on the fallback path would have rendered the naive
  // number as though it were measured.
  const mc = stripComments(read("server/mitreCoverageRoutes.ts"));
  ok(/telemetryVerified: verdict\.verified/.test(mc),
    "mitreCoverageRoutes: the response says whether the figure is telemetry-verified");
  ok(/may overstate it/.test(read("server/mitreCoverageRoutes.ts")),
    "…and the unverified path attaches an explicit overstatement warning");

  const page = read("client/src/pages/mitre-coverage.tsx");
  ok(/telemetryVerified\?: boolean/.test(page),
    "mitre-coverage page: the provenance flag is declared, not silently dropped from the type");
  ok(/summary\?\.telemetryVerified === false/.test(page),
    "…the unverified case is branded on the page, not just typed");
  ok(/Coverage is UNVERIFIED/.test(page),
    "…with a banner that names the condition in the user's words");
  ok(/overstatementPoints/.test(page) && /naiveCoveragePercent/.test(page),
    "…and the verified case shows what the naive count would have claimed instead");
}

// ── 746. Simulated corroboration must be labelled WHEREVER it is shown ──────
{
  // The community network can serve built-in SAMPLE indicators with synthetic
  // seen-counts and malware families. `simulated` / `isSimulated` exists so the
  // UI never presents fabricated corroboration as real intelligence — acting on
  // one means blocking an address nobody reported.
  //
  // The server-side half shipped and the client half was partial: the trending
  // TABLE badged it, while the "Threat of the Day" card — the largest, reddest
  // element on the page, and the thing someone actually acts on — did not
  // declare the field at all. The enrichment panel's "seen by N installations"
  // count had the same gap, which is the most consequential unqualified number
  // on the page because an analyst can escalate on a corroboration count.
  const svc = stripComments(read("server/communityThreatNetwork.ts"));
  ok(/simulated: row\.simulated === true/.test(svc),
    "communityThreatNetwork: enrichment reports whether corroboration is simulated");
  const routes = stripComments(read("server/communityRoutes.ts"));
  ok(/isSimulated: totd\.is_simulated === true/.test(routes),
    "communityRoutes: threat-of-the-day carries the simulated flag");

  const page = read("client/src/pages/community-intel.tsx");
  ok(/threatOfTheDay[\s\S]{0,600}isSimulated\?: boolean/.test(page),
    "community page: the threat-of-the-day card DECLARES the flag rather than dropping it at the type boundary");
  ok(/badge-totd-simulated/.test(page),
    "…and badges it, matching the treatment the trending table already gave");
  ok(/enrichment\?\.simulated \? "simulated — not real corroboration"/.test(page),
    "…and the 'seen by N installations' count says when that corroboration is synthetic");
}

// ── 748. A parser gated on an invented identifier can never fire ────────────
{
  // The defect class the AI ingest work surfaced, generalised. Every "AI
  // platform" parser was gated on an id prefix a fixture author invented —
  // `account_id=BDR-`, `resource_id=AOA-`, `project_id=VAI-`, `org_id=OAI-`.
  // Real AWS account ids are 12 digits; real Azure resource ids are
  // /subscriptions/<guid>/…; real GCP project ids are lowercase-alphanumeric.
  // A genuine Bedrock ModelInvocationLog was rejected outright while the product
  // listed Bedrock support.
  //
  // What made it survive every existing check: the parser's own corpus stub was
  // written to the SAME invented shape, and a fixture built FROM a gate can
  // never disprove the gate. Coverage counts, the parser-universe sweep and the
  // fidelity audit all stayed green because each measures a parser against input
  // shaped like what the parser expects.
  const lp = stripComments(read("server/logParsers.ts"));

  // The hard form is `if (!obj?.x || !/^ABC-/…) return null;` — an OR of
  // negations, so BOTH are required and any record lacking the prefix dies.
  // 79 of these were removed; the count may only fall.
  const hardGates = (lp.match(/\|\|\s*!\s*\/\^[A-Z]{2,4}-\//g) ?? []).length;
  ok(hardGates === 0,
    `logParsers: no parser REQUIRES an invented id prefix (found ${hardGates})`);

  // Dropping the prefix is only safe if the vendor-evidence gate beneath it is
  // genuinely discriminating. It was not in four cases: the prefix had been the
  // only thing telling Hugging Face, Cohere and OpenAI apart (all three then
  // gated identically on org_id + model), and the same for Checkly vs Pingdom
  // vs Checkov on check_id + check_type. Each now keys on that vendor's own
  // vocabulary.
  ok(/obj\.model\.includes\("\/"\)/.test(lp),
    "huggingface: recognised by its repo-path model id, not a shared org_id+model shape");
  ok(/command\|embed-\|rerank-/.test(lp),
    "cohere: recognised by its own model families");
  ok(/browser\|api\|heartbeat\|multistep/.test(lp),
    "checkly: recognised by its own check_type vocabulary");
  ok(/http\|https\|ping\|tcp\|udp\|dns\|smtp/.test(lp),
    "pingdom: recognised as an uptime probe, not any record carrying check_id");

  // The standing detector, so this is measured rather than remembered.
  const audit = read("tools/audit-parser-reachability.ts");
  ok(/PROVABLY GATED OUT/.test(audit) && /review candidates/.test(audit),
    "reachability audit separates what it can PROVE from what needs review");
  ok(/reporting 751 "unreachable"/.test(audit),
    "…and records why: the first version conflated a required prefix with one alternative among many");
}

// ── 724. A record carrying its own vendor's marker is not claimed by another ─
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // Eight more gates of the shape 722 named, found by the same sweep. These are
  // the ones where the record LITERALLY CONTAINED the wronged parser's own
  // exclusive field name and was claimed anyway — no vendor knowledge is needed
  // to call that wrong.

  // The widest blast radius of the whole audit: flow_id is the Suricata EVE
  // field, and EVE is one of the most deployed IDS formats there is.
  ok(/`flow_id` is THE Suricata EVE field/.test(raw)
     && /!\(obj\.flow_id && \(obj\.centra \|\| obj\.incident_id/.test(lp),
    "guardicore: an entire open-source IDS estate is no longer re-sourced to Guardicore");

  // A company is not a product.
  ok(/`vendor === "microsoft"` is a COMPANY, not a product/.test(raw)
     && /obj\.iot_device \|\| obj\.sensor_id \|\| obj\.ot_protocol/.test(lp),
    "defender-iot: a Teams channel event is no longer OT/IoT analytics");

  ok(/EXACTLY a Proxmox VE task record/.test(raw)
     && /!obj\?\.stableId && !obj\?\.nodeId/.test(lp),
    "tailscale: `node` + `user` is Proxmox's vocabulary too, so the tailnet is required");
  ok(/`experiment_name` is MLflow's core field/.test(raw)
     && /obj\.chaos_engine \|\| obj\.chaosengine \|\| obj\.chaos_type/.test(lp),
    "litmuschaos: an ML training run and a fault injection are no longer indistinguishable");
  ok(/the same universal word that had StackRox claiming/.test(raw)
     && /obj\.computer_id \|\| obj\.jss_event \|\| obj\.serial_number/.test(lp),
    "jamf-pro: `policy_id` no longer puts an encryption appliance in the MDM inventory");
  ok(/`title` and `policy` are universal alert vocabulary/.test(raw)
     && /!obj\.entity_guid && !obj\.entityGuid && !obj\.nrql/.test(lp),
    "newrelic: an AWS Detective finding is no longer a New Relic alert");
  ok(/Prisma names its resources with an RRN/.test(raw)
     && /!obj\.resource\?\.rrn && !obj\.prisma && !obj\.alertId/.test(lp),
    "prisma-cloud: an Azure OpenAI deployment record is no longer a posture alert");
  // Attribution that invents a human reviewer is its own kind of false claim.
  ok(/inventing analyst attribution for a detection no human ever reviewed/.test(raw)
     && /!obj\?\.AdversaryName && !tactic && !technique && !obj\?\.aid/.test(lp),
    "crowdstrike-overwatch: a Defender detection is not a managed-hunting finding");

  // The fixture that encoded the bug as a contract.
  const fx = read("tests/fixtures/parser-corpus/coverage_synth_gates.json");
  ok(!/\\"ThreatName\\":\\"v1\\",\\"ComputerName\\":\\"v1\\"/.test(fx)
     && /FANCY BEAR/.test(fx),
    "corpus: the OverWatch fixture was a Windows Defender record; it is now a real OverWatch detection");
}

// ── 744. A corpus template that reaches nothing is a dead-rule lead ────────
{
  // tools/rule-coverage-probe.mjs answers how broad the "0 false positives"
  // claim is: 81 of 1,764 rules (4.6%) are reached by routine traffic at all. A
  // rule never given a chance to misbehave has not been shown to behave, and the
  // number is printed so the claim cannot be over-read.
  //
  // The second use was a surprise and is the reason the per-template column
  // exists. A template written to model REAL traffic for a technique, which
  // exercises NOTHING, is evidence that the rule claiming to cover that
  // technique cannot match it.
  const pr = read("tools/rule-coverage-probe.mjs");
  ok(/TEMPLATES THAT REACH NOTHING/.test(pr),
    "rule-coverage-probe reports templates that reach no rule, not just the total");
  ok(/a HIGH reach percentage is not a goal/.test(pr),
    "…and says plainly that high reach is not the objective — the corpus is routine traffic");

  // What it caught. "SSH Tunneling for Internal Pivoting" wanted
  // `ssh.*-L.*port.*forward`: three terms in a fixed order that no OpenSSH log
  // emits. Real sshd says "Local forwarding listening on 127.0.0.1 port 5432",
  // or logs the channel type "direct-tcpip"; "-L" appears only in a captured
  // command line, and even there "port" and "forward" do not follow it.
  const ob = stripComments(read("server/outOfBoxRules.ts"));
  const t = ob.slice(ob.indexOf('name: "SSH Tunneling for Internal Pivoting"'),
                     ob.indexOf("\n  },", ob.indexOf('name: "SSH Tunneling for Internal Pivoting"')));
  ok(/local forwarding listening/i.test(t) && /direct-tcpip/.test(t),
    "outOfBoxRules: the SSH tunnel rule matches what OpenSSH actually logs");
  ok(!/ssh\.\*-L\.\*port\.\*forward/.test(t),
    "…not three terms in an order no log emits");
  // Substring: the source holds `\\s-[LRD]` inside its own string literal.
  ok(t.includes("\\\\s-[LRD]"),
    "…while still catching the -L/-R/-D flags in a captured command line");
}

// ── 723. Endpoint AI telemetry: collect the action, never the conversation ──
{
  // The AI control-plane parsers cover API traffic an organisation routes
  // through its own cloud tenancy. They do not cover how most AI is actually
  // used inside a company: a desktop app or CLI on a laptop, signed in to a
  // consumer or team account, talking to a vendor endpoint the SOC has no audit
  // feed for. On that path the endpoint is the only observation point there is.
  const collector = read("agent/exsiem-aiclient.js");

  // THE PRIVACY BOUNDARY is the reason this collector is safe to run at all: it
  // reads session transcripts, which contain every prompt and response in full.
  // A regression here turns a security control into a surveillance pipe, and it
  // would pass any functional test that only checked events arrive.
  ok(/captureToolInput/.test(collector),
    "ai client collector: raw tool arguments are behind an explicit opt-in");
  ok(/Prompt and response text are NEVER collected/.test(collector),
    "…and prompt/response text has no setting that emits it");
  ok(/no `env`|Deliberately no `env`/.test(collector),
    "…and an MCP config's env block — where API keys live — is never emitted");
  const cleaned = stripComments(collector);
  ok(!/\benv\b\s*:/.test(cleaned) || !/servers\[n\][\s\S]{0,200}\.env/.test(cleaned),
    "…enforced in code, not only in the comment");

  // Emitting the same shape as the server-side AI parsers is what makes the
  // existing rules apply to endpoint activity with no rule edits.
  ok(/\[AI-CLIENT\]/.test(collector) && /operation=tool_call/.test(collector),
    "ai client collector: emits the normalized provider/operation shape");
  ok(/category: "ai-platform"/.test(collector),
    "…tagged ai-platform so the AI rule pack covers it");

  // OFF BY DEFAULT. Reading a user's AI session directory is an operator's
  // decision, not the agent's.
  const agent = read("agent/exsiem-agent.js");
  ok(/config\.enableAiClientMonitor/.test(agent),
    "agent: the AI client collector is gated on an explicit config flag");
  ok(/OFF BY DEFAULT/.test(agent) && /aiClientCaptureToolInput/.test(agent),
    "…and the agent records that it is off by default");

  // The MCP trust list is the agent's authority boundary; a change to it is a
  // supply-chain event with no other signal.
  const rules = read("server/aiSecurityRules.ts");
  ok(/AI Client MCP Trust List Changed/.test(rules),
    "ai rules: a change to the MCP trust list is a detection");
  ok(/AI Client Trusts a Remotely-Launched MCP Server/.test(rules),
    "…and an npx/uvx/URL-launched server is called out — that code is fetched at start-up and never reviewed");
}

// ── 747. The AI investigator can be stopped mid-flight ──────────────────────
{
  const rev = stripComments(read("server/aiAgentRevocation.ts"));
  const ag = stripComments(read("server/agenticAI.ts"));
  const idx = stripComments(read("server/index.ts"));
  const rt = stripLineComments(read("server/routes.ts"));
  // Capabilities and provenance (entry 719) still could not STOP a run: a grant
  // expired on its own 10-minute schedule and nothing could shorten it.
  ok(/export function authorizeAgentAction\(/.test(rev)
     && /authorizeAgentAction\(context\.agentRun, step\.action\)/.test(ag)
     && !/checkCapability\(context\.agentRun/.test(ag),
    "aiAgentRevocation: ONE authorization entry point — revocation and capability decided together, so neither can be forgotten");
  ok(rev.indexOf("const rev = isRevoked(identity)") < rev.indexOf("return checkCapability(identity, action, now)"),
    "…revocation checked FIRST, so a contained run reads as revoked rather than as a permissions error");
  ok(/"run" \| "principal" \| "agent_type"/.test(rev),
    "…with run, principal and agent-type scopes");
  ok(/if \(!everLoaded\) \{/.test(rev) && /failing closed/.test(rev),
    "…failing CLOSED while the revocation list is unreadable — an unverifiable emergency stop is not a reason to keep driving");
  ok(/revoked\.set\(key\(row\.scope, row\.value\), row\);/.test(rev),
    "…and a local revoke writes through, so it bites on the very next action");
  // Per-process, or followers enforce a stale/absent set — the blind spot this
  // codebase keeps removing (see entries 698, 715).
  ok(/startRevocationRefresh\(\)/.test(idx),
    "index: the revocation mirror is refreshed per process, not only on the leader");
  ok(/app\.post\("\/api\/ai-agent\/revocations", apiLimiter, isAuthenticated, requireAdmin/.test(rt)
     && /containment must be explainable after the fact/.test(rt)
     && /ai_agent_revoked/.test(rt),
    "routes: revoking is admin-only, demands a reason, and is audited");
  ok(/the convergence window is real, not glossed/.test(read("tests/ai-agent-revocation.test.ts")),
    "…with a behavioural block proving cross-node convergence rather than claiming instant propagation");
}

// ── 724. Compliance API ingest: cursor safety and content non-retention ─────
{
  // A paginated compliance feed fails SILENTLY. Each of these is a documented
  // footgun that loses data in a way nothing downstream notices.
  const poller = read("server/complianceApiPoller.ts");
  const code = stripComments(poller);

  // Persisting a cursor mid-loop skips the NEWER pages permanently — they are
  // never re-offered. The poller returns cursors and refuses to save them.
  ok(/pages are the NEWER ones|unfetched pages are the NEWER/.test(poller),
    "compliance poller: records why a cursor must not advance mid-loop");
  ok(/if \(!page\.has_more\)[\s\S]{0,200}pendingCursor/.test(code),
    "…and only adopts the cursor after has_more is false");
  ok(/deliberately does NOT persist/.test(poller),
    "…persistence is left to the caller so the loop cannot save early");

  // At-least-once delivery: dedupe or one outage becomes duplicate alerts.
  ok(/seen\.has\(a\.id\)|seen = new Set/.test(code),
    "compliance poller: activities are deduped on id (delivery is at-least-once)");

  // The N+1 shares a 600/min budget with every other consumer in the org.
  ok(/chatsSkippedByCap/.test(code) && /incompleteReason/.test(code),
    "compliance poller: the per-cycle chat cap is counted and reported, never silent");

  // THE PROPERTY THAT MAKES THIS DEFENSIBLE. Conversation text is scanned in
  // memory and discarded; persisting it would duplicate the company's entire AI
  // corpus into the SIEM — a second copy of the sensitive data and a breach
  // target in its own right.
  ok(/never persisted|content does not land|never be persisted/i.test(poller),
    "compliance poller: states that message bodies are scanned and discarded");
  ok(!/message:\s*textOf|content:\s*messages/.test(code),
    "…and no code path writes raw message content into a log entry");

  const dlp = read("server/aiContentDlp.ts");
  ok(/luhnValid/.test(dlp) && /ssnValid/.test(dlp),
    "ai DLP: card and SSN findings are VALIDATED, not shape-matched");
  ok(/INTERNAL_IP_BULK_THRESHOLD/.test(dlp),
    "…and a single internal IP is not a finding — only a bulk disclosure is");
  ok(/redact/.test(dlp) && /NEVER the raw value/.test(dlp),
    "…and a finding never reproduces the matched secret");
}

// ── 725. Agent identity: authority is proved, never asserted ────────────────
{
  // The Agent Identity Service exists to answer "is this agent allowed to do
  // this, right now" for agents that live OUTSIDE this process. Every invariant
  // here guards a way that answer could become worthless while still looking
  // like it works.
  const ais = read("server/agentIdentityService.ts");
  const aisCode = stripComments(ais);
  // Prose assertions run against a normalised copy: comment prefixes stripped and
  // whitespace collapsed. Without this, a claim that happens to wrap across two
  // ` * ` lines stops matching, and the invariant fails for a reflow rather than
  // for a lost guarantee — which trains people to reword prose to suit the test.
  const aisProse = ais.replace(/^\s*\*\s?/gm, " ").replace(/\s+/g, " ");
  const routes = read("server/routes/agentIdentity.ts");
  const routesCode = stripComments(routes);

  // THE FOUNDATION. If ExSIEM ever holds the private key, a verified signature
  // proves nothing it could not have forged itself, and the whole design
  // collapses into a very elaborate access-control list.
  ok(!/privateKey:\s*(?:agent|req)|agentPrivateKey|storePrivateKey/.test(aisCode),
    "AIS: the agent's PRIVATE key is never accepted or stored — only the public half");
  ok(/publicKey/.test(aisCode) && /never (?:holds|held|mints)/i.test(aisProse),
    "…and the module states that a verified signature means possession of a key ExSIEM never held");

  // A signed timestamp that is never CHECKED is decoration. Without the skew
  // gate a captured signature stays spendable for the token's whole lifetime.
  ok(/REQUEST_SKEW_SECS/.test(aisCode) && /skewDenial/.test(aisCode),
    "AIS: the request timestamp is validated against server time, not merely signed");
  ok(/replayed\(/.test(aisCode),
    "…and a signature cannot be spent twice inside that window");
  // The replay cache is per-worker. Claiming more than that would be the exact
  // kind of unearned assurance this suite exists to prevent.
  ok(/per-process cache|per-worker/i.test(aisProse),
    "…with the per-process limit of replay suppression stated, not implied");

  // Fail-closed. Every branch of the verification flow must deny; an unmapped
  // action must not fall through to a permissive default.
  ok(!/return\s*\{\s*outcome:\s*["']allow["']/.test(
      aisCode.slice(aisCode.indexOf("export async function verifyRequest"))
        .split("actionToCapability")[0] ?? ""),
    "AIS: verifyRequest has no early allow before the signature and policy checks");
  ok(/not fall back to a permissive/i.test(aisProse),
    "AIS: an unmapped action needs an exactly-named grant, not an ambient one");

  // Revocation is the containment channel. If it were checked after expiry, or
  // after the crypto, a revoked agent could still be told something other than
  // "you are revoked" — the one thing a responder needs to hear.
  ok(/livenessDenial/.test(aisCode) && aisCode.indexOf("livenessDenial") < aisCode.indexOf("verifyAttestationToken(req.token"),
    "AIS: revocation is checked BEFORE the cryptographic work, so containment bites first");

  // Structural, not procedural: an agent must not be able to grant itself
  // anything. register/revoke/override sit behind human authentication; the
  // agent-facing routes are authenticated by signature alone.
  for (const authorityRoute of ["/register", "/revoke", "/revoke-type", "/override"]) {
    const line = routesCode.split("\n").find((l) => l.includes(`router.post("${authorityRoute}"`)) ?? "";
    ok(/isAuthenticated/.test(line) && /require(?:Admin|Analyst)/.test(line),
      `AIS route ${authorityRoute} requires a human session and a role — an agent cannot reach it`);
  }
  for (const agentRoute of ["/attest", "/verify", "/verify-peer"]) {
    const line = routesCode.split("\n").find((l) => l.includes(`router.post("${agentRoute}"`)) ?? "";
    ok(/agentLimiter/.test(line) && !/isAuthenticated/.test(line),
      `AIS route ${agentRoute} is signature-authenticated and rate-limited, not session-gated`);
  }
  // The shared limiter keys on `${ip}:${userId}`, and these routes have no
  // session — so every caller collapses to `${ip}:anonymous` and a whole fleet
  // of agents egressing from one address shares one bucket. A throttled agent
  // cannot verify, and an agent that cannot verify fails CLOSED, so the security
  // control would be the cause of the outage. Per-instance keying is the fix; the
  // per-IP tier underneath bounds a caller inventing instance ids.
  ok(/instanceId.*\n?.*return `ais:\$\{req\.ip\}:\$\{instanceId\}`/.test(routes)
     || /`ais:\$\{req\.ip\}:\$\{instanceId\}`/.test(routes),
    "AIS: agent routes are rate-limited per INSTANCE, not per source address");
  ok(/agentIpLimiter/.test(routesCode) && /agentInstanceLimiter/.test(routesCode),
    "…with a per-address ceiling underneath it, since the instance id is caller-supplied");

  // Containment by PRINCIPAL — the compromised-account case, and the scope a
  // responder reaches for most often. Its defining property is that it is a
  // STANDING record rather than a sweep: a sweep stops only the instances that
  // exist when it runs, so an attacker still holding the account registers a
  // fresh agent a second later and is back in business.
  ok(/agentPrincipalRevocations/.test(aisCode) && /revokePrincipal/.test(aisCode),
    "AIS: containment covers the owning principal, not only the instance and the type");
  ok(/standing record/i.test(ais) && /not a sweep|rather than a sweep/i.test(ais),
    "…and it is a standing record, so it also covers agents registered AFTER the revocation");
  // Checked before expiry for the same reason instance and type are: a responder
  // needs the reason they can act on, and "expired" would bury it.
  ok(aisCode.indexOf("agentPrincipalRevocations") < aisCode.indexOf("identity expired"),
    "…checked ahead of expiry, so the actionable reason is the one reported");
  ok(/toLowerCase\(\)/.test(aisCode.slice(aisCode.indexOf("async function livenessDenial"))),
    "…and matched case-insensitively — a revocation that misses on casing did not happen");
  ok(/restorePrincipal/.test(aisCode),
    "…with an audited path to lift it, since an un-revocation is as consequential as a revocation");

  // An override that does not name a human is not an audit record.
  ok(/must name the human who made it/.test(aisProse) && /must carry a justification/.test(aisProse),
    "AIS: a human override is refused unless it is attributed AND justified");

  // Every decision has to reach the detection layer, or the identity plane is
  // an enforcement point nobody can investigate.
  ok(/category:\s*["']ai-platform["']/.test(aisCode),
    "AIS: allow/deny/escalate decisions are emitted as ai-platform events the AI rules read");

  // The behavioural handshake. The UEBA profile builder keys agents on
  // `principal=` (parseMCPJson fills it from clientInfo.name). Emitting the
  // human owner there files every identity decision under the OWNER's profile:
  // it inflates that profile's event count with no tool observations, pushing
  // the 50-event confidence gate the wrong way, and leaves AIS agents outside
  // the detector this module points at.
  ok(/principal=\$\{agentKey\}/.test(aisCode),
    "AIS: principal= carries the AGENT, matching the field the UEBA profile builder reads");
  ok(/owner=\$\{e\.principal\}/.test(aisCode) && /user:\s*e\.principal/.test(aisCode),
    "…and the answerable human rides in owner= and the user column, so attribution and groupBy still work");
  ok(/tool=\$\{e\.action\}/.test(aisCode),
    "…and a verified action is emitted as a tool observation the divergence detector can baseline");
  ok(/never throws|must not turn/i.test(aisProse),
    "…and an audit failure never converts a fail-closed deny into a crash");

  // The client SDK's canonical form IS the protocol. If it drifts from the
  // server's, every signature fails and the system becomes a deny-all that
  // still passes a smoke test.
  const sdk = read("agent/exsiem-agentid.js");
  ok(/CANONICAL_SEPARATOR/.test(sdk) && /instanceId, action, hash, timestamp/.test(sdk),
    "agent SDK: the canonical signing form is explicit and matches the server's field order");
  ok(/never (?:written to disk|persisted)|not writ/i.test(sdk),
    "agent SDK: the private key stays in memory");
  ok(/does not solve|open problem/i.test(sdk),
    "…and the SDK says plainly that this is not protection against an attacker already in the process");
}

// ── 730. The connection ceiling is measured, not assumed ────────────────────
{
  // db.ts's F-001 clamp scales pool sizes so the cluster total fits the server
  // ceiling, and its comment calls that "machine-true instead of advisory". It
  // was not: the ceiling came from DB_MAX_CONNECTIONS, an env var defaulting to
  // 100, and nothing ever asked PostgreSQL what its max_connections is.
  //
  // Over-provisioning was harmless. The dangerous direction had no protection at
  // all: tune a small box DOWN to 50, leave the env unset, and the app sizes
  // pools for 85 against a 50-connection server — clean boot, fine while idle,
  // and "remaining connection slots are reserved for non-replication superuser
  // connections" under exactly the sustained load a soak produces. Which is the
  // failure the clamp exists to prevent.
  const dbsrc = read("server/db.ts");
  const dbcode = stripComments(dbsrc);
  ok(/probeServerMaxConnections/.test(dbcode),
    "db: the server's real max_connections is probed at boot");
  ok(/superuser_reserved_connections/.test(dbcode),
    "…and superuser_reserved_connections is subtracted — those slots are not ours to take");
  ok(/_measuredMaxConnections \?\? DB_MAX_CONNECTIONS_ASSUMED/.test(dbcode),
    "…with the assumed value used only as a fallback");
  ok(/could not read max_connections/.test(dbsrc),
    "…and a failed probe SAYS it fell back, because a silent fallback to a guess is the original bug");
  ok(/is BELOW the assumed/.test(dbsrc),
    "…and a server ceiling lower than assumed is surfaced at boot, not discovered under load");
  // Neon is a serverless pooler — its max_connections describes the proxy, so
  // the env value stays the right input there.
  ok(/if \(isNeon\) return null;/.test(dbcode),
    "…and the probe is skipped for Neon, whose ceiling is a proxy property");
}

// ── 729. A search that lost a tier must not look complete ───────────────────
{
  // Postgres retains ~7 days; ClickHouse is the 90-day store. When the fan-out
  // leg throws on a long-range query, the engine correctly degrades to Postgres
  // — but it used to keep listing `clickhouse` among the tiers that served the
  // query. A three-month search answered from one week, presented as complete.
  //
  // That is worse than an error: an error sends the analyst back to look again,
  // while a complete-looking empty result ends the investigation. Found by
  // tools/bench-cross-tier.ts, where eight fan-out failures still reported
  // tiers=[hot_warm,clickhouse,cold_parquet].
  const exql = read("server/exqlEngine.ts");
  const exqlCode = stripComments(exql);
  ok(/const chError = /.test(exqlCode),
    "exql: a rejected ClickHouse fan-out is captured, not merely logged and forgotten");
  ok(/tiers: chError \?/.test(exqlCode),
    "…the failed tier is dropped from the tier list rather than reported as serving");
  ok(/degraded: \[\{ tier: "clickhouse"/.test(exqlCode) && /incomplete: true/.test(exqlCode),
    "…and the plan is marked incomplete, naming the tier that failed");
  ok(/queryPlan\.tiers = chError/.test(exqlCode),
    "…including on the cold gap-fill path, which re-sets the tier list");
  ok(/worst outcome a SIEM search can produce|presented as complete/i.test(exql),
    "…with the reason it matters stated where the next reader will see it");
}

// ── 728. A rule can only match what the PARSER kept ─────────────────────────
{
  // Rule conditions read log[cond.field] — top-level entry fields only, with no
  // access to the raw payload and no fallback to message (evaluateCondition says
  // so explicitly). So anything the parser drops is invisible to every rule
  // forever, and a rule keyed on it looks like coverage while being none.
  //
  // These three were real, and each removed the single most important field in
  // its record.
  const parsers = read("server/logParsers.ts");

  // Log4Shell's canonical vector is `${jndi:ldap://…}` in the User-Agent. The
  // combined-format regex stopped at the response size, so the message was
  // `GET /api/user 200 1234` and no header-borne attack — Log4Shell, exploit
  // kits, scanners — could be matched. URL-borne attacks still worked, which is
  // why it went unnoticed for so long.
  ok(/const userAgent = /.test(parsers) && /const referrer = /.test(parsers),
    "web access parser: the combined format's referrer and user-agent are captured");
  ok(/ua="\$\{userAgent/.test(parsers),
    "…and the user-agent reaches the message, where rule conditions can actually read it");
  ok(/highest-volume logs|Capped instead/i.test(parsers),
    "…capped, because these are the highest-volume logs in most estates");

  // Sysmon ProcessAccess/CreateRemoteThread carry SourceImage (the actor) and
  // TargetImage (the victim). Only TargetImage was read, so the classic LSASS
  // dump recorded `lsass.exe` and discarded `mimikatz.exe`.
  ok(/const srcImg = /.test(parsers),
    "sysmon parser: SourceImage — the ACTING process on events 8 and 10 — is read");
  ok(/\$\{srcImg\} -> \$\{targetImg/.test(parsers),
    "…and the message names actor -> victim, so 'who did this' is answerable");

  // 4769 without the requesting account cannot be counted per-account, and
  // Kerberoasting is a per-account behaviour.
  ok(/AccountName \?\?/.test(parsers) && /SubjectUserName/.test(parsers),
    "kerberos parser: all three spellings of the requesting account are read");

  // Sysmon registry events: TargetObject IS the event. Without it a Run-key
  // write and a routine service config write are the same sentence, so every
  // autorun rule was dark on the most common source of registry telemetry.
  ok(/const targetObject = /.test(parsers) && /eidStr === "13"/.test(parsers),
    "sysmon parser: TargetObject — the registry key — reaches the message on events 12/13/14");

  // GuardDuty Runtime Monitoring (EKS/ECS/EC2) reports the PROCESS, and it was
  // dropped whole — a finding whose payload read `{name: "xmrig",
  // executablePath: "/tmp/xmrig"}` normalized to its title alone, "A new binary
  // executed in a container". The finding TYPE was also lost to a `title || type`
  // chain, and the type is GuardDuty's canonical identifier — what every AWS
  // runbook and Sigma rule keys on, while the title is prose.
  ok(/runtimeDetails\?\.\process|runtimeProc/.test(parsers),
    "guardduty parser: Runtime Monitoring's process name and executable path reach the message");
  ok(/obj\.type \? `type=/.test(parsers),
    "…and the finding TYPE is carried alongside the title, not suppressed by it");
  ok(/obj\.severity !== undefined/.test(parsers),
    "…and severity reaches the message, so a rule thresholding on it has something to read");

  // Cylance memory-protection events describe a behaviour, not a file. The
  // command line is the evidence; without it the message was an empty `file=`.
  ok(/Command Line/.test(parsers) && /Detection Rule/.test(parsers),
    "cylance parser: Detection Rule, Process Name and Command Line are read");
  ok(/fileName \? ` file=/.test(parsers),
    "…and `file=` is emitted only when there IS one — a blank key reads as a populated field holding nothing");

  // The durable half: a tool that finds the rest of this class.
  const vocab = read("tools/audit-rule-vocabulary.ts");
  ok(/parseLogLine/.test(vocab) && /raw && !parsed/.test(stripComments(vocab)),
    "a rule-vocabulary audit compares raw vs parsed matching over the real corpus");
  ok(/ruleKey/.test(stripComments(vocab)),
    "…keyed by rule IDENTITY, since the shipped set contains duplicate rule NAMES");
  ok(/CANDIDATE, not a proven defect/i.test(vocab),
    "…and it calls its output candidates, not defects");
}

// ── 727. Automatic AI spending is bounded, and its refusals are countable ───
{
  // Auto-investigation is the one path where ExSIEM spends LLM tokens with no
  // human in the loop. Two things must hold or it becomes a liability during
  // exactly the incident it exists for.
  const trig = read("server/autoInvestigationTrigger.ts");
  const trigCode = stripComments(trig);
  const pipeline = stripComments(read("server/realtimePipeline.ts"));

  // THE ORDERING THAT MATTERS. The model must never be what decides something
  // is worth investigating: the telemetry it reads is attacker-influenced text
  // (prompts, tool arguments), so a model choosing its own targets would be the
  // prompt-injection surface the AI rules exist to catch. A rule or a
  // cryptographic fact decides; the model only explains.
  ok(/never makes one|explains a finding/i.test(trig),
    "auto-investigation states that the model explains a finding and never makes one");
  ok(!/aiModelProvider|claudeService/.test(stripComments(read("server/realtimePipeline.ts"))),
    "…and no model runs on the ingest path itself");

  // A burst must be bounded WITHOUT relying on the database. A compromised agent
  // type can raise hundreds of criticals in a minute, each carrying a multi-call
  // pipeline; unbounded, one incident drains the month's tokens in its opening
  // minutes and leaves no AI for the incident that needed it.
  ok(/MAX_QUEUE/.test(trigCode) && /maxPerHour/.test(trigCode),
    "auto-investigation bounds a burst by both a queue cap and a per-tenant hourly rate cap");
  ok(/withinRateLimit/.test(trigCode),
    "…the rate cap is enforced in code, not merely configured");
  // The budget check inherits isOverBudget's fail-open behaviour, so it cannot
  // be the guarantee. Saying so is the difference between a bound and a hope.
  ok(/swallows its own database errors|best-effort/i.test(trig),
    "…and the budget check's fail-open limit is stated rather than assumed away");

  // Every refusal renders identically in the console — an offense with no report
  // — so they must be separately countable or a working cap is indistinguishable
  // from a broken investigator.
  for (const counter of ["skippedRateLimited", "skippedOverBudget", "skippedNoModel", "droppedQueueFull"]) {
    ok(new RegExp(counter).test(trigCode), `auto-investigation counts "${counter}" distinctly`);
  }
  ok(/autoInvestigationStats/.test(stripComments(read("server/investigatorRoutes.ts"))),
    "…and the counters are actually READ by a route — an unread counter is not observability");
  ok(/per worker/i.test(read("server/investigatorRoutes.ts")),
    "…which says the counters are per-worker, not cluster totals");

  // It runs inside createOffenseFromAlert. An exception there costs INGESTION,
  // not just an investigation.
  ok(/never throws|NEVER throws/.test(trig),
    "auto-investigation promises not to throw on the ingest path");
  ok(/enqueueAutoInvestigation\(/.test(pipeline),
    "…and the pipeline calls it at offense creation");
  ok(/AI_AUTO_INVESTIGATE/.test(trigCode),
    "…with an operator kill switch");
}

// ── 726. A ReDoS gate must measure what it claims to measure ────────────────
{
  // `?` is overloaded: a quantifier in `a?`, but also the second character of
  // every group modifier — `(?:`, `(?=`, `(?<name>`, `(?i)`. Counting it
  // naively scores a pattern by how many NON-CAPTURING GROUPS it has.
  //
  // The consequence was a split brain, not merely an over-strict check: the
  // ingest path uses the shape gate and would run such a rule, while the
  // authoring API and the rule-test endpoint use the strict gate and refused
  // it. A rule that behaves differently in test and in production is worse
  // than one that is simply rejected.
  const engine = read("server/customParserEngine.ts");
  ok(/function quantifierCount/.test(engine),
    "ReDoS gate: quantifiers are counted by a named function, not an inline [+*?] match");
  ok(/withoutGroupSyntax|group syntax/i.test(engine),
    "…which strips group modifiers first, so (?:…) does not inflate the count");
  // And the protections that actually bound backtracking are all still there.
  for (const guard of ["hasNestedQuantifier", "broadUnboundedQuantifierCount", "hasAdjacentOverlapQuantifiers"]) {
    ok(new RegExp(`${guard}\\(pattern\\)`).test(stripComments(engine)),
      `…while ${guard} still runs — the fix narrows the count, it does not weaken the gate`);
  }
}

// ── 749. The agent identity system states what it does NOT prove ────────────
// The whole subsystem — Ed25519 instance keys, attestation tokens, a policy
// engine, a six-stage gateway, behavioural scoring — is easy to describe as
// "verified AI agents". It is not that, and the gap is the dangerous part: the
// private key lives in the SAME process as the verifier, so anything running
// there (a compromised runtime, a prompt-injected plan) can sign a request that
// verifies perfectly. ATTESTATION_SCOPE says so in machine-readable form; this
// pins the wording so it cannot quietly drift into an attestation claim, and
// pins the enforcement points that make the rest of the claim true.
{
  const contract = read("server/aiAgentContract.ts");
  const gw = read("server/aiAgentGateway.ts");
  const beh = read("server/aiAgentBehavior.ts");
  const pol = read("server/aiAgentPolicy.ts");
  const ag = read("server/agenticAI.ts");
  const rt = stripLineComments(read("server/routes.ts"));

  for (const claim of [
    "that the agent runtime holding the private key is uncompromised",
    "that the model reasoning inside that runtime is the expected one",
    "that the agent has not been prompt-injected into choosing this action",
  ]) {
    ok(contract.includes(claim),
      `contract: ATTESTATION_SCOPE still disclaims "${claim.slice(0, 46)}…"`);
  }
  ok(/doesNotProve/.test(contract) && /as const/.test(contract),
    "…as a machine-readable value rather than prose a reader may skip");

  // Every layer must move the binding, or a token minted for one session is
  // presentable under another.
  ok(/id\.session\.sessionId, id\.session\.goalHash/.test(contract)
     && /id\.principal\.tenantId/.test(contract)
     && /id\.instance\.instanceId, id\.instance\.publicKey/.test(contract),
    "…and bindingHash still commits to all four identity layers, not merely the instance");

  // The gateway's ordering choices, each of which is a real property.
  ok(gw.indexOf("const rev = isRevoked(revocationSubject(row))") < gw.indexOf("await validateAttestation("),
    "gateway: revocation is checked BEFORE the token, so a contained agent reads as revoked, not as holding a bad token");
  ok(gw.indexOf("await validateAttestation(") < gw.indexOf("consumeNonce(state.instanceId"),
    "…and the nonce is consumed only after authentication, so an unauthenticated request cannot burn a legitimate one");
  ok(/isDestructiveAction\(state\.action\)[\s\S]{0,200}capabilities\.includes\(state\.action\)/.test(gw),
    "…and a token's capability list gates the action, so a narrow grant is not worth as much as a wide one");
  ok(/verifyVerificationRequest\(row\.publicKey, req\)/.test(gw),
    "…verifying against the REGISTERED key, never the one carried in the request");

  // Behaviour: the two directions that are easy to get backwards.
  ok(/if \(!w\) return nominal\(\);/.test(beh),
    "behaviour: an unknown principal scores nominal — absence of history is not evidence of anomaly");
  ok(/escalate: true/.test(beh) && /unevaluable/.test(beh),
    "…while an unevaluable verdict escalates: could not be evaluated is not clean");

  // Policy: role ranks must not resolve through Object.prototype, or a principal
  // whose role string is "constructor" satisfies every minRole gate.
  ok(/new Map/.test(pol) && !/const ROLE_RANK[^=]*=\s*\{/.test(pol),
    "policy: role ranks live in a Map, so a role named constructor or __proto__ satisfies no minimum");

  // Nothing unauthenticated may steer the two side effects a decision has. A
  // deny costs a request body, so pre-authentication denials must not file audit
  // rows under a tenant they merely CLAIMED, nor drive that principal's
  // behaviour window — five of them name a victim, three distinct action names
  // add policy_probing, and the victim's next real action crosses the
  // containment threshold on evidence the caller manufactured.
  ok(/state\.evidential && state\.tenantId/.test(gw),
    "gateway: only authenticated outcomes feed the behaviour windows, so an unauthenticated body cannot contain another tenant's agent");
  ok(/state\.evidential = true;/.test(gw)
     && gw.indexOf("consumeNonce(state.instanceId") < gw.lastIndexOf("state.evidential = true;"),
    "…set only once authentication is complete, so an infrastructure refusal is never counted as the agent's behaviour");

  // The gateway must actually be reached, and must not be skippable.
  ok(/await context\.verifyAction\(step\.action/.test(ag)
     && /no verification gateway for this run/.test(ag),
    "loop: side effects go through the gateway, and a run without one refuses rather than acting unverified");
  ok(/side effects will be refused/.test(rt),
    "routes: a failed instance registration refuses side effects instead of degrading to unverified");
}

// ── 717. Account DELETION was covered nowhere ──────────────────────────────
{
  // The coverage probe's second use paid off again. A benign OFFBOARDING
  // template reached zero rules, which sent me looking for the rule that should
  // have seen it. "Service Account Removal - Identity Disruption" wanted
  // `service.*account.*delete.*bulk` / `Remove-ADUser.*service.*mass` /
  // `service.*account.*remove.*disruption` — no directory, cloud IAM or Linux log
  // contains the words "bulk", "mass" or "disruption".
  //
  // A keyword sweep then found the real hole: ZERO rules in the library mentioned
  // Windows event 4726, "A user account was deleted". 4720 (created), 4728 (group
  // added) and 4740 (locked out) were all covered; DELETION was not — the event
  // an intruder generates removing the account they burned, and a disgruntled
  // insider generates disrupting the business.
  const ob = stripComments(read("server/outOfBoxRules.ts"));
  const r = ob.slice(ob.indexOf('name: "Service Account Removal - Identity Disruption"'),
                     ob.indexOf("\n  },", ob.indexOf('name: "Service Account Removal - Identity Disruption"')));
  ok(/4726\|4743/.test(r),
    "outOfBoxRules: account deletion is detected on the Windows event ids that carry it");
  ok(/Remove-ADUser/.test(r) && /userdel/.test(r) && /DeleteUser/.test(r),
    "…and on the PowerShell, Linux and cloud-IAM forms of the same act");
  ok(!/delete\.\*bulk/.test(r) && !/remove\.\*disruption/.test(r),
    "…not on words like 'bulk' and 'disruption' that no log emits");
  ok(/threshold: 3/.test(r),
    "…with bulk-ness left in the THRESHOLD, since one deletion is ordinary offboarding");
  ok(/T1531 — Windows account deleted \(4726\)/.test(read("tests/detection-efficacy.scenarios.ts")) === false ||
     read("tests/detection-efficacy.scenarios.ts").includes('desc: "Windows account deleted (4726)"'),
    "…and the efficacy corpus pins all four forms so the coverage cannot regress");
  ok(/EFFICACY_FLOOR \?\? "196"/.test(read("tests/detection-efficacy.test.ts")),
    "…with the efficacy floor raised to match");
}


// ── 751. The category's shared words: threatName, DeviceId, db_user ─────────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // Third batch of the same defect. `threatName` alone accounts for two of
  // these: it is what every anti-malware product calls its verdict, so it is
  // worthless as a vendor marker and priceless as a false one.
  ok(/`threatName` is not a NETWORK signal/.test(raw)
     && !/!finding\?\.threatName && finding\?\.threatId === undefined/.test(lp),
    "google-cloud-ids: a Kaspersky endpoint detection is no longer a network intrusion");
  ok(/Tanium identifies\s*\n?\s*\/\/ a detection by the INTEL DOCUMENT that matched/.test(raw)
     && /if \(!intelId && !intelName && !threatObj\) return null;/.test(lp),
    "tanium-threat: Trellix and Avast detections are no longer Tanium intel matches");

  ok(/a bare `DeviceId` is not a Defender marker either/.test(raw)
     && /obj\.DeviceId && \(obj\.AzureTenantId \|\| obj\.ActionType/.test(lp),
    "defender: a CrowdStrike Device Control USB block is no longer a Defender alert");
  ok(/generic field in the file/.test(raw)
     && /!obj\.tenable && !obj\.tenable_ot && !obj\.plc && !obj\.scada/.test(lp),
    "tenable-ot: a SentinelOne Ranger discovery is no longer an OT asset finding");
  ok(/moving an industrial\s*\n?\s*\/\/ control finding into the SaaS governance view/.test(raw)
     && /obj\?\.app_id && \(obj\?\.investigation_priority/.test(lp),
    "defender-cloud-apps: a Claroty OT alert stays out of the SaaS governance view");
  ok(/database-activity-monitoring vocabulary shared/.test(raw)
     && /obj\.gdm_policy \|\| obj\.sqlstring/.test(lp),
    "ibm-guardium: a SolarWinds DAM record is no longer Guardium");
  ok(/Coralogix's data model is application AND subsystem/.test(raw)
     && /!subsystem && !obj\.coralogix && !obj\.text/.test(lp),
    "coralogix: a Contrast IAST finding is no longer a log-platform record");
  ok(/swapping an\s*\n?\s*\/\/ endpoint detection for a network one/.test(raw)
     && /obj\.certainty_score \|\| obj\.host_id/.test(lp),
    "vectra: a HarfangLab endpoint detection is not a network detection");

  // Same company, different product — and the OT context is the whole point.
  ok(/Defer when the record announces itself as OT/.test(raw)
     && /obj\?\.purdue_level !== undefined \|\| obj\?\.controller/.test(lp),
    "tenable-sc: an OT vulnerability keeps its asset, ICS protocol and Purdue level");

  // Two more guard-derived fixtures, replaced.
  const fx = read("tests/fixtures/parser-corpus/coverage_synth_gates.json");
  ok(!/rapid7-insightidr\\",\\"ingested_at/.test(fx) && /PLC-LINE3-S71500/.test(fx),
    "corpus: the Tenable OT fixture was a Rapid7 InsightIDR record; it is now a Siemens PLC finding");
  ok(!/rule_name\\":\\"jdoe\\",\\"severity\\":\\"high\\",\\"app_name/.test(fx)
     && /subsystemName/.test(fx),
    "corpus: the Coralogix fixture now carries the application/subsystem pair Coralogix is built on");
}


// ── 752. `action` is the VERDICT field, and a denial must look like one ─────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // The schema says so in its own words: the CSV synonym map reads
  // `outcome: "action"`, normalizeAction's vocabulary is allow/block/detect/
  // quarantine/fail/challenge, and 225 rule predicates key on it. Four of the
  // most security-critical sources there are were putting the OPERATION there,
  // so a denied call was byte-identical to a successful one on the only field
  // a rule can ask "was this allowed?".
  ok(/action` is this schema's VERDICT field/.test(raw)
     && /AccessDenied\|Unauthorized\|Forbidden\|NotAuthorized/.test(lp),
    "cloudtrail: an AccessDenied on sts:AssumeRole no longer reads like a successful role assumption");
  ok(/refusal in `error`/.test(raw)
     && /permission denied\|forbidden\|unauthorized/.test(lp),
    "vault: a denied read of a prod secret path is distinguishable from one that succeeded");
  ok(/A 403 Forbidden on `create pods`/.test(raw)
     && /Number\(code\) === 401 \|\| Number\(code\) === 403 \? "block" : "fail"/.test(lp),
    "kube-audit: a 403 on pod creation reports a verdict, not the verb");
  ok(/Okta states the verdict in `outcome\.result`/.test(raw)
     && /\^\(FAILURE\|DENY\|SKIPPED\)\$/.test(lp),
    "okta: a failed login no longer reports the same action string as a successful one");
  // The legitimate half of the old contract: the operation is not lost.
  ok((lp.match(/fields: \{ operation:/g) ?? []).length >= 3,
    "…and each keeps the operation queryable in fields.operation rather than dropping it");
  ok(/outcome: obj\.errorCode \? "failure" : "success"/.test(lp),
    "…with fields.outcome recording the verdict independently of `action`");

  // Pre-populating `fields` was all-or-nothing.
  ok(/may OVERRIDE the extractor, not that it opts/.test(raw)
     && /result\.fields = result\.fields \? \{ \.\.\.extracted, \.\.\.result\.fields \} : extracted/.test(lp),
    "detection fields: a parser that sets two keys no longer forfeits the extractor's other ten");
  ok(!/if \(result\.fields == null\)/.test(lp),
    "…the opt-out guard is gone, not merely commented");

  // The completeness suite had encoded the old semantics as a contract.
  const pc = read("tests/parser-completeness.test.ts");
  ok(/action: "block",/.test(pc) && /messageHas: \["AttachUserPolicy"\]/.test(pc),
    "parser-completeness: the CloudTrail case asserts the denial AND that the API name survives");
}


// ── 753. A generic batch stub must not shadow the vendor's real parser ─────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // Structural, not per-vendor: 37 auto-generated batch stubs were dispatched
  // EARLIER in the chain than the parser written to read that vendor's actual
  // fields, so the stub claimed the record and the real parser was dead code.
  // An Istio access log came out as `category: "security"` with no action, no
  // source IP and a key=value dump, when a parser existed that reads the
  // method, path, response code and both workloads.
  ok(/A generic batch stub, dispatched EARLIER in the chain/.test(raw),
    "batch stubs: the shadowing is documented where the deferral lives");
  const delegations = (lp.match(/\{ const specific = parse\w+\((?:obj|line)\); if \(specific\) return specific; \}/g) ?? []).length;
  ok(delegations >= 35,
    `batch stubs: every generic stub with a purpose-written twin defers to it (${delegations} deferrals)`);

  // Delegating exposed that a twin can carry the SAME over-broad gate the stub
  // had already been fixed for — the fix only held while the stub was in front.
  ok(/tightened the\s*\n?\s*\/\/ BATCH STUB for exactly this/.test(raw)
     && /if \(!obj\.checkov && obj\.source !== "checkov" && !\/\^CKV/.test(lp),
    "checkov: the purpose-written parser carries the same CKV gate as the stub, not a looser one");

  // The Squid defect in a service mesh, and the Microsoft 365 verdict field.
  ok(/this is the Squid defect in a service\s*\n?\s*\/\/ mesh/.test(raw)
     && /Number\(responseCode\) === 401 \|\| Number\(responseCode\) === 403/.test(lp),
    "istio: an RBAC denial reports a verdict, not the HTTP method");
  ok(/`ResultStatus` is the Unified Audit Log's verdict for EVERY/.test(raw)
     && /\^\(Failed\|Failure\|PartiallySucceeded\)\$/.test(lp),
    "office365: a FAILED operation in any workload differs from one that succeeded");
}

// ── 750. The agent shipping manifest is derived, not remembered ─────────────
// RUNTIME_JS is the list of files every generated installer copies onto an
// endpoint. It was hand-maintained and missing three modules that
// exsiem-agent.js requires at TOP LEVEL, so every freshly installed agent —
// Linux, macOS, Windows, Docker, Debian — exited with MODULE_NOT_FOUND before it
// could register. CI stayed green throughout, because the installer test asserts
// generated artifacts contain everything in RUNTIME_JS: an oracle that IS the
// thing under test cannot fail in the direction that matters.
{
  const inst = read("server/agentInstaller.ts");
  const closure = read("tests/agent-runtime-closure.test.ts");

  for (const mod of ["exsiem-aiclient.js", "exsiem-multiline.js", "exsiem-otlp.js"]) {
    ok(inst.includes(`"${mod}"`),
      `installer: ${mod} is in RUNTIME_JS — it is required unconditionally by the agent entry point, and shipping without it produced an agent that could not start`);
  }

  // The manifest must be checked against the real dependency graph, rooted at the
  // entry point. Seeding the walk from RUNTIME_JS would restore the tautology.
  ok(/const stack = \[ENTRY\];/.test(closure) && /ENTRY = "exsiem-agent\.js"/.test(closure),
    "closure test: the dependency walk is rooted at the agent entry point, not seeded from the manifest");
  ok(/requiredNotShipped/.test(closure) && /shippedNotRequired/.test(closure),
    "…and compares in BOTH directions, so a stale entry is caught as well as a missing one");

  // Three legs, each catching what the others cannot. The packaging defect
  // survived because there was only ever one leg, and it was self-consistent.
  ok(read("tests/agent-installed-startup.test.ts").includes("materialiseInstalledAgent"),
    "there is a gate that BUILDS an agent from the shipping manifest and starts it — the only check that answers 'does a customer's agent run'");
  ok(/RUNTIME_JS ONLY|RUNTIME_JS only/.test(read("tests/agent-installed-startup.test.ts")),
    "…built from the manifest alone, never from agent/ wholesale, which would silently repair the defect under test");
  ok(/ar", \["x"|tar", \["tf"/.test(read("tests/agent-installer-artifacts.test.ts")),
    "…and a gate that UNPACKS the generated .deb and inspects real payload contents, rather than grepping compressed bytes");

  // install.sh: a failed index refresh must not read as success.
  const sh = read("install.sh");
  ok(/apt-get update -qq \|\| _urc=\$\?/.test(sh),
    "install.sh: apt-get update's exit code is captured, not discarded with `|| true`");
  ok(/_rc -eq 0 && \$_urc -eq 0/.test(sh),
    "…and 'System up to date' requires BOTH the refresh and the upgrade to have succeeded");
  ok(/ALLOW_STALE_INDEX/.test(sh) && /--allow-stale-package-index/.test(sh),
    "…with an explicit opt-in for proceeding on a cached index, rather than doing it silently");
}


// ── 755. A rule written against an unchecked assumption fired for nothing ───
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  const rules = read("server/outOfBoxRules.ts");
  // "Endpoint Security Product Blocked Malware" was written to read the
  // platform's own normalization rather than a vendor allowlist — the right
  // design — but its category list came from an assumption about what the
  // parsers emit ("malware/ransomware/edr", said the comment) that was never
  // checked against them. `endpoint` is what 63 parsers actually set, including
  // CrowdStrike and Microsoft Defender, and it was absent; `ransomware` was
  // present and no parser emits it. The rule matched none of the five biggest
  // EDR products.
  ok(/that assumption was never checked/.test(rules)
     && /\^\(malware\|ransomware\|edr\|endpoint\|endpoint-security\|endpoint_protection\|antivirus\)\$/.test(rules),
    "outOfBoxRules: the endpoint-malware rule lists the categories the parsers actually emit");
  // The widening is broader than the rule's title; that trade-off is stated in
  // the rule rather than left for a reader to discover.
  ok(/TRADE-OFF, stated rather than hidden/.test(rules),
    "…and says plainly that `endpoint` + a block verdict can also match a device-control block");

  // Four verdicts that never reached the canonical buckets.
  ok(/it is a SENTENCE \("Prevention, process killed\."\), not a verdict/.test(raw),
    "crowdstrike: the sensor's disposition SENTENCE is folded to a verdict");
  ok(/`mitigated` is SentinelOne's word for it/.test(raw)
     && /mitigate\|mitigated/.test(lp),
    "sentinelone: a mitigation reaches the quarantine bucket");
  ok(/normalizeAction's anchored vocabulary does not recognise/.test(raw)
     && /cleanedup\|cleaned\.up\|cleanup/.test(lp),
    "sophos: `CleanedUp` from the Event:: token reaches the quarantine bucket");
  ok(/Trellix ePO\/ENS emits PascalCase/.test(raw)
     && /obj\.ThreatName/.test(lp) && /obj\.ThreatActionTaken/.test(lp),
    "trellix: an ePO Endpoint Security detection is parsed instead of falling to generic JSON");

  // Certificate-lifecycle vocabulary is not a CA's marker.
  ok(/shared certificate-lifecycle vocabulary, not\s*\n?\s*\/\/ Sectigo's/.test(raw)
     && /!obj\.sectigo && obj\.vendor !== "sectigo"/.test(lp),
    "sectigo: an AppViewX record no longer mis-attributes the certificate authority");
  const fx = read("tests/fixtures/parser-corpus/coverage_synth_gates.json");
  ok(!/commonName\\":\\"v1\\",\\"daysToExpiry\\":\\"v1\\",\\"workflowName/.test(fx)
     && /portal\.acme\.com/.test(fx),
    "corpus: the Sectigo fixture named AppViewX's `workflowName`; it is now a real Sectigo order");
}


// ── 756. A disabled rule's recorded reason must be the WHOLE reason ─────────
{
  const cr = read("server/cloudDetectionRules.ts");
  // Six Azure cloud rules required `source` to contain "AzureActiveDirectory" or
  // "AzureActivity" — Log Analytics TABLE names. parseAzureAD emits "azure-ad"
  // and parseAzureLog emits "azure", and evaluateCondition reads log[field] with
  // no fallback to message, so that condition could never be true.
  //
  // All six already ship DISABLED, each with an honest recorded reason — but
  // every one of those reasons is about the rule's MESSAGE condition (a nested
  // property the compact message drops, or an operationName Azure does not
  // emit). None mentioned the source predicate. So the recorded reason was not
  // the whole reason, and acting on it — enriching the message, re-enabling —
  // would have produced a rule that still silently fired for nothing.
  ok(!/value: "AzureActiveDirectory"/.test(cr) && !/value: "AzureActivity"/.test(cr),
    "cloudDetectionRules: no rule keys `source` on a Log Analytics table name");
  ok(/those are Log Analytics TABLE/.test(cr) && /a second, unrecorded\s*\n?\s*\/\/ trap/.test(cr),
    "…and the fix records that the disabled reason had been incomplete, not merely wrong");
  ok((cr.match(/field: "source", operator: "contains", value: "azure"/g) ?? []).length === 6,
    "…across all six rules, keyed on what the Azure parsers actually emit");
}


// ── 757. The event's own timestamp must survive the parse ──────────────────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // A wrong timestamp is not a cosmetic error: it moves the event into a
  // different correlation window, a different threshold bucket and a different
  // retention age, and nothing reports that it happened.
  ok(/comes in TWO formats depending on how Logpush is/.test(raw)
     && /typeof e === "string"/.test(lp) && /new Date\(Number\(e\) \/ 1000000\)/.test(lp),
    "cloudflare: an RFC3339 EdgeStartTimestamp is read, not divided into NaN");
  ok(/throwing the date away/.test(raw)
     && /const tsFull = line\.match/.test(lp),
    "forgerock: the DATE is kept, not replaced with 1970-01-01");

  // The ordering defect between the two post-parse guards.
  ok(/only runs when the parser's timestamp is ALREADY/.test(raw)
     && /const salvaged = new Date\(extractTimestamp\(line\)\);/.test(lp),
    "post-parse: the clamp consults the line before stamping ingest time");
  ok(/widens what is rescued, not\s*\n?\s*\/\/ what is accepted/.test(raw)
     && /salvaged\.getTime\(\) <= now \+ oneYear && salvaged\.getTime\(\) >= now - fiftyY/.test(lp),
    "…and the salvaged value clears the same range check, so nothing new is accepted");

  // Fixtures that disagreed with themselves.
  const cloud = read("tests/fixtures/parser-corpus/cloud.json");
  ok(!/"timestamp":1656601800/.test(cloud) && !/"event_ts":1656620000000/.test(cloud),
    "corpus: the Duo and Zoom fixtures no longer carry an epoch that contradicts their own ISO field");
}

// ── 758. Two containment channels, and the operator is told so ──────────────
// ExSIEM has two agent identity systems, split on who generated the private key
// (see the headers of both files). That split is deliberate and sound. What is
// NOT sound is that each has its own containment store, read by its own verify
// path, with no cross-reference — so an incident responder can revoke an agent
// type in one channel and reasonably believe the type is stopped everywhere.
// Worse, `principal` scope exists in only ONE of them, so revoking a compromised
// account leaves that account's external agents verifying normally.
//
// Not merged here on purpose: the in-process store fails closed until its mirror
// first loads, so cross-importing it would make every external agent
// unverifiable during that window. This pins the DOCUMENTATION instead, because
// the trap is that an operator does not know there are two levers.
{
  const inproc = read("server/aiAgentRevocation.ts");
  const external = read("server/agentIdentityService.ts");

  ok(/agentIdentityService/.test(inproc),
    "in-process containment names the external AIS, so a responder reading it learns there is a second lever");
  ok(/aiAgentRevocation/.test(external),
    "…and the external AIS names the in-process channel, so the cross-reference holds from either direction");

  for (const src of [inproc, external]) {
    ok(/DIFFERENT SWITCHES|SEPARATE SWITCHES/.test(src),
      "…both state that agent_type is two separate switches rather than one shared one");
  }
  ok(/principal[\s\S]{0,400}(ONLY here|MISSING HERE)/.test(inproc) || /MISSING HERE/.test(external),
    "…and the principal-scope gap is stated as a gap, not left for an incident to reveal");

  // The claim about WHY they are not merged must stay attached to the reason,
  // or a future reader will "tidy up" the duplication and inherit a boot-time
  // outage for external agents.
  ok(/fails closed until (its|the) mirror/.test(external) || /availability semantics/i.test(external),
    "…with the reason they are not cross-imported recorded next to the decision");
}


// ── 759. A numeric-unit assumption on a field that also arrives as a string ─
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // Same shape as the Cloudflare fix: a vendor field that is epoch seconds in
  // one export configuration and an ISO string in another, multiplied blindly.
  // `"2026-03-15T12:34:56Z" * 1000` is NaN, so the ISO-configured deployment
  // produced an Invalid Date and was stamped with INGEST time.
  ok(/`time` arrives in more than one shape depending on the export/.test(raw)
     && /new Date\(n > 1e11 \? n : n \* 1000\)/.test(lp),
    "checkpoint-infinity: an ISO `time` is read, and a 13-digit value is milliseconds not seconds");

  // NOTE ON WHAT PROVES WHAT. The post-parse clamp now salvages a timestamp from
  // the raw line, and that salvage alone keeps the behavioural round-trip green
  // for these vendors — reverting the parser fix does NOT fail block 3n. So the
  // choke point is what holds the end-to-end property, and these source
  // invariants are what hold the parsers correct in their own right. Both are
  // wanted; conflating them would overstate the behavioural test.
  ok(/comes in TWO formats depending on how Logpush is/.test(raw),
    "cloudflare: the RFC3339/nanosecond ambiguity is recorded at the parser");
  ok(/const salvaged = new Date\(extractTimestamp\(line\)\);/.test(lp),
    "post-parse: the clamp salvage — the load-bearing half — is still in place");
}



// ── 760. Coverage that certifies the GATE is not coverage ──────────────────
{
  const pu = read("tests/parser-universe.test.ts");
  // The claim-coverage ratchet reads 2465/3840 and has been quoted as 64%.
  // It counts an identity as exercised when ANY line reaches it — and 1,318 of
  // those identities are backed ONLY by a machine-generated line built from the
  // parser's own guard, every value a placeholder. Such a line proves the gate
  // is reachable and nothing else; worse, when the gate is wrong it PINS the
  // defect as a contract. Eight of them have already been found and replaced
  // one at a time in this audit. Honest coverage is 1,147/3,840.
  ok(/Coverage that certifies the GATE is not coverage/.test(pu),
    "parser-universe: the corpus reports realistic coverage separately from reachability");
  ok(/const REAL_FLOOR = \d+/.test(pu) && /realistic coverage may only grow/.test(pu),
    "…with a floor that ratchets the REALISTIC number upward");
  ok(/const PLACEHOLDER_ONLY_CEILING = \d+/.test(pu) && /may only shrink/.test(pu),
    "…and a ceiling so guard-derived-only coverage can never grow back");
  ok(/parser-placeholder-only\.txt/.test(pu),
    "…and writes the backlog out, so replacing one is a unit of trackable work");
}

// ── 761. A partial index declared at both sites must not be built as a full one ─
{
  const opt = read("server/dbOptimize.ts");
  const sch = read("shared/schema.ts");
  const audit = read("tools/pg-index-audit.mjs");

  // `CREATE INDEX ... IF NOT EXISTS` matches on the index NAME and nothing else.
  // With two declaration sites (Drizzle in schema.ts, raw SQL in dbOptimize.ts),
  // a name declared partial in one and full in the other resolves to whichever
  // ran first — permanently, and with no error. Measured cost on a real database:
  // idx_security_logs_tenant_user_ts was live as a full index over 627,775 rows of
  // which 5 have a non-NULL user, on the 500k-EPS ingest table.
  ok(/reconcileDivergentIndexes/.test(opt),
    "dbOptimize rebuilds managed indexes whose live definition lost the declared WHERE clause");
  // Build-then-swap, not drop-then-build: three of these are UNIQUE and a drop
  // first leaves a startup window where their uniqueness is unenforced.
  ok(/ALTER INDEX \$\{tmp\} RENAME TO \$\{name\}/.test(opt),
    "…by building under a temporary name and swapping, so a UNIQUE index is never absent");
  // Idempotence. An index that already matches its declaration must fall through
  // both repair conditions untouched, or every boot rebuilds a 500k-EPS table's
  // indexes. Measured: a second optimizeDatabase() pass is a no-op.
  ok(/if \(!predicateLost && !\(keysTruncated && !alreadyCovered\)\) continue;/.test(opt),
    "…and skips indexes that already match their declaration, so it does not rebuild them on every boot");

  // Both declaration sites must agree, or the reconciler just fights db:push.
  for (const [name, site] of [
    ["idx_security_logs_tenant_user_ts", "security_logs"],
    ["idx_correlation_rules_tenant_enabled", "correlation_rules"],
    ["idx_cred_breaches_dedup", "credential_breaches"],
    ["uq_log_offense_mapping_log_offense", "log_offense_mapping"],
    ["idx_network_assets_tenant_ip", "network_assets"],
    ["idx_soar_playbooks_trigger", "soar_playbooks"],
    ["idx_offense_artifacts_expires", "offense_artifacts"],
  ] as const) {
    const decl = new RegExp(`[iI]ndex\\("${name}"\\)[\\s\\S]{0,300}?\\.where\\(`);
    ok(decl.test(sch),
      `shared/schema.ts declares ${name} partial too (${site}) — otherwise db:push recreates the full index dbOptimize just repaired`);
  }

  // The artifact indexes live in their own array and their own entry point, so
  // they need the sweep wired separately — the first fix missed exactly this.
  ok(/reconcileDivergentIndexes\(ARTIFACT_INDEXES\)/.test(opt),
    "optimizeArtifactIndexes runs the same sweep (its statements are managed too)");

  // And the ratchet that catches the next one.
  ok(/declaredPartialIndexes/.test(audit) && /indpred IS NULL/.test(audit),
    "pg-index-audit reports indexes declared partial but live as full");
  ok(/DECLARATION_SITES/.test(audit) && /shared\/schema\.ts/.test(audit),
    "…reading intent from BOTH declaration sites rather than a hand-maintained list");
  // A source-scan detector that silently parses nothing reports 'none' forever.
  ok(/parsed zero partial declarations/.test(audit),
    "…and fails loudly if the source scan matches nothing, instead of reporting a false all-clear");

  // pg_stat_statements is not a trusted extension, so the app role cannot create
  // it. An earlier comment here claimed the boot-time CREATE EXTENSION left it
  // "ready"; it does not, and pg-tune is where it actually gets created.
  const tune = read("scripts/pg-tune.sh");
  ok(/CREATE EXTENSION IF NOT EXISTS pg_stat_statements/.test(tune),
    "pg-tune.sh creates pg_stat_statements as postgres after the restart (the app role gets permission denied)");
  ok(/SQLSTATE 42501/.test(opt),
    "dbOptimize records that its own CREATE EXTENSION attempt fails on non-superuser deployments");

}


// ── 762. A blocked WAF event was DISCARDED, not degraded ───────────────────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // `action` is typed string and nothing enforces it. Akamai's SIEM connectors
  // emit attackData.ruleActions as a parallel ARRAY; parseAkamai passed it
  // through; normalizeAction is called from parseLogLine OUTSIDE
  // parseLogLineInternal's try/catch, so `.toLowerCase()` threw and the whole
  // line was lost. Losing a `deny` is the worst direction for that failure.
  ok(/a vendor is free to send an array/.test(raw)
     && /function normalizeAction\(action: unknown\)/.test(lp),
    "normalizeAction: coerces whatever a parser put in `action` instead of assuming a string");
  ok(/const first = Array\.isArray\(action\)/.test(lp),
    "…taking the first usable element of an array rather than throwing on it");
  ok(/return raw;/.test(lp) && !/^\s*return action;\s*$/m.test(lp),
    "…and returning the COERCED string, so an unrecognised value never leaks an object into a string field");
  ok(/ruleActions is a PARALLEL ARRAY/.test(raw)
     && /list\.some\(v => \/deny\|block\/i\.test\(v\)\)/.test(lp),
    "akamai: the parallel array collapses to its most severe verdict, not a raw array");

  // Why the existing battery missed it — worth recording so the gap is not reopened.
  const pu = read("tests/parser-universe.test.ts");
  ok(/mutates the INPUT LINE; this defect lives in what a parser hands downstream/.test(pu),
    "parser-universe: records that the adversarial battery mutates inputs, not parser OUTPUT");
}



// ── 763. A gate that is a SUBSET of an earlier one is dead for every input ──
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // Two parsers were unreachable not for some inputs but for ALL of them,
  // because an earlier parser's gate is a strict superset of theirs. This is
  // worse than an over-broad gate: there is no record, however realistic, that
  // could ever have reached them.
  ok(/THIS PARSER WAS DEAD FOR EVERY POSSIBLE INPUT/.test(raw),
    "jfrog-xray: the unconditional shadowing is recorded where it happened");
  ok(/gosec reports on Go SOURCE; it has no concept of a registry artifact/.test(raw)
     && /if \(obj\?\.artifacts && !stats && !issues\[0\]\?\.rule_id/.test(lp),
    "gosec: declines a record carrying Xray's artifacts envelope, so Xray is reachable");
  ok(/is a LITERAL SUPERSET of\s*\n?\s*\/\/ the Trellix DLP gate/.test(raw)
     && /obj\.IncidentId && !obj\.DetectionDate/.test(lp),
    "defender: no longer claims every Trellix DLP incident, which had made that branch dead");

  // Same class as the array that threw: a non-string reaching a string field.
  ok(/is an array of OBJECTS/.test(raw)
     && /String\(a\.name \?\? a\.path \?\? a\.display_name/.test(lp),
    "jfrog-xray: the artifact is named rather than rendered as [object Object]");
}

// ── 764. A composite declared at three sites must not be built one column short ─
{
  const opt = read("server/dbOptimize.ts");
  const sch = read("shared/schema.ts");
  const audit = read("tools/pg-index-audit.mjs");

  // Same name-only matching as 761, losing trailing KEY COLUMNS instead of a
  // predicate — and this one costs reads, not just writes. `ueba_anomalies` had
  // (tenant_id, detected_at DESC) declared in dbOptimize AND in
  // migrations/0001_performance.sql, while shared/schema.ts declared a bare
  // (tenant_id) and ran first, so none of the three could build it. Measured on
  // 400k rows / 20 tenants for `WHERE tenant_id=? ORDER BY detected_at DESC
  // LIMIT 50`: 20.19 ms and 8,546 buffers (the planner declines the short index
  // and parallel-seq-scans) against 0.79 ms and 53 buffers.
  ok(/declaredKeyColumns/.test(opt) && /keysTruncated/.test(opt),
    "dbOptimize rebuilds a managed index whose live key columns are a truncated prefix of its declaration");
  // Only the truncated-prefix direction. A live index with extra or different
  // columns may serve a query this file does not know about.
  ok(/cur\.keys\.every\(\(k, i\) => k === want\.wantKeys!\[i\]\)/.test(opt),
    "…only when the live keys are a strict PREFIX of the declared ones, never for a different column list");
  // The guard that stops the repair from manufacturing an exact duplicate: three
  // of these short indexes sat beside a correct composite under another name.
  ok(/alreadyCovered/.test(opt),
    "…and never when another index on the table already has exactly the declared key list");
  // Guessing an expression index's columns would rebuild the wrong index.
  ok(/if \(!id\) return null;/.test(opt),
    "…with a parser that returns null for expressions and operator classes rather than guessing");

  // The three sites must agree, or db:push recreates the short index every deploy.
  for (const [name, cols] of [
    ["idx_ueba_anomalies_tenant", "table.tenantId, table.detectedAt"],
    ["idx_ueba_anomalies_profile", "table.userProfileId, table.detectedAt"],
    ["idx_cred_breaches_domain", "table.domainId, table.discoveredAt"],
    ["idx_offenses_tenant_status", "table.tenantId, table.status, table.createdAt"],
  ] as const) {
    ok(new RegExp(`index\\("${name}"\\)\\.on\\(${cols.replace(/[.()]/g, "\\$&")}\\)`).test(sch),
      `shared/schema.ts declares ${name} with its full key list — a shorter one makes the composite unbuildable at every other site`);
  }

  // The other three had a correct composite under the migration's name already,
  // so the fix is to drop the short duplicate, not to rebuild it.
  for (const name of ["idx_soar_exec_tenant", "idx_soar_exec_playbook", "idx_login_events_user"]) {
    ok(new RegExp(`DROP INDEX CONCURRENTLY IF EXISTS ${name}\\b`).test(opt),
      `dbOptimize drops ${name} — a strict prefix of a composite that already exists under the migration's name`);
    ok(!new RegExp(`index\\("${name}"\\)`).test(sch),
      `…and shared/schema.ts no longer declares ${name}, or db:push would recreate it every deploy`);
  }
  // dbOptimize must use the migration's names for those shapes, so one name means
  // one index rather than two names racing for one.
  ok(/idx_soar_executions_tenant ON soar_playbook_executions \(tenant_id, created_at DESC\)/.test(opt)
     && /idx_login_events_user_created ON login_events \(user_id, created_at DESC\)/.test(opt),
    "dbOptimize declares those composites under the same names migrations/0001_performance.sql uses");

  // The ratchet, reading every site that can create an index.
  ok(/KEY_DECLARATION_FILES/.test(audit) && /migrations\/0001_performance\.sql/.test(audit),
    "pg-index-audit compares declared vs live key columns, including the SQL migrations db:push applies");
  ok(/skipped as expressions/.test(audit),
    "…and reports how many declarations it could not parse, so the blind spot is visible not silent");
  ok(/parsed zero key-column declarations/.test(audit),
    "…and fails loudly if the scan matches nothing rather than reporting a false all-clear");

  // array_agg over attname yields name[], which node-postgres returns as a raw
  // string; the comparison silently saw zero columns until this cast was added.
  ok(/array_agg\(a\.attname::text ORDER BY k\.ord\)/.test(opt),
    "the live-key query casts attname to text, or node-postgres hands back an unparsed string");

}



// ── 765. FortiOS never emits `timestamp` — every record got ingest time ────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // parseFortiGateJson read `obj.timestamp`. FortiOS JSON syslog does not have
  // that key: it emits `eventtime` (nanoseconds on 6.2+, seconds on older
  // builds) plus separate date / time / tz. So EVERY FortiGate record — one of
  // the most widely deployed firewalls there is — was stamped with ingest time
  // and moved into the wrong correlation window and retention bucket.
  ok(/FortiOS JSON syslog NEVER emits a `timestamp` key/.test(raw),
    "fortigate: the vendor's actual time fields are documented at the parser");
  ok(/const et = obj\.eventtime \?\? obj\.event_time;/.test(lp),
    "…and `eventtime` is read");
  ok(/n > 1e17 \? n \/ 1e6 : n > 1e14 \? n \/ 1e3 : n > 1e11 \? n : n \* 1000/.test(lp),
    "…with the epoch unit chosen by magnitude, so 6.2+ nanoseconds and older seconds both work");
  ok(/if \(obj\.date && obj\.time\)/.test(lp) && /\$\{tz\.slice\(0, 3\)\}:\$\{tz\.slice\(3\)\}/.test(lp),
    "…falling back to the date/time/tz triple, honouring the offset rather than assuming UTC");
}

// ── 766. The encrypted backup could be created but never restored ──────────
{
  const raw = read("server/secureBackupService.ts");
  const sb = stripComments(raw);
  // The backup is JSON, so every timestamp column round-trips as an ISO STRING.
  // restoreSecureBackup fed those strings straight into Drizzle's insert, whose
  // timestamp mapper calls value.toISOString() — which throws on a string. The
  // per-row try/catch swallowed it, so EVERY row of EVERY table was skipped and
  // restore silently recovered ZERO rows: the disaster-recovery path was dead
  // and looked like it worked.
  ok(/getTableColumns/.test(sb) && /import\s*\{[^}]*getTableColumns[^}]*\}\s*from\s*['"]drizzle-orm['"]/.test(sb),
    "restore: enumerates the table's real columns to find the date-typed ones");
  ok(/dataType\s*===\s*"date"/.test(sb) && /new Date\(v\)/.test(sb),
    "restore: revives each date column from its JSON string/number back to a Date before insert");
  ok(/\.map\(\(r: any\) => \{[\s\S]*?dateCols[\s\S]*?return row;\s*\}\)/.test(sb),
    "restore: the tenant-forcing map also rehydrates dates (a bare {...r, tenantId} spread would re-break it)");
  // The permanent behavioural guard lives in the verify:db suite.
  ok(existsSync(join(ROOT, "tests/secure-backup-restore-roundtrip.test.ts")),
    "a live backup→restore round-trip test exists (seed→backup→delete→restore→verify)");
  ok(/secure-backup-restore-roundtrip\.test\.ts/.test(read("tools/verify-db-gates.mjs")),
    "…and it is wired into npm run verify:db so a real DB exercises it");
}


// ── 767. GELF severity was INVERTED: Emergency read as debug ───────────────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // normalizeLevel's numeric arms are CEF/ArcSight severity, where 10 is the
  // worst. GELF `level` is the SYSLOG number, where 0 is the worst. Feeding one
  // through the other inverted every GELF record: Emergency(0) and Alert(1)
  // came out "debug", Critical(2) and Error(3) came out "info", and Debug(7)
  // came out "warn". GELF is Graylog's native format and what Docker's gelf log
  // driver and the logback/log4j appenders emit, so this was not a corner.
  ok(/GELF `level` is the SYSLOG severity number, where LOWER IS MORE SEVERE/.test(raw),
    "gelf: the two opposing numeric conventions are named at the parser");
  ok(/n <= 3 \? "error" : n === 4 \? "warn" : n <= 6 \? "info" : "debug"/.test(lp),
    "gelf: syslog severity is mapped explicitly rather than run through the CEF scale");
  // normalizeLevel must NOT be changed to suit GELF — it is right for CEF.
  ok(/normalizeLevel is right for CEF and must not change; map syslog here/.test(raw),
    "…and the fix is at the parser, because normalizeLevel's convention is correct for CEF");

  // A parser that claims a record and then drops everything in it.
  ok(/SentinelOne Deep Visibility emits camelCase/.test(raw)
     && /obj\?\.src_ip \?\? obj\?\.srcIp/.test(lp),
    "sentinelone-deepviz: the vendor's own camelCase field names are read");
  ok(/obj\?\.trueUser \?\? obj\?\.true_user/.test(lp) && /obj\?\.endpointName \?\? obj\?\.endpoint_name/.test(lp),
    "…and the record names an actor and a machine, which it previously never did");
}


// ── 768. Gates written for a shape the vendor does not POST ────────────────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // Meraki's webhook v0.1 — the shape Meraki actually POSTs — names the network
  // FLAT (`networkName`) and the event `alertType` ("IDS alert"), not
  // `network.name` and `type`. The parser demanded the nested form, so the
  // documented webhook could not reach it and parseLaceworkJson claimed it: a
  // network intrusion filed as a cloud posture finding with both IPs dropped.
  ok(/the shape Meraki actually POSTs/.test(raw)
     && /const merakiNet = obj\?\.network\?\.name \?\? obj\?\.networkName/.test(lp),
    "cisco-meraki: the flat webhook shape reaches its own parser");
  // Making it reachable exposed that the BODY still dereferenced obj.network.name.
  ok(/it THREW and the line fell through to\s*\n?\s*\/\/ `raw` — worse than the mis-attribution it replaced/.test(raw)
     && !/net=\$\{obj\.network\.name\}/.test(lp),
    "…and the body uses the resolved value, so widening the gate cannot throw");
  ok(/const bare = \(v: any\) => \(typeof v === "string" \? v\.split\(":"\)\[0\] : v\);/.test(lp),
    "…stripping the :port suffix the webhook puts on both addresses");

  // Lacework's `alertType` alternative is what claimed it.
  ok(/Cisco Meraki's webhook\s*\n?\s*\/\/ carries `alertType: "IDS alert"`/.test(raw)
     && /obj\.alertType != null && \(obj\.lacework != null \|\| obj\.policyId != null/.test(lp),
    "lacework: `alertType` alone no longer qualifies a record");

  // Armis references its device rather than embedding it.
  ok(/the device is a REFERENCE, resolved separately/.test(raw)
     && /Array\.isArray\(obj\?\.deviceIds\) && obj\.deviceIds\.length/.test(lp),
    "armis: the Alerts API deviceIds form reaches the parser");
  ok(/universal alerting\s*\n?\s*\/\/ vocabulary, not Siemplify's/.test(raw)
     && /obj\?\.alertId && \(obj\?\.environment \|\| obj\?\.siemplify/.test(lp),
    "siemplify: a bare alertId no longer makes a record a SOAR case");
}

// ── 766. notExists on a field outside the alert shape blanket-suppressed a tenant ─
{
  const se = read("server/suppressionEngine.ts");
  const rp = read("server/realtimePipeline.ts");
  const dc = read("server/detectionCoverage.ts");
  const rbo = read("client/src/lib/ruleBuilderOptions.ts");
  const psiem = read("server/routes/productionSiem.ts");

  // `notExists` is the ONLY operator that returns true for a field that is not
  // there; every other one fails toward alerting. The matcher is only ever handed
  // a fixed field set, so a condition naming anything else is unconditionally true
  // — one condition, no error, the tenant's whole alert stream silenced. The
  // rule-builder's field control is free text and "severity"/"title" are real
  // alert attributes that simply are not in that set, so this is a plausible thing
  // to type rather than only a typo.
  ok(/SUPPRESSION_ALERT_FIELDS/.test(se) && /export function isSuppressionField/.test(se),
    "suppressionEngine defines the one field set a suppression rule may match on");
  ok(/if \(!isSuppressionField\(cond\.field\)\) return false;/.test(se),
    "suppressionEngine: notExists on a field outside that set fails toward alerting instead of matching every alert");

  // One projection, used by production AND the test harness. These were two
  // hand-duplicated eleven-key literals kept in step by a comment, and the harness
  // had already drifted once (missing port/protocol), reporting a fire that
  // production would have silenced.
  ok(/export function buildSuppressionAlert/.test(se),
    "suppressionEngine exports the canonical alert projection");
  ok(/buildSuppressionAlert\(triggerLog as any\)/.test(rp),
    "realtimePipeline builds the suppression alert from that projection, not a hand-written literal");
  ok(/buildSuppressionAlert\(triggerEntry as any\)/.test(dc),
    "detectionCoverage's harness uses the SAME projection, so a test result cannot diverge from production");

  // Three-way agreement, derived from source rather than restated here: a field
  // offered by the builder but absent from the engine set is unreachable, and one
  // in the engine set but not offered is undiscoverable.
  const engineFields = (se.match(/export const SUPPRESSION_ALERT_FIELDS = \[([\s\S]*?)\] as const;/)?.[1] ?? "")
    .match(/"([a-zA-Z]+)"/g)?.map((s) => s.slice(1, -1)) ?? [];
  const uiFields = (rbo.match(/export const SUPPRESSION_FIELDS: FieldOption\[\] = \[([\s\S]*?)\n\];/)?.[1] ?? "")
    .match(/\{\s*value:\s*"([a-zA-Z]+)"/g)?.map((s) => s.replace(/.*"([a-zA-Z]+)"$/, "$1")) ?? [];
  ok(engineFields.length === 11 && uiFields.length === 11,
    `both suppression field lists parse (engine ${engineFields.length}, ui ${uiFields.length}) — a scan that matches nothing would pass the comparison below vacuously`);
  ok(engineFields.length > 0 && [...engineFields].sort().join(",") === [...uiFields].sort().join(","),
    "SUPPRESSION_ALERT_FIELDS and the builder's SUPPRESSION_FIELDS list the same fields — a builder-only field is unreachable, an engine-only field is undiscoverable");

  // And rejected at the door, so the operator gets an error rather than a rule that
  // cannot do what they meant.
  ok(/unknown suppression field/.test(psiem),
    "POST /suppression-rules rejects a field the matcher is never handed");
  ok(/c\?\.operator === "endsWith" \|\|/.test(psiem),
    "…and endsWith joins the empty-value rejection: it was the one string operator missing, so an empty endsWith stored an inert rule");

}



// ── 769. One generic gate shadowed every resource-specific Azure parser ────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // EVERY Azure Monitor diagnostic record carries a `/subscriptions/...`
  // resourceId, so parseAzureLog's own gate matches all of them — and it is
  // dispatched ~2,000 lines ahead of every resource-specific Azure parser. AKS
  // kube-audit, Azure Firewall and Storage/Blob records were all flattened to a
  // bare operation name, and the parsers written to read their contents were
  // unreachable. Each of those keys on `category`, which is narrow and correct.
  ok(/EVERY Azure Monitor diagnostic record carries a `\/subscriptions\/\.\.\.`/.test(raw)
     && /const specific = parseAzureAKSAuditJson\(obj\)/.test(lp),
    "azure: the generic parser defers to the resource-specific ones");

  // Two defects the deferral exposed, both of which made the specific parsers
  // useless even once reachable.
  ok(/`properties\.log` as a SERIALIZED JSON\s*\n?\s*\/\/ STRING/.test(raw)
     && /try \{ return JSON\.parse\(rawLog\); \} catch \{ return obj; \}/.test(lp),
    "aks-audit: properties.log is parsed as the JSON STRING Azure actually ships");
  ok(/the whole 5-tuple is inside the free-text `msg`/.test(raw)
     && /from\\s\+\(\\d\{1,3\}/.test(lp),
    "azure-firewall: the source, destination and port are read out of the msg text");

  // The instrument that flagged this change was itself wrong.
  const pu = read("tests/parser-universe.test.ts");
  ok(/Bound each body at the next function of ANY signature/.test(pu),
    "parser-universe: the dead-code check no longer attributes an obj-parser's JSON.parse to a text parser");
}

// ── 770. The index audit reported "none" while blind to partial indexes ───────
{
  const audit = read("tools/pg-index-audit.mjs");
  const opt = read("server/dbOptimize.ts");
  const sch = read("shared/schema.ts");

  // pg_index.indpred::text is the raw nodeTree, and it embeds a :location field —
  // the character offset of the predicate inside its own CREATE statement. Two
  // semantically identical predicates written in different statements therefore
  // compare UNEQUAL, so every partial-index duplicate and prefix silently dropped
  // out of the report. `alerts` was carrying two such pairs while the audit said
  // "no redundant indexes". pg_get_expr deparses to canonical SQL.
  // Matched on the code form, not the bare token: the file explains the trap in a
  // comment that necessarily names indpred::text.
  ok(!/COALESCE\(i\.indpred::text/.test(audit) && !/COALESCE\(i\.indexprs::text/.test(audit),
    "pg-index-audit must not compare raw nodeTree text — :location makes identical predicates differ");
  ok((audit.match(/pg_get_expr\(i\.indpred, i\.indrelid\)/g) ?? []).length >= 2,
    "…both the duplicate and prefix detectors deparse the predicate instead");

  // Size is a property of the dataset, not the schema. A 1 MB floor made the audit
  // print "none" on an empty or development database while 34 real redundancies
  // sat behind a parenthetical — on alerts, ioc_entries, login_events and other
  // tables that are large in production.
  ok(!/sub-1 MB prefix overlaps not flagged/.test(audit),
    "pg-index-audit flags prefix overlaps at any size — a size floor is a false all-clear on a small database");

  // Dropped at boot AND declared in schema.ts = rebuilt by every db:push and
  // destroyed by the next boot. This detector caught three cases in the very
  // change that added it, where dbOptimize dropped an index its own CREATE list
  // rebuilt seconds later.
  ok(/drop\/recreate churn/.test(audit) && /DECLARED_IN_SCHEMA/.test(audit) && /CREATED_BY_OPT/.test(audit),
    "pg-index-audit detects an index that is dropped at boot and re-created by a declaration site");
  ok(/checksum-ledgered and apply/.test(audit),
    "…and excludes migrations/*.sql on purpose, recording why (applied once; editing one re-runs it everywhere)");
  ok(/explain-coverage/.test(audit) && /EVERY covering index is also being dropped/.test(audit),
    "pg-index-audit can prove that a batch of drops leaves every access path covered");

  // The known-dropped set is READ from DROP_HEAVY_INDEXES. As a hand-maintained
  // list it was already stale — three names from the previous change were missing,
  // so a not-yet-rebooted database failed CI for a fix that had shipped.
  ok(/const DROP_HEAVY = \(\(\) => \{/.test(audit) && /const KNOWN_DROPPED = new Set\(DROP_HEAVY\)/.test(audit),
    "pg-index-audit derives its known-dropped set from dbOptimize's DROP list rather than restating it");
  ok(/parsed zero DROP statements/.test(audit),
    "…and fails loudly if that scan matches nothing instead of reporting a false all-clear");

  // The drops themselves, and the declarations that must NOT come back. A sample
  // across the write-hot tables; the audit covers the rest mechanically.
  for (const name of [
    "idx_alerts_tenant_status", "idx_alerts_offense", "idx_alerts_correlation_rule",
    "idx_ioc_entries_tenant", "idx_ioc_entries_tenant_type", "idx_ueba_profiles_tenant",
    "idx_login_events_tenant", "idx_entity_profiles_tenant", "idx_agent_activity_agent",
  ]) {
    ok(new RegExp(`DROP INDEX CONCURRENTLY IF EXISTS ${name}\\b`).test(opt),
      `dbOptimize drops ${name} — a strict prefix of a longer index on the same table`);
    ok(!new RegExp(`[iI]ndex\\("${name}"\\)`).test(sch),
      `…and shared/schema.ts does not declare ${name}, or db:push would rebuild it every deploy`);
  }
  // Three security_logs indexes were dropped at boot yet still declared, so every
  // deploy rebuilt them on a 568 MB table for the next boot to destroy.
  for (const name of ["idx_security_logs_destination_ip", "idx_security_logs_ingest_batch",
                      "idx_security_logs_tenant_category_ts"]) {
    ok(!new RegExp(`[iI]ndex\\("${name}"\\)`).test(sch),
      `shared/schema.ts no longer declares ${name} (dropped at boot; declaring it made every db:push rebuild it)`);
  }
}

// ── 771. Retention-policy writes must reject non-positive day windows ──────────
{
  const rt = stripLineComments(read("server/routes.ts"));
  const re = stripComments(read("server/retentionEngine.ts"));
  // A negative/zero *RetentionDays is silently rewritten by the engine's posDays()
  // clamp to the column default, so a stored `logRetentionDays:-10` runs as 90 —
  // the configured policy and the effective policy diverge with no error. The
  // write API (POST + PATCH /api/retention-policies) must reject it at validation
  // time so the two never disagree.
  ok(/RETENTION_DAY_FIELDS\s*=\s*\[/.test(rt) && /firstBadRetentionDay/.test(rt),
    "routes.ts: retention handlers must screen every *RetentionDays field for a positive integer");
  const guardCount = (rt.match(/firstBadRetentionDay\(vd\)/g) || []).length;
  ok(guardCount >= 2,
    `routes.ts: both POST and PATCH /api/retention-policies must call firstBadRetentionDay (found ${guardCount}, need >=2)`);
  ok(/must be a positive integer \(>= 1 day\)/.test(rt),
    "routes.ts: retention day guard must 400 with a positive-integer message");
  // The engine-side clamp stays as the authoritative non-destructive net — the
  // API guard is defense-in-depth, not a replacement, so both must exist.
  ok(/n >= 1 \? n : def/.test(re),
    "retentionEngine.ts: posDays runtime clamp (>= 1 else default) must remain as the authoritative safety net");
}

// ── 772. Routine credential-READ events keep their canonical warn severity ───
{
  const lp = stripComments(read("server/logParsers.ts"));
  // parseWindowsCredentialAccess is the high-fidelity credential-THEFT specialist:
  // Sysmon 10 (LSASS handle), 4661/4662 (SAM handle / DCSync replication). It
  // hardcodes level:"error" and a generic "credential access" message, which is
  // right for theft and WRONG for the routine reads 5379/5381/5382 (Credential
  // Manager / Vault reads). WIN_EVENT_MAP already classifies those warn with
  // event-specific descriptions; letting the specialist grab them inflated
  // severity (warn→error) and replaced the specific text — distorting triage,
  // dashboards, search and any rule keyed on the normalized level/message.
  const guard = lp.match(/function parseWindowsCredentialAccess[\s\S]{0,400}?includes\(eid \?\? ""\)\) return null;/)?.[0] ?? "";
  ok(/\["10","4661","4662"\]\.includes/.test(guard),
    "parseWindowsCredentialAccess claims ONLY the theft events (10/4661/4662), not the routine reads");
  ok(!/5379|5381|5382/.test(guard),
    "…5379/5381/5382 are gone from its guard, so they fall through to the generic parser");
  // And they must not be re-grabbed by the two other dispatch paths.
  const specialist = lp.match(/const WIN_SPECIALIST[\s\S]*?\n\};/)?.[0] ?? "";
  ok(/parseWindowsCredentialAccess/.test(specialist) && !/"537\d": parseWindowsCredentialAccess|"5382": parseWindowsCredentialAccess/.test(specialist),
    "…and are gone from WIN_SPECIALIST, so parseWindowsEventLog handles them via WIN_EVENT_MAP (warn + specific desc)");
  ok(/EventID\[=:\\s\]\+\(\?:10\|4661\|4662\)\\b/.test(lp) && !/EventID\[=:\\s\]\+\(\?:10\|4661\|4662\|5379/.test(lp),
    "…and the standalone credential-access dispatch regex no longer lists 5379/5381/5382");
  // The DCSync/LSASS/SAM strength is explicitly retained (not weakened by the fix).
  ok(/DCSYNC_GUIDS/.test(lp) && /4661|4662/.test(guard),
    "…while the DCSync/SAM theft path (4661/4662) keeps its error severity");
}

// ── 773. Structured ExQL must not be metered out of the AI search budget ─────
{
  const sec = stripComments(read("server/security.ts"));
  const rt  = stripComments(read("server/routes.ts"));
  // /api/logs/search 307s into /api/logs/ai-search, which was gated by
  // aiSearchLimiter (10 per 5 minutes). But performAiLogSearch only calls the LLM
  // when looksLikeExQL(query) is FALSE — structured ExQL runs straight against the
  // engine for zero model tokens. So the ExQL Explorer, saved searches, threat
  // hunting, scheduled reports and every auto-refreshing dashboard panel shared one
  // 10-query allowance. A live external sweep hit exactly this: 22 of its 30
  // failures were "429 Too many AI search requests".
  ok(/export const exqlSearchLimiter = createRateLimiter\(/.test(sec),
    "security: a separate limiter exists for structured ExQL search");
  const exqlLim = sec.match(/export const exqlSearchLimiter = createRateLimiter\([\s\S]{0,200}?\);/)?.[0] ?? "";
  const aiLim   = sec.match(/export const aiSearchLimiter = createRateLimiter\([\s\S]{0,200}?\);/)?.[0] ?? "";
  const cap = (s: string) => Number(s.match(/,\s*(\d+),/)?.[1] ?? 0);
  ok(cap(exqlLim) > cap(aiLim) * 2,
    `…with a materially higher ceiling than the AI budget (${cap(exqlLim)} vs ${cap(aiLim)}), not a cosmetic bump`);
  // The selector must key on the SAME predicate the handler branches on, so the
  // limiter can never disagree with whether an LLM is actually invoked.
  ok(/const searchRateLimiter = \([\s\S]{0,400}?looksLikeExQL\(q\)[\s\S]{0,200}?exqlSearchLimiter[\s\S]{0,120}?aiSearchLimiter/.test(rt),
    "routes: the search limiter is chosen by looksLikeExQL — the same predicate performAiLogSearch branches on");
  ok(/app\.post\("\/api\/logs\/ai-search",\s*searchRateLimiter,/.test(rt),
    "…and ai-search is mounted behind that selector, not the bare AI limiter");
  // The expensive path must stay protected — this fix must not become a bypass.
  ok(/aiSearchLimiter/.test(rt) && /"\/api\/logs\/ai-search"/.test(rt),
    "…while natural-language search still reaches aiSearchLimiter (the fix is a split, not a removal)");
}

// ── 774. Tenant create must validate alertThreshold, matching the PATCH path ───
{
  const rt = stripLineComments(read("server/routes.ts"));
  // alertThreshold is a plain text column (no schema enum), and
  // checkAndSendThreatAlerts reads it as `severityOrder[x] || 1` — so a typo'd
  // value silently degrades to the "low" threshold (alert on everything). PATCH
  // /api/tenants/:id already rejects an out-of-enum value; the create path must
  // too, or the two disagree and a create-time typo is stored unnoticed.
  const guardCount = (rt.match(/alertThreshold must be one of critical\|high\|medium\|low/g) || []).length;
  ok(guardCount >= 2,
    `routes.ts: both POST and PATCH /api/tenants must reject an out-of-enum alertThreshold (found ${guardCount}, need >=2)`);
  ok(/tenantData\.alertThreshold != null && !\["critical", "high", "medium", "low"\]\.includes/.test(rt),
    "routes.ts: POST /api/tenants screens alertThreshold against the critical|high|medium|low enum");
}

// ── 775. MISP config writes must SSRF-guard the URL at config time ─────────────
{
  const rt = stripLineComments(read("server/routes.ts"));
  const ms = stripComments(read("server/mispService.ts"));
  // MISP's `url` is fetched server-side by sync/test/search. MispService already
  // refuses a private/loopback/metadata host at fetch time, so an unguarded write
  // stored a config whose every sync failed opaquely — and MISP was the only
  // URL-config route (vs webhooks/OTLP/EDR/HEC/storage) that skipped the write-
  // time check. Both POST and PATCH /api/misp-configs must screen the URL, using
  // the lexical isAllowedFetchUrl (no DNS) so a not-currently-resolvable but
  // legitimate MISP host isn't rejected at save.
  const guardCount = (rt.match(/isAllowedFetchUrl\(String\((?:result\.data\.url|url)\)\)/g) || []).length;
  ok(guardCount >= 2,
    `routes.ts: both POST and PATCH /api/misp-configs must screen the URL with isAllowedFetchUrl (found ${guardCount}, need >=2)`);
  ok(/MISP url must be a public HTTP\(S\) endpoint/.test(rt),
    "routes.ts: MISP URL guard returns a clear 400 message");
  // The authoritative DNS-resolving guard must remain at fetch time (defense in
  // depth; the write-time lexical check is not a substitute for it).
  ok(/isPublicFetchUrlSafe\(this\.config\.url\)/.test(ms),
    "mispService.ts: the fetch-time isPublicFetchUrlSafe guard must remain as the authoritative SSRF check");
}


// ── 776. Five parsers unreachable for their vendor's real shape ────────────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  ok(/`detection` is a\s*\n?\s*\/\/ REPEATED field — a JSON ARRAY/.test(raw)
     && /const det = Array\.isArray\(obj\?\.detection\) \? obj\.detection\[0\]/.test(lp),
    "chronicle: `detection` is read as the repeated field Google actually returns");
  ok(/nests the sections under `Controls\[\]`/.test(raw)
     && /obj\.Controls\.flatMap/.test(lp),
    "kube-bench: the tool's actual --json shape reaches the parser");
  ok(/the junction\s*\n?\s*\/\/ destroyed the word boundaries/.test(raw)
     && /\.join\(" "\)\)\) return null;/.test(lp),
    "servicenow: the discriminator is joined on a delimiter, so \\b can still match");
  ok(/sends `host` and `service` as PLAIN STRINGS/.test(raw)
     && /typeof obj\?\.host === "string" \? obj\.host : obj\?\.host\?\.name/.test(lp),
    "icinga: the event-stream shape (plain strings) reaches the parser");

  // Illegal levels — found while fixing the above, then swept for.
  ok(/`critical` is NOT a legal level/.test(raw),
    "levels: the schema violation is documented where it occurred");
  ok(!/const (?:sevMap|numMap): Record<(?:string|number), string> = \{ ?(?:"1"|0): "critical"/.test(lp),
    "levels: no level map still emits `critical`");
  const pu = read("tests/parser-universe.test.ts");
  ok(/every level map emits only error\|warn\|info\|debug/.test(pu),
    "…and a ratchet keeps it that way — it found a third offender the manual sweep missed");
}


// ── 777. The only feed a SIEM receives was the one shape not accepted ──────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // parseTines required type + status + a story/agent/team name. Tines' AUDIT
  // LOG — GET /api/v1/audit_logs, the feed Panther, Google SecOps and Hunters
  // actually ingest — carries none of them. The parser was unreachable for the
  // only Tines feed a SIEM ever sees.
  ok(/the feed Panther,\s*\n?\s*\/\/ Google SecOps and Hunters actually ingest/.test(raw)
     && /const tinesAudit = obj\?\.operation_name != null/.test(lp),
    "tines: the audit-log shape reaches the parser");
  ok(/claimed, and then emptied/.test(raw) && /Tines audit: \$\{obj\.operation_name\}/.test(lp),
    "…and the body reports the operation, actor and source rather than empty story fields");

  // device_id is not a removable-media marker.
  ok(/Device Control is about REMOVABLE MEDIA/.test(raw)
     && /!\(deviceId && \(obj\?\.USBProductId/.test(lp),
    "crowdstrike-device-control: a zero-trust network event is no longer a USB insertion");
}

// ── 778. Create/update validation asymmetries: enum enforced on one path only ──
{
  const rt = stripLineComments(read("server/routes.ts"));
  // storage-buckets: PATCH validated storageBackend against the enum; POST only
  // checked presence. The backend drives a runtime switch that defaults an
  // unknown value to LOCAL disk — so a typo'd backend at create silently routed
  // cold-tiered logs off the intended object store onto the node's disk. Both
  // paths must now enforce the enum.
  const bucketGuards = (rt.match(/new Set\(\[\s*"local",\s*"gcs",\s*"s3",\s*"azure_blob",\s*"minio"\s*\]\)\.has/g) || []).length;
  ok(bucketGuards >= 2,
    `routes.ts: both POST and PATCH /api/storage/buckets must screen storageBackend against the enum (found ${bucketGuards}, need >=2)`);
  ok(/storageBackend must be one of local\|gcs\|s3\|azure_blob\|minio/.test(rt),
    "routes.ts: POST /api/storage/buckets rejects an out-of-enum storageBackend at create");

  // ai-models: POST ran insertAiModelSchema (enforcing the modelType/deploymentType
  // enums); the whitelist-copy PATCH did not — an off-enum modelType silently
  // re-routed the provider (getBaseUrl/getDefaultModel default branch → OpenAI).
  ok(/modelType is not a recognized value/.test(rt),
    "routes.ts: PATCH /api/ai-models validates modelType against its enum");
  ok(/deploymentType must be one of cloud_api\|local_server\|docker\|native\|serverless\|ori_gpu/.test(rt),
    "routes.ts: PATCH /api/ai-models validates deploymentType against its enum");

  // ueba/risk-rules: POST ran insertUebaRiskRuleSchema; PATCH passed req.body
  // straight to .set() — a non-numeric riskScoreImpact (real NOT NULL) would 500.
  ok(/insertUebaRiskRuleSchema\.partial\(\)\.safeParse\(rawUpdate\)/.test(rt),
    "routes.ts: PATCH /api/ueba/risk-rules validates via insertUebaRiskRuleSchema.partial(), matching create");
}



// ── 779. A rule the engine cannot evaluate must not be accepted as created ───
{
  const sch = read("shared/schema.ts");
  const rt  = stripComments(read("server/routes.ts"));
  const rp  = read("server/realtimePipeline.ts");
  // evaluateCondition's `default:` returns false, deliberately — an operator the
  // engine does not know can never match. Correct at runtime, wrong at the API:
  // a rule carrying a typo'd operator was stored and listed as enabled while being
  // structurally incapable of firing. Confirmed live: the payload returned 201.
  ok(/export const RULE_CONDITION_OPERATORS = \[/.test(sch),
    "schema: the operators the engine implements are named in one place");
  // The oracle is the engine, not a hand-kept list — compare BOTH directions.
  const evalFn = rp.slice(rp.indexOf("switch (cond.operator)"));
  const body = evalFn.slice(0, evalFn.indexOf("\n}"));
  const engineOps = new Set([...body.matchAll(/case\s+"([a-z_]+)":/g)].map(m => m[1]));
  const declBlock = sch.match(/export const RULE_CONDITION_OPERATORS = \[([\s\S]*?)\] as const;/)?.[1] ?? "";
  const declared = new Set([...declBlock.matchAll(/"([a-z_]+)"/g)].map(m => m[1]));
  const missing = [...engineOps].filter(o => !declared.has(o));
  const extra   = [...declared].filter(o => !engineOps.has(o));
  ok(engineOps.size >= 15, `engine operator switch parsed (${engineOps.size} cases — a broken parse would make this vacuous)`);
  ok(missing.length === 0,
    `every operator the engine evaluates is exposed — missing: ${missing.join(", ") || "none"} (an operator the engine gained but the API rejects is a usable feature turned off)`);
  ok(extra.length === 0,
    `and none is declared that the engine cannot evaluate — extra: ${extra.join(", ") || "none"} (that would re-open the inert-rule hole this closes)`);
  ok((rt.match(/unknownRuleOperators\(/g) ?? []).length >= 2,
    "routes: both POST and PATCH /api/detection-rules screen condition operators");
  ok(/Unsupported field 'match'/.test(rt),
    "…and an unsupported `match` payload is refused rather than silently stored as a rule with zero conditions");
}

// ── 780. jsonb key order made "is this rule current?" always answer no ────────
{
  const oob = read("server/outOfBoxRules.ts");
  const eff = read("tests/detection-efficacy.test.ts");

  // `conditions` is jsonb. Postgres stores jsonb in its OWN canonical key order
  // (shortest key first, then bytewise), so a built-in rule round-trips as
  // {field, value, operator} while the literal in outOfBoxRules.ts is
  // {field, operator, value}. Comparing them with a plain JSON.stringify reports
  // every built-in rule as differing — identical regex, different key order — so
  // the refresh-on-upgrade pass could never conclude "already current" and
  // re-UPDATEd all ~70,000 built-in rows on every startup, writing back the same
  // bytes. Canonicalise before comparing.
  ok(/Key-order-INSENSITIVE/.test(oob) && /Object\.keys\(v\)\.sort\(\)/.test(oob),
    "seedOutOfBoxRules compares rule conditions with canonical key order, or every built-in row is 'stale' forever");
  ok(!/const sameConditions = \(a: any, b: any\) => JSON\.stringify\(a \?\? null\) === JSON\.stringify\(b \?\? null\);/.test(oob),
    "…and no longer uses the raw key-order-sensitive comparison");

  // The efficacy gate reads rules from the DATABASE while fixes to them land in
  // source; the two meet only when the seeder runs. A database one seed behind
  // therefore fails this gate looking exactly like broken detections — the rules
  // it names are present and enabled, just holding older logic. Say which failure
  // it is rather than leaving the reader to investigate.
  ok(/staleBuiltinCount/.test(eff) && /have OLDER logic than server\/outOfBoxRules\.ts/.test(eff),
    "detection-efficacy distinguishes a stale database from a real detection gap when it fails");
  ok(/these are real detection gaps/.test(eff),
    "…and says so explicitly when the rules ARE current, so the failure is not misread as staleness");
  // Same canonicalisation, or the diagnostic cries wolf on every rule.
  ok(/Canonical key order before comparing/.test(eff) && /Object\.keys\(v\)\.sort\(\)/.test(eff),
    "…comparing with canonical key order (a raw diff reported all 70,317 rows stale when one was)");
  // resolveRuleLibrary's shape predicate changes which same-named rules merge, so
  // resolving without it compares against a different library entirely.
  ok(/resolveRuleLibrary\(OUT_OF_BOX_RULES as any, isSafeRegexShape\)/.test(eff),
    "…and resolves the library with isSafeRegexShape, the same predicate the seeder uses");
}


// ── 781. A SAST finding reported as an EDR threat detection ────────────────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // parseSentinelOneJson accepted id + name + confidence. That is universal
  // VULNERABILITY vocabulary: a GitLab SAST report-schema object carries all
  // three (GitLab's `confidence` is "High"/"Medium"), so a static-analysis
  // finding was reported as an EDR threat detection — wrong product, wrong
  // category, and the file, line and CWE all dropped.
  ok(/universal VULNERABILITY vocabulary, not\s*\n?\s*\/\/ SentinelOne's/.test(raw)
     && /const s1Shape = obj\.threatInfo != null \|\| obj\.agentDetectionInfo != null/.test(lp),
    "sentinelone: SentinelOne's own envelope is required, not a bare id+name+confidence");

  // A bare policyId is every policy engine's.
  ok(/A bare `policyId` is not a StackRox marker/.test(raw)
     && /obj\.policyId && \(obj\.deployment \|\| obj\.deployment_id/.test(lp),
    "stackrox: a Sonatype Nexus IQ violation is no longer a Kubernetes policy event");

  // Fixing one claimant exposes the next. Recorded because it happened twice
  // in this batch alone: the IQ record moved from StackRox to AppDynamics,
  // whose companion list still included `applicationId` — which is exactly how
  // Sonatype IQ names its application.
  ok(/Sonatype Nexus IQ names its application with exactly/.test(raw),
    "appdynamics: applicationId is recorded as non-distinctive, with the record that proved it");
}


// ── 782. A mandatory Sentinel column treated as a Trend Micro marker ───────
{
  const raw = read("server/logParsers.ts");
  const lp = stripComments(raw);
  // parseTrendMicro short-circuited on the bare presence of `ProductName`.
  // That is a MANDATORY column of the Microsoft Sentinel SecurityAlert table,
  // and parseTrendMicro is dispatched ~2,100 lines ahead of parseMSSentinelJson
  // — so every Sentinel alert was claimed as a Trend Micro event and the
  // Sentinel parser was unreachable.
  ok(/a MANDATORY column\s*\n?\s*\/\/ of the Microsoft Sentinel SecurityAlert table/.test(raw)
     && /trend\\s\*micro\|deep\\s\*security\|apex\\s\*one/.test(lp),
    "trendmicro: `ProductName` counts only when it actually names Trend");
  // The corpus carries both directions: a Sentinel alert and a Deep Security
  // event, so a regression names the vendor rather than a count.
  const fx = read("tests/fixtures/parser-corpus/coverage_realistic_3.json");
  ok(/"label": "parseMSSentinelJson"/.test(fx) && /"label": "trendmicro"/.test(fx),
    "…with both directions pinned in the corpus");
}

// ── 783. "The rollup table exists" is not "the rollup is populated" ──────────
{
  const v = read("tools/verify-clickhouse.ts");

  // The live ClickHouse verification proved the rollup tables exist and carry the
  // right TTL. A materialized view that silently never fires passes every one of
  // those checks: the table is there, the TTL is right, and it is empty forever.
  // That is the failure worth catching — the per-insert cost of the views is paid
  // either way, and a dashboard served from an empty rollup reports zero rather
  // than erroring. Verified by running with the views dropped: the two new checks
  // report 0 buckets and the suite exits non-zero.
  ok(/is POPULATED by the insert \(its MV fires\)/.test(v),
    "verify-clickhouse asserts the rollups actually populate, not merely that the tables exist");
  ok(/rollup probe rows landed in security_logs/.test(v),
    "…anchored on the raw insert landing first, so an empty rollup cannot be blamed on a failed insert");

  // CH_ROLLUP_MVS=off is a supported configuration. A check that fails on a valid
  // deployment is a false positive, so each mode asserts what it actually promises.
  ok(/CH_ROLLUP_MVS=off \(the view is dropped\)/.test(v) && /const mvsOn = /.test(v),
    "…and asserts the OPPOSITE under CH_ROLLUP_MVS=off (empty rollups, views dropped) instead of failing a valid config");

  // threat_hourly's view is deliberately not created — ALTER…UPDATE reparse
  // mutations do not fire materialized views, so every row would enter it
  // unenriched. Pin the absence so the exception stays a decision.
  ok(/threat_hourly_mv is deliberately absent/.test(v),
    "…and pins threat_hourly_mv's deliberate absence so it cannot drift back in by accident");

  // Bucket counts depend on where the run lands relative to a minute/hour
  // boundary, so the assertion is on shape, not an exact number.
  ok(/n > 0 && n <= burst\.length/.test(v),
    "…asserting bucket COUNT by shape (at least one, never more than the raw rows), not a boundary-dependent exact value");
}

// ── 784. Hunt DELETEs must 404 on a cross-tenant/missing id, not a blind 204 ──
{
  // A cross-tenant IDOR probe verified the deletes ARE tenant-scoped (no
  // cross-tenant deletion is possible), but both returned 204 unconditionally —
  // falsely reporting "deleted" for a hunt the caller can't see, where the GET
  // and every sibling DELETE return 404. Both now check the delete result.
  const hw = stripComments(read("server/huntWorkbenchRoutes.ts"));
  const th = stripComments(read("server/threatHuntingRoutes.ts"));
  ok(/\.delete\(savedHunts\)[\s\S]{0,200}\.returning\(\{ id: savedHunts\.id \}\);[\s\S]{0,120}if \(!deleted\.length\) return res\.status\(404\)/.test(hw),
    "huntWorkbenchRoutes: DELETE /api/hunts/:id returns 404 when no tenant-scoped row was deleted");
  ok(/\.delete\(threatHunts\)[\s\S]{0,200}\.returning\(\{ id: threatHunts\.id \}\);[\s\S]{0,120}if \(!deleted\.length\) return res\.status\(404\)/.test(th),
    "threatHuntingRoutes: DELETE /api/threat-hunts/:id returns 404 when no tenant-scoped row was deleted");
  // Both deletes must stay tenant-scoped (the WHERE keeps cross-tenant deletion
  // impossible regardless of the status code).
  ok(/\.delete\(savedHunts\)\s*\n?\s*\.where\(and\(eq\(savedHunts\.id, id\), eq\(savedHunts\.tenantId, tenantId\)\)\)/.test(hw),
    "huntWorkbenchRoutes: DELETE stays tenant-scoped (id + tenantId in the WHERE)");
  ok(/\.delete\(threatHunts\)\s*\n?\s*\.where\(and\(eq\(threatHunts\.id, id\), eq\(threatHunts\.tenantId, tenantId\)\)\)/.test(th),
    "threatHuntingRoutes: DELETE stays tenant-scoped (id + tenantId in the WHERE)");
}

// ── 785. roles PATCH/DELETE tenant boundary must match the hardened GET ────────
{
  const mr = stripComments(read("server/routes/missingRoutes.ts"));
  // GET /roles/:id was hardened so a NULL/empty-tenant NON-system role is not
  // cross-tenant accessible. PATCH/DELETE used the looser `existing.tenantId &&`
  // guard, which short-circuited to "allowed" for an untenanted row (the
  // tenant-scoped storage methods still blocked the write, so not exploitable —
  // but inconsistent). Both now use the same isBuiltIn-based check as the GET.
  const guardCount = (mr.match(/if \(!existing \|\| \(!isBuiltIn && existing\.tenantId !== tenantId\)\)/g) || []).length;
  ok(guardCount >= 2,
    `missingRoutes: roles PATCH and DELETE must use the GET's isBuiltIn tenant boundary (found ${guardCount}, need >=2)`);
  ok(!/if \(!existing \|\| \(existing\.tenantId && existing\.tenantId !== tenantId\)\)/.test(mr),
    "missingRoutes: the looser `existing.tenantId &&` role guard is gone from PATCH/DELETE");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Security regression gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nRegressions:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("\n✅ All security-regression invariants hold!");
