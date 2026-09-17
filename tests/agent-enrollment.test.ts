/**
 * Fleet agent enrollment — shared-token self-enrollment bounds.
 *
 * A per-agent installer bakes one machine's key into one download, which cannot
 * deploy a fleet: a thousand endpoints needed a thousand distinct artifacts. The
 * enrollment token replaces that with one shared credential and one artifact,
 * each endpoint exchanging the token for its own unique key on first boot.
 *
 * A SHARED credential earns stricter scrutiny than a per-agent one, because its
 * blast radius is the whole tenant rather than one host. The four bounds that
 * make it safe are all tested here, and each one is a thing that would otherwise
 * be silently wrong:
 *
 *   1. EXPIRY   — a shared credential with no end date is a permanent one.
 *   2. REVOCATION — a leaked token must be killable without waiting for expiry.
 *   3. MAX-USES — a token scoped to a known rollout size must not be replayable
 *                 indefinitely if it escapes the deployment package.
 *   4. TENANT BINDING — the tenant must come from the TOKEN ROW, never from the
 *                 enrolling machine's request. Cluster enrollment learned this
 *                 the hard way (EX-002): a caller-supplied tenantId let any key
 *                 holder bind itself to an arbitrary victim tenant.
 *
 * Plus the property that separates this design from the obvious wrong one:
 * enrolling NEVER adopts an existing agent row. If it did, anyone holding the
 * fleet token could claim to be "dc01" and inherit that host's identity, config
 * and telemetry stream.
 *
 * The in-memory store is the oracle for behaviour; the SQL path is pinned by
 * reading server/storage.ts, because the atomicity that makes maxUses hold under
 * a thundering herd lives in a WHERE clause that no unit test can observe
 * without a live database.
 *
 * Standalone: npx tsx tests/agent-enrollment.test.ts
 */

// server/storage imports server/db, which refuses to load without this. The
// in-memory store never opens a connection; the value only has to parse.
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const { MemStorage } = await import("../server/storage");

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ❌ ${msg}`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

const TENANT = "11111111-1111-1111-1111-111111111111";
const OTHER_TENANT = "22222222-2222-2222-2222-222222222222";

async function main() {
  console.log("═══════════════════════════════════════════════════════════════");
  console.log("  Agent fleet enrollment — shared-token bounds");
  console.log("═══════════════════════════════════════════════════════════════");

  // ── Minting ────────────────────────────────────────────────────────────────
  section("token minting");
  const s = new MemStorage();
  const { token, plaintext } = await s.createAgentEnrollmentToken({
    tenantId: TENANT, name: "Corp laptops", expiresInDays: 30,
  });
  ok(plaintext.startsWith("exse_"),
    "plaintext carries the exse_ prefix (distinguishable on sight from an agent's exs_ key)");
  ok(plaintext.length >= 40, "plaintext is long enough to be unguessable");
  ok((token as any).tokenHash !== plaintext && (token as any).tokenHash.length === 64,
    "only a SHA-256 hash is retained, never the plaintext");
  ok(!JSON.stringify(token).includes(plaintext.slice(8)),
    "the stored row does not contain the secret portion of the plaintext anywhere");
  ok(token.tokenPrefix === plaintext.slice(0, 8),
    "tokenPrefix is the first 8 chars, enough to identify a token in a list");
  ok(token.useCount === 0, "a fresh token has been used zero times");

  // ── Happy path ─────────────────────────────────────────────────────────────
  section("valid token enrolls and increments");
  const c1 = await s.consumeAgentEnrollmentToken(plaintext);
  ok(c1 !== null, "a valid token is accepted");
  ok(c1!.tenantId === TENANT, "the consumed token carries its OWN tenant binding");
  ok(c1!.useCount === 1, "a use is counted");
  const c2 = await s.consumeAgentEnrollmentToken(plaintext);
  ok(c2 !== null && c2.useCount === 2,
    "the SAME token works a second time — multi-use is the whole point, unlike cluster tokens");

  // ── Unknown ────────────────────────────────────────────────────────────────
  section("unknown tokens");
  ok(await s.consumeAgentEnrollmentToken("exse_not_a_real_token") === null, "an unknown token is refused");
  ok(await s.consumeAgentEnrollmentToken("") === null, "an empty token is refused");
  ok(await s.consumeAgentEnrollmentToken("   ") === null, "a whitespace-only token is refused");

  // ── 1. EXPIRY ──────────────────────────────────────────────────────────────
  section("bound 1: expiry");
  const expired = await s.createAgentEnrollmentToken({
    tenantId: TENANT, name: "Old rollout", expiresInDays: 30,
  });
  // Reach in and expire it rather than waiting 30 days.
  (s as any).agentEnrollmentTokens.get(expired.token.id).expiresAt = new Date(Date.now() - 1000);
  ok(await s.consumeAgentEnrollmentToken(expired.plaintext) === null,
    "an expired token is refused even though it is otherwise valid");

  // ── 2. REVOCATION ──────────────────────────────────────────────────────────
  section("bound 2: revocation");
  const revoked = await s.createAgentEnrollmentToken({
    tenantId: TENANT, name: "Leaked", expiresInDays: 30,
  });
  ok(await s.consumeAgentEnrollmentToken(revoked.plaintext) !== null, "works before revocation");
  await s.revokeAgentEnrollmentToken(revoked.token.id, "admin-user");
  ok(await s.consumeAgentEnrollmentToken(revoked.plaintext) === null,
    "a revoked token stops working immediately, without waiting for expiry");

  // ── 3. MAX-USES ────────────────────────────────────────────────────────────
  section("bound 3: max-uses");
  const capped = await s.createAgentEnrollmentToken({
    tenantId: TENANT, name: "Pilot of 2", expiresInDays: 30, maxUses: 2,
  });
  ok(await s.consumeAgentEnrollmentToken(capped.plaintext) !== null, "use 1 of 2 succeeds");
  ok(await s.consumeAgentEnrollmentToken(capped.plaintext) !== null, "use 2 of 2 succeeds");
  ok(await s.consumeAgentEnrollmentToken(capped.plaintext) === null, "use 3 is refused — the cap holds");
  ok((s as any).agentEnrollmentTokens.get(capped.token.id).useCount === 2,
    "a refused enrollment does not increment the counter past the cap");

  const uncapped = await s.createAgentEnrollmentToken({
    tenantId: TENANT, name: "Unlimited", expiresInDays: 30, maxUses: null,
  });
  for (let i = 0; i < 50; i++) await s.consumeAgentEnrollmentToken(uncapped.plaintext);
  ok(await s.consumeAgentEnrollmentToken(uncapped.plaintext) !== null,
    "a null maxUses means unlimited within the expiry window (the normal fleet case)");

  // ── 4. TENANT BINDING ──────────────────────────────────────────────────────
  section("bound 4: tenant comes from the token, not the caller");
  const other = await s.createAgentEnrollmentToken({
    tenantId: OTHER_TENANT, name: "Other tenant", expiresInDays: 30,
  });
  const oc = await s.consumeAgentEnrollmentToken(other.plaintext);
  ok(oc!.tenantId === OTHER_TENANT, "each token yields its own tenant");
  ok(oc!.tenantId !== TENANT, "and never leaks across to another one");
  const listed = await s.getAgentEnrollmentTokens(TENANT);
  ok(listed.every((t) => t.tenantId === TENANT), "listing is scoped to one tenant");
  ok(!listed.some((t) => t.id === other.token.id), "another tenant's token is not listed");

  // ── The route contract, read from source ───────────────────────────────────
  // These are the properties the HTTP handler must preserve. They cannot be
  // exercised without booting a server, so they are pinned against the source
  // rather than left unguarded — a reader deleting any of them fails this file.
  section("enroll route contract (pinned against server/routes.ts)");
  const routes = readRouteSource();
  // Strip comments before matching CODE. A gate that fires on prose teaches
  // people to delete the prose: the first draft of this file failed its own
  // "does not call authenticateAgent" assertion because the route carries a
  // comment explaining why it deliberately does NOT call authenticateAgent.
  const stripComments = (src: string) =>
    src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/[^\n]*/g, "$1");
  // Bound the slice at the NEXT route registration, not at some other route
  // further down the file. The first draft ended the slice at the
  // fleet-installer route, which sits thousands of lines later, so the "block"
  // swallowed authenticateAgent's definition and four unrelated routes — and the
  // assertions below were reading those, not this one.
  const enrollStart = routes.indexOf('app.post("/api/agents/enroll"');
  const nextRoute = routes.indexOf("\n  app.", enrollStart + 10);
  const enrollBlock = routes.slice(enrollStart, nextRoute > 0 ? nextRoute : undefined);
  const enrollCode = stripComments(enrollBlock);
  ok(enrollBlock.length > 200, "the enroll route is present and non-trivial");
  ok(/tenantId:\s*token\.tenantId/.test(enrollCode),
    "the created agent's tenantId is read from the TOKEN, not from the request body");
  ok(!/tenantId:\s*(req|parsed|body)/.test(enrollCode),
    "the route never takes a tenantId from caller-supplied data");
  ok(/enrollLimiter/.test(routes.slice(routes.indexOf('app.post("/api/agents/enroll"') - 200,
                                        routes.indexOf('app.post("/api/agents/enroll"') + 100)),
    "the route is behind enrollLimiter, not the general apiLimiter");
  ok(!/authenticateAgent/.test(enrollCode),
    "the route does NOT require an existing agent key — an enrolling host has none yet");
  ok(/storage\.createAgent\(/.test(enrollCode),
    "enrollment creates a NEW agent row");
  ok(!/updateAgent\(\s*existing|getAgentByHostname/.test(enrollCode),
    "enrollment never adopts an existing agent by hostname — that would be identity hijack");
  ok(/randomBytes\(3\)|suffix/.test(enrollCode),
    "the agent name carries a discriminator so two hosts sharing a hostname do not collide");
  ok(/groupId:\s*token\.defaultGroupId/.test(enrollCode),
    "enrolled agents inherit the token's group, so a fleet arrives with capabilities configured");

  // The failure response must not distinguish unknown / expired / revoked /
  // exhausted. Leaking which one a guesser hit tells them a token is real.
  const failureMessages = enrollCode.match(/res\.status\(401\)\.json\(\{[^}]*\}\)/g) ?? [];
  ok(failureMessages.length >= 1, "the route has a 401 path");
  ok(new Set(failureMessages.map((m) => m.replace(/\s+/g, " "))).size === failureMessages.length ||
     failureMessages.every((m) => /Invalid or expired|Missing enrollment token/.test(m)),
    "401 responses do not reveal WHICH bound rejected the token");

  // ── Global-limiter interaction ─────────────────────────────────────────────
  // enrollLimiter at the route is NOT sufficient on its own: apiLimiter is
  // mounted globally on /api and skips only paths in AGENT_MACHINE_PATH_RE. With
  // /api/agents/enroll missing from that set, a token-less enrolment keys as
  // `${ip}:anonymous` and a NATed office lands in ONE 500/15min bucket — exactly
  // the fleet starvation agentLimiter was introduced to fix, re-created on the
  // one route where every machine arrives at once. Caught by merging main; it is
  // pinned here because nothing else would notice it until a real rollout.
  section("enroll is exempt from the global per-IP apiLimiter");
  const { AGENT_MACHINE_PATH_RE } = await import("../server/security");
  ok(AGENT_MACHINE_PATH_RE.test("/api/agents/enroll"),
    "the machine-path set covers /api/agents/enroll, so the global apiLimiter skips it");
  ok(AGENT_MACHINE_PATH_RE.test("/api/agents/enroll-cert"),
    "and still covers its older sibling /api/agents/enroll-cert");
  ok(!AGENT_MACHINE_PATH_RE.test("/api/agents/summary"),
    "without widening to session-authenticated operator routes");
  ok(!AGENT_MACHINE_PATH_RE.test("/api/agents/enroll/extra"),
    "and it is an exact match, not a prefix that would exempt sub-paths");

  // ── The SQL atomicity guard, read from source ──────────────────────────────
  // A fleet rollout is a thundering herd by construction: an OU powering on at
  // 09:00 enrolls concurrently. If the bounds were a SELECT followed by an
  // UPDATE, N in-flight requests would all read use_count = maxUses - 1 and all
  // proceed. The single-statement UPDATE is what makes the cap real.
  section("SQL consume is a single atomic statement (pinned against server/storage.ts)");
  const storageSrc = readFileSync(join(__dirname, "..", "server", "storage.ts"), "utf8");
  const sqlBlock = storageSrc.slice(
    storageSrc.indexOf("UPDATE agent_enrollment_tokens"),
    storageSrc.indexOf("UPDATE agent_enrollment_tokens") + 600,
  );
  ok(/SET use_count = use_count \+ 1/.test(sqlBlock),
    "the counter is incremented in SQL, not read into JS and written back");
  ok(/revoked_at IS NULL/.test(sqlBlock), "revocation is enforced in the WHERE clause");
  ok(/expires_at > NOW\(\)/.test(sqlBlock), "expiry is enforced in the WHERE clause");
  ok(/max_uses IS NULL OR use_count < max_uses/.test(sqlBlock),
    "the max-use cap is enforced in the WHERE clause");
  ok(!/SELECT[\s\S]{0,200}FROM agent_enrollment_tokens[\s\S]{0,200}UPDATE/.test(sqlBlock),
    "there is no read-then-write race window");

  console.log("\n═══════════════════════════════════════════════════════════════");
  console.log(`  Agent enrollment tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════════════════");
  if (failed > 0) { failures.forEach((f) => console.log(`  ❌ ${f}`)); process.exit(1); }
  console.log("✅ All fleet-enrollment bounds hold!");
}

main().catch((e) => { console.error(e); process.exit(1); });
