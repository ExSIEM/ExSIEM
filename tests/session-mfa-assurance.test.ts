/**
 * The tenant MFA policy is decided by ONE predicate, from what the SESSION has
 * proven, on both branches of isAuthenticated.
 *
 * Two findings of the 2.1313.0 external audit, one cause:
 *
 *   H-01  The passport branch (SAML / OIDC sessions) had no MFA check at all,
 *         so a password-only federated identity received ordinary access in
 *         an MFA-required tenant.
 *   M-03  The native branch checked TOTP ENROLMENT, not the session: a
 *         user-verified passkey login stamped `session.mfaVerified` and the
 *         very next request 403'd, demanding the user enrol a weaker factor.
 *
 * The fix is server/sessionAssurance.ts: `evaluateMfaGate(req, dbUser)`, which
 * both branches call. This gate drives the REAL isAuthenticated with fake
 * req/res/next and a stubbed user lookup — no database, no server boot — and
 * pins every verdict that matters:
 *
 *   • passkey session (mfaVerified, no TOTP) in an MFA tenant  → passes
 *   • native session of an enrolled user, minted before the flag → passes (legacy)
 *   • password-only session of an enrolled user               → step-up
 *   • native unenrolled user in an MFA tenant                  → setup
 *   • SSO session, IdP password-only, user enrolled            → step-up
 *   • SSO session, IdP password-only, user not enrolled        → setup
 *   • SSO session with upstream MFA on the principal           → passes
 *   • SSO session stepped up in ExSIEM (mfaVerified)           → passes
 *   • no tenant policy, and every exempt path                  → passes
 *
 * RED-PROOF: in server/auth.ts delete the `evaluateMfaGate` call in the
 * valid-token passport branch and the two SSO step-up/setup cases go red;
 * restore the old `tenantMfaRequired && !dbUser.mfaEnabled` check in the
 * native branch and the passkey case goes red.
 *
 * Usage: npx tsx tests/session-mfa-assurance.test.ts
 */
process.env.SESSION_SECRET ||= "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
process.env.DATABASE_URL ||= "postgresql://gate:gate@127.0.0.1:1/session_mfa_gate_import_only";
process.env.AUTH_USER_CACHE_TTL_MS = "0"; // every request re-reads the stubbed user
process.env.EXSIEM_OFFLINE = "true";
process.env.LOG_LEVEL ||= "error"; // the unreachable placeholder database logs every failed statement; only the verdicts matter here

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const { isAuthenticated } = await import("../server/auth");
const { storage } = await import("../server/storage");

// ── Stubbed users ─────────────────────────────────────────────────────────────
const USERS: Record<string, any> = {
  "u-enrolled":   { id: "u-enrolled",   email: "e@x.test", role: "analyst", tenantId: "t1", mfaEnabled: true,  mfaSecret: "enc", isActive: true },
  "u-unenrolled": { id: "u-unenrolled", email: "u@x.test", role: "analyst", tenantId: "t1", mfaEnabled: false, isActive: true },
};
(storage as any).getUser = async (id: string) => USERS[id];

// ── Fake express plumbing ─────────────────────────────────────────────────────
interface Outcome { next: boolean; status?: number; body?: any }
async function run(opts: {
  session: Record<string, any>;
  path?: string;
  baseUrl?: string;
  principal?: any;      // passport principal (federated session)
  method?: string;      // GET unless the case is about a write
}): Promise<Outcome> {
  const out: Outcome = { next: false };
  const session: any = { ...opts.session, destroy: (cb?: any) => cb?.(), save: (cb?: any) => cb?.(), regenerate: (cb?: any) => cb?.() };
  const req: any = {
    session, path: opts.path ?? "/api/offenses", baseUrl: opts.baseUrl ?? "", method: opts.method ?? "GET",
    ip: "127.0.0.1", headers: {}, socket: {}, get: () => undefined, hostname: "localhost",
    isAuthenticated: () => !!opts.principal,
    user: opts.principal,
  };
  const res: any = {
    status(code: number) { out.status = code; return this; },
    json(body: any) { out.body = body; return this; },
  };
  await isAuthenticated(req, res, () => { out.next = true; });
  return out;
}
const now = Date.now();
const native = (userId: string, extra: Record<string, any> = {}) => ({ nativeUserId: userId, loginAt: now, ...extra });
const principalFor = (userId: string, extra: Record<string, any> = {}) => ({
  id: userId, email: USERS[userId].email, claims: { sub: userId, email: USERS[userId].email },
  expires_at: Math.floor(now / 1000) + 3600, ...extra,
});
const verdict = (o: Outcome) => o.next ? "pass" : o.body?.mfaStepUpRequired ? "step-up" : o.body?.mfaSetupRequired ? "setup" : `${o.status}:${JSON.stringify(o.body)}`;

console.log("\n=== native sessions ===");
{
  const passkey = await run({ session: native("u-unenrolled", { loginMethod: "passkey", mfaVerified: true, tenantMfaRequired: true }) });
  ok(verdict(passkey) === "pass", `passkey session (mfaVerified, no TOTP enrolled) in an MFA tenant passes (M-03) — got ${verdict(passkey)}`);

  const legacy = await run({ session: native("u-enrolled", { tenantMfaRequired: true }) });
  ok(verdict(legacy) === "pass", `legacy native session (no loginMethod) of an enrolled user passes — got ${verdict(legacy)}`);

  const pwdOnlyEnrolled = await run({ session: native("u-enrolled", { loginMethod: "password", tenantMfaRequired: true }) });
  ok(verdict(pwdOnlyEnrolled) === "step-up", `password-only session of an enrolled user must step up, not ride the legacy clause — got ${verdict(pwdOnlyEnrolled)}`);

  const pwdMfa = await run({ session: native("u-enrolled", { loginMethod: "password+mfa", mfaVerified: true, tenantMfaRequired: true }) });
  ok(verdict(pwdMfa) === "pass", `session minted by mfa-login-verify (mfaVerified) passes — got ${verdict(pwdMfa)}`);

  const unenrolled = await run({ session: native("u-unenrolled", { loginMethod: "password", tenantMfaRequired: true }) });
  ok(verdict(unenrolled) === "setup", `unenrolled user in an MFA tenant is sent to setup — got ${verdict(unenrolled)}`);
  ok(unenrolled.status === 403 && typeof unenrolled.body?.message === "string", "setup verdict is a 403 with a message");

  const noPolicy = await run({ session: native("u-unenrolled", { loginMethod: "password", tenantMfaRequired: false }) });
  ok(verdict(noPolicy) === "pass", `no tenant policy → passes — got ${verdict(noPolicy)}`);
}

console.log("\n=== federated (passport) sessions ===");
{
  const pwdOnlyIdp = { mfaAssurance: { satisfied: false, method: "none" } };
  const mfaIdp = { mfaAssurance: { satisfied: true, method: "oidc-amr", value: "otp" } };

  const ssoEnrolled = await run({ session: { tenantMfaRequired: true, loginAt: now }, principal: principalFor("u-enrolled", pwdOnlyIdp) });
  ok(verdict(ssoEnrolled) === "step-up", `SSO session, IdP password-only, user enrolled → mfaStepUpRequired (H-01) — got ${verdict(ssoEnrolled)}`);
  ok(ssoEnrolled.status === 403 && ssoEnrolled.body?.mfaStepUpRequired === true && !ssoEnrolled.body?.mfaSetupRequired, "step-up verdict is a 403 { mfaStepUpRequired: true } and NOT mfaSetupRequired");

  const ssoUnenrolled = await run({ session: { tenantMfaRequired: true, loginAt: now }, principal: principalFor("u-unenrolled", pwdOnlyIdp) });
  ok(verdict(ssoUnenrolled) === "setup", `SSO session, IdP password-only, user not enrolled → mfaSetupRequired — got ${verdict(ssoUnenrolled)}`);

  const ssoUpstream = await run({ session: { tenantMfaRequired: true, loginAt: now }, principal: principalFor("u-unenrolled", mfaIdp) });
  ok(verdict(ssoUpstream) === "pass", `SSO session whose principal carries IdP-asserted MFA passes — got ${verdict(ssoUpstream)}`);

  const ssoStepped = await run({ session: { tenantMfaRequired: true, loginAt: now, mfaVerified: true }, principal: principalFor("u-enrolled", pwdOnlyIdp) });
  ok(verdict(ssoStepped) === "pass", `SSO session stepped up in ExSIEM (session.mfaVerified) passes — got ${verdict(ssoStepped)}`);

  // Env-configured SAML/OIDC callbacks never stamp the policy on the session;
  // the verify puts it on the principal instead.
  const envSso = await run({ session: { loginAt: now }, principal: principalFor("u-enrolled", { ...pwdOnlyIdp, tenantMfaRequired: true }) });
  ok(verdict(envSso) === "step-up", `policy carried on the principal (env SSO callback) is enforced — got ${verdict(envSso)}`);
  const envSsoOk = await run({ session: { loginAt: now }, principal: principalFor("u-enrolled", { ...mfaIdp, tenantMfaRequired: true }) });
  ok(verdict(envSsoOk) === "pass", `…and satisfied by upstream MFA on the same principal — got ${verdict(envSsoOk)}`);

  const noPolicy = await run({ session: { tenantMfaRequired: false, loginAt: now }, principal: principalFor("u-enrolled", pwdOnlyIdp) });
  ok(verdict(noPolicy) === "pass", `SSO session, no tenant policy → passes — got ${verdict(noPolicy)}`);

  const legacySso = await run({ session: { loginAt: now }, principal: principalFor("u-enrolled") });
  ok(verdict(legacySso) === "pass", `SSO session with no policy anywhere (pre-change principal, no session flag) → passes — got ${verdict(legacySso)}`);
}

console.log("\n=== exempt paths (an unsatisfied session must still reach them) ===");
{
  const gated = { session: { tenantMfaRequired: true, loginAt: now }, principal: principalFor("u-enrolled", { mfaAssurance: { satisfied: false, method: "none" } }) };
  for (const p of ["/api/auth/mfa-step-up", "/api/auth/mfa-status", "/api/auth/logout", "/api/auth/user", "/api/admin/mfa-policy"]) {
    const o = await run({ ...gated, path: p });
    ok(verdict(o) === "pass", `${p} is reachable while gated — got ${verdict(o)}`);
  }
  const mounted = await run({ ...gated, baseUrl: "/api/auth", path: "/mfa-status" });
  ok(verdict(mounted) === "pass", `exemption reads baseUrl+path, so a sub-mounted router's mount-relative path still matches — got ${verdict(mounted)}`);
  const other = await run({ ...gated, path: "/api/auth/passkeys/list" });
  ok(verdict(other) === "step-up", `a non-exempt /api/auth path is still gated — got ${verdict(other)}`);
  // The policy toggle is exempt for READS only. A gated admin must be able to
  // read the policy (the client renders the state and the "set up your own
  // factor first" guidance from it), and must NOT be able to switch it off:
  // that write is the one switch the policy exists to put behind a factor.
  const policyRead = await run({ ...gated, path: "/api/admin/mfa-policy", method: "GET" });
  ok(verdict(policyRead) === "pass", `GET /api/admin/mfa-policy is reachable while gated — got ${verdict(policyRead)}`);
  const policyWrite = await run({ ...gated, path: "/api/admin/mfa-policy", method: "POST" });
  ok(verdict(policyWrite) === "step-up", `POST /api/admin/mfa-policy is NOT: a session that has not satisfied the policy cannot turn it off — got ${verdict(policyWrite)}`);
  const stepUpPost = await run({ ...gated, path: "/api/auth/mfa-step-up", method: "POST" });
  ok(verdict(stepUpPost) === "pass", `…while POST /api/auth/mfa-step-up, the way to satisfy it, stays exempt for writes — got ${verdict(stepUpPost)}`);
}

console.log("\n=== source: one predicate, both branches ===");
{
  const auth = readFileSync(join(ROOT, "server/auth.ts"), "utf8").replace(/\/\/[^\n]*/g, "");
  const calls = (auth.match(/evaluateMfaGate\(req, /g) ?? []).length;
  ok(calls >= 3, `isAuthenticated calls evaluateMfaGate on the native, valid-token and refresh paths (${calls} calls)`);
  ok(!/tenantMfaRequired && !dbUser\.mfaEnabled/.test(auth), "the old enrolment-only inline check is gone from auth.ts");
  ok(!/mfaSetupRequired: true/.test(auth), "auth.ts no longer builds the MFA verdict itself (sessionAssurance.ts owns the shapes)");

  const sa = readFileSync(join(ROOT, "server/sessionAssurance.ts"), "utf8").replace(/\/\/[^\n]*/g, "");
  ok(/isMfaExemptPath\(fullPath, req\?\.method\)/.test(sa), "the gate hands the request METHOD to the exemption, so a read-only carve-out cannot cover a write");
  ok(!/MFA_EXEMPT_PATH_PREFIXES: readonly string\[\] = \[[^\]]*mfa-policy/.test(sa)
     && /MFA_EXEMPT_READ_PATH_PREFIXES: readonly string\[\] = \[[^\]]*"\/api\/admin\/mfa-policy"/.test(sa),
    "/api/admin/mfa-policy is on the read-only list, not the unconditional one");

  // Every native mint stamps HOW it authenticated. The legacy clause treats
  // an unstamped native session as pre-dating the stamp and lets an enrolled
  // user through on enrolment alone — so a mint that forgets the stamp is a
  // session that passes the policy without ever presenting a factor once the
  // user enrols from anywhere. The register path was that mint.
  for (const f of ["server/localAuth.ts", "server/passkeys.ts"]) {
    const src = readFileSync(join(ROOT, f), "utf8").replace(/\/\/[^\n]*/g, "");
    const mints = [...src.matchAll(/nativeUserId = user\.id;/g)];
    ok(mints.length >= 1, `${f}: ${mints.length} native mint site(s) found`);
    for (const m of mints) {
      const line = src.slice(0, m.index!).split("\n").length;
      ok(/loginMethod = "/.test(src.slice(m.index!, m.index! + 400)), `${f} line ${line}: the mint stamps loginMethod within the same block`);
    }
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
