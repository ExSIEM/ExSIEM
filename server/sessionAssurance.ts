/**
 * Session MFA assurance — ONE predicate for every login path.
 *
 * The tenant policy (`tenants.mfaRequired`) used to be enforced by an inline
 * check in the NATIVE branch of isAuthenticated only, and that check keyed on
 * TOTP enrolment (`dbUser.mfaEnabled`) rather than on what the CURRENT SESSION
 * had actually proven. Two defects fell out of that shape, both found by the
 * 2.1313.0 external audit:
 *
 *   H-01  A SAML or OIDC login lands in the PASSPORT branch, which had no MFA
 *         check at all. A password-only federated identity received ordinary
 *         access in an MFA-required tenant, and nothing inspected the IdP's
 *         own assurance (OIDC `amr`/`acr`, SAML AuthnContextClassRef).
 *   M-03  A user-verified passkey login sets `session.mfaVerified = true`,
 *         but the native check never read it: a passkey-only user in an
 *         MFA-required tenant logged in successfully and then 403'd on the
 *         next request, told to enrol a WEAKER (phishable) second factor.
 *
 * So the question "has this session satisfied the tenant's MFA policy?" is
 * answered here, from session state, by exactly one function, and both
 * branches of isAuthenticated ask it. What counts as satisfied:
 *
 *   1. `session.mfaVerified === true`. Stamped only where a second factor was
 *      actually verified: mfa-login-verify (TOTP or backup code), the passkey
 *      ceremony (user verification is required there), mfa-enable (the user
 *      just proved possession of the new authenticator), the in-session
 *      step-up endpoint, and SSO completion WHEN the IdP asserted MFA.
 *   2. Legacy compatibility: a native session minted BEFORE this change (no
 *      `loginMethod` stamped — every native path now stamps one) whose user is
 *      TOTP-enrolled. Such a session can only have come through
 *      mfa-login-verify: the password step answers `{ mfaRequired: true }`
 *      for an enrolled user without minting a session. The clause is scoped to
 *      unstamped sessions so that a password-only session cannot become
 *      "satisfied" by the user enrolling from another browser, and it
 *      disappears on its own as those sessions age out (12 h absolute cap).
 *   3. A federated principal carrying `mfaAssurance.satisfied`. The principal
 *      is what passport serialised into THIS session at login
 *      (`session.passport.user`), written by the verify from signature-checked
 *      claims and never by any later request — so it is session state, not
 *      user input. It is how the env-configured SAML and OIDC callbacks (which
 *      do not run through completeSsoLogin) carry upstream assurance.
 *
 * Password-only sessions, and federated sessions whose IdP asserted a
 * password-only context, satisfy none of these and are stepped up.
 *
 * #StumpIndustriesLLC;)
 */
import { XMLParser } from "fast-xml-parser";
import { createChildLogger } from "./logger";

const log = createChildLogger("session-assurance");

// ── Upstream (IdP) assurance vocabularies ─────────────────────────────────────

/**
 * OIDC `amr` (RFC 8176) values that mean a factor OTHER than a password was
 * presented. `amr` lists every method used, so a login is satisfied when ANY of
 * these appears — `["pwd","otp"]` is two-factor; `["pwd"]` alone never is.
 *
 * Deliberately absent: `pwd` (the password itself), `kba` (knowledge-based —
 * a second knowledge factor is not a second factor class), `pin` (on its own a
 * knowledge factor; when it unlocks a device key the IdP also lists `hwk`/
 * `swk`), `user` (a presence test, not a factor), `geo`/`rba` (context, not a
 * credential), `wia` (Windows integrated auth is a Kerberos ticket, i.e. the
 * password), and `sms`/`tel` (SIM-swap and voice-phishing have made these the
 * weakest possession factors; IdPs that count them as MFA also emit `mfa`).
 */
export const OIDC_AMR_MFA_VALUES: ReadonlySet<string> = new Set([
  "mfa",    // the IdP states multiple factors were used (Entra ID, Okta, Auth0 emit this)
  "mca",    // multiple-channel authentication — inherently more than one factor
  "otp",    // one-time password: TOTP/HOTP authenticator or hardware token
  "hwk",    // proof of possession of a hardware-secured key (FIDO2, smart card, TPM)
  "swk",    // proof of possession of a software-secured key
  "sc",     // smart card
  "fido",   // not in RFC 8176; Entra ID emits it for FIDO2 security-key sign-in
  "pop",    // proof of possession of a key (generic)
  "face",   // biometric: facial recognition
  "fpt",    // biometric: fingerprint
  "iris",   // biometric: iris scan
  "retina", // biometric: retina scan
  "vbm",    // biometric: voice
]);

/**
 * OIDC `acr` values that name a multi-factor or phishing-resistant context.
 * `acr` is a single value the IdP chooses, so it is matched exactly. Values
 * that mean "MFA if possible" or "level 1" are absent on purpose: they do not
 * assert that a second factor happened.
 */
export const OIDC_ACR_MFA_VALUES: ReadonlySet<string> = new Set([
  "http://schemas.openid.net/pape/policies/2007/06/multi-factor",          // OpenID PAPE
  "http://schemas.openid.net/pape/policies/2007/06/multi-factor-physical", // PAPE, hardware factor
  "phr",   // phishing-resistant (OpenID iGov / FAPI profiles)
  "phrh",  // phishing-resistant, hardware-protected
  "urn:okta:loa:2fa:any",                              // Okta: second factor was used
  "http://idmanagement.gov/ns/assurance/aal/2",        // NIST SP 800-63B AAL2
  "http://idmanagement.gov/ns/assurance/aal/3",        // NIST SP 800-63B AAL3
  "urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken",           // IdPs often reuse the SAML classes as acr
  "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract",
  "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorUnregistered",
  "urn:oasis:names:tc:SAML:2.0:ac:classes:X509",
  "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI",
  "urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard",
]);

/**
 * SAML AuthnContextClassRef values that mean a second or phishing-resistant
 * factor. PasswordProtectedTransport, Password, unspecified and Kerberos are
 * the common values and are NOT here: each is a password (or a ticket derived
 * from one) and nothing more.
 */
export const SAML_AUTHN_CONTEXT_MFA_CLASSES: ReadonlySet<string> = new Set([
  "urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken",              // TOTP / hardware token
  "urn:oasis:names:tc:SAML:2.0:ac:classes:X509",                       // client certificate
  "urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI",               // smart card with PKI
  "urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard",                  // smart card
  "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract",    // registered mobile second factor
  "urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorUnregistered",// mobile second factor, unregistered device
  "http://schemas.microsoft.com/claims/multipleauthn",                 // Entra ID / ADFS: MFA was performed
]);

/**
 * ADFS and Entra ID SAML often leave AuthnContextClassRef at
 * PasswordProtectedTransport and report the MFA in this attribute instead,
 * with `multipleauthn` among its values. Read it as a second source.
 */
export const SAML_AUTHN_METHODS_ATTRIBUTE = "http://schemas.microsoft.com/claims/authnmethodsreferences";
const SAML_MULTIPLEAUTHN = "http://schemas.microsoft.com/claims/multipleauthn";

export interface MfaAssurance {
  satisfied: boolean;
  /** Where the verdict came from — for the audit trail, never for a decision. */
  method: "oidc-amr" | "oidc-acr" | "saml-authncontext" | "saml-authnmethods" | "none" | "disabled";
  value?: string;
}

const NONE: MfaAssurance = { satisfied: false, method: "none" };

/**
 * `SSO_ACCEPT_UPSTREAM_MFA=false` makes every federated login step up in
 * ExSIEM regardless of what the IdP asserted. Default true: an IdP that
 * states it performed MFA is believed — its statement is inside the signed
 * id_token or assertion, so it is as trustworthy as the identity itself.
 */
export function upstreamMfaAccepted(env: NodeJS.ProcessEnv = process.env): boolean {
  return String(env.SSO_ACCEPT_UPSTREAM_MFA ?? "true").trim().toLowerCase() !== "false";
}

const asList = (v: unknown): string[] => {
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === "string").map((s) => s.trim()).filter(Boolean);
  if (typeof v === "string") return v.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  return [];
};

/** Pure classifier over signature-verified OIDC id_token claims. */
export function classifyOidcClaims(claims: any): MfaAssurance {
  if (!claims || typeof claims !== "object") return NONE;
  const amr = asList(claims.amr);
  const hit = amr.find((m) => OIDC_AMR_MFA_VALUES.has(m.toLowerCase()));
  if (hit) return { satisfied: true, method: "oidc-amr", value: hit };
  const acr = typeof claims.acr === "string" ? claims.acr.trim() : "";
  if (acr && OIDC_ACR_MFA_VALUES.has(acr)) return { satisfied: true, method: "oidc-acr", value: acr };
  return NONE;
}

/**
 * Every AuthnContextClassRef in the assertion, from node-saml's own parse
 * (xml2js, explicitArray + explicitCharkey: text sits under `_`) with the raw
 * assertion XML as the fallback — the same two-source shape samlAuth.ts uses
 * for the assertion id, and for the same reason: the parsed shape is a detail
 * of the library's XML parser.
 */
export function samlAuthnContextClassRefs(profile: any): string[] {
  const out = new Set<string>();
  const text = (n: any): string | undefined => {
    if (typeof n === "string") return n.trim() || undefined;
    if (n && typeof n === "object") {
      const t = n._ ?? n["#text"];
      if (typeof t === "string" && t.trim()) return t.trim();
    }
    return undefined;
  };
  const walkStatement = (st: any) => {
    const ctxs = Array.isArray(st?.AuthnContext) ? st.AuthnContext : st?.AuthnContext ? [st.AuthnContext] : [];
    for (const ctx of ctxs) {
      const refs = Array.isArray(ctx?.AuthnContextClassRef) ? ctx.AuthnContextClassRef : ctx?.AuthnContextClassRef ? [ctx.AuthnContextClassRef] : [];
      for (const r of refs) { const v = text(r); if (v) out.add(v); }
    }
  };
  try {
    const a = profile?.getAssertion?.();
    const assertion = a?.Assertion ?? a;
    const statements = Array.isArray(assertion?.AuthnStatement) ? assertion.AuthnStatement : assertion?.AuthnStatement ? [assertion.AuthnStatement] : [];
    for (const st of statements) walkStatement(st);
  } catch { /* fall through to the XML */ }
  if (out.size === 0) {
    try {
      const xml = profile?.getAssertionXml?.() ?? profile?.getSamlResponseXml?.();
      if (typeof xml === "string" && xml) {
        const doc = new XMLParser({
          ignoreAttributes: false, attributeNamePrefix: "@_", removeNSPrefix: true,
          allowBooleanAttributes: true, ignoreDeclaration: true, ignorePiTags: true,
        }).parse(xml);
        const node = doc?.Response?.Assertion ?? doc?.Assertion;
        for (const assertion of Array.isArray(node) ? node : node ? [node] : []) {
          const statements = Array.isArray(assertion?.AuthnStatement) ? assertion.AuthnStatement : assertion?.AuthnStatement ? [assertion.AuthnStatement] : [];
          for (const st of statements) walkStatement(st);
        }
      }
    } catch { /* no XML, no verdict */ }
  }
  return [...out];
}

/** Pure classifier over a node-saml profile (signature already verified by the strategy). */
export function classifySamlProfile(profile: any): MfaAssurance {
  if (!profile || typeof profile !== "object") return NONE;
  const ref = samlAuthnContextClassRefs(profile).find((r) => SAML_AUTHN_CONTEXT_MFA_CLASSES.has(r));
  if (ref) return { satisfied: true, method: "saml-authncontext", value: ref };
  const methods = asList(profile[SAML_AUTHN_METHODS_ATTRIBUTE] ?? profile.attributes?.[SAML_AUTHN_METHODS_ATTRIBUTE]);
  if (methods.includes(SAML_MULTIPLEAUTHN)) return { satisfied: true, method: "saml-authnmethods", value: SAML_MULTIPLEAUTHN };
  return NONE;
}

/** What an OIDC verify attaches to the principal. Honours SSO_ACCEPT_UPSTREAM_MFA. */
export function assuranceForOidcClaims(claims: any, env: NodeJS.ProcessEnv = process.env): MfaAssurance {
  if (!upstreamMfaAccepted(env)) return { satisfied: false, method: "disabled" };
  return classifyOidcClaims(claims);
}

/** What a SAML verify attaches to the principal. Honours SSO_ACCEPT_UPSTREAM_MFA. */
export function assuranceForSamlProfile(profile: any, env: NodeJS.ProcessEnv = process.env): MfaAssurance {
  if (!upstreamMfaAccepted(env)) return { satisfied: false, method: "disabled" };
  return classifySamlProfile(profile);
}

// ── Tenant policy at login time ───────────────────────────────────────────────

/**
 * The tenant's MFA policy has THREE states, not two (audit 2.1339.0 M-01).
 *
 * The read used to catch every exception and answer `false`, with the reasoning
 * that a missing row answers false too. But a missing row and an unreadable
 * table are different facts: the first says "this tenant does not require MFA",
 * the second says "I could not tell". Collapsing the second into the first is a
 * fail-OPEN, and it is reachable exactly where it hurts — a partial datastore
 * failure (a dropped `tenants` table, a revoked SELECT grant, a pool that
 * answers the session/user reads and times out on this one) in which identity
 * resolution still succeeds. A password-only federated session then received
 * ordinary access in an MFA-required tenant, because the centralized gate can
 * only see the `false` it was handed.
 *
 * So the lookup names what it knows, and `requireTenantMfaPolicy` below is what
 * every login path calls: it refuses to mint a session on `unavailable` rather
 * than guessing. The gate keeps its single predicate — this widens its
 * vocabulary, it does not fork it (the 2.1319.0 H-01 contract).
 *
 * Lazy import keeps this module free of the database at load time, so the
 * classifiers above can be exercised without one.
 */
export type TenantMfaPolicy = "required" | "not-required" | "unavailable";

/**
 * Thrown by `requireTenantMfaPolicy` when the policy could not be read. Every
 * federated callback turns this into a RETRYABLE refusal (503 + Retry-After)
 * BEFORE a session exists — the sign-in fails and can be repeated, which is the
 * honest answer to "the store that holds your security policy is down".
 */
export class MfaPolicyUnavailableError extends Error {
  readonly code = "mfa_policy_unavailable";
  readonly status = 503 as const;
  readonly retryable = true as const;
  readonly retryAfterSeconds = 5 as const;
  readonly tenantId: string | null;
  constructor(tenantId: string | null | undefined, cause?: unknown) {
    super(
      `Tenant MFA policy is unavailable for ${tenantId ?? "(no tenant)"}; refusing to issue a session ` +
      `rather than assuming MFA is not required${cause ? ` (${(cause as any)?.message ?? String(cause)})` : ""}`,
    );
    this.name = "MfaPolicyUnavailableError";
    this.tenantId = tenantId ?? null;
  }
}

/**
 * The one retryable refusal every federated callback answers with. Written here
 * so the four of them (env OIDC, env SAML, stored OIDC, stored SAML) cannot
 * drift into four different explanations of the same condition. Returns true
 * when it answered, so a caller reads as
 * `if (refuseIfMfaPolicyUnavailable(err, res)) return;`.
 */
export function refuseIfMfaPolicyUnavailable(err: unknown, res: any): boolean {
  if (!isMfaPolicyUnavailable(err)) return false;
  res.set("Retry-After", String(new MfaPolicyUnavailableError(null).retryAfterSeconds));
  res.status(503).json({
    message: "Sign-in is temporarily unavailable: this tenant's multi-factor policy could not be read, and ExSIEM will not issue a session without it. Try again shortly.",
    code: "mfa_policy_unavailable",
    retryable: true,
  });
  return true;
}

/** True for the error above, however it was re-wrapped on the way out of passport. */
export function isMfaPolicyUnavailable(e: unknown): boolean {
  if (!e) return false;
  if (e instanceof MfaPolicyUnavailableError) return true;
  return (e as any)?.code === "mfa_policy_unavailable";
}

/**
 * Read the tenant's `mfaRequired` flag and say which of the three answers it is.
 * A missing row is `not-required` (the tenant genuinely declares nothing); any
 * read failure is `unavailable`.
 */
export async function lookupTenantMfaPolicy(tenantId: string | null | undefined): Promise<TenantMfaPolicy> {
  if (!tenantId) return "not-required";
  try {
    const [{ db }, { tenants }, { eq }] = await Promise.all([import("./db"), import("@shared/schema"), import("drizzle-orm")]);
    const [row] = await db.select({ mfaRequired: tenants.mfaRequired }).from(tenants).where(eq(tenants.id, tenantId)).limit(1);
    return (row as any)?.mfaRequired === true ? "required" : "not-required";
  } catch (e: any) {
    log.warn(`tenant MFA policy lookup failed for ${tenantId}: ${e?.message ?? String(e)} — refusing the login (fail closed)`);
    return "unavailable";
  }
}

/**
 * The boolean every federated login path stamps on its session/principal — or a
 * throw. There is deliberately NO overload that returns `false` on an
 * unavailable policy: a caller cannot fail open by forgetting a branch.
 */
export async function requireTenantMfaPolicy(tenantId: string | null | undefined): Promise<boolean> {
  const policy = await lookupTenantMfaPolicy(tenantId);
  if (policy === "unavailable") throw new MfaPolicyUnavailableError(tenantId);
  return policy === "required";
}

// ── The predicate ─────────────────────────────────────────────────────────────

/**
 * Paths a session that has NOT yet satisfied the policy may still reach:
 * everything needed to satisfy it (mfa-* covers setup, verify and step-up),
 * the way out (logout), and the identity read the client boots from.
 */
export const MFA_EXEMPT_PATH_PREFIXES: readonly string[] = [
  "/api/auth/mfa-",
  "/api/auth/logout",
  "/api/auth/user",
];

/**
 * Exempt for READS only. The client renders the policy state — and the
 * "set up your own factor first" guidance — from GET /api/admin/mfa-policy,
 * so a gated admin must still be able to read it. The POST is a write that
 * can turn the policy OFF for every user in the tenant; letting a session
 * that has not satisfied the policy do that would hand a phished password
 * the one switch the policy exists to put behind a second factor. The
 * lockout the old whole-path carve-out guarded against (an admin enabling
 * org-wide MFA before enrolling) is refused by the route itself, and the
 * exempt mfa-* paths are the self-service way through.
 */
export const MFA_EXEMPT_READ_PATH_PREFIXES: readonly string[] = [
  "/api/admin/mfa-policy",
];

/** `method` defaults to a write: a caller that does not say is not exempted on the read-only list. */
export function isMfaExemptPath(fullPath: string, method: string = "POST"): boolean {
  if (MFA_EXEMPT_PATH_PREFIXES.some((p) => fullPath.startsWith(p))) return true;
  const m = String(method ?? "").toUpperCase();
  return (m === "GET" || m === "HEAD") && MFA_EXEMPT_READ_PATH_PREFIXES.some((p) => fullPath.startsWith(p));
}

/** The principal passport serialised into this session, if any. */
function federatedPrincipal(req: any): any | undefined {
  if (req?.session?.nativeUserId) return undefined; // a native session's req.user is built per request, not serialised
  return req?.user ?? req?.session?.passport?.user;
}

/**
 * Does the tenant policy apply to this session? Session flag first, then the
 * federated principal's login-time copy.
 *
 * The third state is handled here too, and it resolves to REQUIRED. No login
 * path stamps `tenantMfaPolicy: "unavailable"` today — `requireTenantMfaPolicy`
 * refuses the callback before a session exists — but the gate is the last place
 * the question is asked, and "I could not tell" must never read as "no" on
 * either side of that refusal (audit M-01).
 */
export function tenantMfaRequiredFor(req: any): boolean {
  const s = req?.session ?? {};
  if (s.tenantMfaPolicy === "unavailable") return true;
  if (typeof s.tenantMfaRequired === "boolean") return s.tenantMfaRequired;
  const principal = federatedPrincipal(req);
  if (principal?.tenantMfaPolicy === "unavailable") return true;
  return principal?.tenantMfaRequired === true;
}

/** Has THIS session proven a second factor (see the module comment for the three clauses)? */
export function sessionMfaSatisfied(req: any, dbUser: any): boolean {
  const s = req?.session ?? {};
  if (s.mfaVerified === true) return true;
  if (s.nativeUserId && s.loginMethod === undefined && dbUser?.mfaEnabled === true) return true;
  const principal = federatedPrincipal(req);
  if (principal?.mfaAssurance?.satisfied === true) return true;
  return false;
}

export type MfaGateVerdict =
  | { mfaStepUpRequired: true; message: string }
  | { mfaSetupRequired: true; message: string };

/**
 * `null` when the request may proceed; otherwise the 403 body. Both branches
 * of isAuthenticated call this and nothing else decides MFA.
 *
 * An enrolled user is asked to STEP UP (present a code for the authenticator
 * they already have); an unenrolled one is sent to SETUP. The client routes on
 * the flag, so the two shapes are distinct on purpose.
 */
export function evaluateMfaGate(req: any, dbUser: any): MfaGateVerdict | null {
  if (!tenantMfaRequiredFor(req)) return null;
  const fullPath = String(req?.baseUrl ?? "") + String(req?.path ?? "");
  if (isMfaExemptPath(fullPath, req?.method)) return null;
  if (sessionMfaSatisfied(req, dbUser)) return null;
  if (dbUser?.mfaEnabled === true) {
    return {
      mfaStepUpRequired: true,
      message: "Two-factor authentication is required by your organization. Enter a code from your authenticator to continue.",
    };
  }
  return {
    mfaSetupRequired: true,
    message: "Two-factor authentication is required by your organization. Please set up 2FA to continue.",
  };
}
