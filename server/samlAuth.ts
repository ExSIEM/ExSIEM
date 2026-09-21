// SAML 2.0 Service Provider configuration
// Allows ExSIEM to authenticate users via enterprise IdPs (Okta, Azure AD, ADFS, Google Workspace)

import { Strategy as SamlStrategy } from "@node-saml/passport-saml";
import passport from "passport";
import { db } from "./db";
import { users } from "@shared/schema";
import { eq } from "drizzle-orm";
import { randomUUID, createHash } from "crypto";
import { XMLParser } from "fast-xml-parser";
import { createChildLogger } from "./logger";
import { claimOnce } from "./authReplayGuard";
import { assuranceForSamlProfile, requireTenantMfaPolicy } from "./sessionAssurance";
import { isEmailDomainAllowed, resolveProvisionedRole, samlClaim, ssoCallbackUrl, type SsoConfig } from "./ssoConfig";
import {
  ENV_SAML_LINK_CONFIG_ID, bindableSubject, findLinkedUserId, recordSsoLink,
  linkedLoginRefusal, emailAutoLinkRefusal,
} from "./ssoIdentityLinks";
import { DEFAULT_TENANT_ID } from "@shared/schema";

const log = createChildLogger("saml");

// Read SAML config from environment
const SAML_ENABLED = process.env.SAML_ENABLED === "true";
const SAML_ENTRY_POINT = process.env.SAML_ENTRY_POINT || "";       // IdP SSO URL
const SAML_ISSUER = process.env.SAML_ISSUER || "exsiem-sp";        // Our entity ID
const SAML_CALLBACK_URL = process.env.SAML_CALLBACK_URL || "/api/auth/saml/callback";
const SAML_CERT = process.env.SAML_CERT || "";                     // IdP signing cert (PEM)
const SAML_PRIVATE_KEY = process.env.SAML_PRIVATE_KEY || "";       // SP private key (optional, for signing)
const SAML_EMAIL_CLAIM = process.env.SAML_EMAIL_CLAIM || "email";
const SAML_FIRSTNAME_CLAIM = process.env.SAML_FIRSTNAME_CLAIM || "firstName";
const SAML_LASTNAME_CLAIM = process.env.SAML_LASTNAME_CLAIM || "lastName";
const SAML_ROLE_CLAIM = process.env.SAML_ROLE_CLAIM || "role";
const SAML_DEFAULT_TENANT_ID = process.env.SAML_DEFAULT_TENANT_ID || "";

export function isSamlEnabled(): boolean { return SAML_ENABLED && !!SAML_ENTRY_POINT && !!SAML_CERT; }

// Single-use guard for SAML assertions. validateInResponseTo:"ifPresent" binds a
// SP-initiated Response to its outstanding AuthnRequest, but an IdP-initiated
// (unsolicited) Response carries no InResponseTo and so bypasses node-saml's
// request cache — a validly-signed assertion captured from a proxy/TLS-terminator
// log can then be POSTed to the ACS repeatedly within its NotOnOrAfter window. We
// track each assertion ID once (per process; consistent with node-saml's own
// in-memory InResponseTo cache) so a replayed assertion is rejected regardless of
// whether it is solicited. TTL comfortably exceeds a typical 2-5 min assertion
// validity plus clock skew.
const ASSERTION_REPLAY_TTL_MS = 10 * 60 * 1000;
/**
 * True when this assertion ID has already been consumed inside its replay window.
 *
 * Backed by the shared store (authReplayGuard) rather than a per-process Map: ExSIEM runs
 * multi-worker/multi-node, so an assertion captured from a proxy/browser log could be
 * POSTed to a DIFFERENT worker and hit a cold cache — the single-use guarantee held per
 * process, not per fleet, which is precisely what an assertion replay defeats. The claim
 * is atomic, so concurrent POSTs of the same assertion cannot both win.
 */
export async function samlAssertionIsReplay(id: string): Promise<boolean> {
  const first = await claimOnce(`saml:${id}`, ASSERTION_REPLAY_TTL_MS);
  return !first;
}

/**
 * The `ID` of the signed Assertion — the value the single-use guard claims.
 *
 * Two sources, in order, because neither alone is reliable: `getAssertion()`
 * hands back node-saml's own parse, whose attribute shape is a detail of the
 * XML parser it happens to use (`$.ID` under xml2js, `@_ID` elsewhere, and a
 * plain `ID` if a future version flattens it); and it is absent entirely on
 * some paths. The raw Response XML is always there when the signature
 * validated, and it is the same source the Destination check above already
 * reads, so the fallback parses it the same way.
 *
 * Returning `undefined` here silently disables replay protection for that
 * login — an IdP-initiated assertion carries no InResponseTo, so nothing else
 * would catch the repeat — which is why this reads both and why the gate
 * presents the same assertion twice rather than trusting the shape.
 */
function extractAssertionId(profile: any): string | undefined {
  try {
    const a = profile?.getAssertion?.();
    const direct = a?.$?.ID ?? a?.["@_ID"] ?? a?.ID
      ?? a?.Assertion?.$?.ID ?? a?.Assertion?.["@_ID"] ?? a?.Assertion?.ID;
    if (typeof direct === "string" && direct.trim()) return direct.trim();
  } catch { /* fall through to the raw XML */ }
  try {
    const xml = profile?.getSamlResponseXml?.();
    if (typeof xml !== "string" || !xml) return undefined;
    const doc = new XMLParser({
      ignoreAttributes: false, attributeNamePrefix: "@_", removeNSPrefix: true,
      allowBooleanAttributes: true, ignoreDeclaration: true, ignorePiTags: true,
    }).parse(xml);
    const node = doc?.Response?.Assertion ?? doc?.Assertion;
    const one = Array.isArray(node) ? node[0] : node;
    const id = one?.["@_ID"];
    return typeof id === "string" && id.trim() ? id.trim() : undefined;
  } catch { return undefined; }
}

/**
 * The `Destination` attribute of the SAML Response root, or null when absent.
 * `undefined` means the raw Response XML was not available on the profile.
 */
function extractResponseDestination(profile: any): string | null | undefined {
  let xml: unknown;
  try { xml = profile?.getSamlResponseXml?.(); } catch { return undefined; }
  if (typeof xml !== "string" || !xml) return undefined;
  try {
    const doc = new XMLParser({
      ignoreAttributes: false, attributeNamePrefix: "@_", removeNSPrefix: true,
      allowBooleanAttributes: true, ignoreDeclaration: true, ignorePiTags: true,
    }).parse(xml);
    const dest = doc?.Response?.["@_Destination"];
    return typeof dest === "string" && dest.trim() ? dest.trim() : null;
  } catch { return null; }
}

function urlKey(raw: string): { origin: string; path: string } | null {
  try {
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
      const u = new URL(raw);
      return { origin: u.origin.toLowerCase(), path: u.pathname.replace(/\/+$/, "") };
    }
    return { origin: "", path: raw.split(/[?#]/)[0].replace(/\/+$/, "") };
  } catch { return null; }
}

/**
 * Config-scoped verification for a STORED (per-tenant) config: the Response
 * must say it was sent to THIS config's ACS.
 *
 * node-saml checks the signature (this config's IdP certificate), the Audience
 * (this config's SP entity id) and InResponseTo (this strategy's own request
 * cache). None of those three separates two tenants that federate to the SAME
 * IdP with the SAME entity id — an MSSP's shared directory, say — and an
 * IdP-initiated assertion has no InResponseTo at all. The one field that names
 * WHICH configuration an assertion was minted for is the Destination the IdP
 * wrote into the signed Response, and SAML requires a signed Response to carry
 * it (Core 3.2.1: "the recipient MUST verify that the value matches the
 * location at which the message has been received"). We require signed
 * Responses, so we require the Destination — and it must be this config's
 * per-config callback: exact origin+path when the deployment's public origin
 * is known, path only when it is not.
 *
 * Returns the refusal reason, or null when the Response is scoped to `cfg`.
 */
export function samlDestinationMismatch(profile: any, cfg: SsoConfig): string | null {
  const dest = extractResponseDestination(profile);
  if (dest === undefined) return "SAML Response XML unavailable for Destination verification";
  if (dest === null) return "SAML Response carries no Destination attribute; a signed Response must state the ACS URL it was sent to";
  const expected = urlKey(ssoCallbackUrl(cfg));
  const got = urlKey(dest);
  if (!expected || !got) return "SAML Response Destination is not a valid URL";
  if (got.path !== expected.path) return "SAML Response Destination does not match this configuration's callback URL";
  if (expected.origin && got.origin !== expected.origin) return "SAML Response Destination does not match this configuration's callback URL";
  return null;
}

/** Fetch one user row by id (full row — the SAML callbacks select full rows). */
async function loadUserRow(userId: string): Promise<any | undefined> {
  return (await db.select().from(users).where(eq(users.id, userId)).limit(1))[0];
}

/**
 * Register a SAML passport strategy.
 *
 * Called with no arguments this is exactly the historical behaviour: the
 * process-wide `SAML_*` env config registered under the passport name "saml".
 * That path is unchanged, so an existing deployment behaves identically.
 *
 * Called WITH `opts` it registers a PER-TENANT strategy (name `saml:<tenantId>`)
 * from a DB-backed config, which is what lets one deployment serve several
 * customers' IdPs. The verify callback below — assertion-replay rejection, the
 * refusal to auto-link a SAML identity onto a pre-existing password account, the
 * deactivated-account check — is deliberately SHARED rather than duplicated:
 * that logic IS the security of this login path, and a second copy is a second
 * thing to forget to patch. Only the transport options and email claim vary.
 */
export function registerSamlStrategy(opts?: {
  /** passport strategy name; defaults to "saml" (the env-config strategy). */
  name?: string;
  /** Per-tenant strategy options (from ssoConfig.toSamlStrategyOptions). */
  config?: Record<string, unknown>;
  /** Assertion attribute holding the email; defaults to SAML_EMAIL_CLAIM. */
  emailClaim?: string;
  /**
   * The tenant's SSO config row, when this is a DB-backed per-tenant strategy.
   * Carries the provisioning POLICY the admin configured: tenant id, the
   * email-domain allowlist, jitProvisioning, defaultRole/groupToRoleMap. The
   * env strategy passes nothing and keeps its historical behavior. Without
   * this, per-tenant SAML JIT-provisioned every user into
   * SAML_DEFAULT_TENANT_ID (or tenantId NULL) regardless of WHICH tenant's IdP
   * authenticated them, and the allowedEmailDomains control validateSsoConfig
   * requires was silently ignored at login time.
   */
  provisioning?: SsoConfig;
}) {
  const strategyName = opts?.name ?? "saml";
  const emailClaim = opts?.emailClaim || SAML_EMAIL_CLAIM;
  const provisioning = opts?.provisioning;
  // The env guard applies ONLY to the env strategy. A tenant strategy is
  // validated by ssoConfig before it reaches here, and gating it on SAML_ENABLED
  // would make per-tenant SSO silently require the global env switch as well.
  if (!opts?.config && !isSamlEnabled()) { log.info("SAML not configured — skipping"); return; }

  const strategy = new SamlStrategy(
    {
      entryPoint: SAML_ENTRY_POINT,
      issuer: SAML_ISSUER,
      callbackUrl: SAML_CALLBACK_URL,
      idpCert: SAML_CERT,
      ...(SAML_PRIVATE_KEY ? { privateKey: SAML_PRIVATE_KEY } : {}),
      wantAssertionsSigned: true,
      acceptedClockSkewMs: 5000,
      // Bind each SAML Response to an outstanding AuthnRequest when it carries an
      // InResponseTo, so a captured (but validly-signed) SP-initiated assertion
      // can't be replayed within its validity window. "ifPresent" keeps
      // IdP-initiated (unsolicited) logins working, which have no InResponseTo.
      validateInResponseTo: "ifPresent" as any,
      // Spread LAST so a tenant config overrides every env default above.
      ...(opts?.config ?? {}),
    },
    async (profile: any, done: any) => {
      try {
        // Config-scoped verification for a stored config: the Response must
        // have been sent to THIS config's callback. Checked BEFORE the replay
        // claim so a refused cross-config presentation does not burn the
        // assertion id for its rightful callback.
        if (provisioning) {
          const scoped = samlDestinationMismatch(profile, provisioning);
          if (scoped) {
            log.warn("SAML login refused: assertion is not scoped to this configuration", { reason: scoped, configId: provisioning.id });
            return done(new Error(scoped));
          }
        }

        // Reject a replayed assertion (covers the IdP-initiated/unsolicited path
        // that carries no InResponseTo and so bypasses node-saml's request cache).
        const assertionId = extractAssertionId(profile);
        if (assertionId && await samlAssertionIsReplay(assertionId)) {
          log.warn("SAML assertion replay rejected", { assertionId });
          return done(new Error("SAML assertion already used"));
        }

        const email = profile[emailClaim] || profile.email || profile.nameID;
        if (!email) return done(new Error("No email in SAML assertion"));

        // Identity binding (review D-06): once a (config, NameID) link exists
        // the login binds BY SUBJECT and the asserted e-mail is not consulted.
        const linkConfigId = provisioning ? provisioning.id : ENV_SAML_LINK_CONFIG_ID;
        const subject = bindableSubject(profile.nameID, profile.nameIDFormat);
        let linkedUserId: string | null = null;
        if (subject) {
          linkedUserId = await findLinkedUserId(linkConfigId, subject);
          if (linkedUserId) {
            const linked = await loadUserRow(linkedUserId);
            const refusal = linkedLoginRefusal(provisioning ?? null, linked);
            if (refusal) {
              log.warn("SAML login refused for a linked identity", { reason: refusal, configId: linkConfigId });
              return done(new Error(refusal));
            }
          }
        }

        // Per-tenant policy gate (DB-backed strategies only; the env strategy
        // keeps its historical behavior). Applied to EVERY login, not just JIT:
        // an admin shrinking the allowlist expects it to take effect for
        // existing SSO users too. isEmailDomainAllowed fails closed for a
        // JIT-enabled config with an empty list.
        if (provisioning && !isEmailDomainAllowed(provisioning, email)) {
          log.warn("SAML login refused: email domain not in the tenant's allowlist", { email, tenantId: provisioning.tenantId });
          return done(new Error("Email domain is not permitted for this organization's SSO"));
        }

        // Upsert user
        const existing = linkedUserId ? [] : await db.select().from(users).where(eq(users.email, email)).limit(1);
        let userId: string;
        if (linkedUserId) {
          userId = linkedUserId;
        } else if (existing.length > 0) {
          // Refuse to auto-link a SAML login onto a pre-existing PASSWORD-based
          // local account matched only by the IdP's (possibly user-editable)
          // email attribute. Doing so would let anyone who can set that email at
          // the IdP log in AS a native admin/superadmin — bypassing the password
          // check, account-lockout, the user's TOTP MFA, and the tenant-wide MFA
          // requirement (none of which the passport SAML branch enforces). Only
          // SSO-managed accounts (no passwordHash) may be linked by email alone.
          if (existing[0].passwordHash) {
            log.warn("SAML login refused: email matches an existing password-based local account", { email });
            return done(new Error("This email belongs to a password-based account; SSO auto-link is not permitted"));
          }
          // Tenant isolation: a per-tenant strategy must not log a user into an
          // account owned by a DIFFERENT tenant just because the email matches.
          // Tenant B's IdP asserting an email that exists under tenant A would
          // otherwise mint a session on tenant A's account.
          if (provisioning?.tenantId && (existing[0] as any).tenantId
              && (existing[0] as any).tenantId !== provisioning.tenantId) {
            log.warn("SAML login refused: account belongs to a different tenant", { email, accountTenant: (existing[0] as any).tenantId, idpTenant: provisioning.tenantId });
            return done(new Error("This account is not part of this organization"));
          }
          // First-login e-mail auto-link policy (review D-06): never a
          // superadmin; for a stored config also never above the role the
          // config could have provisioned itself, never outside its tenant,
          // and only when the config permits e-mail auto-link at all.
          const autoLinkRefusal = emailAutoLinkRefusal(provisioning ?? null, existing[0] as any);
          if (autoLinkRefusal) {
            log.warn("SAML login refused: e-mail auto-link policy", { reason: autoLinkRefusal, configId: linkConfigId });
            return done(new Error(autoLinkRefusal));
          }
          userId = existing[0].id;
        } else {
          // The IdP-asserted role claim is never trusted to grant a role above
          // the analyst baseline — JIT-provisioned users always start as analyst.
          // content_developer carries detection-content WRITE access (rbac.ts:
          // create/edit correlation rules, playbooks, MITRE mappings, IOC feeds),
          // so accepting it here let the role claim ELEVATE a brand-new user past
          // the documented baseline — the same class of user-influenceable IdP
          // attribute the OIDC path explicitly refuses to trust for elevation.
          // Only the analyst baseline is provisioned; promote further (content_
          // developer/admin) via the in-app admin UI after first login.
          // Per-tenant (DB-backed) strategies provision under the ADMIN-SAVED
          // policy: jitProvisioning gate, the resolved tenant, and
          // resolveProvisionedRole (an explicit group→role mapping the ExSIEM
          // admin configured may reach admin; the raw claim/default is clamped
          // to the low-privilege JIT set — superadmin is unreachable either
          // way). The env strategy keeps the hardened analyst-only baseline.
          let role: string;
          let tenantId: string | undefined;
          if (provisioning) {
            if (!provisioning.jitProvisioning) {
              log.warn("SAML login refused: unknown user and JIT provisioning is disabled for this tenant", { email, tenantId: provisioning.tenantId });
              return done(new Error("No account exists for this email and self-provisioning is disabled"));
            }
            role = resolveProvisionedRole(provisioning, profile[samlClaim(provisioning, "groups")]);
            tenantId = provisioning.tenantId ?? undefined;
          } else {
            const samlRole = profile[SAML_ROLE_CLAIM] || "analyst";
            const SAFE_ROLES = new Set(["analyst"]);
            role = SAFE_ROLES.has(samlRole) ? samlRole : "analyst";
            tenantId = SAML_DEFAULT_TENANT_ID || undefined;
          }
          const id = randomUUID();
          await db.insert(users).values({
            id,
            email,
            firstName: profile[SAML_FIRSTNAME_CLAIM] || email.split("@")[0],
            lastName: profile[SAML_LASTNAME_CLAIM] || "",
            role: role as any,
            ...(tenantId ? { tenantId } : {}),
          } as any);
          userId = id;
        }
        const row = (await db.select().from(users).where(eq(users.id, userId)).limit(1))[0];
        if (!row) return done(new Error("SAML user not found after upsert"));
        // Refuse a deactivated account at the handshake (the native and OIDC paths
        // reject isActive===false too). isAuthenticated re-checks per request, but
        // completing the login mints a cookie and a misleading login_success — fail
        // closed here instead.
        if ((row as any).isActive === false) {
          log.warn("SAML login refused: account is deactivated", { email });
          return done(null, false);
        }
        // Persist the (config, NameID) → user binding so the NEXT login binds by
        // subject. A subject already bound to a different account is never
        // re-pointed — that login is refused instead.
        if (subject && !linkedUserId) {
          const bound = await recordSsoLink({
            configId: linkConfigId,
            tenantId: provisioning?.tenantId || (row as any).tenantId || DEFAULT_TENANT_ID,
            protocol: "saml",
            subject,
            userId: row.id,
          });
          if (!bound) return done(new Error("This SSO identity is already linked to a different account"));
        }
        // Shape the SAML principal like the OIDC one so the passport branch of
        // isAuthenticated() actually works. That branch REQUIRES `expires_at` (session
        // validity) and reads `claims.sub` for the per-request DB re-read of role/tenant.
        // A raw DB row has NEITHER, so every SAML request 401'd — SAML SSO was broken
        // end-to-end. role/tenant are re-read from the DB each request (fail-closed), so
        // we only need the session envelope here. SAML has no refresh token, so on expiry
        // the user simply re-SSOs (the no-refresh path in isAuthenticated 401s cleanly).
        // TTL is env-tunable (SAML_SESSION_SECONDS), default 8h, floor 5m.
        const ttlSec = Math.max(300, Number(process.env.SAML_SESSION_SECONDS) || 8 * 3600);
        // MFA assurance, from the SIGNED assertion's AuthnContextClassRef (or
        // the ADFS/Entra authnmethodsreferences attribute): the IdP's statement
        // that a second factor was used is trusted exactly as far as the
        // identity it signed. PasswordProtectedTransport is not satisfied and
        // the session is stepped up in ExSIEM (audit H-01). The tenant policy
        // rides on the principal too, because the env callback in routes.ts
        // never stamped it on the session and the requirement never applied
        // to an env-configured SAML login; completeSsoLogin stamps it for a
        // stored config as before.
        const mfaAssurance = assuranceForSamlProfile(profile);
        // THROWS MfaPolicyUnavailableError when the policy could not be read
        // (audit M-01): `done(err)` below refuses the assertion and the
        // callback route answers 503 + Retry-After. A policy we cannot read is
        // never silently "not required".
        const tenantMfaRequired = await requireTenantMfaPolicy((row as any).tenantId || provisioning?.tenantId || DEFAULT_TENANT_ID);
        // The principal is serialized VERBATIM into the sessions table
        // (passport.serializeUser is the identity function). Role/tenant are
        // re-read per request anyway, so the session needs the envelope only —
        // never the password hash, MFA secret ciphertext or backup-code hashes.
        const { passwordHash: _ph, mfaSecret: _ms, backupCodes: _bc, ...principal } = row as any;
        done(null, {
          ...principal,
          claims: { sub: row.id, email: row.email },
          expires_at: Math.floor(Date.now() / 1000) + ttlSec,
          mfaAssurance,
          tenantMfaRequired,
        });
      } catch (err) {
        done(err);
      }
    },
    // Second passport-saml verify callback (the Single-Logout / SLO verify in current
    // library versions). The authoritative login-link guard lives in the FIRST callback
    // above — do not "fix" login-security here. This mirror keeps the same passwordHash
    // refusal so no code path can ever auto-link SSO onto a local password account.
    async (profile: any, done: any) => {
      try {
        if (provisioning) {
          const scoped = samlDestinationMismatch(profile, provisioning);
          if (scoped) {
            log.warn("IdP-initiated SAML login refused: assertion is not scoped to this configuration", { reason: scoped, configId: provisioning.id });
            return done(new Error(scoped));
          }
        }
        const assertionId = extractAssertionId(profile);
        if (assertionId && await samlAssertionIsReplay(assertionId)) {
          log.warn("SAML assertion replay rejected (idp-initiated path)", { assertionId });
          return done(new Error("SAML assertion already used"));
        }
        const email = profile[emailClaim] || profile.email || profile.nameID;
        if (!email) return done(new Error("No email in SAML assertion"));
        // Same per-tenant policy gates as the SP-initiated path: the domain
        // allowlist and the cross-tenant refusal apply to IdP-initiated logins
        // too, or this callback is a bypass of both.
        if (provisioning && !isEmailDomainAllowed(provisioning, email)) {
          log.warn("IdP-initiated SAML login refused: email domain not in the tenant's allowlist", { email, tenantId: provisioning.tenantId });
          return done(new Error("Email domain is not permitted for this organization's SSO"));
        }
        // Subject binding first, exactly as the SP-initiated path.
        const linkConfigId = provisioning ? provisioning.id : ENV_SAML_LINK_CONFIG_ID;
        const subject = bindableSubject(profile.nameID, profile.nameIDFormat);
        const linkedUserId = subject ? await findLinkedUserId(linkConfigId, subject) : null;
        if (linkedUserId) {
          const linked = await loadUserRow(linkedUserId);
          const refusal = linkedLoginRefusal(provisioning ?? null, linked);
          if (refusal) return done(new Error(refusal));
          if ((linked as any).isActive === false) {
            log.warn("IdP-initiated SAML login refused: linked account is deactivated", { configId: linkConfigId });
            return done(null, false);
          }
          return done(null, linked);
        }
        const existing = await db.select().from(users).where(eq(users.email, email)).limit(1);
        if (existing.length > 0) {
          // Same guard as the SP-initiated path: never bind an IdP-initiated
          // SAML login onto an existing password-based local account by email.
          if (existing[0].passwordHash) {
            log.warn("IdP-initiated SAML login refused: email matches a password-based local account", { email });
            return done(new Error("This email belongs to a password-based account; SSO auto-link is not permitted"));
          }
          if (provisioning?.tenantId && (existing[0] as any).tenantId
              && (existing[0] as any).tenantId !== provisioning.tenantId) {
            log.warn("IdP-initiated SAML login refused: account belongs to a different tenant", { email, accountTenant: (existing[0] as any).tenantId, idpTenant: provisioning.tenantId });
            return done(new Error("This account is not part of this organization"));
          }
          const autoLinkRefusal = emailAutoLinkRefusal(provisioning ?? null, existing[0] as any);
          if (autoLinkRefusal) {
            log.warn("IdP-initiated SAML login refused: e-mail auto-link policy", { reason: autoLinkRefusal, configId: linkConfigId });
            return done(new Error(autoLinkRefusal));
          }
          if ((existing[0] as any).isActive === false) {
            log.warn("IdP-initiated SAML login refused: account is deactivated", { email });
            return done(null, false);
          }
          return done(null, existing[0]);
        }
        done(new Error("User not found for IdP-initiated SSO"));
      } catch (err) {
        done(err);
      }
    }
  );

  passport.use(strategyName, strategy);
  // Do not log a TENANT strategy's entry point next to its name — the pair
  // discloses which customer federates with which IdP. The env strategy is
  // deployment-wide and already public in the SP metadata, so it stays as-is.
  if (opts?.config) log.info("SAML strategy registered", { strategy: strategyName });
  else log.info("SAML strategy registered", { entryPoint: SAML_ENTRY_POINT });
}

// ── Per-tenant strategy registry ─────────────────────────────────────────────
//
// passport.use() is a process-wide registry, so a tenant strategy is registered
// once and reused. We fingerprint the config that produced it: when an operator
// edits their IdP the fingerprint changes and the strategy is rebuilt, otherwise
// a changed entryPoint or rotated certificate would keep authenticating against
// the OLD IdP until the process restarted.
const _tenantSamlFingerprints = new Map<string, string>();

/** Stable, non-secret fingerprint of the options that shape a strategy. */
function samlConfigFingerprint(config: Record<string, unknown>): string {
  // Hash rather than store: these options include the SP private key, and the
  // registry would otherwise hold plaintext key material in memory for the life
  // of the process purely to answer "did this change?".
  return createHash("sha256").update(JSON.stringify(
    Object.keys(config).sort().map((k) => [k, config[k]]),
  )).digest("hex");
}

/**
 * passport strategy name for a tenant's SAML config. A STORED config is keyed
 * by its own id (`saml:cfg:<id>`) — the same id that appears in its callback
 * path — so the callback route authenticates against exactly the strategy built
 * from that row and no other tenant's strategy can be selected for it.
 */
export function tenantSamlStrategyName(tenantId: string, configId?: string): string {
  return configId ? `saml:cfg:${configId}` : `saml:${tenantId}`;
}

/**
 * Ensure a passport strategy exists for this tenant's SAML config, rebuilding it
 * if the config changed. Returns the strategy name to authenticate with.
 */
export function ensureTenantSamlStrategy(
  tenantId: string,
  config: Record<string, unknown>,
  emailClaim?: string,
  provisioning?: SsoConfig,
): string {
  const name = tenantSamlStrategyName(tenantId, provisioning?.id);
  // The provisioning POLICY is part of the fingerprint: an admin editing the
  // domain allowlist / default role / jit toggle must rebuild the strategy, or
  // the old policy would keep applying until the process restarts. So are the
  // row's id and updated_at: any saved edit invalidates the cached strategy.
  const fp = samlConfigFingerprint({
    ...config,
    __emailClaim: emailClaim ?? "",
    __policy: provisioning ? [
      provisioning.id,
      provisioning.updatedAt ? provisioning.updatedAt.getTime() : 0,
      provisioning.allowEmailAutoLink,
      provisioning.tenantId ?? "",
      provisioning.jitProvisioning,
      (provisioning.allowedEmailDomains ?? []).slice().sort(),
      provisioning.defaultRole ?? "",
      provisioning.groupToRoleMap ?? {},
      provisioning.attributeMapping ?? {},
    ] : null,
  });
  if (_tenantSamlFingerprints.get(name) === fp) return name;
  registerSamlStrategy({ name, config, emailClaim, provisioning });
  _tenantSamlFingerprints.set(name, fp);
  return name;
}

export function getSamlMetadata(): string {
  if (!isSamlEnabled()) return "SAML not configured";
  // Return SP metadata XML
  return `<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${SAML_ISSUER}">
  <SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true"
      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
        Location="${SAML_CALLBACK_URL}" index="1"/>
  </SPSSODescriptor>
</EntityDescriptor>`;
}

export function getSamlConfig() {
  return {
    enabled: SAML_ENABLED,
    entryPoint: SAML_ENTRY_POINT,
    issuer: SAML_ISSUER,
    callbackUrl: SAML_CALLBACK_URL,
    emailClaim: SAML_EMAIL_CLAIM,
    firstNameClaim: SAML_FIRSTNAME_CLAIM,
    lastNameClaim: SAML_LASTNAME_CLAIM,
    roleClaim: SAML_ROLE_CLAIM,
    hasCert: !!SAML_CERT,
    hasPrivateKey: !!SAML_PRIVATE_KEY,
  };
}
