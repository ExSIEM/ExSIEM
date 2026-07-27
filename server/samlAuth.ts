// SAML 2.0 Service Provider configuration
// Allows ExSIEM to authenticate users via enterprise IdPs (Okta, Azure AD, ADFS, Google Workspace)

import { Strategy as SamlStrategy } from "@node-saml/passport-saml";
import passport from "passport";
import { db } from "./db";
import { users } from "@shared/schema";
import { eq } from "drizzle-orm";
import { randomUUID } from "crypto";
import { createChildLogger } from "./logger";
import { claimOnce } from "./authReplayGuard";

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

function extractAssertionId(profile: any): string | undefined {
  try {
    const a = profile?.getAssertion?.();
    const id = a?.$?.ID ?? a?.ID;
    return typeof id === "string" && id ? id : undefined;
  } catch { return undefined; }
}

export function registerSamlStrategy() {
  if (!isSamlEnabled()) { log.info("SAML not configured — skipping"); return; }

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
    },
    async (profile: any, done: any) => {
      try {
        // Reject a replayed assertion (covers the IdP-initiated/unsolicited path
        // that carries no InResponseTo and so bypasses node-saml's request cache).
        const assertionId = extractAssertionId(profile);
        if (assertionId && await samlAssertionIsReplay(assertionId)) {
          log.warn("SAML assertion replay rejected", { assertionId });
          return done(new Error("SAML assertion already used"));
        }

        const email = profile[SAML_EMAIL_CLAIM] || profile.email || profile.nameID;
        if (!email) return done(new Error("No email in SAML assertion"));

        // Upsert user
        const existing = await db.select().from(users).where(eq(users.email, email)).limit(1);
        let userId: string;
        if (existing.length > 0) {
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
          const samlRole = profile[SAML_ROLE_CLAIM] || "analyst";
          const SAFE_ROLES = new Set(["analyst"]);
          const role = SAFE_ROLES.has(samlRole) ? samlRole : "analyst";
          const id = randomUUID();
          const tenantId = SAML_DEFAULT_TENANT_ID || undefined;
          await db.insert(users).values({
            id,
            email,
            firstName: profile[SAML_FIRSTNAME_CLAIM] || email.split("@")[0],
            lastName: profile[SAML_LASTNAME_CLAIM] || "",
            role: role as "analyst" | "content_developer",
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
        // Shape the SAML principal like the OIDC one so the passport branch of
        // isAuthenticated() actually works. That branch REQUIRES `expires_at` (session
        // validity) and reads `claims.sub` for the per-request DB re-read of role/tenant.
        // A raw DB row has NEITHER, so every SAML request 401'd — SAML SSO was broken
        // end-to-end. role/tenant are re-read from the DB each request (fail-closed), so
        // we only need the session envelope here. SAML has no refresh token, so on expiry
        // the user simply re-SSOs (the no-refresh path in isAuthenticated 401s cleanly).
        // TTL is env-tunable (SAML_SESSION_SECONDS), default 8h, floor 5m.
        const ttlSec = Math.max(300, Number(process.env.SAML_SESSION_SECONDS) || 8 * 3600);
        done(null, {
          ...row,
          claims: { sub: row.id, email: row.email },
          expires_at: Math.floor(Date.now() / 1000) + ttlSec,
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
        const assertionId = extractAssertionId(profile);
        if (assertionId && await samlAssertionIsReplay(assertionId)) {
          log.warn("SAML assertion replay rejected (idp-initiated path)", { assertionId });
          return done(new Error("SAML assertion already used"));
        }
        const email = profile[SAML_EMAIL_CLAIM] || profile.email || profile.nameID;
        if (!email) return done(new Error("No email in SAML assertion"));
        const existing = await db.select().from(users).where(eq(users.email, email)).limit(1);
        if (existing.length > 0) {
          // Same guard as the SP-initiated path: never bind an IdP-initiated
          // SAML login onto an existing password-based local account by email.
          if (existing[0].passwordHash) {
            log.warn("IdP-initiated SAML login refused: email matches a password-based local account", { email });
            return done(new Error("This email belongs to a password-based account; SSO auto-link is not permitted"));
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

  passport.use("saml", strategy);
  log.info("SAML strategy registered", { entryPoint: SAML_ENTRY_POINT });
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
