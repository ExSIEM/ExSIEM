// SAML 2.0 Service Provider configuration
// Allows ExSIEM to authenticate users via enterprise IdPs (Okta, Azure AD, ADFS, Google Workspace)

import { Strategy as SamlStrategy } from "@node-saml/passport-saml";
import passport from "passport";
import { db } from "./db";
import { users } from "@shared/schema";
import { eq } from "drizzle-orm";
import { randomUUID } from "crypto";
import { createChildLogger } from "./logger";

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

export function isSamlEnabled(): boolean { return SAML_ENABLED && !!SAML_ENTRY_POINT && !!SAML_CERT; }

export function registerSamlStrategy() {
  if (!isSamlEnabled()) { log.info("SAML not configured — skipping"); return; }

  const strategy = new SamlStrategy(
    {
      entryPoint: SAML_ENTRY_POINT,
      issuer: SAML_ISSUER,
      callbackUrl: SAML_CALLBACK_URL,
      idpCert: SAML_CERT,
      ...(SAML_PRIVATE_KEY ? { privateKey: SAML_PRIVATE_KEY } : {}),
      // Require the IdP to sign assertions. With this false the SP accepts
      // unsigned/forged assertions — an SSO auth-bypass. isSamlEnabled() already
      // mandates SAML_CERT (the IdP signing cert), so enabled deployments can
      // always verify signatures.
      wantAssertionsSigned: true,
      acceptedClockSkewMs: 5000,
    },
    async (profile: any, done: any) => {
      try {
        const email = profile[SAML_EMAIL_CLAIM] || profile.email || profile.nameID;
        if (!email) return done(new Error("No email in SAML assertion"));

        // Upsert user
        const existing = await db.select().from(users).where(eq(users.email, email)).limit(1);
        let userId: string;
        if (existing.length > 0) {
          userId = existing[0].id;
        } else {
          const roleMap: Record<string, string> = { admin: "admin", analyst: "analyst", viewer: "viewer" };
          const samlRole = profile[SAML_ROLE_CLAIM] || "analyst";
          const role = roleMap[samlRole] || "analyst";
          const id = randomUUID();
          await db.insert(users).values({
            id,
            email,
            firstName: profile[SAML_FIRSTNAME_CLAIM] || email.split("@")[0],
            lastName: profile[SAML_LASTNAME_CLAIM] || "",
            role: role as "admin" | "analyst" | "viewer",
          });
          userId = id;
        }
        const user = await db.select().from(users).where(eq(users.id, userId)).limit(1);
        done(null, user[0]);
      } catch (err) {
        done(err);
      }
    },
    // SAML also requires a "verify" callback for the second argument (used for IdP-initiated SSO)
    async (profile: any, done: any) => {
      try {
        const email = profile[SAML_EMAIL_CLAIM] || profile.email || profile.nameID;
        if (!email) return done(new Error("No email in SAML assertion"));
        const existing = await db.select().from(users).where(eq(users.email, email)).limit(1);
        if (existing.length > 0) return done(null, existing[0]);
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
