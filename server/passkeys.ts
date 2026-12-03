/**
 * Passkeys (WebAuthn) for console login.
 *
 * A passkey is a key pair the authenticator holds and never releases. ExSIEM
 * stores only the public half, so this module's table is not a credential store
 * the way a password-hash table is: nothing in it can be replayed, and a full
 * dump of it authenticates nobody. That, and the fact that the signature is
 * bound to the ORIGIN the browser is actually on, is why a passkey cannot be
 * phished — the two properties a SOC console most needs from its own login.
 *
 * Three decisions worth knowing, because each one is a way this could have been
 * built wrong:
 *
 *  1. THE RELYING-PARTY ID COMES FROM THE SERVER'S CONFIGURATION, NEVER FROM THE
 *     REQUEST. An attacker who can set the Host header would otherwise register
 *     a credential scoped to a domain they control — and a passkey's whole
 *     security argument is that the browser refuses to sign for the wrong
 *     origin. `resolvePasskeyRp` reads WEBAUTHN_RP_ID / PUBLIC_BASE_URL and
 *     falls back to the request's host ONLY when neither is configured, which
 *     is the single-host development case; it says so in the returned `source`,
 *     and `/api/auth/passkeys/support` reports it so an operator can see which
 *     they are on.
 *
 *  2. THE CHALLENGE IS SERVER-SIDE AND SINGLE-USE. It lives in the session, is
 *     cleared the moment a ceremony is verified or refused, and carries an
 *     expiry. A challenge that could be replayed is a signature that could be
 *     replayed.
 *
 *  3. A SIGNATURE COUNTER THAT GOES BACKWARDS IS A CLONED AUTHENTICATOR, and the
 *     login is refused rather than logged. Many platform authenticators (Touch
 *     ID, Windows Hello, iCloud Keychain) always report 0 — that is not a
 *     regression and is not treated as one; only a counter that DECREASES from a
 *     non-zero stored value is.
 *
 * Login is passwordless and uses DISCOVERABLE credentials, so the login page
 * asks for no username: the credential id resolves the account. That is also
 * why `generateAuthenticationOptions` takes no allowCredentials list — handing
 * one out for a typed e-mail would turn the login page into an oracle for which
 * addresses have an account, and for how many authenticators each one has.
 *
 * `userVerification: "required"` throughout: a passwordless login has no second
 * factor behind it, so the authenticator must prove a human presented a PIN or
 * a biometric, not merely that a key was present.
 *
 * #StumpIndustriesLLC;)
 */
import type { Express, Request, Response } from "express";
import { and, eq, sql } from "drizzle-orm";
import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import { db } from "./db";
import { users, webauthnCredentials, tenants } from "@shared/schema";
import { isAuthenticated, recordLoginEvent, recordSessionCreation } from "./auth";
import { storage } from "./storage";
import { apiLimiter, auditLog, SecurityEvents } from "./security";
import { requireInteractiveSession } from "./middleware/interactiveSession";
import { createChildLogger } from "./logger";

const log = createChildLogger("passkeys");

export const PASSKEY_CHALLENGE_TTL_MS = 5 * 60 * 1000;
const RP_NAME = process.env.WEBAUTHN_RP_NAME || "ExSIEM";

export interface PasskeyRp { rpId: string; origin: string; source: "WEBAUTHN_RP_ID" | "PUBLIC_BASE_URL" | "request" }

/**
 * The relying-party id and expected origin for this install.
 *
 * Order matters and is the security property: a configured value WINS over
 * anything in the request. The request is consulted only when nothing is
 * configured — a single-host development install — because a WebAuthn ceremony
 * has to name some origin, and refusing to start on an unconfigured box would
 * make the feature undiscoverable rather than safe.
 */
export function resolvePasskeyRp(req: Pick<Request, "get" | "protocol">): PasskeyRp {
  const explicitId = (process.env.WEBAUTHN_RP_ID || "").trim();
  const publicBase = (process.env.PUBLIC_BASE_URL || "").trim();
  if (explicitId) {
    // An explicit rpId still needs an origin to compare the client data against.
    // PUBLIC_BASE_URL when it agrees with the rpId, else https on the rpId.
    let origin = `https://${explicitId}`;
    try {
      if (publicBase) {
        const u = new URL(publicBase);
        if (u.hostname === explicitId || u.hostname.endsWith(`.${explicitId}`)) origin = u.origin;
      }
    } catch { /* keep the derived origin */ }
    return { rpId: explicitId, origin, source: "WEBAUTHN_RP_ID" };
  }
  if (publicBase) {
    try {
      const u = new URL(publicBase);
      return { rpId: u.hostname, origin: u.origin, source: "PUBLIC_BASE_URL" };
    } catch { /* fall through to the request */ }
  }
  const host = String(req.get?.("host") ?? "localhost");
  const hostname = host.split(":")[0];
  const proto = req.protocol === "https" ? "https" : "http";
  return { rpId: hostname, origin: `${proto}://${host}`, source: "request" };
}

type Ceremony = "register" | "authenticate";
interface StoredChallenge { challenge: string; ceremony: Ceremony; userId?: string; expiresAt: number }

/** Put the challenge where only this session can present it. */
export function putChallenge(session: any, c: Omit<StoredChallenge, "expiresAt">): void {
  session.webauthn = { ...c, expiresAt: Date.now() + PASSKEY_CHALLENGE_TTL_MS } satisfies StoredChallenge;
}
/**
 * Read and CONSUME the challenge. Single-use by construction: it is cleared
 * before the caller can act on it, so a replayed response finds nothing —
 * including when verification below goes on to fail.
 */
export function takeChallenge(session: any, ceremony: Ceremony): StoredChallenge | null {
  const c = session?.webauthn as StoredChallenge | undefined;
  if (session) delete session.webauthn;
  if (!c || c.ceremony !== ceremony) return null;
  if (!c.expiresAt || c.expiresAt < Date.now()) return null;
  return c;
}

/** A stable per-user WebAuthn handle. The user id is already an opaque uuid. */
function userHandle(userId: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(userId);
}

const b64u = {
  encode: (b: Uint8Array | Buffer): string => Buffer.from(b).toString("base64url"),
  decode: (s: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(s, "base64url")),
};

/** Boot DDL — fresh installs get this from shared/schema.ts, upgrades from migrations/0029. */
export async function ensurePasskeySchema(): Promise<void> {
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS webauthn_credentials (
        id            varchar PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id       varchar NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        tenant_id     varchar,
        credential_id text NOT NULL,
        public_key    text NOT NULL,
        counter       integer NOT NULL DEFAULT 0,
        transports    jsonb DEFAULT '[]'::jsonb,
        device_type   text,
        backed_up     boolean NOT NULL DEFAULT false,
        name          text,
        created_at    timestamp DEFAULT now(),
        last_used_at  timestamp
      )`);
    await db.execute(sql`CREATE UNIQUE INDEX IF NOT EXISTS webauthn_credentials_credential_id_uniq ON webauthn_credentials (credential_id)`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS webauthn_credentials_user_idx ON webauthn_credentials (user_id)`);
  } catch (e: any) {
    log.warn(`ensurePasskeySchema failed (non-fatal): ${e?.message ?? String(e)}`);
  }
}

/** Does this install have at least one passkey? The login page asks before offering the button. */
export async function anyPasskeysExist(): Promise<boolean> {
  try {
    const r: any = await db.execute(sql`SELECT 1 FROM webauthn_credentials LIMIT 1`);
    return ((r.rows ?? r) as any[]).length > 0;
  } catch { return false; }
}

/**
 * A counter regression is a CLONED AUTHENTICATOR, which is an incident rather
 * than a failed login — so it is written to security_audit_events under its own
 * event type. `auditLog` cannot carry it: that path strips the caller's details
 * before persisting, so the reason would not survive, and an analyst searching
 * the audit trail would find an indistinguishable `login_failure`.
 *
 * Fire-and-forget on purpose: a refusal must not wait on an audit write.
 */
function recordCounterRegression(req: Request, row: { id: string; userId: string; tenantId: string | null; counter: number | null }, detail: string): void {
  auditLog(SecurityEvents.LOGIN_FAILURE, {
    method: "passkey", reason: "signature_counter_regression", userId: row.userId, detail,
  }, req);
  storage.createSecurityAuditEvent({
    eventType: "signature_counter_regression", severity: "critical", source: "authentication",
    description: "A passkey assertion presented a signature counter at or below the stored one — the authenticator may have been cloned.",
    details: { method: "passkey", reason: "signature_counter_regression", userId: row.userId, credentialDbId: row.id, storedCounter: row.counter, detail },
    userId: row.userId, tenantId: row.tenantId ?? "", outcome: "failure",
  } as any).catch((e: any) => log.warn(`counter-regression audit event failed: ${e?.message ?? String(e)}`));
}

/**
 * Adding or removing a passkey is an owner action on the human's own login, so
 * an API key may not do it — a key that could register one would mint itself
 * an interactive console login (see middleware/interactiveSession.ts).
 */
const passkeysNeedASession = requireInteractiveSession("Passkeys cannot be added or removed with an API key; sign in interactively.");

export function registerPasskeyRoutes(app: Express, deps: { authLimiter: any }): void {
  const { authLimiter } = deps;

  // What this install is configured for. Read by the settings page so an
  // operator can see whether the rpId is configured or inferred BEFORE they
  // register a key against a host they will later change — a credential is
  // bound to its rpId and does not travel to a new one.
  app.get("/api/auth/passkeys/support", apiLimiter, (req: Request, res: Response) => {
    const rp = resolvePasskeyRp(req);
    res.set("Cache-Control", "no-store");
    res.json({
      supported: true, rpId: rp.rpId, origin: rp.origin, rpIdSource: rp.source,
      note: rp.source === "request"
        ? "No WEBAUTHN_RP_ID or PUBLIC_BASE_URL is set, so the relying-party id is taken from this request's Host. Set one before registering passkeys you intend to keep: a credential is bound to the rpId it was created under and will not work under another."
        : `The relying-party id is fixed by ${rp.source}. Passkeys registered here work only on ${rp.rpId}.`,
    });
  });

  // ── Registration (authenticated: you add a key to your OWN account) ────────
  app.post("/api/auth/passkeys/register/options", apiLimiter, isAuthenticated, passkeysNeedASession, async (req: any, res: Response) => {
    try {
      const user = req.user;
      if (!user?.id) return res.status(401).json({ error: "Not authenticated" });
      const rp = resolvePasskeyRp(req);
      const existing = await db.select({ credentialId: webauthnCredentials.credentialId, transports: webauthnCredentials.transports })
        .from(webauthnCredentials).where(eq(webauthnCredentials.userId, user.id));
      const options = await generateRegistrationOptions({
        rpName: RP_NAME,
        rpID: rp.rpId,
        userID: userHandle(user.id),
        userName: user.email ?? user.id,
        userDisplayName: [user.firstName, user.lastName].filter(Boolean).join(" ") || (user.email ?? user.id),
        attestationType: "none",
        // Excluding what this user already has stops a silent duplicate on the
        // same authenticator — the browser tells them it is already registered.
        excludeCredentials: existing.map((c: { credentialId: string; transports: string[] | null }) => ({ id: c.credentialId, transports: (c.transports ?? []) as any })),
        authenticatorSelection: {
          residentKey: "required",       // discoverable: login needs no username
          userVerification: "required",  // a PIN or biometric, not just presence
        },
      });
      putChallenge(req.session, { challenge: options.challenge, ceremony: "register", userId: user.id });
      res.set("Cache-Control", "no-store");
      res.json(options);
    } catch (e: any) {
      log.error(`passkey register options failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "Failed to start passkey registration" });
    }
  });

  app.post("/api/auth/passkeys/register/verify", apiLimiter, isAuthenticated, passkeysNeedASession, async (req: any, res: Response) => {
    try {
      const user = req.user;
      if (!user?.id) return res.status(401).json({ error: "Not authenticated" });
      const stored = takeChallenge(req.session, "register");
      if (!stored || stored.userId !== user.id) {
        return res.status(400).json({ error: "No registration in progress, or it expired. Start again." });
      }
      const rp = resolvePasskeyRp(req);
      const verification = await verifyRegistrationResponse({
        response: req.body?.credential ?? req.body,
        expectedChallenge: stored.challenge,
        expectedOrigin: rp.origin,
        expectedRPID: rp.rpId,
        requireUserVerification: true,
      });
      if (!verification.verified || !verification.registrationInfo) {
        auditLog(SecurityEvents.LOGIN_FAILURE, { method: "passkey", action: "register_rejected", userId: user.id }, req);
        return res.status(400).json({ error: "Passkey registration could not be verified" });
      }
      const info: any = verification.registrationInfo;
      const cred = info.credential ?? info;
      const credentialId: string = typeof cred.id === "string" ? cred.id : b64u.encode(cred.id);
      const publicKey: string = b64u.encode(cred.publicKey);
      const name = typeof req.body?.name === "string" && req.body.name.trim()
        ? req.body.name.trim().slice(0, 100) : "Passkey";
      try {
        const [row] = await db.insert(webauthnCredentials).values({
          userId: user.id, tenantId: user.tenantId ?? null, credentialId, publicKey,
          counter: Number(cred.counter ?? 0) || 0,
          transports: (req.body?.credential?.response?.transports ?? []) as any,
          deviceType: info.credentialDeviceType ?? null,
          backedUp: info.credentialBackedUp === true,
          name,
        } as any).returning({ id: webauthnCredentials.id, name: webauthnCredentials.name, createdAt: webauthnCredentials.createdAt });
        auditLog(SecurityEvents.CONFIG_CHANGE, { action: "passkey_registered", userId: user.id, credentialDbId: row.id, backedUp: info.credentialBackedUp === true }, req);
        res.status(201).json({ verified: true, credential: { ...row, backedUp: info.credentialBackedUp === true, deviceType: info.credentialDeviceType ?? null } });
      } catch (e: any) {
        // The unique index is what makes "one credential id, one account" a
        // fact: without it a second account could claim an id already bound
        // elsewhere, and a discoverable login would then resolve ambiguously.
        // Match on the SQLSTATE, not on the message: 23505 is the unique
        // violation whatever the driver decides to call it, and the message
        // text is wrapped differently depending on how the query was issued.
        const blob = `${e?.code ?? ""} ${e?.cause?.code ?? ""} ${e?.message ?? ""} ${e?.cause?.message ?? ""}`;
        if (blob.includes("23505") || blob.includes("webauthn_credentials_credential_id_uniq")) {
          return res.status(409).json({ error: "That authenticator is already registered" });
        }
        throw e;
      }
    } catch (e: any) {
      log.error(`passkey register verify failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "Failed to complete passkey registration" });
    }
  });

  // ── Management (your own keys only) ───────────────────────────────────────
  app.get("/api/auth/passkeys", apiLimiter, isAuthenticated, async (req: any, res: Response) => {
    try {
      const rows = await db.select({
        id: webauthnCredentials.id, name: webauthnCredentials.name,
        deviceType: webauthnCredentials.deviceType, backedUp: webauthnCredentials.backedUp,
        createdAt: webauthnCredentials.createdAt, lastUsedAt: webauthnCredentials.lastUsedAt,
      }).from(webauthnCredentials).where(eq(webauthnCredentials.userId, req.user.id));
      res.set("Cache-Control", "no-store");
      res.json(rows);
    } catch (e: any) {
      log.error(`passkey list failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "Failed to list passkeys" });
    }
  });

  app.delete("/api/auth/passkeys/:id", apiLimiter, isAuthenticated, passkeysNeedASession, async (req: any, res: Response) => {
    try {
      // Scoped to the caller's own id, so the path parameter cannot name
      // someone else's key — a 404 either way, never a cross-account delete.
      const deleted = await db.delete(webauthnCredentials)
        .where(and(eq(webauthnCredentials.id, String(req.params.id)), eq(webauthnCredentials.userId, req.user.id)))
        .returning({ id: webauthnCredentials.id });
      if (deleted.length === 0) return res.status(404).json({ error: "Passkey not found" });
      auditLog(SecurityEvents.CONFIG_CHANGE, { action: "passkey_removed", userId: req.user.id, credentialDbId: deleted[0].id }, req);
      res.json({ removed: deleted[0].id });
    } catch (e: any) {
      log.error(`passkey delete failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "Failed to remove passkey" });
    }
  });

  // ── Login (unauthenticated by definition) ─────────────────────────────────
  //
  // No allowCredentials and no username: the ceremony is discoverable, so the
  // credential the user picks resolves the account. That is a usability win and
  // a disclosure one — an options endpoint that answered per e-mail would say
  // which addresses have accounts, and how many keys each has.
  app.post("/api/auth/passkeys/login/options", authLimiter, async (req: any, res: Response) => {
    try {
      const rp = resolvePasskeyRp(req);
      const options = await generateAuthenticationOptions({
        rpID: rp.rpId,
        userVerification: "required",
      });
      putChallenge(req.session, { challenge: options.challenge, ceremony: "authenticate" });
      res.set("Cache-Control", "no-store");
      res.json(options);
    } catch (e: any) {
      log.error(`passkey login options failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      res.status(500).json({ error: "Failed to start passkey login" });
    }
  });

  app.post("/api/auth/passkeys/login/verify", authLimiter, async (req: any, res: Response) => {
    // One refusal shape for every failure below. A login endpoint that
    // distinguished "no such credential" from "bad signature" from "account
    // disabled" would answer questions an unauthenticated caller may not ask.
    const refuse = (reason: string, status = 401) => {
      log.warn(`passkey login refused: ${reason}`);
      auditLog(SecurityEvents.LOGIN_FAILURE, { method: "passkey", reason }, req);
      recordLoginEvent({ sub: undefined, email: undefined }, false, req, `passkey: ${reason}`)
        .catch((e: any) => log.warn(`login-event record failed: ${e?.message ?? String(e)}`));
      return res.status(status).json({ error: "Passkey authentication failed" });
    };
    try {
      const stored = takeChallenge(req.session, "authenticate");
      if (!stored) return refuse("no challenge in progress or it expired", 400);
      const body = req.body?.credential ?? req.body;
      const rawId: string = String(body?.id ?? body?.rawId ?? "");
      if (!rawId) return refuse("response carried no credential id", 400);

      const [row] = await db.select().from(webauthnCredentials)
        .where(eq(webauthnCredentials.credentialId, rawId)).limit(1);
      if (!row) return refuse("unknown credential");

      const rp = resolvePasskeyRp(req);
      // The library raises rather than returning `verified: false` for most
      // rejections, INCLUDING a counter regression. Catching it here is what
      // lets a cloned authenticator be reported as the incident it is: with a
      // bare `await`, the clone came back through the generic handler as an
      // ordinary failed login, and an analyst searching for it would find
      // nothing. The caught error never reaches the client — `refuse` answers
      // with the one shape every other refusal uses.
      let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
      try {
        verification = await verifyAuthenticationResponse({
          response: body,
          expectedChallenge: stored.challenge,
          expectedOrigin: rp.origin,
          expectedRPID: rp.rpId,
          requireUserVerification: true,
          credential: {
            id: row.credentialId,
            publicKey: b64u.decode(row.publicKey),
            counter: row.counter ?? 0,
            transports: (row.transports ?? []) as any,
          },
        });
      } catch (verifyErr: any) {
        const msg = String(verifyErr?.message ?? verifyErr);
        if (/counter/i.test(msg)) {
          recordCounterRegression(req, row, msg);
          return refuse("signature counter went backwards — the authenticator may have been cloned");
        }
        return refuse(`verification rejected: ${msg.slice(0, 200)}`);
      }
      if (!verification.verified) return refuse("signature did not verify");

      // Cloned-authenticator detection. An authenticator that implements the
      // counter increments on every assertion, so a value at or below the one
      // we stored means two things are signing with this key. Authenticators
      // that always report 0 (Touch ID, Windows Hello, iCloud Keychain) are NOT
      // caught by this and must not be: the check only fires when the stored
      // counter was non-zero.
      const newCounter = Number(verification.authenticationInfo?.newCounter ?? 0) || 0;
      // Belt and braces behind the catch above: a library version that returns
      // a regression instead of throwing must still be refused here, and the
      // check costs nothing.
      const stale = (row.counter ?? 0) > 0 && newCounter > 0 && newCounter <= (row.counter ?? 0);
      if (stale) {
        recordCounterRegression(req, row, `stored ${row.counter}, presented ${newCounter}`);
        return refuse("signature counter went backwards — the authenticator may have been cloned");
      }

      const [user] = await db.select().from(users).where(eq(users.id, row.userId)).limit(1);
      if (!user) return refuse("credential names a user that no longer exists");
      if ((user as any).isActive === false) return refuse("account is deactivated");

      await db.update(webauthnCredentials)
        .set({ counter: Math.max(newCounter, row.counter ?? 0), lastUsedAt: new Date() })
        .where(eq(webauthnCredentials.id, row.id));

      // Session establishment, in the same shape the NATIVE login uses — because
      // that is what this is. A passkey is a local credential, not a federated
      // identity, so the session it mints must be the one isAuthenticated reads
      // (`nativeUserId` + `loginAt`, which carries the 12-hour absolute expiry).
      // Using passport's req.logIn here instead would have produced a session
      // the console does not recognise: the login would answer 200 and the very
      // next request would be a 401.
      const tenantId: string = (user as any).tenantId ?? "default";
      await new Promise<void>((resolve, reject) =>
        req.session.regenerate((err: any) => err ? reject(err) : resolve()));
      req.session.nativeUserId = user.id;
      req.session.loginAt = Date.now();
      req.session.loginMethod = "passkey";
      // A user-verified passkey IS multi-factor, and phishing-resistant:
      // possession of the authenticator plus the PIN or biometric that
      // unlocked it. Marking the session satisfied is what stops a tenant MFA
      // policy demanding a WEAKER second factor (a TOTP code, which is
      // phishable) on top of a stronger first one. It is a property of the
      // ceremony that just verified, so it is stamped BEFORE the tenant lookup
      // below: it used to sit inside that try, and a failed policy read left a
      // fully verified passkey session unmarked (audit M-03 is the other half
      // of that finding — the gate never read the flag at all; it does now,
      // through sessionAssurance.ts).
      req.session.mfaVerified = true;
      req.session.mfaVerifiedAt = Date.now();
      try {
        const [t] = await db.select({ mfaRequired: tenants.mfaRequired }).from(tenants).where(eq(tenants.id, tenantId)).limit(1);
        req.session.tenantMfaRequired = (t as any)?.mfaRequired || false;
      } catch (e: any) {
        log.warn(`tenant MFA flag lookup failed: ${e?.message ?? String(e)}`);
      }
      await new Promise<void>((resolve) => req.session.save(() => resolve()));

      auditLog(SecurityEvents.LOGIN_SUCCESS, { method: "passkey", userId: user.id, credentialDbId: row.id, tenantId }, req);
      storage.createSecurityAuditEvent({
        eventType: "login_success", severity: "low", source: "authentication",
        description: `User ${(user as any).email} logged in with a passkey`,
        details: { userId: user.id, method: "passkey", credentialDbId: row.id },
        userId: user.id, tenantId, outcome: "success",
      } as any).catch((e: any) => log.warn(`audit event failed: ${e?.message ?? String(e)}`));
      await recordLoginEvent({ sub: user.id, email: (user as any).email, tenant_id: tenantId }, true, req)
        .catch((e: any) => log.warn(`login-event record failed: ${e?.message ?? String(e)}`));
      await recordSessionCreation(req.sessionID, user.id, tenantId, req);
      return res.json({ verified: true, user: { id: user.id, email: (user as any).email, role: (user as any).role, tenantId } });
    } catch (e: any) {
      log.error(`passkey login verify failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      return refuse("verification threw");
    }
  });
}
