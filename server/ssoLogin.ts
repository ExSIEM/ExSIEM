/**
 * Per-tenant SSO login plane — the routes and strategies that make a STORED
 * sso_configs row (server/ssoConfig.ts) actually sign users in.
 *
 * WHAT THIS ADDS ON TOP OF THE ENV-CONFIGURED DEFAULT
 * --------------------------------------------------
 * The process-wide SAML_* / OIDC_* configuration keeps its historical routes
 * untouched (/api/auth/saml + /api/auth/saml/callback, /api/login +
 * /api/callback). A stored per-tenant config gets:
 *
 *   POST /api/auth/sso/discover              e-mail-first provider discovery
 *   GET  /api/auth/sso/start                 SP-initiated login for one config
 *   GET|POST /api/auth/sso/:configId/callback   the config's OWN callback
 *   GET  /api/auth/sso/:configId/metadata    SP metadata for that config (SAML)
 *
 * THE CONFIG-SCOPING RULE (the security property of this file)
 * ------------------------------------------------------------
 * The callback path carries the config id, and the strategy that authenticates
 * a request to it is built from THAT ROW ALONE: its IdP certificate / JWKS, its
 * SP entity id (SAML Audience) / client id (OIDC aud), its own callback URL.
 * Nothing in the request — no Host header, no ?tenant=, no RelayState — can
 * select a different configuration for a callback. For SAML the verify
 * additionally requires the signed Response's Destination to be this config's
 * callback (samlAuth.samlDestinationMismatch), which is the one field that
 * distinguishes two tenants federating to the same IdP with the same entity
 * id. For OIDC the redirect_uri is the per-config callback, the code is
 * exchanged with this config's client credentials, and the id_token's `aud`
 * must be this config's client id — openid-client enforces all three.
 *
 * Strategies are cached per config id and rebuilt when the row's updated_at
 * (or anything that shapes the strategy) changes; a config never shares a
 * passport strategy name, session key or discovery cache with another.
 *
 * EVERY property the env-configured SSO enforces holds here too: the shared
 * cluster-wide replay guard (SAML assertion id; OIDC id_token jti when the IdP
 * emits one, plus openid-client's single-use PKCE/state), session regeneration
 * at login, session-audit recording with the tenant's max-concurrent-sessions
 * cap, the tenant MFA-required flag stamped onto the session exactly as the
 * native login stamps it, and the DB-resolved role/tenant on the principal —
 * never an IdP claim.
 *
 * #StumpIndustriesLLC;)
 */
import type { Express, Request, Response, NextFunction, RequestHandler } from "express";
import passport from "passport";
import * as oidc from "openid-client";
import { Strategy as OidcStrategy } from "openid-client/passport";
import { createHash, randomUUID } from "crypto";
import { eq } from "drizzle-orm";
import { db } from "./db";
import { users, DEFAULT_TENANT_ID } from "@shared/schema";
import { createChildLogger } from "./logger";
import { auditLog, SecurityEvents } from "./security";
import { recordLoginEvent, recordSessionCreation } from "./auth";
import { claimOnce } from "./authReplayGuard";
import { guardedFetch, isPublicFetchUrlSafe, privateOutboundAllowed, safeFetchJson } from "./lib/ssrfGuard";
import {
  getSsoConfigForLogin, findSsoConfigsForEmailDomain, resolveSsoForRequest,
  toSamlStrategyOptions, samlClaim, ssoCallbackUrl, ssoPublicOrigin, toPublicSsoProvider,
  isEmailDomainAllowed, resolveProvisionedRole, type SsoConfig, type SsoProtocol,
} from "./ssoConfig";
import { ensureTenantSamlStrategy } from "./samlAuth";
import {
  bindableSubject, findLinkedUserId, recordSsoLink, linkedLoginRefusal, emailAutoLinkRefusal,
} from "./ssoIdentityLinks";
import { assuranceForOidcClaims, isMfaPolicyUnavailable, requireTenantMfaPolicy, type MfaAssurance } from "./sessionAssurance";
import { effectiveEmailVerified, providerSignInRefusal } from "@shared/ssoProviders";

const log = createChildLogger("sso-login");

/** Session envelope TTL for a per-tenant SSO login (no refresh token; the user re-SSOs on expiry). */
export function ssoSessionSeconds(): number {
  return Math.max(300, Number(process.env.SSO_SESSION_SECONDS) || Number(process.env.SAML_SESSION_SECONDS) || 8 * 3600);
}

const OIDC_TOKEN_REPLAY_TTL_MS = 10 * 60 * 1000;

// ── OIDC strategies, one per stored config ────────────────────────────────────

interface OidcStrategyEntry { fp: string; ready: Promise<string> }
const _oidcStrategies = new Map<string, OidcStrategyEntry>();

export function tenantOidcStrategyName(configId: string): string {
  return `oidc:cfg:${configId}`;
}

/** Non-secret fingerprint of everything that shapes an OIDC strategy. */
function oidcFingerprint(cfg: SsoConfig): string {
  return createHash("sha256").update(JSON.stringify([
    cfg.id,
    cfg.updatedAt ? cfg.updatedAt.getTime() : 0,
    cfg.issuerUrl, cfg.discoveryUrl, cfg.clientId,
    cfg.clientSecret ? createHash("sha256").update(cfg.clientSecret).digest("hex") : "",
    cfg.scopes, ssoCallbackUrl(cfg),
    cfg.tenantId, cfg.allowedEmailDomains, cfg.jitProvisioning, cfg.allowEmailAutoLink,
    cfg.defaultRole, cfg.groupToRoleMap, cfg.attributeMapping,
  ])).digest("hex");
}

/**
 * Resolve the IdP's server metadata for a stored config, SSRF-guarded.
 *
 * The issuer URL was validated when the row was saved, but DNS can change
 * between then and now, so it is re-checked at build time and every fetch the
 * client makes (discovery, JWKS, token, userinfo) goes through guardedFetch,
 * which pins the connection to the vetted address and follows no redirects.
 * An explicit discovery_url is fetched with safeFetchJson (same guard) and
 * must declare exactly the configured issuer, as OIDC Discovery requires.
 */
async function buildOidcConfiguration(cfg: SsoConfig): Promise<oidc.Configuration> {
  const issuerUrl = String(cfg.issuerUrl ?? "").trim();
  const clientId = String(cfg.clientId ?? "").trim();
  const clientSecret = String(cfg.clientSecret ?? "");
  if (!issuerUrl || !clientId || !clientSecret) throw new Error("OIDC configuration is incomplete (issuerUrl, clientId and clientSecret are required)");
  if (!(await isPublicFetchUrlSafe(issuerUrl))) throw new Error("OIDC issuer URL is not a permitted fetch target");
  const insecure = process.env.EXSIEM_ALLOW_INSECURE_SSO_URLS === "true";
  if (!insecure && !/^https:\/\//i.test(issuerUrl)) throw new Error("OIDC issuer URL must use https");
  const allowPrivate = privateOutboundAllowed();
  const fetcher = (url: string, init: any) =>
    guardedFetch(url, init, { allowPrivateExceptMetadata: allowPrivate });

  const discoveryUrl = String(cfg.discoveryUrl ?? "").trim();
  if (discoveryUrl) {
    if (!(await isPublicFetchUrlSafe(discoveryUrl))) throw new Error("OIDC discovery URL is not a permitted fetch target");
    const res = await safeFetchJson(discoveryUrl, { method: "GET", headers: { accept: "application/json" }, timeoutMs: 10_000, maxBytes: 1024 * 1024 });
    if (!res.ok) throw new Error(`OIDC discovery document returned HTTP ${res.status}`);
    const doc = res.json();
    if (!doc || typeof doc !== "object" || doc.issuer !== issuerUrl) {
      throw new Error("OIDC discovery document does not declare the configured issuer");
    }
    const configuration = new oidc.Configuration(doc, clientId, clientSecret);
    configuration[oidc.customFetch] = fetcher as any;
    if (insecure) oidc.allowInsecureRequests(configuration);
    return configuration;
  }
  return oidc.discovery(new URL(issuerUrl), clientId, clientSecret, undefined, {
    [oidc.customFetch]: fetcher as any,
    ...(insecure ? { execute: [oidc.allowInsecureRequests] } : {}),
  });
}

async function loadUser(userId: string): Promise<any | undefined> {
  return (await db.select().from(users).where(eq(users.id, userId)).limit(1))[0];
}

/**
 * Strip credentials the session store must never carry; add the passport
 * envelope and the MFA assurance the IdP asserted (see sessionAssurance.ts) —
 * the principal is serialised verbatim into the session, which is what makes
 * that verdict session state rather than something a later request supplies.
 */
function shapePrincipal(row: any, cfg: SsoConfig, mfaAssurance: MfaAssurance): any {
  const { passwordHash: _ph, mfaSecret: _ms, backupCodes: _bc, ...principal } = row;
  return {
    ...principal,
    claims: { sub: row.id, email: row.email },
    expires_at: Math.floor(Date.now() / 1000) + ssoSessionSeconds(),
    ssoConfigId: cfg.id,
    ssoProtocol: cfg.protocol,
    mfaAssurance,
  };
}

/**
 * The OIDC verify for ONE stored config. Mirrors the SAML verify's binding
 * policy (samlAuth.ts) — subject link first, e-mail only on a first login and
 * only within emailAutoLinkRefusal's rules — and the env OIDC path's
 * email_verified refusal.
 */
function makeOidcVerify(cfg: SsoConfig) {
  return async (tokens: oidc.TokenEndpointResponse & oidc.TokenEndpointResponseHelpers, done: (err: any, user?: any) => void) => {
    try {
      const claims: any = tokens.claims();
      if (!claims) throw new Error("No claims received from OIDC provider");
      const sub = typeof claims.sub === "string" ? claims.sub.trim() : "";
      if (!sub) throw new Error("OIDC id_token carries no sub");
      // Replay: an id_token that names itself (jti) is single-use fleet-wide,
      // like a SAML assertion id. The authorization code and PKCE/state are
      // single-use regardless (openid-client deletes the state on first use).
      if (typeof claims.jti === "string" && claims.jti) {
        if (!(await claimOnce(`oidc:${cfg.id}:${claims.jti}`, OIDC_TOKEN_REPLAY_TTL_MS))) {
          log.warn("OIDC id_token replay rejected", { configId: cfg.id });
          throw new Error("OIDC id_token already used");
        }
      }
      const email = typeof claims.email === "string" ? claims.email.trim() : "";
      // Microsoft Entra never sends email_verified; its optional xms_edov claim
      // says the same thing and counts in its place (shared/ssoProviders.ts).
      const emailVerified = effectiveEmailVerified(cfg.issuerUrl, claims);
      // Same rule as the env OIDC path: an IdP that EXPLICITLY marks the e-mail
      // unverified must not have it used for matching or provisioning.
      if (email && emailVerified === false) {
        throw Object.assign(new Error("OIDC login refused: the IdP reports this email as unverified"), { code: "EMAIL_UNVERIFIED" });
      }
      if (email && !isEmailDomainAllowed(cfg, email)) {
        log.warn("OIDC login refused: email domain not in the tenant's allowlist", { configId: cfg.id });
        throw new Error("Email domain is not permitted for this organization's SSO");
      }
      // Provider-specific: a Google sign-in must be a Workspace account (hd) of
      // an allowed domain — a personal Google account on a work address is not.
      const providerRefusal = providerSignInRefusal(cfg.issuerUrl, cfg.allowedEmailDomains ?? [], claims);
      if (providerRefusal) {
        log.warn("OIDC login refused by the provider rule", { reason: providerRefusal, configId: cfg.id });
        throw new Error(providerRefusal);
      }

      const subject = bindableSubject(sub);
      let row: any;
      const linkedUserId = subject ? await findLinkedUserId(cfg.id, subject) : null;
      if (linkedUserId) {
        row = await loadUser(linkedUserId);
        const refusal = linkedLoginRefusal(cfg, row);
        if (refusal) { log.warn("OIDC login refused for a linked identity", { reason: refusal, configId: cfg.id }); throw new Error(refusal); }
      } else {
        if (!email) throw new Error("OIDC id_token carries no email; an account cannot be linked or provisioned without one");
        const existing = (await db.select().from(users).where(eq(users.email, email)).limit(1))[0];
        if (existing) {
          const refusal = emailAutoLinkRefusal(cfg, existing as any);
          if (refusal) { log.warn("OIDC login refused: e-mail auto-link policy", { reason: refusal, configId: cfg.id }); throw new Error(refusal); }
          // Binding onto an EXISTING account by e-mail needs the IdP to have
          // asserted that e-mail as verified — the same bar storage.upsertUser
          // holds the env OIDC path to. Absent is not verified.
          if (emailVerified !== true) {
            throw Object.assign(new Error("An account with this email already exists; linking it requires an IdP-verified email"), { code: "SSO_LINK_REFUSED" });
          }
          row = existing;
        } else {
          if (!cfg.jitProvisioning) {
            log.warn("OIDC login refused: unknown user and JIT provisioning is disabled for this tenant", { configId: cfg.id });
            throw new Error("No account exists for this email and self-provisioning is disabled");
          }
          const groupsClaim = cfg.attributeMapping?.groups || "groups";
          const role = resolveProvisionedRole(cfg, claims[groupsClaim]);
          const id = randomUUID();
          const nameParts = typeof claims.name === "string" ? claims.name.trim().split(/\s+/) : [];
          await db.insert(users).values({
            id,
            email,
            firstName: (typeof claims.given_name === "string" && claims.given_name) || nameParts[0] || email.split("@")[0],
            lastName: (typeof claims.family_name === "string" && claims.family_name) || nameParts.slice(1).join(" ") || "",
            role: role as any,
            tenantId: cfg.tenantId,
            ...(typeof claims.picture === "string" ? { profileImageUrl: claims.picture } : {}),
          } as any);
          row = await loadUser(id);
        }
      }
      if (!row) throw new Error("OIDC user not found after provisioning");
      if (row.isActive === false) {
        log.warn("OIDC login refused: account is deactivated", { configId: cfg.id });
        return done(null, false);
      }
      if (subject && !linkedUserId) {
        const bound = await recordSsoLink({ configId: cfg.id, tenantId: cfg.tenantId, protocol: "oidc", subject, userId: row.id });
        if (!bound) throw new Error("This SSO identity is already linked to a different account");
      }
      // `amr`/`acr` come from the same signature-verified id_token as `sub`:
      // an IdP that states it performed MFA is believed exactly as far as the
      // identity is. A password-only context is NOT satisfied — the session is
      // then stepped up in ExSIEM before it reaches an MFA-required tenant's
      // data (audit H-01). SSO_ACCEPT_UPSTREAM_MFA=false ignores the claim.
      done(null, shapePrincipal(row, cfg, assuranceForOidcClaims(claims)));
    } catch (err) {
      done(err);
    }
  };
}

/**
 * Ensure a passport strategy exists for this stored OIDC config, rebuilding
 * it when the row changed. Resolves to the strategy name.
 */
export function ensureTenantOidcStrategy(cfg: SsoConfig): Promise<string> {
  const fp = oidcFingerprint(cfg);
  const hit = _oidcStrategies.get(cfg.id);
  if (hit && hit.fp === fp) return hit.ready;
  const name = tenantOidcStrategyName(cfg.id);
  const ready = (async () => {
    const configuration = await buildOidcConfiguration(cfg);
    const callbackURL = ssoCallbackUrl(cfg);
    if (!/^https?:\/\//i.test(callbackURL)) {
      throw new Error("Per-tenant OIDC needs an absolute redirect URI: set PUBLIC_BASE_URL (or an absolute callbackUrl on the configuration)");
    }
    const scope = (cfg.scopes.length ? cfg.scopes : ["openid", "email", "profile"]).join(" ");
    const strategy = new OidcStrategy(
      { config: configuration, name, sessionKey: name, scope, callbackURL },
      makeOidcVerify(cfg) as any,
    );
    passport.use(name, strategy as any);
    log.info("OIDC strategy registered", { strategy: name });
    return name;
  })().catch((e) => {
    _oidcStrategies.delete(cfg.id);
    throw e;
  });
  _oidcStrategies.set(cfg.id, { fp, ready });
  return ready;
}

/** The passport strategy name for a stored config of either protocol. */
async function ensureStrategyFor(cfg: SsoConfig): Promise<string> {
  if (cfg.protocol === "oidc") return ensureTenantOidcStrategy(cfg);
  return ensureTenantSamlStrategy(cfg.tenantId, toSamlStrategyOptions(cfg), samlClaim(cfg, "email"), cfg);
}

// ── Login completion (shared by both protocols) ───────────────────────────────

function loginFailed(req: Request, res: Response, cfg: SsoConfig, reason: string): void {
  log.warn(`per-tenant ${cfg.protocol.toUpperCase()} login failed: ${reason}`, { configId: cfg.id, tenantId: cfg.tenantId });
  auditLog(SecurityEvents.LOGIN_FAILURE, { method: cfg.protocol, ssoConfigId: cfg.id, tenantId: cfg.tenantId, reason }, req);
  recordLoginEvent({ sub: undefined, email: undefined }, false, req, `${cfg.protocol}: ${reason}`)
    .catch((e: any) => log.warn(`login-event record failed: ${e?.message ?? String(e)}`));
  res.redirect("/login?error=sso_failed");
}

/**
 * The tenant's MFA policy could not be READ (audit M-01). The identity resolved
 * — this is not an authentication failure and must not look like one, because a
 * `/login?error=sso_failed` redirect invites the operator to re-check the IdP
 * while the real fault is the policy store. Answer the protocol's retryable
 * refusal and mint nothing: a sign-in that cannot establish whether a second
 * factor is required does not get to skip it.
 */
function ssoPolicyUnavailable(req: Request, res: Response, cfg: SsoConfig, err: unknown): void {
  const reason = (err as any)?.message ?? String(err);
  log.error(`per-tenant ${cfg.protocol.toUpperCase()} login refused: tenant MFA policy unavailable — ${reason}`, { configId: cfg.id, tenantId: cfg.tenantId });
  auditLog(SecurityEvents.LOGIN_FAILURE, {
    method: cfg.protocol, ssoConfigId: cfg.id, tenantId: cfg.tenantId, reason: "mfa_policy_unavailable",
  }, req);
  recordLoginEvent({ sub: undefined, email: undefined }, false, req, `${cfg.protocol}: mfa policy unavailable`)
    .catch((e: any) => log.warn(`login-event record failed: ${e?.message ?? String(e)}`));
  res.set("Retry-After", "5");
  res.status(503).json({
    message: "Sign-in is temporarily unavailable: this organization's multi-factor policy could not be read, and ExSIEM will not issue a session without it. Try again shortly.",
    code: "mfa_policy_unavailable",
    retryable: true,
  });
}

/**
 * Regenerate the session (fixation), log the principal in, stamp the tenant
 * MFA flag the way the native login does, record the login event and the
 * session-audit row (which applies the max-concurrent-sessions cap), then
 * redirect home. Identical for SAML and OIDC.
 *
 * Exported so tests/session-mfa-assurance.test.ts can drive the real thing with
 * a resolved identity and an unreadable policy store, and prove that no session
 * is minted (audit M-01) — a source regex could not tell the ORDER of the
 * policy read and `req.session.regenerate` apart.
 *
 * `mfaVerified` is stamped from ONE source: the assurance the verify attached
 * to the principal after classifying the IdP's signed claims/assertion
 * (sessionAssurance.ts). Nothing here, and nothing in the request, can mark a
 * federated session satisfied otherwise — a password-only IdP context leaves
 * the flag unset and isAuthenticated steps the session up.
 */
export async function completeSsoLogin(req: any, res: Response, user: any, cfg: SsoConfig): Promise<void> {
  const tenantId: string = user.tenantId || cfg.tenantId || DEFAULT_TENANT_ID;
  // Resolve the tenant MFA policy BEFORE a session exists, through the SAME
  // centralized function every other login path uses (audit M-01). This used to
  // be a direct `tenants` query AFTER req.logIn, wrapped in a catch that left
  // `req.session.tenantMfaRequired` unset — so a policy the store could not
  // answer for became "no policy" on an already-minted session, and the gate,
  // seeing neither a true session flag nor a true principal flag, let a
  // password-only federated login through in an MFA-required tenant.
  let tenantMfaRequired: boolean;
  try {
    tenantMfaRequired = await requireTenantMfaPolicy(tenantId);
  } catch (e: any) {
    if (isMfaPolicyUnavailable(e)) return ssoPolicyUnavailable(req, res, cfg, e);
    log.error(`SSO tenant MFA policy resolution failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
    return ssoPolicyUnavailable(req, res, cfg, e);
  }
  req.session.regenerate((regenErr: any) => {
    if (regenErr) {
      log.error(`SSO session regenerate failed: ${regenErr?.message ?? String(regenErr)}`, { stack: regenErr?.stack });
      return res.redirect("/login?error=sso_session");
    }
    req.logIn(user, async (loginErr: any) => {
      if (loginErr) {
        log.error(`SSO session login failed: ${loginErr?.message ?? String(loginErr)}`, { stack: loginErr?.stack });
        return res.redirect("/login?error=sso_session");
      }
      req.session.tenantMfaRequired = tenantMfaRequired;
      const upstreamMfa: MfaAssurance | undefined = user.mfaAssurance;
      if (upstreamMfa?.satisfied === true) {
        req.session.mfaVerified = true;
        req.session.mfaVerifiedAt = Date.now();
      }
      req.session.ssoConfigId = cfg.id;
      req.session.loginAt = Date.now();
      auditLog(SecurityEvents.LOGIN_SUCCESS, {
        method: cfg.protocol, userId: user.id, ssoConfigId: cfg.id, tenantId,
        upstreamMfa: upstreamMfa?.satisfied === true ? (upstreamMfa.value ?? upstreamMfa.method) : "none",
      }, req);
      await recordLoginEvent({ sub: user.id, email: user.email, tenant_id: tenantId }, true, req)
        .catch((e: any) => log.warn(`login-event record failed: ${e?.message ?? String(e)}`));
      await recordSessionCreation(req.sessionID, user.id, tenantId, req);
      res.redirect("/");
    });
  });
}

// ── Routes ────────────────────────────────────────────────────────────────────

function xmlEscape(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function registerSsoLoginRoutes(app: Express, deps: { authLimiter: RequestHandler }): void {
  const { authLimiter } = deps;

  /**
   * POST /api/auth/sso/discover { email } — "email-first" provider discovery.
   *
   * Pre-auth by necessity. The reply is a function of CONFIGURATION only —
   * which enabled stored configs list the e-mail's domain — never of whether
   * an account with that address exists. An unknown domain, a domain with no
   * SSO and a domain whose SSO is disabled all receive the identical
   * `{ sso: false }`, so the endpoint cannot be used to enumerate users.
   */
  app.post("/api/auth/sso/discover", authLimiter, async (req: Request, res: Response) => {
    const none = { sso: false as const };
    const email = typeof req.body?.email === "string" ? req.body.email.trim() : "";
    const at = email.lastIndexOf("@");
    const domain = at > 0 ? email.slice(at + 1).toLowerCase() : "";
    if (!domain) return res.json(none);
    let cfgs: SsoConfig[];
    try { cfgs = await findSsoConfigsForEmailDomain(domain); } catch { cfgs = []; }
    if (cfgs.length === 0) return res.json(none);
    res.json({ sso: true, providers: cfgs.map(toPublicSsoProvider) });
  });

  /**
   * GET /api/auth/sso/start?config=<id>  — or — ?tenant=<hint>[&protocol=saml|oidc]
   *
   * Starts an SP-initiated login for ONE stored config. With ?config= the id
   * is authoritative; otherwise the tenant is resolved exactly as
   * /api/auth/sso/providers resolves it (explicit hint, then Host, then the
   * default tenant), failing closed on a degraded resolution. An env-sourced
   * provider is redirected to its historical route.
   */
  app.get("/api/auth/sso/start", authLimiter, async (req: Request, res: Response, next: NextFunction) => {
    let cfg: SsoConfig | null;
    const configId = typeof req.query?.config === "string" ? req.query.config.trim() : "";
    if (configId) {
      // A database error here rejected the handler promise with no response:
      // a hung sign-in. Answer 503 like the tenant-resolution branch below.
      try { cfg = await getSsoConfigForLogin(configId); } catch (e: any) {
        log.error(`SSO config read failed for ${configId}: ${e?.message ?? String(e)}`);
        return res.status(503).json({ message: "SSO is temporarily unavailable" });
      }
      if (!cfg) return res.status(404).json({ message: "SSO configuration not found or disabled" });
    } else {
      const hint = (typeof req.query?.tenant === "string" && req.query.tenant) || req.hostname || "";
      let resolution: Awaited<ReturnType<typeof resolveSsoForRequest>>;
      try { resolution = await resolveSsoForRequest(hint); } catch (e: any) {
        log.error(`SSO tenant resolution failed: ${e?.message ?? String(e)}`);
        return res.status(503).json({ message: "SSO is temporarily unavailable" });
      }
      if (resolution.degraded) return res.status(503).json({ message: "SSO is temporarily unavailable" });
      const wanted = req.query?.protocol === "oidc" ? "oidc" : req.query?.protocol === "saml" ? "saml" : null;
      cfg = wanted ? resolution[wanted] : (resolution.saml ?? resolution.oidc);
      // 404, as the ?config= branch answers for a missing id: a tenant with no
      // enabled SSO configuration is a thing that does not exist, not a
      // service that is down. The 503s above are reserved for the transient
      // cases (a failed or degraded tenant resolution), which a retry can fix.
      if (!cfg) return res.status(404).json({ message: "SSO is not configured for this organization" });
    }
    if (cfg.source === "env") {
      return res.redirect(cfg.protocol === "saml" ? "/api/auth/saml" : "/api/login");
    }
    let name: string;
    try { name = await ensureStrategyFor(cfg); } catch (e: any) {
      log.error(`SSO strategy build failed for config ${cfg.id}: ${e?.message ?? String(e)}`);
      return res.status(503).json({ message: "SSO is not usable for this organization — check the IdP configuration" });
    }
    passport.authenticate(name)(req, res, next);
  });

  /**
   * The per-config callback. GET is the OIDC authorization-code redirect; POST
   * is the SAML HTTP-POST ACS (and OIDC form_post). A GET against a SAML config
   * is refused rather than handed to passport-saml, which would treat it as a
   * login initiation.
   */
  const callback = (method: "GET" | "POST") => async (req: any, res: Response, next: NextFunction) => {
    const cfg = await getSsoConfigForLogin(String(req.params.configId ?? ""));
    if (!cfg) return res.status(404).json({ message: "SSO configuration not found or disabled" });
    if (method === "GET" && cfg.protocol === "saml") return res.status(405).json({ message: "The SAML callback accepts HTTP-POST only" });
    let name: string;
    try { name = await ensureStrategyFor(cfg); } catch (e: any) {
      log.error(`SSO strategy build failed for config ${cfg.id}: ${e?.message ?? String(e)}`);
      return res.status(503).json({ message: "SSO is not usable for this organization — check the IdP configuration" });
    }
    passport.authenticate(name, (err: any, user: any, info: any) => {
      if (err || !user) {
        // A stored SAML verify resolves the policy itself (samlAuth.ts) and
        // surfaces an unreadable one as this error. It is not an authentication
        // failure — answer retryably instead of redirecting to a login error.
        if (isMfaPolicyUnavailable(err)) return ssoPolicyUnavailable(req, res, cfg, err);
        return loginFailed(req, res, cfg, err?.message ?? info?.message ?? "authentication failed");
      }
      void completeSsoLogin(req, res, user, cfg).catch((e: any) => {
        log.error(`SSO login completion failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
        if (!res.headersSent) res.redirect("/login?error=sso_session");
      });
    })(req, res, next);
  };
  app.get("/api/auth/sso/:configId/callback", authLimiter, callback("GET"));
  app.post("/api/auth/sso/:configId/callback", authLimiter, callback("POST"));

  /** SP metadata for one stored SAML config: its entity id and its own ACS. */
  app.get("/api/auth/sso/:configId/metadata", async (req: Request, res: Response) => {
    let cfg: SsoConfig | null;
    try { cfg = await getSsoConfigForLogin(String(req.params.configId ?? "")); } catch (e: any) {
      log.error(`SSO metadata config read failed: ${e?.message ?? String(e)}`);
      return res.status(503).json({ message: "SSO is temporarily unavailable" });
    }
    if (!cfg || cfg.protocol !== "saml") return res.status(404).json({ message: "SAML configuration not found" });
    const xml = `<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="${xmlEscape(cfg.issuer || "exsiem-sp")}">
  <SPSSODescriptor AuthnRequestsSigned="${cfg.spPrivateKey ? "true" : "false"}" WantAssertionsSigned="true"
      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
        Location="${xmlEscape(ssoCallbackUrl(cfg))}" index="1"/>
  </SPSSODescriptor>
</EntityDescriptor>`;
    res.type("application/xml").send(xml);
  });

  log.info("per-tenant SSO login routes registered", { publicOrigin: ssoPublicOrigin({ callbackUrl: null }) || "(relative — set PUBLIC_BASE_URL)" });
}

export type { SsoProtocol };
