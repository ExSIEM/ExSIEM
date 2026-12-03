/**
 * Refuse a request authenticated by an API key.
 *
 * The API-key branch of isAuthenticated sets req.user to the key's OWNER, and
 * the write floor (apiKeyService.keyAllowsWriteToPath) maps no rule onto the
 * owner's own second factors — so any key holding a single write-ish scope
 * (an ingest key with ["write:logs"]) passes the floor on them. Enrolling a
 * TOTP secret or a passkey with such a key binds an attacker's authenticator
 * to the owner's account and turns a leaked machine credential into an
 * interactive console login; removing one locks the owner out.
 *
 * Changing the human's own authenticators is an owner action: it needs an
 * interactive session (native/OIDC/SAML), never a bearer key. One guard, used
 * by every route that adds, replaces or removes one, so the next such route
 * cannot pick up a copy that drifted. The same holds for registering a
 * browser's push subscription (pushRoutes.ts), which turns the tenant's
 * offense alerts into a feed to whatever endpoint registered it.
 */
export function requireInteractiveSession(message: string) {
  return function requireInteractiveSession(req: any, res: any, next: any) {
    if (req.authMethod === "api_key") {
      return res.status(403).json({ error: "interactive_session_required", message });
    }
    next();
  };
}

/**
 * Platform-level actions — the ones that act on the whole deployment or hand
 * out platform privilege — take an interactive session too.
 *
 * A superadmin's API key authenticates as a superadmin (rbac.apiKeyEffectiveRole
 * keeps the owner's role when the key was issued under it). enforceTenantIsolation
 * already pins such a key to its own tenant and drops req.isSuperAdmin, but every
 * guard that reads the ROLE — requireSuperAdmin, effectiveRoleFor(req) ===
 * "superadmin", req.user.role === "superadmin" — still admitted it. So a leaked
 * key could grant superadmin, create tenants, restore a backup over the database
 * or mint a node enrollment token for any tenant: a bearer string became full
 * control of the deployment.
 *
 * requireSuperAdmin (server/rbac.ts) applies this to every write it guards, and
 * the handful of routes whose superadmin check is inline carry it explicitly.
 * Reads stay reachable by key, so monitoring automation keeps working.
 * tests/platform-actions-need-an-interactive-session.test.ts holds the list.
 */
export const PLATFORM_ACTION_MESSAGE =
  "Platform-level actions (superadmin grants, tenants, backups restore, node enrollment, deployment settings) " +
  "need an interactive sign-in; an API key cannot perform them.";

export const requirePlatformSession = requireInteractiveSession(PLATFORM_ACTION_MESSAGE);

/**
 * The same refusal for a handler whose platform reach is CONDITIONAL — e.g.
 * PATCH /api/users/:id is an ordinary admin write until the body grants or
 * revokes the superadmin role. Answers the 403 and returns true when the
 * request came from an API key.
 */
export function refusedForApiKey(req: any, res: any, message: string = PLATFORM_ACTION_MESSAGE): boolean {
  if (req?.authMethod !== "api_key") return false;
  res.status(403).json({ error: "interactive_session_required", message });
  return true;
}
