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
