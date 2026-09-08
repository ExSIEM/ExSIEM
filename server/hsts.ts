/**
 * HTTP Strict-Transport-Security — emitted ONLY on a TLS connection.
 *
 * Both header middlewares (helmet in security.ts and securityHeaders in
 * securityHardening.ts) used to send HSTS on every production response, TLS or
 * not. Browsers ignore HSTS received over plain HTTP, so it was not a
 * vulnerability, but it contradicted the deployment notes ("the app sets it
 * when it sees an https connection") and misled operators diagnosing a proxy:
 * a plain-HTTP probe showed the header and looked like TLS was terminated.
 *
 * `req.secure` is true for a direct TLS listener and, behind the configured
 * trusted proxy (`app.set("trust proxy", TRUSTED_PROXY_HOPS)` in auth.ts), for
 * X-Forwarded-Proto: https from the TLS terminator — so a Caddy/nginx front
 * still gets the header on every response it forwards from an https request.
 */
import type { Request, Response, NextFunction } from "express";

// `preload` is consent to permanent inclusion of the WHOLE registrable domain
// in the browser preload lists; an operator running ExSIEM on siem.corp.example
// with HTTP-only sibling subdomains must not be signed up implicitly. Opt in
// with HSTS_PRELOAD=true once every subdomain serves HTTPS.
export const HSTS_PRELOAD = /^(1|true|yes)$/i.test(String(process.env.HSTS_PRELOAD ?? ""));
export const HSTS_VALUE = `max-age=31536000; includeSubDomains${HSTS_PRELOAD ? "; preload" : ""}`;

/** True when this response should carry HSTS: production AND a TLS request. */
export function shouldEmitHsts(req: Pick<Request, "secure">, nodeEnv: string | undefined = process.env.NODE_ENV): boolean {
  return nodeEnv === "production" && req.secure === true;
}

export function hstsMiddleware(req: Request, res: Response, next: NextFunction): void {
  if (shouldEmitHsts(req)) res.setHeader("Strict-Transport-Security", HSTS_VALUE);
  next();
}
