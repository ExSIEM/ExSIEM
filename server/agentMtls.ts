/**
 * Certificate-pinned agent authentication (mTLS-style defense-in-depth).
 *
 * ── WHAT THIS IMPLEMENTS (stated honestly) ────────────────────────────────────
 * This module implements the VERIFICATION + PINNING half of mutual-TLS agent
 * auth: given an incoming agent request, it extracts the client-certificate
 * SHA-256 fingerprint the connection presented and compares it (constant-time)
 * against the fingerprint pinned on the agent record. That is fully testable and
 * fully backward compatible.
 *
 * It does NOT terminate the TLS client-certificate handshake itself. In a real
 * deployment the handshake is done by:
 *   (a) a reverse proxy (nginx `ssl_verify_client on;` +
 *       `proxy_set_header X-SSL-Client-Fingerprint $ssl_client_fingerprint;`,
 *       or traefik `passTLSClientCert`), which forwards the verified fingerprint
 *       in a trusted header; OR
 *   (b) a Node HTTPS server started with `{ requestCert: true }`, where
 *       `req.socket.getPeerCertificate()` exposes the peer cert once the socket
 *       is `authorized`.
 * Either way, the fingerprint reaches this module, which pins/verifies it.
 *
 * ── TRUST BOUNDARY FOR THE HEADER PATH ────────────────────────────────────────
 * The `X-SSL-Client-Fingerprint` / `X-Client-Cert-Fingerprint` header is only
 * consulted when `TRUSTED_PROXY_CERT_HEADER=true` is set in the server env
 * (default OFF). Otherwise ANY client could spoof the header and defeat the
 * pin. Set it ONLY when a trusted reverse proxy terminates client-cert TLS and
 * strips/overwrites the header on inbound requests. The Node peer-cert path is
 * always trusted (it comes from the TLS layer, not a client-supplied header).
 *
 * The security win is real: an agent whose authMethod is 'mtls' rejects any
 * request whose presented client-cert fingerprint doesn't match the pinned one,
 * so a stolen Bearer key ALONE is useless — the attacker also needs the private
 * key backing the pinned certificate.
 *
 * #StumpIndustriesLLC;)
 */

import crypto from "crypto";

/**
 * Canonicalize a certificate fingerprint to a colon-free, uppercase hex string.
 * Accepts the colon-separated uppercase form Node/openssl emit
 * ("AB:CD:...:EF"), a lowercase run, or a "sha256:"/"SHA256 Fingerprint="
 * prefixed form. Returns "" for anything without hex content.
 */
export function normalizeFingerprint(s: unknown): string {
  if (typeof s !== "string") return "";
  // Drop a leading algorithm label like "sha256:" or "SHA256 Fingerprint=".
  let v = s.trim().replace(/^sha-?256\s*(fingerprint)?\s*[:=]\s*/i, "");
  // Keep only hex digits (this strips colons, spaces, and any stray label).
  v = v.replace(/[^0-9a-fA-F]/g, "");
  return v.toUpperCase();
}

/**
 * True when `s` normalizes to a well-formed SHA-256 fingerprint: exactly 64 hex
 * characters (256 bits). Colons and case are tolerated (normalized away first).
 */
export function isValidSha256Fingerprint(s: unknown): boolean {
  return /^[0-9A-F]{64}$/.test(normalizeFingerprint(s));
}

/**
 * Compute the SHA-256 fingerprint of a PEM (or DER) X.509 certificate, returned
 * in canonical colon-free uppercase hex. Returns "" if the cert can't be parsed.
 */
export function fingerprintFromPem(pem: unknown): string {
  if (typeof pem !== "string" && !Buffer.isBuffer(pem)) return "";
  try {
    const cert = new crypto.X509Certificate(pem as any);
    // .fingerprint256 is colon-separated uppercase hex ("AB:CD:...").
    return normalizeFingerprint(cert.fingerprint256);
  } catch {
    return "";
  }
}

/** Constant-time equality of two fingerprints after normalization. */
export function fingerprintsMatch(a: unknown, b: unknown): boolean {
  const na = normalizeFingerprint(a);
  const nb = normalizeFingerprint(b);
  if (!na || !nb || na.length !== nb.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(na, "utf8"), Buffer.from(nb, "utf8"));
  } catch {
    return false;
  }
}

/** Whether the trusted-proxy client-cert header is enabled in the env. */
export function trustedProxyHeaderEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return String(env.TRUSTED_PROXY_CERT_HEADER ?? "").toLowerCase() === "true";
}

// Reverse-proxy headers that (when the env opts in) carry the fingerprint of the
// client cert the proxy verified during its own TLS handshake. nginx commonly
// sets X-SSL-Client-Fingerprint ($ssl_client_fingerprint); other stacks use
// X-Client-Cert-Fingerprint. Both are consulted, first non-empty wins.
const PROXY_FINGERPRINT_HEADERS = ["x-ssl-client-fingerprint", "x-client-cert-fingerprint"] as const;

/**
 * Extract the client-certificate SHA-256 fingerprint presented on THIS request,
 * in canonical colon-free uppercase hex, or null if none is available.
 *
 * Priority (highest trust first):
 *   1. Node TLS peer certificate — `req.socket.getPeerCertificate()` — but only
 *      when the socket is `authorized` (the TLS layer verified the client cert).
 *      This is always trusted: it comes from the handshake, not from the client.
 *   2. A trusted reverse-proxy header (X-SSL-Client-Fingerprint /
 *      X-Client-Cert-Fingerprint) — ONLY when TRUSTED_PROXY_CERT_HEADER=true.
 *      Without that env flag the header is ignored, so an untrusted client can't
 *      spoof it.
 */
export function clientCertFingerprint(
  req: any,
  env: NodeJS.ProcessEnv = process.env,
): string | null {
  // 1) Node TLS peer cert (authorized-TLS connection).
  try {
    const socket = req?.socket ?? req?.connection;
    const authorized = socket?.authorized === true;
    const getPeer = socket?.getPeerCertificate;
    if (authorized && typeof getPeer === "function") {
      const peer = getPeer.call(socket);
      const fp = peer && typeof peer === "object" ? (peer as any).fingerprint256 : null;
      const norm = normalizeFingerprint(fp);
      if (norm) return norm;
    }
  } catch {
    // fall through to the header path
  }

  // 2) Trusted reverse-proxy header (opt-in only).
  if (trustedProxyHeaderEnabled(env)) {
    const headers = req?.headers ?? {};
    for (const name of PROXY_FINGERPRINT_HEADERS) {
      const raw = headers[name];
      const val = Array.isArray(raw) ? raw[0] : raw;
      const norm = normalizeFingerprint(val);
      if (norm) return norm;
    }
  }

  return null;
}

/**
 * Decide whether an mTLS-pinned agent's request should be accepted, given the
 * fingerprint the connection presented. Pure + side-effect free so it's trivial
 * to unit-test the whole matrix.
 *
 *   - Agent whose authMethod !== 'mtls' (or has no pin): always ok — Bearer-only
 *     agents are entirely unaffected (backward compatibility).
 *   - Agent whose authMethod === 'mtls': ok ONLY when a client-cert fingerprint
 *     is present AND matches the pinned one (constant-time). A missing or
 *     mismatched fingerprint is rejected.
 */
export function evaluateAgentCertPin(
  agent: { authMethod?: string | null; certificateFingerprint?: string | null },
  presentedFingerprint: string | null,
): { ok: true } | { ok: false; reason: "missing" | "mismatch" } {
  const pinned = normalizeFingerprint(agent?.certificateFingerprint);
  // Enforcement is keyed on the PERSISTED pinned fingerprint. The agents table
  // stores certificateFingerprint but has no authMethod column, so pin-presence
  // is the reliable signal: an agent with no pin is Bearer-only (nothing to
  // enforce); once a fingerprint is pinned, the request must present a matching
  // client-cert fingerprint. (authMethod is accepted in the type for callers but
  // is not required — a stored pin alone triggers enforcement.)
  if (!pinned) return { ok: true };
  if (!presentedFingerprint) return { ok: false, reason: "missing" };
  if (!fingerprintsMatch(presentedFingerprint, pinned)) return { ok: false, reason: "mismatch" };
  return { ok: true };
}
