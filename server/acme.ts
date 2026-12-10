/**
 * A small ACME client (RFC 8555) — what System → Certificates uses to get a
 * publicly trusted HTTPS certificate from Let's Encrypt, or from any ACME CA
 * that needs no external account binding.
 *
 * Deliberately narrow: one ECDSA P-256 account key, the HTTP-01 challenge only
 * (so no wildcard names), and no storage of its own — the caller persists the
 * account and publishes each challenge answer where GET
 * /.well-known/acme-challenge/<token> can find it (server/certificates.ts).
 *
 * HTTP-01 is answered by the application, not nginx: the CA fetches
 * http://<name>/.well-known/acme-challenge/<token>, install.sh's port-80 site
 * redirects that to https://, the CA follows the redirect without checking the
 * certificate (RFC 8555 §8.3), and nginx's 443 site proxies it here. So an
 * existing server needs no nginx change.
 *
 * Outbound requests use global fetch, which installGlobalFetchProxy routes
 * through HTTPS_PROXY when one is set (server/lib/egressProxy.ts).
 *
 * Tested against Pebble, Let's Encrypt's own test CA:
 * tests/certificates-lets-encrypt.test.ts.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, type KeyObject } from "crypto";

export const LETS_ENCRYPT_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory";
export const LETS_ENCRYPT_STAGING_DIRECTORY = "https://acme-staging-v02.api.letsencrypt.org/directory";

export class AcmeError extends Error {
  constructor(message: string, readonly type?: string, readonly status?: number) {
    super(message);
    this.name = "AcmeError";
  }
}

const b64u = (b: Buffer | string): string => Buffer.from(b).toString("base64url");

/** A new account key, PEM (PKCS#8). */
export function newAccountKeyPem(): string {
  return generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" }) as string;
}

/** The public JWK of a key, only the members RFC 7638 hashes. */
export function publicJwk(key: KeyObject): Record<string, string> {
  const j = createPublicKey(key).export({ format: "jwk" }) as Record<string, string>;
  if (j.kty === "EC") return { crv: j.crv, kty: j.kty, x: j.x, y: j.y };
  if (j.kty === "RSA") return { e: j.e, kty: j.kty, n: j.n };
  throw new AcmeError(`unsupported account key type ${j.kty}`);
}

/** RFC 7638 thumbprint: SHA-256 over the required members in lexical order. */
export function jwkThumbprint(jwk: Record<string, string>): string {
  const members = jwk.kty === "EC" ? ["crv", "kty", "x", "y"] : jwk.kty === "RSA" ? ["e", "kty", "n"] : null;
  if (!members) throw new AcmeError(`unsupported JWK type ${jwk.kty}`);
  const canonical = "{" + members.map((m) => `${JSON.stringify(m)}:${JSON.stringify(jwk[m])}`).join(",") + "}";
  return b64u(createHash("sha256").update(canonical).digest());
}

export interface ObtainOptions {
  directoryUrl: string;
  accountKeyPem: string;
  email?: string;
  names: string[];
  /** The certificate request, DER. */
  csrDer: Buffer;
  /** Make `keyAuthorization` the answer to GET /.well-known/acme-challenge/<token>. */
  publish(token: string, keyAuthorization: string): Promise<void>;
  unpublish(token: string): Promise<void>;
  /** Overall deadline. Default 3 minutes. */
  timeoutMs?: number;
  /** Between status polls when the CA sends no Retry-After. Default 2 s. */
  pollMs?: number;
}

interface Problem { type?: string; detail?: string; subproblems?: Array<{ detail?: string; identifier?: { value?: string } }> }

function problemText(p: Problem | null | undefined, fallback: string): string {
  if (!p) return fallback;
  const subs = (p.subproblems ?? []).map((s) => `${s.identifier?.value ? s.identifier.value + ": " : ""}${s.detail ?? ""}`).filter(Boolean);
  return [p.detail || fallback, ...subs].join(" — ");
}

/**
 * Register (or find) the account, order a certificate for `names`, answer the
 * HTTP-01 challenges, finalize with the CSR and download the chain.
 * Returns the PEM chain (leaf first) and the account URL.
 */
export async function obtainCertificate(o: ObtainOptions): Promise<{ chainPem: string; accountUrl: string }> {
  const deadline = Date.now() + (o.timeoutMs ?? 180_000);
  const pollMs = o.pollMs ?? 2_000;
  const key = createPrivateKey(o.accountKeyPem);
  const jwk = publicJwk(key);
  const alg = jwk.kty === "EC" ? "ES256" : "RS256";
  const thumbprint = jwkThumbprint(jwk);

  const timeLeft = () => {
    const ms = deadline - Date.now();
    if (ms <= 0) throw new AcmeError("The certificate authority did not finish in time — try again; its status page may show an incident");
    return ms;
  };
  const request = async (url: string, init: RequestInit): Promise<Response> => {
    try {
      return await fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(Math.min(30_000, timeLeft())) });
    } catch (e: any) {
      if (e instanceof AcmeError) throw e;
      throw new AcmeError(`Cannot reach the certificate authority at ${new URL(url).host}: ${e?.cause?.message ?? e?.message ?? String(e)}`);
    }
  };

  const dirRes = await request(o.directoryUrl, { method: "GET" });
  if (!dirRes.ok) throw new AcmeError(`The ACME directory ${o.directoryUrl} answered ${dirRes.status}`);
  const dir = (await dirRes.json().catch(() => null)) as any;
  if (!dir?.newNonce || !dir?.newAccount || !dir?.newOrder) throw new AcmeError(`${o.directoryUrl} is not an ACME directory`);
  if (dir.meta?.externalAccountRequired) {
    throw new AcmeError("This certificate authority requires external account binding, which ExSIEM does not support — use Let's Encrypt, or create a signing request and have that CA sign it");
  }

  let nonce: string | null = null;
  const takeNonce = (r: Response) => { const n = r.headers.get("replay-nonce"); if (n) nonce = n; };
  const freshNonce = async (): Promise<string> => {
    if (nonce) { const n = nonce; nonce = null; return n; }
    const r = await request(dir.newNonce, { method: "HEAD" });
    const n = r.headers.get("replay-nonce");
    if (!n) throw new AcmeError("The certificate authority sent no nonce");
    return n;
  };

  let kid: string | null = null;
  /** A signed POST; `payload` null is POST-as-GET. */
  const post = async (url: string, payload: unknown | null, accept?: string): Promise<{ res: Response; body: any; text: string }> => {
    for (let attempt = 0; ; attempt++) {
      const protectedHeader: Record<string, unknown> = { alg, nonce: await freshNonce(), url, ...(kid ? { kid } : { jwk }) };
      const p = b64u(JSON.stringify(protectedHeader));
      const pl = payload === null ? "" : b64u(JSON.stringify(payload));
      const signature = b64u(sign("sha256", Buffer.from(`${p}.${pl}`), alg === "ES256" ? { key, dsaEncoding: "ieee-p1363" } : key));
      const res = await request(url, {
        method: "POST",
        headers: { "content-type": "application/jose+json", ...(accept ? { accept } : {}) },
        body: JSON.stringify({ protected: p, payload: pl, signature }),
      });
      takeNonce(res);
      const text = await res.text();
      let body: any = null;
      try { body = JSON.parse(text); } catch { /* a certificate chain, or empty */ }
      if (res.ok) return { res, body, text };
      // A CA may reject any nonce (Pebble does 5% of the time, on purpose);
      // the error carries a fresh one. Anything else is a real refusal.
      if (body?.type === "urn:ietf:params:acme:error:badNonce" && attempt < 5) continue;
      throw new AcmeError(problemText(body, `${new URL(url).pathname} answered ${res.status}`), body?.type, res.status);
    }
  };
  const pause = async (res?: Response) => {
    const ra = Number(res?.headers.get("retry-after"));
    const ms = Number.isFinite(ra) && ra > 0 ? Math.min(ra * 1000, 10_000) : pollMs;
    await new Promise((r) => setTimeout(r, Math.min(ms, timeLeft())));
  };

  // Account: newAccount with an existing key returns that account (200).
  const acct = await post(dir.newAccount, {
    termsOfServiceAgreed: true,
    ...(o.email ? { contact: [`mailto:${o.email}`] } : {}),
  });
  kid = acct.res.headers.get("location");
  if (!kid) throw new AcmeError("The certificate authority returned no account URL");

  // Order.
  const ord = await post(dir.newOrder, { identifiers: o.names.map((value) => ({ type: "dns", value })) });
  const orderUrl = ord.res.headers.get("location");
  if (!orderUrl) throw new AcmeError("The certificate authority returned no order URL");
  let order = ord.body;

  const published: string[] = [];
  try {
    for (const authzUrl of order.authorizations ?? []) {
      let authz = (await post(authzUrl, null)).body;
      if (authz.status === "valid") continue;
      const name = authz.identifier?.value ?? "?";
      const ch = (authz.challenges ?? []).find((c: any) => c.type === "http-01");
      if (!ch) throw new AcmeError(`The certificate authority offers no HTTP-01 challenge for ${name}${authz.wildcard ? " (a wildcard name needs DNS-01, which ExSIEM does not do)" : ""}`);
      await o.publish(ch.token, `${ch.token}.${thumbprint}`);
      published.push(ch.token);
      await post(ch.url, {});
      for (;;) {
        const r = await post(authzUrl, null);
        authz = r.body;
        if (authz.status === "valid") break;
        if (authz.status !== "pending") {
          const failed = (authz.challenges ?? []).find((c: any) => c.type === "http-01")?.error;
          throw new AcmeError(`${name}: ${problemText(failed, `validation ${authz.status}`)}`, failed?.type);
        }
        await pause(r.res);
      }
    }
  } finally {
    for (const t of published) await o.unpublish(t).catch(() => { /* best effort */ });
  }

  // Ready → finalize → valid.
  for (;;) {
    if (order.status === "ready" || order.status === "valid" || order.status === "processing") break;
    if (order.status === "invalid") throw new AcmeError(problemText(order.error, "The order became invalid"));
    const r = await post(orderUrl, null);
    order = r.body;
    if (order.status === "pending") await pause(r.res);
  }
  if (order.status === "ready") order = (await post(order.finalize, { csr: b64u(o.csrDer) })).body;
  for (;;) {
    if (order.status === "valid" && order.certificate) break;
    if (order.status === "invalid") throw new AcmeError(problemText(order.error, "The order became invalid at finalization"));
    const r = await post(orderUrl, null);
    order = r.body;
    if (order.status !== "valid") await pause(r.res);
  }

  const cert = await post(order.certificate, null, "application/pem-certificate-chain");
  if (!/-----BEGIN CERTIFICATE-----/.test(cert.text)) throw new AcmeError("The certificate authority returned no certificate");
  return { chainPem: cert.text.trim() + "\n", accountUrl: kid };
}
