/**
 * Whether this process's TLS can use the hybrid post-quantum key exchange
 * X25519MLKEM768 (ML-KEM-768, FIPS 203, combined with X25519).
 *
 * Node takes its TLS from the OpenSSL it was built with, and OpenSSL 3.5 is the
 * first to offer the group: from there it is in the default list, so with no
 * `ecdhCurve` set Node offers it as a client and accepts it as a server. The
 * Node 22 line moved to OpenSSL 3.5 at 22.20.0 (package.json engines.node). A
 * distribution's Node can be linked against the system OpenSSL instead, so the
 * version number alone is not the answer — asking OpenSSL is.
 *
 * This covers the TLS the Node process itself terminates or opens: the Beats
 * receiver, a server run without a proxy, and every outbound connection (feeds,
 * AI providers, webhooks). The browser-facing HTTPS of a standard install is
 * nginx's, reported by install.sh. docs/CRYPTOGRAPHY.md.
 */
import tls from "node:tls";

export const PQ_HYBRID_GROUP = "X25519MLKEM768";

export function postQuantumKeyExchangeAvailable(): boolean {
  try {
    tls.createSecureContext({ ecdhCurve: PQ_HYBRID_GROUP });
    return true;
  } catch {
    return false;
  }
}

/** One line for the boot log. */
export function describeKeyExchange(): string {
  const ossl = process.versions.openssl ?? "unknown";
  return postQuantumKeyExchangeAvailable()
    ? `hybrid post-quantum (${PQ_HYBRID_GROUP}) offered and accepted — OpenSSL ${ossl}`
    : `classical only — OpenSSL ${ossl} has no ${PQ_HYBRID_GROUP} (3.5 or later does; Node 22.20+ ships it). See docs/CRYPTOGRAPHY.md`;
}
