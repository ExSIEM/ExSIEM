/**
 * Where the HTTP listener binds.
 *
 * The API listener bound 0.0.0.0 unconditionally since the first release, and
 * the HOST variable the deployables passed (deploy/docker-compose.yml,
 * deploy/.env.production) was read by nothing — tests/env-example-documented
 * struck it from .env.example for exactly that reason. On a bare-metal install
 * the consequence was that nginx was never the only way in: the Node port was
 * reachable from the network beside it, which skips the proxy's TLS, its
 * rate-limit zones and its X-Forwarded-* rewriting, and — with the default of
 * one trusted proxy hop — lets a direct caller forge req.ip through
 * X-Forwarded-For (audit M-02). install.sh now writes HOST=127.0.0.1 for a
 * standalone host, where nginx is the port's only client, and the server has
 * to honour it for that to mean anything.
 *
 * One module, so a test can pin the answer without booting the server:
 *   • unset / empty  → 0.0.0.0 — unchanged for every existing install, whose
 *                      .env has no HOST line;
 *   • an IP literal  → that address, v4 or v6;
 *   • anything else  → refused. A hostname would resolve through DNS at bind
 *                      time ("localhost" is ::1 on some hosts, where an nginx
 *                      upstream of 127.0.0.1 then reaches nothing), and falling
 *                      back to 0.0.0.0 on a typo would silently widen a port
 *                      the operator meant to close. A security setting fails
 *                      closed; the caller logs the message and exits.
 */
import { isIP } from "node:net";

export const DEFAULT_LISTEN_HOST = "0.0.0.0";

export interface ListenHost {
  host: string;
  /** "env" when HOST supplied it, "default" otherwise — said on the boot line. */
  source: "env" | "default";
}

export class InvalidListenHostError extends Error {
  constructor(public readonly value: string) {
    super(
      `HOST=${JSON.stringify(value)} is not an IP literal. Use 0.0.0.0 (every interface), ` +
      `127.0.0.1 (this host only — what install.sh writes for a standalone install, where nginx ` +
      `is the port's only client) or an IPv6 literal such as ::1. A hostname is refused rather ` +
      `than resolved, and the server does not fall back to every interface on a typo.`,
    );
    this.name = "InvalidListenHostError";
  }
}

export function resolveListenHost(raw: string | undefined = process.env.HOST): ListenHost {
  const value = (raw ?? "").trim();
  if (value === "") return { host: DEFAULT_LISTEN_HOST, source: "default" };
  if (isIP(value) === 0) throw new InvalidListenHostError(value);
  return { host: value, source: "env" };
}

/**
 * Is this bind address reachable ONLY from this machine?
 *
 * Exported because the boot banner has to ask the same question the boot line
 * answers. It printed "Reachable from other machines at: http://<LAN>:<PORT>"
 * beside "bound to 127.0.0.1 (loopback only)" — an address no Node listener
 * was on (audit L-04). One predicate, so the two lines cannot disagree.
 */
export function isLoopbackHost(host: string): boolean {
  return isIP(host) !== 0 && /^(127\.|::1$|0:0:0:0:0:0:0:1$)/.test(host);
}

/** Is this bind address every interface (the default), rather than one? */
export function isWildcardHost(host: string): boolean {
  return host === "0.0.0.0" || host === "::";
}

/** For the boot line: which socket, and whether an operator chose it. */
export function describeListenHost(h: ListenHost): string {
  const scope = isWildcardHost(h.host)
    ? "every interface"
    : isLoopbackHost(h.host) ? "loopback only" : "one interface";
  return `${h.host} (${scope}${h.source === "env" ? ", from HOST" : ""})`;
}
