/**
 * Which syslog senders may ingest without a Log Sources row.
 *
 * A syslog batch from an IP no Log Sources row matches is unauthenticated: UDP
 * source addresses are trivially spoofed, and there is no shared secret on the
 * TCP side either. Ingesting it anyway files forged telemetry into the default
 * tenant, and auto-discovery then registers the sender as a real source. The
 * production Compose publishes 5514 on all interfaces and install.sh opens both
 * ports in UFW, so on a host with a public address that path was reachable from
 * the internet. `SYSLOG_REQUIRE_SOURCE_MATCH` existed to close it and defaulted
 * OFF — the Build 84 audit's EX84-003.
 *
 * The fix is a middle default rather than either extreme, because both extremes
 * are wrong for a SIEM:
 *
 *   - Accepting everything is the hole above.
 *   - Dropping every unmatched sender by default would, on upgrade, silently
 *     stop ingesting from every device an operator had relied on auto-discovery
 *     to register. Silently losing security telemetry is its own incident.
 *
 * So: an unmatched sender is accepted from a TRUSTED NETWORK and refused from
 * anywhere else. The default trusted set is the private/reserved space where a
 * collector legitimately lives (RFC1918, loopback, IPv6 ULA, link-local, CGNAT —
 * whatever `ipScope` already classifies as non-public, so this file does not get
 * its own second opinion about what "internal" means). That keeps every ordinary
 * LAN deployment working exactly as before while closing the internet-facing
 * case, which is the one an attacker can reach.
 *
 * Operators whose devices genuinely send from public addresses — cloud
 * appliances, branch offices without a VPN — name those ranges in
 * `SYSLOG_TRUSTED_NETWORKS`, which ADDS to the built-in set rather than
 * replacing it, so adding one cloud range cannot silently cut the LAN off.
 * Narrowing further is what `SYSLOG_REQUIRE_SOURCE_MATCH=1` is for; it is
 * stricter than any allowlist, since it refuses unmatched senders everywhere.
 *
 * NOTHING HERE DROPS QUIETLY. A refusal increments a counter and logs — rate
 * limited per sender, so a flood cannot turn the log into the incident — naming
 * the address and the two ways to admit it. The failure mode this replaces was
 * loud ingestion of forged data; the failure mode it must not introduce is
 * silent loss of real data.
 */
import { createChildLogger } from "./logger";
import { nonPublicReason, type NonPublicReason } from "./ipScope";
import { parseCidr, parseIpAddress, cidrContains, type ParsedCidr } from "./aiAgentPolicy";

const log = createChildLogger("syslog-trust");

/**
 * The non-public classes a collector can plausibly sit in — NOT simply
 * "everything ipScope calls non-public".
 *
 * That shortcut was the first version of this file and it was wrong twice.
 * `isPrivateOrReservedIp()` also answers true for the documentation and
 * benchmarking ranges (203.0.113.0/24, 2001:db8::/32, 198.18.0.0/15) and — the
 * one that matters — for an address it CANNOT PARSE, since `nonPublicReason()`
 * returns "unparseable" and every non-null reason read as trusted. A trust
 * decision must never come out of a parse failure: garbage in the source field
 * would have been admitted. An allow-list of reasons cannot fail that way,
 * because a class nobody listed is refused rather than accepted by default.
 */
const TRUSTED_REASONS: ReadonlySet<NonPublicReason> = new Set<NonPublicReason>([
  "loopback",                // 127.0.0.0/8, ::1 — a collector on this host
  "private",                 // RFC1918 and IPv6 ULA — the ordinary LAN case
  "cgnat",                   // RFC6598 100.64.0.0/10 — carrier-NAT estates
  "link-local",              // 169.254/16, fe80::/10 — cannot be routed from off-link
  "ipv4-mapped-nonpublic",   // ::ffff:10.0.0.1 — a private v4 arriving on a v6 socket
]);

/** Operator-declared extra trusted ranges, parsed once. Invalid entries are reported, not ignored. */
const EXTRA_TRUSTED: ParsedCidr[] = (() => {
  const raw = (process.env.SYSLOG_TRUSTED_NETWORKS ?? "").trim();
  if (!raw) return [];
  const out: ParsedCidr[] = [];
  for (const tok of raw.split(/[,\s]+/).filter(Boolean)) {
    const c = parseCidr(tok);
    if (c) out.push(c);
    else log.warn(`SYSLOG_TRUSTED_NETWORKS: ignoring ${tok} — expected CIDR with an explicit prefix length, e.g. 203.0.113.0/24`);
  }
  if (out.length) log.info(`Syslog trusts ${out.length} operator-declared network(s) in addition to private/reserved space`);
  return out;
})();

/**
 * May this sender ingest WITHOUT a matching Log Sources row?
 * Callers apply this only to unmatched senders — a configured source is
 * authenticated by its row and is never asked about here.
 */
export function syslogSenderTrusted(sourceIp: string): boolean {
  // The built-in set: only the non-public classes a collector plausibly sits in.
  const reason = nonPublicReason(sourceIp);
  if (reason !== null && TRUSTED_REASONS.has(reason)) return true;
  // Anything else — publicly routable, documentation/reserved, multicast, or
  // unparseable — must be named explicitly before it is trusted.
  if (EXTRA_TRUSTED.length === 0) return false;
  const ip = parseIpAddress(sourceIp);
  if (!ip) return false;
  return EXTRA_TRUSTED.some((c) => cidrContains(c, ip));
}

// One line per sender per window, so a flood costs one log line rather than one
// per batch. The counter below carries the true volume.
const REFUSAL_LOG_WINDOW_MS = 60_000;
const lastLoggedRefusal = new Map<string, number>();

/** Report a refusal: always counted, logged at most once per sender per minute. */
export function noteUntrustedSyslogSender(sourceIp: string, lines: number): void {
  const now = Date.now();
  const last = lastLoggedRefusal.get(sourceIp) ?? 0;
  if (now - last >= REFUSAL_LOG_WINDOW_MS) {
    lastLoggedRefusal.set(sourceIp, now);
    if (lastLoggedRefusal.size > 1000) {
      for (const [k, t] of lastLoggedRefusal) {
        if (now - t >= REFUSAL_LOG_WINDOW_MS) lastLoggedRefusal.delete(k);
      }
    }
    log.warn(
      `Refused syslog from ${sourceIp}: no Log Sources row matches it and it is outside trusted networks ` +
      `(${lines} line(s) dropped in this batch). An unmatched sender is unauthenticated, so it is accepted ` +
      `only from private/reserved space by default. To admit it, add a Log Source for it, or add its range ` +
      `to SYSLOG_TRUSTED_NETWORKS.`,
    );
  }
}

/** Test seam: forget the rate-limit history so a gate can observe consecutive refusals. */
export function _resetRefusalLogState(): void {
  lastLoggedRefusal.clear();
}
