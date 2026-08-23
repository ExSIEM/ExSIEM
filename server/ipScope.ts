/**
 * One answer to "may this address be sent to a third party?".
 *
 * Eight copies of this predicate had grown across the server, and they did not
 * agree. Three were hardened and near-identical — iocEnrichmentService,
 * ipReputationEngine, alertEnrichmentPipeline — each carrying a comment saying
 * it "must match the hardened siblings", which is three files kept in step by
 * hand and a note asking the next person to keep doing it. The other five were
 * whatever their author needed at the time:
 *
 *   routes.ts /api/enrich/ip/:ip   10./192.168./172.16-31./127.0.0.1 only, and
 *                                  — the actual defect — computed AFTER the
 *                                  fetch to ip-api.com had already happened
 *   routes.ts log-geolocation      `startsWith("172.1")`, which also swallows
 *                                  172.1.x.x and 172.10-15.x.x (public space)
 *   aiContentDlp                   IPv4-only, no loopback, no link-local
 *   attackChainPredictor           no CGNAT, no 0.0.0.0/broadcast
 *   security.ts                    its own spelling again
 *
 * A predicate that decides whether an internal address is handed to a public
 * service should not be a per-file opinion. This module is the single
 * definition; tests/ip-scope-centralized.test.ts fails the build on a new copy.
 *
 * The rule is deliberately conservative: `isPublicRoutableIp` returns TRUE only
 * for addresses positively established as globally routable unicast. Anything
 * unparseable, unrecognised, or in a reserved range answers false, because the
 * consequence of a wrong `true` is disclosing an internal address to a third
 * party, and the consequence of a wrong `false` is an enrichment we skip.
 *
 * #StumpIndustriesLLC;)
 */

/** Ranges that must never be sent to an external reputation/GeoIP provider. */
export type NonPublicReason =
  | "unparseable"
  | "loopback"
  | "private"            // RFC1918 / IPv6 ULA
  | "cgnat"              // RFC6598 100.64.0.0/10
  | "link-local"         // 169.254/16 (incl. cloud metadata) and fe80::/10
  | "unspecified"        // 0.0.0.0, ::
  | "broadcast"
  | "multicast"
  | "reserved"           // 240.0.0.0/4, documentation ranges, benchmarking
  | "ipv4-mapped-nonpublic";

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function classifyV4(ip: string): NonPublicReason | null {
  const m = V4.exec(ip);
  if (!m) return "unparseable";
  const o = m.slice(1).map(Number);
  if (o.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return "unparseable";
  const [a, b] = o;
  if (a === 0) return "unspecified";                                  // 0.0.0.0/8
  if (a === 10) return "private";                                     // 10/8
  if (a === 127) return "loopback";                                   // 127/8
  if (a === 169 && b === 254) return "link-local";                    // 169.254/16 (169.254.169.254)
  if (a === 172 && b >= 16 && b <= 31) return "private";              // 172.16/12
  if (a === 192 && b === 168) return "private";                       // 192.168/16
  if (a === 100 && b >= 64 && b <= 127) return "cgnat";               // 100.64/10
  if (a === 192 && b === 0 && o[2] === 0) return "reserved";          // 192.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && o[2] === 2) return "reserved";          // 192.0.2/24 TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return "reserved";         // 198.18/15 benchmarking
  if (a === 198 && b === 51 && o[2] === 100) return "reserved";       // 198.51.100/24 TEST-NET-2
  if (a === 203 && b === 0 && o[2] === 113) return "reserved";        // 203.0.113/24 TEST-NET-3
  if (a === 255 && b === 255 && o[2] === 255 && o[3] === 255) return "broadcast";
  if (a >= 224 && a <= 239) return "multicast";                       // 224/4
  if (a >= 240) return "reserved";                                    // 240/4 incl. 255/8
  return null;
}

function classifyV6(raw: string): NonPublicReason | null {
  const ip = raw.toLowerCase();
  if (ip === "::" ) return "unspecified";
  if (ip === "::1") return "loopback";
  // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible — classify by the embedded
  // address, so ::ffff:10.0.0.1 cannot be sent out as "an IPv6 address".
  const mapped = /^(?:::ffff:|::)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/.exec(ip);
  if (mapped) {
    const r = classifyV4(mapped[1]);
    return r ? (r === "unparseable" ? "unparseable" : "ipv4-mapped-nonpublic") : null;
  }
  if (/^fe[89ab][0-9a-f]?:/.test(ip)) return "link-local";            // fe80::/10
  if (/^f[cd][0-9a-f]{0,2}:/.test(ip)) return "private";              // fc00::/7 ULA
  if (/^ff[0-9a-f]{0,2}:/.test(ip)) return "multicast";               // ff00::/8
  if (/^2001:0?db8:/.test(ip)) return "reserved";                     // 2001:db8::/32 documentation
  if (/^(2001:0?0?2:|0100:)/.test(ip)) return "reserved";             // benchmarking / discard-only
  return null;
}

/**
 * Why this address may not go to a third party, or null if it may.
 *
 * Accepts the `::ffff:` prefix Node puts on IPv4 peers of a dual-stack socket,
 * and an optional zone id / surrounding brackets.
 */
export function nonPublicReason(ipRaw: unknown): NonPublicReason | null {
  let ip = String(ipRaw ?? "").trim().toLowerCase();
  if (!ip) return "unparseable";
  if (ip.startsWith("[") && ip.includes("]")) ip = ip.slice(1, ip.indexOf("]"));
  ip = ip.split("%")[0];                                              // fe80::1%eth0
  if (ip.includes(":")) return classifyV6(ip);
  return classifyV4(ip);
}

/**
 * TRUE only for an address positively established as globally routable unicast.
 *
 * Call this BEFORE any external reputation/GeoIP request — not after, which is
 * what made /api/enrich/ip/:ip disclose RFC1918 addresses to ip-api.com: it
 * fetched first and computed `isPrivate` from the response afterwards, so the
 * address had already left the building by the time it was classified.
 */
export function isPublicRoutableIp(ip: unknown): boolean {
  return nonPublicReason(ip) === null;
}

/** Convenience inverse; reads better at a guard. */
export function isPrivateOrReservedIp(ip: unknown): boolean {
  return nonPublicReason(ip) !== null;
}
