import { lookup } from "dns";
import { promisify } from "util";

const dnsLookup = promisify(lookup);

// Cloud/loopback metadata hostnames that resolve to link-local metadata
// endpoints — block by name as well as by resolved IP.
const METADATA_HOSTNAMES = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "metadata",
  "instance-data",
  "instance-data.ec2.internal",
]);

/**
 * True if `host` (a bare hostname or IP literal, IPv6 brackets stripped, lower
 * case) is a loopback / private / link-local / ULA / metadata target that an
 * outbound integration fetch must never reach. Mirrors the hardened
 * isAllowedWebhookUrl logic and is the single source of truth for SSRF host
 * checks across MISP, SOAR, cloud pollers, and webhooks.
 */
export function isPrivateHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");

  if (h === "localhost" || h === "127.0.0.1" || h === "::1") return true;
  if (METADATA_HOSTNAMES.has(h)) return true;

  // Alternative decimal/hex/octal IPv4 notations (Node's URL usually normalizes
  // these, but a raw resolved address or odd input may not).
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true;
  if (/^0\d+\.\d+\.\d+\.\d+$/.test(h)) return true;

  const ipv4Private = [
    /^10\.\d+\.\d+\.\d+$/,
    /^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/,
    /^192\.168\.\d+\.\d+$/,
    /^169\.254\.\d+\.\d+$/, // link-local (incl. cloud metadata 169.254.169.254)
    /^0\.0\.0\.0$/,
    /^127\./, // full 127.0.0.0/8
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+$/, // RFC6598 CGNAT
  ];
  if (ipv4Private.some((p) => p.test(h))) return true;

  // IPv6 loopback / unspecified / ULA / link-local
  if (h === "::" || h === "0:0:0:0:0:0:0:0" || h === "0:0:0:0:0:0:0:1") return true;
  if (/^f[cd][0-9a-f][0-9a-f]:/i.test(h)) return true; // fc00::/7 ULA (fc & fd)
  if (/^fe[89ab][0-9a-f]:/i.test(h)) return true; // fe80::/10 link-local
  if (h.startsWith("::ffff:")) {
    // The IPv4-mapped tail may be dotted ("127.0.0.1") or the hex-group form
    // Node's URL parser actually emits — new URL("https://[::ffff:127.0.0.1]/")
    // .hostname is "[::ffff:7f00:1]". Convert the hex-group form to dotted so
    // a mapped loopback/private address can't slip past the dotted-only checks.
    const tail = h.slice(7);
    let mapped = tail;
    if (!tail.includes(".")) {
      const g = tail.split(":");
      if (g.length === 2) {
        const hi = parseInt(g[0] || "0", 16), lo = parseInt(g[1] || "0", 16);
        if (Number.isFinite(hi) && Number.isFinite(lo)) {
          mapped = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        }
      }
    }
    if (mapped === "127.0.0.1" || mapped.startsWith("127.") || ipv4Private.some((p) => p.test(mapped))) return true;
  }

  return false;
}

/**
 * Validate an outbound integration URL against SSRF. Requires http(s), rejects
 * private/loopback/metadata hosts by literal AND by DNS-resolved IP (closing
 * DNS-rebinding / public-name-to-internal-IP bypasses).
 *
 * Operators who intentionally point integrations at internal hosts can set
 * EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true to skip the private-target checks
 * (scheme is still enforced). Off by default — secure by default.
 */
export async function isPublicFetchUrlSafe(raw: string): Promise<boolean> {
  let url: URL;
  try { url = new URL(raw); } catch { return false; }
  if (url.protocol !== "https:" && url.protocol !== "http:") return false;

  if (process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS === "true") return true;

  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (isPrivateHost(host)) return false;

  // Resolve and re-check every returned address, so a public name that resolves
  // to an internal/metadata IP is rejected too.
  try {
    const results = await dnsLookup(host, { all: true });
    for (const { address } of results) {
      if (isPrivateHost(address)) return false;
    }
  } catch {
    // Unresolvable host — fail closed.
    return false;
  }

  return true;
}
