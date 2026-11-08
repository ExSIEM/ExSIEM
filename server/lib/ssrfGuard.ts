import { lookup } from "dns";
import { promisify } from "util";
import { request as httpsRequest, Agent as HttpsAgent } from "https";
import { request as httpRequest } from "http";
import { Readable } from "stream";
import type { LookupFunction } from "net";
import { isIP } from "net";
import { egressProxyFor, egressConfigured, applyEgressProxy, tunnelAgentFor } from "./egressProxy";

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

  // Mixed-radix dotted IPv4 — a resolver (inet_aton / dns.lookup) accepts octets
  // written in hex (0x7f) or octal (0177) as well as decimal, but the plain-decimal
  // regexes above do not, so e.g. `0x7f.0.0.1` or `0177.0.0.1` would otherwise slip
  // past as a non-private host. Canonicalize each octet to decimal and re-test.
  // (This is the literal-parse defence-in-depth layer; the connect-time guardedLookup
  // resolves and re-checks the address regardless, incl. the 2-/3-part inet_aton short
  // forms like `127.1` that this 4-octet normaliser intentionally does not cover.)
  {
    const parts = h.split(".");
    if (parts.length === 4 && parts.every((p) => /^(0x[0-9a-f]+|\d+)$/i.test(p))) {
      const octs = parts.map((p) =>
        /^0x/i.test(p) ? parseInt(p, 16)
        : /^0[0-7]+$/.test(p) ? parseInt(p, 8)
        : parseInt(p, 10),
      );
      if (octs.every((n) => Number.isFinite(n) && n >= 0 && n <= 255)) {
        const dotted = octs.join(".");
        if (
          dotted !== h &&
          (dotted === "0.0.0.0" || dotted.startsWith("127.") || ipv4Private.some((p) => p.test(dotted)))
        ) {
          return true;
        }
      }
    }
  }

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
 * The SSRF-CRITICAL subset of isPrivateHost: cloud instance-metadata + link-local
 * only. Unlike isPrivateHost this does NOT block ordinary loopback / RFC1918 / ULA,
 * so a legitimately operator-configured on-prem object store (MinIO on
 * localhost:9000, or a private-LAN S3-compatible endpoint) is permitted — while the
 * one target that must never be reachable, the cloud metadata service
 * (169.254.169.254 on AWS/GCP/Azure, metadata.google.internal, Alibaba
 * 100.100.100.200, AWS IMDSv6 fd00:ec2::254), stays blocked. Used by the
 * object-store fetch path to close the DNS-rebind-to-metadata vector without
 * breaking self-hosted object storage.
 */
export function isMetadataHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (METADATA_HOSTNAMES.has(h)) return true;
  if (/^169\.254\.\d+\.\d+$/.test(h)) return true;   // IPv4 link-local (all cloud metadata)
  if (/^fe[89ab][0-9a-f]:/i.test(h)) return true;    // IPv6 fe80::/10 link-local
  if (h === "100.100.100.200") return true;          // Alibaba Cloud metadata
  if (h === "fd00:ec2::254") return true;            // AWS IMDSv2 over IPv6
  if (h.startsWith("::ffff:")) {                     // IPv4-mapped link-local
    const tail = h.slice(7);
    if (/^169\.254\./.test(tail)) return true;
    const g = tail.split(":");
    if (g.length === 2 && parseInt(g[0] || "0", 16) === 0xa9fe) return true; // a9fe = 169.254
  }
  return false;
}

// EX-004: operator-controlled cluster private-CIDR allowlist. The cluster
// fleet/update SSRF guards reject ALL private ranges (RFC1918/ULA/link-local),
// which also rejects the DOCUMENTED private-network deployment topology, so
// private clusters can't be polled/updated. This lets an operator explicitly
// re-permit their own trusted private CIDRs (e.g. "10.0.0.0/8,192.168.0.0/16,
// fd00::/8") via EXSIEM_CLUSTER_PRIVATE_CIDRS. Default empty = unchanged
// (private still rejected). Cloud metadata (169.254/fe80/…) is NEVER re-permitted
// by this — callers must still run isMetadataHost() as a hard block.
let _clusterCidrCache: { raw: string; nets: Array<[any, number]> } | null = null;
export function clusterCidrAllows(ip: string): boolean {
  const raw = process.env.EXSIEM_CLUSTER_PRIVATE_CIDRS ?? "";
  if (!raw.trim()) return false;
  if (!_clusterCidrCache || _clusterCidrCache.raw !== raw) {
    // Lazy require so a missing optional dep never breaks module load.
    let ipaddr: any;
    try { ipaddr = require("ipaddr.js"); } catch { return false; }
    const nets: Array<[any, number]> = [];
    for (const part of raw.split(",").map((s) => s.trim()).filter(Boolean)) {
      try { nets.push(ipaddr.parseCIDR(part)); } catch { /* skip malformed entry */ }
    }
    _clusterCidrCache = { raw, nets };
  }
  if (_clusterCidrCache.nets.length === 0) return false;
  let ipaddr: any;
  try { ipaddr = require("ipaddr.js"); } catch { return false; }
  const h = ip.trim().replace(/^\[|\]$/g, "");
  let addr: any;
  try { addr = ipaddr.parse(h); } catch { return false; }
  for (const net of _clusterCidrCache.nets) {
    try { if (addr.kind() === net[0].kind() && addr.match(net)) return true; } catch { /* kind mismatch */ }
  }
  return false;
}

/**
 * Validate an outbound integration URL against SSRF. Requires http(s), rejects
 * private/loopback/metadata hosts by literal AND by DNS-resolved IP (closing
 * DNS-rebinding / public-name-to-internal-IP bypasses).
 *
 * Operators who intentionally point integrations at internal hosts can set
 * EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true. That permits RFC1918/loopback
 * targets — it does NOT permit cloud metadata.
 *
 * "Private is allowed" and "metadata is allowed" were the same switch. The flag
 * `return true`d before any check ran, so a deployment that enabled it for a
 * legitimate on-prem Splunk also accepted http://169.254.169.254/ and the
 * per-cloud metadata hostnames — the single most valuable SSRF target there is,
 * because on most platforms it hands out instance credentials. An operator who
 * wanted to reach 10.0.0.5 had no way to ask for that without also opening the
 * one address nobody ever wants open.
 *
 * The distinction already existed in this file: isMetadataHost and
 * guardedLookupMetadataOnly were written for the object-store path, which has
 * exactly this requirement. The private-integration flag now uses them.
 */
/**
 * ONE outbound-target policy, read the same way at config time and at send time.
 *
 * Two flags with two meanings used to be applied at different points of the same
 * feature's lifecycle, so an operator could save a configuration the runtime
 * would then refuse:
 *
 *   - WEBHOOK_ALLOW_PRIVATE=true let webhook create/PATCH store an RFC1918 URL,
 *     but send time called isAllowedWebhookUrl first, which is public-only and
 *     ignores the flag. The webhook saved and never delivered — silently, since
 *     delivery failure is a background event.
 *   - EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true is documented for on-prem
 *     Splunk/Elastic collectors and honoured at POLL time, while EDR
 *     create/update/test used a public-only check that ignores it — so the
 *     documented switch could not get a collector configured in the first place.
 *
 * Both names are recognised (WEBHOOK_ALLOW_PRIVATE is kept as a compatibility
 * alias); the canonical one is EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS. Neither
 * ever permits metadata — see isPublicFetchUrlSafe.
 */
export function privateOutboundAllowed(): boolean {
  return process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS === "true"
      || process.env.WEBHOOK_ALLOW_PRIVATE === "true";
}

export async function isPublicFetchUrlSafe(raw: string): Promise<boolean> {
  let url: URL;
  try { url = new URL(raw); } catch { return false; }
  if (url.protocol !== "https:" && url.protocol !== "http:") return false;

  const allowPrivate = privateOutboundAllowed();
  // Metadata is never allowed; private is allowed only under the flag.
  const blockLiteral = allowPrivate ? isMetadataHost : isPrivateHost;

  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (blockLiteral(host)) return false;

  // Resolve and re-check every returned address, so a public name that resolves
  // to an internal/metadata IP is rejected too. This ran only in the default
  // mode; under the flag there was no resolution check at all, which removed the
  // DNS-rebinding control from precisely the deployments that had widened the
  // policy.
  try {
    const results = await dnsLookup(host, { all: true });
    for (const { address } of results) {
      if (blockLiteral(address)) return false;
    }
  } catch {
    // Unresolvable host — fail closed.
    return false;
  }

  return true;
}

/**
 * A dns.lookup-shaped function that resolves the host and REJECTS the request if
 * the address actually being connected to is private/loopback/metadata. Passed as
 * the `lookup` option to http(s).request, it runs at CONNECT time and returns the
 * exact IP the socket will use — so it closes the DNS-rebinding TOCTOU that a
 * pre-flight resolve-then-fetch leaves open (the pre-flight check and the socket's
 * own later resolution can differ; this one IS the socket's resolution).
 */
const guardedLookup: LookupFunction = (hostname, options, callback) => {
  (dnsLookup as any)(hostname, options, (err: any, address: any, family: any) => {
    if (err) return (callback as any)(err, address, family);
    // options.all === true → address is an array of {address, family}
    if (Array.isArray(address)) {
      for (const a of address) {
        if (isPrivateHost(a.address)) {
          return (callback as any)(new Error(`SSRF blocked: ${hostname} resolved to private address ${a.address}`));
        }
      }
      return (callback as any)(null, address as any);
    }
    if (isPrivateHost(address)) {
      return (callback as any)(new Error(`SSRF blocked: ${hostname} resolved to private address ${address}`));
    }
    return (callback as any)(null, address, family);
  });
};

/**
 * Through an egress proxy the socket goes to the PROXY, so a `lookup` option
 * would guard the proxy's own name (and refuse a proxy at 10.x) while the
 * target went unchecked. So when a proxy applies, the target is resolved and
 * checked through the same guard FIRST — every address it resolves to — and
 * only then is the request handed to the proxy. The policy is unchanged; it
 * is applied a moment earlier.
 *
 * And the proxy is handed the CHECKED ADDRESS, not the name (OPS-26): the
 * proxy used to resolve the name again itself, so a name that rebinds between
 * the check and the proxy's lookup reached a private or metadata address. Now
 * the CONNECT (https) or the absolute request-target (http) names the IP the
 * guard approved; TLS still verifies the certificate against the hostname
 * (SNI/servername), and plain HTTP carries the name in Host.
 */
async function preflightGuard(hostname: string, guard: LookupFunction): Promise<string> {
  return await new Promise<string>((resolve, reject) => {
    (guard as any)(hostname, { all: true }, (err: any, addresses: any) => {
      if (err) return reject(err);
      const list = Array.isArray(addresses) ? addresses : [{ address: addresses }];
      const pinned = pinnedAddressFor(list);
      if (!pinned) return reject(new Error(`SSRF blocked: ${hostname} resolved to no address`));
      resolve(pinned);
    });
  });
}

/**
 * Which of the guard-approved addresses the proxy is told to connect to: an
 * IPv4 one when the name has one, else the first.
 *
 * Pinning (OPS-26) took the family choice away from the proxy. It used to
 * resolve the name and connect however it could; now it is handed one address
 * and has no other. Taking the resolver's first answer handed it IPv6 wherever
 * the host lists ::1 or an AAAA first, which is the default on current
 * Ubuntu: a dual-stack destination behind an IPv4-only corporate proxy was
 * refused, and so was `localhost` when the service listens on 127.0.0.1 (CI
 * runner, 2026-11-08: "refused CONNECT to ::1:39557"). Direct connections never
 * had this problem: they pass the whole list to Node, which tries each family.
 * Every address here already passed the guard, so the choice weakens nothing.
 */
export function pinnedAddressFor(list: ReadonlyArray<{ address?: unknown } | null | undefined>): string | null {
  const usable = list.map((a) => a?.address).filter((a): a is string => typeof a === "string" && a.length > 0);
  return usable.find((a) => isIP(a) === 4) ?? usable[0] ?? null;
}

/** Options for http(s).request to `url` through the egress proxy, pinned to the guard-approved `pinned` address. */
function proxiedOptions(url: URL, method: string, headers: Record<string, string>, pinned: string): Record<string, any> {
  const ipHost = pinned.includes(":") ? `[${pinned}]` : pinned;
  const options: Record<string, any> = {
    method,
    // The name the request is FOR, kept in Host; the address it goes TO is pinned.
    headers: { host: url.host, ...headers },
    hostname: pinned, port: url.port || (url.protocol === "https:" ? 443 : 80),
    path: url.pathname + url.search,
    // TLS identity is still the hostname, never the IP.
    servername: url.hostname,
  };
  const pinnedUrl = new URL(url.href);
  pinnedUrl.hostname = ipHost;
  // Proxy SELECTION (NO_PROXY etc.) was decided on the real name by the caller;
  // the rewrite only changes what the proxy is asked to connect to.
  applyEgressProxyPinned(options, url.href, pinnedUrl.href);
  return options;
}

function applyEgressProxyPinned(options: Record<string, any>, realHref: string, pinnedHref: string): void {
  const proxy = egressProxyFor(realHref);
  if (!proxy) return;
  if (realHref.startsWith("https://")) {
    options.agent = tunnelAgentFor(proxy);
    return;
  }
  applyEgressProxy(options, pinnedHref);
  // The proxy module sets Host from the URL it was given (the pinned one); the
  // origin must still see the name it is being asked for.
  if (options.headers) {
    delete options.headers.host;
    options.headers.Host = new URL(realHref).host;
  }
}

/**
 * The guarded https.Agent, proxy-aware: with no proxy configured it is exactly
 * the original (socket resolution pinned to guardedLookup). With one, each
 * connection resolves and checks the target through the guard first and then
 * tunnels through the proxy; a host NO_PROXY exempts still connects directly
 * under the guarded lookup.
 */
class GuardedEgressAgent extends HttpsAgent {
  private readonly direct: HttpsAgent;
  constructor(private readonly guard: LookupFunction) {
    // The guard is carried as the agent's own `lookup` too: for a NO_PROXY host
    // the direct connection resolves through it exactly as before, and the
    // connect-time pin tests/webpush-ssrf-pin reads stays true in both modes.
    super({ keepAlive: false, lookup: guard } as any);
    this.direct = new HttpsAgent({ lookup: guard } as any);
  }
  createConnection(options: any, callback: (err: Error | null, socket?: any) => void): any {
    const host = options.host || options.hostname;
    const port = Number(options.port) || 443;
    const proxy = egressProxyFor(`https://${host}:${port}/`);
    if (!proxy) return (this.direct as any).createConnection(options, callback);
    // CONNECT to the address the guard approved, not the name (OPS-26); the
    // certificate is still checked against the name.
    preflightGuard(host, this.guard).then(
      (pinned) => (tunnelAgentFor(proxy) as any).createConnection(
        { ...options, host: pinned, hostname: pinned, servername: options.servername || (isIP(host) ? undefined : host) }, callback),
      (err) => callback(err),
    );
    return undefined;
  }
}

/**
 * A shared https.Agent whose socket DNS resolution is pinned to guardedLookup, so
 * the connected IP is the checked IP. This is for outbound libraries that expose
 * only an `agent` option (not a `lookup`/custom-`fetch`) — notably `web-push`'s
 * sendNotification, whose endpoint is a tenant-user-supplied URL. Passing this agent
 * makes that send refuse a connection to a private/loopback/metadata IP at connect
 * time, closing the DNS-rebinding TOCTOU that a pre-flight resolve-then-send leaves
 * open (the pre-flight check and the library's own later resolution can differ; the
 * agent's lookup IS the socket's resolution). keepAlive stays off so every send
 * re-resolves through the guard rather than reusing a pooled socket.
 */
export const guardedHttpsAgent: HttpsAgent = egressConfigured()
  ? new GuardedEgressAgent(guardedLookup)
  : new HttpsAgent({ lookup: guardedLookup } as any);

/**
 * The same agent under the metadata-only guard (private targets permitted,
 * cloud metadata / link-local still refused) — for a library that only takes
 * an `agent` and must reach an operator-configured private endpoint.
 */
let _metadataOnlyAgent: HttpsAgent | null = null;
export function guardedHttpsAgentFor(opts: { allowPrivateExceptMetadata?: boolean } = {}): HttpsAgent {
  if (!opts.allowPrivateExceptMetadata) return guardedHttpsAgent;
  if (!_metadataOnlyAgent) {
    _metadataOnlyAgent = egressConfigured()
      ? new GuardedEgressAgent(guardedLookupMetadataOnly)
      : new HttpsAgent({ lookup: guardedLookupMetadataOnly } as any);
  }
  return _metadataOnlyAgent;
}

/**
 * Like guardedLookup but rejects ONLY metadata/link-local addresses (see
 * isMetadataHost) — for the object-store path, which must reach operator-configured
 * private endpoints yet must never be rebound to the cloud metadata IP at connect
 * time.
 */
const guardedLookupMetadataOnly: LookupFunction = (hostname, options, callback) => {
  (dnsLookup as any)(hostname, options, (err: any, address: any, family: any) => {
    if (err) return (callback as any)(err, address, family);
    if (Array.isArray(address)) {
      for (const a of address) {
        if (isMetadataHost(a.address)) {
          return (callback as any)(new Error(`SSRF blocked: ${hostname} resolved to metadata address ${a.address}`));
        }
      }
      return (callback as any)(null, address as any);
    }
    if (isMetadataHost(address)) {
      return (callback as any)(new Error(`SSRF blocked: ${hostname} resolved to metadata address ${address}`));
    }
    return (callback as any)(null, address, family);
  });
};

export interface SafeFetchResult {
  ok: boolean;
  status: number;
  statusText: string;
  json(): any;
  text(): string;
  /** Response headers, keys lowercased, multi-value joined with ", ". */
  headers: Record<string, string>;
}

// Flatten Node's IncomingHttpHeaders (values string | string[]) to a plain
// lowercased-key record so callers can do a case-insensitive header lookup.
function flattenHeaders(h: Record<string, string | string[] | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
  }
  return out;
}

/**
 * SSRF-safe server-side JSON GET/POST for untrusted (tenant-configured) endpoints.
 * Unlike global fetch, this pins the SSRF guard to the actual socket resolution
 * (guardedLookup) so DNS rebinding cannot swing a validated public name to an
 * internal IP between check and connect. It also refuses redirects (a 3xx is
 * returned as a non-ok result, never followed) and caps the response body.
 *
 * The scheme + literal/first-resolution guard should still be applied by the
 * caller (isPublicFetchUrlSafe / isAllowedCloudApiUrl) as defense-in-depth; this
 * function additionally guarantees the connected IP is public.
 */
export async function safeFetchJson(
  raw: string,
  opts: { method?: string; headers?: Record<string, string>; body?: string; timeoutMs?: number; totalTimeoutMs?: number; maxBytes?: number; signal?: AbortSignal } = {},
): Promise<SafeFetchResult> {
  const url = new URL(raw);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("Only http(s) URLs are allowed");
  }
  const allowPrivate = privateOutboundAllowed();
  // Metadata stays blocked in BOTH modes; the flag only relaxes RFC1918/loopback.
  // It previously skipped this literal check entirely, so with the flag set
  // http://169.254.169.254/ was a permitted outbound target.
  const blockLiteral = allowPrivate ? isMetadataHost : isPrivateHost;
  // Literal-IP hosts (http://169.254.169.254/, http://127.0.0.1/) skip DNS
  // resolution entirely, so the socket lookup would never fire for them. Guard
  // the literal here too, making this helper self-safe regardless of the caller.
  {
    const literalHost = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (blockLiteral(literalHost)) {
      throw new Error(`SSRF blocked: ${literalHost} is a ${allowPrivate ? "metadata" : "private/loopback/metadata"} host`);
    }
  }
  const { method = "GET", headers = {}, body, timeoutMs = 30_000, maxBytes = 16 * 1024 * 1024, signal } = opts;
  // Hard ceiling on the whole exchange (default 4x the idle timeout, at least 60s).
  const totalTimeoutMs = opts.totalTimeoutMs ?? Math.max(timeoutMs * 4, 60_000);
  const doRequest = url.protocol === "https:" ? httpsRequest : httpRequest;

  if (signal?.aborted) {
    return Promise.reject(new Error("The operation was aborted"));
  }

  // Egress proxy: guard the target first (see preflightGuard), then send via the proxy.
  const guard = allowPrivate ? guardedLookupMetadataOnly : guardedLookup;
  const proxied = egressProxyFor(url) ? proxiedOptions(url, method, headers, await preflightGuard(url.hostname, guard)) : null;

  // The guard IS the socket's resolver — the connected IP is the checked IP.
  // Under the flag this used to be `{}`: no resolver guard at all, so a
  // public name that rebinds to the metadata address connected to it. The
  // metadata-only resolver keeps the rebinding control while still letting
  // the operator's intended private target through.
  const directOptions = {
    method,
    headers,
    lookup: allowPrivate ? guardedLookupMetadataOnly : guardedLookup,
  };

  return await new Promise<SafeFetchResult>((resolve, reject) => {
    const onResponse = (res: import("http").IncomingMessage) => {
        const status = res.statusCode ?? 0;
        const resHeaders = flattenHeaders(res.headers as any);
        // Never follow redirects for a server-side fetch of an untrusted endpoint:
        // a 3xx to an internal/metadata address would bypass the host guard.
        if (status >= 300 && status < 400) {
          res.resume();
          resolve({ ok: false, status, statusText: res.statusMessage ?? "Redirect", json: () => { throw new Error("redirect not followed"); }, text: () => "", headers: resHeaders });
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (c: Buffer) => {
          total += c.length;
          if (total > maxBytes) { req.destroy(new Error("response body exceeds cap")); return; }
          chunks.push(c);
        });
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          resolve({
            ok: status >= 200 && status < 300,
            status,
            statusText: res.statusMessage ?? "",
            json: () => JSON.parse(text),
            text: () => text,
            headers: resHeaders,
          });
        });
        res.on("error", reject);
    };
    const req = proxied ? doRequest(proxied, onResponse) : doRequest(url, directOptions, onResponse);
    // Honor an external AbortSignal (e.g. AbortSignal.timeout(n) that callers pass
    // in place of a raw timeout), in addition to the hard request timeout.
    if (signal) {
      const onAbort = () => req.destroy(new Error("The operation was aborted"));
      signal.addEventListener("abort", onAbort, { once: true });
      req.on("close", () => signal.removeEventListener("abort", onAbort));
    }
    // Idle timeout AND a hard total deadline. setTimeout alone is an inactivity
    // timer: a server trickling one byte every (timeoutMs - 1) ms held the
    // socket open until maxBytes arrived — for the sequential per-tenant alert
    // dispatch that meant one slow webhook stalled every connector behind it.
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`Request timed out (${timeoutMs}ms idle)`)));
    const deadline = setTimeout(() => req.destroy(new Error(`Request exceeded the total deadline (${totalTimeoutMs}ms)`)), totalTimeoutMs);
    deadline.unref();
    req.on("close", () => clearTimeout(deadline));
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

/**
 * A Fetch-API-compatible function that pins the connection to the
 * guardedLookup-validated IP — closing the DNS-rebinding TOCTOU that a
 * pre-flight resolve-then-fetch leaves open — while preserving the Host header
 * and TLS SNI as the original hostname (so cert validation is unchanged). Unlike
 * safeFetchJson it returns a real streaming `Response`, so it can back the
 * OpenAI/Anthropic SDKs' `fetch` option for TENANT-CONFIGURED custom endpoints
 * (which are the rebinding surface; the default cloud providers aren't
 * attacker-controlled). Do NOT use it for loopback/local endpoints — guardedLookup
 * rejects private addresses by design.
 *
 * Redirects are NOT followed (a 3xx Response is returned as-is): a redirect to an
 * internal/metadata address would otherwise bypass the connect-time guard.
 */
export function guardedFetch(
  input: string | URL | { url: string },
  init: RequestInit = {},
  // allowPrivateExceptMetadata: permit operator-configured private/loopback hosts
  // (self-hosted object storage) but STILL block cloud metadata/link-local, and pin
  // the connection so a rebind to metadata is refused. Default off = the original
  // strict behavior, so every existing caller is unchanged.
  opts: { allowPrivateExceptMetadata?: boolean } = {},
): Promise<Response> {
  let url: URL;
  try {
    url = new URL(typeof input === "string" ? input : (input instanceof URL ? input.href : input.url));
  } catch {
    return Promise.reject(new TypeError("Invalid URL"));
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    return Promise.reject(new TypeError("Only http(s) URLs are allowed"));
  }
  const blockLiteral = opts.allowPrivateExceptMetadata ? isMetadataHost : isPrivateHost;
  const lookup = opts.allowPrivateExceptMetadata ? guardedLookupMetadataOnly : guardedLookup;
  // Literal blocked host → reject (the lookup only fires on DNS names, not IPs).
  const literalHost = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (blockLiteral(literalHost)) {
    return Promise.reject(new Error(`SSRF blocked: ${literalHost} is a ${opts.allowPrivateExceptMetadata ? "metadata/link-local" : "private/loopback/metadata"} host`));
  }

  const method = (init.method ?? "GET").toUpperCase();
  const headers: Record<string, string> = {};
  new Headers(init.headers as any).forEach((v, k) => { headers[k] = v; });
  const doRequest = url.protocol === "https:" ? httpsRequest : httpRequest;
  const signal = (init as any).signal as AbortSignal | undefined;
  return guardedFetchSend(url, method, headers, lookup, doRequest, signal, init);
}

async function guardedFetchSend(
  url: URL, method: string, headers: Record<string, string>, lookup: LookupFunction,
  doRequest: typeof httpsRequest, signal: AbortSignal | undefined, init: RequestInit,
): Promise<Response> {
  // Egress proxy: guard the target first (see preflightGuard), then send via the proxy.
  const proxied = egressProxyFor(url) ? proxiedOptions(url, method, headers, await preflightGuard(url.hostname, lookup)) : null;

  return new Promise<Response>((resolve, reject) => {
    if (signal?.aborted) return reject(new DOMException("The operation was aborted", "AbortError"));
    // The `lookup` IS the socket's resolver, so the connected IP is the checked
    // IP. `servername`/Host default to url.hostname, so TLS validates the cert
    // against the hostname while connecting to the guarded IP.
    const onResponse = (res: import("http").IncomingMessage) => {
      const status = res.statusCode ?? 0;
      const resHeaders = new Headers();
      for (const [k, v] of Object.entries(res.headers)) {
        if (v === undefined) continue;
        if (Array.isArray(v)) v.forEach((vv) => resHeaders.append(k, vv));
        else resHeaders.set(k, String(v));
      }
      const noBody = status === 204 || status === 304 || method === "HEAD";
      // Stream the node response as a web ReadableStream so SSE / streaming
      // completions work; Response also buffers it for .json()/.text().
      const body = noBody ? null : (Readable.toWeb(res) as any);
      resolve(new Response(body, { status, statusText: res.statusMessage ?? "", headers: resHeaders }));
    };
    const req = proxied ? doRequest(proxied, onResponse) : doRequest(url, { method, headers, lookup }, onResponse);
    req.on("error", reject);
    if (signal) {
      const onAbort = () => req.destroy(new DOMException("The operation was aborted", "AbortError"));
      signal.addEventListener("abort", onAbort, { once: true });
      req.on("close", () => signal.removeEventListener("abort", onAbort));
    }
    req.setTimeout(120_000, () => req.destroy(new Error("Request timed out (120000ms)")));
    const b = (init as any).body;
    if (b != null && method !== "GET" && method !== "HEAD") {
      if (typeof b === "string" || Buffer.isBuffer(b)) req.end(b);
      else if (b instanceof Uint8Array) req.end(Buffer.from(b));
      else req.end(String(b));
    } else {
      req.end();
    }
  });
}
