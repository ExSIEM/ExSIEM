import { lookup } from "dns";
import { promisify } from "util";
import { request as httpsRequest, Agent as HttpsAgent } from "https";
import { request as httpRequest } from "http";
import { Readable } from "stream";
import type { LookupFunction } from "net";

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
export const guardedHttpsAgent = new HttpsAgent({ lookup: guardedLookup } as any);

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
  opts: { method?: string; headers?: Record<string, string>; body?: string; timeoutMs?: number; maxBytes?: number; signal?: AbortSignal } = {},
): Promise<SafeFetchResult> {
  const url = new URL(raw);
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("Only http(s) URLs are allowed");
  }
  const allowPrivate = process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS === "true";
  // Literal-IP hosts (http://169.254.169.254/, http://127.0.0.1/) skip DNS
  // resolution entirely, so guardedLookup would never fire for them. Guard the
  // literal here too, making this helper self-safe regardless of the caller.
  if (!allowPrivate) {
    const literalHost = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    if (isPrivateHost(literalHost)) {
      throw new Error(`SSRF blocked: ${literalHost} is a private/loopback/metadata host`);
    }
  }
  const { method = "GET", headers = {}, body, timeoutMs = 30_000, maxBytes = 16 * 1024 * 1024, signal } = opts;
  const doRequest = url.protocol === "https:" ? httpsRequest : httpRequest;

  if (signal?.aborted) {
    return Promise.reject(new Error("The operation was aborted"));
  }

  return await new Promise<SafeFetchResult>((resolve, reject) => {
    const req = doRequest(
      url,
      {
        method,
        headers,
        // The guard IS the socket's resolver — the connected IP is the checked IP.
        ...(allowPrivate ? {} : { lookup: guardedLookup }),
      },
      (res) => {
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
      },
    );
    // Honor an external AbortSignal (e.g. AbortSignal.timeout(n) that callers pass
    // in place of a raw timeout), in addition to the hard request timeout.
    if (signal) {
      const onAbort = () => req.destroy(new Error("The operation was aborted"));
      signal.addEventListener("abort", onAbort, { once: true });
      req.on("close", () => signal.removeEventListener("abort", onAbort));
    }
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`Request timed out (${timeoutMs}ms)`)));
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

  return new Promise<Response>((resolve, reject) => {
    if (signal?.aborted) return reject(new DOMException("The operation was aborted", "AbortError"));
    // The `lookup` IS the socket's resolver, so the connected IP is the checked
    // IP. `servername`/Host default to url.hostname, so TLS validates the cert
    // against the hostname while connecting to the guarded IP.
    const req = doRequest(url, { method, headers, lookup }, (res) => {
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
    });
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
