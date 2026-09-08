// Cluster transport security (audit EX-003, CWE-319).
//
// Inter-node cluster traffic — ingest→manager log forwarding, register /
// heartbeat, manager→node fleet polling and the update trigger (effectively
// remote code execution) — historically travelled over plaintext HTTP carrying
// the shared CLUSTER_KEY, per-node secrets and raw security telemetry. An
// on-path attacker on the LAN/VLAN/VPC could read those credentials, tamper with
// events, or replay the privileged update call.
//
// This module centralises the fix so every cluster call site shares one policy:
//
//   • clusterFetch()  — outbound. For https:// URLs it pins the operator-provided
//     cluster CA (EXSIEM_CLUSTER_CA) instead of the public root store, verifies
//     the server's SAN, and presents this node's client certificate for mutual
//     TLS (EXSIEM_CLUSTER_CERT/EXSIEM_CLUSTER_KEY_FILE) when configured. For
//     http:// URLs it delegates to the platform fetch UNCHANGED — so the default
//     plaintext single-cluster deployment behaves exactly as before — UNLESS
//     EXSIEM_CLUSTER_TLS_REQUIRE=true, in which case a plaintext cluster URL is
//     REFUSED outright (no automatic insecure fallback, per the audit).
//
//   • getClusterServerTlsOptions() — inbound. When the manager is given a serving
//     cert (EXSIEM_CLUSTER_TLS_CERT/_KEY) the HTTP server is created as HTTPS.
//     requestCert:true + rejectUnauthorized:false asks every client for a
//     certificate WITHOUT breaking browser/UI clients that have none; the cluster
//     routes then enforce the presented cert themselves (below).
//
//   • enforceClusterTransport() — inbound middleware for /api/cluster/* + fleet +
//     update. With EXSIEM_CLUSTER_TLS_REQUIRE it rejects any request that did not
//     arrive over TLS; with EXSIEM_CLUSTER_MTLS it additionally rejects any
//     request whose client certificate did not chain to the pinned cluster CA
//     (socket.authorized). Fail-closed: a misconfigured node is refused, never
//     silently downgraded.
//
// Everything is opt-in and backward compatible: with none of the env set, the
// helpers are transparent pass-throughs and the platform serves plain HTTP as it
// did before.

import https from "https";
import http from "http";
import fs from "fs";
import net from "net";
import { createChildLogger } from "../logger";

const log = createChildLogger("cluster-tls");

// ── Config (read lazily so tests / installers can set env before first use) ─────

function envTrue(name: string): boolean {
  return String(process.env[name] ?? "").toLowerCase() === "true";
}

/** TLS is REQUIRED for cluster traffic — plaintext is refused, no fallback. */
export function clusterTlsRequired(): boolean {
  return envTrue("EXSIEM_CLUSTER_TLS_REQUIRE");
}

/** Mutual TLS: cluster clients must present a cert chaining to the cluster CA. */
export function clusterMtlsRequired(): boolean {
  return envTrue("EXSIEM_CLUSTER_MTLS");
}

/** The scheme a cluster peer URL should use given current config. */
export function clusterScheme(): "https" | "http" {
  // Any TLS signal (a pinned CA, a client cert, or a hard requirement) means we
  // speak https to peers. Otherwise plain http (unchanged default).
  if (clusterTlsRequired()) return "https";
  if ((process.env.EXSIEM_CLUSTER_CA ?? "").trim()) return "https";
  return "http";
}

// PEM material is read once and cached — a cluster node's certs don't change
// mid-process, and re-reading per request would hammer the disk on the forward
// hot path.
let _caCache: Buffer | undefined;
let _certCache: Buffer | undefined;
let _keyCache: Buffer | undefined;
let _loaded = false;

function loadPem(pathEnv: string, inlineEnv: string): Buffer | undefined {
  const inline = (process.env[inlineEnv] ?? "").trim();
  if (inline.includes("BEGIN")) return Buffer.from(inline, "utf8"); // PEM passed directly
  const p = (process.env[pathEnv] ?? "").trim();
  if (!p) return undefined;
  try {
    return fs.readFileSync(p);
  } catch (e: any) {
    log.error(`Failed to read ${pathEnv}=${p}: ${e?.message ?? String(e)}`);
    return undefined;
  }
}

function loadMaterial(): void {
  if (_loaded) return;
  _caCache = loadPem("EXSIEM_CLUSTER_CA", "EXSIEM_CLUSTER_CA_PEM");
  _certCache = loadPem("EXSIEM_CLUSTER_CERT", "EXSIEM_CLUSTER_CERT_PEM");
  _keyCache = loadPem("EXSIEM_CLUSTER_KEY_FILE", "EXSIEM_CLUSTER_KEY_PEM");
  _loaded = true;
}

/** Test / installer hook: forget cached PEM so a new env takes effect. */
export function _resetClusterTlsCache(): void {
  _caCache = _certCache = _keyCache = undefined;
  _loaded = false;
  _agentCache = undefined;
}

// ── Outbound: a CA-pinned, mutually-authenticated https.Agent ───────────────────

let _agentCache: https.Agent | undefined;

function clusterHttpsAgent(): https.Agent {
  if (_agentCache) return _agentCache;
  loadMaterial();
  const opts: https.AgentOptions = {
    keepAlive: true,
    // Always verify the peer. When a cluster CA is pinned we trust ONLY it (not
    // the public root store), so a public-CA cert for the same hostname — or any
    // cert not issued by our CA — is rejected.
    rejectUnauthorized: true,
  };
  if (_caCache) opts.ca = _caCache;
  if (_certCache && _keyCache) {
    opts.cert = _certCache; // mutual TLS: present this node's identity
    opts.key = _keyCache;
  }
  _agentCache = new https.Agent(opts);
  return _agentCache;
}

/** The minimal subset of the fetch Response the cluster call sites consume. */
export interface ClusterResponse {
  ok: boolean;
  status: number;
  statusText: string;
  text(): Promise<string>;
  json(): Promise<any>;
  headers: { get(name: string): string | null };
}

function nodeHttpsRequest(url: string, options: any): Promise<ClusterResponse> {
  return new Promise((resolve, reject) => {
    let u: URL;
    try {
      u = new URL(url);
    } catch (e) {
      reject(e);
      return;
    }
    const headers = { ...(options?.headers ?? {}) };
    const body: string | undefined = options?.body;
    if (body !== undefined && headers["Content-Length"] === undefined) {
      headers["Content-Length"] = Buffer.byteLength(body).toString();
    }
    // WHATWG URL keeps the brackets on an IPv6 host: new URL("https://[::1]:5000").hostname
    // is "[::1]", not "::1". Passing that straight through sent the literal string to
    // the DNS resolver — measured ENOTFOUND, versus a real connection attempt once the
    // brackets are stripped — so every TLS-enabled IPv6 manager/ingest node failed to
    // register, heartbeat, forward, poll or update.
    const socketHost = u.hostname.replace(/^\[|\]$/g, "");
    // SNI must be a DNS name (RFC 6066 explicitly forbids a literal address), and an
    // IP-literal servername also breaks the SAN match, since an IP belongs in the
    // iPAddress SAN rather than dNSName. Omit it for IP literals and let verification
    // fall back to the IP SAN; keep it for real hostnames, where SNI is required for
    // both virtual hosting and the dNSName check.
    const isIpLiteral = net.isIP(socketHost) !== 0;
    const req = https.request(
      {
        protocol: u.protocol,
        hostname: socketHost,
        port: u.port,
        path: u.pathname + u.search,
        method: options?.method ?? "GET",
        headers,
        agent: clusterHttpsAgent(),
        // servername drives SNI + the SAN check against the URL host.
        ...(isIpLiteral ? {} : { servername: socketHost }),
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          const status = res.statusCode ?? 0;
          resolve({
            ok: status >= 200 && status < 300,
            status,
            statusText: res.statusMessage ?? "",
            text: async () => text,
            json: async () => (text ? JSON.parse(text) : null),
            headers: { get: (n: string) => (res.headers[n.toLowerCase()] as string) ?? null },
          });
        });
      },
    );
    req.on("error", reject);
    // Honor an AbortSignal passed by the caller (all cluster sites pass one).
    const signal: AbortSignal | undefined = options?.signal;
    if (signal) {
      if (signal.aborted) {
        req.destroy(new Error("aborted"));
      } else {
        signal.addEventListener("abort", () => req.destroy(new Error("aborted")), { once: true });
      }
    }
    if (body !== undefined) req.write(body);
    req.end();
  });
}

/**
 * fetch() for cluster traffic. https:// → CA-pinned + mutually-authenticated
 * request; http:// → refused when TLS is required, otherwise the platform fetch
 * unchanged. Returns a value compatible with the .ok/.status/.text()/.json()
 * usage at every cluster call site.
 */
export async function clusterFetch(url: string, options?: any): Promise<ClusterResponse> {
  const isHttps = url.startsWith("https:");
  if (!isHttps) {
    if (clusterTlsRequired()) {
      // No automatic insecure fallback — the whole point of EX-003.
      throw new Error(
        `Refusing plaintext cluster request to ${url}: EXSIEM_CLUSTER_TLS_REQUIRE=true. ` +
          `Use an https:// manager/node URL and provision a cluster CA.`,
      );
    }
    // Default path (TLS off): behave exactly as before via the platform fetch.
    // redirect: "error" — undici forwards custom headers (x-cluster-key) across a
    // cross-origin 3xx; the https branch never follows, and neither may this one.
    return (await fetch(url as any, { ...(options as any), redirect: "error" })) as unknown as ClusterResponse;
  }
  return nodeHttpsRequest(url, options);
}

// ── Inbound: server TLS options + per-route enforcement ─────────────────────────

/**
 * TLS options for the HTTP server, or null to serve plain HTTP. When a serving
 * cert is configured the server becomes HTTPS and (requestCert) asks clients for
 * a certificate. rejectUnauthorized stays FALSE so browser/UI clients without a
 * cert still complete the handshake; the cluster routes enforce the cert
 * themselves via enforceClusterTransport(). The cluster CA (if pinned) is what
 * client certs are validated against.
 */
export function getClusterServerTlsOptions(): https.ServerOptions | null {
  const certPath = (process.env.EXSIEM_CLUSTER_TLS_CERT ?? "").trim();
  const keyPath = (process.env.EXSIEM_CLUSTER_TLS_KEY ?? "").trim();
  if (!certPath || !keyPath) return null;
  let cert: Buffer, key: Buffer;
  try {
    cert = fs.readFileSync(certPath);
    key = fs.readFileSync(keyPath);
  } catch (e: any) {
    // Fail CLOSED when TLS is a hard requirement. Returning null here makes the
    // caller bind a plaintext HTTP server, so a typo'd/unreadable/damaged cert path
    // silently produced exactly the transport state EXSIEM_CLUSTER_TLS_REQUIRE=true
    // forbids — the operator sees a "falling back" line in the log and an otherwise
    // successful startup, and the node serves cluster traffic in the clear. Refuse
    // to start instead: a cluster node that cannot serve TLS should not bind at all.
    if (clusterTlsRequired()) {
      throw new Error(
        `EXSIEM_CLUSTER_TLS_REQUIRE=true but the serving certificate/key could not be read ` +
        `(cert=${certPath}, key=${keyPath}): ${e?.message ?? String(e)}. ` +
        `Refusing to start in plaintext — fix the certificate paths/permissions or unset the requirement.`,
      );
    }
    log.error(`Cluster TLS serving cert/key unreadable — falling back to HTTP: ${e?.message ?? String(e)}`);
    return null;
  }
  loadMaterial();
  // Mutual TLS is only mutual against a PINNED CA. With EXSIEM_CLUSTER_MTLS=true
  // and no EXSIEM_CLUSTER_CA, `ca` was simply omitted below, so Node validated
  // client certificates against the operating-system trust store and
  // socket.authorized was true for any publicly-issued certificate carrying
  // the clientAuth EKU — "mTLS" that any CA customer could satisfy. The
  // installer always writes all three; a hand-built deployment that sets the
  // flag alone is refused at boot rather than silently downgraded.
  if (clusterMtlsRequired() && !_caCache) {
    throw new Error(
      "EXSIEM_CLUSTER_MTLS=true but no cluster CA is configured (EXSIEM_CLUSTER_CA / EXSIEM_CLUSTER_CA_PEM). " +
      "Client certificates would be validated against the system trust store, not the cluster CA. " +
      "Pin the cluster CA or unset the mTLS requirement.",
    );
  }
  const opts: https.ServerOptions = {
    cert,
    key,
    // Ask every client for a cert but do not reject at the TLS layer — browsers
    // have none. Cluster routes enforce presence + CA chain in middleware.
    requestCert: true,
    rejectUnauthorized: false,
  };
  if (_caCache) opts.ca = _caCache; // validate client certs against the cluster CA
  return opts;
}

/** True when a serving cert is configured (server should be HTTPS). */
export function clusterServerTlsEnabled(): boolean {
  return !!(process.env.EXSIEM_CLUSTER_TLS_CERT ?? "").trim() && !!(process.env.EXSIEM_CLUSTER_TLS_KEY ?? "").trim();
}

/**
 * Was this request received over TLS?
 *
 * `req.secure` ONLY. Express already resolves this correctly for both shapes:
 * a direct TLS socket, and a plaintext hop from a reverse proxy whose
 * x-forwarded-proto it is willing to believe — the latter governed by the app's
 * `trust proxy` setting (see auth.ts / TRUSTED_PROXY_HOPS).
 *
 * The previous implementation fell back to reading the RAW x-forwarded-proto
 * header when req.secure was false. That is the whole bypass: `trust proxy`
 * decides whether the header is trustworthy, and reading it directly discards
 * that decision. Any client that could reach the port — including a plaintext
 * one on an install with no proxy at all — satisfied a hard
 * EXSIEM_CLUSTER_TLS_REQUIRE=true by simply sending `X-Forwarded-Proto: https`,
 * carrying cluster credentials, updates and telemetry in the clear.
 *
 * A deployment terminating TLS at nginx still passes, because with `trust proxy`
 * configured Express sets req.secure from that same header — the difference is
 * that it is only honored from an actually-trusted peer.
 */
function requestIsTls(req: any): boolean {
  return req.secure === true;
}

/**
 * Express middleware for cluster/fleet/update routes. Enforces transport policy:
 *   • EXSIEM_CLUSTER_TLS_REQUIRE  → non-TLS request rejected (426/403).
 *   • EXSIEM_CLUSTER_MTLS         → client cert must chain to the cluster CA.
 * When neither is set it is a no-op, preserving the plaintext default.
 */
/**
 * True when the caller presented a client certificate that chained to the pinned
 * cluster CA. Exported so a route that accepts EITHER node auth (cluster key) or
 * browser-admin auth (session) can demand mTLS for the node path only.
 */
export function clusterMtlsSatisfied(req: any): boolean {
  if (!clusterMtlsRequired()) return true;
  return req?.socket?.authorized === true;
}

/**
 * Transport policy WITHOUT the mTLS leg: enforces TLS when it is required, but
 * does not demand a client certificate.
 *
 * For dual-auth routes (POST /api/system/update accepts a cluster key OR an
 * authenticated admin session). enforceClusterTransport runs as middleware, i.e.
 * BEFORE the handler chooses which auth applies, so with the installer's default
 * EXSIEM_CLUSTER_MTLS=true a normal browser — which has no cluster client cert —
 * was rejected 403 before its perfectly valid admin session was ever considered,
 * and the Update Center could not start an update. Such routes use this middleware
 * for the transport floor and then require clusterMtlsSatisfied() on the
 * cluster-key branch only, so node-to-node traffic keeps full mTLS while the
 * browser path keeps TLS + session + role.
 */
export function enforceClusterTlsOnly(req: any, res: any, next: any): void {
  if (clusterTlsRequired() && !requestIsTls(req)) {
    log.warn(`Cluster request over plaintext refused (${req.method} ${req.path} from ${req.ip})`);
    res.status(403).json({
      error: "Cluster transport requires TLS (EXSIEM_CLUSTER_TLS_REQUIRE=true). Plaintext refused.",
    });
    return;
  }
  next();
}

export function enforceClusterTransport(req: any, res: any, next: any): void {
  if (clusterTlsRequired() && !requestIsTls(req)) {
    log.warn(`Cluster request over plaintext refused (${req.method} ${req.path} from ${req.ip})`);
    res.status(403).json({
      error: "Cluster transport requires TLS (EXSIEM_CLUSTER_TLS_REQUIRE=true). Plaintext refused.",
    });
    return;
  }
  if (clusterMtlsRequired()) {
    // socket.authorized is true only when the peer presented a cert that Node
    // validated against the server's `ca` (our pinned cluster CA).
    const authorized = req.socket?.authorized === true;
    if (!authorized) {
      const reason = (req.socket?.authorizationError as any) ?? "no client certificate";
      log.warn(`Cluster mTLS refused (${req.method} ${req.path} from ${req.ip}): ${reason}`);
      res.status(403).json({ error: "Mutual TLS required: a valid cluster client certificate must be presented." });
      return;
    }
  }
  next();
}

// Re-export http for callers that want the plain module without a second import.
export { http, https };
