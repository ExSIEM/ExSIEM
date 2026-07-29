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
    const req = https.request(
      {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port,
        path: u.pathname + u.search,
        method: options?.method ?? "GET",
        headers,
        agent: clusterHttpsAgent(),
        // servername drives SNI + the SAN check against the URL host.
        servername: u.hostname,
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
    return (await fetch(url as any, options)) as unknown as ClusterResponse;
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
    log.error(`Cluster TLS serving cert/key unreadable — falling back to HTTP: ${e?.message ?? String(e)}`);
    return null;
  }
  loadMaterial();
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
 * Was this request received over TLS? Honors a trusted reverse proxy's
 * x-forwarded-proto (Express `trust proxy` governs whether req.secure reflects
 * it) so a deployment terminating TLS at nginx still passes.
 */
function requestIsTls(req: any): boolean {
  if (req.secure) return true;
  const xfp = (req.headers?.["x-forwarded-proto"] as string | undefined)?.split(",")[0]?.trim();
  return xfp === "https";
}

/**
 * Express middleware for cluster/fleet/update routes. Enforces transport policy:
 *   • EXSIEM_CLUSTER_TLS_REQUIRE  → non-TLS request rejected (426/403).
 *   • EXSIEM_CLUSTER_MTLS         → client cert must chain to the cluster CA.
 * When neither is set it is a no-op, preserving the plaintext default.
 */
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
