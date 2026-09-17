/**
 * Outbound (egress) proxy for the SERVER.
 *
 * The agent learned to reach its manager through a corporate proxy
 * (agent/exsiem-proxy.js, tests/agent-proxy.test.ts). The server never did:
 * nothing under server/ read HTTPS_PROXY, and Node's fetch and http.request
 * ignore it. On any network that forces egress through a proxy — most
 * corporate networks — every threat-intel feed, the update check, every AI
 * provider, webhook, EDR poller and cloud collector failed, and what the
 * operator saw was a feed "not fetched" or a provider "unreachable", which is
 * indistinguishable from a wrong key or a dead service.
 *
 * Node 22.21+ can honour the environment itself (NODE_USE_ENV_PROXY), but
 * install.sh pins Node 22.12 and, measured here, that support carries global
 * fetch only — a request with its own agent or a `lookup` option goes direct,
 * and the SSRF guard's requests are exactly that shape. So the server does it
 * the way the agent does, with the agent's own module: an http target becomes
 * an absolute-URI request to the proxy, an https target goes through a CONNECT
 * tunnel and negotiates TLS with the real server (the proxy is a pipe, not a
 * party), and NO_PROXY is honoured in every form people write it.
 *
 * Three surfaces, one setting:
 *   - the SSRF-guarded paths (guardedFetch, safeFetchJson, guardedHttpsAgent)
 *     resolve and check the target with the same guard FIRST, then send through
 *     the proxy — the private/metadata policy is unchanged, it is applied before
 *     the tunnel instead of at the socket;
 *   - global fetch() — the seventy call sites that never went through the guard
 *     — is wrapped once at boot (installGlobalFetchProxy) so the same request
 *     goes through the same proxy;
 *   - the boot banner says where egress is going, credentials never printed.
 *
 * Settings (see docs/CONFIGURATION.md, "Egress proxy"): EXSIEM_PROXY beats
 * HTTPS_PROXY / HTTP_PROXY (per scheme, as everything else on the box reads
 * them); NO_PROXY beats both; a bare host:port is accepted. Read from the
 * environment at request time, so a .env change takes effect on restart —
 * the same moment every other setting does.
 *
 * Deliberately NOT applied: cluster-internal calls between nodes and the
 * loopback health checks. Those hosts belong in NO_PROXY (the installer's
 * default NO_PROXY covers loopback), and a proxy that cannot reach a peer
 * would otherwise take the cluster down.
 */
import { request as httpsRequest, Agent as HttpsAgent } from "https";
import { request as httpRequest } from "http";
import { Readable } from "stream";
import type { IncomingMessage } from "http";
import { createRequire } from "module";
import { existsSync } from "fs";
import { dirname, resolve } from "path";
import { fileURLToPath } from "url";
import type * as ProxyModule from "../../agent/exsiem-proxy.js";

// The agent's module is CommonJS and requires Node builtins, which the ESM
// server bundle cannot carry statically (esbuild: "Dynamic require of 'http'
// is not supported" — seen on the first dist boot). So it is loaded at run
// time from the agent directory the install ships beside the server, which
// is `../../agent` from server/lib under tsx and `../agent` from dist/.
const here = dirname(fileURLToPath(import.meta.url));
const PROXY_MODULE_CANDIDATES = [
  // An explicit location wins (and, set to a path that does not exist, is how
  // the gate exercises the "module absent" behaviour without touching files).
  ...(process.env.EXSIEM_EGRESS_MODULE_PATH ? [resolve(process.env.EXSIEM_EGRESS_MODULE_PATH)] : []),
  resolve(here, "..", "..", "agent", "exsiem-proxy.js"),
  resolve(here, "..", "agent", "exsiem-proxy.js"),
  resolve(process.cwd(), "agent", "exsiem-proxy.js"),
];
const proxyModulePath = process.env.EXSIEM_EGRESS_MODULE_PATH
  ? (existsSync(PROXY_MODULE_CANDIDATES[0]) ? PROXY_MODULE_CANDIDATES[0] : null)
  : (PROXY_MODULE_CANDIDATES.find((p) => existsSync(p)) ?? null);
// Absent (a container image that ships dist/ without agent/), egress is
// direct and the banner says why — the first version THREW here and took the
// whole server down at import, which is precisely the wrong trade for an
// optional feature: the documented Compose stack failed its smoke test on
// exactly that line.
let proxyMod: typeof ProxyModule | null = null;
try {
  proxyMod = proxyModulePath ? (createRequire(import.meta.url)(proxyModulePath) as typeof ProxyModule) : null;
} catch (e: any) {
  console.warn(`[egress] agent/exsiem-proxy.js at ${proxyModulePath} could not be loaded (${e?.message ?? e}) — outbound traffic goes direct`);
  proxyMod = null;
}
/** Why the proxy module is unavailable, or null when it loaded. */
export function egressModuleProblem(): string | null {
  if (proxyMod) return null;
  return `agent/exsiem-proxy.js not found beside the server (looked in ${PROXY_MODULE_CANDIDATES.join(", ")}) — HTTPS_PROXY / HTTP_PROXY cannot be honoured; ship the agent directory with the server`;
}
const resolveProxy: typeof ProxyModule.resolveProxy = (t, env, cfg) => proxyMod ? proxyMod.resolveProxy(t, env, cfg) : null;
const applyProxy: typeof ProxyModule.applyProxy = (o, t, env, cfg) => proxyMod ? proxyMod.applyProxy(o, t, env, cfg) : { options: o, proxied: false, proxy: null };
const describeProxy: typeof ProxyModule.describeProxy = (t, env, cfg) => proxyMod ? proxyMod.describeProxy(t, env, cfg) : "direct (no proxy)";
const createTunnelAgent: typeof ProxyModule.createTunnelAgent = (proxy, tls) => {
  if (!proxyMod) throw new Error(egressModuleProblem()!);
  return proxyMod.createTunnelAgent(proxy, tls);
};

function cfgProxy(): string | null {
  const v = (process.env.EXSIEM_PROXY || "").trim();
  return v || null;
}

/** The proxy this target would go through, or null for a direct connection. */
export function egressProxyFor(target: string | URL): URL | null {
  return resolveProxy(String(target), process.env, cfgProxy());
}

/** True when any proxy setting is present at all — the banner and the fetch wrapper key on it. */
export function egressConfigured(): boolean {
  const e = process.env;
  return !!(cfgProxy() || e.HTTPS_PROXY || e.https_proxy || e.HTTP_PROXY || e.http_proxy || e.ALL_PROXY || e.all_proxy);
}

/** One line for the boot banner. Credentials are never printed. */
export function describeEgress(): string {
  const problem = egressModuleProblem();
  if (problem && egressConfigured()) return `DIRECT although a proxy is configured — ${problem}`;
  if (!egressConfigured()) return "direct (no proxy configured — set HTTPS_PROXY / HTTP_PROXY / NO_PROXY in .env if this host reaches the internet through one)";
  const https = describeProxy("https://egress.invalid/", process.env, cfgProxy());
  const http = describeProxy("http://egress.invalid/", process.env, cfgProxy());
  const noProxy = (process.env.NO_PROXY || process.env.no_proxy || "").trim();
  const where = https === http ? `via ${https}` : `https via ${https}, http via ${http}`;
  return `${where}${noProxy ? `; direct for NO_PROXY=${noProxy}` : ""}`;
}

// One tunnel agent per (proxy, TLS options) — the agent module builds a fresh
// https.Agent per call, and a pool of them per request would leak sockets.
const tunnelAgents = new Map<string, HttpsAgent>();
export function tunnelAgentFor(proxy: URL, tlsOptions: Record<string, unknown> = {}): HttpsAgent {
  const key = `${proxy.href}|${JSON.stringify(tlsOptions)}`;
  let a = tunnelAgents.get(key);
  if (!a) { a = createTunnelAgent(proxy, tlsOptions); tunnelAgents.set(key, a); }
  return a;
}

/**
 * Rewrite http(s).request options to go through the proxy for `targetUrl`.
 * Returns { proxied: false } untouched when no proxy applies, so a caller needs
 * no branch of its own. For https the options gain a tunnel agent; for http
 * they are re-addressed to the proxy with an absolute request-target.
 */
export function applyEgressProxy<T extends Record<string, any>>(options: T, targetUrl: string): { proxied: boolean; proxy: URL | null } {
  const proxy = egressProxyFor(targetUrl);
  if (!proxy) return { proxied: false, proxy: null };
  if (targetUrl.startsWith("https://")) {
    (options as Record<string, any>).agent = tunnelAgentFor(proxy, {
      ...(options.ca ? { ca: options.ca } : {}),
      ...(options.cert ? { cert: options.cert } : {}),
      ...(options.key ? { key: options.key } : {}),
      ...(options.rejectUnauthorized !== undefined ? { rejectUnauthorized: options.rejectUnauthorized } : {}),
    });
    return { proxied: true, proxy };
  }
  const r = applyProxy(options, targetUrl, process.env, cfgProxy());
  return { proxied: r.proxied, proxy: r.proxy };
}

// ── A fetch() that goes through the proxy ───────────────────────────────────
// Built on http(s).request, the way guardedFetch is, because the bundled
// undici cannot be handed a dispatcher without the undici package and the
// pinned Node cannot read the environment itself. Covers what the code base
// actually passes to fetch: string/URL/Request input, string/Buffer/typed-array/
// ArrayBuffer/URLSearchParams/Blob/ReadableStream bodies, Headers in any form,
// AbortSignal, and redirects (follow up to 5, manual, error). FormData has no
// wire encoder here; it goes direct, once-warned, rather than mis-encoded.

type Fetch = typeof globalThis.fetch;
const MAX_REDIRECTS = 5;
let warnedFormData = false;

function headersToRecord(h: HeadersInit | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!h) return out;
  new Headers(h as any).forEach((v, k) => { out[k] = v; });
  return out;
}

async function bodyToWire(body: any): Promise<{ buf?: Buffer; stream?: AsyncIterable<any>; contentType?: string } | "unsupported"> {
  if (body == null) return {};
  if (typeof body === "string") return { buf: Buffer.from(body) };
  if (Buffer.isBuffer(body)) return { buf: body };
  if (body instanceof ArrayBuffer) return { buf: Buffer.from(body) };
  if (ArrayBuffer.isView(body)) return { buf: Buffer.from(body.buffer, body.byteOffset, body.byteLength) };
  if (body instanceof URLSearchParams) return { buf: Buffer.from(body.toString()), contentType: "application/x-www-form-urlencoded;charset=UTF-8" };
  if (typeof Blob !== "undefined" && body instanceof Blob) return { buf: Buffer.from(await body.arrayBuffer()), contentType: body.type || undefined };
  if (typeof FormData !== "undefined" && body instanceof FormData) return "unsupported";
  if (typeof body[Symbol.asyncIterator] === "function" || typeof body.getReader === "function") {
    return { stream: typeof body[Symbol.asyncIterator] === "function" ? body : (Readable.fromWeb(body as any) as any) };
  }
  return { buf: Buffer.from(String(body)) };
}

function toResponse(res: IncomingMessage, method: string): Response {
  const status = res.statusCode ?? 0;
  const headers = new Headers();
  for (const [k, v] of Object.entries(res.headers)) {
    if (v === undefined) continue;
    if (Array.isArray(v)) v.forEach((vv) => headers.append(k, vv));
    else headers.set(k, String(v));
  }
  const noBody = status === 204 || status === 304 || method === "HEAD";
  if (!noBody) return new Response(Readable.toWeb(res) as any, { status, statusText: res.statusMessage ?? "", headers });
  res.resume();
  return new Response(null, { status, statusText: res.statusMessage ?? "", headers });
}

/**
 * fetch() through the egress proxy. `direct` is the original fetch, used for
 * the shapes this cannot carry (FormData) and for targets NO_PROXY exempts.
 */
export async function proxiedFetch(input: string | URL | Request, init: RequestInit = {}, direct: Fetch = globalThis.fetch): Promise<Response> {
  const req = input instanceof Request ? input : null;
  let url: URL;
  try { url = new URL(req ? req.url : input instanceof URL ? input.href : String(input)); } catch { return direct(input as any, init); }
  if (url.protocol !== "https:" && url.protocol !== "http:") return direct(input as any, init);
  if (!egressProxyFor(url)) return direct(input as any, init);

  let method = (init.method ?? req?.method ?? "GET").toUpperCase();
  const headers = { ...(req ? headersToRecord(req.headers) : {}), ...headersToRecord(init.headers) };
  const rawBody = init.body !== undefined ? init.body : (req && req.body ? Buffer.from(await req.arrayBuffer()) : undefined);
  const wire = await bodyToWire(rawBody);
  if (wire === "unsupported") {
    if (!warnedFormData) { warnedFormData = true; console.warn("[egress] fetch() with a FormData body cannot be carried through the proxy by this wrapper — sent direct"); }
    return direct(input as any, init);
  }
  if (wire.contentType && !Object.keys(headers).some((k) => k.toLowerCase() === "content-type")) headers["content-type"] = wire.contentType;
  const signal = init.signal ?? req?.signal ?? undefined;
  const redirectMode = init.redirect ?? req?.redirect ?? "follow";

  let current = url;
  let body = wire;
  for (let hop = 0; ; hop++) {
    const res = await oneRequest(current, method, headers, body, signal ?? undefined);
    const status = res.statusCode ?? 0;
    const isRedirect = status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
    if (!isRedirect || redirectMode === "manual") return toResponse(res, method);
    res.resume();
    if (redirectMode === "error") throw new TypeError(`fetch: redirect not allowed (${status} from ${current.href})`);
    if (hop >= MAX_REDIRECTS) throw new TypeError(`fetch: too many redirects (${current.href})`);
    const loc = res.headers.location;
    if (!loc) return toResponse(res, method);
    current = new URL(String(loc), current);
    // The fetch spec's method rewrite: 303 always becomes GET; 301/302 do for POST.
    if (status === 303 || ((status === 301 || status === 302) && method === "POST")) {
      method = "GET"; body = {};
      for (const k of Object.keys(headers)) if (/^content-(type|length)$/i.test(k)) delete headers[k];
    }
    // A cross-origin hop must not carry the original authorization.
    if (current.origin !== url.origin) for (const k of Object.keys(headers)) if (/^(authorization|cookie)$/i.test(k)) delete headers[k];
  }
}

function oneRequest(
  url: URL, method: string, headers: Record<string, string>,
  body: { buf?: Buffer; stream?: AsyncIterable<any> }, signal: AbortSignal | undefined,
): Promise<IncomingMessage> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new DOMException("The operation was aborted", "AbortError"));
    const options: Record<string, any> = {
      method, headers: { ...headers },
      hostname: url.hostname, port: url.port || (url.protocol === "https:" ? 443 : 80),
      path: url.pathname + url.search,
    };
    if (body.buf && !Object.keys(options.headers).some((k) => k.toLowerCase() === "content-length")) options.headers["content-length"] = String(body.buf.length);
    applyEgressProxy(options, url.href);
    const doRequest = url.protocol === "https:" ? httpsRequest : httpRequest;
    const req = doRequest(options, resolve);
    req.on("error", reject);
    if (signal) {
      const onAbort = () => req.destroy(new DOMException("The operation was aborted", "AbortError"));
      signal.addEventListener("abort", onAbort, { once: true });
      req.on("close", () => signal.removeEventListener("abort", onAbort));
    }
    if (body.stream) {
      void (async () => { try { for await (const chunk of body.stream!) req.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)); req.end(); } catch (e) { req.destroy(e as Error); } })();
    } else if (body.buf && method !== "GET" && method !== "HEAD") {
      req.end(body.buf);
    } else {
      req.end();
    }
  });
}

let installed: { active: boolean; description: string } | null = null;

/**
 * Wrap global fetch once so every raw fetch() in the server goes through the
 * proxy when one is configured. No proxy configured → fetch is untouched.
 * Returns what it did, for the banner.
 */
export function installGlobalFetchProxy(): { active: boolean; description: string } {
  if (installed) return installed;
  const description = describeEgress();
  if (!egressConfigured() || egressModuleProblem()) return (installed = { active: false, description });
  const direct = globalThis.fetch.bind(globalThis) as Fetch;
  const wrapped = ((input: any, init?: RequestInit) => proxiedFetch(input, init, direct)) as Fetch;
  (wrapped as any).__exsiemDirectFetch = direct;
  globalThis.fetch = wrapped;
  return (installed = { active: true, description });
}

/** Test hook: undo installGlobalFetchProxy and forget the tunnel agents. */
export function _resetEgressForTests(): void {
  const cur: any = globalThis.fetch;
  if (cur && cur.__exsiemDirectFetch) globalThis.fetch = cur.__exsiemDirectFetch;
  installed = null;
  for (const a of tunnelAgents.values()) { try { a.destroy(); } catch { /* best effort */ } }
  tunnelAgents.clear();
}
