/**
 * Native iOS push (APNs) for the device tokens an iOS app registers through
 * POST /api/mobile/device-register.
 *
 * WHY THIS EXISTS. That endpoint stored APNs tokens in mobile_devices and
 * nothing ever sent to them: there was no APNs sender in the codebase, so an
 * iOS app built against ExSIEM was told its device was registered and was
 * never paged. Web Push from the installed Mobile App (webPushService.ts) is
 * the zero-setup path and stays the default; this is the path for an operator
 * who ships their own iOS app and holds an Apple push key.
 *
 * HOW. Token-based provider authentication, the scheme Apple recommends: an
 * ES256 JWT signed with the .p8 key from the Apple Developer portal, reused
 * for 50 minutes (a token is valid for an hour, and refreshing more often than
 * every 20 minutes is refused as TooManyProviderTokenUpdates), sent over
 * HTTP/2 to api.push.apple.com — or the sandbox host for a development build.
 * Node's own http2 and crypto: no new dependency. Through the egress proxy
 * when one applies, by an HTTP CONNECT tunnel, the same way every other
 * outbound integration reaches the internet here.
 *
 * WHAT A REFUSAL MEANS. 410 Unregistered, 400 BadDeviceToken and
 * DeviceTokenNotForTopic say the token will never work for this app: the
 * device row is deactivated (a re-register from the app reactivates it — the
 * storage upsert sets is_active). 403 is the provider key, not the device, so
 * the device is kept and the reason is reported. Nothing is retried in a loop.
 */
import http from "node:http";
import https from "node:https";
import http2 from "node:http2";
import tls from "node:tls";
import type { Socket } from "node:net";
import { readFileSync } from "node:fs";
import { createPrivateKey, sign as cryptoSign, type KeyObject } from "node:crypto";
import { egressProxyFor } from "./lib/egressProxy";

export type ApnsEnvironment = "production" | "sandbox";

export interface ApnsConfig {
  keyId: string;
  teamId: string;
  bundleId: string;
  key: KeyObject;
  environment: ApnsEnvironment;
}

export const APNS_ORIGINS: Readonly<Record<ApnsEnvironment, string>> = Object.freeze({
  production: "https://api.push.apple.com",
  sandbox: "https://api.sandbox.push.apple.com",
});

/** Apple's own limit on the JSON payload of an alert notification. */
export const APNS_MAX_PAYLOAD_BYTES = 4096;
/** A provider token is reused this long: under Apple's 60-minute validity, over its 20-minute refresh floor. */
export const APNS_TOKEN_REUSE_SECONDS = 50 * 60;
/** An APNs device token is hex: 32 bytes today, and Apple says to allow up to 100. */
const DEVICE_TOKEN_RE = /^[0-9a-f]{64,200}$/i;
const APPLE_ID_RE = /^[A-Z0-9]{10}$/;

/**
 * The configuration from the environment, or why there is none. All five
 * unset is "not configured" (problem: null) — the ordinary case, iOS alerts go
 * over Web Push. Some set and some not is a mistake worth saying out loud.
 */
export function readApnsConfig(env: NodeJS.ProcessEnv = process.env): { config: ApnsConfig | null; problem: string | null } {
  const keyFile = (env.APNS_KEY_FILE || "").trim();
  const keyInline = (env.APNS_KEY || "").trim();
  const keyId = (env.APNS_KEY_ID || "").trim();
  const teamId = (env.APNS_TEAM_ID || "").trim();
  const bundleId = (env.APNS_BUNDLE_ID || "").trim();
  const envName = (env.APNS_ENVIRONMENT || "production").trim().toLowerCase();
  if (!keyFile && !keyInline && !keyId && !teamId && !bundleId) return { config: null, problem: null };

  const missing: string[] = [];
  if (!keyFile && !keyInline) missing.push("APNS_KEY_FILE (or APNS_KEY)");
  if (!keyId) missing.push("APNS_KEY_ID");
  if (!teamId) missing.push("APNS_TEAM_ID");
  if (!bundleId) missing.push("APNS_BUNDLE_ID");
  if (missing.length > 0) return { config: null, problem: `APNs is partly configured — missing ${missing.join(", ")}` };
  if (!APPLE_ID_RE.test(keyId)) return { config: null, problem: "APNS_KEY_ID must be the 10-character key ID shown beside the key in the Apple Developer portal" };
  if (!APPLE_ID_RE.test(teamId)) return { config: null, problem: "APNS_TEAM_ID must be the 10-character Team ID of the Apple Developer account" };
  if (!/^[A-Za-z0-9.-]+$/.test(bundleId)) return { config: null, problem: "APNS_BUNDLE_ID must be the iOS app's bundle identifier (e.g. com.example.exsiem)" };
  const environment: ApnsEnvironment | null =
    envName === "production" ? "production" : envName === "sandbox" || envName === "development" ? "sandbox" : null;
  if (!environment) return { config: null, problem: "APNS_ENVIRONMENT must be production or sandbox (a development build of the app registers sandbox tokens)" };

  let pem: string;
  try {
    pem = keyFile ? readFileSync(keyFile, "utf8") : keyInline.replace(/\\n/g, "\n");
  } catch (e: any) {
    return { config: null, problem: `APNS_KEY_FILE could not be read: ${e?.code ?? e?.message ?? String(e)}` };
  }
  let key: KeyObject;
  try {
    key = createPrivateKey(pem);
  } catch {
    return { config: null, problem: "the APNs key is not a PEM private key — use the .p8 file Apple issues (APNS_KEY_FILE)" };
  }
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    return { config: null, problem: "the APNs key must be the P-256 (ES256) .p8 key Apple issues for push" };
  }
  return { config: { keyId, teamId, bundleId, key, environment }, problem: null };
}

let configCache: { config: ApnsConfig | null; problem: string | null } | undefined;

/** The process's APNs configuration, read once. */
export function apnsConfig(): { config: ApnsConfig | null; problem: string | null } {
  if (!configCache) configCache = readApnsConfig();
  return configCache;
}

/** One line for the boot log and the device-register response. */
export function describeApns(): { configured: boolean; problem: string | null; detail: string } {
  const { config, problem } = apnsConfig();
  if (config) return { configured: true, problem: null, detail: `APNs ${config.environment} for ${config.bundleId} (key ${config.keyId})` };
  return { configured: false, problem, detail: problem ?? "native iOS push (APNs) not configured — iOS alerts go over Web Push from the installed Mobile App" };
}

const b64url = (b: Buffer | string): string => Buffer.from(b).toString("base64url");

/** The ES256 provider token Apple's token-based authentication expects. */
export function apnsProviderToken(config: ApnsConfig, issuedAtSeconds: number): string {
  const header = b64url(JSON.stringify({ alg: "ES256", kid: config.keyId }));
  const claims = b64url(JSON.stringify({ iss: config.teamId, iat: issuedAtSeconds }));
  const signature = cryptoSign("sha256", Buffer.from(`${header}.${claims}`), { key: config.key, dsaEncoding: "ieee-p1363" });
  return `${header}.${claims}.${b64url(signature)}`;
}

let tokenCache: { keyId: string; teamId: string; iat: number; token: string } | null = null;

/** The provider token to send now: the cached one while it is under 50 minutes old. */
export function currentProviderToken(config: ApnsConfig, nowSeconds: number): string {
  if (tokenCache && tokenCache.keyId === config.keyId && tokenCache.teamId === config.teamId
      && nowSeconds - tokenCache.iat < APNS_TOKEN_REUSE_SECONDS && nowSeconds >= tokenCache.iat) {
    return tokenCache.token;
  }
  const token = apnsProviderToken(config, nowSeconds);
  tokenCache = { keyId: config.keyId, teamId: config.teamId, iat: nowSeconds, token };
  return token;
}

export interface PhonePushPayload {
  title: string;
  body: string;
  severity?: string;
  alertId?: string;
  /** Same-origin path the notification opens (the offense or the alert queue). */
  url?: string;
}

/**
 * The APNs JSON. High and critical are time-sensitive (they break through a
 * Focus where the app has that entitlement; ignored otherwise). The body is
 * the only unbounded field, so it is what gets cut to fit Apple's 4 KB.
 */
export function apnsPayload(p: PhonePushPayload): string {
  const title = String(p.title ?? "").slice(0, 200);
  let body = String(p.body ?? "");
  const build = () => {
    const aps: Record<string, unknown> = { alert: { title, body }, sound: "default", "thread-id": "exsiem-alerts" };
    if (p.severity === "critical" || p.severity === "high") aps["interruption-level"] = "time-sensitive";
    return JSON.stringify({ aps, url: p.url ?? "/offenses", alertId: p.alertId ?? null, severity: p.severity ?? "medium" });
  };
  let json = build();
  while (Buffer.byteLength(json, "utf8") > APNS_MAX_PAYLOAD_BYTES && body.length > 0) {
    body = body.slice(0, Math.floor(body.length * 0.8)).trimEnd() + "…";
    if (body === "…") body = "";
    json = build();
  }
  return json;
}

export interface ApnsDevice { id: string; token: string }

export interface ApnsSendResult {
  sent: number;
  failed: number;
  /** Device ids Apple says will never work for this app — deactivate them. */
  unregistered: string[];
  /** Count per APNs reason (or transport error), for the log and the result. */
  reasons: Record<string, number>;
  reason?: string;
}

const PERMANENT_DEVICE_REASONS = new Set(["BadDeviceToken", "DeviceTokenNotForTopic", "Unregistered"]);

/** An HTTP CONNECT tunnel through the egress proxy to host:port. */
function connectTunnel(proxy: URL, host: string, port: number, timeoutMs: number): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = { Host: `${host}:${port}` };
    if (proxy.username) {
      const cred = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`;
      headers["Proxy-Authorization"] = `Basic ${Buffer.from(cred).toString("base64")}`;
    }
    const mod = proxy.protocol === "https:" ? https : http;
    const req = mod.request({
      host: proxy.hostname,
      port: Number(proxy.port || (proxy.protocol === "https:" ? 443 : 80)),
      method: "CONNECT",
      path: `${host}:${port}`,
      headers,
      timeout: timeoutMs,
    });
    req.once("connect", (res, socket) => {
      if (res.statusCode === 200) resolve(socket);
      else { socket.destroy(); reject(new Error(`egress proxy refused CONNECT ${host}:${port} (HTTP ${res.statusCode})`)); }
    });
    req.once("timeout", () => req.destroy(new Error(`egress proxy CONNECT ${host}:${port} timed out`)));
    req.once("error", reject);
    req.end();
  });
}

async function openSession(origin: string, ca: string | Buffer | undefined, timeoutMs: number): Promise<http2.ClientHttp2Session> {
  const u = new URL(origin);
  const port = Number(u.port || 443);
  const tlsOptions: tls.ConnectionOptions = { ALPNProtocols: ["h2"], servername: u.hostname, ...(ca ? { ca } : {}) };
  const proxy = egressProxyFor(origin);
  let session: http2.ClientHttp2Session;
  if (proxy) {
    const socket = await connectTunnel(proxy, u.hostname, port, timeoutMs);
    session = http2.connect(origin, { createConnection: () => tls.connect({ ...tlsOptions, socket }) });
  } else {
    session = http2.connect(origin, tlsOptions);
  }
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => { session.destroy(); reject(new Error(`APNs connection to ${u.hostname} timed out`)); }, timeoutMs);
    session.once("connect", () => { clearTimeout(timer); resolve(); });
    session.once("error", (e) => { clearTimeout(timer); reject(e); });
  });
  // An error after connect (GOAWAY, reset) fails the requests in flight, which
  // report it themselves; without a listener it would be an uncaught 'error'.
  session.on("error", () => { /* reported per request */ });
  return session;
}

function postOne(
  session: http2.ClientHttp2Session, path: string, headers: Record<string, string>, body: string, timeoutMs: number,
): Promise<{ status: number; reason?: string }> {
  return new Promise((resolve) => {
    let settled = false;
    const done = (r: { status: number; reason?: string }) => { if (!settled) { settled = true; resolve(r); } };
    let req: http2.ClientHttp2Stream;
    try {
      req = session.request({ ":method": "POST", ":path": path, ...headers });
    } catch (e: any) {
      done({ status: 0, reason: e?.message ?? String(e) });
      return;
    }
    let status = 0;
    let data = "";
    req.setEncoding("utf8");
    req.on("response", (h) => { status = Number(h[":status"]) || 0; });
    req.on("data", (chunk: string) => { if (data.length < 4096) data += chunk; });
    req.on("end", () => {
      let reason: string | undefined;
      try { reason = data ? JSON.parse(data)?.reason : undefined; } catch { reason = undefined; }
      done({ status, reason });
    });
    req.on("error", (e) => done({ status: 0, reason: e?.message ?? String(e) }));
    req.setTimeout(timeoutMs, () => { try { req.close(http2.constants.NGHTTP2_CANCEL); } catch { /* closing */ } done({ status: 0, reason: "timeout" }); });
    req.end(body);
  });
}

/**
 * Send one notification to each device. Pure of the database: the caller
 * deactivates `unregistered`. `origin` and `ca` exist for the gate's local
 * HTTP/2 server; production callers pass neither.
 */
export async function sendApns(
  devices: ApnsDevice[],
  payload: PhonePushPayload,
  opts: { config: ApnsConfig; origin?: string; ca?: string | Buffer; nowSeconds?: () => number; timeoutMs?: number; concurrency?: number },
): Promise<ApnsSendResult> {
  const result: ApnsSendResult = { sent: 0, failed: 0, unregistered: [], reasons: {} };
  const note = (r: string) => { result.reasons[r] = (result.reasons[r] ?? 0) + 1; };
  const valid: ApnsDevice[] = [];
  for (const d of devices) {
    if (DEVICE_TOKEN_RE.test(d.token)) valid.push(d);
    else { result.failed++; result.unregistered.push(d.id); note("BadDeviceToken"); }
  }
  if (valid.length === 0) return finish(result);

  const config = opts.config;
  const origin = opts.origin ?? APNS_ORIGINS[config.environment];
  const timeoutMs = opts.timeoutMs ?? 10_000;
  const now = opts.nowSeconds ?? (() => Math.floor(Date.now() / 1000));
  let session: http2.ClientHttp2Session;
  try {
    session = await openSession(origin, opts.ca, timeoutMs);
  } catch (e: any) {
    result.failed += valid.length;
    note(`connect: ${e?.message ?? String(e)}`);
    return finish(result);
  }

  const body = apnsPayload(payload);
  const collapseId = payload.alertId ? String(payload.alertId).slice(0, 64) : undefined;
  const concurrency = Math.max(1, opts.concurrency ?? 50);
  try {
    for (let i = 0; i < valid.length; i += concurrency) {
      await Promise.all(valid.slice(i, i + concurrency).map(async (d) => {
        const headers: Record<string, string> = {
          authorization: `bearer ${currentProviderToken(config, now())}`,
          "apns-topic": config.bundleId,
          "apns-push-type": "alert",
          "apns-priority": "10",
          "apns-expiration": String(now() + 86_400),
          "content-type": "application/json",
          ...(collapseId ? { "apns-collapse-id": collapseId } : {}),
        };
        const r = await postOne(session, `/3/device/${d.token}`, headers, body, timeoutMs);
        if (r.status === 200) { result.sent++; return; }
        result.failed++;
        const reason = r.reason ?? (r.status ? `HTTP ${r.status}` : "no response");
        note(reason);
        if (r.status === 410 || PERMANENT_DEVICE_REASONS.has(reason)) result.unregistered.push(d.id);
        // Apple says the provider token is stale: mint a fresh one next time.
        if (reason === "ExpiredProviderToken") tokenCache = null;
      }));
    }
  } finally {
    session.close();
  }
  return finish(result);
}

function finish(r: ApnsSendResult): ApnsSendResult {
  if (r.sent > 0) return r;
  const top = Object.entries(r.reasons).sort((a, b) => b[1] - a[1])[0]?.[0];
  if (!top) return r;
  const hint =
    top === "BadDeviceToken" ? " — if the app is a development build, set APNS_ENVIRONMENT=sandbox"
    : top === "InvalidProviderToken" || top === "ExpiredProviderToken" ? " — check APNS_KEY_ID, APNS_TEAM_ID and the .p8 key"
    : top === "TopicDisallowed" || top === "DeviceTokenNotForTopic" ? " — APNS_BUNDLE_ID must be the app's bundle identifier"
    : "";
  return { ...r, reason: `every APNs send failed (${r.failed}): ${top}${hint}` };
}

/** Test hook: forget the cached configuration and provider token. */
export function _resetApnsForTests(): void {
  configCache = undefined;
  tokenCache = null;
}
