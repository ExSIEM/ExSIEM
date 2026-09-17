/**
 * EDR & Cloud Pull Integrations — Native scheduled pollers
 *
 * Architecture:
 *  - Configured via `edr_collectors` table (URL + credentials in DB)
 *  - Each poller runs on a setInterval schedule (60-300s depending on platform)
 *  - Cursor (last polled timestamp or event ID) prevents re-ingestion
 *  - Events are normalized to NormalizedLog format and fed to batchLogWriter.enqueueMany()
 *  - DB updated after each successful poll (last_polled_at, last_event_cursor, events_collected)
 *  - Errors update last_error in DB and continue — never crash the process
 *  - Credentials (client_secret, api_token) are AES-256-GCM encrypted at rest
 *  - Failed polls use exponential backoff (1x→2x→4x→8x base interval, capped at 30 min)
 *
 * #StumpIndustriesLLC;)
 */

import crypto from "crypto";
import { db, pool } from "./db";
import { batchLogWriter, type BatchLogEntry } from "./batchLogWriter";
import { nextPollCursor } from "./cloudPollerCursor";
import { createChildLogger } from "./logger";
import { sql } from "drizzle-orm";
import { encryptField, decryptField, isEncrypted } from "./security";
import { isPublicFetchUrlSafe, safeFetchJson } from "./lib/ssrfGuard";
// Reported-phishing mailboxes (Microsoft Graph / Gmail) are two more platforms
// in this framework; their fetch path, cursor semantics and event shaping live
// in server/mailboxPoller.ts. Type-only in the other direction, so no cycle.
import { pollMailbox, previewMailbox } from "./mailboxPoller";

const log = createChildLogger("edr-collectors");

/**
 * DNS-rebinding-safe replacement for global fetch, scoped to this module.
 *
 * Every EDR/cloud poll calls a tenant-configured vendor endpoint. The pre-poll
 * `isPublicFetchUrlSafe()` check resolves the host and rejects private targets,
 * but native fetch RE-RESOLVES DNS at connect time — so an attacker who controls
 * a configured hostname's DNS can rebind it to 169.254.169.254 / an RFC1918
 * address in the window between the check and the connect (TOCTOU), turning a
 * poller into an SSRF into the SIEM host's cloud metadata / internal network.
 *
 * `safeFetchJson` closes that window: it pins the validated IP into the socket
 * (guardedLookup — the guard IS the resolver, so the connected IP is the checked
 * IP) and never follows redirects. Shadowing `fetch` here makes every poll call
 * site rebind-safe with no per-site change; the returned object exposes exactly
 * the Response members the pollers use (ok/status/statusText/json/text/headers).
 */
interface EdrFetchResponse {
  ok: boolean;
  status: number;
  statusText: string;
  json(): Promise<any>;
  text(): Promise<string>;
  headers: { get(name: string): string | null };
}
async function rebindSafeFetch(input: string, init: any = {}): Promise<EdrFetchResponse> {
  // Normalize a Headers instance or entries array to a plain record.
  let headers: Record<string, string> | undefined;
  const h = init?.headers;
  if (h) {
    if (typeof h.forEach === "function" && !Array.isArray(h)) {
      headers = {}; h.forEach((v: string, k: string) => { headers![k] = v; });
    } else if (Array.isArray(h)) {
      headers = Object.fromEntries(h);
    } else {
      headers = h as Record<string, string>;
    }
  }
  const body = typeof init?.body === "string" ? init.body
    : init?.body != null ? String(init.body) : undefined;
  const r = await safeFetchJson(String(input), {
    method: init?.method,
    headers,
    body,
    signal: init?.signal,
    // Backstop timeout; every poll site also passes AbortSignal.timeout(n) which
    // safeFetchJson honors, so the effective timeout matches the prior behavior.
    timeoutMs: 45_000,
    // Vendor alert pages are paginated and small; this ceiling is well above any
    // real page while still bounding memory against a hostile/huge response.
    maxBytes: 128 * 1024 * 1024,
  });
  return {
    ok: r.ok,
    status: r.status,
    statusText: r.statusText,
    json: async () => r.json(),
    text: async () => r.text(),
    headers: { get: (name: string) => r.headers[String(name).toLowerCase()] ?? null },
  };
}

// Pollers call this indirection rather than global fetch. In production it is the
// rebind-safe implementation above; the unit test injects canned vendor responses
// through __setEdrFetchForTests so it never touches the real network (and so its
// mock isn't silently bypassed by the module-scoped fetch shadow).
let _edrFetchImpl: (input: string, init?: any) => Promise<EdrFetchResponse> = rebindSafeFetch;
function fetch(input: string, init: any = {}): Promise<EdrFetchResponse> {
  return _edrFetchImpl(input, init);
}
export function __setEdrFetchForTests(
  fn: ((input: string, init?: any) => Promise<EdrFetchResponse>) | null,
): void {
  _edrFetchImpl = fn ?? rebindSafeFetch;
}

/** Thrown when an API returns HTTP 429 — carries the retry delay from Retry-After header */
class RateLimitError extends Error {
  constructor(public retryAfterMs: number, source: string) {
    super(`${source} rate limited — retry after ${Math.round(retryAfterMs / 1000)}s`);
    this.name = "RateLimitError";
  }
}

/** Parse Retry-After header (seconds or HTTP-date) into milliseconds, with a default */
function parseRetryAfterMs(header: string | null, defaultMs = 60_000): number {
  if (!header) return defaultMs;
  const secs = parseInt(header, 10);
  if (!isNaN(secs)) return Math.min(Math.max(secs, 1), 3600) * 1000;
  const date = new Date(header).getTime();
  if (!isNaN(date)) return Math.min(Math.max(date - Date.now(), 1000), 3_600_000);
  return defaultMs;
}

/** Throw RateLimitError for 429 responses, generic error otherwise */
function checkApiResponse(res: EdrFetchResponse, context: string): void {
  if (res.status === 429) {
    throw new RateLimitError(parseRetryAfterMs(res.headers.get("Retry-After")), context);
  }
  if (!res.ok) throw new Error(`${context} failed: ${res.status}`);
}

// ── Types ─────────────────────────────────────────────────────────────────────

export type EdrPlatform =
  | "crowdstrike"
  | "sentinelone"
  | "ms_defender"
  | "aws_securityhub"
  | "okta"
  | "github_audit"
  | "cloudflare"
  | "duo"
  | "azure_entra"
  | "gcp_audit"
  | "palo_alto"
  | "splunk"
  | "carbon_black"
  | "elastic"
  | "cisco_umbrella"
  | "m365_audit"
  | "ms_sentinel"
  // Reported-phishing mailboxes — server/mailboxPoller.ts
  | "m365_mailbox"
  | "gmail_mailbox";

export interface EdrCollector {
  id: string;
  tenantId: string;
  name: string;
  platform: EdrPlatform;
  baseUrl: string | null;
  clientId: string | null;
  clientSecret: string | null;
  apiToken: string | null;
  extraConfig: Record<string, string>;
  enabled: boolean;
  pollInterval: number;
  lastPolledAt: Date | null;
  lastEventCursor: string | null;
  lastError: string | null;
  eventsCollected: number;
  createdAt: Date;
}

// Subset used for updates
interface CursorUpdate {
  lastPolledAt: Date;
  lastEventCursor: string | null;
  eventsCollected: number;
  lastError: string | null;
}

// ── Database setup ─────────────────────────────────────────────────────────────

const CREATE_TABLE_SQL = `
  CREATE TABLE IF NOT EXISTS edr_collectors (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        TEXT NOT NULL,
    name             TEXT NOT NULL,
    platform         TEXT NOT NULL,
    base_url         TEXT,
    client_id        TEXT,
    client_secret    TEXT,
    api_token        TEXT,
    extra_config     JSONB DEFAULT '{}',
    enabled          BOOLEAN DEFAULT true,
    poll_interval    INT DEFAULT 120,
    last_polled_at   TIMESTAMPTZ,
    last_event_cursor TEXT,
    last_error       TEXT,
    events_collected BIGINT DEFAULT 0,
    created_at       TIMESTAMPTZ DEFAULT now()
  );
`;

// Memoised: every CRUD entry point below awaits this, so the table exists on
// the FIRST API call — not only after startEdrCollectors() has run on some
// node. Measured on a fresh CI database: POST /api/edr-collectors answered
// `Failed to create EDR collector` because nothing had created the table yet;
// a fresh install hitting the API before the poller's leader boot does the same.
let _schemaReady: Promise<void> | null = null;
function ensureSchema(): Promise<void> {
  return (_schemaReady ??= ensureSchemaOnce().catch((err) => { _schemaReady = null; throw err; }));
}
async function ensureSchemaOnce(): Promise<void> {
  try {
    await db.execute(sql.raw(CREATE_TABLE_SQL));
    // Drop the old restrictive CHECK constraint if it exists (allows new platform values)
    await db.execute(sql.raw(
      `ALTER TABLE edr_collectors DROP CONSTRAINT IF EXISTS edr_collectors_platform_check`
    ));
  } catch (err: any) {
    log.warn(`EDR collectors table setup warning: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

// ── DB helpers ─────────────────────────────────────────────────────────────────

function safeDecrypt(value: string | null | undefined): string | null {
  if (!value) return null;
  try {
    return isEncrypted(value) ? decryptField(value) : value;
  } catch {
    return value; // Return as-is if decryption fails (key rotation scenario)
  }
}

// extraConfig is stored as JSONB and carries live external-service credentials for the
// providers that authenticate via extraConfig rather than the client_secret/api_token
// columns — notably the AWS Security Hub SECRET access key (awsSecretAccessKey). Those
// values were persisted in cleartext, bypassing the AES-256-GCM-at-rest protection the
// dedicated secret columns get. Encrypt any extraConfig value whose KEY names a secret
// (secret/password/token/privatekey) at write, decrypt at read — mirroring
// cloudApiPoller.encryptPollCredentials for customHeaders. Non-secret keys (region,
// zoneId, org, projectId, …) pass through untouched.
// SINGLE source of truth for "this extraConfig key names a secret". Used by BOTH the
// at-rest encryption (encryptExtraConfig, below) AND the response masking
// (redactExtraConfig in routes.ts, which imports this). They MUST be identical: a key
// masked in responses but not encrypted at rest is written to the DB in cleartext while
// the operator sees "***" and reasonably believes it's protected. This list was
// previously narrower than the mask list (`/secret|password|token|privatekey|priv[_-]?key/`),
// so `private_key`/`private-key` (canonical GCP/PKCS8 field), `api_key`/`apiKey`,
// `passphrase`, `credential`, and `access_key` were masked-but-cleartext at rest.
export const EXTRA_CONFIG_SECRET_KEY_RE = /secret|token|password|passphrase|credential|private[_-]?key|access[_-]?key|api[_-]?key/i;

export function encryptExtraConfig(cfg: Record<string, string> | null | undefined): Record<string, string> {
  if (!cfg || typeof cfg !== "object") return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(cfg)) {
    out[k] = (EXTRA_CONFIG_SECRET_KEY_RE.test(k) && typeof v === "string" && v && !isEncrypted(v)) ? encryptField(v) : v;
  }
  return out;
}

export function decryptExtraConfig(cfg: Record<string, string> | null | undefined): Record<string, string> {
  if (!cfg || typeof cfg !== "object") return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(cfg)) {
    out[k] = (typeof v === "string" && isEncrypted(v)) ? (safeDecrypt(v) ?? v) : v;
  }
  return out;
}

function rowToCollector(row: Record<string, unknown>): EdrCollector {
  return {
    id: row.id as string,
    tenantId: row.tenant_id as string,
    name: row.name as string,
    platform: row.platform as EdrPlatform,
    baseUrl: (row.base_url as string | null) ?? null,
    clientId: (row.client_id as string | null) ?? null,
    clientSecret: safeDecrypt(row.client_secret as string | null),
    apiToken: safeDecrypt(row.api_token as string | null),
    extraConfig: decryptExtraConfig(row.extra_config as Record<string, string> | null),
    enabled: Boolean(row.enabled),
    pollInterval: Number(row.poll_interval ?? 120),
    lastPolledAt: row.last_polled_at ? new Date(row.last_polled_at as string) : null,
    lastEventCursor: (row.last_event_cursor as string | null) ?? null,
    lastError: (row.last_error as string | null) ?? null,
    eventsCollected: Number(row.events_collected ?? 0),
    createdAt: new Date(row.created_at as string),
  };
}

async function loadEnabledCollectors(): Promise<EdrCollector[]> {
  const rows = await db.execute(
    sql.raw("SELECT * FROM edr_collectors WHERE enabled = true")
  ) as unknown as Record<string, unknown>[];
  const list = Array.isArray(rows) ? rows : (rows as any).rows ?? [];
  return list.map(rowToCollector);
}

export async function loadAllCollectors(tenantId: string): Promise<EdrCollector[]> {
  await ensureSchema();
  const rows = await db.execute(
    sql`SELECT * FROM edr_collectors WHERE tenant_id = ${tenantId} ORDER BY created_at DESC`
  ) as unknown as Record<string, unknown>[];
  const list = Array.isArray(rows) ? rows : (rows as any).rows ?? [];
  return list.map(rowToCollector);
}

export async function loadCollectorById(id: string): Promise<EdrCollector | null> {
  await ensureSchema();
  const rows = await db.execute(
    sql`SELECT * FROM edr_collectors WHERE id = ${id}`
  ) as unknown as Record<string, unknown>[];
  const list = Array.isArray(rows) ? rows : (rows as any).rows ?? [];
  if (list.length === 0) return null;
  return rowToCollector(list[0]);
}

export async function createCollector(data: Omit<EdrCollector, "id" | "createdAt" | "eventsCollected" | "lastPolledAt" | "lastEventCursor" | "lastError">): Promise<EdrCollector> {
  await ensureSchema();
  const encSecret = data.clientSecret ? encryptField(data.clientSecret) : null;
  const encToken  = data.apiToken     ? encryptField(data.apiToken)     : null;
  const rows = await db.execute(sql`
    INSERT INTO edr_collectors
      (tenant_id, name, platform, base_url, client_id, client_secret, api_token, extra_config, enabled, poll_interval)
    VALUES
      (${data.tenantId ?? null}, ${data.name ?? null}, ${data.platform ?? null},
       ${data.baseUrl ?? null}, ${data.clientId ?? null}, ${encSecret},
       ${encToken}, ${JSON.stringify(encryptExtraConfig(data.extraConfig))}::jsonb,
       ${data.enabled ?? false}, ${data.pollInterval ?? 120})
    RETURNING *
  `) as unknown as Record<string, unknown>[];
  const list = Array.isArray(rows) ? rows : (rows as any).rows ?? [];
  const created = rowToCollector(list[0]);
  // Schedule the new collector immediately if running
  if (_running && created.enabled) {
    scheduleCollector(created);
  }
  return created;
}

export async function updateCollector(id: string, data: Partial<Omit<EdrCollector, "id" | "createdAt">>, tenantId?: string): Promise<EdrCollector | null> {
  await ensureSchema();
  // Build SET clause dynamically using parameterized values via pool directly
  const sets: string[] = [];
  const vals: unknown[] = [];

  if (data.name !== undefined)          { sets.push(`name = $${vals.push(data.name)}`);               }
  if (data.platform !== undefined)      { sets.push(`platform = $${vals.push(data.platform)}`);       }
  if (data.baseUrl !== undefined)       { sets.push(`base_url = $${vals.push(data.baseUrl)}`);        }
  if (data.clientId !== undefined)      { sets.push(`client_id = $${vals.push(data.clientId)}`);      }
  if (data.clientSecret !== undefined)  { sets.push(`client_secret = $${vals.push(data.clientSecret ? encryptField(data.clientSecret) : null)}`); }
  if (data.apiToken !== undefined)      { sets.push(`api_token = $${vals.push(data.apiToken ? encryptField(data.apiToken) : null)}`);      }
  if (data.extraConfig !== undefined)   { sets.push(`extra_config = $${vals.push(JSON.stringify(encryptExtraConfig(data.extraConfig)))}::jsonb`); }
  if (data.enabled !== undefined)       { sets.push(`enabled = $${vals.push(data.enabled)}`);         }
  if (data.pollInterval !== undefined)  { sets.push(`poll_interval = $${vals.push(data.pollInterval)}`); }

  if (sets.length === 0) return loadCollectorById(id);

  vals.push(id);
  const setClause = sets.join(", ");
  const whereClause = tenantId
    ? `WHERE id = $${vals.length} AND tenant_id = $${vals.push(tenantId)}`
    : `WHERE id = $${vals.length}`;
  const result = await pool.query(
    `UPDATE edr_collectors SET ${setClause} ${whereClause} RETURNING *`,
    vals
  );
  const list: Record<string, unknown>[] = result.rows ?? [];
  if (list.length === 0) return null;
  const updated = rowToCollector(list[0]);
  // Reschedule if running
  if (_running) {
    unscheduleCollector(id);
    if (updated.enabled) scheduleCollector(updated);
  }
  return updated;
}

export async function deleteCollector(id: string, tenantId?: string): Promise<boolean> {
  await ensureSchema();
  unscheduleCollector(id);
  const query = tenantId
    ? sql`DELETE FROM edr_collectors WHERE id = ${id} AND tenant_id = ${tenantId} RETURNING id`
    : sql`DELETE FROM edr_collectors WHERE id = ${id} RETURNING id`;
  const rows = await db.execute(query) as unknown as Record<string, unknown>[];
  const list = Array.isArray(rows) ? rows : (rows as any).rows ?? [];
  return list.length > 0;
}

async function updateCursorAndStats(
  id: string,
  update: CursorUpdate
): Promise<void> {
  // NOTE: last_polled_at is intentionally NOT written here. For scheduled polls
  // the cross-node claim in runOnce anchors it at poll START; re-stamping it at
  // poll END would push the next due-time past the fixed timer's tick and halve
  // the effective poll rate. Cursor + stats are still recorded on success.
  await db.execute(sql`
    UPDATE edr_collectors SET
      last_event_cursor = ${update.lastEventCursor},
      events_collected  = events_collected + ${update.eventsCollected},
      last_error        = ${update.lastError}
    WHERE id = ${id}
  `);
}

async function updateLastError(id: string, error: string): Promise<void> {
  await db.execute(sql`
    UPDATE edr_collectors SET
      last_polled_at = now(),
      last_error     = ${error}
    WHERE id = ${id}
  `);
}

// ── Cursor helpers ─────────────────────────────────────────────────────────────

/** Returns ISO timestamp of 24 hours ago as default cursor */
function defaultCursor(): string {
  const d = new Date();
  d.setHours(d.getHours() - 24);
  return d.toISOString();
}

function cursor(c: EdrCollector): string {
  return c.lastEventCursor ?? defaultCursor();
}

/**
 * Zero-loss timestamp-watermark advance for the cursor-by-max pollers.
 *
 * Returns `current` UNLESS `rawTs` is a valid timestamp STRICTLY LATER than it,
 * compared as epoch-ms (never lexicographically). Replaces the previous
 * `const t = raw ?? new Date().toISOString(); if (t > cur) cur = t` idiom, which
 * had two watermark-loss defects — both in the "watermark advances past
 * un-fetched data" class:
 *
 *  1. A MISSING/undefined `rawTs` fell back to now(), so a timestamp-less event
 *     became the page MAXIMUM: the watermark leapt to ~now and every real event
 *     between the old cursor and now was silently skipped on the next poll (the
 *     filter is `<field> > cursor`). A single malformed vendor record thus dropped
 *     the rest of the backlog. Now a missing/invalid rawTs never advances it — the
 *     window is re-fetched instead of skipped (mirrors nextPollCursor's zero-loss
 *     stance: re-deliver, never lose).
 *  2. String `>` is LEXICOGRAPHIC, not chronological. The cursor is often a JS
 *     `toISOString()` value (`…000Z`, e.g. defaultCursor()/the now-fallbacks) while
 *     vendors emit fractional-second or numeric-offset ISO (`…000000123Z`,
 *     `…+00:00`); a genuinely newer event then sorts BELOW the cursor and fails to
 *     advance it (endless re-fetch/stall of the newest event). epoch-ms compare is
 *     format-agnostic; the winning vendor string is stored verbatim so cursors
 *     round-trip byte-for-byte.
 */
export function advanceWatermark(current: string, rawTs: unknown): string {
  if (typeof rawTs !== "string" || rawTs === "") return current;
  const t = Date.parse(rawTs);
  if (!Number.isFinite(t)) return current;
  const cur = Date.parse(current);
  if (!Number.isFinite(cur)) return rawTs;
  return t > cur ? rawTs : current;
}

// ── AWS Signature v4 (minimal implementation) ─────────────────────────────────

function hmacSha256(key: string | Buffer, data: string): Buffer {
  return crypto.createHmac("sha256", key).update(data, "utf8").digest();
}

function sha256Hex(data: string): string {
  return crypto.createHash("sha256").update(data, "utf8").digest("hex");
}

interface AwsSignedHeaders extends Record<string, string> {
  Authorization: string;
  "x-amz-date": string;
  "x-amz-content-sha256": string;
  "Content-Type": string;
  host: string;
}

function signAwsRequest(opts: {
  method: string;
  host: string;
  path: string;
  body: string;
  service: string;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
}): AwsSignedHeaders {
  const { method, host, path, body, service, region, accessKeyId, secretAccessKey } = opts;

  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "").slice(0, 15) + "Z";
  const dateStamp = amzDate.slice(0, 8);

  const payloadHash = sha256Hex(body);
  const contentType = "application/json";

  const canonicalHeaders =
    `content-type:${contentType}\n` +
    `host:${host}\n` +
    `x-amz-content-sha256:${payloadHash}\n` +
    `x-amz-date:${amzDate}\n`;

  const signedHeaders = "content-type;host;x-amz-content-sha256;x-amz-date";

  const canonicalRequest = [
    method,
    path,
    "", // no query string
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join("\n");

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join("\n");

  const kDate    = hmacSha256("AWS4" + secretAccessKey, dateStamp);
  const kRegion  = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = hmacSha256(kSigning, stringToSign).toString("hex");

  return {
    Authorization:
      `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, ` +
      `SignedHeaders=${signedHeaders}, Signature=${signature}`,
    "x-amz-date": amzDate,
    "x-amz-content-sha256": payloadHash,
    "Content-Type": contentType,
    host,
  };
}

// ── Normalizer helpers ─────────────────────────────────────────────────────────

// Pick the first IP-shaped value from a list of candidate fields (each may be a
// string, an array of strings, or absent). Returns undefined rather than a
// non-address value, so a wrong/missing field can never inject garbage into
// sourceIp. Handles IPv4 and colon-bearing IPv6.
const EDR_IP_RE = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]*:[0-9a-fA-F:]+$/;
// A valid IP (incl. full IPv6) is ≤ 45 chars. Cap length BEFORE the regex: the IPv6
// alternative has two overlapping ':'-including quantified classes, which backtrack
// quadratically on a long non-matching string like ":".repeat(N)+"!" (endpoint-reported
// Cortex XDR field) — ~250 KB blocks the event loop ~90 s. The cap makes it linear and
// is lossless for real addresses.
const EDR_IP_MAX_LEN = 45;
function isEdrIp(s: string): boolean { return s.length <= EDR_IP_MAX_LEN && EDR_IP_RE.test(s); }
function firstIpValue(...vals: unknown[]): string | undefined {
  for (const v of vals) {
    if (typeof v === "string" && isEdrIp(v.trim())) return v.trim();
    if (Array.isArray(v)) {
      const s = v.find((x) => typeof x === "string" && isEdrIp(x.trim()));
      if (s) return (s as string).trim();
    }
  }
  return undefined;
}

function toNormalizedLog(
  tenantId: string,
  overrides: Partial<BatchLogEntry> & { source: string; message: string }
): BatchLogEntry {
  return {
    tenantId,
    timestamp: new Date(),
    level: "info",
    category: "Security",
    ...overrides,
  } as BatchLogEntry;
}

/**
 * Parse a vendor-supplied event timestamp into a Date, falling back to the
 * current time when the value is missing or unparseable. Guards against
 * new Date(undefined)/new Date(NaN) (both Invalid Date), which would otherwise
 * corrupt the stored event time.
 */
function eventTimestamp(value: unknown): Date {
  const ts = Date.parse(String(value));
  return Number.isFinite(ts) ? new Date(ts) : new Date();
}

function mapOktaEventType(eventType: string): string {
  if (!eventType) return "Security";
  if (eventType.startsWith("user.authentication")) return "Authentication";
  if (eventType.startsWith("user.account"))        return "Authentication";
  if (eventType.startsWith("policy"))              return "Policy";
  if (eventType.startsWith("app"))                 return "Application";
  if (eventType.startsWith("system"))              return "System";
  return "Security";
}

// ── Platform pollers ───────────────────────────────────────────────────────────

/** CrowdStrike Falcon */
export async function pollCrowdstrike(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const baseUrl = c.baseUrl ?? "https://api.crowdstrike.com";
  const cur = cursor(c);

  // 1. OAuth2 token
  const tokenForm = new URLSearchParams({
    client_id:     c.clientId ?? "",
    client_secret: c.clientSecret ?? "",
  });
  const tokenRes = await fetch(`${baseUrl}/oauth2/token`, {
    method:  "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body:    tokenForm.toString(),
    redirect: "error",
    signal:  AbortSignal.timeout(10000),
  });
  checkApiResponse(tokenRes, 'CrowdStrike auth');
  const tokenData = await tokenRes.json() as { access_token: string };
  const accessToken = tokenData.access_token;

  // 2. Query detection IDs
  const queryUrl =
    `${baseUrl}/detects/queries/detects/v1?limit=100&sort=created_timestamp.asc` +
    `&filter=created_timestamp%3A%3E%27${encodeURIComponent(cur)}%27`;

  const queryRes = await fetch(queryUrl, {
    headers: { Authorization: `Bearer ${accessToken}` },
    redirect: "error",
    signal:  AbortSignal.timeout(10000),
  });
  checkApiResponse(queryRes, 'CrowdStrike query');
  const queryData = await queryRes.json() as { resources?: string[] };
  const ids = queryData.resources ?? [];
  if (ids.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  // 3. Fetch detection summaries
  const summaryRes = await fetch(`${baseUrl}/detects/entities/summaries/GET/v1`, {
    method:  "POST",
    headers: {
      Authorization:  `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body:   JSON.stringify({ ids }),
    redirect: "error",
    signal: AbortSignal.timeout(10000),
  });
  checkApiResponse(summaryRes, 'CrowdStrike summaries');
  const summaryData = await summaryRes.json() as { resources?: Record<string, unknown>[] };
  const detections = summaryData.resources ?? [];

  let newCursor = cur;
  const events: BatchLogEntry[] = detections.map((det: Record<string, unknown>) => {
    const created = (det.created_timestamp as string) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, det.created_timestamp);
    const severity = Number(det.max_severity ?? (det as any).severity ?? 0);
    const level = severity >= 70 ? "error" : severity >= 40 ? "warn" : "info";
    const behaviors = (det.behaviors as Record<string, unknown>[] | undefined) ?? [];
    const msg =
      (det.description as string | undefined) ??
      (behaviors[0]?.description as string | undefined) ??
      "CrowdStrike detection";
    const device = (det.device as Record<string, unknown> | undefined) ?? {};
    return toNormalizedLog(c.tenantId, {
      source:   "crowdstrike_falcon",
      timestamp: eventTimestamp(created),
      category: "Malware",
      level,
      message:  msg,
      sourceIp: (device.local_ip as string | undefined) ?? undefined,
    } as Partial<BatchLogEntry> & { source: string; message: string });
  });

  return { events, cursor: newCursor };
}

/** SentinelOne */
export async function pollSentinelOne(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const baseUrl = c.baseUrl ?? "https://usea1.sentinelone.net";
  const cur = cursor(c);

  const url =
    `${baseUrl}/api/v2.1/threats?limit=100&sortBy=createdAt&sortOrder=asc` +
    `&createdAt__gte=${encodeURIComponent(cur)}`;

  const res = await fetch(url, {
    headers: { Authorization: `ApiToken ${c.apiToken ?? ""}` },
    redirect: "error",
    signal:  AbortSignal.timeout(10000),
  });
  checkApiResponse(res, 'SentinelOne');
  const data = await res.json() as { data?: Record<string, unknown>[] };
  const threats = data.data ?? [];
  if (threats.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  let newCursor = cur;
  const events: BatchLogEntry[] = threats.map((threat: Record<string, unknown>) => {
    const info = (threat.threatInfo as Record<string, unknown> | undefined) ?? {};
    // The detection-time IP lives under agentDetectionInfo in SentinelOne v2.1;
    // agentRealtimeInfo holds current agent state and has no agentIpV4, so
    // reading it there yielded sourceIp: undefined for every threat.
    const detection = (threat.agentDetectionInfo as Record<string, unknown> | undefined) ?? {};
    const created = (info.createdAt as string | undefined) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, info.createdAt);
    const confidence = (info.confidenceLevel as string | undefined) ?? "";
    const level = confidence === "malicious" ? "error" : "warn";
    return toNormalizedLog(c.tenantId, {
      source:   "sentinelone",
      timestamp: eventTimestamp(created),
      category: "Malware",
      level,
      message:  (info.threatName as string | undefined) ?? "SentinelOne threat",
      sourceIp: (detection.agentIpV4 as string | undefined) ?? (detection.externalIp as string | undefined) ?? undefined,
    } as Partial<BatchLogEntry> & { source: string; message: string });
  });

  return { events, cursor: newCursor };
}

/** Microsoft Defender for Endpoint */
export async function pollMsDefender(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const azureTenantId = c.extraConfig?.azureTenantId ?? c.extraConfig?.azure_tenant_id ?? "";
  const cur = cursor(c);

  // OAuth2 client_credentials
  const tokenForm = new URLSearchParams({
    grant_type:    "client_credentials",
    client_id:     c.clientId ?? "",
    client_secret: c.clientSecret ?? "",
    scope:         "https://api.securitycenter.microsoft.com/.default",
  });
  const tokenRes = await fetch(
    `https://login.microsoftonline.com/${azureTenantId}/oauth2/v2.0/token`,
    {
      method:  "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body:    tokenForm.toString(),
      redirect: "error",
      signal:  AbortSignal.timeout(10000),
    }
  );
  checkApiResponse(tokenRes, 'MS Defender auth');
  const tokenData = await tokenRes.json() as { access_token: string };
  const accessToken = tokenData.access_token;

  // Fetch alerts
  const alertsRes = await fetch(
    `https://api.securitycenter.microsoft.com/api/alerts?$filter=createdDateTime ge ${cur}&$top=100&$orderby=createdDateTime asc`,
    {
      headers: { Authorization: `Bearer ${accessToken}` },
      redirect: "error",
      signal:  AbortSignal.timeout(10000),
    }
  );
  checkApiResponse(alertsRes, 'MS Defender alerts');
  const alertsData = await alertsRes.json() as { value?: Record<string, unknown>[] };
  const alerts = alertsData.value ?? [];
  if (alerts.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  let newCursor = cur;
  const events: BatchLogEntry[] = alerts.map((alert: Record<string, unknown>) => {
    const created = (alert.createdDateTime as string | undefined) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, alert.createdDateTime);
    const severity = (alert.severity as string | undefined) ?? "Medium";
    const level = severity === "High" || severity === "Critical" ? "error" : "warn";
    const evidence = (alert.evidence as Record<string, unknown>[] | undefined) ?? [];
    const firstEvidence = evidence[0] as Record<string, unknown> | undefined;
    return toNormalizedLog(c.tenantId, {
      source:   "ms_defender",
      timestamp: eventTimestamp(created),
      category: "Malware",
      level,
      message:  (alert.title as string | undefined) ?? "MS Defender alert",
      sourceIp: (firstEvidence?.ipAddress as string | undefined) ?? undefined,
    } as Partial<BatchLogEntry> & { source: string; message: string });
  });

  return { events, cursor: newCursor };
}

/** AWS Security Hub */
export async function pollAwsSecurityHub(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const region    = (c.extraConfig?.awsRegion ?? c.extraConfig?.aws_region ?? "us-east-1");
  const accessKey = (c.extraConfig?.awsAccessKeyId ?? c.extraConfig?.aws_access_key_id ?? "");
  const secretKey = (c.extraConfig?.awsSecretAccessKey ?? c.extraConfig?.aws_secret_access_key ?? "");
  const cur       = cursor(c);

  const host   = `securityhub.${region}.amazonaws.com`;
  const path   = "/findings";
  const body   = JSON.stringify({
    // Use the cursor as an absolute lower bound so the window advances each
    // poll. The previous fixed `DateRange: 1 DAY` ignored `cur` entirely, so
    // every poll re-fetched the same oldest 100 findings (re-ingested as
    // duplicates, batchLogWriter does not dedupe) and never advanced past 100.
    // With asc sort + an advancing cursor, successive polls drain the backlog
    // 100 findings at a time.
    Filters: {
      CreatedAt: [{ Start: cur, End: new Date().toISOString() }],
    },
    SortCriteria: [{ Field: "CreatedAt", SortOrder: "asc" }],
    MaxResults: 100,
  });

  const sigHeaders = signAwsRequest({
    method:          "POST",
    host,
    path,
    body,
    service:         "securityhub",
    region,
    accessKeyId:     accessKey,
    secretAccessKey: secretKey,
  });

  const res = await fetch(`https://${host}${path}`, {
    method:  "POST",
    headers: sigHeaders,
    body,
    redirect: "error",
    signal:  AbortSignal.timeout(10000),
  });
  checkApiResponse(res, 'AWS Security Hub');
  const data = await res.json() as { Findings?: Record<string, unknown>[] };
  const findings = data.Findings ?? [];
  if (findings.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  let newCursor = cur;
  const events: BatchLogEntry[] = findings.map((finding: Record<string, unknown>) => {
    const created = (finding.CreatedAt as string | undefined) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, finding.CreatedAt);
    const sev = (finding.Severity as Record<string, unknown> | undefined) ?? {};
    const label = (sev.Label as string | undefined) ?? "";
    const level = label === "CRITICAL" || label === "HIGH" ? "error" : "warn";
    const resources = (finding.Resources as Record<string, unknown>[] | undefined) ?? [];
    const firstResource = resources[0] as Record<string, unknown> | undefined;
    const details = (firstResource?.Details as Record<string, unknown> | undefined) ?? {};
    const ec2 = (details.AwsEc2Instance as Record<string, unknown> | undefined) ?? {};
    const ips = (ec2.IpV4Addresses as string[] | undefined) ?? [];
    return toNormalizedLog(c.tenantId, {
      source:   "aws_securityhub",
      timestamp: eventTimestamp(created),
      category: "Network",
      level,
      message:  (finding.Title as string | undefined) ?? "AWS Security Hub finding",
      sourceIp: ips[0] ?? undefined,
    } as Partial<BatchLogEntry> & { source: string; message: string });
  });

  return { events, cursor: newCursor };
}

/** Okta System Log */
export async function pollOkta(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const baseUrl = c.baseUrl ?? "https://your-domain.okta.com";
  const cur = cursor(c);

  const url =
    `${baseUrl}/api/v1/logs?since=${encodeURIComponent(cur)}&limit=100&sortOrder=ASCENDING`;

  const res = await fetch(url, {
    headers: { Authorization: `SSWS ${c.apiToken ?? ""}` },
    redirect: "error",
    signal:  AbortSignal.timeout(10000),
  });
  checkApiResponse(res, 'Okta');
  const events = await res.json() as Record<string, unknown>[];
  if (!Array.isArray(events) || events.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  let newCursor = cur;
  const normalizedEvents: BatchLogEntry[] = events.map((event: Record<string, unknown>) => {
    const published = (event.published as string | undefined) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, event.published);
    const outcome = (event.outcome as Record<string, unknown> | undefined) ?? {};
    const result  = (outcome.result as string | undefined) ?? "";
    // Prefer the outcome to drive level: FAILURE/DENY → warn. Fall back to
    // the explicit severity field if outcome is missing (older Okta logs).
    const severity = (event.severity as string | undefined) ?? "INFO";
    const level = result === "FAILURE" || result === "DENY" ? "warn"
                : severity === "ERROR" ? "error"
                : severity === "WARN"  ? "warn"
                : "info";
    const actor = (event.actor as Record<string, unknown> | undefined) ?? {};
    const client = (event.client as Record<string, unknown> | undefined) ?? {};
    return toNormalizedLog(c.tenantId, {
      source:   "okta",
      timestamp: eventTimestamp(published),
      category: mapOktaEventType((event.eventType as string | undefined) ?? ""),
      level,
      message:  (event.displayMessage as string | undefined) ?? "Okta event",
      user:     (actor.alternateId as string | undefined) ?? undefined,
      sourceIp: (client.ipAddress as string | undefined) ?? undefined,
      action:   (event.eventType as string | undefined) ?? undefined,
    } as Partial<BatchLogEntry> & { source: string; message: string });
  });

  return { events: normalizedEvents, cursor: newCursor };
}

/** GitHub Audit Log */
export async function pollGithubAudit(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const baseUrl = c.baseUrl ?? "https://api.github.com";
  // UI labels this field `githubOrg`; older configs may have it as `org`.
  // Accept either so existing collectors keep working.
  const org = c.extraConfig?.githubOrg ?? c.extraConfig?.org ?? "";
  if (!org) throw new Error("GitHub Audit Log requires githubOrg in extraConfig");
  const cur = cursor(c);

  const url =
    `${baseUrl}/orgs/${encodeURIComponent(org)}/audit-log?phrase=created%3A%3E${encodeURIComponent(cur)}&order=asc&per_page=100`;

  const res = await fetch(url, {
    headers: {
      Authorization: `Bearer ${c.apiToken ?? ""}`,
      Accept:        "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
    },
    redirect: "error",
    signal: AbortSignal.timeout(10000),
  });
  checkApiResponse(res, 'GitHub Audit Log');
  const events = await res.json() as Record<string, unknown>[];
  if (!Array.isArray(events) || events.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  let newCursor = cur;
  const normalizedEvents: BatchLogEntry[] = events.map((event: Record<string, unknown>) => {
    // GitHub audit log timestamps are epoch ms
    // Guard against a truthy-but-invalid @timestamp: new Date(bad).toISOString()
    // throws inside events.map() and would drop the entire poll batch. Fall back to now().
    const ghMs = Number(event["@timestamp"]);
    const validIso = Number.isFinite(ghMs) && ghMs > 0 ? new Date(ghMs).toISOString() : undefined;
    const created = validIso ?? new Date().toISOString();
    // Advance the cursor ONLY on a valid event timestamp (via advanceWatermark),
    // NEVER on the now() fallback: a single @timestamp-less entry previously made
    // `created` = now, and `created > newCursor` leapt the watermark to wall-clock,
    // so every real event between the old cursor and now was silently skipped on the
    // next poll (filter is created:>cursor). Mirrors the GCP/Duo pollers' zero-loss
    // stance — re-fetch, never skip. The stored event time still falls back to now().
    newCursor = advanceWatermark(newCursor, validIso);
    return toNormalizedLog(c.tenantId, {
      source:   "github_audit",
      timestamp: eventTimestamp(created),
      category: "Authentication",
      level:    "info",
      message:  (event.action as string | undefined) ?? "GitHub audit event",
      user:     (event.actor as string | undefined) ?? undefined,
      // GitHub audit entries carry the actor's IP; every other poller extracts a
      // source IP, so dropping it here broke IP correlation/geo for this source.
      sourceIp: (event.actor_ip as string | undefined) ?? undefined,
    } as Partial<BatchLogEntry> & { source: string; message: string });
  });

  return { events: normalizedEvents, cursor: newCursor };
}

/** Cloudflare Firewall / Security Events */
export async function pollCloudflare(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  // UI labels this field `zoneId`; older configs may have it as `zone_id`.
  const zoneId = c.extraConfig?.zoneId ?? c.extraConfig?.zone_id ?? "";
  if (!zoneId) throw new Error("Cloudflare requires zoneId in extraConfig");
  const cur = cursor(c);

  // Query from the cursor watermark (last max EdgeStartTimestamp, or the 24h
  // default on first poll) up to now — NOT a fixed rolling 1h window. The old
  // hardcoded `now - 1h` re-fetched the same hour every poll (default 120s), so
  // batchLogWriter (which doesn't dedup EDR pages) ingested each event ~30×; and
  // with a poll interval > 1h it silently missed the gap. newCursor still tracks
  // the max event timestamp below.
  const body = JSON.stringify({
    start: cur,
    end:   new Date().toISOString(),
    limit: 100,
  });

  const res = await fetch(
    `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}/logs/received`,
    {
      method:  "POST",
      headers: {
        Authorization:  `Bearer ${c.apiToken ?? ""}`,
        "Content-Type": "application/json",
      },
      body,
      redirect: "error",
      signal: AbortSignal.timeout(10000),
    }
  );
  checkApiResponse(res, 'Cloudflare');

  // Cloudflare logs/received returns NDJSON
  const text = await res.text();
  const lines = text.trim().split("\n").filter(Boolean);
  if (lines.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events
  if (lines.length >= 100) {
    // Page cap hit. Cloudflare Logpull does not return records ascending by
    // EdgeStartTimestamp, so the watermark below (max ts) can jump past older
    // un-returned events in the window — silent loss. Correct fix (drain the
    // window / verify the endpoint's ordering + paging) is tracked as backlog;
    // until then, surface it so the loss is never invisible.
    log.warn(`Cloudflare poll for collector ${c.id} hit the 100-record page cap — window overflowed; older events in this window may be skipped. Shorten the poll interval (windowed drain pending).`);
  }

  let newCursor = cur;
  const normalizedEvents: BatchLogEntry[] = lines.map((line) => {
    let event: Record<string, unknown>;
    try { event = JSON.parse(line); } catch { event = {}; }
    const ts = (event.EdgeStartTimestamp as string | undefined) ?? (event.Datetime as string | undefined) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, (event.EdgeStartTimestamp as string | undefined) ?? (event.Datetime as string | undefined));
    const action = ((event.FirewallMatchesActions as string[] | undefined)?.[0] ?? (event.Action as string | undefined) ?? "allow").toLowerCase();
    // Cloudflare's HTTP-method field is ClientRequestMethod (the sibling parser
    // in logParsers.ts reads that name); ClientRequestHTTPMethodName doesn't
    // exist, so the method was always blank in the message. Prefer the real name.
    const method  = (event.ClientRequestMethod as string | undefined) ?? (event.ClientRequestHTTPMethodName as string | undefined) ?? "";
    const path    = (event.ClientRequestPath as string | undefined) ?? "";
    return toNormalizedLog(c.tenantId, {
      source:   "cloudflare",
      timestamp: eventTimestamp(ts),
      category: "Network",
      level:    action === "block" ? "warn" : "info",
      message:  `${action} ${method} ${path}`.trim(),
      sourceIp: (event.ClientIP as string | undefined) ?? undefined,
    } as Partial<BatchLogEntry> & { source: string; message: string });
  });

  return { events: normalizedEvents, cursor: newCursor };
}

/** Duo Security — Admin API (Authentication Logs v2) */
export async function pollDuo(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const host     = c.baseUrl ?? "";
  const ikey     = c.clientId ?? "";
  const skey     = c.clientSecret ?? "";
  const mintime  = cursor(c);
  const mintimeMs = new Date(mintime).getTime();

  // Duo uses HMAC-SHA1 signature auth
  const date = new Date().toUTCString();
  const path = "/admin/v2/logs/authentication";
  // Duo's Admin API canonicalization sorts the query params alphabetically by key
  // before building the signed string (and re-sorts server-side to verify). The params
  // must therefore be in sorted order — "limit" < "mintime" < "sort" — in BOTH the signed
  // canonical string and the request URL, or every poll fails signature verification
  // (401) and the Duo auth-log collector ingests nothing.
  //
  // sort=ts:asc is REQUIRED for the limit=1000 page cap to drain without loss. Duo's
  // authentication-log endpoint DEFAULTS to sort=ts:desc (NEWEST-first); left at the
  // default, a poll window holding >1000 auth events returns only the newest 1000, the
  // watermark below (advanceWatermark → max isotimestamp) leaps to ~now, and the next
  // poll's mintime skips every older un-returned event — permanent silent loss of Duo
  // MFA/auth evidence on a busy tenant (a large org easily exceeds 1000 auths per
  // poll interval). Ascending order makes the cap return the OLDEST 1000 so the window
  // drains over successive polls — mirroring every sibling poller that has a page cap
  // (CrowdStrike created_timestamp.asc, Okta sortOrder=ASCENDING, Splunk `| sort _time`,
  // Elastic @timestamp asc, …). The ':' is percent-encoded (ts%3Aasc) so the signed
  // canonical string and the request URL both carry Duo's own RFC-3986 param encoding.
  // NOTE: kept as `limit=1000&mintime=${mintimeMs}` + the sort suffix (not one
  // literal) so the alphabetical limit<mintime<sort ordering the signer relies on
  // stays obvious and verifiable; the concatenation yields exactly
  // "limit=1000&mintime=<ms>&sort=ts%3Aasc".
  const params = `limit=1000&mintime=${mintimeMs}` + `&sort=ts%3Aasc`;
  const canon  = [date, "GET", host.replace(/^https?:\/\//, ""), path, params].join("\n");
  const sig    = crypto.createHmac("sha1", skey).update(canon).digest("hex");
  const authHeader = `Basic ${Buffer.from(`${ikey}:${sig}`).toString("base64")}`;

  const res = await fetch(`${host}${path}?${params}`, {
    headers: { Authorization: authHeader, Date: date },
    redirect: "error",
    signal:  AbortSignal.timeout(10000),
  });
  checkApiResponse(res, 'Duo');
  const data = await res.json() as { response?: { authlogs?: Record<string, unknown>[] } };
  const logs = data?.response?.authlogs ?? [];
  if (logs.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events
  if (logs.length >= 1000) {
    // Page cap hit: the window held ≥1000 auth events. With the ascending sort
    // (sort=ts:asc, set above) the watermark = the 1000th-OLDEST timestamp and the
    // window drains over successive polls with no gap; surface it so a persistent
    // backlog (or an accidental revert to Duo's ts:desc default) is never invisible.
    log.warn(`Duo poll for collector ${c.id} hit the 1000-record page cap — window draining over successive polls (ascending sort); shorten the poll interval if the backlog persists.`);
  }

  let newCursor = mintime;
  const events: BatchLogEntry[] = logs.map((entry) => {
    // Duo v2 returns ISO timestamp; v1 returned epoch seconds. Accept either.
    // Guard the epoch path: a non-numeric entry.timestamp → NaN → new Date(NaN)
    // .toISOString() THROWS, and because this runs inside logs.map() one bad record
    // rejects the whole poll (all events dropped + backoff). Fall back to now().
    const duoMs = Number(entry.timestamp) * 1000;
    const ts = (entry.isotimestamp as string | undefined)
            ?? (Number.isFinite(duoMs) ? new Date(duoMs).toISOString() : new Date().toISOString());
    // Duo's isotimestamp carries microseconds + a numeric UTC offset
    // ("…-04:00"), a format that broke the old lexicographic `ts > newCursor`
    // compare against a `Z`-suffixed cursor. Advance numerically; never on `now`.
    newCursor = advanceWatermark(newCursor,
      (entry.isotimestamp as string | undefined) ?? (Number.isFinite(duoMs) ? new Date(duoMs).toISOString() : undefined));
    const result = ((entry.result as string | undefined) ?? "").toLowerCase();
    // Duo result codes: success / failure / denied / fraud (all lowercase in v2)
    const isFail = result === "failure" || result === "denied" || result === "fraud";
    return toNormalizedLog(c.tenantId, {
      source:   "duo",
      timestamp: eventTimestamp(ts),
      category: "Authentication",
      level:    isFail ? "warn" : "info",
      message:  `Duo auth ${result || "unknown"} for ${(entry.user as any)?.name ?? "unknown"} via ${entry.factor ?? "unknown"}`,
      sourceIp: (entry.access_device as any)?.ip ?? undefined,
      user:     (entry.user as any)?.name as string | undefined,
      action:   result || undefined,
    } as Partial<BatchLogEntry> & { source: string; message: string });
  });

  return { events, cursor: newCursor };
}

/** Azure Entra ID — Microsoft Graph sign-in logs */
export async function pollAzureEntra(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const tenantId = c.extraConfig?.azureTenantId ?? c.extraConfig?.azure_tenant_id ?? "";
  const cur = cursor(c);

  // Acquire token via client credentials
  const form = new URLSearchParams({
    grant_type:    "client_credentials",
    client_id:     c.clientId ?? "",
    client_secret: c.clientSecret ?? "",
    scope:         "https://graph.microsoft.com/.default",
  });
  const tokenRes = await fetch(
    `https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`,
    { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: form.toString(), redirect: "error", signal: AbortSignal.timeout(10000) }
  );
  checkApiResponse(tokenRes, 'Azure Entra auth');
  const tokenData = await tokenRes.json() as { access_token: string };

  // Fetch sign-in logs
  const filter = encodeURIComponent(`createdDateTime gt ${cur}`);
  const signInRes = await fetch(
    `https://graph.microsoft.com/v1.0/auditLogs/signIns?$filter=${filter}&$top=100&$orderby=createdDateTime`,
    { headers: { Authorization: `Bearer ${tokenData.access_token}` }, redirect: "error", signal: AbortSignal.timeout(15000) }
  );
  checkApiResponse(signInRes, 'Azure Entra signIns');
  const signInData = await signInRes.json() as { value?: Record<string, unknown>[] };
  const entries = signInData.value ?? [];
  if (entries.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  let newCursor = cur;
  const events: BatchLogEntry[] = entries.map((entry) => {
    const ts = (entry.createdDateTime as string) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, entry.createdDateTime);
    const status = (entry.status as Record<string, unknown> | undefined) ?? {};
    const success = status.errorCode === 0;
    return toNormalizedLog(c.tenantId, {
      source:   "azure_entra",
      timestamp: eventTimestamp(ts),
      category: "Authentication",
      level:    success ? "info" : "warn",
      message:  `Azure Entra sign-in ${success ? "success" : "failure"}: ${entry.userPrincipalName} → ${entry.appDisplayName}`,
      sourceIp: (entry.ipAddress as string | undefined) ?? undefined,
      user:     (entry.userPrincipalName as string | undefined) ?? undefined,
      application: (entry.appDisplayName as string | undefined) ?? undefined,
      action:   success ? "sign_in_success" : "sign_in_failure",
    } as Partial<BatchLogEntry> & { source: string; message: string });
  });

  return { events, cursor: newCursor };
}

/** GCP Cloud Audit Logs — via Cloud Logging API */
export async function pollGcpAudit(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const projectId  = c.extraConfig?.gcpProjectId ?? c.extraConfig?.gcp_project_id ?? "";
  const serviceKey = c.apiToken ?? "";
  const cur = cursor(c);

  // GCP uses service account JSON; apiToken holds the access token (pre-obtained or via Workload Identity)
  // For simplicity, apiToken is a Bearer token (user handles refresh externally or via metadata server)
  const filter = `timestamp >= "${cur}" logName:"cloudaudit.googleapis.com"`;
  const res = await fetch(
    `https://logging.googleapis.com/v2/entries:list`,
    {
      method:  "POST",
      headers: { Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" },
      body:    JSON.stringify({ resourceNames: [`projects/${projectId}`], filter, pageSize: 100, orderBy: "timestamp asc" }),
      redirect: "error",
      signal:  AbortSignal.timeout(15000),
    }
  );
  checkApiResponse(res, 'GCP Logging');
  const data = await res.json() as { entries?: Record<string, unknown>[] };
  const entries = data.entries ?? [];
  if (entries.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  let newCursor = cur;
  const events: BatchLogEntry[] = entries.map((entry) => {
    const ts = (entry.timestamp as string) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, entry.timestamp);
    const severity = ((entry.severity as string) ?? "INFO").toLowerCase();
    const level = severity === "error" || severity === "critical" || severity === "alert" || severity === "emergency" ? "error"
                : severity === "warning" ? "warn" : "info";
    const proto = (entry.protoPayload as Record<string, unknown> | undefined) ?? {};
    const msg = (proto.methodName as string | undefined) ?? (proto.status as string | undefined) ?? "GCP audit event";
    const authInfo = (proto.authenticationInfo as Record<string, unknown> | undefined) ?? {};
    return toNormalizedLog(c.tenantId, {
      source:   "gcp_audit",
      timestamp: eventTimestamp(ts),
      category: "Cloud",
      level,
      message:  `GCP ${entry.logName ?? "audit"}: ${msg}`,
      sourceIp: ((proto.requestMetadata as any)?.callerIp) ?? undefined,
      user:     (authInfo.principalEmail as string | undefined) ?? undefined,
      action:   (proto.methodName as string | undefined) ?? undefined,
    } as Partial<BatchLogEntry> & { source: string; message: string });
  });

  return { events, cursor: newCursor };
}

/** Palo Alto Cortex XDR — Alerts API */
export async function pollPaloAlto(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const baseUrl   = c.baseUrl ?? "https://api.xdr.us.paloaltonetworks.com";
  const apiKey    = c.apiToken ?? "";
  const apiKeyId  = c.clientId ?? "";
  const cur = cursor(c);
  const fromMs = new Date(cur).getTime();

  // Cortex XDR auth: HMAC-SHA256 of (api_key_id + nonce + timestamp)
  const nonce     = crypto.randomBytes(16).toString("hex");
  const timestamp = Date.now();
  const authStr   = `${apiKey}${nonce}${timestamp}`;
  const authHash  = crypto.createHash("sha256").update(authStr).digest("hex");

  const res = await fetch(`${baseUrl}/public_api/v1/alerts/get_alerts_multi_events`, {
    method:  "POST",
    headers: {
      "x-xdr-auth-id":   apiKeyId,
      "x-xdr-timestamp": String(timestamp),
      "x-xdr-nonce":     nonce,
      "x-xdr-hmac-sha256": authHash,
      "Content-Type":    "application/json",
    },
    body: JSON.stringify({
      request_data: {
        filters: [{ field: "creation_time", operator: "gte", value: fromMs }],
        search_from: 0,
        search_to: 100,
        sort: { field: "creation_time", keyword: "asc" },
      }
    }),
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  checkApiResponse(res, 'Palo Alto XDR');
  const data = await res.json() as { reply?: { alerts?: Record<string, unknown>[] } };
  const alerts = data?.reply?.alerts ?? [];
  if (alerts.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  let newCursor = cur;
  const events: BatchLogEntry[] = alerts.map((alert) => {
    const tsMs = Number(alert.creation_time ?? 0);
    const validIso = Number.isFinite(tsMs) && tsMs > 0 ? new Date(tsMs).toISOString() : undefined;
    const ts = validIso ?? new Date().toISOString();
    // Advance the cursor ONLY on a valid creation_time (via advanceWatermark),
    // NEVER on the now() fallback: a missing/zero/non-numeric creation_time made
    // `ts` = now and jumped the watermark to wall-clock, skipping the rest of the
    // backlog on the next poll (filter is creation_time gte cursor). Zero-loss:
    // re-fetch the window rather than skip. The stored event time may still fall back.
    newCursor = advanceWatermark(newCursor, validIso);
    const sev = (alert.severity as string | undefined) ?? "low";
    const level = sev === "high" || sev === "critical" ? "error" : sev === "medium" ? "warn" : "info";
    return toNormalizedLog(c.tenantId, {
      source:   "palo_alto_xdr",
      timestamp: eventTimestamp(ts),
      category: "Malware",
      level,
      message:  (alert.description as string | undefined) ?? `XDR alert: ${alert.alert_name ?? "unknown"}`,
      // Was `local_insert_job_id` — a Cortex internal ingestion job counter, not
      // an address. It corrupted sourceIp for every Palo Alto event (breaking
      // correlation, geo/IOC enrichment, IP rules). Use the host/endpoint IP
      // like the sibling pollers; host_ip may be a string or array. Fall back to
      // undefined (honest "no IP") rather than a non-address value.
      sourceIp: firstIpValue(alert.host_ip, alert.action_local_ip, alert.local_ip),
    } as Partial<BatchLogEntry> & { source: string; message: string });
  });

  return { events, cursor: newCursor };
}

/** Splunk — REST Search API (saved search or real-time search) */
export async function pollSplunk(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const baseUrl  = c.baseUrl ?? "https://localhost:8089";
  const token    = c.apiToken ?? "";
  // Force ASCENDING-by-_time order (`| sort 200 _time`) on EVERY search — the default
  // AND a user-supplied splunkSearch. A raw Splunk search returns newest-first, so at
  // the 200 page cap it kept the NEWEST 200 of the window; the watermark below
  // (max _time) then jumped to ~now and the next poll's earliest_time skipped every
  // older event beyond the cap — permanent silent loss whenever a window held >200
  // matches. Previously only the default literal carried the sort, so a custom
  // splunkSearch stayed lossy. Appending `| sort 200 _time` (standard SPL, idempotent
  // if the search already sorts) makes the cap return the OLDEST 200 so the watermark
  // = the 200th-oldest and the window drains over successive polls with no gap.
  const rawSearch = c.extraConfig?.splunkSearch ?? "search index=main earliest=-5m";
  const search   = `${rawSearch} | sort 200 _time`;
  const cur      = cursor(c);

  // Create a one-shot search job
  const jobRes = await fetch(`${baseUrl}/services/search/jobs`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      search,
      output_mode: "json",
      earliest_time: cur,
      latest_time: "now",
      exec_mode: "oneshot",
      count: "200",
    }).toString(),
    redirect: "error",
    signal: AbortSignal.timeout(20000),
  });
  checkApiResponse(jobRes, "Splunk search");
  const jobData = await jobRes.json() as { results?: Record<string, unknown>[] };
  const results = jobData.results ?? [];
  if (results.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events
  if (results.length >= 200) {
    // Page cap hit: the window held ≥200 matches. With the default ascending sort
    // this just drains over successive polls, but a newest-first custom splunkSearch
    // would silently skip the tail. Surface it so the loss is never invisible.
    log.warn(`Splunk poll for collector ${c.id} hit the 200-result page cap — ensure the search is ascending by _time or shorten the poll interval to avoid skipping events`);
  }

  let newCursor = cur;
  const events: BatchLogEntry[] = results.map((hit) => {
    const ts = (hit._time as string | undefined) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, hit._time);
    const rawLevel = String(hit.severity ?? hit.log_level ?? "info");
    // Case-insensitive + Splunk CIM vocabulary. Splunk's CIM `severity` field is
    // LOWERCASE (critical/high/medium/low/informational), while `log_level` may be
    // ERROR/WARN etc. The old exact-uppercase compare (== "ERROR"/"CRITICAL"/…)
    // matched none of the CIM values AND never mapped high/medium, so the ENTIRE CIM
    // vocabulary — including `critical`/`high` — collapsed to "info". EDR poller
    // levels are authoritative (no downstream normalizeLevel), so a critical Splunk
    // notable was persisted to the LOW-priority lane. Mirror the sibling Elastic
    // poller's case-insensitive test, extended to the CIM high/medium tiers.
    const level = /crit|high|error|fatal|emerg|alert/i.test(rawLevel) ? "error"
                : /warn|medium/i.test(rawLevel) ? "warn"
                : "info";
    return toNormalizedLog(c.tenantId, {
      source:    "splunk",
      category:  (hit.sourcetype as string | undefined) ?? "Security",
      level,
      message:   (hit._raw as string | undefined) ?? JSON.stringify(hit),
      sourceIp:  (hit.src_ip ?? hit.src) as string | undefined,
      timestamp: new Date(ts),
    });
  });
  return { events, cursor: newCursor };
}

/** VMware Carbon Black — Alerts API v6 */
export async function pollCarbonBlack(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const baseUrl  = c.baseUrl ?? "https://defense.conferdeploy.net";
  const token    = c.apiToken ?? "";
  const connectorId = c.clientId ?? "";
  const cur      = cursor(c);

  const res = await fetch(`${baseUrl}/appservices/v6/orgs/${connectorId}/alerts/_search`, {
    method: "POST",
    headers: {
      "X-Auth-Token":  `${token}/${connectorId}`,
      "Content-Type":  "application/json",
    },
    body: JSON.stringify({
      criteria:   { create_time: { start: cur } },
      rows:       200,
      sort:       [{ field: "create_time", order: "ASC" }],
    }),
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  checkApiResponse(res, "Carbon Black");
  const data = await res.json() as { results?: Record<string, unknown>[] };
  const alerts = data.results ?? [];
  if (alerts.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  let newCursor = cur;
  const events: BatchLogEntry[] = alerts.map((alert) => {
    const ts = (alert.create_time as string | undefined) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, alert.create_time);
    const sev = (alert.severity ?? 0) as number;
    const level = sev >= 8 ? "error" : sev >= 5 ? "warn" : "info";
    return toNormalizedLog(c.tenantId, {
      source:    "carbon_black",
      category:  "Endpoint",
      level,
      message:   (alert.reason as string | undefined) ?? `CB alert: ${alert.type ?? "unknown"}`,
      sourceIp:  (alert.device_external_ip ?? alert.device_internal_ip) as string | undefined,
      timestamp: new Date(ts),
    });
  });
  return { events, cursor: newCursor };
}

/** Elasticsearch — Search API */
export async function pollElastic(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const baseUrl = c.baseUrl ?? "https://localhost:9200";
  const token   = c.apiToken ?? "";
  const index   = c.extraConfig?.elasticIndex ?? "logs-*";
  const cur     = cursor(c);

  const res = await fetch(`${baseUrl}/${index}/_search`, {
    method: "POST",
    headers: {
      Authorization: `ApiKey ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      size: 200,
      sort: [{ "@timestamp": "asc" }],
      query: {
        bool: {
          filter: [{ range: { "@timestamp": { gt: cur } } }],
        },
      },
    }),
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  checkApiResponse(res, "Elasticsearch");
  const data = await res.json() as { hits?: { hits?: { _source: Record<string, unknown> }[] } };
  const hits = data.hits?.hits ?? [];
  if (hits.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  let newCursor = cur;
  const events: BatchLogEntry[] = hits.map(({ _source: src }) => {
    const ts = (src["@timestamp"] as string | undefined) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, src["@timestamp"]);
    const logObj   = src.log   as Record<string, unknown> | undefined;
    const eventObj = src.event as Record<string, unknown> | undefined;
    const srcObj   = src.source as Record<string, unknown> | undefined;
    const rawLevel = ((logObj?.level ?? src.severity ?? src.level ?? "info") as string);
    const level = /error|crit/i.test(rawLevel) ? "error" : /warn/i.test(rawLevel) ? "warn" : "info";
    return toNormalizedLog(c.tenantId, {
      source:    "elastic",
      category:  ((src["event.category"] ?? eventObj?.category ?? "Security") as string),
      level,
      message:   ((src.message ?? src["event.original"]) as string | undefined) ?? JSON.stringify(src),
      sourceIp:  ((src["source.ip"] ?? srcObj?.ip) as string | undefined),
      timestamp: new Date(ts),
    });
  });
  return { events, cursor: newCursor };
}

// ── SSRF guard (mirrors route-level isAllowedFetchUrl, applied again at poll time) ──

function isAllowedBaseUrl(raw: string | null | undefined): boolean {
  if (!raw) return true; // platforms that construct their own URLs (e.g. AWS)
  let url: URL;
  try { url = new URL(raw); } catch { return false; }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return false;
  const h = url.hostname.toLowerCase();
  const BLOCKED = [
    /^127\./, /^10\./, /^192\.168\./,
    /^172\.(1[6-9]|2\d|3[01])\./,
    /^169\.254\./,
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./,
    /^0\.0\.0\.0$/,
    /^::1$/, /^fc[0-9a-f]{2}:/i, /^fd[0-9a-f]{2}:/i, /^fe80:/i,
    /^localhost$/i,
    /^0x[0-9a-f]+$/i,
    /^\d{8,10}$/,
  ];
  return !BLOCKED.some(r => r.test(h));
}

// ── Platform dispatcher ────────────────────────────────────────────────────────

export async function runCollectorPoll(
  c: EdrCollector
): Promise<{ eventsIngested: number; cursor: string | null }> {
  // Re-validate baseUrl at poll time — the route-level check only fires on create/update.
  // A DB-side modification or TOCTOU window could otherwise slip a private-range URL through.
  // Use the DNS-RESOLVING guard (not just the literal-hostname check): a public
  // hostname an attacker controls that RESOLVES to 169.254.169.254 / an RFC1918
  // host passed the old regex-only check, letting a poller read cloud IAM metadata
  // into security_logs. isPublicFetchUrlSafe resolves the host and re-checks every
  // returned IP; it honors EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS for on-prem
  // Splunk/Elastic. (Null baseUrl = pollers that build fixed vendor URLs.)
  if (c.baseUrl && !(await isPublicFetchUrlSafe(c.baseUrl))) {
    throw new Error(`Collector ${c.id} baseUrl rejected by SSRF guard (resolves to a private/reserved address)`);
  }

  // `postIngest` is a poller's deferred side effect on the SOURCE (a mailbox
  // poller marking messages read or moving them). It runs only after the batch
  // writer accepted every event — a moved message is gone from the cursor
  // window, so moving it before it is safely queued would turn a backpressure
  // shed into permanent loss.
  let result: { events: BatchLogEntry[]; cursor: string; postIngest?: () => Promise<void> };

  switch (c.platform) {
    case "m365_mailbox":
    case "gmail_mailbox":  result = await pollMailbox(c);        break;
    case "crowdstrike":    result = await pollCrowdstrike(c);    break;
    case "sentinelone":    result = await pollSentinelOne(c);    break;
    case "ms_defender":    result = await pollMsDefender(c);     break;
    case "aws_securityhub":result = await pollAwsSecurityHub(c); break;
    case "okta":           result = await pollOkta(c);           break;
    case "github_audit":   result = await pollGithubAudit(c);    break;
    case "cloudflare":     result = await pollCloudflare(c);     break;
    case "duo":            result = await pollDuo(c);            break;
    case "azure_entra":    result = await pollAzureEntra(c);     break;
    case "gcp_audit":      result = await pollGcpAudit(c);       break;
    case "palo_alto":      result = await pollPaloAlto(c);       break;
    case "splunk":         result = await pollSplunk(c);         break;
    case "carbon_black":   result = await pollCarbonBlack(c);    break;
    case "elastic":        result = await pollElastic(c);        break;
    case "cisco_umbrella": result = await pollCiscoUmbrella(c);  break;
    case "m365_audit":     result = await pollM365Audit(c);      break;
    case "ms_sentinel":    result = await pollMsSentinel(c);     break;
    default: {
      const _exhaustive: never = c.platform;
      throw new Error(`Unknown EDR platform: ${String(_exhaustive)}`);
    }
  }

  const { accepted, dropped } = batchLogWriter.enqueueMany(result.events);

  // Zero-loss cursor gate (same as cloudApiPoller): if ingest backpressure shed
  // any event in this page, DO NOT advance the cursor past it — hold the current
  // cursor and re-fetch the window next cycle. These are timestamp/ID watermark
  // cursors with no downstream dedup for EDR pages, so advancing over a shed
  // event is permanent silent loss. Re-fetching may re-deliver boundary events —
  // always preferable to losing a real security log.
  if (dropped > 0) {
    log.warn(
      `EDR collector "${c.platform}" (${c.id}): ${dropped}/${result.events.length} events shed by ingest backpressure — holding cursor to re-fetch next cycle (no data loss)`,
    );
  }
  const nextCursor = nextPollCursor(dropped, result.cursor, c.lastEventCursor);

  if (dropped === 0 && result.postIngest) {
    try {
      await result.postIngest();
    } catch (err: any) {
      // The events are queued and the cursor advances regardless; the source-side
      // tidy-up is best effort and is retried on the messages the next poll sees.
      log.warn(`EDR collector "${c.platform}" (${c.id}): post-ingest action failed: ${err?.message ?? String(err)}`);
    }
  }

  await updateCursorAndStats(c.id, {
    lastPolledAt:     new Date(),
    lastEventCursor:  nextCursor,
    eventsCollected:  accepted,
    lastError:        null,
  });

  return { eventsIngested: accepted, cursor: nextCursor };
}

/**
 * Test authentication connectivity for a collector — returns latency in ms.
 * For the mailbox platforms the test goes one step further than "the token
 * endpoint answered": it fetches ONE message, parses it, and returns the event
 * that would be stored as `sample` — without storing, marking or moving it.
 */
export async function testCollectorConnectivity(
  c: EdrCollector
): Promise<{ success: boolean; platform: EdrPlatform; message: string; latencyMs: number; sample?: unknown }> {
  const t0 = Date.now();
  try {
    // Run a minimal check per platform — enough to validate credentials
    switch (c.platform) {
      case "m365_mailbox":
      case "gmail_mailbox": {
        const preview = await previewMailbox(c);
        return {
          success:   true,
          platform:  c.platform,
          message:   preview.message,
          latencyMs: Date.now() - t0,
          sample:    preview.event ? { event: preview.event, summary: preview.summary } : null,
        };
      }
      case "crowdstrike": {
        const form = new URLSearchParams({
          client_id:     c.clientId ?? "",
          client_secret: c.clientSecret ?? "",
        });
        const res = await fetch(`${c.baseUrl ?? "https://api.crowdstrike.com"}/oauth2/token`, {
          method:  "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body:    form.toString(),
          redirect: "error",
          signal:  AbortSignal.timeout(10000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "sentinelone": {
        const res = await fetch(`${c.baseUrl ?? "https://usea1.sentinelone.net"}/api/v2.1/system/status`, {
          headers: { Authorization: `ApiToken ${c.apiToken ?? ""}` },
          redirect: "error",
          signal:  AbortSignal.timeout(10000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "ms_defender": {
        const form = new URLSearchParams({
          grant_type:    "client_credentials",
          client_id:     c.clientId ?? "",
          client_secret: c.clientSecret ?? "",
          scope:         "https://api.securitycenter.microsoft.com/.default",
        });
        const res = await fetch(
          `https://login.microsoftonline.com/${c.extraConfig?.azureTenantId ?? c.extraConfig?.azure_tenant_id ?? ""}/oauth2/v2.0/token`,
          {
            method:  "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body:    form.toString(),
            redirect: "error",
            signal:  AbortSignal.timeout(10000),
          }
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "aws_securityhub": {
        // Test with a minimal findings request
        const region    = c.extraConfig?.awsRegion ?? c.extraConfig?.aws_region ?? "us-east-1";
        const host      = `securityhub.${region}.amazonaws.com`;
        const path      = "/findings";
        const body      = JSON.stringify({ MaxResults: 1 });
        const sigHeaders = signAwsRequest({
          method: "POST", host, path, body, service: "securityhub", region,
          accessKeyId:     c.extraConfig?.awsAccessKeyId ?? c.extraConfig?.aws_access_key_id ?? "",
          secretAccessKey: c.extraConfig?.awsSecretAccessKey ?? c.extraConfig?.aws_secret_access_key ?? "",
        });
        const res = await fetch(`https://${host}${path}`, {
          method: "POST", headers: sigHeaders, body, redirect: "error", signal: AbortSignal.timeout(10000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "okta": {
        const res = await fetch(`${c.baseUrl ?? "https://your-domain.okta.com"}/api/v1/users/me`, {
          headers: { Authorization: `SSWS ${c.apiToken ?? ""}` },
          redirect: "error",
          signal:  AbortSignal.timeout(10000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "github_audit": {
        // Read the UI key (githubOrg) first, matching the poller; the test previously
        // read only the legacy `org`, so a UI-configured collector tested against an
        // empty org → 404 → "Test failed" even though scheduled polling worked.
        const org = c.extraConfig?.githubOrg ?? c.extraConfig?.org ?? "";
        const res = await fetch(
          `${c.baseUrl ?? "https://api.github.com"}/orgs/${encodeURIComponent(org)}`,
          {
            headers: {
              Authorization: `Bearer ${c.apiToken ?? ""}`,
              Accept:        "application/vnd.github+json",
            },
            redirect: "error",
            signal: AbortSignal.timeout(10000),
          }
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "cloudflare": {
        // Read the UI key (zoneId) first, matching the poller (legacy: zone_id).
        const zoneId = c.extraConfig?.zoneId ?? c.extraConfig?.zone_id ?? "";
        const res = await fetch(
          `https://api.cloudflare.com/client/v4/zones/${encodeURIComponent(zoneId)}`,
          {
            headers: { Authorization: `Bearer ${c.apiToken ?? ""}` },
            redirect: "error",
            signal:  AbortSignal.timeout(10000),
          }
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "duo": {
        const host = c.baseUrl ?? "";
        const ikey = c.clientId ?? "";
        const skey = c.clientSecret ?? "";
        const date = new Date().toUTCString();
        const path = "/admin/v1/info/summary";
        const canon = [date, "GET", host.replace(/^https?:\/\//, ""), path, ""].join("\n");
        const sig = crypto.createHmac("sha1", skey).update(canon).digest("hex");
        const authHeader = `Basic ${Buffer.from(`${ikey}:${sig}`).toString("base64")}`;
        const res = await fetch(`${host}${path}`, {
          headers: { Authorization: authHeader, Date: date },
          redirect: "error",
          signal:  AbortSignal.timeout(10000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "azure_entra": {
        const tenantId = c.extraConfig?.azureTenantId ?? c.extraConfig?.azure_tenant_id ?? "";
        const form = new URLSearchParams({
          grant_type: "client_credentials",
          client_id: c.clientId ?? "",
          client_secret: c.clientSecret ?? "",
          scope: "https://graph.microsoft.com/.default",
        });
        const res = await fetch(`https://login.microsoftonline.com/${tenantId}/oauth2/v2.0/token`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: form.toString(),
          redirect: "error",
          signal: AbortSignal.timeout(10000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "gcp_audit": {
        const projectId = c.extraConfig?.gcpProjectId ?? c.extraConfig?.gcp_project_id ?? "";
        const res = await fetch(
          `https://logging.googleapis.com/v2/projects/${encodeURIComponent(projectId)}/logs?pageSize=1`,
          {
            headers: { Authorization: `Bearer ${c.apiToken ?? ""}` },
            redirect: "error",
            signal:  AbortSignal.timeout(10000),
          }
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "palo_alto": {
        const baseUrl = c.baseUrl ?? "https://api.xdr.us.paloaltonetworks.com";
        const apiKey = c.apiToken ?? "";
        const apiKeyId = c.clientId ?? "";
        const nonce = crypto.randomBytes(16).toString("hex");
        const timestamp = Date.now();
        const authHash = crypto.createHash("sha256").update(`${apiKey}${nonce}${timestamp}`).digest("hex");
        const res = await fetch(`${baseUrl}/public_api/v1/alerts/get_alerts_multi_events`, {
          method: "POST",
          headers: {
            "x-xdr-auth-id": apiKeyId, "x-xdr-timestamp": String(timestamp),
            "x-xdr-nonce": nonce, "x-xdr-hmac-sha256": authHash,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ request_data: { filters: [], search_from: 0, search_to: 1 } }),
          redirect: "error",
          signal: AbortSignal.timeout(10000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "splunk": {
        const res = await fetch(
          `${c.baseUrl ?? "https://localhost:8089"}/services/server/info?output_mode=json`,
          {
            headers: { Authorization: `Bearer ${c.apiToken ?? ""}` },
            redirect: "error",
            signal: AbortSignal.timeout(10000),
          }
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "carbon_black": {
        const res = await fetch(
          `${c.baseUrl ?? "https://defense.conferdeploy.net"}/appservices/v6/orgs/${c.clientId ?? ""}/alerts/_search`,
          {
            method: "POST",
            headers: {
              "X-Auth-Token": `${c.apiToken ?? ""}/${c.clientId ?? ""}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ rows: 0 }),
            redirect: "error",
            signal: AbortSignal.timeout(10000),
          }
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "elastic": {
        const res = await fetch(`${c.baseUrl ?? "https://localhost:9200"}/_cluster/health`, {
          headers: { Authorization: `ApiKey ${c.apiToken ?? ""}` },
          redirect: "error",
          signal: AbortSignal.timeout(10000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "cisco_umbrella": {
        // Validate OAuth2 client creds against Umbrella's token endpoint.
        const basic = Buffer.from(`${c.clientId ?? ""}:${c.clientSecret ?? ""}`).toString("base64");
        const res = await fetch("https://api.umbrella.com/auth/v2/token", {
          method:  "POST",
          headers: { Authorization: `Basic ${basic}`, "Content-Type": "application/x-www-form-urlencoded" },
          body:    "grant_type=client_credentials",
          redirect: "error",
          signal:  AbortSignal.timeout(10000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "m365_audit": {
        // Validate Azure App Reg client creds — same flow as ms_defender but
        // with the Office Management Activity audience.
        const form = new URLSearchParams({
          grant_type:    "client_credentials",
          client_id:     c.clientId ?? "",
          client_secret: c.clientSecret ?? "",
          scope:         "https://manage.office.com/.default",
        });
        const res = await fetch(
          `https://login.microsoftonline.com/${c.extraConfig?.azureTenantId ?? c.extraConfig?.azure_tenant_id ?? ""}/oauth2/v2.0/token`,
          { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: form.toString(), redirect: "error", signal: AbortSignal.timeout(10000) },
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      case "ms_sentinel": {
        const form = new URLSearchParams({
          grant_type:    "client_credentials",
          client_id:     c.clientId ?? "",
          client_secret: c.clientSecret ?? "",
          scope:         "https://management.azure.com/.default",
        });
        const res = await fetch(
          `https://login.microsoftonline.com/${c.extraConfig?.azureTenantId ?? c.extraConfig?.azure_tenant_id ?? ""}/oauth2/v2.0/token`,
          { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: form.toString(), redirect: "error", signal: AbortSignal.timeout(10000) },
        );
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        break;
      }
      default: {
        const _ex: never = c.platform;
        throw new Error(`Unknown platform: ${String(_ex)}`);
      }
    }
    return {
      success:   true,
      platform:  c.platform,
      message:   "Connection successful",
      latencyMs: Date.now() - t0,
    };
  } catch (err: any) {
    return {
      success:   false,
      platform:  c.platform,
      message:   err instanceof Error ? err.message : String(err),
      latencyMs: Date.now() - t0,
    };
  }
}

// ── Scheduler ─────────────────────────────────────────────────────────────────

/** Map of collector id → setInterval handle */
const _timers = new Map<string, NodeJS.Timeout>();
/** Consecutive failure count per collector for exponential backoff */
const _failureCounts = new Map<string, number>();
/** Collector ids with a poll currently in flight in THIS process (overlap guard) */
const _inFlight = new Set<string>();
let _running = false;

function scheduleCollector(c: EdrCollector): void {
  if (_timers.has(c.id)) return; // already scheduled

  const baseIntervalMs = Math.max(60_000, (c.pollInterval ?? 120) * 1000);
  const MAX_BACKOFF_MS = 30 * 60_000; // 30 minutes cap

  const runOnce = async () => {
    try {
      const fresh = await loadCollectorById(c.id);
      if (!fresh || !fresh.enabled) {
        unscheduleCollector(c.id);
        return;
      }
      // In-process overlap guard: a poll slower than its interval must not start
      // a second concurrent run that reads the same cursor window.
      if (_inFlight.has(c.id)) {
        log.debug(`[EDR] Skip ${fresh.platform}/${fresh.name} — previous poll still running`);
        return;
      }
      // Cross-node claim: on a multi-node cluster sharing one Postgres, every
      // node schedules the same collector on its own timer; without an atomic
      // claim each node polls the same cursor window and enqueues the SAME
      // events (duplicate security_logs rows + double-counted events_collected).
      // Flip last_polled_at only while the collector is still due, so exactly one
      // node wins per window (mirrors cloudApiPoller). last_polled_at is anchored
      // here at poll START and NOT re-stamped at the end (see updateCursorAndStats),
      // so the fixed-interval timer keeps its cadence instead of halving. Manual
      // /poll bypasses this by design.
      const intervalSec = Math.max(60, fresh.pollInterval ?? 120);
      const claimed = await db.execute(sql`
        UPDATE edr_collectors SET last_polled_at = NOW()
        WHERE id = ${c.id}
          AND (last_polled_at IS NULL OR last_polled_at + (${intervalSec} * interval '1 second') <= NOW())
        RETURNING id
      `);
      const claimedRows = Array.isArray(claimed) ? claimed : ((claimed as any).rows ?? []);
      if (claimedRows.length === 0) {
        log.debug(`[EDR] Skip ${fresh.platform}/${fresh.name} — claimed by another node/run`);
        return;
      }
      _inFlight.add(c.id);
      try {
        await runCollectorPoll(fresh);
      } finally {
        _inFlight.delete(c.id);
      }
      _failureCounts.delete(c.id); // Reset backoff on success
      log.info(`[EDR] Polled ${fresh.platform}/${fresh.name}`, { tenantId: fresh.tenantId });
    } catch (err: any) {
      const rawMsg = err instanceof Error ? err.message : String(err);
      const msg = rawMsg.replace(/([Bb]earer|[Tt]oken|[Aa]uth(?:orization)?)\s+\S+/g, '$1 [REDACTED]')
        .replace(/([Aa]pi[_-]?[Kk]ey|[Ss]ecret|[Pp]assword|[Cc]lient[_-]?[Ss]ecret)\s*[:=]\s*\S+/g, '$1=[REDACTED]');
      updateLastError(c.id, msg).catch((dbErr: any) => {
        log.warn(`[EDR] Failed to persist last_error for ${c.id}: ${dbErr?.message ?? String(dbErr)}`);
      });

      // For rate-limit errors, use the API's Retry-After value; don't increment failure count
      let backoffMs: number;
      if (err instanceof RateLimitError) {
        backoffMs = Math.min(err.retryAfterMs, MAX_BACKOFF_MS);
        log.warn(`[EDR] Rate limited ${c.platform}/${c.name} — pausing ${Math.round(backoffMs / 1000)}s: ${msg}`);
      } else {
        const failures = (_failureCounts.get(c.id) ?? 0) + 1;
        _failureCounts.set(c.id, failures);
        log.warn(`[EDR] Poll error ${c.platform}/${c.name} (attempt ${failures}): ${msg}`);
        backoffMs = Math.min(baseIntervalMs * Math.pow(2, failures - 1), MAX_BACKOFF_MS);
      }
      unscheduleCollector(c.id);
      const retryTimer = setTimeout(() => {
        _timers.delete(c.id);
        if (_running) scheduleCollector(c); // Only reconnect if service still running
      }, backoffMs);
      if (retryTimer.unref) retryTimer.unref();
      _timers.set(c.id, retryTimer as any);
      return;
    }
  };

  const timer = setInterval(runOnce, baseIntervalMs);
  if (timer.unref) timer.unref();
  _timers.set(c.id, timer);
}

function unscheduleCollector(id: string): void {
  const t = _timers.get(id);
  if (t) { clearInterval(t); _timers.delete(id); }
}

export function startEdrCollectors(): void {
  if (_running) return;
  _running = true;

  ensureSchema().then(async () => {
    try {
      const collectors = await loadEnabledCollectors();
      for (const c of collectors) scheduleCollector(c);
      log.info(`[EDR] Started ${collectors.length} collector(s)`);
    } catch (err: any) {
      log.warn(`[EDR] Failed to load collectors on startup: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  }).catch((err: any) => {
    log.warn(`[EDR] Schema setup failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  });
}

export function stopEdrCollectors(): void {
  _running = false;
  for (const id of Array.from(_timers.keys())) unscheduleCollector(id);
  log.info("[EDR] All collectors stopped");
}

// ── Restored collectors (Cisco Umbrella, M365 audit, MS Sentinel) ──
export async function pollCiscoUmbrella(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const orgId = c.extraConfig?.umbrella_org_id ?? "";
  if (!orgId) throw new Error("Cisco Umbrella requires umbrella_org_id in extraConfig");
  const cur = cursor(c);
  const fromMs = new Date(cur).getTime();
  const toMs = Date.now();

  // 1. OAuth2 token — Umbrella uses Basic-auth-header + grant_type=client_credentials
  const basic = Buffer.from(`${c.clientId ?? ""}:${c.clientSecret ?? ""}`).toString("base64");
  const tokenRes = await fetch("https://api.umbrella.com/auth/v2/token", {
    method: "POST",
    headers: {
      Authorization:  `Basic ${basic}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body:   "grant_type=client_credentials",
    redirect: "error",
    signal: AbortSignal.timeout(10000),
  });
  checkApiResponse(tokenRes, "Cisco Umbrella auth");
  const tokenData = await tokenRes.json() as { access_token: string };

  // 2. Activity query — millisecond epoch range
  const url = `https://reports.api.umbrella.com/v2/organizations/${encodeURIComponent(orgId)}/activity`
            + `?from=${fromMs}&to=${toMs}&limit=1000`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${tokenData.access_token}` },
    redirect: "error",
    signal:  AbortSignal.timeout(15000),
  });
  checkApiResponse(res, "Cisco Umbrella activity");
  const data = await res.json() as { data?: Record<string, unknown>[] };
  const items = data.data ?? [];
  if (items.length === 0) return { events: [], cursor: cursor(c) }; // keep watermark; toMs is now(), advancing drops late events
  if (items.length >= 1000) {
    // Page cap hit. The Umbrella Reporting v2 /activity endpoint returns records
    // NEWEST-first and offers no ascending sort, so the watermark below (max ts)
    // jumps to ~now and the ~older events beyond this 1000-cap page are skipped on
    // the next poll — silent loss on high-volume DNS. The correct fix is to page
    // through the window via offset before advancing (tracked as backlog); until
    // then, surface it so the loss is never invisible.
    log.warn(`Cisco Umbrella poll for collector ${c.id} hit the 1000-record page cap — window overflowed; older events in this window may be skipped. Shorten the poll interval (offset pagination pending).`);
  }

  let newCursorMs = fromMs;
  const events: BatchLogEntry[] = items.map((act: Record<string, unknown>) => {
    const tsRaw = act.timestamp as number | string | undefined;
    const parsedMs = typeof tsRaw === "number" ? tsRaw
                   : typeof tsRaw === "string" ? new Date(tsRaw).getTime()
                   : NaN;
    const validMs = Number.isFinite(parsedMs) && parsedMs > 0;
    // Advance the watermark ONLY on a valid event timestamp. A missing/invalid
    // timestamp previously fell back to toMs (now()) and became the page max, so a
    // single malformed activity record leapt the watermark to wall-clock and skipped
    // every real event between the old cursor and now on the next poll (from=cursor).
    // Zero-loss: re-fetch the window rather than skip. The stored event time may
    // still fall back to now() (toMs) — only the cursor is protected.
    if (validMs && (parsedMs as number) > newCursorMs) newCursorMs = parsedMs as number;
    const tsMs = validMs ? (parsedMs as number) : toMs;
    const verdict = String(act.verdict ?? act.action ?? "").toLowerCase();
    const level = verdict === "blocked" || verdict === "block" ? "warn"
                : verdict === "allowed" || verdict === "allow" ? "info"
                : "info";
    const identities = Array.isArray(act.identities) ? act.identities : [];
    const internalIp = (act.internalip as string | undefined) ?? (act.deviceIp as string | undefined);
    const domain = (act.domain as string | undefined) ?? (act.url as string | undefined);
    return toNormalizedLog(c.tenantId, {
      source:        "cisco_umbrella",
      category:      "DNS",
      level,
      message:       `${verdict || "dns"}: ${domain || "(no domain)"}`,
      sourceIp:      internalIp,
      action:        verdict || undefined,
      protocol:      "dns",
      timestamp:     new Date(tsMs),
      user:          (identities[0] as Record<string, unknown> | undefined)?.label as string | undefined,
    });
  });
  return { events, cursor: new Date(newCursorMs).toISOString() };
}

export async function pollM365Audit(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const azureTenantId = c.extraConfig?.azureTenantId ?? c.extraConfig?.azure_tenant_id ?? "";
  if (!azureTenantId) throw new Error("M365 Audit requires azure_tenant_id in extraConfig");
  const contentType = c.extraConfig?.m365_content_type ?? "Audit.General";
  const cur = cursor(c);

  // OAuth2 token
  const tokenForm = new URLSearchParams({
    grant_type:    "client_credentials",
    client_id:     c.clientId ?? "",
    client_secret: c.clientSecret ?? "",
    scope:         "https://manage.office.com/.default",
  });
  const tokenRes = await fetch(
    `https://login.microsoftonline.com/${encodeURIComponent(azureTenantId)}/oauth2/v2.0/token`,
    {
      method:  "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body:    tokenForm.toString(),
      redirect: "error",
      signal:  AbortSignal.timeout(10000),
    },
  );
  checkApiResponse(tokenRes, "M365 Audit auth");
  const tokenData = await tokenRes.json() as { access_token: string };
  const accessToken = tokenData.access_token;
  const authHeader  = { Authorization: `Bearer ${accessToken}` };

  // Subscriptions endpoint is per-tenant per-contentType. Operators are
  // expected to /start the subscription out-of-band (one-time setup), but
  // we attempt it idempotently here — the API returns 200 if already
  // started, 400 with "AF20024" if not. Either is fine for the next step.
  const startUrl = `https://manage.office.com/api/v1.0/${encodeURIComponent(azureTenantId)}/activity/feed/subscriptions/start?contentType=${encodeURIComponent(contentType)}`;
  try {
    await fetch(startUrl, { method: "POST", headers: authHeader, redirect: "error", signal: AbortSignal.timeout(10000) });
  } catch { /* idempotent best-effort */ }

  // List available content references since the cursor
  const since = encodeURIComponent(cur);
  const listUrl = `https://manage.office.com/api/v1.0/${encodeURIComponent(azureTenantId)}/activity/feed/subscriptions/content?contentType=${encodeURIComponent(contentType)}&startTime=${since}`;
  const listRes = await fetch(listUrl, { headers: authHeader, redirect: "error", signal: AbortSignal.timeout(15000) });
  checkApiResponse(listRes, "M365 Audit content list");
  const blobs = await listRes.json() as Array<{ contentUri: string; contentCreated: string; contentId: string }>;
  if (!Array.isArray(blobs) || blobs.length === 0) {
    return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events
  }

  // Fetch each content blob — each blob is an array of audit events.
  // Process in chronological order (contentCreated is ISO-UTC, so lexicographic
  // == chronological) and cap at 50 blobs/poll to keep the cycle bounded.
  // Advance the watermark only across the CONTIGUOUS prefix of fully-processed
  // blobs: the previous code bumped newCursor to any successful blob's
  // contentCreated, so if an earlier blob's fetch failed but a LATER one
  // succeeded, the watermark leapt past the failed blob and its audit events
  // were never re-fetched — silent, permanent loss of M365 audit evidence.
  // Stopping at the first gap re-lists the failed blob next poll (no loss); the
  // cursor never covers a blob we skipped, so no duplicates either.
  const ordered = blobs.slice().sort((a, b) =>
    a.contentCreated < b.contentCreated ? -1 : a.contentCreated > b.contentCreated ? 1 : 0
  ).slice(0, 50);
  let newCursor = cur;
  const events: BatchLogEntry[] = [];
  for (const blob of ordered) {
    let processed = false;
    try {
      const bRes = await fetch(blob.contentUri, { headers: authHeader, redirect: "error", signal: AbortSignal.timeout(15000) });
      if (!bRes.ok) break; // gap — stop; retried next poll from the un-advanced watermark
      const auditEvents = await bRes.json() as Record<string, unknown>[];
      if (!Array.isArray(auditEvents)) break;
      for (const ev of auditEvents) {
        const created = (ev.CreationTime as string | undefined) ?? blob.contentCreated;
        const op = (ev.Operation as string | undefined) ?? "";
        const wl = (ev.Workload as string | undefined) ?? "M365";
        const user = (ev.UserId as string | undefined) ?? (ev.UserKey as string | undefined);
        const ip = (ev.ClientIP as string | undefined) ?? (ev.ClientIPAddress as string | undefined);
        const result = (ev.ResultStatus as string | undefined) ?? "";
        const level = /fail|denied|error/i.test(result) ? "warn" : "info";
        events.push(toNormalizedLog(c.tenantId, {
          source:    `m365_${wl.toLowerCase()}`,
          category:  wl,
          level,
          message:   `${op || "M365 audit"} on ${wl}${result ? ` — ${result}` : ""}`,
          sourceIp:  ip,
          user,
          action:    op || undefined,
          timestamp: new Date(created),
        }));
      }
      processed = true;
    } catch { /* fetch/parse failed — treat as a gap below */ }
    if (!processed) break; // stop at the first gap so the watermark can't skip it
    if (blob.contentCreated > newCursor) newCursor = blob.contentCreated;
  }
  return { events, cursor: newCursor };
}

export async function pollMsSentinel(c: EdrCollector): Promise<{ events: BatchLogEntry[]; cursor: string }> {
  const azureTenantId  = c.extraConfig?.azureTenantId ?? c.extraConfig?.azure_tenant_id ?? "";
  const subscriptionId = c.extraConfig?.azure_subscription_id ?? "";
  const resourceGroup  = c.extraConfig?.azure_resource_group ?? "";
  const workspaceName  = c.extraConfig?.sentinel_workspace_name ?? "";
  if (!azureTenantId || !subscriptionId || !resourceGroup || !workspaceName) {
    throw new Error("MS Sentinel requires azure_tenant_id, azure_subscription_id, azure_resource_group, sentinel_workspace_name in extraConfig");
  }
  const cur = cursor(c);

  // OAuth2 token
  const tokenForm = new URLSearchParams({
    grant_type:    "client_credentials",
    client_id:     c.clientId ?? "",
    client_secret: c.clientSecret ?? "",
    scope:         "https://management.azure.com/.default",
  });
  const tokenRes = await fetch(
    `https://login.microsoftonline.com/${encodeURIComponent(azureTenantId)}/oauth2/v2.0/token`,
    {
      method:  "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body:    tokenForm.toString(),
      redirect: "error",
      signal:  AbortSignal.timeout(10000),
    },
  );
  checkApiResponse(tokenRes, "MS Sentinel auth");
  const tokenData = await tokenRes.json() as { access_token: string };
  const accessToken = tokenData.access_token;

  // ARM REST: incidents list, filtered by createdTimeUtc > cursor.
  // $filter uses OData; createdTimeUtc gt 'ISO'
  const filter = encodeURIComponent(`properties/createdTimeUtc gt ${cur}`);
  const url = `https://management.azure.com/subscriptions/${encodeURIComponent(subscriptionId)}`
            + `/resourceGroups/${encodeURIComponent(resourceGroup)}`
            + `/providers/Microsoft.OperationalInsights/workspaces/${encodeURIComponent(workspaceName)}`
            + `/providers/Microsoft.SecurityInsights/incidents`
            + `?api-version=2023-02-01&$filter=${filter}&$top=100&$orderby=properties/createdTimeUtc asc`;

  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
    redirect: "error",
    signal:  AbortSignal.timeout(15000),
  });
  checkApiResponse(res, "MS Sentinel incidents");
  const data = await res.json() as { value?: Array<{ id: string; properties: Record<string, unknown> }> };
  const incidents = data.value ?? [];
  if (incidents.length === 0) return { events: [], cursor: cursor(c) }; // keep the watermark; advancing to now() drops late-arriving events

  let newCursor = cur;
  const events: BatchLogEntry[] = incidents.map(incident => {
    const props = incident.properties || {};
    const created = (props.createdTimeUtc as string | undefined) ?? new Date().toISOString();
    newCursor = advanceWatermark(newCursor, props.createdTimeUtc);
    const severity = String(props.severity ?? "Medium");
    const level = severity === "High" || severity === "Critical" ? "error"
                : severity === "Medium" ? "warn"
                : "info";
    const status  = (props.status as string | undefined) ?? "";
    const title   = (props.title  as string | undefined) ?? "Sentinel incident";
    const owner   = (props.owner  as Record<string, unknown> | undefined);
    return toNormalizedLog(c.tenantId, {
      source:    "ms_sentinel",
      category:  "SIEM",
      level,
      message:   `[${severity}] ${title}${status ? ` (${status})` : ""}`,
      action:    status || undefined,
      user:      (owner?.email as string | undefined) ?? (owner?.userPrincipalName as string | undefined),
      timestamp: new Date(created),
    });
  });
  return { events, cursor: newCursor };
}
