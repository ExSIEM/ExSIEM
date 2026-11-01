/**
 * AWS CloudTrail — native ingestion (S3 object delivery + CloudWatch Logs)
 *
 * CloudTrail is the AWS control-plane audit log: every API call made by every
 * principal in the account, including the ones an attacker makes. The platform
 * previously shipped only an AWS Security Hub poller, which reads *findings* —
 * a completely different, heavily-filtered, second-order data set. Without
 * CloudTrail there is no record of `CreateAccessKey`, `AttachUserPolicy`,
 * `PutBucketPolicy`, `AuthorizeSecurityGroupIngress` or — most damningly —
 * `StopLogging` / `DeleteTrail` (ATT&CK T1562.008, Impair Defenses: Disable or
 * Modify Cloud Logs), which is the first thing a competent cloud intruder does.
 *
 * Both real delivery modes are implemented, because AWS offers both and shops
 * are split roughly down the middle:
 *
 *   Mode A — S3 (`mode = 's3'`), the default CloudTrail delivery target:
 *     s3://<bucket>/<prefix>/AWSLogs/[<orgId>/]<account>/CloudTrail/<region>/<YYYY>/<MM>/<DD>/*.json.gz
 *     Listed with ListObjectsV2 narrowed to a DATE prefix (never the whole
 *     bucket), watermarked per (day, prefix) with `start-after`, fetched, gunzipped
 *     and split into {"Records":[…]}.
 *
 *   Mode B — CloudWatch Logs (`mode = 'cloudwatch'`), for trails wired to a log
 *     group: FilterLogEvents against logs.<region>.amazonaws.com with a
 *     startTime watermark + nextToken continuation.
 *
 * Design notes that matter operationally:
 *  - SigV4 is implemented here, self-contained (node:crypto only). It mirrors the
 *    canonical-request / string-to-sign / signing-key derivation in
 *    server/edrCollectors.ts but adds the three things S3 needs and that signer
 *    lacks: a canonical QUERY STRING, per-segment path encoding, and the
 *    mandatory x-amz-content-sha256 header. It also signs x-amz-security-token so
 *    STS AssumeRole (cross-account trail buckets) works.
 *  - Every outbound request goes through guardedFetch (server/lib/ssrfGuard.ts),
 *    which pins the SSRF-validated IP onto the socket and never follows redirects.
 *    bucket / region / logGroup are TENANT-supplied and land in a hostname, so they
 *    are validated against strict charsets BEFORE they are ever concatenated
 *    into a URL.
 *  - Every download is byte-capped, gunzip is output-capped (zip-bomb guard), and
 *    each poll is capped in objects and events. A malformed or undecompressable
 *    object is logged, counted and SKIPPED — never fatal to the poll.
 *  - Cursor advance is zero-loss gated on ingest backpressure (nextPollCursor):
 *    if a single event was shed we hold the whole cursor and re-read next cycle.
 *
 * #StumpIndustriesLLC;)
 */

import crypto from "crypto";
import { partialForPatch } from "@shared/schema";
import { isIP } from "net";
import { gunzipSync } from "zlib";
import { Router, type Request, type Response, type Express } from "express";
import { z } from "zod";
import { sql } from "drizzle-orm";

import { db, pool } from "./db";
import { createChildLogger } from "./logger";
import { encryptField, decryptField, isEncrypted, enforceTenantIsolation, apiLimiter } from "./security";
import { isAuthenticated } from "./auth";
import { requireAdmin } from "./rbac";
import { guardedFetch, isPublicFetchUrlSafe } from "./lib/ssrfGuard";
import { maskedFieldError, maskedConfigKey } from "./lib/secretMask";
import { nextPollCursor } from "./cloudPollerCursor";
// Reuse the EXISTING single source of truth for "this extra-config key names a
// secret" plus its encrypt/decrypt helpers, rather than re-deriving them here.
// edrCollectors.ts documents why they must not drift: a key that is masked in a
// response but not encrypted at rest is written to the database in cleartext
// while the operator sees "***" and reasonably believes it is protected.
import { EXTRA_CONFIG_SECRET_KEY_RE, encryptExtraConfig, decryptExtraConfig } from "./edrCollectors";
// Runtime-only circular import (routes.ts → index.ts → this module → routes.ts).
// This is the established pattern for every ingest surface — see hecReceiver.ts.
// processIngestedLogs is the ONE way events enter the pipeline (gate → batch
// writer / durable queue → Kafka → AI classifier); bypassing it would silently
// skip the noise gate, the ECS normalization and the correlation engine.
import { processIngestedLogs, type IngestableLog } from "./routes";

const log = createChildLogger("cloudtrail");

// ── Hard limits ───────────────────────────────────────────────────────────────
// Every one of these caps exists because the inputs are attacker-influenced: a
// tenant points us at a bucket, and whoever can write to that bucket controls
// object count, object size and compression ratio. Unbounded, any of the three
// is a trivial OOM of the whole SIEM process.

/** Max compressed bytes we will pull for a single S3 object. CloudTrail objects
 *  are typically < 1 MB; 64 MB is far above any legitimate one. */
const MAX_OBJECT_BYTES = 64 * 1024 * 1024;
/** Max DEcompressed bytes. gunzipSync enforces this and throws instead of
 *  allocating — the zip-bomb guard (1000:1 ratios are trivial to build). */
const MAX_DECOMPRESSED_BYTES = 256 * 1024 * 1024;
/** Max bytes for a ListObjectsV2 XML page / a CloudWatch Logs JSON page. */
const MAX_API_RESPONSE_BYTES = 32 * 1024 * 1024;
/** Max objects downloaded per poll cycle. Exceeding it stops the poll cleanly,
 *  keeps the watermark where it got to, and resumes next cycle (backfill drains
 *  over several polls instead of in one unbounded burst). */
const MAX_OBJECTS_PER_POLL = 400;
/** Max CloudTrail records we will map out of a single object. */
const MAX_RECORDS_PER_OBJECT = 100_000;
/** Max events ingested per poll across all objects/pages. */
const MAX_EVENTS_PER_POLL = 250_000;
/** Max ListObjectsV2 pages per prefix (IsTruncated loop bound). */
const MAX_LIST_PAGES = 25;
/** Max FilterLogEvents pages per poll. */
const MAX_CW_PAGES = 20;
/** Max date-partition base prefixes (accounts × regions) we will enumerate. */
const MAX_PREFIX_BASES = 64;
/** Max UTC days walked in a single poll when catching up from a cold cursor. */
const MAX_DAYS_PER_POLL = 4;
/** Max entries retained in the per-(day,prefix) watermark map. */
const MAX_CURSOR_MARKS = 512;
/** Chunk size handed to processIngestedLogs — bounds peak memory per await. */
const INGEST_CHUNK = 2_000;
/** Default cold-start lookback when a collector has never polled. */
const DEFAULT_LOOKBACK_HOURS = 24;
/** How long a discovered set of account/region prefixes is reused. */
const PREFIX_DISCOVERY_TTL_MS = 60 * 60_000;
/** Backoff ceiling for a failing collector. */
const MAX_BACKOFF_MS = 30 * 60_000;
/** Minimum enforced poll interval — S3 LIST costs money per request. */
const MIN_POLL_INTERVAL_SEC = 60;

const INGEST_SOURCE = "aws_cloudtrail";

// ── Types ─────────────────────────────────────────────────────────────────────

export type CloudTrailMode = "s3" | "cloudwatch";

export interface CloudTrailCollector {
  id: string;
  tenantId: string;
  name: string;
  mode: CloudTrailMode;
  bucket: string | null;
  prefix: string | null;
  region: string;
  logGroup: string | null;
  accessKeyId: string | null;
  /** Decrypted in memory only; AES-256-GCM at rest, masked in API responses. */
  secretAccessKey: string | null;
  roleArn: string | null;
  enabled: boolean;
  pollInterval: number;
  lastCursor: string | null;
  lastPolledAt: Date | null;
  lastError: string | null;
  eventsCollected: number;
  /** Free-form tunables: externalId, lookbackHours, ingestionLagSeconds, maxObjectsPerPoll. */
  extraConfig: Record<string, string>;
  createdAt: Date;
}

export interface CloudTrailPollResult {
  eventsIngested: number;
  eventsDropped: number;
  objectsProcessed: number;
  objectsSkipped: number;
  pagesRead: number;
  cursor: string | null;
  /** Informational: a cap was hit, a window was held. The poll worked. */
  notes: string[];
  /**
   * Things that actually went WRONG but were survivable (a prefix that could not
   * be listed, an object that could not be decoded). Kept separate from `notes`
   * because these are what gets persisted to last_error — a poll that quietly
   * lists nothing and reports last_error = null is the exact "looks like it
   * worked" failure this project refuses to ship.
   */
  failures: string[];
}

interface AwsCreds {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

/** Transient AWS conditions (throttling, 5xx) — the scheduler backs off on these
 *  rather than treating them as a broken configuration. */
class RetryableAwsError extends Error {
  constructor(message: string, public readonly retryAfterMs?: number) {
    super(message);
    this.name = "RetryableAwsError";
  }
}

// ── Runtime schema (shared/schema.ts is off-limits; mirror edrCollectors.ts) ───

const CREATE_TABLE_SQL = `
  CREATE TABLE IF NOT EXISTS cloudtrail_collectors (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id         TEXT NOT NULL,
    name              TEXT NOT NULL,
    mode              TEXT NOT NULL DEFAULT 's3',
    bucket            TEXT,
    prefix            TEXT,
    region            TEXT NOT NULL DEFAULT 'us-east-1',
    log_group         TEXT,
    access_key_id     TEXT,
    secret_access_key TEXT,
    role_arn          TEXT,
    enabled           BOOLEAN DEFAULT true,
    poll_interval     INT DEFAULT 300,
    last_cursor       TEXT,
    last_polled_at    TIMESTAMPTZ,
    last_error        TEXT,
    events_collected  BIGINT DEFAULT 0,
    extra_config      JSONB DEFAULT '{}',
    created_at        TIMESTAMPTZ DEFAULT now()
  );
`;

let _schemaReady: Promise<void> | null = null;

/** Lazy runtime table creation (the edrCollectors.ts pattern). Memoized so the
 *  CRUD surface and the scheduler don't race a duplicate CREATE. */
function ensureSchema(): Promise<void> {
  if (_schemaReady) return _schemaReady;
  _schemaReady = (async () => {
    try {
      await db.execute(sql.raw(CREATE_TABLE_SQL));
      // Tenant-scoped listing and the scheduler's enabled-scan both filter on
      // these; without the index every poll cycle sequentially scans the table.
      await db.execute(sql.raw(
        "CREATE INDEX IF NOT EXISTS cloudtrail_collectors_tenant_idx ON cloudtrail_collectors (tenant_id)",
      ));
      await db.execute(sql.raw(
        "CREATE INDEX IF NOT EXISTS cloudtrail_collectors_enabled_idx ON cloudtrail_collectors (enabled)",
      ));
      // extra_config was added after the first cut of this table; ADD COLUMN IF
      // NOT EXISTS keeps an already-deployed install upgradable without a migration.
      await db.execute(sql.raw(
        "ALTER TABLE cloudtrail_collectors ADD COLUMN IF NOT EXISTS extra_config JSONB DEFAULT '{}'",
      ));
    } catch (err: any) {
      // Never fatal: a read-only replica or a permissions gap must not stop boot.
      log.warn(`CloudTrail collectors table setup warning: ${err?.message ?? String(err)}`, { stack: err?.stack });
    }
  })();
  return _schemaReady;
}

function rowsOf(result: unknown): Record<string, unknown>[] {
  if (Array.isArray(result)) return result as Record<string, unknown>[];
  const r = (result as any)?.rows;
  return Array.isArray(r) ? r : [];
}

function safeDecrypt(value: string | null | undefined): string | null {
  if (!value) return null;
  try {
    return isEncrypted(value) ? decryptField(value) : value;
  } catch {
    // Key rotation / re-keyed install: return the stored value rather than
    // throwing, so one undecryptable row can't take the whole listing down.
    return value;
  }
}

function rowToCollector(row: Record<string, unknown>): CloudTrailCollector {
  const extra = row.extra_config;
  return {
    id: String(row.id),
    tenantId: String(row.tenant_id),
    name: String(row.name ?? ""),
    mode: (row.mode === "cloudwatch" ? "cloudwatch" : "s3"),
    bucket: (row.bucket as string | null) ?? null,
    prefix: (row.prefix as string | null) ?? null,
    region: String(row.region ?? "us-east-1"),
    logGroup: (row.log_group as string | null) ?? null,
    accessKeyId: (row.access_key_id as string | null) ?? null,
    secretAccessKey: safeDecrypt(row.secret_access_key as string | null),
    roleArn: (row.role_arn as string | null) ?? null,
    enabled: Boolean(row.enabled),
    pollInterval: Number(row.poll_interval ?? 300),
    lastCursor: (row.last_cursor as string | null) ?? null,
    lastPolledAt: row.last_polled_at ? new Date(row.last_polled_at as string) : null,
    lastError: (row.last_error as string | null) ?? null,
    eventsCollected: Number(row.events_collected ?? 0),
    extraConfig: (extra && typeof extra === "object" && !Array.isArray(extra))
      ? decryptExtraConfig(extra as Record<string, string>)
      : {},
    createdAt: row.created_at ? new Date(row.created_at as string) : new Date(),
  };
}

// ── Tenant-supplied identifier validation ─────────────────────────────────────
// bucket and region are interpolated into a HOSTNAME and logGroup into a signed
// request body. A tenant admin is not trusted to supply a hostname fragment: an
// unvalidated bucket of `evil.com/#` or a region of `x.attacker.tld` would let a
// tenant aim a credentialed, SigV4-signed request anywhere. Validate against the
// documented AWS charsets first; the SSRF guard is the second line, not the first.

/** AWS bucket naming rules (the subset that matters for URL safety). */
export function isValidBucketName(bucket: string): boolean {
  if (bucket.length < 3 || bucket.length > 63) return false;
  if (!/^[a-z0-9][a-z0-9.\-]*[a-z0-9]$/.test(bucket)) return false;
  if (bucket.includes("..") || bucket.includes(".-") || bucket.includes("-.")) return false;
  // An IPv4-shaped bucket name is illegal in S3 and would also be a private-IP
  // hostname smuggling vector if it ever were accepted.
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(bucket)) return false;
  if (bucket.startsWith("xn--") || bucket.startsWith("sthree-")) return false;
  if (bucket.endsWith("-s3alias") || bucket.endsWith("--ol-s3")) return false;
  return true;
}

/**
 * AWS region *shape* (not an allowlist — new regions launch constantly and a
 * stale allowlist silently breaks a legitimate collector). Covers commercial
 * (us-east-1, ap-southeast-4, il-central-1), GovCloud (us-gov-west-1),
 * ISO partitions (us-iso-east-1, us-isob-east-1) and China (cn-north-1).
 */
export function isValidAwsRegion(region: string): boolean {
  return region.length <= 32 && /^[a-z]{2}-(?:gov-|iso[a-z]?-)?[a-z]+-\d{1,2}$/.test(region);
}

/** CloudWatch log group naming: letters, digits, '_', '-', '/', '.', '#'. */
export function isValidLogGroupName(name: string): boolean {
  return name.length >= 1 && name.length <= 512 && /^[A-Za-z0-9_\-/.#]+$/.test(name);
}

/** Normalize an operator-supplied S3 prefix to `""` or `"some/prefix/"`. */
function normalizePrefix(raw: string | null | undefined): string {
  let p = (raw ?? "").trim();
  if (!p) return "";
  p = p.replace(/^\/+/, "");
  if (p && !p.endsWith("/")) p += "/";
  return p;
}

function isValidPrefix(raw: string): boolean {
  if (raw.length > 900) return false;
  // Control characters would break the canonical query string and are never
  // present in a real CloudTrail prefix.
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(raw)) return false;
  if (raw.includes("..")) return false;
  return true;
}

/** Throws with an operator-actionable message if the collector can't be polled. */
export function validateCollectorConfig(c: Pick<CloudTrailCollector, "mode" | "bucket" | "prefix" | "region" | "logGroup">): void {
  if (!isValidAwsRegion(c.region)) {
    throw new Error(`Invalid AWS region "${c.region}" — expected a region like us-east-1 / eu-west-2 / us-gov-west-1`);
  }
  if (c.mode === "s3") {
    if (!c.bucket) throw new Error("S3 mode requires a bucket");
    if (!isValidBucketName(c.bucket)) {
      throw new Error(`Invalid S3 bucket name "${c.bucket}" — must be 3-63 chars, lowercase alphanumeric with '.' or '-'`);
    }
    const p = normalizePrefix(c.prefix);
    if (!isValidPrefix(p)) throw new Error("Invalid S3 prefix — control characters, '..' and prefixes over 900 chars are rejected");
  } else {
    if (!c.logGroup) throw new Error("CloudWatch mode requires a log group name");
    if (!isValidLogGroupName(c.logGroup)) {
      throw new Error(`Invalid CloudWatch log group "${c.logGroup}" — allowed characters are A-Z a-z 0-9 _ - / . #`);
    }
  }
}

// ── AWS Signature v4 (self-contained; node:crypto only) ───────────────────────
// Modelled on signAwsRequest() in server/edrCollectors.ts (which is not exported
// and lives in a file this module must not edit). Same key derivation, same
// string-to-sign, plus the three things S3 requires and that signer omits:
//   1. a canonical QUERY STRING (ListObjectsV2 is entirely query-driven),
//   2. per-segment RFC3986 path encoding that matches the bytes actually sent,
//   3. the mandatory x-amz-content-sha256 header,
// and x-amz-security-token support so STS AssumeRole credentials work.

function hmacSha256(key: string | Buffer, data: string): Buffer {
  return crypto.createHmac("sha256", key).update(data, "utf8").digest();
}

function sha256Hex(data: string | Buffer): string {
  return crypto.createHash("sha256").update(data as any).digest("hex");
}

/**
 * RFC3986 percent-encoding. encodeURIComponent leaves !'()* unescaped; AWS's
 * canonical form requires them escaped. A mismatch here produces a
 * SignatureDoesNotMatch that is maddening to debug, so this is the single
 * encoder used for BOTH the canonical request and the bytes on the wire.
 */
function rfc3986(str: string): string {
  return encodeURIComponent(str).replace(/[!'()*]/g, (ch) => "%" + ch.charCodeAt(0).toString(16).toUpperCase());
}

/** Encode an S3 object key for a request path: each segment escaped, '/' kept. */
function encodeS3Path(key: string): string {
  return key.split("/").map(rfc3986).join("/");
}

/**
 * Canonical query string: params sorted by encoded name (then encoded value),
 * `name=value` joined with '&'. This exact string is both signed and sent —
 * building the URL from it (rather than letting URLSearchParams re-encode)
 * guarantees the two can never diverge.
 */
function canonicalQuery(params: Array<[string, string]>): string {
  return params
    .map(([k, v]) => [rfc3986(k), rfc3986(v)] as [string, string])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
}

interface SignInput {
  method: string;
  host: string;
  /** Already percent-encoded, starts with "/". */
  path: string;
  canonicalQueryString: string;
  headers: Record<string, string>;
  body: string;
  service: string;
  region: string;
  creds: AwsCreds;
  /** S3 requires x-amz-content-sha256 on every SigV4 request. */
  includeContentSha256: boolean;
}

function signAwsV4(input: SignInput): Record<string, string> {
  const { method, host, path, canonicalQueryString, service, region, creds, body } = input;

  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "").slice(0, 15) + "Z";
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(body ?? "");

  // Every header we send that AWS signs must appear here byte-identically.
  const toSign: Record<string, string> = { host, "x-amz-date": amzDate };
  for (const [k, v] of Object.entries(input.headers)) toSign[k.toLowerCase()] = v;
  if (input.includeContentSha256) toSign["x-amz-content-sha256"] = payloadHash;
  // Temporary (AssumeRole) credentials are rejected unless the session token is
  // both sent AND signed — signing it is what binds the token to this request.
  if (creds.sessionToken) toSign["x-amz-security-token"] = creds.sessionToken;

  const names = Object.keys(toSign).sort();
  const canonicalHeaders = names.map((n) => `${n}:${String(toSign[n]).trim().replace(/\s+/g, " ")}\n`).join("");
  const signedHeaders = names.join(";");

  const canonicalRequest = [method, path, canonicalQueryString, canonicalHeaders, signedHeaders, payloadHash].join("\n");
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, credentialScope, sha256Hex(canonicalRequest)].join("\n");

  const kDate = hmacSha256("AWS4" + creds.secretAccessKey, dateStamp);
  const kRegion = hmacSha256(kDate, region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, "aws4_request");
  const signature = hmacSha256(kSigning, stringToSign).toString("hex");

  return {
    ...toSign,
    Authorization:
      `AWS4-HMAC-SHA256 Credential=${creds.accessKeyId}/${credentialScope}, ` +
      `SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

// ── SSRF-guarded, byte-capped transport ───────────────────────────────────────

/** Memoized pre-flight host checks (the connect-time guard in guardedFetch is
 *  the authoritative one; this avoids a DNS lookup per S3 object). */
const _hostCheckCache = new Map<string, { ok: boolean; at: number }>();
const HOST_CHECK_TTL_MS = 5 * 60_000;
/**
 * Negative results get a MUCH shorter life than positive ones. isPublicFetchUrlSafe
 * fails closed on an unresolvable host, so a 2-second DNS blip would otherwise
 * park a perfectly healthy collector in "SSRF guard rejected" for five minutes
 * with no way to clear it short of a process restart.
 */
const HOST_CHECK_FAIL_TTL_MS = 30_000;
/** Bound the cache: bucket names are tenant-supplied, and every distinct
 *  bucket/region pair mints a new host key (a tenant admin looping POST
 *  /api/cloudtrail-collectors/test would otherwise grow this map forever). */
const MAX_HOST_CHECK_ENTRIES = 512;

async function assertHostAllowed(host: string): Promise<void> {
  const cached = _hostCheckCache.get(host);
  if (cached && Date.now() - cached.at < (cached.ok ? HOST_CHECK_TTL_MS : HOST_CHECK_FAIL_TTL_MS)) {
    if (!cached.ok) throw new Error(`SSRF guard rejected AWS endpoint ${host}`);
    return;
  }
  const ok = await isPublicFetchUrlSafe(`https://${host}/`);
  if (_hostCheckCache.size >= MAX_HOST_CHECK_ENTRIES) {
    // Cheap FIFO eviction — Map preserves insertion order.
    const oldest = _hostCheckCache.keys().next();
    if (!oldest.done) _hostCheckCache.delete(oldest.value);
  }
  _hostCheckCache.set(host, { ok, at: Date.now() });
  if (!ok) throw new Error(`SSRF guard rejected AWS endpoint ${host} (resolves to a private/reserved address, or does not resolve)`);
}

interface AwsHttpResult {
  status: number;
  headers: Headers;
  body: Buffer;
}

/**
 * Sign + send one AWS request.
 *
 * The body is read through a streaming reader with a hard byte ceiling instead of
 * Response.arrayBuffer(): arrayBuffer() buffers whatever the peer sends, so a
 * single hostile (or merely enormous) object could allocate gigabytes before we
 * ever got a chance to look at it. Here the first chunk past `maxBytes` aborts
 * the request. Content-Length, when present, is checked before a single byte of
 * body is read so the common case costs nothing.
 */
async function awsRequest(opts: {
  service: "s3" | "logs" | "sts";
  region: string;
  creds: AwsCreds;
  method: "GET" | "POST";
  host: string;
  /** Percent-encoded path, leading "/". */
  path: string;
  query?: Array<[string, string]>;
  headers?: Record<string, string>;
  body?: string;
  maxBytes: number;
  timeoutMs?: number;
}): Promise<AwsHttpResult> {
  const { service, region, creds, method, host, path, maxBytes } = opts;
  await assertHostAllowed(host);

  const qs = canonicalQuery(opts.query ?? []);
  const body = opts.body ?? "";
  const headers: Record<string, string> = { ...(opts.headers ?? {}) };
  // Node's http client falls back to `Transfer-Encoding: chunked` when a request
  // has a body and no content-length. Several AWS endpoints reject a chunked
  // SigV4 request outright (and it is not what any AWS SDK sends), so set the
  // length explicitly. It is signed along with everything else, which is fine
  // because the value we sign is the value we send.
  if (method === "POST") headers["content-length"] = String(Buffer.byteLength(body, "utf8"));

  const signed = signAwsV4({
    method,
    host,
    path,
    canonicalQueryString: qs,
    headers,
    body,
    service,
    region,
    creds,
    includeContentSha256: service === "s3",
  });

  const url = `https://${host}${path}${qs ? `?${qs}` : ""}`;
  const ac = new AbortController();
  const timeoutMs = opts.timeoutMs ?? 45_000;
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  if (typeof (timer as any).unref === "function") (timer as any).unref();

  try {
    const res = await guardedFetch(url, {
      method,
      headers: signed,
      body: method === "POST" ? body : undefined,
      signal: ac.signal,
    });

    const declared = Number(res.headers.get("content-length") ?? NaN);
    if (Number.isFinite(declared) && declared > maxBytes) {
      ac.abort();
      throw new Error(`AWS ${service} response declares ${declared} bytes, over the ${maxBytes}-byte cap`);
    }

    const chunks: Buffer[] = [];
    let total = 0;
    if (res.body) {
      const reader = (res.body as ReadableStream<Uint8Array>).getReader();
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          total += value.byteLength;
          if (total > maxBytes) {
            ac.abort();
            throw new Error(`AWS ${service} response exceeded the ${maxBytes}-byte cap`);
          }
          chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
        }
      } finally {
        try { await reader.cancel(); } catch { /* already closed */ }
      }
    }
    return { status: res.status, headers: res.headers, body: Buffer.concat(chunks) };
  } finally {
    clearTimeout(timer);
  }
}

/** Pull `<Code>`/`<Message>` out of an S3/STS XML error body for a real message. */
function awsXmlError(body: Buffer): string {
  const text = body.toString("utf8").slice(0, 4096);
  const code = /<Code>([\s\S]*?)<\/Code>/.exec(text)?.[1];
  const msg = /<Message>([\s\S]*?)<\/Message>/.exec(text)?.[1];
  if (code || msg) return `${code ?? "AWSError"}: ${msg ?? ""}`.trim();
  return text.replace(/\s+/g, " ").slice(0, 300);
}

/** Classify an AWS HTTP status into "retry later" vs "your config is wrong". */
function throwForStatus(res: AwsHttpResult, context: string): never {
  const detail = awsXmlError(res.body);
  if (res.status === 429 || res.status === 503 || res.status === 500 || res.status === 502 || res.status === 504) {
    const retryAfter = Number(res.headers.get("retry-after") ?? NaN);
    throw new RetryableAwsError(
      `${context} throttled/unavailable (HTTP ${res.status}): ${detail}`,
      Number.isFinite(retryAfter) ? Math.min(Math.max(retryAfter, 1), 900) * 1000 : undefined,
    );
  }
  throw new Error(`${context} failed (HTTP ${res.status}): ${detail}`);
}

// ── Credentials: static keys, env fallback, STS AssumeRole ────────────────────

interface CachedCreds { creds: AwsCreds; expiresAt: number; }
const _assumedRoleCache = new Map<string, CachedCreds>();

/**
 * Resolve the credentials a poll runs under.
 *
 * IMDS (169.254.169.254) is deliberately NOT used: the SSRF guard blocks
 * link-local by design and punching a hole for it would re-open the exact
 * metadata-theft vector the guard exists to close. Operators who run on EC2 with
 * an instance role should either provide keys or set
 * EXSIEM_CLOUDTRAIL_ALLOW_HOST_CREDENTIALS=true and export AWS_ACCESS_KEY_ID /
 * AWS_SECRET_ACCESS_KEY into the process. That flag is off by default because in
 * a multi-tenant deployment it would let any tenant admin borrow the SIEM host's
 * own AWS identity simply by saving a collector with no keys.
 */
async function resolveCredentials(c: CloudTrailCollector): Promise<AwsCreds> {
  let base: AwsCreds | null = null;

  if (c.accessKeyId && c.secretAccessKey) {
    base = { accessKeyId: c.accessKeyId, secretAccessKey: c.secretAccessKey };
  } else if (
    process.env.EXSIEM_CLOUDTRAIL_ALLOW_HOST_CREDENTIALS === "true" &&
    process.env.AWS_ACCESS_KEY_ID && process.env.AWS_SECRET_ACCESS_KEY
  ) {
    base = {
      accessKeyId: process.env.AWS_ACCESS_KEY_ID,
      secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY,
      sessionToken: process.env.AWS_SESSION_TOKEN || undefined,
    };
  }

  if (!base) {
    throw new Error(
      "No AWS credentials configured for this CloudTrail collector — set an access key id + secret access key" +
      (c.roleArn ? " (a role ARN still needs base credentials to call sts:AssumeRole from)" : ""),
    );
  }

  if (!c.roleArn) return base;
  return assumeRole(c, base);
}

/**
 * sts:AssumeRole for the cross-account case (the trail bucket lives in a
 * security account; the SIEM holds a low-privilege key that may only assume a
 * read-only role there). Credentials are cached until 5 minutes before expiry —
 * without that cache every poll burns an STS call and STS is rate limited.
 *
 * The response is XML (the STS Query protocol); three fixed leaf elements are
 * extracted directly rather than pulling in an XML parser dependency, which this
 * project deliberately avoids.
 */
async function assumeRole(c: CloudTrailCollector, base: AwsCreds): Promise<AwsCreds> {
  const roleArn = String(c.roleArn);
  if (!/^arn:aws[a-z-]*:iam::\d{12}:role\/[\w+=,.@/-]{1,128}$/.test(roleArn)) {
    throw new Error(`Invalid role ARN "${roleArn}" — expected arn:aws:iam::<12-digit-account>:role/<name>`);
  }

  const cacheKey = `${c.id}|${roleArn}|${base.accessKeyId}`;
  const hit = _assumedRoleCache.get(cacheKey);
  if (hit && hit.expiresAt - 5 * 60_000 > Date.now()) return hit.creds;

  const suffix = c.region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
  const host = `sts.${c.region}.${suffix}`;
  const params: Array<[string, string]> = [
    ["Action", "AssumeRole"],
    ["Version", "2011-06-15"],
    ["RoleArn", roleArn],
    ["RoleSessionName", `exsiem-cloudtrail-${c.id.slice(0, 8)}`],
    ["DurationSeconds", "3600"],
  ];
  const externalId = c.extraConfig?.externalId ?? c.extraConfig?.external_id;
  if (externalId) params.push(["ExternalId", String(externalId)]);

  const body = params.map(([k, v]) => `${rfc3986(k)}=${rfc3986(v)}`).join("&");
  const res = await awsRequest({
    service: "sts",
    region: c.region,
    creds: base,
    method: "POST",
    host,
    path: "/",
    headers: { "content-type": "application/x-www-form-urlencoded; charset=utf-8" },
    body,
    maxBytes: 256 * 1024,
    timeoutMs: 20_000,
  });
  if (res.status !== 200) throwForStatus(res, `STS AssumeRole ${roleArn}`);

  const xml = res.body.toString("utf8");
  const accessKeyId = /<AccessKeyId>([\s\S]*?)<\/AccessKeyId>/.exec(xml)?.[1];
  const secretAccessKey = /<SecretAccessKey>([\s\S]*?)<\/SecretAccessKey>/.exec(xml)?.[1];
  const sessionToken = /<SessionToken>([\s\S]*?)<\/SessionToken>/.exec(xml)?.[1];
  const expiration = /<Expiration>([\s\S]*?)<\/Expiration>/.exec(xml)?.[1];
  if (!accessKeyId || !secretAccessKey || !sessionToken) {
    throw new Error("STS AssumeRole succeeded but the response contained no credentials — check the trust policy");
  }

  const creds: AwsCreds = { accessKeyId, secretAccessKey, sessionToken };
  const expiresAt = expiration ? Date.parse(expiration) : NaN;
  _assumedRoleCache.set(cacheKey, {
    creds,
    expiresAt: Number.isFinite(expiresAt) ? expiresAt : Date.now() + 55 * 60_000,
  });
  return creds;
}

/** Drop cached STS credentials for a collector (config change / delete). */
function invalidateCredCache(collectorId: string): void {
  for (const key of Array.from(_assumedRoleCache.keys())) {
    if (key.startsWith(`${collectorId}|`)) _assumedRoleCache.delete(key);
  }
}

// ── S3 endpoint + ListObjectsV2 XML ───────────────────────────────────────────

/** Per-collector correction learned from S3's `x-amz-bucket-region` on a 301. */
const _bucketRegionOverride = new Map<string, string>();

function s3Endpoint(bucket: string, region: string): { host: string; pathPrefix: string } {
  const suffix = region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
  if (bucket.includes(".")) {
    // A dotted bucket name cannot use virtual-hosted style over HTTPS: the
    // *.s3.<region>.amazonaws.com wildcard certificate does not match a name with
    // an extra label, so TLS verification fails. Path-style still serves these
    // (legacy) buckets, so fall back to it rather than failing the collector.
    return { host: `s3.${region}.${suffix}`, pathPrefix: `/${encodeS3Path(bucket)}` };
  }
  return { host: `${bucket}.s3.${region}.${suffix}`, pathPrefix: "" };
}

function xmlUnescape(s: string): string {
  return s
    .replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_m, d) => String.fromCharCode(Number(d)))
    .replace(/&amp;/g, "&");
}

/** Values come back percent-encoded because we request encoding-type=url — that
 *  is the only way S3 can safely represent keys containing XML-hostile bytes. */
function decodeS3Value(raw: string): string {
  const unescaped = xmlUnescape(raw);
  try { return decodeURIComponent(unescaped); } catch { return unescaped; }
}

interface S3Object { key: string; size: number; lastModified: string; }
interface ListResult {
  objects: S3Object[];
  commonPrefixes: string[];
  isTruncated: boolean;
  nextContinuationToken: string | null;
}

function parseListObjectsV2(xml: string): ListResult {
  const objects: S3Object[] = [];
  const contentsRe = /<Contents>([\s\S]*?)<\/Contents>/g;
  let m: RegExpExecArray | null;
  while ((m = contentsRe.exec(xml)) !== null) {
    const block = m[1];
    const key = /<Key>([\s\S]*?)<\/Key>/.exec(block)?.[1];
    if (!key) continue;
    objects.push({
      key: decodeS3Value(key),
      size: Number(/<Size>(\d+)<\/Size>/.exec(block)?.[1] ?? 0),
      lastModified: /<LastModified>([\s\S]*?)<\/LastModified>/.exec(block)?.[1] ?? "",
    });
  }

  const commonPrefixes: string[] = [];
  const cpRe = /<CommonPrefixes>([\s\S]*?)<\/CommonPrefixes>/g;
  while ((m = cpRe.exec(xml)) !== null) {
    const p = /<Prefix>([\s\S]*?)<\/Prefix>/.exec(m[1])?.[1];
    if (p) commonPrefixes.push(decodeS3Value(p));
  }

  const isTruncated = /<IsTruncated>\s*true\s*<\/IsTruncated>/i.test(xml);
  // The continuation token is opaque base64 and is NOT url-encoded by
  // encoding-type=url, so it only needs XML unescaping.
  const tokRaw = /<NextContinuationToken>([\s\S]*?)<\/NextContinuationToken>/.exec(xml)?.[1];
  return {
    objects,
    commonPrefixes,
    isTruncated,
    nextContinuationToken: tokRaw ? xmlUnescape(tokRaw) : null,
  };
}

/**
 * One ListObjectsV2 call.
 *
 * Handles the single most common S3 misconfiguration explicitly: a bucket in a
 * different region than the collector says. S3 answers those with a 301 (or a 400
 * AuthorizationHeaderMalformed) carrying `x-amz-bucket-region`. guardedFetch
 * never follows redirects — correctly, a redirect is an SSRF bypass — so instead
 * of a useless "HTTP 301" we learn the real region, remember it for this process,
 * and retry once. The operator still gets a warning telling them to fix the
 * stored config.
 */
async function s3List(
  c: CloudTrailCollector,
  creds: AwsCreds,
  params: Array<[string, string]>,
  _retried = false,
): Promise<ListResult> {
  const region = _bucketRegionOverride.get(c.id) ?? c.region;
  const bucket = String(c.bucket);
  const { host, pathPrefix } = s3Endpoint(bucket, region);

  const res = await awsRequest({
    service: "s3",
    region,
    creds,
    method: "GET",
    host,
    path: `${pathPrefix}/`,
    query: [["list-type", "2"], ["encoding-type", "url"], ...params],
    maxBytes: MAX_API_RESPONSE_BYTES,
    timeoutMs: 30_000,
  });

  if (res.status === 200) return parseListObjectsV2(res.body.toString("utf8"));

  const realRegion = res.headers.get("x-amz-bucket-region");
  if (!_retried && realRegion && isValidAwsRegion(realRegion) && realRegion !== region) {
    _bucketRegionOverride.set(c.id, realRegion);
    log.warn(
      `[CloudTrail] Bucket ${bucket} is actually in ${realRegion}, not the configured ${c.region} — ` +
      `retrying against ${realRegion} for this process. Update the collector's region to make this permanent.`,
      { tenantId: c.tenantId },
    );
    return s3List(c, creds, params, true);
  }
  return throwForStatus(res, `S3 ListObjectsV2 s3://${bucket}`);
}

async function s3GetObject(c: CloudTrailCollector, creds: AwsCreds, key: string): Promise<Buffer> {
  const region = _bucketRegionOverride.get(c.id) ?? c.region;
  const bucket = String(c.bucket);
  const { host, pathPrefix } = s3Endpoint(bucket, region);
  const res = await awsRequest({
    service: "s3",
    region,
    creds,
    method: "GET",
    host,
    path: `${pathPrefix}/${encodeS3Path(key)}`,
    maxBytes: MAX_OBJECT_BYTES,
    timeoutMs: 60_000,
  });
  if (res.status !== 200) throwForStatus(res, `S3 GetObject s3://${bucket}/${key}`);
  return res.body;
}

// ── CloudTrail record → IngestableLog ─────────────────────────────────────────

/**
 * ATT&CK techniques we can assert with confidence from the API name alone.
 * Deliberately conservative — a wrong technique on a real alert is worse than no
 * technique, because analysts triage by technique.
 */
const ATTACK_BY_EVENT: Record<string, string> = {
  // T1562.008 — Impair Defenses: Disable or Modify Cloud Logs. The signature
  // move of a competent cloud intruder, and the reason CloudTrail ingestion is
  // not optional: if the trail stops and nobody is reading the trail, nobody
  // ever learns it stopped.
  StopLogging: "T1562.008",
  DeleteTrail: "T1562.008",
  UpdateTrail: "T1562.008",
  PutEventSelectors: "T1562.008",
  DeleteFlowLogs: "T1562.008",
  DeleteLogGroup: "T1562.008",
  DeleteLogStream: "T1562.008",
  PutRetentionPolicy: "T1562.008",
  StopConfigurationRecorder: "T1562.008",
  DeleteConfigurationRecorder: "T1562.008",
  DeleteDeliveryChannel: "T1562.008",
  // T1562.001 — Impair Defenses: Disable or Modify Tools
  DeleteDetector: "T1562.001",
  UpdateDetector: "T1562.001",
  DisableSecurityHub: "T1562.001",
  BatchDisableStandards: "T1562.001",
  DisableAlarmActions: "T1562.001",
  DeleteAlarms: "T1562.001",
  // T1136.003 — Create Account: Cloud Account
  CreateUser: "T1136.003",
  // T1098.001 — Account Manipulation: Additional Cloud Credentials
  CreateAccessKey: "T1098.001",
  UpdateAccessKey: "T1098.001",
  CreateLoginProfile: "T1098.001",
  UpdateLoginProfile: "T1098.001",
  CreateServiceSpecificCredential: "T1098.001",
  // T1098.003 — Account Manipulation: Additional Cloud Roles
  AttachUserPolicy: "T1098.003",
  AttachRolePolicy: "T1098.003",
  AttachGroupPolicy: "T1098.003",
  PutUserPolicy: "T1098.003",
  PutRolePolicy: "T1098.003",
  PutGroupPolicy: "T1098.003",
  AddUserToGroup: "T1098.003",
  SetDefaultPolicyVersion: "T1098.003",
  CreatePolicyVersion: "T1098.003",
  UpdateAssumeRolePolicy: "T1098.003",
  // T1556.006 — Modify Authentication Process: Multi-Factor Authentication
  DeactivateMFADevice: "T1556.006",
  DeleteVirtualMFADevice: "T1556.006",
  // T1078.004 — Valid Accounts: Cloud Accounts
  AssumeRole: "T1078.004",
  AssumeRoleWithSAML: "T1078.004",
  AssumeRoleWithWebIdentity: "T1078.004",
  GetFederationToken: "T1078.004",
  SwitchRole: "T1078.004",
  // T1537 — Transfer Data to Cloud Account (snapshot/AMI sharing outward)
  ModifySnapshotAttribute: "T1537",
  ModifyImageAttribute: "T1537",
  SharedSnapshotCopyInitiated: "T1537",
  SharedSnapshotVolumeCreated: "T1537",
  // T1531 — Account Access Removal
  DeleteUser: "T1531",
  DeleteLoginProfile: "T1531",
};

/** Mutating API calls that are high-signal even when they succeed cleanly. */
const HIGH_RISK_EVENTS = new Set<string>([
  ...Object.keys(ATTACK_BY_EVENT),
  "ConsoleLogin",
  "PutBucketPolicy",
  "DeleteBucketPolicy",
  "PutBucketAcl",
  "PutObjectAcl",
  "PutBucketPublicAccessBlock",
  "DeletePublicAccessBlock",
  "DeleteBucketPublicAccessBlock",
  "AuthorizeSecurityGroupIngress",
  "AuthorizeSecurityGroupEgress",
  "RevokeSecurityGroupIngress",
  "CreateSecurityGroup",
  "PutKeyPolicy",
  "ScheduleKeyDeletion",
  "DisableKey",
  "UpdateAccountPasswordPolicy",
  "CreateKeyPair",
  "ImportKeyPair",
  "AddPermission",
  "UpdateFunctionCode",
  "UpdateFunctionConfiguration",
  "PutResourcePolicy",
  "LeaveOrganization",
  "CreateNetworkAclEntry",
  "ReplaceNetworkAclEntry",
  "ModifyDBInstance",
  "RestoreDBInstanceFromDBSnapshot",
]);

/** Error codes that mean "credentials/permissions were refused" — the strongest
 *  single signal in CloudTrail for credential probing and privilege discovery. */
const AUTH_FAILURE_CODES =
  /AccessDenied|UnauthorizedOperation|Forbidden|InvalidClientTokenId|SignatureDoesNotMatch|AuthFailure|ExpiredToken|InvalidUserID\.NotFound|NotAuthorized|MissingAuthenticationToken/i;

/**
 * Map an AWS eventSource to the platform's log-category vocabulary.
 *
 * NOTE: the raw eventSource ("iam.amazonaws.com") is preserved verbatim in
 * rawPayload.eventSource. The `category` column deliberately carries the SIEM's
 * own category names instead, because correlation rules, gate rules, dashboards
 * and the compliance packs all key on that shared vocabulary — emitting
 * "iam.amazonaws.com" here would produce events no existing rule can match.
 */
function categoryFor(eventSource: string, eventName: string): string {
  const svc = eventSource.replace(/\.amazonaws\.com(\.cn)?$/i, "").toLowerCase();
  if (svc === "signin" || svc === "sso" || svc === "sso-directory") return "authentication";
  if (svc === "sts") return "authentication";
  if (svc === "iam" || svc === "identitystore" || svc === "organizations") {
    return /Policy|Permission|Role/i.test(eventName) ? "policy_change" : "account_management";
  }
  if (svc === "cloudtrail" || svc === "config" || svc === "guardduty" || svc === "securityhub" || svc === "logs") {
    return "security";
  }
  if (svc === "ec2" && /SecurityGroup|NetworkAcl|Vpc|Subnet|RouteTable|InternetGateway|FlowLogs/i.test(eventName)) {
    return "network";
  }
  if (svc === "kms" || svc === "secretsmanager" || svc === "acm") return "security";
  if (svc === "s3" && /Policy|Acl|PublicAccessBlock|Encryption/i.test(eventName)) return "policy_change";
  return "cloud";
}

/** Extract a human principal for the `user` column. */
function principalOf(ui: any): string {
  if (!ui || typeof ui !== "object") return "unknown";
  const sessionIssuer = ui.sessionContext?.sessionIssuer;
  if (typeof ui.arn === "string" && ui.arn) return ui.arn;
  if (typeof ui.userName === "string" && ui.userName) return ui.userName;
  if (sessionIssuer && typeof sessionIssuer.arn === "string" && sessionIssuer.arn) return sessionIssuer.arn;
  if (typeof ui.invokedBy === "string" && ui.invokedBy) return ui.invokedBy;
  if (typeof ui.principalId === "string" && ui.principalId) return ui.principalId;
  if (typeof ui.type === "string" && ui.type) return ui.type;
  return "unknown";
}

/**
 * CloudTrail puts a SERVICE PRINCIPAL in sourceIPAddress for service-initiated
 * calls ("cloudtrail.amazonaws.com", "AWS Internal", "ec2.amazonaws.com"), not an
 * address. Writing those into the sourceIp column poisons every IP-keyed
 * enrichment, geo lookup, watchlist and UEBA baseline downstream, so only
 * IP-shaped values are promoted; the rest are preserved in rawPayload.
 *
 * node:net's isIP() is the authoritative parser and is used instead of a
 * hand-rolled shape regex: the first cut here used
 * `/^(?:\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]{2,45}$/`, which happily accepted
 * `999.999.999.999` AND any short hex-only token (`abcdef`, `ace`, `dead`) —
 * exactly the garbage this function exists to keep out of the IP columns.
 */
function sourceIpOf(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const v = raw.trim();
  if (!v || v.length > 45) return undefined;
  return isIP(v) === 0 ? undefined : v;
}

const MAX_RAW_FIELD_CHARS = 32_768;

/**
 * requestParameters / responseElements are unbounded attacker-influenced blobs
 * (a PutBucketPolicy body, a Lambda environment, a 6 MB IAM policy document).
 * Storing them whole bloats every row and can exceed the ingest payload limits,
 * so oversized members are replaced with a bounded, clearly-marked preview.
 */
function clampNested(v: unknown): unknown {
  if (v == null) return undefined;
  let s: string;
  try { s = JSON.stringify(v); } catch { return undefined; }
  if (s.length <= MAX_RAW_FIELD_CHARS) return v;
  return { _truncated: true, _originalChars: s.length, preview: s.slice(0, 2048) };
}

export interface CloudTrailProvenance {
  /** "s3://bucket/key" or "cwlogs://<logGroup>/<logStream>" — chain of custody. */
  origin: string;
  collectorId: string;
  collectorName: string;
}

/**
 * Map one CloudTrail record to an IngestableLog.
 *
 * Returns null (and the caller counts it) for anything that is not recognizably a
 * CloudTrail record — a truncated object, a non-CloudTrail log group, an
 * operator who pointed the collector at the wrong prefix. Guessing a shape for
 * such input would manufacture fake security events, which is worse than
 * skipping them loudly.
 */
export function cloudTrailRecordToLog(rec: any, prov: CloudTrailProvenance): IngestableLog | null {
  if (!rec || typeof rec !== "object" || Array.isArray(rec)) return null;
  const eventName = typeof rec.eventName === "string" ? rec.eventName : "";
  const eventSource = typeof rec.eventSource === "string" ? rec.eventSource : "";
  if (!eventName && !eventSource) return null;

  const ts = Date.parse(String(rec.eventTime ?? ""));
  const timestamp = Number.isFinite(ts) ? new Date(ts) : new Date();

  const ui = rec.userIdentity ?? {};
  const principal = principalOf(ui);
  const ip = sourceIpOf(rec.sourceIPAddress);
  const errorCode = typeof rec.errorCode === "string" ? rec.errorCode : undefined;
  const errorMessage = typeof rec.errorMessage === "string" ? rec.errorMessage : undefined;
  const readOnly = rec.readOnly;
  const isRoot = ui?.type === "Root";
  const consoleLoginFailed =
    eventName === "ConsoleLogin" && String(rec.responseElements?.ConsoleLogin ?? "").toLowerCase() === "failure";
  const attack = ATTACK_BY_EVENT[eventName];
  const mutating = readOnly === false || (readOnly === undefined && HIGH_RISK_EVENTS.has(eventName));
  const highRisk = HIGH_RISK_EVENTS.has(eventName);

  // Severity ladder, most severe first. Rationale for each rung:
  //  - a refused call is the loudest thing in CloudTrail (credential probing,
  //    privilege discovery, a stolen key hitting a permission wall);
  //  - a successful *mutating* call on a defense-evasion / credential-creation
  //    API is the intrusion itself;
  //  - the root account performing ANY write is an operational red flag on its own
  //    (AWS' own guidance is that root is never used day to day).
  let level: IngestableLog["level"] = "info";
  if (errorCode && AUTH_FAILURE_CODES.test(errorCode)) level = "error";
  else if (consoleLoginFailed) level = "error";
  else if (attack && mutating) level = "error";
  else if (errorCode || errorMessage) level = "warn";
  else if (highRisk && mutating) level = "warn";
  else if (isRoot && mutating) level = "warn";

  const service = eventSource.replace(/\.amazonaws\.com(\.cn)?$/i, "") || "aws";
  const parts = [`CloudTrail: ${service ? `${service}:` : ""}${eventName || "UnknownEvent"} by ${principal}`];
  parts.push(`from ${ip ?? (typeof rec.sourceIPAddress === "string" && rec.sourceIPAddress ? rec.sourceIPAddress : "unknown")}`);
  if (rec.awsRegion) parts.push(`in ${String(rec.awsRegion)}`);
  let message = parts.join(" ");
  if (consoleLoginFailed) message += " [FAILED: ConsoleLogin failure]";
  else if (errorCode) message += ` [FAILED: ${errorCode}${errorMessage ? ` — ${String(errorMessage).slice(0, 200)}` : ""}]`;
  if (isRoot) message += " [ROOT ACCOUNT]";
  if (attack) message += ` [ATT&CK ${attack}]`;

  return {
    timestamp,
    source: INGEST_SOURCE,
    level,
    category: categoryFor(eventSource, eventName),
    message,
    sourceIp: ip,
    user: principal !== "unknown" ? principal : undefined,
    rawPayload: {
      // Normalized, first-class fields an analyst or a rule reaches for.
      eventName,
      eventSource,
      awsService: service,
      eventID: rec.eventID,
      eventType: rec.eventType,
      eventTime: rec.eventTime,
      eventVersion: rec.eventVersion,
      awsRegion: rec.awsRegion,
      recipientAccountId: rec.recipientAccountId,
      accountId: ui?.accountId ?? rec.recipientAccountId,
      userIdentityType: ui?.type,
      userName: ui?.userName,
      userArn: ui?.arn,
      principalId: ui?.principalId,
      invokedBy: ui?.invokedBy,
      mfaAuthenticated: ui?.sessionContext?.attributes?.mfaAuthenticated,
      sessionIssuerArn: ui?.sessionContext?.sessionIssuer?.arn,
      userAgent: typeof rec.userAgent === "string" ? rec.userAgent.slice(0, 1024) : undefined,
      sourceIPAddress: rec.sourceIPAddress,
      readOnly: rec.readOnly,
      managementEvent: rec.managementEvent,
      errorCode,
      errorMessage: errorMessage ? errorMessage.slice(0, 2048) : undefined,
      requestParameters: clampNested(rec.requestParameters),
      responseElements: clampNested(rec.responseElements),
      additionalEventData: clampNested(rec.additionalEventData),
      resources: clampNested(rec.resources),
      vpcEndpointId: rec.vpcEndpointId,
      tlsDetails: rec.tlsDetails,
      mitreTechnique: attack,
      isRootAccount: isRoot || undefined,
      // Provenance so an analyst can prove where an event came from.
      ctOrigin: prov.origin,
      ctCollectorId: prov.collectorId,
      ctCollectorName: prov.collectorName,
    },
  };
}

// ── Cursor shapes ─────────────────────────────────────────────────────────────

interface S3Cursor {
  v: 1;
  mode: "s3";
  /** UTC day (YYYY-MM-DD) the poll resumes from. */
  day: string;
  /** "<day>|<basePrefix>" → last key consumed under it (ListObjectsV2 start-after). */
  marks: Record<string, string>;
}

interface CwCursor {
  v: 1;
  mode: "cloudwatch";
  /** Inclusive lower bound (epoch ms) of the next FilterLogEvents window. */
  startTime: number;
  /** Set only when a poll stopped mid-token-chain, so the next poll resumes it. */
  nextToken?: string | null;
  /**
   * The window UPPER bound the stored nextToken was minted against.
   *
   * A FilterLogEvents nextToken is bound to the exact query that produced it. The
   * first cut stored only the token and then recomputed endTime as `now - lag` on
   * the resuming poll, so the continuation was replayed against a window that had
   * moved — AWS rejects that (InvalidParameterException) or, worse, honours the
   * token against a different range. Persisting the bound is what makes resuming a
   * chain across polls actually correct.
   */
  tokenEndTime?: number | null;
}

function parseCursor(raw: string | null, mode: CloudTrailMode): S3Cursor | CwCursor | null {
  if (!raw) return null;
  try {
    const c = JSON.parse(raw);
    if (!c || typeof c !== "object" || c.mode !== mode) return null;
    if (mode === "s3") {
      if (typeof c.day !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(c.day)) return null;
      return { v: 1, mode: "s3", day: c.day, marks: (c.marks && typeof c.marks === "object") ? c.marks : {} };
    }
    if (typeof c.startTime !== "number" || !Number.isFinite(c.startTime)) return null;
    return {
      v: 1,
      mode: "cloudwatch",
      startTime: c.startTime,
      nextToken: typeof c.nextToken === "string" ? c.nextToken : null,
      tokenEndTime: (typeof c.tokenEndTime === "number" && Number.isFinite(c.tokenEndTime)) ? c.tokenEndTime : null,
    };
  } catch {
    // A cursor we cannot parse (hand-edited, from an older schema) must not wedge
    // the collector — fall back to the cold-start lookback and log it upstream.
    return null;
  }
}

function utcDay(ms: number): string { return new Date(ms).toISOString().slice(0, 10); }
function addDays(day: string, n: number): string { return utcDay(Date.parse(`${day}T00:00:00Z`) + n * 86_400_000); }
/** "2026-07-31" → "2026/07/31/" (the CloudTrail S3 date partition). */
function dayPath(day: string): string { return `${day.replace(/-/g, "/")}/`; }

function numericExtra(c: CloudTrailCollector, key: string, dflt: number, min: number, max: number): number {
  const raw = c.extraConfig?.[key];
  const n = raw == null ? NaN : Number(raw);
  if (!Number.isFinite(n)) return dflt;
  return Math.min(Math.max(n, min), max);
}

// ── Ingest sink ───────────────────────────────────────────────────────────────

interface Sink {
  accepted: number;
  /** Everything not stored: gate-policy drops PLUS backpressure. Reporting only. */
  dropped: number;
  /** Backpressure ONLY — the subset that must hold the cursor. */
  shed: number;
  events: number;
  push(logs: IngestableLog[]): Promise<void>;
}

function makeSink(c: CloudTrailCollector, batchId: string): Sink {
  const sink: Sink = {
    accepted: 0,
    dropped: 0,
    shed: 0,
    events: 0,
    async push(logs: IngestableLog[]) {
      for (let i = 0; i < logs.length; i += INGEST_CHUNK) {
        const chunk = logs.slice(i, i + INGEST_CHUNK);
        const r = await processIngestedLogs(chunk, c.tenantId, batchId, INGEST_SOURCE);
        sink.accepted += r.accepted;
        sink.dropped += r.dropped;
        // ONLY backpressure counts against the cursor. A gate POLICY drop means
        // the event was evaluated and judged not worth storing — nothing was
        // lost, so re-reading the window recovers nothing and costs everything.
        sink.shed += r.backpressureDropped;
        sink.events += chunk.length;
      }
    },
  };
  return sink;
}

// ── Mode A: S3 ────────────────────────────────────────────────────────────────

interface DiscoveredPrefixes {
  bases: string[];
  dateLayout: boolean;
  /** True when MAX_PREFIX_BASES clipped the enumeration — some account×region
   *  prefixes exist in the bucket and are NOT being polled. Surfaced to the
   *  operator; an org trail silently truncated to its first 64 prefixes is
   *  missing accounts nobody would ever notice were missing. */
  truncated: boolean;
  /** Non-null when discovery FAILED (as opposed to legitimately finding nothing)
   *  and the lossy flat-scan fallback is in force. */
  degradedReason: string | null;
  at: number;
  ttlMs: number;
}
const _prefixCache = new Map<string, DiscoveredPrefixes>();
/** A failed discovery is retried far sooner than a good one is refreshed: the
 *  flat fallback it degrades to is documented as lossy for org trails, so
 *  parking on it for a full hour after one bad LIST is not acceptable. */
const FAILED_DISCOVERY_TTL_MS = 5 * 60_000;

async function listCommonPrefixes(c: CloudTrailCollector, creds: AwsCreds, prefix: string, cap: number): Promise<string[]> {
  const out: string[] = [];
  let token: string | null = null;
  for (let page = 0; page < 5 && out.length < cap; page++) {
    const params: Array<[string, string]> = [["prefix", prefix], ["delimiter", "/"], ["max-keys", "1000"]];
    if (token) params.push(["continuation-token", token]);
    const res: ListResult = await s3List(c, creds, params);
    for (const p of res.commonPrefixes) {
      if (out.length >= cap) break;
      out.push(p);
    }
    if (!res.isTruncated || !res.nextContinuationToken) break;
    token = res.nextContinuationToken;
  }
  return out;
}

/**
 * Work out the set of `…/CloudTrail/<region>/` prefixes to walk.
 *
 * Why not just list the whole bucket with one lexicographic watermark: a bucket
 * that receives an ORGANISATION trail holds interleaved keys for many accounts
 * and many regions. `start-after` skips everything at or below one key across the
 * ENTIRE listing, so a single global watermark taken from account B's newest
 * object would permanently skip objects that arrive later under account A —
 * silent, unbounded data loss that nobody notices until an incident.
 *
 * So the layout is discovered explicitly (one delimiter listing per level, cached
 * for an hour) and each account/region prefix gets its own per-day watermark.
 * Non-standard layouts (an operator who pointed the prefix straight at a date
 * folder, or a copied/re-exported bucket) fall back to a flat single-prefix scan;
 * that is reported honestly rather than pretending the fast path applied.
 */
async function discoverPrefixBases(c: CloudTrailCollector, creds: AwsCreds): Promise<DiscoveredPrefixes> {
  const cached = _prefixCache.get(c.id);
  if (cached && Date.now() - cached.at < cached.ttlMs) return cached;

  const root = normalizePrefix(c.prefix);
  const bases: string[] = [];
  let truncated = false;
  let degradedReason: string | null = null;
  try {
    const level1 = await listCommonPrefixes(c, creds, `${root}AWSLogs/`, MAX_PREFIX_BASES);
    const accountPrefixes: string[] = [];
    for (const p of level1) {
      const seg = p.replace(/\/$/, "").split("/").pop() ?? "";
      if (/^o-[a-z0-9]{10,34}$/i.test(seg)) {
        // Organisation trail: AWSLogs/<orgId>/<accountId>/CloudTrail/<region>/…
        const level2 = await listCommonPrefixes(c, creds, p, MAX_PREFIX_BASES);
        for (const a of level2) if (/^\d{12}$/.test(a.replace(/\/$/, "").split("/").pop() ?? "")) accountPrefixes.push(a);
      } else if (/^\d{12}$/.test(seg)) {
        accountPrefixes.push(p);
      }
      if (accountPrefixes.length >= MAX_PREFIX_BASES) { truncated = true; break; }
    }

    for (const acct of accountPrefixes) {
      if (bases.length >= MAX_PREFIX_BASES) { truncated = true; break; }
      // Listing `<acct>/CloudTrail/` naturally excludes the sibling
      // `CloudTrail-Digest/` and `CloudTrail-Insight/` trees, which are not
      // event objects and would only waste GETs.
      const regions = await listCommonPrefixes(c, creds, `${acct}CloudTrail/`, MAX_PREFIX_BASES - bases.length);
      for (const r of regions) {
        const seg = r.replace(/\/$/, "").split("/").pop() ?? "";
        if (isValidAwsRegion(seg)) bases.push(r);
      }
    }
    if (bases.length >= MAX_PREFIX_BASES) truncated = true;
  } catch (err: any) {
    // A THROTTLE is not a layout problem. The first cut caught everything here and
    // fell through to the flat lexicographic scan — which this function's own
    // header documents as silently lossy for an org trail — and then cached that
    // degraded mode for a full hour. So one 503 from S3 could quietly convert a
    // correct per-account walk into a lossy one for the next sixty minutes.
    // Retryable conditions now propagate: the scheduler backs off and the NEXT
    // poll re-discovers properly.
    if (err instanceof RetryableAwsError) throw err;
    // A durable failure (a prefix-scoped IAM policy that permits GET but not the
    // delimiter LIST, say) must not kill the poll — fall through to the flat scan,
    // but record WHY so the caller can put it in front of the operator.
    degradedReason = err?.message ?? String(err);
    log.warn(`[CloudTrail] Prefix discovery failed for collector ${c.id}: ${degradedReason}`, { tenantId: c.tenantId });
  }

  const dateLayout = bases.length > 0;
  const result: DiscoveredPrefixes = {
    bases: dateLayout ? bases : [root],
    dateLayout,
    truncated: dateLayout && truncated,
    degradedReason,
    at: Date.now(),
    // Only a clean, complete discovery earns the full TTL.
    ttlMs: (dateLayout && !degradedReason) ? PREFIX_DISCOVERY_TTL_MS : FAILED_DISCOVERY_TTL_MS,
  };
  _prefixCache.set(c.id, result);
  if (!result.dateLayout) {
    log.warn(
      `[CloudTrail] No AWSLogs/<account>/CloudTrail/<region>/ layout found under s3://${c.bucket}/${root} — ` +
      `falling back to a flat lexicographic scan of that prefix (slower, and correct only for a single-writer prefix).` +
      (degradedReason ? ` Discovery error: ${degradedReason}` : ""),
      { tenantId: c.tenantId },
    );
  } else if (result.truncated) {
    log.warn(
      `[CloudTrail] Prefix discovery for collector ${c.id} hit the ${MAX_PREFIX_BASES}-prefix cap — ` +
      `only the first ${bases.length} account×region prefixes will be polled; the rest are NOT ingested.`,
      { tenantId: c.tenantId },
    );
  }
  return result;
}

/** Parse one CloudTrail S3 object into logs. Throws only on transport errors. */
function objectToLogs(
  buf: Buffer,
  prov: CloudTrailProvenance,
): { logs: IngestableLog[]; skippedRecords: number; truncatedRecords: number } {
  let jsonText: string;
  // CloudTrail always gzips, but a re-exported/copied object may not. Sniff the
  // gzip magic instead of assuming, so a plain-JSON object still ingests.
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    // maxOutputLength is the zip-bomb guard: gunzipSync THROWS rather than
    // allocating when the decompressed stream exceeds it. Without it, a 1 MB
    // object crafted at a 1000:1 ratio allocates a gigabyte inside a sync call
    // and takes the whole event loop with it.
    jsonText = gunzipSync(buf, { maxOutputLength: MAX_DECOMPRESSED_BYTES }).toString("utf8");
  } else {
    if (buf.length > MAX_DECOMPRESSED_BYTES) throw new Error("uncompressed object exceeds the decompressed-size cap");
    jsonText = buf.toString("utf8");
  }

  const parsed = JSON.parse(jsonText);
  const records = Array.isArray(parsed?.Records) ? parsed.Records : (Array.isArray(parsed) ? parsed : null);
  if (!records) throw new Error('object contains no "Records" array — not a CloudTrail event file');

  const logs: IngestableLog[] = [];
  let skippedRecords = 0;
  const limit = Math.min(records.length, MAX_RECORDS_PER_OBJECT);
  for (let i = 0; i < limit; i++) {
    const mapped = cloudTrailRecordToLog(records[i], prov);
    if (mapped) logs.push(mapped); else skippedRecords++;
  }
  // Records past MAX_RECORDS_PER_OBJECT are DROPPED and unrecoverable (the
  // watermark is per-object, so there is no way to resume inside one). Report
  // that as its own count: the first cut folded it into `skippedRecords` and
  // told the operator those records "were not recognizable CloudTrail events",
  // which is a false explanation for a cap we imposed ourselves.
  const truncatedRecords = records.length > limit ? records.length - limit : 0;
  return { logs, skippedRecords, truncatedRecords };
}

async function pollS3Mode(
  c: CloudTrailCollector,
  creds: AwsCreds,
  sink: Sink,
  result: CloudTrailPollResult,
): Promise<string> {
  const prior = parseCursor(c.lastCursor, "s3") as S3Cursor | null;
  const lookbackHours = numericExtra(c, "lookbackHours", DEFAULT_LOOKBACK_HOURS, 1, 24 * 90);
  const objectBudget = numericExtra(c, "maxObjectsPerPoll", MAX_OBJECTS_PER_POLL, 1, 5_000);

  const today = utcDay(Date.now());
  let startDay = prior?.day ?? utcDay(Date.now() - lookbackHours * 3_600_000);
  if (startDay > today) startDay = today; // clock skew / a cursor from the future

  const days: string[] = [];
  for (let d = startDay; d <= today && days.length < MAX_DAYS_PER_POLL; d = addDays(d, 1)) days.push(d);
  if (days.length === 0) days.push(today);

  const discovered = await discoverPrefixBases(c, creds);
  // Both of these degrade coverage in ways an operator cannot see from the
  // outside — a flat scan silently drops interleaved org-trail accounts, and a
  // clipped enumeration silently omits whole accounts. They belong in
  // `failures` (which lands in last_error), not only in a log line nobody reads.
  if (!discovered.dateLayout) {
    result.failures.push(
      `no AWSLogs/<account>/CloudTrail/<region>/ layout under the configured prefix — using a flat lexicographic scan, ` +
      `which is only correct for a single-writer prefix` +
      (discovered.degradedReason ? ` (discovery error: ${discovered.degradedReason})` : ""),
    );
  } else if (discovered.truncated) {
    result.failures.push(
      `prefix discovery hit the ${MAX_PREFIX_BASES}-prefix cap — only ${discovered.bases.length} account×region prefixes ` +
      `are being polled and any beyond that are NOT being ingested`,
    );
  }
  const marks: Record<string, string> = { ...(prior?.marks ?? {}) };

  let objects = 0;
  let hitCap = false;
  /** Prefixes whose listing failed outright, and the first such error. */
  let unitFailures = 0;
  let firstUnitError: Error | null = null;
  /** Prefixes abandoned because an object could not be READ (403/KMS denial).
   *  Counted separately from a list failure so "listing works, reading doesn't" —
   *  the classic half-granted IAM policy — is still detected as total failure. */
  let blockedUnits = 0;
  let firstBlockedError: string | null = null;
  /** Set when a TRANSIENT failure interrupted a prefix — never advance the day
   *  past a prefix we could not finish, or its remaining objects are lost. */
  let interrupted = false;

  // The flat fallback has no date partitioning, so it is walked once with a
  // day-less watermark; the standard layout is walked day × prefix.
  const units: Array<{ markKey: string; listPrefix: string }> = discovered.dateLayout
    ? days.flatMap((day) => discovered.bases.map((base) => ({ markKey: `${day}|${base}`, listPrefix: `${base}${dayPath(day)}` })))
    : discovered.bases.map((base) => ({ markKey: `flat|${base}`, listPrefix: base }));

  outer:
  for (const unit of units) {
    let token: string | null = null;
    let startAfter: string | null = marks[unit.markKey] ?? null;

    for (let page = 0; page < MAX_LIST_PAGES; page++) {
      const params: Array<[string, string]> = [["prefix", unit.listPrefix], ["max-keys", "1000"]];
      if (token) params.push(["continuation-token", token]);
      else if (startAfter) params.push(["start-after", startAfter]);

      let listing: ListResult;
      try {
        listing = await s3List(c, creds, params);
        result.pagesRead++;
      } catch (err: any) {
        if (err instanceof RetryableAwsError) throw err; // scheduler backs off
        // A prefix we cannot list (deleted account folder, denied sub-prefix)
        // must not abort the other prefixes. Report it and move on.
        result.failures.push(`list ${unit.listPrefix} failed: ${err?.message ?? String(err)}`);
        log.warn(`[CloudTrail] List failed for ${unit.listPrefix}: ${err?.message ?? String(err)}`, { tenantId: c.tenantId });
        unitFailures++;
        if (!firstUnitError) firstUnitError = err instanceof Error ? err : new Error(String(err));
        interrupted = true;
        continue outer;
      }

      for (const obj of listing.objects) {
        if (objects >= objectBudget) { hitCap = true; break outer; }
        if (sink.events >= MAX_EVENTS_PER_POLL) { hitCap = true; break outer; }

        // Watermarks must advance in listing order, which is lexicographic and —
        // thanks to the date partition — chronological. Skipping a non-event key
        // still advances the mark, otherwise a stray README.txt at the head of a
        // prefix would be re-listed forever.
        if (!obj.key.endsWith(".json.gz") && !obj.key.endsWith(".json")) { marks[unit.markKey] = obj.key; continue; }
        if (obj.key.includes("/CloudTrail-Digest/") || obj.key.includes("/CloudTrail-Insight/")) { marks[unit.markKey] = obj.key; continue; }
        if (obj.size === 0) { marks[unit.markKey] = obj.key; continue; }
        if (obj.size > MAX_OBJECT_BYTES) {
          result.objectsSkipped++;
          result.failures.push(`skipped ${obj.key}: ${obj.size} bytes exceeds the ${MAX_OBJECT_BYTES}-byte object cap`);
          log.warn(`[CloudTrail] Skipping oversized object ${obj.key} (${obj.size} bytes)`, { tenantId: c.tenantId });
          marks[unit.markKey] = obj.key;
          continue;
        }

        let buf: Buffer;
        try {
          buf = await s3GetObject(c, creds, obj.key);
        } catch (err: any) {
          if (err instanceof RetryableAwsError) throw err;
          const msg = err?.message ?? String(err);
          // "Gone" and "not allowed" are NOT the same failure and must not share
          // a watermark policy.
          //
          // Gone (404 / NoSuchKey — lifecycle expiry, or the key was deleted
          // between LIST and GET) is terminal for that key: there is nothing left
          // to read, so advance or the prefix re-attempts a dead key forever.
          //
          // Not allowed (403 / AccessDenied / a KMS key policy that omits the SIEM
          // role) is the single most common half-configured CloudTrail IAM setup:
          // s3:ListBucket granted, s3:GetObject forgotten. The first cut advanced
          // the watermark on those too, so a poll would walk the whole day,
          // "skip" every object, and leave the mark past all of them — fixing the
          // IAM policy afterwards then recovered NOTHING, because the objects had
          // already been marked consumed. Hold the mark, abandon this prefix for
          // the cycle, and let last_error say exactly why.
          const denied = /\b(?:HTTP 40[13])\b|AccessDenied|AllAccessDisabled|InvalidAccessKeyId|SignatureDoesNotMatch|KMS\.?(?:AccessDenied|Disabled|NotFound)|InvalidObjectState/i.test(msg);
          result.objectsSkipped++;
          if (denied) {
            result.failures.push(`blocked reading ${obj.key}: ${msg} (watermark held — nothing after this key is skipped)`);
            log.error(
              `[CloudTrail] Cannot read ${obj.key} (${msg}) — holding the watermark so the backlog is still there ` +
              `once s3:GetObject / the KMS key policy is fixed`,
              { tenantId: c.tenantId },
            );
            interrupted = true;
            blockedUnits++;
            if (!firstBlockedError) firstBlockedError = msg;
            continue outer;
          }
          result.failures.push(`skipped ${obj.key}: ${msg}`);
          log.warn(`[CloudTrail] Skipping unreadable object ${obj.key}: ${msg}`, { tenantId: c.tenantId });
          marks[unit.markKey] = obj.key;
          objects++;
          continue;
        }

        // PARSE and INGEST are deliberately separate try blocks. They fail for
        // completely different reasons and only one of them may advance a
        // watermark: a parse failure means the OBJECT is bad (skip it), while an
        // ingest failure means the PIPELINE is bad (skipping would delete audit
        // events that still exist in S3).
        let logs: IngestableLog[];
        try {
          const parsedObject = objectToLogs(buf, {
            origin: `s3://${c.bucket}/${obj.key}`,
            collectorId: c.id,
            collectorName: c.name,
          });
          logs = parsedObject.logs;
          if (parsedObject.skippedRecords > 0) {
            result.failures.push(`${obj.key}: ${parsedObject.skippedRecords} record(s) were not recognizable CloudTrail events`);
          }
          if (parsedObject.truncatedRecords > 0) {
            result.failures.push(
              `${obj.key}: ${parsedObject.truncatedRecords} record(s) beyond the ${MAX_RECORDS_PER_OBJECT}-record per-object cap were DROPPED and cannot be recovered`,
            );
            log.error(
              `[CloudTrail] Object ${obj.key} carried more than ${MAX_RECORDS_PER_OBJECT} records; ` +
              `${parsedObject.truncatedRecords} were dropped`,
              { tenantId: c.tenantId },
            );
          }
        } catch (err: any) {
          // Gunzip failure / JSON parse failure / not-a-CloudTrail-object: the
          // object is unprocessable, not the poll. Log it loudly (an operator
          // watching a rising skip count learns their prefix is wrong) and move on.
          result.objectsSkipped++;
          result.failures.push(`skipped ${obj.key}: ${err?.message ?? String(err)}`);
          log.warn(`[CloudTrail] Skipping malformed object ${obj.key}: ${err?.message ?? String(err)}`, { tenantId: c.tenantId });
          marks[unit.markKey] = obj.key;
          objects++;
          continue;
        }

        if (logs.length > 0) {
          try {
            await sink.push(logs);
          } catch (err: any) {
            // processIngestedLogs threw — the durable queue, the batch writer or
            // the gate is down. These events were NOT stored. The first cut caught
            // this in the same block as a gunzip failure and advanced the mark,
            // which turned a transient Postgres blip into permanent, silent loss
            // of every CloudTrail event in the object. Stop here with the mark
            // still pointing BEFORE this object: everything already pushed keeps
            // its progress, and this object plus the rest of the prefix is re-read
            // next cycle.
            const msg = err?.message ?? String(err);
            result.failures.push(`ingest pipeline rejected ${obj.key}: ${msg} — watermark held, the object will be re-read`);
            log.error(
              `[CloudTrail] Ingest failed for ${obj.key}: ${msg} — holding the watermark (events NOT stored)`,
              { tenantId: c.tenantId, stack: err?.stack },
            );
            interrupted = true;
            break outer;
          }
        }
        result.objectsProcessed++;
        marks[unit.markKey] = obj.key;
        objects++;
      }

      if (!listing.isTruncated || !listing.nextContinuationToken) break;
      token = listing.nextContinuationToken;
      startAfter = null;
      if (page === MAX_LIST_PAGES - 1) {
        // Still truncated at the page cap: progress is preserved in `marks`, so
        // the next poll resumes exactly here. Do not advance the day.
        hitCap = true;
        result.notes.push(`${unit.listPrefix}: stopped at the ${MAX_LIST_PAGES}-page listing cap, resuming next poll`);
      }
    }
  }

  // Every prefix died: credentials revoked, bucket deleted, an SSRF rejection, an
  // IAM change, or s3:GetObject denied everywhere. Reporting a clean "0 events"
  // poll here would leave the operator believing AWS coverage is live while it
  // silently ingests nothing — so fail, which persists last_error and triggers the
  // scheduler's exponential backoff. Requiring objectsProcessed === 0 keeps a
  // partially-successful poll (some prefixes read, one denied) reporting its real
  // partial result instead of throwing away the progress it did make.
  const deadUnits = unitFailures + blockedUnits;
  if (deadUnits > 0 && deadUnits >= units.length && result.objectsProcessed === 0) {
    throw new Error(
      `every CloudTrail prefix failed (${deadUnits}/${units.length}); first error: ` +
      `${firstUnitError?.message ?? firstBlockedError ?? "unknown"}`,
    );
  }

  if (hitCap) {
    result.notes.push(`per-poll cap reached (${objects} objects, ${sink.events} events) — the backlog continues next cycle`);
  }

  // Day-pointer advance. Steady state parks on YESTERDAY, never today: CloudTrail
  // delivers an object minutes after the events in it occurred, so an object for
  // 23:58 UTC lands in yesterday's partition after midnight. Advancing the day
  // pointer to today at 00:00 would step over those stragglers permanently. The
  // per-prefix marks make re-listing yesterday nearly free (start-after skips
  // everything already consumed).
  const lastWalked = days[days.length - 1];
  let newDay = (hitCap || interrupted)
    ? days[0]
    : (lastWalked < today ? lastWalked : addDays(today, -1));
  if (newDay < startDay) newDay = startDay; // never regress
  if (newDay > today) newDay = today;

  // Prune marks outside the retained window, bounding cursor growth (an org trail
  // with 60 accounts × 30 regions would otherwise accumulate thousands of entries).
  const keep: Record<string, string> = {};
  const entries = Object.entries(marks).filter(([k]) => k.startsWith("flat|") || k.slice(0, 10) >= newDay);
  for (const [k, v] of entries.slice(-MAX_CURSOR_MARKS)) keep[k] = v;

  return JSON.stringify({ v: 1, mode: "s3", day: newDay, marks: keep } satisfies S3Cursor);
}

// ── Mode B: CloudWatch Logs ───────────────────────────────────────────────────

async function cloudWatchLogsApi(
  c: CloudTrailCollector,
  creds: AwsCreds,
  target: "FilterLogEvents" | "DescribeLogGroups",
  payload: Record<string, unknown>,
): Promise<any> {
  const suffix = c.region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
  const host = `logs.${c.region}.${suffix}`;
  const body = JSON.stringify(payload);
  const res = await awsRequest({
    service: "logs",
    region: c.region,
    creds,
    method: "POST",
    host,
    path: "/",
    headers: {
      "content-type": "application/x-amz-json-1.1",
      "x-amz-target": `Logs_20140328.${target}`,
    },
    body,
    maxBytes: MAX_API_RESPONSE_BYTES,
    timeoutMs: 45_000,
  });
  if (res.status !== 200) {
    const text = res.body.toString("utf8").slice(0, 2048);
    let awsType = "";
    let awsMsg = "";
    try {
      const j = JSON.parse(text);
      awsType = String(j.__type ?? j.code ?? "");
      awsMsg = String(j.message ?? j.Message ?? "");
    } catch { awsMsg = text.replace(/\s+/g, " "); }
    if (res.status === 429 || /ThrottlingException|TooManyRequests/i.test(awsType) || res.status >= 500) {
      throw new RetryableAwsError(`CloudWatch Logs ${target} throttled/unavailable (HTTP ${res.status}): ${awsType} ${awsMsg}`.trim());
    }
    throw new Error(`CloudWatch Logs ${target} failed (HTTP ${res.status}): ${awsType} ${awsMsg}`.trim());
  }
  return JSON.parse(res.body.toString("utf8"));
}

async function pollCloudWatchMode(
  c: CloudTrailCollector,
  creds: AwsCreds,
  sink: Sink,
  result: CloudTrailPollResult,
): Promise<string> {
  const prior = parseCursor(c.lastCursor, "cloudwatch") as CwCursor | null;
  const lookbackHours = numericExtra(c, "lookbackHours", DEFAULT_LOOKBACK_HOURS, 1, 24 * 30);
  // CloudWatch indexes a log event by its own `timestamp`, but ingestion is
  // asynchronous — an event can become visible to FilterLogEvents seconds to
  // minutes AFTER its timestamp. Querying right up to now() and then moving the
  // window start to now() would step over anything that lands late: permanent,
  // invisible loss. Holding the window's upper edge back by this lag trades a
  // small, bounded detection delay for not losing events. Tunable per collector.
  const lagMs = numericExtra(c, "ingestionLagSeconds", 120, 0, 3600) * 1000;

  const startTime = prior?.startTime ?? (Date.now() - lookbackHours * 3_600_000);
  let token: string | null = prior?.nextToken ?? null;

  // Resuming a token chain MUST replay the ORIGINAL window bound, not a freshly
  // computed one — see CwCursor.tokenEndTime. A token stored by an older build
  // (or a hand-edited cursor) has no bound to replay, so it is discarded rather
  // than paired with a window it was never minted against: startTime has not
  // advanced, so dropping the token re-reads the window (duplicates) instead of
  // stepping over its unread tail (loss).
  let windowEnd: number;
  if (token) {
    if (typeof prior?.tokenEndTime === "number" && Number.isFinite(prior.tokenEndTime) && prior.tokenEndTime > startTime) {
      windowEnd = prior.tokenEndTime;
    } else {
      result.notes.push("stored CloudWatch continuation token had no matching window bound — restarting the window (duplicates possible, no loss)");
      token = null;
      windowEnd = Date.now() - lagMs;
    }
  } else {
    windowEnd = Date.now() - lagMs;
  }
  const endTime = windowEnd;

  if (endTime <= startTime) {
    result.notes.push("no new CloudWatch window yet (ingestion-lag hold) — nothing polled");
    return JSON.stringify({
      v: 1, mode: "cloudwatch", startTime,
      nextToken: token, tokenEndTime: token ? endTime : null,
    } satisfies CwCursor);
  }

  const logGroupName = String(c.logGroup);
  let pages = 0;
  let unparsed = 0;
  let truncatedRecords = 0;
  let tokenRecoveryUsed = false;

  for (; pages < MAX_CW_PAGES; pages++) {
    const payload: Record<string, unknown> = {
      logGroupName,
      startTime,
      endTime,
      limit: 10_000,
      interleaved: true,
    };
    if (token) payload.nextToken = token;

    let data: any;
    try {
      data = await cloudWatchLogsApi(c, creds, "FilterLogEvents", payload);
    } catch (err: any) {
      const msg = err?.message ?? String(err);
      // CloudWatch continuation tokens expire (documented: 24h) and are rejected
      // outright afterwards. Without this recovery a collector that stopped
      // mid-chain and then sat idle overnight would fail on that dead token on
      // EVERY subsequent poll, back off to the 30-minute ceiling, and never ingest
      // another event — a wedged collector that still shows as "enabled".
      // startTime has not advanced, so restarting the window loses nothing.
      if (token && !tokenRecoveryUsed && !(err instanceof RetryableAwsError)
          && /InvalidParameter|ExpiredToken|InvalidToken|nextToken|token/i.test(msg)) {
        tokenRecoveryUsed = true;
        token = null;
        result.failures.push(`CloudWatch continuation token was rejected (${msg}); restarted the window from ${new Date(startTime).toISOString()}`);
        log.warn(`[CloudTrail] Stale FilterLogEvents token for ${logGroupName}: ${msg} — restarting the window`, { tenantId: c.tenantId });
        pages--; // this page was never read; don't spend a page-cap slot on it
        continue;
      }
      throw err;
    }
    result.pagesRead++;
    const events: any[] = Array.isArray(data?.events) ? data.events : [];

    // Accumulate with a bounded buffer and flush as we go. The first cut broke
    // out of this loop once `logs.length >= MAX_EVENTS_PER_POLL` and then, if
    // that page happened to be the last one, still advanced startTime to endTime
    // — abandoning the unread tail of the page permanently, because
    // FilterLogEvents has no way to resume INSIDE a page. A page is now always
    // consumed in full; the only stopping point is a page boundary, where the
    // token can actually carry the position forward.
    let logs: IngestableLog[] = [];
    for (const ev of events) {
      const raw = typeof ev?.message === "string" ? ev.message : "";
      if (!raw.trim()) continue;
      let parsed: any;
      try {
        parsed = JSON.parse(raw);
      } catch {
        // Not JSON — this log group is not carrying CloudTrail. Count it and move
        // on; inventing a CloudTrail shape for arbitrary text would fabricate
        // security events.
        unparsed++;
        continue;
      }
      const prov: CloudTrailProvenance = {
        origin: `cwlogs://${logGroupName}/${String(ev?.logStreamName ?? "unknown")}`,
        collectorId: c.id,
        collectorName: c.name,
      };
      const records = Array.isArray(parsed?.Records) ? parsed.Records : [parsed];
      if (records.length > MAX_RECORDS_PER_OBJECT) truncatedRecords += records.length - MAX_RECORDS_PER_OBJECT;
      for (const rec of records.slice(0, MAX_RECORDS_PER_OBJECT)) {
        const mapped = cloudTrailRecordToLog(rec, prov);
        if (mapped) logs.push(mapped); else unparsed++;
      }
      if (logs.length >= INGEST_CHUNK) { await sink.push(logs); logs = []; }
    }

    if (logs.length > 0) await sink.push(logs);

    token = typeof data?.nextToken === "string" && data.nextToken ? data.nextToken : null;
    if (!token) break;
    if (sink.events >= MAX_EVENTS_PER_POLL) {
      result.notes.push(`per-poll event cap (${MAX_EVENTS_PER_POLL}) reached — resuming from the same continuation token next cycle`);
      break;
    }
  }

  if (unparsed > 0) {
    result.failures.push(`${unparsed} log event(s) in ${logGroupName} were not CloudTrail records and were skipped`);
    log.warn(
      `[CloudTrail] ${unparsed} event(s) in log group ${logGroupName} are not CloudTrail records — ` +
      `check that this group is a CloudTrail delivery target`,
      { tenantId: c.tenantId },
    );
  }
  if (truncatedRecords > 0) {
    result.failures.push(
      `${truncatedRecords} record(s) beyond the ${MAX_RECORDS_PER_OBJECT}-record per-message cap were DROPPED and cannot be recovered`,
    );
    log.error(`[CloudTrail] Dropped ${truncatedRecords} over-cap record(s) from ${logGroupName}`, { tenantId: c.tenantId });
  }

  // Only close the window when the token chain is exhausted. Advancing startTime
  // while a token is still outstanding would abandon the rest of that chain —
  // FilterLogEvents does not guarantee global time ordering across log streams,
  // so the un-read remainder is NOT recoverable by a later timestamp query.
  if (token) {
    if (pages >= MAX_CW_PAGES) result.notes.push(`stopped at the ${MAX_CW_PAGES}-page cap; continuing from the stored token next poll`);
    // endTime travels WITH the token so the resuming poll replays the identical query.
    return JSON.stringify({ v: 1, mode: "cloudwatch", startTime, nextToken: token, tokenEndTime: endTime } satisfies CwCursor);
  }
  return JSON.stringify({ v: 1, mode: "cloudwatch", startTime: endTime, nextToken: null, tokenEndTime: null } satisfies CwCursor);
}

// ── Poll runner ───────────────────────────────────────────────────────────────

/**
 * Strip anything that looks like a credential out of a persisted error string.
 *
 * Redaction here has to be surgical, not enthusiastic. The first cut used
 * `([Bb]earer|[Tt]oken|[Aa]uth(?:orization)?)\s+\S+` — ANY word following the
 * literal word "token" or "auth" — which mangles the most common real AWS error
 * messages there are:
 *   "The security token included in the request is expired"
 *      → "The security token [REDACTED] request is expired"
 *   "The specified nextToken is invalid"
 *      → "The specified nextToken [REDACTED] invalid"
 * Those strings are what an operator reads out of last_error to work out what is
 * wrong, so destroying them defeats the whole point of persisting them. A secret
 * only ever appears after a scheme keyword (Bearer/Basic) or a `key: value` /
 * `key=value` delimiter, so match exactly those shapes.
 */
function sanitizeError(raw: string): string {
  return raw
    .replace(/(AKIA|ASIA)[0-9A-Z]{8,}/g, "$1[REDACTED]")
    // Scheme-prefixed credentials: "Bearer eyJ…", "Basic dXNlcjpwdw==".
    .replace(/\b(Bearer|Basic)\s+\S+/gi, "$1 [REDACTED]")
    // SigV4 material — both halves of an echoed Authorization header.
    .replace(/(Signature=)[0-9a-f]+/gi, "$1[REDACTED]")
    .replace(/(Credential=)\S+/gi, "$1[REDACTED]")
    // key=value / key: value forms only — never a bare word followed by prose.
    // ("authorization" is intentionally absent: its VALUE is already covered by
    // the Bearer/Basic/Credential=/Signature=/AKIA rules above, and including it
    // here only double-redacts the same string into noise.)
    .replace(
      /\b((?:secret|password|passphrase|credential|(?:session[_-]?|security[_-]?)?token|api[_-]?key|access[_-]?key)[a-z]*)\s*[:=]\s*\S+/gi,
      "$1=[REDACTED]",
    )
    .slice(0, 2000);
}

export async function runCloudTrailPoll(c: CloudTrailCollector): Promise<CloudTrailPollResult> {
  validateCollectorConfig(c);

  const result: CloudTrailPollResult = {
    eventsIngested: 0,
    eventsDropped: 0,
    objectsProcessed: 0,
    objectsSkipped: 0,
    pagesRead: 0,
    cursor: c.lastCursor,
    notes: [],
    failures: [],
  };

  if (c.lastCursor && !parseCursor(c.lastCursor, c.mode)) {
    // A cursor from the other mode (someone flipped s3 ↔ cloudwatch) or a corrupt
    // one: say so instead of silently re-ingesting the whole lookback window.
    result.notes.push("stored cursor was unreadable for this mode — restarting from the configured lookback window");
    log.warn(`[CloudTrail] Collector ${c.id} had an unusable cursor for mode ${c.mode}; restarting from lookback`, { tenantId: c.tenantId });
  }

  const creds = await resolveCredentials(c);
  const batchId = crypto.randomUUID();
  const sink = makeSink(c, batchId);

  const newCursor = c.mode === "s3"
    ? await pollS3Mode(c, creds, sink, result)
    : await pollCloudWatchMode(c, creds, sink, result);

  result.eventsIngested = sink.accepted;
  result.eventsDropped = sink.dropped;
  // `failures` carries raw AWS/driver error text and is returned verbatim by the
  // manual-poll endpoint. Run it through the same credential redaction the
  // persisted last_error uses, so an error string that happens to echo back a
  // signature or a token cannot leave the process through the API either.
  result.failures = result.failures.map(sanitizeError);

  // Zero-loss cursor gate. cloudApiPoller/edrCollectors pass batchLogWriter's
  // enqueueMany() drop count here, which is backpressure ONLY — but this poller
  // goes through processIngestedLogs, whose `dropped` ALSO counts events the gate
  // deliberately filtered. Passing that conflated number would be a live wedge,
  // not a conservative choice: CloudTrail is full of routine read-only Describe*/
  // List* calls that a noise gate is meant to discard, so a single policy drop
  // would hold the cursor forever, re-reading the same window every cycle and
  // re-duplicating everything it DID accept, without ever advancing. Gate on the
  // backpressure subset only — those events were genuinely not stored and a
  // re-read is the only way back.
  if (sink.shed > 0) {
    log.warn(
      `[CloudTrail] Collector "${c.name}" (${c.id}): ${sink.shed}/${sink.events} events shed by ingest ` +
      `backpressure — holding cursor to re-read next cycle (no data loss, duplicates possible)`,
      { tenantId: c.tenantId },
    );
    result.notes.push(`${sink.shed} event(s) shed by ingest backpressure — cursor held, window will be re-read`);
  }
  const policyFiltered = sink.dropped - sink.shed;
  if (policyFiltered > 0) {
    // Reported, never acted on: this is the gate doing its job.
    result.notes.push(`${policyFiltered} event(s) filtered by the ingest gate (policy) — cursor advances normally`);
  }
  const gated = nextPollCursor(sink.shed, newCursor, c.lastCursor);
  result.cursor = gated;

  await db.execute(sql`
    UPDATE cloudtrail_collectors SET
      last_cursor      = ${gated},
      events_collected = events_collected + ${sink.accepted},
      last_error       = ${result.failures.length > 0 ? sanitizeError(`${result.failures.length} problem(s) this poll: ${result.failures.slice(0, 3).join("; ")}`) : null}
    WHERE id = ${c.id}
  `);

  return result;
}

// ── Connectivity test ─────────────────────────────────────────────────────────

export interface CloudTrailTestResult {
  success: boolean;
  mode: CloudTrailMode;
  message: string;
  latencyMs: number;
  /** Extra facts the operator needs to diagnose a partial success. */
  details?: Record<string, unknown>;
}

/**
 * Validate credentials AND reachability for a config, saved or not.
 *
 * This deliberately distinguishes "your credentials work but the bucket/prefix
 * has no CloudTrail data" from "your credentials work" — a test that returns a
 * green tick for an empty or wrong prefix is exactly the kind of false assurance
 * that leaves an operator believing they have AWS coverage when they have none.
 */
export interface CloudTrailTestConfig {
  mode: CloudTrailMode;
  region: string;
  bucket?: string | null;
  prefix?: string | null;
  logGroup?: string | null;
  accessKeyId?: string | null;
  secretAccessKey?: string | null;
  roleArn?: string | null;
  id?: string;
  tenantId?: string;
  name?: string;
  extraConfig?: Record<string, string>;
}

export async function testCloudTrailConnectivity(config: CloudTrailTestConfig): Promise<CloudTrailTestResult> {
  const t0 = Date.now();
  // An UNSAVED test has no collector id, and the first cut used the literal
  // string "test" for all of them. _bucketRegionOverride / _prefixCache /
  // _assumedRoleCache are keyed by that id, so two tenants testing two different
  // unsaved buckets at the same time shared one cache slot — tenant A's learned
  // bucket region would be signed into tenant B's request. Mint a throwaway id
  // per invocation and tear its cache entries down in the finally.
  const ephemeralId = !config.id;
  const c: CloudTrailCollector = {
    id: config.id ?? `unsaved-${crypto.randomUUID()}`,
    tenantId: config.tenantId ?? "test",
    name: config.name ?? "test",
    mode: config.mode,
    bucket: config.bucket ?? null,
    prefix: config.prefix ?? null,
    region: config.region,
    logGroup: config.logGroup ?? null,
    accessKeyId: config.accessKeyId ?? null,
    secretAccessKey: config.secretAccessKey ?? null,
    roleArn: config.roleArn ?? null,
    enabled: true,
    pollInterval: 300,
    lastCursor: null,
    lastPolledAt: null,
    lastError: null,
    eventsCollected: 0,
    extraConfig: config.extraConfig ?? {},
    createdAt: new Date(),
  };

  try {
    validateCollectorConfig(c);
    const creds = await resolveCredentials(c);

    if (c.mode === "s3") {
      const root = normalizePrefix(c.prefix);
      // A delimiter LIST proves: credentials valid, bucket exists, region correct
      // (or auto-corrected), and s3:ListBucket granted on this prefix.
      const listing = await s3List(c, creds, [["prefix", `${root}AWSLogs/`], ["max-keys", "10"], ["delimiter", "/"]]);
      const effectiveRegion = _bucketRegionOverride.get(c.id) ?? c.region;
      const found = listing.commonPrefixes.length > 0 || listing.objects.length > 0;

      // Prove s3:GetObject too — ListBucket alone is a very common half-configured
      // IAM policy that reports "connected" and then never reads a single object.
      //
      // The first cut looked for a probe key in the DELIMITED listing above, which
      // by construction returns only CommonPrefixes (`AWSLogs/<account>/`) and
      // essentially never a `.json.gz` — so the GetObject probe silently never ran
      // and "objectReadable" was always undefined while the code claimed to have
      // proven read access. Descend one level, undelimited, to find a real object.
      let getOk: boolean | undefined;
      let getDetail: string | undefined;
      let probeKey: string | undefined = listing.objects.find((o) => o.key.endsWith(".json.gz"))?.key;
      if (!probeKey && listing.commonPrefixes.length > 0) {
        try {
          const deep = await s3List(c, creds, [["prefix", listing.commonPrefixes[0]], ["max-keys", "100"]]);
          probeKey = deep.objects.find((o) => o.key.endsWith(".json.gz") || o.key.endsWith(".json"))?.key;
        } catch (err: any) {
          getDetail = `could not list ${listing.commonPrefixes[0]}: ${err?.message ?? String(err)}`;
        }
      }
      if (probeKey) {
        try { await s3GetObject(c, creds, probeKey); getOk = true; }
        catch (err: any) { getOk = false; getDetail = err?.message ?? String(err); }
      }

      // A green tick here means "this collector will actually ingest CloudTrail".
      // Anything less is reported as a failure: an operator who sees success for a
      // prefix that resolves to nothing, or for credentials that can list but not
      // read, believes they have AWS audit coverage when they have none — which is
      // strictly worse than having no collector at all, because it stops them
      // looking. (The first cut hard-coded success: true on every non-throwing
      // path, including both of these.)
      const success = found && getOk !== false;
      let message: string;
      if (!found) {
        message = `Credentials valid for s3://${c.bucket}, but no AWSLogs/ prefix exists under "${root}" — nothing will be ingested until the prefix matches the trail's actual S3 layout`;
      } else if (getOk === false) {
        message = `s3:ListBucket works for s3://${c.bucket}/${root} but s3:GetObject was DENIED on ${probeKey} (${getDetail ?? "no detail"}) — objects cannot be read, so no events will be ingested`;
      } else if (getOk === undefined) {
        message = `Connected to s3://${c.bucket}/${root} — CloudTrail layout found, but no object was available to verify s3:GetObject${getDetail ? ` (${getDetail})` : ""}; read access is UNPROVEN`;
      } else {
        message = `Connected to s3://${c.bucket}/${root} — CloudTrail layout found and an object was read successfully`;
      }
      return {
        success,
        mode: "s3",
        latencyMs: Date.now() - t0,
        message,
        details: {
          region: effectiveRegion,
          regionAutoCorrected: effectiveRegion !== c.region,
          prefixesFound: listing.commonPrefixes.slice(0, 10),
          objectReadable: getOk,
          objectReadError: getDetail,
          probedKey: probeKey,
        },
      };
    }

    const data = await cloudWatchLogsApi(c, creds, "DescribeLogGroups", {
      logGroupNamePrefix: c.logGroup,
      limit: 10,
    });
    const groups: any[] = Array.isArray(data?.logGroups) ? data.logGroups : [];
    const exact = groups.find((g) => g?.logGroupName === c.logGroup);
    return {
      success: Boolean(exact),
      mode: "cloudwatch",
      latencyMs: Date.now() - t0,
      message: exact
        ? `Connected to CloudWatch log group ${c.logGroup} in ${c.region}`
        : `Credentials valid, but log group "${c.logGroup}" does not exist in ${c.region}` +
          (groups.length ? ` (closest matches: ${groups.slice(0, 3).map((g) => g.logGroupName).join(", ")})` : ""),
      details: { storedBytes: exact?.storedBytes, retentionInDays: exact?.retentionInDays },
    };
  } catch (err: any) {
    return {
      success: false,
      mode: c.mode,
      latencyMs: Date.now() - t0,
      message: sanitizeError(err instanceof Error ? err.message : String(err)),
    };
  } finally {
    // Never let a throwaway test id leave residue in the per-collector caches.
    if (ephemeralId) {
      _bucketRegionOverride.delete(c.id);
      _prefixCache.delete(c.id);
      invalidateCredCache(c.id);
    }
  }
}

// ── CRUD ──────────────────────────────────────────────────────────────────────

export async function listCloudTrailCollectors(tenantId: string): Promise<CloudTrailCollector[]> {
  await ensureSchema();
  const res = await db.execute(
    sql`SELECT * FROM cloudtrail_collectors WHERE tenant_id = ${tenantId} ORDER BY created_at DESC`,
  );
  return rowsOf(res).map(rowToCollector);
}

/** Always tenant-scoped: an id alone is not authorization. */
export async function getCloudTrailCollector(id: string, tenantId: string): Promise<CloudTrailCollector | null> {
  await ensureSchema();
  const res = await db.execute(
    sql`SELECT * FROM cloudtrail_collectors WHERE id = ${id} AND tenant_id = ${tenantId}`,
  );
  const rows = rowsOf(res);
  return rows.length ? rowToCollector(rows[0]) : null;
}

export interface CloudTrailCollectorInput {
  tenantId: string;
  name: string;
  mode: CloudTrailMode;
  bucket?: string | null;
  prefix?: string | null;
  region: string;
  logGroup?: string | null;
  accessKeyId?: string | null;
  secretAccessKey?: string | null;
  roleArn?: string | null;
  enabled?: boolean;
  pollInterval?: number;
  extraConfig?: Record<string, string>;
}

/** Credential fields a CloudTrail response masks, so a create can be handed one. */
const CLOUDTRAIL_SECRET_FIELDS = ["secretAccessKey"] as const;

export async function createCloudTrailCollector(input: CloudTrailCollectorInput): Promise<CloudTrailCollector> {
  await ensureSchema();
  // A create has no stored secret to fall back on, so a placeholder posted here
  // is encrypted and stored AS the credential — the collector then signs every
  // AWS request with "***" while the API reports hasSecretAccessKey: true. The
  // realistic path is cloning: GET an existing collector (masked), save as new.
  const masked = maskedFieldError(input as any, CLOUDTRAIL_SECRET_FIELDS)
    ?? (maskedConfigKey(input.extraConfig, (k) => EXTRA_CONFIG_SECRET_KEY_RE.test(k))
        ? `extraConfig.${maskedConfigKey(input.extraConfig, (k) => EXTRA_CONFIG_SECRET_KEY_RE.test(k))} is the redaction placeholder shown in API responses, not a credential — supply the real value`
        : null);
  if (masked) throw new Error(masked);
  validateCollectorConfig({
    mode: input.mode,
    bucket: input.bucket ?? null,
    prefix: input.prefix ?? null,
    region: input.region,
    logGroup: input.logGroup ?? null,
  });

  const res = await db.execute(sql`
    INSERT INTO cloudtrail_collectors
      (tenant_id, name, mode, bucket, prefix, region, log_group, access_key_id, secret_access_key,
       role_arn, enabled, poll_interval, extra_config)
    VALUES
      (${input.tenantId}, ${input.name}, ${input.mode}, ${input.bucket ?? null},
       ${normalizePrefix(input.prefix) || null}, ${input.region}, ${input.logGroup ?? null},
       ${input.accessKeyId ?? null},
       ${input.secretAccessKey ? encryptField(input.secretAccessKey) : null},
       ${input.roleArn ?? null}, ${input.enabled !== false},
       ${Math.max(MIN_POLL_INTERVAL_SEC, Number(input.pollInterval ?? 300))},
       ${JSON.stringify(encryptExtraConfig(input.extraConfig ?? {}))}::jsonb)
    RETURNING *
  `);
  const row = rowsOf(res)[0];
  // A RETURNING that came back empty means the row was NOT written (a rule/trigger
  // swallowed it, a read-only replica). Say so instead of dereferencing undefined
  // and reporting a half-built collector object to the operator.
  if (!row) throw new Error("CloudTrail collector insert returned no row — the collector was not created");
  const created = rowToCollector(row);
  if (_running && created.enabled) scheduleCollector(created);
  return created;
}

export type CloudTrailCollectorUpdate = Partial<Omit<CloudTrailCollectorInput, "tenantId">>;

export async function updateCloudTrailCollector(
  id: string,
  tenantId: string,
  data: CloudTrailCollectorUpdate,
): Promise<CloudTrailCollector | null> {
  await ensureSchema();
  const existing = await getCloudTrailCollector(id, tenantId);
  if (!existing) return null;

  // Validate the MERGED config, not the patch: changing only `mode` on a
  // collector that has a bucket but no log group must fail loudly here rather
  // than at the next poll.
  validateCollectorConfig({
    mode: data.mode ?? existing.mode,
    bucket: data.bucket !== undefined ? data.bucket : existing.bucket,
    prefix: data.prefix !== undefined ? data.prefix : existing.prefix,
    region: data.region ?? existing.region,
    logGroup: data.logGroup !== undefined ? data.logGroup : existing.logGroup,
  });

  const sets: string[] = [];
  const vals: unknown[] = [];
  const set = (col: string, v: unknown, cast = "") => { sets.push(`${col} = $${vals.push(v)}${cast}`); };

  if (data.name !== undefined) set("name", data.name);
  if (data.mode !== undefined) set("mode", data.mode);
  if (data.bucket !== undefined) set("bucket", data.bucket);
  if (data.prefix !== undefined) set("prefix", normalizePrefix(data.prefix) || null);
  if (data.region !== undefined) set("region", data.region);
  if (data.logGroup !== undefined) set("log_group", data.logGroup);
  if (data.accessKeyId !== undefined) set("access_key_id", data.accessKeyId);
  if (data.secretAccessKey !== undefined) {
    set("secret_access_key", data.secretAccessKey ? encryptField(data.secretAccessKey) : null);
  }
  if (data.roleArn !== undefined) set("role_arn", data.roleArn);
  if (data.enabled !== undefined) set("enabled", data.enabled);
  if (data.pollInterval !== undefined) set("poll_interval", Math.max(MIN_POLL_INTERVAL_SEC, Number(data.pollInterval)));
  if (data.extraConfig !== undefined) set("extra_config", JSON.stringify(encryptExtraConfig(data.extraConfig)), "::jsonb");

  // Any change to bucket/prefix/region/mode invalidates the watermark shape and
  // the discovered layout — carrying the old cursor over would either re-ingest
  // the world or (worse) skip everything before a stale key.
  const cursorInvalidating =
    data.mode !== undefined && data.mode !== existing.mode ||
    data.bucket !== undefined && data.bucket !== existing.bucket ||
    data.prefix !== undefined && normalizePrefix(data.prefix) !== normalizePrefix(existing.prefix) ||
    data.logGroup !== undefined && data.logGroup !== existing.logGroup;
  if (cursorInvalidating) set("last_cursor", null);

  if (sets.length === 0) return existing;

  vals.push(id, tenantId);
  const result = await pool.query(
    `UPDATE cloudtrail_collectors SET ${sets.join(", ")} WHERE id = $${vals.length - 1} AND tenant_id = $${vals.length} RETURNING *`,
    vals,
  );
  const rows: Record<string, unknown>[] = result.rows ?? [];
  if (rows.length === 0) return null;

  const updated = rowToCollector(rows[0]);
  invalidateCredCache(id);
  _prefixCache.delete(id);
  _bucketRegionOverride.delete(id);
  if (_running) {
    unscheduleCollector(id);
    if (updated.enabled) scheduleCollector(updated);
  }
  return updated;
}

export async function deleteCloudTrailCollector(id: string, tenantId: string): Promise<boolean> {
  await ensureSchema();
  const res = await db.execute(
    sql`DELETE FROM cloudtrail_collectors WHERE id = ${id} AND tenant_id = ${tenantId} RETURNING id`,
  );
  const deleted = rowsOf(res).length > 0;
  if (deleted) {
    unscheduleCollector(id);
    invalidateCredCache(id);
    _prefixCache.delete(id);
    _bucketRegionOverride.delete(id);
  }
  return deleted;
}

// ── Scheduler ─────────────────────────────────────────────────────────────────

const _timers = new Map<string, NodeJS.Timeout>();
const _failureCounts = new Map<string, number>();
const _inFlight = new Set<string>();
let _running = false;

async function loadEnabledCollectors(): Promise<CloudTrailCollector[]> {
  const res = await db.execute(sql.raw("SELECT * FROM cloudtrail_collectors WHERE enabled = true"));
  return rowsOf(res).map(rowToCollector);
}

async function loadCollectorAnyTenant(id: string): Promise<CloudTrailCollector | null> {
  const res = await db.execute(sql`SELECT * FROM cloudtrail_collectors WHERE id = ${id}`);
  const rows = rowsOf(res);
  return rows.length ? rowToCollector(rows[0]) : null;
}

async function persistLastError(id: string, message: string): Promise<void> {
  await db.execute(sql`
    UPDATE cloudtrail_collectors SET last_polled_at = now(), last_error = ${sanitizeError(message)} WHERE id = ${id}
  `);
}

function scheduleCollector(c: CloudTrailCollector): void {
  if (_timers.has(c.id)) return;
  const baseIntervalMs = Math.max(MIN_POLL_INTERVAL_SEC * 1000, (c.pollInterval ?? 300) * 1000);

  const runOnce = async () => {
    try {
      const fresh = await loadCollectorAnyTenant(c.id);
      if (!fresh || !fresh.enabled) { unscheduleCollector(c.id); return; }

      // In-process overlap guard: an S3 backfill can easily outrun its interval,
      // and a second concurrent run would read the SAME watermark window and
      // re-ingest everything the first run is still working through.
      if (_inFlight.has(c.id)) {
        log.debug(`[CloudTrail] Skip ${fresh.name} — previous poll still running`);
        return;
      }

      // Cross-node claim (mirrors edrCollectors/cloudApiPoller): on a multi-node
      // cluster sharing one Postgres, every node has its own timer for the same
      // collector. Without an atomic claim each node lists the same prefix and
      // ingests the same objects — duplicate security_logs rows plus duplicated
      // S3 GET spend. Flipping last_polled_at only while the collector is still
      // due means exactly one node wins per window.
      const intervalSec = Math.max(MIN_POLL_INTERVAL_SEC, fresh.pollInterval ?? 300);
      const claimed = await db.execute(sql`
        UPDATE cloudtrail_collectors SET last_polled_at = NOW()
        WHERE id = ${c.id}
          AND (last_polled_at IS NULL OR last_polled_at + (${intervalSec} * interval '1 second') <= NOW())
        RETURNING id
      `);
      if (rowsOf(claimed).length === 0) {
        log.debug(`[CloudTrail] Skip ${fresh.name} — claimed by another node/run`);
        return;
      }

      _inFlight.add(c.id);
      let res: CloudTrailPollResult;
      try {
        res = await runCloudTrailPoll(fresh);
      } finally {
        _inFlight.delete(c.id);
      }
      _failureCounts.delete(c.id);
      log.info(
        `[CloudTrail] Polled ${fresh.name} (${fresh.mode}) — ${res.eventsIngested} event(s) ingested, ` +
        `${res.objectsProcessed} object(s), ${res.objectsSkipped} skipped`,
        { tenantId: fresh.tenantId },
      );
    } catch (err: any) {
      const msg = sanitizeError(err instanceof Error ? err.message : String(err));
      persistLastError(c.id, msg).catch((dbErr: any) => {
        log.warn(`[CloudTrail] Failed to persist last_error for ${c.id}: ${dbErr?.message ?? String(dbErr)}`);
      });

      let backoffMs: number;
      if (err instanceof RetryableAwsError && err.retryAfterMs) {
        backoffMs = Math.min(err.retryAfterMs, MAX_BACKOFF_MS);
        log.warn(`[CloudTrail] ${c.name} throttled — pausing ${Math.round(backoffMs / 1000)}s: ${msg}`);
      } else {
        const failures = (_failureCounts.get(c.id) ?? 0) + 1;
        _failureCounts.set(c.id, failures);
        backoffMs = Math.min(baseIntervalMs * Math.pow(2, failures - 1), MAX_BACKOFF_MS);
        log.warn(`[CloudTrail] Poll error ${c.name} (attempt ${failures}, next try in ${Math.round(backoffMs / 1000)}s): ${msg}`);
      }

      unscheduleCollector(c.id);
      const retry = setTimeout(() => {
        _timers.delete(c.id);
        if (_running) scheduleCollector(c);
      }, backoffMs);
      if (retry.unref) retry.unref();
      _timers.set(c.id, retry as any);
    }
  };

  const timer = setInterval(runOnce, baseIntervalMs);
  if (timer.unref) timer.unref();
  _timers.set(c.id, timer);
}

function unscheduleCollector(id: string): void {
  const t = _timers.get(id);
  if (t) { clearInterval(t); clearTimeout(t); _timers.delete(id); }
}

export function startCloudTrailPollers(): void {
  if (_running) return;
  _running = true;
  ensureSchema()
    .then(async () => {
      try {
        const collectors = await loadEnabledCollectors();
        for (const c of collectors) scheduleCollector(c);
        log.info(`[CloudTrail] Started ${collectors.length} collector(s)`);
      } catch (err: any) {
        log.warn(`[CloudTrail] Failed to load collectors on startup: ${err?.message ?? String(err)}`, { stack: err?.stack });
      }
    })
    .catch((err: any) => {
      log.warn(`[CloudTrail] Schema setup failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    });
}

export function stopCloudTrailPollers(): void {
  _running = false;
  for (const id of Array.from(_timers.keys())) unscheduleCollector(id);
  log.info("[CloudTrail] All collectors stopped");
}

// ── REST surface ──────────────────────────────────────────────────────────────

const SECRET_MASK = "***";

/**
 * Never return a secret. `hasSecretAccessKey` tells the UI whether one is set
 * without disclosing it, so the form can show "configured" honestly.
 *
 * accessKeyId is deliberately NOT masked: an AKIA id is an identifier, not a
 * credential (it is useless without the secret), and an operator who cannot see
 * which key a collector uses cannot rotate it. This mirrors how edrCollectors
 * exposes clientId while masking clientSecret.
 */
function maskExtraConfig(cfg: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(cfg ?? {})) {
    out[k] = (EXTRA_CONFIG_SECRET_KEY_RE.test(k) && v != null && v !== "") ? SECRET_MASK : v;
  }
  return out;
}

function maskCollector(c: CloudTrailCollector) {
  return {
    ...c,
    secretAccessKey: c.secretAccessKey ? SECRET_MASK : null,
    hasSecretAccessKey: Boolean(c.secretAccessKey),
    extraConfig: maskExtraConfig(c.extraConfig),
  };
}

const modeSchema = z.enum(["s3", "cloudwatch"]);

const createSchema = z.object({
  name: z.string().min(1).max(200),
  mode: modeSchema,
  bucket: z.string().max(63).nullable().optional(),
  prefix: z.string().max(900).nullable().optional(),
  region: z.string().min(3).max(32),
  logGroup: z.string().max(512).nullable().optional(),
  accessKeyId: z.string().max(128).nullable().optional(),
  secretAccessKey: z.string().max(256).nullable().optional(),
  roleArn: z.string().max(2048).nullable().optional(),
  enabled: z.boolean().optional(),
  pollInterval: z.number().int().min(MIN_POLL_INTERVAL_SEC).max(86_400).optional(),
  extraConfig: z.record(z.string(), z.string()).optional(),
}).strict();

const updateSchema = partialForPatch(createSchema).strict();

const router = Router();
router.use(isAuthenticated);
router.use(enforceTenantIsolation);

function tenantOf(req: Request): string | null {
  return (req as any).tenantId || (req as any).user?.tenantId || null;
}

router.get("/", async (req: Request, res: Response) => {
  try {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(403).json({ message: "Tenant context required" });
    const list = await listCloudTrailCollectors(tenantId);
    res.json(list.map(maskCollector));
  } catch (err: any) {
    log.error(`GET /api/cloudtrail-collectors failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ message: "Failed to list CloudTrail collectors" });
  }
});

router.get("/:id", async (req: Request, res: Response) => {
  try {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(403).json({ message: "Tenant context required" });
    const c = await getCloudTrailCollector(req.params.id, tenantId);
    if (!c) return res.status(404).json({ message: "CloudTrail collector not found" });
    res.json(maskCollector(c));
  } catch (err: any) {
    log.error(`GET /api/cloudtrail-collectors/:id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ message: "Internal server error" });
  }
});

router.post("/", requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(403).json({ message: "Tenant context required" });
    const parsed = createSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ message: "Invalid collector", errors: parsed.error.flatten() });
    const created = await createCloudTrailCollector({ ...parsed.data, tenantId });
    res.status(201).json(maskCollector(created));
  } catch (err: any) {
    // Validation failures carry an operator-actionable message ("Invalid S3
    // bucket name …") — return it rather than a generic 400, or the operator has
    // no way to know which field is wrong.
    log.warn(`POST /api/cloudtrail-collectors failed: ${err?.message ?? String(err)}`);
    res.status(400).json({ message: err?.message ?? "Failed to create CloudTrail collector" });
  }
});

router.put("/:id", requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(403).json({ message: "Tenant context required" });
    const parsed = updateSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ message: "Invalid update", errors: parsed.error.flatten() });

    const data: CloudTrailCollectorUpdate = { ...parsed.data };
    // The GET masks the secret, so a naive edit-and-save round-trip would post
    // "***" back and overwrite the real key with the mask. Treat the mask as
    // "unchanged" instead of destroying the credential.
    if (data.secretAccessKey === SECRET_MASK) delete data.secretAccessKey;
    // Same hazard inside extraConfig: a masked value posted back would overwrite
    // the stored secret with the literal mask string.
    if (data.extraConfig) {
      const stored = (await getCloudTrailCollector(req.params.id, tenantId))?.extraConfig ?? {};
      for (const k of Object.keys(data.extraConfig)) {
        if (data.extraConfig[k] !== SECRET_MASK) continue;
        // A placeholder for a key that IS stored means "unchanged". For a key
        // that is NOT stored there is nothing to restore, and letting it through
        // would save the literal mask as that secret — the create-time defect,
        // reachable from an update. Refuse it the same way create does.
        if (stored[k] === undefined) {
          return res.status(400).json({ message: `extraConfig.${k} is the redaction placeholder shown in API responses, not a credential — supply the real value` });
        }
        data.extraConfig[k] = stored[k];
      }
    }

    const updated = await updateCloudTrailCollector(req.params.id, tenantId, data);
    if (!updated) return res.status(404).json({ message: "CloudTrail collector not found" });
    res.json(maskCollector(updated));
  } catch (err: any) {
    log.warn(`PUT /api/cloudtrail-collectors/:id failed: ${err?.message ?? String(err)}`);
    res.status(400).json({ message: err?.message ?? "Failed to update CloudTrail collector" });
  }
});

router.delete("/:id", requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(403).json({ message: "Tenant context required" });
    const ok = await deleteCloudTrailCollector(req.params.id, tenantId);
    if (!ok) return res.status(404).json({ message: "CloudTrail collector not found" });
    res.json({ success: true });
  } catch (err: any) {
    log.error(`DELETE /api/cloudtrail-collectors/:id failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ message: "Failed to delete CloudTrail collector" });
  }
});

router.post("/:id/test", requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(403).json({ message: "Tenant context required" });
    const c = await getCloudTrailCollector(req.params.id, tenantId);
    if (!c) return res.status(404).json({ message: "CloudTrail collector not found" });
    const result = await testCloudTrailConnectivity(c);
    res.status(result.success ? 200 : 502).json(result);
  } catch (err: any) {
    log.error(`POST /api/cloudtrail-collectors/:id/test failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ message: "Connectivity test failed to run" });
  }
});

/** Test an UNSAVED config, so an operator can validate before persisting keys. */
router.post("/test", requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(403).json({ message: "Tenant context required" });
    const parsed = createSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ message: "Invalid collector", errors: parsed.error.flatten() });
    const d = parsed.data;
    const result = await testCloudTrailConnectivity({
      tenantId,
      name: d.name,
      mode: d.mode,
      region: d.region,
      bucket: d.bucket ?? null,
      prefix: d.prefix ?? null,
      logGroup: d.logGroup ?? null,
      accessKeyId: d.accessKeyId ?? null,
      secretAccessKey: d.secretAccessKey ?? null,
      roleArn: d.roleArn ?? null,
      extraConfig: d.extraConfig ?? {},
    });
    res.status(result.success ? 200 : 502).json(result);
  } catch (err: any) {
    log.error(`POST /api/cloudtrail-collectors/test failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ message: "Connectivity test failed to run" });
  }
});

/** Manual poll — deliberately bypasses the cross-node claim (an operator asking
 *  for a poll should get one now), but still honours the in-process overlap guard. */
router.post("/:id/poll", requireAdmin, async (req: Request, res: Response) => {
  try {
    const tenantId = tenantOf(req);
    if (!tenantId) return res.status(403).json({ message: "Tenant context required" });
    const c = await getCloudTrailCollector(req.params.id, tenantId);
    if (!c) return res.status(404).json({ message: "CloudTrail collector not found" });
    if (_inFlight.has(c.id)) return res.status(409).json({ message: "A poll for this collector is already running" });

    _inFlight.add(c.id);
    try {
      const result = await runCloudTrailPoll(c);
      res.json(result);
    } finally {
      _inFlight.delete(c.id);
    }
  } catch (err: any) {
    const msg = sanitizeError(err instanceof Error ? err.message : String(err));
    log.warn(`POST /api/cloudtrail-collectors/:id/poll failed: ${msg}`);
    // Report the real failure — a manual poll that returns 200 on a broken
    // collector is exactly the false assurance this project refuses to ship.
    res.status(502).json({ message: msg });
  }
});

export const cloudTrailRouter = router;
export default router;

/** Mount the CRUD surface. Call from routes.ts (see wiringNeeded). */
export function registerCloudTrailRoutes(app: Express): void {
  app.use("/api/cloudtrail-collectors", apiLimiter, router);
  log.info("CloudTrail collector API mounted at /api/cloudtrail-collectors");
}
