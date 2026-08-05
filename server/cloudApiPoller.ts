/**
 * Cloud API Poller — pull-based log ingestion for cloud_api type sources.
 *
 * Runs every 60 seconds, checks which cloud_api sources are due for polling,
 * fetches logs from their configured API endpoint, and injects them through
 * the batchLogWriter pipeline.
 *
 * Auth modes supported via pollCredentials.authType:
 *   bearer   — Authorization: Bearer <token>
 *   api_key  — configured header name (default X-API-Key)
 *   basic    — Base64-encoded username:password
 *   custom   — arbitrary header key/value pairs
 *
 * Pagination: after each fetch, pollCursor is updated with the last event's
 * ISO timestamp or event ID so subsequent polls only fetch new events.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { logIngestionSources } from "@shared/schema";
import { eq, and, lte, sql, or, isNull } from "drizzle-orm";
import { batchLogWriter } from "./batchLogWriter";
import { COMPLIANCE_API_BASE } from "./complianceApiIngest";
import { pollComplianceApi } from "./complianceApiPoller";
import { createChildLogger } from "./logger";
import { nextPollCursor } from "./cloudPollerCursor";
import { isPublicFetchUrlSafe, safeFetchJson } from "./lib/ssrfGuard";
import { encryptField, decryptField, isEncrypted } from "./security";

const log = createChildLogger("cloud-api-poller");

// Maximum events to ingest per source per poll cycle
const MAX_EVENTS_PER_POLL = 1000;

// Supported auth types
type AuthType = "bearer" | "api_key" | "basic" | "custom" | "none";

interface PollCredentials {
  authType: AuthType;
  token?: string;           // for bearer
  apiKeyHeader?: string;    // for api_key (default: X-API-Key)
  apiKeyValue?: string;     // for api_key
  username?: string;        // for basic
  password?: string;        // for basic
  customHeaders?: Record<string, string>; // for custom
  // Response parsing config
  eventsPath?: string;      // dot-notation path to event array (e.g. "data.events")
  timestampField?: string;  // field name for event timestamp (default: "timestamp")
  messageField?: string;    // field name for message (default: "message")
  cursorField?: string;     // field name used for cursor pagination (default: "id")
  cursorParam?: string;     // query param name for cursor (default: "after")
}

// Secret sub-fields of pollCredentials that must be encrypted at rest — these
// are live external-service credentials (bearer token, api-key value, basic
// password) used to build outbound Authorization headers. Mirrors the field
// encryption applied to EDR-collector / object-storage / MaxMind secrets.
const POLL_SECRET_FIELDS = ["token", "apiKeyValue", "password"] as const;

/** Encrypt secret fields for storage. Idempotent (skips already-encrypted). */
export function encryptPollCredentials(creds: any): any {
  if (!creds || typeof creds !== "object") return creds;
  const out = { ...creds };
  for (const f of POLL_SECRET_FIELDS) {
    const v = out[f];
    if (typeof v === "string" && v && !isEncrypted(v)) out[f] = encryptField(v);
  }
  if (out.customHeaders && typeof out.customHeaders === "object") {
    out.customHeaders = Object.fromEntries(Object.entries(out.customHeaders).map(
      ([k, v]) => [k, (typeof v === "string" && v && !isEncrypted(v)) ? encryptField(v) : v]));
  }
  return out;
}

/**
 * Restore any secret sub-field the client left blank/absent from the stored
 * (already-decrypted) credentials. The read paths OMIT the secret sub-fields
 * entirely, so a config edit that resubmits pollCredentials (to change apiEndpoint,
 * pollIntervalMinutes, eventsPath, …) without re-typing token/apiKeyValue/password
 * would otherwise overwrite the encrypted secret with an empty value — silently
 * breaking cloud ingestion (buildAuthHeaders then sends no auth; the source flips to
 * error on the next poll). Mirrors the EDR collector's unmask round-trip.
 */
export function mergePollCredentialSecrets(incoming: any, existingDecrypted: any): any {
  if (!incoming || typeof incoming !== "object") return incoming;
  if (!existingDecrypted || typeof existingDecrypted !== "object") return incoming;
  const blank = (v: any) => v === undefined || v === null || v === "" || v === "••••••••";
  const out = { ...incoming };
  for (const f of POLL_SECRET_FIELDS) {
    if (blank(out[f]) && typeof existingDecrypted[f] === "string" && existingDecrypted[f]) out[f] = existingDecrypted[f];
  }
  if (out.customHeaders && typeof out.customHeaders === "object" &&
      existingDecrypted.customHeaders && typeof existingDecrypted.customHeaders === "object") {
    const eh = existingDecrypted.customHeaders as Record<string, any>;
    for (const [k, v] of Object.entries(out.customHeaders as Record<string, any>)) {
      if (blank(v) && typeof eh[k] === "string" && eh[k]) (out.customHeaders as any)[k] = eh[k];
    }
  }
  return out;
}

/** Decrypt secret fields for use. Tolerant of legacy plaintext + bad blobs. */
export function decryptPollCredentials(creds: any): any {
  if (!creds || typeof creds !== "object") return creds;
  const out = { ...creds };
  for (const f of POLL_SECRET_FIELDS) {
    const v = out[f];
    if (typeof v === "string" && isEncrypted(v)) { try { out[f] = decryptField(v); } catch { /* leave as-is */ } }
  }
  if (out.customHeaders && typeof out.customHeaders === "object") {
    out.customHeaders = Object.fromEntries(Object.entries(out.customHeaders).map(
      ([k, v]) => { if (typeof v === "string" && isEncrypted(v)) { try { return [k, decryptField(v)]; } catch { /* */ } } return [k, v]; }));
  }
  return out;
}

function buildAuthHeaders(creds: PollCredentials): Record<string, string> {
  const headers: Record<string, string> = { "Content-Type": "application/json" };

  switch (creds.authType) {
    case "bearer":
      if (creds.token) headers["Authorization"] = `Bearer ${creds.token}`;
      break;
    case "api_key":
      if (creds.apiKeyValue) {
        const hdr = creds.apiKeyHeader || "X-API-Key";
        headers[hdr] = creds.apiKeyValue;
      }
      break;
    case "basic":
      if (creds.username && creds.password) {
        const b64 = Buffer.from(`${creds.username}:${creds.password}`).toString("base64");
        headers["Authorization"] = `Basic ${b64}`;
      }
      break;
    case "custom":
      if (creds.customHeaders) {
        Object.assign(headers, creds.customHeaders);
      }
      break;
  }
  return headers;
}

const _BLOCKED_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
function getNestedValue(obj: any, path: string): any {
  if (!path) return obj;
  return path.split(".").reduce((cur, key) => {
    if (_BLOCKED_PROTO_KEYS.has(key)) return undefined;
    return (cur && typeof cur === "object") ? cur[key] : undefined;
  }, obj);
}

// SSRF guard — delegates to the shared, hardened validator (covers 127.0.0.0/8,
// the fd00:: half of IPv6 ULA, ::ffff: mapped, metadata hostnames, and
// DNS-resolved IPs, closing the literal-only bypasses of the old guard).
export function isAllowedCloudApiUrl(urlStr: string): Promise<boolean> {
  return isPublicFetchUrlSafe(urlStr);
}

export async function pollSourceById(sourceId: string, callerTenantId?: string): Promise<{ ingested: number; error?: string }> {
  const whereClause = callerTenantId
    ? and(eq(logIngestionSources.id, sourceId), eq(logIngestionSources.tenantId, callerTenantId))
    : eq(logIngestionSources.id, sourceId);
  const [source] = await db.select().from(logIngestionSources)
    .where(whereClause)
    .limit(1);
  if (!source) return { ingested: 0, error: "Source not found" };
  if (source.sourceType !== "cloud_api") return { ingested: 0, error: "Not a cloud API source" };
  if (!source.apiEndpoint) return { ingested: 0, error: "No API endpoint configured" };

  const before = source.eventsReceived ?? 0;
  await pollSource(source);
  // Re-read to get updated count
  const [updated] = await db.select({ eventsReceived: logIngestionSources.eventsReceived, status: logIngestionSources.status, errorMessage: logIngestionSources.errorMessage })
    .from(logIngestionSources)
    .where(eq(logIngestionSources.id, sourceId))
    .limit(1);
  if (updated?.status === "error") {
    return { ingested: 0, error: updated.errorMessage ?? "Poll failed" };
  }
  const ingested = Math.max(0, (updated?.eventsReceived ?? before) - before);
  return { ingested };
}

// Per-source exponential backoff for failing endpoints. Without this, the
// poller hits an erroring endpoint every pollInterval (default 60s) forever,
// which wastes outbound bandwidth and noise-logs every failure. With it,
// after 5 consecutive failures we delay subsequent attempts up to 10 min.
// Reset on the next success. In-memory only — on app restart we retry
// immediately, which is the right behavior (operator may have just fixed
// credentials and restarted to apply them).
const _pollFailures = new Map<string, { count: number; nextAttemptAt: number }>();
function _isBackedOff(sourceId: string): boolean {
  const e = _pollFailures.get(sourceId);
  return !!(e && e.count >= 5 && Date.now() < e.nextAttemptAt);
}
function _recordFailure(sourceId: string): void {
  const e = _pollFailures.get(sourceId) ?? { count: 0, nextAttemptAt: 0 };
  e.count += 1;
  // Exponential: 1m, 2m, 4m, 8m, capped at 10m.
  const delayMs = Math.min(60_000 * Math.pow(2, Math.max(0, e.count - 5)), 600_000);
  e.nextAttemptAt = Date.now() + delayMs;
  _pollFailures.set(sourceId, e);
}
function _recordSuccess(sourceId: string): void {
  if (_pollFailures.has(sourceId)) _pollFailures.delete(sourceId);
}

async function pollSource(source: any): Promise<void> {
  const creds: PollCredentials = decryptPollCredentials((source.pollCredentials as PollCredentials) || { authType: "none" });
  const endpoint = source.apiEndpoint;

  // Anthropic's Compliance API is a cloud_api source whose pagination, cursor
  // semantics and per-request budget are nothing like the generic poller's:
  // chats are ordered by updated_at so an EDITED chat legitimately reappears
  // ahead of the cursor, the feed is at-least-once, and pulling message bodies
  // is an N+1 against a budget shared with every other consumer in the
  // organisation. Route it to the dedicated implementation, which inherits this
  // function's claim/backoff/fairness machinery by living inside the same cycle.
  if (typeof endpoint === "string" && endpoint.startsWith(COMPLIANCE_API_BASE)) {
    await pollComplianceSource(source, creds);
    return;
  }

  if (!endpoint) {
    log.debug("No apiEndpoint configured, skipping", { sourceId: source.id, name: source.name });
    return;
  }

  if (_isBackedOff(source.id)) {
    // Source has been failing repeatedly — skip this cycle and let the
    // backoff timer expire. Don't touch the DB row.
    return;
  }

  if (!(await isAllowedCloudApiUrl(endpoint))) {
    log.warn("SSRF blocked: cloud API endpoint points to private/loopback address", { sourceId: source.id, name: source.name });
    await db.update(logIngestionSources)
      .set({ status: "error", errorMessage: "Endpoint URL not allowed (private/loopback addresses blocked)", updatedAt: new Date() })
      .where(eq(logIngestionSources.id, source.id));
    return;
  }

  const headers = buildAuthHeaders(creds);
  const eventsPath = creds.eventsPath || "";
  const timestampField = creds.timestampField || "timestamp";
  const messageField = creds.messageField || "message";
  const cursorField = creds.cursorField || "id";
  const cursorParam = creds.cursorParam || "after";

  // Build URL with cursor param
  let url = endpoint;
  try {
    const u = new URL(endpoint);
    u.searchParams.set("limit", String(MAX_EVENTS_PER_POLL));
    if (source.pollCursor) {
      u.searchParams.set(cursorParam, source.pollCursor);
    }
    url = u.toString();
  } catch {
    // Invalid URL — don't mutate it
  }

  let responseData: any;
  try {
    // safeFetchJson pins the SSRF host guard to the actual socket resolution
    // (connect-time lookup) so DNS rebinding can't swing this validated public
    // endpoint to an internal/metadata IP (169.254.169.254, 127.0.0.1) between the
    // isAllowedCloudApiUrl check above and the connect. It also refuses redirects
    // (a 3xx bounce to an internal address is never followed) and caps the body.
    const res = await safeFetchJson(url, { headers, timeoutMs: 30_000 });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} ${res.statusText}`);
    }
    responseData = res.json();
    // Clear any prior failure streak so the source comes back online on the
    // first successful response — operators who just fixed bad credentials
    // see the green status immediately, not after a 10-minute backoff window.
    _recordSuccess(source.id);
  } catch (err: any) {
    _recordFailure(source.id);
    const failInfo = _pollFailures.get(source.id);
    const failCount = failInfo?.count ?? 1;
    log.warn(`Poll fetch failed for source ${source.name} (${source.id}) [failures=${failCount}]: ${err?.message ?? String(err)}`, { stack: err?.stack });
    await db.update(logIngestionSources)
      .set({ status: "error", errorMessage: err?.message?.slice(0, 500), updatedAt: new Date() })
      .where(eq(logIngestionSources.id, source.id));
    return;
  }

  // Extract event array
  const events: any[] = Array.isArray(responseData)
    ? responseData
    : Array.isArray(getNestedValue(responseData, eventsPath))
      ? getNestedValue(responseData, eventsPath)
      : [];

  if (events.length === 0) {
    // No new events — update lastPolledAt, keep status active
    await db.update(logIngestionSources)
      .set({ lastPolledAt: new Date(), status: "active", errorMessage: null, updatedAt: new Date() })
      .where(eq(logIngestionSources.id, source.id));
    return;
  }

  // Bound the events FIRST, then derive BOTH the cursor and the ingested
  // entries from the same slice. Previously the cursor came from the full,
  // unsliced array while only the first MAX_EVENTS_PER_POLL were enqueued, so a
  // poll that returned more than the cap advanced pollCursor past events that
  // were never ingested — silently dropping the tail on the next poll. This is
  // reachable whenever a provider ignores our hardcoded `limit` param (uses
  // page_size/max_results/etc.) and returns a larger page.
  const ingestedEvents = events.slice(0, MAX_EVENTS_PER_POLL);

  // Determine new cursor from the last INGESTED event
  const lastEvent = ingestedEvents[ingestedEvents.length - 1];
  const newCursor = lastEvent?.[cursorField]
    ? String(lastEvent[cursorField])
    : lastEvent?.[timestampField]
      ? String(lastEvent[timestampField])
      : null;

  // Build log entries for batchLogWriter. Stringify each event at most once
  // and slice both the message fallback and the rawLog from the shared
  // result — the prior implementation serialised every event twice (once
  // for the message fallback, once for rawLog), doubling JSON serialisation
  // CPU on the cloud-ingest hot path.
  const entries = ingestedEvents.map((evt: any) => {
    const rawTs = evt[timestampField] || evt.time || evt.created_at || evt.eventTime;
    // Parse once and reuse — the prior `!isNaN(new Date(rawTs).getTime())
    // ? new Date(rawTs) : new Date()` constructed Date twice for every
    // valid timestamp.
    const parsedTs = rawTs ? new Date(rawTs) : null;
    const ts = parsedTs && !isNaN(parsedTs.getTime()) ? parsedTs : new Date();
    let evtJson: string | null = null;
    const getEvtJson = () => evtJson ?? (evtJson = JSON.stringify(evt));
    const message = typeof evt[messageField] === "string"
      ? evt[messageField]
      : evt.description || evt.msg || evt.text || getEvtJson().slice(0, 2000);

    // security_logs stores severity in `level` (enum error/warn/info/debug), NOT
    // a `severity` column. The old object wrote `severity`/`rawLog`/`format` —
    // none of which are columns — so (hidden by the `as any[]` cast below) every
    // cloud-API event persisted with level defaulted to "info" and routed to the
    // LOW priority lane regardless of its true severity, and the raw event body
    // was dropped. Map the cloud severity vocabulary into the level enum.
    // Prefer `severity`, falling through to `level` only when severity is truly
    // absent (null/undefined/"") — NOT when it's the number 0, which `|| ` would
    // wrongly drop (0 = debug on the 0–10 scale below).
    const sevRaw = (evt.severity ?? "") !== "" ? evt.severity : (evt.level ?? "info");
    const rawSeverity = String(sevRaw).toLowerCase();
    // A NUMERIC severity (e.g. severity: 9) stringifies to "9", matched none of the
    // word branches below, and silently collapsed to "info" — misrouting the entire
    // warn/error band to the LOW-priority lane. Map 0–10 numerics on the same
    // higher-worse scale the generic-JSON parser's normalizeLevel uses (8|9|10→error,
    // 4|5|6|7→warn, 0|1→debug, 2|3→info). The word vocabulary is kept AS-IS — cloud
    // "high" = error here (unlike syslog "high" = warn), which is intentional.
    const numSev = /^(\d|10)$/.test(rawSeverity) ? Number(rawSeverity) : NaN;
    // Error-tier word vocabulary aligned with the platform's canonical normalizeLevel
    // (autoLogNormalizer.ts): ERROR/ERR/ALERT/EMERGENCY/EMERG/CRIT/CRITICAL/FATAL → error.
    // The old branch only recognized critical/high/error, so fatal (log4j/logback top
    // level), alert (security-webhook), and the RFC5424 synonyms err/crit/emerg/
    // emergency all fell through to "info" — collapsing the HIGHEST severity band to
    // the LOW lane (cloud_api writes level authoritatively, no downstream
    // re-normalization). `high` stays error (intentional, unlike syslog high=warn).
    const level: "error" | "warn" | "info" | "debug" =
      !Number.isNaN(numSev)
        ? (numSev >= 8 ? "error" : numSev >= 4 ? "warn" : numSev <= 1 ? "debug" : "info")
      : ["critical", "high", "error", "err", "crit", "fatal", "alert", "emergency", "emerg"].includes(rawSeverity) ? "error"
      : rawSeverity === "medium" || rawSeverity === "warn" || rawSeverity === "warning" ? "warn"
      : rawSeverity === "debug" || rawSeverity === "trace" || rawSeverity === "verbose" ? "debug"
      : "info";

    const VALID_CATEGORIES = new Set(["auth", "network", "system", "malware", "web", "cloud", "endpoint", "general"]);
    const rawCategory = String(evt.category || source.category || "general").toLowerCase();
    const category = VALID_CATEGORIES.has(rawCategory) ? rawCategory : "general";

    const rawSourceIp = evt.source_ip || evt.src_ip || evt.ip || null;
    const sourceIp = typeof rawSourceIp === "string" ? rawSourceIp.slice(0, 45) : null;

    const rawUser = evt.user || evt.username || evt.actor || null;
    const user = typeof rawUser === "string" ? rawUser.slice(0, 255) : null;

    return {
      tenantId: source.tenantId,
      source: source.name,
      timestamp: ts,
      message,
      level,
      category,
      rawPayload: evt, // original event → security_logs.raw_payload (jsonb)
      sourceIp,
      user,
    };
  });

  // Inject through batchLogWriter and CAPTURE the result. These are valid
  // security events — if any were dropped by ingest backpressure (lanes
  // saturated), we must NOT advance the poll cursor past them, or they are lost
  // forever. Instead hold the cursor and re-fetch the whole page next cycle
  // (cloud APIs are cursor-based; at worst this re-delivers already-accepted
  // events). NOTE: cloud events have no natural idempotency key — a re-delivered
  // event is persisted as a DUPLICATE row (batchLogWriter stamps a fresh UUID and
  // steady-state ingest uses the non-idempotent COPY path), not silently deduped.
  // Duplicate rows on a rare backpressure re-fetch are the accepted cost of never
  // losing a real security log.
  let enqueueDropped = 0;
  if (entries.length > 0) {
    const enq = batchLogWriter.enqueueMany(entries);
    enqueueDropped = enq.dropped;
    if (enqueueDropped > 0) {
      log.warn(
        `Cloud source "${source.name}": ${enqueueDropped}/${entries.length} events shed by ingest backpressure — holding poll cursor to re-fetch next cycle (no data loss)`,
      );
    }
  }

  const accepted = entries.length - enqueueDropped;

  // Cursor-stall guard. A page of events was returned but NEITHER the configured
  // cursorField NOR timestampField was present on the last event, so `newCursor`
  // is null and the cursor cannot advance (nextPollCursor holds the prior value).
  // Left as status "active" this was a SILENT permanent stall: every cycle
  // re-fetches the identical page 1 and re-ingests the same events forever, while
  // newer events are never reached — indistinguishable from healthy operation.
  // Surface it as an error so an operator can set cursorField/timestampField.
  // (Only when nothing was shed — a backpressure hold is a distinct, healthy case.)
  const cursorStalled = ingestedEvents.length > 0 && newCursor === null && enqueueDropped === 0;

  // Update source state
  const now = new Date();
  const windowAge = source.hourlyWindowStart
    ? now.getTime() - new Date(source.hourlyWindowStart).getTime()
    : Infinity;
  const resetHourly = windowAge > 3_600_000;

  if (cursorStalled) {
    log.error(
      `Cloud source "${source.name}": returned ${ingestedEvents.length} event(s) but could not derive a poll cursor ` +
      `(events carry neither "${cursorField}" nor "${timestampField}") — the poller will re-fetch the same page every ` +
      `cycle until cursorField/timestampField is configured for this source.`,
    );
  }

  await db.update(logIngestionSources)
    .set({
      lastPolledAt: now,
      lastEventAt: now,
      status: cursorStalled ? "error" : "active",
      errorMessage: cursorStalled
        ? `Could not derive a poll cursor: events carry neither "${cursorField}" nor "${timestampField}". Set cursorField/timestampField for this source — until then the same page is re-fetched every cycle and newer events are not ingested.`
        : null,
      // Only advance the cursor when nothing was shed; otherwise keep the
      // current cursor so the shed events are re-fetched (zero loss).
      pollCursor: nextPollCursor(enqueueDropped, newCursor, source.pollCursor),
      // Credit only the ACCEPTED events. Crediting entries.length counted the
      // shed events too, and — because the cursor is HELD on a shed page and the
      // whole page is re-fetched next cycle — re-counted the accepted ones again
      // every cycle, inflating events_received/events_last_hour (and the delta
      // surfaced as `ingested`). Mirrors the HTTP ingest path, which counts accepted.
      eventsReceived: sql`COALESCE(events_received, 0) + ${accepted}`,
      eventsLastHour: resetHourly ? accepted : sql`COALESCE(events_last_hour, 0) + ${accepted}`,
      hourlyWindowStart: resetHourly ? now : source.hourlyWindowStart,
      updatedAt: now,
    })
    .where(eq(logIngestionSources.id, source.id));

  log.info("Poll complete", { sourceId: source.id, name: source.name, ingested: accepted });
}

/**
 * Adapter between the generic cloud_api source row and the Compliance API poller.
 *
 * Cursor handling is the whole point of keeping this separate. The poller returns
 * cursors and REFUSES to persist them itself, because the documented footgun is
 * saving a cursor mid-loop: each page is adjacent to the one you asked for, so
 * the pages you did not fetch are the NEWER ones, and advancing past them skips
 * them permanently. This function writes the cursor back only from a completed
 * traversal, and records the reason whenever coverage was partial rather than
 * letting an incomplete cycle look like a quiet one.
 *
 * Two cursors are kept — the activity feed and the chat list advance
 * independently — packed into the single `poll_cursor` column as JSON so no
 * schema migration is needed.
 */
async function pollComplianceSource(source: any, creds: PollCredentials): Promise<void> {
  const apiKey = (creds as any)?.token ?? (creds as any)?.apiKey ?? "";
  if (!apiKey) {
    await db.update(logIngestionSources).set({
      status: "error",
      errorMessage: "No Compliance Access Key configured. Content endpoints require a key created in claude.ai (sk-ant-api01-…); an Admin API key reaches the Activity Feed only.",
    }).where(eq(logIngestionSources.id, source.id));
    return;
  }

  let cursors: { activity?: string | null; chat?: string | null } = {};
  try { cursors = source.pollCursor ? JSON.parse(source.pollCursor) : {}; } catch { cursors = {}; }

  const cfg = (source.parserConfig ?? {}) as any;
  const result = await pollComplianceApi({
    apiKey,
    tenantId: source.tenantId,
    activityCursor: cursors.activity ?? null,
    chatCursor: cursors.chat ?? null,
    // Chat content is the expensive feed and the one that reads employees'
    // conversations, so it stays OFF until an operator turns it on.
    scanChatContent: cfg.scanChatContent === true,
    maxChatFetchesPerCycle: Number.isFinite(cfg.maxChatFetchesPerCycle) ? cfg.maxChatFetchesPerCycle : 200,
    rateLimitPerMinute: Number.isFinite(cfg.rateLimitPerMinute) ? cfg.rateLimitPerMinute : 600,
  });

  const ingested = result.activitiesIngested + result.chatsScanned;
  await db.update(logIngestionSources).set({
    pollCursor: JSON.stringify({ activity: result.activityCursor, chat: result.chatCursor }),
    lastEventAt: ingested > 0 ? new Date() : source.lastEventAt,
    eventsReceived: (source.eventsReceived ?? 0) + ingested,
    // An incomplete cycle is NOT an error — the cursor is safe and the next run
    // resumes — but it must be visible, or a capped scan reads as full coverage.
    status: result.errors.length ? "error" : "active",
    errorMessage: result.errors.length
      ? result.errors.slice(0, 3).join("; ")
      : result.incompleteReason,
  }).where(eq(logIngestionSources.id, source.id));

  log.info("Compliance poll complete", {
    sourceId: source.id,
    activities: result.activitiesIngested,
    chatsScanned: result.chatsScanned,
    chatsSkipped: result.chatsSkippedByCap,
    dlpFindings: result.dlpFindings,
    requests: result.requestsMade,
    incomplete: result.incompleteReason ?? undefined,
  });
}

async function runPollCycle(): Promise<void> {
  try {
    const now = new Date().toISOString();

    // Find cloud_api sources that are enabled and due for polling
    // A source is due when: lastPolledAt IS NULL OR lastPolledAt + pollIntervalMinutes <= now
    const dueSources = await db.select().from(logIngestionSources)
      .where(and(
        eq(logIngestionSources.sourceType, "cloud_api"),
        eq(logIngestionSources.isEnabled, true),
        or(
          isNull(logIngestionSources.lastPolledAt),
          sql`${logIngestionSources.lastPolledAt} + (${logIngestionSources.pollIntervalMinutes} * interval '1 minute') <= ${now}`,
        ),
      ))
      // Fairness: process never-polled and least-recently-polled sources first so a
      // single tenant that registers hundreds of cloud_api sources can't consume the
      // 50-slot budget every cycle (arbitrary row order) and starve other tenants'
      // ingestion. Oldest-due drains first, round-robin across tenants over cycles.
      .orderBy(sql`${logIngestionSources.lastPolledAt} ASC NULLS FIRST`)
      .limit(50);

    if (dueSources.length === 0) return;

    // Atomically claim each due source before polling. In a multi-node cluster
    // sharing one Postgres, every node's poller sees the same source as due;
    // without a claim they all poll the same cursor window concurrently and
    // enqueue the SAME events, producing duplicate security_logs rows and
    // double-counted event stats. The conditional UPDATE flips last_polled_at
    // only while the source is still due, so exactly one node wins per window.
    const claimedSources: typeof dueSources = [];
    for (const source of dueSources) {
      const claimed = await db.update(logIngestionSources)
        .set({ lastPolledAt: new Date() })
        .where(and(
          eq(logIngestionSources.id, source.id),
          eq(logIngestionSources.isEnabled, true),
          or(
            isNull(logIngestionSources.lastPolledAt),
            sql`${logIngestionSources.lastPolledAt} + (${logIngestionSources.pollIntervalMinutes} * interval '1 minute') <= NOW()`,
          ),
        ))
        .returning({ id: logIngestionSources.id });
      if (claimed.length > 0) claimedSources.push(source);
    }

    if (claimedSources.length === 0) return;

    log.debug("Polling cloud API sources", { count: claimedSources.length });

    // Poll all claimed sources concurrently (max 10 at a time)
    const CONCURRENCY = 10;
    for (let i = 0; i < claimedSources.length; i += CONCURRENCY) {
      const batch = claimedSources.slice(i, i + CONCURRENCY);
      await Promise.allSettled(batch.map(pollSource));
    }
  } catch (err: any) {
    const _cause = (err as any)?.cause?.message ?? '';
    log.error(`Poll cycle error: ${err?.message ?? String(err)}${_cause ? ` | cause: ${_cause}` : ''}`, { stack: err?.stack });
  }
}

let _pollTimer: NodeJS.Timeout | null = null;

export function startCloudApiPoller(): void {
  if (_pollTimer) return; // Already running
  log.info("Cloud API poller started (60s interval)");
  // Run immediately on start, then every 60 seconds
  runPollCycle().catch(() => {});
  _pollTimer = setInterval(() => {
    runPollCycle().catch(() => {});
  }, 60_000);
  _pollTimer.unref();
}

export function stopCloudApiPoller(): void {
  if (_pollTimer) {
    clearInterval(_pollTimer);
    _pollTimer = null;
    log.info("Cloud API poller stopped");
  }
}

/**
 * Validate a cloud API endpoint configuration without creating a source.
 * Makes a live test request and returns the first few parsed events or an error.
 * Respects the same SSRF guard as production polling.
 */
export async function validateCloudApiEndpoint(config: {
  apiEndpoint: string;
  pollCredentials?: PollCredentials;
  eventsPath?: string;
  timestampField?: string;
  messageField?: string;
}): Promise<{ ok: boolean; eventCount: number; sample: any[]; error?: string }> {
  const { apiEndpoint, pollCredentials, eventsPath = "", timestampField = "timestamp", messageField = "message" } = config;

  if (!apiEndpoint) return { ok: false, eventCount: 0, sample: [], error: "No endpoint URL provided" };

  if (!(await isAllowedCloudApiUrl(apiEndpoint))) {
    return { ok: false, eventCount: 0, sample: [], error: "Endpoint URL is not allowed (private/loopback addresses blocked)" };
  }

  const creds: PollCredentials = decryptPollCredentials(pollCredentials || { authType: "none" });
  const headers = buildAuthHeaders(creds);

  let url = apiEndpoint;
  try {
    const u = new URL(apiEndpoint);
    u.searchParams.set("limit", "5");
    url = u.toString();
  } catch {
    return { ok: false, eventCount: 0, sample: [], error: "Invalid URL format" };
  }

  let responseData: any;
  try {
    // safeFetchJson: connect-time SSRF guard (closes DNS-rebinding) + no redirect
    // follow + body cap — same protection as the production poll path.
    const res = await safeFetchJson(url, { headers, timeoutMs: 10_000 });
    if (!res.ok) {
      return { ok: false, eventCount: 0, sample: [], error: `HTTP ${res.status} ${res.statusText}` };
    }
    responseData = res.json();
  } catch (err: any) {
    const msg = err?.name === "TimeoutError" ? "Request timed out (10s)" : (err?.message?.slice(0, 200) ?? "Connection failed");
    return { ok: false, eventCount: 0, sample: [], error: msg };
  }

  const events: any[] = Array.isArray(responseData)
    ? responseData
    : Array.isArray(getNestedValue(responseData, eventsPath))
      ? getNestedValue(responseData, eventsPath)
      : [];

  if (events.length === 0) {
    return { ok: true, eventCount: 0, sample: [], error: undefined };
  }

  const sample = events.slice(0, 3).map((evt: any) => {
    // Stringify once and reuse for both the message fallback and the raw
    // sample — only 3 events so the win is small, but applied for
    // consistency with the entries map above.
    const evtJson = JSON.stringify(evt);
    return {
      timestamp: evt[timestampField] || evt.time || evt.created_at || new Date().toISOString(),
      message: typeof evt[messageField] === "string"
        ? evt[messageField]
        : evt.description || evt.msg || evtJson.slice(0, 200),
      raw: evtJson.slice(0, 500),
    };
  });

  return { ok: true, eventCount: events.length, sample };
}
