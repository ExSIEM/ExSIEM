/**
 * Anthropic Compliance API poller — pull AI activity and chat content into ExSIEM.
 *
 * Runs against a Claude Enterprise organisation. Two feeds, deliberately
 * separate because their cost and value profiles are nothing alike:
 *
 *   ACTIVITY FEED    who did what and when — chat created, file uploaded,
 *                    member added, API key minted. Cheap (one request per 5,000
 *                    events), retained 6 years by Anthropic, and it carries NO
 *                    prompt text. Poll this always.
 *
 *   CHAT CONTENT     the actual message bodies, needed for DLP. Expensive: it is
 *                    an N+1 — one request to list chats, then ONE REQUEST PER
 *                    CHAT for its messages. The 600 req/min budget is shared
 *                    across every key, every linked organisation and every
 *                    `/v1/compliance/*` endpoint for the whole parent org, so
 *                    this is the feed that can starve everything else. Capped
 *                    per cycle, and the cap is REPORTED rather than silently
 *                    applied.
 *
 * ── THE THREE DOCUMENTED FOOTGUNS, each of which silently loses data ───────
 *
 * 1. CURSOR PERSISTENCE MID-LOOP. The cursor must be saved only after
 *    `has_more` is false. Each page is adjacent to the cursor you passed, so the
 *    unfetched pages are the NEWER ones between the response and the present.
 *    Persisting early skips them permanently — they are never re-offered.
 *
 * 2. AT-LEAST-ONCE DELIVERY. A retry after partial failure re-delivers. Dedupe
 *    on `id`, or one outage turns into duplicate alerts for the same event.
 *
 * 3. CHATS REAPPEAR WHEN EDITED. The chat list is ordered by `updated_at`, so a
 *    modified chat surfaces AHEAD of a saved cursor. That is the mechanism that
 *    keeps an export current — and it means the consumer must be idempotent per
 *    chat id rather than treating every page as new work.
 *
 * ── WHAT IS NEVER STORED ───────────────────────────────────────────────────
 * Message text is fetched, scanned, and discarded. Only the DLP verdict, a
 * count, and a redacted sample reach the log store. Persisting conversations
 * would duplicate the company's entire AI corpus into the SIEM — a second copy
 * of the sensitive data, usually larger than any other source, and a breach
 * target in its own right. The scan happens in memory; the content does not land.
 *
 * ── VERIFICATION STATUS ────────────────────────────────────────────────────
 * The pagination, cursor, dedupe, rate-limit and DLP paths are unit-tested
 * against a fake transport. The live HTTP contract is implemented from
 * Anthropic's published documentation and has NOT been exercised against a real
 * tenant, which requires an Enterprise Compliance Access Key. Point it at a real
 * organisation and confirm pagination before trusting it in production.
 */

import { batchLogWriter } from "./batchLogWriter";
import { createChildLogger } from "./logger";
import { LOG_CATEGORY } from "@shared/logCategory";
import {
  COMPLIANCE_API_BASE,
  complianceHeaders,
  keyReachesContentEndpoints,
  normalizeChat,
  type ComplianceChat,
  type ComplianceMessage,
} from "./complianceApiIngest";

const log = createChildLogger("compliance-poller");

/** Injectable so tests exercise the loop without network. */
export type Fetcher = (url: string, init: { headers: Record<string, string> }) =>
  Promise<{ status: number; headers: Record<string, string>; json: () => Promise<any> }>;

export interface PollerOptions {
  apiKey: string;
  tenantId: string;
  /** Cursor from the previous run — `last_id` of the final activity page. */
  activityCursor?: string | null;
  /** Cursor from the previous run — `last_id` of the final chat page. */
  chatCursor?: string | null;
  /** Pull chat bodies for DLP. Off by default: it is the expensive feed. */
  scanChatContent?: boolean;
  /**
   * Ceiling on per-chat message requests in one cycle. Exists because the N+1
   * can exhaust the shared 600/min budget and starve every other compliance
   * consumer in the organisation. Whatever it drops is REPORTED — a silent cap
   * reads as "we scanned everything" when it did not.
   */
  maxChatFetchesPerCycle?: number;
  fetcher?: Fetcher;
  /** Requests per minute. The documented shared ceiling is 600. */
  rateLimitPerMinute?: number;
  now?: () => number;
}

export interface PollResult {
  activitiesIngested: number;
  chatsListed: number;
  chatsScanned: number;
  chatsSkippedByCap: number;
  dlpFindings: number;
  requestsMade: number;
  rateLimited: number;
  activityCursor: string | null;
  chatCursor: string | null;
  errors: string[];
  /** Non-null when coverage was incomplete, so the caller can surface it. */
  incompleteReason: string | null;
}

/** Simple token bucket over a sliding minute — the shared budget is per-minute. */
class RateBudget {
  private stamps: number[] = [];
  constructor(private readonly perMinute: number, private readonly now: () => number) {}
  /** True when a request may proceed. Non-blocking by design: the caller stops. */
  take(): boolean {
    const t = this.now();
    this.stamps = this.stamps.filter((s) => t - s < 60_000);
    if (this.stamps.length >= this.perMinute) return false;
    this.stamps.push(t);
    return true;
  }
  used(): number { return this.stamps.length; }
}

const defaultFetcher: Fetcher = async (url, init) => {
  // Bounded: a provider that accepts the connection and never answers would
  // otherwise hold this poll — and the cycle behind it — for good.
  const r = await fetch(url, { headers: init.headers, signal: AbortSignal.timeout(30_000) });
  const headers: Record<string, string> = {};
  r.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
  return { status: r.status, headers, json: () => r.json() };
};

/**
 * Pull one cycle.
 *
 * Returns cursors for the caller to persist. It deliberately does NOT persist
 * them itself: the cursor belongs to the ingestion-source row, and a helper that
 * both loops and saves makes footgun 1 easy to reintroduce.
 */
export async function pollComplianceApi(opts: PollerOptions): Promise<PollResult> {
  const fetcher = opts.fetcher ?? defaultFetcher;
  const now = opts.now ?? Date.now;
  const budget = new RateBudget(opts.rateLimitPerMinute ?? 600, now);
  const maxChatFetches = opts.maxChatFetchesPerCycle ?? 200;

  const res: PollResult = {
    activitiesIngested: 0, chatsListed: 0, chatsScanned: 0, chatsSkippedByCap: 0,
    dlpFindings: 0, requestsMade: 0, rateLimited: 0,
    activityCursor: opts.activityCursor ?? null,
    chatCursor: opts.chatCursor ?? null,
    errors: [], incompleteReason: null,
  };

  const headers = complianceHeaders(opts.apiKey);
  const seen = new Set<string>();   // footgun 2: at-least-once → dedupe on id

  async function get(url: string): Promise<any | null> {
    if (!budget.take()) {
      res.incompleteReason = `local rate budget exhausted at ${budget.used()} requests/min`;
      return null;
    }
    res.requestsMade++;
    let r;
    try {
      r = await fetcher(url, { headers });
    } catch (e: any) {
      res.errors.push(`request failed: ${e?.message ?? String(e)}`);
      return null;
    }
    if (r.status === 429) {
      res.rateLimited++;
      res.incompleteReason = "Anthropic returned 429 — shared compliance budget exhausted";
      return null;
    }
    if (r.status === 403) {
      // The single most likely misconfiguration: an Admin API key reaches the
      // Activity Feed only. Say so rather than reporting a generic failure.
      res.errors.push(
        keyReachesContentEndpoints(opts.apiKey)
          ? "403 Forbidden — key lacks the required scope"
          : "403 Forbidden — an Admin API key reaches the Activity Feed ONLY; content endpoints need a Compliance Access Key (sk-ant-api01-…) with read:compliance_user_data",
      );
      return null;
    }
    if (r.status < 200 || r.status >= 300) {
      res.errors.push(`HTTP ${r.status}`);
      return null;
    }
    try { return await r.json(); } catch (e: any) {
      res.errors.push(`bad JSON: ${e?.message ?? String(e)}`);
      return null;
    }
  }

  // ── Activity Feed ────────────────────────────────────────────────────────
  // Cursor-driven forward walk. `before_id` retrieves activities NEWER than the
  // saved cursor; page until has_more is false, and only then adopt the cursor.
  const activityEntries: any[] = [];
  {
    let cursor = opts.activityCursor ?? null;
    let pendingCursor: string | null = null;
    let guard = 0;
    for (;;) {
      if (guard++ > 500) { res.incompleteReason = "activity page guard hit"; break; }
      const q = new URLSearchParams({ limit: "1000" });
      if (cursor) q.set("before_id", cursor);
      const page = await get(`${COMPLIANCE_API_BASE}/activities?${q.toString()}`);
      if (!page) { res.incompleteReason ??= "activity feed stopped early"; break; }

      for (const a of (page.data ?? [])) {
        if (!a?.id || seen.has(a.id)) continue;
        seen.add(a.id);
        activityEntries.push(a);
      }
      if (page.first_id) pendingCursor = page.first_id;
      if (!page.has_more) {
        // Footgun 1: adopt the cursor ONLY here.
        if (pendingCursor) res.activityCursor = pendingCursor;
        break;
      }
      cursor = page.first_id ?? cursor;
      if (!cursor) break;
    }
  }

  if (activityEntries.length) {
    const entries = activityEntries.map((a) => {
      const actor = a.actor ?? {};
      const principal = actor.email_address ?? actor.user_id ?? actor.api_key_id ?? actor.type;
      // `compliance_api_accessed` is the read of compliance data itself. Reading
      // employees' conversations is privileged, and it leaves a trail whether or
      // not we write one — so it is ingested like any other activity.
      const sensitive = /api_key|service_account|member\.|invite|scim|organization\.updated|compliance_api_accessed/i
        .test(String(a.type ?? ""));
      return {
        tenantId: opts.tenantId,
        timestamp: a.created_at ? new Date(a.created_at) : new Date(),
        source: "claude-enterprise",
        level: sensitive ? "warn" : "info",
        category: LOG_CATEGORY.AI_PLATFORM,
        message:
          `[AI] provider=claude-enterprise operation=admin auditType=${a.type ?? "unknown"}` +
          (principal ? ` principal=${principal}` : "") +
          (actor.ip_address ? ` srcIp=${actor.ip_address}` : "") +
          (a.claude_chat_id ? ` chatId=${a.claude_chat_id}` : "") +
          (a.claude_project_id ? ` projectId=${a.claude_project_id}` : "") +
          (a.organization_id ? ` orgId=${a.organization_id}` : "") +
          ` activityId=${a.id}`,
        sourceIp: typeof actor.ip_address === "string" ? actor.ip_address : undefined,
        user: typeof principal === "string" ? principal.slice(0, 320) : undefined,
        rawPayload: {},
        parserUsed: "compliance-activity",
      } as any;
    });
    const enq = batchLogWriter.enqueueMany(entries);
    res.activitiesIngested = entries.length - (enq?.dropped ?? 0);
  }

  // ── Chat content (DLP) ───────────────────────────────────────────────────
  if (opts.scanChatContent) {
    if (!keyReachesContentEndpoints(opts.apiKey)) {
      res.errors.push("scanChatContent requested but the key is not a Compliance Access Key — content endpoints will 403");
    } else {
      const chats: ComplianceChat[] = [];
      let cursor = opts.chatCursor ?? null;
      let pendingCursor: string | null = null;
      let guard = 0;
      for (;;) {
        if (guard++ > 200) { res.incompleteReason ??= "chat page guard hit"; break; }
        const q = new URLSearchParams({ order_by: "updated_at", limit: "100" });
        if (cursor) q.set("after_id", cursor);
        const page = await get(`${COMPLIANCE_API_BASE}/apps/chats?${q.toString()}`);
        if (!page) { res.incompleteReason ??= "chat list stopped early"; break; }
        for (const c of (page.data ?? [])) if (c?.id) chats.push(c);
        if (page.last_id) pendingCursor = page.last_id;
        if (!page.has_more) break;
        cursor = page.last_id ?? cursor;
        if (!cursor) break;
      }
      res.chatsListed = chats.length;

      // Footgun 3: a chat reappears when edited, so process idempotently by id.
      const uniqueChats = [...new Map(chats.map((c) => [c.id, c])).values()];

      const toScan = uniqueChats.slice(0, maxChatFetches);
      res.chatsSkippedByCap = uniqueChats.length - toScan.length;
      if (res.chatsSkippedByCap > 0) {
        res.incompleteReason ??=
          `${res.chatsSkippedByCap} chat(s) not scanned this cycle — per-cycle fetch cap ${maxChatFetches}`;
      }

      const chatEntries: any[] = [];
      let scanStoppedEarly = false;
      for (const c of toScan) {
        const body = await get(`${COMPLIANCE_API_BASE}/apps/chats/${encodeURIComponent(c.id)}/messages`);
        if (!body) { scanStoppedEarly = true; break; } // budget or transport gave out; incompleteReason already set
        const messages: ComplianceMessage[] = body.chat_messages ?? [];
        const ev = normalizeChat(c, messages);
        res.chatsScanned++;
        if (ev.dlpKinds.length) res.dlpFindings++;
        chatEntries.push({
          tenantId: opts.tenantId,
          timestamp: ev.timestamp,
          source: ev.source,
          level: ev.level,
          category: ev.category,
          message: ev.message,
          user: ev.user,
          rawPayload: {},
          parserUsed: "compliance-chat",
        });
        // messages/body go out of scope here and are never persisted.
      }
      // Adopt the listing cursor only when every listed chat was scanned: the
      // list is ordered by updated_at, so a chat skipped by the per-cycle cap
      // or a spent budget behind an adopted cursor was never offered again.
      if (pendingCursor && !scanStoppedEarly && res.chatsSkippedByCap === 0) res.chatCursor = pendingCursor;
      if (chatEntries.length) batchLogWriter.enqueueMany(chatEntries);
    }
  }

  if (res.errors.length) {
    log.warn("Compliance poll completed with errors", {
      tenantId: opts.tenantId, errors: res.errors.slice(0, 5), requests: res.requestsMade,
    });
  }
  return res;
}
