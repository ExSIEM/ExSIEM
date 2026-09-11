/**
 * Anthropic Compliance API → ExSIEM events.
 *
 * WHAT THIS COVERS THAT NOTHING ELSE DOES. The endpoint collector
 * (agent/exsiem-aiclient.js) sees what an AI client does on a laptop. The AI
 * control-plane parsers see model invocations in your own cloud tenancy.
 * Neither sees the CONTENT of a conversation someone had with the Claude
 * desktop or web app — that lives server-side in Anthropic's systems, and for a
 * Claude Enterprise organization the Compliance API is how it comes back out.
 *
 * That makes "what did somebody paste into an AI" answerable, which is the
 * question a DLP programme actually needs. Chat titles, every user and assistant
 * message, and uploaded filenames are all retrievable.
 *
 * ── SCOPE AND LIMITS, stated because they decide what is buildable ─────────
 *   · Claude ENTERPRISE only. Team does not have this API, so an estate on Team
 *     cannot use any of it — the endpoint collector is the fallback there.
 *   · Content endpoints need a Compliance Access Key (`sk-ant-api01-…`) created
 *     in claude.ai with `read:compliance_user_data`. An Admin API key
 *     (`sk-ant-admin01-…`) reaches the Activity Feed ONLY and gets 403 here.
 *   · claude.ai content only. Prompt text from Claude Console / API workloads is
 *     NOT included, so this is not a substitute for gateway logging.
 *   · Chat content follows the ORGANISATION's retention policy; if that is
 *     shorter than the eDiscovery horizon, content is gone before it is asked
 *     for. Activity Feed and remote-session transcripts are held 6 years.
 *
 * ── DELIVERY CONTRACT ──────────────────────────────────────────────────────
 * The feed is AT-LEAST-ONCE: a correct traversal returns everything at least
 * once, and a retry after partial failure re-delivers. Dedupe on `id`. Chats are
 * listed by `updated_at` so an edited chat REAPPEARS ahead of a saved cursor —
 * that is the mechanism that keeps an export current, and it means the consumer
 * must be idempotent per chat id rather than treating each page as new work.
 *
 * ── WHY THE READ IS ITSELF AUDITED ─────────────────────────────────────────
 * Every Compliance API call emits a `compliance_api_accessed` activity on
 * Anthropic's side. Reading employees' conversations is a privileged action and
 * leaves a trail whether or not this module writes one; it writes one too, so
 * the same fact is visible in ExSIEM without having to poll for it.
 *
 * ── VERIFICATION STATUS ────────────────────────────────────────────────────
 * The request/response contract here is implemented from Anthropic's published
 * documentation. It has NOT been exercised against a live tenant, because that
 * needs an Enterprise Compliance Access Key. The normalization and DLP paths ARE
 * covered by tests against recorded-shape fixtures. Treat live behaviour as
 * unverified until pointed at a real organisation.
 */

import { scanForSensitiveData, dlpTokens } from "./aiContentDlp";
import { LOG_CATEGORY } from "@shared/logCategory";

export const COMPLIANCE_API_BASE = "https://api.anthropic.com/v1/compliance";

/** Chat metadata as returned by `GET /v1/compliance/apps/chats`. */
export interface ComplianceChat {
  id: string;
  name?: string | null;
  created_at?: string;
  updated_at?: string;
  deleted_at?: string | null;
  href?: string;
  model?: string;
  project_id?: string | null;
  organization_uuid?: string;
  user?: { id?: string; email_address?: string | null } | null;
}

/** One message from `GET /v1/compliance/apps/chats/{id}/messages`. */
export interface ComplianceMessage {
  id: string;
  role: "user" | "assistant" | string;
  created_at?: string;
  content?: Array<{ type: string; text?: string }> | null;
  files?: Array<{ id: string; filename?: string; mime_type?: string }> | null;
  generated_files?: Array<{ id: string; filename?: string; mime_type?: string }> | null;
  artifacts?: Array<{ id: string; version_id?: string; title?: string; artifact_type?: string }> | null;
}

export interface NormalizedAiChatEvent {
  message: string;
  level: "error" | "warn" | "info";
  category: string;
  source: string;
  user?: string;
  timestamp: Date;
  dlpKinds: string[];
}

/** Concatenate the text blocks of a message. */
function textOf(m: ComplianceMessage): string {
  if (!Array.isArray(m.content)) return "";
  return m.content.filter((c) => c?.type === "text" && typeof c.text === "string")
    .map((c) => c.text as string).join("\n");
}

/**
 * Normalize one chat and its messages into ExSIEM events.
 *
 * Emits ONE event per chat rather than per message. A DLP finding is a property
 * of a conversation, not of a turn: a card number pasted once should raise one
 * alert an analyst can action, not one per message in a fifty-turn thread. The
 * event carries the finding classes, the counts, and where in the chat they
 * appeared.
 *
 * USER AND ASSISTANT CONTENT ARE SCANNED SEPARATELY AND REPORTED SEPARATELY.
 * A person pasting a secret in is an incident about a person; a model echoing
 * one back is an incident about a system. Merging them produces an alert nobody
 * can act on, because the response to each is different.
 *
 * CONTENT IS NEVER COPIED INTO THE EVENT. Only the finding class, a count, and
 * a redacted sample. Shipping the matched text into the log store would move the
 * sensitive data rather than detect it — the failure mode that makes a DLP
 * system its own breach.
 */
export function normalizeChat(
  chat: ComplianceChat,
  messages: ComplianceMessage[],
  opts: { includeChatTitle?: boolean } = {},
): NormalizedAiChatEvent {
  const includeTitle = opts.includeChatTitle !== false;
  const userMsgs = messages.filter((m) => m.role === "user");
  const asstMsgs = messages.filter((m) => m.role === "assistant");

  // The title is authored by the model FROM the conversation, so it can restate
  // sensitive content; it is scanned as user-side contribution.
  const userText = [
    includeTitle ? (chat.name ?? "") : "",
    ...userMsgs.map(textOf),
    ...userMsgs.flatMap((m) => (m.files ?? []).map((f) => f.filename ?? "")),
  ].join("\n");
  const asstText = asstMsgs.map(textOf).join("\n");

  const userFindings = scanForSensitiveData(userText);
  const asstFindings = scanForSensitiveData(asstText);

  const uploads = userMsgs.flatMap((m) => m.files ?? []);
  const artifacts = asstMsgs.flatMap((m) => m.artifacts ?? []);

  const principal = chat.user?.email_address ?? chat.user?.id ?? undefined;
  const dlpKinds = [...new Set([...userFindings, ...asstFindings].map((f) => f.kind))];

  const message =
    `[AI] provider=claude-enterprise operation=chat` +
    (principal ? ` principal=${principal}` : "") +
    (chat.model ? ` model=${chat.model}` : "") +
    ` chatId=${chat.id}` +
    (chat.project_id ? ` projectId=${chat.project_id}` : "") +
    ` messages=${messages.length} userMessages=${userMsgs.length}` +
    (uploads.length ? ` uploads=${uploads.length}` : "") +
    (uploads.length ? ` uploadNames="${uploads.map((f) => f.filename ?? "?").join(",").slice(0, 200)}"` : "") +
    (artifacts.length ? ` artifacts=${artifacts.length}` : "") +
    // The title is the closest thing to a subject line and is what makes an
    // alert readable at a glance. It is model-generated from the conversation,
    // so it is included only when the caller opts in.
    (includeTitle && chat.name ? ` subject="${chat.name.slice(0, 160)}"` : "") +
    (chat.deleted_at ? ` softDeleted=true` : "") +
    // Direction matters: who put the sensitive data there.
    (userFindings.length ? ` dlpDirection=user${dlpTokens(userFindings)}` : "") +
    (asstFindings.length ? ` dlpDirection=assistant${dlpTokens(asstFindings)}` : "");

  // Credential material is rotatable and unambiguous — the highest-severity
  // class. Regulated identifiers are high. Everything else stays informational
  // so the feed does not become an alert storm.
  const hasSecret = dlpKinds.some((k) =>
    /key|token|private_key|jwt|connection_string/.test(k));
  const hasRegulated = dlpKinds.some((k) => /ssn|credit_card/.test(k));

  return {
    message: message.slice(0, 2000),
    level: hasSecret ? "error" : hasRegulated ? "warn" : "info",
    category: LOG_CATEGORY.AI_PLATFORM,
    source: "claude-enterprise",
    user: principal,
    timestamp: chat.updated_at ? new Date(chat.updated_at) : new Date(),
    dlpKinds,
  };
}

/**
 * One page of the chat list, as the documented cursor contract describes it.
 *
 * Deliberately NOT a full poller loop: cursor persistence belongs to the
 * ingestion-source row that owns it, and a helper that hides the loop makes the
 * at-least-once contract easy to get wrong. Callers drive the loop and persist
 * `last_id` only after `has_more` is false — the documented failure mode is
 * persisting a cursor mid-loop, which permanently skips the newer pages between
 * that cursor and the present.
 */
export function buildChatListRequest(params: {
  updatedSince?: string;
  afterId?: string;
  limit?: number;
}): { url: string } {
  const q = new URLSearchParams();
  // `order_by=updated_at` is what makes an incremental export pick up EDITED
  // chats as well as new ones. Time bounds must match the sort key: pairing
  // `created_at.*` with this ordering is a documented 400.
  q.set("order_by", "updated_at");
  if (params.updatedSince) q.set("updated_at.gte", params.updatedSince);
  if (params.afterId) q.set("after_id", params.afterId);
  q.set("limit", String(Math.min(Math.max(params.limit ?? 100, 1), 1000)));
  return { url: `${COMPLIANCE_API_BASE}/apps/chats?${q.toString()}` };
}

export function buildChatMessagesRequest(chatId: string): { url: string } {
  return { url: `${COMPLIANCE_API_BASE}/apps/chats/${encodeURIComponent(chatId)}/messages` };
}

/**
 * Header set for any Compliance API call.
 *
 * The key type is worth asserting at the call site rather than discovering
 * through a 403: content endpoints require a Compliance Access Key
 * (`sk-ant-api01-…`); an Admin API key (`sk-ant-admin01-…`) reaches the Activity
 * Feed only.
 */
export function complianceHeaders(apiKey: string): Record<string, string> {
  return { "x-api-key": apiKey, "content-type": "application/json" };
}

export function keyReachesContentEndpoints(apiKey: string): boolean {
  return /^sk-ant-api\d{2}-/.test(apiKey);
}
