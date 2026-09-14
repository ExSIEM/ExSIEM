/**
 * Reported-phishing mailbox poller — Microsoft Graph and Gmail REST, no IMAP.
 *
 * A "report phishing" mailbox (phishing@corp.example) is the one log source most
 * SOCs already have and no SIEM ingests: users forward the phish, an analyst
 * opens it by hand. This module registers two pull-integration platforms in the
 * EDR/cloud collector framework (server/edrCollectors.ts — `m365_mailbox` and
 * `gmail_mailbox`), reads the mailbox over the vendors' HTTPS APIs, and turns
 * EVERY message into ONE `email_reported` security event carrying:
 *
 *   · sender identity (From / Reply-To / Return-Path), recipient, subject,
 *     Message-ID, received time, the reporter (who forwarded it) when the
 *     message is a forward, and the ORIGINAL sender when the body says so;
 *   · Authentication-Results parsed to spf / dkim / dmarc verdicts;
 *   · every URL in the text and HTML bodies — HTML entities decoded, Safe Links
 *     (`safelinks.protection.outlook.com/?url=`) and Proofpoint `urldefense.com`
 *     v1/v2/v3 wrappers unwrapped — plus the URL domains;
 *   · attachment METADATA only (name, size, content type, SHA-256 of the bytes)
 *     — the bytes are hashed and discarded, never stored; an attached `.eml`
 *     (or an Outlook item attachment, which Graph serves as MIME) has its
 *     top-level RFC 822 headers parsed so the REPORTED message's From/Subject/
 *     Message-ID/Authentication-Results are captured too. `.msg` (OLE) is
 *     recorded as an attachment and not opened.
 *
 * Where things land so the rest of the pipeline can see them:
 *   · `iocs` carries `sha256:<hex>` (what realtimePipeline.extractLogHashes reads),
 *     and the message text lists the URL domains first (extractLogDomains reads
 *     the first 2 KB of `message`, at most 12 hosts) — so imported Hash and
 *     Domain indicators fire on a reported phish with no further plumbing.
 *   · `normalizedPayload` carries the ECS tree (email.*, url.*, file.*,
 *     threat.indicator.* when an attachment hash is a known IOC), which is what
 *     the two shipped rules in server/rules/pack14 key on.
 *
 * Bounded, on purpose — a mailbox is attacker-influenced input:
 *   MAILBOX_POLL_MAX_MESSAGES (200) per poll, MAILBOX_POLL_MAX_BODY_BYTES (512 KB)
 *   examined per body, MAILBOX_POLL_MAX_ATTACHMENT_BYTES (8 MB) hashed per
 *   attachment, 20 attachments per message, 100 URLs per message, 64 KB of .eml
 *   headers. Everything above a cap is counted and flagged, never silently lost.
 *
 * Every outbound request goes through the SSRF-guarded `safeFetchJson`
 * (connect-time resolver pin, no redirects, body cap) AND an explicit host
 * allowlist of the four vendor endpoints — a mailbox source has no operator-
 * supplied URL at all, so there is nothing for a rebinding name to swing.
 *
 * Secrets: the client secret / service-account key live in the collector row's
 * encrypted columns (`client_secret`) or in extraConfig under a key the shared
 * EXTRA_CONFIG_SECRET_KEY_RE classifies as a secret (`service_account_credential`),
 * so they are AES-256-GCM at rest and masked in every API response exactly like
 * the other pollers' credentials. Nothing in this module logs a credential; error
 * messages are scrubbed of every secret before they leave.
 *
 * #StumpIndustriesLLC;)
 */

import { createHash, createSign } from "node:crypto";
import { sql } from "drizzle-orm";
import { safeFetchJson } from "./lib/ssrfGuard";
import { createChildLogger } from "./logger";
import type { BatchLogEntry } from "./batchLogWriter";
import type { EdrCollector } from "./edrCollectors";

const log = createChildLogger("mailbox-poller");

// ── Platforms ─────────────────────────────────────────────────────────────────

export const MAILBOX_PLATFORMS = ["m365_mailbox", "gmail_mailbox"] as const;
export type MailboxPlatform = (typeof MAILBOX_PLATFORMS)[number];

export function isMailboxPlatform(p: unknown): p is MailboxPlatform {
  return p === "m365_mailbox" || p === "gmail_mailbox";
}

// ── Bounds ────────────────────────────────────────────────────────────────────

export interface MailboxBounds {
  /** Messages fetched per poll (MAILBOX_POLL_MAX_MESSAGES, default 200). */
  maxMessages: number;
  /** Body bytes examined per message for URL extraction (MAILBOX_POLL_MAX_BODY_BYTES, default 512 KB). */
  maxBodyBytes: number;
  /** Largest attachment whose bytes are fetched and hashed (MAILBOX_POLL_MAX_ATTACHMENT_BYTES, default 8 MB). */
  maxAttachmentBytes: number;
  /** Attachments recorded per message. */
  maxAttachments: number;
  /** URLs extracted per message. */
  maxUrls: number;
  /** Header bytes parsed from an attached .eml / MIME item. */
  maxEmlHeaderBytes: number;
}

function envInt(name: string, def: number, min: number, max: number): number {
  const raw = process.env[name];
  const n = raw === undefined || raw === "" ? NaN : Number(raw);
  if (!Number.isFinite(n)) return def;
  return Math.min(max, Math.max(min, Math.floor(n)));
}

/** Resolved per call so a test (or an operator restart) sees the current env. */
export function mailboxBounds(): MailboxBounds {
  return {
    maxMessages: envInt("MAILBOX_POLL_MAX_MESSAGES", 200, 1, 1000),
    maxBodyBytes: envInt("MAILBOX_POLL_MAX_BODY_BYTES", 512 * 1024, 4 * 1024, 8 * 1024 * 1024),
    maxAttachmentBytes: envInt("MAILBOX_POLL_MAX_ATTACHMENT_BYTES", 8 * 1024 * 1024, 0, 64 * 1024 * 1024),
    maxAttachments: 20,
    maxUrls: 100,
    maxEmlHeaderBytes: 64 * 1024,
  };
}

// ── Outbound: host allowlist + SSRF-guarded fetch seam ────────────────────────

const GRAPH_TOKEN_HOST = "login.microsoftonline.com";
const GRAPH_HOST = "graph.microsoft.com";
const GOOGLE_TOKEN_HOST = "oauth2.googleapis.com";
const GMAIL_HOST = "gmail.googleapis.com";

/** The only hosts this module will ever connect to. */
export const MAILBOX_ALLOWED_HOSTS: ReadonlySet<string> = new Set([
  GRAPH_TOKEN_HOST, GRAPH_HOST, GOOGLE_TOKEN_HOST, GMAIL_HOST,
]);

/** Throws unless `raw` is an https URL on one of the four vendor hosts. */
export function assertMailboxHost(raw: string): URL {
  let u: URL;
  try { u = new URL(raw); } catch { throw new Error("mailbox poller: invalid URL"); }
  if (u.protocol !== "https:") throw new Error(`mailbox poller: refusing non-https URL (${u.protocol})`);
  if (!MAILBOX_ALLOWED_HOSTS.has(u.hostname.toLowerCase())) {
    throw new Error(`mailbox poller: refusing to contact ${u.hostname} — not a Graph/Gmail endpoint`);
  }
  return u;
}

export interface MailboxFetchResponse {
  ok: boolean;
  status: number;
  statusText: string;
  json(): any;
  text(): string;
  headers: Record<string, string>;
}
export interface MailboxFetchInit {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxBytes?: number;
}
export type MailboxFetch = (url: string, init?: MailboxFetchInit) => Promise<MailboxFetchResponse>;

// Production transport. safeFetchJson pins the SSRF guard to the socket's own
// resolver (no DNS-rebinding window), refuses redirects and caps the body.
async function guardedMailboxFetch(url: string, init: MailboxFetchInit = {}): Promise<MailboxFetchResponse> {
  const r = await safeFetchJson(url, {
    method: init.method,
    headers: init.headers,
    body: init.body,
    timeoutMs: init.timeoutMs ?? 30_000,
    maxBytes: init.maxBytes ?? 32 * 1024 * 1024,
  });
  return r;
}

let _fetchImpl: MailboxFetch = guardedMailboxFetch;

/**
 * Test seam: inject canned Graph/Gmail responses. The host allowlist is applied
 * BEFORE the injected function is consulted, so a test proves the allowlist by
 * watching a foreign host get refused even with the mock installed.
 */
export function __setMailboxFetchForTests(fn: MailboxFetch | null): void {
  _fetchImpl = fn ?? guardedMailboxFetch;
}

async function mfetch(url: string, init: MailboxFetchInit = {}): Promise<MailboxFetchResponse> {
  assertMailboxHost(url);
  return _fetchImpl(url, init);
}

// ── IOC hash lookup seam ──────────────────────────────────────────────────────

export interface HashIocHit { value: string; threatLevel: string; description: string | null }
export type HashIocLookup = (tenantId: string, sha256s: string[]) => Promise<Map<string, HashIocHit>>;

// Default: one query against ioc_entries per poll for every attachment hash the
// poll produced. Deliberately the TABLE and not the realtime pipeline's in-memory
// cache — the collectors run on worker 1 and the cache lives wherever the
// pipeline does; a table read is correct in every process layout. Dynamic import
// keeps this module loadable (and unit-testable) without a database.
async function dbHashIocLookup(tenantId: string, sha256s: string[]): Promise<Map<string, HashIocHit>> {
  const out = new Map<string, HashIocHit>();
  if (sha256s.length === 0) return out;
  const values = Array.from(new Set(sha256s.map((h) => h.toLowerCase()))).slice(0, 1000);
  const { db } = await import("./db");
  const rows = await db.execute(sql`
    SELECT lower(value) AS value, threat_level, description
    FROM ioc_entries
    WHERE is_active = true
      AND type IN ('Hash', 'File')
      AND (tenant_id = ${tenantId} OR tenant_id = '' OR tenant_id IS NULL)
      AND lower(value) = ANY(${values}::text[])
  `) as unknown as Record<string, unknown>[];
  const list: Record<string, unknown>[] = Array.isArray(rows) ? rows : ((rows as any).rows ?? []);
  for (const r of list) {
    const v = String(r.value ?? "");
    if (v) out.set(v, { value: v, threatLevel: String(r.threat_level ?? "high"), description: (r.description as string | null) ?? null });
  }
  return out;
}

let _hashIocLookup: HashIocLookup = dbHashIocLookup;
export function __setHashIocLookupForTests(fn: HashIocLookup | null): void {
  _hashIocLookup = fn ?? dbHashIocLookup;
}

// ── Configuration ─────────────────────────────────────────────────────────────

export interface MailboxSourceConfig {
  platform: MailboxPlatform;
  mailbox: string;
  /** Graph: folder id or well-known name (default "inbox"). Gmail: label id (default "INBOX"). */
  folder: string;
  markAsRead: boolean;
  moveToFolder: string | null;
  maxMessages: number;
  // Microsoft Graph — OAuth2 client credentials, Mail.Read (application).
  azureTenantId: string;
  clientId: string;
  clientSecret: string;
  // Gmail — service account with domain-wide delegation, impersonating `mailbox`.
  serviceAccountEmail: string;
  privateKey: string;
}

function cfgStr(c: EdrCollector, ...keys: string[]): string {
  for (const k of keys) {
    const v = (c.extraConfig as Record<string, unknown> | null)?.[k];
    if (typeof v === "string" && v.trim()) return v.trim();
  }
  return "";
}
function cfgBool(c: EdrCollector, ...keys: string[]): boolean {
  const v = cfgStr(c, ...keys).toLowerCase();
  return v === "true" || v === "1" || v === "yes" || v === "on";
}

/**
 * Read a mailbox source's configuration out of an EdrCollector row. Throws a
 * message an operator can act on when a required piece is missing; the thrown
 * text never contains a credential.
 */
export function resolveMailboxConfig(c: EdrCollector): MailboxSourceConfig {
  if (!isMailboxPlatform(c.platform)) throw new Error(`not a mailbox platform: ${String(c.platform)}`);
  const platform = c.platform;
  const mailbox = cfgStr(c, "mailbox", "mailbox_address").toLowerCase();
  if (!mailbox || !/^[^\s@]+@[^\s@]+$/.test(mailbox)) {
    throw new Error("Mailbox source requires extraConfig.mailbox (the address to read, e.g. phishing@corp.example)");
  }
  const bounds = mailboxBounds();
  const requested = Number(cfgStr(c, "max_messages", "maxMessages"));
  const maxMessages = Number.isFinite(requested) && requested >= 1
    ? Math.min(Math.floor(requested), bounds.maxMessages)
    : bounds.maxMessages;

  const cfg: MailboxSourceConfig = {
    platform,
    mailbox,
    folder: cfgStr(c, "mail_folder", "folder") || (platform === "m365_mailbox" ? "inbox" : "INBOX"),
    markAsRead: cfgBool(c, "mark_as_read", "markAsRead"),
    moveToFolder: cfgStr(c, "move_to_folder", "moveToFolder") || null,
    maxMessages,
    azureTenantId: "",
    clientId: "",
    clientSecret: "",
    serviceAccountEmail: "",
    privateKey: "",
  };

  if (platform === "m365_mailbox") {
    cfg.azureTenantId = cfgStr(c, "azure_tenant_id", "azureTenantId");
    cfg.clientId = (c.clientId ?? "").trim();
    cfg.clientSecret = (c.clientSecret ?? "").trim();
    if (!cfg.azureTenantId) throw new Error("Microsoft 365 mailbox source requires extraConfig.azure_tenant_id");
    if (!cfg.clientId || !cfg.clientSecret) throw new Error("Microsoft 365 mailbox source requires clientId and clientSecret (Entra app registration with Mail.Read application permission)");
    if (!/^[A-Za-z0-9._-]+$/.test(cfg.azureTenantId)) throw new Error("azure_tenant_id must be a tenant GUID or verified domain name");
  } else {
    // Either the whole downloaded service-account JSON key (preferred — one paste)
    // or its two load-bearing fields in the dedicated columns.
    const json = cfgStr(c, "service_account_credential", "service_account_json");
    if (json) {
      let parsed: any;
      try { parsed = JSON.parse(json); } catch { throw new Error("service_account_credential is not valid JSON (paste the downloaded service-account key file)"); }
      cfg.serviceAccountEmail = String(parsed?.client_email ?? "").trim();
      cfg.privateKey = String(parsed?.private_key ?? "");
    } else {
      cfg.serviceAccountEmail = (c.clientId ?? "").trim();
      cfg.privateKey = c.clientSecret ?? "";
    }
    if (!cfg.serviceAccountEmail || !cfg.privateKey) {
      throw new Error("Gmail mailbox source requires the service-account key (extraConfig.service_account_credential, or clientId=client_email + clientSecret=private_key)");
    }
    if (!/-----BEGIN (RSA )?PRIVATE KEY-----/.test(cfg.privateKey)) {
      throw new Error("Gmail service-account private_key must be a PEM-encoded RSA private key");
    }
  }
  return cfg;
}

/** Strip every configured secret out of a message before it is logged or persisted. */
export function redactMailboxSecrets(msg: string, cfg: Partial<MailboxSourceConfig> | null | undefined): string {
  let out = msg;
  for (const s of [cfg?.clientSecret, cfg?.privateKey]) {
    if (typeof s === "string" && s.length >= 8 && out.includes(s)) out = out.split(s).join("[REDACTED]");
  }
  // A PEM body that reached the message by some other path (a JSON parse error
  // quoting its input, a vendor echo) is scrubbed by shape as well as by value.
  out = out.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[REDACTED PRIVATE KEY]");
  return out;
}

// ── OAuth tokens ──────────────────────────────────────────────────────────────

interface CachedToken { token: string; expiresAt: number }
const _tokenCache = new Map<string, CachedToken>();

function tokenCacheKey(cfg: MailboxSourceConfig, scope: string): string {
  return `${cfg.platform}|${cfg.mailbox}|${cfg.clientId || cfg.serviceAccountEmail}|${scope}`;
}

async function tokenErrorText(res: MailboxFetchResponse): Promise<string> {
  let detail = "";
  try {
    const j = await res.json();
    const code = typeof j?.error === "string" ? j.error : (j?.error?.code ?? "");
    const desc = typeof j?.error_description === "string" ? j.error_description : (j?.error?.message ?? "");
    detail = [code, desc].filter(Boolean).join(": ").slice(0, 200);
  } catch { /* non-JSON error body — status is enough */ }
  return `HTTP ${res.status}${detail ? ` (${detail})` : ""}`;
}

async function getGraphToken(cfg: MailboxSourceConfig): Promise<string> {
  const scope = "https://graph.microsoft.com/.default";
  const key = tokenCacheKey(cfg, scope);
  const cached = _tokenCache.get(key);
  if (cached && cached.expiresAt > Date.now()) return cached.token;

  const form = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: cfg.clientId,
    client_secret: cfg.clientSecret,
    scope,
  });
  const res = await mfetch(`https://${GRAPH_TOKEN_HOST}/${encodeURIComponent(cfg.azureTenantId)}/oauth2/v2.0/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
    timeoutMs: 15_000,
    maxBytes: 64 * 1024,
  });
  if (!res.ok) throw new Error(`Microsoft Graph token request failed: ${await tokenErrorText(res)}`);
  const j = await res.json() as { access_token?: string; expires_in?: number };
  if (!j?.access_token) throw new Error("Microsoft Graph token response carried no access_token");
  const ttl = Number.isFinite(j.expires_in) ? Math.max(60, Number(j.expires_in)) : 3600;
  _tokenCache.set(key, { token: j.access_token, expiresAt: Date.now() + (ttl - 60) * 1000 });
  return j.access_token;
}

function b64url(input: Buffer | string): string {
  return Buffer.from(input).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * RFC 7523 JWT bearer assertion for a Google service account with domain-wide
 * delegation: `sub` is the mailbox being impersonated. RS256 via node:crypto —
 * no library. Exported so the gate can verify the claims and signature.
 */
export function buildGoogleJwtAssertion(opts: {
  serviceAccountEmail: string; privateKey: string; scope: string; subject: string; nowSec?: number;
}): string {
  const iat = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = b64url(JSON.stringify({
    iss: opts.serviceAccountEmail,
    sub: opts.subject,
    scope: opts.scope,
    aud: `https://${GOOGLE_TOKEN_HOST}/token`,
    iat,
    exp: iat + 3600,
  }));
  const signer = createSign("RSA-SHA256");
  signer.update(`${header}.${claims}`);
  const signature = b64url(signer.sign(opts.privateKey));
  return `${header}.${claims}.${signature}`;
}

async function getGmailToken(cfg: MailboxSourceConfig, scope: string): Promise<string> {
  const key = tokenCacheKey(cfg, scope);
  const cached = _tokenCache.get(key);
  if (cached && cached.expiresAt > Date.now()) return cached.token;

  const assertion = buildGoogleJwtAssertion({
    serviceAccountEmail: cfg.serviceAccountEmail,
    privateKey: cfg.privateKey,
    scope,
    subject: cfg.mailbox,
  });
  const form = new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
    assertion,
  });
  const res = await mfetch(`https://${GOOGLE_TOKEN_HOST}/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form.toString(),
    timeoutMs: 15_000,
    maxBytes: 64 * 1024,
  });
  if (!res.ok) throw new Error(`Google token request failed: ${await tokenErrorText(res)}`);
  const j = await res.json() as { access_token?: string; expires_in?: number };
  if (!j?.access_token) throw new Error("Google token response carried no access_token");
  const ttl = Number.isFinite(j.expires_in) ? Math.max(60, Number(j.expires_in)) : 3600;
  _tokenCache.set(key, { token: j.access_token, expiresAt: Date.now() + (ttl - 60) * 1000 });
  return j.access_token;
}

export function __clearMailboxTokenCacheForTests(): void { _tokenCache.clear(); }

// ── Parsing primitives (pure; exported for the gate) ──────────────────────────

const NAMED_ENTITIES: Record<string, string> = {
  amp: "&", lt: "<", gt: ">", quot: "\"", apos: "'", nbsp: " ", sol: "/", colon: ":",
  period: ".", equals: "=", quest: "?", num: "#", percnt: "%", excl: "!", commat: "@",
};

/** Decode the HTML entities an email body actually contains (named, decimal, hex). */
export function decodeHtmlEntities(s: string): string {
  if (!s || s.indexOf("&") < 0) return s;
  return s.replace(/&(#x[0-9a-f]{1,6}|#\d{1,7}|[a-z]{1,8});/gi, (m, body: string) => {
    if (body[0] === "#") {
      const code = body[1] === "x" || body[1] === "X" ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
      if (!Number.isFinite(code) || code < 1 || code > 0x10ffff) return m;
      try { return String.fromCodePoint(code); } catch { return m; }
    }
    const named = NAMED_ENTITIES[body.toLowerCase()];
    return named !== undefined ? named : m;
  });
}

/** HTML → readable text: drop script/style/head, comments and tags, decode entities. */
export function htmlToText(html: string): string {
  if (!html) return "";
  return decodeHtmlEntities(
    html
      .replace(/<!--[\s\S]*?-->/g, " ")
      .replace(/<(script|style|head|title)\b[^>]*>[\s\S]*?<\/\1>/gi, " ")
      .replace(/<br\s*\/?>|<\/(p|div|tr|li|h[1-6]|blockquote|pre)>/gi, "\n")
      .replace(/<[^>]{0,2048}>/g, " "),
  ).replace(/[ \t\u00a0]+/g, " ").replace(/\n[ \t]+/g, "\n").replace(/\n{3,}/g, "\n\n").trim();
}

// A URL, as it appears in prose or an attribute. Trailing sentence punctuation
// and an unbalanced closing paren are trimmed afterwards.
const URL_RE = /\bhttps?:\/\/[^\s<>"'`{}|\\^\[\]]{1,2048}/gi;
const TRAILING_PUNCT_RE = /[.,;:!?'")\]]+$/;

function tidyUrl(raw: string): string | null {
  let u = raw.trim().replace(TRAILING_PUNCT_RE, "");
  // "(https://x.example/path)" leaves a balanced ')' we should keep, an
  // unbalanced one we should not.
  const open = (u.match(/\(/g) ?? []).length;
  const close = (u.match(/\)/g) ?? []).length;
  while (close > open && u.endsWith(")")) u = u.slice(0, -1);
  if (u.length < 10) return null;
  try { const p = new URL(u); if (p.protocol !== "http:" && p.protocol !== "https:" || !p.hostname) return null; } catch { return null; }
  return u;
}

function queryParam(u: URL, name: string): string | null {
  const v = u.searchParams.get(name);
  return v && v.trim() ? v.trim() : null;
}

/**
 * Peel one layer of rewrite wrapper off a URL, or return it unchanged.
 * Handles Microsoft Safe Links, Proofpoint URL Defense v1/v2/v3 and the Google
 * redirector. Every result is re-validated as an http(s) URL.
 */
export function unwrapUrlOnce(url: string): string {
  let u: URL;
  try { u = new URL(url); } catch { return url; }
  const host = u.hostname.toLowerCase();
  let inner: string | null = null;

  if (host.endsWith(".safelinks.protection.outlook.com") || host === "safelinks.protection.outlook.com") {
    inner = queryParam(u, "url");
  } else if (host === "urldefense.com" || host === "urldefense.proofpoint.com" || host.endsWith(".urldefense.com")) {
    // The wrapped URL is embedded verbatim, so its own `?query` lands in
    // u.search — read path + search together or the query (and the `__;`
    // terminator after it) is lost.
    const path = u.pathname + u.search;
    if (path.startsWith("/v3/__")) {
      // v3: /v3/__<url>__;<base64 of replaced chars>!!<hash>
      const end = path.indexOf("__;", 6);
      const raw = end > 6 ? path.slice(6, end) : path.slice(6);
      // Non-ASCII characters are replaced by '*' and listed in the ';' segment;
      // the plain-ASCII form is what matters for a domain/URL indicator.
      inner = raw.replace(/\*/g, "");
    } else if (path.startsWith("/v2/")) {
      // v2: ?u=<url with '-'→'%' and '_'→'/'>&d=…
      const enc = queryParam(u, "u");
      if (enc) {
        try { inner = decodeURIComponent(enc.replace(/-/g, "%").replace(/_/g, "/")); } catch { inner = null; }
      }
    } else if (path.startsWith("/v1/")) {
      inner = queryParam(u, "u");
    }
  } else if ((host === "www.google.com" || host === "google.com") && u.pathname === "/url") {
    inner = queryParam(u, "q") ?? queryParam(u, "url");
  }

  if (!inner) return url;
  // Safe Links and Google percent-encode the wrapped URL; a doubly-encoded value
  // (mail client + rewriter) needs a second pass, bounded.
  let decoded = inner;
  for (let i = 0; i < 2 && /%[0-9a-f]{2}/i.test(decoded) && !/^https?:\/\//i.test(decoded); i++) {
    try { decoded = decodeURIComponent(decoded); } catch { break; }
  }
  if (!/^https?:\/\//i.test(decoded)) {
    try { decoded = decodeURIComponent(decoded); } catch { /* keep */ }
  }
  return tidyUrl(decoded) ?? url;
}

/** Unwrap nested rewrite wrappers (bounded to 4 layers). */
export function unwrapUrl(url: string): string {
  let cur = url;
  for (let i = 0; i < 4; i++) {
    const next = unwrapUrlOnce(cur);
    if (next === cur) break;
    cur = next;
  }
  return cur;
}

export function urlDomain(url: string): string | null {
  try {
    const h = new URL(url).hostname.toLowerCase().replace(/\.$/, "");
    return h && h.includes(".") ? h : (h || null);
  } catch { return null; }
}

/**
 * Every distinct URL in a text body and an HTML body, wrappers unwrapped,
 * entities decoded, bounded to `max`. HTML hrefs are read as attributes (so an
 * `&amp;` inside a link decodes correctly) and then the visible text is
 * scanned too, because a phish often shows one URL and links another.
 */
export function extractUrls(textBody: string, htmlBody: string, max = 100): { urls: string[]; truncated: boolean } {
  const seen = new Set<string>();
  const out: string[] = [];
  let truncated = false;
  const push = (raw: string | null | undefined) => {
    if (!raw) return;
    const tidy = tidyUrl(decodeHtmlEntities(raw));
    if (!tidy) return;
    const unwrapped = unwrapUrl(tidy);
    if (seen.has(unwrapped)) return;
    if (out.length >= max) { truncated = true; return; }
    seen.add(unwrapped);
    out.push(unwrapped);
  };

  if (htmlBody) {
    const attr = /\b(?:href|src|action)\s*=\s*(?:"([^"]{1,4096})"|'([^']{1,4096})'|([^\s>]{1,4096}))/gi;
    let m: RegExpExecArray | null;
    let n = 0;
    while (n++ < 5000 && (m = attr.exec(htmlBody)) !== null) push(m[1] ?? m[2] ?? m[3]);
    const text = htmlToText(htmlBody);
    URL_RE.lastIndex = 0;
    n = 0;
    while (n++ < 5000 && (m = URL_RE.exec(text)) !== null) push(m[0]);
  }
  if (textBody) {
    const text = decodeHtmlEntities(textBody);
    URL_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    let n = 0;
    while (n++ < 5000 && (m = URL_RE.exec(text)) !== null) push(m[0]);
  }
  return { urls: out, truncated };
}

export interface AuthResults {
  spf: string | null;
  dkim: string | null;
  dmarc: string | null;
  compauth: string | null;
  /** Sender IP the receiving MTA evaluated SPF against, when the header says. */
  senderIp: string | null;
  raw: string | null;
}

/** Parse an Authentication-Results header (RFC 8601) into verdicts. */
export function parseAuthenticationResults(header: string | null | undefined): AuthResults {
  const raw = header && header.trim() ? header.trim().slice(0, 4096) : null;
  const pick = (name: string): string | null => {
    if (!raw) return null;
    const m = new RegExp(`(?:^|[\\s;(])${name}=([a-z]+)`, "i").exec(raw);
    return m ? m[1].toLowerCase() : null;
  };
  const ipm = raw ? /sender ip is ([0-9a-f.:]{3,45})/i.exec(raw) ?? /\bclient-ip=([0-9a-f.:]{3,45})/i.exec(raw) : null;
  return {
    spf: pick("spf"),
    dkim: pick("dkim"),
    dmarc: pick("dmarc"),
    compauth: pick("compauth"),
    senderIp: ipm ? ipm[1] : null,
    raw,
  };
}

const AUTH_FAIL = new Set(["fail", "softfail", "permerror", "temperror"]);
export function authFailed(v: string | null): boolean { return !!v && AUTH_FAIL.has(v); }

/** "Display Name <user@host>" / "user@host" → user@host (lowercased) or null. */
export function extractAddress(s: string | null | undefined): string | null {
  if (!s) return null;
  const angle = /<([^<>\s]+@[^<>\s]+)>/.exec(s);
  const bare = angle ? angle[1] : (/([^\s<>"',;()]+@[^\s<>"',;()]+)/.exec(s)?.[1] ?? null);
  return bare ? bare.toLowerCase().replace(/^mailto:/, "") : null;
}

export interface ParsedRfc822Headers {
  headers: Record<string, string>;
  from: string | null;
  replyTo: string[];
  returnPath: string | null;
  to: string[];
  subject: string | null;
  messageId: string | null;
  date: string | null;
  authenticationResults: string | null;
  receivedCount: number;
  truncated: boolean;
}

/**
 * Top-level RFC 822 headers of a message (an attached .eml, or the MIME of an
 * Outlook item attachment). Stops at the first blank line; bounded to
 * `maxBytes`; folded continuation lines are unfolded; the FIRST occurrence of a
 * header wins except Received, which is counted. Body content is never read.
 */
export function parseRfc822Headers(text: string, maxBytes = 64 * 1024): ParsedRfc822Headers {
  const truncated = text.length > maxBytes;
  const head = text.slice(0, maxBytes).replace(/^\ufeff/, "");
  const blank = head.search(/\r?\n\r?\n/);
  const block = blank >= 0 ? head.slice(0, blank) : head;
  const lines = block.split(/\r?\n/);
  const headers: Record<string, string> = {};
  let receivedCount = 0;
  let name = "";
  let value = "";
  const commit = () => {
    if (!name) return;
    const key = name.toLowerCase();
    if (key === "received") receivedCount++;
    if (headers[key] === undefined) headers[key] = value.trim().slice(0, 4096);
  };
  for (const line of lines) {
    if (/^[ \t]/.test(line)) { value += " " + line.trim(); continue; }
    const colon = line.indexOf(":");
    if (colon <= 0 || /[\s]/.test(line.slice(0, colon))) { commit(); name = ""; value = ""; continue; }
    commit();
    name = line.slice(0, colon);
    value = line.slice(colon + 1);
  }
  commit();
  const list = (v: string | undefined): string[] =>
    v ? Array.from(new Set(v.split(",").map((p) => extractAddress(p)).filter((a): a is string => !!a))) : [];
  return {
    headers,
    from: extractAddress(headers["from"]),
    replyTo: list(headers["reply-to"]),
    returnPath: extractAddress(headers["return-path"]),
    to: list(headers["to"]),
    subject: headers["subject"] ?? null,
    messageId: headers["message-id"] ? headers["message-id"].trim() : null,
    date: headers["date"] ?? null,
    authenticationResults: headers["authentication-results"] ?? null,
    receivedCount,
    truncated,
  };
}

const FORWARD_SUBJECT_RE = /^\s*(?:\[[^\]]{0,40}\]\s*)?(?:fwd?|fw|tr|wg|vs|doorst|enc|rv)\s*:/i;
const FORWARD_MARKER_RE = /-{2,}\s*(?:original message|forwarded message|mensaje original|message d'origine|ursprüngliche nachricht)\s*-{2,}|begin forwarded message:|^\s*from:\s.+$/im;

export interface ForwardInfo {
  isForward: boolean;
  /** The From: quoted in the forwarded body — the ORIGINAL sender of the phish. */
  originalFrom: string | null;
  originalSubject: string | null;
}

/** Best effort: is this a user's forward, and who originally sent the message inside it? */
export function detectForward(subject: string | null | undefined, textBody: string): ForwardInfo {
  const body = (textBody || "").slice(0, 16 * 1024);
  const subjectSaysForward = FORWARD_SUBJECT_RE.test(subject ?? "");
  const markerIdx = body.search(FORWARD_MARKER_RE);
  const isForward = subjectSaysForward || markerIdx >= 0;
  let originalFrom: string | null = null;
  let originalSubject: string | null = null;
  if (isForward) {
    const tail = markerIdx >= 0 ? body.slice(markerIdx) : body;
    const fromLine = /^[ \t>]*(?:\*\*)?from(?:\*\*)?\s*:\s*(.+)$/im.exec(tail);
    originalFrom = extractAddress(fromLine?.[1] ?? null);
    const subjLine = /^[ \t>]*(?:\*\*)?subject(?:\*\*)?\s*:\s*(.+)$/im.exec(tail);
    originalSubject = subjLine ? subjLine[1].trim().slice(0, 512) : null;
  }
  return { isForward, originalFrom, originalSubject };
}

export function sha256Hex(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

// ── Provider-neutral message model ────────────────────────────────────────────

export interface MailAttachmentMeta {
  name: string;
  size: number;
  contentType: string;
  sha256: string | null;
  isInline: boolean;
  /** Why the bytes were not hashed, when they were not. */
  hashSkipped: "too_large" | "no_content" | "fetch_failed" | null;
  /** Parsed top-level headers when the attachment is an RFC 822 message (.eml / item). */
  eml: ParsedRfc822Headers | null;
}

export interface NormalizedMailMessage {
  provider: MailboxPlatform;
  id: string;
  messageId: string | null;
  subject: string;
  from: string | null;
  fromName: string | null;
  replyTo: string[];
  returnPath: string | null;
  to: string[];
  receivedAt: Date;
  dateHeader: string | null;
  /** Lowercased header name → first value. Bounded per value. */
  headers: Record<string, string>;
  textBody: string;
  htmlBody: string;
  bodyBytesExamined: number;
  bodyTruncated: boolean;
  attachments: MailAttachmentMeta[];
  attachmentsTruncated: boolean;
  isRead: boolean | null;
}

export function isEmlAttachment(name: string, contentType: string): boolean {
  const ct = (contentType || "").toLowerCase();
  return ct === "message/rfc822" || /\.eml$/i.test(name || "");
}
export function isMsgAttachment(name: string, contentType: string): boolean {
  const ct = (contentType || "").toLowerCase();
  return ct === "application/vnd.ms-outlook" || /\.msg$/i.test(name || "");
}

const RISKY_EXT_RE = /\.(exe|scr|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|wsh|hta|msi|msp|dll|cpl|lnk|iso|img|vhd|vhdx|one|docm|xlsm|xlsb|pptm|dotm|xltm|zip|rar|7z|ace|arj|cab|gz|tgz|jar|html?|shtml|svg|chm|reg)$/i;

// ── Event construction ────────────────────────────────────────────────────────

export interface MailboxEventContext {
  tenantId: string;
  mailbox: string;
  provider: MailboxPlatform;
  bounds?: MailboxBounds;
  /** sha256 → hit, for the attachments of this message (looked up per poll). */
  iocHits?: Map<string, HashIocHit>;
}

export interface MailboxEventSummary {
  from: string | null;
  replyTo: string[];
  returnPath: string | null;
  recipient: string;
  subject: string;
  receivedAt: string;
  messageId: string | null;
  reporter: string | null;
  isForward: boolean;
  originalFrom: string | null;
  originalSubject: string | null;
  reportedMessage: {
    from: string | null; subject: string | null; messageId: string | null;
    auth: AuthResults; attachmentName: string;
  } | null;
  auth: AuthResults;
  urls: string[];
  urlDomains: string[];
  urlsTruncated: boolean;
  attachments: Array<{ name: string; size: number; contentType: string; sha256: string | null; hashSkipped: string | null; isEml: boolean; isMsg: boolean }>;
  attachmentsTruncated: boolean;
  iocHashHits: string[];
  senderIp: string | null;
  threatScore: number;
  bodyPreview: string;
  bodyBytesExamined: number;
  bodyTruncated: boolean;
}

/** Baseline threat score: auth failures + link count + attachment risk + IOC hits. */
export function computeThreatScore(input: {
  auth: AuthResults;
  reportedAuth?: AuthResults | null;
  urlCount: number;
  attachments: Array<{ name: string; isEml?: boolean }>;
  iocHits: number;
  replyToMismatch: boolean;
}): number {
  let score = 0;
  // The reported message's own verdicts (from an attached .eml) are the ones that
  // matter when present — the forward wrapper is authenticated by the reporter's
  // own domain and would read "pass" for every phish.
  const a = input.reportedAuth && (input.reportedAuth.spf || input.reportedAuth.dkim || input.reportedAuth.dmarc)
    ? input.reportedAuth : input.auth;
  if (authFailed(a.dmarc)) score += 35;
  if (authFailed(a.spf)) score += 20;
  if (authFailed(a.dkim)) score += 15;
  score += Math.min(input.urlCount, 10) * 3;
  if (input.attachments.some((x) => !x.isEml && RISKY_EXT_RE.test(x.name))) score += 15;
  if (input.attachments.some((x) => x.isEml)) score += 5;
  if (input.replyToMismatch) score += 10;
  if (input.iocHits > 0) score += 40;
  return Math.max(0, Math.min(100, score));
}

function levelFor(score: number): "error" | "warn" | "info" {
  return score >= 70 ? "error" : score >= 30 ? "warn" : "info";
}

function isIpLiteral(s: string | null): s is string {
  return !!s && (/^\d{1,3}(\.\d{1,3}){3}$/.test(s) || /^[0-9a-f:]+$/i.test(s) && s.includes(":"));
}

function domainOf(addr: string | null): string | null {
  if (!addr) return null;
  const at = addr.lastIndexOf("@");
  return at > 0 ? addr.slice(at + 1).toLowerCase() : null;
}

function extOf(name: string): string | null {
  const m = /\.([A-Za-z0-9]{1,10})$/.exec(name || "");
  return m ? m[1].toLowerCase() : null;
}

/**
 * ONE `email_reported` security event per message. Pure — the fetch layers
 * hand in a NormalizedMailMessage and this returns the BatchLogEntry the batch
 * writer stores plus the summary the "test" action returns to the operator.
 */
export function buildMailboxEvent(msg: NormalizedMailMessage, ctx: MailboxEventContext): { entry: BatchLogEntry; summary: MailboxEventSummary } {
  const bounds = ctx.bounds ?? mailboxBounds();
  const text = msg.textBody || htmlToText(msg.htmlBody);
  const forward = detectForward(msg.subject, text);
  const auth = parseAuthenticationResults(msg.headers["authentication-results"]);
  const { urls, truncated: urlsTruncated } = extractUrls(msg.textBody, msg.htmlBody, bounds.maxUrls);
  const urlDomains = Array.from(new Set(urls.map(urlDomain).filter((d): d is string => !!d)));

  const attachments = msg.attachments.map((a) => ({
    name: a.name, size: a.size, contentType: a.contentType, sha256: a.sha256, hashSkipped: a.hashSkipped,
    isEml: isEmlAttachment(a.name, a.contentType), isMsg: isMsgAttachment(a.name, a.contentType),
  }));
  const emlAtt = msg.attachments.find((a) => a.eml);
  const reportedMessage = emlAtt?.eml ? {
    from: emlAtt.eml.from,
    subject: emlAtt.eml.subject,
    messageId: emlAtt.eml.messageId,
    auth: parseAuthenticationResults(emlAtt.eml.authenticationResults),
    attachmentName: emlAtt.name,
  } : null;

  const hashes = msg.attachments.map((a) => a.sha256).filter((h): h is string => !!h);
  const iocHashHits = hashes.filter((h) => ctx.iocHits?.has(h.toLowerCase()));

  // Who forwarded it: on a forward, the wrapper's From is the reporter and the
  // quoted From (or the .eml's From) is the phisher. On a direct delivery the
  // mailbox itself was the target and there is no reporter.
  const reporter = forward.isForward || reportedMessage ? msg.from : null;
  const originalFrom = reportedMessage?.from ?? forward.originalFrom ?? null;
  const effectiveFrom = originalFrom ?? msg.from;
  const recipient = msg.to[0] ?? ctx.mailbox;

  const replyToMismatch = msg.replyTo.some((r) => domainOf(r) && domainOf(r) !== domainOf(effectiveFrom));
  const threatScore = computeThreatScore({
    auth,
    reportedAuth: reportedMessage?.auth ?? null,
    urlCount: urls.length,
    attachments,
    iocHits: iocHashHits.length,
    replyToMismatch,
  });
  const effectiveAuth = reportedMessage && (reportedMessage.auth.spf || reportedMessage.auth.dkim || reportedMessage.auth.dmarc)
    ? reportedMessage.auth : auth;
  const senderIp = isIpLiteral(effectiveAuth.senderIp) ? effectiveAuth.senderIp
    : isIpLiteral(auth.senderIp) ? auth.senderIp
    : (() => { const x = (msg.headers["x-originating-ip"] ?? "").replace(/[\[\]]/g, "").trim(); return isIpLiteral(x) ? x : null; })();

  // Message: domains FIRST so the IOC matcher's bounded scan (2 KB, 12 hosts)
  // reaches the links before it reaches the reporter's own domain.
  const fmtAuth = (a: AuthResults) => `spf=${a.spf ?? "none"} dkim=${a.dkim ?? "none"} dmarc=${a.dmarc ?? "none"}`;
  const parts: string[] = [];
  parts.push(`email_reported: "${(msg.subject || "(no subject)").replace(/[\r\n]+/g, " ").slice(0, 200)}"`);
  parts.push(urlDomains.length ? `links: ${urlDomains.slice(0, 12).join(", ")}${urlDomains.length > 12 ? ` (+${urlDomains.length - 12} more)` : ""}` : "links: none");
  parts.push(`from ${effectiveFrom ?? "unknown"} to ${recipient}${reporter && reporter !== effectiveFrom ? ` reported by ${reporter}` : ""}`);
  parts.push(`auth: ${fmtAuth(effectiveAuth)}`);
  parts.push(`urls=${urls.length}${urlsTruncated ? "+" : ""} attachments=${attachments.length}${msg.attachmentsTruncated ? "+" : ""}`);
  if (hashes.length) parts.push(`sha256=${hashes.slice(0, 5).join(",")}`);
  if (iocHashHits.length) parts.push(`ioc_hash_match=${iocHashHits.join(",")}`);
  if (attachments.some((a) => a.isMsg)) parts.push("outlook .msg attachment recorded (not parsed)");
  const message = parts.join(" — ").slice(0, 8000);

  const iocs: string[] = [
    ...hashes.slice(0, bounds.maxAttachments).map((h) => `sha256:${h}`),
    ...urlDomains.slice(0, 40).map((d) => `domain:${d}`),
    ...urls.slice(0, 20).map((u) => `url:${u.slice(0, 512)}`),
  ];

  const firstUrl = urls[0] ?? null;
  const firstAtt = msg.attachments[0] ?? null;
  const firstHit = iocHashHits[0] ? ctx.iocHits!.get(iocHashHits[0].toLowerCase())! : null;
  const receivedIso = msg.receivedAt.toISOString();

  const normalizedPayload: Record<string, unknown> = {
    "@timestamp": receivedIso,
    event: {
      kind: "event", category: ["email"], type: ["info"], action: "email_reported",
      dataset: "mailbox.reported_phishing", module: "mailbox", provider: ctx.provider,
      risk_score: threatScore, outcome: "unknown",
    },
    email: {
      message_id: reportedMessage?.messageId ?? msg.messageId ?? undefined,
      subject: reportedMessage?.subject ?? msg.subject,
      direction: "inbound",
      delivery_timestamp: receivedIso,
      origination_timestamp: msg.dateHeader ?? undefined,
      from: { address: effectiveFrom ?? undefined },
      sender: { address: msg.returnPath ?? effectiveFrom ?? undefined },
      reply_to: { address: msg.replyTo },
      to: { address: msg.to.length ? msg.to : [ctx.mailbox] },
      spf: { result: effectiveAuth.spf ?? "none" },
      dkim: { result: effectiveAuth.dkim ?? "none" },
      dmarc: { result: effectiveAuth.dmarc ?? "none" },
      authentication_results: effectiveAuth.raw ?? undefined,
      attachments: attachments.length ? {
        file: {
          name: attachments.map((a) => a.name),
          size: attachments.map((a) => a.size),
          mime_type: attachments.map((a) => a.contentType),
          extension: attachments.map((a) => extOf(a.name) ?? ""),
          hash: { sha256: hashes },
        },
      } : undefined,
    },
    url: firstUrl ? { full: firstUrl, original: firstUrl, domain: urlDomain(firstUrl) ?? undefined } : undefined,
    file: firstAtt ? {
      name: firstAtt.name, size: firstAtt.size, extension: extOf(firstAtt.name) ?? undefined,
      mime_type: firstAtt.contentType, hash: firstAtt.sha256 ? { sha256: firstAtt.sha256 } : undefined,
    } : undefined,
    threat: firstHit ? {
      indicator: {
        type: "file",
        file: { hash: { sha256: firstHit.value } },
        description: firstHit.description ?? undefined,
        provider: "ioc_entries",
        confidence: firstHit.threatLevel,
      },
    } : undefined,
    source: senderIp ? { ip: senderIp } : undefined,
    user: reporter ? { name: reporter, email: reporter } : undefined,
    related: {
      hash: hashes,
      hosts: urlDomains.slice(0, 100),
      user: Array.from(new Set([reporter, effectiveFrom, recipient].filter((x): x is string => !!x))),
      ip: senderIp ? [senderIp] : [],
    },
    labels: {
      mailbox: ctx.mailbox,
      provider: ctx.provider,
      reporter: reporter ?? "",
      is_forward: forward.isForward ? "true" : "false",
      original_from: originalFrom ?? "",
      url_count: String(urls.length),
      attachment_count: String(attachments.length),
      ioc_hash_match: iocHashHits.length ? "true" : "false",
      reported_message_attached: reportedMessage ? "true" : "false",
    },
  };
  for (const k of Object.keys(normalizedPayload)) if (normalizedPayload[k] === undefined) delete normalizedPayload[k];

  const summary: MailboxEventSummary = {
    from: msg.from, replyTo: msg.replyTo, returnPath: msg.returnPath, recipient,
    subject: msg.subject, receivedAt: receivedIso, messageId: msg.messageId,
    reporter, isForward: forward.isForward, originalFrom, originalSubject: forward.originalSubject,
    reportedMessage, auth, urls, urlDomains, urlsTruncated, attachments,
    attachmentsTruncated: msg.attachmentsTruncated, iocHashHits, senderIp, threatScore,
    bodyPreview: text.slice(0, 256), bodyBytesExamined: msg.bodyBytesExamined, bodyTruncated: msg.bodyTruncated,
  };

  const entry: BatchLogEntry = {
    tenantId: ctx.tenantId,
    timestamp: msg.receivedAt,
    source: `mailbox:${ctx.mailbox}`,
    level: levelFor(threatScore),
    category: "email",
    message,
    sourceIp: senderIp,
    user: reporter ?? recipient,
    action: "email_reported",
    threatScore,
    iocs,
    // The body itself is NOT stored — only what was extracted from it.
    rawPayload: {
      provider: ctx.provider, mailbox: ctx.mailbox, id: msg.id, ...summary,
      headers: pickInterestingHeaders(msg.headers),
    },
    normalizedPayload,
  } as BatchLogEntry;
  return { entry, summary };
}

const INTERESTING_HEADERS = ["authentication-results", "received-spf", "return-path", "reply-to", "x-originating-ip",
  "x-sender", "x-mailer", "list-unsubscribe", "x-ms-exchange-organization-authas", "x-forefront-antispam-report",
  "x-microsoft-antispam", "arc-authentication-results", "x-priority", "x-original-sender", "x-google-original-from"];
function pickInterestingHeaders(h: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const k of INTERESTING_HEADERS) if (h[k] !== undefined) out[k] = h[k].slice(0, 1024);
  return out;
}

// ── Microsoft Graph ───────────────────────────────────────────────────────────

const GRAPH_SELECT = "id,subject,from,sender,replyTo,toRecipients,receivedDateTime,internetMessageId,internetMessageHeaders,body,hasAttachments,isRead";

function graphUser(cfg: MailboxSourceConfig): string {
  return `https://${GRAPH_HOST}/v1.0/users/${encodeURIComponent(cfg.mailbox)}`;
}

function graphHeaders(token: string): Record<string, string> {
  return { Authorization: `Bearer ${token}`, Accept: "application/json" };
}

async function graphJson(url: string, token: string, init: MailboxFetchInit = {}): Promise<any> {
  const res = await mfetch(url, { ...init, headers: { ...graphHeaders(token), ...(init.headers ?? {}) } });
  if (!res.ok) throw new Error(`Microsoft Graph ${init.method ?? "GET"} failed: ${await tokenErrorText(res)}`);
  if (res.status === 204) return null;
  try { return await res.json(); } catch { return null; }
}

function graphAddr(x: any): string | null { return extractAddress(x?.emailAddress?.address ?? null); }

function normalizeGraphMessage(m: any, bounds: MailboxBounds, attachments: MailAttachmentMeta[], attachmentsTruncated: boolean): NormalizedMailMessage {
  const headers: Record<string, string> = {};
  if (Array.isArray(m.internetMessageHeaders)) {
    for (const h of m.internetMessageHeaders.slice(0, 500)) {
      const k = String(h?.name ?? "").toLowerCase();
      if (k && headers[k] === undefined) headers[k] = String(h?.value ?? "").slice(0, 4096);
    }
  }
  const content = String(m.body?.content ?? "");
  const bodyTruncated = Buffer.byteLength(content, "utf8") > bounds.maxBodyBytes;
  const examined = bodyTruncated ? Buffer.from(content, "utf8").subarray(0, bounds.maxBodyBytes).toString("utf8") : content;
  const isHtml = String(m.body?.contentType ?? "").toLowerCase() === "html";
  const received = new Date(m.receivedDateTime ?? Date.now());
  return {
    provider: "m365_mailbox",
    id: String(m.id ?? ""),
    messageId: m.internetMessageId ? String(m.internetMessageId) : (headers["message-id"] ?? null),
    subject: String(m.subject ?? ""),
    from: graphAddr(m.from) ?? graphAddr(m.sender) ?? extractAddress(headers["from"]),
    fromName: m.from?.emailAddress?.name ?? null,
    replyTo: Array.isArray(m.replyTo) ? m.replyTo.map(graphAddr).filter((a: string | null): a is string => !!a) : [],
    returnPath: extractAddress(headers["return-path"]),
    to: Array.isArray(m.toRecipients) ? m.toRecipients.map(graphAddr).filter((a: string | null): a is string => !!a) : [],
    receivedAt: isNaN(received.getTime()) ? new Date() : received,
    dateHeader: headers["date"] ?? null,
    headers,
    textBody: isHtml ? "" : examined,
    htmlBody: isHtml ? examined : "",
    bodyBytesExamined: Buffer.byteLength(examined, "utf8"),
    bodyTruncated,
    attachments,
    attachmentsTruncated,
    isRead: typeof m.isRead === "boolean" ? m.isRead : null,
  };
}

async function graphAttachments(cfg: MailboxSourceConfig, token: string, messageId: string, bounds: MailboxBounds): Promise<{ attachments: MailAttachmentMeta[]; truncated: boolean }> {
  const base = `${graphUser(cfg)}/messages/${encodeURIComponent(messageId)}/attachments`;
  const list = await graphJson(`${base}?$select=id,name,contentType,size,isInline&$top=${bounds.maxAttachments + 1}`, token, { maxBytes: 4 * 1024 * 1024 });
  const items: any[] = Array.isArray(list?.value) ? list.value : [];
  const truncated = items.length > bounds.maxAttachments;
  const out: MailAttachmentMeta[] = [];
  for (const a of items.slice(0, bounds.maxAttachments)) {
    const odataType = String(a["@odata.type"] ?? "");
    const isItem = odataType.endsWith(".itemAttachment");
    const name = String(a.name ?? (isItem ? "attached-message.eml" : "attachment"));
    const contentType = String(a.contentType ?? (isItem ? "message/rfc822" : "application/octet-stream"));
    const size = Number(a.size ?? 0) || 0;
    const meta: MailAttachmentMeta = { name, size, contentType, sha256: null, isInline: Boolean(a.isInline), hashSkipped: null, eml: null };
    if (bounds.maxAttachmentBytes <= 0 || size > bounds.maxAttachmentBytes) {
      meta.hashSkipped = "too_large";
      out.push(meta);
      continue;
    }
    try {
      let bytes: Buffer | null = null;
      if (isItem) {
        // An Outlook "forward as attachment" is an itemAttachment; Graph serves
        // its MIME at /$value. safeFetchJson decodes the body as UTF-8, which is
        // lossless for the 7-bit MIME Exchange emits; the hash is over that
        // re-encoding (recorded as such in the summary's contentType).
        const res = await mfetch(`${base}/${encodeURIComponent(String(a.id))}/$value`, {
          headers: { Authorization: `Bearer ${token}`, Accept: "message/rfc822" },
          maxBytes: bounds.maxAttachmentBytes,
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        bytes = Buffer.from(await res.text(), "utf8");
        meta.contentType = "message/rfc822";
      } else {
        const full = await graphJson(`${base}/${encodeURIComponent(String(a.id))}`, token, { maxBytes: Math.ceil(bounds.maxAttachmentBytes * 1.4) + 65536 });
        if (typeof full?.contentBytes === "string") bytes = Buffer.from(full.contentBytes, "base64");
      }
      if (!bytes) { meta.hashSkipped = "no_content"; out.push(meta); continue; }
      if (bytes.length > bounds.maxAttachmentBytes) { meta.hashSkipped = "too_large"; out.push(meta); continue; }
      meta.sha256 = sha256Hex(bytes);
      meta.size = meta.size || bytes.length;
      if (isEmlAttachment(name, meta.contentType)) {
        meta.eml = parseRfc822Headers(bytes.toString("utf8"), bounds.maxEmlHeaderBytes);
      }
    } catch (err: any) {
      meta.hashSkipped = "fetch_failed";
      log.debug(`attachment fetch failed for message ${messageId}: ${redactMailboxSecrets(String(err?.message ?? err), cfg)}`);
    }
    out.push(meta);
  }
  return { attachments: out, truncated };
}

async function graphListMessages(cfg: MailboxSourceConfig, token: string, sinceIso: string | null, limit: number, newestFirst: boolean): Promise<any[]> {
  const out: any[] = [];
  const pageSize = Math.min(50, Math.max(1, limit));
  let url: string | null =
    `${graphUser(cfg)}/mailFolders/${encodeURIComponent(cfg.folder)}/messages` +
    `?$select=${encodeURIComponent(GRAPH_SELECT)}` +
    `&$orderby=${encodeURIComponent(`receivedDateTime ${newestFirst ? "desc" : "asc"}`)}` +
    `&$top=${pageSize}` +
    (sinceIso ? `&$filter=${encodeURIComponent(`receivedDateTime gt ${sinceIso}`)}` : "");
  let pages = 0;
  while (url && out.length < limit && pages++ < 40) {
    const page = await graphJson(url, token, { maxBytes: 64 * 1024 * 1024, timeoutMs: 60_000 });
    const items: any[] = Array.isArray(page?.value) ? page.value : [];
    for (const m of items) { if (out.length < limit) out.push(m); }
    const next = typeof page?.["@odata.nextLink"] === "string" ? page["@odata.nextLink"] : null;
    url = next && out.length < limit ? next : null;
  }
  return out;
}

async function graphPostIngest(cfg: MailboxSourceConfig, token: string, ids: string[]): Promise<void> {
  for (const id of ids) {
    const base = `${graphUser(cfg)}/messages/${encodeURIComponent(id)}`;
    try {
      if (cfg.markAsRead) {
        await graphJson(base, token, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ isRead: true }), maxBytes: 1024 * 1024 });
      }
      if (cfg.moveToFolder) {
        await graphJson(`${base}/move`, token, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ destinationId: cfg.moveToFolder }), maxBytes: 1024 * 1024 });
      }
    } catch (err: any) {
      log.warn(`post-ingest action failed for ${cfg.mailbox} message: ${redactMailboxSecrets(String(err?.message ?? err), cfg)}`);
    }
  }
}

async function pollGraph(cfg: MailboxSourceConfig, currentCursor: string | null, bounds: MailboxBounds, opts: { preview?: boolean } = {}): Promise<PollOutcome> {
  const token = await getGraphToken(cfg);
  const lookback = new Date(Date.now() - 24 * 3_600_000).toISOString();
  const since = opts.preview ? null : (currentCursor && !isNaN(Date.parse(currentCursor)) ? currentCursor : lookback);
  const limit = opts.preview ? 1 : cfg.maxMessages;
  const raw = await graphListMessages(cfg, token, since, limit, !!opts.preview);

  const messages: NormalizedMailMessage[] = [];
  let newest = since ?? lookback;
  for (const m of raw) {
    const att = m.hasAttachments ? await graphAttachments(cfg, token, String(m.id), bounds) : { attachments: [], truncated: false };
    const nm = normalizeGraphMessage(m, bounds, att.attachments, att.truncated);
    messages.push(nm);
    const iso = nm.receivedAt.toISOString();
    if (Date.parse(iso) > Date.parse(newest)) newest = iso;
  }
  const cursor = opts.preview ? (currentCursor ?? "") : (messages.length ? newest : (since ?? lookback));
  const ids = messages.map((m) => m.id);
  return {
    messages,
    cursor,
    postIngest: !opts.preview && (cfg.markAsRead || cfg.moveToFolder) && ids.length
      ? () => graphPostIngest(cfg, token, ids)
      : undefined,
  };
}

// ── Gmail ─────────────────────────────────────────────────────────────────────

const GMAIL_SCOPE_RO = "https://www.googleapis.com/auth/gmail.readonly";
const GMAIL_SCOPE_RW = "https://www.googleapis.com/auth/gmail.modify";

function gmailUser(cfg: MailboxSourceConfig): string {
  return `https://${GMAIL_HOST}/gmail/v1/users/${encodeURIComponent(cfg.mailbox)}`;
}

async function gmailJson(url: string, token: string, init: MailboxFetchInit = {}): Promise<{ status: number; body: any }> {
  const res = await mfetch(url, { ...init, headers: { Authorization: `Bearer ${token}`, Accept: "application/json", ...(init.headers ?? {}) } });
  if (!res.ok) {
    if (res.status === 404) return { status: 404, body: null };
    throw new Error(`Gmail ${init.method ?? "GET"} failed: ${await tokenErrorText(res)}`);
  }
  // await, or `body` is the PROMISE rather than the parsed document — and
  // every caller reads it as `r.body?.messages` / `r.body?.historyId`, which
  // on a promise is `undefined`: the poll listed nothing and never advanced
  // its cursor. A rejected parse also only reaches the catch once awaited.
  let body: any;
  try { body = await res.json(); } catch { body = null; }
  return { status: res.status, body };
}

function b64urlDecode(s: string): Buffer {
  return Buffer.from(String(s).replace(/-/g, "+").replace(/_/g, "/"), "base64");
}

interface GmailPartWalk {
  text: string[]; html: string[];
  attachments: Array<{ part: any; name: string; contentType: string; size: number; attachmentId: string | null; inlineData: string | null; nestedHeaders: any[] | null }>;
}

function walkGmailParts(part: any, acc: GmailPartWalk, depth: number): void {
  if (!part || typeof part !== "object" || depth > 12) return;
  const mime = String(part.mimeType ?? "").toLowerCase();
  const filename = String(part.filename ?? "");
  const body = part.body ?? {};
  const isAttachment = !!filename || !!body.attachmentId || mime === "message/rfc822";
  if (isAttachment) {
    // Gmail expands an attached RFC 822 message into nested parts whose first
    // part carries the attached message's own headers — that IS the .eml.
    const nested = mime === "message/rfc822" && Array.isArray(part.parts) && Array.isArray(part.parts[0]?.headers)
      ? part.parts[0].headers : null;
    acc.attachments.push({
      part, name: filename || (mime === "message/rfc822" ? "attached-message.eml" : "attachment"),
      contentType: mime || "application/octet-stream", size: Number(body.size ?? 0) || 0,
      attachmentId: body.attachmentId ? String(body.attachmentId) : null,
      inlineData: typeof body.data === "string" ? body.data : null,
      nestedHeaders: nested,
    });
    return;
  }
  if (mime === "text/plain" && typeof body.data === "string") acc.text.push(b64urlDecode(body.data).toString("utf8"));
  else if (mime === "text/html" && typeof body.data === "string") acc.html.push(b64urlDecode(body.data).toString("utf8"));
  if (Array.isArray(part.parts)) for (const p of part.parts.slice(0, 64)) walkGmailParts(p, acc, depth + 1);
}

function headersToMap(list: any[] | null | undefined): Record<string, string> {
  const headers: Record<string, string> = {};
  if (Array.isArray(list)) {
    for (const h of list.slice(0, 500)) {
      const k = String(h?.name ?? "").toLowerCase();
      if (k && headers[k] === undefined) headers[k] = String(h?.value ?? "").slice(0, 4096);
    }
  }
  return headers;
}

function emlFromHeaderList(list: any[]): ParsedRfc822Headers {
  // Rebuild a header block from Gmail's parsed list so one parser serves both providers.
  const block = list.slice(0, 500).map((h) => `${String(h?.name ?? "")}: ${String(h?.value ?? "").replace(/[\r\n]+/g, " ")}`).join("\r\n") + "\r\n\r\n";
  return parseRfc822Headers(block);
}

async function normalizeGmailMessage(cfg: MailboxSourceConfig, token: string, full: any, bounds: MailboxBounds): Promise<NormalizedMailMessage> {
  const payload = full?.payload ?? {};
  const headers = headersToMap(payload.headers);
  const walk: GmailPartWalk = { text: [], html: [], attachments: [] };
  walkGmailParts(payload, walk, 0);
  const clip = (s: string) => {
    const truncated = Buffer.byteLength(s, "utf8") > bounds.maxBodyBytes;
    return { text: truncated ? Buffer.from(s, "utf8").subarray(0, bounds.maxBodyBytes).toString("utf8") : s, truncated };
  };
  const t = clip(walk.text.join("\n"));
  const h = clip(walk.html.join("\n"));

  const attachmentsTruncated = walk.attachments.length > bounds.maxAttachments;
  const attachments: MailAttachmentMeta[] = [];
  for (const a of walk.attachments.slice(0, bounds.maxAttachments)) {
    const meta: MailAttachmentMeta = { name: a.name, size: a.size, contentType: a.contentType, sha256: null, isInline: false, hashSkipped: null, eml: null };
    if (a.nestedHeaders) meta.eml = emlFromHeaderList(a.nestedHeaders);
    if (bounds.maxAttachmentBytes <= 0 || a.size > bounds.maxAttachmentBytes) {
      meta.hashSkipped = "too_large";
    } else {
      try {
        let bytes: Buffer | null = null;
        if (a.inlineData) bytes = b64urlDecode(a.inlineData);
        else if (a.attachmentId) {
          const r = await gmailJson(`${gmailUser(cfg)}/messages/${encodeURIComponent(String(full.id))}/attachments/${encodeURIComponent(a.attachmentId)}`, token,
            { maxBytes: Math.ceil(bounds.maxAttachmentBytes * 1.4) + 65536 });
          if (typeof r.body?.data === "string") bytes = b64urlDecode(r.body.data);
        }
        if (!bytes) meta.hashSkipped = "no_content";
        else if (bytes.length > bounds.maxAttachmentBytes) meta.hashSkipped = "too_large";
        else {
          meta.sha256 = sha256Hex(bytes);
          meta.size = meta.size || bytes.length;
          if (!meta.eml && isEmlAttachment(a.name, a.contentType)) meta.eml = parseRfc822Headers(bytes.toString("utf8"), bounds.maxEmlHeaderBytes);
        }
      } catch (err: any) {
        meta.hashSkipped = "fetch_failed";
        log.debug(`gmail attachment fetch failed: ${redactMailboxSecrets(String(err?.message ?? err), cfg)}`);
      }
    }
    attachments.push(meta);
  }

  const internal = Number(full?.internalDate);
  const received = Number.isFinite(internal) && internal > 0 ? new Date(internal) : new Date(headers["date"] ?? Date.now());
  const labels: string[] = Array.isArray(full?.labelIds) ? full.labelIds.map(String) : [];
  const list = (v: string | undefined) => v ? Array.from(new Set(v.split(",").map((p) => extractAddress(p)).filter((x): x is string => !!x))) : [];
  return {
    provider: "gmail_mailbox",
    id: String(full?.id ?? ""),
    messageId: headers["message-id"] ?? null,
    subject: headers["subject"] ?? "",
    from: extractAddress(headers["from"]),
    fromName: null,
    replyTo: list(headers["reply-to"]),
    returnPath: extractAddress(headers["return-path"]),
    to: list(headers["to"]).length ? list(headers["to"]) : list(headers["delivered-to"]),
    receivedAt: isNaN(received.getTime()) ? new Date() : received,
    dateHeader: headers["date"] ?? null,
    headers,
    textBody: t.text,
    htmlBody: h.text,
    bodyBytesExamined: Buffer.byteLength(t.text, "utf8") + Buffer.byteLength(h.text, "utf8"),
    bodyTruncated: t.truncated || h.truncated,
    attachments,
    attachmentsTruncated,
    isRead: labels.length ? !labels.includes("UNREAD") : null,
  };
}

async function gmailPostIngest(cfg: MailboxSourceConfig, token: string, ids: string[]): Promise<void> {
  const body: Record<string, string[]> = {};
  if (cfg.markAsRead) body.removeLabelIds = ["UNREAD"];
  if (cfg.moveToFolder) {
    body.addLabelIds = [cfg.moveToFolder];
    body.removeLabelIds = Array.from(new Set([...(body.removeLabelIds ?? []), cfg.folder]));
  }
  for (const id of ids) {
    try {
      await gmailJson(`${gmailUser(cfg)}/messages/${encodeURIComponent(id)}/modify`, token,
        { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), maxBytes: 1024 * 1024 });
    } catch (err: any) {
      log.warn(`post-ingest action failed for ${cfg.mailbox} message: ${redactMailboxSecrets(String(err?.message ?? err), cfg)}`);
    }
  }
}

async function pollGmail(cfg: MailboxSourceConfig, currentCursor: string | null, bounds: MailboxBounds, opts: { preview?: boolean } = {}): Promise<PollOutcome> {
  const scope = !opts.preview && (cfg.markAsRead || cfg.moveToFolder) ? GMAIL_SCOPE_RW : GMAIL_SCOPE_RO;
  const token = await getGmailToken(cfg, scope);
  const limit = opts.preview ? 1 : cfg.maxMessages;
  const base = gmailUser(cfg);

  let ids: string[] = [];
  let cursor: string;
  const useHistory = !opts.preview && !!currentCursor && /^\d+$/.test(currentCursor);
  let historyWorked = false;

  if (useHistory) {
    // Incremental: everything added since the recorded historyId. The cursor
    // advances to the last history record CONSUMED, not the mailbox's newest,
    // so a poll that hits the message cap resumes exactly where it stopped.
    let pageToken: string | null = null;
    let lastConsumed = currentCursor!;
    let latest = currentCursor!;
    const seen = new Set<string>();
    let pages = 0;
    let expired = false;
    let capped = false;
    do {
      const url: string = `${base}/history?startHistoryId=${encodeURIComponent(currentCursor!)}&historyTypes=messageAdded` +
        `&labelId=${encodeURIComponent(cfg.folder)}&maxResults=500${pageToken ? `&pageToken=${encodeURIComponent(pageToken)}` : ""}`;
      const r = await gmailJson(url, token, { maxBytes: 8 * 1024 * 1024 });
      if (r.status === 404) { expired = true; break; }
      if (typeof r.body?.historyId === "string" || typeof r.body?.historyId === "number") latest = String(r.body.historyId);
      const records: any[] = Array.isArray(r.body?.history) ? r.body.history : [];
      for (const rec of records) {
        const added: any[] = Array.isArray(rec?.messagesAdded) ? rec.messagesAdded : [];
        for (const a of added) {
          const id = a?.message?.id ? String(a.message.id) : null;
          if (id && !seen.has(id)) {
            if (seen.size >= limit) { capped = true; break; }
            seen.add(id);
          }
        }
        if (capped) break;
        if (rec?.id) lastConsumed = String(rec.id);
      }
      if (capped) break;
      pageToken = typeof r.body?.nextPageToken === "string" ? r.body.nextPageToken : null;
    } while (pageToken && pages++ < 20);
    if (!expired) {
      historyWorked = true;
      ids = Array.from(seen);
      cursor = capped || pageToken ? lastConsumed : latest;
    } else {
      cursor = currentCursor!;
    }
  }
  if (!historyWorked) {
    // First poll (or an expired historyId): take the profile's historyId FIRST,
    // then list — a message that lands mid-poll is then re-delivered by the
    // next history poll rather than skipped. The listing looks back 24 h to
    // match the Graph side's first-poll window.
    const profile = await gmailJson(`${base}/profile`, token, { maxBytes: 64 * 1024 });
    const profileHistoryId = profile.body?.historyId != null ? String(profile.body.historyId) : (currentCursor ?? "");
    const listUrl = `${base}/messages?maxResults=${limit}&labelIds=${encodeURIComponent(cfg.folder)}` + (opts.preview ? "" : `&q=${encodeURIComponent("newer_than:1d")}`);
    const r = await gmailJson(listUrl, token, { maxBytes: 4 * 1024 * 1024 });
    const listed: any[] = Array.isArray(r.body?.messages) ? r.body.messages : [];
    ids = listed.map((m) => String(m?.id ?? "")).filter(Boolean).slice(0, limit);
    cursor = opts.preview ? (currentCursor ?? "") : profileHistoryId;
  }

  const messages: NormalizedMailMessage[] = [];
  for (const id of ids) {
    const r = await gmailJson(`${base}/messages/${encodeURIComponent(id)}?format=full`, token, { maxBytes: 32 * 1024 * 1024, timeoutMs: 60_000 });
    if (!r.body) continue; // deleted between list and fetch
    messages.push(await normalizeGmailMessage(cfg, token, r.body, bounds));
  }
  // Oldest first, like the Graph side, so the batch reads chronologically.
  messages.sort((a, b) => a.receivedAt.getTime() - b.receivedAt.getTime());
  const msgIds = messages.map((m) => m.id);
  return {
    messages,
    cursor: cursor!,
    postIngest: !opts.preview && (cfg.markAsRead || cfg.moveToFolder) && msgIds.length
      ? () => gmailPostIngest(cfg, token, msgIds)
      : undefined,
  };
}

// ── Framework entry points ────────────────────────────────────────────────────

interface PollOutcome {
  messages: NormalizedMailMessage[];
  cursor: string;
  postIngest?: () => Promise<void>;
}

async function iocHitsFor(tenantId: string, messages: NormalizedMailMessage[]): Promise<Map<string, HashIocHit>> {
  const hashes = new Set<string>();
  for (const m of messages) for (const a of m.attachments) if (a.sha256) hashes.add(a.sha256.toLowerCase());
  if (hashes.size === 0) return new Map();
  try {
    return await _hashIocLookup(tenantId, Array.from(hashes));
  } catch (err: any) {
    log.warn(`IOC hash lookup failed (events ingest without threat.indicator enrichment): ${err?.message ?? String(err)}`);
    return new Map();
  }
}

export interface MailboxPollResult {
  events: BatchLogEntry[];
  cursor: string;
  /** Runs only after the batch writer ACCEPTED every event (see runCollectorPoll). */
  postIngest?: () => Promise<void>;
}

/**
 * One poll of a mailbox source. Returns the events and the advanced cursor;
 * markAsRead / moveToFolder are deferred to `postIngest`, which the collector
 * framework calls only when nothing was shed by ingest backpressure — a moved
 * message cannot be re-fetched from the cursor, so it must never be moved
 * before it is safely queued.
 */
export async function pollMailbox(c: EdrCollector): Promise<MailboxPollResult> {
  const cfg = resolveMailboxConfig(c);
  const bounds = mailboxBounds();
  let outcome: PollOutcome;
  try {
    outcome = cfg.platform === "m365_mailbox"
      ? await pollGraph(cfg, c.lastEventCursor, bounds)
      : await pollGmail(cfg, c.lastEventCursor, bounds);
  } catch (err: any) {
    throw new Error(redactMailboxSecrets(String(err?.message ?? err), cfg));
  }
  const iocHits = await iocHitsFor(c.tenantId, outcome.messages);
  const events = outcome.messages.map((m) => buildMailboxEvent(m, { tenantId: c.tenantId, mailbox: cfg.mailbox, provider: cfg.platform, bounds, iocHits }).entry);
  if (events.length) {
    log.info(`mailbox ${cfg.mailbox}: ${events.length} reported message(s) → events`, { tenantId: c.tenantId, platform: cfg.platform });
  }
  return { events, cursor: outcome.cursor, postIngest: outcome.postIngest };
}

/**
 * The "test" action: authenticate, fetch ONE message (the newest), parse it and
 * return the event that WOULD be stored — nothing is written, marked or moved,
 * and the cursor is untouched.
 */
export async function previewMailbox(c: EdrCollector): Promise<{ message: string; event: BatchLogEntry | null; summary: MailboxEventSummary | null }> {
  const cfg = resolveMailboxConfig(c);
  const bounds = mailboxBounds();
  let outcome: PollOutcome;
  try {
    outcome = cfg.platform === "m365_mailbox"
      ? await pollGraph(cfg, null, bounds, { preview: true })
      : await pollGmail(cfg, null, bounds, { preview: true });
  } catch (err: any) {
    throw new Error(redactMailboxSecrets(String(err?.message ?? err), cfg));
  }
  const first = outcome.messages[0];
  if (!first) return { message: `Authenticated to ${cfg.mailbox}; the folder is empty (nothing to preview)`, event: null, summary: null };
  const iocHits = await iocHitsFor(c.tenantId, [first]);
  const { entry, summary } = buildMailboxEvent(first, { tenantId: c.tenantId, mailbox: cfg.mailbox, provider: cfg.platform, bounds, iocHits });
  return {
    message: `Authenticated to ${cfg.mailbox}; parsed the newest message ("${summary.subject.slice(0, 80)}") — ${summary.urls.length} URL(s), ${summary.attachments.length} attachment(s), score ${summary.threatScore}. Not stored.`,
    event: entry,
    summary,
  };
}
