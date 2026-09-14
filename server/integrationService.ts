import { db } from './db';
import { createChildLogger } from "./logger";
import { isPublicFetchUrlSafe, safeFetchJson, privateOutboundAllowed } from './lib/ssrfGuard';
import { getBreaker, breakerEnabled } from './lib/circuitBreaker';
import { createHash } from 'crypto';
const intLog = createChildLogger("integrations");

// Escape HTML special chars to prevent XSS when embedding in email templates
function escapeHtml(str: string): string {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

// Neutralize Slack mrkdwn / Google-Chat rich-text so attacker-controlled alert
// content (payload.message/source ultimately derive from ingested log fields —
// e.g. a log source string or a Source-IP line) can't inject clickable
// `<url|text>` phishing links or `<!channel>`/`<!here>` mass-mention pings.
// Slack's documented escaping is exactly & < > → HTML entities; Google Chat
// textParagraph renders a small HTML subset, so the same escaping applies.
export function escapeSlackMrkdwn(str: string): string {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

// Neutralize CommonMark-style markdown (Teams MessageCard, Discord embeds,
// Mattermost attachments) so the same untrusted content can't form a
// `[text](http://evil)` phishing link, an `<@id>`/`<url>` auto-link, or emphasis
// that spoofs formatting. Backslash-escape the metacharacters that build links,
// mentions, code, and emphasis. We deliberately leave `-`/`#`/`!` alone: those
// only matter as line-START headers/lists (not a phishing vector) and escaping
// them would litter benign text like "db-01" or "CVE-2024-1234" with backslashes.
export function escapeChatMarkdown(str: string): string {
  return String(str).replace(/[\\`*_~|<>\[\]()]/g, '\\$&');
}

// Slack `header` blocks cap plain_text at 150 characters; an incoming webhook
// REJECTS the whole message with `invalid_blocks` (HTTP 400) when exceeded — so a
// long-titled alert (correlation-rule titles are unbounded) was silently NEVER
// delivered to the SOC channel. Clamp to 150 code points (spread to avoid slicing a
// surrogate pair), trimming the tail to an ellipsis so truncation is visible.
export function slackHeaderText(text: string): string {
  const cps = Array.from(String(text));
  if (cps.length <= 150) return cps.join('');
  return cps.slice(0, 149).join('') + '…';
}

// Sanitize a URL for use in href attributes — only allow http(s) schemes
function safeHref(url: string): string {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '#';
    return url;
  } catch {
    return '#';
  }
}

// Async SSRF guard for SEND time: the literal checks below plus DNS resolution
// via the shared hardened validator, closing the DNS-rebinding bypass (a public
// hostname whose A record points at 127.0.0.1 / 169.254.169.254 passes the
// string checks but must not be fetched). Every outbound send in this file goes
// through this; the sync isAllowedWebhookUrl remains for cheap config-time
// validation in routes.
export async function isAllowedWebhookUrlSafe(raw: string): Promise<boolean> {
  // The public-only literal check is skipped when the operator has opted into
  // private outbound targets — otherwise a webhook that WEBHOOK_ALLOW_PRIVATE
  // let them save could never be delivered, because this line rejected it at
  // send time regardless of the flag the create route honoured. isPublicFetchUrlSafe
  // reads the same policy and still blocks metadata in both modes, so opting in
  // widens the target set exactly as far as documented and no further.
  if (!privateOutboundAllowed() && !isAllowedWebhookUrl(raw)) return false;
  return isPublicFetchUrlSafe(raw);
}

/**
 * Why a NEW webhook/API destination is refused on scheme grounds, or null.
 *
 * Slack/Discord/Teams webhook URLs embed their bearer token in the path and
 * Splunk HEC sends `Authorization: Splunk <token>`, so an `http:` destination
 * puts the credential on the wire in cleartext. Applied at create/update only —
 * a destination already stored keeps working (with the send-time warning) so an
 * upgrade cannot silently mute an existing internal collector. Opt in with
 * EXSIEM_WEBHOOK_ALLOW_HTTP=true, the precedent set by EXSIEM_EXPORT_ALLOW_HTTP.
 */
export function webhookSchemeProblem(raw: string): string | null {
  let url: URL;
  try { url = new URL(String(raw)); } catch { return "URL is not valid"; }
  if (url.protocol === "https:") return null;
  if (url.protocol === "http:") {
    if (String(process.env.EXSIEM_WEBHOOK_ALLOW_HTTP ?? "").trim().toLowerCase() === "true") return null;
    return "destination must use https (an http webhook sends its token in cleartext); set EXSIEM_WEBHOOK_ALLOW_HTTP=true to permit http";
  }
  return "URL must be http(s)";
}

// Block SSRF: reject loopback, private ranges, link-local, and non-http(s) schemes
export function isAllowedWebhookUrl(raw: string): boolean {
  let url: URL;
  try { url = new URL(raw); } catch { return false; }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return false;
  const h = url.hostname.toLowerCase().replace(/^\[|\]$/g, ''); // strip IPv6 brackets

  // Block loopback and well-known local names
  if (h === 'localhost' || h === '127.0.0.1' || h === '::1') return false;

  // Block alternative decimal/hex/octal IP notations that bypass string checks:
  //   "2130706433" == 127.0.0.1, "0x7f000001" == 127.0.0.1, "0177.0.0.1" (octal)
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return false;
  // Octal notation: 0177.0.0.1 or mixed
  if (/^0\d+\.\d+\.\d+\.\d+$/.test(h)) return false;

  // IPv4 private ranges
  const ipv4Private = [
    /^10\.\d+\.\d+\.\d+$/,
    /^172\.(1[6-9]|2\d|3[01])\.\d+\.\d+$/,
    /^192\.168\.\d+\.\d+$/,
    /^169\.254\.\d+\.\d+$/,  // link-local
    /^0\.0\.0\.0$/,
    /^127\./,                  // full 127.0.0.0/8 loopback block
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+$/, // RFC6598 100.64.0.0/10
  ];
  if (ipv4Private.some(p => p.test(h))) return false;

  // IPv6 private/loopback/link-local ranges
  if (h === '::' || h === '0:0:0:0:0:0:0:0' || h === '0:0:0:0:0:0:0:1') return false;
  // fc00::/7 ULA covers fc00:: through fdff:: (first byte 0xfc–0xfd)
  if (/^f[cd][0-9a-f][0-9a-f]:/i.test(h)) return false;  // IPv6 ULA (fc00::/7)
  if (/^fe[89ab][0-9a-f]:/i.test(h)) return false;        // IPv6 link-local (fe80::/10)
  // IPv6-mapped IPv4 (::ffff:127.0.0.1 or ::ffff:c0a8:...)
  if (h.startsWith('::ffff:')) {
    const mapped = h.slice(7);
    if (ipv4Private.some(p => p.test(mapped)) || mapped === '127.0.0.1' || mapped.startsWith('127.')) return false;
  }

  return true;
}
import { integrationConnectors } from '@shared/schema';
import { eq, and, sql } from 'drizzle-orm';
import { MailService } from '@sendgrid/mail';
import { isEncrypted, decryptField, decryptWebhookEndpoint } from './security';
import { upsertTicketLink } from './ticketLinks';

const mailService = new MailService();
if (process.env.SENDGRID_API_KEY) {
  mailService.setApiKey(process.env.SENDGRID_API_KEY);
}

// Credential sub-keys inside the connector `config` jsonb. These are encrypted at
// rest on write (integrationRoutes) and decrypted here at the single dispatch/test
// boundary — so every downstream sender receives plaintext without each having to
// know about encryption. Dual-read: a legacy plaintext value (isEncrypted === false)
// passes through unchanged, so pre-encryption rows keep working until re-saved.
// MUST stay in sync with the write-path list in integrationRoutes.ts.
export const INTEGRATION_SECRET_KEYS = [
  'password', 'botToken', 'authHeader', 'apiKey', 'apiToken', 'routingKey', 'secret', 'token',
  // Twilio's authToken is a full-account credential (send SMS/voice, drain balance).
  // It was previously omitted here, so it was persisted PLAINTEXT in the config jsonb
  // (unlike every other provider secret) — now encrypted at rest on write / decrypted
  // at the dispatch boundary like the rest.
  'authToken',
  // A chat webhook's config.webhookUrl embeds an unguessable bearer token (posting to
  // it IS the credential). It was masked on read but persisted PLAINTEXT — now encrypted
  // at rest / decrypted at the dispatch boundary like every other secret. (The top-level
  // apiEndpoint COLUMN, an alternate delivery target, is handled by encryptWebhookEndpoint.)
  'webhookUrl',
  // The per-integration shared secret a Jira webhook / ServiceNow Business Rule
  // presents (?token= or X-Webhook-Token) to POST ticket status into a case.
  // A bearer for writing case status — encrypted at rest like every other one.
  'webhookToken',
];
// A custom_webhook's free-form `config.headers` is an escape hatch for secrets:
// an operator can put `Authorization: Bearer …` / `X-Api-Key: …` there instead of
// the dedicated authHeader field. Those nested values must be masked-on-read and
// encrypted-at-rest just like the top-level secret keys, otherwise any tenant
// member (the GET routes are isAuthenticated-only) can read another operator's
// credential in cleartext. Match by header NAME.
export function isSensitiveHeaderName(name: string): boolean {
  return /(authorization|cookie|auth|token|api[-_]?key|secret|password|credential)/i.test(name);
}

export function decryptConfigSecrets(config: Record<string, any> | null | undefined): Record<string, any> {
  if (!config || typeof config !== 'object') return (config ?? {}) as Record<string, any>;
  const out: Record<string, any> = { ...config };
  for (const k of INTEGRATION_SECRET_KEYS) {
    const v = out[k];
    if (typeof v === 'string' && isEncrypted(v)) out[k] = decryptField(v);
  }
  // Nested headers: decrypt any sensitive-named header value at the dispatch
  // boundary so senders receive plaintext.
  if (out.headers && typeof out.headers === 'object' && !Array.isArray(out.headers)) {
    const h: Record<string, any> = { ...out.headers };
    for (const name of Object.keys(h)) {
      const val = h[name];
      if (typeof val === 'string' && isSensitiveHeaderName(name) && isEncrypted(val)) h[name] = decryptField(val);
    }
    out.headers = h;
  }
  return out;
}

export interface NotificationPayload {
  title: string;
  message: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  source: string;
  timestamp: string;
  metadata?: Record<string, any>;
  link?: string;
  sourceIp?: string;
  mitreTechnique?: string;
  category?: string;
  /**
   * Set by the case-ticket path (ticketSync.createTicketForCase, the SOAR
   * create_ticket step): a successful Jira/ServiceNow create then records a
   * case_ticket_links row for this case, which is what the inbound status
   * webhook, the poll fallback and the outbound resolve all key on.
   */
  caseId?: string;
}

/** The identity a ticketing provider handed back for the ticket it created. */
export interface CreatedTicket {
  /** Jira issue id / ServiceNow sys_id. */
  externalId: string;
  /** Jira key (SEC-123) / ServiceNow number (INC0010001). */
  externalKey: string;
  url: string | null;
}

export interface IntegrationResult {
  success: boolean;
  provider: string;
  error?: string;
  /** Jira / ServiceNow only: the ticket that was created. */
  ticket?: CreatedTicket;
}

// A STABLE dedup identity for on-call platforms (PagerDuty `dedup_key`,
// VictorOps `entity_id`). These fields exist so the platform COLLAPSES repeated
// triggers of the same alert into one incident (and can correlate the eventual
// resolve/ack). Keying them on `Date.now()` gave every dispatch a unique value,
// so a recurring detection opened a brand-new incident — and paged on-call — on
// every correlation cycle. Derive the key from stable alert identity instead.
// The routing key is already tenant-specific, so title+source is sufficiently
// scoped when no explicit alert/offense id is present.
export function stableAlertKey(payload: NotificationPayload): string {
  const basis = String(
    payload.metadata?.alertId ?? payload.metadata?.offenseId ?? `${payload.title}|${payload.source}`
  );
  return `exsiem-${createHash('sha256').update(basis).digest('hex').slice(0, 32)}`;
}

const severityColors: Record<string, string> = {
  critical: '#dc2626',
  high: '#ea580c',
  medium: '#ca8a04',
  low: '#2563eb',
  info: '#6b7280',
};

const severityEmoji: Record<string, string> = {
  critical: '🚨',
  high: '⚠️',
  medium: '⚡',
  low: 'ℹ️',
  info: '📢',
};

export async function sendSlackNotification(
  webhookUrl: string,
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    if (!(await isAllowedWebhookUrlSafe(webhookUrl))) {
      return { success: false, provider: 'slack', error: 'Webhook URL is not allowed' };
    }
    const color = severityColors[payload.severity] || severityColors.info;
    const emoji = severityEmoji[payload.severity] || '';
    
    const slackPayload = {
      attachments: [{
        color,
        blocks: [
          {
            type: 'header',
            text: {
              type: 'plain_text',
              // Clamp to Slack's 150-char header limit — over it, the incoming
              // webhook 400s (invalid_blocks) and the alert is dropped entirely.
              text: slackHeaderText(`${emoji} ${payload.title}`),
              emoji: true,
            },
          },
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: escapeSlackMrkdwn(payload.message),
            },
          },
          {
            type: 'context',
            elements: [
              {
                type: 'mrkdwn',
                text: `*Source:* ${escapeSlackMrkdwn(payload.source)} | *Severity:* ${payload.severity.toUpperCase()} | *Time:* ${new Date(payload.timestamp).toLocaleString()}`,
              },
            ],
          },
        ],
      }],
    };

    if (payload.link) {
      (slackPayload.attachments[0].blocks as any[]).push({
        type: 'actions',
        elements: [{
          type: 'button',
          text: { type: 'plain_text', text: 'View Details', emoji: true },
          url: payload.link,
        }],
      });
    }

    const response = await safeFetchJson(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(slackPayload),
      timeoutMs: 10000,
    });

    if (!response.ok) {
      throw new Error(`Slack API error: ${response.status}`);
    }

    return { success: true, provider: 'slack' };
  } catch (error) {
    return { success: false, provider: 'slack', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendDiscordNotification(
  webhookUrl: string,
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    if (!(await isAllowedWebhookUrlSafe(webhookUrl))) {
      return { success: false, provider: 'discord', error: 'Webhook URL is not allowed' };
    }
    const color = parseInt(severityColors[payload.severity]?.replace('#', '') || 'gray', 16);
    const emoji = severityEmoji[payload.severity] || '';

    const discordPayload = {
      embeds: [{
        title: `${emoji} ${payload.title}`,
        description: escapeChatMarkdown(payload.message),
        color,
        fields: [
          { name: 'Source', value: escapeChatMarkdown(payload.source), inline: true },
          { name: 'Severity', value: payload.severity.toUpperCase(), inline: true },
        ],
        timestamp: payload.timestamp,
        footer: { text: 'ExSIEM Security Alert' },
        url: payload.link,
      }],
    };

    const response = await safeFetchJson(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(discordPayload),
      timeoutMs: 10000,
    });

    if (!response.ok) {
      throw new Error(`Discord API error: ${response.status}`);
    }

    return { success: true, provider: 'discord' };
  } catch (error) {
    return { success: false, provider: 'discord', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendTeamsNotification(
  webhookUrl: string,
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    if (!(await isAllowedWebhookUrlSafe(webhookUrl))) {
      return { success: false, provider: 'teams', error: 'Webhook URL is not allowed' };
    }
    const color = severityColors[payload.severity] || severityColors.info;
    const emoji = severityEmoji[payload.severity] || '';

    const teamsPayload = {
      '@type': 'MessageCard',
      '@context': 'http://schema.org/extensions',
      themeColor: color.replace('#', ''),
      summary: payload.title,
      sections: [{
        // Teams MessageCard renders CommonMark in activityTitle AND fact values, so
        // title/metadata must be escaped just like message/source — otherwise an
        // embedded `[label](https://evil)` becomes a clickable phishing link in the card.
        activityTitle: `${emoji} ${escapeChatMarkdown(payload.title)}`,
        activitySubtitle: `Source: ${escapeChatMarkdown(payload.source)} | Severity: ${payload.severity.toUpperCase()}`,
        text: escapeChatMarkdown(payload.message),
        facts: [
          { name: 'Time', value: new Date(payload.timestamp).toLocaleString() },
          ...(payload.metadata ? Object.entries(payload.metadata).map(([name, value]) => ({ name: escapeChatMarkdown(name), value: escapeChatMarkdown(String(value)) })) : []),
        ],
      }],
      potentialAction: payload.link ? [{
        '@type': 'OpenUri',
        name: 'View Details',
        targets: [{ os: 'default', uri: payload.link }],
      }] : [],
    };

    const response = await safeFetchJson(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(teamsPayload),
      timeoutMs: 10000,
    });

    if (!response.ok) {
      throw new Error(`Teams API error: ${response.status}`);
    }

    return { success: true, provider: 'teams' };
  } catch (error) {
    return { success: false, provider: 'teams', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendTelegramNotification(
  botToken: string,
  chatId: string,
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    const emoji = severityEmoji[payload.severity] || '';
    
    const message = `${emoji} *${escapeMarkdown(payload.title)}*

${escapeMarkdown(payload.message)}

📍 *Source:* ${escapeMarkdown(payload.source)}
⚡ *Severity:* ${payload.severity.toUpperCase()}
🕐 *Time:* ${new Date(payload.timestamp).toLocaleString()}${payload.link ? `\n\n[View Details](${payload.link})` : ''}`;

    const response = await safeFetchJson(`https://api.telegram.org/bot${botToken}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId,
        text: message,
        parse_mode: 'MarkdownV2',
        disable_web_page_preview: false,
      }),
      timeoutMs: 10000,
    });

    if (!response.ok) {
      const errorData = await response.json();
      throw new Error(`Telegram API error: ${errorData.description || response.status}`);
    }

    return { success: true, provider: 'telegram' };
  } catch (error) {
    return { success: false, provider: 'telegram', error: error instanceof Error ? error.message : String(error) };
  }
}

function escapeMarkdown(text: string): string {
  // Telegram MarkdownV2 escape set. The backslash MUST be included (and, being
  // first in the class, is escaped in the same single left-to-right pass): `\` is
  // itself MarkdownV2's escape char, so a `\<reserved>` sequence in the input —
  // ubiquitous in Windows paths / service accounts / registry keys like `C:\_temp`
  // or `CORP\_svc` (payload.message embeds the ingested log line) — otherwise left
  // the backslash raw. Telegram then consumed it as `\\` (a literal backslash),
  // leaving the following reserved char UNescaped → an unbalanced entity → HTTP 400
  // "Can't find end of … entity" → the alert was silently never delivered. The
  // sibling escapeChatMarkdown already includes `\\`.
  return text.replace(/[\\_*[\]()~`>#+=|{}.!-]/g, '\\$&');
}

export async function sendMattermostNotification(
  webhookUrl: string,
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    if (!(await isAllowedWebhookUrlSafe(webhookUrl))) {
      return { success: false, provider: 'mattermost', error: 'Webhook URL is not allowed (private/internal addresses blocked)' };
    }
    const emoji = severityEmoji[payload.severity] || '';
    
    const mattermostPayload = {
      username: 'ExSIEM',
      icon_emoji: ':shield:',
      attachments: [{
        fallback: payload.title,
        color: severityColors[payload.severity] || severityColors.info,
        title: `${emoji} ${payload.title}`,
        text: escapeChatMarkdown(payload.message),
        fields: [
          { short: true, title: 'Source', value: escapeChatMarkdown(payload.source) },
          { short: true, title: 'Severity', value: payload.severity.toUpperCase() },
          { short: true, title: 'Time', value: new Date(payload.timestamp).toLocaleString() },
        ],
      }],
    };

    const response = await safeFetchJson(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(mattermostPayload),
      timeoutMs: 10000,
    });

    if (!response.ok) {
      throw new Error(`Mattermost API error: ${response.status}`);
    }

    return { success: true, provider: 'mattermost' };
  } catch (error) {
    return { success: false, provider: 'mattermost', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendCustomWebhook(
  webhookUrl: string,
  payload: NotificationPayload,
  config: { headers?: Record<string, string>; method?: string; authHeader?: string }
): Promise<IntegrationResult> {
  try {
    if (!(await isAllowedWebhookUrlSafe(webhookUrl))) {
      return { success: false, provider: 'custom_webhook', error: 'Webhook URL is not allowed (private/internal addresses blocked)' };
    }
    // The custom_webhook connector's saved config carries the operator's outbound
    // credential in `authHeader` (an encrypted-at-rest secret field), NOT in `headers`
    // — which the connector form never populates. Fold it into the Authorization header
    // or every dispatch goes out unauthenticated → 401 → silently dropped alerts.
    const rawHeaders: Record<string, string> = { ...(config.headers || {}) };
    if (config.authHeader) rawHeaders['Authorization'] = config.authHeader;
    // Sanitize headers: prevent header injection via user-supplied header values
    const safeHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(rawHeaders)) {
      safeHeaders[k.replace(/[\r\n]/g, '')] = String(v).replace(/[\r\n]/g, '');
    }
    const response = await safeFetchJson(webhookUrl, {
      method: config.method || 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...safeHeaders,
      },
      body: JSON.stringify({
        event_type: 'security_alert',
        ...payload,
      }),
      timeoutMs: 10000,
    });

    if (!response.ok) {
      throw new Error(`Webhook error: ${response.status}`);
    }

    return { success: true, provider: 'custom_webhook' };
  } catch (error) {
    return { success: false, provider: 'custom_webhook', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendPagerDutyNotification(
  routingKey: string,
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    const severityMap: Record<string, string> = {
      critical: 'critical',
      high: 'error',
      medium: 'warning',
      low: 'info',
      info: 'info',
    };

    const pagerDutyPayload = {
      routing_key: routingKey,
      event_action: 'trigger',
      dedup_key: stableAlertKey(payload),
      payload: {
        summary: payload.title,
        source: payload.source,
        severity: severityMap[payload.severity] || 'info',
        timestamp: payload.timestamp,
        custom_details: {
          message: payload.message,
          ...payload.metadata,
        },
      },
      links: payload.link ? [{ href: payload.link, text: 'View in ExSIEM' }] : [],
    };

    const response = await safeFetchJson('https://events.pagerduty.com/v2/enqueue', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(pagerDutyPayload),
      timeoutMs: 10000,
    });

    if (!response.ok) {
      const errorData = await response.json();
      throw new Error(`PagerDuty API error: ${errorData.message || response.status}`);
    }

    return { success: true, provider: 'pagerduty' };
  } catch (error) {
    return { success: false, provider: 'pagerduty', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendOpsGenieNotification(
  apiKey: string,
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    const priorityMap: Record<string, string> = {
      critical: 'P1',
      high: 'P2',
      medium: 'P3',
      low: 'P4',
      info: 'P5',
    };

    const opsGeniePayload = {
      message: payload.title,
      description: payload.message,
      // OpsGenie de-duplicates on `alias`: while an OPEN alert with the same alias
      // exists, a new create bumps that alert's count instead of opening a second.
      // Without it every correlation cycle for the SAME detection opened a BRAND-NEW
      // OpsGenie alert and re-paged on-call — the exact recurring-incident spam the
      // PagerDuty dedup_key / VictorOps entity_id already guard against (they use the
      // same stableAlertKey). Derive it from stable alert identity (alertId/offenseId,
      // else title+source) so repeated triggers collapse but genuinely distinct alerts
      // stay separate. stableAlertKey is a UUID-derived hash → globally unique per
      // distinct alert, which is what OpsGenie's global-alias-uniqueness requires.
      alias: stableAlertKey(payload),
      priority: priorityMap[payload.severity] || 'P3',
      source: payload.source,
      tags: ['exsiem', payload.severity],
      details: {
        severity: payload.severity,
        timestamp: payload.timestamp,
        ...payload.metadata,
      },
    };

    const response = await safeFetchJson('https://api.opsgenie.com/v2/alerts', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `GenieKey ${apiKey}`,
      },
      body: JSON.stringify(opsGeniePayload),
      timeoutMs: 10000,
    });

    if (!response.ok) {
      const errorData = await response.json();
      throw new Error(`OpsGenie API error: ${errorData.message || response.status}`);
    }

    return { success: true, provider: 'opsgenie' };
  } catch (error) {
    return { success: false, provider: 'opsgenie', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendServiceNowNotification(
  config: { instanceUrl: string; username: string; password: string },
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    if (!(await isAllowedWebhookUrlSafe(config.instanceUrl))) {
      return { success: false, provider: 'servicenow', error: 'Instance URL is not allowed (must be a public HTTPS URL)' };
    }
    const impactMap: Record<string, number> = {
      critical: 1,
      high: 2,
      medium: 2,
      low: 3,
      info: 3,
    };

    const incidentPayload = {
      short_description: payload.title,
      description: payload.message,
      impact: impactMap[payload.severity] || 2,
      urgency: impactMap[payload.severity] || 2,
      category: 'Security',
      subcategory: 'Threat Detection',
      caller_id: 'ExSIEM',
    };

    const auth = Buffer.from(`${config.username}:${config.password}`).toString('base64');
    
    const response = await safeFetchJson(`${config.instanceUrl}/api/now/table/incident`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Basic ${auth}`,
        'Accept': 'application/json',
      },
      body: JSON.stringify(incidentPayload),
      timeoutMs: 10000,
    });

    if (!response.ok) {
      throw new Error(`ServiceNow API error: ${response.status}`);
    }

    // The Table API answers `{ result: { sys_id, number, … } }`. Hand the
    // identity back so a case can be linked to the incident; a 2xx whose body
    // does not parse still means the incident exists, so it stays a success —
    // just one nothing can be linked to.
    let ticket: CreatedTicket | undefined;
    try {
      const r = response.json()?.result;
      const sysId = typeof r?.sys_id === 'string' ? r.sys_id : '';
      if (sysId) {
        const number = typeof r?.number === 'string' && r.number ? r.number : sysId;
        const base = String(config.instanceUrl).replace(/\/+$/, '');
        ticket = { externalId: sysId, externalKey: number, url: `${base}/nav_to.do?uri=${encodeURIComponent(`incident.do?sys_id=${sysId}`)}` };
      }
    } catch { /* unparseable 2xx body — created, but unlinkable */ }

    return { success: true, provider: 'servicenow', ...(ticket ? { ticket } : {}) };
  } catch (error) {
    return { success: false, provider: 'servicenow', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendJiraNotification(
  config: { instanceUrl?: string; baseUrl?: string; email: string; apiToken: string; projectKey: string },
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    // The integration UI catalog collects the Jira base URL as `baseUrl`, but this
    // sender read only `instanceUrl` — so a UI-created Jira connector passed the "Test"
    // (which probes baseUrl) yet dispatched with instanceUrl=undefined and created zero
    // issues. Accept both (ServiceNow already uses instanceUrl in catalog + sender).
    const instanceUrl = config.instanceUrl ?? config.baseUrl;
    if (!instanceUrl || !(await isAllowedWebhookUrlSafe(instanceUrl))) {
      return { success: false, provider: 'jira', error: 'Instance URL is not allowed (must be a public HTTPS URL)' };
    }
    const priorityMap: Record<string, string> = {
      critical: 'Highest',
      high: 'High',
      medium: 'Medium',
      low: 'Low',
      info: 'Lowest',
    };

    const issuePayload = {
      fields: {
        project: { key: config.projectKey },
        summary: payload.title,
        description: {
          type: 'doc',
          version: 1,
          content: [
            {
              type: 'paragraph',
              content: [{ type: 'text', text: payload.message }],
            },
            {
              type: 'paragraph',
              content: [
                { type: 'text', text: `Source: ${payload.source}` },
              ],
            },
            {
              type: 'paragraph',
              content: [
                { type: 'text', text: `Severity: ${payload.severity.toUpperCase()}` },
              ],
            },
          ],
        },
        issuetype: { name: 'Bug' },
        priority: { name: priorityMap[payload.severity] || 'Medium' },
        labels: ['exsiem', 'security-alert', payload.severity],
      },
    };

    const auth = Buffer.from(`${config.email}:${config.apiToken}`).toString('base64');
    
    const response = await safeFetchJson(`${instanceUrl}/rest/api/3/issue`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Basic ${auth}`,
        'Accept': 'application/json',
      },
      body: JSON.stringify(issuePayload),
      timeoutMs: 10000,
    });

    if (!response.ok) {
      // Use status only — instanceUrl is tenant-configured (may be attacker-owned), so
      // don't buffer an unbounded error body from an untrusted host into memory.
      throw new Error(`Jira API error: ${response.status}`);
    }

    // POST /rest/api/3/issue answers `{ id, key, self }`. The key is what an
    // analyst types and what every webhook event carries; the browse URL is the
    // canonical human link (`self` is the REST resource, not a page).
    let ticket: CreatedTicket | undefined;
    try {
      const created = response.json();
      const key = typeof created?.key === 'string' ? created.key : '';
      if (key) {
        const base = String(instanceUrl).replace(/\/+$/, '');
        ticket = { externalId: created?.id != null ? String(created.id) : key, externalKey: key, url: `${base}/browse/${encodeURIComponent(key)}` };
      }
    } catch { /* unparseable 2xx body — created, but unlinkable */ }

    return { success: true, provider: 'jira', ...(ticket ? { ticket } : {}) };
  } catch (error) {
    return { success: false, provider: 'jira', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendNtfyNotification(
  config: { serverUrl?: string; topic: string },
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    const serverUrl = config.serverUrl || 'https://ntfy.sh';
    if (!(await isAllowedWebhookUrlSafe(`${serverUrl}/${config.topic || ''}`))) {
      return { success: false, provider: 'ntfy', error: 'Server URL is not allowed (must be a public HTTPS URL)' };
    }
    const emoji = severityEmoji[payload.severity] || '';
    
    const priorityMap: Record<string, number> = {
      critical: 5,
      high: 4,
      medium: 3,
      low: 2,
      info: 1,
    };

    // Strip path-traversal characters from topic — only alphanumeric, hyphens, underscores allowed
    const safeTopic = String(config.topic ?? '').replace(/[^a-zA-Z0-9_-]/g, '');
    if (!safeTopic) {
      return { success: false, provider: 'ntfy', error: 'Invalid ntfy topic' };
    }
    const response = await safeFetchJson(`${serverUrl}/${encodeURIComponent(safeTopic)}`, {
      method: 'POST',
      headers: {
        // CR/LF must be stripped from header values (undici rejects them and the
        // send silently fails) — same sanitization as sendCustomWebhook
        'Title': `${emoji} ${payload.title}`.replace(/[\r\n]/g, ' '),
        'Priority': String(priorityMap[payload.severity] || 3),
        'Tags': `security,${payload.severity}`,
        ...(payload.link ? { 'Click': String(payload.link).replace(/[\r\n]/g, '') } : {}),
      },
      body: payload.message,
      timeoutMs: 10000,
    });

    if (!response.ok) {
      throw new Error(`ntfy API error: ${response.status}`);
    }

    return { success: true, provider: 'ntfy' };
  } catch (error) {
    return { success: false, provider: 'ntfy', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendGoogleChatNotification(
  webhookUrl: string,
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    if (!(await isAllowedWebhookUrlSafe(webhookUrl))) {
      return { success: false, provider: 'google_chat', error: 'Webhook URL not allowed' };
    }
    const emoji = severityEmoji[payload.severity] || '';
    const body = {
      cards: [{
        header: { title: `${emoji} ${payload.title}`, subtitle: `ExSIEM | ${payload.severity.toUpperCase()}` },
        sections: [{
          widgets: [
            { textParagraph: { text: escapeSlackMrkdwn(payload.message) } },
            ...(payload.sourceIp ? [{ keyValue: { topLabel: "Source IP", content: escapeSlackMrkdwn(payload.sourceIp) } }] : []),
            ...(payload.mitreTechnique ? [{ keyValue: { topLabel: "MITRE", content: escapeSlackMrkdwn(payload.mitreTechnique) } }] : []),
            ...(payload.link ? [{ buttons: [{ textButton: { text: "View in ExSIEM", onClick: { openLink: { url: payload.link } } } }] }] : []),
          ],
        }],
      }],
    };
    const response = await safeFetchJson(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      timeoutMs: 10000,
    });
    if (!response.ok) throw new Error(`Google Chat API error: ${response.status}`);
    return { success: true, provider: 'google_chat' };
  } catch (error) {
    return { success: false, provider: 'google_chat', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendVictorOpsNotification(
  config: { apiKey: string; routingKey?: string },
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    // 'info' was missing, so an info-severity alert fell through to the 'WARNING'
    // default below — INVERTING the scale (info is LESS severe than low, yet paged
    // as more severe than low's INFO). Map it explicitly. INFO is a valid VictorOps
    // message_type (CRITICAL/WARNING/ACKNOWLEDGEMENT/INFO/RECOVERY).
    const severityMap: Record<string, string> = { critical: 'CRITICAL', high: 'WARNING', medium: 'WARNING', low: 'INFO', info: 'INFO' };
    const body = {
      message_type: severityMap[payload.severity] || 'WARNING',
      entity_id: stableAlertKey(payload),
      entity_display_name: payload.title,
      state_message: payload.message,
      monitoring_tool: 'ExSIEM',
      ...(payload.sourceIp && { host_name: payload.sourceIp }),
    };
    const routingKey = config.routingKey || 'default';
    const url = `https://alert.victorops.com/integrations/generic/20131114/alert/${config.apiKey}/${routingKey}`;
    if (!(await isAllowedWebhookUrlSafe(url))) return { success: false, provider: 'victorops', error: 'URL not allowed' };
    const response = await safeFetchJson(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      timeoutMs: 10000,
    });
    if (!response.ok) throw new Error(`VictorOps API error: ${response.status}`);
    return { success: true, provider: 'victorops' };
  } catch (error) {
    return { success: false, provider: 'victorops', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendSplunkHECNotification(
  config: { hecUrl: string; token: string; index?: string; sourcetype?: string },
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    if (!(await isAllowedWebhookUrlSafe(config.hecUrl))) {
      return { success: false, provider: 'splunk_hec', error: 'Splunk HEC URL not allowed' };
    }
    const event = {
      time: Math.floor(Date.now() / 1000),
      source: 'exsiem',
      sourcetype: config.sourcetype || 'exsiem:alert',
      index: config.index || 'main',
      event: {
        title: payload.title,
        message: payload.message,
        severity: payload.severity,
        sourceIp: payload.sourceIp,
        mitreTechnique: payload.mitreTechnique,
        category: payload.category,
        timestamp: payload.timestamp,
      },
    };
    const response = await safeFetchJson(config.hecUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Splunk ${config.token}`,
      },
      body: JSON.stringify(event),
      timeoutMs: 10000,
    });
    if (!response.ok) throw new Error(`Splunk HEC error: ${response.status}`);
    return { success: true, provider: 'splunk_hec' };
  } catch (error) {
    return { success: false, provider: 'splunk_hec', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendTwilioNotification(
  config: { accountSid?: string; authToken?: string; fromNumber?: string; from?: string; toNumber?: string; to?: string },
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    const accountSid = config.accountSid;
    const authToken = config.authToken;
    const from = config.fromNumber || config.from;
    const to = config.toNumber || config.to;
    if (!accountSid || !authToken || !from || !to) {
      return { success: false, provider: 'twilio', error: 'Twilio requires accountSid, authToken, fromNumber and toNumber' };
    }
    // Twilio SMS body cap is 1600 chars; keep it terse and within the limit.
    const smsBody = `[${payload.severity.toUpperCase()}] ${payload.title}\n${payload.message}` +
      `${payload.sourceIp ? `\nSource IP: ${payload.sourceIp}` : ''}`;
    const url = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(accountSid)}/Messages.json`;
    const auth = Buffer.from(`${accountSid}:${authToken}`).toString('base64');
    const form = new URLSearchParams({ From: from, To: to, Body: smsBody.slice(0, 1600) }).toString();
    const response = await safeFetchJson(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Authorization': `Basic ${auth}`,
      },
      body: form,
      timeoutMs: 10000,
    });
    if (!response.ok) throw new Error(`Twilio API error: ${response.status}`);
    return { success: true, provider: 'twilio' };
  } catch (error) {
    return { success: false, provider: 'twilio', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendEmailNotification(
  config: { from?: string; to?: string | string[]; fromEmail?: string; toEmails?: string | string[]; },
  payload: NotificationPayload
): Promise<IntegrationResult> {
  try {
    // Accept both the sender's canonical field names (from/to) AND the names the
    // integration UI catalog collects for the Email provider (fromEmail/toEmails).
    // The create endpoint stores the config verbatim, so a UI-created email connector
    // only carries fromEmail/toEmails — reading config.to alone left it undefined and
    // every alert email silently dropped while the connector still showed "active".
    const toValue = config.to ?? config.toEmails;
    const fromValue = config.from ?? config.fromEmail;
    if (toValue === undefined || toValue === null || (typeof toValue === "string" && toValue.trim() === "")) {
      intLog.warn(`Email notification NOT sent — no recipient configured (expected 'to' or 'toEmails')`);
      return { success: false, provider: 'email_smtp', error: 'No recipient configured (to/toEmails)' };
    }
    if (!process.env.SENDGRID_API_KEY) {
      // Report FAILURE, not success, when email can't actually be delivered.
      // Returning success here made the delivery counters treat dropped security
      // alerts as sent and flipped the connector's "Test" to active — a silent
      // alerting blind spot. Mirrors emailService.ts's no-key behavior.
      intLog.warn(`Email notification NOT sent — SENDGRID_API_KEY unset (to ${Array.isArray(toValue) ? toValue.join(', ') : toValue})`);
      return { success: false, provider: 'email_smtp', error: 'SENDGRID_API_KEY not configured' };
    }

    const emoji = severityEmoji[payload.severity] || '';
    const toAddresses = Array.isArray(toValue) ? toValue : toValue.split(',').map(e => e.trim()).filter(Boolean);
    
    const htmlBody = `
      <div style="font-family: Arial, sans-serif; max-width: 600px; margin: 0 auto;">
        <div style="background-color: ${severityColors[payload.severity]}; color: white; padding: 20px; border-radius: 8px 8px 0 0;">
          <h1 style="margin: 0;">${emoji} ${escapeHtml(payload.title)}</h1>
        </div>
        <div style="padding: 20px; border: 1px solid #e5e7eb; border-top: none; border-radius: 0 0 8px 8px;">
          <p style="font-size: 16px; line-height: 1.6;">${escapeHtml(payload.message)}</p>
          <table style="width: 100%; margin-top: 20px; border-collapse: collapse;">
            <tr><td style="padding: 8px; border-bottom: 1px solid #e5e7eb;"><strong>Source:</strong></td><td style="padding: 8px; border-bottom: 1px solid #e5e7eb;">${escapeHtml(payload.source)}</td></tr>
            <tr><td style="padding: 8px; border-bottom: 1px solid #e5e7eb;"><strong>Severity:</strong></td><td style="padding: 8px; border-bottom: 1px solid #e5e7eb;">${escapeHtml(payload.severity.toUpperCase())}</td></tr>
            <tr><td style="padding: 8px;"><strong>Time:</strong></td><td style="padding: 8px;">${escapeHtml(new Date(payload.timestamp).toLocaleString())}</td></tr>
          </table>
          ${payload.link ? `<p style="margin-top: 20px;"><a href="${safeHref(payload.link)}" style="background-color: #2563eb; color: white; padding: 12px 24px; text-decoration: none; border-radius: 6px; display: inline-block;">View Details</a></p>` : ''}
        </div>
        <p style="color: #6b7280; font-size: 12px; text-align: center; margin-top: 20px;">Sent by ExSIEM Security Platform</p>
      </div>
    `;

    // The SendGrid SDK has no request timeout — a hung TCP/TLS connection would
    // stall the whole notification dispatch loop (every other dispatch in this
    // file goes through safeFetchJson, which enforces a timeoutMs). Race it
    // against a hard 15s cap.
    // Recipients are a configured distribution list. Passing the array as `to` makes
    // SendGrid build one personalization whose visible To header discloses every
    // recipient's address to all the others — e.g. an external MSSP analyst and every
    // SOC member seeing each other on every alert. For >1 recipient, hide them in bcc
    // behind the neutral visible From — mirroring the maintenance-alert and
    // scheduled-report senders (emailService.ts), which fix this exact leak. A single
    // recipient stays in To (nothing to disclose).
    const fromAddr = (typeof fromValue === "string" && fromValue) ? fromValue : 'alerts@exsiem.io';
    const envelope = toAddresses.length > 1 ? { to: fromAddr, bcc: toAddresses } : { to: toAddresses };
    await Promise.race([
      mailService.send({
        ...envelope,
        from: fromAddr,
        subject: `[${payload.severity.toUpperCase()}] ${payload.title.replace(/[\r\n]/g, ' ').substring(0, 200)}`,
        html: htmlBody,
      }),
      new Promise<never>((_, reject) =>
        setTimeout(() => reject(new Error('Email send timed out after 15s')), 15_000).unref?.()
      ),
    ]);
    
    return { success: true, provider: 'email_smtp' };
  } catch (error) {
    intLog.error(`Email notification error: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    return { success: false, provider: 'email_smtp', error: error instanceof Error ? error.message : String(error) };
  }
}

export async function sendNotificationToAllIntegrations(
  tenantId: string,
  payload: NotificationPayload,
  filterProviders?: string[],
  // connectorIds: deliver to exactly these connectors (still tenant-scoped and
  // still enabled+active). The case-ticket path raises ONE ticket in ONE
  // connector; a provider filter alone would raise one per configured Jira.
  opts?: { connectorIds?: string[] },
): Promise<IntegrationResult[]> {
  const results: IntegrationResult[] = [];

  try {
    const connectors = await db.select()
      .from(integrationConnectors)
      .where(
        and(
          eq(integrationConnectors.tenantId, tenantId),
          eq(integrationConnectors.isEnabled, true),
          eq(integrationConnectors.status, 'active')
        )
      );

    for (const connector of connectors) {
      if (filterProviders && !filterProviders.includes(connector.provider)) {
        continue;
      }
      if (opts?.connectorIds && !opts.connectorIds.includes(connector.id)) {
        continue;
      }

      let result: IntegrationResult;

      // Per-destination circuit breaker (opt-in, OUTBOUND_BREAKER_ENABLED). Every
      // sender already has a request timeout, but a persistently-down endpoint
      // still gets re-hit on every alert and eats the full timeout each time. When
      // enabled, once a connector fails repeatedly its breaker OPENS and delivery
      // is skipped instantly (recorded as an error) until a half-open probe after
      // the cooldown — so a dead third party can't drag down every alert's latency.
      const breaker = breakerEnabled() ? getBreaker(`notify:${connector.id}`) : null;
      if (breaker && !breaker.allow()) {
        result = { success: false, provider: connector.provider, error: 'circuit open — endpoint repeatedly failing, skipped until half-open probe' };
        await db.update(integrationConnectors)
          .set({ errorCount: sql`COALESCE(${integrationConnectors.errorCount}, 0) + 1`, lastError: result.error })
          .where(and(eq(integrationConnectors.id, connector.id), eq(integrationConnectors.tenantId, tenantId)));
        results.push(result);
        continue;
      }

      try {
        // Decrypt credential sub-keys so every sender below gets plaintext. The
        // apiEndpoint column is a bearer secret for webhook providers and is encrypted
        // at rest — decrypt it here too so the senders fetch the real URL (dual-read: a
        // legacy plaintext value passes through).
        //
        // decryptField THROWS on an undecryptable secret (FIELD_ENCRYPTION_KEY rotation
        // mismatch or corrupt ciphertext). Doing the decode INSIDE this per-connector
        // try/catch (not before it) is what isolates the failure: an uncaught throw here
        // used to escape to the loop-wide catch and abort the ENTIRE fan-out — silently
        // dropping THIS alert for every connector not yet processed (one connector's
        // stale/rotated webhookUrl would kill delivery to the tenant's Slack + PagerDuty
        // + email connectors alike, and the healthy ones never even got called). Now a
        // decode throw is caught below, recorded as THIS connector's failure, and the
        // loop continues — mirroring the per-row isolation the data-export drain refresh
        // already uses.
        const config = decryptConfigSecrets(connector.config as Record<string, any>);
        const apiEndpoint = decryptWebhookEndpoint(connector.apiEndpoint);
        switch (connector.provider) {
          case 'slack':
            result = await sendSlackNotification(apiEndpoint || config.webhookUrl, payload);
            break;
          case 'discord':
            result = await sendDiscordNotification(apiEndpoint || config.webhookUrl, payload);
            break;
          case 'teams':
            result = await sendTeamsNotification(apiEndpoint || config.webhookUrl, payload);
            break;
          case 'telegram':
            result = await sendTelegramNotification(config.botToken, config.chatId, payload);
            break;
          case 'mattermost':
            result = await sendMattermostNotification(apiEndpoint || config.webhookUrl, payload);
            break;
          case 'custom_webhook':
            result = await sendCustomWebhook(apiEndpoint || config.webhookUrl, payload, config);
            break;
          case 'email_smtp':
            result = await sendEmailNotification(config as any, payload);
            break;
          case 'pagerduty':
            result = await sendPagerDutyNotification(config.routingKey, payload);
            break;
          case 'opsgenie':
            result = await sendOpsGenieNotification(config.apiKey, payload);
            break;
          case 'servicenow':
            result = await sendServiceNowNotification(config as any, payload);
            break;
          case 'jira':
            result = await sendJiraNotification(config as any, payload);
            break;
          case 'ntfy':
            result = await sendNtfyNotification(config as any, payload);
            break;
          case 'google_chat':
            result = await sendGoogleChatNotification(apiEndpoint || config.webhookUrl, payload);
            break;
          case 'victorops':
          case 'splunk_on_call':
            result = await sendVictorOpsNotification(config as any, payload);
            break;
          case 'splunk_hec':
            result = await sendSplunkHECNotification(config as any, payload);
            break;
          case 'twilio':
            result = await sendTwilioNotification(config as any, payload);
            break;
          default:
            result = { success: false, provider: connector.provider, error: 'Unsupported provider' };
        }

        if (result.success) {
          breaker?.onSuccess();
          await db.update(integrationConnectors)
            .set({
              // Atomic SQL increment, not read-modify-write on the loop's stale
              // `connector` snapshot: sendNotificationToAllIntegrations runs
              // fire-and-forget per alert, so two alerts delivering to the same
              // connector concurrently would each read the same successCount and
              // both write n+1, losing an increment. COALESCE(...)+1 in the DB is
              // race-free (mirrors soar_playbooks.execution_count accounting).
              successCount: sql`COALESCE(${integrationConnectors.successCount}, 0) + 1`,
              lastSyncAt: new Date(),
              lastError: null,
            })
            .where(and(eq(integrationConnectors.id, connector.id), eq(integrationConnectors.tenantId, tenantId)));
          // A ticket raised FOR A CASE is remembered on the case. Recorded
          // here, at the one dispatch boundary, so the SOAR step, the case
          // route and any future caller get the link without each re-implementing
          // it. A link that cannot be written is logged, not a delivery failure —
          // the ticket exists either way.
          if (payload.caseId && result.ticket && (connector.provider === 'jira' || connector.provider === 'servicenow')) {
            try {
              await upsertTicketLink({
                tenantId, caseId: payload.caseId, integrationId: connector.id,
                provider: connector.provider,
                externalId: result.ticket.externalId, externalKey: result.ticket.externalKey, url: result.ticket.url,
                source: 'create',
              });
            } catch (linkErr: any) {
              intLog.warn(`ticket ${result.ticket.externalKey} created for case ${payload.caseId} but the link could not be recorded: ${linkErr?.message ?? String(linkErr)}`);
            }
          }
        } else {
          breaker?.onFailure();
          await db.update(integrationConnectors)
            .set({
              errorCount: sql`COALESCE(${integrationConnectors.errorCount}, 0) + 1`,
              lastError: result.error,
            })
            .where(and(eq(integrationConnectors.id, connector.id), eq(integrationConnectors.tenantId, tenantId)));
        }

        results.push(result);
      } catch (error) {
        breaker?.onFailure();
        results.push({ success: false, provider: connector.provider, error: error instanceof Error ? error.message : String(error) });
      }
    }
  } catch (error) {
    intLog.error(`Error sending notifications: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
  }

  return results;
}

export async function testIntegrationConnection(
  connector: {
    provider: string;
    apiEndpoint?: string | null;
    config: Record<string, any>;
  }
): Promise<IntegrationResult> {
  const testPayload: NotificationPayload = {
    title: 'Test Notification from ExSIEM',
    message: 'This is a test notification to verify your integration is working correctly.',
    severity: 'info',
    source: 'ExSIEM Integration Test',
    timestamp: new Date().toISOString(),
  };

  // Decrypt credential sub-keys once so the per-provider reads below get plaintext.
  // Includes the apiEndpoint bearer secret for webhook providers (dual-read).
  connector = { ...connector, apiEndpoint: decryptWebhookEndpoint(connector.apiEndpoint), config: decryptConfigSecrets(connector.config) };

  switch (connector.provider) {
    case 'slack':
      return sendSlackNotification(connector.apiEndpoint || connector.config.webhookUrl, testPayload);
    case 'discord':
      return sendDiscordNotification(connector.apiEndpoint || connector.config.webhookUrl, testPayload);
    case 'teams':
      return sendTeamsNotification(connector.apiEndpoint || connector.config.webhookUrl, testPayload);
    case 'telegram':
      return sendTelegramNotification(connector.config.botToken, connector.config.chatId, testPayload);
    case 'mattermost':
      return sendMattermostNotification(connector.apiEndpoint || connector.config.webhookUrl, testPayload);
    case 'custom_webhook':
      return sendCustomWebhook(connector.apiEndpoint || connector.config.webhookUrl, testPayload, connector.config);
    case 'pagerduty':
      return sendPagerDutyNotification(connector.config.routingKey, testPayload);
    case 'opsgenie':
      return sendOpsGenieNotification(connector.config.apiKey, testPayload);
    case 'servicenow':
      return sendServiceNowNotification(connector.config as any, testPayload);
    case 'jira':
      return sendJiraNotification(connector.config as any, testPayload);
    case 'ntfy':
      return sendNtfyNotification(connector.config as any, testPayload);
    case 'email_smtp':
      return sendEmailNotification(connector.config as any, testPayload);
    // These providers ARE dispatched by sendNotificationToAllIntegrations but were
    // missing here, so testing them hit the default → the /:id/test route flipped
    // status to 'error' and the connector could never reach 'active' (twilio is in
    // the create-schema enum, so it was fully unusable via the API; the others are
    // seed-reachable and a re-test would break an already-active connector). Keep
    // this switch in lockstep with the dispatch switch.
    case 'google_chat':
      return sendGoogleChatNotification(connector.apiEndpoint || connector.config.webhookUrl, testPayload);
    case 'victorops':
    case 'splunk_on_call':
      return sendVictorOpsNotification(connector.config as any, testPayload);
    case 'splunk_hec':
      return sendSplunkHECNotification(connector.config as any, testPayload);
    case 'twilio':
      return sendTwilioNotification(connector.config as any, testPayload);
    default:
      return { success: false, provider: connector.provider, error: 'Unsupported provider for testing' };
  }
}
