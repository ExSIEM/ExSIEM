/**
 * A stored credential goes only where the person who typed it sent it.
 *
 * Every credential-holding config masks its secret on read and, on write,
 * treats the mask (or an omitted field) as "keep the stored one". That is right
 * while the destination stays put. It was wrong when the same request moved the
 * destination: an admin who could not see a Jira API token, a ServiceNow
 * password, a Splunk HEC token or an AI provider key could PATCH the instance
 * URL / endpoint to a host they own, keep the masked secret, and press Test —
 * the server then sent the stored credential to them.
 *
 * The rule here, used by every such write path: a request that changes a
 * destination (any URL or host field the credential is sent to) must carry the
 * credential(s) in plaintext. A masked or omitted secret with a changed
 * destination is refused with 400 naming the field. Destination fields also get
 * the same write-time URL validation as a webhook URL.
 *
 * Which fields are destinations and which are credentials, per integration
 * provider, is read off the send code in server/integrationService.ts
 * (sendNotificationToAllIntegrations / testIntegrationConnection):
 */
import { isSecretMask } from "./secretMask";
import { isEncrypted, decryptWebhookEndpoint } from "../security";
import { decryptConfigSecrets, isAllowedWebhookUrl, webhookSchemeProblem, isSensitiveHeaderName } from "../integrationService";
import { isAllowedFetchUrl } from "../routes/shared";

/** `apiEndpoint` is the top-level column; every other name is a config key. `headers` = its sensitive-named headers. */
export const INTEGRATION_DESTINATIONS: Record<string, { destinations: string[]; credentials: string[] }> = {
  // The URL itself is the credential (a chat webhook): changing it means typing a new one.
  slack: { destinations: ["apiEndpoint", "webhookUrl"], credentials: [] },
  discord: { destinations: ["apiEndpoint", "webhookUrl"], credentials: [] },
  teams: { destinations: ["apiEndpoint", "webhookUrl"], credentials: [] },
  mattermost: { destinations: ["apiEndpoint", "webhookUrl"], credentials: [] },
  google_chat: { destinations: ["apiEndpoint", "webhookUrl"], credentials: [] },
  // sendCustomWebhook: Authorization: authHeader, plus config.headers.
  custom_webhook: { destinations: ["apiEndpoint", "webhookUrl"], credentials: ["authHeader", "headers"] },
  // sendServiceNowNotification: Basic username:password to `${instanceUrl}/api/now/…`.
  servicenow: { destinations: ["instanceUrl"], credentials: ["password"] },
  // sendJiraNotification: Basic email:apiToken to `${instanceUrl ?? baseUrl}/rest/api/3/issue`.
  jira: { destinations: ["instanceUrl", "baseUrl"], credentials: ["apiToken"] },
  // sendSplunkHECNotification: `Authorization: Splunk ${token}` to hecUrl.
  splunk_hec: { destinations: ["hecUrl"], credentials: ["token"] },
  // sendNtfyNotification: no credential, but serverUrl is still a fetch target.
  ntfy: { destinations: ["serverUrl"], credentials: [] },
  // Fixed destinations (api.telegram.org, events.pagerduty.com, api.opsgenie.com,
  // alert.victorops.com, api.twilio.com, SendGrid): nothing a request can move.
  telegram: { destinations: [], credentials: [] },
  pagerduty: { destinations: [], credentials: [] },
  opsgenie: { destinations: [], credentials: [] },
  victorops: { destinations: [], credentials: [] },
  splunk_on_call: { destinations: [], credentials: [] },
  twilio: { destinations: [], credentials: [] },
  email_smtp: { destinations: [], credentials: [] },
};

/** Every config key that is a URL a provider dials — validated at write time like webhookUrl. */
const URL_FIELDS = Array.from(new Set(Object.values(INTEGRATION_DESTINATIONS).flatMap((p) => p.destinations)));

const present = (v: unknown): boolean => v !== undefined && v !== null && v !== "";
const plain = (v: unknown): boolean => typeof v === "string" && v.length > 0 && !isSecretMask(v) && !isEncrypted(v);

/**
 * The generic rule, for any credential-holding row: `changed` names the
 * destination field that moved (or null); `credentials` are the stored
 * credential fields and what the request carries for each. Returns the 400
 * message, or null.
 */
export function credentialMustBeReentered(
  changed: string | null,
  credentials: Array<{ field: string; stored: unknown; incoming: unknown }>,
): string | null {
  if (!changed) return null;
  for (const c of credentials) {
    if (!present(c.stored)) continue;
    if (!plain(c.incoming)) {
      return `${c.field} must be entered again: this change moves ${changed}, and the stored ${c.field} is only sent to the destination it was entered for`;
    }
  }
  return null;
}

/**
 * The first destination field the request moves, or null. A field the request
 * leaves out, empties, or sends back as the mask does not move.
 */
export function movedDestination(pairs: Array<[field: string, incoming: unknown, stored: unknown]>): string | null {
  for (const [field, incoming, stored] of pairs) {
    if (!present(incoming) || isSecretMask(incoming)) continue;
    if (String(incoming) !== String(stored ?? "")) return field;
  }
  return null;
}

/**
 * The credential entries of a key/value bag (headers, extraConfig, an
 * authentication object) for credentialMustBeReentered. A request that omits
 * the bag keeps the stored one whole, so each stored secret counts; a request
 * that sends the bag replaces it, so only the keys it still names count.
 */
export function bagCredentials(prefix: string, stored: unknown, incoming: unknown, isSecretKey: (k: string) => boolean): Array<{ field: string; stored: unknown; incoming: unknown }> {
  const s = stored && typeof stored === "object" && !Array.isArray(stored) ? stored as Record<string, unknown> : {};
  const i = incoming && typeof incoming === "object" && !Array.isArray(incoming) ? incoming as Record<string, unknown> : null;
  return Object.keys(s)
    .filter((k) => isSecretKey(k) && (!i || k in i))
    .map((k) => ({ field: `${prefix}.${k}`, stored: s[k], incoming: i ? i[k] : undefined }));
}

function urlProblem(field: string, v: unknown): string | null {
  if (typeof v !== "string" || !v || isSecretMask(v) || isEncrypted(v)) return null;
  // webhookUrl / apiEndpoint keep the check they always had. The other
  // destinations (instance, HEC, ntfy server URLs) are on-prem as often as not,
  // so they honour EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS exactly as the send
  // path does (isAllowedWebhookUrlSafe); metadata addresses are refused either way.
  const strict = field === "apiEndpoint" || field === "config.webhookUrl";
  if (strict ? !isAllowedWebhookUrl(v) : !isAllowedFetchUrl(v, undefined, true)) {
    return `${field} is not allowed (private/loopback addresses blocked${strict ? "" : " unless EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS=true; cloud metadata always"})`;
  }
  const scheme = webhookSchemeProblem(v);
  return scheme ? `${field}: ${scheme}` : null;
}

/**
 * Check an integration connector write (create: `existing` undefined; update:
 * the stored row). `body` is the request as validated, before any stored value
 * is restored into it. Returns the 400 message, or null.
 */
export function integrationWriteProblem(
  body: { provider?: string; apiEndpoint?: unknown; config?: Record<string, any> | null },
  existing?: { provider: string; apiEndpoint?: unknown; config?: unknown } | null,
): string | null {
  const cfg = (body.config && typeof body.config === "object" ? body.config : {}) as Record<string, any>;
  // 1. Every destination field is URL-checked as plaintext, like webhookUrl.
  for (const f of URL_FIELDS) {
    const v = f === "apiEndpoint" ? body.apiEndpoint : cfg[f];
    const p = urlProblem(f === "apiEndpoint" ? "apiEndpoint" : `config.${f}`, v);
    if (p) return p;
  }
  if (!existing) return null;

  // 2. A moved destination needs the credentials typed again.
  const storedCfg = decryptConfigSecrets((existing.config ?? {}) as Record<string, any>);
  const storedEndpoint = decryptWebhookEndpoint(existing.apiEndpoint ?? null);
  const provider = body.provider ?? existing.provider;
  const policy = INTEGRATION_DESTINATIONS[provider] ?? { destinations: [...URL_FIELDS], credentials: ["authHeader", "apiKey", "apiToken", "password", "token", "botToken", "routingKey", "secret", "authToken", "headers"] };
  let changed: string | null = body.provider !== undefined && body.provider !== existing.provider ? "provider" : null;
  for (const f of policy.destinations) {
    if (changed) break;
    const incoming = f === "apiEndpoint" ? body.apiEndpoint : cfg[f];
    if (!present(incoming) || isSecretMask(incoming)) continue;
    const stored = f === "apiEndpoint" ? storedEndpoint : storedCfg[f];
    if (String(incoming) !== String(stored ?? "")) changed = f === "apiEndpoint" ? "apiEndpoint" : `config.${f}`;
  }
  if (!changed) return null;
  const creds = new Set(policy.credentials);
  if (changed === "provider") for (const c of (INTEGRATION_DESTINATIONS[existing.provider]?.credentials ?? [])) creds.add(c);
  const list: Array<{ field: string; stored: unknown; incoming: unknown }> = [];
  for (const c of Array.from(creds)) {
    if (c !== "headers") { list.push({ field: `config.${c}`, stored: storedCfg[c], incoming: cfg[c] }); continue; }
    // A request with no `headers` keeps the stored ones (config is merged), so
    // each stored sensitive header must be sent again in plaintext.
    const storedH = storedCfg.headers && typeof storedCfg.headers === "object" ? storedCfg.headers as Record<string, any> : {};
    const inH = cfg.headers && typeof cfg.headers === "object" ? cfg.headers as Record<string, any> : null;
    for (const name of Object.keys(storedH)) {
      if (!isSensitiveHeaderName(name)) continue;
      if (inH && !(name in inH)) continue; // replaced headers without it: it is dropped, not sent
      list.push({ field: `config.headers.${name}`, stored: storedH[name], incoming: inH ? inH[name] : undefined });
    }
  }
  return credentialMustBeReentered(changed, list);
}
