/**
 * Credentials and regulated identifiers are taken out of a prompt before it
 * leaves this deployment for a model somebody else runs.
 *
 * A SIEM's logs are full of other people's secrets: a password on a command
 * line, an `Authorization` header in a proxy log, an access key in a CloudTrail
 * record, a card number in an application error. Every AI feature here builds
 * its prompt from those logs. Sent to a local model that is a non-event — the
 * bytes never leave the box. Sent to a cloud provider it is a disclosure of
 * exactly the material the product exists to protect, and until this module
 * nothing stood between the two (deferred as D-14 in the September review).
 *
 * WHAT IS REPLACED. Things that are secrets or regulated by DEFINITION, each
 * with a typed placeholder so the model still knows what was there:
 *   - vendor-prefixed keys and tokens, JWTs, private-key blocks, credentials
 *     inside connection strings (the patterns server/aiContentDlp.ts detects);
 *   - `password=…`, `api_key: …`, `Authorization: Bearer …` style assignments;
 *   - payment card numbers that pass Luhn; US SSNs that pass the SSA rules.
 *
 * WHAT IS NOT, ON PURPOSE. IP addresses, host names, user names, e-mail
 * addresses, file paths and command lines. They are what an investigation is
 * ABOUT; a model asked "is this login suspicious" with the user and the
 * address removed can only answer nonsense. An organisation that may not send
 * those to a third party must use a local model — the documentation says so
 * rather than this module pretending to anonymise what it cannot.
 *
 * WHERE. Only for a destination that is not this deployment's own: an endpoint
 * on a loopback or private address is a local model and is left alone, unless
 * the operator asks for everything to be scrubbed.
 *
 *   AI_OUTBOUND_SCRUB=remote   (default) scrub prompts to non-private endpoints
 *   AI_OUTBOUND_SCRUB=all      scrub every prompt, local models included
 *   AI_OUTBOUND_SCRUB=off      send prompts as built
 *
 * Pure apart from reading that one setting and a process-local counter.
 */
import { isPrivateHost } from "./ssrfGuard";

export type OutboundScrubMode = "remote" | "all" | "off";

export function outboundScrubMode(env: NodeJS.ProcessEnv = process.env): OutboundScrubMode {
  const v = String(env.AI_OUTBOUND_SCRUB ?? "").trim().toLowerCase();
  // An unrecognised value is not "off": a typo must not disable the protection.
  return v === "off" || v === "all" ? v : "remote";
}

const marker = (kind: string) => `[REDACTED:${kind}]`;

// Vendor-assigned shapes — the same set server/aiContentDlp.ts DETECTS in AI
// chat logs. Kept beside each other in tests/ai-outbound-scrub.test.ts, which
// fails if a kind the detector knows is one this module would send.
const TOKEN_PATTERNS: Array<{ kind: string; re: RegExp }> = [
  { kind: "private_key", re: /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z]+ )*PRIVATE KEY-----|$)/g },
  { kind: "aws_access_key", re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g },
  { kind: "anthropic_key", re: /\bsk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_-]{20,}/g },
  { kind: "openai_key", re: /\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b/g },
  { kind: "github_token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/g },
  { kind: "github_token", re: /\bgithub_pat_[A-Za-z0-9_]{40,}\b/g },
  { kind: "google_api_key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: "slack_token", re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { kind: "jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
];

// user:password@ inside a URL of any scheme — keep the scheme, user and host
// (they are evidence), drop the password.
const URL_PASSWORD = /\b([a-z][a-z0-9+.-]{1,20}:\/\/[^\s:@/]{1,128}):([^\s@/]{1,256})@/gi;

// `Authorization: Bearer abc`, `Authorization: Basic abc`, `Proxy-Authorization: …`
const AUTH_HEADER = /\b((?:proxy-)?authorization["']?\s*[:=]\s*["']?(?:bearer|basic|digest|negotiate|ntlm|token)\s+)([A-Za-z0-9+/=._~-]{6,})/gi;

// key=value / key: value / "key":"value" where the key names a credential.
// The value stops at whitespace, a quote, or a separator a log line uses.
const ASSIGNMENT = new RegExp(
  "((?:^|[\\s\"'{,;&?(\\[])[\"']?(?:[A-Za-z0-9_.-]{0,40}?)" +
  "(?:password|passwd|pwd|passphrase|secret|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token|bearer)" +
  "[A-Za-z0-9_.-]{0,20}[\"']?\\s*[:=]\\s*)" +
  "(\"[^\"\\n]{1,512}\"|'[^'\\n]{1,512}'|[^\\s\"',;&})\\]]{1,512})",
  "gi",
);
// Values under a credential-named key that are plainly not credentials.
const NOT_A_SECRET_VALUE = /^["']?(?:true|false|null|none|nil|undefined|yes|no|\*+|x+|-|\[redacted[^\]]*\]|<[^>]{0,40}>|\{\{[^}]{0,60}(?:\}\})?|\$\{[^}]{0,60}\}?|\$[A-Za-z_][A-Za-z0-9_]{0,60}|%[a-z_]{1,30}%|\d{1,3})["']?$/i;

// Keys that contain a credential word and describe one rather than hold one.
const NOT_A_SECRET_KEY_SUFFIX = /(id|ids|name|arn|type|version|length|len|policy|expiry|expires|expiresin|expiration|age|count|hint|changed|required|enabled|strength|status|result|attempts|lastused|lastchanged|field|prompt|error|reason)$/;

const CARD_SHAPE = /\b(?:\d[ -]?){12,18}\d\b/g;
const SSN_SHAPE = /\b(\d{3})[- ](\d{2})[- ](\d{4})\b/g;

function luhnValid(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (alt) { d *= 2; if (d > 9) d -= 9; }
    sum += d; alt = !alt;
  }
  return sum % 10 === 0;
}
// A run of one repeated digit, or a timestamp-like run, passes Luhn by accident
// often enough in logs (0000000000000000) to be worth refusing.
const cardPlausible = (digits: string) => luhnValid(digits) && !/^(\d)\1+$/.test(digits);
const ssnValid = (a: string, g: string, s: string) => a !== "000" && a !== "666" && a[0] !== "9" && g !== "00" && s !== "0000";

export interface ScrubResult {
  text: string;
  /** Replacements made, by kind. Empty when nothing was found. */
  replaced: Record<string, number>;
}

/** Replace credentials and regulated identifiers in `text`. Idempotent. */
export function scrubSecrets(text: string): ScrubResult {
  const replaced: Record<string, number> = {};
  if (typeof text !== "string" || text.length === 0) return { text: text ?? "", replaced };
  const hit = (kind: string) => { replaced[kind] = (replaced[kind] ?? 0) + 1; };
  let out = text;

  for (const { kind, re } of TOKEN_PATTERNS) {
    out = out.replace(re, () => { hit(kind); return marker(kind); });
  }
  out = out.replace(URL_PASSWORD, (_m, head: string) => { hit("url_password"); return `${head}:${marker("url_password")}@`; });
  out = out.replace(AUTH_HEADER, (_m, head: string) => { hit("authorization"); return head + marker("authorization"); });
  out = out.replace(ASSIGNMENT, (m, head: string, value: string) => {
    if (NOT_A_SECRET_VALUE.test(value) || value.startsWith("[REDACTED:")) return m;
    // `secretId=prod/db`, `password_policy=strict`, `api_key_name=ci`: the key
    // names something ABOUT a credential, and its value is evidence.
    const key = (head.match(/([A-Za-z0-9_.-]+)["']?\s*[:=]\s*$/)?.[1] ?? "").toLowerCase().replace(/[^a-z0-9]/g, "");
    if (NOT_A_SECRET_KEY_SUFFIX.test(key)) return m;
    hit("credential");
    const q = value[0] === '"' || value[0] === "'" ? value[0] : "";
    return `${head}${q}${marker("credential")}${q}`;
  });
  out = out.replace(CARD_SHAPE, (m) => {
    if (!cardPlausible(m.replace(/[ -]/g, ""))) return m;
    hit("credit_card"); return marker("credit_card");
  });
  out = out.replace(SSN_SHAPE, (m, a: string, g: string, s: string) => {
    if (!ssnValid(a, g, s)) return m;
    hit("ssn"); return marker("ssn");
  });
  return { text: out, replaced };
}

/**
 * True when a model endpoint is this deployment's own: a loopback or private
 * address. No endpoint at all means the provider's public API. A host NAME is
 * judged by its literal — a private name that resolves internally is not
 * recognised as local and is scrubbed, which errs on the side that leaks
 * nothing.
 */
export function isLocalModelEndpoint(endpoint: string | null | undefined): boolean {
  if (!endpoint) return false;
  let host: string;
  try { host = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(endpoint) ? endpoint : `http://${endpoint}`).hostname; } catch { return false; }
  host = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  // Only an address literal can be shown to be private without a lookup.
  if (!/^[0-9.]+$/.test(host) && !host.includes(":")) return false;
  return isPrivateHost(host);
}

const _stats = { prompts: 0, scrubbed: 0, byKind: {} as Record<string, number> };
/** Since process start. Counts only — never the values. */
export function outboundScrubStats(): { prompts: number; scrubbed: number; byKind: Record<string, number> } {
  return { prompts: _stats.prompts, scrubbed: _stats.scrubbed, byKind: { ..._stats.byKind } };
}
export function _resetOutboundScrubStatsForTests(): void { _stats.prompts = 0; _stats.scrubbed = 0; _stats.byKind = {}; }

/** Whether a prompt bound for `endpoint` is scrubbed under the current setting. */
export function shouldScrubFor(endpoint: string | null | undefined, env: NodeJS.ProcessEnv = process.env): boolean {
  const mode = outboundScrubMode(env);
  if (mode === "off") return false;
  if (mode === "all") return true;
  return !isLocalModelEndpoint(endpoint);
}

/** One prompt string, scrubbed if its destination calls for it. */
export function scrubPromptFor(endpoint: string | null | undefined, prompt: string): string {
  _stats.prompts++;
  if (!shouldScrubFor(endpoint)) return prompt;
  const r = scrubSecrets(prompt);
  const kinds = Object.keys(r.replaced);
  if (kinds.length) {
    _stats.scrubbed++;
    for (const k of kinds) _stats.byKind[k] = (_stats.byKind[k] ?? 0) + r.replaced[k];
  }
  return r.text;
}

/** A chat message array, each message's content scrubbed if the destination calls for it. Returns a new array. */
export function scrubMessagesFor<T extends { content: string }>(endpoint: string | null | undefined, messages: readonly T[]): T[] {
  if (!shouldScrubFor(endpoint)) { _stats.prompts++; return [...messages]; }
  return messages.map((m) => (typeof m.content === "string" ? { ...m, content: scrubPromptFor(endpoint, m.content) } : m));
}
