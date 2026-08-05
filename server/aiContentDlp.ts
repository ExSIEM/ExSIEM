/**
 * DLP scanner for AI conversation content.
 *
 * WHAT THIS IS FOR. Claude Enterprise's Compliance API returns the actual text
 * of chats — the chat title, every user message, every assistant response, and
 * the names of uploaded files. That makes "what did someone paste into an AI"
 * an answerable question for the first time, and the obvious thing to ask of it
 * is whether regulated or secret material went in.
 *
 * WHY THE VALIDATION LIVES HERE AND NOT IN A RULE. The correlation engine
 * matches regexes against `message`, and a regex cannot do arithmetic. Every
 * high-value identifier in DLP is defined by a CHECK, not a shape:
 *
 *   · a credit card number is 13-19 digits THAT PASS LUHN. Shape alone matches
 *     order numbers, tracking numbers, phone concatenations and timestamps.
 *   · a US SSN excludes area 000/666/900-999, group 00, and serial 0000. Shape
 *     alone matches any 9 digits, which is every invoice number in existence.
 *
 * A shape-only DLP rule is the classic noise cannon: it fires constantly, the
 * team mutes it, and the one real leak arrives inside a muted channel. So the
 * arithmetic runs here and the parser emits a VERDICT (`dlp=credit_card,ssn`)
 * that a rule can match exactly. Same split as the MCP parser's `authority=high`.
 *
 * WHAT IS DELIBERATELY NOT A FINDING. A bare IP address. Engineers paste IPs
 * into chats all day — that is what troubleshooting looks like — and alerting on
 * it would bury the findings that matter. IPs become interesting in BULK (an
 * internal address plan being disclosed), which is a different detection with a
 * different threshold, so that is what is implemented. The same reasoning
 * applies to anything whose base rate in normal engineering conversation is
 * high: the test for including a detector here is not "is this data sensitive"
 * but "does its presence in a chat discriminate".
 */

/** One finding class, with the count of distinct matches that supported it. */
export interface DlpFinding {
  kind: string;
  count: number;
  /** A redacted sample, safe to put in an alert. NEVER the raw value. */
  sample: string;
}

/** Luhn check — the definition of a payment card number, not merely its shape. */
function luhnValid(digits: string): boolean {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (alt) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    alt = !alt;
  }
  return sum % 10 === 0 && digits.length >= 13 && digits.length <= 19;
}

/**
 * Social Security Administration validity rules. Excluding the impossible
 * ranges is what separates an SSN from "nine digits with dashes in them".
 */
function ssnValid(area: string, group: string, serial: string): boolean {
  if (area === "000" || area === "666") return false;
  if (area[0] === "9") return false;          // 900-999 never issued
  if (group === "00") return false;
  if (serial === "0000") return false;
  return true;
}

/** Show that something was found without reproducing it in the alert. */
function redact(v: string): string {
  const s = v.replace(/\s/g, "");
  if (s.length <= 4) return "*".repeat(s.length);
  return "*".repeat(Math.max(0, s.length - 4)) + s.slice(-4);
}

/** RFC1918 / CGNAT — the addresses that describe an internal network plan. */
function isInternalIp(ip: string): boolean {
  const p = ip.split(".").map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  if (p[0] === 10) return true;
  if (p[0] === 192 && p[1] === 168) return true;
  if (p[0] === 172 && p[1] >= 16 && p[1] <= 31) return true;
  if (p[0] === 100 && p[1] >= 64 && p[1] <= 127) return true;
  return false;
}

/**
 * Credential and key material. These need no statistical validation because
 * their prefixes are vendor-assigned and effectively never occur by accident —
 * which is exactly what makes them the highest-precision DLP class there is.
 * A secret pasted into a chat is unambiguous, actionable, and rotatable.
 */
const SECRET_PATTERNS: Array<{ kind: string; re: RegExp }> = [
  { kind: "aws_access_key", re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g },
  { kind: "anthropic_key", re: /\bsk-ant-(?:api|admin)[0-9]{2}-[A-Za-z0-9_-]{20,}/g },
  { kind: "openai_key", re: /\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b/g },
  { kind: "github_token", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/g },
  { kind: "google_api_key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { kind: "slack_token", re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { kind: "private_key", re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { kind: "jwt", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { kind: "connection_string", re: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:@/]+:[^\s:@/]+@[^\s/]+/g },
];

/** Digit runs that are card-SHAPED; Luhn decides whether they are cards. */
const CARD_SHAPE = /\b(?:\d[ -]?){12,18}\d\b/g;
/** SSN with separators. A bare 9-digit run is not accepted — see the header. */
const SSN_SHAPE = /\b(\d{3})[- ](\d{2})[- ](\d{4})\b/g;
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;

/** Bulk-disclosure threshold for internal addressing. One IP is troubleshooting. */
const INTERNAL_IP_BULK_THRESHOLD = 8;

/**
 * Scan conversation text and return the finding classes present.
 *
 * `text` should be the concatenation of what a REVIEWER would consider the
 * user's contribution — the chat title, user message text, and uploaded file
 * names. Assistant output is scanned separately by the caller when wanted: a
 * model echoing a secret back is a different finding from a person pasting one
 * in, and conflating them makes the alert unactionable.
 */
export function scanForSensitiveData(text: string): DlpFinding[] {
  if (!text) return [];
  const out: DlpFinding[] = [];
  const push = (kind: string, values: string[]) => {
    const uniq = [...new Set(values)];
    if (uniq.length) out.push({ kind, count: uniq.length, sample: redact(uniq[0]) });
  };

  for (const { kind, re } of SECRET_PATTERNS) {
    const m = text.match(re);
    if (m && m.length) {
      // Key material is never sampled even redacted beyond its last 4 — the
      // prefix alone identifies the vendor, which is all an alert needs.
      out.push({ kind, count: new Set(m).size, sample: redact(m[0]) });
    }
  }

  const cards: string[] = [];
  for (const m of text.matchAll(CARD_SHAPE)) {
    const digits = m[0].replace(/[ -]/g, "");
    if (luhnValid(digits)) cards.push(digits);
  }
  push("credit_card", cards);

  const ssns: string[] = [];
  for (const m of text.matchAll(SSN_SHAPE)) {
    if (ssnValid(m[1], m[2], m[3])) ssns.push(m[0]);
  }
  push("ssn", ssns);

  // Bulk internal addressing only — see the header for why a single IP is not
  // a finding.
  const internal = [...new Set([...text.matchAll(IPV4)].map((m) => m[0]).filter(isInternalIp))];
  if (internal.length >= INTERNAL_IP_BULK_THRESHOLD) {
    out.push({ kind: "internal_network_plan", count: internal.length, sample: `${internal.length} RFC1918 addresses` });
  }

  return out;
}

/**
 * Render findings as the `dlp=` token a correlation rule matches, plus a
 * human-readable detail. Returns "" when nothing was found, so callers can
 * append unconditionally.
 */
export function dlpTokens(findings: DlpFinding[]): string {
  if (!findings.length) return "";
  const kinds = findings.map((f) => f.kind).join(",");
  const detail = findings.map((f) => `${f.kind}(${f.count}):${f.sample}`).join(" ");
  return ` dlp=${kinds} dlpDetail="${detail.slice(0, 400)}"`;
}
