/**
 * The words of a plain-English search that no rule of the built-in reader
 * claimed — the thing the analyst is actually looking for, more often than not.
 *
 * Found on 2026-12-16 running 88 keyword-style searches through the reader:
 * once any rule matched (a log family, a level), every other word was thrown
 * away. "powershell downloadstring" searched every PowerShell event, "union
 * select in web logs" every web event, "error code 0xc000006a" every error,
 * "cron jobs running wget" every scheduled task. With no rule matched, a
 * sentence's words were ORed, so "find user agent python-requests" matched
 * any event containing "user".
 *
 * Now each whole word left over is a keyword the event must contain, unless
 * the analyst joined two with "or". Grammar, filler and generic nouns
 * ("events", "commands", "attempts") are not; a plural is searched as its
 * singular, since a keyword matches inside longer text ("lookup" finds
 * "lookups"). A word a rule ate part of ("injection" read as the WAF family
 * leaves "ion") is that rule's, never a keyword.
 */
import { keywordDocumentWord } from "./nlResidualVocab";

/** A command-line or identifier literal: kept whole, before any rule reads it as a family word. */
export function isCommandLiteral(tok: string): boolean {
  if (tok.length < 3) return false;
  return /::/.test(tok)                                  // sekurlsa::logonpasswords
    || /^0x[0-9a-f]{4,}$/i.test(tok)                    // 0xc000006a
    || /^(?:--?|\/)[a-z][\w-]{2,}$/i.test(tok)            // -urlcache, /priv, --privileged
    || /^[a-z][\w]*\+[a-z][\w]*$/i.test(tok)            // stratum+tcp
    || /^\.[a-z0-9]{2,5}$/i.test(tok)                   // .iso, .hta
    || /^[a-z][\w.]*\.(?:pdf|docx?|xlsx?|xlsm|pptx?|zip|rar|7z|iso|img|lnk|hta|txt|log|csv|html?|php|aspx?|jsp|json|xml|ya?ml|conf|cfg|ini|key|pem|crt)$/i.test(tok)
    || HYPHENATED.test(tok) && !COMMON_HYPHENATED.test(tok);
}
/** "python-requests", "invoke-mimikatz": two real words joined, read as one name. */
const HYPHENATED = /^[a-z]{3,}(?:-[a-z0-9]{2,})+$/i;
const COMMON_HYPHENATED = /^(?:non|re|pre|post|self|sign|log|e|x|co|multi|anti|cross|after|before|out|in|off|on|up|well|high|low|third|first|last|one|two|end|full|half|real|run|set|built|read|write|follow)-/i;

/**
 * The keywords for the words left in `rest`, as ExQL base terms: `"wget"`,
 * `("curl" OR "wget")`. `claimed(word)` is true for a word a rule of the
 * reader already read (a family word, a field name, a level) or that is
 * already in the query.
 */
export function residualKeywords(rest: string, claimed: (word: string) => boolean): string[] {
  const phrases: string[] = [];
  for (const re of LOG_PHRASES) {
    const m = rest.match(re);
    if (!m) continue;
    phrases.push(quote(m[0].toLowerCase().replace(/\s+/g, " ")));
    rest = rest.replace(re, " ");
  }
  const toks = rest.split(/[\s,;!?()[\]{}<>]+/).map((t) => t.replace(/^["'`]+|["'`.:]+$/g, "")).filter(Boolean);
  const words: Array<string | "OR"> = [];
  for (const t of toks) {
    if (/^or$/i.test(t)) { if (words.length && words[words.length - 1] !== "OR") words.push("OR"); continue; }
    if (!keywordDocumentWord(t) || claimed(t)) continue;
    words.push(singularForSearch(t));
  }
  while (words[words.length - 1] === "OR") words.pop();
  while (words[0] === "OR") words.shift();
  const out: string[] = [];
  for (let i = 0; i < words.length; i++) {
    const group = [words[i] as string];
    while (words[i + 1] === "OR" && words[i + 2] && words[i + 2] !== "OR") { group.push(words[i + 2] as string); i += 2; }
    const uniq = Array.from(new Set(group.map((w) => w.toLowerCase()))).map((l) => group.find((w) => w.toLowerCase() === l)!);
    out.push(uniq.length > 1 ? `(${uniq.map(quote).join(" OR ")})` : quote(uniq[0]));
  }
  return Array.from(new Set([...phrases, ...out]));
}

/**
 * What a program writes, word for word, whose words mean little apart: "out of
 * memory on k8s nodes" searched "out", "memory" and "killer" separately.
 */
const LOG_PHRASES: RegExp[] = [
  /\bout\s+of\s+memory\b/i, /\bbad\s+gateway\b/i, /\bservice\s+unavailable\b/i, /\bgateway\s+time-?out\b/i,
  /\btimed\s+out\b/i, /\bno\s+space\s+left\b/i, /\bconnection\s+reset\b/i, /\bconnection\s+refused\b/i,
  /\bmass\s+storage\b/i, /\bgolden\s+ticket\b/i, /\bsilver\s+ticket\b/i, /\breverse\s+shell\b/i,
  /\bpass[\s-]+the[\s-]+(?:hash|ticket)\b/i, /\bsegmentation\s+fault\b/i, /\btoo\s+many\s+open\s+files\b/i, /\bstack\s+overflow\b/i, /\bbroken\s+pipe\b/i,
];

const quote = (w: string): string => `"${w.replace(/"/g, "")}"`;

/** "tunnels" → "tunnel": a keyword matches inside longer text, so the singular finds both. */
export function singularForSearch(w: string): string {
  if (w.length <= 4 || !/^[a-z]+$/i.test(w)) return w;
  if (/(?:ss|us|is|ous)$/i.test(w)) return w;
  if (/ies$/i.test(w)) return w.slice(0, -3) + "y";
  if (/(?:ches|shes|xes|sses)$/i.test(w)) return w.slice(0, -2);
  if (/s$/i.test(w)) return w.slice(0, -1);
  return w;
}
