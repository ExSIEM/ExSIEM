/**
 * The judgement tools/rule-dead-branch-audit.mjs makes about one regex branch:
 * does it need the log to state a CONCLUSION (a verdict word) before it fires?
 * Pure, so tests/dead-branch-audit-reads-structured-verdicts.test.ts can hold
 * it without loading every rule from a database.
 *
 * A VENDOR'S OWN VERDICT FIELD IS NOT PROSE. Mimecast's TTP URL log carries
 * `"scanResult":"malicious"`: a structured field the product fills with its
 * scan result, exactly as an EDR fills `"verdict":"malicious"`. A branch that
 * reads that field is reading what the product emits, not hoping the product
 * describes itself in a sentence — and the audit used to count it dead, so a
 * rule whose every branch reads the field failed the build (2026-12). A verdict
 * word that is the WHOLE value of a named key — `"key"\s*:\s*"word"` (JSON) or
 * `key=word` (key=value) — is therefore not counted. Prose is judged as before:
 * `URL Protect: malicious` (a key with a space), `"msg":"malicious file"` (the
 * word is part of a sentence-valued field) and `credential.*harvest.*detect`
 * stay dead.
 */
export const VERDICT = /\b(detect(ed|ion|s)?|unauthoriz(ed|ation)|malicious|anomal(y|ous|ies)|attack(s|ed)?|exploit(ed|ation)?|suspicious|abuse|violation|bypass(ed)?|compromis(e|ed)|breach|tamper(ed|ing)?|spoof(ed|ing)?|hijack(ed|ing)?|\bevil\b|\bbad\b|illegitimate|rogue|unusual|unexpected|abnormal|threat|intrusion|\bmass\b|\bbulk\b|excessive)\b/i;

/** Split on TOP-LEVEL `|` only. */
export function branches(src) {
  const out = []; let depth = 0, cls = false, cur = "";
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") { cur += c + (src[++i] ?? ""); continue; }
    if (cls) { cur += c; if (c === "]") cls = false; continue; }
    if (c === "[") { cls = true; cur += c; continue; }
    if (c === "(") depth++;
    if (c === ")") depth--;
    if (c === "|" && depth === 0) { out.push(cur); cur = ""; continue; }
    cur += c;
  }
  out.push(cur);
  return out;
}

/** The literal text a branch demands, with regex syntax stripped. */
export const literals = (b) => b.replace(/\\[dwsSWDbBAZznrt]/g, " ").replace(/\[[^\]]*\]/g, " ")
  .replace(/\{\d+(,\d*)?\}/g, " ").replace(/[()^$?*+.|\\]/g, " ");

const VERDICT_SRC = VERDICT.source.replace(/^\\b\(/, "(").replace(/\)\\b$/, ")");
// `"scanResult" : "malicious"` once literals() has turned `\s*` into spaces.
const JSON_FIELD = new RegExp(`"[A-Za-z_][\\w.-]*"\\s*:\\s*"${VERDICT_SRC}"`, "gi");
// `scanResult=malicious` / `verdict="malicious"` — a key=value field, key with no space.
const KV_FIELD = new RegExp(`(?<![\\w"])[A-Za-z_][\\w.-]*=\\s*"?${VERDICT_SRC}(?![\\w\\s])"?`, "gi");

/** Literal text with every vendor-structured verdict field (key + verdict value) removed. */
export function withoutStructuredVerdicts(text) {
  return text.replace(JSON_FIELD, " ").replace(KV_FIELD, " ");
}

/** True when the branch cannot fire on a log that merely describes what happened. */
export function branchNeedsVerdictWord(branch) {
  return VERDICT.test(withoutStructuredVerdicts(literals(branch)));
}

/** A rule's regex body → its top-level branches (one wrapping group peeled), or [] for a single branch. */
export function ruleBranches(value) {
  let body = String(value).replace(/^\(\?i\)/, "");
  // `^\(\?:?` requires a LITERAL `?` after the paren — it never matched a plain
  // `(alt|alt)` group, so the peel never ran and every rule looked like one
  // branch. The `?:` is what is optional, not the `?`.
  while (/^\((\?:)?/.test(body) && body.endsWith(")")) {
    const inner = body.replace(/^\((\?:)?/, "").slice(0, -1);
    if (branches(inner).length <= 1 && !/^\(/.test(inner)) break;
    body = inner;
  }
  const bs = branches(body).filter((b) => b.trim());
  return bs.length < 2 ? [] : bs;
}
