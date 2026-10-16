/**
 * The classifier behind pass 2 of tools/rule-substring-collision-audit.mjs.
 *
 * WHY THIS IS A MODULE AND NOT THREE FUNCTIONS INSIDE THE AUDIT. The audit is a
 * top-to-bottom script that ends in process.exit, so nothing can import it, so
 * the only way to pin its behaviour was to grep its source text — and the
 * mutation pass caught two of those greps being decoration the hour they were
 * written:
 *
 *   · the gate asserted `/ORDINARY_MIN_TEMPLATES/` appears in the file. Setting
 *     `const ORDINARY_MIN_TEMPLATES = 0` — which disables the filter entirely and
 *     brings back the Chrome-extension-id false positives — keeps the identifier,
 *     so the grep still matched and the gate stayed green.
 *   · the gate asserted `/etw\.\*patch/` appears. Deleting it from the control
 *     pattern left it in the print label beside it, so that grep matched too.
 *
 * A gate that cannot fail is the thing this repo refuses to ship, and a text
 * grep over a tool is one line of refactoring away from becoming one. These
 * three functions are pure, so they are testable directly, and gate 939 now
 * asserts what they DO.
 */

/**
 * Top-level alternatives of a regex source, descending through a single wrapping
 * group so `(?i)(a|b)` yields `a` and `b` rather than one branch.
 *
 * The unwrap is deliberately conservative: it only strips the outer parens when
 * that opening paren closes at the very END of the source. `(a)|(b)` is two
 * branches and must not be read as the single branch `a)|(b`.
 */
export function branches(src) {
  let s = String(src).replace(/^\(\?[imsx]+\)/, "");
  for (let guard = 0; guard < 4; guard++) {
    const m = /^\((\?:)?([\s\S]*)\)$/.exec(s);
    if (!m) break;
    let d = 0, closesAtEnd = true;
    for (let i = 0; i < s.length; i++) {
      if (s[i] === "\\") { i++; continue; }
      if (s[i] === "(") d++;
      else if (s[i] === ")") { d--; if (d === 0 && i !== s.length - 1) { closesAtEnd = false; break; } }
    }
    if (!closesAtEnd) break;
    s = m[2];
  }
  const out = [];
  let depth = 0, cur = "", inClass = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "\\") { cur += c + (s[i + 1] ?? ""); i++; continue; }
    if (inClass) { cur += c; if (c === "]") inClass = false; continue; }
    if (c === "[") { inClass = true; cur += c; continue; }
    if (c === "(") depth++;
    else if (c === ")") depth--;
    else if (c === "|" && depth === 0) { out.push(cur); cur = ""; continue; }
    cur += c;
  }
  out.push(cur);
  return out.filter((b) => b.trim() !== "");
}

/**
 * Literal runs of a branch, each tagged with whether a `\b` guards either end.
 *
 * `atm.*malware` is two runs, neither bounded. `\bPloutus\b` is one run, bounded
 * both ends. A quantifier applies to the last CHARACTER, so `craft(ed)?` leaves
 * the run `craft` and `abc?` leaves `ab` — getting that wrong would report a run
 * one letter longer than the pattern actually requires.
 */
export function literalRuns(branch) {
  const s = String(branch);
  const runs = [];
  let cur = "", leftB = false, pendingB = false;
  const flush = (rightB) => {
    if (cur.length) runs.push({ text: cur, boundedLeft: leftB, boundedRight: rightB });
    cur = ""; leftB = false;
  };
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "\\") {
      const n = s[i + 1];
      i++;
      if (n === "b" || n === "B") { if (cur.length) flush(true); else leftB = true; pendingB = true; continue; }
      if ("dwsSWDntr".includes(n)) { flush(false); continue; }
      cur += n;                                   // an escaped literal (\/ \. \-) is part of the run
      continue;
    }
    if (c === "[") {
      flush(false);
      while (i < s.length && s[i] !== "]") { if (s[i] === "\\") i++; i++; }
      continue;
    }
    if (c === "{") { flush(false); while (i < s.length && s[i] !== "}") i++; continue; }
    if ("().*+?|^$".includes(c)) {
      if ((c === "*" || c === "?" || c === "+") && cur.length) cur = cur.slice(0, -1);
      flush(false);
      continue;
    }
    if (pendingB) { leftB = true; pendingB = false; }
    cur += c;
  }
  flush(false);
  return runs;
}

/** How many of these template lines each word appears in, lower-cased. */
export function wordTemplateCounts(lines) {
  const counts = new Map();
  for (const line of lines) {
    const seen = new Set();
    for (const w of String(line).toLowerCase().split(/[^a-z0-9]+/)) {
      if (w.length >= 3 && !seen.has(w)) { seen.add(w); counts.set(w, (counts.get(w) ?? 0) + 1); }
    }
  }
  return counts;
}

/**
 * An ordinary word with the run buried STRICTLY INSIDE it, or null.
 *
 * Three requirements, and every one of them was learned by a wrong answer:
 *
 *   1. MID-WORD. `includes` alone reported 129 rules whose hits were almost all
 *      morphological — the run at the start or end of an inflection of itself:
 *      `user` in username, `log` in login, `zone` in zones, `print` in printer.
 *      None is a collision; anchoring them costs coverage for nothing. What makes
 *      the ATM case real is the run in the MIDDLE of a word meaning something
 *      else: b|atm|an, tre|atm|ent, k|atm|ai. A letter on both sides.
 *
 *   2. A WORD, NOT AN IDENTIFIER. Mid-word alone still reported 69, including
 *      `Inter-Process Communication Abuse` on a Chrome extension id, because
 *      `fobnfoldnjipclpcfbgbhl` is all letters with `ipc` in the middle. An
 *      ordinary word recurs across unrelated records; an identifier appears once.
 *      `minTemplates` is that test, and it needs no word list to go stale.
 *
 *   3. SHORT ENOUGH TO BE A WORD AT ALL — 14 characters, which no identifier
 *      respects and no ordinary log word exceeds.
 */
/**
 * The names that collide and are NOT excused by the baseline.
 *
 * KEYED ON NAMES, NEVER ON A COUNT, and this is a pure function so gate 939 can
 * prove that rather than grep for it — the first version of that claim was a grep
 * for `--write` in the audit's source, which survives the logic being replaced
 * wholesale and was caught as decoration by the mutation pass.
 *
 * Why it matters: a count-keyed ratchet lets a RENAMED rule inherit a retired
 * one's exemption silently. Twelve in, twelve out, nothing reported, and the new
 * rule was never judged by anyone. That is the same failure the ExSIEM-label
 * baseline avoids by listing files instead of counting them.
 */
export function newAgainstBaseline(hitNames, baselineNames) {
  const excused = new Set(baselineNames);
  return [...hitNames].filter((n) => !excused.has(n));
}

export function makeHidingWord(wordCounts, minTemplates) {
  return (run) => {
    const r = String(run).toLowerCase();
    for (const [w, n] of wordCounts) {
      if (!/^[a-z]+$/.test(w) || w.length > 14) continue;
      if (n < minTemplates) continue;
      const at = w.indexOf(r);
      if (at > 0 && at + r.length < w.length) return w;
    }
    return null;
  };
}
