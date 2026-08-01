// ── Aho-Corasick literal prefilter for correlation rules ─────────────────────
//
// The batch correlator evaluated EVERY compiled rule against EVERY log — with
// ~1,700 built-in rules that is the dominant cost on the ingest hot path (the
// measured ~1k EPS default-path ceiling). Almost every rule, though, requires a
// specific literal substring to be present before it can possibly match: a
// `message contains "Failed password"`, a `source equals "sshd"`, and so on.
//
// A correlation rule fires only when ALL of its conditions are true (AND
// semantics), so ANY single positive substring condition yields a NECESSARY
// literal: if that literal is absent from the log, the whole rule cannot match,
// full stop. That makes it sound to pre-screen: build one automaton over every
// rule's most-selective required literal, and for a given log evaluate only the
// rules whose literal actually occurs in it — plus the rules for which no literal
// could be extracted (regex-only, `in`, numeric, negation-only), which stay in
// an always-evaluate list. The candidate set is therefore a strict SUPERSET of
// the rules that could truly match, so rule.match() still makes the final call
// and detection semantics are identical to a full scan. This only ever removes
// rules that were guaranteed to return false.
//
// Aho-Corasick finds all matching literals in one O(text length) pass regardless
// of how many literals are indexed, so per-log cost stops scaling with rule
// count.

/** Operators whose condition value is a substring that MUST appear in the field
 *  for the condition (and therefore the whole rule) to match. */
export const PREFILTERABLE_OPERATORS = new Set([
  "contains",
  "starts_with",
  "ends_with",
  "equals",
]);

/** Minimum literal length worth indexing. Very short literals (e.g. "5", "in")
 *  occur in almost every log, so they'd add a rule to nearly every candidate set
 *  — no selectivity, pure overhead. Such rules go to the always-evaluate list. */
export const MIN_LITERAL_LEN = 3;

interface ACNode {
  next: Map<number, number>; // charCode → node index
  fail: number;              // failure link (node index)
  outputs: number[];         // indices into `patterns` ending at this node
}

export class LiteralPrefilter<T> {
  private patterns: string[] = [];
  private items: T[][] = [];       // items keyed by pattern index (many rules can share a literal)
  private patIndex = new Map<string, number>();
  private nodes: ACNode[] = [{ next: new Map(), fail: 0, outputs: [] }];
  private built = false;

  /** Register `item` under a required `literal` (case-insensitive). */
  add(literal: string, item: T): void {
    const lit = literal.toLowerCase();
    let pi = this.patIndex.get(lit);
    if (pi === undefined) {
      pi = this.patterns.length;
      this.patterns.push(lit);
      this.items.push([]);
      this.patIndex.set(lit, pi);
      // Insert into the trie.
      let node = 0;
      for (let i = 0; i < lit.length; i++) {
        const cc = lit.charCodeAt(i);
        let nxt = this.nodes[node].next.get(cc);
        if (nxt === undefined) {
          nxt = this.nodes.length;
          this.nodes.push({ next: new Map(), fail: 0, outputs: [] });
          this.nodes[node].next.set(cc, nxt);
        }
        node = nxt;
      }
      this.nodes[node].outputs.push(pi);
    }
    this.items[pi].push(item);
  }

  /** Build failure links. Call once after all add()s. */
  build(): void {
    const queue: number[] = [];
    // Depth-1 nodes fail to root.
    for (const child of this.nodes[0].next.values()) {
      this.nodes[child].fail = 0;
      queue.push(child);
    }
    let head = 0;
    while (head < queue.length) {
      const cur = queue[head++];
      const curNode = this.nodes[cur];
      for (const [cc, child] of curNode.next) {
        // Follow fail links to find the longest proper suffix that is a prefix.
        let f = curNode.fail;
        while (f !== 0 && !this.nodes[f].next.has(cc)) f = this.nodes[f].fail;
        const fchild = this.nodes[f].next.get(cc);
        this.nodes[child].fail = (fchild !== undefined && fchild !== child) ? fchild : 0;
        // Merge output links so a node reports patterns ending at any suffix too.
        const failOut = this.nodes[this.nodes[child].fail].outputs;
        if (failOut.length) this.nodes[child].outputs = this.nodes[child].outputs.concat(failOut);
        queue.push(child);
      }
    }
    this.built = true;
  }

  /** Add every item whose literal occurs in `text` (assumed already lowercased)
   *  to `into`. One linear pass over the text. */
  collect(text: string, into: Set<T>): void {
    if (!this.built) throw new Error("LiteralPrefilter.collect() before build()");
    let node = 0;
    for (let i = 0; i < text.length; i++) {
      const cc = text.charCodeAt(i);
      while (node !== 0 && !this.nodes[node].next.has(cc)) node = this.nodes[node].fail;
      const nxt = this.nodes[node].next.get(cc);
      node = nxt !== undefined ? nxt : 0;
      const outs = this.nodes[node].outputs;
      for (let k = 0; k < outs.length; k++) {
        const bucket = this.items[outs[k]];
        for (let b = 0; b < bucket.length; b++) into.add(bucket[b]);
      }
    }
  }

  get literalCount(): number { return this.patterns.length; }
}

/**
 * Extract the most selective required literal from a rule's conditions, given
 * the set of fields that the prefilter haystack actually contains. Returns null
 * when no sound literal exists (regex-only, `in`, numeric, or negation-only
 * rules, or literals on fields not present in the haystack) — those rules must
 * always be evaluated. Picking the LONGEST eligible literal maximises
 * selectivity (fewer false candidates).
 */
/**
 * The required LITERAL SET for a rule: a set of literals of which AT LEAST ONE
 * must occur in the log for the rule to possibly match (OR semantics within the
 * set). A single required substring is just a set of size 1; a mandatory regex
 * alternation like `(mimikatz|sekurlsa|lsadump)` is a set of its alternatives.
 * Indexing the rule under every set member and making it a candidate when ANY
 * member is found is sound — the set is a necessary AND-clause of the rule — and
 * strictly widens the candidate set, so detections are unchanged.
 *
 * Returns the single most-selective set across all of the rule's conditions, or
 * null when no sound set exists (rule then always-evaluates).
 */
export function extractRequiredSet(
  conditions: Array<{ field: string; operator: string; value: string }>,
  coveredFields: Set<string>,
): string[] | null {
  const candidates: string[][] = [];
  const addSet = (members: string[] | null) => {
    if (!members) return;
    const clean = Array.from(new Set(members.map((m) => m.trim().toLowerCase())));
    if (clean.length && clean.every((m) => m.length >= MIN_LITERAL_LEN)) candidates.push(clean);
  };
  for (const c of conditions) {
    const field = c.field || "message";
    if (!coveredFields.has(field)) continue;
    if (PREFILTERABLE_OPERATORS.has(c.operator)) {
      addSet([c.value || ""]);
    } else if (c.operator === "regex") {
      for (const s of extractRegexRequiredSets(c.value || "")) addSet(s);
    }
    // not_regex / not_contains / in / numeric ops yield no necessary literal.
  }
  if (candidates.length === 0) return null;
  // Most selective = weakest member is longest, tie-break fewer members. A
  // long single literal beats a large group of short alternatives.
  const score = (s: string[]) => Math.min(...s.map((m) => m.length)) - s.length;
  candidates.sort((a, b) => score(b) - score(a));
  return candidates[0];
}

/** Backward-compatible single-literal helper (size-1 sets only). */
export function extractRequiredLiteral(
  conditions: Array<{ field: string; operator: string; value: string }>,
  coveredFields: Set<string>,
): string | null {
  const set = extractRequiredSet(conditions, coveredFields);
  return set && set.length === 1 ? set[0] : null;
}

// ── Regex → required literal sets ────────────────────────────────────────────
// Split `src` on top-level `|` (alternation), respecting nested () and [].
function splitTopLevel(src: string): string[] {
  const parts: string[] = [];
  let depth = 0, inClass = false, start = 0;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === "\\") { i++; continue; }
    if (inClass) { if (ch === "]") inClass = false; continue; }
    if (ch === "[") inClass = true;
    else if (ch === "(") depth++;
    else if (ch === ")") depth = Math.max(0, depth - 1);
    else if (ch === "|" && depth === 0) { parts.push(src.slice(start, i)); start = i + 1; }
  }
  parts.push(src.slice(start));
  return parts;
}

/** Longest literal run that a sub-pattern (no top-level alternation) is
 *  GUARANTEED to contain, or "" if none. Same conservative rules as the pattern
 *  scanner: literals only at depth 0, dropped when an optional quantifier
 *  applies, broken by any metacharacter/class/group. */
function bestRun(src: string): string {
  let best = "", cur = "";
  let depth = 0;
  const flush = () => { if (cur.length > best.length) best = cur; cur = ""; };
  const flushOptionalLast = () => { if (cur.length) cur = cur.slice(0, -1); flush(); };
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    switch (ch) {
      case "\\": {
        const n = src[i + 1]; i++;
        if (n === undefined) { flush(); break; }
        if (depth === 0 && /[.*+?^${}()|[\]\/\\\-@:#=,;'" ]/.test(n)) cur += n.toLowerCase();
        else flush();
        break;
      }
      case "(": flush(); depth++; if (src[i + 1] === "?") { let j = i + 2; if (src[j] === "<" && src[j + 1] !== "=" && src[j + 1] !== "!") { while (j < src.length && src[j] !== ">") j++; } i = Math.max(i, j - 1); } break;
      case ")": flush(); depth = Math.max(0, depth - 1); { const q = src[i + 1]; if (q === "?" || q === "*") i++; } break;
      case "[": { flush(); let j = i + 1; if (src[j] === "^") j++; if (src[j] === "]") j++; while (j < src.length && src[j] !== "]") { if (src[j] === "\\") j++; j++; } i = j; const q = src[i + 1]; if (q === "?" || q === "*") i++; break; }
      case "|": flush(); break;
      case ".": flush(); { const q = src[i + 1]; if (q === "?" || q === "*" || q === "+") i++; } break;
      case "?": case "*": flushOptionalLast(); break;
      case "+": flush(); break;
      case "{": { const close = src.indexOf("}", i); if (close === -1) { flush(); break; } const min = parseInt(src.slice(i + 1, close), 10); if (isNaN(min) || min === 0) flushOptionalLast(); else flush(); i = close; break; }
      case "^": case "$": flush(); break;
      default: if (depth === 0) cur += ch.toLowerCase(); break;
    }
  }
  flush();
  return best.trim();
}

/** Every required literal SET provable from a regex `pattern`. Each returned set
 *  is a group of alternatives of which at least one must be present. */
export function extractRegexRequiredSets(pattern: string): string[][] {
  const src = pattern.replace(/^\(\?[a-z]+\)/i, ""); // strip leading inline flags
  const sets: string[][] = [];
  const topAlts = splitTopLevel(src);

  if (topAlts.length > 1) {
    // Whole pattern is an alternation: one of the branches must match, so the
    // set of each branch's leading literal is required.
    const s = topAlts.map((a) => bestRun(a));
    if (s.every((x) => x.length >= MIN_LITERAL_LEN)) sets.push(s);
    return sets;
  }

  // Single branch: collect each maximal literal run AND each mandatory
  // alternation group as its own required set.
  let depth = 0;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === "\\") { i++; continue; }
    if (ch === "[") { // skip char class
      let j = i + 1; if (src[j] === "^") j++; if (src[j] === "]") j++;
      while (j < src.length && src[j] !== "]") { if (src[j] === "\\") j++; j++; }
      i = j; continue;
    }
    if (ch === "(") {
      // Find matching close.
      let j = i + 1, d = 1, cls = false;
      for (; j < src.length && d > 0; j++) {
        const cj = src[j];
        if (cj === "\\") { j++; continue; }
        if (cls) { if (cj === "]") cls = false; continue; }
        if (cj === "[") cls = true;
        else if (cj === "(") d++;
        else if (cj === ")") d--;
      }
      const close = j - 1;
      const after = src[close + 1];
      const optional = after === "?" || after === "*";
      const isLookaround = /^\(\?[=!]/.test(src.slice(i, i + 3)) || /^\(\?<[=!]/.test(src.slice(i, i + 4));
      if (!optional && !isLookaround && depth === 0) {
        // Strip a non-capturing / named prefix from the body.
        let body = src.slice(i + 1, close).replace(/^\?:/, "").replace(/^\?<[^>]+>/, "");
        const alts = splitTopLevel(body).map((a) => bestRun(a));
        if (alts.length && alts.every((x) => x.length >= MIN_LITERAL_LEN)) sets.push(alts);
      }
      i = close;
      continue;
    }
    // Top-level literal runs: reuse bestRun on the remaining depth-0 slice up to
    // the next group/class is overkill — instead collect via a light run here.
  }

  // Also take the best plain run(s) outside groups via bestRun on the whole
  // single branch (captures literals like "failed" in "failed.{0,30}(a|b)").
  const run = bestRun(src);
  if (run.length >= MIN_LITERAL_LEN) sets.push([run]);
  return sets;
}
