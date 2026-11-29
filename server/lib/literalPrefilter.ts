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
  outputs: number[];         // indices into `patterns` ending at this node or at a suffix of it (set by build)
  own: number[];             // the patterns that end exactly here — what build() derives `outputs` from
}

export class LiteralPrefilter<T> {
  private patterns: string[] = [];
  // Items keyed by pattern index, then by PARTITION (many rules share a literal).
  // The rule engine partitions by tenant: every tenant holds its own copy of the
  // shipped rules, so an unpartitioned bucket handed each event the matching
  // rules of EVERY tenant — measured 2026-11-14 with 112 tenants loaded: 5,700
  // candidates and 2.1 ms per event, against 79 and 0.04 ms for one tenant — all
  // but one tenant's share of them then rejected by the tenant check.
  private items: Map<string, T[]>[] = [];
  private patIndex = new Map<string, number>();
  private nodes: ACNode[] = [{ next: new Map(), fail: 0, outputs: [], own: [] }];
  private built = false;

  /** Register `item` under a required `literal` (case-insensitive), in `partition`. */
  add(literal: string, item: T, partition = ""): void {
    const lit = literal.toLowerCase();
    let pi = this.patIndex.get(lit);
    if (pi === undefined) {
      pi = this.patterns.length;
      this.patterns.push(lit);
      this.items.push(new Map());
      this.patIndex.set(lit, pi);
      // Insert into the trie.
      let node = 0;
      for (let i = 0; i < lit.length; i++) {
        const cc = lit.charCodeAt(i);
        let nxt = this.nodes[node].next.get(cc);
        if (nxt === undefined) {
          nxt = this.nodes.length;
          this.nodes.push({ next: new Map(), fail: 0, outputs: [], own: [] });
          this.nodes[node].next.set(cc, nxt);
        }
        node = nxt;
      }
      this.nodes[node].own.push(pi);
      this.built = false;   // a new literal: the links have to be derived again
    }
    const parts = this.items[pi];
    const arr = parts.get(partition);
    if (arr) arr.push(item); else parts.set(partition, [item]);
  }

  /** Build failure links. Call once after all add()s. */
  build(): void {
    const queue: number[] = [];
    // Depth-1 nodes fail to root.
    for (const child of this.nodes[0].next.values()) {
      this.nodes[child].fail = 0;
      this.nodes[child].outputs = this.nodes[child].own;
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
        // From `own`, not from the last build's outputs: build() can run again
        // after literals are added (replacePartitions), and must not pile the
        // same pattern onto a node twice.
        const failOut = this.nodes[this.nodes[child].fail].outputs;
        this.nodes[child].outputs = failOut.length ? this.nodes[child].own.concat(failOut) : this.nodes[child].own;
        queue.push(child);
      }
    }
    this.built = true;
  }

  /** Add every item whose literal occurs in `text` (assumed already lowercased)
   *  to `into` — only those registered in `partition` when one is given. One
   *  linear pass over the text. */
  collect(text: string, into: Set<T>, partition?: string): void {
    if (!this.built) throw new Error("LiteralPrefilter.collect() before build()");
    let node = 0;
    for (let i = 0; i < text.length; i++) {
      const cc = text.charCodeAt(i);
      while (node !== 0 && !this.nodes[node].next.has(cc)) node = this.nodes[node].fail;
      const nxt = this.nodes[node].next.get(cc);
      node = nxt !== undefined ? nxt : 0;
      const outs = this.nodes[node].outputs;
      for (let k = 0; k < outs.length; k++) {
        const parts = this.items[outs[k]];
        if (partition !== undefined) {
          const bucket = parts.get(partition);
          if (bucket) for (let b = 0; b < bucket.length; b++) into.add(bucket[b]);
        } else {
          // No partition asked for: every partition's items (the pre-partition behaviour).
          for (const bucket of parts.values()) for (let b = 0; b < bucket.length; b++) into.add(bucket[b]);
        }
      }
    }
  }

  /**
   * Replace everything filed under some partitions, in one step.
   *
   * The correlator files each rule under its tenant. When one tenant's rules
   * change, only that tenant's entries are wrong; rebuilding the index for
   * every tenant cost 5 s of CPU at 550,000 rules. This drops the named
   * partitions and files `entries` in their place. It is synchronous from the
   * first removal to the last link, so a collect() — also synchronous — sees
   * the index either as it was or as it will be, never part-way.
   */
  replacePartitions(partitions: Iterable<string>, entries: Iterable<{ literal: string; item: T; partition: string }>): void {
    const drop = new Set(partitions);
    for (const parts of this.items) for (const p of drop) parts.delete(p);
    for (const e of entries) this.add(e.literal, e.item, e.partition);
    if (!this.built) this.build();
  }

  /** Every (literal, partition, item) filed — for the gate that compares an updated index with one built from scratch. */
  *entries(): Generator<{ literal: string; partition: string; item: T }> {
    for (let pi = 0; pi < this.patterns.length; pi++) for (const [partition, bucket] of this.items[pi]) for (const item of bucket) yield { literal: this.patterns[pi], partition, item };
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


/**
 * Every required literal SET provable from a regex `pattern`. Each returned set
 * is a group of alternatives of which at least one must be present.
 *
 * The walk is RECURSIVE. The first version read literals at the top level only,
 * so a pattern written the way the shipped library writes them —
 *   (?i)((?:^|Event\s?ID\D{0,4})(4719|4739|4713)\b|system audit policy was changed|auditpol…)
 * one group around a top-level alternation — yielded nothing, and 333 of the
 * 1,311 shipped rules ran against every event (tools/bench-rules.ts,
 * 2026-11-01). Now an alternation at any depth is the union of one sound set
 * per branch (null if any branch has none), a mandatory group contributes its
 * own best set, and literal runs are read at every level. Optional atoms
 * (`?`, `*`, `{0,n}`) contribute nothing; classes, `.`, `\d`-style escapes,
 * anchors and backreferences break a run; a positive lookaround's body is
 * required text, a negative one is ignored. Everything is lowercased, which is
 * sound for case-sensitive patterns too (a superset of candidates).
 */
export function extractRegexRequiredSets(pattern: string): string[][] {
  const src = pattern.replace(/^\(\?[a-z]+\)/i, ""); // strip leading inline flags
  const best = requiredSetOf(src, 0);
  return best ? [best] : [];
}

const MAX_REGEX_DEPTH = 16;
const MAX_REPEAT_EXPAND = 16;

function memberOk(m: string): boolean { return m.length >= MIN_LITERAL_LEN; }

/** The most selective of several sound sets (every member long enough), or null. */
function bestOf(sets: string[][]): string[] | null {
  let best: string[] | null = null, bestScore = -Infinity;
  for (const raw of sets) {
    const set = Array.from(new Set(raw.map((m) => m.trim().toLowerCase()))).filter((m) => m.length > 0);
    if (!set.length || !set.every(memberOk)) continue;
    const score = Math.min(...set.map((m) => m.length)) - set.length;
    if (score > bestScore) { best = set; bestScore = score; }
  }
  return best;
}

/** Best sound set for a pattern fragment that may carry a top-level alternation. */
function requiredSetOf(src: string, depth: number): string[] | null {
  if (depth > MAX_REGEX_DEPTH) return null;
  const branches = splitTopLevel(src);
  if (branches.length > 1) {
    const union = new Set<string>();
    for (const b of branches) {
      const s = requiredSetOf(b, depth + 1);
      if (!s) return null; // a branch with no literal can match anything: no sound set here
      for (const m of s) union.add(m);
    }
    return union.size ? Array.from(union) : null;
  }
  return bestOf(sequenceSets(src, depth));
}

/** `{m}`, `{m,}`, `{m,n}` (with an optional lazy `?`) starting at `i`, or null. */
function repeatAt(src: string, i: number): { min: number; max: number; end: number } | null {
  const m = /^\{(\d+)(?:(,)(\d*))?\}\??/.exec(src.slice(i));
  if (!m) return null;
  const min = parseInt(m[1], 10);
  const max = m[2] === undefined ? min : (m[3] === "" ? Infinity : parseInt(m[3], 10));
  return { min, max, end: i + m[0].length };
}

/** The quantifier that follows position `i` (after a group or class): its minimum and where it ends. */
function quantifierAt(src: string, i: number): { min: number; end: number } {
  const ch = src[i];
  if (ch === "?" || ch === "*") return { min: 0, end: src[i + 1] === "?" ? i + 2 : i + 1 };
  if (ch === "+") return { min: 1, end: src[i + 1] === "?" ? i + 2 : i + 1 };
  const r = repeatAt(src, i);
  if (r) return { min: r.min, end: r.end };
  return { min: 1, end: i };
}

/** Index just past the `]` that closes the class opening at `i`. */
function skipClass(src: string, i: number): number {
  let j = i + 1;
  if (src[j] === "^") j++;
  if (src[j] === "]") j++;
  while (j < src.length && src[j] !== "]") { if (src[j] === "\\") j++; j++; }
  return j + 1;
}

/** Index of the `)` that closes the group opening at `i` (or src.length). */
function matchingClose(src: string, i: number): number {
  let j = i + 1, d = 1, cls = false;
  for (; j < src.length && d > 0; j++) {
    const cj = src[j];
    if (cj === "\\") { j++; continue; }
    if (cls) { if (cj === "]") cls = false; continue; }
    if (cj === "[") cls = true;
    else if (cj === "(") d++;
    else if (cj === ")") d--;
  }
  return j - 1;
}

/**
 * Every sound set provable from a sequence with no top-level `|`: each maximal
 * literal run at this level, and the best set of every mandatory group.
 */
function sequenceSets(src: string, depth: number): string[][] {
  const sets: string[][] = [];
  let cur = "";
  const flush = () => { const t = cur.trim(); if (t.length >= MIN_LITERAL_LEN) sets.push([t]); cur = ""; };
  const dropLast = () => { cur = cur.slice(0, -1); flush(); };
  // A literal char followed by a quantifier: `?`/`*`/`{0,n}` make it optional
  // (drop it, keep what came before), `+`/`{1,n}` keep it once but break the
  // run after it, `{m}` with m ≥ 2 repeats it.
  const applyQuantifierToLast = (i: number): number => {
    const ch = src[i];
    if (ch === "?" || ch === "*") { dropLast(); return src[i + 1] === "?" ? i + 2 : i + 1; }
    if (ch === "+") { flush(); return src[i + 1] === "?" ? i + 2 : i + 1; }
    const r = repeatAt(src, i);
    if (r) {
      if (r.min === 0) dropLast();
      else if (r.min <= MAX_REPEAT_EXPAND && cur.length) { const last = cur[cur.length - 1]; cur += last.repeat(r.min - 1); if (r.max !== r.min) flush(); }
      else flush();
      return r.end;
    }
    return i;
  };
  for (let i = 0; i < src.length; ) {
    const ch = src[i];
    if (ch === "\\") {
      const n = src[i + 1];
      if (n === undefined) { flush(); break; }
      if (/[.*+?^${}()|[\]\/\\\-@:#=,;'" ]/.test(n)) { cur += n.toLowerCase(); i = applyQuantifierToLast(i + 2); }
      else { flush(); i = applyQuantifierToLast(i + 2); if (i === i) { /* escape classes carry their own quantifier */ } }
      continue;
    }
    if (ch === "[") { flush(); const after = skipClass(src, i); i = quantifierAt(src, after).end; continue; }
    if (ch === "(") {
      flush();
      const close = matchingClose(src, i);
      const q = quantifierAt(src, close + 1);
      let body: string | null = src.slice(i + 1, close);
      if (body.startsWith("?:")) body = body.slice(2);
      else if (/^\?<[^=!]/.test(body)) body = body.replace(/^\?<[^>]+>/, "");
      else if (body.startsWith("?=")) body = body.slice(2);
      else if (body.startsWith("?<=")) body = body.slice(3);
      else if (body.startsWith("?!") || body.startsWith("?<!")) body = null;
      else if (body.startsWith("?")) body = null; // any other inline construct: contribute nothing
      if (body !== null && q.min >= 1) { const s = requiredSetOf(body, depth + 1); if (s) sets.push(s); }
      i = q.end > close + 1 ? q.end : close + 1;
      continue;
    }
    if (ch === ".") { flush(); i = quantifierAt(src, i + 1).end; continue; }
    if (ch === "?" || ch === "*" || ch === "+" || ch === "{") {
      const next = applyQuantifierToLast(i);
      if (next === i) { flush(); i++; } else i = next; // a bare `{` that is not a quantifier breaks the run
      continue;
    }
    if (ch === "^" || ch === "$" || ch === ")" || ch === "|") { flush(); i++; continue; }
    cur += ch.toLowerCase();
    i++;
  }
  flush();
  return sets;
}
