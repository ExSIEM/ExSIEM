/**
 * The SOAR query_logs query contract (V69-SOAR-001).
 *
 * query_logs used to hand its whole `query` string to the log store as ONE
 * substring search. The AI playbook generator — and any human copying the
 * field/Boolean style every other search surface uses — naturally writes
 *
 *     sourceIp: 203.0.113.10 AND (message: "Failed password" OR message: "authentication failure")
 *
 * which, as a literal substring, matches nothing. In the V69 validation a
 * saved-and-enabled AI-generated brute-force playbook computed matchCount 0
 * against six stored SSH failures from the trigger IP, took the low-volume
 * branch, and opened a medium-priority ticket for a high-volume attack. The
 * generator validated the ACTION TYPE but nobody owned the query grammar.
 *
 * This module IS that contract now, shared by both sides:
 *  - the execution engine compiles the query and evaluates structured
 *    expressions in memory over a seeded candidate set;
 *  - the generator's catalog documents exactly this grammar, and generation
 *    validates each query_logs step compiles without errors.
 *
 * Grammar (case-insensitive keywords):
 *     expr   := or
 *     or     := and ( OR and )*
 *     and    := term ( AND term )*
 *     term   := '(' expr ')' | field ':' value | value
 *     value  := '"…"' | bare-token
 * Supported fields: sourceIp, destinationIp, hostname, user, message, source,
 * category, severity, level, action, protocol (snake_case accepted). A field
 * term is a case-insensitive substring test against that log column; a bare
 * value tests message/source/hostname/user/sourceIp. A query with no field
 * terms and no boolean operators is NOT structured — the engine keeps the
 * original store-side substring behavior for it, unchanged.
 *
 * #StumpIndustriesLLC;)
 */

export interface CompiledSoarLogQuery {
  /** True when the query uses field terms / boolean operators / parens. */
  structured: boolean;
  /**
   * The most selective literal, for seeding the store-side candidate search:
   * an IP-looking value, else a field-term value, else the longest quoted
   * phrase, else the longest bare token, else the raw query.
   */
  seedTerm: string;
  /**
   * One seed per top-level OR branch (capped at 5) — a single seed would
   * under-fetch candidates for `message:"a" OR message:"b"` queries, since
   * rows matching only the un-seeded branch never enter the candidate set.
   * For non-OR roots this is just [seedTerm].
   */
  seedTerms: string[];
  /** Evaluate the expression against one log row (structured queries only). */
  matches: (log: Record<string, unknown>) => boolean;
  /** Non-empty when the query is malformed (unbalanced parens, empty terms). */
  errors: string[];
}

const FIELD_ALIASES: Record<string, string> = {
  sourceip: "sourceIp", source_ip: "sourceIp", src_ip: "sourceIp", srcip: "sourceIp",
  destinationip: "destinationIp", destination_ip: "destinationIp", dst_ip: "destinationIp", dstip: "destinationIp",
  hostname: "hostname", host: "hostname",
  user: "user", username: "user",
  message: "message", msg: "message", raw: "message",
  source: "source", category: "category", severity: "severity",
  level: "level", action: "action", protocol: "protocol",
};

const BARE_FIELDS = ["message", "source", "hostname", "user", "sourceIp"];

type Node =
  | { kind: "and" | "or"; children: Node[] }
  | { kind: "field"; field: string; value: string }
  | { kind: "bare"; value: string };

interface Token { t: "lparen" | "rparen" | "and" | "or" | "field" | "value"; v: string; field?: string }

function tokenize(query: string, errors: string[]): Token[] {
  const out: Token[] = [];
  let i = 0;
  const s = query;
  while (i < s.length) {
    const c = s[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "(") { out.push({ t: "lparen", v: "(" }); i++; continue; }
    if (c === ")") { out.push({ t: "rparen", v: ")" }); i++; continue; }
    if (c === '"' || c === "'") {
      const close = s.indexOf(c, i + 1);
      const end = close === -1 ? s.length : close;
      if (close === -1) errors.push("unterminated quote");
      out.push({ t: "value", v: s.slice(i + 1, end) });
      i = end + 1;
      continue;
    }
    // bare token up to whitespace or paren
    let j = i;
    while (j < s.length && !/[\s()]/.test(s[j])) j++;
    let word = s.slice(i, j);
    i = j;
    const upper = word.toUpperCase();
    if (upper === "AND" || upper === "&&") { out.push({ t: "and", v: "AND" }); continue; }
    if (upper === "OR" || upper === "||") { out.push({ t: "or", v: "OR" }); continue; }
    // field prefix? `field:` optionally with the value attached (field:value)
    const colon = word.indexOf(":");
    if (colon > 0) {
      const fieldRaw = word.slice(0, colon).toLowerCase();
      const field = FIELD_ALIASES[fieldRaw];
      if (field) {
        const attached = word.slice(colon + 1);
        if (attached.length > 0) {
          out.push({ t: "field", v: attached, field });
        } else {
          // value follows as the next token (possibly quoted)
          // consume following whitespace then one value token
          while (i < s.length && /\s/.test(s[i])) i++;
          if (i < s.length && (s[i] === '"' || s[i] === "'")) {
            const q = s[i];
            const close = s.indexOf(q, i + 1);
            const end = close === -1 ? s.length : close;
            if (close === -1) errors.push("unterminated quote");
            out.push({ t: "field", v: s.slice(i + 1, end), field });
            i = end + 1;
          } else {
            let k = i;
            while (k < s.length && !/[\s()]/.test(s[k])) k++;
            const val = s.slice(i, k);
            i = k;
            if (val.length === 0) { errors.push(`field '${fieldRaw}:' has no value`); continue; }
            out.push({ t: "field", v: val, field });
          }
        }
        continue;
      }
      // unknown field name — treat the whole word as a bare value, but say so:
      // a generated query against a field the engine cannot read should fail
      // generation-time validation rather than silently degrade.
      errors.push(`unknown field '${word.slice(0, colon)}'`);
      out.push({ t: "value", v: word });
      continue;
    }
    out.push({ t: "value", v: word });
  }
  return out;
}

/** Recursive-descent parse; OR binds loosest, adjacency is implicit AND. */
function parse(tokens: Token[], errors: string[]): Node | null {
  let pos = 0;
  const peek = () => tokens[pos];
  const take = () => tokens[pos++];

  function parseTerm(): Node | null {
    const tok = peek();
    if (!tok) return null;
    if (tok.t === "lparen") {
      take();
      const inner = parseOr();
      if (peek()?.t === "rparen") take();
      else errors.push("unbalanced parentheses");
      return inner;
    }
    if (tok.t === "field") { take(); return { kind: "field", field: tok.field!, value: tok.v }; }
    if (tok.t === "value") { take(); return { kind: "bare", value: tok.v }; }
    // stray operator / rparen
    errors.push(`unexpected '${tok.v}'`);
    take();
    return null;
  }

  function parseAnd(): Node | null {
    const children: Node[] = [];
    for (;;) {
      const term = parseTerm();
      if (term) children.push(term);
      const next = peek();
      if (next?.t === "and") { take(); continue; }
      // implicit AND between adjacent terms (no operator)
      if (next && (next.t === "field" || next.t === "value" || next.t === "lparen")) continue;
      break;
    }
    if (children.length === 0) return null;
    return children.length === 1 ? children[0] : { kind: "and", children };
  }

  function parseOr(): Node | null {
    const children: Node[] = [];
    for (;;) {
      const clause = parseAnd();
      if (clause) children.push(clause);
      if (peek()?.t === "or") { take(); continue; }
      break;
    }
    if (children.length === 0) return null;
    return children.length === 1 ? children[0] : { kind: "or", children };
  }

  const root = parseOr();
  if (pos < tokens.length) errors.push("trailing tokens after expression");
  return root;
}

const contains = (haystack: unknown, needle: string): boolean =>
  typeof haystack === "string" && haystack.toLowerCase().includes(needle.toLowerCase());

function evalNode(node: Node, log: Record<string, unknown>): boolean {
  switch (node.kind) {
    case "and": return node.children.every((c) => evalNode(c, log));
    case "or": return node.children.some((c) => evalNode(c, log));
    case "field": {
      // camelCase column plus its snake_case twin — rows arrive both ways
      // depending on which query path produced them.
      const snake = node.field.replace(/[A-Z]/g, (m) => "_" + m.toLowerCase());
      return contains(log[node.field], node.value) || contains(log[snake], node.value);
    }
    case "bare":
      return BARE_FIELDS.some((f) => {
        const snake = f.replace(/[A-Z]/g, (m) => "_" + m.toLowerCase());
        return contains(log[f], node.value) || contains(log[snake], node.value);
      });
  }
}

function collectTerms(node: Node, out: { field?: string; value: string }[]): void {
  switch (node.kind) {
    case "and":
    case "or":
      node.children.forEach((c) => collectTerms(c, out));
      return;
    case "field":
      out.push({ field: node.field, value: node.value });
      return;
    case "bare":
      out.push({ value: node.value });
      return;
  }
}

const IP_RE = /^\d{1,3}(\.\d{1,3}){3}$|^[0-9a-f:]+:[0-9a-f:]+$/i;

export function compileSoarLogQuery(query: string): CompiledSoarLogQuery {
  const raw = String(query ?? "").trim();
  const errors: string[] = [];
  if (raw.length === 0) {
    return { structured: false, seedTerm: raw, seedTerms: [], matches: () => false, errors: ["empty query"] };
  }
  const tokens = tokenize(raw, errors);
  const structured = tokens.some((t) => t.t === "field" || t.t === "and" || t.t === "or" || t.t === "lparen");
  if (!structured) {
    // Plain term: the engine keeps its original store-side substring search.
    return { structured: false, seedTerm: raw, seedTerms: [raw], matches: () => true, errors };
  }
  const root = parse(tokens, errors);
  if (!root) {
    errors.push("no evaluable terms");
    return { structured: true, seedTerm: raw, seedTerms: [raw], matches: () => false, errors };
  }
  // Seed pick per node: IP literal > entity field value > longest value.
  const seedFor = (node: Node): string => {
    const terms: { field?: string; value: string }[] = [];
    collectTerms(node, terms);
    return terms.find((t) => IP_RE.test(t.value))?.value ??
      terms.find((t) => t.field && ["sourceIp", "destinationIp", "user", "hostname"].includes(t.field))?.value ??
      terms.slice().sort((a, b) => b.value.length - a.value.length)[0]?.value ??
      raw;
  };
  const seedTerms = root.kind === "or"
    ? [...new Set(root.children.slice(0, 5).map(seedFor))]
    : [seedFor(root)];
  return {
    structured: true,
    seedTerm: seedTerms[0],
    seedTerms,
    matches: (log) => evalNode(root, log),
    errors,
  };
}
