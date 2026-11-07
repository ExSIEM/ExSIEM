/**
 * Every field the parser actually extracted, in the order an analyst reads them.
 *
 * WHY THIS EXISTS. server/logNormalizer.ts builds a full ECS document for every
 * event it ingests — process name, pid, parent and command line; file path and
 * sha256; the DNS question; HTTP method and status; the URL; winlog event_id
 * and logon_type; cloud account; host OS; source geo; the MITRE tactic and
 * technique — writes it to `security_logs.normalized_payload`, and the search
 * API ships it to the browser on every row. The client's own `LogEntry` type
 * has declared `normalizedPayload` the whole time.
 *
 * Not one field of it was ever rendered. The row card showed four: source,
 * source IP, destination IP, user. The detail dialog showed timestamp, source,
 * level, category, message and the raw line. Everything else — the work the
 * parsers exist to do — was fetched over the wire and dropped on the floor, so
 * an analyst who wanted the process that opened the connection read it out of
 * the raw line by eye, on a screen that already had it in a field.
 *
 * THREE RULES, the same ones the facet panel holds to.
 *
 * 1. AN ABSENT FIELD IS NOT A VALUE. Nothing null, undefined, empty, blank or
 *    an empty container is listed. A `table`/`fields` projection legitimately
 *    strips columns, and rendering those as blanks is how a UI states something
 *    it does not know.
 * 2. IT NEVER CLAIMS TO HAVE SHOWN EVERYTHING. The walk is bounded, and what it
 *    dropped is COUNTED and returned, so the panel can say "+12 more" instead
 *    of quietly ending the list.
 * 3. A DISAGREEMENT IS EVIDENCE, NOT A DUPLICATE. `source.ip` is deduped
 *    against the `sourceIp` column only when the two AGREE. When they differ,
 *    both are listed — which of them is right is the analyst's call, and hiding
 *    one makes the question unaskable.
 *
 * #StumpIndustriesLLC;)
 */

export interface LogField {
  /** Dotted path, stable — `process.name`, `sourceIp`. Also the pivot key. */
  key: string;
  /** What an analyst reads: "Process Name", "Source IP". */
  label: string;
  value: string;
  /** A typed column of security_logs, or a leaf of the normalized ECS tree. */
  origin: "column" | "ecs";
  /**
   * The ExQL field this value can be filtered on, when one exists. Absent means
   * the value renders but does not offer a pivot — better than a filter button
   * that produces an "unknown field" error.
   */
  exql?: string;
  /** True when `value` was cut to MAX_VALUE_CHARS. */
  truncated?: boolean;
  /**
   * The members of an array leaf (`related.ip: ["1.1.1.1", "2.2.2.2"]`), each
   * a pivot of its own. `value` is the readable join; a pivot on the join
   * (`related.ip = "1.1.1.1, 2.2.2.2"`) matched nothing, because the engine
   * compares against each member.
   */
  members?: string[];
}

export interface LogFieldSet {
  fields: LogField[];
  /** Fields the caps dropped. Rule 2: the panel must be able to say so. */
  omitted: number;
  /** Q-R03: values the depth cap and the object-array cap dropped, counted the same way. */
  omittedDeep?: number;
  omittedArrayItems?: number;
}

/** A field list longer than this is a wall, not evidence. */
export const MAX_FIELDS = 80;
/** One value's rendered length. The raw line above the table carries the full text. */
export const MAX_VALUE_CHARS = 500;
/** How deep the ECS walk goes. The deepest real path is 4 (process.parent.hash.sha256). */
const MAX_DEPTH = 6;
/** Array members listed before the count takes over. */
const MAX_ARRAY_ITEMS = 5;

/**
 * The typed columns worth listing, in reading order. `level`, `category`,
 * `source` and `timestamp` are deliberately absent: they are the row's own
 * header badges, and repeating them under it is noise, not evidence.
 */
const COLUMNS: ReadonlyArray<{ key: string; label: string; exql: string }> = [
  { key: "user", label: "User", exql: "user" },
  { key: "sourceIp", label: "Source IP", exql: "sourceIp" },
  { key: "destinationIp", label: "Destination IP", exql: "destinationIp" },
  { key: "port", label: "Port", exql: "port" },
  { key: "protocol", label: "Protocol", exql: "protocol" },
  { key: "action", label: "Action", exql: "action" },
  { key: "threatScore", label: "Threat Score", exql: "threatScore" },
  { key: "sourceAgentType", label: "Ingest Agent", exql: "sourceAgentType" },
];

/**
 * ECS leaves that restate a column. Deduped ONLY when the two agree — rule 3.
 */
const TWINS: Readonly<Record<string, string>> = {
  "source.ip": "sourceIp",
  "destination.ip": "destinationIp",
  "destination.port": "port",
  "network.protocol": "protocol",
  "event.action": "action",
  "user.name": "user",
};

/**
 * ECS families in the order an analyst reads them: who, where, what happened,
 * what it touched, whether it is known-bad, then the platform bookkeeping.
 *
 * Every name here is a first segment of a dotted field in the built-in catalog
 * (server/dataFieldCatalog.ts), which is what makes `where process.name = …`
 * route to the JSONB column. tests/log-field-table.test.ts asserts that against
 * the server's own ECS_DOTTED_FIELD_FAMILIES rather than trusting this list.
 */
const FAMILY_ORDER: ReadonlyArray<string> = [
  "user", "source", "destination", "host", "network", "client", "server",
  "event", "process", "file", "registry", "dns", "http", "url", "tls",
  "email", "database", "service",
  "threat", "vulnerability", "rule",
  "winlog", "cloud", "container", "orchestrator", "agent", "observer",
  "user_agent", "related", "log", "labels", "error", "package",
];

/** Families whose values may be offered as a pivot. Gated against the server. */
const PIVOTABLE_FAMILIES = new Set(FAMILY_ORDER);

/** A leaf worth listing: present, scalar, non-empty once trimmed. */
function scalar(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  if (typeof v === "number") return Number.isFinite(v) ? String(v) : null;
  if (typeof v === "boolean") return String(v);
  if (typeof v !== "string") return null;
  const t = v.trim();
  return t.length === 0 ? null : t;
}

/** `process.command_line` → "Process Command Line"; `sha256` keeps its case. */
export function labelFor(path: string): string {
  return path
    .split(".")
    .map((seg) =>
      seg
        .split("_")
        .map((w) =>
          /^(ip|id|url|dns|http|tls|os|mac|pid|ppid|sha1|sha256|md5|cpu|ja3|uid|gid|arn|cve|ttl|vlan|asn|ecs|utc)$/i.test(w)
            ? w.toUpperCase()
            : w.charAt(0).toUpperCase() + w.slice(1),
        )
        .join(" "),
    )
    .join(" ");
}

function cut(value: string): { value: string; truncated?: boolean } {
  return value.length <= MAX_VALUE_CHARS
    ? { value }
    : { value: value.slice(0, MAX_VALUE_CHARS) + "…", truncated: true };
}

/**
 * Depth-first walk of the ECS tree, emitting one entry per non-empty leaf.
 * Arrays of scalars collapse to one entry; arrays of objects are indexed, so
 * `dns.answers.0.data` stays addressable instead of turning into "[object]".
 */
function walk(
  node: unknown,
  path: string,
  depth: number,
  out: Array<{ path: string; value: string; truncated?: boolean; members?: string[] }>,
  dropped: { deep: number; arrayItems: number } = { deep: 0, arrayItems: 0 },
): void {
  if (node === null || node === undefined) return;
  if (depth > MAX_DEPTH) { dropped.deep++; return; }

  const s = scalar(node);
  if (s !== null) { out.push({ path, ...cut(s) }); return; }

  if (Array.isArray(node)) {
    if (node.length === 0) return;
    const scalars = node.map(scalar);
    if (scalars.every((x) => x !== null)) {
      const listed = (scalars as string[]).slice(0, MAX_ARRAY_ITEMS);
      const shown = listed.join(", ");
      const rest = scalars.length - MAX_ARRAY_ITEMS;
      // The members ride along so each can be offered as its own pivot.
      out.push({ path, ...cut(rest > 0 ? `${shown} (+${rest} more)` : shown), members: listed });
      return;
    }
    dropped.arrayItems += Math.max(0, node.length - MAX_ARRAY_ITEMS);
    node.slice(0, MAX_ARRAY_ITEMS).forEach((item, i) => walk(item, `${path}.${i}`, depth + 1, out, dropped));
    return;
  }

  if (typeof node === "object") {
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (!k) continue;
      walk(v, path ? `${path}.${k}` : k, depth + 1, out, dropped);
    }
  }
}

function familyRank(path: string): number {
  const i = FAMILY_ORDER.indexOf(path.slice(0, path.indexOf(".") === -1 ? path.length : path.indexOf(".")).toLowerCase());
  return i === -1 ? FAMILY_ORDER.length : i;
}

/**
 * The shape this reads — deliberately loose, because it is handed rows from the
 * AI search, from Log Management and from a case's linked evidence, and a
 * projection may have stripped any of it.
 */
export interface LogLike {
  /** The ECS tree server/logNormalizer.ts built for this event. */
  normalizedPayload?: Record<string, unknown> | null;
  /* The typed columns this lists. Declared by name rather than behind an index
     signature: an index signature makes every `interface LogEntry` in the
     client unassignable to this, which is every caller there is. */
  user?: string | null;
  sourceIp?: string | null;
  destinationIp?: string | null;
  port?: number | null;
  protocol?: string | null;
  action?: string | null;
  threatScore?: number | null;
  sourceAgentType?: string | null;
}

export function collectLogFields(log: LogLike | null | undefined): LogFieldSet {
  if (!log || typeof log !== "object") return { fields: [], omitted: 0 };

  const fields: LogField[] = [];
  const columnValues = new Map<string, string>();

  for (const c of COLUMNS) {
    const v = scalar((log as any)[c.key]);
    if (v === null) continue;              // rule 1: absent is not a value
    columnValues.set(c.key, v);
    fields.push({ key: c.key, label: c.label, origin: "column", exql: c.exql, ...cut(v) });
  }

  const np = log.normalizedPayload;
  const leaves: Array<{ path: string; value: string; truncated?: boolean; members?: string[] }> = [];
  const dropped = { deep: 0, arrayItems: 0 };
  if (np && typeof np === "object" && !Array.isArray(np)) walk(np, "", 0, leaves, dropped);

  leaves.sort((a, b) => familyRank(a.path) - familyRank(b.path) || a.path.localeCompare(b.path));

  for (const leaf of leaves) {
    // Rule 3: a twin is a duplicate only while the two agree.
    const twin = TWINS[leaf.path];
    if (twin && columnValues.get(twin) === leaf.value) continue;
    // Q13: a twin that DISAGREES with its column pivots on the document path
    // itself — `source.ip` resolves to the sourceIp column, which holds the
    // other value, so the pivot excluded the very event it was clicked on.
    const disagreeingTwin = !!twin && columnValues.has(twin);

    const family = leaf.path.includes(".") ? leaf.path.slice(0, leaf.path.indexOf(".")).toLowerCase() : leaf.path.toLowerCase();
    fields.push({
      key: leaf.path,
      label: labelFor(leaf.path),
      value: leaf.value,
      origin: "ecs",
      ...(leaf.truncated ? { truncated: true } : {}),
      ...(leaf.members && leaf.members.length > 1 ? { members: leaf.members } : {}),
      ...(PIVOTABLE_FAMILIES.has(family) ? { exql: disagreeingTwin ? `np.${leaf.path}` : leaf.path } : {}),
    });
  }

  // Rule 2: what the cap dropped is counted, never silently swallowed.
  const omitted = Math.max(0, fields.length - MAX_FIELDS);
  return { fields: omitted > 0 ? fields.slice(0, MAX_FIELDS) : fields, omitted,
    ...(dropped.deep > 0 ? { omittedDeep: dropped.deep } : {}), ...(dropped.arrayItems > 0 ? { omittedArrayItems: dropped.arrayItems } : {}) };
}

/**
 * The engine's where-field grammar (`[\w.]+` in server/exqlEngine.ts's
 * parseWhereClause). A path outside it — `labels.build-id` — made the whole
 * clause vanish on the server with nothing on the page saying so; such a
 * field renders as text instead of as a button that filters nothing.
 */
const EXQL_FIELD_PATH = /^@?[\w.]+$/;

/** One member's ExQL fragment: `related.ip = "1.1.1.1"`, escaped for the parser (which unescapes \" and \\). */
export function pivotFragmentFor(field: LogField, member: string): string | null {
  if (!field.exql || !EXQL_FIELD_PATH.test(field.exql)) return null;
  return `${field.exql} = "${member.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/**
 * The ExQL fragment a click on this field produces, or null when it has no
 * pivot: no routable family, a cut value, a path the engine cannot parse, or
 * an array — whose members are each offered through pivotFragmentFor()
 * instead, because a pivot on the joined display text matched nothing.
 */
export function pivotFragment(field: LogField): string | null {
  if (field.truncated) return null;   // never filter on a cut value
  if (field.members && field.members.length > 1) return null;
  return pivotFragmentFor(field, field.value);
}

/** Exported for the gate, which checks them against the server's own catalog. */
export const ECS_FAMILIES_OFFERED_AS_PIVOTS: ReadonlyArray<string> = FAMILY_ORDER;
