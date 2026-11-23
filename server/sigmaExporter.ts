/**
 * Correlation rule → Sigma YAML.
 *
 * The importer (sigmaImporter.ts) has existed for a long time; nothing went the
 * other way, so a rule authored or tuned in ExSIEM could not live in a git
 * repository, be reviewed as a diff, or be handed to another SIEM. This is the
 * inverse of the importer, written against the importer's own mapping so that
 * export → import is a round trip the gate can check.
 *
 * Two audiences, one document:
 *
 *  1. The Sigma body is the PORTABLE approximation: `detection.selection` with
 *     Sigma modifiers (contains / startswith / endswith / re / all, value lists
 *     for OR, `filter_N` + `and not` for negations, `|gt` etc. for numeric
 *     comparisons), `logsource`, `level`, `tags` with attack.* technique and
 *     tactic tags, and a Sigma v2 `correlation` document when the rule counts
 *     events (threshold > 1). Any Sigma consumer can read it. What the flat-AND
 *     engine and Sigma cannot both say (reference-set membership, a custom
 *     expression) is NOT silently dropped: it is listed in `x-exsiem.unexported`
 *     and in the returned `notes`.
 *
 *  2. `x-exsiem` is the LOSSLESS native form: the engine-only settings
 *     (threshold, window, groupBy, uniqueField, customExpression, ruleType,
 *     category) and the exact conditions array, plus a hash of the detection
 *     block as exported. The importer uses the exact conditions only while that
 *     hash still matches — i.e. nobody hand-edited the Sigma body since export;
 *     an edited body wins, because the body is what the reviewer read.
 *
 * Field names: the three classic Sigma spellings are restored (User, src_ip,
 * dst_ip); every other ExSIEM field is emitted verbatim, and the importer keeps
 * a catalogued name as itself, so a rule on `action` or `event.outcome` comes
 * back on the same field.
 *
 * #StumpIndustriesLLC;)
 */
import yaml from "js-yaml";
import crypto from "node:crypto";
import { resolveExNormField } from "@shared/exnorm";

export interface ExportableRule {
  id: string;
  name: string;
  description?: string | null;
  isEnabled?: boolean | null;
  ruleType?: string | null;
  conditions?: unknown;
  ruleLogic?: any;
  timeWindowMinutes?: number | null;
  outputSeverity?: string | null;
  outputCategory?: string | null;
  alertTitle?: string | null;
  mitreTactics?: string[] | null;
  mitreTechniqueIds?: string[] | null;
  createdAt?: Date | string | null;
  updatedAt?: Date | string | null;
}

export interface SigmaExportResult {
  /** One or two YAML documents (`---`-separated): the rule, plus a Sigma v2 correlation when threshold > 1. */
  yaml: string;
  /** The parsed rule document, for callers that want structure. */
  doc: Record<string, unknown>;
  /** Sigma correlation document, when emitted. */
  correlation: Record<string, unknown> | null;
  /** Human-readable list of what the Sigma body cannot carry (also in x-exsiem.unexported). */
  notes: string[];
}

/**
 * ExSIEM condition field → Sigma key. Inverse of the importer's mapField: the
 * classic column names, then the Sigma-conventional spelling of an ExNorm
 * field the rule names (by column, short name, alias or canonical name).
 * Anything else is exported as written; the importer resolves it back
 * through ExNorm.
 */
const FIELD_TO_SIGMA: Record<string, string> = {
  user: "User",
  sourceIp: "src_ip",
  destinationIp: "dst_ip",
  port: "dst_port",
};
const CANONICAL_TO_SIGMA: Record<string, string> = {
  "process.command_line": "CommandLine",
  "process.executable": "Image",
  "process.parent.executable": "ParentImage",
  "process.parent.command_line": "ParentCommandLine",
  "winlog.event_id": "EventID",
  "winlog.logon_type": "LogonType",
  "user.target.name": "TargetUserName",
  "source.port": "SourcePort",
  "destination.port": "DestinationPort",
  "url.original": "cs-uri-stem",
  "dns.question.name": "QueryName",
  "file.path": "TargetFilename",
  "registry.key": "TargetObject",
  "registry.data.strings": "Details",
  "service.name": "ServiceName",
  "host.name": "ComputerName",
};
function sigmaKeyFor(field: string): string {
  if (FIELD_TO_SIGMA[field]) return FIELD_TO_SIGMA[field];
  const en = resolveExNormField(field);
  if (en) return CANONICAL_TO_SIGMA[en.name] ?? (en.column ? FIELD_TO_SIGMA[en.column] ?? en.column : en.short);
  return field;
}

const TACTIC_ID_TO_TAG: Record<string, string> = {
  TA0001: "attack.initial_access",
  TA0002: "attack.execution",
  TA0003: "attack.persistence",
  TA0004: "attack.privilege_escalation",
  TA0005: "attack.defense_evasion",
  TA0006: "attack.credential_access",
  TA0007: "attack.discovery",
  TA0008: "attack.lateral_movement",
  TA0009: "attack.collection",
  TA0010: "attack.exfiltration",
  TA0011: "attack.command_and_control",
  TA0040: "attack.impact",
  TA0042: "attack.resource_development",
  TA0043: "attack.reconnaissance",
};

/** Inverse of the importer's mapLogsource, by ExSIEM output category. */
function logsourceFor(category: string | null | undefined): Record<string, string> {
  switch ((category ?? "").trim()) {
    case "Execution": return { product: "windows", category: "process_creation" };
    case "Authentication": return { category: "authentication" };
    case "Windows": return { product: "windows" };
    case "Network": return { category: "network" };
    case "Web": return { category: "webserver" };
    case "Linux": return { product: "linux" };
    default: return { product: "exsiem" };
  }
}

function levelFor(severity: string | null | undefined): string {
  const s = (severity ?? "").toLowerCase();
  return s === "critical" || s === "high" || s === "medium" || s === "low" ? s : "medium";
}

/** `in` / `contains_any` values are stored as a JSON array or a comma list. Mirrors the engine's parseAnyList. */
export function parseListValue(v: unknown): string[] {
  if (Array.isArray(v)) return v.map((x) => String(x));
  const s = String(v ?? "").trim();
  if (!s) return [];
  if (s.startsWith("[")) {
    try { const arr = JSON.parse(s); if (Array.isArray(arr)) return arr.map((x) => String(x)); } catch { /* fall through */ }
  }
  return s.split(",").map((x) => x.trim()).filter(Boolean);
}

function withCaseInsensitive(pattern: string): string {
  return /^\(\?[imsx]*i[imsx]*\)/.test(pattern) ? pattern : `(?i)${pattern}`;
}

function dateOnly(v: Date | string | null | undefined): string | undefined {
  if (!v) return undefined;
  const d = v instanceof Date ? v : new Date(v);
  if (Number.isNaN(d.getTime())) return undefined;
  return d.toISOString().slice(0, 10);
}

type Cond = { field: string; operator: string; value: unknown };

function normalizeConditions(rule: ExportableRule): Cond[] {
  const raw: unknown = (Array.isArray(rule.conditions) && rule.conditions.length)
    ? rule.conditions
    : (Array.isArray(rule.ruleLogic?.conditions) ? rule.ruleLogic.conditions : []);
  const out: Cond[] = [];
  for (const c of raw as any[]) {
    if (!c || typeof c !== "object") continue;
    const field = typeof c.field === "string" && c.field ? c.field : "message";
    const operator = typeof c.operator === "string" && c.operator ? c.operator : "contains";
    out.push({ field, operator, value: c.value });
  }
  return out;
}

/**
 * Stable hash of a detection block, so the importer can tell an untouched export
 * from a hand-edited one. Keys sorted, values as written.
 */
export function detectionHash(detection: unknown): string {
  const stable = (v: unknown): string => {
    if (v === null || typeof v !== "object") return JSON.stringify(v ?? null);
    if (Array.isArray(v)) return `[${v.map(stable).join(",")}]`;
    const o = v as Record<string, unknown>;
    return `{${Object.keys(o).sort().map((k) => `${JSON.stringify(k)}:${stable(o[k])}`).join(",")}}`;
  };
  return crypto.createHash("sha256").update(stable(detection)).digest("hex");
}

/**
 * Build the Sigma document(s) for one rule.
 */
export function correlationRuleToSigma(rule: ExportableRule): SigmaExportResult {
  const rl = rule.ruleLogic && typeof rule.ruleLogic === "object" ? rule.ruleLogic : {};
  const conds = normalizeConditions(rule);
  const notes: string[] = [];
  const unexported: Array<{ field: string; operator: string; value: unknown; reason: string }> = [];

  // selection: positive conditions; filters: one per negated condition group.
  const selection: Record<string, unknown> = {};
  const filters: Array<Record<string, unknown>> = [];
  // Multiple positive conditions on the same (field, modifier) become one
  // `field|modifier|all: [..]` — YAML maps cannot repeat a key, and |all is
  // exactly the AND the flat engine applies.
  const grouped = new Map<string, { key: string; values: unknown[] }>();
  const addSel = (key: string, value: unknown) => {
    const g = grouped.get(key);
    if (g) g.values.push(value); else grouped.set(key, { key, values: [value] });
  };

  for (const c of conds) {
    const sField = sigmaKeyFor(c.field);
    const v = c.value;
    switch (c.operator) {
      case "contains": addSel(`${sField}|contains`, String(v ?? "")); break;
      case "equals": addSel(sField, v); break;
      case "starts_with": addSel(`${sField}|startswith`, String(v ?? "")); break;
      case "ends_with": addSel(`${sField}|endswith`, String(v ?? "")); break;
      case "regex": addSel(`${sField}|re`, withCaseInsensitive(String(v ?? ""))); break;
      case "in": {
        const list = parseListValue(v);
        if (list.length) grouped.set(`${sField}#in#${grouped.size}`, { key: sField, values: [list] });
        break;
      }
      case "contains_any": {
        const list = parseListValue(v);
        if (list.length) grouped.set(`${sField}#cany#${grouped.size}`, { key: `${sField}|contains`, values: [list] });
        break;
      }
      case "gt": case "gte": case "lt": case "lte":
        addSel(`${sField}|${c.operator}`, Number.isFinite(Number(v)) ? Number(v) : String(v ?? ""));
        notes.push(`${c.field} ${c.operator}: exported as the Sigma v2 |${c.operator} modifier; ExSIEM's own importer restores it from x-exsiem, other consumers need Sigma v2 support`);
        break;
      case "exists":
        // Sigma: `Field: null` means the field is absent → exists = not filter{Field: null}
        filters.push({ [sField]: null });
        notes.push(`${c.field} exists: exported as "and not filter_N { ${sField}: null }"; ExSIEM's importer restores it from x-exsiem`);
        break;
      case "not_exists":
        addSel(sField, null);
        notes.push(`${c.field} not_exists: exported as "${sField}: null"; ExSIEM's importer restores it from x-exsiem`);
        break;
      case "not_contains": filters.push({ [`${sField}|contains`]: String(v ?? "") }); break;
      case "not_equals": filters.push({ [sField]: v }); break;
      case "not_regex": filters.push({ [`${sField}|re`]: withCaseInsensitive(String(v ?? "")) }); break;
      case "not_in": { const list = parseListValue(v); if (list.length) filters.push({ [sField]: list }); break; }
      case "not_contains_any": { const list = parseListValue(v); if (list.length) filters.push({ [`${sField}|contains`]: list }); break; }
      case "in_referenceset":
      case "not_in_referenceset":
        unexported.push({ field: c.field, operator: c.operator, value: v, reason: "Sigma has no reference-set membership; the set lives in this ExSIEM tenant" });
        notes.push(`${c.field} ${c.operator} "${String(v)}": not expressible in Sigma — kept only in x-exsiem.conditions`);
        break;
      default:
        unexported.push({ field: c.field, operator: c.operator, value: v, reason: `operator "${c.operator}" has no Sigma equivalent` });
        notes.push(`${c.field} ${c.operator}: no Sigma equivalent — kept only in x-exsiem.conditions`);
    }
  }

  for (const g of grouped.values()) {
    if (g.values.length === 1) {
      selection[g.key] = g.values[0];
    } else {
      // Same field+modifier more than once → AND of all values.
      selection[`${g.key}|all`] = g.values;
    }
  }

  const detection: Record<string, unknown> = {};
  const condParts: string[] = [];
  if (Object.keys(selection).length) { detection.selection = selection; condParts.push("selection"); }
  filters.forEach((f, i) => { detection[`filter_${i + 1}`] = f; });
  if (!condParts.length && filters.length) {
    // Only negations: Sigma needs a positive selection to negate against. A
    // rule that is nothing but "not X" matches everything else — say so.
    detection.selection = { "message|contains": "" };
    condParts.push("selection");
    notes.push("rule has only negative conditions; a placeholder selection was emitted — review before use outside ExSIEM");
  }
  const condition = [condParts.join(" and "), ...filters.map((_, i) => `not filter_${i + 1}`)].join(" and ");
  detection.condition = condition;

  const customExpression = typeof rl.customExpression === "string" && rl.customExpression.trim() ? rl.customExpression : null;
  if (customExpression) notes.push("custom expression is not expressible in Sigma — kept only in x-exsiem.customExpression");

  const threshold = Number.isFinite(Number(rl.threshold)) && Number(rl.threshold) >= 1 ? Number(rl.threshold) : 1;
  const timeWindow = Number.isFinite(Number(rule.timeWindowMinutes)) ? Number(rule.timeWindowMinutes)
    : (Number.isFinite(Number(rl.timeWindow)) ? Number(rl.timeWindow) : 5);

  const techniqueTags = (rule.mitreTechniqueIds ?? [])
    .filter((t) => typeof t === "string" && /^T\d{4}(\.\d{3})?$/i.test(t))
    .map((t) => `attack.${t.toLowerCase()}`);
  const tacticTags = (rule.mitreTactics ?? [])
    .map((t) => TACTIC_ID_TO_TAG[String(t).toUpperCase()] ?? (String(t).startsWith("attack.") ? String(t) : null))
    .filter((t): t is string => !!t);
  const importedTags: string[] = Array.isArray(rl.tags) ? rl.tags.filter((t: unknown) => typeof t === "string") : [];
  const tags = Array.from(new Set([...tacticTags, ...techniqueTags, ...importedTags]));

  const doc: Record<string, unknown> = {
    title: rule.name,
    id: typeof rl.sigmaId === "string" && rl.sigmaId ? rl.sigmaId : rule.id,
    status: typeof rl.sigmaStatus === "string" && rl.sigmaStatus ? rl.sigmaStatus : "experimental",
    description: rule.description || `Exported from ExSIEM: ${rule.name}`,
    author: typeof rl.sigmaAuthor === "string" && rl.sigmaAuthor ? rl.sigmaAuthor : "ExSIEM",
    date: dateOnly(rule.createdAt) ?? dateOnly(new Date()),
    ...(dateOnly(rule.updatedAt) ? { modified: dateOnly(rule.updatedAt) } : {}),
    ...(tags.length ? { tags } : {}),
    logsource: logsourceFor(rule.outputCategory),
    detection,
    falsepositives: Array.isArray(rl.falsepositives) && rl.falsepositives.length ? rl.falsepositives : ["Unknown"],
    level: levelFor(rule.outputSeverity),
    "x-exsiem": {
      engine: "exsiem",
      ruleId: rule.id,
      exportedAt: new Date().toISOString(),
      ruleType: rule.ruleType ?? "pattern_match",
      enabled: rule.isEnabled !== false,
      threshold,
      timeWindow,
      ...(typeof rl.groupBy === "string" && rl.groupBy ? { groupBy: rl.groupBy } : {}),
      ...(typeof rl.uniqueField === "string" && rl.uniqueField ? { uniqueField: rl.uniqueField } : {}),
      ...(customExpression ? { customExpression } : {}),
      category: rule.outputCategory ?? "threat_detection",
      ...(rule.alertTitle ? { alertTitle: rule.alertTitle } : {}),
      // One of several rules a Sigma detection imported as (an OR across fields):
      // which one, so a re-import keeps every alternative rather than the first.
      ...(rl.sigmaVariant && typeof rl.sigmaVariant === "object" ? { variant: rl.sigmaVariant } : {}),
      conditions: conds,
      ...(unexported.length ? { unexported } : {}),
      detectionHash: detectionHash(detection),
    },
  };

  let correlation: Record<string, unknown> | null = null;
  if (threshold > 1) {
    const groupBy = typeof rl.groupBy === "string" && rl.groupBy ? [sigmaKeyFor(rl.groupBy)] : undefined;
    correlation = {
      title: `${rule.name} (${threshold} events in ${timeWindow}m)`,
      id: crypto.createHash("sha1").update(`${doc.id}:correlation`).digest("hex").slice(0, 8) + "-exsiem-corr",
      status: doc.status,
      correlation: {
        type: "event_count",
        rules: [doc.id],
        ...(groupBy ? { "group-by": groupBy } : {}),
        timespan: `${timeWindow}m`,
        condition: { gte: threshold },
      },
      level: doc.level,
    };
  }

  const dump = (o: unknown) => yaml.dump(o, { lineWidth: 120, noRefs: true, sortKeys: false, quotingType: '"' });
  const text = correlation ? `${dump(doc)}---\n${dump(correlation)}` : dump(doc);
  return { yaml: text, doc, correlation, notes };
}

/** Multi-document export; `---` between rules. */
export function correlationRulesToSigma(rules: ExportableRule[]): { yaml: string; count: number; notes: Record<string, string[]> } {
  const parts: string[] = [];
  const notes: Record<string, string[]> = {};
  for (const r of rules) {
    const one = correlationRuleToSigma(r);
    parts.push(one.yaml.replace(/\n+$/, "\n"));
    if (one.notes.length) notes[r.id] = one.notes;
  }
  return { yaml: parts.join("---\n"), count: rules.length, notes };
}

export function sigmaExportFilename(ruleName: string): string {
  const slug = ruleName.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 60) || "rule";
  return `${slug}.yml`;
}
