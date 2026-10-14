/**
 * Sigma Rule Importer
 *
 * Parses Sigma YAML rules (https://sigmahq.io) and converts them to
 * ExSIEM correlation rules. Supports single and multi-document YAML.
 *
 * #StumpIndustriesLLC;)
 */

import yaml from 'js-yaml';
import { db } from './db';
import { isCataloguedField } from "./dataFieldCatalog";
import { resolveExNormField } from "@shared/exnorm";
import { detectionHash } from "./sigmaExporter";
import { recordInitialVersions, type RuleVersionActor } from "./ruleVersioning";
import { correlationRules, securityLogs, RULE_CONDITION_OPERATORS } from '@shared/schema';
import { isSafeRegex, isSafeRegexShape } from './customParserEngine';
import type { InsertCorrelationRule } from '@shared/schema';
import { eq, and, sql, inArray, getTableColumns } from 'drizzle-orm';
import { createChildLogger } from './logger';

const sigmaLog = createChildLogger('sigma-importer');

// ── Types ─────────────────────────────────────────────────────────────────────

export interface SigmaLogsource {
  category?: string;
  product?: string;
  service?: string;
}

export interface SigmaRule {
  title: string;
  id?: string;
  status?: string;
  description?: string;
  author?: string;
  logsource?: SigmaLogsource;
  detection?: Record<string, unknown>;
  falsepositives?: string[];
  level?: string;
  tags?: string[];
}

export interface SigmaCondition {
  field: string;
  operator: string;
  value: string;
}

// ── YAML Parsing ───────────────────────────────────────────────────────────────

// Untrusted-YAML DoS bounds (SOC audit F-13). js-yaml 4.x carries an unpatched
// quadratic-complexity advisory in alias/merge-key handling: a small blob of
// repeated aliases makes the PARSE (before any of our own processing) block the
// single Node event loop — a content-developer-reachable DoS. js-yaml exposes no
// resource limits, so we bound the input BEFORE handing it to the parser:
//   - a byte cap (a real Sigma rule is a few KB; a large legit pack is well under
//     this), and
//   - an anchor/alias token cap (legit Sigma rules essentially never use YAML
//     anchors, so a few hundred `&a`/`*a` tokens is already anomalous and is the
//     precondition for the quadratic blow-up).
// This is the byte/alias/nesting limit the audit asked for, independent of any
// future dependency upgrade.
const MAX_SIGMA_YAML_BYTES = 5_000_000;   // 5 MB of YAML text per import call
const MAX_SIGMA_YAML_ALIASES = 1_000;     // combined &anchor + *alias tokens
const YAML_ANCHOR_ALIAS_RE = /(?:^|[\s,\[{])[&*][A-Za-z0-9][\w-]*/g;

function assertBoundedSigmaYaml(yamlText: string): void {
  if (typeof yamlText !== 'string') {
    throw new Error('Invalid Sigma YAML: expected a string');
  }
  const bytes = Buffer.byteLength(yamlText, 'utf8');
  if (bytes > MAX_SIGMA_YAML_BYTES) {
    throw new Error(`Sigma YAML too large: ${bytes} bytes exceeds the ${MAX_SIGMA_YAML_BYTES}-byte import limit`);
  }
  const aliasCount = (yamlText.match(YAML_ANCHOR_ALIAS_RE) || []).length;
  if (aliasCount > MAX_SIGMA_YAML_ALIASES) {
    throw new Error(`Sigma YAML has too many anchors/aliases (${aliasCount} > ${MAX_SIGMA_YAML_ALIASES}) — refusing to parse (alias-expansion DoS guard)`);
  }
}

/**
 * Parse a Sigma YAML string into a typed SigmaRule object.
 * Throws on invalid YAML or missing required fields.
 */
export function parseSigmaYaml(yamlText: string): SigmaRule {
  assertBoundedSigmaYaml(yamlText);
  const doc = yaml.load(yamlText) as Record<string, unknown>;
  if (!doc || typeof doc !== 'object') {
    throw new Error('Invalid Sigma YAML: document is not an object');
  }
  if (!doc.title || typeof doc.title !== 'string') {
    throw new Error('Invalid Sigma rule: missing required field "title"');
  }
  return doc as unknown as SigmaRule;
}

/**
 * Parse multiple Sigma rules from a multi-document YAML string (separated by ---).
 */
export function parseMultipleSigmaYaml(yamlText: string): SigmaRule[] {
  assertBoundedSigmaYaml(yamlText);
  const docs = yaml.loadAll(yamlText) as Record<string, unknown>[];
  return docs
    .filter((doc): doc is Record<string, unknown> => !!doc && typeof doc === 'object')
    .map((doc) => {
      if (!doc.title || typeof doc.title !== 'string') {
        throw new Error(`Invalid Sigma rule: missing required field "title" in one of the documents`);
      }
      return doc as unknown as SigmaRule;
    });
}

/**
 * Serialize a value to a stable-ish string for use as a dedup key, walking with a
 * GLOBAL node budget so shared object references can't amplify the work.
 *
 * A Sigma rule's `detection` comes from `yaml.loadAll`, which resolves YAML
 * anchors/aliases (`&a` / `*a`) as SHARED object references. Plain
 * `JSON.stringify` expands every shared reference into a full copy, so a tiny
 * "anchor bomb" (a few hundred bytes of nested aliases) explodes into an
 * exponential-size string and blocks the single Node event loop for seconds —
 * a cross-tenant DoS reachable from the content-developer role. This walk
 * decrements one shared budget per node VISIT (not per unique node), so a DAG
 * that would expand to billions of nodes is aborted after `maxNodes` visits;
 * worst-case work is O(maxNodes), and a depth cap bounds recursion. The result
 * only needs to be stable enough to dedup identical rules within one batch, not
 * a canonical hash — truncation on a pathological input is acceptable (it just
 * makes two distinct bombs share a key, which at worst skips one as a dup).
 */
function boundedKey(value: unknown, maxNodes = 20000, maxDepth = 24): string {
  let budget = maxNodes;
  const walk = (v: unknown, depth: number): string => {
    if (budget-- <= 0 || depth > maxDepth) return "…"; // budget/depth exhausted
    if (v === null || typeof v !== "object") {
      const s = JSON.stringify(v);
      return s === undefined ? "null" : s;
    }
    if (Array.isArray(v)) return "[" + v.map((x) => walk(x, depth + 1)).join(",") + "]";
    const keys = Object.keys(v as Record<string, unknown>).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + walk((v as any)[k], depth + 1)).join(",") + "}";
  };
  return walk(value, 0);
}

// ── Field Mapping ──────────────────────────────────────────────────────────────

/**
 * Map a Sigma field name to an ExSIEM field name.
 */
function mapField(sigmaField: string): string {
  // ExNorm first (shared/exnorm.ts): a Sigma field the model knows becomes the
  // field it names — `CommandLine` the command line, `Image` the executable
  // path, `DestinationPort`/`dst_port` the port column, `EventID` the event
  // id, `LogonType` the logon type. Every one of these used to fold into
  // `message`, so `DestinationPort: 4444` matched any 4444 in the text (a pid,
  // a byte count) and `Image|endswith` could not tell the image from the
  // parent (2026-10-14). A column-backed field is spelled as the column, the
  // way rules written by hand spell it; a document field by its short name.
  const en = resolveExNormField(sigmaField);
  if (en) return en.column ?? en.short;
  const fieldMap: Record<string, string> = {
    CommandLine: 'message',
    EventID: 'message',
    Image: 'message',
    ParentImage: 'message',
    OriginalFileName: 'message',
    User: 'user',
    SourceIp: 'sourceIp',
    DestinationIp: 'destinationIp',
    DestinationPort: 'message',
    src_ip: 'sourceIp',
    dst_ip: 'destinationIp',
    src_port: 'message',
    dst_port: 'message',
    url: 'message',
    uri: 'message',
    cs_uri_stem: 'message',
    cs_uri: 'message',
    c_ip: 'sourceIp',
    username: 'user',
    AccountName: 'user',
    SubjectUserName: 'user',
    TargetUserName: 'user',
    LogonType: 'message',
    ProcessName: 'message',
    FileName: 'message',
    query: 'message',
    answer: 'message',
    '*': 'message',
  };
  if (fieldMap[sigmaField]) return fieldMap[sigmaField];
  // An ExSIEM field name (the exporter emits them verbatim: `action`,
  // `event.outcome`, `source`) comes back as itself, not folded into `message`:
  // either a column of the logs table the engine reads directly, or a name the
  // ECS-aligned data-field catalogue carries. Everything else still lands on
  // `message`, which is where a flattened vendor field can be found.
  if (ENGINE_LOG_COLUMNS.has(sigmaField) || isCataloguedField(sigmaField)) return sigmaField;
  return 'message';
}

/** The logs table's own column names (camelCase, as rules spell them), read
 *  from the schema so this cannot drift from what the engine can evaluate. */
const ENGINE_LOG_COLUMNS: ReadonlySet<string> = new Set(Object.keys(getTableColumns(securityLogs)));

// ── Detection Parsing ──────────────────────────────────────────────────────────

interface ParsedCondition {
  field: string;
  operator: string;
  value: string;
}

/**
 * Parse a single Sigma field modifier expression into ExSIEM conditions.
 * e.g. "CommandLine|contains|all" with value ["powershell", "-enc"]
 */
function parseFieldModifier(
  fieldExpr: string,
  value: unknown,
  mode: 'positive' | 'negative' = 'positive',
): ParsedCondition[] {
  const parts = fieldExpr.split('|');
  const fieldName = parts[0];
  const modifiers = parts.slice(1);

  const exsiemField = mapField(fieldName);
  const values = Array.isArray(value) ? value : [value];
  const isAll = modifiers.includes('all');
  const isAny = modifiers.includes('any');
  const isContains = modifiers.includes('contains');
  const isStartsWith = modifiers.includes('startswith');
  const isEndsWith = modifiers.includes('endswith');
  const isRe = modifiers.includes('re');

  // Fail LOUD on any modifier the engine can't represent. Only these six are
  // implemented; a value-transform / comparison modifier the parser doesn't handle
  // (|cidr, |base64, |base64offset, |gt/|gte/|lt/|lte, |windash, |fieldref, …) used to
  // fall through to the default branch below and silently emit a literal `contains`
  // against the RAW value — e.g. `src_ip|cidr: '10.0.0.0/8'` compiled to
  // `sourceIp contains "10.0.0.0/8"`, which matches no real IP, so importing a standard
  // SigmaHQ network/firewall pack (which routinely uses |cidr) produced enabled rules
  // that could never fire, with no error surfaced. Throw so the per-rule catch in
  // importSigmaRules records it in errors[] (matching this file's fail-loud handling of
  // other unsupported constructs), rather than shipping a dead detection.
  // |gt / |gte / |lt / |lte (Sigma v2 numeric comparison) map straight onto the
  // engine's own gt/gte/lt/lte operators; they used to be refused here as if
  // the engine lacked them, so an exported ExSIEM rule with a score threshold
  // could not come back once its body had been edited.
  const KNOWN_MODIFIERS = new Set(['all', 'any', 'contains', 'startswith', 'endswith', 're', 'gt', 'gte', 'lt', 'lte']);
  const comparison = modifiers.find((m) => m === 'gt' || m === 'gte' || m === 'lt' || m === 'lte');
  const unsupported = modifiers.filter((m) => !KNOWN_MODIFIERS.has(m));
  if (unsupported.length > 0) {
    throw new Error(`Unsupported Sigma field modifier(s) [${unsupported.join(', ')}] on field '${fieldName}': the correlation engine cannot represent these, and silently treating the value as a substring would yield a rule that never matches. Rewrite the rule without them (or implement the modifier) before importing.`);
  }

  const conditions: ParsedCondition[] = [];

  for (const v of values) {
    const strVal = String(v);
    if (comparison) {
      const n = Number(strVal);
      if (!Number.isFinite(n)) {
        throw new Error(`Sigma |${comparison} on field '${fieldName}' needs a number, got "${strVal}"`);
      }
      conditions.push({ field: exsiemField, operator: comparison, value: String(n) });
      continue;
    }
    // Sigma `Field: null` means "the field is absent". The engine says that
    // as not_exists (and, under a negated filter, exists) — it used to be
    // refused together with the empty string, which really has no operator.
    if (v === null || v === undefined) {
      conditions.push({ field: exsiemField, operator: 'not_exists', value: '' });
      continue;
    }
    if (isRe) {
      // Validate the raw regex before storing it. Without this an unsafe pattern
      // (e.g. `(a|a)+$`) is persisted and later compiled onto the ingest hot
      // path, where rx.test(attacker-controlled log) backtracks exponentially and
      // stalls the whole pipeline. isSafeRegex is the same guard the UI rule-
      // create endpoint uses; throwing here makes the import skip this one rule
      // and report it in errors[] (the caller catches per-rule).
      if (!isSafeRegex(strVal.replace(/^\(\?[imsx]+\)/i, ""))) {
        throw new Error(`Unsafe regex in |re modifier for field '${exsiemField}' (ReDoS risk)`);
      }
      conditions.push({ field: exsiemField, operator: 'regex', value: strVal });
    } else if (isStartsWith) {
      // Only a field mapped to a DEDICATED column (user/sourceIp/destinationIp)
      // can be truly anchored — its stored value IS the field. Process/command/
      // url/file fields all flatten into `message`, which carries surrounding
      // content (args, paths), so `^`/`$` on the full message misses every event
      // that isn't EXACTLY the value. For those fall back to substring (contains)
      // — recall-favoring and correct, vs the anchored regex that matched nothing.
      // A wildcard INSIDE the value is still a Sigma wildcard (`Invoke-*Expression`);
      // escapeRegex would freeze it to a literal (a permanently-dead rule), so route
      // a glob-bearing value through the same validated translator the default branch
      // uses — anchored ^ on a dedicated column, unanchored (recall) on message.
      conditions.push(globAwareCondition(exsiemField, strVal, 'start'));
    } else if (isEndsWith) {
      // See startswith above — `X$` on the full message misses "…X <args>".
      // e.g. Image|endswith:'\powershell.exe' vs the real "powershell.exe -enc …".
      // Wildcards inside the value are honored (see startswith).
      conditions.push(globAwareCondition(exsiemField, strVal, 'end'));
    } else if (isContains) {
      // `contains` matches the value as a substring anywhere; a wildcard inside the
      // value (`foo*bar`) is still a Sigma wildcard, so a glob-bearing value must be
      // translated rather than stored as a literal substring that can never match.
      conditions.push(globAwareCondition(exsiemField, strVal, 'contains'));
    } else if (hasSigmaGlob(strVal)) {
      // Default (equality) value carrying Sigma wildcards — the single most common
      // Sigma idiom (`Image: '*\powershell.exe'` = endswith, `CommandLine: 'foo*bar'`
      // = glob). A literal `contains` here is a permanently-dead rule (the `*`/`?` are
      // never in a real log). Translate to a case-insensitive regex, validated by the
      // same isSafeRegex gate the |re path uses (fail LOUD on a ReDoS-risky pattern).
      // Anchor on a dedicated column (the glob describes the whole field value); leave
      // unanchored on `message` (which carries surrounding args/paths), mirroring the
      // recall-favoring fallback the startswith/endswith branches use for message.
      // A leading or trailing `*` is Sigma's "anything before/after": on a
      // precise field it drops the matching anchor instead of becoming `^.*`,
      // which with an inner `*` made a degree-3 pattern the ReDoS gate refuses
      // (`*Invoke-*Expression*` imported as unsafe, 2026-10-14).
      const leading = /^\*/.test(strVal), trailing = /\*$/.test(strVal);
      const frag = sigmaGlobToRegex(strVal.replace(/^\*+/, "").replace(/\*+$/, ""));
      const rx = exsiemField === 'message' ? `(?i)${frag}` : `(?i)${leading ? "" : "^"}${frag}${trailing ? "" : "$"}`;
      if (!isSafeRegex(rx.replace(/^\(\?[imsx]+\)/i, ""))) {
        throw new Error(`Unsafe glob-derived regex for field '${exsiemField}' (ReDoS risk)`);
      }
      conditions.push({ field: exsiemField, operator: 'regex', value: rx });
    } else {
      // Sigma `Field: ''` means "the field is exactly empty". Stringified it
      // became `contains ""` — an empty needle is true for EVERY event, so an
      // imported (and enabled-by-default) rule alerted on all traffic. The
      // engine has no exact-empty operator, so fail loud rather than import a
      // rule that fires on everything. (`Field: null`, "absent", is handled
      // above as not_exists.)
      if (strVal.trim() === "") {
        throw new Error(`Sigma value for field '${fieldName}' is empty: the correlation engine cannot express "exactly empty", and a substring match on '' would fire on every event. Rewrite the selection before importing.`);
      }
      if (exsiemField !== 'message' && mode !== 'negative') {
        // ON A PRECISE FIELD, Sigma `Field: value` is what Sigma says it is: exact,
        // case-insensitive equality. The substring match below was the right
        // recall-favouring choice when every field was `message`; on the field
        // itself it is wrong in both directions — `EventID: 1` contains-matched
        // 10, 11 and 4624, `DestinationPort: 44` matched 4444 (2026-10-14). A
        // number is an exact `equals`; a string is an anchored case-insensitive
        // regex (the engine's `equals` is case-sensitive, and `Image:
        // C:\windows\system32\cmd.exe` must match the path as logged). A
        // negated selection keeps the exact `equals` the branch below gives it,
        // so a value list under `not` still collapses to `not_in`.
        if (/^-?\d+(?:\.\d+)?$/.test(strVal.trim())) {
          conditions.push({ field: exsiemField, operator: 'equals', value: strVal.trim() });
        } else {
          const rx = `(?i)^${sigmaGlobToRegex(strVal)}$`;
          if (!isSafeRegex(rx.replace(/^\(\?[imsx]+\)/i, ""))) {
            throw new Error(`Unsafe literal-derived regex for field '${exsiemField}' (ReDoS risk)`);
          }
          conditions.push({ field: exsiemField, operator: 'regex', value: rx });
        }
      } else {
        // Plain literal equality on `message` → substring match (recall-favoring
        // for a field that carries the whole line).
        //
        // Inside a NEGATED selection ("selection and not filter") the direction
        // flips: a filter that is too wide SUPPRESSES alerts, so plain equality is
        // kept exact there (`equals`, negated to `not_equals`) rather than widened
        // to a substring — `not (User contains SYSTEM)` would also silence
        // SYSTEMADMIN, which the Sigma author never said.
        conditions.push({ field: exsiemField, operator: mode === 'negative' ? 'equals' : 'contains', value: strVal });
      }
    }
  }

  // Sigma semantics: a field mapped to a LIST of values is an implicit OR —
  // "field matches ANY of these values" — UNLESS the |all modifier is present
  // (which means every value must be present, i.e. AND). But the correlation
  // engine ANDs a rule's flat conditions[] (see realtimePipeline.ts compileRule),
  // so emitting one condition per value made a value-list require ALL of them in
  // a SINGLE log. e.g. `CommandLine|contains: [whoami, "net user"]` only fired
  // when both strings appeared together, so a real `whoami` execution never
  // matched and the imported rule silently missed the detections it exists for.
  // Collapse an OR value-list on the one field into a single alternation regex so
  // the flat-AND engine preserves the intended OR. |all keeps them ANDed.
  if (conditions.length > 1 && !isAll) {
    // A negated equality list is `not_in`, exactly; a regex collapse would do,
    // but `in` is what the engine has for it and what the exporter writes.
    if (mode === 'negative' && conditions.every((c) => c.operator === 'equals')) {
      return [{ field: exsiemField, operator: 'in', value: JSON.stringify(conditions.map((c) => c.value)) }];
    }
    return [orCollapseToRegex(exsiemField, conditions)];
  }
  return conditions;
}

/** Positive operator → the operator that says the opposite. Absent when the
 *  engine has no exact negation for it. */
const NEGATED_OPERATOR: Record<string, string> = {
  contains: 'not_contains',
  contains_any: 'not_contains_any',
  equals: 'not_equals',
  regex: 'not_regex',
  in: 'not_in',
  exists: 'not_exists',
  not_exists: 'exists',
  gt: 'lte',
  gte: 'lt',
  lt: 'gte',
  lte: 'gt',
};

/**
 * Combine several single-field conditions (all OR alternatives on the same
 * field) into ONE case-insensitive alternation regex condition. Each source
 * condition is either a `contains` (raw substring) or a `regex` (already
 * anchored/escaped for startswith/endswith, or a validated |re pattern), so we
 * turn each into a regex fragment and join with `|`. The engine compiles this
 * case-insensitively and strips the inline (?i) flag (realtimePipeline.safeRegex).
 */
export function orCollapseToRegex(field: string, conds: ParsedCondition[]): ParsedCondition {
  // A single field value-list can already have been folded into ONE `contains_any`
  // condition (the long-literal-list path below) before it reaches a top-level OR
  // via combineOrBranches. Such a condition's `value` is a JSON array of substrings,
  // NOT a literal — expand its members so every alternative survives the alternation.
  // Escaping the JSON text as a literal (the old default branch) made all N members
  // dead, matching only the impossible string `["a","b",…]` — a silent detection loss.
  const expand = (c: ParsedCondition): string[] =>
    c.operator === 'regex'        ? [c.value.replace(/^\(\?[imsx]+\)/i, '')] // validated pattern, drop inline flag
    : c.operator === 'contains_any' ? (JSON.parse(c.value) as string[]).map(escapeRegex)
    :                                 [escapeRegex(c.value)];                 // contains / default equality → literal
  const frags = conds.flatMap(expand);
  const value = `(?i)(?:${frags.join('|')})`;
  // The runtime correlation gate (realtimePipeline.safeRegex → isSafeRegexShape)
  // rejects any pattern over 500 chars, returning undefined → `rx?.test() ?? false`
  // → the rule NEVER fires. A long value-list (e.g. a 30-entry SigmaHQ LOLBin
  // `CommandLine|contains` list) collapses past that cap, so it would import as a
  // permanently-dead but enabled rule — a SILENT detection blackout the operator
  // can't see. Validate against the exact runtime predicate here and throw so the
  // per-rule catch in importSigmaRules records it in errors[] (visible failure)
  // instead of importing a rule that can never match. (Making such long
  // literal-alternation value-lists actually detectable — via an engine-level
  // OR/any-of operator or by splitting into chunked rules — is tracked separately.)
  if (!isSafeRegexShape(value.replace(/^\(\?[imsx]+\)/i, ''))) {
    // Too long for the regex gate. If every alternative is a LITERAL substring
    // (a plain `contains`/equality — not a startswith/endswith/|re regex frag),
    // emit an engine-level `contains_any`: an OR of substring checks with no
    // length cap (realtimePipeline.compileRule), so a 30-entry LOLBin value-list
    // is actually detectable instead of a rejected/dead rule. A mixed list that
    // includes real regex fragments still can't be folded — surface it to errors[].
    const allLiteral = conds.every((c) => c.operator !== 'regex');
    if (allLiteral) {
      // Flatten members. A branch that is ALREADY a contains_any carries a JSON
      // array of substrings in its `value`; conds.map(c => c.value) would make that
      // whole array one literal needle (`["a","b"]`) that never matches — the
      // members would be silently dead. Expand it back to its raw substrings so
      // every alternative survives (mirrors the `expand` flattening on the regex
      // path above, but keeps the substrings RAW for the ILIKE-based operator).
      const rawMembers = (c: ParsedCondition): string[] =>
        c.operator === 'contains_any' ? (JSON.parse(c.value) as string[]) : [c.value];
      return { field, operator: 'contains_any', value: JSON.stringify(conds.flatMap(rawMembers)) };
    }
    throw new Error(`OR value-list for field '${field}' collapses to a regex the correlation engine rejects (likely >500 chars) and mixes regex modifiers — split the value-list into smaller rules`);
  }
  return { field, operator: 'regex', value };
}

/**
 * Combine OR branches (from `sel_a or sel_b` or `1 of selection*`) into conditions
 * the flat-AND correlation engine evaluates correctly.
 *  - 0/1 effective conditions → return as-is.
 *  - Every alternative a single condition on the SAME field → collapse to one
 *    alternation regex (a true OR the flat-AND engine honors).
 *  - Anything the flat-AND model cannot represent (a multi-condition branch = an
 *    AND inside an OR, or alternatives spanning different fields) → throw, so the
 *    per-rule catch in importSigmaRules records it in errors[] (a VISIBLE failure)
 *    rather than silently ANDing the branches into a permanently-dead rule.
 */
function combineOrBranches(branches: ParsedCondition[][]): ParsedCondition[] {
  const nonEmpty = branches.filter((b) => b.length > 0);
  // A SINGLE branch is not an OR at all — it is that selection's plain AND. This is
  // the `1 of them` / `1 of sel` case where only ONE selection matches: `1 of them`
  // ≡ `all of them` ≡ `selection`, all of which the flat-AND engine represents. The
  // old code fell through to the `everyBranchSingle && fields.size===1` guard, which
  // a multi-condition lone branch fails, and threw — rejecting a representable rule
  // that the parallel `all of` path imports fine. Return the branch's conditions.
  if (nonEmpty.length === 1) return nonEmpty[0];
  const flat = nonEmpty.flat();
  if (flat.length <= 1) return flat;
  const everyBranchSingle = nonEmpty.every((b) => b.length === 1);
  const fields = new Set(flat.map((c) => c.field));
  if (everyBranchSingle && fields.size === 1) {
    return [orCollapseToRegex(flat[0].field, flat)];
  }
  throw new Error(
    `Sigma OR / '1 of' condition cannot be represented by the flat-AND correlation engine ` +
    `(alternatives span fields [${[...fields].join(', ')}] or include multi-field selections) — ` +
    `rule not imported. Split into separate rules or use a single-field value-list.`
  );
}

function escapeRegex(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Translate a Sigma value glob to a regex body. In Sigma, `*` (any run) and `?`
 * (any single char) are wildcards in every non-|re string value — `\*` / `\?` mean
 * a literal asterisk / question mark. Stored verbatim in a `contains` the wildcard
 * is matched LITERALLY, so `Image: '*\powershell.exe'` compiles to a rule that can
 * never fire. Convert to a regex fragment: unescaped `*` -> `.*`, `?` -> `.`, every
 * other char (and the escaped `\*` / `\?`) is a regex literal.
 */
function sigmaGlobToRegex(glob: string): string {
  let out = '';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === '\\' && i + 1 < glob.length) {
      const next = glob[i + 1];
      out += (next === '*' || next === '?') ? '\\' + next : escapeRegex(next);
      i++;
      continue;
    }
    if (ch === '*') { out += '.*'; continue; }
    if (ch === '?') { out += '.'; continue; }
    out += escapeRegex(ch);
  }
  return out;
}

/** True when a Sigma value carries an UNescaped `*` or `?` wildcard. */
function hasSigmaGlob(strVal: string): boolean {
  return /(?<!\\)[*?]/.test(strVal);
}

/**
 * Build one condition for a `|startswith` / `|endswith` / `|contains` modifier value,
 * honoring any Sigma wildcard INSIDE the value. Without this a value like
 * `CommandLine|contains: 'Invoke-*Expression'` would be stored as a literal substring
 * (`escapeRegex` freezes the `*`), which no real log contains — a permanently-dead
 * rule an attacker evades by placing any character where the `*` sits. When the value
 * carries a glob it is routed through `sigmaGlobToRegex` (the same validated path the
 * default-equality branch uses); otherwise the original literal behavior is preserved.
 * `pos` selects the anchor: startswith → `^frag`, endswith → `frag$`, contains → `frag`
 * (all on a dedicated column). A `message`-flattened field carries surrounding args, so
 * it stays recall-favoring (unanchored / substring), matching the sibling branches.
 */
function globAwareCondition(
  exsiemField: string,
  strVal: string,
  pos: 'start' | 'end' | 'contains',
): ParsedCondition {
  const isMessage = exsiemField === 'message';
  if (hasSigmaGlob(strVal)) {
    const frag = sigmaGlobToRegex(strVal);
    let rx: string;
    if (isMessage || pos === 'contains') {
      rx = `(?i)${frag}`;                     // substring match; frag carries the wildcards
    } else if (pos === 'start') {
      rx = `(?i)^${frag}`;
    } else {
      rx = `(?i)${frag}$`;
    }
    if (!isSafeRegex(rx.replace(/^\(\?[imsx]+\)/i, ""))) {
      throw new Error(`Unsafe glob-derived regex for field '${exsiemField}' (ReDoS risk)`);
    }
    return { field: exsiemField, operator: 'regex', value: rx };
  }
  // No wildcard — preserve the original literal semantics.
  if (pos === 'contains' || isMessage) {
    return { field: exsiemField, operator: 'contains', value: strVal };
  }
  return pos === 'start'
    ? { field: exsiemField, operator: 'regex', value: `(?i)^${escapeRegex(strVal)}` }
    : { field: exsiemField, operator: 'regex', value: `(?i)${escapeRegex(strVal)}$` };
}

/**
 * Parse a Sigma detection map (one selection block) into a flat list of conditions.
 */
function parseSelectionBlock(block: Record<string, unknown>, mode: 'positive' | 'negative' = 'positive'): ParsedCondition[] {
  const conditions: ParsedCondition[] = [];
  for (const [key, value] of Object.entries(block)) {
    if (key === 'keywords') {
      // Sigma keyword lists are OR semantics ("message matches ANY keyword"), but the flat
      // correlation engine ANDs a rule's conditions[] (realtimePipeline.compileRule). Pushing
      // one `contains` per keyword required ALL keywords in a SINGLE log, so a rule with
      // keywords: [mimikatz, sekurlsa] never fired on a log carrying only one. Collapse a
      // multi-keyword list into one alternation regex on `message` — the same OR-preserving
      // path parseFieldModifier uses for multi-value field lists.
      const kws = Array.isArray(value) ? value : [value];
      const kwConds: ParsedCondition[] = kws.map(kw => ({ field: 'message', operator: 'contains', value: String(kw) }));
      if (kwConds.length > 1) {
        conditions.push(orCollapseToRegex('message', kwConds));
      } else {
        conditions.push(...kwConds);
      }
      continue;
    }
    const parsed = parseFieldModifier(key, value, mode);
    conditions.push(...parsed);
  }
  return conditions;
}

/**
 * Parse Sigma detection section into ExSIEM conditions array.
 * Handles conditions like "selection", "selection1 or selection2", "not filter and selection".
 */
/**
 * `warnings` collects what conversion DROPPED — a negation the flat-AND model
 * cannot express — so the importer and the preview can say it. It used to be a
 * server log only, and the imported rule was wider than written with nothing
 * on the page to say so.
 */
function parseDetection(detection: Record<string, unknown>, warnings: string[] = []): ParsedCondition[] {
  const conditionExpr = (detection.condition as string) || 'selection';

  // The flat-AND correlation model has no boolean grouping or "N of" semantics, so a
  // PARENTHESIZED condition — "( sel1 or sel2 ) and sel3", "selection and not ( f1 or f2 )" —
  // cannot be represented. The bare or/and splitter ignored parens (selection lookups like
  // "( sel1" never matched), silently importing a partial or dead rule. Fail loud — the throw
  // is recorded in importSigmaRules' errors[] — rather than import a wrong/inert enabled rule.
  if (/[()]/.test(conditionExpr)) {
    throw new Error(`Parenthesized Sigma condition not supported by the flat-AND engine: "${conditionExpr}"`);
  }

  // Collect all named selections (exclude 'condition' key)
  const selections: Record<string, ParsedCondition[]> = {};
  const rawBlocks: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(detection)) {
    if (key === 'condition') continue;
    rawBlocks[key] = value;
    if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
      selections[key] = parseSelectionBlock(value as Record<string, unknown>);
    } else if (Array.isArray(value)) {
      // A selection whose value is a LIST OF MAPS is an OR of those maps (a
      // mainstream SigmaHQ idiom, e.g. LOLBin `Image|endswith` alternation).
      // Flattening the sub-maps into one list AND'd them (compileRule ANDs a
      // selection's conditions), so a rule like `- Image|endswith: \net.exe` /
      // `- Image|endswith: \net1.exe` required BOTH strings in one event and
      // never fired — a silent detection blackout. Route through the same OR
      // combinator the value-list / `sel_a or sel_b` paths use: same-field
      // alternatives collapse to one regex; cross-field alternatives fail loud
      // into errors[] (this file's philosophy) rather than import a wrong rule.
      // A bare string/scalar list-item is a keyword search on `message` — the
      // SigmaHQ `keywords:` idiom spelled as a top-level LIST-valued identifier
      // (`keywords: ['mimikatz', 'password dump']` / `condition: keywords`), an OR of
      // substrings. The old code `filter`ed to objects only, DROPPING every string —
      // so a pure keyword list produced zero branches and the rule threw "resolved to
      // no matchable conditions" (a representable rule rejected on import), and a
      // MIXED string+map list silently lost the string alternatives. Map strings to a
      // `message contains` condition (mirroring parseSelectionBlock's keyword path)
      // so combineOrBranches OR-collapses same-field alternatives to one regex.
      const branches = value
        .map((item): ParsedCondition[] =>
          typeof item === 'object' && item !== null
            ? parseSelectionBlock(item as Record<string, unknown>)
            : (item === null || item === undefined)
              ? []
              : [{ field: 'message', operator: 'contains', value: String(item) }])
        .filter((b) => b.length > 0);
      selections[key] = combineOrBranches(branches);
    }
  }

  // Parse the condition expression
  const resolved = resolveConditionExpression(conditionExpr, selections);

  // "selection and not filter": the flat-AND engine CAN say "not X" when X is a
  // single-field selection — one negated condition. The negation stripper
  // above used to drop every `not` outright, so a Sigma filter (the
  // mechanism by which SigmaHQ rules exclude the known-benign case) imported
  // as a wider rule than written. A filter whose block is a single-key map is
  // negated exactly (equality stays exact inside a negation — see
  // parseFieldModifier); a multi-key filter is NOT(a AND b) = (not a) OR
  // (not b), which the flat model cannot express, and is dropped with a
  // warning as before.
  // A negation needs a positive selection to negate against: "not filter" on
  // its own is a rule that fires on everything except one thing, and stays the
  // loud failure the zero-conditions check below turns it into.
  for (const negated of resolved.length > 0 ? negatedSelectionNames(conditionExpr) : []) {
    const block = rawBlocks[negated];
    if (!block || typeof block !== 'object' || Array.isArray(block)) continue;
    const parsed = parseSelectionBlock(block as Record<string, unknown>, 'negative');
    if (parsed.length !== 1) {
      sigmaLog.warn('Sigma negated selection spans several conditions; the flat-AND engine cannot negate it and it was dropped', { selection: negated, conditions: parsed.length });
      warnings.push(`negated selection "${negated}" spans ${parsed.length} conditions; the flat-AND engine cannot express NOT(a AND b), so the exclusion was dropped and the rule is WIDER than written — it will also match what the filter meant to exclude`);
      continue;
    }
    const c = parsed[0];
    const op = NEGATED_OPERATOR[c.operator];
    if (!op) {
      sigmaLog.warn('Sigma negated selection uses an operator with no exact negation; dropped', { selection: negated, operator: c.operator });
      warnings.push(`negated selection "${negated}" uses operator "${c.operator}", which has no exact negation; the exclusion was dropped and the rule is WIDER than written`);
      continue;
    }
    resolved.push({ field: c.field, operator: op, value: c.value });
  }

  // A condition that references selection blocks but resolves to ZERO flat conditions
  // compiles to () => false (realtimePipeline compileRule) — an enabled rule that can never
  // fire. This is the dominant "1 of selection_* and not 1 of filter_*" idiom the flat model
  // can't express (the negation stripper mangles it to nothing). Fail loud rather than import
  // a silent detection blackout.
  if (resolved.length === 0 && Object.keys(selections).length > 0) {
    throw new Error(`Sigma condition "${conditionExpr}" resolved to no matchable conditions (unsupported by the flat-AND engine)`);
  }
  return resolved;
}

/** The selection names a condition expression negates: `sel and not f1 and not f2` → [f1, f2].
 *  Only bare names — `not 1 of filter_*` and parenthesised forms are left to the stripper. */
export function negatedSelectionNames(expr: string): string[] {
  const out: string[] = [];
  for (const m of expr.matchAll(/\bnot\s+([A-Za-z_][\w]*)\b/gi)) {
    const name = m[1];
    if (/^(1|all|of|and|or|not)$/i.test(name)) continue;
    out.push(name);
  }
  return out;
}

function resolveConditionExpression(
  expr: string,
  selections: Record<string, ParsedCondition[]>
): ParsedCondition[] {
  const trimmed = expr.trim();

  // Handle "not filter and selection" → use the positive selections, drop the
  // negated filter. The old regex required whitespace AFTER the negated name, so
  // the extremely common trailing form "selection and not filter" stripped
  // nothing, left withoutNot === trimmed, and recursed forever → RangeError →
  // the whole rule was skipped on import. Strip leading, middle, and trailing NOT
  // clauses, and bail (never re-recurse on an unchanged string).
  if (/\bnot\b/.test(trimmed)) {
    const withoutNot = trimmed
      .replace(/\band\s+not\s+[\w*]+/gi, '')   // "... and not filter"
      .replace(/\bnot\s+[\w*]+\s+and\b/gi, '') // "not filter and ..."
      .replace(/\bnot\s+[\w*]+/gi, '')         // bare/trailing "not filter"
      .trim();
    if (withoutNot === trimmed) return []; // couldn't strip — avoid infinite recursion
    return withoutNot ? resolveConditionExpression(withoutNot, selections) : [];
  }

  // Handle OR conditions: "selection1 or selection2". The correlation engine ANDs a
  // rule's flat conditions[], so concatenating both branches' conditions (the old
  // behavior) turned the OR into an AND — e.g. `sel_a: {EventID: 4728}` OR
  // `sel_b: {EventID: 4732}` imported as "EventID contains 4728 AND EventID contains
  // 4732", which a single log can never satisfy, so the rule silently never fired.
  // Collapse into a correct OR where the flat-AND model allows it (all alternatives on
  // one field → one alternation regex), else fail loudly rather than import a dead rule.
  if (/\bor\b/.test(trimmed)) {
    const parts = trimmed.split(/\bor\b/i).map((p) => p.trim());
    const branches = parts.map((part) => resolveConditionExpression(part, selections));
    return combineOrBranches(branches);
  }

  // Handle AND conditions: "selection1 and selection2"
  if (/\band\b/.test(trimmed)) {
    const parts = trimmed.split(/\band\b/i).map((p) => p.trim());
    const combined: ParsedCondition[] = [];
    for (const part of parts) {
      combined.push(...resolveConditionExpression(part, selections));
    }
    return combined;
  }

  // Handle "1 of selection*" / "all of selection*" / "... of them" wildcards.
  // "them" (and a bare "*") means EVERY selection: the old code stripped "*" and
  // was left with the literal "them", which no selection key starts with, so it
  // produced ZERO conditions → the rule compiled to always-false and never
  // matched. Treat them/*/empty as "all selections".
  const ofMatch = /^(1|all) of (.+)$/i.exec(trimmed);
  if (ofMatch) {
    const quantifier = ofMatch[1].toLowerCase(); // "1" (OR) vs "all" (AND)
    const raw = ofMatch[2].trim().replace(/\*/g, '');
    const matchAll = raw === '' || raw.toLowerCase() === 'them';
    const matched: ParsedCondition[][] = [];
    for (const [key, conds] of Object.entries(selections)) {
      if (matchAll || key.startsWith(raw)) {
        matched.push(conds);
      }
    }
    // "all of" is a genuine AND — flatten. "1 of" is an OR across the matched
    // selections; flattening it (the old behavior) turned it into an AND and the rule
    // never fired. Combine it as a real OR (same-field → regex, else fail loudly).
    if (quantifier === 'all') return matched.flat();
    return combineOrBranches(matched);
  }

  // Single selection name
  if (selections[trimmed]) {
    return selections[trimmed];
  }

  // Fallback: return empty
  sigmaLog.warn('Could not resolve Sigma condition expression', { expr: trimmed });
  return [];
}

// ── Level / Tag Mapping ────────────────────────────────────────────────────────

function mapLevel(level?: string): 'critical' | 'high' | 'medium' | 'low' {
  const map: Record<string, 'critical' | 'high' | 'medium' | 'low'> = {
    critical: 'critical',
    high: 'high',
    medium: 'medium',
    low: 'low',
    informational: 'low',
  };
  return map[level?.toLowerCase() ?? ''] ?? 'medium';
}

function mapLogsource(logsource?: SigmaLogsource): string {
  if (!logsource) return 'threat_detection';
  const { category, product } = logsource;
  if (product === 'windows' && category === 'process_creation') return 'Execution';
  if (product === 'windows' && category === 'security') return 'Authentication';
  if (product === 'windows') return 'Windows';
  if (category === 'firewall' || product === 'firewall') return 'Network';
  if (category === 'proxy' || product === 'proxy') return 'Web';
  if (category === 'dns' || product === 'dns') return 'Network';
  if (product === 'linux') return 'Linux';
  if (category === 'network') return 'Network';
  if (category === 'web' || category === 'webserver') return 'Web';
  if (category === 'authentication' || category === 'auth') return 'Authentication';
  return 'threat_detection';
}

function extractMitreTechniques(tags?: string[]): string[] {
  if (!tags) return [];
  return tags
    .filter((tag) => /^attack\.t\d+/i.test(tag))
    .map((tag) => tag.replace(/^attack\./i, '').toUpperCase());
}

function extractMitreTactics(tags?: string[]): string[] {
  if (!tags) return [];
  const tacticMap: Record<string, string> = {
    'attack.initial_access': 'TA0001',
    'attack.execution': 'TA0002',
    'attack.persistence': 'TA0003',
    'attack.privilege_escalation': 'TA0004',
    'attack.defense_evasion': 'TA0005',
    'attack.credential_access': 'TA0006',
    'attack.discovery': 'TA0007',
    'attack.lateral_movement': 'TA0008',
    'attack.collection': 'TA0009',
    'attack.exfiltration': 'TA0010',
    'attack.command_and_control': 'TA0011',
    'attack.impact': 'TA0040',
    'attack.reconnaissance': 'TA0043',
    'attack.resource_development': 'TA0042',
  };
  const tactics: string[] = [];
  for (const tag of tags) {
    const mapped = tacticMap[tag.toLowerCase()];
    if (mapped && !tactics.includes(mapped)) {
      tactics.push(mapped);
    }
  }
  return tactics;
}

// ── Conversion ─────────────────────────────────────────────────────────────────

/**
 * Convert a parsed SigmaRule to an ExSIEM InsertCorrelationRule.
 */
/**
 * Provenance recorded on a rule imported from a remote content source, so
 * "where did this rule come from, and under what licence" stays answerable.
 * Community detections carry per-rule licences that are not all mutually
 * compatible, and content is imported at runtime into the operator's database
 * rather than vendored into this repository.
 */
export interface SigmaImportProvenance {
  sourceId: string;
  sourceName: string;
  sourceUrl: string;
  licence: string | null;
  importedAt: string;
}

export interface SigmaImportOptions {
  /**
   * Whether imported rules are live immediately.
   *
   * Defaults to FALSE. A correlation rule is executable content that creates
   * alerts, offenses and SOAR runs; a pasted pack of hundreds of community
   * rules — some wider than written once a negation is dropped (see
   * parseDetection's warnings) — used to go live at once, while the scheduled
   * Content Hub path already defaulted to review-first. The interactive route
   * passes the page's explicit "enable on import" choice; the Content Hub
   * passes its source's autoEnableRules.
   */
  isEnabled?: boolean;
  provenance?: SigmaImportProvenance;
  /** Who is importing, for the rule version history (server/ruleVersioning.ts).
   *  Defaults to the provenance source (scheduled) or "system". */
  actor?: RuleVersionActor;
}

export function convertSigmaWithWarnings(
  sigma: SigmaRule,
  tenantId: string,
  options: SigmaImportOptions = {}
): { rule: InsertCorrelationRule; warnings: string[] } {
  const detection = (sigma.detection ?? {}) as Record<string, unknown>;
  const warnings: string[] = [];

  // A document ExSIEM exported carries its lossless native form under
  // `x-exsiem` (sigmaExporter.ts). The exact conditions are used only while the
  // detection block still hashes to what was exported — a hand-edited body is
  // what the reviewer read, so the body wins then. The engine-only settings
  // (threshold, window, grouping, custom expression, type, category) have no
  // Sigma spelling and are restored regardless.
  const native = readNativeBlock((sigma as any)['x-exsiem']);
  const bodyUntouched = !!native && native.detectionHash === detectionHash(detection);
  const conditions = bodyUntouched && native!.conditions
    ? validateNativeConditions(native!.conditions)
    : parseDetection(detection, warnings);

  const severity = mapLevel(sigma.level);
  const category = native?.category ?? mapLogsource(sigma.logsource);
  const mitreTechniqueIds = extractMitreTechniques(sigma.tags);
  const mitreTactics = extractMitreTactics(sigma.tags);
  const threshold = native?.threshold ?? 1;
  const timeWindow = native?.timeWindow ?? 5;

  // Build ruleLogic to store sigma metadata
  const ruleLogic: Record<string, unknown> = {
    conditions,
    timeWindow,
    threshold,
    ...(native?.groupBy ? { groupBy: native.groupBy } : {}),
    ...(native?.uniqueField ? { uniqueField: native.uniqueField } : {}),
    ...(native?.customExpression ? { customExpression: native.customExpression } : {}),
    sigmaId: sigma.id ?? null,
    sigmaStatus: sigma.status ?? null,
    sigmaAuthor: sigma.author ?? null,
    falsepositives: sigma.falsepositives ?? [],
    tags: sigma.tags ?? [],
  };
  if (options.provenance) ruleLogic.provenance = options.provenance;

  const rule: InsertCorrelationRule = {
    tenantId,
    name: sigma.title,
    description: sigma.description ?? `Imported from SigmaHQ: ${sigma.title}`,
    isEnabled: options.isEnabled === true,
    ruleType: (native?.ruleType ?? 'pattern_match') as any,
    conditions: conditions as unknown as any[],
    ruleLogic: ruleLogic as unknown as any,
    timeWindowMinutes: timeWindow,
    outputSeverity: severity,
    outputCategory: category,
    alertTitle: native?.alertTitle ?? sigma.title,
    mitreTactics,
    mitreTechniqueIds,
    createdBy: null,
  };
  return { rule, warnings };
}

export function convertSigmaToCorrelationRule(
  sigma: SigmaRule,
  tenantId: string,
  options: SigmaImportOptions = {}
): InsertCorrelationRule {
  return convertSigmaWithWarnings(sigma, tenantId, options).rule;
}

/** The preview route's shape: the converted rule beside what conversion dropped. */
export function convertSigmaForPreview(sigma: SigmaRule, tenantId: string): { converted: InsertCorrelationRule; warnings: string[] } {
  const r = convertSigmaWithWarnings(sigma, tenantId);
  return { converted: r.rule, warnings: r.warnings };
}

/** A Sigma v2 correlation document (event_count over other rules) has no
 *  detection of its own. The flat engine carries the count in the base rule's
 *  threshold (restored from x-exsiem), so these are skipped, not errors. */
export function isCorrelationDocument(doc: unknown): boolean {
  const d = doc as any;
  return !!d && typeof d === 'object' && !!d.correlation && typeof d.correlation === 'object' && !d.detection;
}

interface NativeBlock {
  conditions?: unknown;
  threshold?: number;
  timeWindow?: number;
  groupBy?: string;
  uniqueField?: string;
  customExpression?: string;
  ruleType?: string;
  category?: string;
  alertTitle?: string;
  detectionHash?: string;
}

const RULE_TYPES = new Set(['sequence', 'threshold', 'aggregation', 'baseline_deviation', 'pattern_match']);

function readNativeBlock(x: unknown): NativeBlock | null {
  if (!x || typeof x !== 'object' || (x as any).engine !== 'exsiem') return null;
  const o = x as Record<string, unknown>;
  const num = (v: unknown, lo: number, hi: number): number | undefined => {
    const n = Number(v);
    return Number.isFinite(n) && n >= lo && n <= hi ? Math.floor(n) : undefined;
  };
  const str = (v: unknown, max: number): string | undefined =>
    typeof v === 'string' && v.trim() && v.length <= max ? v : undefined;
  return {
    conditions: Array.isArray(o.conditions) ? o.conditions : undefined,
    threshold: num(o.threshold, 1, 1_000_000),
    timeWindow: num(o.timeWindow, 1, 1_000_000),
    groupBy: str(o.groupBy, 100),
    uniqueField: str(o.uniqueField, 100),
    customExpression: str(o.customExpression, 10_000),
    ruleType: typeof o.ruleType === 'string' && RULE_TYPES.has(o.ruleType) ? o.ruleType : undefined,
    category: str(o.category, 100),
    alertTitle: str(o.alertTitle, 500),
    detectionHash: str(o.detectionHash, 64),
  };
}

/** The native conditions pass the same gates a pasted selection does: known
 *  operator, bounded field/value, and a regex the safety gate accepts. */
function validateNativeConditions(raw: unknown): ParsedCondition[] {
  const out: ParsedCondition[] = [];
  if (!Array.isArray(raw)) return out;
  if (raw.length > 200) throw new Error('x-exsiem.conditions carries more than 200 conditions');
  for (const c of raw) {
    const field = typeof c?.field === 'string' && c.field.trim() ? c.field.slice(0, 200) : null;
    const operator = typeof c?.operator === 'string' ? c.operator : 'contains';
    if (!field) throw new Error('x-exsiem.conditions: a condition has no field');
    if (!(RULE_CONDITION_OPERATORS as readonly string[]).includes(operator)) {
      throw new Error(`x-exsiem.conditions: unknown operator "${operator}"`);
    }
    const value = c?.value === undefined || c?.value === null ? '' : (typeof c.value === 'string' ? c.value : JSON.stringify(c.value));
    if (value.length > 10_000) throw new Error(`x-exsiem.conditions: value on "${field}" exceeds 10000 characters`);
    if ((operator === 'regex' || operator === 'not_regex') && !isSafeRegex(value.replace(/^\(\?[imsx]+\)/i, ''))) {
      throw new Error(`Unsafe regex in x-exsiem.conditions for field '${field}' (ReDoS risk)`);
    }
    out.push({ field, operator, value });
  }
  return out;
}

// ── Import Orchestration ───────────────────────────────────────────────────────

/**
 * Import one or more Sigma rules from a YAML string.
 * Returns counts of imported, skipped (duplicate sigmaId), and errors.
 */
export async function importSigmaRules(
  yamlText: string,
  tenantId: string,
  options: SigmaImportOptions = {}
): Promise<{ imported: number; skipped: number; errors: string[]; warnings: string[]; enabled: boolean }> {
  const result = { imported: 0, skipped: 0, errors: [] as string[], warnings: [] as string[], enabled: options.isEnabled === true };

  let sigmaRules: SigmaRule[];
  try {
    sigmaRules = parseMultipleSigmaYaml(yamlText);
  } catch (err: any) {
    result.errors.push(`YAML parse error: ${err.message}`);
    return result;
  }

  // Pre-fetch existing sigmaIds in one query to avoid N+1 duplicate checks
  const sigmaIds = sigmaRules.map(s => s.id).filter((id): id is string => typeof id === "string" && id.length > 0);
  const existingSigmaIds = new Set<string>();
  if (sigmaIds.length > 0) {
    const existing = await db
      .select({ sigmaId: sql<string>`${correlationRules.ruleLogic}->>'sigmaId'` })
      .from(correlationRules)
      .where(
        and(
          eq(correlationRules.tenantId, tenantId),
          // Drizzle's sql template doesn't serialize JS arrays as PG arrays —
          // build the array literal ourselves and cast.
          // One malformed id (a backslash, a numeric YAML id) used to break the
          // hand-built array literal and fail the whole pack; inArray binds each
          // value separately.
          inArray(sql`${correlationRules.ruleLogic}->>'sigmaId'`, sigmaIds)
        )
      );
    for (const row of existing) {
      if (row.sigmaId) existingSigmaIds.add(row.sigmaId);
    }
  }

  // Build batch of new rules to insert. Dedup within THIS batch too (not only
  // against the DB): a pack that concatenates rules can repeat a sigma id, and a
  // Sigma rule's `id` is OPTIONAL — so id-less rules were never checked at all,
  // and two documents sharing an id both inserted. Track seen keys per batch
  // (id, or title + serialized detection for id-less rules). (Cross-IMPORT dedup
  // of id-less rules would need a persisted content key; id'd rules are already
  // deduped against the DB above.)
  const toInsert: any[] = [];
  const seenKeys = new Set<string>();
  for (const sigma of sigmaRules) {
    if (isCorrelationDocument(sigma)) {
      // The count lives in the base rule's threshold (x-exsiem); nothing to import.
      result.skipped++;
      continue;
    }
    try {
      // boundedKey (not JSON.stringify): detection may be a YAML anchor/alias DAG
      // whose shared references JSON.stringify would expand exponentially, freezing
      // the event loop (cross-tenant DoS from the content-dev role).
      const key = sigma.id
        ? `id:${sigma.id}`
        : `c:${sigma.title ?? ""}|${boundedKey(sigma.detection ?? {})}`;
      if ((sigma.id && existingSigmaIds.has(sigma.id)) || seenKeys.has(key)) {
        result.skipped++;
        continue;
      }
      seenKeys.add(key);
      const converted = convertSigmaWithWarnings(sigma, tenantId, options);
      for (const w of converted.warnings) result.warnings.push(`Rule "${sigma.title}": ${w}`);
      toInsert.push(converted.rule);
    } catch (err: any) {
      result.errors.push(`Rule "${sigma.title}": ${err.message}`);
    }
  }

  if (toInsert.length > 0) {
    const BATCH_SIZE = 500;
    const inserted: Array<Record<string, unknown> & { id: string }> = [];
    for (let i = 0; i < toInsert.length; i += BATCH_SIZE) {
      const chunk = toInsert.slice(i, i + BATCH_SIZE);
      try {
        const rows = await db.insert(correlationRules).values(chunk).returning();
        result.imported += chunk.length;
        inserted.push(...(rows as any[]));
      } catch (err: any) {
        // Fall back to per-row inserts on batch failure so a single bad row doesn't kill all
        for (const row of chunk) {
          try {
            const [r] = await db.insert(correlationRules).values(row).returning();
            result.imported++;
            if (r) inserted.push(r as any);
          } catch (rowErr: any) {
            result.errors.push(`Rule "${row.name ?? 'unknown'}": ${rowErr.message}`);
          }
        }
      }
    }
    // Every imported rule opens its history at version 1, attributed to the
    // person who pasted it or the scheduled source that pulled it.
    const actor: RuleVersionActor = options.actor
      ?? (options.provenance
        ? { type: "system", id: options.provenance.sourceId, label: options.provenance.sourceName }
        : { type: "system", id: null, label: "sigma import" });
    await recordInitialVersions(tenantId, inserted, "imported", actor,
      options.provenance ? `imported from ${options.provenance.sourceName}` : "imported from Sigma YAML");
  }

  return result;
}

/**
 * List all correlation rules that were imported from Sigma (have a sigmaId in ruleLogic).
 */
export async function listSigmaImportedRules(tenantId: string): Promise<any[]> {
  const rows = await db
    .select()
    .from(correlationRules)
    .where(eq(correlationRules.tenantId, tenantId));

  return rows.filter((r: any) => {
    const logic = r.ruleLogic as Record<string, unknown> | null;
    return logic && logic.sigmaId;
  });
}
