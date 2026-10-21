/**
 * Source-aware field discovery — workstream 2 of the v85 field-coverage
 * assessment.
 *
 * Parsers and the normalizer preserve every attribute they extract in
 * normalized_payload (residual vendor pairs under normalizedPayload.labels),
 * and ExQL can already query any of it via np.<path>. What was missing is
 * DISCOVERABILITY: an analyst had to know the hidden JSON path. This module
 * closes that gap by sampling a tenant's recent logs, walking the normalized
 * payloads for scalar leaf paths, and registering paths the catalog doesn't
 * cover as tenant-local `discovered` Data Fields — with inferred type, sample
 * values, and source provenance.
 *
 * Deliberately NOT on the ingest hot path: discovery runs on demand from the
 * Data Fields page (POST /api/siem/data-fields/discover), reading a bounded
 * sample. Governance per the assessment's workstream 4: a per-tenant cap on
 * discovered rows, path-shape checks so every registered field is actually
 * np.-queryable, and value-length limits so payload blobs never become
 * "sample values".
 */
import { db } from "./db";
import { securityLogs, dataFields, type DataFieldCategory, type DataFieldDataType } from "@shared/schema";
import { and, eq, desc, isNotNull, or, isNull, count, like } from "drizzle-orm";
import { BUILT_IN_DATA_FIELDS } from "./dataFieldCatalog";
import { resolveExNormField } from "@shared/exnorm";
import { createChildLogger } from "./logger";

const log = createChildLogger("field-discovery");

/** Same shape ExQL accepts for np.<path>, applied per segment. */
const PATH_SEGMENT_RE = /^[a-zA-Z_][a-zA-Z0-9_-]{0,100}$/;
const MAX_DEPTH = 5;
const MAX_PATHS_PER_LOG = 200;
const MAX_SAMPLE_VALUE_LEN = 120;

/** Per-tenant ceiling on `discovered` rows — a noisy source cannot grow the catalog without bound. */
export const DISCOVERED_FIELD_CAP = 500;

/**
 * Walk a normalized payload and collect scalar leaf paths with sample values.
 * Arrays contribute their first element (a path is about shape, not cardinality);
 * depth is capped; keys that would not survive as an ExQL np.<path> segment are
 * skipped along with their subtree.
 */
export function extractFieldPaths(
  np: unknown,
  into: Map<string, unknown[]> = new Map(),
  prefix = "",
  depth = 0,
): Map<string, unknown[]> {
  if (np === null || np === undefined || depth > MAX_DEPTH || into.size >= MAX_PATHS_PER_LOG) return into;
  if (typeof np !== "object") {
    if (prefix) {
      const arr = into.get(prefix) ?? [];
      if (arr.length < 5) {
        const v = typeof np === "string" && np.length > MAX_SAMPLE_VALUE_LEN
          ? np.slice(0, MAX_SAMPLE_VALUE_LEN) + "…"
          : np;
        arr.push(v);
      }
      into.set(prefix, arr);
    }
    return into;
  }
  if (Array.isArray(np)) {
    // Shape from the first element; scalar arrays record the path itself.
    if (np.length > 0) extractFieldPaths(np[0], into, prefix, depth + 1);
    return into;
  }
  for (const [k, v] of Object.entries(np as Record<string, unknown>)) {
    if (!PATH_SEGMENT_RE.test(k)) continue;
    extractFieldPaths(v, into, prefix ? `${prefix}.${k}` : k, depth + 1);
  }
  return into;
}

const IPV4_RE = /^(\d{1,3}\.){3}\d{1,3}$/;
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/;

/** Infer the catalog data type from observed sample values. */
export function inferDataType(values: unknown[]): DataFieldDataType {
  const defined = values.filter((v) => v !== null && v !== undefined);
  if (defined.length === 0) return "string";
  if (defined.every((v) => typeof v === "boolean")) return "boolean";
  if (defined.every((v) => typeof v === "number")) {
    return defined.every((v) => Number.isInteger(v as number)) ? "integer" : "float";
  }
  if (defined.every((v) => typeof v === "string")) {
    const strs = defined as string[];
    if (strs.every((s) => IPV4_RE.test(s))) return "ip";
    if (strs.every((s) => ISO_DATE_RE.test(s))) return "datetime";
    if (strs.every((s) => /^-?\d+$/.test(s) && s.length <= 15)) return "integer";
  }
  return "string";
}

/** Map a discovered path's first segment onto a catalog category. */
export function categorizeFieldPath(path: string): DataFieldCategory {
  const family = path.split(".")[0].toLowerCase();
  const map: Record<string, DataFieldCategory> = {
    source: "network", destination: "network", client: "network", server: "network",
    network: "network", netflow: "network", zeek: "network", suricata: "network",
    dns: "dns", http: "http", url: "http", user_agent: "http",
    tls: "tls", x509: "tls",
    process: "process", dll: "process",
    file: "file", registry: "registry", email: "email",
    user: "user", group: "user",
    host: "host", os: "host", observer: "observer",
    cloud: "cloud", aws: "cloud", azure: "cloud", gcp: "cloud", o365: "cloud",
    google_workspace: "cloud", github: "cloud", faas: "cloud",
    container: "container", orchestrator: "orchestrator", kubernetes: "orchestrator",
    threat: "threat", vulnerability: "vulnerability",
    winlog: "system", event: "system", log: "system", agent: "system",
    auditd: "system", database: "database", gen_ai: "ai", mcp: "ai",
  };
  return map[family] ?? "custom";
}

/** Paths that must never be registered as discovered fields. */
export function buildExclusionSet(existingFieldNames: Iterable<string>): Set<string> {
  const excluded = new Set<string>();
  for (const f of BUILT_IN_DATA_FIELDS) excluded.add(f.fieldName.toLowerCase());
  for (const n of existingFieldNames) excluded.add(n.toLowerCase());
  // First-class security_logs concepts the catalog/aliases already resolve —
  // rediscovering them as JSON paths would create confusing duplicates.
  for (const n of [
    "timestamp", "source", "level", "message", "category", "severity", "hostname",
    "sourceip", "source_ip", "destinationip", "destination_ip", "port", "protocol",
    "action", "user", "username", "status", "eventtype", "event_type", "iocs",
    "detectedformat", "detected_format", "confidence", "parserused", "parser_used",
  ]) excluded.add(n);
  return excluded;
}

/**
 * Half the per-tenant cap is the most that residual vendor labels
 * (`labels.<key>`: the k=v pairs and parser fields no ECS home claimed) may
 * take, so one chatty device's residue can never crowd out a structured path
 * discovered later (Storage F8, docs/EXNORM.md).
 */
export const DISCOVERED_LABELS_CAP = Math.floor(DISCOVERED_FIELD_CAP / 2);

/**
 * The ExNorm field a discovered path is only another spelling of, or
 * undefined (Storage F7). A `labels.<key>` whose key the model folds —
 * `labels.action`, `labels.src`, `labels.duration` — is a second value of a
 * field that already exists (the harvest keeps it when the column holds a
 * different value, or none), not a new field; so is a flat top-level key the
 * model folds. A dotted ECS path is judged only by its exact canonical name,
 * which the catalog already excludes, so `dns.answers.name` is never mistaken
 * for a spelling of something else by its leaf.
 */
export function knownExNormSpelling(path: string): string | undefined {
  const leaf = path.startsWith("labels.") ? path.slice("labels.".length) : path;
  if (leaf.includes(".")) return undefined;
  return resolveExNormField(leaf)?.name;
}

export interface DiscoveryPlan {
  toRegister: string[];
  skippedExisting: number;
  /** Paths that are only another spelling of an ExNorm field, with the field they mean. */
  knownSpellings: Array<{ path: string; field: string }>;
  /** Residual labels left for a later run because labels' share of the cap is spent. */
  labelsDeferred: number;
}

/**
 * Which observed paths to register, in what order: structured paths first,
 * most-seen first; residual labels after them, within their own share of the
 * cap; a path that is only another spelling of an ExNorm field is reported,
 * never registered. Pure, so the gate can run it without a database.
 */
export function planDiscoveries(
  observed: Iterable<[string, { hits: number }]>,
  opts: { excluded: Set<string>; capRemaining: number; labelsRemaining: number },
): DiscoveryPlan {
  const isLabel = (p: string) => p.startsWith("labels.");
  const ranked = [...observed].sort((a, b) => (Number(isLabel(a[0])) - Number(isLabel(b[0]))) || (b[1].hits - a[1].hits));
  const plan: DiscoveryPlan = { toRegister: [], skippedExisting: 0, knownSpellings: [], labelsDeferred: 0 };
  let labelsTaken = 0;
  for (const [path] of ranked) {
    if (opts.excluded.has(path.toLowerCase())) { plan.skippedExisting++; continue; }
    const field = knownExNormSpelling(path);
    if (field) { plan.knownSpellings.push({ path, field }); continue; }
    if (plan.toRegister.length >= opts.capRemaining) break;
    if (isLabel(path)) {
      if (labelsTaken >= opts.labelsRemaining) { plan.labelsDeferred++; continue; }
      labelsTaken++;
    }
    plan.toRegister.push(path);
  }
  return plan;
}

export interface DiscoveryResult {
  scanned: number;
  candidates: number;
  discovered: number;
  skippedExisting: number;
  /** Paths that are only another spelling of an ExNorm field — reported, not registered. */
  knownSpellings: number;
  /** Up to five of them, as `path → field`. */
  knownSpellingExamples: string[];
  /** Residual labels left for a later run: labels' share of the cap is spent. */
  labelsDeferred: number;
  capRemaining: number;
}

/**
 * The discover endpoint's sentence. A path that is only another spelling of an
 * ExNorm field is reported, not registered (Storage F7, docs/EXNORM.md), and
 * the message says how many and names two.
 */
export function discoveryMessage(r: DiscoveryResult): string {
  const k = r.knownSpellings;
  const known = k > 0
    ? `; ${k} path${k === 1 ? " is a spelling" : "s are spellings"} of fields the model already has (${r.knownSpellingExamples.slice(0, 2).join(", ")})`
    : "";
  return (r.discovered > 0
    ? `Discovered ${r.discovered} new fields from ${r.scanned} sampled logs`
    : `No new fields found in ${r.scanned} sampled logs (${r.skippedExisting} already catalogued)`) + known;
}

/**
 * Sample the tenant's recent logs and register non-catalog normalized-payload
 * paths as `discovered` Data Fields.
 */
export async function discoverFieldsForTenant(
  tenantId: string | null,
  opts: { sampleSize?: number } = {},
): Promise<DiscoveryResult> {
  const sampleSize = Math.min(Math.max(opts.sampleSize ?? 500, 1), 2000);

  const tenantScope = tenantId
    ? eq(securityLogs.tenantId, tenantId)
    : isNull(securityLogs.tenantId);
  const rows = await db.select({
    np: securityLogs.normalizedPayload,
    source: securityLogs.source,
  })
    .from(securityLogs)
    .where(and(tenantScope, isNotNull(securityLogs.normalizedPayload)))
    .orderBy(desc(securityLogs.timestamp))
    .limit(sampleSize);

  // Aggregate observed paths with sample values and per-path source counts.
  const observed = new Map<string, { values: unknown[]; sources: Map<string, number>; hits: number }>();
  for (const row of rows) {
    const paths = extractFieldPaths(row.np);
    for (const [path, values] of paths) {
      let agg = observed.get(path);
      if (!agg) { agg = { values: [], sources: new Map(), hits: 0 }; observed.set(path, agg); }
      agg.hits++;
      for (const v of values) if (agg.values.length < 5 && !agg.values.includes(v)) agg.values.push(v);
      if (row.source) agg.sources.set(row.source, (agg.sources.get(row.source) ?? 0) + 1);
    }
  }

  // Existing field names for this tenant (its own + global) — any spelling.
  const tenantFieldScope = tenantId
    ? or(eq(dataFields.tenantId, tenantId), isNull(dataFields.tenantId))
    : isNull(dataFields.tenantId);
  const existing = await db.select({ fieldName: dataFields.fieldName })
    .from(dataFields).where(tenantFieldScope);
  const excluded = buildExclusionSet(existing.map((f: { fieldName: string }) => f.fieldName));

  const [{ n: discoveredCount }] = await db.select({ n: count() })
    .from(dataFields)
    .where(and(tenantFieldScope, eq(dataFields.detectedBy, "discovered")));
  const [{ n: labelsCount }] = await db.select({ n: count() })
    .from(dataFields)
    .where(and(tenantFieldScope, eq(dataFields.detectedBy, "discovered"), like(dataFields.fieldName, "labels.%")));
  let capRemaining = Math.max(0, DISCOVERED_FIELD_CAP - Number(discoveredCount));
  const labelsRemaining = Math.max(0, DISCOVERED_LABELS_CAP - Number(labelsCount));

  const plan = planDiscoveries(observed, { excluded, capRemaining, labelsRemaining });
  const toInsert: Array<typeof dataFields.$inferInsert> = plan.toRegister.map((path) => {
    const agg = observed.get(path)!;
    const topSource = [...agg.sources.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;
    return {
      tenantId,
      fieldName: path,
      displayName: path.split(".").pop()!.replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase()),
      description: `Discovered from ${agg.hits} of ${rows.length} sampled logs` +
        (topSource ? ` (mostly "${topSource}")` : "") +
        `. Query it in ExQL as np.${path}.`,
      category: categorizeFieldPath(path),
      dataType: inferDataType(agg.values),
      schemaStandard: "custom",
      isBuiltIn: false,
      isEnabled: true,
      detectedBy: "discovered",
      detectedFromSource: topSource,
      sampleValues: agg.values.slice(0, 3) as any,
    };
  });
  const discovered = toInsert.length;

  const CHUNK = 100;
  for (let i = 0; i < toInsert.length; i += CHUNK) {
    await db.insert(dataFields).values(toInsert.slice(i, i + CHUNK)).onConflictDoNothing();
  }
  capRemaining -= discovered;

  const knownSpellingExamples = plan.knownSpellings.slice(0, 5).map((k) => `${k.path} → ${k.field}`);
  log.info(`Field discovery for tenant ${tenantId ?? "(global)"}: scanned ${rows.length}, found ${observed.size} paths, registered ${discovered}, ${plan.skippedExisting} already known, ${plan.knownSpellings.length} spellings of model fields, ${plan.labelsDeferred} labels deferred, cap remaining ${capRemaining}`);
  return {
    scanned: rows.length, candidates: observed.size, discovered, skippedExisting: plan.skippedExisting,
    knownSpellings: plan.knownSpellings.length, knownSpellingExamples, labelsDeferred: plan.labelsDeferred, capRemaining,
  };
}
