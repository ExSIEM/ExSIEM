/**
 * AI-assisted ExQL generation with active learning.
 *
 * When an analyst's search input is natural language (not valid ExQL), the
 * ai-search route falls back to generateExQL(): it grounds an LLM in the ExQL
 * grammar (EXQL_SYNTAX_HELP) plus the most relevant queries this org has run
 * before, generates an ExQL query, VALIDATES it with validateExQL() and
 * self-corrects once if needed, and only returns a query the engine fully
 * understands. Successful generations are persisted so future prompts get
 * better few-shot examples — the system learns the org's query patterns.
 *
 * #StumpIndustriesLLC;)
 */
import { aiModelProvider } from "./aiModelProvider";
import { validateExQL, parseTimeRange, EXQL_SYNTAX_HELP } from "./exqlEngine";
import { EXNORM_FIELDS } from "@shared/exnorm";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { questionFacts, factProblems, type QuestionFacts } from "./nlFacts";
import { closestVerifiedExamples } from "./nlVerifiedExamples";
import type { NlTranslateFilters } from "./nlHeuristicTranslator";

const log = createChildLogger("exql-gen");

// Cap the learned store per tenant. The ON CONFLICT (tenant_id, exql) index
// already dedups, so growth is bounded by the number of *distinct* queries a
// tenant runs — but over a long-lived tenant that can still accumulate. After
// inserting a brand-new pair we prune back to the most valuable N (by use count,
// then recency), so the few-shot retrieval stays relevant and the table stays
// small. Updates (repeat uses) don't grow the table and skip the prune.
function _perTenantCap(): number {
  const n = parseInt(process.env.EXSIEM_LEARNED_QUERIES_CAP ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : 200;
}

let _tableReady = false;
export async function ensureExqlLearningTable(): Promise<void> {
  if (_tableReady) return;
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS exql_learned_queries (
        id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        tenant_id     VARCHAR NOT NULL,
        natural_query TEXT NOT NULL,
        exql          TEXT NOT NULL,
        keywords      TEXT[] NOT NULL DEFAULT '{}',
        row_count     INTEGER NOT NULL DEFAULT 0,
        uses          INTEGER NOT NULL DEFAULT 1,
        created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        last_used_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_exql_learned_tenant ON exql_learned_queries(tenant_id)`);
    await db.execute(sql`CREATE UNIQUE INDEX IF NOT EXISTS idx_exql_learned_uniq ON exql_learned_queries(tenant_id, exql)`);
    _tableReady = true;
  } catch (e: any) {
    log.warn(`ensureExqlLearningTable failed: ${e?.message ?? String(e)}`);
  }
}

function _keywords(s: string): string[] {
  const stop = new Set(["the", "and", "for", "with", "from", "show", "give", "list", "find", "all", "last", "what", "which", "that", "this"]);
  return Array.from(new Set((s.toLowerCase().match(/[a-z0-9_]{3,}/g) ?? []).filter(w => !stop.has(w)))).slice(0, 25);
}

// Drizzle's sql template doesn't bind a JS array as a PG array — build the text[]
// literal ourselves and bind it as a scalar string cast to text[].
function _pgTextArray(xs: string[]): string {
  return "{" + xs.map(x => '"' + x.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"').join(",") + "}";
}

interface Learned { natural_query: string; exql: string }

async function _retrieveLearned(nl: string, tenantId: string, limit = 5): Promise<Learned[]> {
  await ensureExqlLearningTable();
  const kw = _keywords(nl);
  if (!kw.length) return [];
  try {
    const res: any = await db.execute(sql`
      SELECT natural_query, exql,
             (SELECT count(*) FROM unnest(keywords) k WHERE k = ANY(${_pgTextArray(kw)}::text[])) AS overlap
      FROM exql_learned_queries WHERE tenant_id = ${tenantId}
      ORDER BY overlap DESC, uses DESC, last_used_at DESC LIMIT ${limit}`);
    return (res.rows ?? []).filter((r: any) => Number(r.overlap) > 0)
      .map((r: any) => ({ natural_query: r.natural_query, exql: r.exql }));
  } catch (e: any) { log.warn(`retrieveLearned failed: ${e?.message ?? String(e)}`); return []; }
}

/** Persist a successful NL→ExQL pair (bumping `uses` on a repeat). */
export async function recordSuccessfulGeneration(nl: string, exql: string, rowCount: number, tenantId: string): Promise<void> {
  if (!nl || !exql || !tenantId) return;
  try {
    await ensureExqlLearningTable();
    // `xmax = 0` is true only when this row was freshly INSERTed (not an
    // ON CONFLICT UPDATE) — use it to prune only when the table actually grew.
    const res: any = await db.execute(sql`
      INSERT INTO exql_learned_queries (tenant_id, natural_query, exql, keywords, row_count)
      VALUES (${tenantId}, ${nl.slice(0, 500)}, ${exql.slice(0, 1000)}, ${_pgTextArray(_keywords(nl))}::text[], ${rowCount})
      ON CONFLICT (tenant_id, exql) DO UPDATE
        SET uses = exql_learned_queries.uses + 1, last_used_at = NOW(),
            row_count = ${rowCount}, natural_query = ${nl.slice(0, 500)}
      RETURNING (xmax = 0) AS inserted`);
    if (res.rows?.[0]?.inserted) await _pruneTenant(tenantId);
  } catch (e: any) { log.warn(`recordSuccessfulGeneration failed: ${e?.message ?? String(e)}`); }
}

// Keep only the most valuable pairs for a tenant (highest use count, then most
// recently used), up to the per-tenant cap. Returns how many were pruned.
async function _pruneTenant(tenantId: string): Promise<number> {
  try {
    const res: any = await db.execute(sql`
      DELETE FROM exql_learned_queries
      WHERE tenant_id = ${tenantId} AND id NOT IN (
        SELECT id FROM exql_learned_queries WHERE tenant_id = ${tenantId}
        ORDER BY uses DESC, last_used_at DESC LIMIT ${_perTenantCap()})`);
    return res.rowCount ?? 0;
  } catch (e: any) { log.warn(`_pruneTenant failed: ${e?.message ?? String(e)}`); return 0; }
}

export interface LearnedQuery {
  id: string;
  naturalQuery: string;
  exql: string;
  uses: number;
  rowCount: number;
  createdAt: string;
  lastUsedAt: string;
}

/** List a tenant's learned NL→ExQL pairs, most-used first (for the admin view). */
export async function listLearnedQueries(tenantId: string, limit = 200): Promise<LearnedQuery[]> {
  if (!tenantId) return [];
  await ensureExqlLearningTable();
  try {
    const res: any = await db.execute(sql`
      SELECT id, natural_query, exql, uses, row_count, created_at, last_used_at
      FROM exql_learned_queries WHERE tenant_id = ${tenantId}
      ORDER BY uses DESC, last_used_at DESC LIMIT ${Math.min(Math.max(limit, 1), 500)}`);
    return (res.rows ?? []).map((r: any) => ({
      id: r.id, naturalQuery: r.natural_query, exql: r.exql,
      uses: Number(r.uses), rowCount: Number(r.row_count),
      createdAt: r.created_at, lastUsedAt: r.last_used_at,
    }));
  } catch (e: any) { log.warn(`listLearnedQueries failed: ${e?.message ?? String(e)}`); return []; }
}

/** Delete one learned pair — tenant-scoped so a tenant can only prune its own. */
export async function deleteLearnedQuery(id: string, tenantId: string): Promise<boolean> {
  if (!id || !tenantId) return false;
  await ensureExqlLearningTable();
  try {
    const res: any = await db.execute(sql`
      DELETE FROM exql_learned_queries WHERE id = ${id} AND tenant_id = ${tenantId}`);
    return (res.rowCount ?? 0) > 0;
  } catch (e: any) { log.warn(`deleteLearnedQuery failed: ${e?.message ?? String(e)}`); return false; }
}

/** Clear all learned pairs for a tenant. Returns the number removed. */
export async function clearLearnedQueries(tenantId: string): Promise<number> {
  if (!tenantId) return 0;
  await ensureExqlLearningTable();
  try {
    const res: any = await db.execute(sql`DELETE FROM exql_learned_queries WHERE tenant_id = ${tenantId}`);
    return res.rowCount ?? 0;
  } catch (e: any) { log.warn(`clearLearnedQueries failed: ${e?.message ?? String(e)}`); return 0; }
}

// Round-robin a few-shot set that spans ALL example categories instead of the
// first N (which are all one category). Breadth is what teaches the model the
// full grammar; over-sampling one category over-fits it to a single query shape.
function _diverseExamples(all: any[], cap: number): any[] {
  const byCat = new Map<string, any[]>();
  for (const e of all) {
    if (!byCat.has(e.category)) byCat.set(e.category, []);
    byCat.get(e.category)!.push(e);
  }
  const cats = [...byCat.keys()];
  const out: any[] = [];
  for (let round = 0; out.length < cap && round < 4; round++) {
    for (const c of cats) {
      const ex = byCat.get(c)![round];
      if (ex) out.push(ex);
      if (out.length >= cap) break;
    }
  }
  return out;
}

function _buildSystemPrompt(learned: Learned[], verified: Learned[] = []): string {
  const H = EXQL_SYNTAX_HELP as any;
  // Diverse few-shot across every category (see _diverseExamples).
  const examples = _diverseExamples(H.examples as any[], 44)
    .map((e) => `# ${e.description}\n${e.query}`).join("\n");
  // Ground the model in the FULL grammar, pulled live from the syntax help so the
  // prompt stays in sync as pipes/functions/shortcuts are added to the engine.
  const ops = (H.operators ?? []).map((o: any) => o.op ?? o.operator ?? o).filter(Boolean).join(", ");
  const pipes = (H.pipes ?? []).map((p: any) => p.name).filter(Boolean).join(", ");
  const fns = (H.statsFunctions ?? []).map((s: any) => s.fn).filter(Boolean).join(", ");
  const shortcuts = (H.shortcuts ?? []).map((s: any) => s.shortcut)
    .filter((x: any) => typeof x === "string" && /^[a-z0-9_]+:\S/i.test(x)).slice(0, 60).join(", ");
  const sources = (H.sources ?? []).map((s: any) => s.source).filter(Boolean).slice(0, 38).join(", ");
  // The ExNorm model (shared/exnorm.ts): every normalized field by its short
  // name. The engine resolves these — and their canonical ECS names — in any
  // filter, where, top, rare, count by, dedup or stats. Without this line the
  // model only knew the handful of typed columns and the shortcut list, so a
  // question about a process name, a destination port, an event id or a DNS
  // query had no field to land on (2026-10-08).
  const exnormFields = EXNORM_FIELDS.map((f) => f.short).join(", ");
  // The checked examples closest to this question (server/nlVerifiedExamples.ts).
  const verifiedBlock = verified.length
    ? "\n\nVerified translations of similar questions (each checked to find the right events):\n" +
      verified.map((l) => `# ${l.natural_query}\n${l.exql}`).join("\n")
    : "";
  const learnedBlock = learned.length
    ? "\n\nLearned from this organization's past searches (prefer these patterns):\n" +
      learned.map((l) => `# ${l.natural_query}\n${l.exql}`).join("\n")
    : "";
  return `You translate a security analyst's natural-language request into ONE valid ExQL query.

ExQL is a pipe language: <source> [filters] [last <N><unit>] | <command> | <command> ...
The query STARTS with a source (or filters on the default "logs" source), an optional
time window, then zero or more pipe commands chained with "|".

Sources: ${sources}.
  (Most are virtual — they map to logs with a category/protocol filter. Use "logs" if unsure.)
Pipe commands: ${pipes}.
Operators (for where / filters): ${ops}.
Aggregation functions (used as stats <fn>(<field>) [as name] by <group>): ${fns}.
Field shortcuts (compact filters, combine with AND/OR): ${shortcuts}.
Normalized fields (ExNorm short names; the canonical ECS name such as source.ip, process.name, dns.question.name or user.name also works): ${exnormFields}.
Time windows: last 15m | last 1h | last 24h | last 7d | last 2w | last 30d | today | yesterday | this week | this month | between 2024-01-01 and 2024-02-01.

Guidance:
- Prefer a field shortcut when one fits (port:22, user:svc_*, ip:1.2.3.4, severity:critical, action:block, cve:CVE-2024-...).
- A keyword with no field in front of it matches ANYWHERE in the event — message, host, user, addresses and every payload value: "fin-db-07", "\"connection refused\"", evil.example. Use a bare (or quoted) keyword for a host name, identifier or text the analyst wants found wherever it is; several keywords must all appear. message:x looks only at the message text.
- When the question names a normalized field, filter or group on it directly: process_name=powershell.exe, dest_port=3389, event_id=4625, dns_query=evil.com, "count by user_agent".
- Aggregate with "count by <field>" for a single grouped count, or "stats <fn>(<field>) [as name] by <field>" for richer metrics; multiple functions may be comma- or space-separated.
- Rank with "top N <field>" (most frequent) or "rare N <field>" (least frequent).
- "eval new = expr" computes fields (if/case/len/lower/round/…); "timechart span=1h count [by field]" makes a time histogram; "rex \"(?P<name>pattern)\" from message" extracts fields.
- Chain refinements: filter → aggregate → sort → head. End broad hunts with "| head N".
- Conditions side by side must ALL hold. Alternatives the question lists with "or" go in one parenthesised group: (user:alice OR user:bob), (ip:10.0.0.1 OR ip:10.0.0.2), ("psexec" OR "wmic"), (level=error OR level=warn).
- A word that names a log family (ssh, rdp, vpn, dns, web, firewall, auth, blocked, failed, …) selects that family; two families are (ssh OR rdp). A group of families cannot be negated, and cannot sit beside another family.
- An exclusion ("not from", "except", "excluding", "isn't") is written NOT field:value, field!=value or NOT "text" — never as the value itself.
- alerts carry severity (low, medium, high, critical), status (new, acknowledged, investigating, escalated, resolved, closed, false_positive), title, category, assignedTo, mitreTechnique and threatScore. offenses carry severity, status (open, investigating, resolved, closed, false_positive), riskScore, title and assignedTo. Neither has a user, host or port field: search a name or host there as a quoted word.
- The question comes with a draft from ExSIEM's rule-based reader. It is usually right about the values, exclusions, lists and window the question gives; improve on it, never drop what it got right.

Rules:
- Output ONLY the ExQL query on a single line. No prose, no markdown, no backticks.
- Use only the documented sources, commands, operators, functions, and field shortcuts.
- Use the time window the question names; if it names none, use last 24h.

Examples (diverse — one per detection category):
${examples}

Examples using normalized (ExNorm) fields:
# Processes launched on one host, by user
logs hostname:srv-db-01 last 24h | count by process_name, user
# Top destination ports from one source
logs src:10.0.0.5 last 7d | top 10 dest_port
# Failed Windows logons by target account
winlog event_id=4625 last 24h | count by target_user
# DNS queries for a domain
dns dns_query=evil.com last 24h
# HTTP server errors by URL
web status_code>=500 last 1h | top 10 url
# Authentication failures by user, whatever the product
auth outcome=failure last 24h | count by user

Examples of lists, exclusions, alerts and offenses:
# SSH or RDP logins that failed
(ssh OR rdp) message:fail last 24h
# Failed logins except from two addresses
auth NOT ip:10.0.0.5 NOT ip:10.0.0.6 message:fail last 24h
# Logins by either of two accounts this week
auth (user:svc_backup OR user:svc_sql) this week
# Events naming any of three tools
("psexec" OR "wmic" OR "winrm") last 24h
# Errors or warnings on web01
(level=error OR level=warn) host:web01 last 24h
# Critical alerts that are not resolved
alerts severity=critical status!=resolved last 7d
# Open offenses with a risk score above 70
offenses status=open riskScore>70 last 30d
# Alerts mentioning jdoe
alerts "jdoe" last 24h${learnedBlock}${verifiedBlock}`;
}

function _clean(s: string): string {
  // Strip code fences, then split into candidate lines. Models sometimes wrap
  // the query in prose ("Sure! Here is your query:\n<exql>\nHope that helps!"),
  // so don't blindly take the first line — prefer the first line that actually
  // looks like ExQL, and only fall back to the first non-empty line.
  const lines = s.replace(/```[a-z]*\s*|\s*```/gi, "")
    .split("\n")
    .map((l) => l.trim().replace(/^\s*(exql|query)\s*[:=]\s*/i, "").trim())
    .filter(Boolean);
  if (!lines.length) return "";
  return lines.find((l) => looksLikeExQL(l)) ?? lines[0];
}

export interface ExqlGenResult {
  exql: string;
  origin: "ai" | "learned-cache";
  modelUsed?: string;
  corrected: boolean;
}

/**
 * Why a generation returned null. "model-unavailable": no model resolved,
 * the tenant is over budget, the provider threw, or the completion was
 * empty — the analyst's model did not answer. "model-rejected": the model
 * answered and this module refused the answer — invalid after one
 * correction, or it dropped an indicator the analyst named. The page shows
 * a different sentence for each; before this, both read "AI model
 * unavailable — configure one", to an analyst whose model had just replied.
 */
export type ExqlFallbackReason = "model-unavailable" | "model-rejected";
export interface ExqlGenDiagnostics {
  fallbackReason?: ExqlFallbackReason;
  /** What was wrong with the model's last answer, when it was rejected — shown to the analyst. */
  problems?: string[];
}

/** The question as the model sees it: the analyst's words, then the built-in reading as a draft. */
export function questionWithDraft(nl: string, facts: QuestionFacts): string {
  return `${nl}\n\nDraft from ExSIEM's rule-based reader: ${facts.draft}\n` +
    "Keep what the draft gets right — the names, addresses and other values the question gives, its exclusions, its \"or\" lists and its time window — and fix what it gets wrong or misses. If the draft already answers the question, return it unchanged.";
}

/**
 * Generate a validated ExQL query from natural language. Returns null if no AI
 * model is configured or it couldn't produce a valid query — the caller then
 * falls back to the heuristic translator — and says which in `diag`.
 *
 * `tenantId` may be null: a superadmin's cross-tenant aggregate view has no
 * tenant, and used to be refused here outright while the page's availability
 * check had just lit "Ask AI" for it. With no tenant there is no learned
 * store to read or write, and aiModelProvider resolves only PLATFORM-WIDE
 * models for the call (getFallbackClient's own rule), never a tenant's key.
 */
export async function generateExQL(nl: string, tenantId: string | null | undefined, userId?: string | null, diag?: ExqlGenDiagnostics, filters: NlTranslateFilters = {}): Promise<ExqlGenResult | null> {
  if (!nl || !nl.trim()) return null;
  const learned = tenantId ? await _retrieveLearned(nl, tenantId) : [];
  // What the question fixes, read by the built-in translator (server/nlFacts.ts).
  // The analyst's own dates replace any window downstream, so the window is not checked then.
  const facts = questionFacts(nl, filters);
  const checkWindow = !(filters.startDate || filters.endDate);
  const meaningProblems = (q: string): string[] => factProblems(q, facts, { checkWindow });

  // Exact-match cache → reuse instantly, no LLM call — unless the stored
  // query misreads the question (it was learned before these checks existed).
  const exact = learned.find((l) => l.natural_query.toLowerCase().trim() === nl.toLowerCase().trim());
  if (exact && validateExQL(exact.exql).valid && meaningProblems(exact.exql).length === 0) {
    return { exql: exact.exql, origin: "learned-cache", corrected: false };
  }

  const sys = _buildSystemPrompt(learned, closestVerifiedExamples(nl).map((e) => ({ natural_query: e.q, exql: e.exql })));
  let resp: { content: string; modelUsed: string } | null;
  try {
    resp = await aiModelProvider.chat(
      [{ role: "system", content: sys }, { role: "user", content: questionWithDraft(nl, facts) }],
      // maxTokens 600 (was 200) + reasoningEffort 'low': GPT-5/o-series models
      // count hidden reasoning tokens against the completion budget — at 200
      // they spent it all reasoning and returned finish_reason:"length" with
      // no content (measured live: 3 of 4 prompts produced nothing, starving
      // the learned cache). 600 survives low-effort reasoning; non-reasoning
      // models simply get more headroom on a short structured output.
      { tenantId: tenantId ?? undefined, userId, taskType: "log_search", temperature: 0.1, maxTokens: 600, reasoningEffort: "low" });
  } catch (e: any) {
    log.warn(`generateExQL chat failed: ${e?.message ?? String(e)}`);
    if (diag) diag.fallbackReason = "model-unavailable";
    return null;
  }
  if (!resp?.content) { if (diag) diag.fallbackReason = "model-unavailable"; return null; }

  let exql = _clean(resp.content);
  let v = validateExQL(exql);
  let problems = v.valid ? meaningProblems(exql) : [];
  let corrected = false;

  // Self-correction, once: the syntax errors, or what the query got wrong
  // about the question — a dropped name, an inverted exclusion, an "or" list
  // ANDed, the wrong window — each named, so the model can fix that and only that.
  if (exql && (!v.valid || problems.length)) {
    corrected = true;
    const why = !v.valid ? `That query was invalid: ${v.warnings.join(" ")}` : `That query does not answer the question: ${problems.join(" ")}`;
    try {
      const fix = await aiModelProvider.chat([
        { role: "system", content: sys },
        { role: "user", content: questionWithDraft(nl, facts) },
        { role: "assistant", content: exql },
        { role: "user", content: `${why} Output a corrected ExQL query using only documented commands and fields.` },
      ], { tenantId: tenantId ?? undefined, userId, taskType: "log_search", temperature: 0, maxTokens: 600, reasoningEffort: "low" });
      if (fix?.content) { exql = _clean(fix.content); v = validateExQL(exql); problems = v.valid ? meaningProblems(exql) : []; }
    } catch (e: any) { log.warn(`generateExQL self-correct failed: ${e?.message ?? String(e)}`); }
  }

  if (!exql || !v.valid) { if (diag) { diag.fallbackReason = "model-rejected"; diag.problems = ["The model's query was not valid ExQL after one correction."]; } return null; }
  if (problems.length) {
    log.warn(`generateExQL: model output misreads the question after one correction [${problems.join(" ")}] — the built-in translation runs instead`);
    if (diag) { diag.fallbackReason = "model-rejected"; diag.problems = problems; }
    return null;
  }

  // V72-AI-001 indicator preservation: a structurally valid query that DROPPED
  // or mangled an explicit high-signal indicator from the analyst's request
  // (an IP, hash, or CVE literal) is semantically wrong no matter how clean
  // its syntax — in the V72 reproduction such a query answered a live
  // brute-force fixture with a confident zero. When any explicit indicator
  // from the request is absent from the generated query, refuse the AI
  // translation: the heuristic translator (the caller's fallback) constructs
  // the documented canonical pivot (ip:/hash:/cve:) for exactly these.
  const indicators = [
    ...(nl.match(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g) ?? []),
    ...(nl.match(/\b[a-f0-9]{64}\b|\b[a-f0-9]{40}\b|\b[a-f0-9]{32}\b/gi) ?? []),
    ...(nl.match(/\bCVE-\d{4}-\d{4,7}\b/gi) ?? []),
  ];
  const exqlLower = exql.toLowerCase();
  const missing = indicators.filter((i) => !exqlLower.includes(i.toLowerCase()));
  if (missing.length > 0) {
    log.warn(`generateExQL: model output dropped explicit indicator(s) [${missing.join(", ")}] — refusing the translation in favor of the canonical heuristic pivot`);
    if (diag) { diag.fallbackReason = "model-rejected"; diag.problems = missing.map((i) => `It drops "${i}", which the question names.`); }
    return null;
  }

  return { exql, origin: "ai", modelUsed: resp.modelUsed, corrected };
}

/**
 * Cheap heuristic: does the raw input already look like ExQL (so we should run
 * it directly rather than asking the LLM to translate)? True if it has a pipe,
 * an explicit time window, a comparison/shortcut operator, or starts with a
 * known source keyword.
 */
// The query sources the ExQL grammar accepts — used both for the
// starts-with-a-source rule and as the FROM target of SQL-style SELECTs.
const EXQL_SOURCES =
  "logs?|alerts?|offenses?|iocs?|assets?|users?|agents?|rules?|playbooks?|tenants?|anomalies|profiles|firewall|ssh|dns|auth|web|proxy|endpoint|edr|cloud|vpn|database|waf|dlp|vuln|container|windows|sysmon|linux|netflow|iam|audit|api|osquery";

export function looksLikeExQL(query: string): boolean {
  const q = query.trim();
  if (!q) return false;
  // Strong, unambiguous ExQL structure — always run these directly.
  // SQL-style ExQL: SELECT <cols> FROM <known source> …. The engine parses
  // this grammar directly, but the classifier never recognized it — a bare
  // SELECT without a WHERE clause (SELECT * FROM logs LIMIT 10, SELECT
  // COUNT(*) FROM logs, GROUP BY aggregates) fell through to the
  // natural-language path, got rewritten by the heuristic translator, and
  // consumed the 10-per-5-minutes AI budget instead of the 300/min ExQL
  // budget (v2.1002 audit DEF-002). Anchored on ^SELECT AND a known FROM
  // source so prose like "select all failed logins from last week" still
  // routes to the translator.
  if (new RegExp(String.raw`^select\b[\s\S]+?\bfrom\s+(${EXQL_SOURCES})\b`, "i").test(q)) return true;
  // A query that is nothing but a quoted phrase is the analyst saying "this
  // exact string" — the engine already turns it into `message contains <phrase>`
  // verbatim. Routing it through the translator instead spent an AI call to
  // rewrite an exact identifier the operator had copied out of a log
  // (B52-EXQL-001). Quotes are the least ambiguous intent in the box; honour them.
  if (/^"[^"]{2,}"$/.test(q) || /^'[^']{2,}'$/.test(q)) return true;
  if (q.includes("|")) return true;                             // has a pipe
  if (/\bstats\s+\w+\s*\(/i.test(q)) return true;               // stats avg(field)
  if (/\b\w+\s*(=|!=|>=|<=|>|<)\s*\S/.test(q)) return true;     // field op value
  // field:value shortcut (incl. explicit source_ip/dest_ip/hash-type aliases).
  // `message`/`msg`/`log`/`logtext` and `source` all belong here: the engine has
  // always compiled them to real filters (`message contains …`, `source contains
  // …`), but leaving them out of the classifier meant a free-text pivot was read
  // as prose and handed to the translator, which rewrote the exact identifier it
  // names. Two independent findings converged on this line — B52-EXQL-001 for
  // `message:"prod-audit-edge-01"`, and a measured `message:denied` returning 0
  // against 224 matching rows — so the list is the UNION of both: dropping either
  // half re-opens the case it was added for. `source:` matters twice over:
  // performAiLogSearch injects the Source dropdown as a `source:<x>` base filter,
  // so the dropdown alone could push an otherwise-structured query onto the NL
  // path. The value may be quoted — `\S` covers the opening quote.
  if (/\b(port|net|cidr|cve|hash|md5|sha1|sha256|asn|process|hostname|user|ip|src|dst|source_ip|src_ip|dest_ip|dst_ip|destination_ip|sourceip|destinationip|severity|category|action|domain|proto|host|file|filename|cmd|url|status|method|mitre|technique|tactic|message|msg|logtext|log|source|hour|hours|day|days|tz):\S/i.test(q)) return true;
  if (/^blade:(anomalies|profiles|\w+)\b/i.test(q)) return true; // BLADE/UEBA + vendor shortcuts
  // Starts with a source — `firewall last 1h`, `dns evil.com`, `auth user:bob`.
  // Only when what follows is structured. A sentence that happens to open
  // with a source word ("firewall denies in the last 2 weeks", "linux ssh
  // failures", "dns queries to evil.com") used to run VERBATIM: the engine
  // kept the source, dropped every bare word after it in a way that depends
  // on how many there were, and — in Ask AI — the model was never consulted
  // at all, because this predicate had already said "ExQL". A remainder of
  // more than one bare word, or any article/preposition of English prose,
  // is a sentence, and falls through to the translator (2026-10-08).
  // `user jsmith` — the singular word and one name — asks for that person's
  // events, which the translator writes as `user:jsmith`. Read as ExQL it ran
  // against the user DIRECTORY (the `users` source) and a log search for a
  // name that appears in hundreds of events answered "no results".
  if (/^user\s+[^\s:=|"']+$/i.test(parseTimeRange(q).cleaned.trim())) return false;
  const sourceLead = new RegExp(String.raw`^(${EXQL_SOURCES})\b`, "i").exec(q);
  if (sourceLead && remainderIsStructured(q.slice(sourceLead[0].length))) return true;

  // Weak signals — a bare time window or agg keyword. These also appear in plain
  // natural language ("average X over the last 7d"), so only treat the query as
  // ExQL when it does NOT read as an NL request. The heuristic/LLM translator
  // maps NL intent (average/unique/most-common/per/how-many) to the right
  // sources, shortcuts, and aggregations, which running it verbatim would miss.
  // The verbs above are not the only NL tells. A verbless sentence — "any
  // errors in the last 4 hours" — sailed past this guard, matched the weak
  // `last N <unit>` signal below (the engine's time grammar accepts
  // spelled-out units), and ran VERBATIM: its prose words became keyword
  // filters no message contains, and a tenant holding thousands of matching
  // error events answered "no results" (found live, 2026-08-26). The article
  // is the tell — typed ExQL says `last 4h`, a sentence says "in THE last 4
  // hours" — and a leading prose quantifier (any/all) marks a sentence the
  // same way. Strong forms (pipe, field:value, source prefix) returned true
  // long before this point, so these markers only ever reroute the weak zone.
  const nlRequest =
    /\b(show|give|find|display|list\s+all|how\s+many|number\s+of|average|mean|median|sum\s+of|total\s+of|most\s+(common|frequent)|least\s+(common|frequent)|rarest|uncommon|unusual|unique|distinct|per\s+\w+|which|what|who|whom)\b/i.test(q) ||
    /\bthe\s+last\s+\d/i.test(q) ||    // "in/from/over/during the last 4 hours"
    /^\s*(?:any|all)\b/i.test(q) ||    // leading prose quantifier
    PROSE_MARKERS.test(q);             // articles, prepositions before determiners, question openers
  if (nlRequest) return false;
  // A bare ATT&CK technique id (not already the mitre:/technique:/ttp: shortcut)
  // is an NL hunt request — let the translator map it to the mitre: shortcut.
  if (/\bT\d{4}(?:\.\d{3})?\b/i.test(q) && !/(mitre|technique|ttp)\s*:\s*T\d/i.test(q)) return false;
  // A bare IP / file-hash / CVE indicator — with nothing but maybe a time window —
  // is an NL indicator search, NOT structured ExQL. All the strong ExQL forms
  // (pipe, field op value, field:value shortcut, source prefix) returned true
  // above, so any indicator still here is unqualified. Hand it to the translator,
  // which rewrites it to the documented ip:/hash:/cve: pivot (ip: covers source AND
  // destination). Running it verbatim degrades the indicator to a substring keyword
  // match that returns unrelated rows with no warning (SOC audit F-04). Guard on the
  // absence of any field:value so a real query like `src:10.0.0.1 last 1h` (already
  // true above) is never reached here.
  const hasBareIndicator =
    /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/.test(q) ||                     // IPv4
    (/(?:[a-f0-9]{1,4}:){3,}[a-f0-9]{0,4}/i.test(q) || /[a-f0-9]{0,4}::[a-f0-9]{0,4}/i.test(q)) || // IPv6 (3+ hextets or :: compressed; avoids HH:MM:SS)
    /\b([a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/i.test(q) ||             // md5/sha1/sha256
    /\bCVE-\d{4}-\d{4,7}\b/i.test(q);                                       // CVE id
  if (hasBareIndicator) return false;
  if (/\blast\s+\d+\s*(s|m|h|d|w|min|hour|day|week)/i.test(q)) return true;
  // A bare ranking or grouping command is ExQL only in its exact shape: one
  // field after `top N` / `rare N`, a field list after `count by`. "top 5
  // processes by host" and "rare 5 user agents" are sentences about fields
  // the engine has to resolve from prose — the translator's job.
  const noTime = parseTimeRange(q).cleaned.trim();
  if (/^(?:top|rare)\s+\d+\s+[\w.]+$/i.test(noTime)) return true;
  if (/^count\s+by\s+[\w.]+(?:\s*,\s*[\w.]+)*$/i.test(noTime)) return true;
  if (/\b(where|stats|sort|dedup|timechart|timeline)\b/i.test(q)) return true;
  return false;
}

/**
 * English prose markers that never occur in typed ExQL: an article before a
 * word, a preposition before a determiner, a "show me", a question opener.
 * Used only after every strong structural form has already said "ExQL".
 */
const PROSE_MARKERS =
  /\b(?:the|an|a)\s+[a-z]|\b(?:in|from|to|for|with|of|on|at|over|during|by)\s+(?:the|a|an|my|our|this|that|these|those|last|past|recent|all|any|each|every)\b|\b(?:show|give|find|display|list|search|tell|get)\s+(?:me|all|us)\b|^\s*(?:any|all|which|what|who|whom|where|when|why|how)\b/i;

/**
 * What follows a leading source word is structured ExQL when, with quoted
 * strings and the engine's own time tokens set aside, at most one bare word
 * remains and no prose marker does: `dns evil.com`, `logs INCIDENT last 7d`,
 * `auth user:bob`. Two or more bare words are a sentence.
 */
function remainderIsStructured(rest: string): boolean {
  if (PROSE_MARKERS.test(rest)) return false;
  const cleaned = parseTimeRange(rest.replace(/"[^"]*"|'[^']*'/g, " ")).cleaned;
  const bare = cleaned.split(/\s+/).filter((t) =>
    t && !/[:=<>!|()]/.test(t) && !/^(?:AND|OR|NOT)$/.test(t) &&
    !/^(?:last|today|yesterday|this|week|month|year|quarter|after|before|between|and|since|until)$/i.test(t) &&
    !/^[\d.:/T-]+Z?$/.test(t) && !/^\d+[smhdw]$/i.test(t));
  return bare.length <= 1;
}
