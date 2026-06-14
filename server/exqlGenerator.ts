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
 */
import { aiModelProvider } from "./aiModelProvider";
import { validateExQL, EXQL_SYNTAX_HELP } from "./exqlEngine";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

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

function _buildSystemPrompt(learned: Learned[]): string {
  const examples = (EXQL_SYNTAX_HELP.examples as any[]).slice(0, 30)
    .map((e) => `# ${e.description}\n${e.query}`).join("\n");
  const ops = ((EXQL_SYNTAX_HELP as any).operators as any[] ?? [])
    .map((o) => o.op ?? o.operator ?? o).filter(Boolean).join(", ");
  const learnedBlock = learned.length
    ? "\n\nLearned from this organization's past searches (prefer these patterns):\n" +
      learned.map((l) => `# ${l.natural_query}\n${l.exql}`).join("\n")
    : "";
  return `You translate a security analyst's natural-language request into ONE valid ExQL query.

ExQL is a pipe language: <source> [filters] [last <N><unit>] | <command> | <command> ...
Sources: logs (default), alerts, offenses, iocs, assets, users, agents, blade:anomalies (UEBA behavioral anomalies), blade:profiles (UEBA entity risk profiles).
Operators: ${ops}
Commands: where <field> <op> <value>; count by <field>; stats <fn>(<field>) by <group>; sort <field> [asc|desc]; head/tail/limit N; top N <field>; rare N <field>; dedup <field>; table f1,f2; fields f1 f2; eval new=expr; rename a as b; timechart span=1h count; timeline.
Aggregation fns: count, avg, sum, min, max, stddev, distinct, p95.
Field shortcuts: port:22, net:10.0.0.0/8, cve:CVE-2024, hash:<sha>, user:<name>, hostname:<h>, process:<p>.
Time: last 1h | last 24h | last 7d | last 30d.

Rules:
- Output ONLY the ExQL query on a single line. No prose, no markdown, no backticks.
- Use only the documented sources, commands, operators, and fields.
- Always include a time window unless the user gives one.

Examples:
${examples}${learnedBlock}`;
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
 * Generate a validated ExQL query from natural language. Returns null if no AI
 * model is configured or it couldn't produce a valid query — the caller then
 * falls back to the heuristic translator.
 */
export async function generateExQL(nl: string, tenantId: string, userId?: string | null): Promise<ExqlGenResult | null> {
  if (!nl || !nl.trim() || !tenantId) return null;
  const learned = await _retrieveLearned(nl, tenantId);

  // Exact-match cache → reuse instantly, no LLM call.
  const exact = learned.find((l) => l.natural_query.toLowerCase().trim() === nl.toLowerCase().trim());
  if (exact && validateExQL(exact.exql).valid) {
    return { exql: exact.exql, origin: "learned-cache", corrected: false };
  }

  const sys = _buildSystemPrompt(learned);
  let resp: { content: string; modelUsed: string } | null;
  try {
    resp = await aiModelProvider.chat(
      [{ role: "system", content: sys }, { role: "user", content: nl }],
      { tenantId, userId, taskType: "log_search", temperature: 0.1, maxTokens: 200 });
  } catch (e: any) { log.warn(`generateExQL chat failed: ${e?.message ?? String(e)}`); return null; }
  if (!resp?.content) return null;

  let exql = _clean(resp.content);
  let v = validateExQL(exql);
  let corrected = false;

  // Self-correction: feed the validation errors back to the model once.
  if (exql && !v.valid) {
    corrected = true;
    try {
      const fix = await aiModelProvider.chat([
        { role: "system", content: sys },
        { role: "user", content: nl },
        { role: "assistant", content: exql },
        { role: "user", content: `That query was invalid: ${v.warnings.join(" ")} Output a corrected ExQL query using only documented commands and fields.` },
      ], { tenantId, userId, taskType: "log_search", temperature: 0, maxTokens: 200 });
      if (fix?.content) { exql = _clean(fix.content); v = validateExQL(exql); }
    } catch (e: any) { log.warn(`generateExQL self-correct failed: ${e?.message ?? String(e)}`); }
  }

  if (!exql || !v.valid) return null;
  return { exql, origin: "ai", modelUsed: resp.modelUsed, corrected };
}

/**
 * Cheap heuristic: does the raw input already look like ExQL (so we should run
 * it directly rather than asking the LLM to translate)? True if it has a pipe,
 * an explicit time window, a comparison/shortcut operator, or starts with a
 * known source keyword.
 */
export function looksLikeExQL(query: string): boolean {
  const q = query.trim();
  if (!q) return false;
  if (q.includes("|")) return true;
  if (/\blast\s+\d+\s*(s|m|h|d|w|min|hour|day|week)/i.test(q)) return true;
  if (/\b(where|count by|stats|sort|dedup|top \d|rare \d|timechart|timeline)\b/i.test(q)) return true;
  if (/\b\w+\s*(=|!=|>=|<=|>|<)\s*\S/.test(q)) return true;
  if (/\b(port|net|cidr|cve|hash|asn|process|hostname|user):\S/i.test(q)) return true;
  if (/^blade:(anomalies|profiles|\w+)\b/i.test(q)) return true; // BLADE/UEBA + vendor shortcuts
  if (/^(logs?|alerts?|offenses?|iocs?|assets?|users?|agents?|anomalies|profiles|firewall|ssh|dns|auth|web|endpoint|api)\b/i.test(q)) return true;
  return false;
}
