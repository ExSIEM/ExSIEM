/**
 * Investigation notebooks: an analyst's working record of an investigation.
 *
 * WHAT WAS MISSING. A query run in search answered and was gone; the case got
 * whatever the analyst copied into a note. Nothing kept the line of reasoning
 * — question, query, what it returned, what that meant — in one place, in
 * order, and nothing recorded what a query returned AT THE TIME: re-running it
 * a week later answers against a week of new events and the retention that ran
 * since.
 *
 * WHAT A NOTEBOOK IS. An ordered list of cells:
 *   markdown — the analyst's notes;
 *   query    — an ExQL query and, once run, a SNAPSHOT of its result: columns,
 *              the first rows, the total, when it ran, or the engine's refusal.
 * A query cell runs through the same path as search (preflight, the engine,
 * the same limiter and in-flight cap at the route), so a notebook cannot run
 * a query search would refuse. Optionally linked to a case of the same tenant.
 * Exports as Markdown for the case file.
 *
 * Tenant-scoped like every tenant_id table (row-level security applies to it
 * automatically, server/rowSecurity.ts).
 */
import { and, desc, eq, sql } from "drizzle-orm";
import { z } from "zod";
import { db } from "./db";
import { investigationNotebooks, type InvestigationNotebook } from "@shared/schema";
import { executeExQL, structuredExQLPreflight } from "./exqlEngine";

export const MAX_CELLS = 200;
export const MAX_CELL_SOURCE = 20_000;
export const SNAPSHOT_ROWS = 50;
const SNAPSHOT_VALUE_CHARS = 500;

const snapshotSchema = z.object({
  ranAt: z.string(),
  query: z.string(),
  total: z.number().nullable(),
  columns: z.array(z.string()).max(200),
  rows: z.array(z.record(z.string(), z.unknown())).max(SNAPSHOT_ROWS),
  truncated: z.boolean(),
  error: z.string().nullable(),
}).strict();

const cellSchema = z.object({
  id: z.string().min(1).max(64).regex(/^[A-Za-z0-9_-]+$/),
  type: z.enum(["markdown", "query"]),
  source: z.string().max(MAX_CELL_SOURCE),
  timeRange: z.string().max(20).nullable().optional(),
  result: snapshotSchema.nullable().optional(),
}).strict();

export type NotebookCell = z.infer<typeof cellSchema>;

export const notebookInputSchema = z.object({
  title: z.string().trim().min(1).max(200),
  caseId: z.string().max(64).nullable().optional(),
  cells: z.array(cellSchema).max(MAX_CELLS).optional(),
  /** The `updatedAt` the client last read. When sent, the save applies only if nobody saved or appended since. */
  baseUpdatedAt: z.string().datetime({ offset: true }).optional(),
}).strict();

export function cellsAreValid(cells: NotebookCell[]): string | null {
  const ids = new Set<string>();
  for (const c of cells) {
    if (ids.has(c.id)) return `cell id ${c.id} is used twice`;
    ids.add(c.id);
    // A snapshot is the record of a run; only the server writes one.
    if (c.type === "markdown" && c.result) return `markdown cell ${c.id} cannot carry a query result`;
  }
  return null;
}

/** The case must exist in the same tenant. `cases` is created at runtime, so this is a lookup, not a foreign key. */
export async function caseBelongsToTenant(caseId: string, tenantId: string): Promise<boolean> {
  try {
    const r: any = await db.execute(sql`SELECT 1 FROM cases WHERE id = ${caseId} AND tenant_id = ${tenantId} LIMIT 1`);
    return ((r?.rows ?? r) as unknown[]).length > 0;
  } catch {
    return false;
  }
}

export async function listNotebooks(tenantId: string, caseId?: string | null) {
  const where = caseId
    ? and(eq(investigationNotebooks.tenantId, tenantId), eq(investigationNotebooks.caseId, caseId))
    : eq(investigationNotebooks.tenantId, tenantId);
  const rows = await db.select().from(investigationNotebooks).where(where).orderBy(desc(investigationNotebooks.updatedAt)).limit(500);
  return rows.map((n: InvestigationNotebook) => ({ id: n.id, title: n.title, caseId: n.caseId, cellCount: Array.isArray(n.cells) ? (n.cells as unknown[]).length : 0, createdBy: n.createdBy, updatedAt: n.updatedAt }));
}

export async function getNotebook(id: string, tenantId: string): Promise<InvestigationNotebook | null> {
  const [n] = await db.select().from(investigationNotebooks).where(and(eq(investigationNotebooks.id, id), eq(investigationNotebooks.tenantId, tenantId))).limit(1);
  return n ?? null;
}

export async function createNotebook(tenantId: string, userId: string | null, input: z.infer<typeof notebookInputSchema>) {
  const [n] = await db.insert(investigationNotebooks).values({
    tenantId, title: input.title, caseId: input.caseId ?? null, cells: input.cells ?? [], createdBy: userId, updatedBy: userId,
  }).returning();
  return n;
}

/**
 * Save the notebook; with `baseUpdatedAt`, only if it has not changed since
 * (null otherwise), so a stale editor cannot drop a cell appended from Log
 * Search or another analyst's save. A query cell whose text or time range changed loses its
 * snapshot: the snapshot belongs to the query that produced it, and keeping it
 * under a different query would misstate what was run.
 */
export async function updateNotebook(id: string, tenantId: string, userId: string | null, input: z.infer<typeof notebookInputSchema>, previous: InvestigationNotebook) {
  const before = new Map(((previous.cells as NotebookCell[]) ?? []).map((c) => [c.id, c]));
  const cells = (input.cells ?? (previous.cells as NotebookCell[]) ?? []).map((c) => {
    const old = before.get(c.id);
    if (c.type !== "query") return { ...c, result: null };
    const sameQuery = old && old.type === "query" && old.source === c.source && (old.timeRange ?? null) === (c.timeRange ?? null);
    return { ...c, result: sameQuery ? (old!.result ?? null) : null };
  });
  const [n] = await db.update(investigationNotebooks)
    .set({ title: input.title, caseId: input.caseId === undefined ? previous.caseId : input.caseId, cells, updatedBy: userId, updatedAt: new Date() })
    .where(and(
      eq(investigationNotebooks.id, id), eq(investigationNotebooks.tenantId, tenantId),
      // Compared to the millisecond: the client holds the JSON timestamp, the column keeps microseconds.
      input.baseUpdatedAt ? sql`date_trunc('milliseconds', ${investigationNotebooks.updatedAt}) = ${new Date(input.baseUpdatedAt).toISOString()}::timestamptz AT TIME ZONE 'UTC'` : undefined,
    ))
    .returning();
  return n ?? null; // null: changed since baseUpdatedAt
}

export const appendCellSchema = z.object({
  type: z.enum(["markdown", "query"]),
  source: z.string().min(1).max(MAX_CELL_SOURCE),
  timeRange: z.string().max(20).nullable().optional(),
}).strict();

/**
 * Add one cell at the end, in a single UPDATE: the array is extended in the
 * database, so a cell appended from Log Search is not lost to another save
 * that read the notebook a moment earlier, and the cell limit holds under
 * concurrent appends. The id is the server's; a result is never accepted.
 */
export async function appendCell(
  id: string, tenantId: string, userId: string | null, input: z.infer<typeof appendCellSchema>,
): Promise<{ status: 201; cell: NotebookCell } | { status: 404 | 409; error: string }> {
  const cell: NotebookCell = {
    id: `c${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`,
    type: input.type, source: input.source, timeRange: input.type === "query" ? (input.timeRange ?? null) : null, result: null,
  };
  const r: any = await db.execute(sql`
    UPDATE investigation_notebooks
       SET cells = cells || ${JSON.stringify([cell])}::jsonb, updated_by = ${userId}, updated_at = now()
     WHERE id = ${id} AND tenant_id = ${tenantId} AND jsonb_array_length(cells) < ${MAX_CELLS}
     RETURNING id`);
  if (((r?.rows ?? r) as unknown[]).length > 0) return { status: 201, cell };
  return (await getNotebook(id, tenantId))
    ? { status: 409, error: `This notebook already has ${MAX_CELLS} cells` }
    : { status: 404, error: "Notebook not found" };
}

export async function deleteNotebook(id: string, tenantId: string): Promise<boolean> {
  const r = await db.delete(investigationNotebooks).where(and(eq(investigationNotebooks.id, id), eq(investigationNotebooks.tenantId, tenantId))).returning({ id: investigationNotebooks.id });
  return r.length > 0;
}

function clip(v: unknown): unknown {
  if (typeof v === "string") return v.length > SNAPSHOT_VALUE_CHARS ? `${v.slice(0, SNAPSHOT_VALUE_CHARS)}…` : v;
  if (v && typeof v === "object") {
    const s = JSON.stringify(v);
    return s.length > SNAPSHOT_VALUE_CHARS ? `${s.slice(0, SNAPSHOT_VALUE_CHARS)}…` : v;
  }
  return v;
}

/**
 * Run one query cell and store what it returned. `enrich` is search's own
 * time-range / limit normalisation (featureRoutes.enrichExQLQuery), passed in
 * so the cell runs exactly as the search box would.
 */
export async function runQueryCell(
  notebook: InvestigationNotebook, cellId: string, tenantId: string, userId: string | null,
  enrich: (q: string, timeRange?: string) => string,
): Promise<{ status: number; cell?: NotebookCell; error?: string; body?: Record<string, unknown> }> {
  const cells = ((notebook.cells as NotebookCell[]) ?? []).slice();
  const i = cells.findIndex((c) => c.id === cellId);
  if (i < 0) return { status: 404, error: "No such cell in this notebook" };
  const cell = cells[i];
  if (cell.type !== "query") return { status: 400, error: "Only a query cell runs" };
  if (!cell.source.trim()) return { status: 400, error: "The cell has no query" };
  const query = enrich(cell.source, cell.timeRange ?? undefined);
  const refused = structuredExQLPreflight(query);
  const ranAt = new Date().toISOString();
  let snapshot: NonNullable<NotebookCell["result"]>;
  if (refused) {
    snapshot = { ranAt, query, total: null, columns: [], rows: [], truncated: false, error: String((refused.body as any)?.error ?? (refused.body as any)?.message ?? "refused") };
  } else {
    const r = await executeExQL(query, tenantId, 0, { boundedHotCount: true });
    if (!r.success) {
      snapshot = { ranAt, query, total: null, columns: [], rows: [], truncated: false, error: r.error ?? "the query did not run" };
    } else {
      const rows = (r.rows ?? []).slice(0, SNAPSHOT_ROWS).map((row: any) => Object.fromEntries(Object.entries(row ?? {}).map(([k, v]) => [k, clip(v)])));
      const columns = r.columns?.length ? r.columns.slice(0, 200) : Object.keys(rows[0] ?? {}).slice(0, 200);
      snapshot = { ranAt, query, total: typeof r.totalCount === "number" ? r.totalCount : null, columns, rows, truncated: (r.rows ?? []).length > SNAPSHOT_ROWS || (r.totalCount ?? 0) > rows.length, error: null };
    }
  }
  cells[i] = { ...cell, result: snapshot };
  await db.update(investigationNotebooks)
    .set({ cells, updatedBy: userId, updatedAt: new Date() })
    .where(and(eq(investigationNotebooks.id, notebook.id), eq(investigationNotebooks.tenantId, tenantId)));
  return { status: 200, cell: cells[i] };
}

const mdCell = (v: unknown) => String(v ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");

/** The notebook as Markdown, for a case file or a report. */
export function notebookToMarkdown(n: InvestigationNotebook): string {
  const out: string[] = [`# ${n.title}`, ""];
  if (n.caseId) out.push(`Case: ${n.caseId}`, "");
  for (const c of (n.cells as NotebookCell[]) ?? []) {
    if (c.type === "markdown") { out.push(c.source, ""); continue; }
    out.push("```exql", c.source + (c.timeRange ? `   # time range: ${c.timeRange}` : ""), "```", "");
    const r = c.result;
    if (!r) { out.push("_Not run._", ""); continue; }
    if (r.error) { out.push(`_Refused at ${r.ranAt}: ${r.error}_`, ""); continue; }
    out.push(`_Run at ${r.ranAt}: ${r.total ?? r.rows.length} result(s)${r.truncated ? `, first ${r.rows.length} shown` : ""}._`, "");
    if (r.columns.length && r.rows.length) {
      out.push(`| ${r.columns.map(mdCell).join(" | ")} |`, `|${r.columns.map(() => "---").join("|")}|`);
      for (const row of r.rows) out.push(`| ${r.columns.map((k) => mdCell((row as any)[k])).join(" | ")} |`);
      out.push("");
    }
  }
  return out.join("\n");
}
