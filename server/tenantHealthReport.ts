/**
 * Tenant health — one page that says which customers need a look this morning.
 *
 * An MSSP with a hundred tenants learns that a customer's firewall stopped
 * sending logs from an alert inside that customer's tenant, or from the
 * customer. Every fact needed to say so sooner is already kept: when each log
 * source last sent, how many logs each tenant's ledger counted in and out, and
 * which offenses are open. This report puts them in one table — this tenant and
 * every tenant below it — with the ones that need attention first and the
 * reason beside each. It is a scheduled-report type, so it is e-mailed on the
 * schedule and to the people the report already names.
 *
 *   buildTenantHealthReport(tenantId)  → the model (reads only; throws
 *                                         ReportDataUnavailable when a read fails,
 *                                         so a database problem is never
 *                                         reported as "all quiet")
 *   attentionReasons(facts)            → why a tenant is on the list (pure)
 *   renderTenantHealthPdf(model)       → the document
 */
import PDFDocument from "pdfkit";
import { sql } from "drizzle-orm";
import { db } from "./db";
import { descendantsOf } from "@shared/tenantHierarchy";
import { getHierarchy } from "./tenantHierarchy";
import { ReportDataUnavailable } from "./reportGenerator";
import { SILENT_THRESHOLD_MS, DEAD_THRESHOLD_MS } from "./sourceHealthMonitor";

/** A day's volume this far below the day before is called out. */
export const VOLUME_DROP_SHARE = 0.8;
/** …but only when the day before had enough logs for the comparison to mean something. */
export const VOLUME_DROP_MIN_PREVIOUS = 1000;
/** Tenants in one report. Past it the report says how many it left out. */
export const TENANT_HEALTH_MAX_TENANTS = 2000;

export interface TenantHealthFacts {
  sourcesEnabled: number;
  /** Enabled sources by how long since their last log. */
  sourcesHealthy: number; sourcesSilent: number; sourcesDead: number; sourcesNever: number;
  /** Names of the sources that are dead (bounded). */
  deadSourceNames: string[];
  lastEventAt: string | null;
  received24h: number; stored24h: number; dropped24h: number;
  receivedPrev24h: number;
  openCritical: number; openHigh: number; openOther: number;
}
export interface TenantHealthRow extends TenantHealthFacts {
  tenantId: string; tenantName: string;
  /** 0 for the tenant the report is run for, 1 for its children, and so on. */
  depth: number;
  attention: string[];
}
export interface TenantHealthModel {
  tenantId: string; tenantName: string; generatedAt: string; generatedBy: string;
  rows: TenantHealthRow[];
  /** Tenants below this one that were left out because of the cap. */
  tenantsOmitted: number;
  totals: { tenants: number; needAttention: number; sourcesEnabled: number; sourcesDead: number; sourcesSilent: number; received24h: number; dropped24h: number; openCritical: number };
}

const n = (v: number) => v.toLocaleString("en-US");
const s = (count: number, one: string, many = `${one}s`) => `${n(count)} ${count === 1 ? one : many}`;

/** Why a tenant needs a look, most serious first. Empty when it does not. Pure. */
export function attentionReasons(f: TenantHealthFacts): string[] {
  const out: string[] = [];
  if (f.dropped24h > 0) out.push(`${s(f.dropped24h, "log")} dropped in the last 24 hours`);
  if (f.sourcesEnabled > 0 && f.received24h === 0) out.push("no logs received in the last 24 hours");
  if (f.sourcesDead > 0) {
    const names = f.deadSourceNames.slice(0, 3).join(", ");
    const more = f.sourcesDead - Math.min(3, f.deadSourceNames.length);
    out.push(`${s(f.sourcesDead, "log source")} sent nothing for over an hour${names ? ` (${names}${more > 0 ? `, and ${n(more)} more` : ""})` : ""}`);
  }
  if (f.received24h > 0 && f.receivedPrev24h >= VOLUME_DROP_MIN_PREVIOUS && f.received24h < f.receivedPrev24h * (1 - VOLUME_DROP_SHARE)) {
    out.push(`log volume is down ${Math.round((1 - f.received24h / f.receivedPrev24h) * 100)}% on the day before (${n(f.received24h)} against ${n(f.receivedPrev24h)})`);
  }
  if (f.openCritical > 0) out.push(`${s(f.openCritical, "critical offense")} open`);
  if (f.sourcesSilent > 0) out.push(`${s(f.sourcesSilent, "log source")} quiet for over 15 minutes`);
  if (f.sourcesNever > 0) out.push(`${s(f.sourcesNever, "enabled log source")} never sent a log`);
  return out;
}

/** Needs-attention first (most reasons, then name); the tenant the report is for leads its group. */
export function orderRows(rows: TenantHealthRow[]): TenantHealthRow[] {
  return [...rows].sort((a, b) =>
    Number(b.attention.length > 0) - Number(a.attention.length > 0)
    || Number(b.depth === 0) - Number(a.depth === 0)
    || b.attention.length - a.attention.length
    || a.tenantName.localeCompare(b.tenantName));
}

const rowsOf = (r: any): any[] => (Array.isArray(r) ? r : r?.rows ?? []);
async function read<T>(input: string, run: () => Promise<T>): Promise<T> {
  try { return await run(); } catch (e) { throw new ReportDataUnavailable(input, e); }
}
const emptyFacts = (): TenantHealthFacts => ({
  sourcesEnabled: 0, sourcesHealthy: 0, sourcesSilent: 0, sourcesDead: 0, sourcesNever: 0, deadSourceNames: [], lastEventAt: null,
  received24h: 0, stored24h: 0, dropped24h: 0, receivedPrev24h: 0, openCritical: 0, openHigh: 0, openOther: 0,
});

export async function buildTenantHealthReport(tenantId: string, opts: { generatedBy?: string; now?: Date } = {}): Promise<TenantHealthModel> {
  const now = opts.now ?? new Date();
  const index = await read("tenant hierarchy", () => getHierarchy());
  const below = descendantsOf(index, tenantId);
  const included = below.slice(0, TENANT_HEALTH_MAX_TENANTS);
  const depth = new Map<string, number>([[tenantId, 0], ...included.map((d) => [d.tenantId, d.depth] as [string, number])]);
  const ids = [...depth.keys()];
  const idList = sql.join(ids.map((id) => sql`${id}`), sql`, `);
  const silentAt = new Date(now.getTime() - SILENT_THRESHOLD_MS), deadAt = new Date(now.getTime() - DEAD_THRESHOLD_MS);
  const dayAgo = new Date(now.getTime() - 86_400_000), twoDaysAgo = new Date(now.getTime() - 2 * 86_400_000);

  const [names, sources, dead, ledger, offenses] = await Promise.all([
    read("tenants", () => db.execute(sql`SELECT id, name FROM tenants WHERE id IN (${idList})`)),
    read("log sources", () => db.execute(sql`
      SELECT tenant_id,
             count(*)::int AS enabled,
             count(*) FILTER (WHERE last_event_at >= ${silentAt})::int AS healthy,
             count(*) FILTER (WHERE last_event_at < ${silentAt} AND last_event_at >= ${deadAt})::int AS silent,
             count(*) FILTER (WHERE last_event_at < ${deadAt})::int AS dead,
             count(*) FILTER (WHERE last_event_at IS NULL)::int AS never,
             max(last_event_at) AS last_event_at
        FROM log_ingestion_sources WHERE is_enabled = true AND tenant_id IN (${idList}) GROUP BY tenant_id`)),
    read("log sources", () => db.execute(sql`
      SELECT tenant_id, name FROM (
        SELECT tenant_id, name, row_number() OVER (PARTITION BY tenant_id ORDER BY last_event_at) AS rn
          FROM log_ingestion_sources WHERE is_enabled = true AND last_event_at < ${deadAt} AND tenant_id IN (${idList})) t
       WHERE rn <= 3`)),
    read("ingest ledger", () => db.execute(sql`
      SELECT tenant_id,
             coalesce(sum(received) FILTER (WHERE hour >= ${dayAgo}), 0)::float8 AS received,
             coalesce(sum(stored) FILTER (WHERE hour >= ${dayAgo}), 0)::float8 AS stored,
             coalesce(sum(dropped) FILTER (WHERE hour >= ${dayAgo}), 0)::float8 AS dropped,
             coalesce(sum(received) FILTER (WHERE hour < ${dayAgo}), 0)::float8 AS received_prev
        FROM ingest_ledger WHERE hour >= ${twoDaysAgo} AND tenant_id IN (${idList}) GROUP BY tenant_id`)),
    read("offenses", () => db.execute(sql`
      SELECT tenant_id,
             count(*) FILTER (WHERE severity = 'critical')::int AS critical,
             count(*) FILTER (WHERE severity = 'high')::int AS high,
             count(*) FILTER (WHERE severity NOT IN ('critical', 'high'))::int AS other
        FROM offenses WHERE status IN ('open', 'investigating') AND tenant_id IN (${idList}) GROUP BY tenant_id`)),
  ]);

  const facts = new Map<string, TenantHealthFacts>(ids.map((id) => [id, emptyFacts()]));
  for (const r of rowsOf(sources)) {
    const f = facts.get(r.tenant_id); if (!f) continue;
    f.sourcesEnabled = Number(r.enabled); f.sourcesHealthy = Number(r.healthy); f.sourcesSilent = Number(r.silent); f.sourcesDead = Number(r.dead); f.sourcesNever = Number(r.never);
    f.lastEventAt = r.last_event_at ? new Date(r.last_event_at).toISOString() : null;
  }
  for (const r of rowsOf(dead)) facts.get(r.tenant_id)?.deadSourceNames.push(String(r.name));
  for (const r of rowsOf(ledger)) {
    const f = facts.get(r.tenant_id); if (!f) continue;
    f.received24h = Number(r.received); f.stored24h = Number(r.stored); f.dropped24h = Number(r.dropped); f.receivedPrev24h = Number(r.received_prev);
  }
  for (const r of rowsOf(offenses)) {
    const f = facts.get(r.tenant_id); if (!f) continue;
    f.openCritical = Number(r.critical); f.openHigh = Number(r.high); f.openOther = Number(r.other);
  }
  const nameOf = new Map<string, string>(rowsOf(names).map((r) => [r.id, String(r.name ?? r.id)]));
  // A tenant in the hierarchy with no tenants row has been deleted since the hierarchy was read: left out, not reported as healthy.
  const rows = orderRows(ids.filter((id) => nameOf.has(id)).map((id) => {
    const f = facts.get(id)!;
    return { tenantId: id, tenantName: nameOf.get(id)!, depth: depth.get(id)!, ...f, attention: attentionReasons(f) };
  }));
  const sum = (k: keyof TenantHealthFacts) => rows.reduce((a, r) => a + (r[k] as number), 0);
  return {
    tenantId, tenantName: nameOf.get(tenantId) ?? tenantId, generatedAt: now.toISOString(), generatedBy: opts.generatedBy ?? "system",
    rows, tenantsOmitted: below.length - included.length,
    totals: { tenants: rows.length, needAttention: rows.filter((r) => r.attention.length).length, sourcesEnabled: sum("sourcesEnabled"), sourcesDead: sum("sourcesDead"), sourcesSilent: sum("sourcesSilent"), received24h: sum("received24h"), dropped24h: sum("dropped24h"), openCritical: sum("openCritical") },
  };
}

// ── The e-mail's own words ───────────────────────────────────────────────────
/** What the e-mail says before anyone opens the attachment. */
export interface ReportSummary { headline: string; lines: string[]; more: string | null }
/** How many tenants the e-mail names; the rest are counted and left to the PDF. */
export const SUMMARY_MAX_TENANTS = 10;

/** The headline and the tenants that need attention, worst first, each with its reasons. Pure. */
export function tenantHealthSummary(model: TenantHealthModel): ReportSummary {
  const t = model.totals;
  const attention = model.rows.filter((r) => r.attention.length);
  const headline = t.needAttention
    ? `${s(t.needAttention, "tenant")} of ${n(t.tenants)} need${t.needAttention === 1 ? "s" : ""} attention`
    : `all ${s(t.tenants, "tenant")} healthy`;
  const shown = attention.slice(0, SUMMARY_MAX_TENANTS);
  return {
    headline,
    lines: shown.map((r) => `${r.tenantName}: ${r.attention.join("; ")}`),
    more: attention.length > shown.length ? `${s(attention.length - shown.length, "more tenant")} in the attached report` : null,
  };
}

// The summary of the model a PDF was rendered from, so the e-mail and its
// attachment can never disagree (a second read a moment later could).
const SUMMARY_OF = new WeakMap<Buffer, ReportSummary>();
export const tenantHealthSummaryOf = (pdf: Buffer): ReportSummary | undefined => SUMMARY_OF.get(pdf);

// ── The document ─────────────────────────────────────────────────────────────
const DARK = "#0f2744", ACCENT = "#2d7dd2", WHITE = "#ffffff", LIGHT = "#f4f6fa", TEXT = "#1a2540", GRAY = "#4a5568", LINE = "#dde2ea", RED = "#c53030", GREEN = "#276749";
/** pdfkit's built-in fonts are WinAnsi: drop what they cannot draw, and bound the length. */
const clean = (v: unknown, max = 200): string => String(v ?? "").replace(/[^\x20-\x7e\u00a0-\u00ff]/g, "?").replace(/\s+/g, " ").trim().slice(0, max);
const utc = (iso: string | null): string => (iso ? `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC` : "never");

export async function renderTenantHealthPdf(model: TenantHealthModel, opts: { compress?: boolean } = {}): Promise<Buffer> {
  const doc = new PDFDocument({ size: "LETTER", layout: "landscape", margins: { top: 50, bottom: 50, left: 40, right: 40 }, bufferPages: true, compress: opts.compress ?? true, info: { Title: `Tenant Health — ${clean(model.tenantName, 80)}`, Author: "ExSIEM" } });
  const chunks: Buffer[] = [];
  const done = new Promise<Buffer>((resolve, reject) => { doc.on("data", (c: Buffer) => chunks.push(c)); doc.on("end", () => resolve(Buffer.concat(chunks))); doc.on("error", reject); });
  const L = 40, W = doc.page.width - 80, H = doc.page.height;
  let y = 0;
  const header = () => {
    doc.rect(0, 0, doc.page.width, 40).fill(DARK);
    doc.font("Helvetica-Bold").fontSize(12).fillColor(WHITE).text("TENANT HEALTH", L, 9, { lineBreak: false });
    doc.font("Helvetica").fontSize(8.5).fillColor("#a0b8d8").text(`${clean(model.tenantName, 60)}  •  as of ${utc(model.generatedAt)}`, L, 25, { lineBreak: false });
    y = 56;
  };
  const ensure = (need: number) => { if (y + need > H - 50) { doc.addPage(); header(); } };
  header();

  const t = model.totals;
  doc.font("Helvetica-Bold").fontSize(15).fillColor(t.needAttention ? RED : GREEN)
    .text(t.needAttention ? `${s(t.needAttention, "tenant")} of ${n(t.tenants)} need${t.needAttention === 1 ? "s" : ""} attention` : `All ${s(t.tenants, "tenant")} healthy`, L, y, { width: W });
  y += 24;
  doc.font("Helvetica").fontSize(9.5).fillColor(GRAY).text(
    `${n(t.received24h)} logs received in the last 24 hours, ${n(t.dropped24h)} dropped. ${s(t.sourcesEnabled, "enabled log source")}: ${n(t.sourcesDead)} sent nothing for over an hour, ${n(t.sourcesSilent)} quiet for over 15 minutes. ${s(t.openCritical, "critical offense")} open.`,
    L, y, { width: W });
  y += 30;
  if (model.tenantsOmitted > 0) {
    doc.font("Helvetica-Bold").fontSize(9.5).fillColor(RED).text(`${s(model.tenantsOmitted, "tenant")} below this one ${model.tenantsOmitted === 1 ? "is" : "are"} not in this report: it covers the first ${n(TENANT_HEALTH_MAX_TENANTS)}.`, L, y, { width: W });
    y += 18;
  }

  const section = (title: string) => {
    ensure(40);
    doc.rect(L, y, 3, 15).fill(ACCENT);
    doc.font("Helvetica-Bold").fontSize(12).fillColor(TEXT).text(title, L + 10, y + 1, { lineBreak: false });
    y += 24;
  };

  const attention = model.rows.filter((r) => r.attention.length);
  if (attention.length) {
    section("Needs attention");
    for (const r of attention) {
      const text = r.attention.map((a) => clean(a, 300)).join("; ") + ".";
      doc.font("Helvetica").fontSize(9);
      const h = doc.heightOfString(text, { width: W - 12 });
      ensure(h + 22);
      doc.font("Helvetica-Bold").fontSize(10).fillColor(TEXT).text(clean(r.tenantName, 90), L, y, { width: W, lineBreak: false, ellipsis: true });
      y += 14;
      doc.font("Helvetica").fontSize(9).fillColor(RED).text(text, L + 12, y, { width: W - 12 });
      y += h + 8;
    }
    y += 6;
  }

  section("Every tenant");
  const cols: Array<{ label: string; width: number; align?: "left" | "right" }> = [
    { label: "Tenant", width: 0 }, { label: "Sources", width: 52, align: "right" }, { label: "Dead", width: 40, align: "right" }, { label: "Quiet", width: 40, align: "right" },
    { label: "Last log", width: 112 }, { label: "Logs 24h", width: 74, align: "right" }, { label: "Day before", width: 74, align: "right" }, { label: "Dropped", width: 56, align: "right" },
    { label: "Critical", width: 48, align: "right" }, { label: "High", width: 40, align: "right" },
  ];
  cols[0].width = W - cols.slice(1).reduce((a, c) => a + c.width, 0);
  const rowH = 16;
  const head = () => {
    doc.rect(L, y, W, rowH).fill(DARK);
    let x = L;
    for (const c of cols) { doc.font("Helvetica-Bold").fontSize(8.5).fillColor(WHITE).text(c.label, x + 4, y + 4, { width: c.width - 8, align: c.align ?? "left", lineBreak: false }); x += c.width; }
    y += rowH;
  };
  ensure(rowH * 2); head();
  model.rows.forEach((r, i) => {
    if (y + rowH > H - 50) { doc.addPage(); header(); head(); }
    if (i % 2 === 1) doc.rect(L, y, W, rowH).fill(LIGHT);
    const cells = [`${"  ".repeat(Math.min(r.depth, 6))}${clean(r.tenantName, 80)}`, n(r.sourcesEnabled), n(r.sourcesDead), n(r.sourcesSilent), utc(r.lastEventAt), n(r.received24h), n(r.receivedPrev24h), n(r.dropped24h), n(r.openCritical), n(r.openHigh)];
    const red = [false, false, r.sourcesDead > 0, false, false, r.sourcesEnabled > 0 && r.received24h === 0, false, r.dropped24h > 0, r.openCritical > 0, false];
    let x = L;
    cols.forEach((c, ci) => {
      doc.font(ci === 0 && r.attention.length ? "Helvetica-Bold" : "Helvetica").fontSize(8.5).fillColor(red[ci] ? RED : TEXT)
        .text(cells[ci], x + 4, y + 4, { width: c.width - 8, align: c.align ?? "left", lineBreak: false, ellipsis: true });
      x += c.width;
    });
    y += rowH;
  });
  doc.moveTo(L, y).lineTo(L + W, y).strokeColor(LINE).lineWidth(0.5).stroke();
  y += 12;
  ensure(30);
  doc.font("Helvetica").fontSize(8).fillColor(GRAY).text(
    "Sources are enabled log sources. Dead: nothing for over an hour. Quiet: nothing for over 15 minutes. Logs are counted by the ingest ledger as they arrive; Dropped is what it recorded as lost. Offenses are those open or under investigation.",
    L, y, { width: W });

  const range = doc.bufferedPageRange();
  for (let i = 0; i < range.count; i++) {
    doc.switchToPage(range.start + i);
    doc.page.margins.bottom = 0; // a footer below the margin would otherwise start a new page
    doc.font("Helvetica").fontSize(8).fillColor(GRAY).text(`ExSIEM  •  generated by ${clean(model.generatedBy, 60)}  •  page ${i + 1} of ${range.count}`, L, H - 36, { width: W, align: "center", lineBreak: false });
  }
  doc.end();
  const pdf = await done;
  SUMMARY_OF.set(pdf, tenantHealthSummary(model));
  return pdf;
}

/** True for a schedule or stored report of this type. */
export const isTenantHealthType = (type: unknown): boolean => /^tenant[_ -]?health$/i.test(String(type ?? "").trim());

/** The stored report's download: rendered as of now, like the scheduled run. */
export async function sendTenantHealthPdf(res: { setHeader(k: string, v: string): unknown; send(b: Buffer): unknown }, tenantId: string, generatedBy: string): Promise<void> {
  const model = await buildTenantHealthReport(tenantId, { generatedBy });
  const pdf = await renderTenantHealthPdf(model);
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `attachment; filename="tenant-health-${model.generatedAt.slice(0, 10)}.pdf"`);
  res.send(pdf);
}
