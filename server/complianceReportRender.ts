/**
 * The compliance attestation as a document.
 *
 * POST /api/siem/compliance/report (server/routes/productionSiem.ts,
 * buildComplianceReport) builds the control attestation for a framework from
 * live evidence. This module turns that report into what a schedule delivers
 * and a download link serves — CSV, flat rows, JSON and a PDF — and holds the
 * framework-name normaliser the scheduler, the download route and the
 * schedule routes share.
 *
 * Why it exists: a scheduled "Compliance / SOC 2" report emailed the executive
 * briefing. renderScheduledPdf special-cased only the vulnerability type and
 * rendered generateReport for everything else, so a compliance officer opened
 * a document with no controls in it, and the download link behind the e-mail
 * served the same wrong document.
 */
import PDFDocument from "pdfkit";

export const COMPLIANCE_FRAMEWORKS = ["SOC2", "HIPAA", "PCI_DSS", "NIST_CSF", "ISO27001"] as const;
export type ComplianceFramework = (typeof COMPLIANCE_FRAMEWORKS)[number];

export type ComplianceControlStatus = "pass" | "fail" | "partial";
export interface ComplianceControl {
  controlId: string;
  controlName: string;
  status: ComplianceControlStatus;
  evidence: string;
  recommendation: string;
}
export interface ComplianceReport {
  framework: string;
  generatedAt: string;
  tenantId: string;
  summary: { totalControls: number; passed: number; failed: number; partial: number; overallScore: number };
  evidence: Record<string, unknown>;
  controls: ComplianceControl[];
}

const FRAMEWORK_LABEL: Record<ComplianceFramework, string> = {
  SOC2: "SOC 2", HIPAA: "HIPAA", PCI_DSS: "PCI DSS", NIST_CSF: "NIST CSF", ISO27001: "ISO 27001",
};

/**
 * The framework a stored value names, or null. The schedule dialog used to
 * store "PCI-DSS" / "NIST-CSF" (and "GDPR", which nothing renders) while the
 * report takes PCI_DSS / NIST_CSF, so spellings are folded: case, spaces and
 * hyphens are ignored, "SOC 2" and "ISO 27001" are recognised.
 */
export function normalizeComplianceFramework(raw: unknown): ComplianceFramework | null {
  const folded = String(raw ?? "").trim().toUpperCase().replace(/[\s-]+/g, "_").replace(/^SOC_2$/, "SOC2").replace(/^ISO_27001$/, "ISO27001");
  return (COMPLIANCE_FRAMEWORKS as readonly string[]).includes(folded) ? (folded as ComplianceFramework) : null;
}

export function complianceFrameworkLabel(framework: string): string {
  return FRAMEWORK_LABEL[framework as ComplianceFramework] ?? framework;
}

export const COMPLIANCE_CSV_COLUMNS = ["controlId", "controlName", "status", "evidence", "recommendation"] as const;

export function complianceReportRows(report: ComplianceReport): Array<Record<string, unknown>> {
  return report.controls.map((c) => ({ controlId: c.controlId, controlName: c.controlName, status: c.status, evidence: c.evidence, recommendation: c.recommendation }));
}

/**
 * Quote every cell and defang spreadsheet-formula injection (=, +, -, @, tab,
 * CR) by prefixing a tab — the same contract the other CSV exports use. These
 * controls are server-generated today, but routing all cells through this
 * keeps the path safe if any tenant-supplied text is ever folded into
 * evidence/recommendation.
 */
export function complianceReportCsv(report: ComplianceReport): string {
  const cell = (v: unknown) => {
    let s = String(v ?? "");
    if (/^[=+\-@\t\r]/.test(s)) s = "\t" + s;
    return `"${s.replace(/"/g, '""')}"`;
  };
  const header = COMPLIANCE_CSV_COLUMNS.join(",");
  const rows = report.controls.map((c) => [c.controlId, c.controlName, c.status, c.evidence, c.recommendation].map(cell).join(","));
  return [header, ...rows].join("\n");
}

// ── PDF ──────────────────────────────────────────────────────────────────────

const DARK_BLUE = "#0f2744", ACCENT = "#2d7dd2", WHITE = "#ffffff", LIGHT_GRAY = "#f4f6fa";
const TEXT_DARK = "#1a2540", TEXT_GRAY = "#4a5568", LINE = "#dde2ea";
const STATUS_COLOR: Record<ComplianceControlStatus, string> = { pass: "#276749", partial: "#d69e2e", fail: "#e53e3e" };
const STATUS_LABEL: Record<ComplianceControlStatus, string> = { pass: "PASS", partial: "PARTIAL", fail: "FAIL" };

/** pdfkit's built-in fonts are WinAnsi: drop what they cannot draw, and bound the length. */
const clean = (s: unknown, max = 600): string =>
  String(s ?? "").replace(/[^\x20-\x7e\u00a0-\u00ff]/g, "?").replace(/\s+/g, " ").trim().slice(0, max);

interface Pdf { doc: PDFKit.PDFDocument; y: number; readonly marginL: number; readonly contentW: number; readonly pageH: number; readonly pageW: number; subtitle: string }

function pageHeader(p: Pdf): void {
  p.doc.rect(0, 0, p.pageW, 46).fill(DARK_BLUE);
  p.doc.font("Helvetica-Bold").fontSize(13).fillColor(WHITE).text("COMPLIANCE REPORT", p.marginL, 14);
  p.doc.font("Helvetica").fontSize(8.5).fillColor("#a0b8d8").text(p.subtitle, p.marginL, 30);
  p.y = 66;
}
function ensure(p: Pdf, needed: number): void {
  if (p.y + needed > p.pageH - 60) { p.doc.addPage(); pageHeader(p); }
}
function sectionTitle(p: Pdf, text: string): void {
  ensure(p, 40);
  p.doc.rect(p.marginL, p.y, 3, 16).fill(ACCENT);
  p.doc.font("Helvetica-Bold").fontSize(12.5).fillColor(TEXT_DARK).text(text, p.marginL + 10, p.y + 1);
  p.y += 26;
}
function paragraph(p: Pdf, text: string, opts: { size?: number; color?: string; gap?: number; bold?: boolean; indent?: number } = {}): void {
  const size = opts.size ?? 9.5, indent = opts.indent ?? 0;
  p.doc.font(opts.bold ? "Helvetica-Bold" : "Helvetica").fontSize(size).fillColor(opts.color ?? TEXT_GRAY);
  const h = p.doc.heightOfString(text, { width: p.contentW - indent });
  ensure(p, h + 6);
  p.doc.text(text, p.marginL + indent, p.y, { width: p.contentW - indent });
  p.y += h + (opts.gap ?? 8);
}
function tiles(p: Pdf, items: Array<{ label: string; value: string; color?: string }>): void {
  const perRow = 5, gap = 8;
  const w = (p.contentW - gap * (perRow - 1)) / perRow, h = 46;
  ensure(p, h + gap);
  items.slice(0, perRow).forEach((t, j) => {
    const x = p.marginL + j * (w + gap);
    p.doc.rect(x, p.y, w, h).fillAndStroke(WHITE, LINE);
    p.doc.font("Helvetica-Bold").fontSize(17).fillColor(t.color ?? TEXT_DARK).text(t.value, x + 8, p.y + 7, { width: w - 16, lineBreak: false });
    p.doc.font("Helvetica").fontSize(8).fillColor(TEXT_GRAY).text(t.label, x + 8, p.y + 29, { width: w - 16, lineBreak: false, ellipsis: true });
  });
  p.y += h + gap + 4;
}

export async function renderComplianceReportPdf(
  report: ComplianceReport,
  opts: { tenantName?: string; generatedBy?: string; compress?: boolean } = {},
): Promise<Buffer> {
  const label = complianceFrameworkLabel(report.framework);
  const tenantName = clean(opts.tenantName || report.tenantId, 80);
  const doc = new PDFDocument({ size: "LETTER", margins: { top: 60, bottom: 60, left: 60, right: 60 }, bufferPages: true, compress: opts.compress ?? true, info: { Title: `Compliance Report — ${label} — ${tenantName}`, Author: "ExSIEM" } });
  const chunks: Buffer[] = [];
  const done = new Promise<Buffer>((resolve, reject) => {
    doc.on("data", (c: Buffer) => chunks.push(c));
    doc.on("end", () => resolve(Buffer.concat(chunks)));
    doc.on("error", reject);
  });
  const generated = String(report.generatedAt || new Date().toISOString()).replace("T", " ").slice(0, 16);
  const p: Pdf = { doc, y: 0, marginL: 60, contentW: doc.page.width - 120, pageH: doc.page.height, pageW: doc.page.width, subtitle: `${tenantName}  •  ${label}  •  generated ${generated} UTC` };

  // Cover band
  doc.rect(0, 0, p.pageW, 150).fill(DARK_BLUE);
  doc.font("Helvetica-Bold").fontSize(13).fillColor("#7fb3e8").text("ExSIEM", p.marginL, 22);
  doc.font("Helvetica").fontSize(10).fillColor("#a0b8d8").text("Security Information & Event Management", p.marginL, 38);
  doc.moveTo(p.marginL, 57).lineTo(p.pageW - 60, 57).strokeColor("#1e3a5f").lineWidth(1).stroke();
  doc.font("Helvetica-Bold").fontSize(22).fillColor(WHITE).text(`${label} COMPLIANCE REPORT`, p.marginL, 70, { width: p.contentW });
  doc.font("Helvetica").fontSize(10.5).fillColor("#a0b8d8")
    .text(`${tenantName}  •  framework ${report.framework}`, p.marginL, 102)
    .text(`Generated ${generated} UTC${opts.generatedBy ? ` by ${clean(opts.generatedBy, 40)}` : ""}  •  evidence read live from the tenant's logs, alerts, offenses, rules and assets`, p.marginL, 118);
  p.y = 172;

  const s = report.summary;
  sectionTitle(p, "Summary");
  tiles(p, [
    { label: "Overall score", value: `${s.overallScore}%`, color: s.overallScore >= 80 ? STATUS_COLOR.pass : s.overallScore >= 50 ? STATUS_COLOR.partial : STATUS_COLOR.fail },
    { label: "Controls assessed", value: String(s.totalControls) },
    { label: "Passed", value: String(s.passed), color: STATUS_COLOR.pass },
    { label: "Partial", value: String(s.partial), color: STATUS_COLOR.partial },
    { label: "Failed", value: String(s.failed), color: STATUS_COLOR.fail },
  ]);
  paragraph(p, `${s.passed} of ${s.totalControls} ${label} controls pass on the evidence available, ${s.partial} pass in part and ${s.failed} fail. ` +
    `The score counts a partial pass as half a pass. A control reads FAIL when the evidence it needs is absent — a tenant with no logs cannot attest access control — not only when the evidence shows a problem.`);

  sectionTitle(p, "Controls");
  for (const c of report.controls) {
    ensure(p, 70);
    p.doc.font("Helvetica-Bold").fontSize(10.5).fillColor(TEXT_DARK).text(`${clean(c.controlId, 40)}  ${clean(c.controlName, 120)}`, p.marginL, p.y, { width: p.contentW - 70, lineBreak: false, ellipsis: true });
    p.doc.font("Helvetica-Bold").fontSize(9.5).fillColor(STATUS_COLOR[c.status] ?? TEXT_GRAY).text(STATUS_LABEL[c.status] ?? String(c.status).toUpperCase(), p.marginL + p.contentW - 60, p.y + 1, { width: 60, align: "right", lineBreak: false });
    p.y += 16;
    paragraph(p, `Evidence: ${clean(c.evidence)}`, { size: 9, gap: 3, indent: 10 });
    paragraph(p, `Recommendation: ${clean(c.recommendation)}`, { size: 9, gap: 10, indent: 10, color: TEXT_DARK });
    p.doc.moveTo(p.marginL, p.y - 4).lineTo(p.marginL + p.contentW, p.y - 4).strokeColor(LINE).lineWidth(0.5).stroke();
  }

  sectionTitle(p, "Evidence read");
  const ev = report.evidence ?? {};
  const line = (k: string, v: unknown) => `${k}: ${typeof v === "object" && v !== null ? Object.entries(v as Record<string, unknown>).map(([a, b]) => `${a} ${b}`).join(", ") || "none" : String(v)}`;
  for (const [k, v] of Object.entries(ev)) paragraph(p, `•  ${clean(line(k, v), 300)}`, { size: 9, gap: 3 });
  paragraph(p, "Each figure is a live count from this tenant's data at the moment the report was generated. The attestation is only as complete as the evidence ExSIEM receives; a control whose check has not yet run says so in its evidence line.", { size: 8.5, gap: 4 });

  const range = doc.bufferedPageRange();
  for (let i = range.start; i < range.start + range.count; i++) {
    doc.switchToPage(i);
    if (i % 2 === 1) doc.rect(0, 0, 0, 0).fill(LIGHT_GRAY);
    doc.font("Helvetica").fontSize(8).fillColor(TEXT_GRAY)
      .text(`ExSIEM ${label} compliance report  •  ${tenantName}  •  page ${i - range.start + 1} of ${range.count}`, 60, doc.page.height - 40, { width: doc.page.width - 120, align: "center", lineBreak: false });
  }
  doc.end();
  return done;
}

/** The download route's one call: answer the report as pdf, csv or json with the right headers. */
export async function sendComplianceReport(
  res: { setHeader(name: string, value: string): unknown; send(body: unknown): unknown },
  format: "pdf" | "csv" | "json",
  report: ComplianceReport,
  opts: { tenantName?: string; generatedBy?: string } = {},
): Promise<void> {
  res.setHeader("X-Report-Framework", report.framework);
  res.setHeader("X-Export-Row-Count", String(report.controls.length));
  if (format === "pdf") {
    const pdf = await renderComplianceReportPdf(report, opts);
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${report.framework}_compliance_report.pdf"`);
    res.send(pdf);
    return;
  }
  if (format === "json") {
    res.setHeader("Content-Type", "application/json");
    res.setHeader("Content-Disposition", `attachment; filename="${report.framework}_compliance_report.json"`);
    res.send(JSON.stringify(report, null, 2));
    return;
  }
  res.setHeader("Content-Type", "text/csv");
  res.setHeader("Content-Disposition", `attachment; filename="${report.framework}_compliance_report.csv"`);
  res.send(complianceReportCsv(report));
}
