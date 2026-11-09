/**
 * A scheduled compliance report is the compliance attestation.
 *
 * WHAT WAS WRONG. The schedule dialog offered "Compliance" with a framework
 * (SOC 2, PCI-DSS, HIPAA, ISO 27001, NIST CSF, GDPR) and renderScheduledPdf
 * special-cased only the vulnerability type: a "Compliance / PCI-DSS" run
 * emailed the executive briefing — a document with no controls in it — and
 * the download link behind the e-mail served the same wrong document. GDPR
 * was offered though nothing renders it, and the dialog stored "PCI-DSS"
 * while the report takes PCI_DSS.
 *
 * WHAT THIS PINS, live over the real routes: creating a compliance schedule
 * folds the framework spelling and refuses one the report cannot render; Run
 * now mints a download link that carries the framework, and that link serves
 * the attestation as PDF (the framework's control ids are in the document),
 * CSV and JSON; a legacy schedule naming GDPR is withheld with the reason
 * recorded on the row, not replaced by the briefing; the stored framework
 * folds on edit too. Source: the scheduler's type switch, the artifact link,
 * the dialog's options, the row's failure note, README.
 *
 * Run: DATABASE_URL=… npx tsx tests/scheduled-compliance-report-is-the-attestation.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/**
 * pdfkit writes each line as a TJ array of hex glyph strings (split at word
 * spacing); with the standard fonts the codes are WinAnsi, so decoding the
 * runs of one array and joining them gives the line back.
 */
function pdfText(pdf: Buffer): string {
  const s = pdf.toString("latin1");
  return [...s.matchAll(/\[((?:<[0-9a-fA-F]+>|[-\d.]+|\s)+)\]\s*TJ/g)]
    .map((m) => [...m[1].matchAll(/<([0-9a-fA-F]+)>/g)].map((h) => Buffer.from(h[1], "hex").toString("latin1")).join(""))
    .join("\n");
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 8 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const admin = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: admin, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const { initReportScheduler, stopReportScheduler } = await import("../server/reportScheduler");
  await initReportScheduler();
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const H = { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" };
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, { method, headers: H, body: body === undefined ? undefined : JSON.stringify(body) });
    const buf = Buffer.from(await res.arrayBuffer());
    let json: any = null; try { json = JSON.parse(buf.toString("utf8")); } catch { /* not json */ }
    return { status: res.status, json, buf, headers: res.headers };
  };
  const pathOf = (url: string) => { try { return new URL(url).pathname + new URL(url).search; } catch { return url; } };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `compl-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Admin',$3,'admin')`, [admin, `admin-${S}@example.test`, tenantA]);

    console.log("\n=== 1. creating a compliance schedule: the framework folds, and an unrenderable one is refused ===");
    const created = await call("POST", "/api/scheduled-reports", { name: `PCI weekly ${S}`, report_type: "compliance", framework: "PCI-DSS", schedule: "0 8 * * 1", recipients: [], format: "pdf" });
    ok(created.status === 201 && created.json?.framework === "PCI_DSS", `"PCI-DSS" is stored as PCI_DSS  [got ${created.status}, ${created.json?.framework}]`);
    const schedId: string = created.json?.id;
    const gdpr = await call("POST", "/api/scheduled-reports", { name: `GDPR ${S}`, report_type: "compliance", framework: "GDPR", schedule: "0 8 * * 1", recipients: [], format: "pdf" });
    ok(gdpr.status === 400 && /SOC2, HIPAA, PCI_DSS, NIST_CSF, ISO27001/.test(String(gdpr.json?.error)), `GDPR is refused, naming what renders  [got ${gdpr.status}: ${gdpr.json?.error}]`);
    const none = await call("POST", "/api/scheduled-reports", { name: `none ${S}`, report_type: "compliance", schedule: "0 8 * * 1", recipients: [], format: "pdf" });
    ok(none.status === 400, `…and so is a compliance schedule with no framework  [got ${none.status}]`);
    const exec = await call("POST", "/api/scheduled-reports", { name: `exec ${S}`, report_type: "executive", schedule: "0 8 * * 1", recipients: [], format: "pdf" });
    ok(exec.status === 201, `an executive schedule needs no framework  [got ${exec.status}]`);

    console.log("\n=== 2. Run now delivers the attestation, and the link it mints serves it ===");
    const run = await call("POST", `/api/scheduled-reports/${schedId}/run-now`);
    const dl: string = String(run.json?.downloadUrl ?? "");
    ok(run.status === 200 && run.json?.success === true && /\?framework=PCI_DSS$/.test(dl), `the run succeeds and its download link carries the framework  [got ${run.status}, ${dl}]`);
    const pdf = await call("GET", pathOf(dl));
    ok(pdf.status === 200 && pdf.headers.get("content-type")?.includes("application/pdf") && pdf.buf.subarray(0, 5).toString() === "%PDF-", `the link serves a PDF  [got ${pdf.status}, ${pdf.headers.get("content-type")}]`);
    ok(pdf.headers.get("x-report-framework") === "PCI_DSS" && /PCI_DSS_compliance_report\.pdf/.test(String(pdf.headers.get("content-disposition"))), "…named for the framework");
    const csvPath = pathOf(dl).replace("download.pdf", "download.csv");
    const csv = await call("GET", csvPath);
    ok(csv.status === 200 && csv.headers.get("content-type")?.includes("text/csv") && /^controlId,controlName,status,evidence,recommendation/.test(csv.buf.toString("utf8")) && /"Req 10\.2"/.test(csv.buf.toString("utf8")), `…and the same link as CSV is the control table  [got ${csv.status}]`);
    const json = await call("GET", pathOf(dl).replace("download.pdf", "download.json"));
    const ids = Array.isArray(json.json?.controls) ? json.json.controls.map((c: any) => c.controlId) : [];
    ok(json.status === 200 && json.json?.framework === "PCI_DSS" && ids.includes("Req 10.2") && ids.includes("Req 11.5"), `…and as JSON it is the report itself  [got ${json.status}, ${ids.join(" | ")}]`);
    const bare = await call("GET", pathOf(dl).replace(/\?framework=.*$/, ""));
    ok(bare.status === 200 && bare.headers.get("x-report-framework") === null, `a legacy link without the framework still answers (the briefing, as before)  [got ${bare.status}]`);

    console.log("\n=== 3. the PDF itself carries the framework's controls ===");
    const { renderComplianceReportPdf } = await import("../server/complianceReportRender");
    const { buildComplianceReport } = await import("../server/routes/productionSiem");
    const report = await buildComplianceReport(tenantA, "PCI_DSS");
    ok(report.framework === "PCI_DSS" && report.controls.length === 4 && report.controls.every((c) => ["pass", "fail", "partial"].includes(c.status)), `the builder returns the four PCI DSS controls  [got ${report.controls.length}]`);
    const raw = await renderComplianceReportPdf(report, { tenantName: `compl-${S}`, generatedBy: "gate", compress: false });
    const text = pdfText(raw);
    ok(raw.subarray(0, 5).toString() === "%PDF-" && raw.length > 4_000, `a PDF came back (${raw.length} bytes)`);
    ok(/PCI DSS COMPLIANCE REPORT/.test(text), "…titled for the framework");
    for (const id of ["Req 10.2", "Req 10.5", "Req 10.6", "Req 11.5"]) ok(text.includes(id), `…and it names control ${id}`);
    ok(/Overall score/.test(text) && /Recommendation:/.test(text), "…with the score and each control's recommendation");

    console.log("\n=== 4. a legacy schedule naming GDPR is withheld with the reason recorded, not replaced by the briefing ===");
    const legacy = randomUUID();
    await pool.query(`INSERT INTO scheduled_reports (id, tenant_id, name, report_type, framework, schedule, recipients, format) VALUES ($1,$2,$3,'compliance','GDPR','0 8 * * 1','{}','pdf')`, [legacy, tenantA, `legacy ${S}`]);
    const before = Number((await pool.query(`SELECT COUNT(*)::int AS n FROM reports WHERE tenant_id = $1`, [tenantA])).rows[0].n);
    const withheld = await call("POST", `/api/scheduled-reports/${legacy}/run-now`);
    ok(withheld.json?.success === false && /GDPR/.test(String(withheld.json?.message)) && /SOC2, HIPAA, PCI_DSS, NIST_CSF, ISO27001/.test(String(withheld.json?.message)), `Run now says why  [got ${withheld.status}: ${withheld.json?.message}]`);
    const row = (await pool.query(`SELECT last_status, last_error FROM scheduled_reports WHERE id = $1`, [legacy])).rows[0];
    ok(row?.last_status === "failed" && /GDPR/.test(String(row?.last_error)), `…the row records the failed run  [${row?.last_status}: ${String(row?.last_error).slice(0, 60)}…]`);
    const after = Number((await pool.query(`SELECT COUNT(*)::int AS n FROM reports WHERE tenant_id = $1`, [tenantA])).rows[0].n);
    ok(after === before, `…and no artifact was minted for it  [${before} → ${after}]`);

    console.log("\n=== 5. editing folds the framework too ===");
    const put = await call("PUT", `/api/scheduled-reports/${schedId}`, { framework: "nist csf" });
    ok(put.status === 200 && put.json?.framework === "NIST_CSF", `"nist csf" becomes NIST_CSF  [got ${put.status}, ${put.json?.framework}]`);
    const putBad = await call("PUT", `/api/scheduled-reports/${schedId}`, { framework: "GDPR" });
    ok(putBad.status === 400, `…and GDPR is refused on edit  [got ${putBad.status}]`);
    const putType = await call("PUT", `/api/scheduled-reports/${exec.json?.id}`, { report_type: "compliance" });
    ok(putType.status === 400, `…as is turning a framework-less schedule into a compliance one  [got ${putType.status}]`);

    console.log("\n=== 6. source ===");
    const sched = read("server/reportScheduler.ts");
    ok(/if \(isComplianceSchedule\(sched\)\) \{\s*const framework = normalizeComplianceFramework\(sched\?\.framework\);\s*if \(!framework\) \{\s*throw new ScheduleMisconfigured\(/.test(sched), "the scheduler's type switch renders a compliance schedule or withholds it");
    ok(/return renderComplianceReportPdf\(await buildComplianceReport\(tenantId, framework\), \{ tenantName, generatedBy \}\);/.test(sched), "…with the attestation builder the Compliance page uses");
    ok(/const url = publicUrlFor\(`\/api\/reports\/\$\{\(report as any\)\.id\}\/download\.\$\{fmt\}\$\{framework \? `\?framework=\$\{framework\}` : ""\}`\);/.test(sched), "the artifact's link carries the framework");
    // Both paths share executeSchedule, whose renderer dependency defaults to renderScheduledPdf —
    // one type switch, reached through one call (tests/scheduled-report-run-tells-the-truth.test.ts).
    ok((sched.match(/generateReport\(\{/g) || []).length === 1 && /render: renderScheduledPdf,/.test(sched) && (sched.match(/await deps\.render\(/g) || []).length === 1
       && /await executeSchedule\(sched, "cron"\)/.test(sched) && /await executeSchedule\(sched, "on-demand", deps\)/.test(sched),
      "both run paths still go through the one type switch");
    const dialog = read("client/src/pages/scheduled-reports.tsx");
    ok(!/value="GDPR"/.test(dialog) && !/value="PCI-DSS"/.test(dialog) && !/value="NIST-CSF"/.test(dialog), "the dialog no longer offers GDPR or the hyphenated ids");
    for (const fw of ["SOC2", "HIPAA", "PCI_DSS", "NIST_CSF", "ISO27001"]) ok(new RegExp(`<SelectItem value="${fw}">`).test(dialog), `…and offers ${fw}`);
    ok(/sched\.last_status === "failed" && sched\.last_error && \(/.test(dialog) && /data-testid="schedule-last-error"/.test(dialog), "the schedule row shows a failed run's reason");
    ok(/Compliance\*\* schedule renders the framework's control attestation/.test(read("README.md")), "README says so");
  } finally {
    stopReportScheduler();
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 7. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  scheduled-compliance-report-is-the-attestation: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
