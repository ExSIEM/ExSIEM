/** ExSIEM — release regression test. */
/**
 * AC-03 — a report download enforces the granular API-key data scope for EVERY
 * format, before any render or cached artifact is touched.
 *
 * The CSV/JSON branch of GET /api/reports/:id/download checked read:offenses /
 * read:alerts / read:logs / read:ioc / read:vulnerabilities, but the PDF branch
 * returned first. A key holding only read:analytics (enough for /api/reports,
 * denied /api/vulnerabilities) got 403 for the CSV and 200 + the vulnerability
 * findings for the PDF. The executive-briefing PDF, its one-hour cache and the
 * compliance-framework PDF sat in front of the check too, and the legacy
 * /api/reports/download/:filename PDF and POST /api/reports/executive (both the
 * executive briefing) had no data-scope check at all.
 *
 * This runs the EXACT route callbacks from the route corpus (tests/_route-callback.ts)
 * with the real keyHasScope and reportExportRequiredScopes; only the data
 * readers / renderers are doubles, and they count calls so a denial is proven to
 * happen before any tenant data is read.
 *
 * Run: npx tsx tests/report-download-enforces-data-scope.test.ts
 */
process.env.DATABASE_URL ||= "postgresql://gate:gate@127.0.0.1:1/gate_import_only";
import { sql } from "drizzle-orm";
import { loadRouteCallback, recordingResponse } from "./_route-callback";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

async function main() {
  const { keyHasScope } = await import("../server/apiKeyService");
  const { reportExportRequiredScopes } = await import("../server/reportExportScope");

  const reads: string[] = [];
  let currentReport: any = null;
  const reportPdfCache = new Map<string, { buf: Buffer; at: number }>();
  const noopLog = new Proxy({}, { get: () => () => {} });
  const bindings = {
    db: {
      select: () => ({ from: () => ({ where: () => ({ limit: async () => (currentReport ? [currentReport] : []) }) }) }),
      execute: async () => { reads.push("db.execute"); return { rows: [{ id: "row-1" }] }; },
    },
    reportsTable: { id: "id", tenantId: "tenantId" },
    sql,
    normalizeComplianceFramework: (f: unknown) => (typeof f === "string" && f ? f : null),
    storage: {
      getTenantById: async () => ({ name: "Gate Tenant" }),
      getIocEntries: async () => { reads.push("iocs"); return []; },
      getReports: async () => [{ id: "r-meta", title: "meta", type: "incident", tenantId: "t1" }],
    },
    buildVulnerabilityReport: async () => { reads.push("vulnerability-findings"); return { truncated: false, rows: [] }; },
    renderVulnerabilityReportPdf: async () => Buffer.from("%PDF-vuln"),
    vulnerabilityReportFilename: () => "vuln.pdf",
    vulnerabilityReportRows: () => [],
    VULN_REPORT_CSV_COLUMNS: ["id"],
    buildComplianceReport: async () => { reads.push("compliance-report"); return {}; },
    sendComplianceReport: (res: any) => res.status(200).send(Buffer.from("%PDF-compliance")),
    // Tenant health (server/tenantHealthReport.ts): the real type test, a recording render.
    isTenantHealthType: (t: unknown) => /^tenant[_ -]?health$/i.test(String(t ?? "").trim()),
    sendTenantHealthPdf: async (res: any) => { reads.push("tenant-health"); res.status(200).send(Buffer.from("%PDF-tenant-health")); },
    reportPdfCache,
    REPORT_PDF_TTL_MS: 3_600_000,
    REPORT_PDF_CACHE_MAX: 100,
    generateReport: async () => { reads.push("executive-briefing"); return Buffer.from("%PDF-exec"); },
    keyHasScope,
    reportExportRequiredScopes,
    routeLog: noopLog,
    auditLog: () => {},
    SecurityEvents: { DATA_EXPORT: "data_export" },
  };
  const download = loadRouteCallback<(req: any, res: any) => Promise<void>>("get", "/api/reports/:id/download:ext(.csv|.json|.pdf)?", bindings);
  const legacy = loadRouteCallback<(req: any, res: any) => Promise<void>>("get", "/api/reports/download/:filename", bindings);

  async function dl(report: any, ext: string, scopes: string[] | null, query: Record<string, string> = {}) {
    currentReport = { id: "r1", tenantId: "t1", title: "Gate report", dateRange: "2026-10-01 to 2026-10-08", ...report };
    reads.length = 0;
    const res = recordingResponse();
    const req: any = { tenantId: "t1", params: { id: "r1", ext }, query, user: { id: "u1", claims: { sub: "u1" } }, headers: {} };
    if (scopes) req.apiKey = { id: "k1", scopes };
    await download(req, res);
    return { status: res.statusCode, reads: [...reads], pdf: Buffer.isBuffer(res.body) && String(res.body).startsWith("%PDF") };
  }

  const ANALYTICS = ["read:analytics"];
  console.log("\n=== negative: read:analytics key, every format, before any read ===");
  for (const ext of [".pdf", ".csv", ".json"]) {
    const r = await dl({ type: "vulnerability" }, ext, ANALYTICS);
    ok(r.status === 403 && r.reads.length === 0, `vulnerability report ${ext} → 403, zero findings read (got ${r.status}, reads ${r.reads.join(",") || "none"})`);
  }
  for (const ext of [".pdf", ".csv"]) {
    const r = await dl({ type: "incident" }, ext, ANALYTICS);
    ok(r.status === 403 && r.reads.length === 0, `incident report ${ext} → 403, nothing read`);
  }
  reportPdfCache.set("t1:r1", { buf: Buffer.from("%PDF-cached-exec"), at: Date.now() });
  {
    const r = await dl({ type: "executive" }, ".pdf", ANALYTICS);
    ok(r.status === 403 && !r.pdf, "a CACHED executive PDF is not served to a key without the data scope");
  }
  reportPdfCache.clear();
  {
    const r = await dl({ type: "compliance" }, ".pdf", ["read:offenses"], { framework: "soc2" });
    ok(r.status === 403 && r.reads.length === 0, "compliance-framework PDF with only read:offenses → 403 (needs read:compliance)");
    const r2 = await dl({ type: "custom-anything" }, ".pdf", ["read:alerts"]);
    ok(r2.status === 403 && r2.reads.length === 0, "an unknown-type PDF (the executive briefing) is not open to an unrelated scope");
    const r3 = await dl({ type: "alert" }, ".csv", ["read:logs"]);
    ok(r3.status === 403 && r3.reads.length === 0, "alert report CSV with read:logs → 403 (unchanged behaviour)");
  }
  {
    const r = await dl({ type: "vulnerability" }, "", ANALYTICS, { format: "pdf" });
    ok(r.status === 403 && r.reads.length === 0, "?format=pdf spelling is held to the same rule");
  }

  console.log("\n=== positive controls ===");
  {
    const r = await dl({ type: "vulnerability" }, ".pdf", ["read:vulnerabilities"]);
    ok(r.status === 200 && r.pdf && r.reads.join() === "vulnerability-findings", "read:vulnerabilities key → vulnerability PDF rendered");
    const r2 = await dl({ type: "vulnerability" }, ".csv", ["read:assets"]);
    ok(r2.status === 200 && r2.reads.includes("vulnerability-findings"), "read:assets key → vulnerability CSV");
    const r3 = await dl({ type: "incident" }, ".pdf", ["read:offenses"]);
    ok(r3.status === 200 && r3.pdf && r3.reads.includes("executive-briefing"), "read:offenses key → incident PDF");
    const r4 = await dl({ type: "compliance" }, ".pdf", ["read:compliance"], { framework: "soc2" });
    ok(r4.status === 200 && r4.reads.includes("compliance-report"), "read:compliance key → compliance-framework PDF");
    // Tenant health names customers, their log sources and their open offenses: the offense scope, like the briefing.
    const th = await dl({ type: "tenant_health" }, ".pdf", ["read:offenses"]);
    ok(th.status === 200 && th.pdf && th.reads.join() === "tenant-health", "read:offenses key → tenant health PDF (and not the executive briefing)");
    const thNo = await dl({ type: "tenant_health" }, ".pdf", ANALYTICS);
    ok(thNo.status === 403 && thNo.reads.length === 0, "read:analytics key → tenant health PDF refused before anything is read");
    const r5 = await dl({ type: "vulnerability" }, ".pdf", null);
    ok(r5.status === 200 && r5.pdf, "session request (no API key, role-governed) → vulnerability PDF");
    const r6 = await dl({ type: "vulnerability" }, ".pdf", []);
    ok(r6.status === 200 && r6.pdf, "unrestricted key (no explicit scopes) → owner role governs");
    const r7 = await dl({ type: "vulnerability" }, ".pdf", ["admin"]);
    ok(r7.status === 200 && r7.pdf, "admin-scoped key → allowed");
    const r8 = await dl({ type: "custom-anything" }, ".csv", ANALYTICS);
    ok(r8.status === 200 && r8.reads.length === 0, "unknown-type CSV (report metadata only) stays open to read:analytics");
  }

  console.log("\n=== sibling: legacy /api/reports/download/:filename PDF ===");
  async function leg(filename: string, scopes: string[] | null) {
    reads.length = 0;
    const res = recordingResponse();
    const req: any = { tenantId: "t1", params: { filename }, query: {}, user: { id: "u1", claims: { sub: "u1" } }, headers: {} };
    if (scopes) req.apiKey = { id: "k1", scopes };
    await legacy(req, res);
    return { status: res.statusCode, reads: [...reads] };
  }
  let l = await leg("report.pdf", ANALYTICS);
  ok(l.status === 403 && !l.reads.includes("executive-briefing"), "read:analytics key → legacy executive PDF refused before rendering");
  l = await leg("report.pdf", ["read:offenses"]);
  ok(l.status === 200 && l.reads.includes("executive-briefing"), "read:offenses key → legacy executive PDF rendered");
  l = await leg("report.csv", ANALYTICS);
  ok(l.status === 200, "legacy CSV (report metadata list) stays open to read:analytics");

  console.log("\n=== sibling: POST /api/reports/executive (the briefing, cached an hour) ===");
  const cache = new Map<string, Buffer>();
  const exec = loadRouteCallback<(req: any, res: any) => Promise<void>>("post", "/api/reports/executive", {
    ...bindings,
    getEffectiveTenantId: (req: any) => req.tenantId,
    db: { select: () => ({ from: () => ({ where: () => ({ limit: async () => [{ name: "Gate Tenant" }] }) }) }) },
    tenantsTable: { id: "id", name: "name" },
    eq: () => true,
    CacheService: { getInstance: () => ({ get: (_n: string, k: string) => cache.get(k) ?? null, set: (_n: string, k: string, v: Buffer) => { cache.set(k, v); } }) },
    reportHistory: [] as any[],
    randomUUID: () => "uuid",
    ReportDataUnavailable: class extends Error {},
  });
  async function ex(scopes: string[] | null) {
    reads.length = 0;
    const res = recordingResponse();
    const req: any = { tenantId: "t1", body: { periodDays: 7 }, user: { id: "u1", claims: { sub: "u1" } }, headers: {} };
    if (scopes) req.apiKey = { id: "k1", scopes };
    await exec(req, res);
    return { status: res.statusCode, reads: [...reads], pdf: Buffer.isBuffer(res.body) };
  }
  let e = await ex(["manage:reports"]);
  ok(e.status === 403 && e.reads.length === 0 && !e.pdf, "manage:reports-only key → executive briefing refused before rendering");
  e = await ex(["manage:reports", "read:offenses"]);
  ok(e.status === 200 && e.pdf && e.reads.includes("executive-briefing"), "positive: manage:reports + read:offenses → briefing rendered (and cached)");
  e = await ex(["manage:reports"]);
  ok(e.status === 403 && !e.pdf, "the cached briefing is not served to the key without the data scope");
  e = await ex(null);
  ok(e.status === 200 && e.pdf, "positive: session request → briefing (role-governed)");

  console.log(`\n  report download data scope: ${passed} passed, ${failed} failed`);
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
