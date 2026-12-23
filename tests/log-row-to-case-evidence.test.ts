/**
 * A Log Search row is attached to a case as evidence in one click — and the
 * pivot from the case carries the case with it.
 *
 * WHAT THIS REPRODUCES. A case's Observables panel pivots into Log Search
 * (tests/case-observable-pivot.test.ts). The way BACK was manual: copy the
 * line, return to the case, Add Evidence, choose Log Snippet, paste, type a
 * title, save. Five interactions and a clipboard per line, for the most
 * common thing an analyst does with a search result. Nothing in Log Search
 * knew which case the analyst was working, and nothing there could write
 * evidence.
 *
 * WHAT IT IS NOW. logSearchHref(value, caseId) adds `&case=` to the deep
 * link; Log Search reads it, names the case, and the log-detail dialog's
 * "Attach to case" posts the row through POST /api/cases/:id/evidence with a
 * body built by client/src/lib/caseEvidenceFromLog.ts — the RAW line as
 * content when the row still carries one (every other field on a row is a
 * parser derivation of it), the parsed message only when it does not, the
 * query that surfaced the row in the description, and which row / when /
 * from which device in the source. A search that did not start from a case
 * offers my open cases instead.
 *
 * HOW IT IS CHECKED. Sections 1-4 drive the REAL route over HTTP with the
 * exact body the page sends — the pure function is imported and called, not
 * re-spelled — and read the rows back with SQL: the evidence row, the case's
 * evidence_count, its timeline and its triage stamp. Section 5 pins the
 * client to that contract.
 *
 * Run: DATABASE_URL=… npx tsx tests/log-row-to-case-evidence.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";
import { evidenceFromLog, caseEvidenceUrl, myOpenCasesUrl, MY_CASES_LIMIT } from "../client/src/lib/caseEvidenceFromLog";
import { logSearchHref } from "../client/src/lib/observables";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const analystA = randomUUID();
const mine = randomUUID();      // my open case — the pivot's target
const mineClosed = randomUUID(); // mine but closed — the picker must not offer it
const unowned = randomUUID();   // open, nobody's — not in MY list either
const foreign = randomUUID();   // tenant B's case

async function cleanup() {
  try {
    await pool.query(`DELETE FROM case_evidence WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM case_activities WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM cases WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM users WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [tenantA, tenantB]);
  } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  await ensureCaseTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `evidence-A-${S}`, `a-${S}@example.test`, tenantB, `evidence-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    const mk = (id: string, tenant: string, title: string, status: string, assigned: string | null, score: number) =>
      pool.query(
        `INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, assigned_to, triage_score, evidence_count, activity_count)
         VALUES ($1,$2,$3,'d',$4,'high','high','misc',$5,$6,0,0)`,
        [id, tenant, title, status, assigned, score]);
    await mk(mine, tenantA, "Beaconing from finance", "open", analystA, 70);
    await mk(mineClosed, tenantA, "Old, closed", "closed", analystA, 95);
    await mk(unowned, tenantA, "Nobody's yet", "open", null, 80);
    await mk(foreign, tenantB, "Another tenant's", "open", null, 60);

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    async function post(caseId: string, body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}${caseEvidenceUrl(caseId)}`, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsed: any; try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }
    const caseRow = async (id: string) =>
      (await pool.query(`SELECT evidence_count, activity_count, triage_score, triage_scored_at::text AS scored_at FROM cases WHERE id = $1`, [id])).rows[0];
    const evidenceRows = async (id: string) =>
      (await pool.query(`SELECT evidence_type, title, description, content, source, collected_by FROM case_evidence WHERE case_id = $1 ORDER BY created_at`, [id])).rows;

    // The row the analyst opened in Log Search. `raw` is the verbatim line;
    // `message` is the parser's much shorter summary of it.
    const rawLine = `<134>Sep 24 21:58:01 fw01 kernel: [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55 SRC=10.0.0.5 DST=203.0.113.9 LEN=60 PROTO=TCP SPT=51544 DPT=4444 SYN  -- ${S}`;
    const row = { id: `log-${S}`, timestamp: "2026-09-24T21:58:01.000Z", source: "fw01", message: "UFW BLOCK 10.0.0.5 → 203.0.113.9:4444", raw: rawLine, tenantId: tenantA };
    const query = "src_ip:10.0.0.5 AND dst_port:4444";

    console.log("\n=== 1. the body the page builds is what the route stores ===");
    const before = await caseRow(mine);
    {
      const body = evidenceFromLog(row, query);
      ok(body.evidenceType === "log_snippet", `the type is log_snippet  [${body.evidenceType}]`);
      ok(body.content === rawLine, "the content is the RAW line the device sent, not the parser's summary");
      ok(body.title.startsWith("fw01: ") && body.title.includes("UFW BLOCK"), `the title names the device and the message  [${body.title}]`);
      ok(body.description.includes(query), `the description records the query that surfaced the row  [${body.description}]`);
      ok(body.source.includes(row.id) && body.source.includes(row.timestamp) && body.source.includes("fw01"),
        `the source says which row, when, from which device  [${body.source}]`);
      const r = await post(mine, body);
      ok(r.status === 201, `POST /api/cases/:id/evidence with that body is accepted  [${r.status}]`);
      const rows = await evidenceRows(mine);
      ok(rows.length === 1 && rows[0].evidence_type === "log_snippet" && rows[0].content === rawLine,
        `…and the stored row IS that evidence — type and raw content read back from SQL  [${rows.length} row(s)]`);
      ok(rows[0]?.collected_by === analystA, "…collected by the analyst who attached it");
    }

    console.log("\n=== 2. the case knows: count, timeline, triage ===");
    {
      const after = await caseRow(mine);
      ok(after.evidence_count === before.evidence_count + 1, `evidence_count went ${before.evidence_count} → ${after.evidence_count}`);
      const act = await pool.query(`SELECT activity_type, content FROM case_activities WHERE case_id = $1 AND activity_type = 'evidence_added'`, [mine]);
      ok(act.rows.length === 1 && /UFW BLOCK/.test(act.rows[0].content), `the timeline carries an evidence_added entry naming it  [${act.rows[0]?.content?.slice(0, 60)}]`);
      ok(after.scored_at !== null && after.scored_at !== before.scored_at,
        `the case was rescored — triage_scored_at moved  [${before.scored_at} → ${after.scored_at}]`);
    }

    console.log("\n=== 3. a row with no raw payload attaches its message, never an empty string ===");
    {
      const body = evidenceFromLog({ ...row, id: `log2-${S}`, raw: null }, "");
      ok(body.content === row.message, "content falls back to the parsed message");
      ok(body.description === "Attached from Log Search", `…and with no query the description says only where it came from  [${body.description}]`);
      const r = await post(mine, body);
      ok(r.status === 201 && (await evidenceRows(mine)).length === 2, `stored as a second evidence row  [${r.status}]`);
    }

    console.log("\n=== 4. the picker's list is MY OPEN cases; another tenant's case cannot be written ===");
    {
      const res = await fetch(`http://127.0.0.1:${port}${myOpenCasesUrl(analystA)}`);
      const list = (await res.json()) as Array<{ id: string; title: string }>;
      const ids = new Set(list.map((c) => c.id));
      ok(res.status === 200 && ids.has(mine), `my open case is offered  [${res.status}, ${list.length} case(s)]`);
      ok(!ids.has(mineClosed), "…my CLOSED case is not — nothing should be attached to a case that is done");
      ok(!ids.has(unowned), "…and an open case nobody owns is not in MY list (pivot from it to attach there)");
      ok(!ids.has(foreign), "…nor another tenant's");
      ok(/limit=\d+/.test(myOpenCasesUrl(analystA)) && MY_CASES_LIMIT >= 10, `the list is bounded  [${myOpenCasesUrl(analystA)}]`);
      const r = await post(foreign, evidenceFromLog(row, query));
      ok(r.status === 404, `writing evidence to another tenant's case is refused as not found  [${r.status}]`);
      ok((await evidenceRows(foreign)).length === 0, "…and nothing was written there");
    }

    console.log("\n=== 5. the page is bound to that contract ===");
    {
      ok(logSearchHref("10.0.0.5", "case-1") === "/log-search?q=10.0.0.5&case=case-1",
        `the pivot from a case carries the case  [${logSearchHref("10.0.0.5", "case-1")}]`);
      ok(logSearchHref("10.0.0.5") === "/log-search?q=10.0.0.5",
        "…and a pivot from anywhere else is exactly what it was");
      ok(logSearchHref("x", "a b&c") === "/log-search?q=x&case=a%20b%26c", "…the case id is encoded, not injected");

      const pivots = stripComments(read("client/src/components/ObservablePivots.tsx"));
      ok(/logSearchHref\(o\.value, caseId, span\)/.test(pivots), "a chip passes the case it belongs to");
      const cd = stripComments(read("client/src/pages/case-detail.tsx"));
      ok(/<ObservablePivots\s+caseId=\{caseData\.id\}/.test(cd), "the case page hands its id to the panel");
      ok(/logSearchHref\(firstObservable\.value, caseData\.id\)/.test(cd), "…and the `s` key pivot carries it too");

      const ls = stripComments(read("client/src/pages/log-search.tsx"));
      ok(/if \(view\.case\) setFromCaseId\(view\.case\);/.test(ls), "Log Search reads the `case` parameter");
      ok(/data-testid="banner-from-case"/.test(ls) && /data-testid="link-back-to-case"/.test(ls),
        "…names the case at the top, with the way back");
      ok(/data-testid="button-attach-to-case"/.test(ls), "the log-detail dialog carries Attach to case");
      ok(/apiJson\(caseEvidenceUrl\(target\.id\), "POST", evidenceFromLog\(\{/.test(ls),
        "…which posts the body evidenceFromLog builds — the one this gate just drove — through caseEvidenceUrl");
      ok(/raw: log\.rawPayload\?\.raw == null \? null : String\(log\.rawPayload\.raw\)/.test(ls),
        "…handing over the RAW payload when the row carries one");
      ok(/queryFn: \(\) => apiJson\(myOpenCasesUrl\(userId!\)\)/.test(ls), "the picker lists my open cases through the same URL section 4 drove");
      // CC-04/M-101-04 (Hotfix Bug Assessment, 2026-10-01): this used to read
      // query={searchQuery} — the live search box, which can already hold
      // unexecuted edits (or, in Ask AI mode, the natural-language question
      // rather than the ExQL that actually produced the row) by the time a
      // row is attached. searchResults.query is the executed-query receipt.
      ok(/<AttachToCase\s+log=\{selectedLog\}/.test(ls) && /query=\{searchResults\?\.query \?\? searchQuery\}/.test(ls) && /fromCaseId=\{fromCaseId\}/.test(ls),
        "…mounted on the selected row with the query that ACTUALLY ran and the case the search came from");
      const readme = read("README.md");
      ok(/\*\*Attach to case\*\*/.test(readme) && /the way back is one click/i.test(readme), "README says so");
    }
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  log-row-to-case-evidence: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
