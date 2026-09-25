/**
 * The offense queue's row, Enter and Investigate button all open the same
 * place — the offense's page — and the page carries the work that used to
 * exist only behind a detail modal on the queue.
 *
 * WHAT THIS REPRODUCES. offenses.tsx opened a ~900-line Dialog on row click
 * (a separate copy of the record: its own Timeline, Kill Chain, Overview,
 * Artifacts, Logs, Notes, AI Summary and Causality Chain tabs, plus three more
 * dialogs for adding a note, adding an artifact and "linking" logs) while
 * Enter and the row's own Investigate button opened /offenses/:id — the real
 * page, which had DIFFERENT capabilities (a status control, Tune, Response
 * Playbook, Export, an assignee picker) and no severity control, no way to
 * view or add an artifact by hand, and no live MITRE kill-chain view. An
 * analyst clicking the row landed somewhere with different buttons than the
 * one they got from pressing Enter on it.
 *
 * WHAT IT IS NOW. The row's onClick is openCursor(idx) — the exact function
 * Enter calls — so clicking a row, pressing Enter on it, and pressing its
 * Investigate button all navigate to the same URL. The modal and its three
 * dialogs are deleted from offenses.tsx, along with the state, queries,
 * mutations and helpers that existed only to serve them. What was genuinely
 * missing on the page moved there: a severity Select beside status (same
 * PATCH /api/offenses/:id route the modal used, same frozen-offense
 * disabling), an Add Artifact dialog (POST /api/offense-artifacts, the same
 * route and fields the modal's dialog sent), and the live per-offense kill
 * chain (client/src/components/OffenseKillChain, which reads real alerts and
 * logs mapped to MITRE tactics — richer than the page's category-inferred
 * strip, and previously reachable only from the now-deleted modal's Kill
 * Chain tab).
 *
 * WHAT WAS DELIBERATELY NOT PORTED, AND WHY. The modal's "Link Logs" dialog
 * never called an API — it was static instructions telling the analyst to go
 * use Log Search — so nothing of substance was lost removing it. The modal's
 * own local AI-investigation panel posted to the same job (one-click AI
 * investigation of an offense) the page's already-mounted AiInvestigationPanel
 * covers over a different route — porting the modal's copy would have
 * recreated exactly the "two ways to do the same thing" problem this change
 * removes elsewhere. The AI Summary tab (type-selectable remediation /
 * investigation / threat-analysis reports) and the Causality Chain tab
 * (on-demand attack-chain correlation) are real, distinct capabilities with
 * no home on the page yet; they are not silently dropped, just out of this
 * change's scope — a page that changes under someone's feet mid-review is
 * worse than one that says plainly what still lives only in history.
 *
 * HOW IT IS CHECKED. Sections 1-2 drive PATCH /api/offenses/:id (severity)
 * and POST /api/offense-artifacts over HTTP — express + a stand-in session +
 * registerRoutes, a real database — and read the row back with SQL. Section 3
 * pins the queue: the row's onClick calls the same function as Enter, and
 * every symbol that existed only for the deleted modal (selectedOffense,
 * isDetailModalOpen, the three dialog-open flags, openOffenseDetail,
 * handleSeverityChange, the note/artifact/attachment mutations, the Unified
 * Timeline component) is gone from the source, not just unreferenced.
 * Section 4 pins the page: the severity control, its position before status,
 * its frozen-disable, the Add Artifact dialog wired to the real route with
 * the offense's id, and the live kill chain mounted.
 *
 * Run: DATABASE_URL=… npx tsx tests/offense-detail-is-the-record.test.ts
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

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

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

const pool = new pg.Pool({ connectionString: DATABASE_URL });

let SESSION: Record<string, any> | null = null;

const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const analystA = randomUUID();
const plain = randomUUID();   // open, low severity — severity and artifact writes land here
const frozen = randomUUID();  // closed — every field write is refused
const foreign = randomUUID(); // tenant B's offense

async function cleanup() {
  try {
    // Escalating to critical (section 1) fires the route's own
    // autoCreateCaseForOffense — real behaviour, not something this gate
    // exercises deliberately, but its case row still needs sweeping up.
    await pool.query(`DELETE FROM cases WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM offense_artifacts WHERE offense_id IN ($1,$2,$3)`, [plain, frozen, foreign]);
    await pool.query(`DELETE FROM offenses WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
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
  const { ensureCaseTables } = await import("../server/caseRoutes");
  // Escalating severity to critical/high (section 1) runs the route's own
  // fire-and-forget autoCreateCaseForOffense — real, pre-existing behaviour
  // this gate does not otherwise touch. Without the case tables it throws
  // into an uncaught rejection after the response has already gone out.
  await ensureCaseTables();
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `record-A-${S}`, `a-${S}@example.test`, tenantB, `record-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score)
       VALUES ($1,$2,'Plain offense','d','low','open','authentication','sshd',30),
              ($3,$2,'Frozen offense','d','high','closed','authentication','sshd',70),
              ($4,$5,'Somebody else''s','d','high','open','authentication','sshd',70)`,
      [plain, tenantA, frozen, foreign, tenantB]);

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    async function patch(offenseId: string, body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}/api/offenses/${offenseId}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsedBody: any; try { parsedBody = JSON.parse(text); } catch { parsedBody = { raw: text }; }
      return { status: res.status, body: parsedBody };
    }
    async function post(path: string, body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      let parsedBody: any; try { parsedBody = JSON.parse(text); } catch { parsedBody = { raw: text }; }
      return { status: res.status, body: parsedBody };
    }
    const offenseRow = async (offenseId: string) =>
      (await pool.query(`SELECT severity FROM offenses WHERE id = $1`, [offenseId])).rows[0] as { severity: string };
    const artifactRows = async (offenseId: string) =>
      (await pool.query(
        `SELECT artifact_type, value, description, source, confidence, is_malicious, tenant_id
         FROM offense_artifacts WHERE offense_id = $1`, [offenseId])).rows;

    console.log("\n=== 1. severity: the same PATCH route the modal used, now sent from the page ===");
    {
      const before = await offenseRow(plain);
      ok(before.severity === "low", "the offense starts low, so escalation is visible");
      const r = await patch(plain, { severity: "critical" });
      const after = await offenseRow(plain);
      ok(r.status === 200, `PATCH { severity: "critical" } is accepted  [${r.status}]`);
      ok(after.severity === "critical", `…and the stored severity IS critical, not a 200 over an unchanged row  [${after.severity}]`);

      const frozenAttempt = await patch(frozen, { severity: "critical" });
      ok(frozenAttempt.status === 400 && /cannot be modified/i.test(JSON.stringify(frozenAttempt.body)),
        `a closed offense refuses a severity change too — not just a status change  [${frozenAttempt.status}]`);
      ok((await offenseRow(frozen)).severity === "high", "…and its severity is untouched");

      const other = await patch(foreign, { severity: "critical" });
      ok(other.status === 404, `another tenant's offense cannot be changed: not found for this caller  [${other.status}]`);

      // The critical escalation above triggers the route's own fire-and-forget
      // autoCreateCaseForOffense AFTER the response is sent — give it a beat
      // to land so cleanup() actually finds the row it made.
      await new Promise((r) => setTimeout(r, 500));
    }

    console.log("\n=== 2. Add Artifact: the same POST route the modal's dialog used, now on the page ===");
    {
      const r = await post("/api/offense-artifacts", {
        offenseId: plain,
        artifactType: "ip_address",
        value: "203.0.113.77",
        description: "seen in the auth log",
        confidence: 90,
        isMalicious: true,
      });
      ok(r.status === 201, `the artifact is created  [${r.status}]`);
      const rows = await artifactRows(plain);
      ok(rows.length === 1, `…and exactly one row lands for this offense  [${rows.length}]`);
      const row = rows[0];
      ok(row?.value === "203.0.113.77" && row?.artifact_type === "ip_address",
        `…with the value and type the page sent  [${row?.value} / ${row?.artifact_type}]`);
      ok(row?.source === "user_added", `…stamped user_added, the same source the modal's dialog produced  [${row?.source}]`);
      ok(row?.is_malicious === true && Number(row?.confidence) === 90,
        `…and the malicious flag and confidence travelled  [${row?.is_malicious} / ${row?.confidence}]`);
      ok(row?.tenant_id === tenantA, "…tenant-stamped from the parent offense, not left null");

      const crossTenant = await post("/api/offense-artifacts", {
        offenseId: foreign, artifactType: "ip_address", value: "203.0.113.99",
      });
      ok(crossTenant.status === 404, `an artifact cannot be attached to another tenant's offense  [${crossTenant.status}]`);
      ok((await artifactRows(foreign)).length === 0, "…and nothing was written for it");

      const missing = await post("/api/offense-artifacts", { offenseId: plain });
      ok(missing.status === 400, `a value-less artifact is refused  [${missing.status}]`);
    }

    console.log("\n=== 3. the queue: one row click, one destination — the modal is gone, not just unreachable ===");
    {
      const offenses = stripComments(read("client/src/pages/offenses.tsx"));

      ok(/onClick=\{\(\) => \{ setCursor\(idx\); openCursor\(idx\); \}\}/.test(offenses),
        "the row's click handler calls openCursor(idx) — the exact function Enter calls");
      ok(/<Link href=\{`\/offenses\/\$\{offense\.id\}`\}>/.test(offenses),
        "…and the row's own Investigate button links to the same route");

      // Every symbol that existed ONLY to serve the deleted modal must be gone
      // from the source, not merely unused — a `false` flag with dead code
      // behind it is not the same claim as "the modal does not exist".
      for (const gone of [
        "selectedOffense", "isDetailModalOpen", "isNoteDialogOpen", "isArtifactDialogOpen",
        "isLinkLogsDialogOpen", "openOffenseDetail", "handleSeverityChange", "activeTab",
        "noteForm", "editingNote", "aiSummary", "aiSummaryType", "chainResult",
        "analyzeChainMutation", "createNoteMutation", "updateNoteMutation", "deleteNoteMutation",
        "deleteAttachmentMutation", "createArtifactMutation", "handleFileUpload",
        "getAttachmentsForNote", "UnifiedTimeline", "EntityDossierDialog",
      ]) {
        ok(!new RegExp(`\\b${gone}\\b`).test(offenses), `"${gone}" does not appear anywhere in offenses.tsx`);
      }

      ok(!/Offense Detail Modal/.test(offenses), "the detail modal's own marker comment is gone");
      ok(!/Link Logs Dialog/.test(offenses), "…and the non-functional Link Logs dialog with it");
      // Only one Dialog is opened from this file now — Create Offense.
      ok((offenses.match(/<Dialog open=\{/g) ?? []).length === 1,
        "exactly one Dialog is opened from this file now — Create Offense");
      ok(/const handleStatusChange = \(offenseId: string, newStatus: string\) => \{\s*updateOffenseMutation\.mutate\(\{/.test(offenses),
        "handleStatusChange calls the mutation directly — no optimistic selectedOffense branch left behind");
    }

    console.log("\n=== 4. the page: what moved here from the modal ===");
    {
      const detail = stripComments(read("client/src/pages/offense-detail.tsx"));
      const routes = stripComments(read("server/routes.ts"));

      // Severity — the same enum the route accepts, read from source rather
      // than copied, same pattern as OFFENSE_STATUSES / isFrozenStatus.
      ok(/data-testid="select-offense-severity"/.test(detail), "the page carries a severity control");
      ok(/onValueChange=\{\(v\) => setSeverity\.mutate\(v as OffenseSeverity\)\}/.test(detail),
        "…wired to the same PATCH route section 1 drove");
      ok(/disabled=\{setSeverity\.isPending \|\| isFrozenStatus\(offense\.status\)\}/.test(detail),
        "…and frozen exactly like the status control — section 1 showed the route refuses it too");
      const severityAt = detail.indexOf('data-testid="select-offense-severity"');
      const statusAt = detail.indexOf('data-testid="select-offense-status"');
      ok(severityAt > 0 && statusAt > 0 && severityAt < statusAt, "severity sits before status in the action row");

      const enumAt = routes.indexOf("includes(severity)");
      const enumLine = enumAt >= 0 ? routes.slice(routes.lastIndexOf("[", enumAt), enumAt) : "";
      const serverSeverities = [...enumLine.matchAll(/"(critical|high|medium|low)"/g)].map((m) => m[1]);
      ok(serverSeverities.length === 4, `the route's own severity enum was read from source  [${serverSeverities.join(", ")}]`);
      const optionsAt = detail.indexOf("const OFFENSE_SEVERITIES");
      const optionsSrc = optionsAt >= 0 ? detail.slice(optionsAt, detail.indexOf("];", optionsAt)) : "";
      for (const sv of serverSeverities) {
        ok(optionsSrc.includes(`{ value: "${sv}"`), `the page offers "${sv}", which the route accepts`);
      }

      // Add Artifact — the same route section 2 drove, sending this offense's id.
      ok(/data-testid="button-add-artifact"/.test(detail), "the page carries an Add Artifact action");
      ok(/apiJson\(`\/api\/offense-artifacts`, "POST", \{ \.\.\.newArtifact, offenseId: id \}\)/.test(detail),
        "…that POSTs to the exact route section 2 drove, with THIS offense's id");
      ok(/queryClient\.invalidateQueries\(\{ queryKey: \[`\/api\/offense-artifacts`, id\] \}\)/.test(detail),
        "…and refreshes the same query key IOC Enrichment reads, so the new artifact appears without a reload");

      // Live kill chain — the component the deleted modal's Kill Chain tab used.
      ok(/<OffenseKillChain offenseId=\{id!\} \/>/.test(detail),
        "the live per-offense kill chain (real alerts/logs mapped to MITRE tactics) is mounted on the page");

      const readme = read("README.md");
      ok(/And a click on the row opens the same place `Enter` does\./.test(readme),
        "README says the row and Enter open the same place now");
      ok(/the modal\nis gone, and everything it had that the page did not carries over/.test(readme),
        "…and names what the modal had that moved to the page");
    }

    console.log("\n=== 5. the page's two AI panels say, up front, how they differ ===");
    {
      // This commit's own header comment named a follow-up finding: the page
      // carries two AI-investigation panels for one job, hitting two
      // different routes, with nothing telling an analyst apart. This section
      // is that follow-up's first, safest step — label them, touch neither
      // route — pinned so it is not silently reverted by a later edit to
      // either file.
      const detail = stripComments(read("client/src/pages/offense-detail.tsx"));
      const shared = stripComments(read("client/src/components/AiInvestigationPanel.tsx"));
      ok(/Threat Investigation/.test(detail), "the local panel keeps its title");
      ok(/runs fresh each visit, not saved/.test(detail),
        "…and says, before either has run, that it is NOT the one that persists");
      ok(/Grounded in this offense's own evidence and saved to the record/.test(shared),
        "the shared panel says it IS the one that persists");
      // Both subtitles are unconditional — visible whether or not a report
      // exists yet, unlike the local panel's older empty-state text, which
      // disappears once a report is showing.
      const localSubtitleAt = detail.indexOf("runs fresh each visit, not saved");
      const localReportGateAt = detail.indexOf("{!report && !investigate.isPending && (");
      ok(localSubtitleAt > 0 && localReportGateAt > 0 && localSubtitleAt < localReportGateAt,
        "the local panel's subtitle sits above the report-gated empty state, not inside it");
    }
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  offense-detail-is-the-record: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
