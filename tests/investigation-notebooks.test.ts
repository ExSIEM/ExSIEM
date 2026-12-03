/** ExSIEM — release regression test. */
/**
 * Investigation notebooks keep notes and ExQL queries in order, and each query
 * keeps what it returned when it ran.
 *
 * WHAT THIS CHECKS, through the real routes against a real database:
 *   1. an analyst creates a notebook; a viewer cannot; a client cannot plant a
 *      result on a cell (only a run writes one);
 *   2. running a query cell stores a snapshot of what the engine returned for
 *      THIS tenant — columns, rows, total, when — and a refused query stores the
 *      refusal instead of failing the notebook;
 *   3. the snapshot survives a save that leaves the query alone, and is dropped
 *      by one that changes it (a result under a different query misstates it);
 *   4. another tenant cannot read, run, list or delete it, nor link a notebook
 *      to its case;
 *   5. Markdown export carries the notes, queries and result tables;
 *   6. the run route carries search's limiter and in-flight cap, and API keys
 *      need a search or log scope to read a notebook and manage:search to run one;
 *   7. the case page lists a case's notebooks and starts a linked one, and
 *      /notebooks?open=<id> opens it with a link back to the case (rendered);
 *   8. Log Search appends the query that ran: atomically (twelve concurrent
 *      appends all kept), tenant-scoped, never with a result, within the cell
 *      limit, and not offered for a cross-tenant sweep;
 *   9. a save from an editor that loaded the notebook before an append (or
 *      another save) is refused with 409 instead of dropping it.
 *
 * Run: DATABASE_URL=… npx tsx tests/investigation-notebooks.test.ts
 */
import express from "express";
import pg from "pg";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes, randomUUID } from "node:crypto";
import { purgeTenant } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set — this gate drives the real route handlers against a real database."); process.exit(1); }
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tA = `nb-a-${S}`, tB = `nb-b-${S}`;
const analystA = randomUUID(), viewerA = randomUUID(), analystB = randomUUID();
const SRC = `nbgate-${S}`;
let SESSION: Record<string, any> | null = null;

async function main() {
  const app = express();
  app.use(express.json({ limit: "10mb" }));
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (who: string, method: string, path: string, body?: unknown) => {
    SESSION = { nativeUserId: who, loginAt: Date.now() };
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" }, body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any = null; try { json = JSON.parse(text); } catch { /* markdown or empty */ }
    return { status: res.status, body: json, text, type: res.headers.get("content-type") ?? "" };
  };

  try {
    for (const [t, n] of [[tA, "A"], [tB, "B"]]) await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, `Notebook gate ${n} ${S}`, `${t}@example.test`]);
    const user = (id: string, t: string, role: string) => pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Gate','User',$3,$4)`, [id, `${id}@example.test`, t, role]);
    await user(analystA, tA, "analyst"); await user(viewerA, tA, "viewer"); await user(analystB, tB, "analyst");
    for (const [t, host] of [[tA, "host-a1"], [tA, "host-a2"], [tA, "host-a3"], [tB, "host-b-secret"]]) {
      await pool.query(`INSERT INTO security_logs (tenant_id, source, level, message, category, "user", timestamp) VALUES ($1,$2,'warning',$3,'auth',$4, now() - interval '1 hour')`, [t, SRC, `failed login on ${host} | pipe`, host]);
    }
    // `cases` is created lazily by the app; on a fresh database nothing has yet.
    await (await import("../server/caseRoutes")).ensureCaseTables();
    const caseA = (await pool.query(`INSERT INTO cases (tenant_id, title) VALUES ($1,'Case A') RETURNING id`, [tA])).rows[0].id;
    const caseB = (await pool.query(`INSERT INTO cases (tenant_id, title) VALUES ($1,'Case B') RETURNING id`, [tB])).rows[0].id;

    console.log("\n── 1. create ──");
    const cells = [
      { id: "n1", type: "markdown", source: "Hypothesis: a password spray against the A hosts." },
      { id: "q1", type: "query", source: `logs source=${SRC} | head 10`, timeRange: "24h" },
      { id: "q2", type: "query", source: `logs source=${SRC} | nosuchcommand`, timeRange: "24h" },
    ];
    ok((await api(viewerA, "POST", "/api/notebooks", { title: "x", cells })).status === 403, "a viewer cannot create a notebook");
    const planted = await api(analystA, "POST", "/api/notebooks", { title: "x", cells: [{ ...cells[0], result: { ranAt: "2020-01-01", query: "q", total: 9, columns: [], rows: [], truncated: false, error: null } }] });
    ok(planted.status === 400, `a markdown cell carrying a result is refused  [${planted.status}]`);
    ok((await api(analystA, "POST", "/api/notebooks", { title: "x", cells: [cells[0], cells[0]] })).status === 400, "a cell id used twice is refused");
    ok((await api(analystA, "POST", "/api/notebooks", { title: "x", caseId: caseB })).status === 400, "a notebook cannot link to another tenant's case");
    const c = await api(analystA, "POST", "/api/notebooks", { title: `Spray ${S}`, caseId: caseA, cells: [cells[0], { ...cells[1], result: { ranAt: "2020-01-01T00:00:00Z", query: "forged", total: 999, columns: ["x"], rows: [{ x: 1 }], truncated: false, error: null } }, cells[2]] });
    ok(c.status === 201 && c.body?.id, `an analyst creates one linked to their case  [${c.status}]`);
    const id = c.body?.id;
    ok(c.body?.cells?.[1]?.result === null, "a result sent by the client is not kept: only a run writes one");

    console.log("\n── 2. run ──");
    const r1 = await api(analystA, "POST", `/api/notebooks/${id}/cells/q1/run`);
    const snap = r1.body?.result;
    ok(r1.status === 200 && snap && snap.error === null, `the query cell runs  [${r1.status} ${snap?.error ?? ""}]`);
    const hosts = JSON.stringify(snap?.rows ?? []);
    ok(snap?.total === 3 && snap.rows.length === 3, `its snapshot holds this tenant's 3 events  [total=${snap?.total} rows=${snap?.rows?.length}]`);
    ok(!hosts.includes("host-b-secret"), "…and none of the other tenant's");
    ok(Array.isArray(snap?.columns) && snap.columns.length > 0 && typeof snap.ranAt === "string" && snap.query.includes(SRC), "…with its columns, when it ran, and the query as run");
    const r2 = await api(analystA, "POST", `/api/notebooks/${id}/cells/q2/run`);
    ok(r2.status === 200 && typeof r2.body?.result?.error === "string" && r2.body.result.rows.length === 0, `a query the engine refuses stores the refusal  [${r2.status} ${r2.body?.result?.error ?? ""}]`);
    ok((await api(analystA, "POST", `/api/notebooks/${id}/cells/n1/run`)).status === 400, "a note does not run");
    ok((await api(analystA, "POST", `/api/notebooks/${id}/cells/nope/run`)).status === 404, "an unknown cell is a 404");
    const stored = (await pool.query(`SELECT cells FROM investigation_notebooks WHERE id = $1`, [id])).rows[0].cells;
    ok(stored[1]?.result?.total === 3, "the snapshot is stored with the notebook");

    console.log("\n── 3. save keeps a snapshot only under its own query ──");
    const strip = (cs: any[]) => cs.map(({ result, ...x }: any) => x);
    const s1 = await api(analystA, "PUT", `/api/notebooks/${id}`, { title: `Spray ${S}`, caseId: caseA, cells: strip([...stored, { id: "n2", type: "markdown", source: "Three hosts, one source: spray confirmed." }]) });
    ok(s1.status === 200 && s1.body.cells[1].result?.total === 3 && s1.body.cells.length === 4, "a save that leaves the query alone keeps its snapshot");
    const edited = strip(s1.body.cells).map((x: any) => (x.id === "q1" ? { ...x, source: `${x.source} | where host=host-a1` } : x));
    const s2 = await api(analystA, "PUT", `/api/notebooks/${id}`, { title: `Spray ${S}`, cells: edited });
    ok(s2.status === 200 && s2.body.cells[1].result === null, "a save that changes the query drops its snapshot");
    ok(s2.body.caseId === caseA, "…and a save without caseId keeps the case link");
    const tr = strip(s1.body.cells).map((x: any) => (x.id === "q1" ? { ...x, timeRange: "7d" } : x));
    await api(analystA, "POST", `/api/notebooks/${id}/cells/q1/run`);
    const s3 = await api(analystA, "PUT", `/api/notebooks/${id}`, { title: `Spray ${S}`, cells: tr });
    ok(s3.body?.cells?.[1]?.result === null, "…as does one that changes its time range");
    await api(analystA, "PUT", `/api/notebooks/${id}`, { title: `Spray ${S}`, cells: strip(s1.body.cells) });
    await api(analystA, "POST", `/api/notebooks/${id}/cells/q1/run`);

    console.log("\n── 4. tenant isolation ──");
    ok((await api(analystB, "GET", `/api/notebooks/${id}`)).status === 404, "another tenant cannot read it");
    ok((await api(analystB, "POST", `/api/notebooks/${id}/cells/q1/run`)).status === 404, "…or run its cells");
    ok((await api(analystB, "GET", `/api/notebooks/${id}/export.md`)).status === 404, "…or export it");
    ok(!JSON.stringify((await api(analystB, "GET", "/api/notebooks")).body).includes(id), "…or see it in a list");
    ok((await api(analystB, "DELETE", `/api/notebooks/${id}`)).status === 404, "…or delete it");
    ok((await api(analystA, "PUT", `/api/notebooks/${id}`, { title: "t", caseId: caseB })).status === 400, "its owner cannot relink it to another tenant's case");
    const listed = await api(analystA, "GET", `/api/notebooks?caseId=${caseA}`);
    ok(listed.status === 200 && listed.body.some((n: any) => n.id === id && n.cellCount === 4), "the case's notebooks list it");

    console.log("\n── 5. Markdown export ──");
    const md = await api(analystA, "GET", `/api/notebooks/${id}/export.md`);
    ok(md.status === 200 && md.type.startsWith("text/markdown"), `export is Markdown  [${md.status} ${md.type}]`);
    ok(md.text.startsWith(`# Spray ${S}`) && md.text.includes("Hypothesis: a password spray") && md.text.includes("spray confirmed"), "…with the title and the notes, in order");
    ok(md.text.includes("```exql") && md.text.includes(`logs source=${SRC} | head 10`), "…the queries as fenced blocks");
    ok(/_Run at [^:]+.*: 3 result\(s\)/.test(md.text) && md.text.includes("host-a2"), "…and each result's count and table");
    ok(md.text.includes("\\|") && !md.text.includes("failed login on host-a1 | pipe"), "…with a | inside a value escaped, so the table holds");
    ok(/_Refused at .*_/.test(md.text), "…and a refused query says so");

    console.log("\n── 6. limits and deletion ──");
    const src = readFileSync(join(ROOT, "server/routes/notebooks.ts"), "utf8");
    const keys = await import("../server/apiKeyService");
    const run = "/api/notebooks/abc/cells/q1/run";
    ok(!keys.keyAllowsWriteToPath(["write:logs"], run), "an ingest key (write:logs) cannot run a notebook query — the run answers with log rows");
    ok(keys.keyAllowsWriteToPath(["manage:search"], run) && keys.keyAllowsWriteToPath(["manage:search"], "/api/notebooks"), "…a manage:search key can create and run one");
    ok(!keys.keyAllowsReadToPath(["read:alerts"], "/api/notebooks/abc/export.md") && !keys.keyAllowsReadToPath(["read:alerts"], "/api/notebooks"), "a key without a search or log read scope cannot read notebooks or their export");
    ok(keys.keyAllowsReadToPath(["read:search"], "/api/notebooks/abc") && keys.keyAllowsReadToPath(["read:logs"], "/api/notebooks"), "…read:search and read:logs can");
    ok(/"\/api\/notebooks\/:id\/cells\/:cellId\/run", exqlSearchLimiter, isAuthenticated, requireAnalyst, exqlInFlightCap, enforceTenantIsolation/.test(src), "the run route carries search's limiter and in-flight cap");
    ok((await api(analystA, "DELETE", `/api/notebooks/${id}`)).status === 204, "the owner's analyst deletes it");
    ok((await pool.query(`SELECT 1 FROM investigation_notebooks WHERE id = $1`, [id])).rowCount === 0, "…and it is gone");

    console.log("\n── 7. reached from the case ──");
    {
      const React = (await import("react")).default;
      (globalThis as any).React = React; // the client is compiled for the classic runtime under tsx
      const { renderToStaticMarkup } = await import("react-dom/server");
      const { QueryClient, QueryClientProvider } = await import("@tanstack/react-query");
      const { Router } = await import("wouter");
      const { CaseNotebooksCard } = await import("../client/src/components/cases/CaseNotebooksCard");
      const NotebooksPage = (await import("../client/src/pages/notebooks")).default;
      const render = (qc: any, el: any, path: string, search = "") => renderToStaticMarkup(
        React.createElement(QueryClientProvider, { client: qc }, React.createElement(Router, { ssrPath: path, ssrSearch: search }, el)));
      const fresh = () => new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false, queryFn: async () => null } } });

      const qc1 = fresh();
      qc1.setQueryData(["/api/notebooks", "case", "case-1"], [{ id: "nb-1", title: "Spray write-up", cellCount: 3, updatedAt: new Date().toISOString() }]);
      const card = render(qc1, React.createElement(CaseNotebooksCard, { caseId: "case-1", caseTitle: "Spray" }), "/cases/case-1");
      ok(card.includes("Spray write-up") && card.includes('href="/notebooks?open=nb-1"'), "the case page lists its notebooks, each linking to the notebook itself");
      ok(card.includes('data-testid="button-case-new-notebook"'), "…and offers a new notebook already linked to the case");
      const cardSrc = readFileSync(join(ROOT, "client/src/components/cases/CaseNotebooksCard.tsx"), "utf8");
      ok(/caseId,\s*\n\s*cells:/.test(cardSrc) && /`\/api\/notebooks\?caseId=\$\{encodeURIComponent\(caseId\)\}`/.test(cardSrc), "…created with the case id, listed by the case id");
      const qc2 = fresh();
      qc2.getQueryCache().build(qc2, { queryKey: ["/api/notebooks", "case", "case-1"] }).setState({ status: "error", error: new Error("403"), data: undefined } as any);
      ok(render(qc2, React.createElement(CaseNotebooksCard, { caseId: "case-1", caseTitle: "Spray" }), "/cases/case-1") === "", "a role that cannot read notebooks sees no card");
      ok(readFileSync(join(ROOT, "client/src/pages/case-detail.tsx"), "utf8").includes("<CaseNotebooksCard caseId={caseData.id}"), "the case page renders the card");

      const qc3 = fresh();
      qc3.setQueryData(["/api/notebooks"], [{ id: "nb-1", title: "Spray write-up", caseId: "case-1", cellCount: 1, updatedAt: new Date().toISOString() }]);
      qc3.setQueryData(["/api/notebooks", "nb-1"], { id: "nb-1", title: "Spray write-up", caseId: "case-1", cells: [{ id: "m", type: "markdown", source: "note" }], updatedAt: new Date().toISOString() });
      const page = render(qc3, React.createElement(NotebooksPage, { embedded: true }), "/notebooks", "open=nb-1");
      ok(page.includes('data-testid="input-notebook-title"') && !page.includes("Pick a notebook"), "/notebooks?open=<id> opens that notebook");
      const closed = render(qc3, React.createElement(NotebooksPage, { embedded: true }), "/notebooks", "");
      ok(closed.includes("Pick a notebook"), "…and without ?open= none is open (so the check above is not vacuous)");
      ok(page.includes('href="/cases/case-1"'), "…and a linked notebook links back to its case");
    }

    console.log("\n── 8. added to from Log Search ──");
    {
      const nb = (await api(analystA, "POST", "/api/notebooks", { title: `Append ${S}`, cells: [{ id: "m0", type: "markdown", source: "start" }] })).body;
      const q = `logs source=${SRC} | head 10`;
      ok((await api(viewerA, "POST", `/api/notebooks/${nb.id}/cells`, { type: "query", source: q })).status === 403, "a viewer cannot append");
      ok((await api(analystB, "POST", `/api/notebooks/${nb.id}/cells`, { type: "query", source: q })).status === 404, "another tenant's analyst cannot append to it");
      ok((await api(analystA, "POST", `/api/notebooks/${nb.id}/cells`, { type: "query", source: q, result: { total: 9 } })).status === 400, "an appended cell cannot carry a result");
      const a1 = await api(analystA, "POST", `/api/notebooks/${nb.id}/cells`, { type: "query", source: q });
      ok(a1.status === 201 && /^c[a-z0-9]+$/.test(a1.body?.id ?? "") && a1.body?.result === null, `an analyst appends a query cell; the server names it  [${a1.status}]`);
      // Twelve appends at once, beside a stale full save: none of the appends may be lost to each other.
      const many = await Promise.all(Array.from({ length: 12 }, (_, i) => api(analystA, "POST", `/api/notebooks/${nb.id}/cells`, { type: "markdown", source: `note ${i}` })));
      ok(many.every((r) => r.status === 201), "twelve concurrent appends all answer 201");
      const after = (await api(analystA, "GET", `/api/notebooks/${nb.id}`)).body;
      const sources = (after?.cells ?? []).map((x: any) => x.source);
      ok(after?.cells?.length === 14 && sources[0] === "start" && sources[1] === q, `…and all are kept, after the cells already there  [${after?.cells?.length}]`);
      ok(new Set((after?.cells ?? []).map((x: any) => x.id)).size === 14, "…each with its own id");
      const run = await api(analystA, "POST", `/api/notebooks/${nb.id}/cells/${a1.body?.id}/run`);
      ok(run.status === 200 && run.body?.result?.total === 3, `the appended query runs in the notebook and keeps its snapshot  [${run.status} total=${run.body?.result?.total}]`);
      await pool.query(`UPDATE investigation_notebooks SET cells = (SELECT jsonb_agg(jsonb_build_object('id','f'||g,'type','markdown','source','x')) FROM generate_series(1,200) g) WHERE id = $1`, [nb.id]);
      const full = await api(analystA, "POST", `/api/notebooks/${nb.id}/cells`, { type: "markdown", source: "one too many" });
      ok(full.status === 409, `a notebook at the cell limit refuses another  [${full.status}]`);
      ok((await api(analystA, "POST", `/api/notebooks/no-such-${S}/cells`, { type: "markdown", source: "x" })).status === 404, "an unknown notebook is 404");

      const ls = readFileSync(join(ROOT, "client/src/pages/log-search.tsx"), "utf8");
      ok(/!searchResults\.sweep && getSelectedTenant\(\) !== "all"[^\n]*\n\s*<AddToNotebookDialog query=\{searchResults\.query\}/.test(ls), "Log Search offers it for the query that ran, and not for a sweep or the all-tenants view");
      const React = (await import("react")).default;
      const { renderToStaticMarkup } = await import("react-dom/server");
      const { QueryClient, QueryClientProvider } = await import("@tanstack/react-query");
      const { Router } = await import("wouter");
      const { AddToNotebookDialog } = await import("../client/src/components/notebooks/AddToNotebookDialog");
      const wrap = (c: any) => React.createElement(QueryClientProvider, { client: c }, React.createElement(Router, { ssrPath: "/search" }, React.createElement(AddToNotebookDialog, { query: q })));
      const qc = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } });
      qc.setQueryData(["/api/notebooks"], [{ id: "nb-1", title: "Spray" }]);
      ok(renderToStaticMarkup(wrap(qc)).includes('data-testid="button-add-to-notebook"'), "the button renders for a role that can read notebooks");
      const qcE = new QueryClient({ defaultOptions: { queries: { retry: false, enabled: false } } });
      qcE.getQueryCache().build(qcE, { queryKey: ["/api/notebooks"] }).setState({ status: "error", error: new Error("403"), data: undefined } as any);
      ok(renderToStaticMarkup(wrap(qcE)) === "", "…and not for one that cannot");
      await pool.query(`DELETE FROM investigation_notebooks WHERE id = $1`, [nb.id]);
    }

    console.log("\n── 9. a stale editor cannot drop what was added since ──");
    {
      const nb = (await api(analystA, "POST", "/api/notebooks", { title: `Stale ${S}`, cells: [{ id: "m0", type: "markdown", source: "start" }] })).body;
      const opened = (await api(analystA, "GET", `/api/notebooks/${nb.id}`)).body; // the editor loads it
      const added = await api(analystA, "POST", `/api/notebooks/${nb.id}/cells`, { type: "query", source: `logs source=${SRC}` }); // Log Search, another tab
      const afterAppend = (await api(analystA, "GET", `/api/notebooks/${nb.id}`)).body;
      ok(Math.abs(Date.parse(afterAppend?.updatedAt) - Date.now()) < 60_000, `an append's updatedAt reads back as now (the pool pins sessions to UTC, server/db.ts)  [${afterAppend?.updatedAt}]`);
      const stale = await api(analystA, "PUT", `/api/notebooks/${nb.id}`, { title: "edited", cells: opened.cells, baseUpdatedAt: opened.updatedAt });
      ok(stale.status === 409, `saving the editor's older copy is refused  [${stale.status}]`);
      const kept = (await api(analystA, "GET", `/api/notebooks/${nb.id}`)).body;
      ok(kept?.cells?.length === 2 && kept.cells[1].id === added.body?.id && kept.title === `Stale ${S}`, "…and the appended cell and the title are as they were");
      const fresh = await api(analystA, "PUT", `/api/notebooks/${nb.id}`, { title: "edited", cells: kept.cells, baseUpdatedAt: kept.updatedAt });
      ok(fresh.status === 200 && fresh.body?.title === "edited", `a save from the current copy goes through  [${fresh.status}]`);
      const again = await api(analystA, "PUT", `/api/notebooks/${nb.id}`, { title: "edited twice", cells: kept.cells, baseUpdatedAt: fresh.body?.updatedAt });
      ok(again.status === 200, `…and so does the next one, from what that save returned  [${again.status}]`);
      ok((await api(analystA, "PUT", `/api/notebooks/${nb.id}`, { title: "no base", baseUpdatedAt: "yesterday" })).status === 400, "a baseUpdatedAt that is not a timestamp is refused");
      ok((await api(analystA, "PUT", `/api/notebooks/${nb.id}`, { title: "no base" })).status === 200, "a client that sends no baseUpdatedAt still saves (last write wins, as documented)");
      ok(/baseUpdatedAt: data\?\.updatedAt/.test(readFileSync(join(ROOT, "client/src/pages/notebooks.tsx"), "utf8")), "the notebook editor sends the copy it loaded");
      await pool.query(`DELETE FROM investigation_notebooks WHERE id = $1`, [nb.id]);
    }
  } finally {
    server.close();
    for (const t of [tA, tB]) await purgeTenant(pool, t).catch(() => {});
    await pool.end().catch(() => {});
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} investigation-notebooks: ${passed} passed, ${failed} failed`);
    if (failed) { for (const x of failures) console.log(`  - ${x.split("\n")[0]}`); process.exit(1); }
    process.exit(0);
  });
