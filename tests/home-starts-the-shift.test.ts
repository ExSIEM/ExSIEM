/**
 * The landing page starts the shift from the real queue.
 *
 * WHAT THIS REPRODUCES. An analyst lands on the Operations Center. It showed
 * offenses — the raw detections — and nothing about the case queue that the
 * rest of the product ranks (triage score), assigns and times (SLA). So the
 * first screen of a shift could not say "you have three, two are waiting, one
 * breaches within the hour", and the analyst went to /cases to find out. That
 * click should not exist.
 *
 * HOW IT IS CHECKED. client/src/lib/shiftQueue.ts is the source of the exact
 * requests the panel issues. This gate DRIVES those requests against the real
 * registered routes and a real database (express + a stand-in session +
 * registerRoutes + registerCaseRoutes), so the page's questions are answered
 * by the server's own filters, not by a copy of them:
 *
 *   1. "Mine" is mine — assigned to me, open, highest triage score first.
 *   2. "Waiting" is a COUNT, from X-Total-Count, not the length of a one-row
 *      page — and it does not include closed or already-owned cases.
 *   3. "At risk" is the four-hour SLA runway: a case breaching in two hours is
 *      in it, one breaching tomorrow is not, one already breached is not.
 *   4. Take next claims the highest-scoring unassigned case for me and the
 *      counts move accordingly: waiting −1, mine +1.
 *   5. Another tenant's cases appear in none of the three.
 *   6. The page uses these functions, mounts the panel ABOVE the offense list,
 *      and follows a taken case to its page.
 *   7. "All at risk" actually opens the SLA-at-risk tab. It used to link to
 *      /cases?sla=at_risk — "sla" is the internal API param cases.tsx builds
 *      FROM its tab state (server/routes.ts's ?sla= filter), not a key the
 *      page's own URL-state decoder (CASE_QUEUE_SPEC) reads on mount; that
 *      decoder only knows "tab". The link landed on the default Active tab,
 *      same class of bug as the MITRE Coverage and Vulnerability Overview
 *      dead deep links fixed earlier — a query string the destination never
 *      reads at all.
 *
 * Run: DATABASE_URL=… npx tsx tests/home-starts-the-shift.test.ts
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
import { shiftQueries, readTotal, SHIFT_LIST_LIMIT } from "../client/src/lib/shiftQueue";
import { decodeQueueState, CASE_QUEUE_SPEC } from "../client/src/lib/queueUrlState";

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
const tenantA = randomUUID(), tenantB = randomUUID();
const me = randomUUID(), colleague = randomUUID(), stranger = randomUUID();
const mineHigh = randomUUID(), mineLow = randomUUID(), mineClosed = randomUUID();
const waitTop = randomUUID(), waitSoon = randomUUID(), waitLater = randomUUID(), waitBreached = randomUUID();
const theirs = randomUUID(), colleagues = randomUUID();

async function cleanup() {
  try {
    await pool.query(`DELETE FROM case_activities WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM cases WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM users WHERE tenant_id IN ($1,$2)`, [tenantA, tenantB]);
    await pool.query(`DELETE FROM tenants WHERE id IN ($1,$2)`, [tenantA, tenantB]);
  } catch { /* best effort */ }
}

async function main() {
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  await ensureCaseTables();
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `shift-A-${S}`, `a-${S}@example.test`, tenantB, `shift-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role)
       VALUES ($1,$2,'Me','Analyst',$3,'analyst'), ($4,$5,'Col','League',$3,'analyst'), ($6,$7,'Other','Tenant',$8,'analyst')`,
      [me, `me-${S}@example.test`, tenantA, colleague, `col-${S}@example.test`, stranger, `str-${S}@example.test`, tenantB]);
    const mk = (id: string, tenant: string, title: string, status: string, assigned: string | null, score: number, sla: string | null) =>
      pool.query(
        `INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, assigned_to, triage_score, sla_deadline)
         VALUES ($1,$2,$3,'d',$4,'high','high','misc',$5,$6,${sla === null ? "NULL" : sla})`,
        [id, tenant, title, status, assigned, score]);
    await mk(mineHigh, tenantA, "mine — high", "open", me, 80, null);
    await mk(mineLow, tenantA, "mine — low", "in_progress", me, 20, null);
    await mk(mineClosed, tenantA, "mine — closed", "closed", me, 99, null);
    await mk(waitTop, tenantA, "waiting — top", "open", null, 90, null);
    await mk(waitSoon, tenantA, "waiting — breaches in 2h", "open", null, 50, "NOW() + INTERVAL '2 hours'");
    await mk(waitLater, tenantA, "waiting — breaches tomorrow", "open", null, 40, "NOW() + INTERVAL '26 hours'");
    await mk(waitBreached, tenantA, "waiting — already breached", "open", null, 30, "NOW() - INTERVAL '1 hour'");
    await mk(colleagues, tenantA, "colleague's", "open", colleague, 70, null);
    await mk(theirs, tenantB, "another tenant's", "open", null, 95, "NOW() + INTERVAL '1 hour'");

    SESSION = { nativeUserId: me, loginAt: Date.now() };
    const get = async (path: string) => {
      const res = await fetch(`http://127.0.0.1:${port}${path}`);
      const body = await res.json().catch(() => null);
      return { status: res.status, body, headers: res.headers };
    };
    const post = async (path: string) => {
      const res = await fetch(`http://127.0.0.1:${port}${path}`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
      return { status: res.status, body: await res.json().catch(() => null) };
    };
    const q = shiftQueries(me);
    const ids = (rows: any[]) => (rows ?? []).map((r) => r.id);

    console.log("\n=== 1. mine is mine, open, highest score first ===");
    {
      const r = await get(q.mine);
      ok(r.status === 200, `the request the page issues is served  [${r.status}] ${q.mine}`);
      ok(JSON.stringify(ids(r.body)) === JSON.stringify([mineHigh, mineLow]),
        `…my two OPEN cases, ranked by triage score — not the closed one, not the colleague's  [${ids(r.body).length} rows]`);
      ok(r.body.length <= SHIFT_LIST_LIMIT, `…capped at the panel's ${SHIFT_LIST_LIMIT}`);
    }

    console.log("\n=== 2. waiting is a count from SQL, not the length of a one-row page ===");
    {
      const r = await get(q.waiting);
      const total = readTotal(r as any);
      ok(r.body.length === 1, `the page asks for ONE row  [${r.body.length}]`);
      ok(total === 4, `…and the header says how many are really waiting  [X-Total-Count ${total}: top, soon, later, breached]`);
      ok(readTotal({ headers: { get: () => null } }) === 0 && readTotal({ headers: { get: () => "NaN" } }) === 0,
        "a missing or unreadable header reads as 0, never NaN on the badge");
    }

    console.log("\n=== 3. at risk is the four-hour runway ===");
    {
      const r = await get(q.atRisk);
      ok(JSON.stringify(ids(r.body)) === JSON.stringify([waitSoon]),
        `only the case breaching in two hours — not tomorrow's, not the one already breached  [${ids(r.body).length} row(s)]`);
    }

    console.log("\n=== 4. take next claims the top of the pool for me, and the counts move ===");
    {
      const r = await post("/api/cases/take-next");
      ok(r.status === 200 && r.body?.taken?.id === waitTop,
        `the highest-scoring unassigned case is the one taken  [${r.body?.taken?.title}]`);
      const owner = (await pool.query(`SELECT assigned_to, status FROM cases WHERE id = $1`, [waitTop])).rows[0];
      ok(owner.assigned_to === me, "…and it is really mine now");
      const w = readTotal((await get(q.waiting)) as any);
      const mineNow = (await get(q.mine)).body as Array<{ id: string; triageScore?: number }>;
      const m = ids(mineNow);
      ok(w === 3, `waiting fell by one  [${w}]`);
      ok(m.includes(waitTop) && m.length === 3,
        `…and it joined my list, which grew by one  [${m.length}, capped at ${SHIFT_LIST_LIMIT}]`);
      // The claim RESCORES the case from its real factors, so the hand-set 90
      // does not survive it — and that is correct. What must hold is the
      // ordering rule: my list is ranked by the score the server actually
      // stored, highest first. Read those back and compare.
      const stored = (await pool.query(`SELECT id, triage_score FROM cases WHERE id = ANY($1)`, [m])).rows;
      const scoreOf = (id: string) => Number(stored.find((r: any) => r.id === id)?.triage_score ?? -1);
      const ranked = [...m].sort((a, b) => scoreOf(b) - scoreOf(a));
      ok(JSON.stringify(m) === JSON.stringify(ranked),
        `…ranked by the STORED triage score, highest first  [${m.map((id) => scoreOf(id)).join(" ≥ ")}]`);
      ok(mineNow.every((c) => typeof c.triageScore === "number" && c.triageScore === scoreOf(c.id)),
        "…and the score the panel prints is the one the queue sorts on");
    }

    console.log("\n=== 5. another tenant's cases appear in none of the three ===");
    {
      const all = [...ids((await get(q.mine)).body), ...ids((await get(q.waiting)).body), ...ids((await get(q.atRisk)).body)];
      ok(!all.includes(theirs), "the other tenant's case — unassigned, high score, one hour to breach — is invisible here");
    }

    console.log("\n=== 6. the page asks these questions first, and follows a taken case ===");
    {
      const home = stripComments(read("client/src/pages/home.tsx"));
      ok(/const q = myUserId \? shiftQueries\(myUserId\) : null;/.test(home), "the panel builds its requests from shiftQueries()");
      ok(/readTotal\(await apiRequest\(q!\.waiting, "GET"\)\)/.test(home), "…reads the waiting count from the header, not the page length");
      ok(/apiJson<ShiftCase\[\]>\(q!\.mine\)/.test(home) && /apiJson<ShiftCase\[\]>\(q!\.atRisk\)/.test(home), "…and lists mine and at-risk from the same module");
      const panelAt = home.indexOf("<YourShift ");
      const offensesAt = home.indexOf("Priority Offenses");
      ok(panelAt > 0 && offensesAt > panelAt, "the shift panel is mounted ABOVE the offense list");
      ok(/setLocation\(`\/cases\/\$\{data\.taken\.id\}`\)/.test(home), "Take next opens the case it claimed");
      ok(/data-testid="button-shift-take-next"/.test(home) && /"\/api\/cases\/take-next", "POST"/.test(home),
        "…through the same locking claim the queue page uses");
      ok(/\/api\/offenses\/counts/.test(home), "the offense KPI cards still read the counts aggregate (the existing pin)");
    }

    console.log("\n=== 7. \"All at risk\" opens the tab the queue actually reads ===");
    {
      const home = stripComments(read("client/src/pages/home.tsx"));
      ok(/<Link href="\/cases\?tab=at_risk">/.test(home), "the link uses ?tab=at_risk — the key cases.tsx's decoder reads");
      ok(!/\/cases\?sla=at_risk/.test(home), "…not ?sla=at_risk, which the decoder does not have a field for and silently drops");
      ok(decodeQueueState("?tab=at_risk", CASE_QUEUE_SPEC).tab === "at_risk",
        "…and that URL really does decode to the at_risk tab, through the same helper the queue page calls on mount");
      ok(decodeQueueState("?sla=at_risk", CASE_QUEUE_SPEC).tab === "active",
        "…while the old link's URL decoded to the default Active tab — proving the old link was dead, not just untidy");
    }
  } finally {
    await cleanup();
    server.close();
    await pool.end();
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} home-starts-the-shift: ${passed} passed, ${failed} failed`);
  if (failures.length) for (const f of failures) console.log(`   - ${f}`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch(async (e) => { console.error(e); await cleanup(); process.exit(1); });
