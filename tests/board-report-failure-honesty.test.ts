/**
 * The Board Report modal says so when the briefing could not be generated.
 *
 * WHAT THIS REPRODUCES. BoardReportModal (executive-dashboard.tsx) only ever
 * destructured `{ data: reportText, isLoading }` from its GET
 * /api/executive/report query — never `isError`/`error`. The route is
 * deliberately careful never to guess: on RiskDataUnavailable it answers 503
 * with a long, explicit plain-text body ("THIS IS NOT A LOW-RISK RESULT —
 * it is an absence of evidence", server/executiveRiskRoutes.ts) so a board
 * deck never presents an invented number as a measured one. But the client
 * never read that failure at all: once the query settled, `isLoading` was
 * false and the modal rendered its success branch regardless — an empty
 * `<pre>` next to a "Copy Report Text" button that silently did nothing
 * (handleCopy guards on a falsy reportText). A director-facing "Generate
 * Board Report" click that failed looked identical to one that produced a
 * genuinely empty report. The sibling risk-summary query on the SAME page
 * already has a dedicated `error || !data` branch for exactly this failure
 * class ("Risk posture cannot be computed... NOT a low-risk result") —
 * BoardReportModal was the one query on the page that skipped it.
 *
 * WHAT IT IS NOW. BoardReportModal destructures isError/error/refetch and
 * renders a matching failure state — XCircle, "Board briefing could not be
 * generated", the error's own message, and a Retry button — BEFORE falling
 * through to the report view, using icons (XCircle, RefreshCw) already
 * imported in the file for the sibling error state.
 *
 * HOW IT IS CHECKED, AND WHAT WAS AND WAS NOT DRIVEN LIVE:
 *   1. apiRequest's general contract — a non-2xx response becomes a
 *      rejected promise whose `.message` is a non-empty, readable string —
 *      is driven for REAL, over HTTP, against a tiny stub route mounted on
 *      the same Express app (not a re-implementation: the actual
 *      client/src/lib/queryClient.ts apiRequest is imported and called).
 *      This is the mechanism the modal's queryFn depends on.
 *   2. The untouched SUCCESS path is driven for REAL: GET
 *      /api/executive/report against a freshly seeded, empty tenant (its
 *      COUNT(*) queries return zero rows, which is valid data, not
 *      RiskDataUnavailable) returns 200 with a real report body.
 *   3. What is NOT driven live: RiskDataUnavailable itself only throws on a
 *      genuine database read failure (server/executiveRiskRoutes.ts's three
 *      try/catch blocks) — reproducing that would mean breaking the test
 *      database, which this gate will not do. Instead, section 3 pins the
 *      route's own catch block: it checks `err instanceof
 *      RiskDataUnavailable`, answers 503 (not 200), and sends a body naming
 *      the missing input and stating plainly that nothing was measured —
 *      ground truth read from the source, not a copy of the wording kept
 *      here to drift out of sync with it.
 *   4. Section 4 pins the client: the error branch is destructured and
 *      rendered ahead of the success branch, shows the real error message,
 *      and Retry calls refetch() — the same query the success path re-runs.
 *
 * Run: DATABASE_URL=… npx tsx tests/board-report-failure-honesty.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";
import { apiRequest } from "../client/src/lib/queryClient";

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
const analystA = randomUUID();

async function cleanup() {
  try {
    await pool.query(`DELETE FROM users WHERE id = $1`, [analystA]);
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [tenantA]);
  } catch { /* best effort */ }
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });

  // A minimal stub, mounted on the SAME app, that proves apiRequest's
  // general non-2xx contract without touching the database — it exercises
  // the exact function the modal calls, not a re-implementation of it.
  app.get("/__test/generic-failure", (_req, res) => {
    res.status(503).json({ message: "The report request failed for a reason a human should be told." });
  });

  const { registerRoutes } = await import("../server/routes");
  const { registerExecutiveRiskRoutes } = await import("../server/executiveRiskRoutes");
  await registerRoutes(app as any);
  registerExecutiveRiskRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const base = `http://127.0.0.1:${port}`;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`,
      [tenantA, `board-report-${S}`, `board-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA]);
    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    console.log("\n=== 1. apiRequest's contract: a failed request rejects with a non-empty, readable message ===");
    {
      let threw: any = null;
      try {
        await apiRequest(`${base}/__test/generic-failure`, "GET");
      } catch (e) {
        threw = e;
      }
      ok(threw instanceof Error, "the exact function BoardReportModal's queryFn calls rejects on a non-2xx response");
      ok(typeof threw?.message === "string" && threw.message.length > 0 && threw.message !== "undefined",
        `…with a non-empty message the UI can actually show  [${JSON.stringify(threw?.message)}]`);
      ok(/report request failed/i.test(threw?.message ?? ""),
        "…carrying the server's own curated text, not a generic status line");
    }

    console.log("\n=== 2. the untouched success path: a real, empty tenant still gets a real report ===");
    {
      const res = await apiRequest(`${base}/api/executive/report`, "GET");
      const text = await res.text();
      ok(res.status === 200, `GET /api/executive/report succeeds for a tenant with no data yet (zero rows is valid, not unavailable)  [${res.status}]`);
      ok(/^SECURITY POSTURE EXECUTIVE BRIEFING\b/.test(text), "…and returns the real report text, not the NOT AVAILABLE variant");
      ok(!/NOT AVAILABLE/.test(text), "…confirming this is genuinely the success body");
    }

    console.log("\n=== 3. the route itself never answers 200 on a data failure ===");
    {
      const routes = stripComments(read("server/executiveRiskRoutes.ts"));
      const reportRoute = routes.slice(routes.indexOf('app.get("/api/executive/report"'));
      const catchBlock = reportRoute.slice(0, reportRoute.indexOf("\n  });") + 6);
      ok(/if \(err instanceof RiskDataUnavailable\) \{/.test(catchBlock),
        "the report route's catch block still branches on RiskDataUnavailable specifically");
      ok(/res\.status\(503\)/.test(catchBlock), "…and answers 503, never 200-with-a-guess");
      ok(/NOT AVAILABLE/.test(catchBlock) && /THIS IS NOT A LOW-RISK RESULT/.test(catchBlock),
        "…the body still states plainly that nothing was measured — read from the route's own source, not a copy kept here");
    }

    console.log("\n=== 4. the modal reads that failure and shows it, ahead of the success view ===");
    {
      const page = stripComments(read("client/src/pages/executive-dashboard.tsx"));
      const modal = page.slice(page.indexOf("function BoardReportModal"), page.indexOf("// ─── Main Page"));
      ok(/const \{ data: reportText, isLoading, isError, error, refetch \} = useQuery<string>\(\{/.test(modal),
        "BoardReportModal destructures isError, error and refetch — not just data and isLoading");
      const isErrorAt = modal.indexOf(") : isError ? (");
      const successAt = modal.indexOf("<pre className=");
      ok(isErrorAt > 0 && successAt > isErrorAt, "…the isError branch is checked BEFORE the report/Copy view renders");
      const errBranch = modal.slice(isErrorAt, successAt);
      ok(/Board briefing could not be generated/.test(errBranch), "…names the failure plainly, not a blank box");
      ok(/\(error as any\)\?\.message/.test(errBranch), "…and shows the query's OWN error message, not a generic placeholder");
      ok(/onClick=\{\(\) => void refetch\(\)\}/.test(errBranch) && /Retry/.test(errBranch),
        "…with a Retry that re-runs the SAME query the success path uses (not a page reload)");
      ok(!/Copy Report Text/.test(errBranch), "…and the Copy button — which does nothing without a report — is not offered here");
    }
  } finally {
    server.close();
    await cleanup();
    await pool.end();
  }
}

main()
  .then(() => {
    console.log(`\n${"═".repeat(60)}\n  board-report-failure-honesty: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
    if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
  })
  .catch((e) => {
    console.error(e);
    process.exitCode = 1;
  });
