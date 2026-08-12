/**
 * Four telemetry endpoints answered a failed query with confident zeros.
 *
 *     } catch (err: any) {
 *       missingLog.error(`GET /metrics/eps failed: …`);
 *       res.json({ current: 0, eps: 0 });          // HTTP 200
 *     }
 *
 * `eps: 0` is the most dangerous zero in the product. It does not read as
 * "unknown" — it reads as INGEST HAS STOPPED, which is exactly what an attacker
 * who has just disabled logging produces. Emitting it because a query failed
 * either starts a false incident or, far worse, teaches an operator that a zero
 * here is usually a glitch, training away the one reading that must never be
 * ignored. `/storage/stats` did the same with `logsStored: 0` ("you have no logs
 * stored"), `/storage/tiers` with `{}` per tier ("your archive is empty"), and
 * `/system/performance` with `cpu: {}, memory: {}`.
 *
 * What makes these defects rather than sloppiness is that the SUCCESS paths are
 * meticulous about exactly this. `/storage/stats` returns `total: null,
 * capacityKnown: false` under the comment "Never an estimate presented as a
 * measurement", because the API host cannot see the database volume. The catch
 * block then threw that reasoning away and fabricated the very number the
 * success path refuses to guess.
 *
 * The measurement drives the REAL handlers with a REAL forced failure and reads
 * the REAL response. A source-text assertion would pass on a handler that had
 * the right literals in the wrong branch.
 *
 * Run:  npx tsx tests/telemetry-error-honesty.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));

/** Minimal res double that records what a handler actually sent. */
function makeRes() {
  const rec: any = { code: 200, body: undefined, headers: {} as Record<string, string> };
  const res: any = {
    status(c: number) { rec.code = c; return res; },
    json(b: any) { rec.body = b; return res; },
    send(b: any) { rec.body = b; return res; },
    setHeader(k: string, v: string) { rec.headers[k] = v; },
    end() { return res; },
  };
  return { res, rec };
}


/**
 * Break every source these four handlers read from, and return an undo.
 * Covers db (storage/*), batchLogWriter (metrics/eps, system/performance) and
 * the pipeline-stats helper. If a handler ever grows a new dependency this stops
 * reaching its catch block, and the 503 assertion fails loudly rather than
 * silently grading the success path — which is exactly how the first version of
 * this file was wrong.
 */
async function breakEverything(): Promise<() => Promise<void>> {
  const boom = () => { throw new Error("forced failure: telemetry-error-honesty"); };
  const undo: Array<() => void> = [];
  const dbMod: any = await import("../server/db.ts");
  const rE = dbMod.db.execute, rS = dbMod.db.select;
  dbMod.db.execute = boom; dbMod.db.select = boom;
  undo.push(() => { dbMod.db.execute = rE; dbMod.db.select = rS; });

  const bw: any = await import("../server/batchLogWriter.ts");
  const rGet = bw.batchLogWriter.getStats;
  bw.batchLogWriter.getStats = boom;
  undo.push(() => { bw.batchLogWriter.getStats = rGet; });

  return async () => { for (const f of undo.reverse()) f(); };
}

async function main() {
  // Route the handlers off a router we can address by path+method.
  const router: any = (await import("../server/routes/missingRoutes.ts")).default
    ?? (await import("../server/routes/missingRoutes.ts")).missingRoutesRouter;
  ok(!!router?.stack, "the missingRoutes router loaded and exposes its layer stack");

  const findHandler = (method: string, path: string) => {
    for (const layer of router?.stack ?? []) {
      if (layer.route?.path === path && layer.route?.methods?.[method]) {
        const stack = layer.route.stack;
        return stack[stack.length - 1]?.handle;   // the terminal handler
      }
    }
    return null;
  };

  // Force the failure the same way production would — but per handler, because
  // they do not share a dependency. /storage/stats and /storage/tiers read the
  // database; /metrics/eps reads batchLogWriter.getStats(); /system/performance
  // reads the writer plus `os`. Stubbing only `db` (the first version of this
  // file) left the latter two on their SUCCESS path, where they legitimately
  // returned eps 0 because nothing was ingesting in the test process — and the
  // assertions then graded the wrong branch entirely.
  const ROUTES: Array<[string, string, string]> = [
    ["get", "/storage/stats", "storage statistics"],
    ["get", "/metrics/eps", "ingest rate"],
    ["get", "/storage/tiers", "storage tiers"],
    ["get", "/system/performance", "system performance"],
  ];

  const NUMERIC_KEYS = [
    "logsStored", "used", "total", "eps", "current", "peak", "peakEps",
    "totalWritten", "totalDropped", "totalEnqueued",
  ];

  console.log("\n=== a failed read returns 503 and NULLS, never a fabricated zero ===");
  for (const [method, path, label] of ROUTES) {
    const handle = findHandler(method, path);
    if (!handle) { ok(false, `${path}: handler found on the router`); continue; }

    const { res, rec } = makeRes();
    const req: any = { query: {}, params: {}, body: {}, tenantId: "t", user: { id: "u" }, headers: {} };
    const restore = await breakEverything();
    try {
      await handle(req, res, () => {});
    } catch {
      /* a handler that throws instead of responding is caught by the assertions below */
    } finally {
      await restore();
    }

    const body = rec.body ?? {};
    ok(rec.code === 503,
      `${path}: a failed read answers 503, not 200 (got ${rec.code}) — at 200 a caller cannot tell "${label} unavailable" from "${label} is zero"`);

    const fabricated = NUMERIC_KEYS.filter((k) => body[k] === 0);
    ok(fabricated.length === 0,
      `${path}: no numeric field is a fabricated 0 (offending: ${fabricated.join(", ") || "none"}) — null means "not measured", 0 means "measured, and it was nothing"`);

    ok(typeof body.error === "string" && body.error.length > 0,
      `${path}: the body names what is unavailable, so the failure is legible without reading the server log`);
  }

  console.log("\n=== the EPS zero specifically ===");
  {
    const handle = findHandler("get", "/metrics/eps");
    const { res, rec } = makeRes();
    const restore = await breakEverything();
    try { await handle?.({ query: {}, params: {}, body: {}, tenantId: "t", headers: {} }, res, () => {}); }
    catch { /* asserted below */ }
    finally { await restore(); }
    const b = rec.body ?? {};
    ok(b.eps === null && b.current === null,
      `both eps and current are null (got eps=${JSON.stringify(b.eps)}, current=${JSON.stringify(b.current)}). A SIEM reporting 0 events/sec is reporting that logging stopped — the single reading an operator must never learn to discount`);
  }

  console.log("\n=== the success paths' own honesty is untouched ===");
  // The fix must not have "simplified" the careful nulls the success path
  // already returns; those were the model for it.
  const src = readFileSync(join(here, "..", "server", "routes", "missingRoutes.ts"), "utf8");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(/total: null,\s*capacityKnown: false/.test(code),
    "/storage/stats still reports total:null + capacityKnown:false on SUCCESS — filesystem capacity is not knowable from the API host, and that was already stated honestly");
  ok(/status: "unknown", score: null/.test(code),
    "…and the per-framework compliance fallback still says status:'unknown', score:null rather than guessing a compliance score");

  console.log("\n=== no catch in this file fabricates zeros any more ===");
  const zeroCatches = [...code.matchAll(/catch \([^)]*\) \{[^}]*?res\.json\(\{[^}]*?: 0[,}]/gs)];
  ok(zeroCatches.length === 0,
    `no catch block answers with a zero-valued res.json (${zeroCatches.length} found) — the shape that made all four of these`);

  console.log(`\ntelemetry-error-honesty: ${passed} passed, ${failed} failed`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  console.log("Null is not measured. Zero is a measurement.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
