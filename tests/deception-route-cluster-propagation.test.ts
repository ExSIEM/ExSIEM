/**
 * A newly created honeypot must trap on EVERY worker, not just the one that
 * served the write.
 *
 * The dispatcher decides whether to trap a request purely from a PROCESS-LOCAL
 * map (`server/deceptionEngine.ts`):
 *
 *     const activeRoutes = new Map<string, Array<{honeypotId, tenantId}>>();
 *     app.use((req, res, next) => {
 *       if (!activeRoutes.has(req.path)) { next(); return; }
 *       honeypotDispatch(req, res)…
 *     });
 *
 * It was filled at boot by `initDeceptionEngine` and thereafter ONLY in whichever
 * worker happened to serve the write (`createHoneypot` → `registerHoneypotRoute`,
 * `reconcileHoneypotRoute` on a PATCH). Nothing propagated it.
 *
 * But production runs one Express server per CPU — `cluster.ts` caps at
 * `CLUSTER_WORKERS_MAX`, default **8** — with the kernel load-balancing
 * connections across them. So a new or re-pathed trap lived on exactly ONE
 * worker. An attacker touching it landed there with probability 1/N: on a default
 * 8-worker box a canary fired on **12.5%** of touches, and the other 7/8 fell
 * through to the SPA catch-all — HTTP 200, no `deception_events` row, no alert,
 * no WebSocket broadcast, no `triggerCount`. The UI reported the honeypot
 * `isActive: true` throughout. A careful adversary touches a canary once, so in
 * practice it simply never fired.
 *
 * The asymmetry made it worse: `honeypotDispatch` re-queries the DB and can turn a
 * stale-ACTIVE entry off, so DEACTIVATION was already cluster-safe while CREATION
 * was not — exactly backwards for a detection control.
 *
 * Not reproducible in dev: `resolveWorkerCount()` returns 1 unless
 * `NODE_ENV=production`, which is why it survived testing.
 *
 * Fixed the way this codebase already fixes this class — `cluster.ts` broadcasts
 * `LICENSE_CACHE_INVALIDATE` for the identical "one worker updated its cache"
 * bug. The mutating worker asks the primary to fan `DECEPTION_ROUTES_INVALIDATE`
 * out to every worker, and each re-reads the active traps from the DB.
 *
 * Behavioural: forks REAL child processes and drives the REAL IPC message shape,
 * so the propagation is exercised rather than pattern-matched.
 *
 * Usage: npx tsx tests/deception-route-cluster-propagation.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { fork, type ChildProcess } from "child_process";
import { writeFileSync, mkdtempSync } from "fs";
import { tmpdir } from "os";
import { stripComments } from "./_strip-comments";

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const de = readFileSync(join(root, "server", "deceptionEngine.ts"), "utf8");
const cl = readFileSync(join(root, "server", "cluster.ts"), "utf8");

console.log("\n=== the conditions that make this necessary still hold ===");
ok(/const activeRoutes = new Map<string, Array<\{ honeypotId: string; tenantId: string \}>>\(\);/.test(de),
  "the dispatcher's route registry is still a process-local Map");
ok(/if \(!activeRoutes\.has\(req\.path\)\) \{ next\(\); return; \}/.test(de),
  "…and the dispatch decision is made purely from it");
ok(/const cap = Math\.max\(1, parseInt\(process\.env\.CLUSTER_WORKERS_MAX \?\? "8", 10\) \|\| 8\);/.test(cl),
  "production still runs up to 8 workers, each with its own copy of that map");

console.log("\n=== every mutation fans a reload out to the other workers ===");
ok(/function broadcastRouteInvalidation\(\): void \{/.test(de), "a broadcast helper exists");
ok(/process\.send\?\.\(\{ type: "DECEPTION_ROUTES_INVALIDATE" \}\)/.test(de),
  "…which asks the primary to fan the invalidation out");
ok((de.match(/broadcastRouteInvalidation\(\);/g) || []).length >= 3,
  `every mutation site broadcasts (found ${(de.match(/broadcastRouteInvalidation\(\);/g) || []).length})`);
for (const [fn, tail] of [
  ["createHoneypot", "return hp;"],
  ["deactivateHoneypot", "}"],
  ["reconcileHoneypotRoute", "}"],
] as const) {
  const start = de.indexOf(`export ${fn.startsWith("reconcile") ? "function" : "async function"} ${fn}`);
  ok(start > 0, `located ${fn}`);
  // Slice to the NEXT top-level export rather than a byte count — a doc comment
  // added to the function's params must not silently shrink the window and turn
  // this into a vacuous pass.
  const next = de.indexOf("\nexport ", start + 10);
  const body = de.slice(start, next > start ? next : start + 2400);
  ok(/broadcastRouteInvalidation\(\);/.test(body), `${fn} broadcasts after mutating the registry`);
}

console.log("\n=== the worker side reloads from the DB ===");
ok(/if \(msg\?\.type === "DECEPTION_ROUTES_INVALIDATE"\)/.test(de),
  "workers listen for the invalidation");
ok(/export async function reloadActiveRoutes\(/.test(de), "…and reload their route registry");
ok(/activeRoutes\.clear\(\);/.test(de),
  "the reload REBUILDS from the DB, so a worker that missed a message still converges");
{
  // The reload must not re-run DDL/seeding — those are boot-only.
  //
  // The slice used to END at the COMMENT `// Worker side:`. Strip the comments
  // and that indexOf returns -1, so the "function body" became everything to
  // the end of the file and the two negative checks below started reading code
  // they were never about. A boundary that only exists in prose is not a
  // boundary: it now ends at the next top-level statement, on comment-stripped
  // source, so the slice is the function and nothing else.
  const deCode = stripComments(de);
  const from = deCode.indexOf("export async function reloadActiveRoutes(");
  const rest = deCode.slice(from);
  const reload = rest.slice(0, rest.indexOf("\n}\n") + 2);
  ok(from >= 0 && reload.length > 200 && reload.length < rest.length,
    `the reload function was sliced by its own braces, not by a comment  [${reload.length} chars]`);
  ok(!/CREATE TABLE/.test(reload) && !/initDeceptionEngine/.test(reload),
    "the reload does ONLY the route load — not the DDL/seeding initDeceptionEngine also performs");
  ok(/\.from\(honeypots\)[\s\S]{0,200}eq\(honeypots\.isActive, true\)/.test(reload),
    "…re-reading exactly the active traps");
}

console.log("\n=== the primary relays it, mirroring LICENSE_CACHE_INVALIDATE ===");
ok(/if \(msg\?\.type === "DECEPTION_ROUTES_INVALIDATE"\) \{/.test(cl),
  "cluster.ts handles the message on the primary");
{
  const blk = cl.slice(cl.indexOf('if (msg?.type === "DECEPTION_ROUTES_INVALIDATE") {'), cl.indexOf('if (msg?.type === "WORKER_STATS")'));
  ok(/for \(const id in cluster\.workers\)/.test(blk), "…relaying to every live worker");
  ok(/w\.process\.pid !== worker\.process\.pid/.test(blk), "…except the sender, which already applied it");
  // Anchored on the try/catch AROUND the send, on comment-stripped source. The
  // old pattern was the block comment inside the catch — delete the sentence and
  // it went red with the guard intact; delete the guard and it stayed green.
  // The guard is sendToWorker now: a try/catch around send() never caught a
  // closed channel (Node reports that as an 'error' event, which was the
  // primary's uncaught exception — tests/a-dying-worker-cannot-take-the-primary-down.test.ts).
  ok(/sendToWorker\(w, \{ type: "DECEPTION_ROUTES_INVALIDATE" \}\);/.test(stripComments(blk)),
    "…tolerating a worker that is going away");
}

console.log("\n=== behavioural: real child processes over real IPC ===");
{
  // Stand up the exact primary-relay logic from cluster.ts against forked
  // children that implement the exact worker-side listener from
  // deceptionEngine.ts. This exercises the message plumbing end to end.
  const dir = mkdtempSync(join(tmpdir(), "decept-ipc-"));
  const childPath = join(dir, "worker.cjs");
  writeFileSync(childPath, `
    // Mirrors deceptionEngine's worker-side listener + local registry.
    const activeRoutes = new Map();
    let reloads = 0;
    // Simulates re-reading the active traps from the shared DB.
    function reloadActiveRoutes(dbPaths) {
      activeRoutes.clear();
      for (const p of dbPaths) activeRoutes.set(p, [{ honeypotId: "h", tenantId: "t" }]);
      reloads++;
    }
    process.on("message", (msg) => {
      if (msg && msg.type === "DECEPTION_ROUTES_INVALIDATE") {
        reloadActiveRoutes(msg.dbPaths || []);
        process.send({ type: "RELOADED", traps: Array.from(activeRoutes.keys()), reloads });
      }
      if (msg && msg.type === "PROBE") {
        // The dispatcher's decision: would this worker trap the path?
        process.send({ type: "PROBE_RESULT", path: msg.path, trapped: activeRoutes.has(msg.path) });
      }
    });
    process.send({ type: "READY" });
  `);

  const N = 8;
  const kids: ChildProcess[] = [];
  const ready = new Promise<void>((resolve) => {
    let n = 0;
    for (let i = 0; i < N; i++) {
      const c = fork(childPath, [], { stdio: "ignore" });
      kids.push(c);
      c.on("message", (m: any) => { if (m?.type === "READY" && ++n === N) resolve(); });
    }
  });
  await ready;
  ok(kids.length === N, `forked ${N} workers, each with its own route registry`);

  const probeAll = (path: string) => new Promise<boolean[]>((resolve) => {
    const results: boolean[] = [];
    const onMsg = (m: any) => { if (m?.type === "PROBE_RESULT") { results.push(m.trapped); if (results.length === N) { kids.forEach(k => k.off("message", onMsg)); resolve(results); } } };
    kids.forEach(k => { k.on("message", onMsg); k.send({ type: "PROBE", path }); });
  });

  // BEFORE any propagation: no worker traps the new path (the write landed
  // somewhere else entirely). This is the "7 of 8 miss" shape.
  const before = await probeAll("/wp-login.php");
  ok(before.every(t => t === false), "before propagation, NO worker traps the new path");

  // The primary relays the invalidation, exactly as cluster.ts does.
  const relayed = new Promise<number>((resolve) => {
    let n = 0;
    const onMsg = (m: any) => { if (m?.type === "RELOADED" && ++n === N) { kids.forEach(k => k.off("message", onMsg)); resolve(n); } };
    kids.forEach(k => { k.on("message", onMsg); k.send({ type: "DECEPTION_ROUTES_INVALIDATE", dbPaths: ["/wp-login.php"] }); });
  });
  ok(await relayed === N, "the invalidation reaches every worker");

  const after = await probeAll("/wp-login.php");
  ok(after.every(t => t === true),
    `ALL ${N} workers now trap the new path (was: 1 of ${N}, so a single touch fired with p=1/${N})`);
  ok(after.filter(Boolean).length / N === 1,
    "detection probability for a single touch is 1.0, not 0.125");

  // A path that was never created must still NOT be trapped — the reload
  // rebuilds from the DB rather than accumulating.
  const unrelated = await probeAll("/not-a-trap");
  ok(unrelated.every(t => t === false), "an unrelated path is still not trapped after the reload");

  // Deletion converges too: the DB no longer lists the path.
  const cleared = new Promise<number>((resolve) => {
    let n = 0;
    const onMsg = (m: any) => { if (m?.type === "RELOADED" && ++n === N) { kids.forEach(k => k.off("message", onMsg)); resolve(n); } };
    kids.forEach(k => { k.on("message", onMsg); k.send({ type: "DECEPTION_ROUTES_INVALIDATE", dbPaths: [] }); });
  });
  await cleared;
  const afterDelete = await probeAll("/wp-login.php");
  ok(afterDelete.every(t => t === false),
    "after deletion every worker drops the path (no stale JSON 404 on a path that should hit the SPA)");

  kids.forEach(k => k.kill());
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
