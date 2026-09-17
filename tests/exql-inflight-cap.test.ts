/**
 * ExQL searches are capped by CONCURRENCY, not just by rate (review D-03).
 *
 * WHY. `exqlSearchLimiter` allows 300 structured queries per minute per user.
 * That bounds how OFTEN someone searches and says nothing about how many run AT
 * ONCE — 300/min is satisfied by 300 searches fired in the same second, all
 * still in flight. One ExQL search can fan out across PostgreSQL, ClickHouse and
 * cold Parquet, hold a 5,000-row page from each, and occupy a database
 * connection for its whole life, against a pool of 50 per worker. Saturating
 * that starves every other request on the worker, health probe included,
 * without ever approaching the per-minute ceiling.
 *
 * WHAT IS PINNED, and why each one is here:
 *
 *  1. The bounds hold — the (N+1)th concurrent search is refused, per user and
 *     per worker, with a 429 and a Retry-After.
 *  2. Per-user is FAIR: one caller at their own limit does not refuse a
 *     different caller. A cap that counted only a global total would let one
 *     dashboard lock everybody out, which is worse than the problem.
 *  3. THE SLOT IS ALWAYS RELEASED. This is the assertion that matters most: a
 *     cap that leaks slots is not a weaker cap, it is a permanent outage of the
 *     endpoint — once the counter sticks at the limit every later search is
 *     refused until a restart. Release is checked on the normal path, on an
 *     ERROR, on a CLIENT DISCONNECT (the common leak: a browser navigating away
 *     emits 'close' without 'finish'), and against DOUBLE release, which would
 *     free a slot the request never held and silently stop the cap capping.
 *  4. It is wired onto the routes that actually run the engine, and it charges
 *     the same identity the rate limiter does — if the two derived the caller
 *     differently, the cheaper identity would win.
 *
 * RED-PROOF: delete the `if (released) return;` guard in acquire()'s release and
 * the double-release case goes red; drop the `res.on("close", …)` wiring and the
 * disconnect case goes red; return `{ ok: true }` unconditionally from acquire()
 * and every bound in part 1 goes red.
 *
 * Pure source + unit level: no database, no server boot.
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { EventEmitter } from "node:events";
import {
  acquire, inFlightKey, exqlInFlightCap, inFlightSnapshot, _resetInFlight,
  EXQL_MAX_INFLIGHT_PER_USER, EXQL_MAX_INFLIGHT_PER_WORKER,
} from "../server/exqlInFlight";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

/** A res double that behaves like the real one for the events we rely on. */
function fakeRes() {
  const ee: any = new EventEmitter();
  ee.statusCode = 200; ee.headers = {}; ee.body = null; ee.ended = false;
  ee.setHeader = (k: string, v: string) => { ee.headers[k.toLowerCase()] = v; };
  ee.status = (c: number) => { ee.statusCode = c; return ee; };
  ee.json = (b: any) => { ee.body = b; ee.ended = true; return ee; };
  return ee;
}
const fakeReq = (ip: string, userId: string) => ({ ip, user: { id: userId }, session: {} }) as any;

function run(req: any): { res: any; passedThrough: boolean } {
  const res = fakeRes();
  let passedThrough = false;
  exqlInFlightCap(req, res, () => { passedThrough = true; });
  return { res, passedThrough };
}

console.log(`\n=== 0. the caps are configured and non-trivial ===`);
ok(EXQL_MAX_INFLIGHT_PER_USER > 0 && EXQL_MAX_INFLIGHT_PER_USER <= 64,
  `per-user cap is a real bound (${EXQL_MAX_INFLIGHT_PER_USER})`);
ok(EXQL_MAX_INFLIGHT_PER_WORKER >= EXQL_MAX_INFLIGHT_PER_USER,
  `per-worker cap (${EXQL_MAX_INFLIGHT_PER_WORKER}) is at least the per-user one — a lower worker bound would make the per-user bound unreachable and misleading`);

console.log(`\n=== 1. the (N+1)th concurrent search is refused ===`);
_resetInFlight();
{
  const req = fakeReq("10.0.0.1", "alice");
  const held: any[] = [];
  for (let i = 0; i < EXQL_MAX_INFLIGHT_PER_USER; i++) held.push(run(req));
  ok(held.every((h) => h.passedThrough), `${EXQL_MAX_INFLIGHT_PER_USER} concurrent searches are allowed through`);
  const extra = run(req);
  ok(!extra.passedThrough, "…and the next one does NOT reach the handler");
  ok(extra.res.statusCode === 429, `…it is a 429 (got ${extra.res.statusCode})`);
  ok(extra.res.headers["retry-after"] === "1", "…with a Retry-After the caller can back off on");
  ok(extra.res.body?.scope === "user",
    `…naming WHICH bound refused it (got ${extra.res.body?.scope}) — "wait" and "add capacity" are different remedies`);
  // Finishing one frees exactly one.
  held[0].res.emit("finish");
  const afterOne = run(req);
  ok(afterOne.passedThrough, "finishing one search frees exactly one slot");
  afterOne.res.emit("finish");
  for (let i = 1; i < held.length; i++) held[i].res.emit("finish");
  ok(inFlightSnapshot().workerTotal === 0, `the worker returns to zero in flight (got ${inFlightSnapshot().workerTotal})`);
}

console.log(`\n=== 1b. the slot is charged to a principal, not to the process ===`);
{
  // A key that collapsed to the IP would make everyone behind one NAT share a
  // bound; one that collapsed to a constant would make the per-user cap a
  // second, lower worker cap.
  const k1 = inFlightKey(fakeReq("10.0.0.1", "alice"));
  const k2 = inFlightKey(fakeReq("10.0.0.1", "bob"));
  const k3 = inFlightKey(fakeReq("10.0.0.2", "alice"));
  ok(k1 !== k2, `two users on ONE address get different keys (${k1} vs ${k2}) — otherwise a NAT shares one allowance`);
  ok(k1 !== k3, "the same user from two addresses is counted separately, matching the rate limiter's own key");
  ok(inFlightKey({ ip: "10.0.0.3", session: {} } as any).endsWith(":anonymous"),
    "an unidentified caller still gets a key rather than throwing");
  ok(inFlightKey({ ip: "10.0.0.4", session: { nativeUserId: "carol" } } as any) === "10.0.0.4:carol",
    "a NATIVE login (no passport user) is identified from the session — the case the rate limiter's comment says collapsed to `anonymous`");
}

console.log(`\n=== 2. one caller at their limit does not refuse another ===`);
_resetInFlight();
{
  const alice = fakeReq("10.0.0.1", "alice");
  const bob = fakeReq("10.0.0.2", "bob");
  const a: any[] = [];
  for (let i = 0; i < EXQL_MAX_INFLIGHT_PER_USER; i++) a.push(run(alice));
  ok(!run(alice).passedThrough, "alice is at her own limit");
  const b = run(bob);
  ok(b.passedThrough, "…and bob is unaffected — a purely global cap would let one dashboard lock everyone out");
  b.res.emit("finish");
  for (const h of a) h.res.emit("finish");
}

console.log(`\n=== 3. the worker bound holds across many distinct callers ===`);
_resetInFlight();
{
  const held: any[] = [];
  let refusedScope = "";
  for (let u = 0; u < 200 && refusedScope === ""; u++) {
    const req = fakeReq(`10.1.0.${u % 250}`, `user-${u}`);
    for (let i = 0; i < EXQL_MAX_INFLIGHT_PER_USER; i++) {
      const r = run(req);
      if (!r.passedThrough) { refusedScope = r.res.body?.scope ?? "?"; break; }
      held.push(r);
    }
  }
  ok(refusedScope === "worker", `many distinct users are eventually refused by the WORKER bound (got "${refusedScope}")`);
  ok(held.length === EXQL_MAX_INFLIGHT_PER_WORKER,
    `…at exactly the worker cap (${held.length} in flight, cap ${EXQL_MAX_INFLIGHT_PER_WORKER})`);
  for (const h of held) h.res.emit("finish");
  ok(inFlightSnapshot().workerTotal === 0, "…and everything is released afterwards");
}

console.log(`\n=== 4. the slot is released on EVERY path — the leak is the real risk ===`);
for (const [label, ev] of [["a normal response", "finish"], ["an error", "error"], ["a client disconnect", "close"]] as Array<[string, string]>) {
  _resetInFlight();
  const req = fakeReq("10.0.0.9", "carol");
  const held: any[] = [];
  for (let i = 0; i < EXQL_MAX_INFLIGHT_PER_USER; i++) held.push(run(req));
  ok(!run(req).passedThrough, `[${label}] the caller is at their limit`);
  for (const h of held) h.res.emit(ev);
  ok(inFlightSnapshot().workerTotal === 0, `[${label}] every slot is returned (got ${inFlightSnapshot().workerTotal})`);
  ok(run(req).passedThrough, `[${label}] …and searching works again — a leak here is a PERMANENT outage of the endpoint, not a weaker cap`);
}

console.log(`\n=== 5. a double release cannot invent capacity ===`);
_resetInFlight();
{
  // TWO slots on the SAME key, then release one of them three times. With a
  // single slot the counters' Math.max(0, …) clamps absorb the extra releases
  // and the case passes whether or not the guard exists — it did, which made
  // this assertion unfalsifiable. With a second slot outstanding, an unguarded
  // double release frees somebody ELSE's slot and the clamps cannot hide it.
  const first = acquire("10.0.0.5:dave");
  const second = acquire("10.0.0.5:dave");
  ok(first.ok === true && second.ok === true, "two slots were taken on one key");
  if (first.ok) { first.release(); first.release(); first.release(); }
  ok(inFlightSnapshot().workerTotal === 1,
    `releasing ONE slot three times frees exactly one, leaving the other request's slot held (got ${inFlightSnapshot().workerTotal}) — an unguarded release would hand back capacity nobody returned`);
  if (second.ok) second.release();
  ok(inFlightSnapshot().workerTotal === 0, "…and releasing the second returns the worker to zero");
  // Express emits BOTH finish and close for one response; that is the real path.
  _resetInFlight();
  const r = run(fakeReq("10.0.0.6", "erin"));
  r.res.emit("finish"); r.res.emit("close");
  ok(inFlightSnapshot().workerTotal === 0, "a response emitting finish AND close (which express does) still frees exactly one");
}

console.log(`\n=== 6. it is wired where the engine actually runs ===`);
{
  const feature = read("server/routes/featureRoutes.ts");
  const hunts = read("server/huntWorkbenchRoutes.ts");
  const routes = readRouteSource();
  ok(/router\.post\("\/exql\/execute",[^)]*exqlInFlightCap/.test(feature), "POST /exql/execute is capped");
  ok(/router\.post\("\/logs\/exql",[^)]*exqlInFlightCap/.test(feature), "POST /logs/exql is capped");
  ok(/app\.post\("\/api\/hunts\/:id\/run",[^)]*exqlInFlightCap/.test(hunts), "POST /api/hunts/:id/run is capped");
  ok(/app\.post\("\/api\/logs\/ai-search",[^)]*exqlInFlightCap/.test(routes), "POST /api/logs/ai-search is capped");

  // ── One cap, one pair of settings ────────────────────────────────────────
  // /exql/execute used to run a second, private counter after this middleware
  // (3 per user, 12 per worker from an undocumented EXQL_MAX_INFLIGHT, never
  // disabled), so the documented settings were partly inert there. Nothing
  // outside this module may read the settings, and the defaults the reference
  // states must be the ones the code uses.
  const walk = (dir: string, out: string[] = []): string[] => {
    for (const name of readdirSync(join(ROOT, dir)).sort()) {
      const rel = `${dir}/${name}`;
      if (statSync(join(ROOT, rel)).isDirectory()) { if (name !== "node_modules") walk(rel, out); continue; }
      if (name.endsWith(".ts") && !name.endsWith(".test.ts") && rel !== "server/exqlInFlight.ts" && /EXQL_MAX_INFLIGHT/.test(readFileSync(join(ROOT, rel), "utf8").replace(/\/\/[^\n]*/g, ""))) out.push(rel);
    }
    return out;
  };
  const otherReaders = walk("server");
  ok(otherReaders.length === 0, `only server/exqlInFlight.ts reads the in-flight settings${otherReaders.length ? " — also: " + otherReaders.join(", ") : ""}`);
  const reference = readFileSync(join(ROOT, "docs/CONFIGURATION.md"), "utf8");
  const documented = (name: string) => { const m = reference.match(new RegExp("\\| `" + name + "` \\| `(\\d+)` \\|")); return m ? Number(m[1]) : NaN; };
  ok(documented("EXQL_MAX_INFLIGHT_PER_USER") === EXQL_MAX_INFLIGHT_PER_USER, `the reference's per-user default (${documented("EXQL_MAX_INFLIGHT_PER_USER")}) is the code's (${EXQL_MAX_INFLIGHT_PER_USER})`);
  ok(documented("EXQL_MAX_INFLIGHT_PER_WORKER") === EXQL_MAX_INFLIGHT_PER_WORKER, `the reference's per-worker default (${documented("EXQL_MAX_INFLIGHT_PER_WORKER")}) is the code's (${EXQL_MAX_INFLIGHT_PER_WORKER})`);

  // Same principal as the rate limiter, or the cheaper identity wins.
  const sec = read("server/security.ts");
  // Normalise whitespace AND quote style: the invariant is that the two derive
  // the same principal, not that they agree on single vs double quotes.
  const keyOf = (s: string) => {
    const m = /user\?\.claims\?\.sub \|\|[\s\S]{0,260}?['"]anonymous['"]/.exec(s);
    return m ? m[0].replace(/\s+/g, " ").replace(/'/g, '"') : "";
  };
  const inflight = read("server/exqlInFlight.ts");
  ok(keyOf(inflight).length > 0 && keyOf(inflight) === keyOf(sec),
    "the cap charges the SAME principal exqlSearchLimiter counts — a caller must not be one identity for the rate limit and another for the concurrency bound");

  const env = read(".env.example"), cfg = read("docs/CONFIGURATION.md");
  ok(/EXQL_MAX_INFLIGHT_PER_USER/.test(env) && /EXQL_MAX_INFLIGHT_PER_USER/.test(cfg),
    "EXQL_MAX_INFLIGHT_PER_USER is in .env.example and has an entry in docs/CONFIGURATION.md");
  ok(/EXQL_MAX_INFLIGHT_PER_WORKER/.test(env) && /EXQL_MAX_INFLIGHT_PER_WORKER/.test(cfg),
    "EXQL_MAX_INFLIGHT_PER_WORKER likewise");
  ok(/exql-inflight-cap\.test\.ts/.test(read(".github/workflows/ci.yml")), "this gate runs in CI");
}

console.log(`\n${"═".repeat(47)}`);
console.log(`  ExQL in-flight cap: ${passed} passed, ${failed} failed`);
console.log(`${"═".repeat(47)}`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
console.log(failed
  ? "\n❌ Concurrent ExQL searches are not bounded the way this claims."
  : "\n✅ Bounded per user and per worker, refused rather than queued, and every slot comes back.");
process.exit(failed ? 1 : 0);
