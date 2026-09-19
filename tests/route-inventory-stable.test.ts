/**
 * The route table does not change shape by accident.
 *
 * WHY THIS EXISTS. server/routes.ts is 26,000 lines registering 572 routes
 * inline, and splitting it into modules is a refactor with a failure mode no
 * other gate in this repository catches: EXPRESS MATCHES IN REGISTRATION ORDER.
 *
 *   app.get("/api/offenses/export", …)   // registered first  → reachable
 *   app.get("/api/offenses/:id",     …)  // registered second
 *
 * Swap those two and `/api/offenses/export` stops existing. `:id` swallows it,
 * the handler that answers is the wrong one, and the response is a cheerful 200
 * carrying an offense lookup for an offense called "export". No type error, no
 * exception, nothing red. `client-routes-resolve` and `api-surface` prove a path
 * is REGISTERED; neither can see that something registered earlier now eats it.
 *
 * So the refactor gets a before-image. tools/route-inventory.ts walks Express's
 * own router stack — the structure the server actually matches against, not a
 * regex over source — and records every layer IN ORDER with its methods, path
 * and middleware chain. This gate re-derives it and demands they agree.
 *
 * The middleware chain is half the value. A route that keeps its path and loses
 * `isAuthenticated` or `enforceTenantIsolation` in a copy-paste is the other way
 * this refactor goes wrong, and it is invisible to any path-only check.
 *
 * Part 3 needs no snapshot at all: it reads the live table and refuses a literal
 * path that a `:param` sibling registered EARLIER would shadow. That one is a
 * standing bug detector rather than a refactor aid, and it keeps working after
 * the fixture is legitimately regenerated.
 *
 * WHEN THE TABLE SHOULD CHANGE — adding a route is a normal thing to do — run
 * `npx tsx tools/route-inventory.ts --write` and read the diff. A new endpoint
 * is one added line. A behaviour-preserving refactor is NO lines.
 *
 * RED-PROOF: move any `app.get("/api/x/literal")` registration below its
 * `/api/x/:id` sibling in server/routes.ts and both part 1 (order) and part 3
 * (shadowing) go red; delete an `isAuthenticated` from a route's chain and
 * part 2 names that route.
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { collectRouteInventory, toLines, INVENTORY_PATH, type RouteEntry } from "../tools/route-inventory";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const fixture = JSON.parse(readFileSync(INVENTORY_PATH, "utf8")) as { count: number; routes: number; lines: string[] };
const live: RouteEntry[] = await collectRouteInventory();
const liveLines = toLines(live);

console.log(`\n=== 1. the ordered table matches the recorded one ===`);

// A collector that returned nothing would make every comparison below vacuous.
ok(live.length > 600 && live.filter((e) => e.kind === "route").length > 550,
  `the live table was actually collected (${live.length} layers, ${live.filter((e) => e.kind === "route").length} routes) — a broken collector cannot pass by returning nothing`);
ok(fixture.lines.length > 600, `the fixture is populated (${fixture.lines.length} layers)`);

// Compare stripped of the index so a pure insertion reports as one added line
// rather than as every subsequent line having moved.
const strip = (l: string) => l.slice(5);
const fixBody = fixture.lines.map(strip), liveBody = liveLines.map(strip);
const fixSet = new Set(fixBody), liveSet = new Set(liveBody);
const added = liveBody.filter((l) => !fixSet.has(l));
const removed = fixBody.filter((l) => !liveSet.has(l));

ok(added.length === 0, `no route was added without recording it${added.length ? `:\n      + ${added.slice(0, 12).join("\n      + ")}${added.length > 12 ? `\n      … and ${added.length - 12} more` : ""}` : ""}`);
ok(removed.length === 0, `no route disappeared${removed.length ? `:\n      - ${removed.slice(0, 12).join("\n      - ")}${removed.length > 12 ? `\n      … and ${removed.length - 12} more` : ""}` : ""}`);

// Order, checked only over the entries both sides have — so a legitimately
// added route does not drown the signal that something MOVED.
const fixCommon = fixBody.filter((l) => liveSet.has(l));
const liveCommon = liveBody.filter((l) => fixSet.has(l));
const moved: string[] = [];
for (let i = 0; i < Math.min(fixCommon.length, liveCommon.length); i++) {
  if (fixCommon[i] !== liveCommon[i]) { moved.push(`position ${i}: expected ${fixCommon[i]}  ·  found ${liveCommon[i]}`); if (moved.length >= 8) break; }
}
ok(moved.length === 0,
  `nothing was REORDERED — this is the one a path-only check cannot see${moved.length ? `:\n      ${moved.join("\n      ")}` : ""}`);

console.log(`\n=== 2. no route quietly lost a guard ===`);
// Chains, keyed by method+path, compared against the recorded ones. A route
// that keeps its path but drops isAuthenticated / enforceTenantIsolation / a
// limiter is invisible to every path-based check in this repository.
const chainOf = (line: string) => {
  const m = /^(\S+) (\S+) \[(.*)\]$/.exec(line);
  return m ? { key: `${m[1]} ${m[2]}`, chain: m[3] } : null;
};
// Guards are compared as a UNION PER KEY, not against one remembered chain.
// Several layers legitimately share a `method path` key — `app.use("/api/siem",
// apiLimiter)` and `app.use("/api/siem", router)` are two lines that both read
// `USE /api/siem`, and a mounted router's own `router.use(...)` adds more. A
// Map keyed by path keeps only the LAST of them, so every other line with that
// key was then compared against a chain that was never its own and reported as
// having "lost" a guard it never carried. Latent until the walk descended into
// mounted routers, which multiplied the collisions.
//
// The union is the honest question anyway: the protection this section exists
// to give is "the guards applied at this path did not disappear", and a guard
// applied by ANY layer at that path is applied.
const GUARDS = ["isAuthenticated", "enforceTenantIsolation", "requireAdmin", "apiLimiter", "authLimiter", "uploadLimiter", "agentLimiter", "enrollLimiter", "aiSearchLimiter", "exqlSearchLimiter"];
const guardUnion = (lines: string[]) => {
  const m = new Map<string, Set<string>>();
  for (const l of lines) {
    const p = chainOf(l); if (!p) continue;
    let s = m.get(p.key); if (!s) { s = new Set<string>(); m.set(p.key, s); }
    for (const g of GUARDS) if (p.chain.includes(g)) s.add(g);
  }
  return m;
};
const fixGuards = guardUnion(fixBody), liveGuards = guardUnion(liveBody);
const lostGuards: string[] = [];
for (const [key, before] of fixGuards) {
  const now = liveGuards.get(key);
  if (!now) continue;                      // the path itself is gone — section 1 owns that
  for (const g of before) if (!now.has(g)) lostGuards.push(`${key} lost ${g}`);
}
ok(lostGuards.length === 0,
  `every route keeps the guards it was recorded with${lostGuards.length ? `:\n      ${lostGuards.slice(0, 12).join("\n      ")}` : ""}`);

console.log(`\n=== 3. no literal path is shadowed by an earlier :param sibling ===`);
// An Express handler may DECLINE a match by calling next(), so stack order alone
// over-reports: /api/reports/:id does exactly that for "history". A pair is
// therefore allowlisted with a reason, the same discipline
// tests/fixtures/route-scope-allowlist.json uses — and a stale entry (a pair
// that no longer collides) is a failure too, so the list cannot rot into a
// blanket excuse.
const SHADOW_ALLOW = JSON.parse(readFileSync(
  new URL("./fixtures/route-shadowing-allowlist.json", import.meta.url), "utf8")) as Array<{ shadowed: string; by: string; reason: string }>;
const allowKey = (shadowed: string, by: string) => `${shadowed} << ${by}`;
const allowed = new Map(SHADOW_ALLOW.map((e) => [allowKey(e.shadowed, e.by), e]));
const seenPairs = new Set<string>();
// Independent of the fixture: reads the live table and asks whether anything
// registered EARLIER would match first. This is the defect the ordering pin
// exists to prevent, stated directly — so it keeps working after the fixture is
// legitimately regenerated, and it would catch a shadowing bug that had been
// recorded into the fixture by mistake.
const routes = live.filter((e) => e.kind === "route") as Required<RouteEntry>[];
const shadowed: string[] = [];
for (let i = 0; i < routes.length; i++) {
  const later = routes[i];
  if (later.path.includes(":")) continue;             // only literals can be shadowed
  const segs = later.path.split("/").filter(Boolean);
  for (let j = 0; j < i; j++) {
    const earlier = routes[j];
    if (!earlier.path.includes(":")) continue;
    if (!earlier.methods.some((m) => later.methods.includes(m))) continue;
    const eSegs = earlier.path.split("/").filter(Boolean);
    if (eSegs.length !== segs.length) continue;
    const matches = eSegs.every((s, k) => s.startsWith(":") || s === segs[k]);
    if (matches) {
      const key = allowKey(`${later.methods.join(",")} ${later.path}`, `${earlier.methods.join(",")} ${earlier.path}`);
      seenPairs.add(key);
      if (!allowed.has(key)) {
        shadowed.push(`${later.methods.join(",")} ${later.path} (#${later.i}) is unreachable — ${earlier.methods.join(",")} ${earlier.path} (#${earlier.i}) matches it first`);
      }
      break;
    }
  }
}
ok(shadowed.length === 0,
  `no UNEXPLAINED literal route is swallowed by a :param route registered before it${shadowed.length ? `:\n      ${shadowed.slice(0, 15).join("\n      ")}${shadowed.length > 15 ? `\n      … and ${shadowed.length - 15} more` : ""}\n      (if one is deliberate, add it to tests/fixtures/route-shadowing-allowlist.json WITH a reason)` : ""}`);

const staleAllow = [...allowed.keys()].filter((k) => !seenPairs.has(k));
ok(staleAllow.length === 0,
  `no allowlist entry names a collision that no longer exists${staleAllow.length ? ` — delete: ${staleAllow.join("; ")}` : ""}`);
const unreasoned = SHADOW_ALLOW.filter((e) => !e.reason || e.reason.trim().length < 40);
ok(unreasoned.length === 0,
  `every allowlisted collision explains WHY it is safe${unreasoned.length ? ` — missing: ${unreasoned.map((e) => e.shadowed).join(", ")}` : ""}`);

console.log(`\n${"═".repeat(53)}`);
console.log(`  Route inventory stability: ${passed} passed, ${failed} failed`);
console.log(`${"═".repeat(53)}`);
if (failed) {
  console.log("\nFailures:");
  for (const f of fails) console.log(`  - ${f}`);
  console.log("\nIf the change was INTENDED (a new endpoint), record it and read the diff:");
  console.log("  npx tsx tools/route-inventory.ts --write");
}
console.log(failed
  ? "\n❌ The route table changed shape. A reordering here is a silently unreachable endpoint."
  : "\n✅ Same routes, same order, same guards — and nothing is shadowed by an earlier :param.");
process.exit(failed ? 1 : 0);
