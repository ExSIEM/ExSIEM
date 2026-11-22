/** ExSIEM — release regression test. */
/**
 * "Where did this source's logs go?" has an answer, per source, with the lines.
 *
 * The gate's counters were process-wide totals. They could not say which source
 * lost what or show a dropped line, the gate's keep/drop rules — two of which
 * ship switched on — had an API and no screen, and a source whose records were
 * all discarded looked the same as one that had gone quiet. Pinned here:
 *
 *   1. every gate verdict is tallied by tenant and source, by reason
 *   2. the last few dropped lines of each reason are kept (bounded, truncated;
 *      a duplicate has no sample — its line is one already stored)
 *   3. one tenant never sees another's sources or lines
 *   4. both gate entry points record (the syslog path and everything else)
 *   5. the route is admin-only and tenant-scoped for every role
 *   6. Log Sources shows it, with the gate rules and "Keep lines like this"
 *
 *   npx tsx --env-file=.env tests/gate-verdicts-by-source.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";
import { gateDropClass, recordGateVerdict, getGateVerdicts, _resetGateVerdictsForTest, GATE_DROP_CLASSES } from "../server/gateVerdicts";

// This file pins what the gate does when volume reduction is switched ON
// (LOG_GATE_REDUCTION=on). Off — the default — the gate's own heuristics drop
// nothing; tests/the-gate-keeps-every-accepted-log.test.ts pins that.
process.env.LOG_GATE_REDUCTION = "on";


let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));
const src = (rel: string) => readFileSync(join(here, "..", rel), "utf8");

console.log("\n=== 1–3. the tally ===");
{
  const cls = (r: string) => gateDropClass(r);
  ok(cls("noise-pattern") === "noise" && cls("tenant-rule:6f1c") === "gate_rule" && cls("low-score:0") === "low_score"
    && cls("duplicate") === "duplicate" && cls("rate-blocked:900eps") === "rate" && cls("rate-tighten:throttle:score=1<3") === "rate"
    && cls("ai:noise") === "classifier", "every drop reason the gate writes has a class");

  _resetGateVerdictsForTest();
  const drop = (t: string, s: string, reason: string, raw: string) => recordGateVerdict(t, s, { action: "drop", reason, category: "web", level: "info", parserUsed: "webaccess" }, raw);
  const store = (t: string, s: string, reason = "parsed:score=3") => recordGateVerdict(t, s, { action: "store", reason }, "x");
  for (let i = 0; i < 5; i++) drop("t1", "fw01", "low-score:0", `allowed connection ${i}`);
  drop("t1", "fw01", "duplicate", "allowed connection 4");
  drop("t1", "fw01", "noise-pattern", "GET /healthz HTTP/1.1");
  store("t1", "fw01"); store("t1", "fw01", "rule-match:score=0");
  drop("t1", "quiet01", "low-score:0", "one line");
  drop("t2", "fw01", "low-score:0", "another tenant's line");
  drop("t1", "big01", "low-score:0", "y".repeat(5000));

  const v = getGateVerdicts("t1");
  const fw = v.sources.find((s) => s.source === "fw01")!;
  ok(v.sources[0].source === "fw01" && v.totalSources === 3, `sources are listed most-dropped first  [${v.sources.map((s) => s.source).join(", ")}]`);
  ok(fw.stored === 2 && fw.keptByRule === 1 && fw.dropped.low_score === 5 && fw.dropped.duplicate === 1 && fw.dropped.noise === 1 && fw.droppedTotal === 7,
    `counts by reason  [stored ${fw.stored}, kept by a rule ${fw.keptByRule}, dropped ${JSON.stringify(fw.dropped)}]`);
  ok(fw.droppedPct === 77.8, `…and the share dropped  [${fw.droppedPct}%]`);
  const ls = fw.samples.low_score ?? [];
  ok(ls.length === 3 && ls.map((s) => s.line).join("|") === "allowed connection 2|allowed connection 3|allowed connection 4", `the last three dropped lines are kept, oldest out first  [${ls.map((s) => s.line).join(" | ")}]`);
  ok(ls[2].parser === "webaccess" && ls[2].category === "web" && ls[2].reason === "low-score:0", "…each with its parser, category and the gate's reason");
  ok(fw.samples.duplicate === undefined, "a duplicate keeps no sample (its line is the one already stored)");
  const big = v.sources.find((s) => s.source === "big01")!.samples.low_score![0].line;
  ok(big.length === 401 && big.endsWith("…"), `a long line is truncated  [${big.length} chars]`);
  ok(!JSON.stringify(v).includes("another tenant's line") && getGateVerdicts("t2").sources.length === 1 && getGateVerdicts("t3").sources.length === 0,
    "a tenant sees its own sources and lines only");
  ok(GATE_DROP_CLASSES.every((c) => typeof fw.dropped[c] === "number"), "every class has a count, so the table has no holes");
}

console.log("\n=== 5–6. the route and the screen ===");
{
  const routes = src("server/routes/featureRoutes.ts");
  const route = /router\.get\("\/gate-verdicts",([^\n]*)\n([\s\S]*?)\n\}\);/.exec(routes);
  ok(!!route && /isAuthenticated/.test(route[1]) && /requireAdmin/.test(route[1]) && /enforceTenantIsolation/.test(route[1]), "GET /api/gate-verdicts is authenticated, admin-only and tenant-isolated");
  ok(!!route && /getGateVerdicts\(tenantId, /.test(route[2]) && /requestTenantId\(req\)/.test(route[2]) && !/superadmin/.test(route[2].replace(/\/\/.*$/gm, "")),
    "…and always asks for the caller's own tenant — no role sees every tenant's lines");
  ok(/\/api\/gate-verdicts/.test(src("docs/API_QUICK_REFERENCE.md")), "the route is in the API quick reference");
  const gate = src("server/logGate.ts");
  ok(/export function gateLogSync\([\s\S]{0,400}?recordGateVerdict\(/.test(gate) && /export async function gateLog\([\s\S]{0,500}?recordGateVerdict\(/.test(gate),
    "both public gate entry points record their verdict");
  const page = src("client/src/pages/log-sources.tsx"), ui = src("client/src/components/GateVerdictsSection.tsx");
  ok(/<TabsTrigger value="gate"/.test(page) && /<GateVerdictsSection \/>/.test(page), "Log Sources has the Stored & Dropped tab");
  ok(/"\/api\/gate-verdicts"/.test(ui) && /"\/api\/gate-rules"/.test(ui) && /Keep lines like this/.test(ui) && /switch-gate-rule-/.test(ui),
    "…showing the verdicts, the gate rules with their switches, and a keep rule from a dropped line");
  ok(/Log Sources → Stored & Dropped/.test(src("server/defaultGateRules.ts")) && !/Settings → Log Gating/.test(src("server/defaultGateRules.ts") + src("docs/CONFIGURATION.md")),
    "nothing points at a \"Settings → Log Gating\" screen that never existed");
  ok(/Stored (?:&|and) Dropped/.test(src("README.md")), "README says where to look");
}

if (!requireLiveDb("gate verdicts through the real gate")) {
  console.log(`\n${passed} passed, ${failed} failed (database part skipped)`);
  process.exit(failed ? 1 : 0);
}

console.log("\n=== 4. through the real gate ===");
{
  const G = await import("../server/logGate");
  _resetGateVerdictsForTest();
  const T = `gv-${Math.random().toString(36).slice(2, 10)}`;
  const line = "Jul  2 10:00:01 appsrv01 batchd[311]: worker finished batch 12 in 340ms";
  const r = await G.gateLog(line, "appsrv01", "info", "syslog", T);
  const kept = await G.gateLog("Jul  2 10:00:02 appsrv01 sshd[99]: Failed password for root from 203.0.113.9 port 4022 ssh2", "appsrv01", "info", "syslog", T);
  G.gateLogSync({ raw: "tick", source: "edge02", isNoise: true, parsedOk: false, parsedMessage: "", parsedFields: {}, effectiveLevel: "info", effectiveCategory: "syslog", score: 0 }, T, []);
  const v = getGateVerdicts(T);
  const app = v.sources.find((s) => s.source === "appsrv01"), edge = v.sources.find((s) => s.source === "edge02");
  ok(r.action === "drop" && kept.action === "store", `control: one line dropped, one stored  [${r.reason} / ${kept.reason}]`);
  ok(app?.dropped.low_score === 1 && app?.stored === 1 && app?.samples.low_score?.[0]?.line === line && !!app?.samples.low_score?.[0]?.parser,
    `gateLog: the source shows 1 stored, 1 dropped, and the dropped line with its parser  [${app?.samples.low_score?.[0]?.parser}]`);
  ok(edge?.dropped.noise === 1 && edge?.samples.noise?.[0]?.line === "tick", "gateLogSync (the syslog path) records too");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
