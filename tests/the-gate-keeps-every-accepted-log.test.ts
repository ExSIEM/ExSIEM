/** ExSIEM — release regression test. */
/**
 * By default the log gate stores every accepted event.
 *
 * WHY. The gate was built to cut volume, and it did so on its own judgement and
 * by default: a line matching a built-in "noise" pattern, an info-level event
 * with no security keyword that no rule wanted ("low-score"), a line whose
 * parsed text repeated inside a minute, a source over its rate, an
 * unknown-format line a model voted against — each was accepted from the
 * sender and never stored. It was found when 21 of 50 lines a test had sent
 * were missing with nothing logged but "gateDropped=21". ExSIEM is a SIEM: what
 * a host sent has to be there when someone asks. Reduction is now something an
 * operator switches ON (LOG_GATE_REDUCTION=on), knowing what it discards.
 *
 * WHAT IS PINNED, through the real gate on both of its paths:
 *   default (reduction off)
 *     1. a "noise" line, a score-0 info line and repeated lines sharing their
 *        parsed text are all stored — on gateLog (HTTP, agents, files) and on
 *        gateLogSync (syslog);
 *     2. the syslog worker does not pre-mark a line as noise, so it is parsed;
 *     3. what still drops is not the gate's judgement: a drop rule the tenant
 *        wrote, an empty line, and a byte-identical RECORD of a kind rules
 *        count, sent again (a sender's retry must not count twice);
 *     4. the statistics say reduction is off.
 *   reduction on
 *     5. the same lines are dropped as before, for the same reasons.
 *   and
 *     6. the setting is documented where an operator will look.
 *
 * Red-proof (done, then restored): make reductionOn() return true. Parts 1, 2
 * and 4 go red.
 *
 * Run: npx tsx --env-file=.env tests/the-gate-keeps-every-accepted-log.test.ts   (needs the database)
 */
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
const here = dirname(fileURLToPath(import.meta.url));
const src = (rel: string) => readFileSync(join(here, "..", rel), "utf8");

if (!requireLiveDb("the gate keeps every accepted log")) {
  console.log("\n0 passed, 0 failed (needs the database)");
  process.exit(0);
}
delete process.env.LOG_GATE_REDUCTION;
const G = await import("../server/logGate");

const NOISE = "<30>Jul  2 10:00:01 web-01 systemd[1]: Started Daily apt download activities.";
const dull = (n: number) => `Jul  2 10:00:0${n} appsrv01 batchd[311]: worker finished batch ${n} in 340ms`;
const sameText = (sec: number) => `<30>Jul  2 10:00:0${sec} appsrv01 batchd[311]: heartbeat ok`;
const FAILED_LOGIN = "Jul  2 10:00:07 appsrv01 sshd[99]: Failed password for root from 203.0.113.9 port 4022 ssh2";
const syncEntry = (raw: string, over: Record<string, unknown> = {}) => ({
  raw, source: "edge02", isNoise: false, parsedOk: true, parsedMessage: raw.replace(/^.*?: /, ""), parsedFields: {},
  effectiveLevel: "info", effectiveCategory: "syslog", score: 0, parserUsed: "syslog", ...over,
});
const tenant = () => `keep-${Math.random().toString(36).slice(2, 10)}`;

console.log("\n=== default: the gate's own heuristics drop nothing ===");
{
  const T = tenant();
  ok(G.gateReductionEnabled() === false, "reduction is off unless it is switched on");
  const noise = await G.gateLog(NOISE, "web-01", "info", "syslog", T);
  ok(noise.action === "store", `a line matching a built-in noise pattern is stored  [${noise.action}:${noise.reason}]`);
  const low = [await G.gateLog(dull(1), "appsrv01", "info", "syslog", T), await G.gateLog(dull(2), "appsrv01", "info", "syslog", T)];
  ok(low.every((r) => r.action === "store"), `info lines with no security keyword and no interested rule are stored  [${low.map((r) => `${r.action}:${r.reason}`).join(" , ")}]`);
  const rep = [await G.gateLog(sameText(3), "appsrv01", "info", "syslog", T), await G.gateLog(sameText(4), "appsrv01", "info", "syslog", T), await G.gateLog(sameText(5), "appsrv01", "info", "syslog", T)];
  ok(rep.every((r) => r.action === "store"), `three events a second apart with the same parsed text are three stored events  [${rep.map((r) => r.action).join(",")}]`);

  const sNoise = G.gateLogSync(syncEntry("tick", { isNoise: true, parsedOk: false, parsedMessage: "" }) as any, T, []);
  ok(sNoise.action === "store", `syslog path: a line the worker marked as noise is still stored  [${sNoise.action}:${sNoise.reason}]`);
  const sLow = [G.gateLogSync(syncEntry(dull(6)) as any, T, []), G.gateLogSync(syncEntry(dull(7)) as any, T, [])];
  ok(sLow.every((r) => r.action === "store"), `syslog path: score-0 lines are stored  [${sLow.map((r) => `${r.action}:${r.reason}`).join(" , ")}]`);
  const sRep = [1, 2, 3].map((n) => G.gateLogSync(syncEntry(sameText(n), { parsedMessage: "heartbeat ok" }) as any, T, []));
  ok(sRep.every((r) => r.action === "store"), `syslog path: repeats of one parsed text are all stored  [${sRep.map((r) => r.action).join(",")}]`);
  const st = G.getGateStats();
  ok(st.reductionEnabled === false, "the gate's statistics report reduction as off");
}

console.log("\n=== default: the syslog worker parses a 'noise' line instead of setting it aside ===");
{
  const dir = mkdtempSync(join(tmpdir(), "exsiem-gate-worker-"));
  const file = join(dir, "probe.mts");
  writeFileSync(file, `import w from ${JSON.stringify(join(here, "..", "server", "syslogWorker.ts"))};
const out: any = await (w as any)({ lines: [${JSON.stringify(NOISE)}], sourceIp: "192.0.2.10" });
const e = (Array.isArray(out) ? out : out.entries ?? out.results)[0];
console.log("PROBE " + JSON.stringify({ isNoise: e.isNoise, parsedOk: e.parsedOk }));
process.exit(0);
`);
  const run = (mode: string) => {
    const env = { ...process.env } as Record<string, string>;
    if (mode) env.LOG_GATE_REDUCTION = mode; else delete env.LOG_GATE_REDUCTION;
    const r = spawnSync(process.execPath, [join(here, "..", "node_modules", "tsx", "dist", "cli.mjs"), file], { cwd: join(here, ".."), encoding: "utf8", env, timeout: 120_000 });
    const m = /PROBE (\{.*\})/.exec(r.stdout ?? "");
    return m ? JSON.parse(m[1]) : { error: `${r.stdout ?? ""}${r.stderr ?? ""}`.slice(-300) };
  };
  const off = run(""), on = run("on");
  rmSync(dir, { recursive: true, force: true });
  ok(off.isNoise === false, `with reduction off the worker does not mark a systemd timer line as noise  [${JSON.stringify(off)}]`);
  ok(on.isNoise === true, `with reduction on it does, as before  [${JSON.stringify(on)}]`);
}

console.log("\n=== default: what still drops is an instruction or a retry, not a judgement ===");
{
  const T = tenant();
  const rule = { id: "r1", type: "drop" as const, pattern: /heartbeat ok/ };
  const ruled = G.gateLogSync(syncEntry(sameText(1), { parsedMessage: "heartbeat ok" }) as any, T, [rule] as any);
  ok(ruled.action === "drop" && ruled.reason === "tenant-rule:r1", `a drop rule the tenant wrote is obeyed  [${ruled.action}:${ruled.reason}]`);
  const empty = await G.gateLog("   ", "appsrv01", "info", "syslog", T);
  ok(empty.action === "drop" && empty.reason === "empty", `an empty line is not stored (there is nothing to store)  [${empty.action}:${empty.reason}]`);
  const first = await G.gateLog(FAILED_LOGIN, "appsrv01", "info", "syslog", T), again = await G.gateLog(FAILED_LOGIN, "appsrv01", "info", "syslog", T);
  ok(first.action === "store" && again.action === "drop" && again.reason === "duplicate", `the byte-identical failed-login RECORD sent again is a retry, counted once  [${first.action}, ${again.action}:${again.reason}]`);
  const other = await G.gateLog(FAILED_LOGIN.replace("10:00:07", "10:00:08"), "appsrv01", "info", "syslog", T);
  ok(other.action === "store", `…and another failed login a second later is its own event  [${other.action}:${other.reason}]`);
}

console.log("\n=== reduction on: the gate drops as it did ===");
{
  process.env.LOG_GATE_REDUCTION = "on";
  const T = tenant();
  ok(G.gateReductionEnabled() === true, "LOG_GATE_REDUCTION=on switches it on");
  const noise = await G.gateLog(NOISE, "web-01", "info", "syslog", T);
  ok(noise.action === "drop" && noise.reason === "noise-pattern", `the noise line is dropped  [${noise.action}:${noise.reason}]`);
  const low = await G.gateLog(dull(8), "appsrv01", "info", "syslog", T);
  ok(low.action === "drop" && /^low-score:/.test(low.reason), `the score-0 line is dropped as low-score  [${low.action}:${low.reason}]`);
  const sLow = G.gateLogSync(syncEntry(dull(9)) as any, T, []);
  ok(sLow.action === "drop" && /^low-score:/.test(sLow.reason), `syslog path: likewise  [${sLow.action}:${sLow.reason}]`);
  const sNoise = G.gateLogSync(syncEntry("tick", { isNoise: true, parsedOk: false, parsedMessage: "" }) as any, T, []);
  ok(sNoise.action === "drop" && sNoise.reason === "noise-pattern", `syslog path: a worker-marked noise line is dropped  [${sNoise.action}:${sNoise.reason}]`);
  const keep = await G.gateLog(FAILED_LOGIN.replace("10:00:07", "10:00:09"), "appsrv01", "info", "syslog", T);
  ok(keep.action === "store", "…and a failed login is still stored");
  delete process.env.LOG_GATE_REDUCTION;
}

console.log("\n=== the setting is where an operator will look ===");
{
  const conf = src("docs/CONFIGURATION.md"), readme = src("README.md"), env = src(".env.example");
  ok(/\| `LOG_GATE_REDUCTION` \| off \|/.test(conf), "docs/CONFIGURATION.md has LOG_GATE_REDUCTION, default off");
  ok(/LOG_GATE_REDUCTION/.test(readme) && /LOG_GATE_REDUCTION/.test(env), "README.md and .env.example name it");
  ok(/LOG_GATE_MIN_SCORE` \|[^\n]*LOG_GATE_REDUCTION/.test(conf), "…and LOG_GATE_MIN_SCORE says it only applies when reduction is on");
}

console.log("\n=== judging a line leaves nothing behind that holds a process open ===");
{
  // With reduction off every line reaches the per-source rate check, whose
  // five-second eviction timer was a referenced interval: a script that judged
  // one line and finished never exited (two suites ran to their 500 s timeout).
  const dir = mkdtempSync(join(tmpdir(), "exsiem-gate-exit-"));
  const f = join(dir, "one.mts");
  writeFileSync(f, `import { checkSourceRate } from ${JSON.stringify(join(here, "..", "server/sourceRateLimiter.ts"))};\ncheckSourceRate("10.0.0.1", "t");\nconsole.log("judged");\n`);
  const r = spawnSync(process.execPath, ["--import", "tsx", f], { cwd: join(here, ".."), encoding: "utf8", timeout: 20_000 });
  rmSync(dir, { recursive: true, force: true });
  ok(/judged/.test(r.stdout ?? ""), `the rate check ran${r.stderr ? ` — ${String(r.stderr).slice(0, 160)}` : ""}`);
  ok(r.status === 0 && r.signal === null, `…and the process then ended on its own [status ${r.status}, signal ${r.signal}]`);
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
