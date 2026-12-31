/** ExSIEM — release regression test. */
/**
 * A decoy or canary hit, a detection the agent raised itself, anything
 * critical: these go ahead of bulk telemetry in the agent's queue and start a
 * send at once.
 *
 * Why: on the Windows runner (windows-agent-e2e, run 52412549555) a canary hit
 * reached ExSIEM 90+ s late, queued behind thousands of Security-log and
 * process events. A trap's value is that someone hears about it now.
 *
 * The agent's own queue functions are run here, cut from agent/exsiem-agent.js
 * by name (so this tests the shipped code, not a copy), with delivery stubbed.
 *
 * flushQueue also writes detailed delivery logging when the local console
 * switches it on (exsiem-console.js createDebugSwitch). The harness had no
 * such switch, so the first delivered batch threw inside flushQueue's own
 * try, was handled as a failed delivery and stopped the drain: this test went
 * red on main when the console landed. The harness now carries the real
 * switch, and part 4 runs the drain with it on.
 *
 * Run: npx tsx tests/a-trap-alert-does-not-wait-behind-bulk-telemetry.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { createRequire } from "node:module";

const { createDebugSwitch } = createRequire(import.meta.url)("../agent/exsiem-console.js");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = readFileSync(join(ROOT, "agent/exsiem-agent.js"), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

/** The text of `function name(...) {...}` (or `async function`), by brace matching. */
function cut(name: string): string {
  const m = new RegExp(`(?:async )?function ${name}\\(`).exec(src);
  if (!m) throw new Error(`function ${name} not found in the agent`);
  let i = src.indexOf("{", m.index), depth = 0;
  for (; i < src.length; i++) {
    const ch = src[i];
    if (ch === "{") depth++;
    else if (ch === "}") { depth--; if (depth === 0) break; }
    else if (ch === "/" && src[i + 1] === "/") { i = src.indexOf("\n", i); }
    else if (ch === "\"" || ch === "'" || ch === "`") { const q = ch; for (i++; i < src.length && src[i] !== q; i++) if (src[i] === "\\") i++; }
  }
  return src.slice(m.index, i + 1);
}

function harness(opts: { failFirstSend?: boolean; spool?: boolean; maxMem?: number; debug?: boolean } = {}) {
  const sent: any[][] = [];
  const spooled: any[][] = [];
  const debugLines: string[] = [];
  // The shipped switch, off unless a test turns it on, as in a running agent.
  const debugSwitch = createDebugSwitch();
  if (opts.debug) debugSwitch.set(true);
  let sends = 0;
  const ctx: any = {
    logQueue: [], urgentHead: 0, urgentFlushScheduled: false, flushInProgress: false, inFlightBatch: null, shuttingDown: false,
    LIVE_BATCHES_PER_SPOOL_REPLAY: 10,
    BATCH_SIZE: 100, QUEUE_MAX_MEM: opts.maxMem ?? 50_000,
    config: { url: "http://stand-in" },
    stats: { totalSent: 0, totalDropped: 0, lastError: null },
    delivery: { n: 0, sumMs: 0, maxMs: 0, loopLagMaxMs: 0 },
    logSpool: { enabled: () => !!opts.spool, hasData: () => false },
    spoolFailedBatch: (b: any[]) => { spooled.push(b); return true; },
    reportEventLoss: () => {},
    drainSpool: async () => {},
    debugSwitch,
    console: { log: (m: string) => { debugLines.push(String(m)); } },
    flushCalls: 0,
    sendWithRetry: async (_u: string, _m: string, batch: any[]) => {
      sends++;
      if (opts.failFirstSend && sends === 1) throw new Error("server unavailable");
      sent.push(batch);
    },
    setImmediate: (fn: () => void) => { ctx.immediates.push(fn); },
    immediates: [] as Array<() => void>,
  };
  vm.createContext(ctx);
  vm.runInContext(`${cut("isUrgentEvent")}\n${cut("pushToQueue")}\n${cut("flushQueue")}\n${cut("dbg")}\n${cut("summariseSources")}\n` +
    "this.isUrgentEvent = isUrgentEvent; this.pushToQueue = pushToQueue; this.flushQueue = flushQueue;", ctx);
  // The real flushQueue, but count the immediate flushes the urgent path asks for.
  const realFlush = ctx.flushQueue;
  ctx.flushQueue = async () => { ctx.flushCalls++; return realFlush(); };
  vm.runInContext("flushQueue = this.flushQueue;", ctx);
  return { ctx, sent, spooled, debugLines };
}
const bulk = (i: number) => ({ message: `exec: p${i}.exe`, source: "process-exec", level: "info", category: "process" });
const trap = (n: string) => ({ message: `Canary file ${n} was modified`, source: "decoy", level: "error", category: "deception" });

console.log("\n1. an urgent event goes ahead of the backlog, and starts a send at once");
{
  const { ctx, sent } = harness();
  for (let i = 0; i < 3000; i++) ctx.pushToQueue(bulk(i));
  ok(ctx.immediates.length === 0, "bulk telemetry alone schedules no immediate send (it rides the 5 s timer)");
  ctx.pushToQueue(trap("passwords.txt"));
  ctx.pushToQueue({ message: "Office spawns PowerShell", source: "pre-detection", level: "error", category: "process" });
  ok(ctx.logQueue[0].category === "deception" && ctx.logQueue[1].source === "pre-detection", `the trap hit and the detection are first in a queue of ${ctx.logQueue.length}`);
  ok(ctx.urgentHead === 2, `two urgent events at the head (${ctx.urgentHead})`);
  ok(ctx.immediates.length === 1, `one immediate send is scheduled for both (${ctx.immediates.length})`);
  ctx.pushToQueue(bulk(9999));
  ok(ctx.logQueue[ctx.logQueue.length - 1].message === "exec: p9999.exe" && ctx.logQueue[2].message === "exec: p0.exe", "bulk still joins the tail, in order, behind the urgent head");
  ctx.immediates.shift()!();
  await new Promise((r) => setTimeout(r, 10));
  ok(sent.length > 0 && sent[0][0].category === "deception", `the first batch sent leads with the trap hit (${sent[0]?.[0]?.message})`);
  ok(ctx.urgentHead === 0 && ctx.logQueue.length === 0, `the whole queue drained in order; urgent head back to 0 (${ctx.urgentHead}, ${ctx.logQueue.length} left)`);
}

console.log("\n2. a failed send puts the batch back with urgent events still first");
{
  const { ctx } = harness({ failFirstSend: true });
  for (let i = 0; i < 150; i++) ctx.pushToQueue(bulk(i));
  ctx.pushToQueue(trap("a.txt"));
  ctx.immediates.length = 0;
  await ctx.flushQueue();   // first send fails: the batch (trap + 99 bulk) goes back
  ctx.pushToQueue(trap("b.txt"));
  ok(ctx.logQueue[0].message.includes("a.txt") && ctx.logQueue[1].message.includes("b.txt"), `both trap hits lead after the requeue (${ctx.logQueue.slice(0, 2).map((e: any) => e.message).join(" | ")})`);
  ok(ctx.urgentHead === 2, `urgent head counts both (${ctx.urgentHead})`);
  ok(ctx.logQueue.length === 152 && ctx.logQueue[2].message === "exec: p0.exe", `nothing lost and bulk order kept (${ctx.logQueue.length}, ${ctx.logQueue[2].message})`);
}

console.log("\n3. memory overflow spills bulk to the disk spool, never the urgent head");
{
  const { ctx, spooled } = harness({ spool: true, maxMem: 150 });
  ctx.pushToQueue(trap("c.txt"));
  for (let i = 0; i < 200; i++) ctx.pushToQueue(bulk(i));
  ok(spooled.length >= 1 && spooled.every((b) => b.every((e: any) => e.category !== "deception")), `${spooled.length} spilled batch(es), none holding the trap hit`);
  ok(ctx.logQueue[0].message.includes("c.txt") && ctx.urgentHead === 1, "the trap hit is still first in memory");
}

console.log("\n4. detailed delivery logging, switched on from the console, changes nothing about delivery");
{
  const quiet = harness();
  const loud = harness({ debug: true });
  for (const h of [quiet, loud]) {
    for (let i = 0; i < 250; i++) h.ctx.pushToQueue(bulk(i));
    h.ctx.pushToQueue(trap("d.txt"));
    h.ctx.immediates.length = 0;
    await h.ctx.flushQueue();
  }
  ok(quiet.debugLines.length === 0, "off (as an agent starts): nothing is written");
  ok(loud.ctx.logQueue.length === 0 && loud.ctx.urgentHead === 0 && loud.ctx.stats.totalSent === 251 && loud.ctx.stats.lastError === null,
    `on: the queue still drains, nothing is counted as a failed delivery (${loud.ctx.logQueue.length} left, ${loud.ctx.stats.totalSent} sent, error ${loud.ctx.stats.lastError})`);
  ok(JSON.stringify(loud.sent) === JSON.stringify(quiet.sent), `…in the same batches, in the same order (${loud.sent.length} batches)`);
  ok(loud.debugLines.length === loud.sent.length && /^\[debug\] delivered 100 event\(s\) in \d+ ms \(151 still queued; sources: process-exec 99, decoy 1\)$/.test(loud.debugLines[0]),
    `…and each batch is logged with its size, timing and sources (${loud.debugLines[0]})`);
}

console.log(`\n${failed ? "✗" : "✓"} a-trap-alert-does-not-wait-behind-bulk-telemetry: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
