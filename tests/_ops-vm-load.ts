/** ExSIEM — release regression test. */
/**
 * Load a real server module's source with its imports stubbed, so an
 * operations gate exercises the shipped function body (not a copy of it)
 * without a live database, broker or object store.
 *
 * Unstubbed relative imports throw, so a gate cannot silently run against a
 * dependency it did not mean to involve.
 */
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import * as vm from "node:vm";

const nodeRequire = createRequire(import.meta.url);
const ts = nodeRequire("typescript");

export const quietLogger = { info() {}, warn() {}, error() {}, debug() {}, child() { return quietLogger; } };

export function loadModule(rel: string, stubs: Record<string, any> = {}, tail = "", env: Record<string, string> = { NODE_ENV: "test" }): any {
  const full = resolve(process.cwd(), rel);
  const source = readFileSync(full, "utf8");
  const code = rel.endsWith(".ts")
    ? ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true } }).outputText
    : source;
  const module = { exports: {} as any };
  const req = (key: string) => {
    if (Object.prototype.hasOwnProperty.call(stubs, key)) return stubs[key];
    // The overlap watch and the node-health facts are plumbing every background
    // job now imports. A gate that loads a job to exercise its body gets a watch
    // that leaves the job's own flag in charge, unless it stubs one itself.
    if (key === "./cycleWatch" || key === "../cycleWatch") return { cycleWatch: () => ({ busy: (flag: boolean) => flag, state: () => ({}) }), LONG_CYCLE_LIMIT_MS: 7_200_000, DEFAULT_CYCLE_LIMIT_MS: 900_000, setCycleWatchLogger() {}, getCycleStates: () => [] };
    if (key === "./nodeHealth" || key === "../nodeHealth") return { setHealthFact() {}, getHealthFact: () => 0, localHealthFacts: () => ({}), sanitiseHealthFacts: () => ({}), mergeHealthFacts: () => ({}), summariseNodeHealth: () => ({ listenersDown: [], backgroundJobs: { status: "healthy", stalled: [], stallsSinceStart: 0 } }) };
    if (key === "./sourceClock" || key === "../sourceClock") return { noteClockSample() {}, clockCorrectionMs: () => 0 };
    if (key === "./ingestLedger" || key === "../ingestLedger") return { ledgerNote() {}, ledgerNoteEntries() {}, ledgerGateVerdict() {}, ledgerRefuse() {} };
    if (key === "./logger" || key === "../logger") return { createChildLogger: () => quietLogger, logger: quietLogger, default: quietLogger };
    if (key.startsWith("node:") || ["crypto", "path", "util", "fs", "fs/promises", "zlib", "stream", "stream/promises", "events", "os"].includes(key)) return nodeRequire(key);
    if (!key.startsWith(".") && !key.startsWith("@shared") && !key.startsWith("@/")) return nodeRequire(key);
    throw new Error(`Unstubbed dependency ${rel}: ${key}`);
  };
  const ctx: any = {
    module, exports: module.exports, require: req,
    process: { env, pid: process.pid, argv: [], execPath: process.execPath, on() {}, once() {}, send: undefined, hrtime: process.hrtime, memoryUsage: process.memoryUsage, cwd: () => process.cwd(), nextTick: process.nextTick },
    __dirname: dirname(full), __filename: full, console, Buffer, URL, TextEncoder, TextDecoder,
    setTimeout, clearTimeout, setInterval, clearInterval, setImmediate, clearImmediate, queueMicrotask, AbortController, AbortSignal, structuredClone,
    Date, Math, JSON, Promise,
  };
  vm.runInNewContext(code + "\n" + tail, ctx, { filename: full });
  return module.exports;
}
