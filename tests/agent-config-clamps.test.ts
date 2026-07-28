/**
 * Agent scheduler/listener config clamps — remote-push / runtime-overlay hardening.
 *
 * pullRemoteConfig() applies pushed values verbatim (`config[key] = remote[key]`)
 * and the persisted agent-runtime-config.json overlay re-applies them verbatim on
 * every restart — both bypass loadConfig()'s parseInt. Four core loops multiplied
 * such a value straight into setInterval (`config.X * 1000`); Node coerces an
 * invalid/zero/negative delay to 1ms, so one non-numeric value turned a 30s
 * scheduler into a ~1ms tick storm of blocking execSync collectors (root-agent
 * DoS, pushable fleet-wide, persistent across restarts). The listener ports had
 * sibling failure modes: http listen(NaN) throws synchronously (startup
 * crash-loop), while dgram bind(NaN) silently binds an EPHEMERAL port (silent
 * syslog loss), and a NaN otlpMaxBodyMb silently disabled the OTLP body cap
 * (`size > NaN` is always false → unbounded buffering).
 *
 * This test extracts the clamp helpers from the agent source and proves they
 * bound every hostile shape, and pins the call sites to the clamped helpers so
 * a raw `config.X * 1000` cannot silently return.
 */

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const agentSrc = readFileSync(join(__dirname, "..", "agent", "exsiem-agent.js"), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Extract a `function name(...) { ... }` body from the agent source and build a
// callable with a caller-supplied `config` in scope.
function extractFn(name: string, args: string[] = []): (...a: any[]) => any {
  const re = new RegExp(`function ${name}\\(([^)]*)\\) \\{([\\s\\S]*?)\\n\\}`, "m");
  const m = agentSrc.match(re);
  if (!m) throw new Error(`function ${name} not found in agent source`);
  return new Function("config", ...(m[1] ? m[1].split(",").map(s => s.trim()).filter(Boolean) : []), m[2]) as any;
}

console.log("\n=== interval helpers clamp every hostile config shape ===");
{
  const cases: Array<[string, number, number]> = [
    // [helper, expected floor (secs), expected default (secs)]
    ["metricsIntervalMs", 5, 30],
    ["fimIntervalMs", 30, 300],
    ["scaIntervalMs", 300, 86400],
    ["inventoryIntervalMs", 300, 86400],
  ];
  const key: Record<string, string> = {
    metricsIntervalMs: "intervalSecs",
    fimIntervalMs: "fimIntervalSecs",
    scaIntervalMs: "scaIntervalSecs",
    inventoryIntervalMs: "inventoryIntervalSecs",
  };
  for (const [name, floorSecs, defSecs] of cases) {
    const fn = extractFn(name);
    const call = (v: any) => fn({ [key[name]]: v });
    // Hostile shapes a push/overlay can deliver: they must all yield a bounded,
    // finite delay ≥ the floor — never NaN/0/negative (Node coerces those to 1ms).
    const hostile = [NaN, 0, -5, "abc", null, undefined, {}, [], "0", "-1", 1e-9, true];
    ok(hostile.every(v => { const ms = call(v); return Number.isFinite(ms) && ms >= floorSecs * 1000; }),
      `${name}: every hostile shape yields a finite delay ≥ ${floorSecs}s`);
    ok(call("abc") === defSecs * 1000, `${name}: non-numeric falls back to the shipped default (${defSecs}s)`);
    ok(call(1) === floorSecs * 1000 || 1 >= floorSecs, `${name}: sub-floor value is raised to the floor`);
    ok(call(3600) === 3600 * 1000, `${name}: a legitimate value passes through unchanged`);
    ok(call(String(defSecs + 1)) === (defSecs + 1) * 1000, `${name}: numeric strings (JSON via env) still parse`);
  }
}

console.log("\n=== safePort bounds listener ports ===");
{
  const fn = extractFn("safePort");
  const safePort = (v: any, d: number) => fn(undefined, v, d);
  ok(safePort(NaN, 514) === 514, "NaN → default (dgram would silently bind an ephemeral port)");
  ok(safePort("abc", 4318) === 4318, "non-numeric → default (http listen would throw → startup crash-loop)");
  ok(safePort(0, 514) === 514 && safePort(-1, 514) === 514, "0/negative → default");
  ok(safePort(70000, 514) === 514, "out-of-range → default");
  ok(safePort(1514, 514) === 1514 && safePort("1514", 514) === 1514, "valid ports (number or string) pass through");
}

console.log("\n=== call sites are pinned to the clamped helpers ===");
{
  ok(!/setManagedInterval\("metrics",[^,]+,\s*config\.intervalSecs/.test(agentSrc),
    "metrics loop no longer multiplies config.intervalSecs raw");
  ok(!/setManagedInterval\("fim",[^,]+,\s*config\.fimIntervalSecs/.test(agentSrc),
    "FIM loop no longer multiplies config.fimIntervalSecs raw");
  ok(!/setManagedInterval\("sca",[^,]+,\s*config\.scaIntervalSecs/.test(agentSrc),
    "SCA loop no longer multiplies config.scaIntervalSecs raw");
  ok(!/setManagedInterval\("inventory",[^,]+,\s*config\.inventoryIntervalSecs/.test(agentSrc),
    "inventory loop no longer multiplies config.inventoryIntervalSecs raw");
  ok((agentSrc.match(/setManagedInterval\("metrics", metricsTick, metricsIntervalMs\(\)\)/g) || []).length === 2,
    "both metrics call sites (startup + config push) use metricsIntervalMs()");
  ok((agentSrc.match(/setManagedInterval\("fim", fimTick, fimIntervalMs\(\)\)/g) || []).length === 2,
    "both FIM call sites use fimIntervalMs()");
  ok(/port: safePort\(config\.otlpPort, 4318\)/.test(agentSrc), "OTLP receiver port goes through safePort");
  ok(/maxBodyBytes: Math\.max\(1, parseInt\(config\.otlpMaxBodyMb, 10\) \|\| 16\)/.test(agentSrc),
    "OTLP body cap is re-clamped at the use site (NaN would disable the cap)");
  ok(/safePort\(config\.syslogPort, 514\)/.test(agentSrc), "syslog UDP bind port goes through safePort");
  ok(!/syslogServer\.bind\(config\.syslogPort/.test(agentSrc), "syslog bind no longer uses the raw config port");
}

console.log("\n=== tailer decodes UTF-8 across read boundaries ===");
{
  // A multi-byte character straddling the 64 KB read boundary must not be decoded
  // as two invalid halves (U+FFFD corruption of the stored message AND of the
  // text local detection rules match against).
  ok(/require\("string_decoder"\)/.test(agentSrc), "agent imports string_decoder");
  ok(/pending \+ decoder\.write\(buf\.subarray\(0, bytesRead\)\)/.test(agentSrc),
    "drainTo feeds raw bytes through a stateful StringDecoder");
  ok(!/pending \+ buf\.slice\(0, bytesRead\)\.toString\("utf8"\)/.test(agentSrc),
    "the bare per-chunk Buffer.toString decode is gone");
  ok((agentSrc.match(/decoder = new StringDecoder\("utf8"\)/g) || []).length >= 4,
    "decoder state is reset at every tail reset point (init, reopen, truncation, rotation)");
}

console.log(`\n=== agent-config-clamps: ${passed} passed, ${failed} failed ===`);
if (failed > 0) process.exit(1);
console.log("One bad pushed/persisted config value can no longer storm the scheduler, brick startup, mis-bind syslog, or uncap the OTLP body.");
