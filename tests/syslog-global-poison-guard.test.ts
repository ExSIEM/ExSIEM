/**
 * Non-spoofable global slow-parse degrade (ingest/parser audit #1, HIGH).
 *
 * The only runtime defense against a pathologically slow-to-parse line pinning a
 * worker is the poison quarantine — which accumulates strikes PER SOURCE IP and
 * only quarantines a source after POISON_STRIKES slow batches. Over UDP the source
 * IP is trivially spoofable, so an attacker who floods with RANDOMIZED source IPs
 * never accumulates strikes on any single IP, is never quarantined, and keeps the
 * Piscina workers pinned on full (slow) parsing — a DoS that stalls ingest for
 * every tenant, defeating the compensating control by design.
 *
 * The fix adds a GLOBAL slow-parse counter that increments on every slow batch
 * regardless of source; when too many slow batches occur in a short window (a
 * symptom no single spoofed IP can hide), the whole listener drops to header-only
 * parsing for a cooldown (events still ingested). It's fed on BOTH the normal and
 * fast-lane paths and honored alongside the per-source quarantine.
 *
 * Source-invariant on syslogServer.ts (the counter + degrade are module-private).
 *
 * Usage: npx tsx tests/syslog-global-poison-guard.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readFileSync(join(__dirname, "..", "server", "syslogServer.ts"), "utf8");

console.log("Global (non-spoofable) slow-parse counter exists (syslogServer.ts):");
ok(/const GLOBAL_POISON_STRIKES\s*=/.test(src), "GLOBAL_POISON_STRIKES threshold defined (env-tunable)");
ok(/function _noteGlobalPoisonBatch\(\)/.test(src), "_noteGlobalPoisonBatch() accumulates slow batches globally");
ok(/function _isGlobalDegraded\(\)/.test(src), "_isGlobalDegraded() reports the global header-only degrade window");

const noteFn = src.slice(src.indexOf("function _noteGlobalPoisonBatch"), src.indexOf("function _isGlobalDegraded"));
ok(
  /_globalPoison\.count\s*>=\s*GLOBAL_POISON_STRIKES[\s\S]{0,80}?_globalDegradeUntil\s*=\s*now\s*\+\s*POISON_COOLDOWN_MS/.test(noteFn),
  "crossing the threshold arms a cooldown-bounded global degrade",
);
ok(
  /GLOBAL_POISON_WINDOW_MS[\s\S]{0,120}?_globalPoison\s*=\s*\{\s*count:\s*0/.test(noteFn),
  "the counter resets each window (rate, not lifetime, based)",
);

console.log("\nGlobal degrade is honored + fed on the parse paths:");
// Normal path: header-only when quarantined OR globally degraded.
ok(
  /_isQuarantined\(sourceIp\)\s*\|\|\s*_isGlobalDegraded\(\)/.test(src),
  "normal path parses header-only under the per-source quarantine OR the global degrade",
);
// Normal path feeds BOTH counters on a slow batch.
ok(
  /_notePoisonBatch\(sourceIp\);\s*\n\s*_noteGlobalPoisonBatch\(\)/.test(src),
  "a slow batch feeds both the per-source and the global counter",
);
// Fast lane also honors + feeds the global guard.
ok(
  /runWorkers\(rawLines, sourceIp, _isGlobalDegraded\(\)/.test(src),
  "fast lane parses header-only under the global degrade",
);
ok(
  /_tfDur[\s\S]{0,120}?_noteGlobalPoisonBatch\(\)/.test(src),
  "fast lane feeds the global counter on a slow batch",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
