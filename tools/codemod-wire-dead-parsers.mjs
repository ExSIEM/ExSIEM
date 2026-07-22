#!/usr/bin/env node
/**
 * Round 281: wire the dead parsers.
 *
 * An audit found 1,635 of 3,898 `parse*` functions in server/logParsers.ts were
 * NEVER CALLED — whole authored vendor batches (B201-B2xx identity/SIEM/MDM/GRC
 * families, the Tenable/Semperis/Netwrix AD-security batch, parseHAProxyLog, …)
 * plus 34 auto-generated `DupNNNNN` duplicate leftovers. The README parser count
 * included all of them.
 *
 * This codemod:
 *   1. deletes the Dup* duplicates (their originals are live);
 *   2. wires every remaining dead `(line: string)` parser into the dispatch
 *      chain in ONE block inserted immediately BEFORE the kv-generic fallback —
 *      i.e. after the entire hand-ordered vendor chain — so a newly wired parser
 *      can only claim lines NO earlier parser recognized. Safe by construction:
 *      this adds coverage and can never steal a line from a live parser.
 *   3. hard-asserts the counts and re-scans to prove zero dead parsers remain
 *      (unwireable signatures are reported and must be handled by hand).
 *
 * Idempotent: running on an already-wired file finds nothing to do.
 */
import { readFileSync, writeFileSync } from "node:fs";

const FILE = new URL("../server/logParsers.ts", import.meta.url).pathname;
let src = readFileSync(FILE, "utf8");

const ANCHOR = "  // 30. Generic key=value fallback";
if (!src.includes(ANCHOR)) { console.error("kv-generic anchor not found"); process.exit(1); }

// ── analysis ────────────────────────────────────────────────────────────────
function findDead(text) {
  const defs = [...text.matchAll(/^function (parse\w+)\(/gm)].map(m => m[1]);
  const calls = {};
  for (const m of text.matchAll(/\b(parse\w+)\(/g)) calls[m[1]] = (calls[m[1]] ?? 0) + 1;
  // exactly one occurrence of `NAME(` == the definition itself → never called
  return new Set(defs.filter(n => (calls[n] ?? 0) <= 1));
}

const dead = findDead(src);
const dups = [...dead].filter(n => /Dup\d+$/.test(n));
const toWire = [];
const skipped = [];
for (const n of dead) {
  if (/Dup\d+$/.test(n)) continue;
  const sig = new RegExp(`^function ${n}\\(line: string\\): NormalizedLog \\| null \\{`, "m");
  if (sig.test(src)) toWire.push(n);
  else skipped.push(n);
}
// stable order: by position in file (keeps related batch parsers adjacent)
toWire.sort((a, b) => src.indexOf(`function ${a}(`) - src.indexOf(`function ${b}(`));

console.log(`dead: ${dead.size}  dups-to-delete: ${dups.length}  to-wire: ${toWire.length}  skipped (non-standard signature): ${skipped.length}`);
if (skipped.length) console.log("  skipped:", skipped.join(", "));

// ── 1. delete Dup* duplicates (function start → next column-0 close brace) ──
let deleted = 0;
for (const n of dups) {
  const startRe = new RegExp(`(?:^// [^\n]*\n)?^function ${n}\\([^\n]*\n`, "m");
  const m = startRe.exec(src);
  if (!m) { console.error(`cannot locate ${n}`); process.exit(1); }
  const start = m.index;
  const end = src.indexOf("\n}\n", start);
  if (end < 0) { console.error(`cannot find end of ${n}`); process.exit(1); }
  src = src.slice(0, start) + src.slice(end + 3);
  deleted++;
}

// ── 2. build + insert the late-chain dispatch block ─────────────────────────
if (toWire.length) {
  const lines = toWire.map(n => `  { const parsed = ${n}(trimmed); if (parsed) return _memoHit(${n}, parsed); }`);
  const block = [
    "  // ── Late-chain batch dispatch (Round 281, tools/codemod-wire-dead-parsers.mjs) ──",
    `  // ${toWire.length} authored vendor parsers (B2xx identity/SIEM/MDM/GRC batches, the`,
    "  // AD-security batch, and other stragglers) were defined but never dispatched —",
    "  // unreachable dead code counted in the README parser number. They are wired",
    "  // HERE, after the entire hand-ordered vendor chain and before the kv-generic",
    "  // fallback, so a late parser can only claim lines no earlier parser recognized:",
    "  // adds coverage, can never steal. Per-source cost is absorbed by the parser-",
    "  // affinity memo; cold no-match lines pay cheap string-gate tests only.",
    ...lines,
    "",
  ].join("\n");
  src = src.replace(ANCHOR, block + ANCHOR);
}

// ── 3. verify ────────────────────────────────────────────────────────────────
const after = findDead(src);
const remaining = [...after].filter(n => !skipped.includes(n));
if (deleted !== dups.length) { console.error(`deleted ${deleted} != expected ${dups.length}`); process.exit(1); }
if (remaining.length) { console.error(`still dead after wiring: ${remaining.length}: ${remaining.slice(0, 10).join(", ")}…`); process.exit(1); }

writeFileSync(FILE, src);
console.log(`OK: deleted ${deleted} duplicates, wired ${toWire.length} parsers, ${skipped.length} left for manual handling.`);
