/**
 * NUL bytes are stripped from ingested events before the DB sink (ingest/parser
 * audit #2, MEDIUM).
 *
 * PostgreSQL text/jsonb cannot store a NUL (U+0000). A NUL-bearing row therefore
 * aborts the fast COPY path, then the unnest insert, and is finally DROPPED
 * (dead-lettered) by the bisect isolator. So an attacker who gets a log line
 * ingested with an embedded NUL (a crafted username/filename/URL with %00)
 * silently deletes THAT exact event from the SIEM (anti-forensics), and a NUL
 * stream collapses ingest throughput for co-located logs.
 *
 * The fix strips NUL from every top-level string field in batchLogWriter.normalize
 * — the common sink every ingest path (syslog/HTTP/agent/OTLP) flows through —
 * keeping the data AND the fast COPY path. A .includes() guard skips the replace
 * for the common clean line.
 *
 * Source-invariant on batchLogWriter.ts (normalize is private) + a behavioral
 * check of the exact strip expression.
 *
 * Usage: npx tsx tests/ingest-nul-strip.test.ts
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

const src = readFileSync(join(__dirname, "..", "server", "batchLogWriter.ts"), "utf8");

console.log("normalize() strips NUL from string fields (batchLogWriter.ts):");
const nIdx = src.indexOf("private normalize(entry: BatchLogEntry)");
const nBody = src.slice(nIdx, src.indexOf("enqueue(entry", nIdx));
ok(nIdx !== -1, "normalize located");

// The strip loop over string fields, guarded by includes, replacing U+0000.
// Since audit 110 ING-16 the loop is stripNulFromRow(), shared with the durable
// ingest queue; normalize() hands it the entry.
const rIdx = src.indexOf("export function stripNulFromRow");
const rBody = rIdx === -1 ? "" : src.slice(rIdx, src.indexOf("\n}\n", rIdx));
ok(
  /stripNulFromRow\(entry\b/.test(nBody) && /for\s*\(const k in row\)/.test(rBody),
  "iterates the entry's fields",
);
ok(
  /typeof v === "string"\)\s*\{\s*if \(v\.includes\("\\u0000"\)\)[\s\S]{0,60}?v\.replace\(\/\\u0000\/g,\s*""\)/.test(rBody),
  "NUL-bearing string fields are replaced (U+0000 stripped), guarded by includes",
);

// Behavioral: the strip expression actually removes NUL and leaves clean text.
const NUL = String.fromCharCode(0);
const strip = (v) => (v.includes(NUL) ? v.replace(new RegExp(NUL, "g"), "") : v);
ok(strip("admin" + NUL + "hidden") === "adminhidden", "a NUL in the middle of a value is removed");
ok(strip("clean line") === "clean line", "a clean value is unchanged");
ok(strip(NUL + NUL + "x") === "x", "leading NULs removed");

// The strip runs BEFORE the capacity/spill decision (normalize is called first in enqueue).
ok(
  /Normalize FIRST[\s\S]{0,80}?this\.normalize\(entry\)/.test(src),
  "normalize (incl. NUL strip) runs before the enqueue/spill decision",
);

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
