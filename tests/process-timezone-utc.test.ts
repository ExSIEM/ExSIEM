/**
 * The process must run in UTC, or ExQL silently returns nothing.
 *
 * security_logs.timestamp is `timestamp without time zone`, written by two
 * paths that resolve a timezone differently:
 *
 *   · bulk ingest — storage.ts inserts through `unnest($n::timestamptz[])`, so
 *     the value converts via the DB SESSION timezone (pinned to UTC in db.ts);
 *   · JS Date parameters — node-postgres serializes these using the NODE
 *     PROCESS timezone.
 *
 * exqlEngine gives every `last Nh` query an upper bound (`end = new Date()`,
 * "exclude future-dated records"). Send that bound from a process on a local
 * timezone while rows were stored in UTC and the bound sits behind every row,
 * so the query matches nothing — no error, no empty-state hint, just no
 * results for anything. Reported from the field as "Query Explorer isn't
 * working at all".
 *
 * Reproduced against PostgreSQL 16 with the real pg driver, same instant, one
 * temp table, DB session on UTC:
 *
 *   process TZ America/New_York   ingest stored 02:40:36, bound read as 22:40:36  -> 0 rows
 *   process TZ UTC                ingest stored 02:40:36, bound read as 02:40:36  -> 1 row
 *
 * Usage: npx tsx tests/process-timezone-utc.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { stripComments } from "./_strip-comments";

const __dirname = dirname(fileURLToPath(import.meta.url));
const BOOT  = readFileSync(join(__dirname, "../server/bootTimezone.ts"), "utf8");
const INDEX = readFileSync(join(__dirname, "../server/index.ts"), "utf8");
// Comments stripped: the upper-bound assertion below used to require the
// trailing `// implicit upper bound` comment as part of its pattern, so
// deleting the explanation broke it and deleting the CODE did not.
const EXQL  = stripComments(readFileSync(join(__dirname, "../server/exqlEngine.ts"), "utf8"));
const WINDOW = stripComments(readFileSync(join(__dirname, "../server/exqlTimeWindow.ts"), "utf8"));
const DB    = readFileSync(join(__dirname, "../server/db.ts"), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\nProcess timezone\n");

ok(/^process\.env\.TZ = "UTC";$/m.test(BOOT),
   "bootTimezone pins process.env.TZ to UTC");

// Order is the whole point: ESM runs imports in order, so this must precede any
// module that reads a clock. Set it after and something has already captured local time.
const bootAt  = INDEX.indexOf('from "./bootTimezone"');
const firstIm = INDEX.indexOf("import express");
ok(bootAt !== -1, "server/index.ts imports bootTimezone");
ok(bootAt !== -1 && firstIm !== -1 && bootAt < firstIm,
   "it is the FIRST import, before any clock-reading module");
// "Before express" was not enough: ./containmentDispatch (and everything it
// imports) was evaluated ahead of it. The first import statement of the file
// must be bootTimezone itself.
const firstImport = INDEX.match(/^import\s[^;]*?from\s+["']([^"']+)["'];?/m)?.[1];
ok(firstImport === "./bootTimezone", `bootTimezone is the file's very first import (first is ${firstImport})`);

// An operator-set TZ must not win: a local TZ here does not change presentation,
// it corrupts range queries.
ok(/Deliberately NOT honouring an operator-set TZ/.test(BOOT),
   "an operator-set TZ is deliberately overridden, and the reason is recorded");
ok(/TZ_WAS_OVERRIDDEN/.test(INDEX) && /timezone pinned to UTC/i.test(INDEX),
   "the override is surfaced once at startup rather than happening invisibly");

// The coupling this protects: if ExQL ever drops the upper bound, the hazard
// changes shape, and whoever removes it should see this test.
//
// Anchored on the two statements TOGETHER, in the relative-range branch, on
// comment-stripped source. The old pattern was
// `/end = new Date\(\);\s*\/\/ implicit upper bound/` — half of it was the
// explanatory comment, so deleting the sentence turned this red while the bound
// still worked, and the assertion said nothing about the bound being in the
// branch that needs it.
// The relative-range branch moved to server/exqlTimeWindow.ts when relative
// windows began resolving at execution time; the two bounds are still set
// together there, from the clock the query is being executed under.
ok(/start: new Date\(now\.getTime\(\) - spec\.ms\), end: new Date\(now\.getTime\(\)\)/.test(WINDOW),
   "the engine still applies an upper time bound in the relative-range branch (the read side of the coupling)");
// `lte` for every query; `lt` only for one piece of a sliced aggregate, whose
// pieces are half-open (server/exqlSlicedAggregate.ts).
ok(/\(execOpts\?\.window\?\.endExclusive \? lt : lte\)\(securityLogs\.timestamp, parsed\.timeRange\.end\)/.test(EXQL),
   "that bound is compared against securityLogs.timestamp");

// Belt and braces: the DB session is pinned too, so manual psql agrees.
ok(/const UTC_POOL_OPTION = '-c timezone=UTC';/.test(DB),
   "the DB session is pinned to UTC as well (both halves of the coupling)");

console.log(`\n  ${passed} passed, ${failed} failed\n`);
process.exit(failed === 0 ? 0 : 1);
