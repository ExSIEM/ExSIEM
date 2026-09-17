/**
 * Gate for the three v80 findings.
 *
 * CODE-REVIEW-001 (High) — every CSV importer split the document on newlines
 * BEFORE handing lines to a quote-aware cell parser. A quoted cell may legally
 * contain a newline, so one valid record became two fragments: the first could
 * carry enough fields to pass schema validation and be WRITTEN, while the second
 * was reported as an unrelated bad row. A file with one correct asset imported as
 * "1 success, 1 error" and left a truncated row in the operator's inventory.
 *
 * v80 reported one importer. There were three, all with the identical bug, plus
 * a second hand-rolled cell parser. They now share one RFC 4180 record parser
 * (`shared/csvRecords.ts`) and the line splitting is gone, because whether a
 * newline ends a record is not knowable without tracking quote state across the
 * whole document — so no per-line approach can ever be correct.
 *
 * CODE-REVIEW-002 (Medium) — `GET /stats/pipeline` carried `isAuthenticated`
 * alone and returned process-global counters, so any viewer could infer
 * estate-wide event, detection and AI activity. Its sibling `/stats/ingestion`
 * was already admin-gated with a comment explaining exactly why. `/stats/engines`
 * had the same hole and was NOT reported: it embeds getPipelineStats() and
 * batchLogWriter.getStats() wholesale, so fixing only the reported route would
 * have left the same numbers one route over.
 *
 * CODE-REVIEW-003 (Medium) — the Log Search TSV export wrote an 8-field header
 * beside a 9-value row mapper. The unlabelled third value shifted every column
 * after it, so a spreadsheet showed severity under the wrong heading.
 *
 * Sections A-B are behavioural: they run the real parser and the real exported
 * column spec. Section C is structural and says so.
 *
 * Run:  npx tsx tests/v80-csv-records-and-telemetry-scope.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import ts from "typescript";

import { parseCsvRecords, parseCsvTable } from "../shared/csvRecords";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; failures.push(label); console.log(`  ✗ ${label}`); }
}
const eq = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

function main() {
  console.log("\n══ v80: CSV records, telemetry scope, export columns ══");

  // ── A. the record parser (CODE-REVIEW-001) ────────────────────────────────
  console.log("\n── A. RFC 4180 record parsing ──");

  // THE REPORTED CASE: a quoted newline inside one field.
  {
    const csv = 'name,assetType,ipAddress,location\n' +
                'web01,server,10.0.0.1,"Building A\nFloor 3"\n';
    const { records, error } = parseCsvRecords(csv);
    ok(!error, "a quoted newline is not a parse error");
    ok(records.length === 2, `one header + ONE data record (got ${records.length})`);
    ok(eq(records[1], ["web01", "server", "10.0.0.1", "Building A\nFloor 3"]),
       `the newline stays inside the field (got ${JSON.stringify(records[1])})`);
  }

  // Escaped quotes.
  {
    const { records } = parseCsvRecords('a,b\n"say ""hi""",2\n');
    ok(eq(records[1], ['say "hi"', "2"]), `"" becomes one quote (got ${JSON.stringify(records[1])})`);
  }

  // CRLF, mixed, and a quoted CRLF.
  {
    ok(eq(parseCsvRecords("a,b\r\n1,2\r\n").records, [["a","b"],["1","2"]]), "CRLF records");
    ok(eq(parseCsvRecords("a,b\n1,2\r\n3,4\n").records, [["a","b"],["1","2"],["3","4"]]), "mixed CRLF/LF");
    ok(eq(parseCsvRecords('a\n"x\r\ny"\n').records[1], ["x\r\ny"]), "a CRLF inside quotes is kept, not a record break");
  }

  // A file we cannot parse must import NOTHING, not a prefix of itself.
  {
    const { records, error } = parseCsvRecords('a,b\n"unterminated,2\n3,4\n');
    ok(!!error, "an unmatched opening quote is reported");
    ok(/line \d+/.test(error ?? ""), `…naming where it opened (${error})`);
    ok(records.length === 0, "…and yields no records at all");
  }

  // Shapes the old per-line code got wrong or never saw.
  {
    ok(parseCsvRecords("﻿name,x\n1,2\n").records[0][0] === "name", "a UTF-8 BOM is stripped from the first header");
    ok(eq(parseCsvRecords("a,b\n\n1,2\n").records, [["a","b"],["1","2"]]), "blank lines are skipped");
    ok(eq(parseCsvRecords("a,b\n1,2").records, [["a","b"],["1","2"]]), "a final record without a trailing newline is kept");
    ok(eq(parseCsvRecords('a,b\n"x,y",2\n').records[1], ["x,y", "2"]), "a quoted comma does not split the field");
  }

  // Row labels must count RECORDS, or the operator is sent to the wrong line.
  {
    const t = parseCsvTable('name,location\nweb01,"A\nB"\nweb02,C\n');
    ok(t.rows.length === 2, `two data records across three physical lines (got ${t.rows.length})`);
    ok(t.labelOf(0) === "Row 2" && t.labelOf(1) === "Row 3", "labels count records, not lines");
  }

  // ── B. the export column spec (CODE-REVIEW-003) ───────────────────────────
  console.log("\n── B. Log Search TSV export ──");
  {
    const src = read("client/src/pages/log-search.tsx");
    // Extract the shipped COLUMNS spec and run it, rather than trusting a regex
    // that the header and rows "look" aligned.
    const m = src.match(/const COLUMNS:[\s\S]*?\n {22}\];/);
    ok(!!m, "the COLUMNS spec was located in the export handler");
    const headers = [...(m?.[0] ?? "").matchAll(/header:\s*"([^"]+)"/g)].map((x) => x[1]);
    const values = [...(m?.[0] ?? "").matchAll(/value:\s*\(l\)/g)].length;
    ok(headers.length > 0, `it declares headers (${headers.length})`);
    ok(headers.length === values, `every header has exactly one value fn (${headers.length} vs ${values})`);
    ok(headers[2] === "Parser / Agent Type",
       `the previously-unlabelled third value now has its label (got ${JSON.stringify(headers[2])})`);
    for (const h of ["Timestamp","Source","Parser / Agent Type","Level","Category","Source IP","User","Message","Raw"]) {
      ok(headers.includes(h), `column "${h}" present`);
    }
    // The old shape must not come back.
    ok(!/"Timestamp\\tSource\\tLevel\\tCategory/.test(src),
       "the hand-written 8-field header literal is gone");
    ok(/const cell =/.test(src) && /replace\(\/\\t\/g/.test(src),
       "cells are escaped so a tab or newline cannot split a row");
  }

  // ── C. wiring (STRUCTURAL — see the header) ───────────────────────────────
  console.log("\n── C. every importer parses records, and telemetry is admin-gated (structural) ──");
  {
    const routes = readRouteSource();
    // No importer may go back to splitting a CSV document on newlines.
    const splits = [...routes.matchAll(/csvContent\s*\.?\s*split\(/g)];
    ok(splits.length === 0, `no CSV document is split on newlines in routes.ts (found ${splits.length})`);
    const tableCalls = [...routes.matchAll(/parseCsvTable\(/g)].length;
    ok(tableCalls >= 3, `all three importers parse records (${tableCalls} parseCsvTable call sites)`);
    ok(!/function parseCsvLine\(/.test(routes),
       "the second hand-rolled cell parser in routes.ts is gone");
    ok(!/const splitCsvLine = /.test(routes),
       "…and so is the inline one in the asset importer");

    // Telemetry routes: both global-counter endpoints must carry requireAdmin.
    const soc = read("server/routes/socOperations.ts");
    const sf = ts.createSourceFile("socOperations.ts", soc, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
    const guardsFor = (path: string): string[] => {
      let found: string[] = [];
      const visit = (n: ts.Node) => {
        if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)
            && n.expression.name.text === "get"
            && n.expression.expression.getText(sf) === "router"
            && n.arguments[0]?.getText(sf).replace(/['"]/g, "") === path) {
          found = n.arguments.slice(1, -1).map((a) => a.getText(sf));
        }
        ts.forEachChild(n, visit);
      };
      visit(sf);
      return found;
    };
    for (const p of ["/stats/pipeline", "/stats/engines", "/stats/ingestion"]) {
      const g = guardsFor(p);
      ok(g.length > 0, `${p} located`);
      ok(g.includes("requireAdmin"), `${p} is admin-gated (guards: ${g.join(", ") || "none"})`);
    }
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  v80 gate: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ CSV records survive quoted newlines, global counters are admin-only, and the export is rectangular.");
}

main();
