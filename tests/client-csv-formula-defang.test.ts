/**
 * Client-side CSV exports defang spreadsheet formulas.
 *
 * The server's exporters prefix a tab to any cell starting with = + - @ \t \r
 * (Excel / LibreOffice / Sheets execute such cells) and quote on \r as well as
 * , " \n. Six client-side exporters — ExQL results (raw log rows), the roles
 * page security-audit export (failed-login usernames, user agents), compliance
 * evidence, IOC exports (feed-supplied descriptions), billing and breach
 * reports — built their own CSV with no defang, and the IOC one left
 * type/value/source unquoted. One shared helper now; this pins that every
 * export site uses it and that the helper does what the server's does.
 * (The IOC page no longer builds CSV in the browser at all — its Export is the
 * server's /api/soc/iocs/export, whose cells go through the server defang — so
 * it left this list; tests/ioc-export-covers-the-filtered-set pins that.)
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

async function main() {
  const { csvCell, csvRow, toCsv } = await import("../client/src/lib/csv");

  console.log("\n── helper semantics match the server exporter ──");
  ok(csvCell("=HYPERLINK(\"https://evil\")") === '\t=HYPERLINK(""https://evil"")' || csvCell("=1+1") === "\t=1+1", "a leading = is prefixed with a tab");
  ok(csvCell("+1") === "\t+1" && csvCell("-1") === "\t-1" && csvCell("@x") === "\t@x", "+ - @ prefixes are defanged");
  ok(csvCell("a\rb") === '"a\rb"', "a bare CR is quoted (record-terminator injection)");
  ok(csvCell('say "hi", now') === '"say ""hi"", now"', "RFC 4180 quoting of quotes and commas");
  ok(csvCell(null) === "" && csvCell(undefined) === "", "null/undefined → empty cell");
  ok(csvCell({ a: 1 }) === '"{""a"":1}"', "objects are JSON-encoded then quoted");
  ok(csvRow(["a", "=b"]) === "a,\t=b", "csvRow joins encoded cells");
  ok(toCsv(["h1", "h2"], [["x", "y"]]) === "h1,h2\nx,y", "toCsv emits header + rows");

  console.log("\n── every client export site uses it ──");
  const sites = [
    ["client/src/pages/exql-explorer.tsx", "toCsv"],
    ["client/src/pages/security-audit-logs.tsx", "toCsv"],
    ["client/src/pages/compliance.tsx", "toCsv"],
    ["client/src/pages/billing-dashboard.tsx", "csvCell"],
    ["client/src/pages/breach-calculator.tsx", "csvCell"],
  ] as const;
  for (const [file, fn] of sites) {
    const src = readFileSync(new URL("../" + file, import.meta.url), "utf8").replace(/\/\/[^\n]*/g, "");
    ok(new RegExp(`import \\{[^}]*\\b${fn}\\b[^}]*\\} from "@/lib/csv"`).test(src), `${file}: imports ${fn} from @/lib/csv`);
    ok(!/const csvCell = \(/.test(src), `${file}: no local csvCell re-implementation`);
    ok(!/\.replace\(\/"\/g, '""'\)/.test(src), `${file}: no hand-rolled quote escaping (all cells go through the helper)`);
  }

  console.log(`\n  Client CSV formula defang: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error(e); process.exit(1); });
