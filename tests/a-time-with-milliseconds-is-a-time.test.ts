/** ExSIEM — release regression test. */
/**
 * `after 2026-11-24T21:20:02.467Z` is a time bound, all of it.
 *
 * Found on a 90-day replay, opening an offense and following it into Log
 * Search: "No events matched" for an address with 67 stored events in the
 * window. Every absolute-time pattern in the search engine read `HH:MM:SS` and
 * stopped, so the bound was taken and ".467Z" was left behind as a word the
 * event's text had to contain. JavaScript's Date.toISOString() ALWAYS writes
 * milliseconds, and the Log Search page builds its Custom Range from it — so
 * every custom range a person picked also demanded the text "000Z", and
 * answered with nothing (or, when the evidence fallback ran, with unrelated
 * rows).
 *
 *   npx tsx tests/a-time-with-milliseconds-is-a-time.test.ts
 */
import { readFileSync } from "node:fs";
import { parseTimeRange } from "../server/exqlTimeWindow";
import { extractTimeToken } from "../server/nlHeuristicTranslator";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const iso = (d: any) => (d instanceof Date && !isNaN(d.getTime()) ? d.toISOString() : String(d));

console.log("\n1. the bound is read whole and nothing is left over");
{
  const r: any = parseTimeRange("sourceIp:203.0.113.6 after 2026-11-24T21:20:02.467Z before 2026-12-23T18:50:17.130Z");
  ok(iso(r.start) === "2026-11-24T21:20:02.467Z", `after keeps its milliseconds  [${iso(r.start)}]`);
  ok(iso(r.end) === "2026-12-23T18:50:17.130Z", `before keeps its milliseconds  [${iso(r.end)}]`);
  ok(r.cleaned.trim() === "sourceIp:203.0.113.6", `the rest of the query is only the filter  ["${r.cleaned.trim()}"]`);
}

console.log("\n2. exactly what the page sends for a Custom Range");
{
  const from = new Date("2026-11-24T21:20:00Z").toISOString();
  const to = new Date("2026-12-23T18:50:00Z").toISOString();
  ok(from.endsWith(".000Z"), `toISOString writes milliseconds even when they are zero  [${from}]`);
  const r: any = parseTimeRange(`ip:203.0.113.6 after ${from} before ${to}`);
  ok(iso(r.start) === from && iso(r.end) === to, "both bounds are taken");
  ok(!/000Z/.test(r.cleaned), `"000Z" is not left as a search term  ["${r.cleaned.trim()}"]`);
}

console.log("\n3. every absolute form");
{
  const cases: Array<[string, string]> = [
    ["x since 2026-11-24T00:00:00.000Z", "since"],
    ["x from 2026-11-24T00:00:00.000Z", "from"],
    ["x from 2026-11-24T00:00:00.000Z to 2026-11-25T12:30:00.999Z", "from … to"],
    ["x between 2026-11-24T00:00:00.123Z and 2026-11-25T00:00:00.456Z", "between … and"],
    ["x after 2026-11-24T10:00:00.5+02:00", "a fraction with a zone offset"],
    ["x before 2026-11-24T10:00:00.123456Z", "microseconds"],
  ];
  for (const [q, name] of cases) {
    const r: any = parseTimeRange(q);
    ok((r.start || r.end) && r.cleaned.trim() === "x", `${name}  [start ${iso(r.start ?? "-")}, end ${iso(r.end ?? "-")}, rest "${r.cleaned.trim()}"]`);
  }
}

console.log("\n4. times without a fraction are read as they always were");
{
  const a: any = parseTimeRange("x after 2026-11-24 before 2026-12-24");
  ok(iso(a.start).startsWith("2026-11-24") && a.cleaned.trim() === "x", `a bare date  [${iso(a.start)}]`);
  const b: any = parseTimeRange("x after 2026-11-24T21:20:02Z");
  ok(iso(b.start) === "2026-11-24T21:20:02.000Z" && b.cleaned.trim() === "x", `seconds and Z  [${iso(b.start)}]`);
  const c: any = parseTimeRange("status.code 404.5 last 24h");
  ok(/404\.5/.test(c.cleaned), "a decimal that is not part of a time is left in the query");
}

console.log("\n5. the colon shortcuts and the plain-English reader agree");
{
  const eng = readFileSync("server/exqlEngine.ts", "utf8");
  const since = eng.match(/\\bsince:\((.+?)\)\/i\)/);
  const before = eng.match(/\\bbefore:\((.+?)\)\/i\)/);
  ok(!!since && /\\\.\\d\{1,9\}/.test(since[1]), "since:<time> accepts a fraction");
  ok(!!before && /\\\.\\d\{1,9\}/.test(before[1]), "before:<time> accepts a fraction");
  const t = extractTimeToken("failed logins since 2026-11-24T21:20:02.467Z");
  ok(!!t.token && !/467/.test(t.rest), `"since <time with ms>" in a question is one time token  [token "${t.token}", rest "${t.rest}"]`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-time-with-milliseconds-is-a-time: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
