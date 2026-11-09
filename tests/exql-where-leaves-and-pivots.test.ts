/**
 * Every pivot the field table offers returns the rows it names; the validator
 * reads every where leaf; a refused query's advice reaches the toast; paging,
 * export and the length limit tell the truth.
 *
 * WHAT WAS WRONG.
 *   26. client/src/lib/logFields.ts joined an array leaf into "a, b (+N more)"
 *       and pivotFragment() emitted `related.ip = "1.1.1.1, 2.2.2.2"`, which
 *       the engine (comparing against each member) never matched. A value
 *       containing `"` was escaped as \" but the where parser kept the
 *       backslash, so `where name = "say \"hi\""` compared against the wrong
 *       text. A path with `-` fails the parser's `[\w.]+` field grammar and
 *       the clause was dropped silently.
 *   27. ExQL Explorer's Load More / Prev / export read the live textarea, so
 *       editing after a run made page 2 and the CSV come from a different
 *       query. Log Search's Export Results wrote the 200 rows the server
 *       returns with nothing saying Total Logs was tens of thousands.
 *   34. validateExQL() checked only the first identifier after `where`, so
 *       `where NOT user = "svc"` was flagged as the unknown field "NOT" (and
 *       the AI generator discarded such output); the 400's suggestion and
 *       warnings never reached the toast; the textareas allowed 8,000 chars,
 *       the route refused 2,000, the engine 4,000.
 *
 * WHAT THIS PINS, by calling the real functions wherever one exists.
 *
 * Run: npx tsx tests/exql-where-leaves-and-pivots.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
process.env.SESSION_SECRET ||= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ||= "y".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://u:u@127.0.0.1:1/unused";

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { collectLogFields, pivotFragment, pivotFragmentFor } from "../client/src/lib/logFields";
import { withServerAdvice } from "../client/src/lib/serverAdvice";
import { EXQL_MAX_QUERY_CHARS } from "../shared/exqlLimits";
import { whereLeaves, leafFieldToken } from "../server/exqlWhereLeaves";

const { parseExQLQuery, validateExQL } = await import("../server/exqlEngine");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const whereFilter = (q: string) => parseExQLQuery(q).pipes.find((p) => p.type === "where")?.args as { field: string; value: string; operator: string } | undefined;

console.log("\n=== 1. a quoted where literal is unescaped the way the pivot escaped it ===");
{
  const f = whereFilter('logs | where process.name = "say \\"hi\\""');
  ok(f?.value === 'say "hi"', `\\" inside a quoted literal is a quote  [${f?.value}]`);
  const b = whereFilter('logs | where file.path = "C:\\\\Temp\\\\x.exe"');
  ok(b?.value === "C:\\Temp\\x.exe", `\\\\ inside a quoted literal is one backslash  [${b?.value}]`);
  const c = whereFilter('logs | where message:"a \\"b\\""');
  ok(c?.value === 'a "b"', `…and the colon shortcut inside where unescapes too  [${c?.value}]`);
  const plain = whereFilter("logs | where user = bob\\x");
  ok(plain?.value === "bob\\x", `an UNQUOTED literal keeps its backslash — there was nothing to escape  [${plain?.value}]`);
}

console.log("\n=== 2. the pivot a click produces is one the engine can answer ===");
{
  const fields = collectLogFields({ normalizedPayload: { related: { ip: ["1.1.1.1", "2.2.2.2"] }, process: { name: 'say "hi"' }, labels: { "build-id": "x1" } } }).fields;
  const arr = fields.find((f) => f.key === "related.ip")!;
  ok(arr.value === "1.1.1.1, 2.2.2.2" && arr.members?.length === 2, `an array leaf still reads as one field, and carries its members  [${arr.value} / ${arr.members?.join("|")}]`);
  ok(pivotFragment(arr) === null, "…but a single pivot on the joined text is NOT offered (it matched nothing)");
  ok(pivotFragmentFor(arr, "2.2.2.2") === 'related.ip = "2.2.2.2"', `…each member is offered on its own  [${pivotFragmentFor(arr, "2.2.2.2")}]`);
  const q = fields.find((f) => f.key === "process.name")!;
  const frag = pivotFragment(q)!;
  ok(frag === 'process.name = "say \\"hi\\""', `a quote in a value is escaped  [${frag}]`);
  ok(whereFilter(`logs | where ${frag}`)?.value === 'say "hi"', "…and the engine reads that fragment back as the original value — the round trip the pivot promises");
  const hy = fields.find((f) => f.key === "labels.build-id")!;
  ok(hy.exql === "labels.build-id" && pivotFragment(hy) === null && pivotFragmentFor(hy, "x1") === null,
    "a path the engine's field grammar cannot parse offers no pivot — text, not a button that filters nothing");
  const back = pivotFragmentFor({ key: "file.path", label: "File Path", value: "", origin: "ecs", exql: "file.path" }, "C:\\Temp\\x.exe")!;
  ok(whereFilter(`logs | where ${back}`)?.value === "C:\\Temp\\x.exe", `a backslash in a value round-trips too  [${back}]`);
}

console.log("\n=== 3. the validator reads every leaf, skips NOT, and names a path it cannot parse ===");
{
  ok(validateExQL('logs | where NOT user = "svc"').unknownFields.length === 0, "`where NOT user = \"svc\"` names no unknown field (it used to flag \"NOT\")");
  const v = validateExQL('logs | where user = "a" AND bogusfield = "b"');
  ok(v.unknownFields.includes("bogusfield") && !v.valid, `the SECOND leaf of an AND is checked  [${v.unknownFields.join(",")}]`);
  const vo = validateExQL('logs | where (user = "a" OR nosuchfield = "b") AND NOT action = "x"');
  ok(vo.unknownFields.length === 1 && vo.unknownFields[0] === "nosuchfield", `…and inside parens, under OR, with a negated sibling  [${vo.unknownFields.join(",")}]`);
  const hy = validateExQL('logs | where labels.build-id = "x"');
  ok(hy.unknownFields.includes("labels.build-id") && hy.warnings.some((w) => /cannot be parsed/.test(w) && /refused/.test(w)),
    `a path outside the field grammar gets a warning that says the query is refused  [${hy.warnings[0]}]`);
  ok(validateExQL('logs | where port between 80 and 443 AND user = "a"').unknownFields.length === 0, "`between X and Y` is one leaf, not split on its own `and`");
  ok(validateExQL('logs | where message contains "failed AND blocked"').unknownFields.length === 0, "a boolean word inside a quoted value is not a connective");
  ok(validateExQL('logs | where src:10.0.0.1 AND dst:10.0.0.2').unknownFields.length === 0, "colon leaves use the alias map (src → sourceIp)");
  ok(whereLeaves('NOT (a = 1 OR b = 2) AND c between 3 and 4').join(" | ") === "a = 1 | b = 2 | c between 3 and 4", "whereLeaves strips NOT and parens and keeps between whole");
  ok(leafFieldToken('user.name = "x"') === "user.name" && leafFieldToken("src:1.2.3.4") === "src" && leafFieldToken("port between 1 and 2") === "port", "leafFieldToken names the field a leaf starts with");
  // The catalog advertises ECS `@timestamp`; the where grammar used to stop at
  // the `@`, so the clause vanished and the old first-identifier validator
  // (whose regex never matched it either) said nothing.
  const ts = whereFilter('logs | where @timestamp > "2026-01-01"');
  ok(ts?.field === "timestamp" && ts.operator === ">", `\`where @timestamp > …\` parses to a filter on the timestamp column  [${JSON.stringify(ts)}]`);
  ok(validateExQL('logs | where @timestamp > "2026-01-01"').valid, "…and validates");
}

console.log("\n=== 4. the server's advice reaches the message the toast shows ===");
{
  const body = { error: "Unknown ExQL command: tabel", suggestion: 'Did you mean "table"?', warnings: ['Unknown command "tabel" was ignored — did you mean "table"?.'] };
  const m = withServerAdvice(body.error, body);
  ok(m.includes('Did you mean "table"?'), `the suggestion is appended  [${m}]`);
  ok(m.includes("was ignored"), "…and so are the warnings");
  ok(withServerAdvice("x", { suggestion: "x" }) === "x", "a suggestion the message already contains is not repeated");
  ok(withServerAdvice("x", { warnings: ["a", "b", "c", "d"] }).split(" ").length === 4, "at most three warnings ride along");
  ok(withServerAdvice("x", null) === "x" && withServerAdvice("x", { warnings: "no" }) === "x", "a body without advice leaves the message alone");
  const qc = read("client/src/lib/queryClient.ts");
  ok(/return withServerAdvice\(m, j\);/.test(qc) && /import \{ withServerAdvice \} from "\.\/serverAdvice";/.test(qc), "extractMessage hands every curated message through it");
}

console.log("\n=== 5. one query-length limit, read by the page, the route and the engine ===");
{
  ok(EXQL_MAX_QUERY_CHARS === 4000, `the shared limit is ${EXQL_MAX_QUERY_CHARS}`);
  const ls = read("client/src/pages/log-search.tsx"), ex = read("client/src/pages/exql-explorer.tsx");
  ok((ls.match(/maxLength=\{EXQL_MAX_QUERY_CHARS\}/g) ?? []).length === 2 && !/maxLength=\{8000\}/.test(ls), "both Log Search textareas cap at the shared limit");
  ok(/maxLength=\{EXQL_MAX_QUERY_CHARS\}/.test(ex) && !/maxLength=\{8000\}/.test(ex), "…and so does the ExQL Explorer textarea");
  const rt = read("server/routes.ts");
  ok(/if \(query\.length > EXQL_MAX_QUERY_CHARS\) \{/.test(rt) && !/query\.length > 2000/.test(rt), "the ai-search route refuses at the shared limit, not 2000");
  const eng = read("server/exqlEngine.ts");
  ok(/query\.length > EXQL_MAX_QUERY_CHARS\) \{/.test(eng) && /const _MAX_QUERY_LENGTH = EXQL_MAX_QUERY_CHARS;/.test(eng), "the engine's two caps are the shared limit");
}

console.log("\n=== 6. the Explorer pages and exports from the query that ran; Log Search's export says when it is partial ===");
{
  const ex = read("client/src/pages/exql-explorer.tsx");
  ok(/const ranQueryRef = useRef\(""\);/.test(ex) && /ranQueryRef\.current = q;\s*setResult\(data\);/.test(ex), "the ran query is recorded when a run succeeds");
  ok((ex.match(/ranQueryRef\.current\.trim\(\)/g) ?? []).length === 3, "Load More, Prev and the export loop all read it");
  ok(!/queryRef\.current/.test(ex), "…and nothing pages from the live textarea any more");
  const ls = read("client/src/pages/log-search.tsx");
  ok(/const partial = total > rows\.length;/.test(ls) && /# Partial export: the \$\{formatNumber\(rows\.length\)\} rows on screen of \$\{formatNumber\(total\)\} matched/.test(ls),
    "a partial export leads with a comment line that says how many of how many");
  ok(/exsiem-logs-partial-\$\{rows\.length\}-of-\$\{total\}/.test(ls), "…its filename says so");
  ok(/title: partial \? "Export is partial" : "Export complete",/.test(ls), "…and so does the toast");
}

console.log("\n=== 7. README ===");
{
  const readme = read("README.md");
  ok(/one pivot per member/.test(readme), "README's Log Search row says an array field offers one pivot per member");
  ok(/every leaf of a `where`/.test(readme), "…and that the validator reads every where leaf");
  ok(/says when it is partial/.test(readme), "…and that the export says when it is partial");
  ok(/pages and exports from the query that ran/.test(readme), "…and that the Explorer pages from the query that ran");
}

console.log(`\n=== exql-where-leaves-and-pivots: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
