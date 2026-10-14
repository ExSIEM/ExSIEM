/** ExSIEM — release regression test. */
/**
 * One spelling, one field, on every surface — the query-side half of the
 * 2026-10-14 field-normalization audit.
 *
 * What was wrong, each reproduced against the real engine before the fix:
 *
 *  1. The base segment read a dotted name with `\w+`, so `destination.ip=X`
 *     captured only `ip`, filtered the SOURCE column (the `ip` alias) and left
 *     "destination." behind as a message keyword. Every canonical name failed
 *     this way; `user.name=jdoe` became `message contains "name=jdoe"`.
 *  2. Twelve ExNorm spellings carry a "-" (`fw-action`, `c-ip`, `sc-status`,
 *     `cs-uri-stem`, …). `count by fw-action` and the rule engine read them;
 *     the `where` grammar stopped at the "-", the leaf parsed to null and was
 *     DROPPED — `logs last 3d | where fw-action = deny` returned every row of
 *     the tenant with a warning nobody sees at execution time.
 *  3. On a normalized-document path the operator switch fell to a default that
 *     treated anything it did not know as equality: `not_regex foo` compiled to
 *     a POSITIVE `ILIKE 'foo'`, `in a,b` to `ILIKE 'a,b'`, `startswith` (no
 *     underscore) to an exact match.
 *  4. The canonical ECS name of a column-backed field (`user.name`, `source.ip`,
 *     `log.level`, `@timestamp`) read the normalized document while `user`,
 *     `src_ip`, `level` read the indexed column — two answers for one field,
 *     and nothing writes `np.log.level` at all. docs/EXNORM.md promised the
 *     column for every spelling. The rule engine had the same split.
 *  5. `destination` was an allowed base-segment key that mapped to no column,
 *     so `destination=10.0.0.1` fell to the timestamp column and threw.
 *  6. `| regex <canonical>`, `multisort`, `join on` and `sequence` read
 *     `\w+` too; `proc` meant the log source in ExQL and process.name at
 *     ingest and in rules.
 *
 * Run: npx tsx tests/exql-reads-a-field-the-same-way-everywhere.test.ts
 */
import { randomBytes } from "crypto";

if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE = "true";
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://unused:unused@127.0.0.1:1/unused";

const { parseExQLQuery, validateExQL, _buildConditionForTests } = await import("../server/exqlEngine");
const { normalizeGroupByField, resolveEntryField } = await import("../server/realtimePipeline");
const { PgDialect } = await import("drizzle-orm/pg-core");
const { resolveExNormField, exnormSpellings, EXNORM_FIELDS } = await import("../shared/exnorm");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}
const dialect = new PgDialect();
const sqlOf = (f: Record<string, unknown>) => dialect.sqlToQuery(_buildConditionForTests(f as any)).sql.replace(/\s+/g, " ");
const parse = (q: string) => parseExQLQuery(q) as any;
const whereFields = (q: string) => parse(q).pipes.filter((p: any) => p.type === "where").map((p: any) => p.args.field);

console.log("=== 1. the base segment reads a canonical name whole ===");
{
  const r = parse("logs destination.ip=10.0.0.5");
  ok(r.filters.length === 1 && r.filters[0].field === "destinationIp" && r.filters[0].value === "10.0.0.5",
    `destination.ip=X filters destinationIp and nothing else  [${JSON.stringify(r.filters)}]`);
  const r2 = parse("logs user.name=jdoe process.hash.sha256=abc cloud.provider=aws");
  const fields = r2.filters.map((f: any) => f.field);
  ok(fields.includes("user") && fields.includes("np.process.hash.sha256") && fields.includes("np.cloud.provider") && !fields.includes("message"),
    `user.name → the user column, process.hash.sha256 and a catalogued cloud.provider → the document, no message keyword  [${fields.join(", ")}]`);
  const r3 = parse("logs source.bytes>1000");
  ok(r3.filters.length === 1 && r3.filters[0].field === "np.source.bytes" && r3.filters[0].operator === ">",
    `source.bytes>N is a numeric filter on np.source.bytes, not np.network.bytes  [${JSON.stringify(r3.filters)}]`);
  const r4 = parse("logs destination.ip=10.0.0.5 OR destination.ip=10.0.0.6");
  ok(r4.filters.length === 1 && r4.filters[0].field === "destinationIp" && r4.filters[0].operator === "in" && r4.filters[0].value === "10.0.0.5,10.0.0.6",
    `an OR of two canonical names behind a routing word collapses to one IN on the column  [${JSON.stringify(r4.filters)}]`);
  const r4b = parse("logs level=error OR level=warn");
  ok(r4b.filters.length === 1 && r4b.filters[0].operator === "in" && r4b.filters[0].value === "error,warn",
    `…and the first branch is not lost to the routing word (level in error,warn)  [${JSON.stringify(r4b.filters)}]`);
  const r5 = parse("logs EventID=4625");
  ok(r5.filters.length === 1 && r5.filters[0].field === "np.winlog.event_id",
    `a flat alias still resolves (EventID → np.winlog.event_id)  [${JSON.stringify(r5.filters)}]`);
  const r6 = parse("logs nosuch.thing=1");
  ok(r6.filters.length === 1 && r6.filters[0].field === "message" && r6.filters[0].value === "nosuch.thing=1",
    `a dotted name nobody defines stays a message keyword, whole  [${JSON.stringify(r6.filters)}]`);
}

console.log("=== 2. a hyphenated ExNorm spelling parses in where; an unparseable leaf refuses the query ===");
{
  ok(JSON.stringify(whereFields("logs | where fw-action = deny AND c-ip = 10.0.0.1")) === JSON.stringify(["action", "sourceIp"]),
    `fw-action and c-ip are where fields (action, sourceIp)  [${whereFields("logs | where fw-action = deny AND c-ip = 10.0.0.1").join(", ")}]`);
  const hyphenated = EXNORM_FIELDS.flatMap((f) => exnormSpellings(f)).filter((s) => s.includes("-"));
  const unparsed = hyphenated.filter((s) => { const r = parse(`logs | where ${s} = x`); return r.parseErrors || whereFields(`logs | where ${s} = x`).length !== 1; });
  ok(hyphenated.length >= 10 && unparsed.length === 0,
    `every hyphenated spelling the model declares (${hyphenated.length}) parses as a where leaf  [unparsed: ${unparsed.join(", ") || "none"}]`);
  const paren = EXNORM_FIELDS.flatMap((f) => exnormSpellings(f)).filter((s) => /[()]/.test(s));
  ok(paren.length === 0, `no declared spelling carries a parenthesis the grammar can never read  [${paren.join(", ") || "none"}]`);
  const bad = parse('logs | where labels.build-id = "x"');
  ok(Array.isArray(bad.parseErrors) && bad.parseErrors.length === 1 && bad.pipes.length === 0,
    `a hyphen in a path ExNorm does not define is a parse error, not a dropped leaf  [${JSON.stringify(bad.parseErrors)}]`);
  const bad2 = parse('logs | where user = "a" AND $$$ = 1');
  ok(Array.isArray(bad2.parseErrors) && bad2.parseErrors[0] === "$$$ = 1",
    `…and an unreadable AND leaf names itself instead of widening the query  [${JSON.stringify(bad2.parseErrors)}]`);
  const v = validateExQL('logs | where labels.build-id = "x"');
  ok(v.unknownFields.includes("labels.build-id") && v.warnings.some((w) => /refused/.test(w)),
    "validateExQL says the query is refused, not that the clause was ignored");
  ok(validateExQL("logs | where fw-action = deny").unknownFields.length === 0, "validateExQL accepts the hyphenated ExNorm spelling");
}

console.log("=== 3. every operator means the same thing on a document path as on a column ===");
{
  const np = (operator: string, value: string, value2?: string) => sqlOf({ field: "np.process.name", operator, value, value2 });
  ok(/IS NULL OR NOT \(CASE WHEN jsonb_typeof/.test(np("not_regex", "foo")) && /~\*/.test(np("not_regex", "foo")),
    "not_regex is a NULL-inclusive negated regex, not a positive ILIKE");
  const inSql = np("in", "powershell.exe,cmd.exe");
  ok((inSql.match(/ILIKE/g) ?? []).length === 4 && / or /i.test(inSql) && !/powershell\.exe,cmd\.exe/.test(inSql),
    "in a,b is one ILIKE per term OR'ed, never the literal 'a,b'");
  ok(/IS NULL OR NOT \(/.test(np("not_in", "a,b")), "not_in is NULL-inclusive and negated");
  ok(np("startswith", "pow") === np("starts_with", "pow") && np("endswith", "pow") === np("ends_with", "pow"),
    "startswith/endswith are the same filters as starts_with/ends_with");
  ok(/ILIKE \$1/.test(np("ilike", "%pow%")) && /IS NULL OR NOT/.test(np("not_ilike", "%pow%")), "ilike passes the pattern through; not_ilike negates it");
  const between = sqlOf({ field: "np.destination.port", operator: "between", value: "80", value2: "443" });
  ok(/>= \$1/.test(between) && /<= \$2/.test(between) && /::numeric/.test(between), "between is a guarded numeric range");
  ok(/IS NULL OR/.test(sqlOf({ field: "np.destination.port", operator: "not_between", value: "80", value2: "443" })), "not_between is NULL-inclusive");
  ok(/ILIKE/.test(np("or_contains", "a,b")) && /IS NULL OR NOT/.test(np("not_or_contains", "a,b")), "or_contains / not_or_contains are implemented");
  ok(np("no_such_operator", "x") === "1=0", "an operator the document path does not implement matches NOTHING, never everything");
}

console.log("=== 4. a canonical name reads the typed column, on both engines ===");
{
  ok(JSON.stringify(whereFields("logs | where log.level = error AND source.ip = 1.1.1.1 AND user.name = jdoe AND @timestamp > 2026-01-01"))
     === JSON.stringify(["level", "sourceIp", "user", "timestamp"]),
    `log.level, source.ip, user.name, @timestamp → level, sourceIp, user, timestamp  [${whereFields("logs | where log.level = error AND source.ip = 1.1.1.1 AND user.name = jdoe AND @timestamp > 2026-01-01").join(", ")}]`);
  const r = parse("logs | count by user.name");
  const by = r.pipes.find((p: any) => p.type === "count")?.args;
  ok(by && (by.field === "user" || (Array.isArray(by.fields) && by.fields[0] === "user")),
    `count by user.name groups by the user column  [${JSON.stringify(by)}]`);
  const columnBacked = EXNORM_FIELDS.filter((f) => f.column);
  const split = columnBacked.filter((f) => normalizeGroupByField(f.name) !== f.column);
  ok(split.length === 0, `the rule engine groups every column-backed canonical name (${columnBacked.length}) on its column  [${split.map((f) => f.name).join(", ") || "none"}]`);
  const entry = { level: "error", sourceIp: "1.1.1.1", user: "jdoe", timestamp: new Date("2026-01-01T00:00:00Z"), normalizedPayload: {} };
  ok(resolveEntryField(entry, "log.level") === "error" && resolveEntryField(entry, "source.ip") === "1.1.1.1" && resolveEntryField(entry, "user.name") === "jdoe" && resolveEntryField(entry, "@timestamp") !== "",
    "resolveEntryField answers log.level, source.ip, user.name and @timestamp from the columns");
}

console.log("=== 5 & 6. destination, the pipes, and proc ===");
{
  const r = parse("logs destination=10.0.0.1");
  ok(r.filters.length === 1 && r.filters[0].field === "destinationIp", `destination=X is the destinationIp column  [${JSON.stringify(r.filters)}]`);
  const rx = parse('logs | regex process.name="pow"').pipes.find((p: any) => p.type === "where");
  ok(rx && rx.args.field === "np.process.name" && rx.args.operator === "regex", `| regex <canonical> keeps the pipe  [${JSON.stringify(rx?.args)}]`);
  const ms = parse("logs | multisort process.name desc, user.name asc").pipes.find((p: any) => p.type === "multisort");
  ok(ms && ms.args.fields.length === 2 && ms.args.fields[0].field === "np.process.name" && ms.args.fields[1].field === "user",
    `multisort reads two dotted names as two fields  [${JSON.stringify(ms?.args)}]`);
  const sq = parse('logs | sequence [process.name=cmd.exe] [user.name=jdoe]').pipes.find((p: any) => p.type === "sequence");
  ok(sq && sq.args.steps.length === 2 && "np.process.name" in sq.args.steps[0] && "user" in sq.args.steps[1],
    `sequence steps read dotted names  [${JSON.stringify(sq?.args)}]`);
  const procExql = whereFields("logs | where proc = sshd")[0];
  const procRule = resolveExNormField("proc")?.name;
  ok(procExql === "np.process.name" && procRule === "process.name", `proc is process.name in ExQL and in the model  [exql ${procExql}, model ${procRule}]`);
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
process.exit(0);
