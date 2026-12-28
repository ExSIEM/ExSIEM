/** ExSIEM — release regression test. */
/**
 * ExQL and PostgreSQL are asked the same question, a hundred different ways.
 *
 * Every wrong answer the search engine has given was found the same way: by
 * hand, by someone comparing a result with the table. On 2026-12-23 that
 * comparison was done systematically for the first time — 108 searches against
 * SQL over a week of simulated events — and it found a bare IP address that
 * matched every log, multi-statistic counts taken from a sample, a filter on a
 * count that returned 2 groups of 9, and joins that grouped rows before joining
 * them. None of those had a failing test, because each test in the suite checks
 * the shape someone already knew to be at risk.
 *
 * This is that comparison, kept. It seeds one tenant with 60,000 varied events
 * in a fixed window and, for each query shape below, runs the ExQL and the SQL
 * that means the same thing, and requires the same answer: filters and their
 * shortcuts, boolean logic, every comparison operator, grouping, statistics,
 * computed fields, ordering and paging, and the absolute time forms.
 *
 * A new query shape belongs here as one line. A line that fails is a wrong
 * answer a user would have been given.
 *
 *   npx tsx tests/exql-agrees-with-the-database.test.ts
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
const live = process.env.DATABASE_URL !== "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

if (!(live && requireLiveDb("exql-agrees-with-the-database"))) {
  requireLiveDb("exql-agrees-with-the-database");
  console.log("\n✅ exql-agrees-with-the-database: skipped (no database)");
  process.exit(0);
}

const { executeExQL } = await import("../server/exqlEngine");
const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
const S = randomUUID().slice(0, 8);
const tenant = `agree-${S}`;
const N = 60_000; // more than the engine's in-memory pool (50,000), so a sampled answer cannot pass for the whole
const W = "from 2026-05-04T00:00:00Z to 2026-05-10T23:59:59Z";
const BASE = `FROM security_logs WHERE tenant_id = $1`;

const exql = async (q: string, offset = 0) => { const r = await executeExQL(q, tenant, offset); if (!r.success) throw new Error(r.error ?? "failed"); return r; };
const sqlRows = async (q: string) => (await pool.query(q, [tenant])).rows;
const num = (v: any) => (v == null ? null : Math.round(Number(v) * 100) / 100);

/** One number: `… | stats count` (or any single statistic) against `SELECT <expr>`. */
async function scalar(name: string, query: string, expr: string, cond = "true") {
  try {
    const r = await exql(query);
    const got = num(r.rows[0] ? Object.values(r.rows[0])[0] : null);
    const want = num((await sqlRows(`SELECT ${expr} v ${BASE} AND ${cond}`))[0]?.v);
    ok(got === want, `${name}  [${got}${got === want ? "" : ` — database ${want}`}]`);
  } catch (e: any) { ok(false, `${name}  [threw: ${String(e.message).slice(0, 120)}]`); }
}
const count = (name: string, filter: string, cond: string) => scalar(name, `logs ${W} ${filter} | stats count`, "count(*)", cond);
const where = (name: string, clause: string, cond: string) => scalar(name, `logs ${W} | where ${clause} | stats count`, "count(*)", cond);

/** Groups: every key the database has, with the database's value. */
async function groups(name: string, query: string, keyExpr: string, valExpr = "count(*)", cond = "true", having = "") {
  try {
    const r = await exql(query);
    const want = new Map((await sqlRows(`SELECT ${keyExpr} k, ${valExpr} v ${BASE} AND ${cond} GROUP BY 1 ${having}`)).map((x: any) => [String(x.k ?? "∅"), num(x.v)]));
    const got = new Map(r.rows.map((x: any) => { const vals = Object.values(x); return [String(vals[0] ?? "∅"), num(vals[vals.length - 1])]; }));
    const diff = [...new Set([...want.keys(), ...got.keys()])].filter((k) => want.get(k) !== got.get(k));
    ok(diff.length === 0 && want.size > 0, `${name}  [${got.size} groups${diff.length ? ` — ${diff.length} differ, e.g. ${diff[0]}: ${got.get(diff[0])} vs database ${want.get(diff[0])}` : ""}]`);
  } catch (e: any) { ok(false, `${name}  [threw: ${String(e.message).slice(0, 120)}]`); }
}

/** Rows, in order: the ids ExQL returns against the ids SQL returns. */
async function ids(name: string, query: string, order: string, limit: number, cond = "true", offset = 0) {
  try {
    const r = await exql(query, offset);
    const want = (await sqlRows(`SELECT id ${BASE} AND ${cond} ORDER BY ${order} LIMIT ${limit} OFFSET ${offset}`)).map((x: any) => String(x.id));
    const got = r.rows.slice(0, limit).map((x: any) => String(x.id));
    ok(got.join() === want.join() && want.length > 0, `${name}  [${got.length} rows${got.join() === want.join() ? "" : ` — first ${got[0]} vs database ${want[0]}`}]`);
  } catch (e: any) { ok(false, `${name}  [threw: ${String(e.message).slice(0, 120)}]`); }
}

try {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, tenant, `a-${S}@example.test`]);
  // 60,000 events over one week, 10 s apart, every column varied on its own
  // period so no two filters select the same rows by accident. Levels are the ones
  // ingest stores (info/warn/error/debug); `critical` in a query is read as error.
  await pool.query(
    `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, source_ip, destination_ip, port, protocol, action, "user")
     SELECT gen_random_uuid(), $1, timestamp '2026-05-04T00:00:00Z' + (i * interval '10 seconds'),
            (ARRAY['web01','web02','db01','fw-edge','dc01','mail01','vpn01'])[1 + i % 7],
            (ARRAY['info','info','info','warn','error','warn','debug'])[1 + i % 7],
            (ARRAY['authentication','firewall','network','web','dns','system'])[1 + i % 6],
            CASE i % 5 WHEN 0 THEN 'Failed password for ' || (ARRAY['root','admin','alice','bob'])[1 + i % 4] || ' from 198.51.100.' || (i % 40) || ' port 22 ssh2'
                       WHEN 1 THEN 'Accepted publickey for deploy from 10.0.0.' || (i % 20)
                       WHEN 2 THEN 'DENY tcp 203.0.113.' || (i % 30) || ':4433 -> 10.0.0.5:443'
                       WHEN 3 THEN 'GET /index.html 200 ' || (i % 900) || 'ms'
                       ELSE 'connection reset by peer' END,
            CASE WHEN i % 11 = 0 THEN NULL WHEN i % 2 = 0 THEN '198.51.100.' || (i % 97) ELSE '203.0.113.' || (i % 61) END,
            CASE WHEN i % 13 = 0 THEN NULL ELSE '10.0.0.' || (i % 20) END,
            CASE WHEN i % 9 = 0 THEN NULL ELSE (ARRAY[22, 80, 443, 53, 3389, 8080, 25, 445])[1 + i % 8] END,
            CASE WHEN i % 10 = 0 THEN NULL ELSE (ARRAY['tcp','udp','icmp'])[1 + i % 3] END,
            CASE WHEN i % 4 = 0 THEN NULL ELSE (ARRAY['allow','block','drop'])[1 + i % 3] END,
            CASE WHEN i % 3 = 0 THEN NULL ELSE (ARRAY['root','admin','alice','bob','svc-backup'])[1 + i % 5] END
     FROM generate_series(1, $2::int) AS i`, [tenant, N]);

  console.log("\n1. counts and field filters");
  await scalar("stats count", `logs ${W} | stats count`, "count(*)");
  await count("level=warn", "level=warn", "level = 'warn'");
  await count("level=error OR level=warn", "level=error OR level=warn", "level IN ('error','warn')");
  await count("level=critical (an alias of error)", "level=critical", "level = 'error'");
  await count("user=root", "user=root", `"user" = 'root'`);
  await count("two fields (implicit AND)", "user=alice category=authentication", `"user" = 'alice' AND category = 'authentication'`);
  await count("port=443", "port=443", "port = 443");
  await count("port>1000", "port>1000", "port > 1000");
  await count("port>100 OR port<25", "port>100 OR port<25", "(port > 100 OR port < 25)");
  await count("action=block OR port=22", "action=block OR port=22", "(action = 'block' OR port = 22)");
  await count("source=web01", "source=web01", "source = 'web01'");

  console.log("\n2. shortcuts");
  await scalar("user:root", `user:root ${W} | stats count`, "count(*)", `"user" ILIKE 'root'`);
  await scalar("user:a* (wildcard)", `user:a* ${W} | stats count`, "count(*)", `"user" ILIKE 'a%'`);
  await scalar("user:* (has a value)", `user:* ${W} | stats count`, "count(*)", `"user" IS NOT NULL`);
  await scalar("NOT user:root (keeps rows with no user)", `NOT user:root ${W} | stats count`, "count(*)", `("user" IS NULL OR "user" NOT ILIKE 'root')`);
  await scalar("ip: (either direction)", `ip:198.51.100.8 ${W} | stats count`, "count(*)", "(source_ip = '198.51.100.8' OR destination_ip = '198.51.100.8')");
  await scalar("a bare address is ip:", `198.51.100.8 ${W} | stats count`, "count(*)", "(source_ip = '198.51.100.8' OR destination_ip = '198.51.100.8')");
  await scalar("NOT a bare address", `NOT 198.51.100.8 ${W} | stats count`, "count(*)", "NOT (source_ip IS NOT DISTINCT FROM '198.51.100.8' OR destination_ip IS NOT DISTINCT FROM '198.51.100.8')");
  await scalar("src:", `src:203.0.113.4 ${W} | stats count`, "count(*)", "source_ip = '203.0.113.4'");
  await scalar("dst:", `dst:10.0.0.5 ${W} | stats count`, "count(*)", "destination_ip = '10.0.0.5'");
  await scalar("net: (CIDR, either direction)", `net:203.0.113.0/28 ${W} | stats count`, "count(*)", "(source_ip::inet <<= '203.0.113.0/28' OR destination_ip::inet <<= '203.0.113.0/28')");
  await scalar("port:22", `port:22 ${W} | stats count`, "count(*)", "port = 22");
  await scalar("port:1-1024 (range)", `port:1-1024 ${W} | stats count`, "count(*)", "port BETWEEN 1 AND 1024");
  await scalar("proto:tcp", `proto:tcp ${W} | stats count`, "count(*)", "lower(protocol) = 'tcp'");
  await scalar("action:block", `action:block ${W} | stats count`, "count(*)", "lower(action) = 'block'");
  await scalar("category:firewall", `category:firewall ${W} | stats count`, "count(*)", "category = 'firewall'");
  await scalar(`message:"…" (phrase)`, `message:"Failed password" ${W} | stats count`, "count(*)", "message ILIKE '%Failed password%'");
  await scalar("hour:9-17", `logs ${W} hour:9-17 | stats count`, "count(*)", "extract(hour from timestamp) >= 9 AND extract(hour from timestamp) < 17");
  await scalar("hour:22-6 (wraps midnight)", `logs ${W} hour:22-6 | stats count`, "count(*)", "(extract(hour from timestamp) >= 22 OR extract(hour from timestamp) < 6)");
  await scalar("day:weekend", `logs ${W} day:weekend | stats count`, "count(*)", "extract(dow from timestamp) IN (0, 6)");
  await scalar("NOT day:weekend", `logs ${W} NOT day:weekend | stats count`, "count(*)", "extract(dow from timestamp) NOT IN (0, 6)");

  console.log("\n3. where: every operator");
  await where("=", "level = warn", "level = 'warn'");
  await where("!= (keeps rows with no value)", "user != root", `("user" IS NULL OR "user" <> 'root')`);
  await where("> on a number", "port > 443", "port > 443");
  await where("<=", "port <= 53", "port <= 53");
  await where("between", "port between 20 and 100", "port BETWEEN 20 AND 100");
  await where("in", "user in root,admin", `"user" IN ('root','admin')`);
  await where("not_in (keeps rows with no value)", "user not_in root,admin", `("user" IS NULL OR "user" NOT IN ('root','admin'))`);
  await where("contains", `message contains "publickey"`, "message ILIKE '%publickey%'");
  await where("not_contains", `message not_contains "password"`, "message NOT ILIKE '%password%'");
  await where("starts_with", `source starts_with "web"`, "source ILIKE 'web%'");
  await where("ends_with", `source ends_with "01"`, "source ILIKE '%01'");
  await where("regex", `message regex "Failed password for (root|admin) "`, "message ~* 'Failed password for (root|admin) '");
  await where("not_regex", `message not_regex "^(GET|DENY)"`, "message !~* '^(GET|DENY)'");
  await where("is_null", "user is_null", `"user" IS NULL`);
  await where("is_not_null", "port is_not_null", "port IS NOT NULL");
  await where("ilike", "user ilike 'a%'", `"user" ILIKE 'a%'`);
  await where("level >= warn (ordered)", "level >= warn", "level IN ('warn','error')");

  console.log("\n4. where: boolean logic");
  await where("AND", "level = warn AND category = firewall", "level = 'warn' AND category = 'firewall'");
  await where("OR", "level = warn OR category = firewall", "(level = 'warn' OR category = 'firewall')");
  await where("AND (… OR …)", "level = warn AND (category = firewall OR category = dns)", "level = 'warn' AND category IN ('firewall','dns')");
  await where("(… AND …) OR …", "(level = warn AND port = 22) OR user = bob", `((level = 'warn' AND port = 22) OR "user" = 'bob')`);
  await where("NOT (…) AND …", "NOT (category = system) AND user is_not_null", `category <> 'system' AND "user" IS NOT NULL`);
  await where("NOT (… OR …)", "NOT (level = info OR level = debug)", "level NOT IN ('info','debug')");
  await scalar("two where pipes", `logs ${W} | where port > 100 | where action = block | stats count`, "count(*)", "port > 100 AND action = 'block'");
  await scalar("a base filter and a where", `logs ${W} category=web | where user = alice | stats count`, "count(*)", `category = 'web' AND "user" = 'alice'`);

  console.log("\n5. grouping");
  await groups("count by level", `logs ${W} | count by level`, "level");
  await groups("count by a field with missing values", `logs ${W} | count by user`, `"user"`);
  await groups("count by source, filtered", `logs ${W} level=error | count by source`, "source", "count(*)", "level = 'error'");
  await groups("stats count by category", `logs ${W} | stats count by category`, "category");
  await groups("count by … | where count > N", `logs ${W} | count by sourceIp | where count > 400 | head 200`, "source_ip", "count(*)", "true", "HAVING count(*) > 400");
  await groups("count by … | head 200 (more than the display default)", `logs ${W} | count by sourceIp | head 200`, "source_ip");
  await groups("timechart span=1d", `logs ${W} | timechart span=1d count`, `to_char(date_trunc('day', timestamp), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`);
  try {
    const top = await exql(`logs ${W} | top 5 source`);
    const want = (await sqlRows(`SELECT count(*)::int v ${BASE} GROUP BY source ORDER BY 1 DESC LIMIT 5`)).map((x: any) => x.v).join();
    ok(top.rows.map((x: any) => x.count).join() === want, `top 5 source  [${top.rows.map((x: any) => x.count).join()}]`);
    const rare = await exql(`logs ${W} | rare 3 port`);
    const wantRare = (await sqlRows(`SELECT count(*)::int v ${BASE} GROUP BY port ORDER BY 1 ASC LIMIT 3`)).map((x: any) => x.v).join();
    ok(rare.rows.map((x: any) => x.count).join() === wantRare, `rare 3 port  [${rare.rows.map((x: any) => x.count).join()}]`);
    const least = await exql(`logs ${W} | count by sourceIp | sort count asc | head 3`);
    const wantLeast = (await sqlRows(`SELECT count(*)::int v ${BASE} GROUP BY source_ip ORDER BY 1 ASC LIMIT 3`)).map((x: any) => x.v).join();
    ok(least.rows.map((x: any) => x.count).join() === wantLeast, `count by … | sort count asc | head 3 is the smallest of every group  [${least.rows.map((x: any) => x.count).join()}]`);
    const two = await exql(`logs ${W} | count by category,level | head 100`);
    const wantTwo = new Map((await sqlRows(`SELECT category || '|' || level k, count(*)::int v ${BASE} GROUP BY 1`)).map((x: any) => [x.k, x.v]));
    ok(two.rows.length === wantTwo.size && two.rows.every((x: any) => wantTwo.get(`${x.category}|${x.level}`) === x.count), `count by two fields  [${two.rows.length} groups]`);
  } catch (e: any) { ok(false, `ranked and two-field grouping  [threw: ${String(e.message).slice(0, 120)}]`); }

  console.log("\n6. statistics");
  for (const [fn, expr] of [["min", "min(port)"], ["max", "max(port)"], ["sum", "sum(port)"], ["avg", "avg(port)"], ["distinct", "count(distinct port)"],
    ["p50", "percentile_cont(0.5) within group (order by port)"], ["p95", "percentile_cont(0.95) within group (order by port)"], ["range", "max(port) - min(port)"], ["stddev", "stddev_pop(port)"]] as const) {
    await scalar(`stats ${fn}(port)`, `logs ${W} category=firewall | stats ${fn}(port)`, expr, "category = 'firewall'");
  }
  // 2026-12-28: an aggregate of an aggregate, a count of a field, first/last seen, a timechart of a value.
  await scalar("stats count by port | stats count", `logs ${W} | stats count by port | stats count`, "count(distinct coalesce(port, -1))");
  await scalar("count by sourceIp | where count > 400 | stats count", `logs ${W} | count by sourceIp | where count > 400 | stats count`, `(SELECT count(*) FROM (SELECT source_ip ${BASE} GROUP BY 1 HAVING count(*) > 400) g)`);
  await scalar("count by source | stats sum(count)", `logs ${W} | count by source | stats sum(count)`, "count(*)");
  await scalar("stats count(user) — the events that have one", `logs ${W} | stats count(user)`, `count("user")`);
  await groups("stats count(user) by source", `logs ${W} | stats count(user) by source`, "source", `count("user")`);
  await groups("stats count, count(port) by source", `logs ${W} | stats count, count(port) by source`, "source", "count(port)");
  try {
    const iso = `'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'`;
    const last = await exql(`logs ${W} | stats max(timestamp) by source`);
    const wantLast = new Map((await sqlRows(`SELECT source k, to_char(max(timestamp), ${iso}) v ${BASE} GROUP BY 1`)).map((x: any) => [x.k, x.v]));
    ok(last.rows.length === wantLast.size && last.rows.every((x: any) => wantLast.get(x.source) === x.max_timestamp), `stats max(timestamp) by source — last seen  [${last.rows[0]?.max_timestamp}]`);
    const both = await exql(`logs ${W} | stats count, min(timestamp), max(timestamp) by level`);
    const wantBoth = new Map((await sqlRows(`SELECT level k, to_char(min(timestamp), ${iso}) || ' ' || to_char(max(timestamp), ${iso}) v ${BASE} GROUP BY 1`)).map((x: any) => [x.k, x.v]));
    ok(both.rows.length === wantBoth.size && both.rows.every((x: any) => wantBoth.get(x.level) === `${x.min_timestamp} ${x.max_timestamp}`), `stats count, min(timestamp), max(timestamp) by level — first and last seen  [${both.rows[0]?.min_timestamp}]`);
  } catch (e: any) { ok(false, `first and last seen  [threw: ${String(e.message).slice(0, 120)}]`); }
  // 2026-12-28: a pipe before an aggregate decides its rows (server/exqlRowOrder.ts).
  await scalar("head 10 | stats count", `logs ${W} | head 10 | stats count`, "10");
  await scalar("sort port desc | head 10 | stats sum(port)", `logs ${W} | sort port desc | head 10 | stats sum(port)`, `(SELECT sum(port) FROM (SELECT port ${BASE} AND port IS NOT NULL ORDER BY port DESC LIMIT 10) t)`);
  await scalar("where … | tail 25 | stats sum(port)", `logs ${W} | where level = error | tail 25 | stats sum(port)`, `(SELECT sum(port) FROM (SELECT port ${BASE} AND level = 'error' ORDER BY timestamp ASC LIMIT 25) t)`);
  await groups("fillnull value=none user | stats count by user", `logs ${W} | fillnull value=none user | stats count by user`, `coalesce("user", 'none')`);
  await scalar("fillnull value=0 port | stats avg(port)", `logs ${W} | fillnull value=0 port | stats avg(port)`, "round(avg(coalesce(port, 0))::numeric, 4)");
  await scalar("eval user = coalesce(user, none) | where user = none | stats count", `logs ${W} | eval user = coalesce(user, "none") | where user = none | stats count`, "count(*)", `"user" IS NULL`);
  await scalar("dedup user, category | stats count", `logs ${W} | dedup user, category | stats count`, `(SELECT count(*) FROM (SELECT DISTINCT "user", category ${BASE}) t)`);
  for (const fn of ["avg", "sum", "min", "max"] as const) {
    await groups(`timechart span=1d ${fn}(port)`, `logs ${W} | timechart span=1d ${fn}(port)`, `to_char(date_trunc('day', timestamp), 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`, `round(${fn}(port)::numeric, 4)`); // to the engine's four places, then compared at two
  }
  await groups("stats avg(port) by source", `logs ${W} | stats avg(port) by source`, "source", "avg(port)");
  await groups("stats max(port) by category", `logs ${W} | stats max(port) by category`, "category", "max(port)");
  await groups("stats distinct(user) by source", `logs ${W} | stats distinct(user) by source`, "source", `count(distinct "user")`);
  await groups("stats distinct(sourceIp) by level", `logs ${W} | stats distinct(sourceIp) by level`, "level", "count(distinct source_ip)");
  try {
    const ms = await exql(`logs ${W} | stats count, distinct(user), max(port), avg(port) by category`);
    const want = new Map((await sqlRows(`SELECT category k, count(*)::int c, count(distinct "user")::int u, max(port)::int m, avg(port) a ${BASE} GROUP BY 1`)).map((x: any) => [x.k, x]));
    ok(ms.rows.length === want.size && ms.rows.every((x: any) => { const w: any = want.get(x.category); return w && x.count === w.c && x.distinct_user === w.u && x.max_port === w.m && Math.abs(x.avg_port - Number(w.a)) < 0.01; }),
      `several statistics at once, by category  [${ms.rows.length} groups]`);
    const filtered = await exql(`logs ${W} | stats count as events, max(port) as top by source | where events > 8571`);
    const wantF = (await sqlRows(`SELECT source ${BASE} GROUP BY source HAVING count(*) > 8571`)).length;
    ok(filtered.rows.length === wantF && wantF > 0 && wantF < 7, `…and a where on one of them  [${filtered.rows.length} of 7 sources]`);
  } catch (e: any) { ok(false, `several statistics at once  [threw: ${String(e.message).slice(0, 120)}]`); }

  console.log("\n7. computed fields");
  await scalar("eval, then sum", `logs ${W} category=firewall | eval twice = port * 2 | stats sum(twice)`, "sum(port * 2)", "category = 'firewall'");
  await groups("eval lower(), then count by", `logs ${W} | eval s = upper(source) | count by s`, "upper(source)");
  await groups("eval strftime hour, then count by", `logs ${W} | eval h = strftime(timestamp, "%H") | count by h | head 30`, `to_char(timestamp, 'HH24')`);
  await groups("rex capture, then count by", `logs ${W} | rex "Failed password for (?P<who>[a-z]+) from" from message | where who is_not_null | count by who`,
    `substring(message from 'Failed password for ([a-z]+) from')`, "count(*)", "message ~ 'Failed password for [a-z]+ from'");
  await groups("rex capture, then avg by", `logs ${W} | rex "Failed password for (?P<who>[a-z]+) from" from message | where who is_not_null | stats avg(port) by who`,
    `substring(message from 'Failed password for ([a-z]+) from')`, "coalesce(avg(port), 0)", "message ~ 'Failed password for [a-z]+ from'");
  await scalar("where on an eval field", `logs ${W} | eval big = port * 10 | where big > 4000 | stats count`, "count(*)", "port * 10 > 4000");
  await scalar("where on an eval field, then sum", `logs ${W} | eval big = port * 10 | where big > 4000 | stats sum(port)`, "sum(port)", "port * 10 > 4000");
  await scalar("where on an eval field, then avg", `logs ${W} | eval big = port * 10 | where big > 4000 | stats avg(port)`, "avg(port)", "port * 10 > 4000");
  await scalar("where on an eval field, then max", `logs ${W} | eval big = port * 10 | where big > 100 | stats max(port)`, "max(port)", "port * 10 > 100");
  try {
    const r = await exql(`logs ${W} | eval big = port * 10 | where big > 4000 | stats sum(port) as total, count as events by level`);
    const want = new Map((await sqlRows(`SELECT level k, sum(port)::float8 t, count(*)::int c ${BASE} AND port * 10 > 4000 GROUP BY 1`)).map((x: any) => [x.k, x]));
    ok(r.rows.length === want.size && want.size > 0 && r.rows.every((x: any) => { const w: any = want.get(x.level); return w && x.total === w.t && x.events === w.c; }),
      `where on an eval field, then several statistics (it returned no row)  [${r.rows.length} groups]`);
  } catch (e: any) { ok(false, `where on an eval field, then several statistics  [threw: ${String(e.message).slice(0, 120)}]`); }
  // `host` is also a spelling of a column; the eval's field is what the rows carry.
  await groups("eval a field named like a column alias, then avg by it", `logs ${W} | eval host = upper(source) | stats avg(port) by host`, "upper(source)", "avg(port)");
  try {
    const r = await exql(`logs ${W} | eval host = upper(source) | stats sum(port) as s, count as c by host`);
    const want = new Map((await sqlRows(`SELECT upper(source) k, count(*)::int c ${BASE} GROUP BY 1`)).map((x: any) => [x.k, x.c]));
    ok(r.rows.length === want.size && r.rows.every((x: any) => want.get(x.host) === x.c), `…and several statistics by it (it returned one group)  [${r.rows.length} groups]`);
  } catch (e: any) { ok(false, `several statistics by an alias-named eval field  [threw: ${String(e.message).slice(0, 120)}]`); }
  await scalar("dedup, then count", `logs ${W} | dedup user | stats count`, `count(distinct coalesce("user", '∅'))`);

  console.log("\n8. rows: order and paging");
  const U = `"user" = 'root'`;
  await ids("newest first by default", `logs ${W} user=root | head 5`, "timestamp DESC, id DESC", 5, U);
  await ids("sort timestamp asc", `logs ${W} user=root | sort timestamp asc | head 5`, "timestamp ASC, id DESC", 5, U);
  await ids("the second page", `logs ${W} user=root | sort timestamp asc`, "timestamp ASC, id DESC", 50, U, 50);
  await ids("a deep page", `logs ${W} | sort timestamp asc`, "timestamp ASC, id DESC", 20, "true", 9000);
  try {
    const total = await exql(`logs ${W} user=root`);
    const want = Number((await sqlRows(`SELECT count(*) v ${BASE} AND ${U}`))[0].v);
    ok(total.totalCount === want, `a row search reports every match as its total  [${total.totalCount}]`);
    const byPort = await exql(`logs ${W} category=firewall | sort port desc | head 5`);
    const wantPort = (await sqlRows(`SELECT port ${BASE} AND category = 'firewall' ORDER BY port DESC NULLS LAST LIMIT 5`)).map((x: any) => x.port).join();
    ok(byPort.rows.map((x: any) => x.port).join() === wantPort, `sort by a number, descending  [${byPort.rows.map((x: any) => x.port).join()}]`);
    const proj = await exql(`logs ${W} user=root | table timestamp, user, sourceIp | head 2`);
    ok(Object.keys(proj.rows[0]).sort().join() === "sourceIp,timestamp,user", "table keeps the named columns and no others");
  } catch (e: any) { ok(false, `row totals and projection  [threw: ${String(e.message).slice(0, 120)}]`); }

  console.log("\n9. absolute time");
  const T = (name: string, time: string, cond: string) => scalar(name, `logs ${time} | stats count`, "count(*)", cond);
  await T("from A to B (instants)", "from 2026-05-05T06:00:00Z to 2026-05-06T18:30:00Z", "timestamp >= '2026-05-05T06:00:00Z' AND timestamp <= '2026-05-06T18:30:00Z'");
  await T("from A to B (dates: the end day is included)", "from 2026-05-05 to 2026-05-06", "timestamp >= '2026-05-05' AND timestamp < '2026-05-07'");
  await T("between A and B", "between 2026-05-05 and 2026-05-06", "timestamp >= '2026-05-05' AND timestamp < '2026-05-07'");
  await T("after A before B", "after 2026-05-05 before 2026-05-07", "timestamp >= '2026-05-05' AND timestamp <= '2026-05-07'");
  await T("since: before: shortcuts", "since:2026-05-05 before:2026-05-07", "timestamp >= '2026-05-05' AND timestamp <= '2026-05-07'");
  await T("a bound with milliseconds", "from 2026-05-05T06:00:00.250Z to 2026-05-05T09:00:00.750Z", "timestamp >= '2026-05-05T06:00:00.250Z' AND timestamp <= '2026-05-05T09:00:00.750Z'");
} finally {
  await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [tenant]).catch(() => {});
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [tenant]).catch(() => {});
  await pool.end();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} exql-agrees-with-the-database: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
