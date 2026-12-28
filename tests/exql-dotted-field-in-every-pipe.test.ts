/** ExSIEM — release regression test. */
/**
 * A dotted ECS/ExNorm field works in EVERY pipe, not only the ones that
 * aggregate in SQL.
 *
 * `host.name`, `process.command_line`, `http.response.status_code` — the engine
 * resolves each to a path inside the `normalized_payload` JSONB column
 * (`np.<path>`), the one place server/logNormalizer.ts puts a parser's host,
 * process and HTTP fields. `count by host.name`, `where host.name = dc-01` and
 * `top 5 host.name` have always worked, because those paths build SQL. Nearly
 * everything else did not, in three separate ways, all of them silent:
 *
 *   1. THE PARSER TRUNCATED THE NAME. Twenty field captures matched `\w+`,
 *      which stops at the dot. `transaction by host.name` became
 *      `transaction by host` → the `hostname` text shortcut → ONE transaction
 *      holding every matched row. `rex field=host.name "…"`, `extract
 *      field=host.name`, `eventstats dc(host.name)`, `streamstats
 *      count(host.name)` and `replace host.name s/-/_/` matched no syntax at all
 *      and were DROPPED (an unrecognised pipe is silently ignored — §15 of the
 *      reference), so the query ran as if the analyst had not typed them.
 *      `delta`/`accum` truncated to `np.http`.
 *   2. THE ROW PIPES READ `row[field]`, and a fetched row has no
 *      `np.host.name` property — it has a `normalizedPayload` object. Measured
 *      against 40 rows whose payload carries all of the above:
 *          | table timestamp,host.name,message   the column came back absent
 *          | dedup host.name                     40 rows → 1, totalCount 1
 *          | len process.command_line as n       n = 0
 *          | urldecode url.original as u         u = ""
 *          | coalesce host.name user as who      the host was ignored
 *          | bin http.response.status_code …     every row in one bucket
 *   3. `eval h = host.name` ANSWERED THE WORD "hostname". `.` is this grammar's
 *      concat operator and the expression tokenizer stopped an identifier at
 *      `\w`, so it concatenated two unresolved names. `eval hp = host.name +
 *      "/" + process.name` gave "hostname/cmd.exename" — a real payload value
 *      mixed with a word.
 *   4. `stats dc(host.name) by level` answered `dc_level: 1` — the GROUP field,
 *      not the one asked for — and `stats avg(http.response.status_code) by
 *      level` answered `count`. Both gates required the aggregate's field to be
 *      a security_logs column, which no payload path is, and fell back silently.
 *
 * None of it failed. Every query returned `success: true` with a plausible
 * answer. And the engine's own group-key warning recommends these exact fields
 * ("group by \"host.name\" instead"), so a product that cannot read them in the
 * row pipes is not coherent.
 *
 * WHAT THIS PINS: for each pipe, BOTH halves — that the parser keeps the whole
 * dotted name, and that running the pipe produces the value the payload holds.
 * Every expectation is derived from the seeded payload, so it cannot drift.
 *
 * Run: DATABASE_URL=… npx tsx tests/exql-dotted-field-in-every-pipe.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the ExQL dotted-field exercise")) process.exit(0);
process.env.SESSION_SECRET ??= "x".repeat(48);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const { purgeTenant, tenantResidue } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `exql-dotted-${randomUUID().slice(0, 8)}`;

/** 40 rows: 4 hosts × 10, status codes 200/300/400/500, two process names. */
const TOTAL = 40;
const HOSTS = ["dc-01", "fin-ws-07", "web01", "jump-01"];
const PER_HOST = TOTAL / HOSTS.length;
const STATUS = [200, 300, 400, 500];
const AVG_STATUS = (200 + 300 + 400 + 500) / 4;

async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "exql dotted-field probe", `${TENANT}@example.test`]);
  const now = Date.now();
  for (let i = 0; i < TOTAL; i++) {
    const np = {
      host: { name: HOSTS[i % HOSTS.length] },
      process: { name: i % 2 ? "powershell.exe" : "cmd.exe", command_line: `cmd /c echo ${i}` },
      http: { response: { status_code: STATUS[i % STATUS.length] } },
      url: { original: "https://example.test/a%20b" },
      source: { ip: "10.0.0.5", geo: { country_iso_code: ["US", "DE", "FR", "BR"][i % 4] } },
      dns: { question: { name: `q${i % 4}.example.test` } },
    };
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message,
         source_ip, port, protocol, action, "user", threat_score, normalized_payload)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
      [`${TENANT}-${i}`, TENANT, new Date(now - i * 60_000).toISOString(), "sysmon",
       i % 3 ? "info" : "warn", "process",
       `Process created ${np.process.name} on ${np.host.name}`,
       "10.0.0.5", 443, "tcp", "allow", "svc_x", i % 10, JSON.stringify(np)],
    );
  }
}

async function main(): Promise<void> {
  const { executeExQL, parseExQLQuery } = await import("../server/exqlEngine");
  const run = async (q: string) => await executeExQL(q, TENANT) as any;
  /** Every field-ish argument a parsed pipeline carries, flattened. */
  const parsedFields = (q: string): string[] => {
    const out: string[] = [];
    for (const p of (parseExQLQuery(q).pipes ?? []) as any[]) {
      const a = p.args ?? {};
      for (const k of ["field", "rawField", "fnField", "byField"]) if (typeof a[k] === "string") out.push(a[k]);
      for (const k of ["fields", "byFields", "rawByFields"]) if (Array.isArray(a[k])) out.push(...a[k].filter((x: any) => typeof x === "string"));
      for (const fn of (Array.isArray(a.fns) ? a.fns : [])) if (typeof fn?.field === "string") out.push(fn.field);
    }
    return out;
  };

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    console.log("\n=== 0. the corpus and the payload the assertions read ===");
    {
      const all = await run("last 7d | count");
      ok(Number(all.rows?.[0]?.count) === TOTAL, `${TOTAL} rows in the window  [${all.rows?.[0]?.count}]`);
      const byHost = await run("last 7d | count by host.name");
      const counts = (byHost.rows ?? []).map((r: any) => Number(r["np.host.name"] !== undefined ? r.count : r.count));
      ok((byHost.rows ?? []).length === HOSTS.length && counts.every((c: number) => c === PER_HOST),
        `the SQL grouping reads the payload: ${HOSTS.length} hosts × ${PER_HOST}  [${JSON.stringify(byHost.rows)}]`);
    }

    console.log("\n=== 1. THE PARSER keeps the whole dotted name (it stopped at the dot) ===");
    for (const [q, mustHave] of [
      ["last 7d | transaction by host.name maxspan=10m", "np.host.name"],
      ['last 7d | rex field=host.name "(?<h>.+)"', "np.host.name"],
      ['last 7d | rex "(?<h>.+)" from host.name', "np.host.name"],
      ['last 7d | extract "(?<h>.+)" from host.name', "np.host.name"],
      ['last 7d | extract field=host.name pattern="(?<h>.+)"', "np.host.name"],
      ["last 7d | eventstats dc(host.name) as h", "np.host.name"],
      ["last 7d | eventstats avg(threatScore) as a by host.name", "np.host.name"],
      ["last 7d | streamstats count(host.name) as c by host.name", "np.host.name"],
      ["last 7d | replace host.name s/-/_/g", "np.host.name"],
      ["last 7d | delta http.response.status_code", "np.http.response.status_code"],
      ["last 7d | accum http.response.status_code", "np.http.response.status_code"],
      ["last 7d | stats dc(host.name) by level", "np.host.name"],
      ["last 7d | stats count as c, dc(host.name) as h by level", "np.host.name"],
    ] as const) {
      const fields = parsedFields(q);
      // "np.host" / "np.http" is the truncation's signature: the name cut at a dot.
      const truncated = fields.some((f) => f === "np.host" || f === "np.http" || f === "hostname" || f === "np.process");
      ok(fields.includes(mustHave) && !truncated,
        `${q.replace("last 7d | ", "")}  →  ${mustHave}  [${JSON.stringify(fields)}]`);
    }

    console.log("\n=== 2. THE ROW PIPES read the value (they read undefined) ===");
    {
      const t = await run("last 7d | table timestamp,host.name,message | head 1");
      ok(HOSTS.includes(t.rows?.[0]?.["host.name"]),
        `table projects the host  [${JSON.stringify(t.rows?.[0])?.slice(0, 90)}]`);
      const f = await run("last 7d | fields host.name | head 1");
      ok(HOSTS.includes(f.rows?.[0]?.["host.name"]), `fields projects it too  [${JSON.stringify(f.rows?.[0])}]`);

      const d = await run("last 7d | dedup host.name");
      ok((d.rows ?? []).length === HOSTS.length,
        `dedup keeps one row per host, not one row in total  [${(d.rows ?? []).length} of ${TOTAL}]`);

      // No `head` here on purpose: `sort <non-DB field> | head N` fetches only N
      // rows from SQL and then orders THOSE, so it answers with the N newest in
      // sorted order rather than the global top N. That is a fetch-pool defect
      // shared by every computed sort key (`| risk | sort riskScore desc | head
      // 10` has it too), not a dotted-field one, and it is not fixed here.
      const s = await run("last 7d | sort host.name desc | table host.name");
      const col = (s.rows ?? []).map((r: any) => r["host.name"]);
      ok(col[0] === "web01" && col[col.length - 1] === "dc-01",
        `sort orders by the payload value  [${JSON.stringify([col[0], col[col.length - 1]])} of ${col.length}]`);

      const n = await run("last 7d | len process.command_line as n | table n | head 1");
      ok(Number(n.rows?.[0]?.n) > 0, `len measures the command line  [${JSON.stringify(n.rows?.[0])}]`);

      const u = await run("last 7d | urldecode url.original as u | table u | head 1");
      ok(String(u.rows?.[0]?.u ?? "").includes("a b"), `urldecode decodes the URL  [${JSON.stringify(u.rows?.[0])}]`);

      const c = await run("last 7d | coalesce host.name user as who | count by who");
      ok((c.rows ?? []).length === HOSTS.length,
        `coalesce prefers the host over the user  [${JSON.stringify((c.rows ?? []).slice(0, 2))}]`);

      const b = await run("last 7d | bin http.response.status_code span=100 as b | count by b");
      ok((b.rows ?? []).length >= 2, `bin buckets the status code  [${JSON.stringify(b.rows)}]`);

      const r = await run("last 7d | replace host.name s/-/_/g | table host.name | head 1");
      ok(String(r.rows?.[0]?.["host.name"] ?? "").includes("_"), `replace rewrites it  [${JSON.stringify(r.rows?.[0])}]`);

      const sp = await run('last 7d | split host.name delim="-" as parts | table parts | head 1');
      ok(Array.isArray(sp.rows?.[0]?.parts) && sp.rows[0].parts.length >= 2,
        `split splits it  [${JSON.stringify(sp.rows?.[0])}]`);

      const dl = await run("last 7d | delta http.response.status_code | head 3");
      const deltaKey = "delta_http.response.status_code";
      ok((dl.rows ?? []).some((x: any) => Number(x[deltaKey]) !== 0),
        `delta sees a change between rows  [${JSON.stringify((dl.rows ?? []).map((x: any) => x[deltaKey]))}]`);

      const es = await run("last 7d | eventstats dc(host.name) as h | table host.name,h | head 1");
      ok(Number(es.rows?.[0]?.h) === HOSTS.length, `eventstats counts the distinct hosts  [${JSON.stringify(es.rows?.[0])}]`);

      const ss = await run("last 7d | streamstats count(host.name) as c by host.name | table host.name,c | head 1");
      ok(Number(ss.rows?.[0]?.c) >= 1 && HOSTS.includes(ss.rows?.[0]?.["host.name"]),
        `streamstats runs per host  [${JSON.stringify(ss.rows?.[0])}]`);

      const tx = await run("last 7d | transaction by host.name maxspan=10m | table host.name,_tx_count | head 1");
      ok(HOSTS.includes(tx.rows?.[0]?.["host.name"]) && Number(tx.rows?.[0]?._tx_count) >= 1,
        `transaction groups sessions per host, not all into one  [${JSON.stringify(tx.rows?.[0])}]`);
    }

    console.log("\n=== 3. `eval` reads the field, instead of concatenating its NAME ===");
    {
      const e = await run("last 7d | eval h = host.name | count by h");
      const keys = (e.rows ?? []).map((r: any) => r.h);
      ok(keys.length === HOSTS.length && keys.every((k: string) => HOSTS.includes(k)),
        `eval h = host.name is the host, not the word "hostname"  [${JSON.stringify(keys)}]`);
      const hp = await run('last 7d | eval hp = host.name + "/" + process.name | table hp | head 1');
      ok(/^(dc-01|fin-ws-07|web01|jump-01)\/(cmd|powershell)\.exe$/.test(String(hp.rows?.[0]?.hp)),
        `…and it composes with other payload fields  [${JSON.stringify(hp.rows?.[0])}]`);
      // The `.` operator still CONCATENATES when the dotted name is not a field.
      const cc = await run('last 7d | eval j = level . "-" . action | table j | head 1');
      ok(/^(info|warn)-allow$/.test(String(cc.rows?.[0]?.j)),
        `the dot operator still concatenates what is not a field  [${JSON.stringify(cc.rows?.[0])}]`);
    }

    console.log("\n=== 4. a statistic over a payload path is THAT statistic ===");
    {
      const dc = await run("last 7d | stats dc(host.name) by level");
      const label = Object.keys(dc.rows?.[0] ?? {}).find((k) => k !== "level");
      ok(label === "dc_host.name", `the label names the field asked for, as it was written, not the group field  [${label}]`);
      ok((dc.rows ?? []).every((r: any) => Number(r[label!]) === HOSTS.length),
        `…and the value is the distinct host count, not 1  [${JSON.stringify(dc.rows)}]`);

      const avg = await run("last 7d | stats avg(http.response.status_code) by level");
      const alabel = Object.keys(avg.rows?.[0] ?? {}).find((k) => k !== "level");
      ok(alabel?.startsWith("avg_"), `an average is an average, not a count  [${alabel}]`);
      ok((avg.rows ?? []).every((r: any) => Math.abs(Number(r[alabel!]) - AVG_STATUS) < 1),
        `…over the payload's numbers  [${JSON.stringify(avg.rows)} vs ${AVG_STATUS}]`);

      const tot = await run("last 7d | stats dc(host.name)");
      const tlabel = Object.keys(tot.rows?.[0] ?? {})[0];
      ok(Number(tot.rows?.[0]?.[tlabel]) === HOSTS.length,
        `the no-by form counts them too  [${JSON.stringify(tot.rows?.[0])}]`);
      // A text payload value must not poison a numeric aggregate into a row count.
      const mixed = await run("last 7d | stats avg(host.name) by level");
      const mlabel = Object.keys(mixed.rows?.[0] ?? {}).find((k) => k !== "level");
      ok(mlabel?.startsWith("avg_") && (mixed.rows ?? []).every((r: any) => r[mlabel!] === null || r[mlabel!] === undefined),
        `averaging a non-numeric payload field is null, not a disguised row count  [${JSON.stringify(mixed.rows)}]`);
    }

    console.log("\n=== 5. the SQL paths that already worked still do ===");
    {
      const w = await run("last 7d | where host.name = dc-01 | count");
      ok(Number(w.rows?.[0]?.count) === PER_HOST, `where on a payload path still filters  [${w.rows?.[0]?.count}]`);
      const top = await run("last 7d | top 2 host.name");
      ok((top.rows ?? []).length === 2 && Number(top.rows[0].count) === PER_HOST,
        `top still groups  [${JSON.stringify(top.rows)}]`);
      const tc = await run("last 7d | timechart span=1h count by host.name");
      ok((tc.rows ?? []).some((r: any) => HOSTS.includes(r["np.host.name"])),
        `timechart still groups  [${JSON.stringify((tc.rows ?? []).slice(0, 2))}]`);
      const plain = await run("last 7d | count by level");
      ok((plain.rows ?? []).length === 2, `and an ordinary column grouping is untouched  [${JSON.stringify(plain.rows)}]`);
    }

    console.log("\n=== cleanup ===");
    await purgeTenant(pool as any, TENANT);
    const residue = await tenantResidue(pool as any, TENANT);
    ok(residue.total === 0, `no residue for ${TENANT}  [${JSON.stringify(residue.byTable)}]`);
  } finally {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => undefined);
    await pool.end().catch(() => undefined);
  }

  console.log(`\n=== exql-dotted-field-in-every-pipe: ${passed} passed, ${failed} failed ===`);
  if (failed) { console.log("FAILURES:\n - " + failures.join("\n - ")); process.exit(1); }
  process.exit(0);
}

void main().catch((err) => { console.error(err); process.exit(1); });
