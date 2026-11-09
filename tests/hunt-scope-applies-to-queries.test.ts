/**
 * A threat hunt's scope is applied to its queries, and an ExQL hunt query is ExQL.
 *
 * WHAT WAS WRONG. A hunt carries a target scope — a time window and the
 * sources it is about — that the page lets the analyst set and displays back.
 * server/threatHuntingRoutes.ts executeHuntQuery never read it: every hunt
 * query, of every type, searched every row the tenant had. A hunt scoped to
 * last March over two firewalls drew its evidence from today's VPN logs. And
 * the "ExQL" query type was `ILIKE '%query%'` over the message column, so the
 * page's own placeholder (`category:malware AND sourceIp:10.0.0.0/8`) returned
 * nothing — a false negative on the hunt's headline query type.
 *
 * WHAT THIS PINS, live over the real route and database:
 *   - keyword, IOC and regex queries return only rows inside the window and
 *     from the scoped sources;
 *   - an ExQL query is parsed as ExQL (a field filter matches by field) and is
 *     windowed the same way;
 *   - a hunt with no scope still searches everything (no silent empty result);
 *   - the response says when the row cap was hit.
 *
 * Run: DATABASE_URL=… npx tsx tests/hunt-scope-applies-to-queries.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real routes against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 8 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const ada = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: ada, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { registerThreatHuntingRoutes, huntScopeOf, withHuntScope, huntScopeInstant, HUNT_QUERY_ROW_CAP } = await import("../server/threatHuntingRoutes");
  await registerRoutes(app as any);
  registerThreatHuntingRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await fetch(`${base}${path}`, {
      method, headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any; try { json = JSON.parse(text); } catch { json = text; }
    return { status: res.status, json };
  };

  // The window: two days ago to one day ago. Rows land inside it, before it and after it.
  const DAY = 86_400_000;
  const now = Date.now();
  const start = new Date(now - 2 * DAY), end = new Date(now - 1 * DAY);
  const inside = new Date(now - 1.5 * DAY), before = new Date(now - 3 * DAY), after = new Date(now - 0.5 * DAY);
  const tag = `beacon-${S}`;
  const seed = async (id: string, when: Date, source: string, category: string, message: string, ip: string) =>
    pool.query(`INSERT INTO security_logs (id, tenant_id, source, level, category, message, source_ip, timestamp) VALUES ($1,$2,$3,'warn',$4,$5,$6,$7)`,
      [id, tenantA, source, category, message, ip, when]);

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `hunt-scope-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst')`, [ada, `ada-${S}@example.test`, tenantA]);
    const HIT = `hit-${S}`, WRONG_SRC = `wrongsrc-${S}`, TOO_EARLY = `early-${S}`, TOO_LATE = `late-${S}`, OTHER_CAT = `othercat-${S}`;
    await seed(HIT,       inside, `fw-a-${S}`, "malware", `${tag} to c2.example`, "10.1.2.3");
    await seed(WRONG_SRC, inside, `vpn-${S}`,  "malware", `${tag} to c2.example`, "10.1.2.4");
    await seed(TOO_EARLY, before, `fw-a-${S}`, "malware", `${tag} to c2.example`, "10.1.2.5");
    await seed(TOO_LATE,  after,  `fw-a-${S}`, "malware", `${tag} to c2.example`, "10.1.2.6");
    await seed(OTHER_CAT, inside, `fw-a-${S}`, "network", `${tag} to c2.example`, "10.1.2.7");

    const mk = async (title: string, targetScope?: unknown) => {
      const r = await call("POST", `/api/threat-hunts`, { title, hypothesis: "Beaconing", huntType: "hypothesis", priority: "high" });
      ok(r.status === 201 && r.json?.id, `hunt "${title}" created  [got ${r.status}]`);
      if (targetScope !== undefined) {
        const p = await call("PATCH", `/api/threat-hunts/${r.json.id}`, { targetScope });
        ok(p.status === 200, `…scope stored  [got ${p.status}]`);
      }
      return r.json.id as string;
    };
    const run = async (huntId: string, query: string, queryType: string) => {
      const r = await call("POST", `/api/threat-hunts/${huntId}/queries`, { query, queryType });
      const ids = new Set<string>((r.json?.results ?? []).map((x: any) => String(x.id)));
      return { status: r.status, json: r.json, ids };
    };
    const only = (ids: Set<string>, ...want: string[]) => {
      const mine = [HIT, WRONG_SRC, TOO_EARLY, TOO_LATE, OTHER_CAT].filter((x) => ids.has(x));
      return mine.length === want.length && want.every((w) => ids.has(w));
    };

    console.log("\n=== 1. a scoped hunt: window + one source ===");
    const scoped = await mk(`scoped-${S}`, { sources: [`fw-a-${S}`], timeRange: { start: start.toISOString(), end: end.toISOString() }, entities: [] });
    for (const [type, q] of [["exql", tag], ["ioc", tag], ["regex", tag.replace(/-/g, "\\-")]] as const) {
      const r = await run(scoped, q, type);
      ok(r.status === 200 && only(r.ids, HIT, OTHER_CAT), `${type}: only the in-window rows from the scoped source come back  [got ${r.status}, ${[...r.ids].filter((i) => i.endsWith(S)).join(",") || "none"}]`);
    }
    {
      const r = await run(scoped, `${tag} category:malware`, "exql");
      ok(r.status === 200 && only(r.ids, HIT), `exql: a field filter is parsed as ExQL — category:malware keeps the malware row and drops the network one  [got ${[...r.ids].filter((i) => i.endsWith(S)).join(",") || "none"}]`);
      ok(r.json?.capped === false, "…and the response says the cap was not hit");
    }

    console.log("\n=== 2. an unscoped hunt still searches everything ===");
    const open = await mk(`open-${S}`);
    {
      const r = await run(open, tag, "ioc");
      ok(r.status === 200 && only(r.ids, HIT, WRONG_SRC, TOO_EARLY, TOO_LATE, OTHER_CAT), `no scope → all five rows  [got ${[...r.ids].filter((i) => i.endsWith(S)).length}]`);
    }

    console.log("\n=== 3. the row cap is reported, not passed off as the count ===");
    {
      const many = Array.from({ length: HUNT_QUERY_ROW_CAP + 5 }, () => `cap-${S}-${randomUUID().slice(0, 6)}`);
      for (const id of many) await seed(id, inside, `cap-src-${S}`, "network", `capfill-${S}`, "10.9.9.9");
      const r = await run(open, `capfill-${S}`, "ioc");
      ok(r.status === 200 && r.json?.resultCount === HUNT_QUERY_ROW_CAP && r.json?.capped === true, `${HUNT_QUERY_ROW_CAP + 5} matching rows → resultCount ${HUNT_QUERY_ROW_CAP}, capped:true  [got ${r.json?.resultCount}/${r.json?.capped}]`);
    }

    console.log("\n=== 4. the scope parser and the ExQL splice ===");
    ok(JSON.stringify(huntScopeOf({})) === "{}" && JSON.stringify(huntScopeOf(null)) === "{}", "no scope → no bounds");
    ok(huntScopeOf({ timeRange: { start: "not a date", end: "" }, sources: ["", " "] }).start === undefined && huntScopeOf({ sources: ["", " "] }).sources === undefined, "junk dates and blank sources are no bound, never an empty result");
    ok(withHuntScope("beacon | count by sourceIp", { start, end }) === `beacon after ${huntScopeInstant(start)} before ${huntScopeInstant(end)} | count by sourceIp`, "the window is spliced into the search head, ahead of the pipes");
    ok(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(huntScopeInstant(new Date(now))) && !withHuntScope("x", { start: new Date(now) }).includes("."), "…as whole seconds — a millisecond suffix is free text to the engine's after/before grammar and matched nothing");
    ok(withHuntScope("beacon", {}) === "beacon", "…and an unscoped query is untouched");

    console.log("\n=== 5. source ===");
    const srv = read("server/threatHuntingRoutes.ts");
    // executeHuntQuery answers { rows, error } since a refused query became a
    // recorded refusal (tests/hunt-run-records-a-refused-query.test.ts); the
    // scope argument is unchanged.
    ok(/const \{ rows: results, error \} = await executeHuntQuery\(tenantId, query, queryType \?\? "exql", huntScopeOf\(hunt\.targetScope\)\);/.test(srv), "the queries route hands the hunt's own scope to the executor");
    ok(/if \(queryType === "exql"\) \{[\s\S]{0,900}?const result = await executeExQL\(withHuntScope\(query, scope\), tenantId\);/.test(srv), "the exql type runs through executeExQL with the window spliced in");
    ok((srv.match(/\.\.\.scoped,/g) ?? []).length === 2 && /AND \$\{inArray\(securityLogs\.source, scope\.sources\)\}/.test(srv), "the IOC, keyword and regex paths all carry the scope predicates");
    const page = read("client/src/pages/threat-hunting.tsx");
    ok(/result\.capped \? `\$\{result\.resultCount\}\+` : result\.resultCount/.test(page), "the page's toast says N+ when the cap was hit");
    const readme = read("README.md");
    ok(/A hunt's scope — its time window and sources — is applied to every query it runs/.test(readme), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 6. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  hunt-scope-applies-to-queries: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
