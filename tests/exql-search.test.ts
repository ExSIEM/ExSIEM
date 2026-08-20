/**
 * ExQL search engine end-to-end test. Seeds known security_logs rows, then runs
 * a battery of ExQL queries directly through executeExQL() and asserts exact
 * results — filters, comparison/text operators, OR, CIDR, between, count-by
 * aggregation, timeline, regex — plus an injection-safety probe.
 *
 * Usage: DATABASE_URL=... npx tsx tests/exql-search.test.ts
 */
import { db } from "../server/db";
import { sql } from "drizzle-orm";
import { executeExQL } from "../server/exqlEngine";
import { randomUUID } from "crypto";
import { purgeTenantVia } from "./_tenant-cleanup";

const TENANT = "11111111-2222-3333-4444-555555555555";
let pass = 0, fail = 0;
const fails: string[] = [];

function check(cond: boolean, name: string, detail = "") {
  if (cond) { pass++; } else { fail++; fails.push(`${name}${detail ? " — " + detail : ""}`); }
}

async function seed() {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'ExQL Test', 'exql@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${TENANT}`);
  const now = new Date();
  const rows: any[] = [];
  const add = (o: any) => rows.push({
    id: randomUUID(), tenant_id: TENANT, timestamp: now,
    source: o.source, level: o.level ?? "info", message: o.message ?? "",
    source_ip: o.sip ?? null, destination_ip: o.dip ?? null, port: o.port ?? null,
    action: o.action ?? null, user: o.user ?? null, category: o.category ?? "general",
  });
  // 5 firewall block, distinct source IPs (3 in 10.0.0.0/8)
  add({ source: "firewall", action: "block", sip: "10.0.0.1", port: 22, message: "blocked ssh" });
  add({ source: "firewall", action: "block", sip: "10.0.0.2", port: 22, message: "blocked ssh" });
  add({ source: "firewall", action: "block", sip: "10.5.5.5", port: 443, message: "blocked https" });
  add({ source: "firewall", action: "block", sip: "203.0.113.9", port: 4444, message: "blocked c2" });
  add({ source: "firewall", action: "block", sip: "198.51.100.7", port: 8888, message: "blocked beacon" });
  // 5 ssh error
  for (let i = 0; i < 5; i++) add({ source: "ssh", level: "error", sip: `192.168.1.${i}`, message: "Failed password for root" });
  // 3 dns with 'txt'
  for (let i = 0; i < 3; i++) add({ source: "dns", message: `query type=txt name=exfil${i}.evil.com` });
  // 3 web powershell
  for (let i = 0; i < 3; i++) add({ source: "web", message: `GET /a?cmd=powershell -enc ${i}` });
  // 2 auth svc_ user
  add({ source: "auth", user: "svc_backup", message: "login ok" });
  add({ source: "auth", user: "svc_deploy", message: "login ok" });

  for (const r of rows) {
    await db.execute(sql`
      INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, source_ip, destination_ip, port, action, "user", category)
      VALUES (${r.id}, ${r.tenant_id}, ${r.timestamp}, ${r.source}, ${r.level}, ${r.message}, ${r.source_ip}, ${r.destination_ip}, ${r.port}, ${r.action}, ${r.user}, ${r.category})
    `);
  }
  return rows.length;
}

async function q(query: string) {
  return executeExQL(query, TENANT);
}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  const total = await seed();
  console.log(`Seeded ${total} rows for tenant. Running ExQL queries…\n`);

  // 1. simple source filter
  let r = await q("firewall last 24h");
  check(r.success && r.totalCount === 5, "firewall → 5 rows", `success=${r.success} count=${r.totalCount} err=${r.error ?? ""}`);

  // 2. field=value shorthand
  r = await q("firewall action=block last 24h");
  check(r.success && r.totalCount === 5, "firewall action=block → 5", `count=${r.totalCount} err=${r.error ?? ""}`);

  // 3. where + comparison
  r = await q("ssh last 24h | where level = error");
  check(r.success && r.totalCount === 5, "ssh where level=error → 5", `count=${r.totalCount} err=${r.error ?? ""}`);

  // 4. contains
  r = await q("dns last 24h | where message contains txt");
  check(r.success && r.totalCount === 3, "dns where message contains txt → 3", `count=${r.totalCount} err=${r.error ?? ""}`);

  // 5. contains (deterministic: all 5 firewall messages contain "blocked")
  r = await q("firewall last 24h | where message contains blocked");
  check(r.success && r.totalCount === 5, "firewall contains blocked → 5", `count=${r.totalCount} err=${r.error ?? ""}`);

  // 5b. exact source filter (where source = X) — precise, no full-text fuzz
  r = await q("* last 24h | where source = web");
  check(r.success && r.totalCount === 3, "where source = web → 3", `count=${r.totalCount} err=${r.error ?? ""}`);

  // 5c. bare keyword does full-text on message (3 web rows contain 'powershell')
  r = await q("powershell last 24h");
  check(r.success && r.totalCount === 3, "bare keyword full-text 'powershell' → 3", `count=${r.totalCount} err=${r.error ?? ""}`);

  // 6. starts_with
  r = await q("auth last 24h | where user starts_with svc_");
  check(r.success && r.totalCount === 2, "auth user starts_with svc_ → 2", `count=${r.totalCount} err=${r.error ?? ""}`);

  // 7. CIDR (net: shorthand) — 3 firewall + 5 ssh (192.168) ... only 10.0.0.0/8 → 3 firewall
  r = await q("net:10.0.0.0/8 last 24h");
  check(r.success && r.totalCount === 3, "net:10.0.0.0/8 → 3", `count=${r.totalCount} err=${r.error ?? ""}`);

  // 8. between (numeric port)
  r = await q("firewall last 24h | where port between 4444 and 9999");
  check(r.success && r.totalCount === 2, "firewall port between 4444 and 9999 → 2", `count=${r.totalCount} err=${r.error ?? ""}`);

  // 9. count by aggregation
  r = await q("firewall last 24h | count by action");
  const aggVal = r.aggregation?.values?.["block"];
  check(r.success && aggVal === 5, "firewall count by action → {block:5}", `agg=${JSON.stringify(r.aggregation?.values)} err=${r.error ?? ""}`);

  // 10. count by sourceIp (camelCase field → distinct IPs)
  r = await q("firewall last 24h | count by sourceIp");
  const buckets = Object.keys(r.aggregation?.values ?? {}).length;
  check(r.success && buckets === 5, "firewall count by sourceIp → 5 buckets", `buckets=${buckets} err=${r.error ?? ""}`);

  // 11. timeline pipe — returns time-ordered rows successfully
  r = await q("* last 24h | where source = ssh | timeline");
  check(r.success && r.rows.length === 5, "source=ssh | timeline → 5 rows", `rows=${r.rows.length} err=${r.error ?? ""}`);

  // 12. regex operator
  r = await q('dns last 24h | where message regex "type=txt"');
  check(r.success && r.totalCount === 3, "dns where message regex type=txt → 3", `count=${r.totalCount} err=${r.error ?? ""}`);

  // 13. OR full-text union (dns 'txt' rows + web 'powershell' rows = 3+3)
  r = await q("txt OR powershell last 24h");
  check(r.success && r.totalCount === 6, "full-text 'txt OR powershell' → 6", `count=${r.totalCount} err=${r.error ?? ""}`);

  // 14. head/limit
  r = await q("firewall last 24h | head 2");
  check(r.success && r.rows.length === 2, "firewall | head 2 → 2 rows", `rows=${r.rows.length} err=${r.error ?? ""}`);

  // 15. tenant isolation — a different tenant sees nothing
  const other = await executeExQL("firewall last 24h", "99999999-0000-0000-0000-000000000000");
  check(other.success && other.totalCount === 0, "tenant isolation: other tenant → 0", `count=${other.totalCount}`);

  // 16. injection-safety probe — a malicious "field" must not break out; engine
  //     should reject the unknown field / quote safely (no 500, no SQL error).
  r = await q(`logs last 24h | where message='x'; DROP TABLE security_logs;--`);
  const tableStillThere = await db.execute(sql`SELECT 1 FROM security_logs WHERE tenant_id = ${TENANT} LIMIT 1`);
  check(((tableStillThere as any).rows?.length ?? (tableStillThere as any).length) > 0, "injection probe: table intact after malicious query", "");
  check(typeof r.success === "boolean", "injection probe: engine returned cleanly (no crash)", `err=${r.error ?? ""}`);

  // ── COMPREHENSIVE COVERAGE: every source, operator, pipe command, aggregation
  //    function, and field shortcut must parse + execute cleanly (success, no
  //    error). 0 rows is fine — a parse/SQL error is a real ExQL bug. ──────────
  async function runs(query: string, label?: string) {
    const rr = await q(query);
    check(rr.success === true && !rr.error, "runs: " + (label ?? query), `success=${rr.success} err=${rr.error ?? ""}`);
  }

  // Sources
  for (const src of ["logs", "alerts", "offenses", "iocs", "assets", "users", "agents", "playbooks", "blade:anomalies", "blade:profiles", "blade:rules"]) {
    await runs(`${src} last 7d | head 1`, `source:${src}`);
  }

  // Operators (all)
  for (const op of [
    "where port = 22", "where port != 22", "where port > 100", "where port < 9999",
    "where port >= 22", "where port <= 9999", "where message contains blocked",
    "where message not_contains zzzzz", "where user starts_with svc_",
    "where message ends_with com", "where action is_null", "where action is_not_null",
    "where port between 1 and 65535", 'where message regex "blocked"',
    'where message not_regex "zzzzz"', "where source in (ssh,dns,web)",
    "where level = error AND source = ssh", "where level = error OR level = warn",
    "where NOT level = error",
  ]) await runs(`* last 24h | ${op}`, `op:${op}`);

  // Pipe commands (each with valid syntax)
  for (const cmd of [
    "count by source", "stats count by source", "sort timestamp desc", "head 3", "tail 3",
    "limit 5", "sample 2", "timeline", "timechart span=1h count", "dedup source",
    "table timestamp,source,level,message", "fields source level message", "fields - iocs",
    "eval sev_up=upper(level)", "rename source as src", "top 3 source", "rare 3 source",
    "fillnull value=none", "format json", "streamstats count(port) as running by source",
    "eventstats avg(port) as avgport", "delta port", "accum port", "addtotals",
    "transpose", "bin port span=100", "coalesce action level as act", "len message as mlen",
    "multisort source desc, level asc", "multistats count, avg(port) by source",
    "makeresults count=3", "ioclookup sourceIp", "lookup iocs on sourceIp",
  ]) await runs(`firewall last 24h | ${cmd}`, `cmd:${cmd}`);

  // Aggregation functions (stats fn(field) by group)
  for (const fn of ["count", "avg(port)", "sum(port)", "min(port)", "max(port)", "stddev(port)",
    "variance(port)", "range(port)", "values(action)", "list(action)", "first(message)",
    "last(message)", "distinct(sourceIp)", "p50(port)", "p95(port)", "p99(port)",
    "mean(port)", "mode(port)", "sumsq(port)"]) {
    await runs(`firewall last 24h | stats ${fn} by source`, `agg:${fn}`);
  }

  // Field shortcuts
  for (const sc of ["port:22", "net:10.0.0.0/8", "cidr:10.0.0.0/8", "cve:CVE-2024", "asn:AS209",
    "hash:deadbeef", "hostname:web", "process:lsass.exe", "user:svc_backup", "error:", "warn:",
    "blocked:", "denied:", "failed:", "high:", "low:"]) {
    await runs(`${sc} last 24h | head 1`, `shortcut:${sc}`);
  }

  // Time modifiers
  for (const t of ["last 1h", "last 24h", "last 7d", "last 30d", "last 90d", "this year", "last quarter", "last 15m"]) {
    await runs(`firewall ${t} | head 1`, `time:${t}`);
  }

  // ── TRANSFORM CORRECTNESS: the key commands must produce the right OUTPUT,
  //    not merely execute. ──────────────────────────────────────────────────
  r = await q("firewall last 24h | eval up=upper(level) | head 1");
  check(r.success && r.columns.includes("up") && r.rows?.[0]?.up === "INFO", "eval upper(level) → 'INFO' + new column", `up=${r.rows?.[0]?.up}`);

  r = await q("firewall last 24h | rename source as src | head 1");
  check(r.success && r.columns.includes("src") && r.rows?.[0]?.src === "firewall", "rename source as src → src column", `src=${r.rows?.[0]?.src}`);

  r = await q("firewall last 24h | top 2 sourceIp");
  check(r.success && r.rows.length === 2 && typeof r.rows[0]?.count === "number", "top 2 sourceIp → 2 ranked rows w/ count", `rows=${r.rows.length}`);

  r = await q("firewall last 24h | stats avg(port) as ap by source");
  // ports: 22,22,443,4444,8888 → avg 2763.8
  check(r.success && Math.round((r.rows?.[0]?.ap ?? 0) as number) === 2764, "stats avg(port) → 2763.8", `ap=${r.rows?.[0]?.ap}`);

  r = await q("ssh last 24h | stats distinct(sourceIp) as d by source");
  check(r.success && Number(r.rows?.[0]?.d) === 5, "stats distinct(sourceIp) → 5", `d=${r.rows?.[0]?.d}`);

  r = await q("firewall last 24h | sort port desc | head 1");
  check(r.success && Number(r.rows?.[0]?.port) === 8888, "sort port desc → max first (8888)", `port=${r.rows?.[0]?.port}`);

  r = await q("firewall last 24h | fields source port | head 1");
  check(r.success && r.columns.length <= 3 && r.columns.includes("source") && r.columns.includes("port"), "fields source port → projects columns", `cols=${r.columns.join(",")}`);

  r = await q("firewall last 24h | dedup action");
  check(r.success && r.totalCount === 1, "dedup action → 1 (all 'block')", `count=${r.totalCount}`);

  // ── LENIENCY (documented behavior): ExQL degrades gracefully — an unknown
  //    pipe command / unknown where-field is ignored rather than crashing
  //    (this is also why field injection is impossible: non-allowlisted fields
  //    never reach SQL). It must not error or crash.
  r = await q("firewall last 24h | boguscommand123 xyz");
  check(r.success && !r.error, "leniency: unknown command ignored (no crash/error)", `err=${r.error ?? ""}`);

  // A test that creates a tenant owns removing it (B52-TEST-001): a leaked
  // tenant carries a full out-of-box rule library and skews every later test
  // that shares this database.
  await purgeTenantVia((text) => db.execute(sql.raw(text)), TENANT);

  console.log(`\n═══════════════════════════════════════════════════`);
  console.log(`  ExQL: ${pass} passed, ${fail} failed`);
  console.log(`═══════════════════════════════════════════════════`);
  if (fail) { console.log("\nFAILURES:"); fails.forEach(f => console.log("  ✗ " + f)); }
  process.exit(fail > 0 ? 1 : 0);
}
main().catch((e) => { console.error("FATAL", e); process.exit(1); });
