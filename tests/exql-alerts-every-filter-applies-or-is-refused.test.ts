/** ExSIEM — release regression test. */
/**
 * Searches over the alerts and offenses sources that answered a different
 * question than the one typed, found on 2026-12-12:
 *
 *   1. A grouped OR was not read on these sources. `alerts (status=new OR
 *      status=acknowledged)` became `status = "acknowledged)"` — parenthesis
 *      and all — and matched nothing. Only `logs` reached the Boolean grammar.
 *   2. A keyword OR swallowed the source word: `alerts mimikatz OR powershell`
 *      searched for the literal text "alerts mimikatz|powershell".
 *   3. A filter the executor could not compile was dropped without a word.
 *      `alerts user:jdoe`, `alerts mitre:T1059`, `alerts port:22` and
 *      `offenses host:x` returned EVERY row. Now `mitreTechnique`,
 *      `threatScore` and `confidenceScore` filter their columns, and a field
 *      these rows do not carry is refused with the list of ones they do.
 *   4. The plain-English translator wrote some of those dropped filters
 *      (`alerts on host web01` → `alerts host:web01`) and kept only the first
 *      of two statuses ("new or acknowledged alerts" → `status=new`).
 *   5. Words and shortcuts the base dropped before any executor saw them:
 *      `alerts failed` / `alerts powershell` (log-family words), `status:new`
 *      (stripped as a non-numeric HTTP status), `title contains x`, `high:`.
 *   6. "mimikatz or powershell" in plain English became two conditions ANDed
 *      — an event naming both — on logs and alerts alike, and "not mentioning
 *      mimikatz or psexec" searched FOR them.
 *
 * Rows are seeded in a real tenant and every query is run through
 * executeExQL; the returned ids are compared with the set the question means.
 *
 * Needs DATABASE_URL. Run: npx tsx tests/exql-alerts-every-filter-applies-or-is-refused.test.ts
 */
import { randomBytes, randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the alerts / offenses filter exercise")) process.exit(0);
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pg = (await import("pg")).default;
const { purgeTenant } = await import("./_tenant-cleanup");
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
const TENANT = `exql-alertf-${randomUUID().slice(0, 8)}`;

/** [id suffix, title, status, severity, MITRE techniques, threat score] */
const ALERTS: Array<[string, string, string, string, string[] | null, number | null]> = [
  ["new-mimi", "Mimikatz credential dump on web01", "new", "high", ["T1003.001"], 9],
  ["ack-ps", "Encoded PowerShell on db01", "acknowledged", "critical", ["T1059.001", "T1027"], 7],
  ["inv-rdp", "RDP brute force against jdoe", "investigating", "medium", ["T1110"], 4],
  ["res-scan", "Port scan from guest network", "resolved", "low", null, null],
];
/** [id suffix, title, status, severity, risk score] */
const OFFENSES: Array<[string, string, string, string, number]> = [
  ["open-a", "Credential theft chain on web01", "open", "high", 80],
  ["closed-b", "PowerShell staging on db01", "closed", "medium", 50],
  ["inv-c", "Lateral movement", "investigating", "critical", 95],
];

/** [id suffix, message, host (the sending source), level] */
const LOGS: Array<[string, string, string, string]> = [
  ["m1", "sekurlsa::logonpasswords via mimikatz", "web01", "error"],
  ["p1", "powershell -enc SQBFAFgA", "web02", "error"],
  ["x1", "psexec service installed", "db01", "error"],
  ["n1", "scheduled backup finished", "web03", "info"],
];

async function seed(): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`,
    [TENANT, "alerts / offenses filter probe", `${TENANT}@example.test`]);
  for (const [id, title, status, severity, mitre, score] of ALERTS) {
    await pool.query(
      `INSERT INTO alerts (id, tenant_id, title, description, severity, category, status, mitre_technique_ids, threat_score, confidence_score)
       VALUES ($1,$2,$3,'probe',$4,'probe',$5,$6,$7,$8)`,
      [`${TENANT}-${id}`, TENANT, title, severity, status, mitre, score, score === null ? null : score * 10]);
  }
  const now = Date.now();
  for (const [i, [id, message, host, level]] of LOGS.entries()) {
    await pool.query(
      `INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message) VALUES ($1,$2,$3,$4,$5,'probe',$6)`,
      [`${TENANT}-${id}`, TENANT, new Date(now - (i + 1) * 60_000).toISOString(), host, level, message]);
  }
  for (const [id, title, status, severity, risk] of OFFENSES) {
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, category, source, status, risk_score)
       VALUES ($1,$2,$3,'probe',$4,'probe','probe',$5,$6)`,
      [`${TENANT}-${id}`, TENANT, title, severity, status, risk]);
  }
}

async function main(): Promise<void> {
  const { executeExQL, ExQLUnsupportedFieldError } = await import("../server/exqlEngine");
  // A refusal comes back as a result with errorCode EXQL_UNSUPPORTED_FIELD (the route's 400); a throw is checked too.
  const run = async (q: string): Promise<{ ids: string[] } | { error: string; unsupported: boolean }> => {
    try {
      const r = await executeExQL(q, TENANT) as any;
      if (r.error) return { error: String(r.error), unsupported: r.errorCode === "EXQL_UNSUPPORTED_FIELD" && Array.isArray(r.supportedFields) };
      return { ids: ((r.results ?? r.rows ?? []) as any[]).map((x) => String(x.id).replace(`${TENANT}-`, "")).sort() };
    } catch (e: any) {
      return { error: String(e?.message ?? e), unsupported: e instanceof ExQLUnsupportedFieldError };
    }
  };
  const expect = async (q: string, want: string[], why: string): Promise<void> => {
    const r = await run(q);
    const got = "ids" in r ? r.ids : [`ERROR: ${r.error}`];
    const same = JSON.stringify(got) === JSON.stringify([...want].sort());
    ok(same, `${why}: \`${q}\` → [${got.join(", ")}]${same ? "" : ` (want [${[...want].sort().join(", ")}])`}`);
  };
  const refused = async (q: string, field: string, why: string): Promise<void> => {
    const r = await run(q);
    ok("error" in r && r.unsupported && r.error.includes(`"${field}"`) && /Supported fields: /.test(r.error),
      `${why}: \`${q}\` is refused, naming "${field}" and the supported fields (${"ids" in r ? `returned [${r.ids.join(", ")}]` : r.error.slice(0, 90)})`);
  };
  const ALL = ALERTS.map(([id]) => id);

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await seed();

    console.log("\n=== 1. a grouped OR on alerts and offenses ===");
    await expect(`alerts last 1d`, ALL, "every alert (the baseline)");
    await expect(`alerts (status=new OR status=acknowledged) last 1d`, ["new-mimi", "ack-ps"], "grouped status OR");
    await expect(`alerts (status=new OR status=acknowledged) severity=critical last 1d`, ["ack-ps"], "grouped OR beside another field");
    await expect(`alerts NOT (status=new OR status=acknowledged) last 1d`, ["inv-rdp", "res-scan"], "negated group");
    await expect(`alerts (severity=low OR mitreTechnique=T1110) last 1d`, ["inv-rdp", "res-scan"], "OR across two fields");
    await expect(`alerts status=new OR status=acknowledged last 1d`, ["new-mimi", "ack-ps"], "ungrouped OR (unchanged)");
    await expect(`offenses (status=open OR status=closed) last 1d`, ["open-a", "closed-b"], "offenses grouped OR");

    console.log("\n=== 2. a keyword OR keeps its terms and drops the source word ===");
    await expect(`alerts mimikatz OR powershell last 1d`, ["new-mimi", "ack-ps"], "keyword OR");
    await expect(`alerts (mimikatz OR powershell) severity=critical last 1d`, ["ack-ps"], "grouped keyword OR beside a field");
    await expect(`alerts NOT (mimikatz OR powershell) last 1d`, ["inv-rdp", "res-scan"], "negated keyword group");
    await expect(`alerts mimikatz OR severity=low last 1d`, ["new-mimi", "res-scan"], "a keyword OR a field");
    await expect(`offenses web01 OR db01 last 1d`, ["open-a", "closed-b"], "offenses keyword OR");
    await expect(`offenses web01 OR severity=critical last 1d`, ["open-a", "inv-c"], "offenses: a keyword OR a field");
    await expect(`alerts mimikatz last 1d`, ["new-mimi"], "one keyword (unchanged)");

    console.log("\n=== 3. every alerts filter applies, or is refused ===");
    await expect(`alerts mitre:T1059 last 1d`, ["ack-ps"], "mitre: matches the technique and its sub-techniques");
    await expect(`alerts mitreTechnique=T1027 last 1d`, ["ack-ps"], "mitreTechnique= is the exact id");
    await expect(`alerts NOT mitre:T1003 last 1d`, ["ack-ps", "inv-rdp", "res-scan"], "NOT mitre: keeps alerts with no technique");
    await expect(`alerts threatScore>=7 last 1d`, ["new-mimi", "ack-ps"], "threatScore range");
    await expect(`alerts | where confidenceScore < 50 last 1d`, ["inv-rdp"], "confidenceScore in a where");
    await refused(`alerts user:jdoe last 1d`, "user", "no user column");
    await refused(`alerts host:web01 last 1d`, "hostname", "no host column");
    await refused(`alerts port:22 last 1d`, "port", "no port column");
    await refused(`alerts | where action=block`, "action", "a log field in a where");
    await refused(`offenses host:web01 last 1d`, "hostname", "offenses: no host column");
    await expect(`offenses riskScore != 50 last 1d`, ["open-a", "inv-c"], "offenses riskScore != is a negation (it ran as =)");
    await expect(`offenses (riskScore>90 OR status=closed) last 1d`, ["closed-b", "inv-c"], "offenses riskScore inside an OR");
    const badRisk = await run(`offenses riskScore>high last 1d`);
    ok("error" in badRisk && /compares numbers/.test(badRisk.error), `offenses riskScore compared with a word is an error, not every offense (${"error" in badRisk ? badRisk.error : "returned rows"})`);
    const bad = await run(`alerts threatScore>=high last 1d`);
    ok("error" in bad && /compares numbers/.test(bad.error), `a score compared with a word is an error, not every alert (${"error" in bad ? bad.error : "returned rows"})`);
    await expect(`alerts jdoe last 1d`, ["inv-rdp"], "the refusal's advice — the name as a keyword — works");
    await expect(`alerts last 1d | eval doubled = threatScore * 2 | where doubled >= 14`, ["new-mimi", "ack-ps"], "a where on a field eval creates still applies in memory");
    await expect(`alerts mimikatz OR severity=low last 1d | where status != closed`, ["new-mimi", "res-scan"], "an OR then a where (the post-fetch pass does not re-test the OR)");
    const agg = await executeExQL(`alerts mimikatz OR severity=low last 1d | stats count by severity`, TENANT) as any;
    const counts = Object.fromEntries(((agg.rows ?? []) as any[]).map((r) => [r.severity, Number(r.count)]));
    ok(counts.high === 1 && counts.low === 1 && Object.keys(counts).length === 2, `an OR under stats counts both branches (${JSON.stringify(counts)})`);

    console.log("\n=== 3b. words and shortcuts the base used to drop ===");
    await expect(`alerts powershell last 1d`, ["ack-ps"], "a log-family word is text in the alert");
    await expect(`alerts brute last 1d`, ["inv-rdp"], "…another one");
    await expect(`alerts NOT powershell last 1d`, ["new-mimi", "inv-rdp", "res-scan"], "…and its exclusion");
    await expect(`alerts status:new last 1d`, ["new-mimi"], "status:new (was stripped as a non-numeric HTTP status)");
    await expect(`alerts sev:high status:new last 1d`, ["new-mimi"], "sev:high status:new — both apply");
    await expect(`alerts NOT status:new last 1d`, ["ack-ps", "inv-rdp", "res-scan"], "NOT status:new");
    await expect(`alerts crit: last 1d`, ["ack-ps"], "a severity word with a colon");
    await expect(`alerts title contains scan last 1d`, ["res-scan"], "title contains …");
    await expect(`alerts title:RDP last 1d`, ["inv-rdp"], "title:…");
    await expect(`offenses status:open last 1d`, ["open-a"], "offenses status:open");
    await expect(`offenses failed last 1d`, [], "offenses: a family word is text (no offense says it)");

    console.log("\n=== 4. what the plain-English translator writes, run ===");
    const { translateNaturalLanguageToExQL } = await import("../server/nlHeuristicTranslator");
    const nl = async (q: string, want: string[]): Promise<void> => {
      await expect(translateNaturalLanguageToExQL(q, { timeRange: "1d" }), want, `"${q}"`);
    };
    await nl(`new or acknowledged alerts`, ["new-mimi", "ack-ps"]);
    await nl(`alerts that are being investigated or resolved`, ["inv-rdp", "res-scan"]);
    await nl(`unacknowledged alerts`, ["new-mimi"]);
    await nl(`acknowledged alerts`, ["ack-ps"]);
    await nl(`alerts on host web01`, ["new-mimi"]);
    await nl(`offenses on server db01`, ["closed-b"]);
    await nl(`alerts for jdoe`, ["inv-rdp"]);
    await nl(`alerts with mitre T1059`, ["ack-ps"]);
    await nl(`alerts about mimikatz or powershell`, ["new-mimi", "ack-ps"]);
    await nl(`alerts not about mimikatz or powershell`, ["inv-rdp", "res-scan"]);
    await nl(`ransomware or powershell alerts`, ["ack-ps"]);
    await nl(`events mentioning mimikatz or powershell`, ["m1", "p1"]);
    await nl(`events not mentioning mimikatz or psexec`, ["p1", "n1"]);
    await nl(`psexec, mimikatz or powershell`, ["m1", "p1", "x1"]);
    await nl(`errors on web01 or web02`, ["m1", "p1"]);
  } finally {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.end().catch(() => undefined);
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
