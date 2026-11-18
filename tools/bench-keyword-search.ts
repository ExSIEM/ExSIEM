/**
 * Bare-keyword search with and without the whole-event index — what it buys
 * and what it costs, on events built by the real parser and normaliser.
 *
 * A bare word matches an event when it appears anywhere in it
 * (server/lib/keywordText.ts). Without an index that is a read of every event
 * in the window. ENABLE_KEYWORD_SEARCH_INDEX=true builds one trigram index over
 * a single text per event (server/lib/keywordSearchIndex.ts) and the search
 * asks it first. This measures both sides of that choice on one dataset:
 *
 *   1. SEARCH — the same questions through executeExQL, exact path then indexed.
 *   2. SOUNDNESS — every question must return the same total both ways. That is
 *      asserted: a faster search that finds fewer events is not an improvement.
 *   3. INSERT COST — rows per second into the log table without the index and
 *      with it, and the index's size against the table's.
 *
 * Timings are REPORTED, never asserted (they depend on the machine).
 * It creates its own tenant and its own index and removes both; it refuses to
 * run where the index already exists, because it would have to drop it.
 *
 *   DATABASE_URL=postgres://…  npx tsx tools/bench-keyword-search.ts [events=500000]
 */
process.env.SESSION_SECRET ||= "test-session-secret-at-least-16-chars-long";
process.env.FIELD_ENCRYPTION_KEY ||= "x".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";

const { pool, db } = await import("../server/db");
const { securityLogs } = await import("../shared/schema");
const { parseLogLine } = await import("../server/logParsers");
const { normalizeParsedLine } = await import("../server/logNormalizer");
const { executeExQL } = await import("../server/exqlEngine");
const { execIndexStatement } = await import("../server/dbOptimize");
const kwi = await import("../server/lib/keywordSearchIndex");

const N = parseInt(process.argv[2] ?? "500000", 10);
const INSERT_SAMPLE = Math.min(50_000, Math.max(2_000, Math.floor(N / 10)));
const TENANT = "bench-keyword-search";
// The questions ask for "last 7d"; the events span six days. A window that ends
// at the oldest event would lose a few of them to the clock between the first
// measurement and the second — a difference in totals that has nothing to do
// with the index.
const WEEK = 6 * 86_400_000;
const one = async (q: string, p: unknown[] = []) => (await pool.query(q, p)).rows;

if ((await one(`SELECT 1 FROM pg_class WHERE relname = $1`, [kwi.KEYWORD_INDEX_NAME])).length > 0) {
  console.error(`${kwi.KEYWORD_INDEX_NAME} already exists in this database. This benchmark builds and drops its own copy, so it will not run here.`);
  process.exit(2);
}

let seed = 12345;
const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
const pick = <T,>(a: T[]) => a[Math.floor(rnd() * a.length)];
const ip = () => `10.0.${Math.floor(rnd() * 250)}.${1 + Math.floor(rnd() * 250)}`;
const iso = (t: number) => new Date(t).toISOString();
function line(i: number, t: number): string {
  const host = `srv-${1 + (i % 40)}`; const user = `user${i % 200}`;
  switch (i % 5) {
    case 0: return `<38>${iso(t)} ${host} sshd[${1000 + (i % 5000)}]: ${rnd() < 0.3 ? "Failed" : "Accepted"} password for ${user} from ${ip()} port ${1024 + (i % 60000)} ssh2`;
    case 1: return `<134>${iso(t)} ${host} nginx: ${ip()} - ${user} [${iso(t)}] "GET /app/${pick(["login", "api/v1/items", "static/main.js", "report"])}?id=${i} HTTP/1.1" ${pick([200, 200, 200, 404, 500])} ${200 + (i % 9000)} "-" "Mozilla/5.0"`;
    case 2: return `<134>${iso(t)} fw-${1 + (i % 6)} filterlog: ${i % 99},,,1000000103,em0,match,${pick(["block", "pass"])},in,4,0x0,,64,${i % 65535},0,DF,6,tcp,60,${ip()},${ip()},${1024 + (i % 60000)},${pick([22, 80, 443, 3389, 445])},0,S,${i},,64240,,mss`;
    case 3: return `<14>${iso(t)} ${host} Microsoft-Windows-Security-Auditing: EventID=${pick([4624, 4625, 4634, 4688])} An account ${pick(["was successfully logged on", "failed to log on"])}. Account Name: ${user} Workstation Name: WS-${i % 300} Source Network Address: ${ip()} Logon Type: ${pick([2, 3, 10])}`;
    default: return `<30>${iso(t)} ${host} app[${i % 900}]: ${pick(["INFO", "WARN", "ERROR"])} request_id=${i.toString(16)} tenant=acme action=${pick(["create", "update", "delete", "read"])} resource=${pick(["invoice", "order", "user", "session"])} duration_ms=${i % 3000}`;
  }
}
/** One stored row, built the way the syslog path builds it. */
function row(i: number, t: number): Record<string, unknown> {
  let raw = line(i, t);
  if (i % 12_500 === 77) raw += ` cmd="C:\\Users\\Public\\dropper.exe -q"`;          // in the message
  const p: any = parseLogLine(raw);
  const np: any = normalizeParsedLine(p, undefined, raw) ?? null;
  const rawPayload: any = { raw, facility: 4, severity: 6, appName: "bench", parserUsed: p.parserUsed };
  if (i % 50_000 === 4242) rawPayload.vendor_extra = "needle-rawonly-7731";            // only in the raw record
  if (i % 50_000 === 9191 && np) np.labels = { ...(np.labels ?? {}), note: "needle-nponly-5599" }; // only in the normalized document
  return {
    tenantId: TENANT, source: p.hostname || p.source || "unknown", level: p.level ?? "info", category: p.category ?? "system",
    message: p.message || raw, timestamp: new Date(t), sourceIp: p.sourceIp ?? null, destinationIp: p.destinationIp ?? null,
    port: p.port ?? null, protocol: p.protocol ?? "syslog", user: p.user ?? null, action: p.action ?? null,
    sourceAgentType: "syslog", rawPayload, normalizedPayload: np,
  };
}
/** Insert rows [from, to); returns the seconds PostgreSQL spent on the inserts alone. */
async function insertRange(from: number, to: number, now: number): Promise<number> {
  let spent = 0; let batch: Record<string, unknown>[] = [];
  const flush = async () => { const t = performance.now(); await db.insert(securityLogs).values(batch as any); spent += (performance.now() - t) / 1000; batch = []; };
  for (let i = from; i < to; i++) {
    batch.push(row(i, now - Math.floor((i / N) * WEEK) - 1000));
    if (batch.length === 2000) await flush();
  }
  if (batch.length) await flush();
  return spent;
}
const QUESTIONS = [
  ['"dropper.exe" last 7d', "a rare word, in the message"],
  ["needle-rawonly-7731 last 7d", "a rare word, only in the raw record"],
  ["needle-nponly-5599 last 7d", "a rare word, only in the normalized document"],
  ["user35 last 7d", "a word on about 1 event in 200"],
  ["dropper.exe user77 last 7d", "two words, never together"],
  ["zzznotthere last 7d", "a word that is not there"],
  ["sshd last 7d", "a common word (1 event in 5)"],
] as const;
async function ask(): Promise<{ ms: number[]; total: number }[]> {
  const out: { ms: number[]; total: number }[] = [];
  for (const [q] of QUESTIONS) {
    const ms: number[] = []; let total = -1;
    for (let k = 0; k < 3; k++) { const t = performance.now(); const r = await executeExQL(q, TENANT); ms.push(Math.round(performance.now() - t));
      if (!r.success || typeof r.totalCount !== "number") throw new Error(`"${q}" did not run: ${r.error ?? "no total returned"}`);
      total = r.totalCount; }
    out.push({ ms, total });
  }
  return out;
}

let exit = 0;
try {
  await one(`INSERT INTO tenants (id, name, contact_email) VALUES ($1::text, $1::text, 'bench@example.invalid') ON CONFLICT (id) DO NOTHING`, [TENANT]);
  await one(`DELETE FROM security_logs WHERE tenant_id = $1`, [TENANT]);
  const now = Date.now();
  console.log(`Building ${N.toLocaleString()} events through parseLogLine + normalizeParsedLine …`);
  await insertRange(0, N - INSERT_SAMPLE, now);
  const withoutS = await insertRange(N - INSERT_SAMPLE, N, now);
  await pool.query(`ANALYZE security_logs`);

  kwi._setKeywordIndexUsableForTest(false);
  const exact = await ask();

  const t0 = performance.now();
  await pool.query(kwi.KEYWORD_TEXT_FUNCTION_SQL);
  await execIndexStatement(kwi.KEYWORD_INDEX_SQL);
  const buildS = (performance.now() - t0) / 1000;
  await pool.query(`ANALYZE security_logs`);
  if (!(await kwi.refreshKeywordIndexState((q) => pool.query(q)))) throw new Error("the index was built but PostgreSQL does not report it valid");
  const indexed = await ask();

  const withS = await insertRange(N, N + INSERT_SAMPLE, now);
  const [sz] = await one(`SELECT pg_size_pretty(pg_relation_size($1::regclass)) AS idx, pg_size_pretty(pg_table_size('security_logs')) AS tbl,
    round(100.0 * pg_relation_size($1::regclass) / nullif(pg_table_size('security_logs'), 0)) AS pct`, [kwi.KEYWORD_INDEX_NAME]);

  console.log(`\n| Question | What it is | Without the index (ms) | With it (ms) | Events found |`);
  console.log(`|---|---|---:|---:|---:|`);
  QUESTIONS.forEach(([q, what], i) => {
    const same = exact[i].total === indexed[i].total;
    if (!same) exit = 1;
    console.log(`| \`${q}\` | ${what} | ${exact[i].ms.join(" · ")} | ${indexed[i].ms.join(" · ")} | ${exact[i].total}${same ? "" : ` ≠ ${indexed[i].total}  ← MISMATCH`} |`);
  });
  const us = (s: number) => Math.round((s / INSERT_SAMPLE) * 1e6);
  console.log(`\nInsert, ${INSERT_SAMPLE.toLocaleString()} rows (database time only): ${withoutS.toFixed(1)} s without the index (${us(withoutS)} µs a row), ${withS.toFixed(1)} s with it (${us(withS)} µs a row) — ${Math.round((withS / withoutS - 1) * 100)}% more.`);
  console.log(`Index: built in ${buildS.toFixed(0)} s over ${N.toLocaleString()} events; ${sz.idx} against a ${sz.tbl} table (${sz.pct}%).`);
  console.log(exit === 0 ? `\nSOUND: every question found the same number of events with and without the index.` : `\nUNSOUND: a question found a different number of events with the index.`);
} catch (e: any) {
  console.error(`benchmark failed: ${e?.message ?? e}`); exit = 1;
} finally {
  kwi._setKeywordIndexUsableForTest(false);
  await pool.query(`DELETE FROM security_logs WHERE tenant_id = $1`, [TENANT]).catch(() => null);
  await pool.query(`DELETE FROM tenants WHERE id = $1`, [TENANT]).catch(() => null);
  await pool.query(`DROP INDEX IF EXISTS ${kwi.KEYWORD_INDEX_NAME}`).catch(() => null);   // this run's own
  await pool.end().catch(() => null);
}
process.exit(exit);
