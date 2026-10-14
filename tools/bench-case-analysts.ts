/**
 * Concurrent-analyst load test for case management — the REAL routes, on a
 * REAL Postgres, driven the way the Cases and Case Detail pages drive them.
 *
 * WHAT IT MEASURES. N simulated analysts, each a distinct DB user, work the
 * case queue at the same time: load the queue + summary tiles (what cases.tsx
 * fires on mount and every 30 s), take the next case, open it, comment, change
 * status/priority, search, assign, page, resolve. Per-endpoint p50/p95/p99/max,
 * throughput, error counts, Node event-loop lag and DB pool waiters are
 * recorded for each scenario:
 *
 *   burst      every analyst presses "Take next" in the same instant — the
 *              FOR UPDATE SKIP LOCKED path must hand out N DISTINCT cases
 *   shift      humanlike: a think-time between actions (--think-ms, default 300)
 *   saturation no think-time — the ceiling of this box
 *   pile-on    every analyst opens the SAME hot case at once (an incident);
 *              GET /api/cases/:id rescores and reconciles SLA on every read,
 *              so this serialises on one row
 *   idle       every analyst just has the page open: the 30 s poll pair
 *
 * WHAT IT CHECKS. After the run: zero 5xx; burst handed out distinct cases,
 * each now assigned to the analyst who took it; cases.activity_count and
 * evidence_count equal the real row counts (the counters are bumped with
 * `SET n = n + 1`, which must survive concurrent writers); the seeded tenant
 * is purged with no residue.
 *
 * Run:
 *   DATABASE_URL=… SESSION_SECRET=… FIELD_ENCRYPTION_KEY=… EXSIEM_OFFLINE=true \
 *     npx tsx tools/bench-case-analysts.ts [--profiles 10,25,50] [--cases 2000] \
 *       [--seconds 20] [--think-ms 300] [--report path.md] [--json path.json]
 *
 * #StumpIndustriesLLC;)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import pg from "pg";
import { purgeTenant, tenantResidue } from "../tests/_tenant-cleanup";

// ── args ─────────────────────────────────────────────────────────────────────
const argv = process.argv.slice(2);
const arg = (name: string, dflt: string): string => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : dflt;
};
const PROFILES = arg("profiles", "10,25,50").split(",").map((s) => parseInt(s, 10)).filter((n) => n > 0);
const CASES = parseInt(arg("cases", "2000"), 10);
const SECONDS = parseFloat(arg("seconds", "20"));
const THINK_MS = parseInt(arg("think-ms", "300"), 10);
// Analysts do not all open the console in the same millisecond. Without a
// staggered start, every profile's first page load is a 3N-request herd that
// owns the p95 of a 60 s run; the "idle" scenario keeps the synchronized
// worst case on purpose.
const STAGGER_MS = parseInt(arg("stagger-ms", "2000"), 10);
const REPORT = arg("report", "");
const JSON_OUT = arg("json", "");
const DIAG = argv.includes("--diag");
// --quota default → the seeded tenant inherits TENANT_DEFAULT_QUOTA (10000/min unless the env overrides it;
//                   on a single-organisation install the tenant quota is skipped entirely, see server/tenantQuotas.ts);
// --quota 0       → the documented "trusted internal" setting (tenants.api_quota_per_minute = 0, unlimited);
// --quota N       → an explicit per-tenant limit, as a superadmin would set it.
const QUOTA = arg("quota", "default");
const SCENARIOS = new Set(arg("scenarios", "burst,shift,saturation,pileon,idle").split(","));
// What the real pages poll while an analyst just sits there: cases.tsx refetches the queue AND the summary
// every 30 s (4/min); case-detail.tsx refetches the case every 30 s and its SOAR runs every 15 s (6/min).
const IDLE_REQ_PER_MIN = { queuePage: 4, casePage: 6 };

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set — this bench drives real routes on a real database."); process.exit(1); }
const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 8 });

// ── identity: one tenant, many analysts, the stub session keyed by a header ──
const S = randomUUID().slice(0, 8);
const TENANT = randomUUID();
const WORDS = ["beaconing", "mimikatz", "phishing", "lateral", "exfil", "ransomware", "powershell", "vpn", "credential", "cobalt"];
const HOSTS = ["fin-ws-014", "hr-lt-203", "dc01", "web-prod-3", "vpn-gw", "sql-02", "ceo-mbp", "build-07"];
const rnd = (n: number) => Math.floor(Math.random() * n);
const pick = <T,>(a: T[]): T => a[rnd(a.length)];

// ── metrics ──────────────────────────────────────────────────────────────────
type Sample = { ms: number; status: number };
class Recorder {
  samples = new Map<string, Sample[]>();
  transport = 0;
  /** first non-2xx body seen per endpoint, and a status histogram — a 4xx wall is only a finding once it is NAMED */
  firstError = new Map<string, string>();
  statuses = new Map<number, number>();
  add(label: string, ms: number, status: number, body?: string) {
    let a = this.samples.get(label);
    if (!a) { a = []; this.samples.set(label, a); }
    a.push({ ms, status });
    this.statuses.set(status, (this.statuses.get(status) ?? 0) + 1);
    if ((status < 200 || status >= 300) && body !== undefined && !this.firstError.has(label)) this.firstError.set(label, `${status} ${body.replace(/\s+/g, " ").slice(0, 160)}`);
  }
  errorNotes(): string[] {
    const out: string[] = [];
    const hist = [...this.statuses.entries()].filter(([s]) => s < 200 || s >= 300).sort((a, b) => b[1] - a[1]);
    if (hist.length) out.push(`non-2xx by status: ${hist.map(([s, n]) => `${s}×${n}`).join(", ")}`);
    for (const [label, e] of this.firstError) out.push(`first error on ${label}: ${e}`);
    return out;
  }
  /** nearest-rank percentile: ceil(p*n)-1, the same rule the API perf dashboard is gated on */
  static pct(sorted: number[], p: number): number {
    if (sorted.length === 0) return 0;
    const i = Math.min(sorted.length - 1, Math.max(0, Math.ceil(p * sorted.length) - 1));
    return sorted[i];
  }
  summary() {
    const rows: Array<{ label: string; n: number; p50: number; p95: number; p99: number; max: number; ok: number; e4: number; e5: number }> = [];
    for (const [label, s] of this.samples) {
      const ms = s.map((x) => x.ms).sort((a, b) => a - b);
      rows.push({
        label, n: s.length,
        p50: Recorder.pct(ms, 0.5), p95: Recorder.pct(ms, 0.95), p99: Recorder.pct(ms, 0.99), max: ms[ms.length - 1],
        ok: s.filter((x) => x.status >= 200 && x.status < 300).length,
        e4: s.filter((x) => x.status >= 400 && x.status < 500).length,
        e5: s.filter((x) => x.status >= 500).length,
      });
    }
    rows.sort((a, b) => b.n - a.n);
    return rows;
  }
  total(): number { let n = 0; for (const s of this.samples.values()) n += s.length; return n; }
}

/** Event-loop lag: a 25 ms timer's drift. Sustained drift means Node itself is the bottleneck. */
class LagSampler {
  lags: number[] = []; timer: NodeJS.Timeout | null = null; last = 0;
  start() { this.last = performance.now(); this.timer = setInterval(() => { const now = performance.now(); this.lags.push(Math.max(0, now - this.last - 25)); this.last = now; }, 25); }
  stop() { if (this.timer) clearInterval(this.timer); const s = [...this.lags].sort((a, b) => a - b); return { p50: Recorder.pct(s, 0.5), p95: Recorder.pct(s, 0.95), max: s[s.length - 1] ?? 0 }; }
}

/**
 * --diag: what the server's Postgres sessions are WAITING on, sampled every
 * 100 ms from pg_stat_activity — lock waits and who is blocking whom. This is
 * the difference between "writes are slow under load" and knowing why.
 */
class PgActivitySampler {
  waits = new Map<string, number>(); blockers = new Map<string, number>(); samples = 0; timer: NodeJS.Timeout | null = null; busy = false;
  constructor(private p: pg.Pool, private enabled: boolean) {}
  start() {
    if (!this.enabled) return;
    this.timer = setInterval(() => { void this.sample(); }, 100);
  }
  private async sample() {
    if (this.busy) return; this.busy = true;
      try {
        const r = await this.p.query(`
          SELECT a.state, coalesce(a.wait_event_type,'CPU/none') AS wt, coalesce(a.wait_event,'-') AS we,
                 left(regexp_replace(a.query, '\\s+', ' ', 'g'), 70) AS q,
                 (SELECT left(regexp_replace(b.query, '\\s+', ' ', 'g'), 70) FROM pg_stat_activity b WHERE b.pid = ANY(pg_blocking_pids(a.pid)) LIMIT 1) AS blocker
            FROM pg_stat_activity a
           WHERE a.datname = current_database() AND a.pid <> pg_backend_pid() AND a.state <> 'idle' AND a.query NOT ILIKE '%pg_stat_activity%'`);
        this.samples++;
        for (const row of r.rows) {
          const k = `${row.state} | ${row.wt}:${row.we} | ${row.q}`;
          this.waits.set(k, (this.waits.get(k) ?? 0) + 1);
          if (row.blocker) { const bk = `${row.q}  ⟵ blocked by ⟵  ${row.blocker}`; this.blockers.set(bk, (this.blockers.get(bk) ?? 0) + 1); }
        }
      } catch { /* sampling is best-effort */ } finally { this.busy = false; }
  }
  stop(): string[] {
    if (this.timer) clearInterval(this.timer);
    if (!this.enabled) return [];
    const top = (m: Map<string, number>, n: number) => [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);
    const out = [`pg_stat_activity: ${this.samples} samples; busiest (count | state | wait | query):`];
    for (const [k, v] of top(this.waits, 8)) out.push(`    ${String(v).padStart(4)}  ${k}`);
    if (this.blockers.size) { out.push(`  lock blocking (count | blocked ⟵ blocker):`); for (const [k, v] of top(this.blockers, 6)) out.push(`    ${String(v).padStart(4)}  ${k}`); }
    return out;
  }
}

/** The server's own pg pool: how many queries were WAITING for a connection. */
class PoolSampler {
  maxWaiting = 0; maxTotal = 0; timer: NodeJS.Timeout | null = null;
  constructor(private p: any) {}
  start() { this.timer = setInterval(() => { this.maxWaiting = Math.max(this.maxWaiting, this.p?.waitingCount ?? 0); this.maxTotal = Math.max(this.maxTotal, this.p?.totalCount ?? 0); }, 20); }
  stop() { if (this.timer) clearInterval(this.timer); return { maxWaiting: this.maxWaiting, maxTotal: this.maxTotal, poolMax: this.p?.options?.max ?? null }; }
}

// ── the analyst's HTTP hand ──────────────────────────────────────────────────
let BASE = "";
async function call(rec: Recorder, analyst: string, label: string, method: string, path: string, body?: unknown): Promise<{ status: number; json: any; headers: Headers }> {
  const t0 = performance.now();
  try {
    const res = await fetch(BASE + path, {
      method,
      headers: { "content-type": "application/json", "x-analyst": analyst },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    rec.add(label, performance.now() - t0, res.status, text);
    let json: any = null; try { json = text ? JSON.parse(text) : null; } catch { json = text; }
    return { status: res.status, json, headers: res.headers };
  } catch {
    rec.transport++;
    rec.add(label, performance.now() - t0, 0);
    return { status: 0, json: null, headers: new Headers() };
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ── one analyst's shift ──────────────────────────────────────────────────────
interface AnalystState { id: string; queue: any[]; mine: string[] }

async function pageLoad(rec: Recorder, a: AnalystState) {
  // What cases.tsx fires on mount (and every 30 s): queue page + summary tiles + assignee list, in parallel.
  const [q] = await Promise.all([
    call(rec, a.id, "GET /api/cases (queue p1)", "GET", "/api/cases?active=true&limit=25&offset=0"),
    call(rec, a.id, "GET /api/cases/stats/summary", "GET", "/api/cases/stats/summary"),
    call(rec, a.id, "GET /api/users/assignable", "GET", "/api/users/assignable"),
  ]);
  if (Array.isArray(q.json)) a.queue = q.json;
}

async function oneAction(rec: Recorder, a: AnalystState, everyone: string[]) {
  const r = Math.random();
  const fromQueue = () => (a.queue.length ? pick(a.queue).id as string : null);
  const fromMine = () => (a.mine.length ? pick(a.mine) : fromQueue());
  if (r < 0.28) {
    const id = fromQueue(); if (!id) return pageLoad(rec, a);
    await call(rec, a.id, "GET /api/cases/:id (open)", "GET", `/api/cases/${id}`);
  } else if (r < 0.43) {
    const id = fromMine(); if (!id) return pageLoad(rec, a);
    await call(rec, a.id, "POST /api/cases/:id/activities (comment)", "POST", `/api/cases/${id}/activities`,
      { content: `Checked ${pick(HOSTS)}: ${pick(WORDS)} confirmed, pivoting to proxy logs (${S})`, activityType: "comment" });
  } else if (r < 0.53) {
    const res = await call(rec, a.id, "POST /api/cases/take-next", "POST", "/api/cases/take-next");
    if (res.json?.taken?.id) a.mine.push(res.json.taken.id);
  } else if (r < 0.63) {
    const id = fromMine(); if (!id) return pageLoad(rec, a);
    const body = Math.random() < 0.5 ? { status: "in_progress" } : { priority: pick(["critical", "high", "medium"]) };
    await call(rec, a.id, "PATCH /api/cases/:id (status/priority)", "PATCH", `/api/cases/${id}`, body);
  } else if (r < 0.71) {
    await call(rec, a.id, "GET /api/cases?q= (search)", "GET", `/api/cases?q=${encodeURIComponent(pick(WORDS))}&limit=25&offset=0`);
  } else if (r < 0.78) {
    const id = fromQueue(); if (!id) return pageLoad(rec, a);
    const res = await call(rec, a.id, "POST /api/cases/:id/assign", "POST", `/api/cases/${id}/assign`, { assignedTo: a.id });
    if (res.status === 200) a.mine.push(id);
  } else if (r < 0.83) {
    await call(rec, a.id, "GET /api/cases (queue p2)", "GET", "/api/cases?active=true&limit=25&offset=25");
  } else if (r < 0.87) {
    const id = fromMine(); if (!id) return pageLoad(rec, a);
    await call(rec, a.id, "POST /api/cases/:id/evidence", "POST", `/api/cases/${id}/evidence`,
      { evidenceType: "note", title: `IOC from ${pick(HOSTS)}`, description: `${pick(WORDS)} indicator`, content: `sha256:${randomUUID().replace(/-/g, "")}` });
  } else if (r < 0.91) {
    const id = a.mine.length ? a.mine.splice(rnd(a.mine.length), 1)[0] : null; if (!id) return pageLoad(rec, a);
    await call(rec, a.id, "PATCH /api/cases/:id (resolve)", "PATCH", `/api/cases/${id}`,
      { status: "resolved", disposition: pick(["true_positive", "false_positive", "benign"]), resolutionNotes: "Contained; host reimaged." });
  } else {
    await pageLoad(rec, a); // the 30 s background refetch
  }
  void everyone;
}

async function runShift(rec: Recorder, analysts: string[], seconds: number, thinkMs: number) {
  const deadline = performance.now() + seconds * 1000;
  await Promise.all(analysts.map(async (id) => {
    const a: AnalystState = { id, queue: [], mine: [] };
    if (STAGGER_MS > 0) await sleep(Math.random() * STAGGER_MS);
    await pageLoad(rec, a);
    while (performance.now() < deadline) {
      await oneAction(rec, a, analysts);
      if (thinkMs > 0) await sleep(thinkMs * (0.5 + Math.random()));
    }
  }));
}

// ── seeding ──────────────────────────────────────────────────────────────────
async function seed(analystCount: number, caseCount: number) {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [TENANT, `bench-cases-${S}`, `bench-${S}@example.test`]);
  const analysts: string[] = [];
  const uvals: string[] = []; const uparams: any[] = [];
  for (let i = 0; i < analystCount; i++) {
    const id = randomUUID(); analysts.push(id);
    const b = uparams.length;
    uvals.push(`($${b + 1},$${b + 2},$${b + 3},$${b + 4},$${b + 5},'analyst')`);
    uparams.push(id, `analyst${i}-${S}@example.test`, `Analyst`, `${i}`, TENANT);
  }
  await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ${uvals.join(",")}`, uparams);

  // A few offenses so ~30% of cases exercise the LEFT JOIN in the triage score source.
  const offenses: string[] = [];
  for (let i = 0; i < 12; i++) {
    const id = randomUUID(); offenses.push(id);
    await pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, ioc_count, log_count)
       VALUES ($1,$2,$3,'seeded for the case bench',$4,'open','malware','bench',$5,$6,$7)`,
      [id, TENANT, `${pick(WORDS)} on ${pick(HOSTS)}`, pick(["critical", "high", "medium"]), 40 + rnd(60), rnd(20), rnd(5000)]);
  }

  const caseIds: string[] = [];
  const BATCH = 250;
  for (let start = 0; start < caseCount; start += BATCH) {
    const vals: string[] = []; const params: any[] = [];
    for (let i = start; i < Math.min(caseCount, start + BATCH); i++) {
      const id = randomUUID(); caseIds.push(id);
      const roll = Math.random();
      const status = roll < 0.6 ? "open" : roll < 0.8 ? "in_progress" : roll < 0.9 ? "resolved" : "closed";
      const assigned = status === "in_progress" ? pick(analysts) : null;
      const ageH = rnd(240);
      const slaH = Math.random() < 0.15 ? -rnd(48) : rnd(72) + 1; // 15% already breached
      const b = params.length;
      vals.push(`($${b + 1},$${b + 2},$${b + 3},$${b + 4},$${b + 5},$${b + 6},$${b + 7},$${b + 8},$${b + 9},$${b + 10}::jsonb,$${b + 11},NOW() - ($${b + 12} || ' hours')::interval, NOW() + ($${b + 13} || ' hours')::interval, $${b + 14})`);
      params.push(id, TENANT, `${pick(WORDS)} on ${pick(HOSTS)} (${i})`, `Investigating ${pick(WORDS)} activity from ${pick(HOSTS)}.`,
        status, pick(["critical", "high", "medium", "low"]), pick(["critical", "high", "medium", "low"]), pick(["malware", "phishing", "authentication", "exfil"]),
        assigned, JSON.stringify([pick(WORDS), pick(["vip", "ransomware", "routine"])]), rnd(100), String(ageH), String(slaH),
        Math.random() < 0.3 ? pick(offenses) : null);
    }
    await pool.query(
      `INSERT INTO cases (id, tenant_id, title, description, status, priority, severity, category, assigned_to, tags, triage_score, created_at, sla_deadline, offense_id)
       VALUES ${vals.join(",")}`, params);
  }

  // Timeline + evidence so a case open reads something real, and the counters start TRUE.
  const arows: any[][] = []; const erows: any[][] = [];
  for (const id of caseIds) {
    const na = rnd(7), ne = rnd(4);
    for (let k = 0; k < na; k++) arows.push([randomUUID(), id, TENANT, `${pick(WORDS)} seen on ${pick(HOSTS)}; escalated to IR`, pick(analysts), String(rnd(6000))]);
    for (let k = 0; k < ne; k++) erows.push([randomUUID(), id, TENANT, `memory capture ${k}`, `${pick(WORDS)} strings present`]);
  }
  // Placeholders are numbered PER CHUNK — each query only carries its own slice of parameters.
  const chunked = async (rows: any[][], sqlHead: string, rowSql: (base: number) => string) => {
    for (let i = 0; i < rows.length; i += 500) {
      const vals: string[] = []; const params: any[] = [];
      for (const r of rows.slice(i, i + 500)) { vals.push(rowSql(params.length)); params.push(...r); }
      await pool.query(`${sqlHead} VALUES ${vals.join(",")}`, params);
    }
  };
  await chunked(arows, `INSERT INTO case_activities (id, case_id, tenant_id, activity_type, content, performed_by, created_at)`,
    (b) => `($${b + 1},$${b + 2},$${b + 3},'comment',$${b + 4},$${b + 5}, NOW() - ($${b + 6} || ' minutes')::interval)`);
  await chunked(erows, `INSERT INTO case_evidence (id, case_id, tenant_id, evidence_type, title, description)`,
    (b) => `($${b + 1},$${b + 2},$${b + 3},'note',$${b + 4},$${b + 5})`);
  await pool.query(`UPDATE cases c SET activity_count = (SELECT count(*) FROM case_activities a WHERE a.case_id = c.id),
                                       evidence_count = (SELECT count(*) FROM case_evidence e WHERE e.case_id = c.id)
                     WHERE c.tenant_id = $1`, [TENANT]);
  return { analysts, caseIds, offenses };
}

// ── correctness after the fact ───────────────────────────────────────────────
async function counterIntegrity() {
  const r = await pool.query(
    `SELECT count(*)::int AS bad FROM cases c WHERE c.tenant_id = $1 AND (
       c.activity_count <> (SELECT count(*) FROM case_activities a WHERE a.case_id = c.id)
    OR c.evidence_count <> (SELECT count(*) FROM case_evidence e WHERE e.case_id = c.id))`, [TENANT]);
  return r.rows[0].bad as number;
}

function fmt(n: number) { return n.toFixed(1).padStart(8); }
function table(rows: ReturnType<Recorder["summary"]>): string {
  const head = `  ${"endpoint".padEnd(44)} ${"n".padStart(6)} ${"p50".padStart(8)} ${"p95".padStart(8)} ${"p99".padStart(8)} ${"max".padStart(8)}  ${"2xx".padStart(5)} ${"4xx".padStart(4)} ${"5xx".padStart(4)}`;
  const lines = rows.map((r) => `  ${r.label.padEnd(44)} ${String(r.n).padStart(6)} ${fmt(r.p50)} ${fmt(r.p95)} ${fmt(r.p99)} ${fmt(r.max)}  ${String(r.ok).padStart(5)} ${String(r.e4).padStart(4)} ${String(r.e5).padStart(4)}`);
  return [head, ...lines].join("\n");
}

interface ScenarioResult { name: string; analysts: number; seconds: number; requests: number; rps: number; rows: ReturnType<Recorder["summary"]>; lag: { p50: number; p95: number; max: number }; pool: { maxWaiting: number; maxTotal: number; poolMax: number | null }; transport: number; notes: string[] }
const results: ScenarioResult[] = [];
const findings: string[] = [];

async function scenario(name: string, analystIds: string[], serverPool: any, body: (rec: Recorder) => Promise<string[]>): Promise<ScenarioResult> {
  const rec = new Recorder(); const lag = new LagSampler(); const ps = new PoolSampler(serverPool); const pga = new PgActivitySampler(pool, DIAG);
  lag.start(); ps.start(); pga.start();
  const t0 = performance.now();
  const notes = await body(rec);
  const secs = (performance.now() - t0) / 1000;
  notes.push(...rec.errorNotes(), ...pga.stop());
  const res: ScenarioResult = { name, analysts: analystIds.length, seconds: secs, requests: rec.total(), rps: rec.total() / secs, rows: rec.summary(), lag: lag.stop(), pool: ps.stop(), transport: rec.transport, notes };
  results.push(res);
  const e5 = res.rows.reduce((n, r) => n + r.e5, 0);
  console.log(`\n=== ${name} — ${analystIds.length} analysts, ${secs.toFixed(1)}s, ${res.requests} requests (${res.rps.toFixed(1)} req/s), ${e5} × 5xx, ${res.transport} transport errors ===`);
  console.log(table(res.rows));
  console.log(`  event-loop lag p50/p95/max ${res.lag.p50.toFixed(1)}/${res.lag.p95.toFixed(1)}/${res.lag.max.toFixed(1)} ms · server pool max in use ${res.pool.maxTotal}/${res.pool.poolMax ?? "?"}, max queries waiting for a connection ${res.pool.maxWaiting}`);
  for (const n of notes) console.log(`  ${n}`);
  if (e5 > 0) findings.push(`${name} (${analystIds.length} analysts): ${e5} server errors (5xx)`);
  if (res.transport > 0) findings.push(`${name} (${analystIds.length} analysts): ${res.transport} transport-level failures (connection reset/refused)`);
  return res;
}

async function main() {
  console.log(`\nbench-case-analysts — profiles ${PROFILES.join("/")} analysts, ${CASES} seeded cases, ${SECONDS}s per timed scenario, think ${THINK_MS} ms\n`);

  // ── boot the real app in-process, session keyed by the x-analyst header ──
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    const who = req.headers["x-analyst"];
    req.session = { ...(who ? { nativeUserId: String(who), loginAt: Date.now() } : {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { ensureCaseTables, registerCaseRoutes } = await import("../server/caseRoutes");
  // Resolving a case credits the analyst through soc_analyst_metrics, a table
  // registerSOCGamificationRoutes creates at server boot and registerRoutes does
  // not. Without it every resolve in the 2026-10-13 run logged a failed credit
  // (off the request path, so the latencies were real — the side effect was not).
  const { ensureTables: ensureSocGamificationTables } = await import("../server/socGamificationRoutes");
  const { pool: serverPool } = await import("../server/db");
  await ensureCaseTables();
  await ensureSocGamificationTables();
  await registerRoutes(app as any);
  registerCaseRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  BASE = `http://127.0.0.1:${(server.address() as any).port}`;

  const maxAnalysts = Math.max(...PROFILES);
  const cleanup = async () => {
    try { await purgeTenant(pool, TENANT); const res = await tenantResidue(pool, TENANT); console.log(`\ncleanup: tenant purged, residue ${res.total} rows`); if (res.total > 0) findings.push(`cleanup left ${res.total} rows`); } catch (e: any) { console.log(`cleanup failed: ${e?.message}`); }
  };
  process.on("SIGINT", () => { void cleanup().finally(() => process.exit(130)); });

  try {
    const t0 = performance.now();
    const seeded = await seed(maxAnalysts, CASES);
    if (QUOTA !== "default") await pool.query(`UPDATE tenants SET api_quota_per_minute = $1 WHERE id = $2`, [parseInt(QUOTA, 10), TENANT]);
    const quotaLabel = QUOTA === "default" ? `default (TENANT_DEFAULT_QUOTA=${process.env.TENANT_DEFAULT_QUOTA ?? "10000"}/min, shared by the whole tenant)` : QUOTA === "0" ? "0 = unlimited (trusted internal tenant)" : `${QUOTA}/min for this tenant`;
    console.log(`seeded ${maxAnalysts} analysts, ${CASES} cases (30% offense-linked), timeline + evidence rows in ${((performance.now() - t0) / 1000).toFixed(1)}s · tenant API quota: ${quotaLabel}`);
    const { analysts, caseIds } = seeded;

    // warm the JIT / caches with one quiet analyst so the first profile is not paying boot costs
    { const rec = new Recorder(); const a: AnalystState = { id: analysts[0], queue: [], mine: [] }; for (let i = 0; i < 15; i++) await oneAction(rec, a, analysts); }

    for (const N of PROFILES) {
      const ids = analysts.slice(0, N);
      console.log(`\n${"─".repeat(100)}\n  PROFILE: ${N} analysts working the queue at the same time\n${"─".repeat(100)}`);

      // 1. burst: everyone presses Take next in the same instant. Earlier profiles
      // drain the unassigned stock, so top it back up first — an empty queue answers
      // every press with "nothing waiting", which proves nothing about SKIP LOCKED.
      if (SCENARIOS.has("burst")) await scenario("burst: simultaneous Take next", ids, serverPool, async (rec) => {
        await pool.query(
          `UPDATE cases SET assigned_to = NULL, status = 'open', updated_at = NOW()
            WHERE id IN (SELECT id FROM cases WHERE tenant_id = $1 AND (assigned_to IS NOT NULL OR status IN ('resolved','closed')) LIMIT $2)`,
          [TENANT, N * 3]);
        const res = await Promise.all(ids.map((id) => call(rec, id, "POST /api/cases/take-next", "POST", "/api/cases/take-next")));
        const taken = res.map((r) => r.json?.taken?.id).filter(Boolean) as string[];
        const distinct = new Set(taken).size;
        const owners = await pool.query(`SELECT id, assigned_to FROM cases WHERE id = ANY($1::varchar[])`, [taken]);
        const ownedRight = res.filter((r, i) => r.json?.taken?.id && owners.rows.find((o) => o.id === r.json.taken.id)?.assigned_to === ids[i]).length;
        const notes = [`${taken.length}/${N} got a case; ${distinct} distinct case ids; ${ownedRight} now assigned in the DB to the analyst who took them`];
        if (taken.length < N) findings.push(`burst (${N}): only ${taken.length} of ${N} presses got a case (${res.filter((r) => r.status !== 200).length} non-200) — stock was replenished, so this is not an empty queue`);
        if (distinct !== taken.length) findings.push(`burst (${N}): ${taken.length - distinct} DUPLICATE hand-outs — two analysts were given the same case`);
        if (ownedRight !== taken.length) findings.push(`burst (${N}): ${taken.length - ownedRight} hand-outs not reflected in assigned_to`);
        return notes;
      });

      // 2. humanlike shift — and the quota arithmetic that the measured pace implies
      if (SCENARIOS.has("shift")) await scenario(`shift (think ${THINK_MS} ms)`, ids, serverPool, async (rec) => {
        await runShift(rec, ids, SECONDS, THINK_MS);
        const okReqs = [...rec.samples.values()].flat().filter((s) => s.status >= 200 && s.status < 300).length;
        const perAnalystPerMin = (okReqs / SECONDS) * 60 / N;
        const quota = QUOTA === "default" ? parseInt(process.env.TENANT_DEFAULT_QUOTA ?? "10000", 10) : parseInt(QUOTA, 10);
        const notes = [`measured pace: ${perAnalystPerMin.toFixed(0)} admitted requests/min per analyst at this think time`];
        if (quota > 0) notes.push(`→ a ${quota}/min tenant quota is exhausted by ~${Math.max(1, Math.floor(quota / perAnalystPerMin))} analysts working at this pace (or by ${Math.floor(quota / IDLE_REQ_PER_MIN.casePage)} analysts merely sitting on a case page, ${Math.floor(quota / IDLE_REQ_PER_MIN.queuePage)} on the queue page)`);
        return notes;
      });

      // 3. saturation
      if (SCENARIOS.has("saturation")) await scenario("saturation (no think time)", ids, serverPool, async (rec) => { await runShift(rec, ids, SECONDS, 0); return []; });

      // 4. pile-on: the same hot case, opened by everyone at once, 5 rounds
      const hot = pick(caseIds);
      if (SCENARIOS.has("pileon")) await scenario("pile-on: everyone opens the SAME case", ids, serverPool, async (rec) => {
        for (let round = 0; round < 5; round++) await Promise.all(ids.map((id) => call(rec, id, "GET /api/cases/:id (same hot case)", "GET", `/api/cases/${hot}`)));
        return [];
      });

      // 5. idle: the page is open, nobody is clicking — the 30 s poll pair, 3 rounds
      if (SCENARIOS.has("idle")) await scenario("idle: page open, 30 s poll only", ids, serverPool, async (rec) => {
        for (let round = 0; round < 3; round++) {
          await Promise.all(ids.flatMap((id) => [
            call(rec, id, "GET /api/cases (queue p1)", "GET", "/api/cases?active=true&limit=25&offset=0"),
            call(rec, id, "GET /api/cases/stats/summary", "GET", "/api/cases/stats/summary"),
          ]));
        }
        return [`at ${N} analysts idle on the queue page this is ${(N * IDLE_REQ_PER_MIN.queuePage / 60).toFixed(2)} req/s (${N * IDLE_REQ_PER_MIN.queuePage}/min) of background load, forever; on a case page ${N * IDLE_REQ_PER_MIN.casePage}/min`];
      });

      const bad = await counterIntegrity();
      console.log(`\n  counter integrity after profile ${N}: ${bad === 0 ? "activity_count / evidence_count match the real rows on every case" : `${bad} cases with a counter that disagrees with its rows`}`);
      if (bad > 0) findings.push(`profile ${N}: ${bad} cases whose activity_count/evidence_count no longer match their rows`);
    }
  } finally {
    await cleanup();
    server.close();
    await pool.end();
  }

  // ── report ────────────────────────────────────────────────────────────────
  const hotVsSpread = (N: number) => {
    const pile = results.find((r) => r.name.startsWith("pile-on") && r.analysts === N)?.rows.find((r) => r.label.includes("same hot case"));
    const spread = results.find((r) => r.name.startsWith("saturation") && r.analysts === N)?.rows.find((r) => r.label === "GET /api/cases/:id (open)");
    return pile && spread ? `at ${N} analysts, opening the SAME case: p50 ${pile.p50.toFixed(0)} ms / p95 ${pile.p95.toFixed(0)} ms vs different cases under saturation: p50 ${spread.p50.toFixed(0)} ms / p95 ${spread.p95.toFixed(0)} ms` : null;
  };
  console.log(`\n${"═".repeat(100)}\n  SUMMARY\n${"═".repeat(100)}`);
  for (const r of results) {
    const worst = [...r.rows].sort((a, b) => b.p95 - a.p95)[0];
    console.log(`  ${r.analysts.toString().padStart(3)} analysts · ${r.name.padEnd(40)} ${r.rps.toFixed(0).padStart(5)} req/s · slowest p95 ${worst ? `${worst.label} ${worst.p95.toFixed(0)} ms` : "-"} · lag max ${r.lag.max.toFixed(0)} ms · pool waiting max ${r.pool.maxWaiting}`);
  }
  for (const N of PROFILES) { const s = hotVsSpread(N); if (s) console.log(`  ${s}`); }
  console.log(findings.length ? `\n  FINDINGS:\n${findings.map((f) => `   ✗ ${f}`).join("\n")}` : `\n  no errors, no duplicate hand-outs, counters intact, tenant purged`);

  const md = [
    `# Case management under concurrent analysts`, ``,
    `Real routes (\`registerRoutes\` + \`registerCaseRoutes\`) in-process on Node ${process.version}, real PostgreSQL via \`DATABASE_URL\`, ${CASES} seeded cases (30% offense-linked, 0–6 timeline rows and 0–3 evidence rows each), ${SECONDS}s per timed scenario, think time ${THINK_MS} ms, tenant API quota: ${QUOTA === "default" ? `default (${process.env.TENANT_DEFAULT_QUOTA ?? "10000"}/min)` : QUOTA === "0" ? "unlimited" : `${QUOTA}/min`}. Latencies are end-to-end HTTP on loopback, nearest-rank percentiles, ms.`, ``,
    ...results.flatMap((r) => [
      `## ${r.analysts} analysts — ${r.name}`, ``,
      `${r.requests} requests in ${r.seconds.toFixed(1)}s (${r.rps.toFixed(1)} req/s) · event-loop lag p95/max ${r.lag.p95.toFixed(1)}/${r.lag.max.toFixed(1)} ms · server pool max in use ${r.pool.maxTotal}/${r.pool.poolMax ?? "?"}, max waiting ${r.pool.maxWaiting} · ${r.transport} transport errors`, ``,
      `| endpoint | n | p50 | p95 | p99 | max | 2xx | 4xx | 5xx |`, `|---|---:|---:|---:|---:|---:|---:|---:|---:|`,
      ...r.rows.map((x) => `| ${x.label} | ${x.n} | ${x.p50.toFixed(1)} | ${x.p95.toFixed(1)} | ${x.p99.toFixed(1)} | ${x.max.toFixed(1)} | ${x.ok} | ${x.e4} | ${x.e5} |`),
      ...(r.notes.length ? ["", ...r.notes.map((n) => `- ${n}`)] : []), ``,
    ]),
    `## Hot case vs spread`, ``, ...PROFILES.map((N) => `- ${hotVsSpread(N) ?? "n/a"}`), ``,
    `## Findings`, ``, ...(findings.length ? findings.map((f) => `- ${f}`) : ["- no server errors, no duplicate hand-outs, counters intact, tenant purged"]), ``,
  ].join("\n");
  if (REPORT) { writeFileSync(REPORT, md); console.log(`\nreport written to ${REPORT}`); }
  if (JSON_OUT) { writeFileSync(JSON_OUT, JSON.stringify({ node: process.version, cases: CASES, seconds: SECONDS, thinkMs: THINK_MS, results, findings }, null, 2)); }
  process.exit(findings.length ? 1 : 0);
}

main().catch(async (e) => { console.error(e); try { await purgeTenant(pool, TENANT); } catch { /* best effort */ } process.exit(1); });
