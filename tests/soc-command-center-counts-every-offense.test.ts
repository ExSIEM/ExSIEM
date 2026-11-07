/**
 * The SOC Command Center's charts count every offense in a stated window, and
 * the page has one definition of "active".
 *
 * WHAT WAS WRONG. soc-command-center.tsx fetched `/api/offenses?limit=50` —
 * the 50 most recently UPDATED offenses, whatever their age or status — and
 * built the "Last 7 Days" severity timeline, the category breakdown, the
 * attack-source table, mean time to detect and the analyst-workload strip
 * ("N total open") from those rows in the browser. Past fifty offenses every
 * one of those views was a sample of what had been touched lately. The
 * timeline's empty state could never show (the builder always returned seven
 * buckets). "Open Offenses" was `byStatus.open` (status open only) while its
 * own subtitle "N critical" counted open + investigating.
 *
 * WHAT THIS PINS. Section 1 drives the REAL route over HTTP against a real
 * database with 64 offenses — past the old 50-row fetch — and checks the
 * timeline counts all 64, the category and source tables sum to 64, the
 * workload strip is the active queue only (open + investigating, by assignee),
 * MTTD has a sample, and the window and the definition of active are stated in
 * the response. Section 2 checks the bounds (days clamps to 1–30; an offense
 * older than the window is not in the timeline) and the tenant boundary.
 * Section 3 pins the page: the aggregates come from this route, the old fetch
 * and the browser-side builders are gone, the tile says "open or
 * investigating" and reads the counts route's `open`, and every card names
 * its window.
 *
 * Run: DATABASE_URL=… npx tsx tests/soc-command-center-counts-every-offense.test.ts
 *
 * #StumpIndustriesLLC;)
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it,
// "since 00:00 UTC today" was the host's midnight for the hours between
// UTC midnight and local midnight.
import "../server/bootTimezone";
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import { stripComments } from "./_strip-comments";
import { purgeTenant, tenantResidue } from "./_tenant-cleanup";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real route against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const tenantB = randomUUID();
const analystA = randomUUID();
const analystB = randomUUID();
const owner = randomUUID();

async function cleanup() {
  await purgeTenant(pool, tenantA).catch(() => {});
  await purgeTenant(pool, tenantB).catch(() => {});
}

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  const get = async (path: string) => {
    const res = await fetch(`http://127.0.0.1:${port}${path}`);
    const text = await res.text();
    let body: any; try { body = JSON.parse(text); } catch { body = { raw: text }; }
    return { status: res.status, body };
  };
  const HOUR = 3_600_000;
  // Every created_at this gate wrote, so the days=1 expectation can be computed
  // from the rows as they are rather than assumed from the hour of the day: the
  // "today" rows are seeded one hour old, which is YESTERDAY for the first hour
  // after 00:00 UTC, and the first run after midnight read 0 where 8 was assumed.
  const seededA: Date[] = [];
  const seed = (tenant: string, o: { severity: string; status: string; category: string; source: string; createdAgoHours: number; detectLagHours?: number; assignedTo?: string | null }, i: number) => {
    const created = new Date(Date.now() - o.createdAgoHours * HOUR);
    if (tenant === tenantA) seededA.push(created);
    const firstSeen = new Date(created.getTime() - (o.detectLagHours ?? 0) * HOUR);
    return pool.query(
      `INSERT INTO offenses (id, tenant_id, title, description, severity, status, category, source, risk_score, assigned_to, first_seen, created_at, last_updated)
       VALUES ($1,$2,$3,'d',$4,$5,$6,$7,50,$8,$9,$10,$10)`,
      [randomUUID(), tenant, `${o.severity} ${o.status} #${i} ${S}`, o.severity, o.status, o.category, o.source, o.assignedTo ?? null, firstSeen, created]);
  };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3), ($4,$5,$6)`,
      [tenantA, `soc-A-${S}`, `a-${S}@example.test`, tenantB, `soc-B-${S}`, `b-${S}@example.test`]);
    await pool.query(
      `INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Lovelace',$3,'analyst'), ($4,$5,'Grace','Hopper',$3,'analyst'), ($6,$7,'Bob','B',$8,'analyst')`,
      [analystA, `ada-${S}@example.test`, tenantA, owner, `grace-${S}@example.test`, analystB, `bob-${S}@example.test`, tenantB]);

    // 64 offenses in the window for tenant A — past the old 50-row fetch:
    //   40 low/open "brute_force" from sshd, spread over the last 6 days, 10 assigned to Grace
    //   12 high/investigating "malware" from edr, yesterday
    //    8 critical/resolved "exfil" from dlp, today (closed: NOT in the workload)
    //    4 medium/closed "phishing" from mail, two days ago
    let i = 0;
    for (let k = 0; k < 40; k++) await seed(tenantA, { severity: "low", status: "open", category: "brute_force", source: "sshd", createdAgoHours: (k % 6) * 24 + 1, detectLagHours: 2, assignedTo: k < 10 ? owner : null }, i++);
    for (let k = 0; k < 12; k++) await seed(tenantA, { severity: "high", status: "investigating", category: "malware", source: "edr", createdAgoHours: 25, detectLagHours: 1 }, i++);
    for (let k = 0; k < 8; k++) await seed(tenantA, { severity: "critical", status: "resolved", category: "exfil", source: "dlp", createdAgoHours: 1, detectLagHours: 4 }, i++);
    for (let k = 0; k < 4; k++) await seed(tenantA, { severity: "medium", status: "closed", category: "phishing", source: "mail", createdAgoHours: 49 }, i++);
    // One outside the 7-day window: open, so it IS in the workload but NOT the timeline.
    await seed(tenantA, { severity: "critical", status: "open", category: "ancient", source: "legacy", createdAgoHours: 20 * 24 }, i++);
    // Tenant B has its own.
    await seed(tenantB, { severity: "critical", status: "open", category: "theirs", source: "theirs", createdAgoHours: 1 }, i++);

    SESSION = { nativeUserId: analystA, loginAt: Date.now() };

    console.log("\n=== 1. the aggregates count every offense in the window — 64, past the old 50-row fetch ===");
    const r = await get("/api/soc-command-center/overview?days=7");
    const b = r.body;
    ok(r.status === 200, `GET /api/soc-command-center/overview answers  [${r.status}]`);
    ok(b.window?.days === 7 && typeof b.window?.since === "string", `the window is stated  [${JSON.stringify(b.window)}]`);
    ok(b.activeDefinition === "open or investigating", `the definition of active is stated  [${b.activeDefinition}]`);
    const tl = Array.isArray(b.timeline) ? b.timeline : [];
    const tlTotal = tl.reduce((s: number, d: any) => s + d.critical + d.high + d.medium + d.low, 0);
    ok(tl.length === 7, `seven day buckets  [${tl.length}]`);
    ok(tlTotal === 64, `the timeline counts all 64 offenses created in the window  [${tlTotal}]`);
    ok(tl.reduce((s: number, d: any) => s + d.low, 0) === 40 && tl.reduce((s: number, d: any) => s + d.critical, 0) === 8,
      `…by severity (40 low, 8 critical)  [low ${tl.reduce((s: number, d: any) => s + d.low, 0)} / critical ${tl.reduce((s: number, d: any) => s + d.critical, 0)}]`);
    const cats = Object.fromEntries((b.categories ?? []).map((c: any) => [c.name, c]));
    ok(cats.brute_force?.count === 40 && cats.malware?.count === 12 && cats.exfil?.count === 8 && cats.phishing?.count === 4,
      `categories sum to 64  [${JSON.stringify(Object.fromEntries(Object.entries(cats).map(([k, v]: any) => [k, v.count])))}]`);
    ok(cats.brute_force?.topSeverity === "low" && cats.exfil?.topSeverity === "critical", "…each with its top severity");
    ok(!cats.ancient, "…and the offense older than the window is not among them");
    const srcs = Object.fromEntries((b.sources ?? []).map((s: any) => [s.source, s]));
    ok(srcs.sshd?.count === 40 && srcs.edr?.count === 12 && srcs.dlp?.count === 8 && srcs.mail?.count === 4,
      `sources sum to 64  [${JSON.stringify(Object.fromEntries(Object.entries(srcs).map(([k, v]: any) => [k, v.count])))}]`);
    ok(srcs.dlp?.severity === "critical" && srcs.dlp?.type === "exfil" && typeof srcs.dlp?.lastSeen === "string", "…with severity, type and last seen");
    ok((b.sources ?? [])[0]?.source === "sshd", "…ranked by count");
    const wl = b.workload?.entries ?? [];
    const byAssignee = Object.fromEntries(wl.map((e: any) => [e.assignedTo ?? "null", e.count]));
    ok(b.workload?.total === 53, `the workload is the ACTIVE queue: 40 open + 12 investigating + 1 old open = 53, not the resolved/closed 12  [${b.workload?.total}]`);
    ok(byAssignee[owner] === 10 && byAssignee.null === 43, `…by assignee (Grace 10, unassigned 43)  [${JSON.stringify(byAssignee)}]`);
    // (40×2h + 12×1h + 8×4h + 4×0h) / 64 = 1.9375h — a zero lag is a sample too.
    ok(b.mttd?.samples === 64 && Math.abs(b.mttd?.avgHours - 1.9375) < 0.01,
      `MTTD averages first_seen → created_at over every offense created in the window  [${b.mttd?.samples} / ${b.mttd?.avgHours}]`);

    console.log("\n=== 2. bounds and the tenant boundary ===");
    const d1 = await get("/api/soc-command-center/overview?days=1");
    ok(d1.body.window?.days === 1 && d1.body.timeline?.length === 1, `days=1 is one bucket  [${d1.body.window?.days} / ${d1.body.timeline?.length}]`);
    const d1Total = (d1.body.timeline ?? []).reduce((s: number, d: any) => s + d.critical + d.high + d.medium + d.low, 0);
    const nowUtc = new Date();
    const todayUtc = Date.UTC(nowUtc.getUTCFullYear(), nowUtc.getUTCMonth(), nowUtc.getUTCDate());
    const expectToday = seededA.filter((d) => d.getTime() >= todayUtc).length;
    ok(d1Total === expectToday && expectToday < 64, `…and counts only the offenses created since 00:00 UTC today  [${d1Total} vs ${expectToday} seeded today]`);
    const big = await get("/api/soc-command-center/overview?days=9999");
    ok(big.body.window?.days === 7, `an out-of-range days falls back to 7  [${big.body.window?.days}]`);
    const junk = await get("/api/soc-command-center/overview?days=abc");
    ok(junk.body.window?.days === 7, `a non-numeric days falls back to 7  [${junk.body.window?.days}]`);
    ok(d1.body.workload?.total === 53, "the workload is the whole active queue whatever the window");

    SESSION = { nativeUserId: analystB, loginAt: Date.now() };
    const other = await get("/api/soc-command-center/overview");
    const otherTotal = (other.body.timeline ?? []).reduce((s: number, d: any) => s + d.critical + d.high + d.medium + d.low, 0);
    ok(other.status === 200 && otherTotal === 1 && other.body.workload?.total === 1 && (other.body.categories ?? [])[0]?.name === "theirs",
      `tenant B sees only its own offense  [${otherTotal} / ${other.body.workload?.total}]`);
  } finally {
    server.close();
    await cleanup();
  }

  console.log("\n=== 3. the page reads the route, and says what it counts ===");
  {
    const soc = stripComments(read("client/src/pages/soc-command-center.tsx"));
    const mod = stripComments(read("server/routes/socCommandCenter.ts"));
    const routes = stripComments(read("server/routes.ts"));

    ok(/registerSocCommandCenterRoutes\(app\);/.test(routes), "the route is registered from its own module");
    // enforceTenantIsolation is async; the module passes it through asyncHandler under a
    // named wrapper (no-misused-promises, and the route table still names the guard).
    // …under the name the route-scope ratchet and the inventory look for: a wrapper
    // called anything but tenantIsolation/enforceTenantIsolation read as "no isolation".
    ok(/const tenantIsolation = asyncHandler\(enforceTenantIsolation\);/.test(mod)
       && /Object\.defineProperty\(tenantIsolation, "name", \{ value: "enforceTenantIsolation" \}\)/.test(mod)
       && /app\.get\("\/api\/soc-command-center\/overview", apiLimiter, isAuthenticated, tenantIsolation, asyncHandler\(/.test(mod),
      "…guarded, tenant-isolated (through asyncHandler) and wrapped");
    ok(/FROM offenses WHERE \$\{tf\} AND status IN \('open', 'investigating'\)\s*GROUP BY assigned_to/.test(mod),
      "the workload is GROUP BY assigned_to over the active queue, in SQL");
    ok(/queryKey: \[`\/api\/soc-command-center\/overview\?days=\$\{OVERVIEW_DAYS\}`\]/.test(soc), "the page fetches the overview");
    ok(!/queryKey: \["\/api\/offenses\?limit=50"\]/.test(soc), "…and no longer fetches the 50 most recently updated offenses");
    ok(!/function buildTimeline\(/.test(soc) && !/function buildCategoryData\(/.test(soc) && !/function buildAnalystWorkload\(/.test(soc) && !/function computeMTTD\(/.test(soc),
      "…the browser-side builders are gone");
    ok(/const timelineData\s*=\s*overview\?\.timeline \?\? \[\];/.test(soc) && /<AttackSourceTable sources=\{overview\?\.sources \?\? \[\]\}/.test(soc),
      "…the timeline and the source table render the server's rows");
    ok(/const openCount = offenseCounts\?\.open \?\? 0;/.test(soc) && /title="Active Offenses"/.test(soc) && /subtitle=\{`\$\{criticalCount\} critical · open or investigating`\}/.test(soc),
      "the tile is the active queue (open or investigating) and says so");
    ok(!/offenseCounts\?\.byStatus\?\.open/.test(soc), "…not status=open alone under an open+investigating subtitle");
    ok(/\) : timelineTotal === 0 \? \(/.test(soc) && /No offenses were created in the \{windowLabel\.toLowerCase\(\)\}/.test(soc),
      "the timeline's empty state can show: it reads the total, not the bucket count");
    ok(/Offense Severity Timeline — \{windowLabel\}/.test(soc) && /Offense Category Breakdown — \{windowLabel\}/.test(soc) && /Attack Source Intelligence — \{windowLabel\}/.test(soc),
      "each window-bound card names its window");
    ok(/\{total\} active \(open or investigating\)/.test(soc), "the workload strip's total says what it counts");

    const readme = read("README.md");
    ok(/counted in SQL over every offense created in the last 7 days/.test(readme) && /\*\*Active Offenses\*\* .{0,80}open or investigating/.test(readme),
      "README's SOC Command Center row says the charts are counted server-side over a stated window and what active means");
  }

  for (const t of [tenantA, tenantB]) {
    const residue = await tenantResidue(pool, t);
    ok(residue.total === 0, `no residue for ${t.slice(0, 8)}  ${JSON.stringify(residue.byTable)}`);
  }
  await pool.end();

  console.log(`\n=== soc-command-center-counts-every-offense: ${passed} passed, ${failed} failed ===`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}

main().catch(async (e) => {
  console.error("gate crashed:", e);
  await cleanup().catch(() => {});
  await pool.end().catch(() => {});
  process.exitCode = 1;
});
