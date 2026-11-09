/**
 * "Poll All Feeds" polls, and says what it skipped or why it did not run.
 *
 * WHAT WAS WRONG. The manual poll called the scheduler's cycle, which skips
 * every feed polled within its interval and returns zeros when a cycle is
 * already running. A poll clicked right after the scheduler therefore did
 * nothing, and the page toasted "Threat Intel Poll Complete — 0 feeds
 * polled, 0 IOCs processed". Neither the skip nor the refusal was visible.
 *
 * WHAT THIS PINS, live: a feed polled a minute ago is skipped by the
 * scheduler's cycle (skipped counted) and polled by a forced one; two
 * concurrent cycles → exactly one answers busy:true; the manual route forces
 * and answers the counts. Source: the route forces, the page names busy and
 * skipped instead of calling both "Complete".
 *
 * Run: DATABASE_URL=… npx tsx tests/poll-all-feeds-tells-the-truth.test.ts
 *
 * #StumpIndustriesLLC;)
 */
// The server pins its process to UTC before anything reads a clock
// (server/bootTimezone.ts, first import of server/index.ts). This file runs
// that server code in-process, so it pins the same clock first; without it
// the result depends on the host's zone, which production never runs in.
import "../server/bootTimezone";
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
  console.error("DATABASE_URL must be set — this gate drives the real cycle against a real database.");
  process.exit(1);
}
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true"; // no feed is fetched over the network here

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL, max: 8 });
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID();
const admin = randomUUID();

async function main() {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { nativeUserId: admin, loginAt: Date.now(), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  const { runThreatIntelCycle } = await import("../server/threatIntelHub");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const base = `http://127.0.0.1:${(server.address() as any).port}`;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantA, `poll-A-${S}`, `a-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Ada','Admin',$3,'admin')`, [admin, `admin-${S}@example.test`, tenantA]);
    // One enabled feed polled a minute ago with a 60-minute interval: the scheduler must skip it.
    const feedId = randomUUID();
    await pool.query(`INSERT INTO threat_intel_feeds (id, tenant_id, name, type, url, is_enabled, poll_interval_minutes, last_poll_at, status) VALUES ($1,$2,$3,'csv','https://feeds.invalid/recent.csv',true,60,NOW() - interval '1 minute','active')`, [feedId, tenantA, `recent-${S}`]);

    console.log("\n=== 1. the scheduler's cycle skips a feed inside its interval, and says so ===");
    const sched = await runThreatIntelCycle(tenantA);
    ok(sched.busy === false && sched.skipped >= 1, `scheduler semantics: skipped ≥ 1, busy false  [got feeds ${sched.feeds}, skipped ${sched.skipped}, busy ${sched.busy}]`);
    const lastAfterSched = (await pool.query(`SELECT last_poll_at FROM threat_intel_feeds WHERE id = $1`, [feedId])).rows[0].last_poll_at as Date;
    ok(Date.now() - new Date(lastAfterSched).getTime() > 30_000, "…and the recent feed was left alone (last_poll_at untouched)");

    console.log("\n=== 2. a forced cycle polls it ===");
    const forced = await runThreatIntelCycle(tenantA, { force: true });
    ok(forced.busy === false && forced.skipped === 0 && forced.feeds >= 1, `force: skipped 0, feeds ≥ 1  [got feeds ${forced.feeds}, skipped ${forced.skipped}]`);

    console.log("\n=== 3. two cycles at once: exactly one says busy ===");
    const [a, b] = await Promise.all([runThreatIntelCycle(tenantA, { force: true }), runThreatIntelCycle(tenantA, { force: true })]);
    ok([a.busy, b.busy].filter(Boolean).length === 1, `one of two concurrent cycles answers busy:true  [got ${a.busy}/${b.busy}]`);

    console.log("\n=== 4. the manual route forces ===");
    const res = await fetch(`${base}/api/threat-intel/poll`, { method: "POST", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" }, body: "{}" });
    const json: any = await res.json().catch(() => null);
    ok(res.status === 200 && json?.busy === false && json?.feeds >= 1 && json?.skipped === 0, `POST /api/threat-intel/poll → feeds ≥ 1, skipped 0, busy false  [got ${res.status}, ${JSON.stringify(json)}]`);

    console.log("\n=== 5. source ===");
    const hub = read("server/threatIntelHub.ts");
    ok(/export async function runThreatIntelCycle\(tenantIdFilter\?: string, opts: \{ force\?: boolean \} = \{\}\): Promise<ThreatIntelCycleResult>/.test(hub), "the cycle takes force and answers a ThreatIntelCycleResult");
    ok(/if \(!opts\.force && Date\.now\(\) - lastPoll < intervalMs\) \{ skipped\+\+; continue; \}/.test(hub), "…skips only when not forced, and counts the skip");
    ok(/return \{ feeds: 0, totalIngested: 0, totalMatched: 0, skipped: 0, busy: true \};/.test(hub) && /return \{ feeds: feedsPolled, totalIngested, totalMatched, skipped, busy: false \};/.test(hub), "…and says busy when it did not run");
    ok(/runThreatIntelCycle\(\(req as any\)\.tenantId, \{ force: true \}\);/.test(read("server/routes/threatIntel.ts")), "the manual route forces");
    const page = read("client/src/pages/threat-intel.tsx");
    ok(/if \(data\?\.busy\) \{\s*toast\(\{ title: "A poll is already running"/.test(page) && /title: data\?\.feeds \? "Threat Intel Poll Complete" : "Nothing polled",/.test(page) && /skipped \(within their interval\)/.test(page), "the page names busy and skipped instead of calling both Complete");
    ok(/Poll All Feeds polls every feed now and says what it skipped or why it did not run/.test(read("README.md")), "README says so");
  } finally {
    server.close();
    await purgeTenant(pool, tenantA);
    const res = await tenantResidue(pool, tenantA);
    console.log("\n=== 6. nothing leaked ===");
    ok(res.total === 0, `the scratch tenant is gone  [residue ${res.total}]`);
    await pool.end();
  }

  console.log(`\n${"═".repeat(60)}\n  poll-all-feeds-tells-the-truth: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
  if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
}
main().catch((e) => { console.error(e); process.exit(1); });
