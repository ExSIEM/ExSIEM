/** ExSIEM — release regression test. */
/**
 * The ingest ledger accounts for every line: received, filtered and why,
 * stored, waiting on disk, or lost — per source, per hour, across a restart.
 *
 * WHY. "We lose nothing" was not something anyone could check. The counts that
 * would show it were process-wide totals in memory, gone at a restart, with no
 * way to ask what happened to one source's lines in one hour.
 *
 * WHAT IS PINNED.
 *   1. The arithmetic, without a database: balanced / in flight / on disk /
 *      loss, and that a loss in one source is not hidden by the totals.
 *   2. Against the database: counts from several flushes (and so several
 *      workers) ADD into one hourly row; one tenant's rows are not returned to
 *      another; old rows are bounded by a window.
 *   3. Against a real built server: 400 lines sent over syslog appear in the
 *      ledger as received = 400, and filtered + stored = 400, and the number
 *      the ledger says was stored is the number of rows in the store; after a
 *      stop and start the hourly row still holds them, and 200 more add to it.
 *
 * Not covered: the spool columns under a real database outage (their
 * arithmetic is pinned in part 1; the spool itself is
 * tests/a-killed-node-loses-no-accepted-lines), and more than one process.
 *
 * Run: npx tsx --env-file=.env tests/the-ingest-ledger-accounts-for-every-line.test.ts
 *      (needs dist/index.js — `npm run build` — and the database)
 */
import { requireLiveDb } from "./_require-live-db";
import { spawn, type ChildProcess } from "node:child_process";
import { createSocket } from "node:dgram";
import { connect } from "node:net";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { freePort } from "./_free-port";
import { LEDGER_FIELDS, ledgerNote, summariseLedgerRow, flushIngestLedger, readIngestLedger, ensureIngestLedgerTable, _resetIngestLedgerForTest, pruneRowsOfDeletedTenants, ledgerRefuse, flushIngestRefusals, readIngestRefusals, REFUSAL_MAX_SENDERS, REFUSAL_OTHER_SENDER, type LedgerField } from "../server/ingestLedger";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const root = join(import.meta.dirname, "..");
const run = Date.now().toString(36);
const row = (o: Partial<Record<LedgerField, number>>) => summariseLedgerRow("t", "s", { ...Object.fromEntries(LEDGER_FIELDS.map((f) => [f, 0])), ...o } as any);

console.log("\n1. the arithmetic");
{
  const a = row({ received: 100, filtered_noise: 10, filtered_gate_rule: 5, accepted: 85, stored: 85 });
  ok(a.verdict === "balanced" && a.filtered === 15 && a.inFlight === 0 && a.lostBeforeWriter === 0, "received 100, filtered 15, stored 85 → balanced");
  ok(a.filteredBy.noise === 10 && a.filteredBy.gate_rule === 5 && Object.keys(a.filteredBy).length === 2, "what was filtered is named by reason");
  const b = row({ received: 100, accepted: 100, stored: 60 });
  ok(b.verdict === "in_flight" && b.inFlight === 40, "accepted 100, stored 60 → 40 in flight");
  const c = row({ received: 100, accepted: 100, stored: 60, spooled: 40, replayed: 10 });
  ok(c.verdict === "on_disk" && c.onDisk === 30 && c.inFlight === 0, "40 spooled, 10 replayed → 30 waiting on disk, none in flight, and that is not a loss");
  const d = row({ received: 100, accepted: 100, stored: 97, dropped: 3 });
  ok(d.verdict === "loss" && d.dropped === 3, "3 the writer could neither queue nor spool → a loss, counted");
  const e = row({ received: 100, filtered_noise: 10, accepted: 80, stored: 80 });
  ok(e.verdict === "loss" && e.lostBeforeWriter === 10, "90 passed the gate and 80 reached the writer → 10 lost between them");
  const f = row({ accepted: 50, stored: 50 });
  ok(f.verdict === "balanced" && f.notGated === 50 && f.lostBeforeWriter === 0, "a source that reaches the writer without the gate is reported as not gated, not as a loss or a surplus");
}

if (!requireLiveDb("the ingest ledger against a database and a server")) { console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed (database parts not run)`); process.exit(failed === 0 ? 0 : 1); }
const pg = (await import("pg")).default;
const sqlPool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
const q = async (text: string, params: any[] = []) => (await sqlPool.query(text, params)).rows;

console.log("\n2. hourly rows");
{
  const T1 = `ledger-${run}-a`, T2 = `ledger-${run}-b`;
  // Real tenants: the ledger removes the rows of a tenant that no longer exists.
  for (const t of [T1, T2]) await q(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`, [t, t, `${t}@example.test`]);
  ok(await ensureIngestLedgerTable(), "the ledger table is created on first use");
  _resetIngestLedgerForTest();
  ledgerNote(T1, "fw-1", "received", 10); ledgerNote(T1, "fw-1", "accepted", 10); ledgerNote(T1, "fw-1", "stored", 7);
  ledgerNote(T2, "fw-1", "received", 99);
  ok((await flushIngestLedger()) === 2, "a flush writes one row per tenant and source");
  ledgerNote(T1, "fw-1", "stored", 3); ledgerNote(T1, "fw-1", "received", 5); ledgerNote(T1, "fw-1", "filtered_duplicate", 5);
  await flushIngestLedger();
  const r1 = await readIngestLedger([T1], 1);
  const s = r1.sources.find((x) => x.source === "fw-1");
  ok(!!s && s.received === 15 && s.stored === 10 && s.accepted === 10 && s.filteredBy.duplicate === 5, `a second flush ADDS to the hour's row — as a second worker's does  [received ${s?.received}, stored ${s?.stored}]`);
  ok(!!s && s.verdict === "balanced", "…and the row balances once what was in flight is stored");
  ok(r1.sources.length === 1 && r1.sources.every((x) => x.tenantId === T1), "another tenant's row is not returned");
  ok((await readIngestLedger([], 1)).sources.length === 0, "a request with no tenant in scope gets nothing");
  await q(`UPDATE ingest_ledger SET hour = hour - interval '3 hours' WHERE tenant_id = $1`, [T1]);
  ok((await readIngestLedger([T1], 2)).sources.length === 0 && (await readIngestLedger([T1], 4)).sources.length === 1, "the window is the hours asked for");
  ledgerNote(T1, "fw-2", "received", 4); ledgerNote(T1, "fw-2", "accepted", 4); ledgerNote(T1, "fw-2", "stored", 1); ledgerNote(T1, "fw-2", "dropped", 3);
  await flushIngestLedger();
  const r2 = await readIngestLedger([T1], 4);
  ok(r2.sources[0].source === "fw-2" && r2.sources[0].verdict === "loss" && r2.totals.verdict === "loss", "a source with a loss is listed first, and makes the total a loss");
  await q(`DELETE FROM tenants WHERE id = $1`, [T2]);
  await pruneRowsOfDeletedTenants();
  const left = await q(`SELECT tenant_id, count(*)::int AS n FROM ingest_ledger WHERE tenant_id IN ($1, $2) GROUP BY 1`, [T1, T2]);
  ok(left.length === 1 && left[0].tenant_id === T1 && left[0].n === 2, `a deleted tenant's rows are removed, and a living tenant's are kept  [${JSON.stringify(left)}]`);
  await q(`DELETE FROM tenants WHERE id = $1`, [T1]);
  await pruneRowsOfDeletedTenants();
}

console.log("\n2b. turned away before the gate, by sender");
{
  const T = `ledger-${run}-r`;
  const A = `45.83.64.${1 + (Date.now() % 200)}`, B = `91.92.109.${1 + (Date.now() % 200)}`;
  await q(`INSERT INTO tenants (id, name, contact_email) VALUES ($1, $2, $3)`, [T, T, `${T}@example.test`]);
  _resetIngestLedgerForTest();
  ledgerRefuse(A, "sender_rate", 40); ledgerRefuse(A, "sender_rate", 2); ledgerRefuse(A, "oversized");
  ledgerRefuse(B, "tenant_rate", 7, T);
  ok((await flushIngestRefusals()) === 3, "a flush writes one row per sender, reason and tenant");
  ledgerRefuse(A, "sender_rate", 8);
  await flushIngestRefusals();
  const all = await readIngestRefusals(null, 1, 1000);
  const a = all.senders.find((x) => x.sender === A), b = all.senders.find((x) => x.sender === B);
  ok(!!a && a.total === 51 && a.byReason.sender_rate === 50 && a.byReason.oversized === 1 && a.tenantId === null, `a sender's refusals add up across flushes, by reason  [${JSON.stringify(a?.byReason)}]`);
  ok(!!b && b.total === 7 && b.tenantId === T, "a refusal that came after the tenant was known is filed under it");
  const mine = await readIngestRefusals([T], 1, 1000);
  ok(mine.senders.length === 1 && mine.senders[0].sender === B && mine.total === 7, "a tenant's scope sees its own, and not what was refused before any tenant was known");
  ok((await readIngestRefusals([], 1)).senders.length === 0, "a request with no tenant in scope gets nothing");
  const platform = await readIngestRefusals([T], 1, 1000, true);
  ok(platform.senders.some((x) => x.sender === A && x.tenantId === null) && platform.senders.some((x) => x.sender === B), "whoever runs the platform sees the node's refusals too, whichever tenant they are looking at");
  ok(typeof all.reasons.sender_rate === "string" && all.reasons.sender_rate.length > 10, "each reason comes with what it means");
  _resetIngestLedgerForTest();
  for (let i = 0; i < REFUSAL_MAX_SENDERS + 250; i++) ledgerRefuse(`10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`, "sender_rate", 1, "", 3_600_000 * 24 * 365 * 40);
  const written = await flushIngestRefusals();
  const other = await q(`SELECT n::int AS n FROM ingest_refusals WHERE sender = $1 AND hour = to_timestamp($2)`, [REFUSAL_OTHER_SENDER, 3600 * 24 * 365 * 40]);
  ok(written === REFUSAL_MAX_SENDERS + 1 && other[0]?.n === 250, `a flood of addresses is bounded: past ${REFUSAL_MAX_SENDERS} senders the rest are counted under one name, not dropped  [${written} rows, ${other[0]?.n} under it]`);
  await q(`DELETE FROM ingest_refusals WHERE hour = to_timestamp($1) OR sender IN ($2, $3)`, [3600 * 24 * 365 * 40, A, B]);
  await q(`DELETE FROM tenants WHERE id = $1`, [T]);
}

console.log("\n3. a real server");
if (!existsSync(join(root, "dist/index.js"))) { console.error("dist/index.js is missing — run `npm run build` first"); process.exit(2); }
{
  const base = mkdtempSync(join(tmpdir(), "exsiem-ledger-"));
  const PORT = await freePort(), SYSLOG = await freePort(), NETFLOW = await freePort(), IPFIX = await freePort();
  const marker = `ledger-${run}`;
  const boot = (extra: Record<string, string> = {}): ChildProcess => spawn(process.execPath, ["--import", "./dist/syslog-early.js", "dist/index.js"], {
    cwd: root, stdio: "ignore", detached: true,
    env: { ...process.env, NODE_ENV: "production", PORT: String(PORT), EXSIEM_OFFLINE: "true", CLUSTER_WORKERS: "1", BEATS_ENABLED: "false",
           SYSLOG_PORT: String(SYSLOG), NETFLOW_PORT: String(NETFLOW), IPFIX_PORT: String(IPFIX), SYSLOG_JOURNAL_RETRY_MS: "2000", INGEST_LEDGER_FLUSH_MS: "1000",
           INGEST_SPOOL_DIR: join(base, "spool"), EXSIEM_LOG_DIR: join(base, "logs"), ...extra },
  });
  const ready = async () => { try { return (await fetch(`http://127.0.0.1:${PORT}/api/readiness`, { signal: AbortSignal.timeout(2000) })).ok; } catch { return false; } };
  const waitReady = async () => { for (let i = 0; i < 360; i++) { if (await ready()) return true; await sleep(500); } return false; };
  // RFC 5424, so the host is read from the header. A line whose host only the
  // format parser can find is filed under the sender's address instead whenever
  // the node parses header-only (a slow-parse degrade on a busy machine), and
  // one sender would then be two sources in the ledger.
  const send = async (from: number, n: number) => {
    const c = createSocket("udp4");
    for (let i = from; i < from + n; i++) { await new Promise((r) => c.send(`<14>1 ${new Date().toISOString()} ledger-host app 1 - - ${marker} line ${i} of the ledger test end`, SYSLOG, "127.0.0.1", () => r(null))); if (i % 20 === 0) await sleep(5); }
    c.close();
  };
  const storedRows = async () => Number((await q(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker} line %`]))[0].n);
  const where = async () => (await q(`SELECT tenant_id, source FROM security_logs WHERE message LIKE $1 LIMIT 1`, [`%${marker} line %`]))[0] as { tenant_id: string; source: string } | undefined;
  const ledger = async (t: string, s: string) => {
    const r = (await q(`SELECT ${LEDGER_FIELDS.map((f) => `COALESCE(SUM(${f}),0)::float8 AS ${f}`).join(", ")} FROM ingest_ledger WHERE tenant_id = $1 AND source = $2 AND hour >= NOW() - interval '2 hours'`, [t, s]))[0];
    return summariseLedgerRow(t, s, Object.fromEntries(LEDGER_FIELDS.map((f) => [f, Number(r[f]) || 0])) as any);
  };
  // The server sends a line of its own through the gate at start, to load the
  // tenant's rules into the cache. Nothing stores it. Counted as received, it
  // showed in the ledger as a source, "syslog-server", that had lost every
  // line it sent — on every install, from the first minute.
  const probeRows = async () => Number((await q(`SELECT COALESCE(SUM(received),0)::float8 AS n FROM ingest_ledger WHERE source = 'syslog-server'`))[0].n);
  const probesBefore = await probeRows();
  let node = boot();
  try {
    ok(await waitReady(), "the server starts");
    // One line first, to learn which tenant and source this sender is filed under.
    await send(100_000, 1);
    for (let i = 0; i < 90 && (await storedRows()) < 1; i++) await sleep(1500);
    const w = await where();
    ok(!!w, `the sender is filed under a tenant and a source  [${w ? `${w.tenant_id.slice(0, 8)}… / ${w.source}` : "not stored"}]`);
    if (w) {
      await sleep(4000);
      const before = await ledger(w.tenant_id, w.source);
      const rowsBefore = await storedRows();
      await send(0, 400);
      let after = before;
      for (let i = 0; i < 90; i++) { await sleep(1500); after = await ledger(w.tenant_id, w.source); if (after.received - before.received >= 400 && after.inFlight === 0) break; }
      const dRecv = after.received - before.received, dFilt = after.filtered - before.filtered, dStored = after.stored - before.stored, dAcc = after.accepted - before.accepted;
      const rowsNow = (await storedRows()) - rowsBefore;
      console.log(`    400 sent → received ${dRecv}, filtered ${dFilt} ${JSON.stringify(after.filteredBy)}, accepted ${dAcc}, stored ${dStored}; rows in the store ${rowsNow}`);
      ok(dRecv === 400, `every line sent is in the ledger as received  [${dRecv}/400]`);
      ok(dFilt + dStored === 400, `filtered + stored accounts for all of them  [${dFilt} + ${dStored}]`);
      ok(dAcc === dRecv - dFilt, `what passed the gate is what reached the writer  [${dRecv - dFilt} passed, ${dAcc} accepted]`);
      ok(dStored === rowsNow, `the number the ledger says was stored is the number of rows in the store  [${dStored} vs ${rowsNow}]`);
      ok(after.inFlight === 0 && after.dropped === before.dropped && after.lostBeforeWriter === 0, "nothing is in flight, dropped or missing");

      process.kill(-node.pid!, "SIGTERM");
      await new Promise<void>((r) => { if (node.exitCode !== null || node.signalCode !== null) r(); else node.once("exit", () => r()); });
      const kept = await ledger(w.tenant_id, w.source);
      ok(kept.received === after.received && kept.stored === after.stored, "the process has stopped and the hour's row still holds the counts");
      node = boot();
      ok(await waitReady(), "the server starts again");
      await send(1000, 200);
      let again = kept;
      for (let i = 0; i < 90; i++) { await sleep(1500); again = await ledger(w.tenant_id, w.source); if (again.received - kept.received >= 200 && again.inFlight === 0) break; }
      const rowsAfterRestart = (await storedRows()) - rowsBefore - rowsNow;
      const bySource = await q(`SELECT tenant_id, source, count(*)::int AS n FROM security_logs WHERE message LIKE $1 GROUP BY 1, 2`, [`%${marker} line 1___ of%`]);
      ok(again.received - kept.received === 200 && (again.filtered - kept.filtered) + (again.stored - kept.stored) === 200, `200 more lines after the restart add to the same account  [received +${again.received - kept.received}, stored +${again.stored - kept.stored}; rows in the store +${rowsAfterRestart}; filed as ${JSON.stringify(bySource)}]`);
      const viaApi = (await readIngestLedger([w.tenant_id], 2)).sources.find((x) => x.source === w.source);
      ok(!!viaApi && viaApi.verdict === "balanced", `asked the way the API asks, the source reads "${viaApi?.verdict}"`);
      ok((await probeRows()) === probesBefore, `the server's own cache-warming line is not counted as a log received  [${(await probeRows()) - probesBefore} counted across two starts]`);

      // Sent = received + turned away. With a cap of 100 datagrams a second per
      // sender, most of a burst is refused before the gate — and every one of
      // those is in the ledger under the sender's address.
      process.kill(-node.pid!, "SIGTERM");
      await new Promise<void>((r) => { if (node.exitCode !== null || node.signalCode !== null) r(); else node.once("exit", () => r()); });
      node = boot({ SYSLOG_IP_RATE_LIMIT: "100" });
      ok(await waitReady(), "the server starts with a per-sender cap of 100 a second");
      await sleep(3000);
      const refusedBy = async (reason: string) => Number((await q(`SELECT COALESCE(SUM(n),0)::float8 AS n FROM ingest_refusals WHERE sender = '127.0.0.1' AND reason = $1 AND hour >= NOW() - interval '2 hours'`, [reason]))[0].n);
      const r0 = await refusedBy("sender_rate"), o0 = await refusedBy("oversized"), l0 = await ledger(w.tenant_id, w.source);
      const BURST = 1500;
      { const c = createSocket("udp4"); for (let i = 0; i < BURST; i++) await new Promise((r) => c.send(`<14>1 ${new Date().toISOString()} ledger-host app 1 - - ${marker} line ${20_000 + i} of the ledger test end`, SYSLOG, "127.0.0.1", () => r(null))); c.close(); }
      // Two lines longer than the largest accepted, over TCP (a datagram cannot
      // be that long): one a little over, discarded as a line; one far over,
      // which closes the connection — and used to be counted nowhere.
      for (const len of [66_500, 90_000]) await new Promise<void>((r) => { const c = connect(SYSLOG, "127.0.0.1", () => { c.end(`<14>1 ${new Date().toISOString()} ledger-host app 1 - - ${marker} oversized ${"x".repeat(len)}\n`, () => r()); }); c.on("error", () => r()); c.on("close", () => r()); });
      let r1 = r0, l1 = l0;
      for (let i = 0; i < 60; i++) { await sleep(1500); r1 = await refusedBy("sender_rate"); l1 = await ledger(w.tenant_id, w.source); if ((l1.received - l0.received) + (r1 - r0) >= BURST && l1.inFlight === 0) break; }
      const got = l1.received - l0.received, turnedAway = r1 - r0;
      console.log(`    ${BURST} sent in one burst → received ${got}, turned away over the sender's rate ${turnedAway}`);
      ok(turnedAway > 0, `the cap turned some away (${turnedAway})`);
      ok(got + turnedAway === BURST, `sent = received + turned away, to the line  [${got} + ${turnedAway} of ${BURST}]`);
      const tooLong = (await refusedBy("oversized")) - o0;
      ok(tooLong === 2, `the two lines that were too long are there too, under the same sender (${tooLong})`);
      const api = await readIngestRefusals(null, 2, 1000);
      ok(api.senders.some((x) => x.sender === "127.0.0.1" && (x.byReason.sender_rate ?? 0) >= turnedAway), "asked the way the API asks, the sender is listed with what it was refused");
    }
  } finally {
    try { process.kill(-node.pid!, "SIGTERM"); } catch { /* gone */ }
    await sleep(3000);
    try { process.kill(-node.pid!, "SIGKILL"); } catch { /* gone */ }
    await q(`DELETE FROM security_logs WHERE message LIKE $1`, [`%${marker} line %`]).catch(() => {});
    try { rmSync(base, { recursive: true, force: true }); } catch { /* best effort */ }
  }
}
void readFileSync;
await sqlPool.end();
console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
