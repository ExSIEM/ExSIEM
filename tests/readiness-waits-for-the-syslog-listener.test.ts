/** ExSIEM — release regression test. */
/**
 * A node is not "ready" while no listener has its syslog port.
 *
 * The UDP port is opened by the node's first process and held there until a
 * listener takes it. With workers, the API worker answered readiness while the
 * ingest worker was still starting — the syslog restart investigation
 * (2026-12-28) asked for readiness to tell the two apart, and for the early
 * intake's counts in health diagnostics. The lines themselves are safe on disk
 * either way (EXSIEM-SYSLOG-122-01); this is about saying what state the node
 * is in. Live: section F of tests/a-restart-refuses-only-what-no-process-could-read.test.ts
 * prints readiness against custody.
 *
 *   npx tsx tests/readiness-waits-for-the-syslog-listener.test.ts   (no database)
 */
import fs from "node:fs";
import path from "node:path";
import { syslogCustodyPending, custodyFromPrimary } from "../server/lib/syslogCustody";

const ROOT = path.resolve(import.meta.dirname, "..");
const read = (f: string) => fs.readFileSync(path.join(ROOT, f), "utf8");
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };

console.log("\n1. When a listener has the port");
ok(/still held by the process that opened it/.test(syslogCustodyPending({ open: true, waiting: 0, unacknowledged: 0 }) ?? ""), "the socket is still with the process that opened it: not ready");
ok(/3 early syslog line/.test(syslogCustodyPending({ open: false, waiting: 3, unacknowledged: 0 }) ?? ""), "handed on, but lines came back from a listener that left and nobody has them: not ready");
ok(syslogCustodyPending({ open: false, waiting: 0, unacknowledged: 500 }) === null, "lines a listener has, whose journal write is outstanding, do not hold readiness — they are being processed");
ok(syslogCustodyPending({ open: false, waiting: 0, unacknowledged: 0 }) === null && syslogCustodyPending(null) === null, "a listener has everything (or syslog is off and nothing was opened): ready");

console.log("\n2. What a worker concludes from the primary");
ok(custodyFromPrimary({ open: true, waiting: 0, unacknowledged: 0 }, 60_000) !== null && custodyFromPrimary({ open: false, waiting: 0, unacknowledged: 0 }, 1_000) === null, "the primary's last report decides");
ok(custodyFromPrimary(null, 5_000) !== null, "no report yet, early in the worker's life: not ready");
ok(custodyFromPrimary(null, 31_000) === null, "no report after 30 s: a primary that never reports does not keep the node out of rotation for good");

console.log("\n3. The wiring");
{
  const health = read("server/routes/health.ts");
  const at = health.indexOf("const custody = syslogCustodyReason();");
  ok(at > 0 && /reason: 'syslog_intake_starting'/.test(health.slice(at, at + 260)) && /res\.status\(503\)/.test(health.slice(at, at + 200)), "readiness answers 503 syslog_intake_starting");
  ok(at < health.indexOf("if (!areRulesReady())"), "…before it looks at the rule library, so the reason names the earlier cause");
  ok(/syslogEarlyIntake: getNodeEarlyIntake\(\),/.test(health), "detailed health carries the early intake's counts (received, waiting, handed over, overflow, on disk)");
  const cl = read("server/cluster.ts");
  ok(/type: "CLUSTER_STATS_SNAPSHOT", snapshot, recycles: workerRecycles, earlyIntake: getEarlyIntakeStats\(\)/.test(cl), "the primary tells every worker, with its stats");
  ok(/cluster\.worker \? custodyFromPrimary\(cachedEarlyIntake, process\.uptime\(\) \* 1000\) : syslogCustodyPending\(getEarlyIntakeStats\(\)\)/.test(cl), "a worker answers from that report; a single process from its own intake");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} readiness-waits-for-the-syslog-listener: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
