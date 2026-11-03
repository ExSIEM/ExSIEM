/** ExSIEM — release regression test. */
/**
 * A tenant's custom parser owns its format on the syslog listener exactly as
 * it does over HTTP (audit 110 ING-17).
 *
 * The syslog listener parses on worker threads, with no tenant and no
 * custom-parser hook (index.ts installs the hook on the main thread only), and
 * gated the worker's parse. So a line a tenant-scoped custom parser claims —
 * `custom:<name>` over HTTP — was stored over UDP/TCP/TLS as whatever built-in
 * parser matched (kv-generic), with the custom parser's fields gone.
 *
 * Driven here: the REAL worker function over a real line, then the REAL
 * listener gating (gateSyslogEntries — the function every UDP/TCP/TLS batch
 * goes through) on BOTH of its paths (sync, tenant rules cached; cold, not
 * yet cached), compared with the REAL HTTP pipeline (processIngestedLogs) for
 * the same tenant and line. The custom-parser hook is installed through its
 * production seam (setCustomParserHook), scoped to one tenant.
 *
 * DB-free: the tenant-rule read is answered by a stub on db.select so the
 * sync path's cache can be primed; nothing else touches a database.
 *
 * RED-PROOF: in server/syslogServer.ts gateSyslogEntries, skip the
 * customParseForTenant loop (leave customClaims empty) → every "custom:"
 * assertion on the syslog rows goes red while the HTTP control stays green.
 *
 * Usage: npx tsx tests/syslog-honours-tenant-custom-parsers.test.ts
 */
process.env.DATABASE_URL = "postgresql://gate:gate@127.0.0.1:1/syslog_custom_gate_unreachable";
process.env.SESSION_SECRET ||= "f3a9c1e7b2d4068a5c7e9f1b3d5a7c9e1f3b5d7a9c1e3f5b7d9a1c3e5f7b9d1a";
process.env.FIELD_ENCRYPTION_KEY ||= "0000000000000000000000000000000000000000000000000000000000000000";
process.env.EXSIEM_OFFLINE = "true";
process.env.LOG_LEVEL ||= "error";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

const { db } = await import("../server/db");
// Tenant gate rules: none, answered without a database so the cache fills.
(db as any).select = () => ({ from: () => ({ where: async () => [] }) });

const { setCustomParserHook, parseLogLine } = await import("../server/logParsers");
const syslogWorker = (await import("../server/syslogWorker")).default;
const { gateSyslogEntries } = await import("../server/syslogServer");
const { batchLogWriter } = await import("../server/batchLogWriter");
const { processIngestedLogs } = await import("../server/routes");
const { getTenantRulesCached, gateLog, _resetDedupForTest } = await import("../server/logGate");

const OWNER = "custom-owner-tenant";
const OTHER = "other-tenant";
let hookCalls = 0;
setCustomParserHook((line: string, tenantId?: string) => {
  // Counted for the owner only: in this single process the worker function
  // also sees the hook (with no tenant); in production it runs on a thread
  // where no hook exists.
  if (tenantId === OWNER) hookCalls++;
  if (tenantId !== OWNER || !line.includes("audit110=true")) return null;
  const id = /seq=(\d+)/.exec(line)?.[1] ?? "0";
  return { timestamp: new Date(), source: "custom110", level: "warn", category: "security", message: `custom owned ransomware event seq=${id}`,
    sourceIp: "10.77.77.77", user: "custom-user", rawLine: line, parserUsed: "custom:owner-110" } as any;
}, () => false);

let seq = 0;
const line = () => `<86>Nov  2 12:00:00 host110 custom110: audit110=true action=blocked seq=${++seq} user=kv-user src=10.1.2.3`;

const captured: any[] = [];
(batchLogWriter as any).enqueue = (e: any) => { captured.push(e); return true; };

console.log("\n── the worker alone has no tenant (why the listener must ask) ──");
const w = syslogWorker({ lines: [line()], sourceIp: "192.0.2.200" });
ok(w[0].parserUsed !== "custom:owner-110", `the worker's own parse is a built-in one (${w[0].parserUsed})`);

console.log("\n── syslog, cold path (tenant rules not cached) ──");
{
  _resetDedupForTest();
  ok(getTenantRulesCached(OWNER) === null, "precondition: the owner's rules are not cached");
  const l = line();
  const rows = await gateSyslogEntries(syslogWorker({ lines: [l], sourceIp: "192.0.2.200" }) as any, OWNER);
  ok(rows.length === 1 && rows[0].rawPayload?.parserUsed === "custom:owner-110", `cold path stores the custom parser (${rows[0]?.rawPayload?.parserUsed})`);
  ok(rows[0]?.sourceIp === "10.77.77.77" && rows[0]?.user === "custom-user", `…with the custom parser's fields (${rows[0]?.sourceIp}, ${rows[0]?.user})`);
  ok(rows[0]?.normalizedPayload?.source?.ip === "10.77.77.77", `…and its document, not the worker's (${JSON.stringify(rows[0]?.normalizedPayload?.source)})`);
}

console.log("\n── control: HTTP (tenant-scoped parse) ──");
const httpLine = line();
ok(parseLogLine(httpLine, OWNER).parserUsed === "custom:owner-110", "parseLogLine with the owner tenant selects the custom parser");
await processIngestedLogs([{ timestamp: new Date(), source: "host110", level: "info", category: "syslog", message: httpLine, rawPayload: {} }], OWNER, "http", "splunk_hec");
const httpRow = captured.at(-1);
ok(httpRow?.rawPayload?.parserUsed === "custom:owner-110" && httpRow?.sourceIp === "10.77.77.77", `HTTP row: custom parser, its source (${httpRow?.rawPayload?.parserUsed}, ${httpRow?.sourceIp})`);

console.log("\n── syslog, sync path (tenant rules cached) ──");
{
  await gateLog("prime", "x", "info", "x", OWNER);
  ok(Array.isArray(getTenantRulesCached(OWNER)), "precondition: the owner's rules are cached, so the sync gate runs");
  _resetDedupForTest();
  const ownLine = line(), plain = `<86>Nov  2 12:00:01 host110 sshd[9]: Failed password for bob from 203.0.113.${++seq} port 22 ssh2`;
  const rows = await gateSyslogEntries(syslogWorker({ lines: [ownLine, plain], sourceIp: "192.0.2.200" }) as any, OWNER);
  const own = rows.find((r) => r.rawPayload?.raw === ownLine), other = rows.find((r) => r.rawPayload?.raw === plain);
  ok(own?.rawPayload?.parserUsed === "custom:owner-110" && own?.sourceIp === "10.77.77.77", `sync path stores the custom parser (${own?.rawPayload?.parserUsed}, ${own?.sourceIp})`);
  ok(other && other.rawPayload?.parserUsed !== "custom:owner-110" && other.sourceIp?.startsWith("203.0.113."), `a line it does not claim keeps the worker's parse (${other?.rawPayload?.parserUsed})`);
  ok(own && httpRow && own.sourceIp === httpRow.sourceIp && own.user === httpRow.user && own.category === httpRow.category,
    `syslog and HTTP rows agree on the custom parser's fields (${own?.category} / ${httpRow?.category})`);
}

console.log("\n── ownership is per tenant ──");
{
  _resetDedupForTest();
  const rows = await gateSyslogEntries(syslogWorker({ lines: [line()], sourceIp: "192.0.2.200" }) as any, OTHER);
  ok(rows.length === 0 || rows[0].rawPayload?.parserUsed !== "custom:owner-110", `another tenant's syslog does not get the owner's parser (${rows[0]?.rawPayload?.parserUsed ?? "dropped"})`);
}

console.log("\n── the custom parser runs once per claimed line ──");
{
  _resetDedupForTest();
  const before = hookCalls;
  await gateSyslogEntries(syslogWorker({ lines: [line()], sourceIp: "192.0.2.200" }) as any, OWNER);
  ok(hookCalls - before === 1, `one hook call for one claimed line on the sync path (${hookCalls - before})`);
}

console.log(`\n${failed ? "❌" : "✅"} syslog-honours-tenant-custom-parsers: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); }
process.exit(failed ? 1 : 0);
