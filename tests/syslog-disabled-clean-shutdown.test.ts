/**
 * A server without syslog shuts down cleanly.
 *
 * With SYSLOG_ENABLED=false the parser pool is a stub. stopSyslogServer()
 * awaits pool.destroy() on every clean shutdown, and the stub had no destroy:
 * "Application Error pool.destroy is not a function" was logged on the way
 * down of every such install, every restart — seen on a production boot of
 * dist/index.js here. The stub answers everything the real pool is asked now.
 *
 * DB-free. Run:  SYSLOG_ENABLED=false npx tsx tests/syslog-disabled-clean-shutdown.test.ts
 */
process.env.DATABASE_URL ||= "postgres://ci:ci@localhost:5432/ci_import_only";
process.env.SESSION_SECRET ||= "ci-only-0123456789abcdef0123456789abcdef";
process.env.SYSLOG_ENABLED = "false";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const { stopSyslogServer } = await import("../server/syslogServer");
let error: any = null;
try { await stopSyslogServer(); } catch (e) { error = e; }
ok(error === null, `stopSyslogServer() resolves with syslog disabled (got ${error ? String(error?.message ?? error) : "no error"})`);
ok(!/destroy is not a function/.test(String(error?.message ?? "")), "…and in particular the stub pool answers destroy()");
// Twice: a second stop (the master's shutdown path can run it again) must be as clean as the first.
error = null;
try { await stopSyslogServer(); } catch (e) { error = e; }
ok(error === null, "a second stop is equally clean");

console.log(`\n${failed === 0 ? "✅" : "❌"} syslog-disabled-clean-shutdown: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
process.exit(0);
