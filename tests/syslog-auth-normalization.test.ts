/**
 * PRI-prefixed RFC3164 auth lines must get user/action normalization (audit F-006).
 *
 * A syslog line like `<34>Jul 21 14:30:00 host sshd[777]: Failed password for invalid
 * user root from 203.0.113.77` was stamped as generic category:"syslog" with user/action
 * NULL — parseAuthLog's regex doesn't match the `<PRI>` prefix, so auth normalization
 * never ran, weakening brute-force detection, user pivots, and auth dashboards.
 * parseSyslog3164 now dispatches auth-daemon program tags (sshd/sudo/pam/…) to the auth
 * normalizer while preserving the syslog framing.
 *
 * Pure parser test (no DB). Run: npx tsx tests/syslog-auth-normalization.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.EXSIEM_OFFLINE = process.env.EXSIEM_OFFLINE || "true";

import { parseLogLine } from "../server/logParsers";
import { normalizeAction } from "../server/parsers/common";

let passed = 0, failed = 0;
const ok = (c: any, m: string) => { if (c) { passed++; console.log("  ✅ " + m); } else { failed++; console.log("  ❌ " + m); } };

function main() {
  console.log("\n── PRI-prefixed sshd failure normalizes to auth ──");
  {
    const r: any = parseLogLine("<34>Jul 21 14:30:00 host-A sshd[777]: Failed password for invalid user root from 203.0.113.77 port 4242 ssh2");
    ok(r.category === "authentication", "category is 'authentication' (was 'syslog')");
    ok(r.user === "root", "user extracted = root (was null)");
    ok(r.action === "login_failed", "action = login_failed (was null)");
    ok(r.sourceIp === "203.0.113.77", "sourceIp extracted from the message");
    ok(r.port === 4242, "client port extracted");
    ok(r.hostname === "host-A" && r.application === "sshd", "syslog framing preserved (host + app)");
    ok(r.parserUsed === "syslog3164_auth", "tagged parserUsed=syslog3164_auth");
  }

  console.log("\n── PRI-prefixed sshd success ──");
  {
    const r: any = parseLogLine("<38>Jul 21 14:31:00 host-B sshd[888]: Accepted password for alice from 10.0.0.5 port 51000 ssh2");
    ok(r.category === "authentication" && r.user === "alice" && r.action === "login_success", "accepted-password → login_success, user=alice");
    const d: any = parseLogLine("<38>Jul 21 14:33:00 host-D sshd[123]: Disconnected from invalid user mallory 198.51.100.9 port 5555");
    ok(d.category === "authentication" && d.user === "mallory", "sshd invalid-user disconnect → authentication, user=mallory");
  }

  console.log("\n── non-auth PRI syslog stays generic (no regression) ──");
  {
    // A plain (non-auth, non-kv, non-firewall) daemon line must still be generic syslog.
    const r: any = parseLogLine("<30>Jul 21 14:30:00 app01 myapp: worker started ok");
    ok(r.parserUsed === "syslog3164" && r.category === "syslog", "a generic daemon line still parses as syslog3164");
    ok(!r.user, "no bogus user is extracted from a non-auth line");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} syslog-auth-normalization: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
  console.log("\n── login_failed is a value, not a spelling of fail ──");
  {
    // a9a63e19 folded login_failed into `fail`; the README's syslog-auth
    // section, the ExQL action:login_failed shortcut and the seeded
    // brute-force rule all key the documented value. Spelling variants fold
    // TO it; it never folds away.
    ok(normalizeAction("login_failed") === "login_failed", "login_failed passes through unchanged");
    for (const v of ["logon_failed", "auth_failed", "authentication_failed", "login-failed", "LOGON_FAILED"]) {
      ok(normalizeAction(v) === "login_failed", `${v} folds to login_failed (got ${normalizeAction(v)})`);
    }
    ok(normalizeAction("failed") === "fail", "a bare `failed` is still the generic fail verdict");
  }
}
main();
