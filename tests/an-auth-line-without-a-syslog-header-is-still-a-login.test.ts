/** ExSIEM — release regression test. */
/**
 * An sshd or sudo line is a login event whether or not it arrives with a
 * syslog header.
 *
 * Found by replaying 90 days of logs through /api/logs/ingest and then asking
 * the product what an analyst would ask. Thirty-five `Failed password for root
 * from 203.0.113.2` lines went in and no brute-force alert came out. The auth
 * parser anchors on the BSD stamp (`Oct 28 02:29:11 web01 sshd[123]: …`), and
 * the replay sent what journald exporters, Fluent Bit, Vector and most JSON
 * shippers send: the timestamp and host in their own fields and the message as
 * `sshd[123]: Failed password …`. Stored that way, the row kept its address
 * and lost its user, its action and its outcome — so "Brute Force - 5 Failed
 * Logins in 5 Minutes", which reads `event.outcome = failure`, never counted
 * it. The single most common attack on a Linux host was invisible for every
 * source that did not speak RFC 3164.
 *
 *   npx tsx tests/an-auth-line-without-a-syslog-header-is-still-a-login.test.ts
 */
import { readFileSync } from "node:fs";
import { parseLogLine } from "../server/logParsers";
import { bareAuthLine } from "../server/parsers/authHandoff";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const p = (line: string) => parseLogLine(line) as any;

console.log("\n1. the header-less forms are read as what they are");
{
  const fail = p("sshd[1001]: Failed password for root from 198.51.100.7 port 4001 ssh2");
  ok(fail.action === "login_failed" && fail.user === "root" && fail.sourceIp === "198.51.100.7" && fail.category === "authentication",
    `sshd[pid]: Failed password …  [${fail.parserUsed}: ${fail.action} ${fail.user} ${fail.sourceIp}]`);
  const invalid = p("sshd[1004]: Failed password for invalid user bob from 198.51.100.7 port 4004 ssh2");
  ok(invalid.action === "login_failed" && invalid.user === "bob", `…for an invalid user  [${invalid.action} ${invalid.user}]`);
  const trailing = p("sshd[1003]: Failed password for root from 198.51.100.7 port 4003 ssh2 try=x1");
  ok(trailing.action === "login_failed" && trailing.user === "root", `…with something after "ssh2"  [${trailing.action}]`);
  const okLogin = p("sshd[77]: Accepted password for root from 198.51.100.7 port 4006 ssh2");
  ok(okLogin.action === "login_success" && okLogin.user === "root", `sshd[pid]: Accepted password …  [${okLogin.action}]`);
  const noPid = p("sshd: Failed password for admin from 198.51.100.7 port 4010 ssh2");
  ok(noPid.action === "login_failed" && noPid.user === "admin", `sshd: … with no pid  [${noPid.action}]`);
  const sentence = p("Failed password for root from 198.51.100.7 port 4005 ssh2");
  ok(sentence.action === "login_failed" && sentence.user === "root" && sentence.sourceIp === "198.51.100.7",
    `the bare sentence, program name stripped too  [${sentence.parserUsed}: ${sentence.action}]`);
  const sudo = p("sudo: asmith : TTY=pts/1 ; PWD=/home/asmith ; USER=root ; COMMAND=/usr/bin/systemctl status app");
  ok(sudo.user === "asmith" && sudo.category === "authentication" && /systemctl/.test(String(sudo.action ?? "") + String(sudo.message ?? "")),
    `sudo: … with no header  [${sudo.parserUsed}: ${sudo.user}]`);
}

console.log("\n2. the failure and the success are told apart — the thing the rules need");
{
  const f = p("sshd[1]: Failed password for root from 198.51.100.7 port 1 ssh2");
  const s = p("sshd[1]: Accepted publickey for root from 198.51.100.7 port 1 ssh2: ED25519 SHA256:abc");
  ok(f.action !== s.action, `failed (${f.action}) and accepted (${s.action}) are different actions`);
  ok(f.level !== "info" || s.level === "info", `a failure is not filed as routine  [failed=${f.level}, accepted=${s.level}]`);
}

console.log("\n3. the headed form still parses exactly as before");
{
  const h = p("Oct 28 02:29:11 web01 sshd[1002]: Failed password for root from 198.51.100.7 port 4002 ssh2");
  ok(h.parserUsed === "authlog" && h.action === "login_failed" && h.hostname === "web01", `the RFC 3164 line is still the auth parser's own  [${h.parserUsed}, host ${h.hostname}]`);
}

console.log("\n4. nothing else is taken for an auth line");
{
  for (const line of [
    "Accepted the terms of service for account 44",
    "Failed to open /var/lib/app/cache: No such file or directory",
    "nginx: worker process started",
    "kernel: [1234.5] usb 1-1: new high-speed USB device",
    "Invalid user input in form field 3",
    "myapp[55]: Failed password policy check for tenant 9",
  ]) {
    const r = p(line);
    ok(r.parserUsed !== "authlog_bare", `"${line.slice(0, 48)}" is not claimed  [${r.parserUsed}]`);
  }
  ok(bareAuthLine("Failed password for root from 198.51.100.7 port 4005 ssh2") === "sshd: Failed password for root from 198.51.100.7 port 4005 ssh2", "a bare sshd sentence is given its program name");
  ok(bareAuthLine("sshd[9]: x") === "sshd[9]: x" && bareAuthLine("cron[9]: x") === "cron[9]: x", "an auth daemon's line is passed through unchanged");
  ok(bareAuthLine("nginx[9]: Failed password for root from 1.2.3.4 port 5 ssh2") === null, "another program quoting the sentence is left alone");
}

console.log("\n5. the dispatcher asks, in the place it asks about the headed form");
{
  const src = readFileSync("server/logParsers.ts", "utf8");
  const headed = src.indexOf("const parsed = parseAuthLog(trimmed);");
  const bare = src.indexOf("bareAuthLine(trimmed)");
  ok(headed > 0 && bare > headed && bare - headed < 900, "the header-less check follows the RFC 3164 one in the dispatch");
  ok(/authHandoff\(bare, "", "", line, "authlog_bare"\)/.test(src), "…and hands the line to the same auth parser");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} an-auth-line-without-a-syslog-header-is-still-a-login: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
