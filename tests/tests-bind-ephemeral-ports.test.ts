/**
 * No test may bind a hard-coded port.
 *
 * The first parallel run of the suite against a live database produced two
 * failures that looked like product bugs and were not: otlp-agent-parity died
 * with ECONNREFUSED on its hard-coded 44318 because another copy already held
 * it, and a leftover server on 5099 failed v79-task-acl-and-import-parity. A
 * suite that cannot run beside itself makes every parallel result suspect, so
 * the number has to come from the kernel (tests/_free-port.ts, or listen(0)).
 *
 * Run: npx tsx tests/tests-bind-ephemeral-ports.test.ts
 */
import { readdirSync, readFileSync } from "fs";
import { resolve } from "path";

let passed = 0, failed = 0;
const ok = (c: boolean, msg: string) => { if (c) { passed++; console.log(`  ✅ ${msg}`); } else { failed++; console.log(`  ❌ ${msg}`); } };

const dir = resolve(process.cwd(), "tests");
// This file names the offending ports in its own prose, so it excludes itself.
const SELF = "tests-bind-ephemeral-ports.test.ts";
const files = readdirSync(dir).filter((f) => f.endsWith(".test.ts") && f !== SELF);

console.log("\n── no test hard-codes a port it listens on ──");
{
  const offenders: string[] = [];
  for (const f of files) {
    const src = readFileSync(resolve(dir, f), "utf8");
    // `.listen(5091)` / `.listen(44318, …)` — a literal port handed to listen().
    for (const m of src.matchAll(/\.listen\(\s*(\d+)/g)) {
      if (m[1] !== "0") offenders.push(`${f}: .listen(${m[1]})`);
    }
    // `const port = 44318` — the number a receiver is told to bind.
    for (const m of src.matchAll(/const\s+\w*[Pp]ort\w*\s*=\s*(\d{4,5})\s*;/g)) {
      offenders.push(`${f}: a literal port ${m[1]}`);
    }
  }
  ok(offenders.length === 0,
    offenders.length === 0
      ? `none of the ${files.length} test files binds a fixed port`
      : `these cannot run beside another copy of the suite: ${offenders.join("; ")}`);
}

console.log("\n── the helper asks the kernel rather than guessing ──");
{
  const helper = readFileSync(resolve(dir, "_free-port.ts"), "utf8");
  ok(/srv\.listen\(0, "127\.0\.0\.1"/.test(helper), "freePort binds port 0, which is 'any unused port'");
  ok(/srv\.close\(/.test(helper), "…and releases it before the caller binds it");
  const users = files.filter((f) => /freePort\(\)/.test(readFileSync(resolve(dir, f), "utf8")));
  ok(users.length >= 2, `…and the tests that start a receiver use it (${users.length})`);
}

console.log(`\nTests bind ephemeral ports: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
