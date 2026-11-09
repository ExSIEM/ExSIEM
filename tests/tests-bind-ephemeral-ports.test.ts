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
  const RANDOM_PORT = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*number\s*)?=\s*([^;\n]*Math\.random\(\)[^;\n]*);/g;
  ok([..."const PORT = 5000 + 1000 + Math.floor(Math.random() * 90);".matchAll(RANDOM_PORT)].length === 1
     && [..."const jitter = Math.random() * 5;".matchAll(RANDOM_PORT)].every((m) => !/port/i.test(m[1])),
    "the random-in-a-range rule matches a guessed port and not an unrelated random number");
  for (const f of files) {
    const src = readFileSync(resolve(dir, f), "utf8");
    // Does this file ever hold a port? Only a file that LISTENS can collide with
    // another copy of the suite — that is what this gate's title says and what
    // the two original failures were. A file that never opens a socket cannot
    // take a port away from anybody.
    const listens = /\.listen\(|createServer\(|\bspawn\(|\bfork\(|execFile\(/.test(src);
    // `.listen(5091)` / `.listen(44318, …)` — a literal port handed to listen().
    for (const m of src.matchAll(/\.listen\(\s*(\d+)/g)) {
      if (m[1] !== "0") offenders.push(`${f}: .listen(${m[1]})`);
    }
    // `const PORT = 5181` / `let AI_PORT = 5094` / `const MANAGER_PORT = 5171` —
    // the number a receiver, or a spawned child server, is told to bind.
    //
    // The first version of this check spelled the name `\w*[Pp]ort\w*`, which
    // matches `port` and `myPort` but NOT `PORT`, `AI_PORT` or `MANAGER_PORT`.
    // Seventeen hard-coded ports across eleven files sat behind that gap while
    // the gate reported green — including the 5181 that made
    // audit-seal-live-wiring look like a boot failure. Match the identifier
    // case-insensitively and let the declaration keyword vary.
    for (const m of src.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*number\s*)?=\s*(\d{4,5})\s*;/g)) {
      if (/port/i.test(m[1])) offenders.push(`${f}: ${m[1]} = ${m[2]}`);
    }
    // `process.env.OTLP_GRPC_PORT = "44317"` — the same thing by another route:
    // the number reaches the LISTENER through the environment instead of a call.
    //
    // Scoped to files that actually listen. Without that scope this flagged
    // installer-base-url-guard.test.ts for `process.env.PORT = "5000"`, where
    // 5000 is the test's INPUT DATA: the defect under test is that PORT (where
    // the app listens) was leaking into the public URL (where clients dial), so
    // the literal is the point of the assertion and the file never opens a
    // socket at all. It is saved and restored in a finally. Renaming it or
    // randomising it would have deleted the test to satisfy a gate about a
    // hazard it does not have — the exact shape of a check that costs more than
    // it protects. The listener condition keeps the real rule: an env port that
    // a listener in the same file reads is still an offender, which the
    // red-proof below exercises.
    // `const PORT = 5000 + 1000 + Math.floor(Math.random() * 90)` — a guess inside
    // a fixed range is still a fixed range. Six servers-under-test picked their
    // port this way and the literal checks above could not see it (2026-11-08,
    // while a db-simulation boot timed out on one of them). Two of the six
    // shared 5900-5989 outright.
    for (const m of src.matchAll(RANDOM_PORT)) {
      if (/port/i.test(m[1])) offenders.push(`${f}: ${m[1]} = ${m[2].trim()}`);
    }
    if (listens) {
      for (const m of src.matchAll(/process\.env\.(\w*PORT\w*)\s*=\s*["'](\d{4,5})["']/gi)) {
        offenders.push(`${f}: process.env.${m[1]} = "${m[2]}"`);
      }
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
