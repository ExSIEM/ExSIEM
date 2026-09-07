/**
 * Custom-parser ReDoS guard — isSafeRegex()
 *
 * The old heuristic used `[^)]*`, which stops at the first `)` and so missed a
 * double-paren wrap like `((a+))+$` (matching-equivalent to the classic evil
 * `(a+)+$`). A content-dev — or the (formerly unprivileged) test endpoint — could
 * store/run such a pattern and freeze the single-threaded ingest loop for all
 * tenants. isSafeRegex now walks the paren nesting and rejects nested UNBOUNDED
 * quantifiers, while still allowing bounded `{n}`/`{n,m}` repetition.
 *
 * Run:  npx tsx tests/custom-parser-redos.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

async function main() {
  const { isSafeRegex } = await import("../server/customParserEngine");

  console.log("\n── catastrophic patterns must be REJECTED ──");
  const evil = [
    "(a+)+$", "(a|a)+", "(a*)*b",                 // classic nested quantifiers
    "((a+))+$", "((a|a))+$", "(([a-z]+))+$",      // double-paren-wrap bypasses (the fix)
    "(((x*)))*", "((\\d+))+$", "(a+){2,}",        // deeper nesting + unbounded {n,}
    // Adjacent overlapping runs with the SECOND run wrapped in a group. The
    // adjacency detector used to reset at every "(" / ")" so `\d+\d+x` was
    // refused while `\d+(?:\d+)x` — the same O(n²) backtracking — was accepted,
    // and a Log Source multiline start pattern runs on the main event loop.
    // Measured: 3.3–4.6 s per 3000-char line for each of these before the fix.
    "\\d+(?:\\d+)x", "\\S+(?:[^\\s]+)q", "[^x]+(?:[^y]+)z",
    "\\d+(\\d+)x", "(\\d)+(\\d)+x", "\\d+(?:x|\\d+)y",
  ];
  for (const p of evil) ok(!isSafeRegex(p), `rejects catastrophic ${p}`);

  console.log("\n── legitimate patterns must be ALLOWED ──");
  const good = [
    "([a-z]+)$", "user=(\\w+)", "(GET|POST|PUT) /\\S+",
    "^(\\d{1,3}\\.){3}\\d{1,3}$",                 // IPv4 — bounded {1,3} in a group repeated {3}
    "\\[(error|warn|info)\\]", "(?:sshd|auth)\\[\\d+\\]:",
    "(ab){1,5}", "(a+){3}",                        // bounded outer repetition = polynomial, safe
    // Groups whose first atom is a narrow separator do not border the run before
    // them, so the grouped-overlap fix must not refuse these everyday shapes.
    "\\d+(?:\\s+\\w+)", "(\\w+)@(\\w+)\\.(\\w+)", "user=(\\S+) from (\\S+)", "^(\\d+) \\.(\\w+)$",
  ];
  for (const p of good) ok(isSafeRegex(p), `allows legitimate ${p}`);

  console.log("\n── the guard itself is fast (linear) on the bypass input ──");
  const t0 = process.hrtime.bigint();
  for (let i = 0; i < 1000; i++) isSafeRegex("((a+))+$");
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  ok(ms < 100, `1000 isSafeRegex checks in <100ms (took ${ms.toFixed(1)}ms)`);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Custom-parser ReDoS guard: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) process.exit(1);
  console.log("\n✅ All custom-parser ReDoS-guard tests passed!");
}

main().catch(e => { console.error("crash:", e); process.exit(2); });
