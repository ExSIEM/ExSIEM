// The two hot-path changes from the B46 performance run, pinned as behaviour.
//
// WHAT WAS MEASURED
// A live instance carrying 583k events, ingesting 2,000 EPS on 4 vCPUs:
//
//   · GET /api/security-logs?limit=50 took 6,758 ms p50 / 16,954 ms p95 while
//     the same query ran in 87–98 ms directly in Postgres with 31 idle pool
//     connections. The API was not waiting on the database — it was waiting for
//     the event loop. A CPU profile put 20.2% of all on-CPU time in
//     regexMayMatch, the single largest entry, ahead of the regex engine:
//     it lowercased the whole log line ONCE PER RULE, and ~1,600 correlation
//     rules ship enabled. After the one-slot memo below, p50 across every
//     query fell to 4–27 ms under the same load.
//
//   · Searching an IP — the most common SOC pivot — was a parallel seq scan
//     (33,006 buffers, 247 ms in the DB, 357 ms through the API) because an
//     un-indexable `message ILIKE '%…%'` sat inside the OR. Routing whole
//     addresses to the indexed columns took it to 4.8 ms on a hot IP.
//
// Both fixes are correctness-sensitive in the same way: they must not change
// WHICH events match, only how fast the answer arrives. That is what this file
// checks — the memo must never serve a stale haystack, and the shape test must
// never claim a term is an address when it is a fragment.
//
// Run:  npx tsx tests/ingest-search-hotpath.test.ts
//
//Stump Industries, LLC
import { regexMayMatch, regexTest } from "../server/lib/regexPrefilter";
import { IPV4_SEARCH_RE, isIpv4SearchTerm } from "../server/lib/searchTerms";

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}

// ── 1. The lowercase memo must never serve a stale haystack ──────────────────
{
  const ci = /failed password/i;
  const cs = /Failed Password/;

  // Interleaving is the case that breaks a naive cache: the same rule is asked
  // about a matching line, then a non-matching one, then back again.
  const hit = "Aug 19 00:00:00 host sshd[1]: FAILED PASSWORD for bob from 203.0.113.5";
  const miss = "Aug 19 00:00:01 host sshd[1]: Accepted publickey for bob";
  for (let i = 0; i < 5; i++) {
    check("1a case-insensitive match survives interleaving", regexMayMatch(ci, hit));
    check("1b non-matching line is still rejected", !regexMayMatch(ci, miss));
  }

  // Two DIFFERENT strings that are equal after lowering must both match; two
  // that differ must not bleed into each other.
  check("1c upper-case input matches a ci pattern", regexTest(ci, "FAILED PASSWORD"));
  check("1d lower-case input matches a ci pattern", regexTest(ci, "failed password"));
  check("1e mixed-case input matches a ci pattern", regexTest(ci, "FaIlEd PaSsWoRd"));

  // A case-SENSITIVE pattern must be unaffected by the memo, which only exists
  // for the ci path — the classic way a shared cache leaks.
  check("1f case-sensitive pattern still rejects wrong case", !regexTest(cs, "failed password"));
  check("1g case-sensitive pattern accepts exact case", regexTest(cs, "x Failed Password y"));

  // Alternate between a ci and a cs pattern over alternating inputs: every
  // answer must equal a plain .test() on the untouched input.
  const patterns = [/mimikatz/i, /LSASS/, /net group .domain admins./i, /krbtgt/];
  const inputs = [
    "process: mimikatz.exe dumped LSASS",
    "PROCESS: MIMIKATZ.EXE DUMPED lsass",
    "net group \"Domain Admins\" /domain",
    "Kerberos service krbtgt requested",
    "nothing interesting here at all",
  ];
  for (let round = 0; round < 3; round++) {
    for (const p of patterns) {
      for (const inp of inputs) {
        const truth = p.test(inp);
        check(`1h prefiltered test equals plain test (${p.source} / ${inp.slice(0, 18)}…)`,
          regexTest(p, inp) === truth, `expected ${truth}`);
        // A sound prefilter may say "maybe" when the answer is no, but must
        // never say "no" when the answer is yes.
        if (truth) check("1i prefilter never rejects a real match", regexMayMatch(p, inp));
      }
    }
  }

  // Same content, different string identity — the memo keys on identity, so
  // this exercises the miss path on every call.
  const a = "failed password for alice";
  const b = ["failed", " password", " for alice"].join("");
  check("1j equal-but-distinct strings both match", regexTest(/failed password/i, a) && regexTest(/failed password/i, b));
}

// ── 2. Only a whole address takes the indexed path ───────────────────────────
{
  for (const ip of ["203.0.113.5", "10.0.0.1", "192.168.1.254", "255.255.255.255", "0.0.0.0", "127.0.0.1"]) {
    check(`2a ${ip} is an address`, isIpv4SearchTerm(ip));
  }
  for (const notIp of [
    "203.0.",            // partial — must stay on the text path
    "0.113.5",
    "%.113.5",           // wildcard
    "203.0.113.",
    "999.1.1.1",         // out of range: text, not an address
    "256.0.0.1",
    "1.2.3.4.5",
    "2001:db8::1",       // IPv6 — no column fast path exists for it
    "failed 203.0.113.5",// address inside a phrase: the phrase is the query
    "203.0.113.5 ",      // trailing space is trimmed, still an address (below)
    "",
    "mimikatz",
  ]) {
    if (notIp === "203.0.113.5 ") continue;
    check(`2b "${notIp}" is NOT treated as an address`, !isIpv4SearchTerm(notIp));
  }
  check("2c surrounding whitespace is trimmed, not rejected", isIpv4SearchTerm("  203.0.113.5  "));
  check("2d the exported regex is anchored at both ends",
    IPV4_SEARCH_RE.source.startsWith("^") && IPV4_SEARCH_RE.source.endsWith("$"));
  check("2e the regex has no global flag (test() would be stateful)",
    !IPV4_SEARCH_RE.flags.includes("g"), `flags: "${IPV4_SEARCH_RE.flags}"`);
}

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) {
  console.log(`✓ ingest/search hot path: ${passed} assertions passed`);
  process.exit(0);
} else {
  console.log(`✗ ingest/search hot path: ${failures.length} failed, ${passed} passed\n`);
  for (const f of failures.slice(0, 20)) console.log(`  ✗ ${f}`);
  process.exit(1);
}
