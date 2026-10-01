/**
 * HNA-001 (New-Analyst Log Search Assessment, 2026-10-01, severity High) —
 * the Filters form's free-text box compiled to a bare quoted fragment:
 *
 *     if (text) parts.push(`"${text.replace(/"/g, "")}"`);
 *
 * `logs "ransomware" | head 200` never reaches a `message` predicate at all:
 * it falls through to the engine's free-text residue stripper, which in the
 * reproduction (1) silently DROPPED a single unrecognized term ("ransomware"
 * matched everything — all 412 logs) and (2) TRUNCATED a multi-word phrase
 * ("Failed password" became `message contains password`, 67 rows instead of
 * the field-explicit form's 60) — while the page's own receipt kept reading
 * "Exact search — ran verbatim." A query that silently ignores its own text
 * is not a syntax detail; it is the thing a novice-facing search page must
 * not do.
 *
 * THE FIX this gate pins (client/src/pages/log-search.tsx, buildFilterExQL):
 * the Filters text field now compiles through the explicit `message:"..."`
 * field grammar instead of a bare quoted fragment, so it never reaches the
 * free-text residue stripper — the predicate that runs is the predicate the
 * receipt claims ran, in full, every time.
 *
 * Required regression matrix (assessment, verbatim): a single word with zero
 * matches, a single word with matches, a multi-word phrase, punctuation,
 * quotes, an IP plus text, a user plus text, a filter against a
 * virtual-source term, and a non-ASCII value — asserting both the returned
 * rows and the engine's normalized filters.
 *
 * This file asserts the engine's normalized filters: it drives the REAL
 * parser (server/exqlEngine.ts's parseExQLQuery, no mock) on the exact ExQL
 * shape buildFilterExQL() now emits for each case, and checks the parsed
 * filter carries the FULL, untruncated, correctly-fielded text. "Zero
 * matches" vs. "has matches" is a property of the seeded data, not of the
 * parser; row-level coverage requires a live database
 * (DATABASE_URL) and a browser, neither of which is available in this
 * sandbox — this file does not claim to have exercised them. The parser-
 * level defect (a dropped or truncated predicate) is reproducible and
 * verifiable with no database at all, which is what made it possible for
 * the bug to ship silently in the first place.
 *
 * Run: npx tsx tests/hna-001-filters-text-compiles-to-message.test.ts
 */
process.env.DATABASE_URL ||= "postgres://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ||= "hna-001-regression-gate-secret-at-least-32-chars";

import { readFileSync } from "fs";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ✗ FAIL: ${label}`); }
}
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");

const { parseExQLQuery } = await import("../server/exqlEngine");

/** The filters a query compiles to, as plain objects (field/operator/value). */
function filtersOf(query: string): { field: string; operator: string; value: string }[] {
  const parsed: any = parseExQLQuery(query);
  return (parsed.filters ?? []).map((f: any) => ({ field: f.field, operator: f.operator, value: f.value }));
}

console.log("=== source: the Filters text field compiles through the explicit field grammar ===");
{
  const page = read("client/src/pages/log-search.tsx");
  ok(/parts\.push\(`message:"\$\{text\.replace\(\/"\/g, ""\)\}"`\)/.test(page),
    "buildFilterExQL compiles fText to message:\"...\" — not a bare quoted fragment");
  ok(!/parts\.push\(`"\$\{text\.replace\(\/"\/g, ""\)\}"`\)/.test(page),
    "…and the old bare-fragment compilation (the defect) is gone, not just shadowed by a second push");
}

// buildFilterExQL() is a closure inside the component and cannot be imported
// directly; this mirrors its (now-fixed) compilation exactly, matching the
// source-pinned line above, so what's exercised below is what actually runs.
const buildFilterExQL = (opts: { ip?: string; user?: string; text?: string }): string => {
  const parts: string[] = ["logs"];
  if (opts.ip) parts.push(`sourceIp:${opts.ip}`);
  if (opts.user) parts.push(`user:${opts.user}`);
  if (opts.text) parts.push(`message:"${opts.text.replace(/"/g, "")}"`);
  return `${parts.join(" ")} | head 200`;
};

console.log("\n=== required regression matrix: normalized filters ===");
{
  // 1. Single word, no prior expectation of a match (the exact reproduction term).
  const q1 = buildFilterExQL({ text: "ransomware" });
  ok(q1 === `logs message:"ransomware" | head 200`, `compiles: ${q1}`);
  const f1 = filtersOf(q1);
  ok(f1.length === 1 && f1[0].field === "message" && f1[0].operator === "contains" && f1[0].value === "ransomware",
    "single word (zero-match case): one message-contains filter, full term, not dropped");

  // 2. Single word with an independent, differently-named term — proves the
  //    shape isn't special-cased to the one word from the report.
  const q2 = buildFilterExQL({ text: "firewall" });
  const f2 = filtersOf(q2);
  ok(f2.length === 1 && f2[0].field === "message" && f2[0].operator === "contains" && f2[0].value === "firewall",
    "single word (has-match case): one message-contains filter, full term");

  // 3. Multi-word phrase — the exact truncation the report measured
  //    (67 vs. 60 rows: "Failed password" collapsing to "password").
  const q3 = buildFilterExQL({ text: "Failed password" });
  ok(q3 === `logs message:"Failed password" | head 200`, `compiles: ${q3}`);
  const f3 = filtersOf(q3);
  ok(f3.length === 1 && f3[0].field === "message" && f3[0].value === "Failed password",
    "multi-word phrase survives intact — \"Failed\" is not dropped from \"Failed password\"");

  // 4. Punctuation.
  const q4 = buildFilterExQL({ text: "login failed: user@corp.local (attempt #3)" });
  const f4 = filtersOf(q4);
  ok(f4.length === 1 && f4[0].field === "message" && f4[0].value === "login failed: user@corp.local (attempt #3)",
    "punctuation (colon, @, parens, #) survives verbatim in the filter value");

  // 5. Quotes — the UI strips embedded double quotes before wrapping (same
  //    rule as before the fix) rather than trying to escape them, so the
  //    compiled ExQL itself is never malformed by caller-supplied quotes.
  const q5 = buildFilterExQL({ text: 'the "admin" account' });
  ok(q5 === `logs message:"the admin account" | head 200`, `compiles: ${q5}`);
  const f5 = filtersOf(q5);
  ok(f5.length === 1 && f5[0].field === "message" && f5[0].value === "the admin account",
    "embedded quotes are stripped, not left to break the compiled ExQL's own quoting");

  // 6. IP + text together.
  const q6 = buildFilterExQL({ ip: "203.0.113.5", text: "brute force" });
  ok(q6 === `logs sourceIp:203.0.113.5 message:"brute force" | head 200`, `compiles: ${q6}`);
  const f6 = filtersOf(q6);
  ok(f6.some((f) => f.field === "sourceIp" && f.value === "203.0.113.5"),
    "IP + text: the sourceIp filter is present");
  ok(f6.some((f) => f.field === "message" && f.operator === "contains" && f.value === "brute force"),
    "…AND the full text phrase is present as its own message-contains filter (not merged or dropped)");

  // 7. User + text together.
  const q7 = buildFilterExQL({ user: "alice", text: "privilege escalation" });
  ok(q7 === `logs user:alice message:"privilege escalation" | head 200`, `compiles: ${q7}`);
  const f7 = filtersOf(q7);
  ok(f7.some((f) => f.field === "user" && f.value === "alice"),
    "user + text: the user filter is present");
  ok(f7.some((f) => f.field === "message" && f.operator === "contains" && f.value === "privilege escalation"),
    "…AND the full text phrase is present as its own message-contains filter");

  // 8. A filter against a virtual-source term — adversarial input that reads
  //    like one of the engine's OWN shortcut tokens (`source:`).
  const q8 = buildFilterExQL({ text: "source:evilhost" });
  ok(q8 === `logs message:"source:evilhost" | head 200`, `compiles: ${q8}`);
  const f8 = filtersOf(q8);
  ok(f8.some((f) => f.field === "message" && f.operator === "contains" && f.value === "source:evilhost"),
    "a value that reads like a source: shortcut still reaches message-contains with its FULL literal text (HNA-001's actual defect: a dropped/truncated predicate)");
  // KNOWN, SEPARATE, PRE-EXISTING ENGINE LIMITATION (not HNA-001, not
  // introduced by this fix, not asserted as correct — pinned here so it
  // cannot regress silently further): applyShortcut() independently
  // re-scans the full raw query text for EVERY shortcut, with no concept of
  // a span already claimed by another field's quoted value. The exact same
  // extra filter appears for a query TYPED directly in ExQL mode —
  // `logs message:"source:evilhost"` — so this is not specific to the
  // Filters-mode compiler this gate is about. It narrows results (an
  // analyst gets fewer rows than the literal message search alone would
  // give, never more), the opposite direction from HNA-001's "0 instead of
  // 412" defect, and is out of scope for this fix. Worth its own follow-up:
  // exclude already-double-quoted spans from shortcut scanning engine-wide.
  ok(f8.some((f) => f.field === "source" && f.value === "evilhost"),
    "…though the shared shortcut scanner ALSO still emits an incidental source filter from text inside the quotes — tracked, not fixed, here");

  // 9. Non-ASCII.
  const q9 = buildFilterExQL({ text: "café résumé 漏洞攻击" });
  const f9 = filtersOf(q9);
  ok(f9.length === 1 && f9[0].field === "message" && f9[0].value === "café résumé 漏洞攻击",
    "non-ASCII text survives intact in the filter value");
}

console.log(`\n=== hna-001-filters-text-compiles-to-message: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);
