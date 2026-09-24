/**
 * The queues remember their view across Back.
 *
 * WHAT THIS REPRODUCES. cases.tsx held its tab, status, priority, search
 * and page in React state only; offenses.tsx held search, status, severity
 * and page the same way. Open a case from a filtered page three, press
 * Back, and the queue was at its defaults, page one — the analyst
 * re-applied the filters after every case, all shift. Nothing was wrong
 * with the filters; nothing remembered them.
 *
 * WHAT IT IS NOW. client/src/lib/queueUrlState.ts encodes a queue's view as
 * a query string (defaults omitted, keys sorted) and decodes one back
 * (missing → default, junk → default, never throws). Both pages read the
 * view from the URL once on mount and write it back on every change,
 * REPLACING the history entry so typing does not fill Back with keystrokes;
 * the "a filter change starts at page one" reset skips its mount run, whose
 * values are the URL's own — including the page Back just restored.
 *
 * HOW IT IS CHECKED. Section 1 drives the round trip with the real specs.
 * Section 2 pins both pages: the initialisers read the URL, every
 * view state starts from it (including the debounced search, or the debounce
 * would fire the reset), the sync effect writes it, the reset is guarded.
 *
 * Run: npx tsx tests/queue-state-survives-back.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";
import {
  decodeQueueState, encodeQueueState, CASE_QUEUE_SPEC, OFFENSE_QUEUE_SPEC,
} from "../client/src/lib/queueUrlState";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

console.log("\n=== 1. the round trip: encode → URL → decode → the same view ===");
{
  const dflt = decodeQueueState("", CASE_QUEUE_SPEC);
  ok(same(dflt, { tab: "active", status: "all", priority: "all", q: "", page: 0 }),
    `an empty query string is the default view  [${JSON.stringify(dflt)}]`);
  ok(encodeQueueState(dflt, CASE_QUEUE_SPEC) === "", "…and the default view encodes to NOTHING — the bare path");

  const view = { tab: "mine", status: "in_progress", priority: "critical", q: "mimikatz host:fs01", page: 2 };
  const qs = encodeQueueState(view, CASE_QUEUE_SPEC);
  ok(qs === "?page=2&priority=critical&q=mimikatz+host%3Afs01&status=in_progress&tab=mine",
    `a changed view is a sorted, encoded query string  [${qs}]`);
  ok(same(decodeQueueState(qs, CASE_QUEUE_SPEC), view), "…which decodes to exactly the view that produced it");
  ok(same(decodeQueueState(qs.slice(1), CASE_QUEUE_SPEC), view), "…with or without the leading ?");

  const partial = encodeQueueState({ ...dflt, page: 3 }, CASE_QUEUE_SPEC);
  ok(partial === "?page=3", `only what changed is carried  [${partial}]`);

  const junk = decodeQueueState("?tab=bogus&page=-1&priority=&q=%20%20&status=weird", CASE_QUEUE_SPEC);
  ok(junk.tab === "active", `an unknown tab is the default, not a blank queue  [${junk.tab}]`);
  ok(junk.page === 0, `a negative page is the default  [${junk.page}]`);
  ok(decodeQueueState("?page=2.5", CASE_QUEUE_SPEC).page === 0 && decodeQueueState("?page=abc", CASE_QUEUE_SPEC).page === 0,
    "…so is a fractional or non-numeric one");
  ok(junk.priority === "all" && junk.q === "", "an empty or blank value is the default");
  ok(junk.status === "weird", "a free-text field without an allowed list keeps its value (the server validates it)");
  ok(same(decodeQueueState("%E0%A4%A", CASE_QUEUE_SPEC), dflt), "a malformed query string never throws — it is the default view");

  const ov = { q: "sshd", status: "investigating", severity: "high", page: 1 };
  const oqs = encodeQueueState(ov, OFFENSE_QUEUE_SPEC);
  ok(oqs === "?page=1&q=sshd&severity=high&status=investigating" && same(decodeQueueState(oqs, OFFENSE_QUEUE_SPEC), ov),
    `the offense queue's spec round-trips too  [${oqs}]`);
  ok(encodeQueueState(decodeQueueState("", OFFENSE_QUEUE_SPEC), OFFENSE_QUEUE_SPEC) === "", "…and its default view is the bare path");
  ok(same(CASE_QUEUE_SPEC.tab.allowed, ["active", "mine", "unassigned", "at_risk", "breached", "all"]),
    "the allowed tabs are the queue's own six");
}

console.log("\n=== 2. both pages read the view on mount and write it on change ===");
for (const [file, spec, pager, fields] of [
  ["client/src/pages/cases.tsx", "CASE_QUEUE_SPEC", "setCasePage", ["queueTab", "statusFilter", "priorityFilter", "search", "casePage", "debouncedSearch"]],
  ["client/src/pages/offenses.tsx", "OFFENSE_QUEUE_SPEC", "setOffensePage", ["searchQuery", "statusFilter", "severityFilter", "offensePage", "debouncedSearch"]],
] as const) {
  const src = stripComments(read(file));
  const short = file.split("/").pop();
  ok(/import \{ [^}]*useSearch[^}]* \} from "wouter";/.test(src), `${short} reads the URL through wouter's useSearch`);
  ok(new RegExp(`const \\[initialView\\] = useState\\(\\(\\) => decodeQueueState\\(searchString, ${spec}\\)\\);`).test(src),
    `…decoded ONCE, on mount, with its own spec`);
  const initFrom = (name: string) => new RegExp(`const \\[${name}, set\\w+\\] = useState(?:<\\w+>)?\\(initialView\\.\\w+(?: as \\w+)?\\);`).test(src);
  for (const f of fields) ok(initFrom(f), `…${f} starts from the URL's value`);
  ok(new RegExp(`syncQueueUrl\\(encodeQueueState\\(\\s*\\{[^}]+\\},\\s*${spec},\\s*\\)\\);`).test(src),
    `…and the view is written back through syncQueueUrl(encodeQueueState(…, ${spec}))`);
  ok(new RegExp(`if \\(!viewSeen\\.current\\) \\{ viewSeen\\.current = true; return; \\}\\s*${pager}\\(0\\);`).test(src),
    `…the page-one reset (${pager}) skips its mount run, so the page Back restored survives`);
  ok(!new RegExp(`useEffect\\(\\(\\) => \\{ ${pager}\\(0\\); \\}, \\[`).test(src), `…and the unguarded ${pager}(0) reset is gone`);
}
{
  const lib = stripComments(read("client/src/lib/queueUrlState.ts"));
  ok(/window\.history\.replaceState\(/.test(lib) && !/history\.pushState\(/.test(lib),
    "the URL is REPLACED, never pushed — typing does not fill Back with keystrokes");
  ok(/if \(window\.location\.search === qs\) return;/.test(lib), "…and an unchanged URL is left alone");
  const readme = read("README.md");
  ok(/the queue remembers itself/i.test(readme) && /Back/.test(readme), "README says so");
}

console.log(`\n${"═".repeat(60)}\n  queue-state-survives-back: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
