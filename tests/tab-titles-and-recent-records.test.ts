/**
 * The browser tab is named for what it shows, and the palette's Recent list
 * keeps pages and records apart.
 *
 * WHAT WAS WRONG. No document.title assignment existed anywhere in client/src
 * (client/index.html:6 was the only title), so a case, an offense and Log
 * Search open side by side were three identical tabs. GlobalSearch.tsx:187-191
 * pushed EVERY selection — /cases/<id> included — into one six-slot recents
 * list (searchIndex.ts:147, :159-160), but the Recent group resolves hrefs
 * against the page catalogue (:102-108), so a record never showed there: each
 * record opened from the palette only evicted a page.
 *
 * WHAT THIS PINS. documentTitleFor() (pure) builds "<Page> · <id> · ExSIEM"
 * from the same titleCaseRoute the header uses; AppShell assigns it on every
 * location change. pushRecent() refuses a non-catalogue href; records go to
 * their own list through pushRecentRecord(), deduplicated and capped, and the
 * palette renders "Recent records" as its own group on an empty query, with
 * case and offense hits routed through it. Exercised with a localStorage stub,
 * no DOM.
 *
 * Run: npx tsx tests/tab-titles-and-recent-records.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";

// A localStorage for the recents helpers, before they are imported.
const store = new Map<string, string>();
(globalThis as any).localStorage = {
  getItem: (k: string) => (store.has(k) ? store.get(k)! : null),
  setItem: (k: string, v: string) => { store.set(k, String(v)); },
  removeItem: (k: string) => { store.delete(k); },
};

const { documentTitleFor, recordIdFromPath, shortRecordId } = await import("../client/src/lib/documentTitle");
const { pushRecent, loadRecents, pushRecentRecord, loadRecentRecords, isCatalogHref } = await import("../client/src/lib/searchIndex");

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the tab title ===");
{
  const uuid = "9f3c1a2b-1111-4222-8333-444444444444";
  ok(documentTitleFor(`/cases/${uuid}`) === "Cases · 9f3c1a2b · ExSIEM", `a case: ${documentTitleFor(`/cases/${uuid}`)}`);
  ok(documentTitleFor(`/offenses/${uuid}?tab=notes`) === "Offenses · 9f3c1a2b · ExSIEM", "an offense, with a query string: the id, not the query");
  ok(documentTitleFor("/siem-alerts") === "SIEM Alerts · ExSIEM", "a page, with the header's acronym casing");
  ok(documentTitleFor("/") === "Operations Center · ExSIEM", "the root");
  ok(documentTitleFor("/offenses/new") === "Offenses · ExSIEM", "a sub-page word is not a record id");
  ok(documentTitleFor("/cases/123") === "Cases · 123 · ExSIEM", "a numeric id is one");
  ok(recordIdFromPath("/settings/users") === null && recordIdFromPath("/cases") === null, "no id without a record segment");
  ok(shortRecordId("abc") === "abc" && shortRecordId(uuid) === "9f3c1a2b", "a UUID shortens to 8; a short id stays");
}

console.log("\n=== 2. pages and records are two lists ===");
{
  store.clear();
  ok(isCatalogHref("/offenses") && !isCatalogHref("/offenses/abc"), "the catalogue knows pages, not records");
  pushRecent("/offenses");
  pushRecent("/cases");
  const afterPages = pushRecent("/cases/9f3c1a2b-1111-4222-8333-444444444444");
  ok(JSON.stringify(afterPages) === JSON.stringify(["/cases", "/offenses"]), `a record href is refused by the pages list  [${JSON.stringify(afterPages)}]`);
  ok(JSON.stringify(loadRecents()) === JSON.stringify(["/cases", "/offenses"]), "…and nothing was written for it");

  const rec = (n: number) => ({ kind: "case" as const, href: `/cases/id-${n}`, label: `Case ${n}` });
  for (let i = 1; i <= 7; i++) pushRecentRecord(rec(i));
  const recs = loadRecentRecords();
  ok(recs.length === 6 && recs[0].href === "/cases/id-7" && recs[5].href === "/cases/id-2", `six at most, most recent first  [${recs.map((r) => r.href).join(",")}]`);
  pushRecentRecord(rec(4));
  const dedup = loadRecentRecords();
  ok(dedup[0].href === "/cases/id-4" && dedup.filter((r) => r.href === "/cases/id-4").length === 1 && dedup.length === 6, "re-opening moves a record to the front, once");
  ok(JSON.stringify(loadRecents()) === JSON.stringify(["/cases", "/offenses"]), "…and the pages list is untouched by any of it");
  store.set("exsiem:search-recent-records", JSON.stringify([{ kind: "bogus", href: 1 }, { kind: "offense", href: "/offenses/x", label: "X" }]));
  ok(loadRecentRecords().length === 1 && loadRecentRecords()[0].kind === "offense", "junk in storage is dropped, not rendered");
}

console.log("\n=== 3. the shell and the palette are wired to them ===");
{
  const shell = read("client/src/components/AppShell.tsx");
  ok(/useEffect\(\(\) => \{\s*document\.title = documentTitleFor\(location\);\s*\}, \[location\]\);/.test(shell), "AppShell sets document.title on every location change");
  ok(/const pageLabel = titleCaseRoute\(location\);/.test(shell) && /import \{ titleCaseRoute \} from "\.\/navigation";/.test(read("client/src/lib/documentTitle.ts")),
    "…from the same route-title helper the header uses");
  const other = ["client/src/App.tsx", "client/src/main.tsx"].filter((p) => /document\.title\s*=/.test(read(p)));
  ok(other.length === 0, "no second writer of document.title competes with it");

  const palette = read("client/src/components/GlobalSearch.tsx");
  ok(/onSelect=\{\(\) => goRecord\(\{ kind: "case", href: caseHref\(c\.id\), label: c\.title \}\)\}/.test(palette), "a case hit is remembered as a record");
  ok(/onSelect=\{\(\) => goRecord\(\{ kind: "offense", href: offenseHref\(o\.id\), label: o\.title \}\)\}/.test(palette), "…and so is an offense hit");
  ok(/const goRecord = useCallback\(\(record: RecentRecord\) => \{\s*setRecentRecords\(pushRecentRecord\(record\)\);/.test(palette), "goRecord writes the records list");
  ok(!/onSelect=\{\(\) => go\(caseHref\(c\.id\)\)\}/.test(palette) && !/onSelect=\{\(\) => go\(offenseHref\(o\.id\)\)\}/.test(palette), "…record hits no longer go through the pages path");
  ok(/\{query\.trim\(\) === "" && recentRecords\.length > 0 && \(\s*<CommandGroup heading="Recent records">/.test(palette), "'Recent records' is its own group, shown on an empty query");
  ok(/setRecentRecords\(loadRecentRecords\(\)\);/.test(palette), "…reloaded each time the palette opens");

  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  ok(/\*\*Every tab is named for what it shows\.\*\*/.test(readme) && /\*\*Recent records\*\*/.test(readme), "README says both");
}

console.log(`\n=== tab-titles-and-recent-records: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
