/**
 * The alerts selection follows the filter, select-all stops at the bulk limit,
 * and a bulk outcome is not replaced by the next socket toast.
 *
 * WHAT WAS WRONG. siem-alerts.tsx reset the visible count on a filter or
 * search change and left selectedAlertIds alone, so "3 alerts selected" sat
 * over a list that showed none of them and bulk Close closed rows the
 * analyst could no longer see. "Select all" ticked every loaded row, and
 * after a few Load-more pages that exceeds BULK_ALERT_MAX (500) in
 * server/routes.ts — the request came back 400 with nothing done. And
 * use-toast.ts held ONE toast, so the coalesced "N new alerts" notice the
 * page fires from its socket replaced the bulk outcome before it was read.
 *
 * WHAT THIS PINS. Section 1 exercises client/src/lib/alertSelection.ts
 * directly: the intersection keeps only ids still in the list (and returns
 * the same set when nothing dropped), select-all caps at the limit in list
 * order and says it did, and the checkbox reads checked when everything
 * selectable is selected. Section 2 reads BULK_ALERT_MAX from the server's
 * own source and checks the client mirrors it. Section 3 pins the page to
 * the helpers and the toast hook to more than one slot.
 *
 * Run: npx tsx tests/alert-selection-follows-the-filter.test.ts
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";
import { BULK_ALERT_MAX, retainVisibleSelection, selectAllWithin, allSelectableSelected } from "../client/src/lib/alertSelection";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. the set arithmetic ===");
{
  const sel = new Set(["a", "b", "c"]);
  const narrowed = retainVisibleSelection(sel, ["b", "c", "d"]);
  ok(narrowed.size === 2 && narrowed.has("b") && narrowed.has("c") && !narrowed.has("a"),
    "a filter that hides 'a' drops it from the selection and keeps the rest");
  ok(retainVisibleSelection(sel, []).size === 0, "a list that shows nothing leaves nothing selected");
  const same = retainVisibleSelection(sel, ["c", "a", "b", "z"]);
  ok(same === sel, "when every selected id is still shown, the SAME set comes back (no re-render churn)");
  const empty = new Set<string>();
  ok(retainVisibleSelection(empty, ["a"]) === empty, "…and an empty selection stays the same empty set");

  const ids = Array.from({ length: 1203 }, (_, i) => `id-${i}`);
  const all = selectAllWithin(ids, 500);
  ok(all.capped && all.total === 1203 && all.ids.size === 500, `1203 loaded rows select 500 and say so  [${all.ids.size}, capped=${all.capped}]`);
  ok(all.ids.has("id-0") && all.ids.has("id-499") && !all.ids.has("id-500"), "…the first 500 in list order");
  const few = selectAllWithin(ids.slice(0, 12), 500);
  ok(!few.capped && few.ids.size === 12, "12 rows select 12, uncapped");
  ok(selectAllWithin(ids.slice(0, 500), 500).capped === false, "exactly the limit is not capped");

  ok(allSelectableSelected(500, 1203, 500), "with 500 of 1203 selected the box reads checked — everything selectable is");
  ok(allSelectableSelected(12, 12, 500) && !allSelectableSelected(11, 12, 500), "below the limit it is checked only when all rows are");
  ok(!allSelectableSelected(0, 0, 500), "an empty list is never 'all selected'");
}

console.log("\n=== 2. the client's limit is the server's ===");
{
  const routes = read("server/routes.ts");
  const m = /const BULK_ALERT_MAX = (\d+);/.exec(routes);
  ok(!!m, "server/routes.ts declares BULK_ALERT_MAX");
  ok(m && Number(m[1]) === BULK_ALERT_MAX, `…and the client mirrors it  [server ${m?.[1]}, client ${BULK_ALERT_MAX}]`);
  ok(/if \(alertIds\.length > BULK_ALERT_MAX\) return res\.status\(400\)/.test(routes),
    "…which the bulk routes enforce with a 400 — the reason the cap exists");
}

console.log("\n=== 3. the page and the toast hook ===");
{
  const page = read("client/src/pages/siem-alerts.tsx");
  ok(/useEffect\(\(\) => \{\s*setSelectedAlertIds\(\(prev\) => retainVisibleSelection\(prev, filteredAlerts\.map\(\(a: Alert\) => a\.id\)\)\);\s*\}, \[filteredAlerts\]\);/.test(page),
    "whenever the filtered list changes, the selection is narrowed to it");
  ok(/const r = selectAllWithin\(filteredAlerts\.map\(\(a: Alert\) => a\.id\), BULK_ALERT_MAX\);\s*setSelectedAlertIds\(r\.ids\);/.test(page),
    "select-all goes through the capped helper over the FILTERED list");
  ok(/title: `Selected the first \$\{BULK_ALERT_MAX\} of \$\{r\.total\}`/.test(page), "…and says when it capped");
  ok(/checked=\{allSelected\}/.test(page) && /const allSelected = allSelectableSelected\(selectedAlertIds\.size, filteredAlerts\.length, BULK_ALERT_MAX\);/.test(page),
    "the header checkbox reads checked when everything selectable is selected");
  ok(/`Select the first \$\{BULK_ALERT_MAX\} of \$\{filteredAlerts\.length\}`/.test(page), "…and its label says 'the first 500 of N' past the limit");

  const hook = read("client/src/hooks/use-toast.ts");
  const lim = /const TOAST_LIMIT = (\d+)/.exec(hook);
  ok(lim && Number(lim[1]) >= 2, `the toast hook holds more than one toast, so an outcome survives the next notice  [TOAST_LIMIT = ${lim?.[1]}]`);
  ok(/toasts: \[action\.toast, \.\.\.state\.toasts\]\.slice\(0, TOAST_LIMIT\)/.test(hook), "…newest first, oldest dropped");
  const viewport = read("client/src/components/ui/toast.tsx");
  ok(/flex-col/.test(viewport), "…and the viewport stacks them");
}

console.log("\n=== 4. README ===");
{
  const readme = read("README.md");
  ok(/\*\*The selection follows the filter\*\*/.test(readme), "README's SIEM Alerts row says the selection follows the filter and select-all stops at the limit");
}

console.log(`\n=== alert-selection-follows-the-filter: ${passed} passed, ${failed} failed ===`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
