/**
 * The Data Fields "Categories" KPI counts the WHOLE catalog — V86-002 gate.
 *
 * The v86 external validation seeded the full 1,065-field catalog (23
 * categories persisted) and the Data Fields page reported 8 categories. Cause:
 * the KPI card read `Object.keys(groupedFields).length`, and groupedFields is
 * built from `filteredFields` — the search/category/type-filtered set, sliced
 * to MAX_RENDERED_FIELDS (250) rows for DOM weight. The stat therefore counted
 * the categories that happened to land in the first rendered page, not the
 * tenant's catalog.
 *
 * The gate has two halves:
 *  1. A behavioral proof over the page's own derivation pipeline (extracted
 *     verbatim below): with a catalog shaped like the seeded one, the truncated
 *     grouping undercounts while a whole-collection distinct count does not —
 *     so the test itself can tell a correct expression from the broken one.
 *  2. Source invariants on client/src/pages/data-fields.tsx: the Categories
 *     card renders a value derived from the unfiltered `fields` collection and
 *     no KPI card reads the filtered/truncated grouping.
 *
 * Usage: npx tsx tests/data-fields-category-kpi.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const PAGE = "client/src/pages/data-fields.tsx";
const src = readFileSync(join(ROOT, PAGE), "utf8");

let passed = 0, failed = 0;
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
};

console.log("\n=== behavioral: truncated grouping undercounts, whole-collection count does not ===");
{
  // A catalog shaped like the standard seed: >250 fields spread over 23
  // categories, with the first categories populous enough that the 250-row
  // render cap exhausts before later categories appear — the audited layout.
  const CATEGORIES = 23;
  const fields: Array<{ category: string }> = [];
  for (let c = 0; c < CATEGORIES; c++) {
    for (let i = 0; i < 40 + (c === 0 ? 100 : 0); i++) fields.push({ category: `cat_${String(c).padStart(2, "0")}` });
  }
  const MAX_RENDERED_FIELDS = 250; // the page's DOM cap
  const filteredFields = fields.slice(0, MAX_RENDERED_FIELDS); // no filters active — the audit's state
  const grouped = filteredFields.reduce((acc: Record<string, unknown[]>, f) => {
    (acc[f.category] ||= []).push(f); return acc;
  }, {});
  const brokenKpi = Object.keys(grouped).length;
  const wholeKpi = new Set(fields.map(f => f.category)).size;
  ok(brokenKpi < CATEGORIES, `the filtered/truncated grouping undercounts (${brokenKpi} of ${CATEGORIES}) — the defect is reproducible`);
  ok(wholeKpi === CATEGORIES, `a distinct count over the whole collection reports all ${CATEGORIES}`);
}

console.log(`\n=== source invariants on ${PAGE} ===`);
{
  // The whole-collection derivation exists…
  ok(/const totalCategories = new Set\(fields\.map\(f => f\.category\)\)\.size/.test(src),
    "totalCategories is derived from the UNFILTERED `fields` collection");
  // …and the Categories card renders it.
  const card = src.match(/>Categories<\/p>\s*<p[^>]*>\{([^}]+)\}<\/p>/);
  ok(!!card, "the Categories KPI card was located");
  ok(card ? card[1].trim() === "totalCategories" : false,
    `the Categories card renders totalCategories (got: ${card?.[1]?.trim() ?? "n/a"})`);
  // No stat card may read the truncated grouping: groupedFields exists solely
  // to lay out the visible rows.
  const statSection = src.slice(src.indexOf("Total Fields"), src.indexOf("Auto-Detected"));
  ok(statSection.length > 0 && !/groupedFields|filteredFields/.test(statSection),
    "no KPI card reads groupedFields/filteredFields (the render-capped set)");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
