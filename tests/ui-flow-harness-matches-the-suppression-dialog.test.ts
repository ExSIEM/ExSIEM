/** ExSIEM — release regression test. */
/**
 * The shipped UI-flow harness (tools/ui-flow-tests.mjs, `npm run verify:ui`)
 * drives the suppression dialog the page actually renders.
 *
 * WHAT WAS WRONG (Assessment 110 leftover). The harness looked for the FIELD
 * control as the first `input[list]` and the VALUE control as the second. The
 * field became a Select over the engine's closed field set (B53-UI-001), so the
 * dialog holds ONE `input[list]` (the value) and the harness timed out on
 * `input[list]`.nth(1) — the shipped verifier could not verify anything past
 * its first flow. It also hard-coded a Chromium revision path and :5000.
 *
 * WHAT THIS PINS, from both sources: the harness opens the field Select by the
 * data-testid the page renders, picks a field that has value suggestions, takes
 * the operator Select as the next combobox, and the value as the dialog's only
 * `input[list]`; the page renders exactly that shape. Run against a built
 * server the harness passed 13/13 (see the commit); this gate keeps the two
 * files from drifting apart again without needing a browser.
 */
import { readFileSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const tool = read("tools/ui-flow-tests.mjs");
const page = read("client/src/pages/suppression-rules.tsx");
const opts = read("client/src/lib/ruleBuilderOptions.ts");

console.log("\n1. the page's condition row");
const createDialog = page.slice(page.indexOf("{/* Create Rule Dialog */}"), page.indexOf("</DialogContent>", page.indexOf("{/* Create Rule Dialog */}")));
const row = createDialog.slice(createDialog.indexOf("formData.conditions.map("));
ok(/data-testid=\{`suppression-field-\$\{idx\}`\}/.test(row), "the field control is a SelectTrigger with data-testid suppression-field-<idx>");
const fieldSel = row.indexOf("<Select"), opSel = row.indexOf("<Select", fieldSel + 1), combo = row.indexOf("<ComboboxInput");
ok(fieldSel >= 0 && opSel > fieldSel && combo > opSel, "field Select, then operator Select, then the value ComboboxInput");
ok((createDialog.match(/<ComboboxInput/g) || []).length === 1, "the create dialog renders one ComboboxInput (the only input[list])");
ok(/^\s*level:\s*\[[^\]]*"debug"/m.test(opts) && /value: "level"/.test(opts.slice(opts.indexOf("SUPPRESSION_FIELDS"), opts.indexOf("];", opts.indexOf("SUPPRESSION_FIELDS")))),
  "`level` is a suppression field with value suggestions including `debug`");

console.log("\n2. the harness drives that shape");
ok(/locator\('\[data-testid="suppression-field-0"\]'\)/.test(tool), "it opens the field Select by its data-testid");
ok(/filter\(\{ hasText: \/\^level\\b\/ \}\)/.test(tool) && /valueInput\.fill\("debug"\)/.test(tool), "it picks `level` and fills a value the field suggests");
ok(/following-sibling::button\[@role="combobox"\]\[1\]/.test(tool), "the operator is the next combobox after the field");
ok(/const valueInput = dialog\.locator\('input\[list\]'\)\.first\(\);/.test(tool), "the value is the dialog's first (only) input[list]");
ok(!/input\[list\]'\)\.nth\(1\)/.test(tool) && !/const fieldInput = dialog\.locator\('input\[list\]'\)/.test(tool), "no stale input[list] field / nth(1) value selectors");
ok(/process\.env\.EXSIEM_BASE/.test(tool) && !/chromium-1194/.test(tool), "the server address and Chromium binary are not hard-coded to one machine");

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
