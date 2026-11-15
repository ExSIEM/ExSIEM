/**
 * The IOC and reference-set dialogs close, reset and report success only
 * after the server has answered.
 *
 * WHAT THIS REPRODUCES. ioc-management.tsx's addIOC and addRefSet called
 * .mutate(), then IMMEDIATELY reset the form, closed the dialog and toasted
 * "IOC Added" / "IOC Updated" / "Reference Set Created" / "Reference Set
 * Updated". The four mutations had only error toasts. On a 400 or 409 the
 * analyst saw success, then failure, and the typed values were already
 * gone.
 *
 * WHAT IT IS NOW. Each mutation's onSuccess closes, resets (resetIocDialog /
 * resetRefSetDialog) and toasts, naming what was saved from the request it
 * sent; the handlers validate and mutate, nothing more.
 *
 * Run: npx tsx tests/ioc-dialog-waits-for-the-server.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const src = stripComments(readFileSync(join(ROOT, "client/src/pages/ioc-management.tsx"), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
/** The handler body from its declaration to the next top-level `const` at the same indent. */
function body(name: string): string {
  const at = src.indexOf(`const ${name} = () => {`);
  if (at < 0) return "";
  const end = src.indexOf("\n  const ", at + 10);
  return src.slice(at, end < 0 ? undefined : end);
}

console.log("\n=== 1. the mutations close, reset and report in onSuccess ===");
ok(/mutationFn: \(data: any\) => apiJson\('\/api\/iocs', 'POST', data\),\s*onSuccess: \(_created, data: any\) => \{\s*queryClient\.invalidateQueries\(\{ queryKey: \['\/api\/iocs'\] \}\);\s*resetIocDialog\(\);\s*toast\(\{ title: "IOC Added", description: `Successfully added \$\{data\.type\} indicator: \$\{data\.value\}` \}\);/.test(src),
  "create IOC: onSuccess resets the dialog and toasts what was added");
ok(/mutationFn: \(\{ id, data \}: \{ id: string; data: any \}\) => apiJson\(`\/api\/iocs\/\$\{id\}`, 'PATCH', data\),\s*onSuccess: \(_updated, \{ data \}\) => \{\s*queryClient\.invalidateQueries\(\{ queryKey: \['\/api\/iocs'\] \}\);\s*resetIocDialog\(\);\s*toast\(\{ title: "IOC Updated"/.test(src),
  "update IOC: onSuccess resets the dialog and toasts what was updated");
// Reference sets are edited by the Reference Sets screen, embedded here as a
// tab; this page no longer has a second editor to keep honest. That screen's
// save closes its form in onSuccess, and toasts the failure otherwise.
{
  const rs = stripComments(readFileSync(join(ROOT, "client/src/pages/reference-sets.tsx"), "utf8"));
  ok(/<ReferenceSetsPage embedded \/>/.test(src) && !/apiJson\('\/api\/reference-sets', 'POST'/.test(src) && !/setShowAddRefSet/.test(src),
    "reference sets: this page embeds the one editor and has none of its own");
  ok(/const saveSet = useMutation\(\{[\s\S]{0,600}?onSuccess: \(row, vars\) => \{\s*invalidateAll\(\);\s*setShowForm\(false\);\s*setEditing\(null\);/.test(rs) && /title: "Could not save reference set"/.test(rs),
    "…and that editor closes its form only when the server has answered");
}
ok(/const resetIocDialog = \(\) => \{\s*setNewIOC\(\{ type: "IP", confidence: 80, threatLevel: "medium", isActive: true, tlp: "white", tags: \[\] \}\);\s*setEditingIOC\(null\);\s*setShowAddIOC\(false\);\s*\};/.test(src),
  "the reset helper clears the form, the editing record and the dialog");

console.log("\n=== 2. the handlers no longer report or reset before the answer ===");
{
  const a = body("addIOC");
  ok(a.length > 0, "the handler is found");
  ok(/createIocMutation\.mutate\(payload\);/.test(a) && !/toast\(\{\s*title: editingIOC/.test(a) && !/setShowAddIOC\(false\)/.test(a) && !/setNewIOC\(/.test(a),
    "addIOC only validates and mutates — no success toast, no close, no reset");
  ok(/title: "Missing Information"/.test(a), "…its validation toast remains (that IS known before sending)");
}

console.log(`\n${"═".repeat(60)}\n  ioc-dialog-waits-for-the-server: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
