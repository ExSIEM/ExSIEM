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

console.log("\n=== 1. the four mutations close, reset and report in onSuccess ===");
ok(/mutationFn: \(data: any\) => apiJson\('\/api\/iocs', 'POST', data\),\s*onSuccess: \(_created, data: any\) => \{\s*queryClient\.invalidateQueries\(\{ queryKey: \['\/api\/iocs'\] \}\);\s*resetIocDialog\(\);\s*toast\(\{ title: "IOC Added", description: `Successfully added \$\{data\.type\} indicator: \$\{data\.value\}` \}\);/.test(src),
  "create IOC: onSuccess resets the dialog and toasts what was added");
ok(/mutationFn: \(\{ id, data \}: \{ id: string; data: any \}\) => apiJson\(`\/api\/iocs\/\$\{id\}`, 'PATCH', data\),\s*onSuccess: \(_updated, \{ data \}\) => \{\s*queryClient\.invalidateQueries\(\{ queryKey: \['\/api\/iocs'\] \}\);\s*resetIocDialog\(\);\s*toast\(\{ title: "IOC Updated"/.test(src),
  "update IOC: onSuccess resets the dialog and toasts what was updated");
ok(/mutationFn: \(data: any\) => apiJson\('\/api\/reference-sets', 'POST', data\),\s*onSuccess: \(_created, data: any\) => \{\s*queryClient\.invalidateQueries\(\{ queryKey: \['\/api\/reference-sets'\] \}\);\s*resetRefSetDialog\(\);\s*toast\(\{ title: "Reference Set Created"/.test(src),
  "create reference set: onSuccess resets the dialog and toasts");
ok(/mutationFn: \(\{ id, data \}: \{ id: string; data: any \}\) => apiJson\(`\/api\/reference-sets\/\$\{id\}`, 'PATCH', data\),\s*onSuccess: \(_updated, \{ data \}\) => \{\s*queryClient\.invalidateQueries\(\{ queryKey: \['\/api\/reference-sets'\] \}\);\s*resetRefSetDialog\(\);\s*toast\(\{ title: "Reference Set Updated"/.test(src),
  "update reference set: onSuccess resets the dialog and toasts");
ok(/const resetIocDialog = \(\) => \{\s*setNewIOC\(\{ type: "IP", confidence: 80, threatLevel: "medium", isActive: true, tlp: "white", tags: \[\] \}\);\s*setEditingIOC\(null\);\s*setShowAddIOC\(false\);\s*\};/.test(src)
  && /const resetRefSetDialog = \(\) => \{\s*setNewRefSet\(\{ category: "General", isPublic: false, tags: \[\] \}\);\s*setEditingRefSet\(null\);\s*setShowAddRefSet\(false\);\s*\};/.test(src),
  "the two reset helpers clear the form, the editing record and the dialog");

console.log("\n=== 2. the handlers no longer report or reset before the answer ===");
{
  const a = body("addIOC"), b = body("addRefSet");
  ok(a.length > 0 && b.length > 0, "both handlers found");
  ok(/createIocMutation\.mutate\(payload\);/.test(a) && !/toast\(\{\s*title: editingIOC/.test(a) && !/setShowAddIOC\(false\)/.test(a) && !/setNewIOC\(/.test(a),
    "addIOC only validates and mutates — no success toast, no close, no reset");
  ok(/createRefSetMutation\.mutate\(payload\);/.test(b) && !/toast\(\{\s*title: editingRefSet/.test(b) && !/setShowAddRefSet\(false\)/.test(b) && !/setNewRefSet\(/.test(b),
    "addRefSet only validates and mutates — no success toast, no close, no reset");
  ok(/title: "Missing Information"/.test(a) && /title: "Missing Information"/.test(b), "…their validation toasts remain (those ARE known before sending)");
}

console.log(`\n${"═".repeat(60)}\n  ioc-dialog-waits-for-the-server: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
