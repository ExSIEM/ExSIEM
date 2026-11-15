/**
 * Saving an edit closes its dialog — it must not stay open in Create mode.
 *
 * WHAT THIS REPRODUCES. On three pages the create and edit flows share one
 * dialog whose mode is "is there an editing record?". The UPDATE mutation's
 * onSuccess cleared that record (setSelectedRule(null) / setEditingAsset(null)
 * / setEditingRole(null) / setEditingUser(null)) but never closed the dialog
 * or reset its form. So after "Update", the dialog stayed open with the
 * edited fields still in it, retitled "Create Detection Rule" / "Add Network
 * Asset" / "Create New Role" / "Create New User", with a button reading
 * "Create …" — and the submit handler, seeing no editing record, took the
 * CREATE branch. One more click (the natural "did that save?" click)
 * inserted a duplicate record. The create paths already closed and reset;
 * the update paths just never copied that.
 *
 * WHAT IT IS NOW. Each update onSuccess closes its dialog and resets its
 * form exactly as the sibling create onSuccess and the dialog's own
 * onOpenChange(false) do.
 *
 * HOW IT IS CHECKED. Source pins, one per site, each anchored on the
 * mutation's own toast so a partial revert of any one site is caught; and a
 * pin that the dialog still switches mode on the editing record (which is
 * why the close matters).
 *
 * Run: npx tsx tests/edit-dialog-closes-on-save.test.ts   (no database)
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripCommentsUnlessProse } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => stripCommentsUnlessProse(p, readFileSync(join(ROOT, p), "utf8"));

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n=== 1. detection-rules.tsx — Update closes the create/edit dialog and resets the form ===");
{
  const src = read("client/src/pages/detection-rules.tsx");
  ok(/toast\(\{ title: "Rule updated", description: "Detection rule has been updated\." \}\);\s*setSelectedRule\(null\);\s*setIsCreateOpen\(false\);\s*setFormData\(defaultForm\(\)\);/.test(src),
    "updateMutation.onSuccess clears the rule, closes the dialog and resets the form");
  ok(/toast\(\{ title: "Rule created", description: "Detection rule has been created\." \}\);\s*setIsCreateOpen\(false\);\s*setFormData\(defaultForm\(\)\);/.test(src),
    "…the same close the create path already did");
  ok(/<DialogTitle>\{selectedRule \? "Edit Detection Rule" : "Create Detection Rule"\}<\/DialogTitle>/.test(src) && /\{selectedRule \? "Update Rule" : "Create Rule"\}/.test(src),
    "the one dialog still switches mode on selectedRule — which is why clearing it without closing was a Create dialog");
}

console.log("\n=== 2. assets.tsx — Update Asset closes the dialog and resets the form ===");
{
  const src = read("client/src/pages/assets.tsx");
  ok(/queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/network-assets"\] \}\);\s*setEditingAsset\(null\);\s*setAssetDialogOpen\(false\);\s*assetForm\.reset\(\);\s*toast\(\{\s*title: "Success",\s*description: "Asset updated successfully",/.test(src),
    "updateAssetMutation.onSuccess clears the asset, closes the dialog and resets the form");
  ok(/<DialogTitle>\{editingAsset \? "Edit Asset" : "Add Network Asset"\}<\/DialogTitle>/.test(src), "the dialog still switches mode on editingAsset");
}

console.log("\n=== 3. roles.tsx — Update Role and Update User each close their dialog and reset their form ===");
{
  const src = read("client/src/pages/roles.tsx");
  ok(/queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/roles"\] \}\);\s*setEditingRole\(null\);\s*setRoleDialogOpen\(false\);\s*roleForm\.reset\(\);\s*toast\(\{ title: "Success", description: "Role updated successfully" \}\);/.test(src),
    "updateRoleMutation.onSuccess clears the role, closes the dialog and resets the form");
  // The Users tab of this page is the Users screen itself now (users.tsx,
  // embedded), so there is no second user dialog here to keep in step.
  ok(/<UsersPanel embedded \/>/.test(src) && !/apiJson\("\/api\/users", "POST"/.test(src),
    "the page has no user dialog of its own — the Users tab is the Users screen");
  {
    const users = read("client/src/pages/users.tsx");
    ok(/const updateUserMutation = useMutation\(\{[\s\S]{0,400}?setEditingUser\(null\);/.test(users) && /<Dialog open=\{!!editingUser\} onOpenChange=\{\(\) => setEditingUser\(null\)\}>/.test(users),
      "…and that screen's Update User clears the record its dialog is open on");
  }
  ok(/<DialogTitle>\{editingRole \? "Edit Role" : "Create New Role"\}<\/DialogTitle>/.test(src),
    "the role dialog still switches mode on its editing record");
}

console.log(`\n${"═".repeat(60)}\n  edit-dialog-closes-on-save: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
