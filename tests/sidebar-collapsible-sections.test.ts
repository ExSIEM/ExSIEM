/**
 * Sidebar sections are collapsible groups, not a flat wall of tabs.
 *
 * Nine sections × ~60 items rendered flat made the left nav unusably long — the
 * change that fixed it makes every section header a real expand/collapse button
 * (the way other SIEM consoles group their nav). These assertions pin the parts
 * that would silently regress to the old wall:
 *
 *   1. items render only when their section is open (`isOpen && …`);
 *   2. the header is an actual <button> carrying aria-expanded, not a <p> that
 *      happens to have an onClick;
 *   3. the group holding the ACTIVE route auto-expands, so navigation via ⌘K or
 *      a deep link can never land on a page whose sidebar item is hidden;
 *   4. the icon rail (collapsed sidebar) is exempt — it has no headers to
 *      click, so it must keep showing every icon;
 *   5. the open/closed choice is persisted, and OPERATIONS is the one group
 *      open by default on a fresh browser;
 *   6. a collapsed OPERATIONS group still surfaces the critical-offense count
 *      on its header — collapsing must not hide active criticals.
 *
 * Source-invariant (React component; no DOM harness in this repo).
 * Usage: npx tsx tests/sidebar-collapsible-sections.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const shell = readFileSync(join(root, "client", "src", "components", "AppShell.tsx"), "utf8");

console.log("\n=== sections collapse (the wall of tabs stays gone) ===");
ok(/\{isOpen && section\.items\.map\(/.test(shell),
  "nav items render only when their section is open");
ok(/<button\s+type="button"\s+onClick=\{\(\) => toggleSection\(section\.label\)\}\s+aria-expanded=\{isOpen\}/.test(shell),
  "the section header is a real <button> with aria-expanded, not a decorated <p>");
ok(/ChevronDown className=\{cn\(\s*"h-3 w-3 shrink-0 transition-transform[^"]*",\s*!isOpen && "-rotate-90",/.test(shell),
  "…with a chevron that signals open/closed state");

console.log("\n=== the active page's group can never be hidden ===");
ok(/const activeSectionLabel = visibleSections\.find\(\(s\) =>\s*s\.items\.some\(\(i\) => location === i\.href \|\| location\.startsWith\(i\.href \+ "\/"\)\),\s*\)\?\.label;/.test(shell),
  "the section holding the current route is identified from the live location");
ok(/if \(!activeSectionLabel\) return;\s*setOpenSections\(\(prev\) => \(prev\[activeSectionLabel\] \? prev : \{ \.\.\.prev, \[activeSectionLabel\]: true \}\)\);/.test(shell),
  "…and is auto-expanded, so ⌘K search and deep links never land behind a collapsed header");

console.log("\n=== the icon rail is exempt ===");
ok(/const isOpen = collapsed \? true : \(openSections\[section\.label\] \?\? false\);/.test(shell),
  "the collapsed icon rail shows every icon (grouping applies to the expanded sidebar only)");

console.log("\n=== choices persist; sane fresh-browser default ===");
ok(/const OPEN_SECTIONS_KEY = "sidebar-open-sections";/.test(shell) &&
   /localStorage\.setItem\(OPEN_SECTIONS_KEY, JSON\.stringify\(next\)\)/.test(shell) &&
   /localStorage\.getItem\(OPEN_SECTIONS_KEY\)/.test(shell),
  "explicit open/close choices persist across sessions (own key, read back on mount)");
ok(/const DEFAULT_OPEN: Record<string, boolean> = \{ OPERATIONS: true \};/.test(shell),
  "a fresh browser opens exactly OPERATIONS — everything else is one click away");

console.log("\n=== collapsing never hides active criticals ===");
ok(/const hasCriticalBadge = section\.items\.some\(\(i\) => i\.badge === "critical"\);/.test(shell) &&
   /\{!isOpen && hasCriticalBadge && criticalCount > 0 \?/.test(shell),
  "a closed section containing the offense badge shows the critical count on its header");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
