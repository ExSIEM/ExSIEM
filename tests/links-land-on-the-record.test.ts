/**
 * Links that had the record's id in hand land on the record, not on a list.
 *
 * WHAT THIS REPRODUCES.
 *   - dashboard.tsx: every threat event in the feed linked to `/offenses`,
 *     although event.id IS an offense id (the feed is built from offenses in
 *     server/routes.ts) and /offenses/:id is a registered route.
 *   - dashboard.tsx: the "Export Data" quick action navigated to `/offenses`;
 *     /data-export is the page.
 *   - soc-command-center.tsx: "View" on an attack chain navigated to
 *     `/attack-chains`, the unopened list; the page read no deep link.
 *   - attack-chains.tsx: with no offense linked, the details dialog offered
 *     "Link to Offense", which only navigated to `/offenses` — no route links
 *     a chain to an offense.
 *
 * WHAT IT IS NOW. The feed links to /offenses/:id; Export Data opens
 * /data-export; the SOC "View" opens /attack-chains?chain=<id>, and the
 * attack-chains page opens that chain's details once its list has loaded
 * (once per id, so closing the dialog does not reopen it); the button that
 * cannot link reads "Browse Offenses" and says so.
 *
 * Run: npx tsx tests/links-land-on-the-record.test.ts   (no database)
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

console.log("\n=== 1. dashboard.tsx — the threat feed opens the offense; Export Data opens Data Export ===");
{
  const src = read("client/src/pages/dashboard.tsx");
  ok(/<Link key=\{event\.id\} href=\{`\/offenses\/\$\{event\.id\}`\}>/.test(src), "each threat event links to /offenses/<its id>");
  ok(!/<Link key=\{event\.id\} href=\{`\/offenses`\}>/.test(src), "…not to the queue");
  // The dashboard's quick actions are rendered from lib/quickActions.ts now
  // (role-filtered; tests/quick-actions-work.test.ts holds the rest of them).
  const qa = read("client/src/lib/quickActions.ts");
  ok(/\{ id: "export", label: "Export Data", href: "\/data-export",/.test(qa)
    && /visibleQuickActions\("dashboard", canAccess\)/.test(src) && /onClick=\{\(\) => navigate\(a\.href\)\}/.test(src),
    "Export Data navigates to /data-export");
  const routes = read("server/routes.ts");
  ok(/const threatEvents = offenses\.slice\(0, 10\)\.map\(\(offense: any\) => \(\{\s*id: offense\.id,/.test(routes),
    "…the feed's event.id is the offense id (server builds the feed from offenses)");
  const app = read("client/src/App.tsx");
  ok(/path="\/offenses\/:id"/.test(app) && /path="\/data-export"/.test(app), "both target routes are registered");
}

console.log("\n=== 2. soc-command-center.tsx → attack-chains.tsx — View opens THAT chain ===");
{
  const soc = read("client/src/pages/soc-command-center.tsx");
  ok(/onClick=\{\(\) => setLocation\(`\/attack-chains\?chain=\$\{chain\.id\}`\)\}\s*>\s*View/.test(soc), "the SOC chain View carries the chain id");
  ok(!/onClick=\{\(\) => setLocation\("\/attack-chains"\)\}\s*>\s*View/.test(soc), "…and no longer opens the bare list");
  const ac = read("client/src/pages/attack-chains.tsx");
  ok(/const wantedChain = new URLSearchParams\(search\)\.get\("chain"\);/.test(ac), "attack-chains reads ?chain=");
  ok(/if \(!wantedChain \|\| openedFromLink\.current === wantedChain\) return;\s*const hit = chains\.find\(\(c\) => c\.id === wantedChain\);\s*if \(hit\) \{ openedFromLink\.current = wantedChain; setSelectedChain\(hit\); \}/.test(ac),
    "…opens that chain's details once the list has it, once per id");
  ok(/\}, \[wantedChain, chains\]\);/.test(ac), "…and does not depend on the dialog state, so closing it does not reopen it");
  ok(/Browse Offenses/.test(ac) && !/Link to Offense\s*<\/Button>/.test(ac), "the no-offense button says Browse Offenses, not Link to Offense");
}

console.log(`\n${"═".repeat(60)}\n  links-land-on-the-record: ${passed} passed, ${failed} failed\n${"═".repeat(60)}`);
if (failed) { for (const f of failures) console.log(`  ✗ ${f}`); process.exitCode = 1; }
