/**
 * The Detection Content page: a toggle per curated source.
 *
 * The risk this page carries is not a rendering bug — it is that an operator
 * flips a switch believing they have subscribed to reading material, when what
 * they have actually subscribed to is EXECUTABLE detection content that creates
 * alerts, offenses, notifications and SOAR runs.
 *
 * So the assertions here are mostly about what the page TELLS the operator, and
 * about the wiring that keeps the safety property true no matter what the page
 * says: the toggle must not be able to enable rules, only the source.
 *
 * Source-invariant (React page; no DOM harness in this repo).
 * Usage: npx tsx tests/detection-content-ui.test.ts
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

const page = readFileSync(join(root, "client", "src", "pages", "detection-content.tsx"), "utf8");
const app = readFileSync(join(root, "client", "src", "App.tsx"), "utf8");
// The nav catalogue (sidebar + ⌘K global search) lives in lib/navigation.ts;
// AppShell renders it.
const shell = readFileSync(join(root, "client", "src", "lib", "navigation.ts"), "utf8");
const routes = readFileSync(join(root, "server", "detectionContentRoutes.ts"), "utf8");
const hub = readFileSync(join(root, "server", "detectionContentHub.ts"), "utf8");

console.log("\n=== the page is reachable ===");
ok(/<Route path="\/detection-content" component=\{DetectionsHub\} \/>/.test(app)
  && /path: "\/detection-content"[^\n]*minRole: "admin"/.test(readFileSync(join(root, "client", "src", "pages", "detections-hub.tsx"), "utf8")),
  "the route is registered — as the Rule feeds tab of Detections, for administrators");
ok(/label: "Detection Content", href: "\/detection-content",\s+minRole: "admin"/.test(shell),
  "…and it is in the nav, admin-gated (a feature nobody can find is not delivered)");

console.log("\n=== the toggle drives the catalogue endpoint ===");
ok(/useQuery<CatalogEntry\[\]>\(\{\s*queryKey: \["\/api\/detection-content\/catalog"\],/.test(page),
  "the page lists the curated catalogue");
ok(/apiRequest\(`\/api\/detection-content\/catalog\/\$\{catalogId\}`, "PUT", \{ isEnabled \}\)/.test(page),
  "…and the switch PUTs isEnabled for one catalogue id");
ok(/<Switch/.test(page) && /onCheckedChange=\{\(isEnabled\) => toggle\.mutate/.test(page),
  "…via an actual Switch, not a free-text URL box");
ok(/aria-label=\{`\$\{entry\.isEnabled \? "Disable" : "Enable"\} \$\{entry\.name\}`\}/.test(page),
  "…with an accessible name naming the source it controls");
ok(/queryClient\.invalidateQueries\(\{ queryKey: \["\/api\/detection-content\/catalog"\] \}\)/.test(page),
  "…and the list refetches after a change, so the switch reflects server state");

console.log("\n=== the page states the property that matters, before the switch ===");
ok(/Imported rules arrive disabled/.test(page),
  "the page says plainly that imported rules arrive disabled");
ok(/executable content/.test(page) && /alerts, which drive\s*\n?\s*offenses, notifications and SOAR playbooks/.test(page),
  "…and WHY: a rule is executable content that drives offenses, notifications and SOAR");
ok(page.indexOf("Imported rules arrive disabled") < page.indexOf("<Switch"),
  "…and says it ABOVE the toggles, not in a footnote below them");
ok(/where it came from and under what licence/.test(page),
  "…and mentions that provenance and licence are recorded");
ok(/\{entry\.licence\}/.test(page), "each source shows its licence on the card");

console.log("\n=== the toggle cannot enable rules, only the source ===");
{
  // The load-bearing wiring: whatever the page does, enabling a catalogue entry
  // must create the source with autoEnableRules false.
  const fn = hub.slice(hub.indexOf("export async function setCatalogEnabled"), hub.indexOf("// ── Poll"));
  ok(/autoEnableRules: false,/.test(fn),
    "setCatalogEnabled creates the source with autoEnableRules FALSE");
  ok(!/autoEnableRules: true/.test(fn),
    "…and has no path that sets it true");
  ok(!/autoEnableRules/.test(page),
    "the page cannot set autoEnableRules at all — the toggle is source on/off, nothing more");
  const putRoute = routes.slice(routes.indexOf('app.put("/api/detection-content/catalog/:catalogId"'), routes.indexOf("app.get(\"/api/detection-content/sources\""));
  ok(/z\.object\(\{ isEnabled: z\.boolean\(\) \}\)\.parse\(req\.body\)/.test(putRoute),
    "…and the endpoint accepts ONLY isEnabled, so no extra field can ride along");
}

console.log("\n=== the operator is told what happened, at the moment it happens ===");
ok(/Rules will import DISABLED — review and enable them on the Detection Rules page\./.test(routes),
  "enabling a source returns a message saying rules import disabled and where to review them");
ok(/toast\(\{ title: data\.isEnabled \? "Source enabled" : "Source disabled", description: data\.message \}\)/.test(page),
  "…and the page surfaces that server message rather than inventing its own");

console.log("\n=== operational state is visible, including failure ===");
ok(/Last sync: \{relative\(entry\.lastPolledAt\)\}/.test(page), "the card shows when the source last synced");
ok(/Rules imported: \{entry\.rulesImported\}/.test(page), "…how many rules it has imported");
ok(/last sync failed/.test(page) && /entry\.lastStatus === "error"/.test(page),
  "…and flags a failed sync, so a silently stale source is visible");
ok(/\{entry\.lastError\}/.test(page), "…with the reason");
ok(/Sync now/.test(page) && /\/poll`, "POST"\)/.test(page), "…and offers an immediate sync");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
