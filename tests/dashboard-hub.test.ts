/**
 * The Dashboard Hub: one landing zone that lists every built-in dashboard,
 * the user's custom dashboards, and the create-your-own flow — with real model
 * inference when a model is configured.
 *
 * Three contracts pinned here:
 *
 * 1. THE HUB DOES NOT RE-LIST THE BUILT-INS. Every dashboard page is flagged
 *    `dashboard: true` in navigation.ts and listed by the DASHBOARD HUB
 *    sidebar section. The hub page used to render the same entries again as
 *    a "Built-in dashboards" gallery — under a tab strip that listed them a
 *    third time — and beta testers reported every dashboard button appearing
 *    three times. The hub now holds what only it can (the dashboards you
 *    build) and says where the built-ins are. (Changed deliberately with that
 *    fix: this contract used to require the gallery. The rendered count is
 *    tests/hub-buttons-appear-once.test.ts.)
 *
 * 2. AI GENERATION IS MODEL-FIRST AND HONEST. generateDashboardFromPrompt
 *    tries aiModelProvider.chat() through aiDashboardGenerator before the
 *    rule-based keyword fallback, and each path reports itself truthfully:
 *    modelInvoked true with the model's name, or false with
 *    generatedBy:"rule-based". Both generators behind this endpoint used to
 *    CLAIM to be AI while running keyword matching, and one invented a token
 *    count (prompt.length * 0.2) for inference that never ran.
 *
 * 3. THE MODEL CANNOT SMUGGLE AN UNRENDERABLE WIDGET. Every widget type the
 *    generator offers the model is read back against the client's actual
 *    renderer (DashboardWidget.tsx); a type the switch does not handle shows a
 *    dead "Widget: <type>" placeholder, so the whitelist must be a subset of
 *    what renders — checked against the renderer's source, not a copy.
 *
 * Run: npx tsx tests/dashboard-hub.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import { readRouteSource } from "./_route-source";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✓ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

const nav = read("client/src/lib/navigation.ts");
const hub = read("client/src/pages/custom-dashboards.tsx");
const app = read("client/src/App.tsx");
const routes = readRouteSource();
const gen = read("server/aiDashboardGenerator.ts");
const renderer = read("client/src/components/DashboardWidget.tsx");

console.log("\n=== the hub does not re-list the built-in dashboards ===");
ok(/dashboard\?: true;/.test(nav), "NavItem declares the `dashboard` flag");
// Every dashboard-type page must carry the flag — it is what files the page
// under the DASHBOARD HUB sidebar section (tests/dashboard-section-nav.test.ts).
for (const href of [
  "/dashboard", "/soc-command-center", "/executive-dashboard", "/roi-dashboard",
  "/operations", "/security-dashboard", "/observability", "/soc-metrics",
  "/fleet-dashboard", "/backup-dashboard",
]) {
  ok(new RegExp(`href: "${href}",[^\\n]*dashboard: true`).test(nav),
    `${href} is flagged as a dashboard`);
}
ok(/label: "Dashboard Hub", href: "\/custom-dashboards"/.test(nav),
  "the nav entry is named Dashboard Hub");

const hubCode = hub.replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
ok(!/from "@\/lib\/navigation"/.test(hubCode),
  "the hub takes no list of pages from the navigation catalog — the sidebar lists them");
ok(!/Built-in dashboards/.test(hubCode) && !/card-builtin/.test(hubCode),
  "no built-in gallery on the hub (it repeated the sidebar section a second time, the tab strip a third)");
// The built-in views are now the hub screen's other tabs and two more sidebar
// screens (pages/dashboards-hub.tsx, metrics-hub.tsx, operations-hub.tsx); the
// hub still says where they are, and still does not list them itself.
ok(/built-in views are the other tabs here,\s+and under Executive &amp; Metrics and Operations in the sidebar/.test(hub),
  "…and the hub says where the built-in views are, so nothing is hidden by the change");
ok(/<Route path="\/dashboards" component=\{DashboardsHub\}/.test(app) && /alsoAt: \["\/dashboards"\]/.test(readFileSync(join(ROOT, "client/src/pages/dashboards-hub.tsx"), "utf8")),
  "/dashboards is routed to the hub");

console.log("\n=== AI generation is model-first and honest ===");
const gdfAt = routes.indexOf("async function generateDashboardFromPrompt");
ok(gdfAt >= 0, "generateDashboardFromPrompt exists");
const gdfBody = routes.slice(gdfAt, gdfAt + 3000);
ok(/const modeled = await generateDashboardWithModel\(prompt, tenantId, userId\)/.test(gdfBody),
  "the model path runs before the rule-based fallback");
ok(/modelInvoked: true,\s*\n\s*generatedBy: modeled\.modelUsed/.test(gdfBody),
  "a model-designed dashboard reports modelInvoked with the model's name");
ok(/tokensUsed: null as number \| null/.test(gdfBody),
  "an unmeasured token count is null — never invented");
ok(/generatedBy: 'rule-based'/.test(routes.slice(gdfAt, gdfAt + 5000)),
  "the fallback still declares itself rule-based");
ok(/aiModelProvider\.chat\(/.test(gen),
  "inference goes through aiModelProvider.chat (tenant models, local or API, ACL/budget governed)");
// Scope the assertion to the chat() ARGUMENT OBJECT and look for each property
// independently. This used to be /tenantId,\s*\n\s*userId/ — which required the
// two to sit on adjacent lines, so 2.1190.0 turned it red by inserting `taskType`
// and a comment between them, with the call still tenant- and user-scoped. A pin
// that fails on formatting is a pin that gets edited to pass rather than read.
const chatAt = gen.indexOf("await aiModelProvider.chat(");
const chatCall = chatAt >= 0 ? gen.slice(chatAt, chatAt + 1200) : "";
ok(/(^|[\s{,])tenantId[,:]/.test(chatCall), "the call is tenant-scoped");
ok(/(^|[\s{,])userId:/.test(chatCall), "the call is user-scoped");
// And it must NAME its task, or the per-user task allowlist has nothing to check:
// chat() skipped isTaskAllowedForUser entirely for a call with no taskType, which
// let a log_search-only analyst reach a model here (v79 V79-CR-002).
ok(/taskType:\s*["']dashboard_generation["']/.test(chatCall),
  "the call names its task, so the per-user task allowlist governs it");
ok(/return null;/.test(gen) && /catch \(err/.test(gen),
  "no model / failed inference returns null (clean fallback), never a throw to the route");

console.log("\n=== the model cannot smuggle an unrenderable widget ===");
// Read the renderer's ground truth: NEW_WIDGET_TYPES entries plus the legacy
// case labels in renderLegacyContent.
const rendered = new Set<string>();
const nwAt = renderer.indexOf("const NEW_WIDGET_TYPES = new Set([");
ok(nwAt >= 0, "the renderer's NEW_WIDGET_TYPES set is present");
for (const m of renderer.slice(nwAt, renderer.indexOf("]);", nwAt)).matchAll(/"([a-z0-9_-]+)"/gi)) {
  rendered.add(m[1]);
}
const legacyAt = renderer.indexOf("function renderLegacyContent");
for (const m of renderer.slice(legacyAt).matchAll(/case "([a-z0-9_-]+)":/gi)) {
  rendered.add(m[1]);
}
ok(rendered.size >= 15, `renderer handles ${rendered.size} widget types`);

const offered: string[] = [];
const wdAt = gen.indexOf("const WIDGET_DEFAULTS");
for (const m of gen.slice(wdAt, gen.indexOf("};", wdAt)).matchAll(/"([a-z0-9_-]+)":\s*\{ w:/gi)) {
  offered.push(m[1]);
}
ok(offered.length >= 15, `the generator offers ${offered.length} widget types to the model`);
const unrenderable = offered.filter((t) => !rendered.has(t));
ok(unrenderable.length === 0,
  `every offered type is one the renderer draws${unrenderable.length ? ` (NOT: ${unrenderable.join(", ")})` : ""}`);

// And the validator must actually drop what is not in the whitelist, clamp
// sizes, and compute positions itself — the model must never place widgets.
ok(/if \(!defaults\) continue;/.test(gen), "an unknown widgetType is dropped, not stored");
ok(/\[3, 4, 6, 8, 12\]\.includes\(/.test(gen) && /\[2, 3, 4, 5, 6\]\.includes\(/.test(gen),
  "widget sizes are clamped to the grid's legal values");
ok(/if \(curX \+ width > 12\)/.test(gen),
  "positions come from the server's 12-column cursor, not from the model");
ok(/CONFIG_KEYS\.has\(k\)/.test(gen), "configuration keys are whitelisted");

console.log(`\n${passed} passed, ${failed} failed`);
if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
process.exit(failed > 0 ? 1 : 0);
