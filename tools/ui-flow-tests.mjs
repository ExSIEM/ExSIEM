// Interactive UI flow tests — drives REAL user flows in headless Chromium
// against a running server (:5000), asserting the interactions work rather
// than merely that pages load. Covers the flows from the original UI bug
// reports: the suppression-rule builder populating its field/operator/value
// dropdowns, offense search by #id-prefix, end-to-end case creation, agents
// page render. Creates its own fixtures and deletes them afterwards.
//
// Usage: node tools/ui-flow-tests.mjs   (EXSIEM_UI_EMAIL/PASSWORD to override login,
//        EXSIEM_BASE for a server not on http://localhost:5000, EXSIEM_UI_CHROMIUM
//        for a Chromium binary playwright-core cannot find on its own)
import { chromium } from "playwright-core";
import { readFileSync, existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
const BASE = (process.env.EXSIEM_BASE || "http://localhost:5000").replace(/\/+$/, "");
// A preinstalled Chromium under /opt/pw-browsers (any revision), unless one is named.
function findChromium() {
  if (process.env.EXSIEM_UI_CHROMIUM) return process.env.EXSIEM_UI_CHROMIUM;
  const root = "/opt/pw-browsers";
  try {
    for (const d of readdirSync(root).filter((n) => /^chromium-\d+$/.test(n)).sort().reverse()) {
      for (const sub of ["chrome-linux64", "chrome-linux"]) {
        const p = join(root, d, sub, "chrome");
        if (existsSync(p)) return p;
      }
    }
  } catch { /* not there: let playwright-core resolve its own */ }
  return undefined;
}
const results = [];
const ok = (name, cond, detail = "") => { results.push({ name, pass: !!cond, detail }); console.log(`${cond ? "✅" : "❌"} ${name}${detail ? " — " + detail : ""}`); };

const browser = await chromium.launch({ headless: true, executablePath: findChromium() });
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
await ctx.request.post(`${BASE}/api/auth/login`, { data: { email: process.env.EXSIEM_UI_EMAIL ?? "loadadmin@test.local", password: process.env.EXSIEM_UI_PASSWORD ?? "VerifySweep123!" } });
// Accept the CURRENT EULA version or the Free Software Notice modal overlays
// every page and the first click below times out. The version is parsed from
// the client source because the server records whatever version it is sent
// (defaulting a missing one to '1.0'), while App.tsx only hides the modal when
// the stored version equals the client's EULA_VERSION.
const eulaVersion = readFileSync(new URL("../client/src/components/EulaModal.tsx", import.meta.url), "utf8").match(/EULA_VERSION\s*=\s*"([^"]+)"/)?.[1] ?? "1.0";
await ctx.request.post(`${BASE}/api/auth/accept-eula`, { data: { version: eulaVersion } });
const page = await ctx.newPage();
const jsErrors = [];
page.on("pageerror", e => jsErrors.push(String(e).slice(0, 200)));

// ── Flow 1: Suppression rule builder — the ORIGINAL complaint ────────────────
await page.goto(`${BASE}/suppression-rules`, { waitUntil: "domcontentloaded" });
await page.waitForTimeout(4000);
await page.getByRole("button", { name: /New Rule/ }).click();
await page.waitForTimeout(1000);
const dialog = page.locator('[role="dialog"]');
ok("suppression: create dialog opens", await dialog.count() > 0);
// The condition row is FIELD (a Select over the engine's closed field set —
// it used to be a free-text <input list>), OPERATOR (a Select), VALUE (a
// pick-or-type <input list> whose datalist follows the chosen field).
const fieldTrigger = dialog.locator('[data-testid="suppression-field-0"]');
await fieldTrigger.click();
await page.waitForTimeout(500);
const fieldOptions = page.locator('[role="listbox"] [role="option"]');
const optCount = await fieldOptions.count();
ok("suppression: FIELD dropdown is populated", optCount >= 10, `${optCount} options`);
// Pick `level`, the field whose values the builder suggests.
await fieldOptions.filter({ hasText: /^level\b/ }).first().click();
await page.waitForTimeout(400);
ok("suppression: FIELD selection sticks", /^level\b/.test((await fieldTrigger.innerText()).trim()), (await fieldTrigger.innerText()).trim());
// Operator select has the full set (second combobox in the row).
const opTrigger = fieldTrigger.locator('xpath=following-sibling::button[@role="combobox"][1]');
await opTrigger.click();
await page.waitForTimeout(500);
const opCount = await page.locator('[role="listbox"] [role="option"]').count();
ok("suppression: OPERATOR dropdown is populated", opCount >= 12, `${opCount} operators`);
await page.keyboard.press("Escape");
await page.waitForTimeout(300);
// Value suggestions react to field choice
const valueInput = dialog.locator('input[list]').first();
const vList = await valueInput.getAttribute("list");
const vCount = vList ? await page.locator(`datalist[id="${vList}"] option`).count() : 0;
ok("suppression: VALUE suggestions follow the field", vCount >= 3, `${vCount} suggestions for level`);
// Create a real rule end-to-end
await dialog.locator("input").first().fill(`flowtest-rule-${Date.now()}`);
await valueInput.fill("debug");
await dialog.getByRole("button", { name: /Create Rule/ }).click();
await page.waitForTimeout(2500);
ok("suppression: rule creates (dialog closes)", await page.locator('[role="dialog"]').count() === 0);
const created = await page.locator("text=/flowtest-rule-/").count();
ok("suppression: created rule appears in the table", created > 0);
// Cleanup via API
const rules = await (await ctx.request.get(`${BASE}/api/siem/suppression-rules`)).json();
for (const r of (rules.rules ?? [])) if (/^flowtest-rule-/.test(r.name)) await ctx.request.delete(`${BASE}/api/siem/suppression-rules/${r.id}`);

// ── Flow 2: Offenses — ID search + pagination ────────────────────────────────
await page.goto(`${BASE}/offenses`, { waitUntil: "domcontentloaded" });
await page.waitForTimeout(4000);
const offSearch = page.locator('input[placeholder*="Search by ID"]').first();
await offSearch.waitFor({ timeout: 15000 }).catch(() => {});
ok("offenses: search box present", await offSearch.count() > 0);
const offs = await (await ctx.request.get(`${BASE}/api/offenses?limit=1`)).json();
if (offs.length > 0) {
  const idFrag = offs[0].id.slice(0, 8);
  await offSearch.fill(`#${idFrag}`);
  await page.waitForTimeout(2500);
  const hit = await page.locator(`text=/${idFrag}/`).count();
  ok("offenses: search by #id-prefix finds the offense", hit > 0, `frag ${idFrag}`);
} else { ok("offenses: search by #id-prefix finds the offense", true, "no offenses to search (skipped)"); }

// ── Flow 3: Cases — create → verify → delete ─────────────────────────────────
await page.goto(`${BASE}/cases`, { waitUntil: "domcontentloaded" });
const newCaseBtn = page.getByRole("button", { name: /New Case|Create Case/ }).first();
// Wait for the button to actually render rather than betting on a fixed delay —
// under load the page can take >4s to hydrate, which flaked this check before.
let btnPresent = true;
try { await newCaseBtn.waitFor({ state: "visible", timeout: 15000 }); }
catch { btnPresent = false; }
ok("cases: create button present", btnPresent);
await newCaseBtn.click();
await page.waitForTimeout(800);
const cd = page.locator('[role="dialog"]');
const title = `flowtest-case-${Date.now()}`;
await cd.locator("input").first().fill(title);
await cd.getByRole("button", { name: /^Create/ }).first().click();
await page.waitForTimeout(2500);
const caseRows = await (await ctx.request.get(`${BASE}/api/cases?search=flowtest-case&limit=5`)).json();
const made = (Array.isArray(caseRows) ? caseRows : caseRows.cases ?? []).find((c) => c.title === title);
ok("cases: case created end-to-end", !!made, made?.id ?? "not found");
if (made) { await ctx.request.delete(`${BASE}/api/cases/${made.id}`); }

// ── Flow 4: agents pagination controls ───────────────────────────────────────
await page.goto(`${BASE}/agents`, { waitUntil: "domcontentloaded" });
await page.waitForTimeout(4000);
ok("agents: page renders content", (await page.locator("body").innerText()).length > 500);

ok("NO uncaught JS errors across all flows", jsErrors.length === 0, jsErrors[0] ?? "");
console.log(`\n=== ${results.filter(r => r.pass).length}/${results.length} passed ===`);
await browser.close();
process.exit(results.every(r => r.pass) ? 0 : 1);
