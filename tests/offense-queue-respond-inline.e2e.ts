/** ExSIEM — release regression test. */
/**
 * The offense queue is where triage starts, and until now an analyst had to
 * open an offense's detail page to contain it or to see where it sits on the
 * kill chain. Each row now has a Respond control that expands, in place, the
 * SOAR Quick Actions panel and the offense's kill chain — so a block, an
 * isolation or a user-disable, and the attack progression, are one click from
 * the queue.
 *
 * This drives the REAL app in Chromium against a booted server:
 *   1. /offenses renders with a seeded offense and a Respond button on its row;
 *   2. the panel is NOT mounted until Respond is clicked (a kill chain is
 *      fetched only for the row an analyst opens, never for the whole page);
 *   3. clicking Respond mounts the SOAR Quick Actions panel (Block IP, Isolate
 *      Host, Disable User) and the kill chain, both scoped to that offense;
 *   4. clicking Respond again collapses it.
 *
 * Also checks the Response Posture tile on the SOC command center and that the
 * attack-path page mounts (its node-action panel is the same SOAR panel).
 *
 * usage: DATABASE_URL=… npx tsx tests/offense-queue-respond-inline.e2e.ts <base-url> <email> <password>
 *        against a running dist/index.js.
 */
import { chromium } from "playwright-core";
import { browserLaunchOptions, withShortTmp, NO_BROWSER_HELP } from "./_browser";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";

const [BASE, EMAIL, PASSWORD] = process.argv.slice(2).filter((a) => !a.startsWith("--"));
if (!BASE || !EMAIL || !PASSWORD) { console.log("usage: npx tsx tests/offense-queue-respond-inline.e2e.ts <base-url> <email> <password>"); process.exit(2); }
let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ── seed: log in over HTTP, mint nothing, create one offense ──
let cookie = "";
async function api(path: string, init: any = {}) {
  const headers: Record<string, string> = { ...(init.headers ?? {}) };
  if (init.json !== undefined) headers["content-type"] = "application/json";
  if (cookie) headers["cookie"] = cookie;
  const res = await fetch(`${BASE}${path}`, { ...init, headers, body: init.json !== undefined ? JSON.stringify(init.json) : init.body });
  const sc = res.headers.getSetCookie?.() ?? [];
  if (sc.length) cookie = sc.map((c) => c.split(";")[0]).join("; ");
  const text = await res.text(); let json: any = null; try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text };
}

const login = await api("/api/auth/login", { method: "POST", json: { email: EMAIL, password: PASSWORD } });
ok(login.status === 200, `signed in as ${EMAIL} (${login.status})`);
// Accept the EULA over HTTP: unaccepted, its modal overlays every page and
// intercepts clicks. (first-run-journey does not accept it.)
const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
const EULA_VERSION = /export const EULA_VERSION = "([^"]+)"/.exec(readFileSync(join(REPO, "client/src/components/EulaModal.tsx"), "utf8"))?.[1] ?? "2.0";
await api("/api/auth/accept-eula", { method: "POST", json: { version: EULA_VERSION } }).catch(() => {});
const created = await api("/api/offenses", { method: "POST", json: {
  title: "Queue Respond render offense", description: "seeded for the inline-respond render check",
  category: "intrusion", severity: "high", source: "e2e",
} });
ok(created.status < 300 && created.json?.id, `seeded an offense (${created.status}, id ${created.json?.id ?? "?"})`);

const launchOpts: any = { args: ["--no-sandbox"] };
Object.assign(launchOpts, browserLaunchOptions(launchOpts.args));
const browser = await withShortTmp((env) => chromium.launch({ ...launchOpts, env: env as Record<string, string> })).catch((e) => { console.error(NO_BROWSER_HELP); throw e; });
const ctx = await browser.newContext({ deviceScaleFactor: 2 });
// carry the session cookie the HTTP login just set
await ctx.addCookies(cookie.split("; ").map((kv) => { const i = kv.indexOf("="); return { name: kv.slice(0, i), value: kv.slice(i + 1), url: BASE }; }));
const page = await ctx.newPage();
const errors: string[] = [];
page.on("pageerror", (e) => errors.push(String(e)));

try {
  await page.goto(`${BASE}/offenses`, { waitUntil: "domcontentloaded", timeout: 30000 });
  const respond = page.locator('[data-testid^="button-respond-"]').first();
  await respond.waitFor({ state: "visible", timeout: 20000 });
  ok(true, "the offense queue rendered with a Respond button on the row");

  ok(await page.locator('[data-testid^="respond-panel-"]').count() === 0, "the response panel is not mounted until Respond is clicked");

  await respond.click();
  const panel = page.locator('[data-testid^="respond-panel-"]').first();
  await panel.waitFor({ state: "visible", timeout: 15000 });
  await page.getByText("SOAR Quick Actions").first().waitFor({ state: "visible", timeout: 15000 });
  ok(true, "clicking Respond mounts the SOAR Quick Actions panel in place");
  for (const verb of ["Block IP", "Isolate Host", "Disable User"]) {
    ok(await panel.getByText(verb, { exact: false }).count() > 0, `…offering ${verb}`);
  }
  await page.locator('[data-testid="offense-kill-chain"]').first().waitFor({ state: "visible", timeout: 20000 }).then(() => ok(true, "…and the offense's kill chain")).catch(() => ok(false, "…and the offense's kill chain (did not render within 20 s)"));
  await page.screenshot({ path: join(tmpdir(), "offense-queue-respond.png"), fullPage: false }).catch(() => {});

  await respond.click();
  await sleep(500);
  ok(await page.locator('[data-testid^="respond-panel-"]').count() === 0, "clicking Respond again collapses the panel");

  ok(errors.length === 0, `no uncaught page errors on the offense queue${errors.length ? `: ${errors.slice(0, 2).join(" | ").slice(0, 200)}` : ""}`);

  // ── the SOC command center's Response Posture tile ──
  console.log("\nResponse Posture tile on the SOC command center");
  errors.length = 0;
  await page.goto(`${BASE}/soc-command-center`, { waitUntil: "domcontentloaded", timeout: 30000 });
  const tile = page.locator('[data-testid="response-posture-tile"]').first();
  await tile.waitFor({ state: "visible", timeout: 20000 }).then(() => ok(true, "the Response Posture tile renders")).catch(() => ok(false, "the Response Posture tile did not render within 20 s"));
  for (const t of ["posture-running", "posture-contained", "posture-success-rate"]) {
    ok(await page.locator(`[data-testid="${t}"]`).count() > 0, `…shows ${t.replace("posture-", "")}`);
  }
  ok(await tile.getByText("Actions in the last 24h").count() > 0, "…and the last-24h containment breakdown");
  ok(errors.length === 0, `no uncaught page errors on the command center${errors.length ? `: ${errors.slice(0, 2).join(" | ").slice(0, 200)}` : ""}`);

  // ── the attack-path page mounts (the node-action panel is the same SOAR panel proven above) ──
  console.log("\nAttack-path page mounts");
  errors.length = 0;
  await page.goto(`${BASE}/attack-path`, { waitUntil: "domcontentloaded", timeout: 30000 });
  await page.getByText("Attack Path", { exact: false }).first().waitFor({ state: "visible", timeout: 20000 }).then(() => ok(true, "the attack-path page rendered")).catch(() => ok(false, "the attack-path page did not render within 20 s"));
  ok(errors.length === 0, `no uncaught page errors on the attack-path page${errors.length ? `: ${errors.slice(0, 2).join(" | ").slice(0, 200)}` : ""}`);
} finally {
  await browser.close();
}
console.log(`\n${failed ? "✗" : "✓"} soc-surfacing-render: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
