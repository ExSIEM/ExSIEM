/**
 * ExSIEM UI click-through E2E — the runtime counterpart to the static button audit.
 *
 * The 2.447.0 "every feature button" audit could only verify controls STATICALLY
 * (its environment couldn't run a browser), so "PASS" meant "a handler is wired",
 * not "it works at runtime". This suite closes that gap: it boots the REAL built
 * server (dist/index.js) against a live Postgres, logs in a superadmin, then drives
 * a headless Chromium across EVERY static route and asserts, per page:
 *
 *   1. React actually mounts (#root is non-empty) — catches blank/oom pages.
 *   2. No uncaught exception (pageerror) — catches "X is not a function" crashes.
 *   3. No ChunkLoadError / failed dynamic import — catches the stale-bundle class
 *      that made feature pages "not load at all".
 *   4. No 5xx from the page's own same-origin API calls — catches broken backends.
 *   5. Safe dialog-opener controls (Create/Add/New/Configure/Import/Export/Filter)
 *      actually DO something when clicked — a dialog/menu opens, a navigation
 *      happens, or at least no console error is thrown. Destructive labels
 *      (Delete/Remove/Terminate/Revoke/Save/Apply/Confirm) are never clicked.
 *
 * Prereqs (the CI job does these):
 *   - DATABASE_URL → a FRESH schema'd database with no users (drizzle-kit push).
 *   - `npm run build` has produced dist/index.js + dist/public.
 *   - A Chromium is available to Puppeteer (npx puppeteer browsers install chrome,
 *     or PUPPETEER_EXECUTABLE_PATH).
 *
 * Run: DATABASE_URL=... npx tsx tests/ui-clickthrough.e2e.ts
 */
import { spawn, type ChildProcess } from "node:child_process";
import { readFileSync } from "node:fs";
import crypto from "node:crypto";
import puppeteer from "puppeteer";

const PORT = Number(process.env.EXSIEM_TEST_PORT ?? 5097);
const BASE = `http://127.0.0.1:${PORT}`;
const ADMIN = { email: "clickthrough@local.test", password: "ClickThru1234!", firstName: "Click", lastName: "Through" };

// Labels we are willing to click (open dialogs / menus / navigate). Never click
// anything that could mutate/destroy shared state.
const SAFE_CLICK = /^(create|add|new|configure|import|export|filter|refresh|view|details|open|generate|preview|test connection|columns|settings)\b/i;
const NEVER_CLICK = /(delete|remove|terminate|revoke|destroy|save|apply|confirm|submit|logout|sign out|deactivate|disable|reset|purge|wipe|drop|revoke all)/i;

let passed = 0, failed = 0;
const failures: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; } else { failed++; failures.push(msg); console.log("  ❌ " + msg); }
};

// ── Extract every static route from App.tsx ────────────────────────────────
function staticRoutes(): string[] {
  const src = readFileSync(new URL("../client/src/App.tsx", import.meta.url), "utf8");
  const routes = new Set<string>();
  for (const m of src.matchAll(/<Route\s+path=["'`]([^"'`]+)["'`]/g)) {
    const p = m[1];
    if (p.includes(":") || p.includes("*")) continue; // skip param/wildcard routes
    routes.add(p);
  }
  routes.add("/"); // dashboard/home
  return [...routes].sort();
}

async function waitForHealth(timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { const r = await fetch(`${BASE}/api/health`); if (r.ok) return true; } catch {}
    await new Promise((r) => setTimeout(r, 1000));
  }
  return false;
}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set (fresh schema'd DB, no users)."); process.exit(2); }

  console.log("Booting dist/index.js …");
  const server: ChildProcess = spawn("node", ["dist/index.js"], {
    env: {
      ...process.env, NODE_ENV: "production", PORT: String(PORT),
      CLUSTER_WORKERS: "1", WEB_CONCURRENCY: "1", EXSIEM_OFFLINE: "true", COOKIE_SECURE: "false",
      SESSION_SECRET: process.env.SESSION_SECRET ?? crypto.randomBytes(24).toString("hex"),
      // Production boot refuses a missing FIELD_ENCRYPTION_KEY, or one equal to
      // SESSION_SECRET (audit L-02) — a real install always has its own; so does this boot.
      FIELD_ENCRYPTION_KEY: process.env.FIELD_ENCRYPTION_KEY ?? crypto.randomBytes(32).toString("hex"),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  // Keep the boot transcript: the first-admin bootstrap token is printed once,
  // at boot, to console.warn (stderr under NODE_ENV=production). Both pipes
  // are drained so a chatty boot can never block the child on a full pipe.
  let bootLog = "";
  const cap = (b: Buffer) => { if (bootLog.length < 4_000_000) bootLog += b.toString(); };
  server.stdout?.on("data", cap); server.stderr?.on("data", cap);
  const shutdown = () => { try { server.kill("SIGTERM"); } catch {} };

  try {
    if (!(await waitForHealth(90_000))) { console.error("Server did not become healthy in 90s"); shutdown(); process.exit(2); }

    // First-install registration (loopback → superadmin), then accept EULA so no modal blocks clicks.
    // Registration requires the bootstrap token, which the server generates
    // and prints lazily on the first GET /api/auth/setup-status of a fresh
    // install (the registration page's own first request). Prime it the way
    // the page does, then read it from the boot transcript (same regex as
    // tests/first-run-journey.mjs; the write can lag the reply).
    await fetch(`${BASE}/api/auth/setup-status`).catch(() => undefined);
    let bootstrapToken: string | undefined;
    for (let i = 0; i < 20 && !bootstrapToken; i++) {
      bootstrapToken = /FIRST-ADMIN BOOTSTRAP TOKEN[^\n]*\n+\s*(\S+)/.exec(bootLog.replace(/\x1b\[[0-9;]*m/g, ""))?.[1];
      if (!bootstrapToken) await new Promise(r => setTimeout(r, 500));
    }
    ok(!!bootstrapToken, "the server printed a FIRST-ADMIN BOOTSTRAP TOKEN at boot");
    let cookie = "";
    const reg = await fetch(`${BASE}/api/auth/register`, {
      method: "POST", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" }, body: JSON.stringify({ ...ADMIN, bootstrapToken }),
    });
    for (const c of reg.headers.getSetCookie?.() ?? []) cookie += (cookie ? "; " : "") + c.split(";")[0];
    ok(reg.ok, `superadmin registration (${reg.status})`);
    // The version MUST be the client's CURRENT one: App.tsx shows the modal
    // unless eulaVersion === EULA_VERSION, and the server defaults a missing
    // version to '1.0' — so accepting with an empty body records a STALE
    // acceptance and the modal stays up for the whole run, letting every
    // "clicked" check pass against the EULA dialog instead of the page's own.
    const eulaSrc = readFileSync(new URL("../client/src/components/EulaModal.tsx", import.meta.url), "utf8");
    const eulaVersion = eulaSrc.match(/EULA_VERSION\s*=\s*"([^"]+)"/)?.[1];
    if (!eulaVersion) { console.error("Could not parse EULA_VERSION from EulaModal.tsx"); shutdown(); process.exit(2); }
    const eulaResp = await fetch(`${BASE}/api/auth/accept-eula`, { method: "POST", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest", cookie }, body: JSON.stringify({ version: eulaVersion }) });
    ok(eulaResp.ok, `EULA v${eulaVersion} accepted (${eulaResp.status}) — modal must not overlay the click-through`);

    // Warm-up. Background seeding (correlation rules, playbooks, the community
    // feed, the backup subsystem) runs AFTER /api/health goes green, so a few
    // heavy endpoints legitimately 500 for the first several seconds of a cold
    // boot. Poll the known-heavy ones until they stop 5xx-ing so the scan measures
    // STEADY STATE — a 5xx that survives this window is then a real defect, not a
    // boot race.
    for (const p of ["/api/community/stats", "/api/backups", "/api/dashboard-stats", "/api/offenses"]) {
      const deadline = Date.now() + 40_000;
      while (Date.now() < deadline) {
        try { const r = await fetch(`${BASE}${p}`, { headers: { cookie } }); if (r.status < 500) break; } catch {}
        await new Promise((r) => setTimeout(r, 2000));
      }
    }

    const browser = await puppeteer.launch({
      headless: true,
      executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || undefined,
      args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"],
    });
    // Seed the session cookie into the browser.
    const page = await browser.newPage();
    await page.setViewport({ width: 1440, height: 900 });
    if (cookie) {
      const [name, value] = cookie.split(";")[0].split("=");
      await page.setCookie({ name, value, domain: "127.0.0.1", path: "/", httpOnly: true });
    }

    const routes = staticRoutes();
    console.log(`\nDriving ${routes.length} routes …\n`);
    const matrix: { route: string; errs: string[]; clicked: number }[] = [];

    for (const route of routes) {
      const errs: string[] = [];
      const onConsole = (m: any) => { if (m.type() === "error") { const t = m.text(); if (!/upgrade-insecure-requests|Content Security Policy/.test(t)) errs.push("console: " + t.slice(0, 200)); } };
      const onPageErr = (e: any) => errs.push("pageerror: " + String(e?.message || e).slice(0, 200));
      const onResp = (r: any) => { try { const u = new URL(r.url()); if (u.host === `127.0.0.1:${PORT}` && u.pathname.startsWith("/api/") && r.status() >= 500) errs.push(`5xx: ${r.status()} ${u.pathname}`); } catch {} };
      page.on("console", onConsole); page.on("pageerror", onPageErr); page.on("response", onResp);

      let clicked = 0;
      try {
        await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: 25_000 });
        await new Promise((r) => setTimeout(r, 2500)); // lazy chunk + first data paint

        // 1. React mounted?
        const rootKids = await page.$eval("#root", (el) => el.childElementCount).catch(() => 0);
        ok(rootKids > 0, `${route}: React mounted (#root non-empty)`);

        // 5. Click safe dialog-openers and confirm something happens.
        const buttons = await page.$$("button");
        for (const b of buttons) {
          if (clicked >= 4) break;
          const label = ((await b.evaluate((el) => (el.textContent || (el as HTMLElement).getAttribute("aria-label") || "").trim())) || "").replace(/\s+/g, " ").slice(0, 40);
          if (!SAFE_CLICK.test(label) || NEVER_CLICK.test(label)) continue;
          const before = errs.length;
          try {
            await b.click({ delay: 10 });
            await new Promise((r) => setTimeout(r, 500));
          } catch { continue; }
          const opened = await page.$('[role="dialog"], [role="menu"], [role="listbox"], [data-state="open"]');
          const newErr = errs.length > before;
          ok(!newErr, `${route}: clicking "${label}" throws no error`);
          if (opened) { await page.keyboard.press("Escape").catch(() => {}); await new Promise((r) => setTimeout(r, 150)); }
          clicked++;
        }
      } catch (e: any) {
        errs.push("nav: " + String(e?.message || e).slice(0, 150));
      }
      page.off("console", onConsole); page.off("pageerror", onPageErr); page.off("response", onResp);

      let dedup = [...new Set(errs)];
      let hard = dedup.filter((e) => e.startsWith("pageerror") || e.includes("ChunkLoadError") || e.startsWith("5xx") || e.startsWith("nav"));
      // If the only hard errors are transient 5xx, give the page one warm retry
      // before failing — a genuine broken backend still 5xx's the second time.
      if (hard.length > 0 && hard.every((e) => e.startsWith("5xx"))) {
        const retryErrs: string[] = [];
        const rOn = (r: any) => { try { const u = new URL(r.url()); if (u.host === `127.0.0.1:${PORT}` && u.pathname.startsWith("/api/") && r.status() >= 500) retryErrs.push(`5xx: ${r.status()} ${u.pathname}`); } catch {} };
        page.on("response", rOn);
        try { await page.goto(`${BASE}${route}`, { waitUntil: "domcontentloaded", timeout: 25_000 }); await new Promise((r) => setTimeout(r, 3000)); } catch {}
        page.off("response", rOn);
        dedup = [...new Set(retryErrs)];
        hard = dedup;
      }
      ok(hard.length === 0, `${route}: no hard errors${hard.length ? " — " + hard.slice(0, 3).join(" | ") : ""}`);
      matrix.push({ route, errs: dedup, clicked });
    }

    await browser.close();

    console.log("\n────────── per-route summary ──────────");
    for (const r of matrix) {
      const bad = r.errs.length;
      console.log(`  ${bad ? "⚠" : "✓"} ${r.route.padEnd(28)} clicked=${r.clicked}${bad ? "  errs=" + JSON.stringify(r.errs.slice(0, 3)) : ""}`);
    }
  } finally {
    shutdown();
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  UI click-through E2E: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.slice(0, 40).join("\n  - ")); process.exit(1); }
  console.log("\n✅ Every static route mounts, throws no runtime error, and its safe controls respond.");
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
