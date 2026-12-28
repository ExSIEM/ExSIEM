/** ExSIEM — release regression test. */
/**
 * Log Search, clicked through in a real browser against a real server.
 *
 * The search changes of December 2026 — archived evidence, groups drawn as
 * tables, archive statistics, totals that are completed, the folded first
 * screen — were each checked by a gate on source text and helper logic. A
 * release report asked what a gate on source cannot answer: does the page do
 * it. This starts the built server on a database of its own tenants, signs in,
 * and uses the page:
 *
 *   1. the shell prints the version (and the commit, when the build recorded one);
 *   2. the first screen at 1280 × 1100: form open before a search; with results
 *      it is folded, the total and the first event are on screen, a line opens
 *      its detail by click and by keyboard, Cards is remembered across a reload;
 *   3. totals: an unfiltered search over 205,000 archived events is exact at
 *      once (from the archive's own records); a filtered one comes back with
 *      "at least N — counting the archive…" and is replaced by the exact number;
 *   4. a distinct count with a percentile, and a timechart, over the archive:
 *      the seeded answers, and the receipt reads complete;
 *   5. an archived event's retained raw line loads from its detail;
 *   6. two tenants: a sweep from tenant A's view opens tenant B's archived
 *      event and loads B's evidence, the request naming the ROW's tenant; an
 *      analyst of A asking for B's event is told "not found", and is refused
 *      outright when they name tenant B.
 *
 * Needs dist/ (`npm run build`), DATABASE_URL (a migrated database) and a
 * Chromium (tests/_browser.ts). Everything it creates — two tenants, two users,
 * the archive objects — it removes.
 *
 *   DATABASE_URL=… npx tsx tests/log-search-walkthrough-browser.test.ts
 * @needs-seconds 420
 */
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium, type BrowserContext, type Page } from "playwright-core";
import { browserLaunchOptions, withShortTmp, NO_BROWSER_HELP } from "./_browser";
import { freePort } from "./_free-port";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const ROOT = path.join(import.meta.dirname, "..");

if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set (a migrated database)"); process.exit(2); }
if (!fs.existsSync(path.join(ROOT, "dist/index.js"))) { console.error("dist/index.js is missing — run `npm run build` first"); process.exit(2); }

const run = Date.now().toString(36);
const base = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-walk-"));
const COLD = path.join(base, "cold");
process.env.NODE_ENV ??= "test"; process.env.SESSION_SECRET ??= "x".repeat(48); process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true"; process.env.COLD_STORAGE_PATH = COLD;

const pg = (await import("pg")).default;
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 3 });
const { purgeTenant } = await import("./_tenant-cleanup");
const { hashPassword } = await import("../server/localAuth");
const { writeParquet } = await import("../server/parquetColdWriter");
const EULA_VERSION = /export const EULA_VERSION = "([^"]+)"/.exec(fs.readFileSync(path.join(ROOT, "client/src/components/EulaModal.tsx"), "utf8"))?.[1] ?? "";

const A = `walk-a-${run}`, B = `walk-b-${run}`;
const ADMIN = `walk-admin-${run}@local.test`, ANALYST = `walk-analyst-${run}@local.test`, PASSWORD = "WalkThrough1234!x";
const CATS = ["authentication", "network", "application"], USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace"];
const PORTS = [22, 443, 3389, 8080, 53];
type Ev = { id: string; ts: number; category: string; user: string; port: number; action: string; msg: string };
const mk = (t: string, name: string, id: string, ts: number, i: number): Ev => ({ id, ts, category: CATS[i % 3], user: USERS[(i * 3) % 7], port: PORTS[i % 5], action: i % 4 === 0 ? "login_failed" : "login_success",
  msg: i % 4 === 0 ? `Failed password for ${USERS[(i * 3) % 7]} from 10.1.${i % 4}.${i % 250} port 22 ssh2 [${name}]` : `Accepted publickey for ${USERS[(i * 3) % 7]} session ${i} [${name}]` });
const now = Date.now(), tArch = now - 200 * 864e5;
const seeded: Record<string, { hot: Ev[]; arch: Ev[] }> = {};

async function seed(t: string, name: string, HOT: number, ARCH: number, PER: number): Promise<void> {
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [t, name, `${t}@example.test`]);
  const hot = Array.from({ length: HOT }, (_, i) => mk(t, name, `${t}-h${i}`, now - (i + 1) * 20_000, i));
  for (let i = 0; i < hot.length; i += 500) {
    const part = hot.slice(i, i + 500), vals: any[] = [], ph: string[] = [];
    part.forEach((r, k) => { const n = k * 10; ph.push(`($${n + 1},$${n + 2},$${n + 3},'sshd','info',$${n + 4},$${n + 5},$${n + 6},$${n + 7},$${n + 8},$${n + 9},$${n + 10})`);
      vals.push(r.id, t, new Date(r.ts).toISOString(), r.category, r.msg, r.user, r.port, r.action, JSON.stringify({ event: { outcome: r.action === "login_failed" ? "failure" : "success" } }), JSON.stringify({ raw: `<38>sshd[100]: ${r.msg}` })); });
    await pool.query(`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, category, message, "user", port, action, normalized_payload, raw_payload) VALUES ${ph.join(",")}`, vals);
  }
  const arch: Ev[] = [];
  for (let i = 0, n = 0; i < ARCH; i += PER, n++) {
    const rows = Array.from({ length: Math.min(PER, ARCH - i) }, (_, k) => mk(t, name, `${t}-a${i + k}`, tArch + (i + k) * 7_000, i + k + 5));
    arch.push(...rows);
    const key = `walk/${t}/${n}.parquet`; fs.mkdirSync(path.dirname(path.join(COLD, key)), { recursive: true });
    await writeParquet(rows.map((r) => ({ id: r.id, tenantId: t, timestamp: new Date(r.ts), source: "sshd", level: "info", category: r.category, message: r.msg, user: r.user, port: r.port, action: r.action,
      normalizedPayload: { event: { outcome: r.action === "login_failed" ? "failure" : "success" } }, rawPayload: { raw: `<38>sshd[100]: ${r.msg}` } })) as any, { outputPath: path.join(COLD, key), compression: "BROTLI" });
    await pool.query(`INSERT INTO log_object_references (tenant_id, object_key, storage_tier, storage_backend, bucket_name, row_count, min_timestamp, max_timestamp, partition_date, file_format, compression_format, file_size_bytes, is_encrypted) VALUES ($1,$2,'cold','local','local',$3,$4,$5,$4,'parquet','brotli',$6,false)`,
      [t, key, rows.length, new Date(rows[0].ts).toISOString(), new Date(rows[rows.length - 1].ts).toISOString(), fs.statSync(path.join(COLD, key)).size]);
  }
  seeded[t] = { hot, arch };
}

const T = (id: string) => `[data-testid="${id}"]`;
const yOf = async (page: Page, sel: string) => { const b = await page.locator(sel).first().boundingBox().catch(() => null); return b ? Math.round(b.y) : null; };
const num = (s: string | null | undefined) => Number(String(s ?? "").replace(/[^\d.-]/g, ""));
let node: ChildProcess | null = null;
let browser: Awaited<ReturnType<typeof chromium.launch>> | null = null;

try {
  console.log("\n0. Two tenants, two users, 205,000 archived events");
  await seed(A, "Walk A", 3_000, 205_000, 41_000);
  await seed(B, "Walk B", 200, 3_000, 3_000);
  const hash = await hashPassword(PASSWORD);
  for (const [email, role] of [[ADMIN, "superadmin"], [ANALYST, "analyst"]] as const) {
    await pool.query(`INSERT INTO users (email, first_name, last_name, tenant_id, password_hash, role, is_active, eula_accepted_at, eula_version) VALUES ($1,'Walk','Through',$2,$3,$4,true,now(),$5)`, [email, A, hash, role, EULA_VERSION]);
  }
  const PORT = await freePort();
  const BASE = `http://127.0.0.1:${PORT}`;
  const logFile = path.join(base, "server.log");
  const fd = fs.openSync(logFile, "a");
  node = spawn(process.execPath, ["dist/index.js"], { cwd: ROOT, stdio: ["ignore", fd, fd], detached: true,
    env: { ...process.env, NODE_ENV: "production", COOKIE_SECURE: "false", PORT: String(PORT), EXSIEM_OFFLINE: "true", CLUSTER_WORKERS: "1", SYSLOG_ENABLED: "false", BEATS_ENABLED: "false",
           NETFLOW_PORT: String(await freePort()), IPFIX_PORT: String(await freePort()), COLD_STORAGE_PATH: COLD, INGEST_SPOOL_DIR: path.join(base, "spool"), EXSIEM_LOG_DIR: path.join(base, "logs") } });
  let up = false;
  for (let i = 0; i < 180 && !up; i++) { try { up = (await fetch(`${BASE}/api/health`, { signal: AbortSignal.timeout(2000) })).ok; } catch { /* starting */ } if (!up) await sleep(1000); }
  ok(up, "the built server is up");

  browser = await withShortTmp((env) => chromium.launch({ ...browserLaunchOptions(), env: env as Record<string, string> })).catch((e) => { console.error(NO_BROWSER_HELP); throw e; });
  const signIn = async (email: string, tenant: string): Promise<{ ctx: BrowserContext; page: Page; errors: string[] }> => {
    const ctx = await browser!.newContext({ viewport: { width: 1280, height: 1100 }, baseURL: BASE });
    const r = await ctx.request.post(`${BASE}/api/auth/login`, { data: { email, password: PASSWORD }, headers: { Origin: BASE } });
    if (!r.ok()) throw new Error(`could not sign in as ${email} (HTTP ${r.status()}: ${(await r.text()).slice(0, 120)})`);
    await ctx.addInitScript((t) => { try { localStorage.setItem("exsiem-selected-tenant", t); } catch { /* */ } }, tenant);
    const page = await ctx.newPage();
    const errors: string[] = [];
    page.on("pageerror", (e) => errors.push(String(e).slice(0, 200)));
    return { ctx, page, errors };
  };
  const { ctx, page, errors } = await signIn(ADMIN, A);
  const W = `after ${new Date(tArch - 864e5).toISOString()} before ${new Date(now + 3_600_000).toISOString()}`;
  const WARCH = `after ${new Date(tArch - 864e5).toISOString()} before ${new Date(tArch + 864e5).toISOString()}`;
  const search = async (q: string) => {
    await page.fill("#exql-input", q); await page.keyboard.press("Escape");
    await page.click(T("button-search-logs"));
    await page.waitForFunction((want) => (document.querySelector('[data-testid="exact-query-banner"]')?.textContent ?? "").includes(want), q.slice(-40), { timeout: 120_000 });
    await page.waitForTimeout(600);
  };
  const all = [...seeded[A].hot, ...seeded[A].arch];

  console.log("\n1. The shell");
  await page.goto("/log-search"); await page.waitForSelector(T("button-search-logs"), { timeout: 60_000 }); await page.waitForTimeout(1200);
  const ver = ((await page.locator(T("text-app-version")).textContent()) ?? "").trim();
  const info = (() => { try { return JSON.parse(fs.readFileSync(path.join(ROOT, "dist/build-info.json"), "utf8")); } catch { return null; } })();
  ok(/^v\d+\.\d+\.\d+( · [0-9a-f]{7}\+?)?$/.test(ver) && (!info?.short || ver.includes(info.short)), `the version${info?.short ? ` and the build's commit ${info.short}` : ""} are printed  [${ver}]`);

  console.log("\n2. The first screen, at 1280 × 1100");
  ok((await page.getAttribute(T("search-form"), "data-folded")) === "no" && await page.locator(T("quick-filters-grid")).isVisible(), "before a search the form is open, quick filters showing");
  await page.click(T("button-show-recent-logs"));
  await page.waitForSelector(T("log-events-table"), { timeout: 60_000 }); await page.waitForTimeout(800); await page.keyboard.press("Escape");
  const pos = { search: await yOf(page, T("button-search-logs")), total: await yOf(page, T("text-total-count")), first: await yOf(page, T("log-row")) };
  ok((await page.getAttribute(T("search-form"), "data-folded")) === "yes" && !(await page.locator(T("quick-filters-grid")).isVisible()), "with results the form is folded");
  ok(pos.total !== null && pos.first !== null && pos.total < 1100 && pos.first < 1100, `the total and the first event are on the first screen  [Search y=${pos.search}, total y=${pos.total}, first event y=${pos.first}; 759, 1705 and 1901 before]`);
  const onScreen = await page.evaluate(() => [...document.querySelectorAll('[data-testid="log-row"]')].filter((r) => { const b = r.getBoundingClientRect(); return b.top >= 0 && b.bottom <= window.innerHeight; }).length);
  ok(onScreen >= 5, `${onScreen} events are readable without scrolling`);
  ok((await page.locator(T("log-row")).count()) === 50 && ((await page.locator(T("active-filter")).first().textContent()) ?? "").includes("Last 24 hours"), "50 events in the table, and the folded form names the window in force");
  await page.click(T("button-toggle-filters"));
  ok((await page.getAttribute(T("search-form"), "data-folded")) === "no" && await page.locator(T("search-filters")).isVisible(), "one click opens the filters again");
  await page.click(T("button-toggle-filters"));
  ok(await page.locator(T("text-summary-line")).isVisible() && !(await page.locator(T("text-ai-summary")).isVisible()), "the summary is one line");
  await page.click(T("button-toggle-summary"));
  ok(await page.locator(T("text-ai-summary")).isVisible(), "Details opens it");
  await page.click(T("button-toggle-summary"));
  const firstText = ((await page.locator(T("log-row-text")).first().textContent()) ?? "").slice(0, 30);
  await page.locator(T("log-row")).first().click();
  await page.waitForSelector('[role="dialog"]', { timeout: 10_000 });
  ok(((await page.locator('[role="dialog"]').textContent()) ?? "").includes(firstText), "clicking a line opens that event's detail");
  await page.keyboard.press("Escape"); await page.waitForTimeout(300);
  await page.locator(T("log-row")).nth(1).focus(); await page.keyboard.press("Enter");
  ok(await page.locator('[role="dialog"]').isVisible().catch(() => false), "so does Enter on a focused line");
  await page.keyboard.press("Escape"); await page.waitForTimeout(300);
  await page.click(T("entries-view-cards"));
  await page.reload(); await page.waitForSelector(T("button-show-recent-logs")); await page.waitForTimeout(1000);
  await page.click(T("button-show-recent-logs")); await page.waitForSelector(T("text-total-count"), { timeout: 60_000 }); await page.waitForTimeout(800);
  ok((await page.locator(T("log-events-table")).count()) === 0 && (await page.locator(T("entries-view-cards")).getAttribute("aria-pressed")) === "true", "Cards is remembered across a reload");
  await page.click(T("entries-view-table")); await page.waitForSelector(T("log-events-table"));

  console.log("\n3. Totals");
  await page.fill("#exql-input", `logs ${W} | head 20`); await page.keyboard.press("Escape");
  let t0 = Date.now();
  await page.click(T("button-search-logs"));
  await page.waitForFunction((want) => (document.querySelector('[data-testid="text-total-count"]')?.textContent ?? "").replace(/\D/g, "") === want, String(all.length), { timeout: 60_000 }).catch(() => {});
  const unfiltered = ((await page.locator(T("text-total-count")).textContent()) ?? "").trim();
  ok(num(unfiltered) === all.length && !/at least/.test(unfiltered), `an unfiltered search over 205,000 archived events: ${all.length}, exact, ${Date.now() - t0} ms after the click — from the archive's own records  [${unfiltered}]`);
  const alice = all.filter((r) => r.user === "alice").length;
  await page.fill("#exql-input", `logs ${W} user:alice | head 20`); await page.keyboard.press("Escape");
  t0 = Date.now();
  await page.click(T("button-search-logs"));
  await page.waitForSelector(T("text-total-counting"), { timeout: 60_000 }).catch(() => {});
  const floor = ((await page.locator(T("text-total-count")).textContent()) ?? "").trim();
  ok(/^at least \d/.test(floor) && num(floor) < alice && await page.locator(T("text-total-counting")).isVisible().catch(() => false), `a filtered search is back in ${Date.now() - t0} ms with a floor and "counting the archive…"  [${floor}]`);
  await page.waitForFunction(() => !document.querySelector('[data-testid="text-total-counting"]'), null, { timeout: 180_000 });
  const exact = ((await page.locator(T("text-total-count")).textContent()) ?? "").trim();
  ok(num(exact) === alice && !/at least/.test(exact), `and ${Math.round((Date.now() - t0) / 100) / 10} s later reads ${alice}, exact  [${exact}]`);
  ok((await page.getAttribute(T("search-completeness"), "data-state")) === "complete", "the receipt says every tier answered");

  console.log("\n4. Statistics and a timechart over the archive");
  await search(`logs ${W} | stats dc(user) as users, p95(port) as p95 by category`);
  const cells = (await page.locator(`${T("result-table")} tbody tr`).allTextContents()).map((c) => c.trim());
  ok(cells.length === 3 && cells.every((c) => /^(authentication|network|application)7(8,080|8080)$/.test(c)), `three categories, each 7 users and a p95 of 8080  [${cells.join(" | ")}]`);
  ok((await page.getAttribute(T("search-completeness"), "data-state")) === "complete", "complete across tiers — it was labelled partial, and answered for PostgreSQL alone");
  await search(`logs ${W} | timechart span=1w count`);
  const rowsTc = await page.locator(`${T("result-table")} tbody tr`).allTextContents();
  const sum = rowsTc.map((c) => num((c.match(/Z?\s*([\d,]+)\s*$/) ?? [])[1])).reduce((x, y) => x + y, 0);
  ok(rowsTc.length >= 3 && sum === all.length && (await page.getAttribute(T("search-completeness"), "data-state")) === "complete", `a weekly timechart: ${rowsTc.length} buckets adding up to ${sum} of ${all.length} events, complete`);

  console.log("\n5. An archived event's evidence");
  await search(`logs ${WARCH} | head 5`);
  ok((await page.locator(T("log-row-archived")).count()) === 5, "five archived events, each marked as archived");
  await page.locator(T("log-row")).first().click();
  await page.waitForSelector(T("detail-archived-evidence"), { timeout: 10_000 });
  await page.locator(`${T("detail-archived-evidence")} button`).first().click();
  await page.waitForFunction(() => /<38>sshd\[100\]/.test(document.querySelector('[role="dialog"]')?.textContent ?? ""), null, { timeout: 60_000 }).catch(() => {});
  ok(/<38>sshd\[100\]: .*\[Walk A\]/.test((await page.locator('[role="dialog"]').textContent()) ?? ""), "its detail loads the retained raw line from the archive");
  await page.keyboard.press("Escape"); await page.waitForTimeout(300);

  console.log("\n6. Two tenants");
  const calls: Array<{ tenant?: string; state?: string; demo?: string }> = [];
  page.on("response", async (r) => {
    if (!/\/api\/logs\/evidence\//.test(r.url())) return;
    let body = ""; try { body = await r.text(); } catch { /* */ }
    calls.push({ tenant: r.request().headers()["x-selected-tenant"], state: /"state":"(\w+)"/.exec(body)?.[1], demo: /\[Walk [AB]\]/.exec(body)?.[0] });
  });
  await page.click(T("button-toggle-filters"));
  await page.click(T("select-tenant-scope"));
  await page.getByRole("option", { name: /Choose tenants/ }).click();
  await page.getByRole("button", { name: /0\/\d+/ }).click();
  await page.waitForSelector(T("input-filter-tenants"));
  await page.fill(T("input-filter-tenants"), "Walk");
  await page.waitForTimeout(500);
  await page.locator(`${T("sweep-tenant-options")} >> text=Walk A`).click(); await page.locator(`${T("sweep-tenant-options")} >> text=Walk B`).click();
  ok(/^2 of/.test(((await page.locator(T("sweep-selected-count")).textContent()) ?? "").trim()), "two tenants ticked in the searchable picker");
  await page.keyboard.press("Escape"); await page.waitForTimeout(300);
  await page.fill("#exql-input", `logs ${WARCH} message:"Walk B" | head 3`); await page.keyboard.press("Escape");
  await page.click(T("button-search-logs"));
  await page.waitForFunction(() => [...document.querySelectorAll('[data-testid="log-row"]')].some((r) => /Walk B/.test(r.textContent ?? "")), null, { timeout: 120_000 });
  await page.waitForTimeout(600);
  const sweepRows = await page.locator(T("log-row")).allTextContents();
  ok(sweepRows.length > 0 && sweepRows.every((r) => /\[Walk B\]/.test(r)), `a sweep of both, from tenant A's view, returns tenant B's archived events  [${sweepRows.length}]`);
  await page.locator(T("log-row")).first().click();
  await page.waitForSelector(T("detail-archived-evidence"), { timeout: 10_000 });
  await page.locator(`${T("detail-archived-evidence")} button`).first().click();
  await page.waitForFunction(() => /<38>sshd\[100\]/.test(document.querySelector('[role="dialog"]')?.textContent ?? ""), null, { timeout: 60_000 }).catch(() => {});
  ok(/<38>sshd\[100\]: .*\[Walk B\]/.test((await page.locator('[role="dialog"]').textContent()) ?? ""), "opening one and loading its evidence shows tenant B's raw line");
  const c = calls[calls.length - 1];
  ok(c?.tenant === B && c.state === "retained" && c.demo === "[Walk B]", `the request named the ROW's tenant, not the one selected in the top bar  [${c?.tenant}, ${c?.state}]`);
  ok(errors.length === 0, `no page errors  [${errors.slice(0, 2).join(" | ")}]`);

  // The same evidence, asked for by someone bound to tenant A.
  const analyst = await signIn(ANALYST, "");
  const aEv = seeded[A].arch[100], bEv = seeded[B].arch[100];
  const ask = async (ev: Ev, tenant?: string) => {
    const r = await analyst.ctx.request.get(`${BASE}/api/logs/evidence/${encodeURIComponent(ev.id)}?at=${encodeURIComponent(new Date(ev.ts).toISOString())}`, { headers: { "X-Requested-With": "XMLHttpRequest", ...(tenant ? { "X-Selected-Tenant": tenant } : {}) } });
    const body = await r.text();
    return { status: r.status(), state: /"state":"(\w+)"/.exec(body)?.[1], leaks: /\[Walk B\]/.test(body) };
  };
  const own = await ask(aEv);
  ok(own.status === 200 && own.state === "retained", "an analyst of tenant A loads tenant A's archived evidence");
  const other = await ask(bEv);
  ok(other.status === 200 && other.state === "not_found" && !other.leaks, `asking for tenant B's event, they are told it is not found — nothing of B's comes back  [${other.state}]`);
  const named = await ask(bEv, B);
  ok(named.status === 403 && !named.leaks, `naming tenant B is refused outright  [HTTP ${named.status}]`);
  const anon = await fetch(`${BASE}/api/logs/evidence/${encodeURIComponent(aEv.id)}?at=${encodeURIComponent(new Date(aEv.ts).toISOString())}`);
  ok(anon.status === 401, `with no session at all: 401  [HTTP ${anon.status}]`);
  await analyst.ctx.close(); await ctx.close();
} catch (e: any) {
  failed++; console.log(`  ✗ FAIL: the walk-through stopped: ${String(e?.stack ?? e).slice(0, 600)}`);
} finally {
  if (browser) await browser.close().catch(() => {});
  if (node?.pid) { try { process.kill(-node.pid, "SIGTERM"); } catch { /* gone */ } await sleep(2500); try { process.kill(-node.pid, "SIGKILL"); } catch { /* gone */ } }
  await pool.query(`DELETE FROM users WHERE email = ANY($1)`, [[ADMIN, ANALYST]]).catch(() => {});
  for (const t of [A, B]) await purgeTenant(pool as any, t).catch((e: any) => console.log(`  (cleanup of ${t}: ${e?.message})`));
  await pool.end();
  fs.rmSync(base, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} log-search-walkthrough-browser: ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
