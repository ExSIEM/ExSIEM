/** ExSIEM — release regression test. */
/**
 * The two builders, in a real browser.
 *
 * tests/builders-work-end-to-end.test.ts proves the server does what the pages
 * ask. This proves the pages can be USED: it boots the built server, signs in,
 * and drives headless Chromium through the work an analyst does —
 *
 *   Parser builder  paste samples → Suggest fields → see each field's live
 *                   preview → Test → name it → Save → find it in the list →
 *                   open it for editing → switch it off.
 *   Rule builder    open the editor → paste a log line → Read this log → click
 *                   an extracted value → it is a condition → save the rule.
 *
 * Same prerequisites as tests/ui-clickthrough.e2e.ts: a built dist/ (npm run
 * build), DATABASE_URL pointing at a FRESH schema'd database with no users, and
 * a Chrome for Puppeteer (or PUPPETEER_EXECUTABLE_PATH).
 *
 *   DATABASE_URL=... npx tsx tests/builders-ui.e2e.ts
 */
import { spawn, type ChildProcess } from "node:child_process";
import { readFileSync } from "node:fs";
import crypto from "node:crypto";
import puppeteer, { type Page } from "puppeteer";

const PORT = Number(process.env.EXSIEM_TEST_PORT ?? 5098);
const BASE = `http://127.0.0.1:${PORT}`;
const ADMIN = { email: "builders-ui@local.test", password: "BuildersUi1234!", firstName: "Builder", lastName: "Ui" };

let passed = 0, failed = 0;
const ok = (cond: unknown, msg: string) => { if (cond) { passed++; console.log("  ✓ " + msg); } else { failed++; console.log("  ✗ FAIL: " + msg); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitForHealth(timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try { const r = await fetch(`${BASE}/api/health`); if (r.ok) return true; } catch { /* not up yet */ }
    await sleep(1000);
  }
  return false;
}
const tid = (id: string) => `[data-testid="${id}"]`;
/** Click the first visible button (or tab) whose text matches. */
async function clickByText(page: Page, re: RegExp, selector = "button, [role=tab]"): Promise<boolean> {
  return page.evaluate((sel, src, flags) => {
    const rx = new RegExp(src, flags);
    const el = [...document.querySelectorAll<HTMLElement>(sel)].find((b) => rx.test((b.innerText || "").trim()) && b.offsetParent !== null && !(b as HTMLButtonElement).disabled);
    if (!el) return false;
    el.click();
    return true;
  }, selector, re.source, re.flags);
}
const text = (page: Page, sel: string) => page.$eval(sel, (e) => (e as HTMLElement).innerText).catch(() => "");
const count = (page: Page, sel: string) => page.$$eval(sel, (e) => e.length).catch(() => 0);
async function waitText(page: Page, sel: string, re: RegExp, ms = 15_000): Promise<string> {
  const until = Date.now() + ms;
  for (;;) { const t = await text(page, sel); if (re.test(t) || Date.now() > until) return t; await sleep(250); }
}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set (fresh schema'd DB, no users)."); process.exit(2); }
  console.log("Booting dist/index.js …");
  const server: ChildProcess = spawn("node", ["dist/index.js"], {
    env: {
      ...process.env, NODE_ENV: "production", PORT: String(PORT),
      CLUSTER_WORKERS: "1", WEB_CONCURRENCY: "1", EXSIEM_OFFLINE: "true", COOKIE_SECURE: "false",
      // The "stored & dropped" walk below is about the screen that shows what the
      // gate dropped. By default the gate drops nothing, so the node under test
      // runs with volume reduction switched on.
      LOG_GATE_REDUCTION: "on",
      SESSION_SECRET: process.env.SESSION_SECRET ?? crypto.randomBytes(24).toString("hex"),
      FIELD_ENCRYPTION_KEY: process.env.FIELD_ENCRYPTION_KEY ?? crypto.randomBytes(32).toString("hex"),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let bootLog = "";
  const cap = (b: Buffer) => { if (bootLog.length < 4_000_000) bootLog += b.toString(); };
  server.stdout?.on("data", cap); server.stderr?.on("data", cap);
  const shutdown = () => { try { server.kill("SIGTERM"); } catch { /* already gone */ } };
  let browser: Awaited<ReturnType<typeof puppeteer.launch>> | undefined;

  try {
    if (!(await waitForHealth(120_000))) { console.error("Server did not become healthy in 120s\n" + bootLog.slice(-2000)); shutdown(); process.exit(2); }
    await fetch(`${BASE}/api/auth/setup-status`).catch(() => undefined);
    let bootstrapToken: string | undefined;
    for (let i = 0; i < 20 && !bootstrapToken; i++) {
      bootstrapToken = /FIRST-ADMIN BOOTSTRAP TOKEN[^\n]*\n+\s*(\S+)/.exec(bootLog.replace(/\x1b\[[0-9;]*m/g, ""))?.[1];
      if (!bootstrapToken) await sleep(500);
    }
    let cookie = "";
    const reg = await fetch(`${BASE}/api/auth/register`, { method: "POST", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest" }, body: JSON.stringify({ ...ADMIN, bootstrapToken }) });
    for (const c of reg.headers.getSetCookie?.() ?? []) cookie += (cookie ? "; " : "") + c.split(";")[0];
    ok(reg.ok, `first admin registered (${reg.status})`);
    const eulaVersion = readFileSync(new URL("../client/src/components/EulaModal.tsx", import.meta.url), "utf8").match(/EULA_VERSION\s*=\s*"([^"]+)"/)?.[1];
    const eula = await fetch(`${BASE}/api/auth/accept-eula`, { method: "POST", headers: { "content-type": "application/json", "x-requested-with": "XMLHttpRequest", cookie }, body: JSON.stringify({ version: eulaVersion }) });
    ok(eula.ok, `EULA accepted (${eula.status})`);

    browser = await puppeteer.launch({ headless: true, executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || undefined, args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"] });
    const page = await browser.newPage();
    await page.setViewport({ width: 1440, height: 1000 });
    for (const c of cookie.split("; ").filter(Boolean)) { const i = c.indexOf("="); await page.setCookie({ name: c.slice(0, i), value: c.slice(i + 1), domain: "127.0.0.1", path: "/", httpOnly: true }); }
    const pageErrors: string[] = [];
    page.on("pageerror", (e: any) => pageErrors.push(String(e?.message || e).slice(0, 300)));

    // ── Parser builder ────────────────────────────────────────────────────
    console.log("\n=== parser builder ===");
    await page.goto(`${BASE}/log-sources`, { waitUntil: "domcontentloaded", timeout: 40_000 });
    await page.waitForFunction(() => [...document.querySelectorAll("[role=tab]")].some((t) => /Custom Parsers/.test((t as HTMLElement).innerText)), { timeout: 40_000 });
    // Radix tabs switch on mousedown, not click.
    const tab = await page.evaluateHandle(() => [...document.querySelectorAll<HTMLElement>("[role=tab]")].find((t) => /Custom Parsers/.test(t.innerText))!);
    await (tab.asElement() as any).click();
    await page.waitForFunction(() => [...document.querySelectorAll("button")].some((b) => /New Parser/.test((b as HTMLElement).innerText)), { timeout: 20_000 });
    ok(await clickByText(page, /^New Parser$/), "New Parser opens the form");
    await page.waitForSelector(tid("textarea-parser-samples"), { timeout: 10_000 });
    ok(/Give the parser a name/.test(await text(page, tid("text-parser-save-blocker"))), `Save says why it is off  ["${await text(page, tid("text-parser-save-blocker"))}"]`);
    const samples = [
      '2026-07-02 10:00:01 ACMEPAY txn=9001 src=198.51.100.77 user=jdoe action=denied amount=150.00 msg="wire transfer denied"',
      '2026-07-02 10:00:02 ACMEPAY txn=9002 src=198.51.100.78 user=asmith action=approved amount=250.00 msg="wire transfer approved"',
    ].join("\n");
    await page.click(tid("textarea-parser-samples"));
    await page.keyboard.sendCharacter(samples);
    await page.click(tid("button-suggest-parser"));
    await page.waitForSelector(tid("row-parser-rule-0"), { timeout: 10_000 });
    const rows = await count(page, '[data-testid^="row-parser-rule-"]');
    ok(rows >= 6, `"Suggest fields" filled the table from the samples  [${rows} fields]`);
    const previews = await page.$$eval('[data-testid^="text-parser-rule-preview-"]', (els) => els.map((e) => (e as HTMLElement).innerText));
    ok(previews.some((p) => p.includes("198.51.100.77")) && previews.some((p) => p.includes("wire transfer denied")), `each field shows what it extracts from the first sample  [${previews.join(" | ").slice(0, 160)}]`);
    ok(/Matches 2 of your 2 sample lines/.test(await text(page, tid("text-parser-detect-coverage"))), `"which lines" reports its coverage of the samples  ["${await text(page, tid("text-parser-detect-coverage"))}"]`);
    ok((await page.$eval(tid("input-parser-detect-regex"), (e) => (e as HTMLInputElement).value)) !== undefined, "the detection regex is there for those who want it");
    // Editing a pattern updates its preview without a round trip.
    await page.$eval('[aria-label="Pattern 1"]', (e) => { (e as HTMLInputElement).focus(); });
    const before = await page.$eval('[aria-label="Pattern 1"]', (e) => (e as HTMLInputElement).value);
    await page.click('[aria-label="Pattern 1"]', { clickCount: 3 });
    await page.keyboard.sendCharacter("nothing-like-this=(\\d+)");
    await sleep(300);
    ok(/no match/.test(await text(page, tid("text-parser-rule-preview-0"))), `a pattern that matches nothing says so as you type  ["${await text(page, tid("text-parser-rule-preview-0"))}"]`);
    await page.click('[aria-label="Pattern 1"]', { clickCount: 3 });
    await page.keyboard.sendCharacter(before);
    await page.type('input[placeholder="My Custom Parser"]', "Acme Pay UI");
    await sleep(200);
    ok((await count(page, tid("text-parser-save-blocker"))) === 0, "with a name, samples-derived detection and fields, Save is enabled");
    ok(await clickByText(page, /^Test Parser$/), "Test Parser runs");
    ok(/Parsed 2 of 2 sample lines/.test(await waitText(page, tid("text-parser-test-summary"), /Parsed/)), `the test reads as a sentence, not a JSON dump  ["${await text(page, tid("text-parser-test-summary"))}"]`);
    ok(/user: jdoe/.test(await text(page, tid("row-parser-test-0"))) && /action: block/.test(await text(page, tid("row-parser-test-0"))), `each sample shows its values as they will be stored  ["${(await text(page, tid("row-parser-test-0"))).replace(/\s+/g, " ").slice(0, 200)}"]`);
    await page.click(tid("button-save-parser"));
    await page.waitForSelector('[data-testid^="button-edit-parser-"]', { timeout: 15_000 });
    ok(true, "Save & Deploy stores it and it appears in the list");
    await page.click('[data-testid^="button-edit-parser-"]');
    ok(/Edit parser: Acme Pay UI/.test(await waitText(page, tid("text-parser-form-title"), /Edit parser/)), `the list's edit button reopens it  ["${await text(page, tid("text-parser-form-title"))}"]`);
    ok((await count(page, '[data-testid^="row-parser-rule-"]')) >= 6, "…with its saved fields in the table");
    ok(await clickByText(page, /^Cancel$/), "Cancel closes the form");
    await page.click('[data-testid^="switch-parser-enabled-"]');
    await page.waitForFunction(() => /Disabled/i.test(document.body.innerText), { timeout: 15_000 }).then(() => ok(true, "the list's switch turns the parser off")).catch(() => ok(false, "the list's switch turns the parser off"));

    // ── Rule builder ──────────────────────────────────────────────────────
    console.log("\n=== rule builder ===");
    await page.goto(`${BASE}/correlation-rules`, { waitUntil: "domcontentloaded", timeout: 40_000 });
    await page.waitForSelector(tid("btn-create-rule"), { timeout: 40_000 });
    await page.click(tid("btn-create-rule"));
    await page.waitForSelector(tid("textarea-rule-sample"), { timeout: 15_000 });
    ok(true, "the editor opens with \"Start from a log line\"");
    await page.click(tid("textarea-rule-sample"));
    await page.keyboard.sendCharacter("<38>Jul  2 10:00:00 web-01 sshd[4412]: Failed password for invalid user baduser from 198.51.100.77 port 51234 ssh2");
    await page.click(tid("button-read-sample"));
    await page.waitForSelector(tid("chip-sample-user"), { timeout: 20_000 }).catch(() => undefined);
    const chips = await page.$$eval('[data-testid^="chip-sample-"]', (els) => els.map((e) => (e as HTMLElement).innerText.replace(/\s+/g, " ")));
    ok(chips.some((c) => /user: baduser/.test(c)) && chips.some((c) => /sourceIp: 198\.51\.100\.77/.test(c)) && chips.some((c) => /action: login_failed/.test(c)), `the line's values come back as things to click  [${chips.join(" | ").slice(0, 220)}]`);
    await page.click(tid("chip-sample-user"));
    await page.click(tid("chip-sample-action"));
    await sleep(300);
    const fields = await page.$$eval('[data-testid^="select-field-"]', (els) => els.map((e) => (e as HTMLInputElement).value ?? (e as HTMLElement).innerText));
    ok(fields.join(",") === "user,action", `clicked values are the rule's conditions, replacing the blank starter  [${fields.join(",")}]`);
    await page.type(tid("input-rule-name"), "Failed SSH for baduser (UI)");
    await page.click(tid("btn-save-rule"));
    const saved = await page.waitForFunction(() => /Failed SSH for baduser \(UI\)/.test(document.body.innerText) && !document.querySelector('[data-testid="btn-save-rule"]'), { timeout: 20_000 }).then(() => true).catch(() => false);
    ok(saved, "Save stores the rule and it is in the list");
    const listed = await fetch(`${BASE}/api/siem/correlation-rules?search=${encodeURIComponent("Failed SSH for baduser")}`, { headers: { cookie } }).then((r) => r.json()).catch(() => null);
    const rule = (Array.isArray(listed) ? listed : listed?.rules ?? listed?.items ?? []).find((r: any) => /Failed SSH for baduser/.test(r?.name ?? ""));
    const got = (rule?.conditions ?? []).map((c: any) => `${c.field} ${c.operator} ${c.value}`).join(" & ");
    ok(got === "user equals baduser & action equals login_failed", `the saved rule holds exactly the clicked conditions  [${got}]`);

    // ── Detection Rules: a draft opens in the rule builder ─────────────────
    console.log("\n=== detection rules page ===");
    await page.goto(`${BASE}/detection-rules`, { waitUntil: "domcontentloaded", timeout: 40_000 });
    await page.waitForSelector(tid("button-create-live-rule"), { timeout: 40_000 });
    ok(/not evaluated by the detection pipeline/i.test(await page.evaluate(() => document.body.innerText)), "the page still says its rows are not evaluated");
    const hasRow = await page.waitForSelector('[data-testid^="button-use-in-rule-builder-"]', { timeout: 20_000 }).then(() => true).catch(() => false);
    ok(hasRow, "each draft offers \"Use in rule builder\"");
    if (hasRow) {
      await page.click('[data-testid^="button-use-in-rule-builder-"]');
      await page.waitForSelector(tid("input-rule-name"), { timeout: 20_000 });
      const name = await page.$eval(tid("input-rule-name"), (e) => (e as HTMLInputElement).value);
      const conds = await count(page, '[data-testid^="select-field-"]');
      ok(/\/correlation-rules/.test(page.url()) && name.length > 0 && !/^\[Sample\]/.test(name) && conds >= 1, `it opens in the live rule editor, filled in  [${name} — ${conds} condition(s)]`);
      await page.click(tid("btn-save-rule"));
      const liveSaved = await page.waitForFunction(() => !document.querySelector('[data-testid="btn-save-rule"]'), { timeout: 20_000 }).then(() => true).catch(() => false);
      const after = await fetch(`${BASE}/api/siem/correlation-rules?search=${encodeURIComponent(name)}`, { headers: { cookie } }).then((r) => r.json()).catch(() => null);
      const found = (Array.isArray(after) ? after : after?.rules ?? after?.items ?? []).some((r: any) => r?.name === name);
      ok(liveSaved && found, `saving it there makes it a live rule  [${name}]`);
    }
    await page.goto(`${BASE}/detection-rules`, { waitUntil: "domcontentloaded", timeout: 40_000 });
    await page.waitForSelector(tid("button-create-live-rule"), { timeout: 40_000 });
    await page.click(tid("button-create-live-rule"));
    const opened = await page.waitForSelector(tid("textarea-rule-sample"), { timeout: 20_000 }).then(() => true).catch(() => false);
    ok(opened && /\/correlation-rules/.test(page.url()), "\"Create a live rule\" opens the live editor, not another draft");

    // ── Stored & Dropped ──────────────────────────────────────────────────
    // A line the gate drops shows up under its source with the line itself; a
    // keep rule made from it stores the next one.
    console.log("\n=== stored & dropped ===");
    {
      const me: any = await fetch(`${BASE}/api/auth/user`, { headers: { cookie } }).then((r) => r.json());
      const pg = (await import("pg")).default;
      const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 1 });
      const { hashApiKey } = await import("../server/apiKeyService");
      const apiKey = `exs_${crypto.randomBytes(16).toString("hex")}`;
      await pool.query(`INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active) VALUES ($1,$2,'gate-ui',$3,$4,ARRAY['write:logs'],true)`,
        [me.tenantId, me.id, await hashApiKey(apiKey), apiKey.slice(0, 12)]);
      const send = (message: string) => fetch(`${BASE}/api/logs/ingest`, { method: "POST", headers: { "content-type": "application/json", "x-api-key": apiKey }, body: JSON.stringify({ message }) }).then((r) => r.status);
      const stored = async (needle: string) => Number((await pool.query(`SELECT count(*)::int n FROM security_logs WHERE tenant_id=$1 AND message LIKE $2`, [me.tenantId, `%${needle}%`])).rows[0].n);
      const dull = (n: number) => `Jul  2 10:00:0${n} appsrv01 doorctl[311]: reader B2-East heartbeat sequence ${4100 + n} nominal`;
      ok((await send(dull(1))) < 300 && (await send(dull(2))) < 300, "two routine lines sent through HTTP ingest");
      await sleep(1500);
      ok((await stored("doorctl")) === 0, "control: the gate stores neither");

      await page.goto(`${BASE}/log-sources`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("tab-gate"), { timeout: 40_000 });
      await page.click(tid("tab-gate"));
      await page.waitForSelector(tid("table-gate-verdicts"), { timeout: 20_000 });
      ok(Number((await text(page, tid("text-gate-dropped"))).replace(/[^0-9(]/g, "").split("(")[0]) >= 2, `the tab counts what was dropped  ["${(await text(page, tid("text-gate-dropped"))).replace(/\s+/g, " ")}"]`);
      const rowSel = await page.$$eval('[data-testid^="row-gate-source-"]', (rows) => {
        const r = rows.find((x) => /[1-9]/.test((x as HTMLElement).innerText)); return r ? `[data-testid="${r.getAttribute("data-testid")}"]` : "";
      });
      ok(!!rowSel, "…under the source that sent it");
      await page.click(rowSel);
      const sample = await waitText(page, tid("text-gate-sample-low_score-0"), /doorctl/);
      ok(/doorctl\[311\]: reader B2-East heartbeat/.test(sample), `opening the source shows the dropped line itself  ["${sample.slice(0, 70)}"]`);
      ok(/Not security-relevant/.test(await page.evaluate(() => document.body.innerText)), "…and says why in plain words");
      ok((await count(page, '[data-testid^="row-gate-rule-"]')) >= 3, `the shipped gate rules are listed with their switches  [${await count(page, '[data-testid^="row-gate-rule-"]')} rules]`);

      await page.click(tid("button-keep-like-low_score-0"));
      await page.waitForSelector(tid("input-gate-keep-pattern"), { timeout: 10_000 });
      const suggested = await page.$eval(tid("input-gate-keep-pattern"), (e) => (e as HTMLInputElement).value);
      ok(suggested === "doorctl" && /Matches the line above/.test(await text(page, tid("text-gate-keep-check"))), `"Keep lines like this" proposes a pattern and checks it against the line  [${suggested}]`);
      const before = await count(page, '[data-testid^="row-gate-rule-"]');
      await page.click(tid("button-save-gate-keep"));
      await page.waitForFunction((n) => document.querySelectorAll('[data-testid^="row-gate-rule-"]').length > n, { timeout: 15_000 }, before);
      ok(true, "saving adds the keep rule to the list");
      ok((await send(dull(3))) < 300, "a third line of the same kind is sent");
      let n = 0; for (let i = 0; i < 20 && n === 0; i++) { await sleep(500); n = await stored("heartbeat sequence 4103"); }
      ok(n === 1, `…and this one is stored  [${n} row]`);

      // ── Tuning a rule from its backtest ─────────────────────────────────
      console.log("\n=== backtest: what the matches have in common ===");
      let n2 = 51000;
      const ssh = (u: string, ip: string) => `<38>Jul  2 10:00:00 web-01 sshd[${++n2}]: Failed password for invalid user ${u} from ${ip} port ${++n2} ssh2`;
      for (let i = 0; i < 4; i++) await send(ssh("svcbt", "198.51.100.200"));
      await send(ssh("someoneelse", "198.51.100.201"));
      let have = 0; for (let i = 0; i < 30 && have < 5; i++) { await sleep(400); have = (await stored("Failed password for invalid user svcbt")) + (await stored("invalid user someoneelse")); }
      ok(have === 5, `five failed sign-ins are stored  [${have}]`);
      await page.goto(`${BASE}/correlation-rules`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("btn-create-rule"), { timeout: 40_000 });
      await page.click(tid("btn-create-rule"));
      await page.waitForSelector(tid("textarea-rule-sample"), { timeout: 15_000 });
      await page.click(tid("textarea-rule-sample"));
      await page.keyboard.sendCharacter(ssh("svcbt", "198.51.100.200"));
      await page.click(tid("button-read-sample"));
      await page.waitForSelector(tid("chip-sample-action"), { timeout: 20_000 });
      await page.click(tid("chip-sample-action"));
      await sleep(300);
      await page.click(tid("btn-backtest-unsaved-rule"));
      const users = await waitText(page, tid("backtest-breakdown-user"), /svcbt/, 30_000);
      ok(/svcbt/.test(users) && /80%/.test(users) && /someoneelse/.test(users), `the backtest of the rule on screen shows who the matches are  ["${users.replace(/\s+/g, " ").slice(0, 110)}"]`);
      await page.click(tid("btn-backtest-exclude-user-svcbt"));
      await page.waitForFunction(() => { const e = document.querySelector('[data-testid="backtest-breakdown-user"]') as HTMLElement | null; return !!e && !/svcbt/.test(e.innerText) && /someoneelse/.test(e.innerText); }, { timeout: 30_000 })
        .then(() => ok(true, "Exclude replays the rule without that account")).catch(() => ok(false, "Exclude replays the rule without that account"));
      const condFields = await page.$$eval('[data-testid^="select-field-"]', (els) => els.map((e) => (e as HTMLInputElement).value ?? (e as HTMLElement).innerText));
      ok(condFields.join(",") === "action,user", `…and the exclusion is now a condition in the editor  [${condFields.join(",")}]`);
      await pool.end();
    }

    // ── Response: an approval decided from the queue, on a phone-sized screen ──
    console.log("\n=== response: approve a run ===");
    {
      const me: any = await fetch(`${BASE}/api/auth/user`, { headers: { cookie } }).then((r) => r.json());
      const pg = (await import("pg")).default;
      const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 1 });
      const one = async (q: string, v: unknown[]) => (await pool.query(q, v)).rows[0]?.id as string;
      // Someone else asked for the run: a requester cannot approve their own.
      const requester = crypto.randomUUID();
      await pool.query(`INSERT INTO users (id, email, first_name, last_name, role, tenant_id, is_active) VALUES ($1,$2,'Riley','Requester','admin',$3,true)`, [requester, `${requester}@local.test`, me.tenantId]);
      const pb = await one(`INSERT INTO soar_playbooks (name, description, category, trigger_type, is_enabled, requires_approval, approval_timeout_minutes, max_concurrent_executions, cooldown_minutes, tenant_id)
        VALUES ('Record the review','ui walk','investigation','manual',true,true,60,5,0,$1) RETURNING id`, [me.tenantId]);
      const s1 = await one(`INSERT INTO soar_playbook_steps (playbook_id, step_order, name, action_type, action_config) VALUES ($1,1,'Remember the verdict','set_variable','{"name":"verdict","value":"reviewed"}') RETURNING id`, [pb]);
      const s2 = await one(`INSERT INTO soar_playbook_steps (playbook_id, step_order, name, action_type, action_config) VALUES ($1,2,'Remember who','set_variable','{"name":"by","value":"soc"}') RETURNING id`, [pb]);
      const alertId = await one(`INSERT INTO alerts (tenant_id, title, description, severity, category, metadata) VALUES ($1,'Brute force on the VPN','ui walk','high','test','{"sourceIp":"203.0.113.9","user":"svc_backup"}') RETURNING id`, [me.tenantId]);
      // Queued as the engine queues one: signed with the step set the approver sees.
      // An approval row without a steps hash fails closed (server/soarEngine.ts).
      const { playbookStepsHash } = await import("../server/soarEngine");
      const steps = (await pool.query(`SELECT action_type, action_config, on_success, on_failure FROM soar_playbook_steps WHERE playbook_id = $1 ORDER BY step_order`, [pb])).rows;
      const stepsHash = playbookStepsHash(steps.map((x: any) => ({ actionType: x.action_type, actionConfig: x.action_config, onSuccess: x.on_success, onFailure: x.on_failure })));
      const waiting = await one(`INSERT INTO soar_playbook_executions (playbook_id, triggered_by, trigger_source, trigger_entity_id, trigger_entity_type, status, total_steps, input_data, tenant_id)
        VALUES ($1,$2,'alert',$3,'alert','waiting_approval',2,$4::jsonb,$5) RETURNING id`, [pb, requester, alertId, JSON.stringify({ _approval: { stepsHash } }), me.tenantId]);
      const failedRun = await one(`INSERT INTO soar_playbook_executions (playbook_id, trigger_source, status, started_at, completed_at, total_steps, steps_completed, steps_failed, execution_log, error_message, tenant_id)
        VALUES ($1,'schedule','failed',NOW(),NOW(),2,1,1,$2::jsonb,'Step "Remember who" failed: connector timed out',$3) RETURNING id`,
        [pb, JSON.stringify([{ stepId: s1, stepName: "Remember the verdict", status: "success", output: { variable: "verdict", value: "reviewed" }, durationMs: 4 }, { stepId: s2, stepName: "Remember who", status: "failed", output: null, error: "connector timed out", durationMs: 30000 }]), me.tenantId]);

      await page.setViewport({ width: 390, height: 844 });
      await page.goto(`${BASE}/response`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid(`card-approval-${waiting}`), { timeout: 40_000 });
      ok((await text(page, tid("text-count-approvals"))).trim() === "1", "Response counts the one request waiting");
      ok(/Started by the alert “Brute force on the VPN”/.test(await text(page, tid(`text-approval-trigger-${waiting}`))), "the request says which alert started it");
      ok(/2 steps: Remember the verdict → Remember who/.test(await text(page, tid(`text-approval-steps-${waiting}`))), "…which steps will run");
      ok(/^No — nothing in it changes/.test((await text(page, tid(`text-approval-containment-${waiting}`))).trim()), "…that none of them acts on production");
      ok(/203\.0\.113\.9/.test(await text(page, tid(`text-approval-facts-${waiting}`))), "…and the address the alert carries");
      const phone = await page.evaluate((sel) => {
        const b = document.querySelector(sel) as HTMLElement; const r = b.getBoundingClientRect();
        return { h: r.height, inView: r.left >= 0 && r.right <= window.innerWidth, overflow: document.documentElement.scrollWidth - window.innerWidth };
      }, tid(`button-approve-${waiting}`));
      ok(phone.h >= 44 && phone.inView && phone.overflow <= 1, `on a 390-pixel screen the Approve button is a full-size target and nothing runs off the side  [${Math.round(phone.h)} px tall, overflow ${phone.overflow}]`);

      await page.click(tid(`link-approval-run-${waiting}`));
      await page.waitForSelector(tid("list-run-steps"), { timeout: 20_000 });
      ok(/Waiting for approval/.test(await text(page, tid("text-step-state-1"))) && /Riley Requester/.test(await text(page, tid("panel-run-people"))), "the run shows nothing has run yet, and who asked");
      await page.click(tid(`button-approve-${waiting}`));
      const status = await waitText(page, tid("text-run-status"), /Completed/, 30_000);
      ok(/^Completed$/.test(status.trim()), `approving it runs it to the end  ["${status.trim()}"]`);
      ok(/Done/.test(await text(page, tid("text-step-state-1"))) && /Done/.test(await text(page, tid("text-step-state-2"))), "both steps show as done");
      ok(/Builder Ui/.test(await waitText(page, tid("panel-run-people"), /Builder Ui/, 10_000)), "…and the run records who approved it");
      await page.click(tid("button-step-detail-1"));
      ok(/"variable": "verdict"/.test(await waitText(page, tid("panel-step-detail-1"), /verdict/, 10_000)), "a step opens to show what it returned");

      await page.setViewport({ width: 1440, height: 1000 });
      await page.goto(`${BASE}/response/runs/${failedRun}`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("list-run-steps"), { timeout: 20_000 });
      ok(/Failed/.test(await text(page, tid("text-step-state-2"))) && /connector timed out/.test(await text(page, tid("text-step-error-2"))), "a failed run shows which step failed and the engine's error");
      await page.goto(`${BASE}/response`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      ok(/Nothing is waiting for approval/.test(await waitText(page, tid("text-no-approvals"), /Nothing/, 20_000)), "back on Response, the queue is empty");
      ok(/connector timed out/.test(await text(page, tid("list-failures"))), "…and the day's failure is listed with its reason");

      // ── Protected assets: the list, and a containment held because of it ──
      console.log("\n=== response: a containment held on a protected asset ===");
      await page.waitForSelector(tid("card-protected-assets"), { timeout: 20_000 });
      ok(/Nothing is on the list yet/.test(await waitText(page, tid("text-no-protected"), /Nothing/, 20_000)), "the protected list starts empty and says so");
      await page.type(tid("input-protected-value"), "DC01");
      await page.type(tid("input-protected-note"), "domain controller");
      await page.click(tid("button-add-protected"));
      const listed = await waitText(page, tid("list-protected"), /dc01/, 20_000);
      ok(/Host · dc01/.test(listed.replace(/\s+/g, " ")) && /domain controller/.test(listed), `an administrator adds a host with the reason it is protected  ["${listed.replace(/\s+/g, " ").trim().slice(0, 60)}"]`);
      // The hold itself is filed by the dispatcher (tests/protected-assets-hold-containment.test.ts
      // proves that path); here one is placed as that path writes it, asked for by someone else.
      const held = await one(`INSERT INTO soar_held_actions (tenant_id, verb, target, protected_reason, action_reason, requested_by, playbook_name, step_name, expires_at)
        VALUES ($1,'isolate_host','dc01','target is on the protected list (dc01 — domain controller)','ui walk',$2,'Contain host','Isolate the host', NOW() + INTERVAL '1 day') RETURNING id`, [me.tenantId, requester]);
      await page.setViewport({ width: 390, height: 844 });
      await page.goto(`${BASE}/response`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid(`card-held-${held}`), { timeout: 40_000 });
      ok((await text(page, tid("text-count-approvals"))).trim() === "1", "the held action counts as waiting for approval");
      ok(/Isolate the host\s*dc01/.test(await text(page, tid(`text-held-action-${held}`))), "the card says what approving will do, and to what");
      const why = await text(page, tid(`text-held-why-${held}`));
      ok(/Not run: target is on the protected list \(dc01 — domain controller\)/.test(why) && /the playbook “Contain host”, step “Isolate the host”, run by Riley Requester/.test(why),
        "…why it did not run, and which playbook, step and person asked");
      const heldPhone = await page.evaluate((sel) => {
        const b = document.querySelector(sel) as HTMLElement; const r = b.getBoundingClientRect();
        return { h: r.height, inView: r.left >= 0 && r.right <= window.innerWidth, overflow: document.documentElement.scrollWidth - window.innerWidth };
      }, tid(`button-held-approve-${held}`));
      ok(heldPhone.h >= 44 && heldPhone.inView && heldPhone.overflow <= 1, `on a 390-pixel screen its Approve button is a full-size target and nothing runs off the side  [${Math.round(heldPhone.h)} px tall, overflow ${heldPhone.overflow}]`);
      await page.click(tid(`button-held-approve-${held}`));
      // No agent or connector covers dc01 in this database, so the approved action
      // cannot take effect — and the page has to say that, not "done".
      const outcome = await waitText(page, tid(`row-held-recent-${held}`), /Approved/, 30_000);
      ok(/Approved by Builder Ui, but it did not take effect/.test(outcome), `approving runs it and reports what really happened  ["${outcome.replace(/\s+/g, " ").trim().slice(0, 110)}"]`);
      ok(/Nothing is waiting for approval/.test(await waitText(page, tid("text-no-approvals"), /Nothing/, 20_000)), "…and the queue is empty again");
      const stored = (await pool.query(`SELECT status, decided_by, outcome FROM soar_held_actions WHERE id = $1`, [held])).rows[0];
      ok(stored.status === "approved" && stored.decided_by === me.id && stored.outcome?.effected === false && !/^refused: target is on the protected list/.test(stored.outcome?.detail ?? ""),
        `the decision is stored with who made it, and the action got past the protection  [${String(stored.outcome?.detail).slice(0, 80)}]`);
      await page.setViewport({ width: 1440, height: 1000 });
      const assetId = (await pool.query(`SELECT id FROM soar_protected_assets WHERE tenant_id = $1 AND value = 'dc01'`, [me.tenantId])).rows[0]?.id;
      await page.click(tid(`button-remove-protected-${assetId}`));
      ok(/Nothing is on the list yet/.test(await waitText(page, tid("text-no-protected"), /Nothing/, 20_000)), "an administrator removes the entry");

      // ── In force now: a containment, and an undo that cannot take effect ──
      console.log("\n=== response: undo a containment, retry a failed run ===");
      const blockId = await one(`INSERT INTO containment_leases (tenant_id, verb, target, via, reason, requested_by) VALUES ($1,'block_ip','203.0.113.50','fortigate:addrgrp-add','ui walk',$2) RETURNING id`, [me.tenantId, requester]);
      await page.goto(`${BASE}/response`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid(`row-containment-${blockId}`), { timeout: 40_000 });
      const inForce = (await text(page, tid(`row-containment-${blockId}`))).replace(/\s+/g, " ");
      ok(/Blocked 203\.0\.113\.50/.test(inForce) && /asked for by Riley Requester/.test(inForce) && /until someone lifts it/.test(inForce), `the block is listed as in force, with who asked and that it does not lift itself  ["${inForce.slice(0, 110)}"]`);
      await page.click(tid(`button-undo-${blockId}`));
      await page.waitForSelector(tid("button-undo-confirm"), { timeout: 10_000 });
      await page.click(tid("button-undo-confirm"));
      // No firewall is connected in this database, so the unblock cannot happen.
      const problem = await waitText(page, tid(`text-containment-problem-${blockId}`), /Last attempt/, 30_000);
      ok(/Last attempt to lift it:/.test(problem) && (await page.$(tid(`row-containment-${blockId}`))) !== null, `an undo that did not take effect leaves it listed, with the reason  ["${problem.replace(/\s+/g, " ").slice(0, 100)}"]`);
      const still = (await pool.query(`SELECT lifted_at FROM containment_leases WHERE id = $1`, [blockId])).rows[0];
      ok(still.lifted_at === null, "…and it is still recorded as in force");

      // ── Retry from the failed step ──
      await page.goto(`${BASE}/response/runs/${failedRun}`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("button-retry-run"), { timeout: 30_000 });
      ok(/Retrying starts at “Remember who”/.test(await text(page, tid("text-run-retry-plan"))), "a failed run says where a retry would start");
      await page.click(tid("button-retry-run"));
      await page.waitForSelector(tid("text-run-retry-of"), { timeout: 30_000 });
      const newRun = page.url().split("/").pop();
      ok(newRun !== failedRun && /A retry of an earlier run/.test(await text(page, tid("text-run-retry-of"))), "retrying opens the new run, which says which run it continues");
      ok(/Waiting for approval/.test(await waitText(page, tid("text-run-status"), /Waiting/, 20_000)), "this playbook needs approval, so its retry waits for approval too");
      await pool.end();
    }

    // ── One screen per job: User Management, and reference sets inside IOC Management ──
    console.log("\n=== user management and reference sets: one screen each ===");
    {
      await page.setViewport({ width: 1440, height: 1000 });
      await page.goto(`${BASE}/users`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("tab-users"), { timeout: 40_000 });
      await page.waitForSelector(tid("button-add-user"), { timeout: 20_000 });
      const tabs = await page.$$eval('[role="tab"]', (els) => els.map((e) => (e.textContent ?? "").trim()).filter(Boolean));
      ok(["Users", "Roles", "Two-factor", "Sessions", "Audit"].every((t) => tabs.includes(t)), `User Management has its five tabs  [${tabs.join(" | ")}]`);
      ok((await page.$$(tid("button-add-user"))).length === 1 && (await page.$$(tid("input-search-users"))).length === 0, "the Users tab is the one user list, with its Add User button and no second search");
      // The Add User form validates against the shared insert schema, which is
      // downloaded when the form first validates — not to draw the screen.
      {
        const schemaLoads = () => page.evaluate(() => performance.getEntriesByType("resource").filter((r) => /\/assets\/schema-[^/]+\.js$/.test(r.name)).length);
        ok((await schemaLoads()) === 0, "the user list is on screen and the database schema has not been downloaded");
        await page.click(tid("button-add-user"));
        await page.waitForSelector('[role="dialog"] button[type="submit"]', { timeout: 20_000 });
        await page.click('[role="dialog"] button[type="submit"]');
        const said = await page.waitForFunction(() => /Valid email is required/.test(document.querySelector('[role="dialog"]')?.textContent ?? ""), { timeout: 20_000 }).then(() => true, () => false);
        ok(said, "submitting the empty form puts the schema's own message on the field (\"Valid email is required\")");
        ok((await schemaLoads()) === 1, "and that is when the schema was downloaded — once");
        await page.keyboard.press("Escape");
      }
      await page.goto(`${BASE}/roles`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("button-create-role"), { timeout: 40_000 });
      ok(await page.$eval(tid("tab-roles"), (e) => e.getAttribute("data-state") === "active"), "the old /roles address opens the Roles tab");
      await page.goto(`${BASE}/security-audit-logs`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("button-export-audit"), { timeout: 40_000 });
      ok(await page.$eval(tid("tab-audit"), (e) => e.getAttribute("data-state") === "active"), "the old /security-audit-logs address opens the Audit tab, with its export");
      await page.click(tid("tab-sessions"));
      await page.waitForSelector(tid("button-save-session-settings"), { timeout: 20_000 });
      ok(/\/users\?tab=sessions$/.test(page.url()), `a tab has its own address  [${page.url().replace(BASE, "")}]`);
      await page.goto(`${BASE}/reference-sets`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("page-title"), { timeout: 40_000 });
      const iocPage = await page.evaluate(() => document.body.innerText);
      ok(/Reference Sets/.test(await text(page, tid("page-title"))) && /MISP Integration/.test(iocPage), "the old /reference-sets address opens IOC Management on its Reference Sets tab");
      const sidebar = await page.$$eval("nav a, aside a", (els) => els.map((e) => (e.textContent ?? "").trim()));
      ok(sidebar.includes("User Management") && !sidebar.includes("Roles") && !sidebar.includes("Security Audit Logs") && !sidebar.includes("Reference Sets"),
        "the sidebar lists User Management once, and no separate Roles, Security Audit Logs or Reference Sets");

      // Log Search and Detections: one sidebar entry each, tabs at the old addresses.
      const tabLabels = async () => page.$$eval('[data-testid="screen-tabs"] [role="tab"]', (els) => els.map((e) => (e.textContent ?? "").trim()));
      const activeTab = async () => page.$eval('[data-testid="screen-tabs"] [role="tab"][aria-selected="true"]', (e) => (e.textContent ?? "").trim());
      await page.goto(`${BASE}/log-search`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("screen-tab-saved"), { timeout: 40_000 });
      ok((await tabLabels()).join(" | ") === "Search | Saved | Live | Other instances" && (await activeTab()) === "Search", `Log Search has its four tabs, open on Search  [${(await tabLabels()).join(" | ")}]`);
      await page.click(tid("screen-tab-saved"));
      await page.waitForSelector(tid("btn-new-search"), { timeout: 30_000 });
      ok(/\/saved-searches$/.test(page.url()) && (await activeTab()) === "Saved", `the Saved tab is the saved-searches screen, at its old address  [${page.url().replace(BASE, "")}]`);
      await page.goto(`${BASE}/live-logs`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("screen-tab-live"), { timeout: 40_000 });
      ok((await activeTab()) === "Live" && /Live Log Stream/.test(await page.evaluate(() => document.body.innerText)), "the old /live-logs address opens the Live tab");
      await page.goto(`${BASE}/sigma-rules`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("screen-tab-sigma"), { timeout: 40_000 });
      ok((await tabLabels()).join(" | ") === "Live rules | Suppression | ATT&CK coverage | Drafts & templates | Sigma | Endpoint scan | Rule feeds" && (await activeTab()) === "Sigma",
        `the old /sigma-rules address opens Detections on its Sigma tab  [${(await tabLabels()).join(" | ")}]`);
      await page.goto(`${BASE}/detections`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("page-title"), { timeout: 40_000 });
      ok((await activeTab()) === "Live rules" && /pipeline evaluates/.test(await text(page, tid("screen-tab-hint"))), "Detections opens on the live rules and says they are the ones that fire");
      await page.click(tid("screen-tab-drafts"));
      await page.waitForFunction(() => /Not evaluated by the pipeline/.test(document.querySelector('[data-testid="screen-tab-hint"]')?.textContent ?? ""), { timeout: 20_000 });
      ok(/\/detection-rules$/.test(page.url()), "…and the drafts tab says it is not evaluated");
      const sidebar2 = await page.$$eval("nav a, aside a", (els) => els.map((e) => (e.textContent ?? "").trim()));
      ok(sidebar2.includes("Log Search") && sidebar2.includes("Detections") && !["Saved Searches", "Live Logs", "Federated Search", "Correlation Rules", "Detection Rules", "Sigma Rules", "Suppression Rules", "Threat-Scan Rules", "Detection Content"].some((l) => sidebar2.includes(l)),
        "the sidebar lists Log Search and Detections once each, and none of the nine screens that are now their tabs");
      const headers = await page.$$eval("header, [data-testid='siem-navigation']", (els) => els.length);
      ok(headers >= 1, "the screen still has its page header");

      // The remaining combined screens: each old address opens its tab.
      const opens: Array<[string, string, string]> = [
        ["/siem-alerts", "Offenses & Alerts", "Alerts"], ["/hunt-workbench", "Threat Hunting", "Workbench"], ["/ioc-enrichment", "Threat Intel", "Enrichment"],
        ["/fleet-health", "Agent Hub", "Health"], ["/ip-access-rules", "Sign-in & Access", "IP access rules"], ["/tenants/overview", "Tenants", "Overview"],
        ["/ai-task-assignments", "AI", "Tasks"], ["/storage-settings", "Storage & Retention", "Storage"], ["/scheduled-reports", "Notifications & Integrations", "Scheduled reports"],
        ["/update-center", "System", "Updates"], ["/access", "Sign-in & Access", "Single sign-on"], ["/ai-settings", "AI", "Models"],
      ];
      for (const [addr, screen, tab] of opens) {
        await page.goto(`${BASE}${addr}`, { waitUntil: "domcontentloaded", timeout: 40_000 });
        await page.waitForSelector('[data-testid="screen-tabs"] [role="tab"][aria-selected="true"]', { timeout: 40_000 });
        await page.waitForFunction(() => !/^\s*Loading…\s*$/.test(document.querySelector('[role="tabpanel"]')?.textContent ?? "Loading…"), { timeout: 40_000 });
        const got = await activeTab();
        const panel = (await page.$eval('[role="tabpanel"]', (e) => (e.textContent ?? "").trim().length));
        ok(got === tab && panel > 40, `${addr} opens ${screen} on ${tab}, with the screen drawn  [tab "${got}", ${panel} chars]`);
      }
      const sidebar3 = await page.$$eval("nav a, aside a", (els) => els.map((e) => (e.textContent ?? "").trim()).filter(Boolean));
      ok(["Offenses & Alerts", "Threat Intel", "Agent Hub", "Sign-in & Access", "Tenants", "AI", "Storage & Retention", "Notifications & Integrations", "System"].every((l) => sidebar3.includes(l))
        && !["SIEM Alerts", "Hunt Workbench", "IOC Management", "Fleet Health", "API Keys", "Billing", "AI Models", "Retention", "Scheduled Reports", "Update Center"].some((l) => sidebar3.includes(l)),
        "the sidebar lists each combined screen once and none of its tabs");

      // ── The dashboards and nine other pairs: every old address is a tab ──
      console.log("\n=== dashboards, vulnerabilities, investigate, cases, assets, risk, help: one screen each ===");
      const opens2: Array<[string, string, string]> = [
        ["/custom-dashboards", "Dashboard Hub", "My dashboards"], ["/dashboards", "Dashboard Hub", "My dashboards"], ["/dashboard", "Dashboard Hub", "Threat analytics"],
        ["/soc-command-center", "Dashboard Hub", "SOC command center"], ["/security-dashboard", "Dashboard Hub", "Platform security"],
        ["/executive-dashboard", "Executive & Metrics", "Executive"], ["/soc-metrics", "Executive & Metrics", "SOC metrics"], ["/roi-dashboard", "Executive & Metrics", "ROI"],
        ["/operations", "Operations", "Pipeline"], ["/observability", "Operations", "Observability"], ["/fleet-dashboard", "Operations", "Fleet"], ["/backup-dashboard", "Operations", "Backup"],
        ["/vulnerabilities", "Vulnerabilities", "Findings"], ["/vulnerability-overview", "Vulnerabilities", "Overview"],
        ["/investigate", "Investigate", "Entity"], ["/entity-profiling", "Investigate", "Entity"], ["/ueba", "Investigate", "Behavior"],
        ["/attack-chains", "Investigate", "Attack chains"], ["/attack-path", "Investigate", "Attack paths"],
        ["/network-flow", "Investigate", "Network flows"], ["/network-baseline", "Investigate", "Network baseline"],
        ["/cases", "Case Management", "Cases"], ["/artifacts", "Case Management", "Evidence"],
        ["/mitre-coverage", "Detections", "ATT&CK coverage"],
        ["/help", "Help & Support", "Support"], ["/support", "Help & Support", "Support"], ["/api-documentation", "Help & Support", "API reference"],
        ["/assets", "Assets & Network", "Assets"], ["/network-hierarchy", "Assets & Network", "Network hierarchy"],
        ["/compliance", "Risk & Compliance", "Compliance"], ["/zero-trust", "Risk & Compliance", "Zero trust"], ["/breach-calculator", "Risk & Compliance", "Breach calculator"],
        ["/dark-web-monitoring", "Threat Intel", "Dark web"], ["/supply-chain", "Threat Intel", "Supply chain"],
      ];
      for (const [addr, screen, tab] of opens2) {
        await page.goto(`${BASE}${addr}`, { waitUntil: "domcontentloaded", timeout: 40_000 });
        await page.waitForSelector('[data-testid="screen-tabs"] [role="tab"][aria-selected="true"]', { timeout: 40_000 });
        // Drawn: past the "Loading…" of the tab's code, and past a skeleton that has no text yet.
        await page.waitForFunction(() => { const t = (document.querySelector('[role="tabpanel"]')?.textContent ?? "").trim(); return t.length > 40 && t !== "Loading…"; }, { timeout: 40_000 }).catch(() => undefined);
        const got = await activeTab();
        const seen = await page.evaluate(() => {
          // (No named helper in here: the test runner wraps one in a call the page does not have.)
          const panel = document.querySelector('[role="tabpanel"]');
          return {
            title: (document.querySelector('[data-testid="screen-tabs"] [role="tablist"]')?.getAttribute("aria-label") ?? "").replace(/ sections$/, ""),
            h1: [...document.querySelectorAll("h1")].filter((e) => e.getBoundingClientRect().width > 0 && e.getBoundingClientRect().height > 0).length,
            // A page title in all but tag: a large heading at the very top of the tab.
            bigTop: [...(panel?.querySelectorAll("h1, h2") ?? [])].filter((e) => { const r = e.getBoundingClientRect(); return r.width > 0 && parseFloat(getComputedStyle(e).fontSize) >= 22 && r.top - (panel as Element).getBoundingClientRect().top < 160; }).map((e) => (e.textContent ?? "").trim().slice(0, 40)),
            chars: (panel?.textContent ?? "").trim().length,
            back: [...(panel?.querySelectorAll("button") ?? [])].filter((b) => b.getBoundingClientRect().width > 0 && /^\s*Back( to \w+)?\s*$/.test(b.textContent ?? "")).length,
            crashed: /Something went wrong|Access Restricted/.test(panel?.textContent ?? ""),
          };
        });
        // UI_SHOTS=<dir> keeps a picture of each, for a person to look at.
        if (process.env.UI_SHOTS) await page.screenshot({ path: `${process.env.UI_SHOTS}/${addr.slice(1)}.png` }).catch(() => undefined);
        ok(got === tab && seen.chars > 40 && !seen.crashed, `${addr} opens ${screen} on ${tab}, with the screen drawn  [tab "${got}", ${seen.chars} chars]`);
        // A dashboard you built is titled with its own name (and you rename it there); no other tab repeats a title.
        ok(seen.title === screen && seen.h1 === 0 && seen.bigTop.length === 0 && seen.back === 0, `…as a tab of ${screen}, with no second title and no Back button of its own  [screen "${seen.title}", ${seen.h1} h1, ${seen.back} back${seen.bigTop.length ? `, titled "${seen.bigTop.join(" / ")}"` : ""}]`);
      }
      const sidebar4 = await page.$$eval("nav a, aside a", (els) => els.map((e) => (e.textContent ?? "").trim()).filter(Boolean));
      ok(["Dashboard Hub", "Executive & Metrics", "Operations", "Vulnerabilities", "Investigate", "Case Management", "Assets & Network", "Risk & Compliance", "Help & Support"].every((l) => sidebar4.includes(l))
        && !["SOC Command Center", "Security Dashboard", "ROI Dashboard", "SOC Metrics", "Observability", "Fleet", "Backup", "Vulnerability Overview", "Attack Chains", "Attack Path", "Network Flow", "Network Baseline", "Entity Profiling", "UEBA",
             "Network Hierarchy", "Zero Trust", "Breach Calculator", "Dark Web Monitor", "Supply Chain", "Artifacts", "MITRE Coverage", "API Docs", "Support"].some((l) => sidebar4.includes(l)),
        "the sidebar lists each combined screen once and none of their tabs");
      {
        // Operations showed Total Alerts and Log Sources twice: a row of three link cards above the row of six counts.
        await page.goto(`${BASE}/operations`, { waitUntil: "domcontentloaded", timeout: 40_000 });
        await page.waitForSelector(tid("card-total-alerts"), { timeout: 40_000 });
        // (The Infrastructure Summary at the foot of the page is an inventory of what is configured and is left as it is.)
        const text = await page.$eval('[role="tabpanel"]', (e) => e.textContent ?? "");
        const top = text.slice(0, text.indexOf("Infrastructure Summary") > 0 ? text.indexOf("Infrastructure Summary") : undefined);
        const count = (t: string) => top.split(t).length - 1;
        ok(count("Total Alerts") === 1 && count("Log Sources") === 1 && !/Click to view all alerts/.test(text), `Operations shows each count once  [Total Alerts ×${count("Total Alerts")}, Log Sources ×${count("Log Sources")}]`);
        const linked = await page.$$eval('[role="tabpanel"] a[href]', (els) => els.filter((a) => a.querySelector('[data-testid^="card-"]')).map((a) => a.getAttribute("href")));
        ok(linked.includes("/siem-alerts") && linked.includes("/log-sources") && linked.includes("/correlation-rules"), `…and the cards that count something you can open are links to it  [${linked.join(", ")}]`);
      }

      // ── Getting logs in: is it working, add a source, try a line ──
      console.log("\n=== log sources: is it working, add a source, try a line ===");
      await page.goto(`${BASE}/log-sources`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("card-source-status"), { timeout: 40_000 });
      const statusText = (await waitText(page, tid("card-source-status"), /web-01|No source has sent/, 30_000)).replace(/\s+/g, " ");
      // The gate keys the HTTP ingest path by its ingest source, so that is the name listed.
      ok(/1 source · all working/.test(statusText) && /Working · last event/.test(statusText) && /Working: \d+ stored/.test(statusText), `the source that sent the failed sign-ins earlier is listed as working, with what was stored  ["${statusText.slice(0, 200)}"]`);
      await page.goto(`${BASE}/log-sources?tab=add`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      await page.waitForSelector(tid("card-add-source"), { timeout: 40_000 });
      ok(await page.$eval(tid("tab-add-source"), (e) => e.getAttribute("data-state") === "active"), "?tab=add opens the Add a source tab — a fix link lands where it means");
      await page.click(tid("button-add-source-kind-linux"));
      // Wait for the real address: the panel shows "<this-server>" until the listeners arrive, and reading it then failed one run in four.
      const cmd = await waitText(page, tid("panel-add-source-instructions"), /rsyslog[\s\S]*@@(?!<this-server>)/, 20_000);
      const host = (await fetch(`${BASE}/api/log-sources/listeners`, { headers: { cookie } }).then((r) => r.json()) as any).host as string;
      ok(cmd.includes(`@@${host}:`) && /logger -n/.test(cmd), `the Linux command names this server and its port  ["${cmd.replace(/\s+/g, " ").slice(0, 150)}"]`);
      ok(/watching for the first event/.test(await waitText(page, tid("panel-arrivals"), /watching|Working/, 20_000)), "…and the page starts watching for the first event");
      await page.type(tid("input-try-line"), "Nov 15 09:14:02 web-09 sshd[2211]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2");
      await page.click(tid("button-try-line"));
      const tried = (await waitText(page, tid("panel-try-line-result"), /ExSIEM reads this as|No parser/, 20_000)).replace(/\s+/g, " ");
      ok(/ExSIEM reads this as/.test(tried) && /203\.0\.113\.9/.test(tried) && /admin/.test(tried), `a pasted sshd line comes back recognised, with its address and user  ["${tried.slice(0, 160)}"]`);
      await page.setViewport({ width: 390, height: 844 });
      const narrow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
      ok(narrow <= 1, `the guide fits a 390-pixel screen  [overflow ${narrow}]`);
      await page.setViewport({ width: 1440, height: 1000 });

      // ── First run: three steps ──
      await page.goto(`${BASE}/onboarding`, { waitUntil: "domcontentloaded", timeout: 40_000 });
      const wizard = await waitText(page, "body", /Step \d of \d/, 40_000);
      ok(/of 3/.test(wizard) && !/of 8/.test(wizard), "the first-run wizard has three steps");
    }

    ok(pageErrors.length === 0, `no uncaught page error along the way  [${pageErrors.join(" ; ").slice(0, 300)}]`);
  } catch (err: any) {
    ok(false, `the walk completed  [${String(err?.message ?? err).slice(0, 400)}]`);
  } finally {
    try { await browser?.close(); } catch { /* ignore */ }
    shutdown();
  }
  console.log(`\nbuilders-ui: ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}
void main();
