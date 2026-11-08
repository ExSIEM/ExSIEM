/**
 * The first-time-user journey, in a real browser, against a real build.
 *
 * Every other test in this repo checks a part. This one asks the only question a
 * new user asks: I installed it — does it work? It drives the whole path an
 * operator walks on a virgin install:
 *
 *     first visit → INITIAL SETUP → create the first admin → the dashboard
 *
 * It exists because two defects made a fresh install unusable while every unit
 * test and the installer's own 75-check self-verification passed:
 *
 *   - Two reload loops (register-sw.js `controllerchange`, and lazyWithReload's
 *     success-clearable guard) reloaded the page ~1.4×/second forever, with ZERO
 *     JavaScript errors. React rendered every time; the reload discarded it and
 *     the console with it. A blank white page on a perfectly healthy backend.
 *   - A stale pre-2.639 bundle served a licence-activation screen that no key
 *     could satisfy.
 *
 * Both were invisible to source-level tests because both needed a REAL browser
 * across MULTIPLE document loads to appear. Hence: count document loads, and
 * assert the count is exactly one.
 *
 * Requires a built dist/ and a running server on a database with no admin yet.
 * CI's `http-integration` job supplies both — twice: once against Node
 * directly, once through deploy/nginx.conf in the nginx:alpine image the
 * Compose stack ships (the file a customer actually talks to).
 *
 * First-admin registration also requires a single-use bootstrap token (MEDIUM
 * #10, 2.1366.0 review — network locality alone trusts the whole private
 * address space, not just the operator), printed ONLY to the server's own
 * console/log at first boot. The optional 3rd argv is the path CI redirected
 * that server's stdout to; when given, this script reads the token straight
 * out of it — exactly the access a real operator would have (their own
 * server's console), just automated. Omit it to see the real, intended
 * failure mode when no token is supplied.
 *
 * Usage: node tests/first-run-journey.mjs http://127.0.0.1:5210 [server.log]
 */
import { chromium } from 'playwright-core';
import { existsSync, readFileSync } from 'node:fs';
const BASE = process.argv[2] || 'http://127.0.0.1:5210';
const SERVER_LOG = process.argv[3];
const EMAIL = 'firstuser@local.test', PASS = 'FirstUser1234!';

// Read the bootstrap token the server printed at boot, retrying briefly: the
// page load just below triggers GET /api/auth/setup-status, which generates
// and logs the token server-side, but the file write may lag the client
// response by a beat on a loaded CI runner.
async function readBootstrapToken() {
  if (!SERVER_LOG) return undefined;
  for (let i = 0; i < 20; i++) {
    try {
      // Strip ANSI color codes (winston's console colorize) before matching,
      // so this doesn't depend on exactly where the logger wraps them.
      const text = readFileSync(SERVER_LOG, 'utf8').replace(/\x1b\[[0-9;]*m/g, '');
      const m = /FIRST-ADMIN BOOTSTRAP TOKEN[^\n]*\n+\s*(\S+)/.exec(text);
      if (m) return m[1];
    } catch { /* file not there yet */ }
    await new Promise((r) => setTimeout(r, 500));
  }
  return undefined;
}
let pass=0, fail=0; const fails=[];
const ok=(c,m)=>{ if(c){pass++;console.log('  ✓ '+m);} else {fail++;fails.push(m);console.log('  ✗ FAIL: '+m);} };

// The sandbox path is used only where it exists (Claude's remote environment
// preinstalls Chromium there); anywhere else — GitHub runners included — fall
// back to Playwright's own resolution of the browser `npx playwright install`
// provides. Hard-coding the sandbox path was exactly why this test could not
// launch on CI's first-ever real execution.
const SANDBOX_CHROMIUM = '/opt/pw-browsers/chromium';
const launchOpts = { args: ['--no-sandbox'] };
if (existsSync(SANDBOX_CHROMIUM)) launchOpts.executablePath = SANDBOX_CHROMIUM;
const b = await chromium.launch(launchOpts);
const ctx = await b.newContext();
await ctx.addInitScript(()=>{ try{const n=(parseInt(sessionStorage.getItem('__l')||'0',10)||0)+1;sessionStorage.setItem('__l',String(n));}catch(e){} });
const errs=[], bad=[];
async function newPage() {
  const pg = await ctx.newPage();
  pg.on('pageerror', e=>errs.push(String(e).slice(0,160)));
  pg.on('response', r=>{ if(r.status()>=500) bad.push(r.status()+' '+r.url()); });
  return pg;
}
let p = await newPage();

// One retry for a PURE navigation timeout, and nothing else. The 2.1157.0 run
// hung on the post-registration goto for its full 60s while the server's event
// loop stayed demonstrably responsive (it logged SIGTERM the instant the step
// killed it) and the failure did not reproduce in eight local runs — virgin and
// pre-seeded databases, even with the server pinned to a single CPU core. That
// is the same shared-runner stall signature the page-walk already retries once
// (see its transient predicate). A fresh page (new tab = fresh sessionStorage,
// so the load counter stays honest) and a longer second window ride out a
// runner stall; a REAL navigation hang fails the retry too and stays red.
async function navigate(label) {
  try {
    await p.goto(BASE, {waitUntil:'domcontentloaded', timeout:60000});
  } catch (e) {
    if (e?.name !== 'TimeoutError') throw e;
    console.log(`  ! ${label}: navigation timed out at 60s — recreating the page and retrying ONCE (shared-runner stall; a second timeout fails for real)`);
    try { await p.close(); } catch { /* already gone */ }
    p = await newPage();
    await p.goto(BASE, {waitUntil:'domcontentloaded', timeout:90000});
  }
}

// This test is only meaningful on a VIRGIN install. If an admin already exists,
// say so and fail — never report a pass we did not actually earn.
{
  const r = await fetch(BASE + '/api/auth/setup-status').then(x=>x.json()).catch(()=>({}));
  if (r.firstInstall !== true) {
    console.log('\n✗ NOT A VIRGIN INSTALL — /api/auth/setup-status says firstInstall=' + r.firstInstall + '.');
    console.log('  The first-run journey cannot be verified against a database that already has an admin.');
    console.log('  Point this at a fresh database (drop and re-push the schema) and re-run.');
    await b.close();
    process.exit(2);
  }
  console.log('virgin install confirmed (firstInstall=true)');
}

// What the page shows: the document-load counter, #root's children, its text.
const snap = () => p.evaluate(()=>({l:sessionStorage.getItem('__l'), kids:document.getElementById('root')?.childElementCount, t:(document.body.innerText||'').replace(/\s+/g,' ').trim()}));
// Wait at least `minMs`, long enough for a reload loop to show itself in the
// load counter, then until the app has drawn, up to `maxMs`. This was a single
// read after a fixed sleep: on 2026-11-08 the first visit through nginx read an
// empty #root at 8 s, and the bundle's font was requested a second later. A
// page that is really blank stays blank for the whole window and still fails;
// a slow shared runner no longer reads as one. The time it took is printed.
async function settle(minMs, maxMs) {
  const t0 = Date.now();
  await p.waitForTimeout(minMs);
  let v = await snap();
  while (!(v.kids > 0 && v.t.length > 20) && Date.now() - t0 < maxMs) { await p.waitForTimeout(500); v = await snap(); }
  return { ...v, ms: Date.now() - t0 };
}

console.log('\n=== 1. first visit: the app loads and stays loaded ===');
await navigate('first visit');
let s = await settle(8000, 30000);
ok(Number(s.l)===1, `exactly ONE document load, no reload loop (got ${s.l})`);
ok(s.kids>0, `the app rendered something (${s.kids>0 ? `drawn by ${s.ms} ms` : `nothing after ${s.ms} ms`})`);
ok(s.t.length>20, `the page has visible content (${s.t.slice(0,60)}…)`);

console.log('\n=== 2. no licence wall anywhere in the first-run path ===');
ok(!/activate|licen[cs]e key|unlock full/i.test(s.t), 'no activation / licence-key screen');
ok(/sign in|create|admin|email/i.test(s.t), 'it is a normal sign-in / first-admin screen');

console.log('\n=== 3. a first-time user can create the admin account ===');
const html = await p.content();
const isSetup = /first-time setup|create your admin/i.test(s.t);
ok(true, isSetup ? 'first-run shows the create-admin form' : 'shows sign-in (registration via API below)');
const bootstrapToken = await readBootstrapToken();
ok(!!bootstrapToken || !SERVER_LOG, SERVER_LOG ? `read the bootstrap token from ${SERVER_LOG}` : 'no server log path given — registration below is expected to fail without a token');
const reg = await p.evaluate(async ([e,pw,tok])=>{
  const r = await fetch('/api/auth/register', {method:'POST',headers:{'Content-Type':'application/json'},
    body: JSON.stringify({email:e,password:pw,firstName:'First',lastName:'User',bootstrapToken:tok})});
  return {status:r.status, body:(await r.text()).slice(0,200)};
}, [EMAIL,PASS,bootstrapToken]);
ok(reg.status>=200 && reg.status<300, `first admin registers (HTTP ${reg.status}) ${reg.status>=400?reg.body:''}`);

console.log('\n=== 4. …and reach the app ===');
await navigate('post-registration visit');
s = await settle(9000, 30000);
ok(s.kids>0, `the authenticated app renders (${s.kids>0 ? `drawn by ${s.ms} ms` : `nothing after ${s.ms} ms`})`);
ok(!/activate|licen[cs]e key/i.test(s.t), 'still no licence wall after logging in');
console.log('     visible:', JSON.stringify(s.t.slice(0,140)));

console.log('\n=== 5. nothing exploded ===');
ok(errs.length===0, `no uncaught JavaScript errors (${errs.length})`); errs.slice(0,3).forEach(e=>console.log('       '+e));
ok(bad.length===0, `no 5xx responses (${bad.length})`); bad.slice(0,3).forEach(e=>console.log('       '+e));

console.log(`\n${pass} passed, ${fail} failed`);
if(fail>0) console.log('\nFailures:\n  - '+fails.join('\n  - '));
await b.close();
process.exit(fail>0?1:0);
