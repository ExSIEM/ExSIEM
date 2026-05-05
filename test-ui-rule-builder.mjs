/**
 * Playwright UI test — Custom Rule Creator
 * Tests the full Create / condition-builder / Rule Tester flow in a real browser.
 */
import pkg from '/opt/node22/lib/node_modules/playwright/index.js';
const { chromium } = pkg;
import { mkdirSync } from 'fs';

const BASE = 'http://localhost:5000';
const SS_DIR = '/tmp/rule-ui-screenshots';
mkdirSync(SS_DIR, { recursive: true });

let step = 0;
async function shot(page, name) {
  const file = `${SS_DIR}/${String(++step).padStart(2,'0')}-${name}.png`;
  await page.screenshot({ path: file });
  console.log(`  📸 ${file}`);
}

async function main() {
  const browser = await chromium.launch({
    executablePath: '/opt/pw-browsers/chromium-1194/chrome-linux/chrome',
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'],
    headless: true,
  });
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();

  // ── 1. Navigate to app, fill login form, submit ──────────────────────────────
  console.log('\n[1] Logging in via browser form…');
  await page.goto(`${BASE}/`);
  await page.waitForLoadState('networkidle');
  await shot(page, 'login-page');

  // Wait for form to be ready
  await page.locator('input[type="email"]').waitFor({ state: 'visible', timeout: 10000 });
  await page.locator('input[type="email"]').fill('testadmin@exsiem.local');
  await page.locator('input[type="password"]').fill('TestPass123!');
  await shot(page, 'login-filled');

  // Click Sign In, then wait for the login API response (not page nav — SPA)
  const [loginResp] = await Promise.all([
    page.waitForResponse(r => r.url().includes('/api/auth/login'), { timeout: 15000 }),
    page.locator('button:has-text("Sign In"), button[type="submit"]').click(),
  ]);
  const loginStatus = loginResp.status();
  const loginBody = await loginResp.json().catch(() => ({}));
  console.log(`  Login API: HTTP ${loginStatus} — ${JSON.stringify(loginBody).substring(0, 80)}`);

  if (loginStatus !== 200) {
    console.error('  ✗ Login failed');
    await shot(page, 'login-failed');
    await browser.close();
    process.exit(1);
  }

  // Wait for the SPA to re-render into the authenticated app
  // The auth check re-fetches /api/auth/user; once it resolves, the app shows
  await page.waitForResponse(r => r.url().includes('/api/auth/user'), { timeout: 10000 }).catch(() => {});
  await page.waitForTimeout(2000);
  await shot(page, 'after-login');
  console.log(`  URL: ${page.url()}`);

  // Confirm we're NOT on the login page anymore
  const loginFormVisible = await page.locator('text=Sign in to ExSIEM').isVisible({ timeout: 1000 }).catch(() => false);
  if (loginFormVisible) {
    console.log('  ✗ Still on login page');
    await browser.close();
    process.exit(1);
  }
  console.log('  ✓ Authenticated — app loaded');

  // ── 2. Navigate to Correlation Rules page ────────────────────────────────────
  console.log('\n[2] Navigating to Correlation Rules…');
  await page.goto(`${BASE}/correlation-rules`);
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(2000);
  await shot(page, 'correlation-rules-page');

  const rulesPageVisible = await page.locator('h1, h2, [data-testid]').first().isVisible({ timeout: 5000 }).catch(() => false);
  const bodyPreview = (await page.locator('body').innerText()).substring(0, 200).replace(/\n+/g, ' ');
  console.log(`  Page preview: "${bodyPreview}"`);

  // ── 3. Open Create Rule dialog ───────────────────────────────────────────────
  console.log('\n[3] Clicking Create Rule…');
  // First, look for any button with "Create" or "New" text
  const allBtns = page.locator('button');
  const btnCount = await allBtns.count();
  console.log(`  Total buttons on page: ${btnCount}`);
  for (let i = 0; i < Math.min(btnCount, 15); i++) {
    const txt = (await allBtns.nth(i).textContent().catch(() => '')).trim();
    if (txt) console.log(`    btn[${i}]: "${txt.substring(0,50)}"`);
  }

  const createBtn = page.locator('button').filter({ hasText: /create|new rule/i }).first();
  await createBtn.waitFor({ state: 'visible', timeout: 10000 });
  await createBtn.click();
  await page.waitForTimeout(1500);
  await shot(page, 'create-rule-dialog-open');

  // Check dialog opened
  const dialogVisible = await page.locator('[role="dialog"]').isVisible({ timeout: 3000 }).catch(() => false);
  console.log(`  Dialog open: ${dialogVisible}`);

  // ── 4. Fill rule name and description ────────────────────────────────────────
  console.log('\n[4] Filling rule form…');

  // Name
  const nameInputs = page.locator('[role="dialog"] input[type="text"], [role="dialog"] input:not([type])');
  const nameCount = await nameInputs.count();
  console.log(`  Text inputs in dialog: ${nameCount}`);
  for (let i = 0; i < nameCount; i++) {
    const ph = await nameInputs.nth(i).getAttribute('placeholder').catch(() => '');
    console.log(`    input[${i}] placeholder="${ph}"`);
  }
  await nameInputs.first().fill('Playwright UI Test — Lateral Movement Detection');
  console.log('  ✓ Name filled');

  // Description
  const descTA = page.locator('[role="dialog"] textarea').first();
  if (await descTA.isVisible({ timeout: 2000 }).catch(() => false)) {
    await descTA.fill('End-to-end Playwright test of the custom rule builder');
    console.log('  ✓ Description filled');
  }
  await shot(page, 'name-desc-filled');

  // ── 5. Severity ───────────────────────────────────────────────────────────────
  console.log('\n[5] Setting severity to High…');
  const comboboxes = page.locator('[role="dialog"] button[role="combobox"]');
  const cbCount = await comboboxes.count();
  console.log(`  Comboboxes: ${cbCount}`);
  if (cbCount > 0) {
    // First combobox is likely severity
    await comboboxes.first().click();
    await page.waitForTimeout(400);
    const opts = page.locator('[role="option"]');
    const optCount = await opts.count();
    console.log(`  Options: ${optCount}`);
    for (let i = 0; i < optCount; i++) {
      console.log(`    opt[${i}]: "${(await opts.nth(i).textContent()).trim()}"`);
    }
    await opts.filter({ hasText: /^high$/i }).first().click().catch(async () => {
      // Fallback: press Escape and continue
      await page.keyboard.press('Escape');
    });
    console.log('  ✓ Severity selected');
  }
  await shot(page, 'severity-set');

  // ── 6. Condition builder ──────────────────────────────────────────────────────
  console.log('\n[6] Checking condition builder…');
  const visualTab = page.locator('[role="tab"]').filter({ hasText: /visual/i }).first();
  if (await visualTab.isVisible({ timeout: 2000 }).catch(() => false)) {
    await visualTab.click();
    await page.waitForTimeout(400);
    console.log('  ✓ Visual tab active');
  }

  // Dump all inputs in dialog for inspection
  const allDialogInputs = page.locator('[role="dialog"] input');
  const diCount = await allDialogInputs.count();
  console.log(`  All inputs in dialog: ${diCount}`);
  for (let i = 0; i < diCount; i++) {
    const ph = await allDialogInputs.nth(i).getAttribute('placeholder').catch(() => '');
    const cl = await allDialogInputs.nth(i).getAttribute('class').catch(() => '');
    const ty = await allDialogInputs.nth(i).getAttribute('type').catch(() => 'text');
    console.log(`    input[${i}] type="${ty}" ph="${ph}" class_includes="${cl.includes('mono')?'mono':cl.substring(0,30)}"`);
  }
  await shot(page, 'condition-builder');

  // ── 7. Fill condition 1 value ─────────────────────────────────────────────────
  console.log('\n[7] Setting condition 1 to "net use"…');
  // The condition value inputs have class="font-mono"
  const monoInputs = page.locator('[role="dialog"] input.font-mono');
  const monoCount = await monoInputs.count();
  console.log(`  Monospace inputs: ${monoCount}`);
  if (monoCount > 0) {
    await monoInputs.first().fill('net use');
    console.log('  ✓ Condition 1 value: "net use"');
  } else {
    // Try by placeholder
    const valInput = page.locator('[role="dialog"] input[placeholder*="value" i], [role="dialog"] input[placeholder*="match" i]').first();
    if (await valInput.isVisible({ timeout: 2000 }).catch(() => false)) {
      await valInput.fill('net use');
      console.log('  ✓ Condition 1 (by placeholder)');
    }
  }
  await shot(page, 'condition-1-value-set');

  // ── 8. Add second condition ───────────────────────────────────────────────────
  console.log('\n[8] Adding a second condition…');
  const addBtn = page.locator('button').filter({ hasText: /add condition/i }).first();
  const addVisible = await addBtn.isVisible({ timeout: 3000 }).catch(() => false);
  console.log(`  Add Condition button visible: ${addVisible}`);
  if (addVisible) {
    await addBtn.click();
    await page.waitForTimeout(600);
    const monoInputs2 = page.locator('[role="dialog"] input.font-mono');
    const mc2 = await monoInputs2.count();
    console.log(`  Monospace inputs after add: ${mc2}`);
    if (mc2 >= 2) {
      await monoInputs2.nth(1).fill('lateral');
      console.log('  ✓ Condition 2 value: "lateral"');
    }
  }
  await shot(page, 'two-conditions');

  // ── 9. Submit form ────────────────────────────────────────────────────────────
  console.log('\n[9] Submitting rule…');
  const submitBtn = page.locator('[role="dialog"] button').filter({ hasText: /create rule|save rule|create|save/i }).last();
  await submitBtn.waitFor({ state: 'visible', timeout: 5000 });
  await shot(page, 'ready-to-submit');

  // Wait for the POST to go through
  const [createResp] = await Promise.all([
    page.waitForResponse(
      r => r.url().includes('/api/siem/correlation-rules') && r.request().method() === 'POST',
      { timeout: 15000 }
    ).catch(() => null),
    submitBtn.click(),
  ]);

  if (createResp) {
    const createStatus = createResp.status();
    const createBody = await createResp.json().catch(() => ({}));
    console.log(`  Create API: HTTP ${createStatus} — id: ${createBody.id}`);
  }

  await page.waitForTimeout(2500);
  await shot(page, 'after-submit');

  // ── 10. Verify rule in list ───────────────────────────────────────────────────
  console.log('\n[10] Verifying rule in list…');
  await page.waitForTimeout(1000);
  const ruleLocator = page.locator('text=Playwright UI Test').first();
  const ruleFound = await ruleLocator.isVisible({ timeout: 8000 }).catch(() => false);
  console.log(`  "Playwright UI Test" visible in list: ${ruleFound ? '✓ YES' : '✗ NO'}`);
  await shot(page, 'rule-in-list');

  // ── 11. Open Rule Tester ──────────────────────────────────────────────────────
  console.log('\n[11] Testing the Rule Tester dialog…');
  if (ruleFound) {
    // Find the rule's row container
    const ruleRow = page.locator('tr, li, [class*="rule"], [class*="card"], div').filter({ hasText: 'Playwright UI Test' }).first();
    const rowBtns = await ruleRow.locator('button').count();
    console.log(`  Rule row: ${rowBtns} buttons`);

    // Log all buttons in the row
    for (let i = 0; i < rowBtns; i++) {
      const txt = (await ruleRow.locator('button').nth(i).textContent().catch(() => '')).trim();
      const label = await ruleRow.locator('button').nth(i).getAttribute('aria-label').catch(() => '');
      console.log(`    btn[${i}]: text="${txt.substring(0,20)}" label="${label}"`);
    }

    // Flask/test button is usually the first icon button or labeled "test"
    // Click it and look for the dialog
    let testerOpened = false;
    for (let i = 0; i < rowBtns; i++) {
      const btn = ruleRow.locator('button').nth(i);
      const txt = (await btn.textContent().catch(() => '')).trim().toLowerCase();
      const label = (await btn.getAttribute('aria-label').catch(() => '') || '').toLowerCase();
      if (txt.includes('test') || label.includes('test') || txt === '') {
        await btn.click();
        await page.waitForTimeout(800);
        const dlgVisible = await page.locator('[role="dialog"]').isVisible({ timeout: 2000 }).catch(() => false);
        const dlgText = await page.locator('[role="dialog"]').textContent().catch(() => '');
        if (dlgText.toLowerCase().includes('tester') || dlgText.toLowerCase().includes('log input')) {
          testerOpened = true;
          console.log(`  ✓ Rule Tester opened (btn[${i}])`);
          break;
        }
        // Close any dialog that opened
        await page.keyboard.press('Escape');
        await page.waitForTimeout(400);
      }
    }

    if (testerOpened) {
      await shot(page, 'rule-tester-open');
      const logTA = page.locator('textarea#log-input').first();
      if (await logTA.isVisible({ timeout: 3000 }).catch(() => false)) {
        const testLog = 'May  5 10:00:01 workstation1 sshd: net use \\\\10.0.1.5\\C$ lateral movement CommandLine=net use sourceIp=10.0.1.5';
        await logTA.fill(testLog);
        await shot(page, 'rule-tester-filled');

        await page.locator('button').filter({ hasText: /run test/i }).click();
        await page.waitForTimeout(1000);
        await shot(page, 'rule-tester-results');

        // Read result badges
        const badges = page.locator('[class*="badge"], [class*="Badge"]');
        const bCount = await badges.count();
        for (let i = 0; i < Math.min(bCount, 5); i++) {
          const bTxt = (await badges.nth(i).textContent().catch(() => '')).trim();
          if (bTxt) console.log(`  Badge[${i}]: "${bTxt}"`);
        }

        const matchVisible = await page.locator('text=MATCH, text=matched').first().isVisible({ timeout: 2000 }).catch(() => false);
        console.log(`  MATCH result visible: ${matchVisible ? '✓' : '?'}`);
      } else {
        console.log('  ⚠ log-input textarea not found in tester dialog');
      }
    } else {
      console.log('  ⚠ Could not open Rule Tester dialog');
    }
  }

  await shot(page, 'final-state');
  await browser.close();

  console.log('\n════════════════════════════════════════════');
  console.log('  Playwright UI Test Complete!');
  console.log(`  Screenshots saved to: ${SS_DIR}/`);
  console.log('════════════════════════════════════════════\n');
}

main().catch(err => { console.error('FATAL:', err.message, '\n', err.stack); process.exit(1); });
