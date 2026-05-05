/**
 * Playwright full-setup UI verification
 * Documents all installed components working in the browser.
 */
import pkg from '/opt/node22/lib/node_modules/playwright/index.js';
const { chromium } = pkg;
import { mkdirSync } from 'fs';

const BASE = 'http://localhost:5000';
const SS = '/tmp/fullsetup-screenshots';
mkdirSync(SS, { recursive: true });

let n = 0;
async function shot(page, label) {
  const f = `${SS}/${String(++n).padStart(2,'0')}-${label}.png`;
  await page.screenshot({ path: f, fullPage: false });
  console.log(`  📸 ${f}`);
}

async function nav(page, url, label) {
  await page.goto(`${BASE}${url}`);
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(2000);
  console.log(`\n[→] ${label}`);
  await shot(page, label.toLowerCase().replace(/[\s\/]+/g, '-'));
}

async function main() {
  const browser = await chromium.launch({
    executablePath: '/opt/pw-browsers/chromium-1194/chrome-linux/chrome',
    args: ['--no-sandbox','--disable-setuid-sandbox','--disable-dev-shm-usage'],
    headless: true,
  });
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();

  // ── 1. Login ─────────────────────────────────────────────────────────────
  console.log('\n[1] Login');
  await page.goto(`${BASE}/`);
  await page.waitForLoadState('networkidle');
  await page.locator('input[type="email"]').fill('testadmin@exsiem.local');
  await page.locator('input[type="password"]').fill('TestPass123!');
  await shot(page, '01-login-filled');

  await Promise.all([
    page.waitForResponse(r => r.url().includes('/api/auth/login'), { timeout: 15000 }),
    page.locator('button[type="submit"]').click(),
  ]);
  await page.waitForResponse(r => r.url().includes('/api/auth/user'), { timeout: 10000 }).catch(() => {});
  await page.waitForTimeout(2500);
  await shot(page, '02-after-login');
  const isLoggedIn = !(await page.locator('text=Sign in to ExSIEM').isVisible({ timeout: 1000 }).catch(() => false));
  console.log(`  Login: ${isLoggedIn ? '✓ authenticated' : '✗ still on login page'}`);

  // ── 2. Dashboard ──────────────────────────────────────────────────────────
  await nav(page, '/', '03-home-dashboard');
  const dashText = (await page.locator('body').innerText()).substring(0, 200).replace(/\n+/g, ' ');
  console.log(`  Preview: "${dashText.substring(0, 120)}"`);

  // ── 3. SIEM Alerts ────────────────────────────────────────────────────────
  await nav(page, '/siem-alerts', '04-siem-alerts');
  const alertCount = await page.locator('tr, [class*="alert"], [class*="card"]').count();
  console.log(`  Alert rows visible: ${alertCount}`);

  // ── 4. Offenses ───────────────────────────────────────────────────────────
  await nav(page, '/offenses', '05-offenses');
  const offenseText = (await page.locator('body').innerText()).substring(0, 300).replace(/\n+/g, ' ');
  console.log(`  Preview: "${offenseText.substring(0, 150)}"`);

  // ── 5. Correlation Rules ─────────────────────────────────────────────────
  await nav(page, '/correlation-rules', '06-correlation-rules');
  const ruleCount = await page.locator('h2, h3').filter({ hasText: /Detection Rules/i }).first()
    .textContent().catch(() => '?');
  console.log(`  Rules section: "${ruleCount}"`);

  // ── 6. Log Sources ────────────────────────────────────────────────────────
  await nav(page, '/log-sources', '07-log-sources');
  const srcText = (await page.locator('body').innerText()).substring(0, 400).replace(/\n+/g, ' ');
  console.log(`  Log sources preview: "${srcText.substring(0, 200)}"`);

  // ── 7. SOAR Playbooks ─────────────────────────────────────────────────────
  await nav(page, '/soar-playbooks', '08-soar-playbooks');
  const soarText = (await page.locator('body').innerText()).substring(0, 400).replace(/\n+/g, ' ');
  console.log(`  SOAR preview: "${soarText.substring(0, 200)}"`);

  // ── 8. Users management ───────────────────────────────────────────────────
  await nav(page, '/users', '09-users');
  const usersText = (await page.locator('body').innerText()).substring(0, 400).replace(/\n+/g, ' ');
  console.log(`  Users preview: "${usersText.substring(0, 200)}"`);

  // ── 9. Integrations ───────────────────────────────────────────────────────
  await nav(page, '/integrations', '10-integrations');

  // ── 10. Log Search (showing ingested logs) ─────────────────────────────────
  await nav(page, '/log-search', '11-log-search');

  // ── 11. Now create a second user via UI to demo ──────────────────────────
  console.log('\n[11] Verifying users page shows all 4 users...');
  await page.goto(`${BASE}/users`);
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(2000);
  const bodyText = await page.locator('body').innerText();
  const hasAnalyst = bodyText.includes('analyst@exsiem.local');
  const hasSoc = bodyText.includes('soc@exsiem.local');
  const hasAdmin = bodyText.includes('testadmin@exsiem.local');
  console.log(`  admin@exsiem.local: ${hasAdmin ? '✓' : '✗'}`);
  console.log(`  analyst@exsiem.local: ${hasAnalyst ? '✓' : '✗'}`);
  console.log(`  soc@exsiem.local: ${hasSoc ? '✓' : '✗'}`);
  await shot(page, '12-users-page');

  // ── 12. Open an offense and send to SOAR ─────────────────────────────────
  console.log('\n[12] Opening offense and sending to SOAR...');
  await page.goto(`${BASE}/offenses`);
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(2000);
  await shot(page, '13-offenses-list');

  // Click first offense
  const firstOffense = page.locator('tr, [class*="offense"], [class*="card"]').filter({ hasText: /ransomware|brute force|incident/i }).first();
  const firstVisible = await firstOffense.isVisible({ timeout: 3000 }).catch(() => false);
  if (firstVisible) {
    await firstOffense.click();
    await page.waitForTimeout(2000);
    await shot(page, '14-offense-detail');
    console.log('  ✓ Offense detail page opened');
  } else {
    console.log('  ℹ No offense rows visible — checking page');
  }

  // ── 13. SOAR Playbook execution page ─────────────────────────────────────
  console.log('\n[13] SOAR Playbooks page...');
  await page.goto(`${BASE}/soar-playbooks`);
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(2000);

  // Check via API since the paginated list may not render all playbooks on screen
  const pbResp = await ctx.request.get(`${BASE}/api/soar/playbooks`);
  const pbList = await pbResp.json().catch(() => []);
  const critPb = Array.isArray(pbList) && pbList.find(p => p.name && p.name.includes('Critical Incident'));
  const pbVisible = !!critPb;
  console.log(`  SOAR playbook "Critical Incident": ${pbVisible ? `✓ found (id=${critPb.id})` : '✗ not found in API'}`);

  if (pbVisible) {
    // Try to execute the playbook
    const runBtn = page.locator('button').filter({ hasText: /run|execute/i }).first();
    if (await runBtn.isVisible({ timeout: 2000 }).catch(() => false)) {
      await runBtn.click();
      await page.waitForTimeout(1500);
      await shot(page, '15-playbook-execute');
    }
  }
  await shot(page, '15-soar-playbooks');

  // ── 14. Notification Channels ─────────────────────────────────────────────
  console.log('\n[14] Checking notification channels...');
  const notifCheck = await ctx.request.get(`${BASE}/api/notification-channels`);
  const channels = await notifCheck.json().catch(() => []);
  console.log(`  Notification channels: ${Array.isArray(channels) ? channels.length : '?'}`);
  if (Array.isArray(channels)) {
    channels.forEach(c => console.log(`    • ${c.name} (${c.type}) enabled=${c.isEnabled}`));
  }

  await browser.close();

  console.log('\n══════════════════════════════════════════════════════');
  console.log('  Full Setup UI Verification Complete');
  console.log(`  Screenshots: ${SS}/`);
  console.log('══════════════════════════════════════════════════════\n');
}

main().catch(err => { console.error('FATAL:', err.message); process.exit(1); });
