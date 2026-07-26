/**
 * The Mobile App route renders the real PWA install flow, not a "Coming Soon"
 * placeholder (2.550.0 audit FEAT-001).
 *
 * /mobile-app used to render a QR-code placeholder that said "Mobile app coming soon"
 * and could not complete its stated install workflow — a production nav item advertising
 * an unavailable app. A complete PWA install experience already exists in
 * mobile-install.tsx (standalone detection, scan-to-install QR + link, iOS/Android
 * instructions, already-installed state), backed by the real manifest.json + service
 * worker. The route now renders that flow.
 *
 * Source-invariant: mobile-app.tsx renders MobileInstall and no longer carries the
 * placeholder copy; the real install page + PWA assets exist.
 *
 * Usage: npx tsx tests/mobile-app-route-wired.test.ts
 */
import { readFileSync, existsSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const mobileApp = readFileSync(join(ROOT, "client", "src", "pages", "mobile-app.tsx"), "utf8");

console.log("The Mobile App route renders the real install flow:");
ok(/import MobileInstall from "\.\/mobile-install"/.test(mobileApp), "mobile-app imports the real MobileInstall flow");
ok(/return <MobileInstall \/>/.test(mobileApp), "mobile-app renders <MobileInstall />");
ok(!/Coming Soon/.test(mobileApp) && !/Mobile app coming soon/.test(mobileApp),
  "the 'Coming Soon' / 'Mobile app coming soon' placeholder copy is gone");

console.log("\nThe real install flow + PWA assets exist:");
ok(existsSync(join(ROOT, "client", "src", "pages", "mobile-install.tsx")), "mobile-install.tsx exists");
ok(existsSync(join(ROOT, "client", "public", "manifest.json")), "PWA manifest.json exists");
ok(existsSync(join(ROOT, "client", "public", "sw.js")), "service worker sw.js exists");
const install = readFileSync(join(ROOT, "client", "src", "pages", "mobile-install.tsx"), "utf8");
ok(/display-mode: standalone/.test(install) && /Install/.test(install),
  "the install flow detects standalone mode and shows install guidance");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
