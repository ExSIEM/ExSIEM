/** ExSIEM — release regression test. */
/**
 * An iPhone keeps getting offense alerts.
 *
 * ExSIEM's phone app is the installed PWA: Safari's Add to Home Screen, a
 * service worker, Web Push. Six things made it fail on an iPhone in ways the
 * phone never showed:
 *
 *   1. With VAPID_PUBLIC_KEY/VAPID_PRIVATE_KEY unset — and nothing minted,
 *      carried or documented them — the server minted an ephemeral key pair
 *      at every boot. A phone subscribed before a restart was bound to a key
 *      that no longer signed: every send failed 403, the row was kept, and the
 *      dashboard went on saying "Offense alerts enabled". The installer now
 *      mints a pair once and carries it across re-runs, the Docker quickstart
 *      does the same, both composes pass it through, the docs name it, the
 *      server drops a subscription its key can no longer sign for, and the
 *      dashboard checks its subscription against the server's key and list
 *      and offers Re-enable with the reason.
 *   2. No apple-touch-icon: an iPhone's home-screen icon was a page screenshot.
 *   3. No viewport-fit=cover: every env(safe-area-inset-*) was zero, so the
 *      header sat under the notch and the bottom nav under the home indicator.
 *   4. The install page said the phone "stays signed in via your existing
 *      session"; an iOS home-screen app has its own cookie jar.
 *   5. The dashboard's install banner waited for beforeinstallprompt, which iOS
 *      never fires; an iPhone in Safari saw no way to the installed app.
 *   6. The tap that enables alerts was spent on a network fetch before
 *      subscribe(); iOS honours subscribe() only inside the tap's activation,
 *      and the push service can rotate a subscription behind the page's back.
 *
 * DB-free: the shared verdict helper is exercised directly; the rest are pins
 * on the page, the worker, the routes, the installer and the documents.
 *
 * Run: npx tsx tests/an-iphone-keeps-getting-offense-alerts.test.ts
 */
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
}
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

async function main(): Promise<void> {
  const ps = await import("../shared/pushSubscriptionState");

  console.log("\n── 1. the verdict on a phone's subscription ──");
  const serverKey = "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM";
  const bytes = ps.base64UrlToBytes(serverKey);
  ok(bytes.length === 65 && bytes[0] === 4, `a VAPID public key decodes to the 65-byte uncompressed point  [${bytes.length} bytes]`);
  ok(ps.bytesToBase64Url(bytes) === serverKey, "…and round-trips without padding");
  ok(ps.pushKeysMatch(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength), serverKey), "the browser's ArrayBuffer key matches the server's base64url key");
  ok(ps.pushKeysMatch(serverKey + "==", serverKey), "padding does not matter");
  ok(!ps.pushKeysMatch(serverKey.slice(0, -2) + "AA", serverKey), "a different key does not match");
  ok(!ps.pushKeysMatch(null, serverKey) && !ps.pushKeysMatch(serverKey, ""), "a missing key never matches");
  const endpoint = "https://web.push.apple.com/QAbC123";
  ok(ps.pushSubscriptionVerdict({ endpoint: null, browserKey: bytes, serverKey, registeredEndpoints: [endpoint] }).state === "none", "no browser subscription is 'none'");
  ok(ps.pushSubscriptionVerdict({ endpoint, browserKey: bytes, serverKey, registeredEndpoints: [endpoint] }).state === "enabled", "the right key and a registered endpoint is 'enabled'");
  {
    const v = ps.pushSubscriptionVerdict({ endpoint, browserKey: bytes, serverKey: serverKey.slice(0, -2) + "AA", registeredEndpoints: [endpoint] });
    ok(v.state === "stale" && v.reason === ps.STALE_KEY_REASON, `a server that signs with another key is 'stale', and says so  [${v.reason}]`);
    ok(/VAPID_PUBLIC_KEY/.test(v.reason ?? ""), "…naming the setting that stops it recurring");
  }
  {
    const v = ps.pushSubscriptionVerdict({ endpoint, browserKey: bytes, serverKey, registeredEndpoints: ["https://web.push.apple.com/other"] });
    ok(v.state === "stale" && v.reason === ps.STALE_UNREGISTERED_REASON, "an endpoint the server no longer holds is 'stale', and says so");
  }
  ok(ps.pushSubscriptionVerdict({ endpoint, browserKey: bytes, serverKey: null, registeredEndpoints: null }).state === "enabled",
    "when the server could not be asked, nothing is invented: the subscription stands");
  ok(ps.pushSubscriptionVerdict({ endpoint, browserKey: null, serverKey, registeredEndpoints: [endpoint] }).state === "enabled",
    "a subscription that exposes no key (older browsers) is judged by registration alone");

  console.log("\n── 2. an iPhone is recognised ──");
  ok(ps.isIosDevice("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1", "iPhone", 5), "an iPhone");
  ok(ps.isIosDevice("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", "MacIntel", 5), "an iPad that calls itself a Mac (iPadOS 13+), by its touch points");
  ok(!ps.isIosDevice("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15", "MacIntel", 0), "a desktop Mac is not");
  ok(!ps.isIosDevice("Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0 Mobile Safari/537.36", "Linux armv8l", 5), "an Android phone is not");

  console.log("\n── 3. the page an iPhone installs ──");
  const html = read("client/index.html");
  ok(/<meta name="viewport" content="[^"]*viewport-fit=cover[^"]*"/.test(html), "the viewport opts into the safe areas (viewport-fit=cover), without which env(safe-area-inset-*) is zero");
  const touchIcon = html.match(/<link rel="apple-touch-icon"[^>]*href="([^"]+)"/);
  ok(!!touchIcon && existsSync(join(process.cwd(), "client/public", touchIcon[1].replace(/^\//, ""))), `an apple-touch-icon is linked and exists  [${touchIcon?.[1]}]`);
  ok(/<meta name="apple-mobile-web-app-capable" content="yes"/.test(html) && /<link rel="manifest" href="\/manifest\.json"/.test(html), "the home-screen metas and the manifest are still there");

  const dash = read("client/src/pages/mobile-dashboard.tsx");
  ok(/from "@shared\/pushSubscriptionState"/.test(dash) && /pushSubscriptionVerdict\(\{/.test(dash), "the dashboard judges its subscription with the shared verdict");
  ok(/"stale"/.test(dash) && /handleReenableNotifications/.test(dash) && /Re-enable/.test(dash), "…and shows a stale subscription with a Re-enable action instead of 'enabled'");
  ok(/fetchPushStatus\(\)/.test(dash) && /registeredEndpoints: status\?\.endpoints ?\?\? null/.test(dash), "…checking the server's list of this user's endpoints");
  ok(/fetchVapidPublicKey\(\)\.then\(/.test(dash) && /subscribeToPush\(serverKey\)/.test(dash), "the server key is fetched when the page loads, not inside the tap that must reach subscribe()");
  ok(!/const keyRes = await fetch\("\/api\/push\/vapid-public-key"/.test(dash), "…and the old in-tap key fetch is gone");
  ok(/isIosDevice\(navigator\.userAgent/.test(dash) && /data-testid="ios-install-hint"/.test(dash) && /Add to Home Screen/.test(dash), "an iPhone in Safari is told how to install, since beforeinstallprompt never fires there");
  ok(/paddingBottom: "calc\(68px \+ env\(safe-area-inset-bottom\)\)"/.test(dash), "the content clears the bottom nav plus the home indicator");
  ok(/function pushPrerequisites/.test(dash) && /return res\.ok;/.test(dash), "the preflight and the honest subscribe result are unchanged");

  const install = read("client/src/pages/mobile-install.tsx");
  ok(!/stay signed in automatically/.test(install), "the install page no longer promises a session the iOS app cannot share");
  ok(/sign in once/.test(install) && /iOS 16\.4/.test(install) && /Safari itself cannot receive push/.test(install), "…it says to sign in inside the installed app, that iOS 16.4 is needed, and that Safari itself cannot receive push");
  ok(!/minHeight: "100vh"/.test(install), "no 100vh (Safari's toolbars are inside it); 100dvh everywhere");

  const sw = read("client/public/sw.js");
  ok(/addEventListener\("pushsubscriptionchange"/.test(sw) && /oldSubscription/.test(sw) && /fetch\("\/api\/push\/subscribe"/.test(sw) && /credentials: "include"/.test(sw),
    "the worker re-subscribes when the push service rotates the subscription and tells the server");

  console.log("\n── 4. the server ──");
  const routes = read("server/pushRoutes.ts");
  ok(/app\.get\("\/api\/push\/status"[\s\S]{0,200}const publicKey = getVapidPublicKey\(\);[\s\S]{0,900}res\.json\(\{ subscribed: endpoints\.length > 0, count: endpoints\.length, endpoints, publicKey \}\)/.test(routes),
    "/api/push/status reports this user's endpoints and the key the server signs with");
  ok(/endpoints: null/.test(routes), "…and says 'unknown' (null) when the database could not be asked, never an empty list");
  const wps = read("server/webPushService.ts");
  ok(/statusCode === 401 \|\| err\?\.statusCode === 403/.test(wps) && /stale\.push\(sub\.endpoint\)/.test(wps), "a send the push service refuses for the key (401/403) retires the subscription like an expired one");
  ok(/re-enable/.test(wps) && /VAPID_PUBLIC_KEY/.test(wps), "…and the boot warning for ephemeral keys says what happens to phones already subscribed");

  // The native-token endpoint stores a token nothing delivers to (no APNs/FCM
  // sender reads mobile_devices); it said "registered for push notifications".
  const mobile = read("server/mobileRoutes.ts");
  ok(/pushDelivery: 'apns-not-configured'/.test(mobile) && /pushDelivery: 'fcm-not-implemented'/.test(mobile) && !/'Device registered for push notifications'/.test(mobile),
    "/api/mobile/device-register says whether the token will be paged (APNs with a key; stored only without one, and for Android)");
  ok(/device-register[^\n]*"deviceToken"[^\n]*Web Push/.test((read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"))), "…and the README's row names the real field and says the same");

  console.log("\n── 5. the keys outlive a restart ──");
  const sh = read("install.sh");
  ok(/^mint_vapid_keys\(\) \{/m.test(sh) && /openssl ecparam -name prime256v1 -genkey -noout/.test(sh), "install.sh mints a VAPID key pair with openssl");
  ok(/vapid_public_key=\$\(grep '\^VAPID_PUBLIC_KEY='/.test(sh) && /vapid_private_key=\$\(grep '\^VAPID_PRIVATE_KEY='/.test(sh), "…carries an existing pair across a re-run like the other secrets");
  ok((sh.match(/\$\{_vapid_block\}/g) ?? []).length >= 2, "…and writes it into every .env template that carries SESSION_SECRET");
  const qs = read("scripts/quickstart.sh");
  ok(/VAPID_PUBLIC_KEY=/.test(qs) && /openssl ecparam -name prime256v1 -genkey -noout/.test(qs), "the Docker quickstart mints a pair too");
  for (const [file, label] of [["docker-compose.yml", "the root compose"], ["deploy/docker-compose.yml", "the deploy compose"]] as const) {
    const c = read(file);
    ok(/VAPID_PUBLIC_KEY[:=]\s*\$\{VAPID_PUBLIC_KEY:-\}/.test(c) && /VAPID_PRIVATE_KEY[:=]\s*\$\{VAPID_PRIVATE_KEY:-\}/.test(c), `${label} passes the pair through (its env block is explicit; an unlisted setting never reaches the container)`);
  }
  const envx = read(".env.example");
  ok(/\[first-run\][^\n]*\n(?:[^\n]*\n){0,14}#?\s*VAPID_PUBLIC_KEY=/.test(envx) || /Web push[^\n]*\[first-run\]/.test(envx), ".env.example declares the pair in a [first-run] section (the docs gate then requires every install document to name it)");
  ok(/VAPID_PUBLIC_KEY/.test(read("docs/CONFIGURATION.md")) && /VAPID_PRIVATE_KEY/.test(read("docs/CONFIGURATION.md")), "the configuration reference documents both");

  console.log(`\n  An iPhone keeps getting offense alerts: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
