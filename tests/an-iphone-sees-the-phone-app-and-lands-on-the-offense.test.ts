/** ExSIEM — release regression test. */
/**
 * An iPhone sees the phone app, and a tap lands on the offense.
 *
 * Found by booting a production build and opening it at iPhone size (390×844):
 *
 *   1. The phone dashboard (/mobile) and the install pages rendered inside the
 *      desktop AppShell. The phone dashboard got 166 of 390 pixels beside a
 *      224-pixel sidebar, under the desktop top bar, and its fixed bottom nav
 *      was drawn across the sidebar. They now render without the shell, and
 *      the desktop sidebar starts collapsed at phone width for the pages the
 *      phone app's tabs open.
 *   2. The installed app launches at the manifest's start_url, "/", the desktop
 *      home; "Enable Offense Alerts" is on /mobile. On a phone, the installed
 *      app opens the phone dashboard.
 *   3. A notification tap ignored the URL the server sent and opened
 *      "/siem-alerts?id=<offense id>" — the alerts list, which reads no id at
 *      all. An offense opens /offenses/<id>; the click falls back to
 *      openWindow when focus()/navigate() are refused or absent.
 *   4. POST /api/mobile/device-register stored iOS tokens nothing sent to.
 *      With an Apple push key configured they are now paged over APNs: an ES256
 *      provider token, HTTP/2, the egress proxy when one applies, and tokens
 *      Apple rejects deactivated. A local HTTP/2 server stands in for Apple.
 *   5. "Enable Offense Alerts" waited on navigator.serviceWorker.ready, which
 *      never settles without a worker; it now gives up after ten seconds.
 *
 * DB-free. Needs openssl for the local server's certificate.
 *
 * Run: npx tsx tests/an-iphone-sees-the-phone-app-and-lands-on-the-offense.test.ts
 */
process.env.DATABASE_URL ??= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ??= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execFileSync } from "node:child_process";
import { generateKeyPairSync, verify as cryptoVerify } from "node:crypto";
import http from "node:http";
import http2 from "node:http2";
import net from "node:net";
import vm from "node:vm";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
}
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");

/** Load client/public/sw.js against a fake ServiceWorkerGlobalScope. */
function loadServiceWorker(clientsImpl: any) {
  const listeners: Record<string, (e: any) => void> = {};
  const shown: Array<{ title: string; options: any }> = [];
  const self: any = {
    location: new URL("https://siem.example/sw.js?v=test"),
    addEventListener: (type: string, fn: (e: any) => void) => { listeners[type] = fn; },
    registration: { showNotification: async (title: string, options: any) => { shown.push({ title, options }); }, pushManager: {} },
    clients: clientsImpl,
    skipWaiting: async () => {},
  };
  const context = vm.createContext({ self, URL, console, caches: {}, fetch: async () => new Response(""), Response, setTimeout, Promise });
  vm.runInContext(read("client/public/sw.js"), context);
  const fire = async (type: string, event: any) => {
    let waited: Promise<unknown> = Promise.resolve();
    listeners[type]({ ...event, waitUntil: (p: Promise<unknown>) => { waited = p; } });
    await waited;
  };
  return { listeners, shown, fire };
}

async function main(): Promise<void> {
  console.log("\n── 1. the phone app's screens and launch ──");
  const ps = await import("../client/src/lib/phoneShell");
  for (const p of ["/mobile", "/mobile-app", "/mobile-install", "/mobile?tab=alerts", "/mobile/"]) ok(ps.isPhoneRoute(p), `${p} is a phone screen`);
  for (const p of ["/", "/mobiles", "/mobile-devices", "/offenses", "/siem-alerts", "/settings/mobile"]) ok(!ps.isPhoneRoute(p), `${p} is not`);
  ok(ps.shouldOpenPhoneDashboard({ path: "/", standalone: true, phone: true }), "the installed app on a phone, at '/', opens the phone dashboard");
  ok(!ps.shouldOpenPhoneDashboard({ path: "/", standalone: true, phone: false }), "…not the installed app on a desktop");
  ok(!ps.shouldOpenPhoneDashboard({ path: "/", standalone: false, phone: true }), "…not a phone browser tab");
  ok(!ps.shouldOpenPhoneDashboard({ path: "/dashboard", standalone: true, phone: true }), "…and only at '/', so the phone app's More tab still reaches /dashboard");

  // It is the phone's browser that makes it a phone, not the width of the window.
  const UA = {
    iphone: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    iphoneChrome: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.6778.73 Mobile/15E148 Safari/604.1",
    pixel: "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    androidFirefox: "Mozilla/5.0 (Android 15; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0",
    androidTablet: "Mozilla/5.0 (Linux; Android 14; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    ipadOld: "Mozilla/5.0 (iPad; CPU OS 16_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1",
    ipadAsMac: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    windows: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    linuxFirefox: "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
  };
  for (const k of ["iphone", "iphoneChrome", "pixel", "androidFirefox"] as const) ok(ps.isPhoneUserAgent({ ua: UA[k] }), `${k} is a phone's browser`);
  for (const k of ["androidTablet", "ipadOld", "ipadAsMac", "windows", "linuxFirefox"] as const) ok(!ps.isPhoneUserAgent({ ua: UA[k] }), `${k} is not`);
  ok(ps.isPhoneUserAgent({ ua: UA.windows, uaMobile: true }) && !ps.isPhoneUserAgent({ ua: UA.pixel, uaMobile: false }), "where the browser says outright whether it is a phone, that answer is taken");
  ok(!ps.isPhoneUserAgent({ ua: "" }) && !ps.isPhoneUserAgent({ ua: UA.windows, uaMobile: null }), "an unknown browser is a desktop");
  ok(ps.usesPhoneLayout({ phone: true, narrow: false }), "a phone on its side (844 px wide) still gets the phone layout");
  ok(ps.usesPhoneLayout({ phone: false, narrow: true }), "a desktop window too narrow for the sidebar still has it moved out of the page's way");
  ok(!ps.usesPhoneLayout({ phone: false, narrow: false }), "a desktop at desktop width gets the desktop");
  ok(ps.defaultSidebarCollapsed(null, true) === true && ps.defaultSidebarCollapsed(null, false) === false, "the desktop sidebar starts collapsed at phone width, expanded otherwise");
  ok(ps.defaultSidebarCollapsed("false", true) === false && ps.defaultSidebarCollapsed("true", false) === true, "…and a choice the user made on this device wins");

  const app = read("client/src/App.tsx");
  ok(/const Frame = isPhoneRoute\(routerLocation\) \? PhoneFrame : AppShell;/.test(app) && /<Frame>\s*\n\s*<ErrorBoundary/.test(app) && !/<AppShell>/.test(app),
    "App renders the phone screens in PhoneFrame, not inside the desktop AppShell");
  ok(/shouldOpenPhoneDashboard\(\{ path: routerLocation, standalone: isStandaloneDisplay\(\), phone: isPhoneBrowser\(\) \}\)[\s\S]{0,120}navigate\("\/mobile", \{ replace: true \}\)/.test(app),
    "…and sends the installed app on a phone from '/' to /mobile, replacing the history entry");
  ok(!/isPhoneWidth/.test(app), "…deciding by the phone's browser: a narrow desktop window is never sent to the phone dashboard");
  {
    const shell = read("client/src/components/AppShell.tsx");
    const layout = "usesPhoneLayout({ phone: isPhoneBrowser(), narrow: ";
    ok(shell.includes(`defaultSidebarCollapsed(stored, ${layout}isPhoneWidth() }))`), "AppShell's sidebar takes its phone-layout default");
    ok(shell.includes(`useState<boolean>(() => ${layout}isPhoneWidth() }))`) && shell.includes(`${layout}mq.matches })`) && !/setNarrow\(mq\.matches\)/.test(shell),
      "…and keeps it on a phone at any width, on first render and when the viewport changes");
  }

  const dash = read("client/src/pages/mobile-dashboard.tsx");
  ok(/function serviceWorkerReady\(ms = 10_000\)/.test(dash) && !/await navigator\.serviceWorker\.ready/.test(dash) && (dash.match(/serviceWorkerReady\(\)/g) ?? []).length >= 3,
    "the dashboard never waits on navigator.serviceWorker.ready without a time limit");

  console.log("\n── 2. a notification tap opens what it was about (the real sw.js) ──");
  {
    const sw = loadServiceWorker({ matchAll: async () => [], openWindow: async () => null });
    await sw.fire("push", { data: { json: () => ({ title: "New CRITICAL Offense", body: "x", severity: "critical", alertId: "off-1", data: { url: "/offenses/off-1" } }) } });
    ok(sw.shown[0]?.options?.data?.url === "/offenses/off-1", `an offense push opens /offenses/<id>  [${sw.shown[0]?.options?.data?.url}]`);
    await sw.fire("push", { data: { json: () => ({ title: "Alert", body: "x", alertId: "al-1", url: "/siem-alerts" }) } });
    ok(sw.shown[1]?.options?.data?.url === "/siem-alerts", "an alert push opens the alert queue");
    await sw.fire("push", { data: { json: () => ({ title: "t", body: "x", data: { url: "//evil.example/phish" } }) } });
    await sw.fire("push", { data: { json: () => ({ title: "t", body: "x", url: "https://evil.example/" }) } });
    ok(sw.shown[2]?.options?.data?.url === "/siem-alerts" && sw.shown[3]?.options?.data?.url === "/siem-alerts", "a URL that is not a local path is never used");
  }
  {
    const opened: string[] = [];
    const sw = loadServiceWorker({ matchAll: async () => [{ url: "https://siem.example/", focus: async () => { throw new TypeError("not controlled"); } }], openWindow: async (u: string) => { opened.push(u); return null; } });
    await sw.fire("notificationclick", { action: "", notification: { close() {}, data: { url: "/offenses/off-1" } } });
    ok(opened[0] === "/offenses/off-1", `a refused focus() falls back to openWindow  [${opened.join(",")}]`);
  }
  {
    const opened: string[] = []; const navigated: string[] = [];
    const client: any = { url: "https://siem.example/mobile", navigate: async (u: string) => { navigated.push(u); return client; } };
    client.focus = async () => client;
    const sw = loadServiceWorker({ matchAll: async () => [client], openWindow: async (u: string) => { opened.push(u); return null; } });
    await sw.fire("notificationclick", { action: "", notification: { close() {}, data: { url: "/offenses/off-2" } } });
    ok(navigated[0] === "/offenses/off-2" && opened.length === 0, "an open window is focused and navigated to the offense");
  }
  {
    const opened: string[] = [];
    const client: any = { url: "https://siem.example/mobile" }; client.focus = async () => client; // no navigate()
    const sw = loadServiceWorker({ matchAll: async () => [client], openWindow: async (u: string) => { opened.push(u); return null; } });
    await sw.fire("notificationclick", { action: "", notification: { close() {}, data: { url: "/offenses/off-3" } } });
    ok(opened[0] === "/offenses/off-3", "an engine without WindowClient.navigate() still opens the offense");
    await sw.fire("notificationclick", { action: "dismiss", notification: { close() {}, data: { url: "/offenses/off-4" } } });
    ok(opened.length === 1, "Dismiss opens nothing");
  }
  ok((read("server/routes.ts").match(/url: `\/offenses\/\$\{offense\.id\}`,/g) ?? []).length === 2, "both offense-created pushes name the offense");
  ok(/alertId: alert\.id,\s*\n\s*url: "\/siem-alerts",/.test(read("server/realtimePipeline.ts")), "the Mobile Push channel's alert push names the alert queue");

  console.log("\n── 3. APNs configuration ──");
  const apns = await import("../server/apnsSender");
  const tmp = mkdtempSync(join(tmpdir(), "apns-gate-"));
  try {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const p8 = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const keyFile = join(tmp, "AuthKey_ABC123DEFG.p8");
    writeFileSync(keyFile, p8);
    const base = { APNS_KEY_FILE: keyFile, APNS_KEY_ID: "ABC123DEFG", APNS_TEAM_ID: "TEAM123456", APNS_BUNDLE_ID: "com.example.exsiem" };
    ok(JSON.stringify(apns.readApnsConfig({})) === JSON.stringify({ config: null, problem: null }), "nothing set is 'not configured', not a problem");
    ok(/missing APNS_KEY_ID, APNS_TEAM_ID, APNS_BUNDLE_ID/.test(apns.readApnsConfig({ APNS_KEY_FILE: keyFile }).problem ?? ""), "a key without its IDs names what is missing");
    ok(/10-character key ID/.test(apns.readApnsConfig({ ...base, APNS_KEY_ID: "short" }).problem ?? ""), "a malformed key ID is named");
    const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    ok(/P-256/.test(apns.readApnsConfig({ ...base, APNS_KEY_FILE: "", APNS_KEY: rsa.replace(/\n/g, "\\n") }).problem ?? ""), "a key that is not P-256 is refused (APNS_KEY with \\n newlines)");
    ok(/could not be read/.test(apns.readApnsConfig({ ...base, APNS_KEY_FILE: join(tmp, "missing.p8") }).problem ?? ""), "an unreadable key file is named");
    const good = apns.readApnsConfig({ ...base, APNS_ENVIRONMENT: "development" });
    ok(good.config?.environment === "sandbox" && good.problem === null, "a complete configuration loads; 'development' means the sandbox host");
    ok(/production or sandbox/.test(apns.readApnsConfig({ ...base, APNS_ENVIRONMENT: "staging" }).problem ?? ""), "an unknown environment is refused");
    const config = { ...good.config!, environment: "production" as const };

    console.log("\n── 4. the provider token and the payload ──");
    apns._resetApnsForTests();
    const jwt = apns.apnsProviderToken(config, 1_760_000_000);
    const [h, c, sig] = jwt.split(".");
    const header = JSON.parse(Buffer.from(h, "base64url").toString());
    const claims = JSON.parse(Buffer.from(c, "base64url").toString());
    ok(header.alg === "ES256" && header.kid === "ABC123DEFG" && claims.iss === "TEAM123456" && claims.iat === 1_760_000_000, "the JWT is ES256 with kid = key ID, iss = Team ID, iat = now");
    ok(cryptoVerify("sha256", Buffer.from(`${h}.${c}`), { key: publicKey, dsaEncoding: "ieee-p1363" }, Buffer.from(sig, "base64url")), "…and verifies against the key's public half (raw r||s signature, as JOSE requires)");
    const t1 = apns.currentProviderToken(config, 1_760_000_000);
    ok(apns.currentProviderToken(config, 1_760_000_000 + 25 * 60) === t1, "the token is reused inside 50 minutes (Apple refuses refreshes under 20)");
    ok(apns.currentProviderToken(config, 1_760_000_000 + 51 * 60) !== t1, "…and replaced after 50 (it expires at 60)");
    const big = apns.apnsPayload({ title: "New CRITICAL Offense", body: "x".repeat(20_000), severity: "critical", alertId: "off-1", url: "/offenses/off-1" });
    const bigParsed = JSON.parse(big);
    ok(Buffer.byteLength(big) <= apns.APNS_MAX_PAYLOAD_BYTES && bigParsed.aps.alert.body.endsWith("…"), `an oversized body is cut to Apple's 4 KB and says so  [${Buffer.byteLength(big)} bytes]`);
    ok(bigParsed.aps["interruption-level"] === "time-sensitive" && bigParsed.url === "/offenses/off-1" && bigParsed.aps.sound === "default", "critical is time-sensitive and carries the offense URL");
    ok(JSON.parse(apns.apnsPayload({ title: "t", body: "b", severity: "low" })).aps["interruption-level"] === undefined, "low severity is an ordinary notification");

    console.log("\n── 5. sending, against a local HTTP/2 server standing in for Apple ──");
    const certFile = join(tmp, "cert.pem"), certKey = join(tmp, "key.pem");
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", certKey, "-out", certFile,
      "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1,DNS:apns.test"], { stdio: "ignore" });
    const seen: Array<{ path: string; headers: Record<string, any>; body: string }> = [];
    const replies: Record<string, [number, string | null]> = {
      ["a".repeat(64)]: [200, null], ["b".repeat(64)]: [410, "Unregistered"], ["c".repeat(64)]: [400, "BadDeviceToken"], ["d".repeat(64)]: [403, "InvalidProviderToken"],
    };
    const server = http2.createSecureServer({ key: readFileSync(certKey), cert: readFileSync(certFile) });
    server.on("stream", (stream, headers) => {
      let body = "";
      stream.setEncoding("utf8");
      stream.on("data", (d) => { body += d; });
      stream.on("end", () => {
        const path = String(headers[":path"]);
        seen.push({ path, headers, body });
        const [status, reason] = replies[path.split("/").pop() ?? ""] ?? [400, "BadDeviceToken"];
        stream.respond({ ":status": status, "content-type": "application/json" });
        stream.end(reason ? JSON.stringify({ reason }) : "");
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const origin = `https://127.0.0.1:${(server.address() as net.AddressInfo).port}`;
    const ca = readFileSync(certFile);
    const devices = [
      { id: "dev-ok", token: "a".repeat(64) }, { id: "dev-gone", token: "b".repeat(64) },
      { id: "dev-bad", token: "c".repeat(64) }, { id: "dev-key", token: "d".repeat(64) }, { id: "dev-junk", token: "not-a-token" },
    ];
    apns._resetApnsForTests();
    const r = await apns.sendApns(devices, { title: "New CRITICAL Offense", body: "Brute force", severity: "critical", alertId: "off-1", url: "/offenses/off-1" },
      { config, origin, ca, nowSeconds: () => 1_760_000_000 });
    ok(r.sent === 1 && r.failed === 4, `one delivered, four refused  [${JSON.stringify({ sent: r.sent, failed: r.failed, reasons: r.reasons })}]`);
    ok(JSON.stringify([...r.unregistered].sort()) === JSON.stringify(["dev-bad", "dev-gone", "dev-junk"]), `Unregistered, BadDeviceToken and a malformed token are retired; a key problem (403) is not  [${r.unregistered.join(",")}]`);
    ok(seen.length === 4 && !seen.some((s) => s.path.includes("not-a-token")), "a malformed token is never sent");
    const first = seen.find((s) => s.path === `/3/device/${"a".repeat(64)}`)!;
    ok(!!first && first.headers["apns-topic"] === "com.example.exsiem" && first.headers["apns-push-type"] === "alert" && first.headers["apns-priority"] === "10",
      "POST /3/device/<token> with apns-topic = bundle ID, apns-push-type alert, priority 10");
    ok(first?.headers["apns-collapse-id"] === "off-1" && /^bearer [\w-]+\.[\w-]+\.[\w-]+$/.test(String(first?.headers.authorization)), "…a collapse id per offense and the bearer provider token");
    ok(JSON.parse(first?.body ?? "{}").aps?.alert?.title === "New CRITICAL Offense", "…and the alert payload");
    ok(new Set(seen.map((s) => s.headers.authorization)).size === 1, "one provider token for the whole send");
    {
      const only403 = await apns.sendApns([{ id: "k", token: "d".repeat(64) }], { title: "t", body: "b" }, { config, origin, ca });
      ok(only403.sent === 0 && /InvalidProviderToken — check APNS_KEY_ID, APNS_TEAM_ID and the \.p8 key/.test(only403.reason ?? ""), `nothing delivered says why and what to check  [${only403.reason}]`);
      const onlyBad = await apns.sendApns([{ id: "k", token: "c".repeat(64) }], { title: "t", body: "b" }, { config, origin, ca });
      ok(/APNS_ENVIRONMENT=sandbox/.test(onlyBad.reason ?? ""), "every token refused as BadDeviceToken points at the sandbox setting");
    }
    {
      const down = await apns.sendApns([{ id: "x", token: "a".repeat(64) }], { title: "t", body: "b" }, { config, origin: "https://127.0.0.1:1", ca, timeoutMs: 2000 });
      ok(down.sent === 0 && down.failed === 1 && down.unregistered.length === 0 && /connect/.test(down.reason ?? ""), "Apple unreachable is a failure, never a retired device");
    }

    console.log("\n── 6. …through the egress proxy ──");
    const tunnels: string[] = [];
    const proxy = http.createServer();
    proxy.on("connect", (req, client, head) => {
      tunnels.push(String(req.url));
      // The proxy resolves the target, as a real one does: "apns.test" exists
      // only here, so a send that skipped the proxy could not have connected.
      const [host, port] = String(req.url).split(":");
      const upstream = net.connect(Number(port), host === "apns.test" ? "127.0.0.1" : host, () => {
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        upstream.write(head);
        upstream.pipe(client); client.pipe(upstream);
      });
      upstream.on("error", () => client.destroy());
    });
    await new Promise<void>((res) => proxy.listen(0, "127.0.0.1", () => res()));
    const saved = { HTTPS_PROXY: process.env.HTTPS_PROXY, NO_PROXY: process.env.NO_PROXY };
    process.env.HTTPS_PROXY = `http://127.0.0.1:${(proxy.address() as net.AddressInfo).port}`;
    delete process.env.NO_PROXY;
    try {
      // Loopback is always exempt from the proxy, so the APNs host here is a
      // name only the test proxy can resolve.
      const proxiedOrigin = `https://apns.test:${new URL(origin).port}`;
      const before = seen.length;
      const viaProxy = await apns.sendApns([{ id: "p", token: "a".repeat(64) }], { title: "t", body: "b" }, { config, origin: proxiedOrigin, ca });
      ok(viaProxy.sent === 1 && seen.length === before + 1, `delivered through the proxy  [${JSON.stringify(viaProxy.reasons)}]`);
      ok(tunnels.length === 1 && tunnels[0] === `apns.test:${new URL(origin).port}`, `…by one CONNECT tunnel to the APNs host  [${tunnels.join(",")}]`);
    } finally {
      if (saved.HTTPS_PROXY === undefined) delete process.env.HTTPS_PROXY; else process.env.HTTPS_PROXY = saved.HTTPS_PROXY;
      if (saved.NO_PROXY !== undefined) process.env.NO_PROXY = saved.NO_PROXY;
      proxy.close();
      server.close();
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  console.log("\n── 7. one broadcast, both paths ──");
  const wps = await import("../server/webPushService");
  {
    const m = wps.mergePushResults({ sent: 2, failed: 0 }, { sent: 3, failed: 1 });
    ok(m.sent === 5 && m.failed === 1 && m.channels?.iosApp.sent === 3, "sent is the sum of Web Push and the iOS app");
    const none = wps.mergePushResults({ sent: 0, failed: 0, reason: "no device has subscribed to push for this tenant" }, { sent: 0, failed: 0, skipped: true, reason: "native iOS push (APNs) not configured" });
    ok(none.sent === 0 && none.reason === "no device has subscribed to push for this tenant", "an unconfigured APNs adds nothing to the reason");
    const both = wps.mergePushResults({ sent: 0, failed: 0, reason: "no device has subscribed to push for this tenant" }, { sent: 0, failed: 2, reason: "every APNs send failed (2): Unregistered" });
    ok(/no device has subscribed[\s\S]*; iOS app: every APNs send failed/.test(both.reason ?? ""), "a tried and failed APNs is named beside Web Push");
  }
  const svc = read("server/webPushService.ts");
  ok(/const web = await webPushBroadcast\(tenantId, payload\);[\s\S]{0,200}ios = await iosAppBroadcast\(tenantId, payload\);[\s\S]{0,300}return mergePushResults\(web, ios\);/.test(svc),
    "broadcastToTenant sends on both paths and returns one outcome");
  ok(/md\.platform = 'ios' AND md\.is_active IS NOT FALSE/.test(svc) && /u\.is_active IS NOT FALSE/.test(svc) && /user_tenant_grants g WHERE g\.user_id = u\.id AND g\.tenant_id = \$\{tenantId\}/.test(svc),
    "…to active iOS devices of active users who belong to the tenant or hold a grant on it");
  ok(/UPDATE mobile_devices SET is_active = false/.test(svc), "…and deactivates the tokens Apple retired");

  console.log("\n── 8. what the server tells the app and the operator ──");
  const mr = read("server/mobileRoutes.ts");
  ok(/pushDelivery: 'apns'/.test(mr) && /pushDelivery: 'apns-not-configured'/.test(mr) && /pushDelivery: 'fcm-not-implemented'/.test(mr), "device-register says whether this token will be paged");
  ok(/describeApns\(\)/.test(read("server/index.ts")) && /Native iOS push disabled: \$\{apns\.problem\}/.test(read("server/index.ts")), "a half-configured APNs key is reported at boot");
  const envx = read(".env.example"); const conf = read("docs/CONFIGURATION.md");
  for (const v of ["APNS_KEY_FILE", "APNS_KEY_ID", "APNS_TEAM_ID", "APNS_BUNDLE_ID", "APNS_ENVIRONMENT", "APNS_KEY"]) {
    ok(new RegExp(`^# ${v}=`, "m").test(envx) && conf.includes(`\`${v}\``), `${v} is in .env.example and the configuration reference`);
  }
  for (const f of ["docker-compose.yml", "deploy/docker-compose.yml"]) ok(/APNS_KEY_ID[:=]\s*\$\{APNS_KEY_ID:-\}/.test(read(f)) && /APNS_KEY[:=]\s*\$\{APNS_KEY:-\}/.test(read(f)), `${f} passes the APNs settings through`);
  ok(/device-register[^\n]*paged over APNs/.test((read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"))) && /opens on the phone dashboard/.test((read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"))), "README says what device-register does and what the phone app now does");

  console.log(`\n  An iPhone sees the phone app and lands on the offense: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
