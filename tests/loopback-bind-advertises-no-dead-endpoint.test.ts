/**
 * The boot banner may not name an endpoint nothing can dial.
 *
 * Two lines the same worker printed, seconds apart, both from the shipped
 * build:
 *
 *   Server serving on port 5399, bound to 127.0.0.1 (loopback only, from HOST)
 *   Reachable from other machines at: http://192.0.2.2:5399
 *
 * A TCP connect to the second is refused; only loopback answers. The candidate
 * resolver deliberately discovers NON-loopback interfaces — that is its job —
 * and the banner pasted this host's LAN address onto the Node listener's port
 * without asking what that listener was bound to (audit L-04). Operators were
 * pointed at an address and port to enroll agents against that no process was
 * listening on, and the same origin was memoized for e-mailed links.
 *
 * The address itself is not wrong: install.sh writes HOST=127.0.0.1 exactly so
 * nginx is the Node port's only client, and in that topology the LAN address IS
 * how the fleet gets in — on the PROXY's port. What this host cannot do is
 * guess that port. So it says what is true and asks for PUBLIC_BASE_URL.
 *
 * This gate does not compare strings to a banner. It opens REAL listeners and
 * TCP-connects to every endpoint the banner would offer, both ways round: a
 * loopback bind must offer nothing, and a wildcard bind must still offer its
 * LAN address AND that address must answer. A fix that simply deleted the
 * banner fails the second half.
 *
 * Run: npx tsx tests/loopback-bind-advertises-no-dead-endpoint.test.ts
 */
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.FIELD_ENCRYPTION_KEY ||= "0".repeat(64);
process.env.SESSION_SECRET ||= "test-session-secret-at-least-32-chars-long";
process.env.EXSIEM_OFFLINE = "true";
delete process.env.PUBLIC_BASE_URL;

import { createServer, type Server } from "node:http";
import { connect } from "node:net";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describeBootReachability, resolveBootReachability } from "../server/lib/bootReachability";
import { isLoopbackHost, describeListenHost, resolveListenHost } from "../server/lib/listenAddress";
import { ownRoutableAddresses, _resetInstallerAddressCache } from "../server/lib/installerBaseUrl";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, what: string) {
  if (cond) { passed++; console.log(`  ✓ ${what}`); }
  else { failed++; fails.push(what); console.log(`  ✗ FAIL: ${what}`); }
}
const here = dirname(fileURLToPath(import.meta.url));

/** Does anything answer on this URL's host and port, right now? */
function reachable(url: string, timeoutMs = 2500): Promise<boolean> {
  return new Promise((resolve) => {
    let u: URL;
    try { u = new URL(url); } catch { return resolve(false); }
    const s = connect({ host: u.hostname, port: Number(u.port || 80), timeout: timeoutMs });
    const done = (v: boolean) => { try { s.destroy(); } catch { /* closed */ } resolve(v); };
    s.on("connect", () => done(true));
    s.on("error", () => done(false));
    s.on("timeout", () => done(false));
  });
}

function listen(host: string): Promise<{ server: Server; port: number }> {
  return new Promise((resolve, reject) => {
    const server = createServer((_, res) => { res.statusCode = 204; res.end(); });
    server.on("error", reject);
    server.listen(0, host, () => resolve({ server, port: (server.address() as any).port }));
  });
}

const LAN = ownRoutableAddresses().map((a) => a.address);

// ── 1. The decision, over every bind shape ──────────────────────────────────
console.log("\n── 1. What each bind shape may advertise ──");
{
  const loop = describeBootReachability({
    bindHost: "127.0.0.1", port: "5000", candidates: ["http://192.0.2.2:5000"], ownAddresses: ["192.0.2.2"],
  });
  ok(loop.advertised.length === 0, "a loopback bind advertises NO direct endpoint, even with a candidate in hand");
  ok(loop.reason === "loopback-bind", `…and says why  [${loop.reason}]`);
  ok(loop.warmDirectOrigin === false,
    "…and refuses to memoize that origin, so it cannot reappear inside an e-mailed link");
  ok(loop.lines.some((l) => /loopback only/.test(l)) && loop.lines.some((l) => /PUBLIC_BASE_URL/.test(l)),
    "…while stating the bind is loopback-only and asking for PUBLIC_BASE_URL");
  ok(loop.lines.some((l) => l.includes("192.0.2.2")) && !loop.lines.some((l) => l.includes("192.0.2.2:5000")),
    "…and names the host's address WITHOUT the Node port, so an operator can still build the proxy URL");
  ok(!loop.lines.some((l) => /Reachable from other machines/.test(l)),
    "…and never uses the words that were the lie");

  ok(isLoopbackHost("127.0.0.1") && isLoopbackHost("127.1.2.3") && isLoopbackHost("::1") && !isLoopbackHost("192.0.2.2") && !isLoopbackHost("0.0.0.0"),
    "the loopback predicate covers the whole 127/8 block and ::1, and nothing else");
  ok(/loopback only/.test(describeListenHost({ host: "127.0.0.1", source: "env" })),
    "…and it is the same predicate the boot line's own label uses");

  const wild = describeBootReachability({
    bindHost: "0.0.0.0", port: "5000", candidates: ["http://192.0.2.2:5000"], ownAddresses: ["192.0.2.2"],
  });
  ok(wild.advertised.length === 1 && wild.reason === "direct",
    "a wildcard bind still advertises its LAN endpoint — the banner was not deleted, it was made conditional");

  const oneNic = describeBootReachability({
    bindHost: "192.0.2.2", port: "5000", candidates: ["http://192.0.2.2:5000"], ownAddresses: ["192.0.2.2"],
  });
  ok(oneNic.advertised.length === 1, "a bind to one routable interface advertises it too");

  const cfg = describeBootReachability({
    bindHost: "127.0.0.1", port: "5000", publicBaseUrl: "https://siem.example.com",
    candidates: ["http://192.0.2.2:5000"], ownAddresses: ["192.0.2.2"],
  });
  ok(cfg.reason === "public-base-url" && cfg.advertised.join() === "https://siem.example.com",
    "a loopback bind WITH PUBLIC_BASE_URL advertises the configured proxy endpoint — the supported topology");
  ok(!cfg.lines.some((l) => l.includes("192.0.2.2:5000")), "…and still never the direct Node endpoint");

  const none = describeBootReachability({ bindHost: "0.0.0.0", port: "5000", candidates: [] });
  ok(none.reason === "no-address" && none.advertised.length === 0,
    "a host with no routable address says so, as before");
}

// ── 2. Every endpoint the banner offers must actually answer ────────────────
// The real resolver, a real listener, a real TCP connect — the property L-04 is
// about, asked of the code the server runs.
console.log("\n── 2. Real listeners, real connects ──");
{
  const { server, port } = await listen("127.0.0.1");
  process.env.HOST = "127.0.0.1";
  _resetInstallerAddressCache();
  const bound = resolveListenHost();
  const decision = await resolveBootReachability({ bindHost: bound.host, port: String(port), publicBaseUrl: undefined });
  console.log(`  · bound ${describeListenHost(bound)}:${port}; this host also answers to ${LAN.join(", ") || "(no routable NIC)"}`);
  console.log(`  · banner: ${decision.lines.join(" / ").slice(0, 200)}`);

  ok(LAN.length > 0,
    `this host HAS a routable address, so the advertisement had something to get wrong  [${LAN.join(", ")}]`);
  ok(decision.advertised.length === 0, `nothing is advertised for the loopback bind  [${decision.advertised.join(", ") || "none"}]`);

  const urlsInBanner = decision.lines.join(" ").match(/https?:\/\/[^\s,]+/g) ?? [];
  const dead: string[] = [];
  for (const u of urlsInBanner) if (!(await reachable(u))) dead.push(u);
  ok(dead.length === 0, `no URL the banner prints is unreachable  [dead: ${dead.join(", ") || "none"}]`);

  // The address that USED to be printed, proven dead against this very listener.
  if (LAN.length > 0) {
    const wouldHaveBeen = `http://${LAN[0]}:${port}`;
    ok(!(await reachable(wouldHaveBeen)),
      `the endpoint the old banner would have named is refused  [${wouldHaveBeen}]`);
    ok(await reachable(`http://127.0.0.1:${port}`), "…while loopback answers, so the listener is genuinely up");
  }
  server.close();
}

// ── 3. The negative control: a wildcard bind still gets an offer, and it works ─
console.log("\n── 3. A wildcard bind still advertises — and the address answers ──");
{
  const { server, port } = await listen("0.0.0.0");
  process.env.HOST = "";
  _resetInstallerAddressCache();
  const bound = resolveListenHost();
  const decision = await resolveBootReachability({ bindHost: bound.host, port: String(port), publicBaseUrl: undefined });
  console.log(`  · bound ${describeListenHost(bound)}:${port}; banner: ${decision.lines[0]?.slice(0, 160)}`);
  ok(bound.host === "0.0.0.0", "an unset HOST still binds every interface, unchanged");
  if (LAN.length > 0) {
    ok(decision.advertised.length > 0, `the LAN endpoint IS advertised  [${decision.advertised.join(", ")}]`);
    const dead: string[] = [];
    for (const u of decision.advertised) if (!(await reachable(u))) dead.push(u);
    ok(dead.length === 0, `…and every advertised endpoint answers  [dead: ${dead.join(", ") || "none"}]`);
  }
  server.close();
  _resetInstallerAddressCache();
  delete process.env.HOST;
}

// ── 4. The server's banner path is this decision, not a second copy ─────────
console.log("\n── 4. server/index.ts runs exactly this decision ──");
{
  const src = readFileSync(join(here, "..", "server", "index.ts"), "utf8");
  ok(/resolveBootReachability\(\{[\s\S]{0,200}bindHost: _apiHost\.host/.test(src),
    "the boot banner asks resolveBootReachability with the address the listener is BOUND to");
  const code = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  ok(!/log\(`Reachable from other machines at/.test(code),
    "…and no longer builds a `Reachable from other machines` line of its own");
  ok(!/refreshBestKnownPublicOrigin\(/.test(code),
    "…and no longer memoizes a public origin outside that decision (a loopback bind must memoize none)");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Loopback-bind reachability gate: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════\n");
if (failed > 0) {
  console.log("❌ The boot banner can still advertise an endpoint nothing is listening on.");
  console.log("Failures:\n  - " + fails.join("\n  - "));
  process.exit(1);
}
console.log("✅ Every endpoint the banner offers was dialled, and answered.");
process.exit(0);
