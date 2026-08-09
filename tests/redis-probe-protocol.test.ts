// The Redis probe speaks RESP by hand. These tests hold it to a real server's
// bytes rather than to what the protocol documentation implies.
//
// THE BUG THIS EXISTS TO PREVENT
// The probe classified a reply by substring:
//
//     if (raw.includes("NOAUTH")) → "authentication required"
//
// Redis's own INFO payload contains `errorstat_NOAUTH:count=N` as soon as the
// server has rejected one unauthenticated connection — which on any real
// deployment is immediately and forever. So a probe that authenticated
// SUCCESSFULLY and received a complete INFO response was classified as
// unauthenticated, and every metric was dropped: memory, evictions, rejected
// connections. Those are the three signals the probe exists to surface.
//
// It only reproduces against a server with history. A fresh Redis has no
// errorstats, so the unit tests passed and the first live run against a clean
// server passed too. The fixture below is a REAL 204-line INFO payload captured
// from Redis 7.0.15 after it had recorded both error kinds — so the collision is
// pinned by bytes the server actually produced, not by a string written here to
// match the assertion.
//
// The other half is AUTH itself: the probe never sent it, so on the common
// production configuration (REDIS_URL carrying credentials) it reported
// "authentication required" while holding the correct password.
//
// A fake Redis over a real TCP socket exercises the actual probe end to end —
// socket handling, completion condition and parsing — with no live server, so
// this runs in CI.
//
// Run:  npx tsx tests/redis-probe-protocol.test.ts
//
//Stump Industries, LLC
import fs from "fs";
import net from "net";
import path from "path";
import { fileURLToPath } from "url";
import { probeRedis } from "../tools/service-health-recorder.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const REAL_INFO = fs.readFileSync(path.join(ROOT, "tests/fixtures/redis-info-with-errorstats.txt"), "utf8");

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}
function eq(name: string, actual: unknown, expected: unknown) {
  check(name, Object.is(actual, expected), `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
}

console.log("\n═══ redis probe protocol ═══\n");

// A fake Redis: reads the client's commands and replies exactly as a real
// server would, so the probe's own socket handling is under test too.
function fakeRedis(handler: (received: string) => string | null) {
  return new Promise<{ port: number; close: () => void; seen: () => string }>((resolve) => {
    let seen = "";
    const server = net.createServer((sock) => {
      sock.on("data", (d) => {
        seen += d.toString("utf8");
        const reply = handler(seen);
        if (reply !== null) sock.write(reply);
      });
      sock.on("error", () => {});
    });
    server.listen(0, "127.0.0.1", () => {
      const port = (server.address() as net.AddressInfo).port;
      resolve({ port, close: () => { try { server.close(); } catch {} }, seen: () => seen });
    });
  });
}

const bulk = (s: string) => `$${Buffer.byteLength(s)}\r\n${s}\r\n`;

// ── 1. errorstat_NOAUTH must not be mistaken for a NOAUTH reply ──────────────
// The regression. A complete, successful INFO whose payload happens to contain
// the string NOAUTH as a STATISTIC.
{
  check("1a the fixture is a real capture with both errorstats",
    /errorstat_NOAUTH:count=\d+/.test(REAL_INFO) && /errorstat_WRONGPASS:count=\d+/.test(REAL_INFO),
    "fixture does not contain the errorstat lines the bug depends on");

  const srv = await fakeRedis((seen) => {
    if (!seen.includes("INFO")) return null;
    return "+OK\r\n+PONG\r\n" + bulk(REAL_INFO);
  });
  process.env.REDIS_URL = `redis://:pw@127.0.0.1:${srv.port}`;
  const r = await probeRedis();
  srv.close();

  eq("1b the probe reports it as reachable", r.reachable, true);
  check("1c and NOT as needing authentication", r.note === undefined || !/authentication required/.test(r.note),
    `note was ${JSON.stringify(r.note)} — errorstat_NOAUTH in the payload was mistaken for a NOAUTH reply`);
  eq("1d the version is parsed", r.version, "7.0.15");
  check("1e memory is parsed", typeof r.usedMemoryBytes === "number" && r.usedMemoryBytes > 0, String(r.usedMemoryBytes));
  check("1f evictions are parsed", typeof r.evictedKeys === "number", String(r.evictedKeys));
  check("1g rejected connections are parsed", typeof r.rejectedConnections === "number", String(r.rejectedConnections));
  check("1h connected clients are parsed", typeof r.connectedClients === "number", String(r.connectedClients));
}

// ── 2. A genuine NOAUTH reply IS detected ────────────────────────────────────
// The fix must not overshoot: the real error form still has to be caught.
{
  const srv = await fakeRedis((seen) => (seen.includes("PING") ? "-NOAUTH Authentication required.\r\n" : null));
  process.env.REDIS_URL = `redis://127.0.0.1:${srv.port}`;
  const r = await probeRedis();
  srv.close();

  eq("2a a real -NOAUTH reply is detected", r.reachable, true);
  check("2b and reported as needing credentials", /authentication required/.test(r.note ?? ""), String(r.note));
  check("2c with no fabricated metrics", r.version === undefined && r.usedMemoryBytes === undefined,
    `version=${r.version} used=${r.usedMemoryBytes}`);
}

// ── 3. Rejected credentials are distinguished from absent ones ───────────────
// Different operator action: a wrong password is a config error, no password is
// an unconfigured probe.
{
  const srv = await fakeRedis((seen) => (seen.includes("AUTH") ? "-WRONGPASS invalid username-password pair\r\n" : null));
  process.env.REDIS_URL = `redis://:badpw@127.0.0.1:${srv.port}`;
  const r = await probeRedis();
  srv.close();

  check("3a rejected credentials are reported as a FAILURE", /authentication FAILED/.test(r.note ?? ""), String(r.note));
  check("3b distinctly from 'no credentials configured'", !/no credentials/.test(r.note ?? ""), String(r.note));
  check("3c and the password is never echoed", !JSON.stringify(r).includes("badpw"), JSON.stringify(r));
}

// ── 4. AUTH is actually sent, and correctly encoded ──────────────────────────
// The probe used to never send it, so a correctly configured REDIS_URL yielded
// no metrics at all.
{
  const srv = await fakeRedis((seen) => (seen.includes("INFO") ? "+OK\r\n+PONG\r\n" + bulk(REAL_INFO) : null));
  process.env.REDIS_URL = `redis://:s3cr3t@127.0.0.1:${srv.port}`;
  const r = await probeRedis();
  const wire = srv.seen();
  srv.close();

  check("4a AUTH is sent when the URL carries a password", wire.includes("AUTH"), JSON.stringify(wire.slice(0, 80)));
  check("4b the password reaches the server", wire.includes("s3cr3t"), JSON.stringify(wire.slice(0, 80)));
  // RESP arrays, not inline commands: an inline AUTH splits on whitespace, so a
  // password containing a space would authenticate against the wrong string.
  check("4c AUTH is length-prefixed RESP, not an inline command",
    /\*2\r\n\$4\r\nAUTH\r\n\$6\r\ns3cr3t\r\n/.test(wire), JSON.stringify(wire.slice(0, 120)));
  eq("4d and metrics come back", r.version, "7.0.15");
  check("4e the password is not in the probe result", !JSON.stringify(r).includes("s3cr3t"), JSON.stringify(r));
}

// ── 5. A password with a space survives the encoding ─────────────────────────
// The specific failure an inline command would cause, asserted directly.
{
  const srv = await fakeRedis((seen) => (seen.includes("INFO") ? "+OK\r\n+PONG\r\n" + bulk(REAL_INFO) : null));
  const pw = "two words";
  process.env.REDIS_URL = `redis://:${encodeURIComponent(pw)}@127.0.0.1:${srv.port}`;
  const r = await probeRedis();
  const wire = srv.seen();
  srv.close();

  check("5a a password containing a space is sent whole",
    new RegExp(`\\$${pw.length}\\r\\n${pw}\\r\\n`).test(wire), JSON.stringify(wire.slice(0, 120)));
  eq("5b and the probe still parses the reply", r.version, "7.0.15");
}

// ── 6. ACL username + password (Redis 6+) ────────────────────────────────────
{
  const srv = await fakeRedis((seen) => (seen.includes("INFO") ? "+OK\r\n+PONG\r\n" + bulk(REAL_INFO) : null));
  process.env.REDIS_URL = `redis://exsiem:pw123@127.0.0.1:${srv.port}`;
  const r = await probeRedis();
  const wire = srv.seen();
  srv.close();

  check("6a a username is sent alongside the password", /\*3\r\n\$4\r\nAUTH\r\n\$6\r\nexsiem\r\n/.test(wire),
    JSON.stringify(wire.slice(0, 120)));
  eq("6b and metrics come back", r.version, "7.0.15");
}

// ── 7. No credentials means no AUTH ──────────────────────────────────────────
// Sending AUTH to a server with no password configured is an error reply, so an
// unconditional AUTH would break the unauthenticated case.
{
  const srv = await fakeRedis((seen) => (seen.includes("INFO") ? "+PONG\r\n" + bulk(REAL_INFO) : null));
  process.env.REDIS_URL = `redis://127.0.0.1:${srv.port}`;
  const r = await probeRedis();
  const wire = srv.seen();
  srv.close();

  check("7a AUTH is NOT sent when no password is configured", !wire.includes("AUTH"), JSON.stringify(wire.slice(0, 80)));
  eq("7b and the probe still works", r.version, "7.0.15");
}

// ── 8. The probe never hangs ─────────────────────────────────────────────────
// A server that accepts the connection and says nothing is a real failure mode
// (a wedged Redis), and the recorder must outlive what it watches.
{
  const srv = await fakeRedis(() => null);        // accepts, never replies
  process.env.REDIS_URL = `redis://127.0.0.1:${srv.port}`;
  const started = Date.now();
  const r = await probeRedis();
  const elapsed = Date.now() - started;
  srv.close();

  check("8a a silent server does not hang the probe", elapsed < 12_000, `${elapsed}ms`);
  eq("8b it is reported as unreachable", r.reachable, false);
  check("8c with a reason", typeof r.error === "string" && r.error.length > 0, String(r.error));
}

delete process.env.REDIS_URL;

// ── Result ───────────────────────────────────────────────────────────────────

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) {
  console.log(`✓ redis probe protocol: ${passed} assertions passed`);
  process.exit(0);
} else {
  console.log(`✗ redis probe protocol: ${failures.length} failed, ${passed} passed\n`);
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
