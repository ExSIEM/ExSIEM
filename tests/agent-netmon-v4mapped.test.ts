/**
 * netmon: IPv4-mapped IPv6 peers must classify by their IPv4 scope.
 *
 * `decodeHexAddress` renders every /proc/net/tcp6 address as colon-groups with
 * leading zeros stripped, so an IPv4 client of a dual-stack listener arrives as
 * `0:0:0:0:0:ffff:7f00:1` (= 127.0.0.1). `classifyIp`'s IPv6 branch only ever
 * inspected `s.split(":")[0]` — always `"0"` for these — so the address fell
 * past the loopback / unspecified / link-local / ULA / multicast guards and
 * returned `external`.
 *
 * Dual-stack listeners (sshd, nginx, essentially any server bound to `::`) are
 * the common case on Linux, so EVERY localhost and RFC1918 client of those
 * services was reported as a "new external connection" — the exact opposite of
 * the module's stated contract (header lines 9-13: loopback/RFC1918/link-local
 * are skipped unless include-internal is set).
 *
 * That is a sensor-blinding primitive, not just noise. An unprivileged local
 * user loops connections to `::ffff:127.0.0.1:<port>` across a few hundred
 * ports; each is a distinct `remoteIp:remotePort:pid` tuple, so each is a
 * separate "new external connection":
 *   - `maxNewPerCycle` (50) is exhausted inside the flood, and rows are iterated
 *     in /proc order (tcp, tcp6, udp, udp6) — so genuine external connections
 *     later in the cycle are dropped with no event and no counter;
 *   - each flood tuple also inserts into `beaconState`, whose eviction is FIFO by
 *     insertion, so sustained flooding evicts the longest-tracked destination —
 *     precisely the implant closest to a beacon verdict — and its tracker
 *     restarts empty, never reaching `minObservations`;
 *   - `seenTuples` churns past `maxBaseline`, so known-good external
 *     destinations re-alert as "new".
 *
 * `decodeHexAddress` now renders the embedded IPv4 (so the SIEM sees a usable
 * address and tuple keys are correct), and `classifyIp` folds the mapped form in
 * every textual shape before the IPv6 guards. The deprecated IPv4-COMPATIBLE
 * form `::a.b.c.d` is deliberately NOT folded — the kernel does not emit it for
 * dual-stack sockets and folding it would reinterpret ordinary low IPv6
 * addresses.
 *
 * Usage: npx tsx tests/agent-netmon-v4mapped.test.ts
 */
import { createRequire } from "module";
const requireCjs = createRequire(import.meta.url);
const {
  createNetMon, decodeHexAddress, embeddedIpv4, classifyIp, shouldReportRemote, parseProcNetConnections,
} = requireCjs("../agent/exsiem-netmon.js");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
function eq(a: any, e: any, msg: string) {
  if (JSON.stringify(a) !== JSON.stringify(e)) console.log(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}`);
  ok(JSON.stringify(a) === JSON.stringify(e), msg);
}

// /proc/net hex for an IPv4-mapped v6 address: 10 zero bytes, FFFF, then the
// IPv4 in the same little-endian-per-32-bit-word layout the kernel uses.
function v4mappedHex(ip: string) {
  const b = ip.split(".").map(Number);
  const le = [b[3], b[2], b[1], b[0]].map((x) => x.toString(16).padStart(2, "0")).join("");
  return "00000000" + "00000000" + "FFFF0000" + le.toUpperCase();
}
function ph(p: number) { return p.toString(16).padStart(4, "0").toUpperCase(); }
function procNetHeader() {
  return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
}
function connLine(local: string, rem: string, st: string, inode: string) {
  return `   0: ${local} ${rem} ${st} 00000000:00000000 00:00000000 00000000  0        0 ${inode} 1 ffff 100 0 0 10 0\n`;
}

console.log("\n=== decodeHexAddress renders the embedded IPv4 ===");
for (const ip of ["127.0.0.1", "10.0.0.5", "192.168.1.7", "172.16.5.5", "169.254.1.1", "93.184.216.34"]) {
  eq(decodeHexAddress(v4mappedHex(ip)), ip, `::ffff:${ip} decodes to ${ip}`);
}

console.log("\n=== IPv4-mapped peers classify by their IPv4 scope (was: all 'external') ===");
const scopes: Array<[string, string]> = [
  ["127.0.0.1", "loopback"],
  ["10.0.0.5", "private"],
  ["192.168.1.7", "private"],
  ["172.16.5.5", "private"],
  ["100.64.0.1", "private"],
  ["169.254.1.1", "link-local"],
  ["224.0.0.1", "multicast"],
  ["93.184.216.34", "external"],
];
for (const [ip, scope] of scopes) {
  eq(classifyIp(decodeHexAddress(v4mappedHex(ip))), scope, `group form of ::ffff:${ip} is ${scope}`);
  eq(classifyIp(`::ffff:${ip}`), scope, `textual ::ffff:${ip} is ${scope}`);
  eq(classifyIp(`0:0:0:0:0:ffff:${ip}`), scope, `mixed 0:0:0:0:0:ffff:${ip} is ${scope}`);
}

console.log("\n=== shouldReportRemote honours the module's stated contract ===");
for (const ip of ["127.0.0.1", "10.0.0.5", "192.168.1.7", "169.254.1.1"]) {
  ok(shouldReportRemote(decodeHexAddress(v4mappedHex(ip)), false) === false,
    `::ffff:${ip} is NOT reported as a new external connection (includeInternal=false)`);
}
ok(shouldReportRemote(decodeHexAddress(v4mappedHex("10.0.0.5")), true) === true,
  "::ffff:10.0.0.5 IS reported when includeInternal is set (private still opt-in visible)");
ok(shouldReportRemote(decodeHexAddress(v4mappedHex("127.0.0.1")), true) === false,
  "::ffff:127.0.0.1 stays unreported even with includeInternal (loopback is never a connection of interest)");
ok(shouldReportRemote(decodeHexAddress(v4mappedHex("93.184.216.34")), false) === true,
  "a genuinely public IPv4 peer over a dual-stack socket is still reported");

console.log("\n=== embeddedIpv4 helper: shapes in, quad or null out ===");
eq(embeddedIpv4("::ffff:8.8.8.8"), "8.8.8.8", "compressed textual form");
eq(embeddedIpv4("0:0:0:0:0:ffff:808:808"), "8.8.8.8", "decoded group form");
eq(embeddedIpv4("0000:0000:0000:0000:0000:ffff:0808:0808"), "8.8.8.8", "zero-padded group form");
eq(embeddedIpv4("::FFFF:8.8.8.8"), "8.8.8.8", "case-insensitive");
eq(embeddedIpv4("::ffff:8.8.8.8%eth0"), "8.8.8.8", "zone id stripped");
eq(embeddedIpv4("2606:4700:4700:0:0:0:0:1111"), null, "a real IPv6 address is not mapped");
eq(embeddedIpv4("0:0:0:0:0:0:0:1"), null, "::1 is not mapped");
eq(embeddedIpv4("0:0:0:0:0:0:0:a"), null, "deprecated IPv4-COMPATIBLE ::a is deliberately NOT folded");
eq(embeddedIpv4("127.0.0.1"), null, "a plain IPv4 is not a mapped v6");
eq(embeddedIpv4(""), null, "empty");
eq(embeddedIpv4(null), null, "null");
eq(embeddedIpv4("::ffff:999.1.1.1"), null, "out-of-range octets rejected");

console.log("\n=== real IPv6 classification is unchanged ===");
eq(classifyIp("0:0:0:0:0:0:0:1"), "loopback", "::1 still loopback");
eq(classifyIp("0:0:0:0:0:0:0:0"), "unspecified", ":: still unspecified");
eq(classifyIp("fe80:0:0:0:0:0:0:1"), "link-local", "fe80 still link-local");
eq(classifyIp("fd00:0:0:0:0:0:0:1"), "private", "fd00 still ULA/private");
eq(classifyIp("ff02:0:0:0:0:0:0:1"), "multicast", "ff02 still multicast");
eq(classifyIp("2606:4700:4700:0:0:0:0:1111"), "external", "a public IPv6 is still external");
eq(decodeHexAddress("00000000000000000000000001000000"), "0:0:0:0:0:0:0:1", "::1 still decodes to the group form");
eq(decodeHexAddress("0100007F"), "127.0.0.1", "plain IPv4 decode unchanged");

console.log("\n=== end-to-end: a dual-stack localhost/LAN flood emits NO external events ===");
{
  const files: Record<string, string> = {};
  const warnings: any[] = [];
  const mk = (tcp6: string) => {
    files["/proc/net/tcp"] = procNetHeader();
    files["/proc/net/tcp6"] = tcp6;
    files["/proc/net/udp"] = procNetHeader();
    files["/proc/net/udp6"] = procNetHeader();
  };
  const nm = createNetMon({
    platform: "linux",
    log: (lvl: string, m: string) => warnings.push([lvl, m]),
    readFile: (p: string) => { if (p in files) return files[p]; throw new Error(`ENOENT ${p}`); },
    readdir: () => { throw new Error("ENOENT"); },
    readlink: () => { throw new Error("ENOENT"); },
    statSync: () => { throw new Error("ENOENT"); },
    exec: () => "",
  });

  mk(procNetHeader()); // baseline scan seeds silently
  nm.scan({ includeInternal: false });

  // 40 loopback + 40 RFC1918 mapped peers on distinct ports, plus ONE genuine
  // public peer last — under the old classification the flood alone (80) would
  // blow past maxNewPerCycle=50 and the real one would never be emitted.
  let text = procNetHeader();
  let inode = 5000;
  for (let i = 0; i < 40; i++) text += connLine(`${"0".repeat(32)}:1F90`, `${v4mappedHex("127.0.0.1")}:${ph(40000 + i)}`, "01", String(inode++));
  for (let i = 0; i < 40; i++) text += connLine(`${"0".repeat(32)}:1F90`, `${v4mappedHex("10.0.0.5")}:${ph(50000 + i)}`, "01", String(inode++));
  text += connLine(`${"0".repeat(32)}:1F90`, `${v4mappedHex("93.184.216.34")}:${ph(443)}`, "01", String(inode++));
  mk(text);
  const res = nm.scan({ includeInternal: false });

  const newExt = res.events.filter((e: any) => e.metadata && e.metadata.event === "new-external-connection");
  eq(newExt.length, 1, "exactly ONE new-external-connection event — the genuine public peer");
  eq(newExt[0].metadata.remoteIp, "93.184.216.34", "and it is the public peer, rendered as a usable IPv4");
  ok(res.rows.length === 81, `all 81 sockets still enumerated (got ${res.rows.length}) — visibility is not reduced, only the classification is corrected`);
  ok(res.rows.some((r: any) => r.remoteIp === "127.0.0.1") && res.rows.some((r: any) => r.remoteIp === "10.0.0.5"),
    "the mapped peers are reported to the SIEM as real IPv4 addresses, not 0:0:0:0:0:ffff:…");
}

console.log("\n=== end-to-end: parseProcNetConnections surfaces the quad ===");
{
  const rows = parseProcNetConnections(
    procNetHeader() + connLine(`${"0".repeat(32)}:0016`, `${v4mappedHex("192.168.1.50")}:${ph(51234)}`, "01", "9001"),
    "tcp6",
  );
  eq(rows.length, 1, "tcp6 mapped row parses");
  eq(rows[0].remoteIp, "192.168.1.50", "remoteIp is the dotted quad");
  eq(rows[0].remotePort, 51234, "remotePort intact");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
