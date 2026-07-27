/**
 * fwmon: a ufw rule with an explicit DESTINATION must parse its real port, and
 * distinct destinations must not collide onto one key.
 *
 * `ufw allow proto tcp to 10.0.0.5 port 8080` renders in `ufw status verbose` as
 * a "To" column of `10.0.0.5 8080/tcp`. The port was extracted with an
 * UNANCHORED match:
 *
 *     const portM = to.match(/(\d+(?::\d+)?)/);
 *
 * which matches greedily from the left — so it returned **10**, the first IP
 * octet, not 8080. Two consequences, both defeating the module's stated purpose
 * of catching "a new inbound allow rule appeared" (T1562.004):
 *
 *  1. WRONG DATA — the emitted event said `tcp/10` and shipped `metadata.port:
 *     "10"` to the SIEM for a rule that actually opened 4444, so any server-side
 *     detection keyed on port was wrong too.
 *
 *  2. MISSED DETECTION — the rule key was `direction|allow|proto|port|source`,
 *     so every dest-IP tcp rule on a 10.x host produced the identical key
 *     `in|allow|tcp|10|any`. With such a rule already in the baseline, an
 *     attacker running `ufw allow proto tcp to 10.0.0.9 port 4444` produced a
 *     colliding key: `enumerate()`'s `if (seen.has(r.key)) continue` discarded it
 *     before it reached the state, `diffFirewall` saw identical key sets, and
 *     `poll()` emitted NOTHING. ufw is the PREFERRED Linux backend
 *     (`collectLinux` tries it first and returns as soon as it reports a status),
 *     so this is the default path on a ufw host.
 *
 * The port is now anchored to the LAST whitespace-separated token of the "To"
 * column (with any `on <iface>` qualifier stripped first), and the destination
 * is carried into the rule key, so distinct destinations stay distinct.
 *
 * Usage: npx tsx tests/agent-fwmon-ufw-dest-port.test.ts
 */
import { createRequire } from "module";
const requireCjs = createRequire(import.meta.url);
const { parseUfwTo, parseUfwStatus, makeRule, diffFirewall } = requireCjs("../agent/exsiem-fwmon.js");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}
function eq(a: any, e: any, msg: string) {
  if (JSON.stringify(a) !== JSON.stringify(e)) console.log(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}`);
  ok(JSON.stringify(a) === JSON.stringify(e), msg);
}

// The helper must exist; if it doesn't (e.g. the fix is reverted) record that as a
// failure and keep going, so the BEHAVIOURAL assertions below still run and report.
ok(typeof parseUfwTo === "function", "parseUfwTo is exported");
const toParts = typeof parseUfwTo === "function" ? parseUfwTo : () => ({ proto: null, port: null, dest: null });

console.log("\n=== parseUfwTo: the port is the LAST token, never an IP octet ===");
const toCases: Array<[string, any]> = [
  ["10.0.0.5 8080/tcp", { proto: "tcp", port: "8080", dest: "10.0.0.5" }],
  ["192.168.1.50 4444/tcp", { proto: "tcp", port: "4444", dest: "192.168.1.50" }],
  ["10.0.0.9 4444", { proto: "any", port: "4444", dest: "10.0.0.9" }],
  ["172.16.5.5 53/udp", { proto: "udp", port: "53", dest: "172.16.5.5" }],
  ["2001:db8::1 443/tcp", { proto: "tcp", port: "443", dest: "2001:db8::1" }],
  ["10.0.0.5 6000:6010/tcp", { proto: "tcp", port: "6000:6010", dest: "10.0.0.5" }],
  // Forms with no destination — unchanged behaviour.
  ["22/tcp", { proto: "tcp", port: "22", dest: null }],
  ["443", { proto: "any", port: "443", dest: null }],
  ["6000:6010/udp", { proto: "udp", port: "6000:6010", dest: null }],
  ["Anywhere", { proto: "any", port: null, dest: null }],
  ["", { proto: "any", port: null, dest: null }],
  // Interface qualifier is not part of the destination.
  ["22/tcp on eth0", { proto: "tcp", port: "22", dest: null }],
  ["10.0.0.5 8080/tcp on eth0", { proto: "tcp", port: "8080", dest: "10.0.0.5" }],
  ["Anywhere on eth0", { proto: "any", port: null, dest: null }],
  // App profiles carry no port; the profile name is the destination identity.
  ["OpenSSH", { proto: "any", port: null, dest: "OpenSSH" }],
  ["Nginx Full", { proto: "any", port: null, dest: "Nginx Full" }],
];
for (const [to, want] of toCases) eq(toParts(to), want, `"${to}"`);
eq(toParts(null), { proto: "any", port: null, dest: null }, "null is safe");
eq(toParts(undefined), { proto: "any", port: null, dest: null }, "undefined is safe");

console.log("\n=== an IP-looking token is never mistaken for a port ===");
ok(toParts("10.0.0.5 8080/tcp").port !== "10", "the leading octet 10 is NOT taken as the port");
ok(toParts("192.168.1.50 4444/tcp").port !== "192", "the leading octet 192 is NOT taken as the port");
eq(toParts("10.0.0.5").port, null, "a bare destination IP yields NO port (not 10)");
eq(toParts("10.0.0.5").dest, "10.0.0.5", "…and is kept as the destination");
eq(toParts("2001:db8::1").port, null, "a bare IPv6 destination yields no port");
eq(toParts("2001:db8::1").dest, "2001:db8::1", "…and is kept as the destination");

console.log("\n=== the destination is part of the rule key ===");
{
  const a = makeRule({ proto: "tcp", port: "8080", dest: "10.0.0.5", direction: "in" });
  const b = makeRule({ proto: "tcp", port: "8080", dest: "10.0.0.9", direction: "in" });
  const c = makeRule({ proto: "tcp", port: "8080", direction: "in" });
  ok(a.key !== b.key, "same proto/port to DIFFERENT destinations are different keys");
  ok(a.key !== c.key, "a dest-restricted rule differs from an unrestricted one");
  eq(a.key, "in|allow|tcp|8080|any|10.0.0.5", "key shape carries the destination");
  eq(c.key, "in|allow|tcp|8080|any|any", "no destination → 'any' in the key");
  eq(a.dest, "10.0.0.5", "the record exposes dest for the SIEM");
  eq(c.dest, null, "…null when unrestricted");
}

console.log("\n=== headline: a newly-added dest-IP allow rule IS detected ===");
{
  const header = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n";
  const before = parseUfwStatus(header + "10.0.0.5 8080/tcp             ALLOW IN    Anywhere\n");
  const after = parseUfwStatus(header
    + "10.0.0.5 8080/tcp             ALLOW IN    Anywhere\n"
    + "10.0.0.9 4444/tcp             ALLOW IN    Anywhere\n");

  eq(before.rules.length, 1, "baseline has one rule");
  eq(before.rules[0]?.port, "8080", "baseline rule's port is 8080 (was: 10)");
  eq(after.rules.length, 2, "after the attacker's rule there are TWO distinct rules (was: 1 — deduped away)");
  eq(after.rules[1]?.port, "4444", "the new rule's port is 4444 (was: 10)");
  eq(after.rules[1]?.dest, "10.0.0.9", "…to the right destination");

  const d = diffFirewall({ backend: "ufw", profiles: { ufw: true }, rules: before.rules },
                         { backend: "ufw", profiles: { ufw: true }, rules: after.rules });
  eq(d.rulesAdded.length, 1, "diffFirewall reports exactly ONE rule added (was: 0 — silently missed)");
  eq(d.rulesAdded[0]?.port, "4444", "and names the real port");
  eq(d.rulesAdded[0]?.dest, "10.0.0.9", "and the real destination");
  eq(d.rulesRemoved.length, 0, "nothing spuriously removed");
}

console.log("\n=== a second dest-IP rule on the SAME port is still distinct ===");
{
  const header = "Status: active\n\nTo                         Action      From\n";
  const s1 = parseUfwStatus(header + "10.0.0.5 8080/tcp             ALLOW IN    Anywhere\n");
  const s2 = parseUfwStatus(header
    + "10.0.0.5 8080/tcp             ALLOW IN    Anywhere\n"
    + "10.0.0.9 8080/tcp             ALLOW IN    Anywhere\n");
  const d = diffFirewall({ backend: "ufw", profiles: {}, rules: s1.rules },
                         { backend: "ufw", profiles: {}, rules: s2.rules });
  eq(d.rulesAdded.length, 1, "same port, different destination → one rule added");
  eq(d.rulesAdded[0]?.dest, "10.0.0.9", "the new destination is named");
}

console.log("\n=== unchanged: ordinary ufw forms still parse as before ===");
{
  const text = "Status: active\n\nTo                         Action      From\n--                         ------      ----\n"
    + "22/tcp                     ALLOW IN    Anywhere\n"
    + "22/tcp (v6)                ALLOW IN    Anywhere (v6)\n"
    + "8080/tcp                   ALLOW IN    192.168.1.0/24\n"
    + "443                        ALLOW IN    Anywhere\n"
    + "3389/tcp                   DENY IN     Anywhere\n";
  const { enabled, rules } = parseUfwStatus(text);
  eq(enabled, true, "Status: active");
  const keys = [...new Set(rules.map((r: any) => r.key))].sort();
  eq(keys, [
    "in|allow|any|443|any|any",
    "in|allow|tcp|22|any|any",
    "in|allow|tcp|8080|192.168.1.0/24|any",
  ], "the v6 duplicate carries the SAME key (collapsed by enumerate's dedupe), DENY is still dropped, source still rides the key");
  ok(rules.every((r: any) => r.dest === null), "no destination on any of these forms");
}

console.log("\n=== a re-poll of an unchanged ruleset produces no churn ===");
{
  const text = "Status: active\n\nTo   Action  From\n"
    + "10.0.0.5 8080/tcp   ALLOW IN   Anywhere\n"
    + "22/tcp              ALLOW IN   Anywhere\n"
    + "OpenSSH             ALLOW IN   Anywhere\n";
  const a = parseUfwStatus(text), b = parseUfwStatus(text);
  const d = diffFirewall({ backend: "ufw", profiles: {}, rules: a.rules },
                         { backend: "ufw", profiles: {}, rules: b.rules });
  eq([d.rulesAdded.length, d.rulesRemoved.length], [0, 0], "identical text → zero add/remove events");
  eq(a.rules.length, 3, "all three rules kept as distinct keys (dest-IP, bare port, app profile)");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
