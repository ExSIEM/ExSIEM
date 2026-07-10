/**
 * causalityEngine entity extraction — the placeholder-IP filter.
 *
 * The engine links events that share an entity (IP / user / host) into causality
 * chains. If a placeholder value (an absent field rendered as "-", "0.0.0.0",
 * loopback, …) were treated as a real entity, every event carrying it would be
 * union-linked into one giant bogus multi-stage "incident", burying real chains.
 *
 * This is the first test for the intelligence engines. It pins usableEntity /
 * isNonEntityIp / extractEntities, incl. the fix for loopback/unspecified written
 * as IPv4-mapped IPv6 (::ffff:127.0.0.1) or fully-expanded IPv6 (0:0:0:0:0:0:0:1),
 * which the compact placeholder set missed and which therefore slipped through.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const { usableEntity, isNonEntityIp, extractEntities } = await import("../server/causalityEngine.ts");

console.log("\n=== usableEntity: placeholder scrubbing ===");
{
  for (const v of ["-", "n/a", "NA", "unknown", "null", "none", "undefined", "", "   "]) {
    ok(usableEntity(v) === null, `placeholder ${JSON.stringify(v)} → null`);
  }
  ok(usableEntity(null) === null, "null → null (no throw)");
  ok(usableEntity(undefined) === null, "undefined → null");
  ok(usableEntity("  jdoe  ") === "jdoe", "real value trimmed");
  ok(usableEntity("203.0.113.5") === "203.0.113.5", "real IP kept");
}

console.log("\n=== isNonEntityIp: placeholder IPs (all textual forms) ===");
{
  for (const ip of ["0.0.0.0", "255.255.255.255", "::", "::1", "127.0.0.1", " 127.0.0.1 ", "::FFFF:127.0.0.1"]) {
    ok(isNonEntityIp(ip) === true, `placeholder/loopback ${JSON.stringify(ip)} → non-entity`);
  }
  // The fix: IPv4-mapped IPv6 + fully-expanded IPv6 loopback/unspecified.
  ok(isNonEntityIp("::ffff:127.0.0.1") === true, "IPv4-mapped loopback ::ffff:127.0.0.1 → non-entity (was slipping through)");
  ok(isNonEntityIp("::ffff:0.0.0.0") === true, "IPv4-mapped unspecified ::ffff:0.0.0.0 → non-entity");
  ok(isNonEntityIp("0:0:0:0:0:0:0:1") === true, "expanded loopback 0:0:0:0:0:0:0:1 → non-entity");
  ok(isNonEntityIp("0:0:0:0:0:0:0:0") === true, "expanded unspecified 0:0:0:0:0:0:0:0 → non-entity");
}

console.log("\n=== isNonEntityIp: real IPs are kept ===");
{
  for (const ip of ["203.0.113.5", "10.0.0.1", "192.168.1.50", "2001:db8::1", "::ffff:203.0.113.5", "8.8.8.8"]) {
    ok(isNonEntityIp(ip) === false, `real IP ${ip} → entity (kept)`);
  }
}

console.log("\n=== extractEntities: no bogus entities from placeholders ===");
{
  const ev = (o: any) => ({
    id: "e", timestamp: new Date(), category: "auth", severity: "low",
    sourceIp: null, destinationIp: null, user: null, hostname: null, ...o,
  });

  ok(extractEntities(ev({ sourceIp: "0.0.0.0", destinationIp: "::ffff:127.0.0.1", user: "-", hostname: "localhost" })).size === 0,
    "an all-placeholder event yields ZERO entities (cannot seed a bogus chain)");

  const real = extractEntities(ev({ sourceIp: "203.0.113.5", user: "jdoe", hostname: "web01" }));
  ok(real.has("ip:203.0.113.5"), "real sourceIp extracted");
  ok(real.has("user:jdoe"), "real user extracted");
  ok(real.has("host:web01"), "real hostname extracted");
  ok(!real.has("host:localhost"), "localhost never extracted");
  ok(real.size === 3, "exactly the three real entities");

  // The headline regression: two UNRELATED events that both log loopback as
  // ::ffff:127.0.0.1 must NOT share an entity (else they'd chain together).
  const a = extractEntities(ev({ sourceIp: "::ffff:127.0.0.1", user: "alice" }));
  const b = extractEntities(ev({ sourceIp: "::ffff:127.0.0.1", user: "bob" }));
  let overlap = false;
  for (const e of a) if (b.has(e)) overlap = true;
  ok(!overlap, "two events sharing only ::ffff:127.0.0.1 do NOT overlap (no bogus link)");
}

console.log(`\n=== causality-entities: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Placeholder IPs in every textual form are scrubbed — no fabricated causality chains.");
process.exit(0);
