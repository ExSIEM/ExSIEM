/**
 * MISP import — Domain IOC value normalization.
 *
 * DEFECT: mispAttributeToIoc stored `attribute.value` verbatim. A MISP domain
 * attribute carrying a leading "*." wildcard ("*.evil.com") or an FQDN-root
 * trailing dot ("evil.com.") was persisted as-is. No log host ever string-equals
 * "*.evil.com" / "evil.com.", so the live matcher (byte-exact Map.get on the
 * host and its suffixes) and the threatIntelHub backfill correlator (indexOf on
 * the raw value) both silently NEVER fired — an imported known-bad zone that
 * detects nothing. The value is now normalized to a bare host so matchDomainIocs
 * covers the whole zone incl. subdomains.
 *
 * Drives the REAL static converter. No DB / network needed.
 * Run:  npx tsx tests/misp-domain-wildcard-normalize.test.ts
 */
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(48);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://exsiem:exsiem@localhost:5432/exsiem";

import { MispService } from "../server/mispService";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const attr = (type: string, value: string) => ({
  id: "1", event_id: "1", uuid: "u", type, category: "Network activity",
  value, to_ids: true, comment: "", Event: { info: "evt", threat_level_id: "1" },
} as any);

function main() {
  const conv = (type: string, value: string) => (MispService as any).mispAttributeToIoc(attr(type, value), "t", "u");

  // Wildcard domain → bare zone (matchable, covers subdomains via the live matcher).
  ok(conv("domain", "*.evil.com")?.value === "evil.com", "leading '*.' wildcard is stripped from a domain IOC");
  ok(conv("hostname", "*.c2.badzone.net")?.value === "c2.badzone.net", "wildcard stripped from a hostname IOC too");

  // FQDN-root trailing dot → bare host.
  ok(conv("domain", "evil.com.")?.value === "evil.com", "trailing FQDN-root '.' is stripped");
  ok(conv("domain", "*.evil.com.")?.value === "evil.com", "both wildcard and trailing dot stripped");

  // A normal domain is unchanged.
  ok(conv("domain", "plain-bad.example.org")?.value === "plain-bad.example.org", "a plain domain is stored unchanged");

  // A URL value must NOT be touched by domain normalization (matched differently).
  const urlv = "http://evil.com/*.js";
  ok(conv("url", urlv)?.value === urlv, "a URL IOC value is stored verbatim (not domain-normalized)");

  // IP unchanged.
  ok(conv("ip-dst", "203.0.113.9")?.value === "203.0.113.9", "an IP IOC value is stored unchanged");
}

main();
console.log("\n═══════════════════════════════════════════════════");
console.log(`  MISP domain-wildcard normalize: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("✅ MISP wildcard/FQDN-root domains are normalized to a matchable zone!");
process.exit(0);
