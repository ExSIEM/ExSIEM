/**
 * IOC domain-extraction audit
 *
 * Domain-typed IOCs are loaded into the realtime pipeline's cache but were never
 * matched (only sourceIp/destinationIp were checked), so imported malicious
 * domains never fired an alert. extractLogDomains() pulls host/domain candidates
 * out of a log so those IOCs get matched. This test locks in its behavior:
 * correct extraction, defang handling, IPv4 exclusion, bounds, and ReDoS safety.
 *
 * Run:  npx tsx tests/ioc-domain-match.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

async function main() {
  const { extractLogDomains } = await import("../server/realtimePipeline");

  const has = (log: any, dom: string) => extractLogDomains(log).includes(dom);

  console.log("\n── extraction ──");
  ok(has({ message: "DNS query for evil.example.com from 10.0.0.5" }, "evil.example.com"), "extracts a plain domain from the message");
  ok(has({ message: "TLS SNI a.b.c.deep.example.org" }, "a.b.c.deep.example.org"), "extracts a deep subdomain");
  ok(has({ application: "cdn.bad.example.net", message: "no domain here" }, "cdn.bad.example.net"), "extracts from the application field");

  console.log("\n── defang un-obfuscation ──");
  ok(has({ message: "beacon to hxxp://malware[.]bad[.]net/c2" }, "malware.bad.net"), "un-defangs [.] and hxxp:// so a defanged mention still matches");
  ok(has({ message: "c2 at evil(.)example(.)com" }, "evil.example.com"), "un-defangs (.) form");

  console.log("\n── exclusions ──");
  ok(extractLogDomains({ message: "conn 192.168.1.1 -> 203.0.113.9 established" }).length === 0, "IPv4 addresses are NOT treated as domains");
  ok(extractLogDomains({ message: "just some words with no host at all" }).length === 0, "plain text yields no candidates");
  ok(extractLogDomains({ message: "a.b" }).length === 0 || !has({ message: "a.b" }, "a.b"), "a bare 2-char TLD-less token is not a spurious hit for short input");

  console.log("\n── bounds ──");
  const many = Array.from({ length: 50 }, (_, i) => `h${i}.example.com`).join(" ");
  ok(extractLogDomains({ message: many }).length <= 12, "candidate count is capped (<=12) to bound hot-path cost");

  console.log("\n── ReDoS safety ──");
  const evil = "a".repeat(6000) + ".com " + "x.".repeat(5000) + "y.com";
  const t0 = process.hrtime.bigint();
  extractLogDomains({ message: evil });
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  ok(ms < 100, `adversarial input parses in <100ms (linear) — took ${ms.toFixed(1)}ms`);

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  IOC domain-match: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { fails.forEach(f => console.log("  ❌ " + f)); process.exit(1); }
  console.log("\n✅ All IOC domain-extraction tests passed!");
}

main().catch(e => { console.error("crash:", e); process.exit(2); });
