/**
 * Threat-intel audit fixes:
 *  HIGH   — community demo/simulated intelligence surfaced unlabeled via
 *           /enrichment + /trending (is_simulated only propagated by /feed).
 *  MEDIUM — MISP feed poisoning: no private-IP/common-domain/length filter on
 *           ingested IOC values (→ alert-queue flooding).
 *  MEDIUM — IP reputation: an active known-bad IOC (threatLevel 'low') classified
 *           'clean'; IOC IP lookup lacked a type='IP' guard.
 *  MEDIUM — threat-actor attribution: several near-identical RaaS actors all
 *           labeled "high" confidence (misdirection).
 *
 * Feed-poisoning (isUnsafeIocValue, mispAttributeToIoc) and attribution
 * (attributeThreatActors) are exported/pure → tested behaviorally. The DB-bound
 * IP-reputation + community-honesty fixes are pinned with source invariants.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const misp: any = await import("../server/mispService.ts");
const { isUnsafeIocValue, MispService } = misp;
const attribution: any = await import("../server/threatActorAttribution.ts");
const { attributeThreatActors } = attribution;

console.log("\n=== feed poisoning: unsafe IOC values are rejected at import ===");
{
  // Private / reserved / metadata IPs.
  for (const ip of ["127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.5.5", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fd12::1"]) {
    ok(isUnsafeIocValue("IP", ip) === true, `private/reserved IP rejected: ${ip}`);
  }
  // Ubiquitous benign domains (and subdomains) rejected.
  for (const d of ["google.com", "www.google.com", "microsoft.com", "login.microsoftonline.com".replace("microsoftonline", "microsoft"), "amazonaws.com", "s3.amazonaws.com"]) {
    ok(isUnsafeIocValue("Domain", d) === true, `common benign domain rejected: ${d}`);
  }
  ok(isUnsafeIocValue("URL", "https://www.google.com/path") === true, "a URL under a benign apex is rejected");
  // Over-long value.
  ok(isUnsafeIocValue("Domain", "a".repeat(3000)) === true, "an over-long value is rejected");
  ok(isUnsafeIocValue("IP", "") === true, "empty value is rejected");
  // Legitimate IOCs pass.
  ok(isUnsafeIocValue("IP", "203.0.113.9") === false, "a routable public IP is accepted");
  ok(isUnsafeIocValue("Domain", "evil-c2.example") === false, "a non-benign domain is accepted");
  ok(isUnsafeIocValue("URL", "http://malware.example/payload") === false, "a non-benign URL is accepted");
  ok(isUnsafeIocValue("Hash", "d41d8cd98f00b204e9800998ecf8427e") === false, "a hash is accepted (not IP/domain-filtered)");
}

console.log("\n=== mispAttributeToIoc drops poison, keeps real ===");
{
  const mk = (type: string, value: string) => ({ type, value, to_ids: true, uuid: "u", event_id: "1", Event: { info: "e", threat_level_id: "1" } });
  ok(MispService.mispAttributeToIoc(mk("ip-dst", "127.0.0.1"), "t1", "u1") === null, "MISP ip-dst 127.0.0.1 is skipped (null)");
  ok(MispService.mispAttributeToIoc(mk("domain", "google.com"), "t1", "u1") === null, "MISP domain google.com is skipped (null)");
  const real = MispService.mispAttributeToIoc(mk("ip-dst", "203.0.113.9"), "t1", "u1");
  ok(real && real.type === "IP" && real.value === "203.0.113.9", "a real malicious IP is imported");
}

console.log("\n=== attribution: near-tied RaaS actors are not all 'high' (ambiguity guard) ===");
{
  // A generic ransomware TTP set that many RaaS actors share.
  const generic = ["T1486", "T1490", "T1489", "T1078", "T1566.001", "T1059.001", "T1021.002", "T1105", "T1027", "T1047", "T1112"];
  const res = attributeThreatActors(generic, 8);
  ok(res.length >= 2, `multiple actors match a generic ransomware TTP set (${res.length})`);
  const highs = res.filter((r: any) => r.confidence === "high");
  ok(highs.length <= 1, `at most one 'high' survives the ambiguity guard (was: many; got ${highs.length})`);
  const ambiguous = res.filter((r: any) => r.ambiguous === true);
  ok(ambiguous.length >= 2, `the near-tied top actors are marked ambiguous (${ambiguous.length})`);
  ok(ambiguous.every((r: any) => r.confidence !== "high"), "no ambiguous match retains 'high' confidence");
  // Results are still returned + ranked (not dropped).
  ok(res.every((r: any, i: number) => i === 0 || res[i - 1].score >= r.score), "results stay ranked by score");
}

console.log("\n=== source invariants: IP reputation + community honesty ===");
{
  const rep = read("server/ipReputationEngine.ts");
  ok(/eq\(iocEntries\.type, "IP" as any\)/.test(rep), "IP reputation lookup is guarded to type='IP'");
  ok(/iocMatches\.length > 0 \? 'suspicious' :/.test(rep), "an active IOC hit floors the verdict at 'suspicious' (never 'clean')");

  const ctn = read("server/communityThreatNetwork.ts");
  ok(/BOOL_OR\(is_simulated\) AS simulated/.test(ctn), "enrichWithCommunityData selects the simulated flag");
  ok(/simulated: row\.simulated === true/.test(ctn), "enrichWithCommunityData returns the simulated flag");
  ok(/simulated: boolean;/.test(ctn), "the enrichment return type includes simulated");

  const routes = read("server/communityRoutes.ts");
  const trendingBlock = routes.slice(routes.indexOf("community/trending"));
  ok(/isSimulated: r\.is_simulated === true/.test(trendingBlock), "/trending topIocs surface isSimulated");
  ok(/isSimulated: totd\.is_simulated === true/.test(trendingBlock), "/trending threatOfTheDay surfaces isSimulated");
}

console.log(`\n=== threat-intel-audit: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ poison IOCs rejected; simulated community intel labeled; active IOC never 'clean'; tied attributions not over-confident.");
process.exit(0);
