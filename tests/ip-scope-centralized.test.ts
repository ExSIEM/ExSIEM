/**
 * "May this address be sent to a third party?" has one answer.
 *
 * The audit found ONE instance: GET /api/enrich/ip/:ip fetched ip-api.com and
 * then computed `isPrivate` from the response, so an RFC1918 address had
 * already left the building by the time anything classified it — and the check
 * was `10.|192.168.|172.16-31.|127.0.0.1` only, so loopback beyond .1,
 * link-local (including the 169.254.169.254 cloud-metadata address), CGNAT,
 * every reserved range and all of IPv6 read as public.
 *
 * The class was eight copies of the predicate that did not agree. Three were
 * hardened and near-identical, each carrying a comment reading "must match the
 * hardened siblings" — three files kept in step by hand and a note asking the
 * next person to keep doing it. The rest had drifted:
 *
 *   routes.ts log-geolocation   `startsWith("172.1")`, which also swallows
 *                               172.1.x.x and 172.10–172.15.x.x — public space
 *                               classified internal, so those rows were
 *                               silently never geolocated
 *   aiContentDlp                IPv4-only, no loopback, no link-local: a pasted
 *                               169.254.169.254 did not count toward the
 *                               internal-network-plan DLP finding
 *   attackChainPredictor        no CGNAT, no 0.0.0.0/broadcast
 *   security.ts                 no CGNAT, no reserved ranges
 *   uebaEngine                  found by this gate, not by the audit or by
 *                               grepping for the obvious names — it is spelled
 *                               isPrivateOrLocalIp, and impossible-travel
 *                               depends on it, so 0.0.0.0 and the TEST-NET
 *                               ranges counted as places to travel from
 *
 * server/ipScope.ts is now the single definition, and it is conservative by
 * construction: `isPublicRoutableIp` is TRUE only for an address positively
 * established as globally routable unicast, because a wrong `true` discloses an
 * internal address and a wrong `false` costs an enrichment.
 *
 * Usage: npx tsx tests/ip-scope-centralized.test.ts
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

process.env.SESSION_SECRET ||= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ||= "y".repeat(64);
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://u:u@127.0.0.1:1/unused";

const { isPublicRoutableIp, isPrivateOrReservedIp, nonPublicReason } =
  await import("../server/ipScope");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

console.log("\n1. Nothing non-public is ever called public");
{
  const NON_PUBLIC: Array<[string, string]> = [
    ["10.0.0.5", "RFC1918 /8"],
    ["172.16.0.1", "RFC1918 /12 lower bound"],
    ["172.31.255.254", "RFC1918 /12 upper bound"],
    ["192.168.1.1", "RFC1918 /16"],
    ["127.0.0.1", "loopback"],
    ["127.1.2.3", "loopback beyond .1 — the old check only knew 127.0.0.1"],
    ["169.254.169.254", "cloud metadata"],
    ["100.64.0.1", "CGNAT lower bound"],
    ["100.127.255.255", "CGNAT upper bound"],
    ["0.0.0.0", "unspecified"],
    ["255.255.255.255", "broadcast"],
    ["224.0.0.1", "multicast"],
    ["240.0.0.1", "reserved /4"],
    ["192.0.2.5", "TEST-NET-1"],
    ["198.51.100.7", "TEST-NET-2"],
    ["203.0.113.9", "TEST-NET-3"],
    ["198.18.0.1", "benchmarking"],
    ["::1", "IPv6 loopback"],
    ["FE80::1", "IPv6 link-local, uppercase"],
    ["fe80::1%eth0", "IPv6 link-local with a zone id"],
    ["[fe80::1]", "IPv6 in brackets"],
    ["fc00::1", "IPv6 ULA fc00::/7"],
    ["fd12:3456::1", "IPv6 ULA fd"],
    ["ff02::1", "IPv6 multicast"],
    ["2001:db8::1", "IPv6 documentation"],
    ["::ffff:10.0.0.5", "IPv4-mapped RFC1918 — must not pass as 'an IPv6 address'"],
    ["::ffff:192.168.0.1", "IPv4-mapped RFC1918"],
    ["", "empty"],
    ["not-an-ip", "garbage"],
    ["999.1.1.1", "out-of-range octet"],
  ];
  for (const [ip, why] of NON_PUBLIC) {
    ok(!isPublicRoutableIp(ip) && isPrivateOrReservedIp(ip),
      `${ip || "(empty)"} is withheld — ${why} [${nonPublicReason(ip)}]`);
  }
}

console.log("\n2. …and public addresses are still enriched");
{
  const PUBLIC: Array<[string, string]> = [
    ["8.8.8.8", "ordinary public"],
    ["1.1.1.1", "ordinary public"],
    ["172.15.0.1", "just BELOW the RFC1918 /12 — `startsWith('172.1')` wrongly withheld this"],
    ["172.32.0.1", "just ABOVE the RFC1918 /12"],
    ["100.63.255.255", "just below CGNAT"],
    ["100.128.0.1", "just above CGNAT"],
    ["223.255.255.255", "last unicast before multicast"],
    ["2606:4700:4700::1111", "public IPv6"],
    ["::ffff:8.8.8.8", "IPv4-mapped public"],
  ];
  for (const [ip, why] of PUBLIC) {
    ok(isPublicRoutableIp(ip), `${ip} is enrichable — ${why}`);
  }
}

console.log("\n3. The guard runs BEFORE the external call, not after it");
{
  const strip = (s: string) => s.split("\n").filter((l) => !/^\s*(\/\/|\/\*|\*)/.test(l)).join("\n");
  const routes = strip(readRouteSource());
  const at = routes.indexOf('app.get("/api/enrich/ip/:ip"');
  ok(at > 0, "located the legacy enrichment route");
  const handler = routes.slice(at, routes.indexOf('app.get("/api/reputation/ip/:ip"', at));
  const guardIdx = handler.search(/nonPublicReason\(ip\)|isPublicRoutableIp\(ip\)/);
  // The fallback used to be a literal `fetch("http://ip-api.com/...")` right
  // here, and this gate anchored on that string. EX84-004 moved transport policy
  // into server/geoProviderPolicy.ts because three routes each kept their own
  // copy and only one honoured the off switch — so the provider name is no
  // longer in this handler, by design. The ORDERING property this section exists
  // for is unchanged and is what is re-anchored below: the address must be
  // classified before anything leaves the host.
  const fetchIdx = handler.indexOf("publicGeoUrl(");
  ok(guardIdx >= 0, "…it classifies the address");
  ok(fetchIdx >= 0, "…it still has the external fallback, now built through the shared GeoIP policy");
  ok(guardIdx >= 0 && fetchIdx > guardIdx,
    "…and the classification precedes the fetch (it followed it, which is the whole defect)");
  // Strengthened rather than merely re-pointed: a route that hard-codes the
  // provider again has stepped back outside the policy, which is the EX84-004
  // defect returning even if the ordering above still reads correctly.
  ok(!/ip-api\.com/.test(handler),
    "…and the route no longer names the provider itself — one module decides transport for every path");
  ok(/!geo && !isPrivate/.test(handler),
    "…and gates the fetch on it, rather than only reporting it in the response");
}

console.log("\n4. No file keeps its own copy of the predicate");
{
  function walk(dir: string, out: string[] = []): string[] {
    for (const e of readdirSync(dir)) {
      const p = join(dir, e);
      if (statSync(p).isDirectory()) walk(p, out);
      else if (e.endsWith(".ts")) out.push(p);
    }
    return out;
  }
  // A local FUNCTION may still exist as a named alias — what may not exist is a
  // second implementation, i.e. a body that matches ranges itself.
  const RANGE_LITERAL = /10\\\.|192\\?\.168|172\\\.\(1\[6-9\]|100\\\.\(6\[4-9\]|169\\?\.254|fe\[89ab\]|startsWith\("10\.|startsWith\('10\./;
  const offenders: string[] = [];
  for (const file of walk(join(ROOT, "server"))) {
    if (file.endsWith("ipScope.ts")) continue;
    const src = readFileSync(file, "utf8");
    // Only consider the bodies of functions that CLAIM to be this predicate.
    for (const m of src.matchAll(/(?:function|const)\s+(is(?:Private|Internal|LoopbackOrPrivate|PublicRoutable)\w*)\s*[=(][\s\S]{0,600}?\n(?:\}|\);)/g)) {
      const body = m[0].split("\n").filter((l) => !/^\s*(\/\/|\/\*|\*)/.test(l)).join("\n");
      if (RANGE_LITERAL.test(body)) offenders.push(`${file.slice(ROOT.length + 1)}: ${m[1]}`);
    }
  }
  ok(offenders.length === 0,
    `every private/internal-IP check delegates to server/ipScope.ts${offenders.length ? ` — reimplemented in ${offenders.join(", ")}` : ""}`);

  // And the callers that matter actually import it.
  for (const f of ["server/iocEnrichmentService.ts", "server/ipReputationEngine.ts",
                   "server/alertEnrichmentPipeline.ts", "server/attackChainPredictor.ts",
                   "server/aiContentDlp.ts", "server/security.ts", "server/routes.ts",
                   "server/uebaEngine.ts"]) {
    ok(/from ["']\.\/ipScope["']/.test(readFileSync(join(ROOT, f), "utf8")),
      `${f.slice(7)} imports the shared predicate`);
  }
}

console.log(`\n${failed === 0 ? "PASS" : "FAIL"}: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
process.exit(0);
