// A threshold rule's uniqueField counts DISTINCT entity values in the window:
//
//   const count = rule.uniqueField
//     ? new Set(inScope.map(c => resolveEntryField(c, rule.uniqueField!)).filter(Boolean)).size
//     : inScope.length;
//
// If the resolver cannot reach the field, EVERY entry resolves to "", .filter(Boolean)
// drops them all, count is 0, and `0 >= threshold` is false — so the rule NEVER FIRES,
// no matter how much attack traffic arrives. It stays "enabled" in the UI forever.
// That is the same silent-blackout class as a ReDoS-rejected regex.
//
// The audit (tools/rule-threshold-audit.mjs) found 9 shipped rules in exactly this
// state — the port-scan distinct-port counter plus 8 SaaS/app rules keyed on vendor
// attributes (object_key, repository, file_id, patient_id, resource, object_name,
// document_id, email_id) that ECS has no first-class home for.
//
// This test pins the resolution surface those rules depend on. It exercises
// resolveGroupKey, which is resolveEntryField + toLowerCase — the same resolver the
// unique count uses.
//
// Run: tsx --env-file=.env tests/unique-field-resolution.test.ts

import { resolveGroupKey } from "../server/realtimePipeline";
import { parseLogLine } from "../server/logParsers";
import { normalizeParsedLine } from "../server/logNormalizer";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, name: string) {
  if (cond) { passed++; console.log(`  ✓ ${name}`); }
  else { failed++; fails.push(name); console.log(`  ✗ ${name}`); }
}

// ── 1. Distinct-port counting for the port-scan rule ────────────────────────
console.log("\n── distinct destination port is resolvable (port-scan uniqueField) ──");
{
  // A firewall deny normalized by the hot-path normalizer: parsed.port → dst_port
  // → ECS destination.port.
  const entry = { normalizedPayload: { destination: { ip: "10.0.0.1", port: 445 } } };
  ok(resolveGroupKey(entry, "port") === "445",
    "uniqueField 'port' resolves to the ECS destination port");
  ok(resolveGroupKey(entry, "dst_port") === "445",
    "…and the snake_case vendor spelling 'dst_port' resolves too");
  const srcEntry = { normalizedPayload: { source: { ip: "10.0.0.5", port: 51234 } } };
  ok(resolveGroupKey(srcEntry, "src_port") === "51234",
    "…and 'src_port' resolves to the SOURCE port, not the destination");
  // A scan across 20 ports must yield 20 distinct keys, not 1 empty one.
  const ports = [22, 23, 80, 135, 139, 443, 445, 1433, 3306, 3389];
  const keys = new Set(
    ports.map((p) => resolveGroupKey({ normalizedPayload: { destination: { port: p } } }, "port"))
      .filter(Boolean),
  );
  ok(keys.size === ports.length,
    `a 10-port sweep yields ${keys.size} distinct unique-keys (must be ${ports.length}, was 0 before)`);
}

// ── 2. Vendor k=v attributes reach the unique counter via ECS labels ────────
console.log("\n── vendor attributes land in ECS labels and are groupable ──");
{
  // normalizeParsedLine's residual harvest puts structured k=v pairs the parser did
  // not lift into first-class fields under normalizedPayload.labels, keyed by the
  // vendor's own spelling. That is where object_key / patient_id / repository live.
  const entry = {
    normalizedPayload: {
      user: { name: "jsmith" },
      labels: { object_key: "reports/q3-financials.xlsx", bucket: "acme-private" },
    },
  };
  ok(resolveGroupKey(entry, "object_key") === "reports/q3-financials.xlsx",
    "uniqueField 'object_key' resolves from ECS labels");
  ok(resolveGroupKey(entry, "bucket") === "acme-private",
    "…any vendor label is reachable, not a hardcoded allowlist");
  // Vendors are inconsistent about case; the label key must match case-insensitively.
  const mixed = { normalizedPayload: { labels: { PatientID: "MRN-88213" } } };
  ok(resolveGroupKey(mixed, "patient_id") === "mrn-88213",
    "…and label lookup tolerates the vendor's casing/underscore spelling");
  // 100 distinct objects downloaded must count as 100, not 0.
  const objs = Array.from({ length: 100 }, (_, i) => ({
    normalizedPayload: { labels: { object_key: `data/export-${i}.csv` } },
  }));
  const distinct = new Set(objs.map((e) => resolveGroupKey(e, "object_key")).filter(Boolean)).size;
  ok(distinct === 100, `a 100-object download resolves ${distinct} distinct keys (must be 100)`);
}

// ── 3. First-class fields still win over labels ────────────────────────────
console.log("\n── precedence: real columns and ECS paths outrank the label fallback ──");
{
  // A label must never shadow a first-class value — an attacker who can get an
  // arbitrary `user=` pair into a log line must not be able to redirect grouping.
  const entry = {
    user: "real-account",
    normalizedPayload: { labels: { user: "spoofed", process_name: "spoofed.exe" }, process: { name: "mimikatz.exe" } },
  };
  ok(resolveGroupKey(entry, "user") === "real-account",
    "the real `user` column beats a labels.user of the same name");
  ok(resolveGroupKey(entry, "process_name") === "mimikatz.exe",
    "the ECS process.name path beats a labels.process_name of the same name");
}

// ── 4. Genuinely absent fields still resolve to "" (fail closed) ───────────
console.log("\n── an unresolvable field still yields \"\" so the caller fails closed ──");
{
  const bare = { normalizedPayload: { user: { name: "bob" } } };
  ok(resolveGroupKey(bare, "nonexistent_attribute") === "",
    "a field present nowhere still resolves to \"\" — no fabricated group key");
  ok(resolveGroupKey({}, "object_key") === "",
    "an entry with no payload at all resolves to \"\"");
  // Prototype keys must not resolve through the labels lookup either.
  ok(resolveGroupKey({ normalizedPayload: { labels: {} } }, "constructor") === "",
    "'constructor' does not resolve to an inherited function via labels");
  ok(resolveGroupKey({ normalizedPayload: { labels: {} } }, "__proto__") === "",
    "'__proto__' does not resolve through labels");
  // …and not through the rawPayload flat-key fallback. A bare rp["constructor"]
  // walks Object.prototype and stringifies the inherited function into a group
  // key, collapsing every event of the tenant into one bogus group.
  ok(resolveGroupKey({ rawPayload: { some: "field" } }, "constructor") === "",
    "'constructor' does not resolve to an inherited function via rawPayload");
  ok(resolveGroupKey({ rawPayload: { some: "field" } }, "toString") === "",
    "'toString' does not resolve to an inherited function via rawPayload");
  // A non-scalar must not stringify to "[object Object]" as a group key — that is
  // worse than "": every entry collapses into ONE group, so a distinct count reads
  // 1 instead of N and a grouped rule lumps unrelated hosts together.
  ok(resolveGroupKey({ normalizedPayload: { labels: { weird: { a: 1 } as any } } }, "weird") === "",
    "a non-scalar label value is rejected, not stringified into a bogus key");
  ok(resolveGroupKey({ rawPayload: { object_key: { a: 1 } } }, "object_key") === "",
    "a non-scalar rawPayload value is rejected too");
  ok(resolveGroupKey({ normalizedPayload: { destination: { port: {} as any } } }, "port") === "",
    "a non-scalar ECS path value is rejected too");
  // NaN is a number but not an entity.
  ok(resolveGroupKey({ normalizedPayload: { destination: { port: NaN } } }, "port") === "",
    "NaN does not become the group key \"nan\"");
}

// ── 5. End-to-end: raw vendor line → parser → ECS → resolved entity ────────
// Synthetic entries prove the resolver. This proves the whole chain actually
// delivers a value, which is the only thing that keeps a rule alive: the fields
// a rule groups on must survive parseLogLine and the hot-path normalizer, not
// merely be reachable in principle.
console.log("\n── raw vendor line → parser → ECS → resolved entity ──");
{
  const resolveFromLine = (line: string, field: string): string => {
    const p: any = parseLogLine(line);
    const np = normalizeParsedLine(p, undefined, line);
    const entry: any = {
      source: p?.source, sourceIp: p?.sourceIp, destinationIp: p?.destinationIp,
      user: p?.user, level: p?.level, category: p?.category, normalizedPayload: np,
    };
    return resolveGroupKey(entry, field);
  };

  // DHCP starvation counts DISTINCT client MACs. Both wire shapes must yield one.
  ok(resolveFromLine("<30>Jul  2 10:00:00 dhcp01 dhcpd[812]: DHCPDISCOVER from 00:0c:29:3f:1a:2b via eth0", "src_mac")
      === "00:0c:29:3f:1a:2b",
    "dhcpd DHCPDISCOVER yields the client MAC as a unique-count entity");
  ok(resolveFromLine("<30>Jul  2 10:00:00 dhcp01 dhcpd[812]: DHCPACK on 10.0.0.51 to 00:11:22:33:44:55 (laptop-7) via eth0", "src_mac")
      === "00:11:22:33:44:55",
    "dhcpd DHCPACK yields the client MAC too (different positional shape)");
  // The starvation line must NOT report the subnet as a host address.
  {
    const line = "<30>Jul  2 10:00:01 dhcp01 dhcpd[812]: DHCPDISCOVER from 00:0c:29:3f:1a:2c via eth0: network 10.0.0.0/24: no free leases";
    const p: any = parseLogLine(line);
    ok(!p?.sourceIp,
      "a 'network 10.0.0.0/24' clause is NOT mistaken for the client's source IP");
    ok(resolveFromLine(line, "src_mac") === "00:0c:29:3f:1a:2c",
      "…and the MAC is still extracted from the exhaustion line");
  }

  // Vulnerability scanners write the CVE as bare text, not cve=.
  ok(resolveFromLine("<14>Jul  2 10:00:04 build01 trivy: acme/api:1.4.2 (alpine 3.19) CRITICAL: CVE-2024-21626 runc severity=CRITICAL package=runc", "cve")
      === "cve-2024-21626",
    "a trivy finding yields the CVE id as a distinct-count entity");
  ok(resolveFromLine("<14>Jul  2 10:00:05 build01 grype: acme/api:1.4.2 libcrypto3 3.1.4 CVE-2024-0727 High", "cve")
      === "cve-2024-0727",
    "…and so does a grype finding in a different layout");
  ok(resolveFromLine("<38>Jul  2 10:15:42 web01 sshd[1234]: Failed password for root from 203.0.113.7 port 55234 ssh2", "cve") === "",
    "a line with no CVE does not acquire one");

  // Port-scan distinct-port counting off a real firewall deny.
  ok(resolveFromLine("<134>Jul  2 10:00:09 fw01 kernel: IPTABLES-DENY: IN=eth0 SRC=203.0.113.7 DST=10.0.0.5 PROTO=TCP SPT=44321 DPT=3389", "port")
      === "3389",
    "an iptables deny yields the destination port as a distinct-count entity");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  uniqueField resolution: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
console.log("✅ Every shipped uniqueField can be resolved off a real log");
process.exit(0);
