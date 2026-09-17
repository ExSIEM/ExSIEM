/**
 * OCSF 1.1 import/export mapping (Tier 4 interop).
 *
 * Pins the ExSIEM ⇆ OCSF mapping: class/category selection, severity mapping,
 * observables, endpoint/actor projection, the unmapped round-trip (so exotic
 * fields survive), and fromOcsf import parsing incl. malformed-input safety.
 */
import { toOcsf, fromOcsf, isOcsfEvent, OCSF_VERSION } from "../server/ocsf.ts";
import { fileURLToPath } from "url";
import { dirname } from "path";
// The route corpus (routes.ts + server/routes/*.ts), not routes.ts alone: the
// handlers this file pins can move to a split module without warning.
import { readRouteSource } from "./_route-source";
const __dirname = dirname(fileURLToPath(import.meta.url));

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const baseLog = {
  id: "11111111-1111-1111-1111-111111111111",
  timestamp: new Date("2024-01-02T03:04:05.000Z"),
  source: "fw01",
  level: "error",
  message: "Failed password for root from 203.0.113.9",
  category: "authentication",
  sourceIp: "203.0.113.9",
  destinationIp: "10.0.0.5",
  port: 22,
  protocol: "ssh",
  action: "deny",
  user: "root",
  threatScore: 87,
  iocs: ["203.0.113.9", "evil.example"],
};

console.log("\n=== toOcsf: class + category selection ===");
{
  const ev = toOcsf(baseLog);
  ok(ev.class_uid === 3002 && ev.class_name === "Authentication", "authentication → class 3002 Authentication");
  ok(ev.category_uid === 3, "→ category_uid 3 (IAM)");
  // activity_id 1 = Logon, not 0 = Unknown. The fixture is a FAILED SSH password
  // auth, which is still a logon *attempt* — the outcome is carried by
  // status_id/severity, not by pretending the activity is unrecognised. This
  // assertion previously expected 300200 and failed against more-correct runtime
  // behaviour, which is worse than no assertion: a permanently-red suite teaches
  // maintainers to ignore it.
  ok(ev.activity_id === 1, "failed password → activity_id 1 (Logon), outcome lives in status/severity");
  ok(ev.type_uid === 3002 * 100 + 1, "type_uid = class_uid*100 + activity_id (300201)");
  ok(ev.metadata.version === OCSF_VERSION, "carries the OCSF version");
  ok(ev.metadata.product.name === "ExSIEM" && ev.metadata.uid === baseLog.id, "product + source log id in metadata");

  ok(toOcsf({ category: "network" }).class_uid === 4001, "network → 4001 Network Activity");
  ok(toOcsf({ category: "dns" }).class_uid === 4003, "dns → 4003 DNS Activity");
  ok(toOcsf({ category: "process" }).class_uid === 1007, "process → 1007 Process Activity");
  ok(toOcsf({ category: "malware" }).class_uid === 2004, "malware → 2004 Detection Finding");
  ok(toOcsf({ category: "totally-unknown" }).class_uid === 2004, "unknown category → Detection Finding (honest catch-all)");
}

console.log("\n=== toOcsf: severity mapping ===");
{
  ok(toOcsf({ level: "error" }).severity_id === 4, "error → severity_id 4 (High)");
  ok(toOcsf({ level: "warn" }).severity_id === 3, "warn → 3 (Medium)");
  ok(toOcsf({ level: "info" }).severity_id === 1, "info → 1 (Informational)");
  ok(toOcsf({ level: "debug" }).severity_id === 1, "debug → 1 (Informational)");
  ok(toOcsf({ level: "weird" as any }).severity_id === 0, "unknown level → 0 (Unknown)");
}

console.log("\n=== toOcsf: observables + endpoints + actor ===");
{
  const ev = toOcsf(baseLog);
  // Endpoint direction matters for an INBOUND connection: 22 is the SERVICE port
  // on the machine being connected TO, so it belongs on dst_endpoint. The source
  // side contributes the attacker's address; its port would be an ephemeral one we
  // don't carry. Asserting port 22 on src_endpoint encoded the wrong direction.
  ok(ev.src_endpoint.ip === "203.0.113.9", "src_endpoint carries the originating IP");
  ok(ev.dst_endpoint.ip === "10.0.0.5" && ev.dst_endpoint.port === 22,
    "dst_endpoint carries the target IP and the SERVICE port (22) for an inbound auth");
  ok(ev.src_endpoint.port === undefined,
    "no ephemeral source port is invented on src_endpoint");
  ok(ev.dst_endpoint.ip === "10.0.0.5", "dst_endpoint projected");
  ok(ev.actor.user.name === "root", "actor.user.name projected");
  const names = ev.observables.map((o: any) => o.name);
  ok(names.includes("src_endpoint.ip") && names.includes("dst_endpoint.ip") && names.includes("actor.user.name"),
    "observables include src/dst ip + user");
  ok(ev.observables.filter((o: any) => o.name === "ioc").length === 2, "each IOC becomes an observable");
  ok(ev.time === Date.parse("2024-01-02T03:04:05.000Z"), "time is epoch ms");
}

console.log("\n=== unmapped keeps exotic fields for a loss-free round trip ===");
{
  const ev = toOcsf(baseLog);
  ok(ev.unmapped.exsiem_category === "authentication", "exsiem category preserved in unmapped");
  ok(ev.unmapped.threat_score === 87, "threat_score preserved");
  ok(ev.unmapped.protocol === "ssh" && ev.unmapped.action === "deny", "protocol + action preserved");
}

console.log("\n=== round trip: toOcsf → fromOcsf is loss-free on core fields ===");
{
  const back = fromOcsf(toOcsf(baseLog));
  ok(back.category === "authentication", "category round-trips");
  ok(back.level === "error", "level round-trips via severity");
  ok(back.message === baseLog.message, "message round-trips");
  ok(back.sourceIp === "203.0.113.9" && back.destinationIp === "10.0.0.5", "IPs round-trip");
  ok(back.port === 22, "port round-trips");
  ok(back.user === "root", "user round-trips");
  ok(back.protocol === "ssh" && back.action === "deny", "protocol + action round-trip via unmapped");
  ok(back.threatScore === 87, "threat_score round-trips");
  ok(JSON.stringify(back.iocs) === JSON.stringify(["203.0.113.9", "evil.example"]), "iocs round-trip");
  ok(back.timestamp.getTime() === baseLog.timestamp.getTime(), "timestamp round-trips");
}

console.log("\n=== fromOcsf: import a foreign OCSF event (no unmapped) ===");
{
  const foreign = {
    class_uid: 4003, category_uid: 4, severity_id: 3, time: 1_700_000_000_000,
    message: "DNS query to c2.example", metadata: { version: "1.1.0", log_name: "aws-route53", product: { name: "Route53" } },
    src_endpoint: { ip: "192.0.2.10", port: 53 }, actor: { user: { name: "svc" } },
    observables: [{ name: "ioc", type: "Other", value: "c2.example" }],
  };
  const n = fromOcsf(foreign);
  ok(n.category === "dns", "class_uid 4003 → dns category");
  ok(n.level === "warn", "severity_id 3 → warn");
  ok(n.source === "aws-route53", "source from metadata.log_name");
  ok(n.sourceIp === "192.0.2.10" && n.port === 53, "endpoint parsed");
  ok(n.user === "svc", "actor user parsed");
  ok(JSON.stringify(n.iocs) === JSON.stringify(["c2.example"]), "iocs recovered from observables when no unmapped");
  ok(n.rawPayload.ocsf === foreign, "original OCSF event retained in rawPayload");
}

console.log("\n=== defensive: malformed input never throws ===");
{
  ok(fromOcsf(null).category === "general" && fromOcsf(null).message === "", "fromOcsf(null) → sparse record");
  ok(fromOcsf(42 as any).level === "info", "fromOcsf(non-object) → usable default");
  ok(fromOcsf({}).timestamp instanceof Date, "fromOcsf({}) → now timestamp");
  ok(isOcsfEvent(toOcsf(baseLog)) === true, "isOcsfEvent true for a produced event");
  ok(isOcsfEvent({ foo: 1 }) === false, "isOcsfEvent false for a non-OCSF object");
}

console.log("\n=== routes.ts: OCSF import/export wired ===");
{
  const routes = readRouteSource();
  ok(/app\.get\("\/api\/logs\/ocsf\/export"/.test(routes), "GET /api/logs/ocsf/export registered");
  ok(/app\.post\("\/api\/logs\/ocsf\/import"/.test(routes), "POST /api/logs/ocsf/import registered");
  ok(/logs\.map\(\(l: any\) => toOcsf\(l\)\)/.test(routes), "export maps stored logs via toOcsf");
  ok(/rawEvents\.filter\(isOcsfEvent\)/.test(routes), "import filters to valid OCSF events");
  ok(/processIngestedLogs\(logs as any, tenantId, randomUUID\(\), "ocsf"\)/.test(routes), "import funnels through the standard pipeline");
  ok(/isAuthenticated, enforceTenantIsolation/.test(routes.slice(routes.indexOf("/api/logs/ocsf/export"))), "OCSF routes are auth + tenant-isolated");
}

console.log(`\n=== ocsf: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ OCSF 1.1 export + import map cleanly and round-trip loss-free.");
process.exit(0);
