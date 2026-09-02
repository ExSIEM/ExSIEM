/**
 * Source-aware field discovery: the pure machinery must be correct, capped,
 * and produce only ExQL-queryable registrations.
 *
 * Discovery (server/fieldDiscovery.ts) samples recent normalized payloads and
 * registers non-catalog paths as tenant-local `discovered` Data Fields. The
 * DB round trip can't run here, but everything that decides WHAT gets
 * registered is pure and is pinned below:
 *
 *  - extractFieldPaths: walks payloads to scalar leaf paths — depth-capped,
 *    array-shape-sampling, skipping keys that would not survive as an ExQL
 *    np.<path> segment (a path we register but cannot query is worse than
 *    none), truncating oversized sample values.
 *  - inferDataType: boolean/integer/float/ip/datetime detection from samples.
 *  - categorizeFieldPath: vendor families land in real categories, not "custom".
 *  - buildExclusionSet: catalog fields, existing tenant fields, and
 *    first-class column spellings are never re-registered as duplicates.
 *  - the route is actually wired, gated to content-dev, and the per-tenant cap
 *    exists so a noisy source cannot grow the catalog without bound.
 *  - labels.<key> — where the normalizer's residual harvest puts custom parser
 *    output — validates in ExQL, so discovered label fields are queryable.
 *
 * Usage: npx tsx tests/field-discovery.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { randomBytes } from "crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

async function main(): Promise<void> {
  const fd = await import("../server/fieldDiscovery") as any;
  const exql = await import("../server/exqlEngine") as any;

  console.log("\n=== extractFieldPaths walks payloads correctly ===");
  {
    const np = {
      event: { module: "fortinet", severity: 3 },
      labels: { rule_id: "R-100", custom_tag: "prod" },
      dns: { answers: [{ ttl: 60, data: "1.2.3.4" }] },
      empty: null,
      "bad key!": { hidden: "x" },
      deep: { a: { b: { c: { d: { e: { f: "too deep" } } } } } },
    };
    const paths = fd.extractFieldPaths(np);
    ok(paths.has("event.module") && paths.get("event.module")[0] === "fortinet", "nested scalar becomes a dotted path with its value");
    ok(paths.has("labels.rule_id"), "residual-harvest labels keys are discovered as labels.<key>");
    ok(paths.has("dns.answers.ttl"), "arrays of objects contribute their element shape");
    ok(!paths.has("empty"), "null leaves are not registered");
    ok(![...paths.keys()].some((k: string) => k.includes("bad key!")), "keys that cannot survive as an ExQL segment are skipped with their subtree");
    ok(![...paths.keys()].some((k: string) => k.endsWith(".f")), "depth is capped so pathological nesting cannot explode the walk");
    const long = fd.extractFieldPaths({ blob: "x".repeat(500) });
    ok((long.get("blob")[0] as string).length < 200, "oversized sample values are truncated");
  }

  console.log("\n=== inferDataType classifies samples ===");
  {
    ok(fd.inferDataType([true, false]) === "boolean", "booleans → boolean");
    ok(fd.inferDataType([1, 2, 3]) === "integer", "whole numbers → integer");
    ok(fd.inferDataType([1.5, 2]) === "float", "mixed decimals → float");
    ok(fd.inferDataType(["10.0.0.1", "192.168.1.5"]) === "ip", "dotted quads → ip");
    ok(fd.inferDataType(["2026-09-02T10:00:00Z"]) === "datetime", "ISO timestamps → datetime");
    ok(fd.inferDataType(["443", "80"]) === "integer", "numeric strings → integer");
    ok(fd.inferDataType(["mixed", "10.0.0.1"]) === "string", "mixed content falls back to string");
    ok(fd.inferDataType([]) === "string", "no samples falls back to string");
  }

  console.log("\n=== categorizeFieldPath maps families to real categories ===");
  {
    ok(fd.categorizeFieldPath("dns.question.name") === "dns", "dns.* → dns");
    ok(fd.categorizeFieldPath("panw_custom.x") === "custom", "unknown family → custom");
    ok(fd.categorizeFieldPath("kubernetes.audit.verb") === "orchestrator", "kubernetes.* → orchestrator");
    ok(fd.categorizeFieldPath("gen_ai.request.model") === "ai", "gen_ai.* → ai");
    ok(fd.categorizeFieldPath("labels.rule_id") === "custom", "labels.* → custom");
  }

  console.log("\n=== buildExclusionSet prevents duplicate registration ===");
  {
    const excluded = fd.buildExclusionSet(["my.tenant.field"]);
    ok(excluded.has("source.ip"), "catalog fields are excluded");
    ok(excluded.has("my.tenant.field"), "existing tenant fields are excluded");
    ok(excluded.has("sourceip") && excluded.has("source_ip"), "first-class column spellings are excluded");
    ok(!excluded.has("vendorx.novel_key"), "a genuinely novel path is not excluded");
  }

  console.log("\n=== governance: cap and route wiring ===");
  {
    ok(typeof fd.DISCOVERED_FIELD_CAP === "number" && fd.DISCOVERED_FIELD_CAP > 0 && fd.DISCOVERED_FIELD_CAP <= 2000,
      `a bounded per-tenant discovered-field cap exists  [${fd.DISCOVERED_FIELD_CAP}]`);
    const src = read("server/fieldDiscovery.ts");
    ok(/DISCOVERED_FIELD_CAP/.test(src) && /capRemaining/.test(src), "discoverFieldsForTenant enforces the cap");
    const routes = read("server/routes/productionSiem.ts");
    ok(/"\/data-fields\/discover",\s*isAuthenticated,\s*requireContentDev/.test(routes),
      "the discover endpoint exists and is gated to content-dev");
    ok(/discoverFieldsForTenant\(/.test(routes), "the endpoint calls the discovery engine");
    const page = read("client/src/pages/data-fields.tsx");
    ok(/data-fields\/discover/.test(page) && /Discover From Logs/.test(page),
      "the Data Fields page exposes the Discover From Logs action");
    ok(/'discovered'/.test(page) || /"discovered"/.test(page), "the page renders the discovered badge");
  }

  console.log("\n=== discovered paths are queryable in ExQL ===");
  {
    const a = exql.validateExQL('logs | where labels.rule_id = "R-100"');
    ok(a.unknownFields.length === 0, "labels.<key> (residual harvest) validates — routed to np.labels.<key>");
    const b = exql.validateExQL('logs | where np.vendorx.novel_key = "x"');
    ok(b.unknownFields.length === 0, "np.<path> works for any discovered path regardless of family");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} field-discovery: ${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
