/** ExSIEM — release regression test. */
/**
 * A discovered field is not a spelling the model already has, and residual
 * labels do not crowd the cap (Storage F7, F8 in docs/EXNORM.md).
 *
 * Field discovery (server/fieldDiscovery.ts) samples recent normalized payloads
 * and registers paths the catalog does not cover as tenant-local discovered
 * Data Fields. It excluded the catalog and a hand-written list of column
 * spellings, and nothing else — so `labels.action`, `labels.src`,
 * `labels.duration`, a flat `application` key, every residual vendor spelling
 * of a field ExNorm already defines, was registered as a new custom field;
 * and it ranked every path by hits alone, so one chatty device's residual
 * `labels.*` keys could take the whole per-tenant cap (500) and leave no room
 * for a structured path discovered later.
 *
 * Now planDiscoveries decides: a path that is only another spelling of an
 * ExNorm field (a `labels.<key>` whose key the model folds, or a flat
 * top-level key it folds) is reported with the field it means and never
 * registered; structured paths come before residual labels; and labels may
 * take at most half the cap. The discover endpoint says what it skipped.
 *
 * Run: npx tsx tests/a-discovered-field-is-not-a-spelling-the-model-already-has.test.ts
 */
process.env.DATABASE_URL ??= "postgresql://unused:unused@127.0.0.1:1/unused";
process.env.SESSION_SECRET ??= "x".repeat(64);
process.env.FIELD_ENCRYPTION_KEY ??= "x".repeat(64);
process.env.EXSIEM_OFFLINE ??= "true";
import { readFileSync } from "node:fs";
import { join } from "node:path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
}
const read = (p: string) => readFileSync(join(process.cwd(), p), "utf8");
const stripComments = (s: string) => s.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:\\])\/\/.*$/gm, "$1");

async function main(): Promise<void> {
  const fd = await import("../server/fieldDiscovery");
  const { resolveExNormField } = await import("../shared/exnorm");
  const { normalizeParsedLine } = await import("../server/logNormalizer");

  console.log("\n── 1. a path that is only another spelling of a model field ──");
  ok(fd.knownExNormSpelling("labels.action") === "event.action", `labels.action is event.action  [got ${fd.knownExNormSpelling("labels.action")}]`);
  ok(fd.knownExNormSpelling("labels.src") === "source.ip", `labels.src is source.ip  [got ${fd.knownExNormSpelling("labels.src")}]`);
  ok(fd.knownExNormSpelling("labels.SourceAddress") === "source.ip", "a vendor's own casing folds the same way");
  ok(fd.knownExNormSpelling("labels.dst_port") === "destination.port", "labels.dst_port is destination.port");
  ok(fd.knownExNormSpelling("rule_id") === "rule.id", "a flat top-level key the model folds is the field it folds to");
  ok(fd.knownExNormSpelling("labels.vendor_tag") === undefined, "a key the model does not know is a genuinely new field");
  ok(fd.knownExNormSpelling("dns.answers.name") === undefined && fd.knownExNormSpelling("winlog.event_data.IpAddress") === undefined,
    "a dotted ECS path is never judged by its leaf (dns.answers.name is not host.name; the catalog excludes the real ones)");
  ok(fd.knownExNormSpelling("labels.nested.key") === undefined, "a nested label path is not folded either");
  ok(resolveExNormField("action")?.name === "event.action", "…and the answers are the model's own (resolveExNormField)");

  console.log("\n── 2. the plan: structured first, labels within their share, known spellings reported ──");
  const observed = (entries: Array<[string, number]>) => entries.map(([p, hits]) => [p, { hits }] as [string, { hits: number }]);
  {
    const plan = fd.planDiscoveries(observed([
      ["labels.noise_a", 900], ["labels.noise_b", 800], ["labels.action", 700], ["panw.rule_uuid", 50], ["source.nat.ip", 40], ["labels.noise_c", 30],
    ]), { excluded: new Set(["source.nat.ip"]), capRemaining: 500, labelsRemaining: 2 });
    ok(JSON.stringify(plan.toRegister) === JSON.stringify(["panw.rule_uuid", "labels.noise_a", "labels.noise_b"]),
      `structured paths come first whatever their hits, then labels most-seen first, within their share  [${plan.toRegister.join(", ")}]`);
    ok(plan.labelsDeferred === 1, `the label past labels' share is deferred, not registered  [${plan.labelsDeferred}]`);
    ok(plan.skippedExisting === 1, "an excluded path is counted as already known");
    ok(plan.knownSpellings.length === 1 && plan.knownSpellings[0].path === "labels.action" && plan.knownSpellings[0].field === "event.action",
      `labels.action is reported as a spelling of event.action, never registered  [${JSON.stringify(plan.knownSpellings)}]`);
  }
  {
    const plan = fd.planDiscoveries(observed([["a.one", 3], ["b.two", 2], ["c.three", 1]]), { excluded: new Set(), capRemaining: 2, labelsRemaining: 250 });
    ok(JSON.stringify(plan.toRegister) === JSON.stringify(["a.one", "b.two"]), "the per-tenant cap still bounds the run");
  }
  {
    const plan = fd.planDiscoveries(observed([["labels.x", 5], ["labels.y", 4]]), { excluded: new Set(), capRemaining: 500, labelsRemaining: 0 });
    ok(plan.toRegister.length === 0 && plan.labelsDeferred === 2, "with labels' share spent, labels wait and the cap is left for structured paths");
  }
  ok(fd.DISCOVERED_LABELS_CAP === Math.floor(fd.DISCOVERED_FIELD_CAP / 2), `labels' share is half the cap  [${fd.DISCOVERED_LABELS_CAP} of ${fd.DISCOVERED_FIELD_CAP}]`);

  console.log("\n── 3. over a real normalized payload ──");
  {
    const np: any = normalizeParsedLine(
      { source: "fw", level: "warn", category: "firewall", message: "x", parserUsed: "generic-kv",
        fields: { action: "blocked", result: "failure", vendor_tag: "edge-7", src: "10.0.0.1" } } as any,
      undefined,
      "action=blocked result=failure vendor_tag=edge-7 src=10.0.0.1 SourceAddress=10.0.0.2 session_id=77",
    );
    const paths = fd.extractFieldPaths(np);
    const labelPaths = [...paths.keys()].filter((p) => p.startsWith("labels."));
    ok(labelPaths.length > 0, `the harvest left residual labels on the record  [${labelPaths.join(", ")}]`);
    const plan = fd.planDiscoveries([...paths.entries()].map(([p, v]) => [p, { hits: v.length }] as [string, { hits: number }]),
      { excluded: fd.buildExclusionSet([]), capRemaining: 500, labelsRemaining: 250 });
    const known = labelPaths.filter((p) => resolveExNormField(p.slice("labels.".length)));
    ok(known.length > 0 && known.every((p) => plan.knownSpellings.some((k) => k.path === p)) && !plan.toRegister.some((p) => known.includes(p)),
      `every residual label that is a model spelling is reported, none registered  [${known.map((p) => `${p} → ${plan.knownSpellings.find((k) => k.path === p)?.field}`).join(", ")}]`);
    const novel = labelPaths.filter((p) => !resolveExNormField(p.slice("labels.".length)));
    ok(novel.every((p) => plan.toRegister.includes(p)), `a residual label the model does not know is still discovered  [${novel.join(", ")}]`);
  }

  console.log("\n── 4. the engine and the endpoint ──");
  const src = stripComments(read("server/fieldDiscovery.ts"));
  ok(/planDiscoveries\(observed, \{ excluded, capRemaining, labelsRemaining \}\)/.test(src), "discoverFieldsForTenant registers what planDiscoveries chose");
  ok(/like\(dataFields\.fieldName, "labels\.%"\)/.test(src), "labels' share is measured against the labels already discovered for the tenant");
  const route = stripComments(read("server/routes/productionSiem.ts"));
  // The sentence itself, from the function the endpoint answers with.
  const said = fd.discoveryMessage({ scanned: 40, candidates: 9, discovered: 3, skippedExisting: 1, knownSpellings: 2,
    knownSpellingExamples: ["labels.src → source.ip", "labels.action → event.action", "labels.dst → destination.ip"], labelsDeferred: 0, capRemaining: 400 });
  ok(said === "Discovered 3 new fields from 40 sampled logs; 2 paths are spellings of fields the model already has (labels.src → source.ip, labels.action → event.action)",
    `the discover endpoint's message says how many paths were spellings of fields the model already has, and names two  [${said}]`);
  ok(/message: discoveryMessage\(result\)/.test(route), "…and the endpoint answers with exactly that sentence");
  ok(/spellings of fields the model already has/.test(read("README.md")) || /spelling of an ExNorm field/.test(read("README.md")), "README's Discover From Logs says so too");

  console.log(`\n  A discovered field is not a spelling the model already has: ${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n" + fails.map((f) => "  - " + f).join("\n")); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
