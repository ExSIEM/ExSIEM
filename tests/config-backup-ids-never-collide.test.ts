/** ExSIEM — release regression test. */
/**
 * The Git configuration backup writes one file per object, named from the
 * object's id made safe as a path segment. Making an id safe is lossy —
 * `CORP\jdoe` and `CORP/jdoe`, `john.doe` and `john-doe` became the same segment —
 * so the second object's file overwrote the first while manifest.json still
 * counted both: a backup that silently held one of them.
 *
 * Drives the real buildSnapshot (server/lib/configSnapshot.ts) with the real
 * CONFIG_SETS entries.
 *
 * Run:  npx tsx tests/config-backup-ids-never-collide.test.ts
 */
import { buildSnapshot, CONFIG_SETS } from "../server/lib/configSnapshot";

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string, detail = "") {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}${detail ? `\n      ${detail}` : ""}`); }
}

const assets = CONFIG_SETS.find((s) => s.table === "soar_protected_assets")!; // key: [kind, value]
const rules = CONFIG_SETS.find((s) => s.table === "correlation_rules")!;      // key: [id], named

function snap(sets: { set: any; rows: Record<string, unknown>[] }[]) {
  return buildSnapshot({ tenant: { id: "t1", name: "Acme" }, exsiemVersion: "9.9.9", sets });
}
const under = (s: ReturnType<typeof snap>, dir: string) => [...s.files.keys()].filter((p) => p.startsWith(dir + "/"));

console.log("\n── ids that sanitise to the same segment each keep their own file ──");
{
  const rows = [
    { tenant_id: "t1", kind: "user", value: "CORP\\jdoe" },
    { tenant_id: "t1", kind: "user", value: "CORP/jdoe" },
    { tenant_id: "t1", kind: "user", value: "john.doe" },
    { tenant_id: "t1", kind: "user", value: "john-doe" },
  ];
  const s = snap([{ set: assets, rows }]);
  const files = under(s, assets.dir);
  ok(s.counts[assets.dir] === 4 && files.length === 4, `the manifest counts 4 and there are 4 files (${files.length}: ${files.join(", ")})`);
  const bodies = files.map((f) => JSON.parse(s.files.get(f)!).value).sort();
  ok(JSON.stringify(bodies) === JSON.stringify(["CORP/jdoe", "CORP\\jdoe", "john-doe", "john.doe"].sort()), "every object's content is in the backup", JSON.stringify(bodies));
  ok(files.every((p) => /^[A-Za-z0-9._/-]+$/.test(p) && !p.includes("..")), "file names are still safe path segments");
  ok(files.includes(`${assets.dir}/john-doe--user_john-doe.json`), "the id that was already safe keeps its plain name", files.join(", "));

  // Input order must not decide the names.
  const r = snap([{ set: assets, rows: [...rows].reverse() }]);
  ok(JSON.stringify(under(r, assets.dir).sort()) === JSON.stringify(files.sort()), "the same objects in another order get the same file names");
}

console.log("\n── existing backups do not churn ──");
{
  // No collision → names exactly as before, sanitised or not (an IP's dots included).
  const s = snap([
    { set: assets, rows: [{ tenant_id: "t1", kind: "ip", value: "10.0.0.1" }, { tenant_id: "t1", kind: "host", value: "dc01.corp" }] },
    { set: rules, rows: [{ id: "11111111-aaaa", tenant_id: "t1", name: "Brute force: SSH" }] },
  ]);
  const files = [...s.files.keys()];
  ok(files.includes(`${assets.dir}/10-0-0-1--ip_10-0-0-1.json`) && files.includes(`${assets.dir}/dc01-corp--host_dc01-corp.json`),
    "a sanitised id with nothing to collide with keeps the name it always had", files.join(", "));
  ok(files.includes(`${rules.dir}/brute-force-ssh--11111111-aaaa.json`), "a UUID-style id is unchanged");
}

console.log(`\n=== config-backup-ids-never-collide: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ No configuration object is overwritten by another whose id sanitises the same way.");
