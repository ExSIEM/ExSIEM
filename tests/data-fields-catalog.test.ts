/**
 * The built-in data-field catalog is real, consistent, and reaches every
 * surface that claims it.
 *
 * The product shipped with 82 out-of-box field definitions inlined in the
 * /data-fields/seed route while Elastic ECS ships ~850 and Splunk CIM several
 * hundred per data model. The catalog now lives in server/dataFieldCatalog.ts;
 * this gate keeps the pieces from drifting apart:
 *
 *  1. The catalog itself is well-formed — a floor of 500 fields, unique names,
 *     categories/data-types drawn from the shared schema enums, ECS-standard
 *     entries carrying their ECS path.
 *  2. The seed route actually inserts FROM the catalog (not a stale copy).
 *  3. The client page can render every category the catalog uses (filter
 *     entry, icon, color) — an unmapped category renders as "custom" and
 *     silently mis-groups hundreds of fields.
 *  4. Every dotted catalog field validates in ExQL (routed to the
 *     normalized_payload JSONB column), while a made-up field still fails
 *     closed — the routing must widen the vocabulary, not the validator.
 *  5. README's stated built-in field count equals the catalog length —
 *     recomputed here from the same module the seeder inserts, per the
 *     repo rule that a number nobody recomputes only ever gets more wrong.
 *
 * Usage: npx tsx tests/data-fields-catalog.test.ts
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
  const [catalog, schema, exql] = await Promise.all([
    import("../server/dataFieldCatalog"),
    import("../shared/schema"),
    import("../server/exqlEngine"),
  ]) as any[];
  const fields = catalog.BUILT_IN_DATA_FIELDS as any[];
  const categories: readonly string[] = schema.DATA_FIELD_CATEGORIES;
  const dataTypes: readonly string[] = schema.DATA_FIELD_DATA_TYPES;

  console.log("\n=== the catalog is well-formed ===");
  ok(fields.length >= 500, `catalog holds at least 500 built-in fields  [${fields.length}]`);
  {
    const names = fields.map((f) => f.fieldName);
    const dupes = [...new Set(names.filter((n, i) => names.indexOf(n) !== i))];
    ok(dupes.length === 0, `field names are unique${dupes.length ? `  [dupes: ${dupes.slice(0, 5).join(", ")}]` : ""}`);
  }
  {
    const badCat = fields.filter((f) => !categories.includes(f.category)).map((f) => `${f.fieldName}:${f.category}`);
    ok(badCat.length === 0, `every category is in shared/schema's DATA_FIELD_CATEGORIES${badCat.length ? `  [${badCat.slice(0, 5).join(", ")}]` : ""}`);
    const badType = fields.filter((f) => !dataTypes.includes(f.dataType)).map((f) => `${f.fieldName}:${f.dataType}`);
    ok(badType.length === 0, `every dataType is in DATA_FIELD_DATA_TYPES${badType.length ? `  [${badType.slice(0, 5).join(", ")}]` : ""}`);
    const noDesc = fields.filter((f) => !f.displayName || !f.description).map((f) => f.fieldName);
    ok(noDesc.length === 0, `every field has a display name and description${noDesc.length ? `  [${noDesc.slice(0, 5).join(", ")}]` : ""}`);
    const badEcs = fields.filter((f) => f.schemaStandard === "ecs" && f.ecsFieldPath !== f.fieldName).map((f) => f.fieldName);
    ok(badEcs.length === 0, `every ecs-standard field carries its ECS path${badEcs.length ? `  [${badEcs.slice(0, 5).join(", ")}]` : ""}`);
  }
  {
    // Breadth, not just bulk: padding one family with hundreds of entries must
    // not satisfy this gate. The families a SIEM analyst actually pivots on
    // all have to be present.
    const need = ["source", "destination", "process", "file", "registry", "dns", "http", "url", "tls", "email",
      "cloud", "container", "orchestrator", "threat", "vulnerability", "user", "host", "winlog", "event", "network"];
    const missing = need.filter((fam) => !fields.some((f) => f.fieldName === fam || f.fieldName.startsWith(fam + ".")));
    ok(missing.length === 0, `all ${need.length} core field families are present${missing.length ? `  [missing: ${missing.join(", ")}]` : ""}`);
    const cats = new Set(fields.map((f) => f.category));
    ok(cats.size >= 20, `fields span at least 20 categories  [${cats.size}]`);
  }

  console.log("\n=== the seed route inserts FROM the catalog ===");
  {
    const route = read("server/routes/productionSiem.ts");
    ok(/import\s*\{[^}]*BUILT_IN_DATA_FIELDS[^}]*\}\s*from\s*["']\.\.\/dataFieldCatalog["']/.test(route),
      "productionSiem.ts imports BUILT_IN_DATA_FIELDS from ../dataFieldCatalog");
    const seedBody = route.slice(route.indexOf('"/data-fields/seed"'));
    const seedRoute = seedBody.slice(0, seedBody.indexOf("\nrouter."));
    ok(/BUILT_IN_DATA_FIELDS/.test(seedRoute), "the /data-fields/seed handler inserts from the catalog");
    ok(!/const seedFields\s*=\s*\[/.test(route), "no stale inline seedFields array remains in the route file");
  }

  console.log("\n=== the client page can render every catalog category ===");
  {
    const page = read("client/src/pages/data-fields.tsx");
    for (const cat of categories) {
      if (cat === "custom") continue; // fallback bucket, always present
      const inFilter = new RegExp(`value:\\s*"${cat}"`).test(page);
      const hasIcon = new RegExp(`(^|\\s)${cat}:\\s*[A-Z]`, "m").test(page);
      const hasColor = new RegExp(`(^|\\s)${cat}:\\s*"bg-`, "m").test(page);
      ok(inFilter && hasIcon && hasColor,
        `category "${cat}" has a filter entry, icon and color on the Data Fields page` +
        (inFilter && hasIcon && hasColor ? "" : `  [filter:${inFilter} icon:${hasIcon} color:${hasColor}]`));
    }
  }

  console.log("\n=== every dotted catalog field validates in ExQL; junk still fails closed ===");
  {
    const bad: string[] = [];
    for (const f of fields) {
      if (!f.fieldName.includes(".") || f.fieldName.startsWith("@")) continue;
      const r = exql.validateExQL(`logs last 1h | where ${f.fieldName} = "x"`);
      if (r.unknownFields.length > 0) bad.push(f.fieldName);
    }
    ok(bad.length === 0, `all dotted catalog fields pass ExQL validation${bad.length ? `  [${bad.slice(0, 5).join(", ")} +${Math.max(0, bad.length - 5)} more]` : ""}`);
    const junk = exql.validateExQL('logs | where zz_not.a.real_family = "x"');
    ok(junk.unknownFields.length === 1, "a dotted field outside every catalog family is still flagged unknown (fails closed)");
    const flat = exql.validateExQL('logs | where notarealfield = "x"');
    ok(flat.unknownFields.length === 1, "a made-up flat field is still flagged unknown (fails closed)");
  }

  console.log("\n=== README states the catalog's own count ===");
  {
    const readme = read("README.md");
    // History blockquotes are the record of what past releases said; live prose only.
    const live = readme.split("\n").filter((l) => !l.trimStart().startsWith(">")).join("\n");
    const claims = [...live.matchAll(/(\d[\d,]*)\+?\s+(?:built-in|out-of-box)\s+(?:data|log)?\s*field(?:s| definitions)/gi)];
    ok(claims.length > 0, "README states a built-in field count at all");
    for (const m of claims) {
      const stated = Number(m[1].replace(/,/g, ""));
      ok(stated === fields.length,
        `README claim "${m[0].trim()}" matches the ${fields.length} fields the catalog ships`);
    }
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} data-fields-catalog: ${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
