/** ExSIEM — release regression test. */
/**
 * A PATCH leaves the fields it does not name alone.
 *
 * zod 4 applies a field's `.default()` even under `.partial()`:
 * `z.object({ threshold: z.number().default(1) }).partial().parse({})` is
 * `{ threshold: 1 }` where zod 3 answered `{}`. Every PATCH route in this tree is
 * written as `createSchema.partial()` and writes whatever the parse returns, so
 * the day zod 4 landed a PATCH that renamed a correlation rule also reset its
 * threshold to 1 and its conditions to [] — tests/correlation-rule-versions.test.ts
 * and tests/correlation-rule-grouping-persistence.test.ts caught it live.
 * shared/zodPatch.ts `partialForPatch()` restores the zod 3 meaning: every key
 * optional, a key the caller leaves out stays out, a key the caller sends is
 * validated exactly as the create schema validates it.
 *
 *   1. the defect, observed on the installed zod (information, not a check)
 *   2. partialForPatch: a missing key stays missing through every wrapper a
 *      default can hide behind; a sent key keeps its checks, refinements,
 *      transform and nullability; the object keeps its unknown-key policy
 *   3. the real exported PATCH shape built from a drizzle-zod insert schema
 *   4. no code line under server/, shared/ or client/src calls `.partial()` —
 *      every PATCH shape goes through the helper — and enough of them exist
 *      for that scan to mean something
 *   5. wired into CI
 *
 * Run: npx tsx tests/a-patch-leaves-the-fields-it-does-not-name-alone.test.ts   (no database)
 */
import { readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { partialForPatch } from "../shared/zodPatch";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused"; // shared/schema.ts is imported for its shapes only
const { patchNetworkAssetSchema } = await import("../shared/schema");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

console.log("\n1. the defect, on the installed zod");
{
  const filled = z.object({ threshold: z.number().default(1) }).partial().parse({});
  console.log(`  · zod ${(z as unknown as { version?: { major: number } }).version?.major ?? "?"}: .partial().parse({}) → ${JSON.stringify(filled)} (zod 3 answered {})`);
}

console.log("\n2. partialForPatch: what is not sent is not invented; what is sent is validated as before");
const rule = z.object({
  name: z.string().min(1),
  threshold: z.number().int().min(1).default(1),
  conditions: z.array(z.record(z.string(), z.unknown())).optional().default([])
    .superRefine((v, ctx) => { if (v.length > 3) ctx.addIssue({ code: "custom", message: "at most 3 conditions" }); }),
  filters: z.object({ severity: z.array(z.string()).default([]) }).prefault({}),
  owner: z.string().min(1).default("nobody").nullable(),
  tags: z.array(z.string()).default([]).readonly(),
  weight: z.number().default(2).transform((n) => n * 10),
  note: z.string().max(5).optional(),
}).strict();
const patch = partialForPatch(rule);
ok(same(patch.parse({}), {}), "an empty PATCH parses to an empty object: no default, prefault, nullable, readonly or transform wrapper invents a field");
ok(same(patch.parse({ name: "renamed" }), { name: "renamed" }), "a rename is a rename and nothing else");
ok(patch.parse({ threshold: undefined }).threshold === undefined, "an explicitly undefined key is not filled in either");
ok(same(patch.parse({ threshold: 4 }), { threshold: 4 }), "a sent number is kept");
ok(!patch.safeParse({ threshold: 0 }).success, "…and still validated (min 1)");
ok(same(patch.parse({ conditions: [{ field: "a" }] }), { conditions: [{ field: "a" }] }), "a sent array is kept");
const tooMany = patch.safeParse({ conditions: [{}, {}, {}, {}] });
ok(!tooMany.success && tooMany.error.issues.some((i) => i.message === "at most 3 conditions"), "the superRefine that sat on top of the default still runs on what is sent");
ok(same(patch.parse({ filters: {} }), { filters: { severity: [] } }), "a sent object still gets ITS inner defaults (only the top-level prefault is lifted)");
ok(same(patch.parse({ owner: null }), { owner: null }), "a nullable default accepts an explicit null");
ok(!patch.safeParse({ owner: "" }).success, "…and keeps its own check (min 1)");
ok(same(patch.parse({ tags: ["x"] }), { tags: ["x"] }), "a readonly default accepts a sent value");
ok(same(patch.parse({ weight: 3 }), { weight: 30 }), "a transform on a defaulted field still runs on what is sent");
ok(!patch.safeParse({ note: "toolong" }).success, "a plain optional field keeps its check");
ok(!patch.safeParse({ bogus: 1 }).success, "the object's .strict() survives: an unknown key is refused");
ok(same(partialForPatch(z.object({ a: z.number().default(1) }).passthrough()).parse({ extra: 1 }), { extra: 1 }), "…and so does .passthrough()");
ok(same(partialForPatch(rule).extend({ ruleLogic: partialForPatch(z.object({ timeWindow: z.number().default(300) })).optional() }).parse({ ruleLogic: {} }), { ruleLogic: {} }),
  "a nested PATCH object built the same way invents nothing either (ruleLogic: {} stays {})");

console.log("\n3. the exported PATCH shape built from a drizzle-zod insert schema");
ok(same(patchNetworkAssetSchema.parse({}), {}), "patchNetworkAssetSchema.parse({}) is {}");
ok(!patchNetworkAssetSchema.safeParse({ tenantId: "t" }).success, "…and its .omit({ tenantId }).strict() still refuses tenantId");
ok(same(patchNetworkAssetSchema.parse({ name: "db-01" }), { name: "db-01" }), "…and a sent field comes back alone");

console.log("\n4. every PATCH shape in the tree goes through the helper");
{
  const offenders: string[] = []; let helperCalls = 0;
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) { if (name !== "node_modules") walk(p); continue; }
      if (!/\.(ts|tsx)$/.test(name) || /\.test\.ts$/.test(name)) continue;
      const rel = relative(ROOT, p).split("\\").join("/");
      if (rel === "shared/zodPatch.ts") continue;
      readFileSync(p, "utf8").split("\n").forEach((line, i) => {
        const code = line.trim();
        if (code.startsWith("//") || code.startsWith("*") || code.startsWith("/*")) return;
        if (/\.partial\(\)/.test(code)) offenders.push(`${rel}:${i + 1}`);
        helperCalls += (code.match(/partialForPatch\(/g) ?? []).length;
      });
    }
  };
  for (const root of ["server", "shared", "client/src"]) walk(join(ROOT, root));
  ok(offenders.length === 0, `no code line calls zod's own .partial()${offenders.length ? ": " + offenders.join(", ") : ""}`);
  ok(helperCalls >= 25, `partialForPatch is what the PATCH routes use (${helperCalls} call sites; the scan is not vacuous)`);
}

console.log("\n5. wired into CI");
ok(/run: npx tsx tests\/a-patch-leaves-the-fields-it-does-not-name-alone\.test\.ts\s*$/m.test(readFileSync(join(ROOT, ".github", "workflows", "ci.yml"), "utf8")), "ci.yml runs this gate");

console.log(`\n${failed === 0 ? "✅" : "❌"} a-patch-leaves-the-fields-it-does-not-name-alone: ${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`   - ${f}`); process.exit(1); }
process.exit(0);
