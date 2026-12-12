/**
 * v91 external audit — three findings, one theme.
 *
 * Each is a case where the system ACCEPTED what the operator asked for, answered
 * success, and then did something materially different. None of the three
 * produced an error, so nothing told anyone to look again.
 *
 * ── V91-EXQL (High) — an exclusion answered as its own positive ──────────────
 * The free-text keyword pass stripped bare boolean connectors, NOT among them,
 * BEFORE any filter was built. `logs NOT nginx last 1h` therefore compiled to
 * `message contains "nginx"` — byte-identical to `logs nginx last 1h`, the exact
 * rows the analyst asked to exclude. The audit measured 0 results against 1 for
 * the explicit `not_contains` equivalent, which is the same defect seen from a
 * corpus whose one record did not contain the term.
 *
 * This is V89-001's harm in the one place that repair did not reach. That work
 * made every FIELD shortcut negate through one declarative registry
 * (`NOT app:nginx` → `source not_contains`), and bare free text — the most
 * ordinary form an analyst types — kept dropping the operator.
 *
 * ── V91-SESSION (High) — a view-only grant terminated customer sessions ──────
 * `POST /sessions/:sessionId/revoke` re-fetched the caller with
 * storage.getUser() and authorized against their STORED role, while scoping by
 * `req.tenantId` — the CUSTOMER's tenant in a switched MSSP view. A grant clamped
 * to analyst by enforceTenantIsolation therefore authorized as its owner's home
 * admin and revoked sessions inside a tenant it may only read, answering
 * 200 success:true.
 *
 * V88-001 fixed exactly this on the READ routes beside it. The mutation was
 * missed, and tenant-switch-authorization-order shows why: its assertion slices
 * securityRoutes.ts from `router.get('/sessions/tenant'` UP TO
 * `router.post('/sessions/:sessionId/revoke'` — the window ends precisely where
 * the bug begins. Reading a session audit is a disclosure; terminating one is an
 * action taken inside someone else's tenant, so the half that was missed is the
 * worse half.
 *
 * ── V91-CORRELATION (High) — grouping accepted, stored nowhere ──────────────
 * `correlationRuleSchema` declared neither `groupBy` nor `uniqueField`, at the
 * top level or inside `ruleLogic` (a CLOSED z.object). Zod strips what it does
 * not declare, so every authoring shape was accepted with a 201 and silently
 * emptied. A rule meaning "5 failed logins PER USER in 10 minutes" stored as
 * "5 failed logins in 10 minutes" and fired on five different users' single
 * failures — a different detection, reported as the one requested.
 *
 * Two things followed. The engine has always supported grouping
 * (realtimePipeline reads `ruleLogic.groupBy` / `ruleLogic.uniqueField`), so the
 * capability existed and was unreachable. And the V87-001 guard in both handlers
 * passes `d.groupBy` / `d.uniqueField` to unsupportedRuleFieldUses() — both
 * arguments were STRUCTURALLY always undefined, so that half of a shipped safety
 * check could never fire. A gate that cannot fail is not protection; this one
 * could not even be reached.
 *
 * Run: npx tsx tests/v91-audit-findings.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

process.env.NODE_ENV ||= "test";
process.env.SESSION_SECRET ||= "v91-audit-gate-secret-at-least-32-chars-long";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel: string) => readFileSync(join(root, rel), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

const { parseExQLQuery } = await import("../server/exqlEngine");
const { effectiveRoleFor, roleAtLeast } = await import("../server/rbac");

/** Every filter a query compiles to, as `field operator value` strings. */
const compile = (q: string): string[] => {
  const r: any = parseExQLQuery(q);
  return (r.filters ?? []).map((f: any) => `${f.field} ${f.operator} ${String(f.value)}`);
};

// ───────────────────────────────────────────────────────────────────────────
console.log("\n=== V91-EXQL: a bare free-text NOT excludes, and never matches instead ===");
{
  // The defect, stated as the analyst would hit it.
  const negated = compile("logs NOT nginx last 1h");
  const positive = compile("logs nginx last 1h");

  ok(negated.includes("message not_contains nginx"),
    `NOT compiles to an exclusion (got: ${negated.join(" | ") || "no filters"})`);
  ok(!negated.some(f => f.startsWith("message contains nginx")),
    "…and NOT to `message contains nginx`, which is the rows it asked to exclude");

  // The sharpest statement of the bug: the two queries used to be identical.
  ok(JSON.stringify(negated) !== JSON.stringify(positive),
    `NOT X and X compile DIFFERENTLY (neg: ${negated.join(" | ")} / pos: ${positive.join(" | ")})`);
  ok(positive.includes("message contains nginx"),
    "…while the positive form is unchanged");

  // Polarity must survive the quote handling. The whole-string quote strip sees
  // only the outer quotes, so `NOT "nginx"` arrives with an unbalanced pair.
  ok(compile('logs NOT "nginx" last 1h').includes("message not_contains nginx"),
    "a quoted term excludes the term, not a literal stray quote");

  // Mixed polarity in one query: both halves must survive.
  const mixed = compile("logs timeout NOT nginx last 1h");
  ok(mixed.includes("message contains timeout") && mixed.includes("message not_contains nginx"),
    `a positive and a negative coexist (${mixed.join(" | ")})`);

  // Repeated exclusions are all applied, not just the last.
  const twice = compile("logs NOT nginx NOT apache last 1h");
  ok(twice.includes("message not_contains nginx") && twice.includes("message not_contains apache"),
    `every NOT term is excluded (${twice.join(" | ")})`);

  // A NOT whose operand was a SHORTCUT leaves the bare word behind in the
  // residue. The shortcut pass already emitted the exclusion; the keyword pass
  // must not add a second, spurious message filter on top of it.
  const shortcut = compile("logs NOT app:nginx last 1h");
  ok(shortcut.includes("source not_contains nginx"),
    `a shortcut NOT still negates through the registry (${shortcut.join(" | ")})`);
  ok(!shortcut.some(f => f.startsWith("message ")),
    "…and the leftover bare NOT adds no spurious message filter");

  // Shortcut and free-text exclusions compose.
  const both = compile("logs NOT app:nginx NOT curl last 1h");
  ok(both.includes("source not_contains nginx") && both.includes("message not_contains curl"),
    `a shortcut exclusion and a free-text exclusion coexist (${both.join(" | ")})`);

  // The exclusion must be NULL-inclusive downstream, or a row carrying no
  // message at all drops out of an exclusion it plainly satisfies.
  // The helper moved to server/exqlAlertFields.ts with the alerts/offenses field allowlist.
  const engine = read("server/exqlEngine.ts") + read("server/exqlAlertFields.ts");
  ok(/NULL-inclusive NOT-contains/i.test(engine),
    "free-text not_contains is NULL-inclusive in the executor");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n=== V91-SESSION: revoking a session obeys the effective role ===");
{
  const sec = read("server/securityRoutes.ts");

  // Anchor to the REVOKE handler specifically. The V88-001 gate's window stops
  // at this route's opening line, which is how the mutation was missed; this
  // slice starts there instead.
  const revokeStart = sec.indexOf("router.post('/sessions/:sessionId/revoke'");
  const revokeEnd = sec.indexOf("router.post('/sessions/revoke-all'");
  ok(revokeStart >= 0 && revokeEnd > revokeStart, "the revoke handler is present and delimited");
  const revoke = sec.slice(revokeStart, revokeEnd);
  // Comments stripped before the "the re-fetch is gone" check below: the fix's own
  // explanation names storage.getUser() to record what was removed, and matching
  // that text would report the bug as still present. Assertions about CODE must
  // read code — this gate caught itself doing otherwise on its first run.
  const revokeCode = revoke.replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");

  ok(/roleAtLeast\(effectiveRoleFor\(req\), 'admin'\)/.test(revokeCode),
    "the tenant-wide revoke branch authorizes on the EFFECTIVE role");
  ok(!/roleAtLeast\(currentUser\?\.role/.test(revokeCode),
    "…and not on a re-fetched stored role");
  ok(!/storage\.getUser\(/.test(revokeCode),
    "…and the user re-fetch is gone entirely, not merely unused — it is the shape of the bug");

  // The decision function itself must answer correctly for a switched request,
  // or the call site above is right about the wrong value.
  const switched: any = {
    headers: { "x-selected-tenant": "customer-a" },
    user: { id: "u-owner", role: "admin", tenantId: "customer-a" },
    tenantId: "customer-a", homeTenantId: "mssp-home", grantSwitched: true,
  };
  ok(effectiveRoleFor(switched) === "analyst",
    `a view-only grant is analyst, not its owner's admin (got ${effectiveRoleFor(switched)})`);
  ok(roleAtLeast(effectiveRoleFor(switched), "admin") === false,
    "…so the tenant-wide revoke branch is not entered inside a grant");

  // The property that must NOT regress: a real admin at home can still revoke.
  const home: any = {
    headers: {},
    user: { id: "u-owner", role: "admin", tenantId: "mssp-home" },
    tenantId: "mssp-home", homeTenantId: "mssp-home",
  };
  ok(roleAtLeast(effectiveRoleFor(home), "admin") === true,
    "a home-tenant admin can still revoke within their own tenant");

  // Both sibling reads keep the same rule, so the three routes cannot drift.
  ok((sec.match(/roleAtLeast\(effectiveRoleFor\(req\), 'admin'\)/g) || []).length >= 3,
    "all three tenant-scoped session routes — two reads and the mutation — share one rule");
}

// ───────────────────────────────────────────────────────────────────────────
console.log("\n=== V91-CORRELATION: grouping survives the schema and reaches the engine ===");
{
  const siem = read("server/routes/productionSiem.ts");

  // 1. The schema must DECLARE the fields, or zod strips them and everything
  //    downstream — persistence and the V87-001 guard alike — sees undefined.
  // The nested object is now its own named, .passthrough() schema declared just
  // above correlationRuleSchema (tests/rule-edit-keeps-rule-logic.test.ts), so
  // the slice starts there: both declarations must still be inside it.
  const schemaStart = siem.indexOf("const ruleLogicSchema = z.object({");
  const schemaEnd = siem.indexOf("const complianceReportSchema");
  const schema = siem.slice(schemaStart, schemaEnd);
  ok(schemaStart >= 0 && schemaEnd > schemaStart, "the correlation rule schema is present and delimited");
  ok(/groupBy:\s*z\.string\(\)/.test(schema), "groupBy is declared on the payload");
  ok(/uniqueField:\s*z\.string\(\)/.test(schema), "uniqueField is declared on the payload");
  // Declared in BOTH positions: handlers validate the top-level form, the engine
  // reads the ruleLogic form.
  ok((schema.match(/groupBy:\s*z\.string\(\)/g) || []).length >= 2,
    "…at the top level AND inside ruleLogic (a passthrough object: these two are validated, other keys are kept)");
  ok((schema.match(/uniqueField:\s*z\.string\(\)/g) || []).length >= 2,
    "…likewise for uniqueField");

  // 2. They must be destructured OUT of the column spread. correlation_rules has
  //    no column for either, and Drizzle silently ignores a key with no column —
  //    leaving them in `...rest` is exactly what dropped them.
  ok(/ruleLogic, conditions, mitreTechniqueIds, groupBy, uniqueField, \.\.\.rest/.test(siem),
    "both are destructured out of the column spread in create and update");
  // The helper moved to server/correlationRuleLogic.ts beside the PATCH merge
  // (same change as the passthrough above); the route imports it from there.
  ok(/export function mergeGroupingIntoRuleLogic\(/.test(read("server/correlationRuleLogic.ts"))
     && /import \{ mergeRuleLogicPatch, mergeGroupingIntoRuleLogic \} from "\.\.\/correlationRuleLogic"/.test(siem),
    "one helper folds them into the ruleLogic the engine reads");
  // Create's derivation lives in server/correlationRuleCreate.ts (shared with content-pack import); the route stores its values.
  ok(/ruleLogic:\s*persistedRuleLogic \|\| null/.test(read("server/correlationRuleCreate.ts")) && /\.values\(\{ \.\.\.prepared\.values, tenantId, createdBy: userId \}\)/.test(siem),
    "…and create persists the merged ruleLogic, not the raw payload");

  // 3. The engine really does read them from there, so this is a live path.
  const pipeline = read("server/realtimePipeline.ts");
  ok(/groupByField:\s*normalizeGroupByField\(ruleLogic\.groupBy\)/.test(pipeline),
    "the engine reads groupBy from ruleLogic (so ruleLogic is the right home)");
  ok(/uniqueField:\s*normalizeGroupByField\(ruleLogic\.uniqueField\)/.test(pipeline),
    "…and uniqueField likewise");

  // 4. The V87-001 guard is reachable at all. It is handed d.groupBy /
  //    d.uniqueField; before the declaration above both were always undefined,
  //    so that half of the guard was unreachable rather than merely unused.
  // The create and PATCH handlers now reach the guard through
  // unsupportedRuleRefusal (server/correlationRuleValidation.ts, one copy of
  // the refusal block instead of three — tests/mitre-coverage-rolls-up-
  // subtechniques.test.ts); both fields travel through it unchanged.
  const crv = read("server/correlationRuleValidation.ts");
  // READ THE ARGUMENT LIST, NOT A COPY OF ITS SPELLING. This pinned the literal
  // text `d.groupBy, d.uniqueField)`, and on 2026-10-12 the handlers correctly
  // widened to read the nested shape the editor sends —
  // `d.groupBy ?? d.ruleLogic?.groupBy, …` — which left the gate red on a fix.
  // The property is that EVERY call hands the guard both grouping fields,
  // whatever accessor reaches them, which is also stricter than before: the old
  // regex was satisfied by one matching call anywhere in the file.
  const refusalArgs = (src: string): string[] => {
    const out: string[] = [];
    const needle = "unsupportedRuleRefusal(";
    for (let i = src.indexOf(needle); i >= 0; i = src.indexOf(needle, i + 1)) {
      let depth = 0, j = i + needle.length - 1;
      for (; j < src.length; j++) {
        if (src[j] === "(") depth++;
        else if (src[j] === ")" && --depth === 0) break;
      }
      out.push(src.slice(i + needle.length, j));
    }
    return out;
  };
  const calls = refusalArgs(siem);
  ok(calls.length >= 1 && calls.every((a) => /\bgroupBy\b/.test(a) && /\buniqueField\b/.test(a))
     && /unsupportedRuleFieldUses\(conditions, groupBy, uniqueField\)/.test(crv),
    `the V87-001 guard is still handed both fields (${calls.length} call site(s): ${calls.map((a) => (/\bgroupBy\b/.test(a) ? "groupBy" : "NO groupBy") + "/" + (/\buniqueField\b/.test(a) ? "uniqueField" : "NO uniqueField")).join(", ")})`);
  const cat = read("server/dataFieldCatalog.ts");
  ok(/\[\["groupBy", groupBy\], \["uniqueField", uniqueField\]\]/.test(cat),
    "…and the catalogue still refuses a non-groupable field for either slot");
}

console.log(`\nv91-audit-findings: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of fails) console.log("  - " + f);
  process.exit(1);
}
console.log("An exclusion excludes, a grant cannot terminate, and grouping is stored where the engine looks.");
process.exit(0);
