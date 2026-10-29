/** ExSIEM — release regression test. */
/**
 * EXSIEM-109-004: no known production advisory ships unless it is fixed or
 * carries an explicit, documented, unexpired exception — checked against BOTH
 * lockfiles, with no network.
 *
 * The 2.1399.0 assessment found six high and one moderate production advisories
 * (npm view; five high and one moderate in pnpm's) and asked for "a release
 * policy that blocks known high production advisories unless an explicit
 * documented exception is approved". The policy, the advisories this repository
 * knows about and the approved exceptions live in security/advisory-exceptions.json
 * (Code Owner-reviewed). Two gates hold it:
 *
 *   tools/production-advisory-gate.mjs — the LIVE audit in CI (npm and pnpm
 *     views). It is the only thing that can learn about a NEW advisory, so it
 *     needs the registry, and it fails closed without it.
 *   this file — needs nothing but the repository, so it cannot be skipped by a
 *     flaky network and it runs the same everywhere. It catches what the live
 *     audit cannot be relied on to catch in every lane: a lockfile regenerated
 *     back onto a known-vulnerable version, an exception that outlived its fix or
 *     its expiry, an exception whose version no longer matches what is locked,
 *     and a mitigation gate that was deleted or unwired.
 *
 * IT CANNOT PASS BY READING NOTHING. Each lockfile's production graph is checked
 * for size and against the other (they are two resolutions of one package.json);
 * the pnpm walk fails on any dependency that names a snapshot the file lacks;
 * every range in the register must parse; the matcher is exercised on fixed cases
 * first; and the gate's report normalisers are fed reports whose totals disagree,
 * to show they refuse rather than return an empty, clean-looking list.
 *
 * Run: npx tsx tests/production-advisories-are-fixed-or-excepted.test.ts   (no database, no network)
 */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";
import {
  compareVersions, isExpired, judge, normaliseNpmAudit, normalisePnpmAudit, parseRange,
  productionVersionsNpm, productionVersionsPnpm, satisfies, validateRegister, vulnerableLocked,
} from "../tools/lib/advisory-policy.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const throws = (fn: () => unknown) => { try { fn(); return false; } catch { return true; } };
const read = (rel: string) => readFileSync(join(ROOT, rel), "utf8");

const NOW = new Date();
const register = JSON.parse(read("security/advisory-exceptions.json"));

console.log("\n=== 1. the matcher and the normalisers are right before they are trusted ===");
{
  ok(satisfies("1.20.6", "<1.20.9") && !satisfies("1.20.9", "<1.20.9") && !satisfies("1.21.0", "<1.20.9"), "< is exclusive and numeric");
  ok(satisfies("10.7.3", "<=10.7.3") && !satisfies("10.7.4", "<=10.7.3") && satisfies("9.0.5", "<=10.7.3"), "<= is inclusive; 9.x is below 10.x (numeric, not lexical)");
  ok(satisfies("2.4.0", ">=2.0.0 <2.5.0") && !satisfies("1.4.5", ">=2.0.0 <2.5.0") && !satisfies("2.5.0", ">=2.0.0 <2.5.0"), "a comparator set is a conjunction");
  ok(satisfies("1.0.0", "<0.5.0 || >=1.0.0 <1.0.1") && !satisfies("0.9.0", "<0.5.0 || >=1.0.0 <1.0.1"), "|| is a disjunction");
  ok(satisfies("1.2.3", "1.0.0 - 1.2.3") && !satisfies("1.2.4", "1.0.0 - 1.2.3"), "a hyphen range is inclusive at both ends");
  ok(compareVersions("4.6.6-beta.1", "4.6.6") < 0 && satisfies("4.6.6-beta.1", "<4.6.6"), "a prerelease sorts below its release");
  ok(throws(() => parseRange("~1.2.3 garbage")) && throws(() => satisfies("latest", "<1.0.0")), "an unparseable range or version throws instead of guessing");

  const npmDisagrees = normaliseNpmAudit({ auditReportVersion: 2, vulnerabilities: {}, metadata: { vulnerabilities: { total: 3 } } });
  ok(npmDisagrees.problems.length > 0, "an npm report claiming 3 vulnerable packages but listing none is a problem, not a clean result");
  const npmOrphanVia = normaliseNpmAudit({ auditReportVersion: 2, vulnerabilities: { openai: { via: ["zod"] } }, metadata: { vulnerabilities: { total: 1 } } });
  ok(npmOrphanVia.problems.some((p: string) => /via "zod"/.test(p)), "an npm entry affected 'via' a package the report does not list is a problem");
  const pnpmDisagrees = normalisePnpmAudit({ advisories: {}, metadata: { vulnerabilities: { high: 2, moderate: 0 } } });
  ok(pnpmDisagrees.problems.length > 0, "a pnpm report counting 2 advisories but listing none is a problem");
  ok(normalisePnpmAudit(null as any).problems.length > 0 && normaliseNpmAudit("offline" as any).problems.length > 0, "no report at all is a problem in both views");
}

console.log("\n=== 2. the register is valid, dated and inside its own limits ===");
{
  const problems = validateRegister(register, NOW);
  ok(problems.length === 0, `security/advisory-exceptions.json is valid${problems.length ? ":\n      " + problems.join("\n      ") : ""}`);
  ok(["moderate", "low", "info"].includes(register.blockAt), `the policy blocks at moderate or stricter (blockAt: ${register.blockAt}) — the floor CI enforced before this policy existed`);
  ok(register.maxExceptionDays <= 30, `no exception may run longer than 30 days (maxExceptionDays: ${register.maxExceptionDays})`);
  // validateRegister must actually refuse what it claims to: an expired entry,
  // an over-long one, and one naming a version outside its advisory's range.
  const probe = structuredClone(register);
  // The self-checks mutate a recorded exception. When none is recorded (every
  // fix adopted — the state this policy works towards), a synthetic one inside
  // the first advisory's range stands in; each check only looks for its own
  // complaint, so the template's other fields need only be well-formed.
  const template = register.exceptions[0] ?? {
    id: register.advisories[0].id, package: register.advisories[0].package, lockedVersions: ["0.0.1"],
    why: "self-check template", reachable: "self-check template", mitigation: "self-check template",
    mitigationGate: "tests/production-advisories-are-fixed-or-excepted.test.ts", exit: "self-check template",
    recorded: "2026-01-01", expires: "2026-01-10", approval: "self-check template",
  };
  probe.exceptions = [{ ...template, recorded: "2020-01-01", expires: "2020-01-10" }];
  ok(validateRegister(probe, NOW).some((p: string) => /EXPIRED/.test(p)), "self-check: an expired exception is refused");
  probe.exceptions = [{ ...template, recorded: "2026-01-01", expires: "2026-12-31" }];
  ok(validateRegister(probe, new Date("2026-02-01T00:00:00Z")).some((p: string) => /maximum/.test(p)), "self-check: an exception longer than maxExceptionDays is refused");
  probe.exceptions = [{ ...template, lockedVersions: ["99.0.0"] }];
  ok(validateRegister(probe, NOW).some((p: string) => /not inside/.test(p)), "self-check: an exception for a version outside the advisory's range is refused");
  probe.exceptions = [{ ...template, mitigation: "" }];
  ok(validateRegister(probe, NOW).some((p: string) => /mitigation/.test(p)), "self-check: an undocumented exception is refused");
  ok(isExpired({ expires: "2026-11-05" }, new Date("2026-11-05T00:00:00Z")) && !isExpired({ expires: "2026-11-05" }, new Date("2026-11-04T23:59:59Z")),
    "self-check: an exception stops covering at 00:00 UTC on its expires date");
}

console.log("\n=== 3. both lockfiles' production graphs were read whole ===");
const pkg = JSON.parse(read("package.json"));
const npm = productionVersionsNpm(JSON.parse(read("package-lock.json")));
const pnpm = productionVersionsPnpm(loadYaml(read("pnpm-lock.yaml")) as any);
{
  ok(npm.problems.length === 0, `package-lock.json parsed cleanly${npm.problems.length ? ": " + npm.problems.slice(0, 3).join("; ") : ""}`);
  ok(pnpm.problems.length === 0, `pnpm-lock.yaml's production closure is complete${pnpm.problems.length ? ": " + pnpm.problems.slice(0, 3).join("; ") : ""}`);
  ok(npm.entries > 400 && pnpm.entries > 400, `both graphs are plausibly whole (npm ${npm.entries} production entries, pnpm ${pnpm.entries} snapshots)`);
  const direct = Object.keys(pkg.dependencies ?? {});
  const missingNpm = direct.filter((d) => !npm.versions.has(d));
  const missingPnpm = direct.filter((d) => !pnpm.versions.has(d));
  ok(missingNpm.length === 0 && missingPnpm.length === 0,
    `every one of the ${direct.length} production dependencies in package.json is in both graphs${missingNpm.length + missingPnpm.length ? ` (npm missing ${missingNpm.join(", ")}; pnpm missing ${missingPnpm.join(", ")})` : ""}`);
  ok(!npm.versions.has("typescript") && !pnpm.versions.has("typescript") && !npm.versions.has("vite") && !pnpm.versions.has("vite"),
    "development-only packages (typescript, vite) are in neither production graph — the walk is the production one");
  const disagree = [...npm.versions.keys()].filter((n) => !pnpm.versions.has(n));
  ok(disagree.length / npm.versions.size < 0.05,
    `the two graphs name the same packages (${disagree.length} of ${npm.versions.size} npm production names absent from pnpm's${disagree.length ? `: ${disagree.slice(0, 6).join(", ")}${disagree.length > 6 ? "…" : ""}` : ""})`);
}

console.log("\n=== 4. every known advisory is fixed in both lockfiles, or excepted for exactly what is locked ===");
{
  const verdictKey = (id: string, p: string) => `${id}::${p}`;
  const matched = new Set<string>();
  for (const a of register.advisories) {
    const inNpm = vulnerableLocked(npm.versions, a.package, a.vulnerable);
    const inPnpm = vulnerableLocked(pnpm.versions, a.package, a.vulnerable);
    const locked = [...new Set([...inNpm, ...inPnpm])].sort(compareVersions);
    const exception = register.exceptions.find((e: any) => e.id === a.id && e.package === a.package);
    const present = [...new Set([...(npm.versions.get(a.package) ?? []), ...(pnpm.versions.get(a.package) ?? [])])].join(", ") || "not in the production graph";
    if (!locked.length) {
      ok(true, `${a.package} ${a.id} (${a.severity}, ${a.vulnerable}): fixed — production has ${present}`);
      continue;
    }
    matched.add(verdictKey(a.id, a.package));
    ok(!!exception && !isExpired(exception, NOW),
      `${a.package} ${a.id} (${a.severity}): ${locked.join(", ")} is locked inside ${a.vulnerable} (npm: ${inNpm.join(", ") || "—"}; pnpm: ${inPnpm.join(", ") || "—"}) — ${exception ? (isExpired(exception, NOW) ? `the exception EXPIRED ${exception.expires}` : `excepted until ${exception.expires}`) : "NO EXCEPTION: upgrade, or record one in security/advisory-exceptions.json"}`);
    if (exception) {
      const recorded = [...exception.lockedVersions].sort(compareVersions);
      ok(JSON.stringify(recorded) === JSON.stringify(locked),
        `…and the exception covers exactly what is locked (recorded ${recorded.join(", ")}; locked ${locked.join(", ")}) — a changed version is a new decision`);
    }
  }
  for (const e of register.exceptions) {
    ok(matched.has(verdictKey(e.id, e.package)),
      `exception ${e.package} ${e.id} still has something to except — otherwise the fix has landed: delete it and ${e.mitigationGate}`);
  }
}

console.log("\n=== 5. every exception's mitigation is gated, and the gates run ===");
{
  const ci = read(".github/workflows/ci.yml");
  for (const e of register.exceptions) {
    const gate: string = e.mitigationGate;
    const exists = existsSync(join(ROOT, gate));
    ok(exists && /^tests\/[\w.-]+\.test\.ts$/.test(gate), `${e.package}: mitigation gate ${gate} exists`);
    ok(exists && read(gate).split("\n")[0] === "/** ExSIEM — release regression test. */", `…carries the ExSIEM label on its first line`);
    ok(new RegExp(`run: npx tsx ${gate.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\s*$`, "m").test(ci), `…and a CI step runs it`);
    ok(exists && new RegExp(e.id).test(read(gate)), `…and names the advisory it mitigates (${e.id})`);
  }
  ok(/run: npx tsx tests\/production-advisories-are-fixed-or-excepted\.test\.ts\s*$/m.test(ci), "this file runs in CI");
  // The live half of the policy. The bare audits had no way to honour an
  // exception, so they must not come back beside the gate that does.
  ok(/run: node tools\/production-advisory-gate\.mjs --npm\s*$/m.test(ci), "CI runs the live gate in the npm view");
  ok(/run: node tools\/production-advisory-gate\.mjs --pnpm\s*$/m.test(ci), "…and in the pnpm view, after the documented pnpm install");
  ok(!/run: npm audit --omit=dev --audit-level/m.test(ci) && !/run: pnpm audit --prod --audit-level/m.test(ci),
    "no bare audit step remains that would block on an approved, documented exception");
  // And the live gate agrees with this file about the register it reads.
  const v = judge([], register, NOW);
  ok(v.expired.length === 0, "the live gate's view of the register has no expired exception today");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} production-advisories-are-fixed-or-excepted: ${passed} passed, ${failed} failed`);
if (failed) { console.log("\nFailures:"); failures.forEach((f) => console.log(`  • ${f}`)); }
process.exit(failed === 0 ? 0 : 1);
