/**
 * The licensing story must be the SAME story in every place it is told.
 *
 * ExSIEM now offers two tracks: the AGPLv3 for everyone (GPLv2 until the
 * relicensing), and the optional commercial ULA (ULA.md) carrying MSSP and
 * network-service rights, support and a limited warranty. That is a
 * dual-licensing offer, and dual licensing is exactly where documentation drifts
 * into something untrue — because the commercially attractive sentence
 * ("multi-tenancy requires a licence") is the one the AGPLv3 forbids:
 *
 *   §2  "This License explicitly affirms your unlimited permission to run the
 *        unmodified Program."
 *   §10 "You may not impose any further restrictions on the exercise of the
 *        rights granted or affirmed under this License."
 *
 * So the ULA's tenant scope is its own PRICING BASIS, not a gate, and every
 * document that mentions it has to say so in the same breath. This gate holds
 * that line across ULA.md, LICENSING.md, README.md and the in-app notice, and
 * holds the product to the "contract only, no code gate" decision.
 *
 * It exists because this repository's own working agreements open with the
 * observation that a change reaching the code and one or two documents, while
 * the front door still describes the old world, is how three consecutive
 * external audits were failed.
 *
 * Run:  npx tsx tests/licensing-consistency.test.ts
 */
import { readFileSync, existsSync, readdirSync, statSync } from "fs";
import { dirname, join, relative } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; failures.push(label); console.log(`  ✗ ${label}`); }
}

const ula = read("ULA.md");
const licensing = read("LICENSING.md");
const readme = read("README.md");
const eula = read("client/src/components/EulaModal.tsx");
const license = read("LICENSE");
const contributing = read("CONTRIBUTING.md");

/** Every surface that describes the licensing model to a human. */
/**
 * Collapse runs of whitespace so an assertion cannot fail because a sentence
 * wrapped. Every check here is about WORDING, never layout; a regex that spans a
 * line break is precisely the brittleness this repo paid for twice in one day
 * (2.1191.0 and 2.1192.0 were both pins red about formatting, not behaviour).
 */
const flat = (t: string) => t.replace(/\s+/g, " ");

const SURFACES: Array<[string, string]> = [
  ["ULA.md", flat(ula)],
  ["LICENSING.md", flat(licensing)],
  ["README.md", flat(readme)],
  ["the in-app notice", flat(eula)],
];

function main() {
  console.log("\n══ licensing consistency ══");

  // ── A. the ULA exists and is a complete document ──────────────────────────
  console.log("\n── A. ULA.md ──");
  ok(existsSync(join(ROOT, "ULA.md")), "ULA.md exists at the repo root");
  ok(/ULA Version \d+\.\d+/.test(ula), "it states a version");
  for (const heading of [
    "Definitions", "Tenant scope", "MSSP grant", "Support",
    "No enforcement in the Software", "Limited warranty",
    "Termination", "two licensing tracks",
  ]) {
    ok(ula.includes(heading), `it has a "${heading}" section`);
  }

  // ── B. the AGPLv3 is offered, everywhere ───────────────────────────────────
  // The ULA is an ADDITIONAL offer. If any surface stops saying so, the product
  // has quietly become source-available and the LICENSE file is now a lie.
  // (tests/license-is-agpl-3.0.test.ts holds LICENSE to the exact AGPLv3 text.)
  console.log("\n── B. the AGPLv3 remains the default track on every surface ──");
  for (const [name, text] of SURFACES) {
    ok(/AGPLv3|GNU Affero General Public License/.test(text), `${name} offers the AGPLv3`);
  }
  ok(/GNU AFFERO GENERAL PUBLIC LICENSE/.test(license), "LICENSE is the AGPLv3 text");
  ok(/second offer, not a restriction|alternative offer, not a restriction/i.test(flat(licensing + ula)),
     "the docs frame the ULA as an additional offer rather than a restriction");

  // ── C. the sentence that would be untrue ──────────────────────────────────
  // An AGPLv3 user may run any number of tenants. No surface may claim otherwise.
  console.log("\n── C. no surface claims multi-tenancy is unavailable without a licence ──");
  const FORBIDDEN: Array<[RegExp, string]> = [
    [/multi-?tenanc?y\s+requires\s+a\s+(?:paid\s+)?licen[cs]e/i, "\"multi-tenancy requires a licence\""],
    [/requires?\s+a\s+licen[cs]e\s+to\s+run/i, "\"requires a licence to run\""],
    [/you\s+must\s+purchase\s+a\s+licen[cs]e/i, "\"you must purchase a licence\""],
    [/licen[cs]e\s+key\s+(?:is\s+)?required/i, "\"licence key required\""],
    [/unlock\s+(?:additional\s+)?tenants?/i, "\"unlock tenants\""],
  ];
  for (const [name, text] of SURFACES) {
    for (const [re, human] of FORBIDDEN) {
      ok(!re.test(text), `${name} does not claim ${human}`);
    }
  }
  // And each says the free track really does include it.
  ok(/already\s+(?:free|yours)\s+under\s+the\s+AGPLv3|ALSO\s*\n?\s*already free under the AGPLv3/i.test(flat(readme + licensing + eula)),
     "the docs state plainly that MSSP / multi-tenant use is already free under the AGPLv3");
  // …and say what the network clause does and does not reach, where a reader
  // deciding whether they need the ULA will look.
  ok(/if you modify/i.test(flat(licensing)) && /unmodified/i.test(flat(licensing)) && /Internal use/.test(licensing),
     "LICENSING.md explains when §13 applies (modified + network users) and when it does not (unmodified, internal)");

  // ── D. tenant scope is never mentioned without "nothing enforces it" ──────
  // This is the pairing that keeps the pricing basis from reading as a gate.
  console.log("\n── D. wherever tenant scope appears, so does 'nothing enforces it' ──");
  const NOT_ENFORCED = /nothing (?:in (?:this|the) software |in this repository )?(?:enforces|checks) it|does not police|no licence check|no license check|no tenant[- ]count gate|no tenant gate/i;
  // Scoped to a WINDOW around each mention, not the whole document. Matching
  // file-wide is how a gate passes while the paragraph in question says the
  // opposite: README.md alone carries thousands of words of licensing history
  // that satisfy any file-wide "no licence check" search.
  const SCOPE_MENTION = /(?:Additional Tenant|additional tenant|Licensed Tenant Capacity|licensed capacity)/gi;
  const WINDOW = 700;
  for (const [name, text] of SURFACES) {
    const hits = [...text.matchAll(SCOPE_MENTION)];
    if (!hits.length) { ok(true, `${name} does not raise tenant scope (nothing to pair)`); continue; }
    // At least one mention must sit within WINDOW characters of the disclaimer.
    const paired = hits.some((m) => {
      const from = Math.max(0, (m.index ?? 0) - WINDOW);
      return NOT_ENFORCED.test(text.slice(from, (m.index ?? 0) + WINDOW));
    });
    ok(paired, `${name} pairs tenant scope with "nothing enforces it" in the same passage`);
  }

  // ── D2. the single-tenant promise ─────────────────────────────────────────
  // The reassurance an ordinary self-hoster needs, and the one a dual-licensing
  // page is most tempted to soften over time: one tenant gets EVERYTHING, with
  // no support relationship and no capacity to buy.
  console.log("\n── D2. the default tenant is unrestricted on every surface ──");
  // Read the ACTUAL clause, not the document. §4.1 is the promise; if it is
  // softened there, the gate must go red even though §0 still says the words.
  const s41 = flat(ula).slice(flat(ula).indexOf("4.1 The Default Tenant"),
                              flat(ula).indexOf("4.2 Every Additional Tenant"));
  ok(s41.length > 200, "ULA §4.1 was located");
  ok(/every feature of the Software/i.test(s41), "ULA §4.1 itself promises every feature of the Software");
  ok(/no limit\*\* on users, roles, agents, log sources, events per second/i.test(s41),
     "…enumerates that the Default Tenant is uncapped");
  ok(/no Support requirement/i.test(s41), "…states there is no Support requirement");
  ok(/not an Additional Tenant/.test(s41), "…and that it never consumes Licensed Tenant Capacity");

  // The plain-English surfaces must carry the same promise where a reader meets it.
  for (const [name, text] of SURFACES) {
    ok(/every feature|EVERY feature/.test(text), `${name} promises every feature`);
    ok(/no support subscription|no Support requirement|Support under §6 is optional/i.test(text),
       `${name} says a single tenant needs no support subscription`);
    ok(/no (?:key|limit)/i.test(text), `${name} says no key / no limits for it`);
  }

  // ── D3. the inbound grant that makes the ULA offerable at all ─────────────
  //
  // Dual licensing only works if the publisher can license EVERY line on both
  // tracks. If CONTRIBUTING.md takes contributions AGPLv3-only while ULA.md sells
  // relief from copyleft, the ULA grants rights in code Stump Industries does
  // not own — and nothing anywhere would say so. That is the classic
  // dual-licensing hole, and it is silent, which is exactly why it needs a gate.
  console.log("\n── D3. contributions carry a commercial-licensing grant ──");
  const contribFlat = flat(contributing);
  ok(/keep (?:the |your )?copyright/i.test(contribFlat),
     "CONTRIBUTING.md still lets contributors keep their copyright");
  ok(/AGPLv3|AGPL-3\.0-only/.test(contribFlat), "…and licenses contributions to the public under the AGPLv3");
  ok(/perpetual, worldwide, non-exclusive,\s*royalty-free, irrevocable right/i.test(contribFlat)
     || /perpetual[^.]{0,120}irrevocable right/i.test(contribFlat),
     "…and grants Stump Industries an irrevocable right to license them too");
  ok(/under Stump Industries' commercial terms|including the ULA/i.test(contribFlat),
     "…explicitly covering the commercial terms / the ULA");
  ok(/Signed-off-by/.test(contributing), "…evidenced by a per-commit sign-off");
  // LICENSING.md carries the grant itself; CONTRIBUTING.md points at it.
  const licFlat = flat(licensing);
  ok(/## Contributions/.test(licensing) && /Contributor license grant/i.test(licFlat),
     "LICENSING.md carries the contributor license grant");
  ok(/AGPL-3\.0-only/.test(licFlat) && /perpetual[^.]{0,120}irrevocable right/i.test(licFlat) && /including the ExSIEM ULA/i.test(licFlat),
     "…licensing contributions AGPL-3.0-only to everyone and also under the ULA to Stump Industries");
  ok(/LICENSING\.md#contributions/.test(contributing), "CONTRIBUTING.md points at that grant");

  // The ULA must not claim more than that grant supports.
  ok(/Provenance of the grant/i.test(flat(ula)),
     "ULA.md carries a provenance clause for the §3 grant");
  ok(/as it publishes it|as published by\s*Stump Industries/i.test(flat(ula)),
     "…scoping the copyleft relief to the Software as Stump Industries publishes it");
  ok(/CONTRIBUTING\.md/.test(ula),
     "…and pointing at the inbound grant it depends on");

  // The two documents must agree that the grant exists — a change to either
  // alone is the drift this section exists to catch.
  const ulaClaimsRelief = /retain those modifications privately/i.test(flat(ula));
  const contribGrantsIt = /commercial terms|including the ULA/i.test(contribFlat);
  ok(!ulaClaimsRelief || contribGrantsIt,
     "the ULA does not sell copyleft relief without CONTRIBUTING.md granting the right to");

  // ── E. the decision: contract only, no code gate ──────────────────────────
  // The product must not have grown an enforcement path to match the document.
  console.log("\n── E. the product still enforces nothing (contract-only) ──");
  const gate = read("server/middleware/licenseGate.ts");
  ok(!/return\s+res\.status\(4\d\d\)/.test(gate), "licenseGate refuses nothing");
  const tenantWriters = ["server/routes.ts", "server/routes/productionSiem.ts"];
  const LICENCE_CHECK = /getActiveLicense|maxTenants|licenseGate|licenseService|status\(402\)/;
  for (const f of tenantWriters) {
    if (!existsSync(join(ROOT, f))) continue;
    const src = read(f);
    // Look BOTH WAYS around the write. The first version of this check only
    // scanned FORWARD from createTenant, so a guard injected on the line ABOVE
    // it — the obvious place to put one — sailed straight through.
    let clean = true, where = "";
    for (const m of src.matchAll(/createTenant\s*\(/g)) {
      const i = m.index ?? 0;
      const window = src.slice(Math.max(0, i - 600), i + 600);
      if (LICENCE_CHECK.test(window)) { clean = false; where = `near offset ${i}`; break; }
    }
    ok(clean, `${f} consults no licence within 600 chars of creating a tenant${clean ? "" : " — " + where}`);
  }
  // Payment-required is the status a licence gate would use. Nothing may answer it.
  for (const f of ["server/routes.ts", "server/routes/productionSiem.ts", "server/middleware/licenseGate.ts"]) {
    if (!existsSync(join(ROOT, f))) continue;
    ok(!/status\(402\)/.test(read(f)), `${f} never answers 402 Payment Required`);
  }
  ok(!/maxTenants/.test(read("server/licenseService.ts").replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, "")),
     "licenseService carries no maxTenants entitlement outside comments");

  // The gates that prove it end-to-end must still be present and wired.
  const ci = read(".github/workflows/ci.yml");
  for (const t of ["no-license-wall", "fresh-install-no-license", "license-support-only"]) {
    ok(existsSync(join(ROOT, `tests/${t}.test.ts`)), `tests/${t}.test.ts still exists`);
    ok(ci.includes(`tests/${t}.test.ts`), `…and is still wired into CI (${t})`);
  }

  // ── F. the in-app notice matches the documents ────────────────────────────
  console.log("\n── F. the in-app notice ──");
  const ver = eula.match(/export const EULA_VERSION = "([^"]+)"/)?.[1];
  ok(!!ver, `EULA_VERSION is declared (${ver})`);
  // Acceptance is keyed on this string, so introducing a licensing track the
  // reader was not previously told about has to re-prompt. 2.0 predates the ULA.
  ok(ver !== "2.0", "EULA_VERSION was bumped past 2.0 — a new licensing track re-prompts");
  ok(/ULA/.test(flat(eula)), "the notice tells the reader the ULA exists");
  ok(/does NOT enter you into the ULA|does not enter\s*\n?\s*you into the optional agreement/i.test(flat(eula)),
     "…and that accepting the notice does not enter them into it");

  // ── G. no surface still carries the pre-ULA claim ─────────────────────────
  console.log("\n── G. the superseded claim is gone ──");
  ok(!/no\s+licen[cs]e\s+to\s+obtain/i.test(flat(licensing)),
     "LICENSING.md no longer says there is no licence to obtain (there is now one to buy)");
  ok(/never need a key|no key/i.test(flat(licensing)),
     "…while still saying you never NEED a key, which is the part that stayed true");
  ok(!/The only paid ExSIEM offering is/.test(flat(readme + licensing)),
     "no surface still says hosting is the ONLY paid offering");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  licensing consistency: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n  - " + failures.join("\n  - "));
    console.log("\nA licensing model told two different ways is told wrong at least once.");
    process.exit(1);
  }
  console.log("\n✅ The AGPLv3 and the ULA are described the same way everywhere, and nothing enforces either.");
}

main();
