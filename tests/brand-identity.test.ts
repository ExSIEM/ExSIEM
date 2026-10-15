/**
 * Product and vendor identity must be consistent, and must not be confused with
 * each other.
 *
 * Two names, two jobs:
 *   - PRODUCT ("ExSIEM") names the software.
 *   - VENDOR ("Stump Industries, LLC") names the company that publishes it.
 *
 * Before this, the vendor appeared in exactly one file in the repository —
 * LICENSE — and every field whose spec says "the organisation that makes this
 * product" carried the product name instead:
 *
 *     product: { name: "ExSIEM", vendor_name: "ExSIEM" }          // OCSF
 *     ["CEF:0", "ExSIEM", "ExSIEM", "1.0", …]                     // CEF Device Vendor
 *     ["LEEF:1.0", "ExSIEM", "ExSIEM", "1.0", …]                  // LEEF Vendor
 *     © {currentYear} ExSIEM. All rights reserved.                // UI footer
 *
 * So ExSIEM announced itself downstream as its own vendor, the copyright was
 * asserted by a product rather than a legal entity, and `package.json` named no
 * author at all. This pins both names to `shared/brand.ts`, checks the surfaces
 * that must carry each, and — most importantly — checks that the two are not
 * interchangeable: a vendor field holding the product name fails here.
 *
 * Pure/static: no DB, no network. Runs in the unit job.
 * Usage: npx tsx tests/brand-identity.test.ts
 */
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
import {
  BRAND_PRODUCT, BRAND_VENDOR, BRAND_VENDOR_SHORT, BRAND_COPYRIGHT_SINCE,
  BRAND_COPYRIGHT_UNTIL, BRAND_COPYRIGHT_NOTICE, BRAND_ATTRIBUTION, BRAND_LICENSE,
  BRAND_HASHTAG, brandCopyright,
} from "../shared/brand";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");

console.log("\n=== the two names are distinct, and neither is empty ===");
{
  ok(BRAND_PRODUCT === "ExSIEM", `the product is ExSIEM (${BRAND_PRODUCT})`);
  ok(BRAND_VENDOR === "Stump Industries, LLC", `the vendor is Stump Industries, LLC (${BRAND_VENDOR})`);
  ok(BRAND_VENDOR !== BRAND_PRODUCT,
    "the vendor is not the product — the whole class of defect here is substituting one for the other");
  ok(BRAND_VENDOR.includes(BRAND_VENDOR_SHORT) && BRAND_VENDOR_SHORT !== BRAND_VENDOR,
    "the short form is a prefix of the legal name, not a second spelling of it");
  ok(BRAND_ATTRIBUTION.includes(BRAND_PRODUCT) && BRAND_ATTRIBUTION.includes(BRAND_VENDOR),
    "the attribution string names both");
}

console.log("\n=== the copyright notice is pinned to LICENSE, not to the wall clock ===");
{
  // THE NOTICE LIVES IN NOTICE, NOT IN LICENSE, and that is not a preference.
  // Measured with licensee 10.1.0 — the gem behind GitHub's About sidebar, SPDX
  // scanners and distribution packaging — the canonical GPL-2.0 text alone
  // scores 100.00% against GPL-2.0; the same text with this notice above it
  // scores 95.56% against a 98% threshold and the project reports as "Other".
  // So LICENSE holds the licence and nothing else, and NOTICE is the file the
  // owner edits. Extending the range still means editing both NOTICE and
  // shared/brand.ts.
  const notice = read("NOTICE");
  ok(notice.includes(BRAND_COPYRIGHT_NOTICE),
    `NOTICE carries the notice verbatim ("${BRAND_COPYRIGHT_NOTICE}") — extending the range means editing both`);
  {
    // …and LICENSE stays machine-readable, which is what put the notice here.
    const license = read("LICENSE");
    ok(/^\s*GNU GENERAL PUBLIC LICENSE\s*$/m.test(license.split("\n").slice(0, 2).join("\n")),
      "LICENSE opens with the licence heading — no preamble above it, or the detector refuses the file");
    const vendorProse = ["ExSIEM", BRAND_VENDOR, "exsiem.com", "paid services"].filter((t) => license.includes(t));
    ok(vendorProse.length === 0,
      `LICENSE carries the licence and nothing else (found: ${vendorProse.join(", ") || "nothing"})`);
  }
  ok(BRAND_COPYRIGHT_UNTIL >= BRAND_COPYRIGHT_SINCE, "the range does not run backwards");
  ok(brandCopyright() === `© ${BRAND_COPYRIGHT_SINCE}–${BRAND_COPYRIGHT_UNTIL} ${BRAND_VENDOR}`,
    `the default UI copyright matches the pinned range (${brandCopyright()})`);
  // A live year from the client must never produce a range that starts after
  // first publication or ends before it.
  ok(brandCopyright(1999) === `© ${BRAND_COPYRIGHT_SINCE} ${BRAND_VENDOR}`,
    "a year before first publication collapses to the first year, it does not invert the range");
  ok(brandCopyright(2099).endsWith(BRAND_VENDOR) && brandCopyright(2099).includes(`${BRAND_COPYRIGHT_SINCE}–2099`),
    "a later year extends the range");
  ok(brandCopyright(NaN) === brandCopyright(), "a non-finite year falls back rather than rendering NaN at a customer");
  ok(!/\d{4}–\d{4}/.test(brandCopyright(BRAND_COPYRIGHT_SINCE)),
    "the first year alone renders as one year, not a degenerate 2024–2024 range");
}

console.log("\n=== interchange formats get the VENDOR in the vendor field ===");
{
  // OCSF: metadata.product.vendor_name is "the name of the vendor of the product".
  const ocsf = read("server/ocsf.ts");
  ok(/vendor_name: BRAND_VENDOR/.test(ocsf) && !/vendor_name: "ExSIEM"/.test(ocsf),
    "ocsf.ts: metadata.product.vendor_name is the company, not the product");
  ok(/name: BRAND_PRODUCT/.test(ocsf), "ocsf.ts: …and metadata.product.name is still the product");

  // CEF header: CEF:Version|Device Vendor|Device Product|Device Version|…
  // LEEF header: LEEF:Version|Vendor|Product|Version|EventID
  const otlp = read("server/otlpExporter.ts");
  ok(/\["CEF:0", cefHeader\(BRAND_VENDOR\), cefHeader\(BRAND_PRODUCT\)/.test(otlp),
    "otlpExporter.ts: the CEF Device Vendor field is the company and Device Product is the product");
  ok(/\["LEEF:1\.0", leefHeader\(BRAND_VENDOR\), leefHeader\(BRAND_PRODUCT\)/.test(otlp),
    "otlpExporter.ts: the LEEF Vendor field is the company and Product is the product");
  ok(!/"CEF:0", "ExSIEM", "ExSIEM"/.test(otlp) && !/"LEEF:1\.0", "ExSIEM", "ExSIEM"/.test(otlp),
    "…and neither header names the product twice");
  // The vendor is interpolated into a pipe-delimited header, so it goes through
  // the same escaper as every other header field even though it has no pipe today.
  ok(!/\["CEF:0", BRAND_VENDOR/.test(otlp) && !/\["LEEF:1\.0", BRAND_VENDOR/.test(otlp),
    "the vendor is escaped for the header, not spliced in raw");
}

console.log("\n=== the running export actually emits it ===");
{
  // Static checks above can be satisfied by dead code; render a real record.
  const { alertToCef, alertToLeef } = await import("../server/otlpExporter");
  const { toOcsf } = await import("../server/ocsf");
  const alert = { ruleId: "r-1", ruleName: "Test", severity: "high", message: "m", timestamp: "2026-01-01T00:00:00.000Z" };

  const cef = alertToCef(alert as any).split("|");
  ok(cef[1] === BRAND_VENDOR && cef[2] === BRAND_PRODUCT,
    `an emitted CEF record carries vendor then product (${cef.slice(0, 3).join("|")})`);
  const leef = alertToLeef(alert as any).split("|");
  ok(leef[1] === BRAND_VENDOR && leef[2] === BRAND_PRODUCT,
    `an emitted LEEF record carries vendor then product (${leef.slice(0, 3).join("|")})`);

  const ev: any = toOcsf({ id: "l-1", message: "m", source: "s", category: "authentication", severity: "high" } as any);
  ok(ev?.metadata?.product?.vendor_name === BRAND_VENDOR,
    `an emitted OCSF event names the company as vendor (${ev?.metadata?.product?.vendor_name})`);
  ok(ev?.metadata?.product?.name === BRAND_PRODUCT,
    `…and the product as the product (${ev?.metadata?.product?.name})`);
}

console.log("\n=== package metadata identifies the publisher ===");
{
  const pkg = JSON.parse(read("package.json"));
  ok(pkg.author === BRAND_VENDOR, `package.json author is the vendor (${pkg.author})`);
  ok(pkg.license === BRAND_LICENSE, `package.json license matches the brand constant (${pkg.license})`);
  ok(typeof pkg.description === "string" && pkg.description.includes(BRAND_PRODUCT),
    "package.json carries a description naming the product");
  ok(!!pkg.repository?.url && !!pkg.bugs?.url && !!pkg.homepage,
    "package.json points at the repository, issue tracker and homepage");
}

console.log("\n=== the operator-facing surfaces carry the publisher ===");
{
  // The copyright in the UI belongs to a legal entity. It used to read
  // "© {year} ExSIEM. All rights reserved." — a product asserting copyright.
  const footer = read("client/src/components/BrandFooter.tsx");
  ok(/brandCopyright\(currentYear\)/.test(footer) && !/© \{currentYear\} ExSIEM/.test(footer),
    "BrandFooter: the copyright is the vendor's, rendered from the shared helper");
  ok(/BRAND_VENDOR/.test(footer), "BrandFooter: the footer names the publisher");
  ok(/BRAND_PRODUCT/.test(footer) && !/>\s*ExSIEM\s*</.test(footer),
    "BrandFooter: the product name comes from the constant, not a literal");

  // The Free Software Notice is the copy a user is asked to accept, and GPLv2 §1
  // expects a distributed copy to carry an appropriate copyright notice.
  const eula = read("client/src/components/EulaModal.tsx");
  ok(/\$\{brandCopyright\(\)\}/.test(eula) && /\$\{BRAND_VENDOR\}/.test(eula),
    "EulaModal: the notice names the copyright holder");
  // Bumped to 3.0 when the ULA landed. The pin's rule is unchanged and is the
  // point: a COSMETIC edit must not re-prompt every user, so attribution did not
  // bump it — but §4 of the notice introduces a second licensing track the
  // reader was never told about, and that is a change of terms. Re-prompting is
  // correct here. See tests/licensing-consistency.test.ts §F.
  ok(/export const EULA_VERSION = "3\.0"/.test(eula),
    "EULA_VERSION is 3.0 — bumped for the ULA section, which IS a change of terms");

  const html = read("client/index.html");
  ok(html.includes(`content="${BRAND_VENDOR}"`), "index.html declares the author meta");
  ok(/name="copyright"/.test(html) && html.includes(BRAND_COPYRIGHT_NOTICE),
    "index.html declares the copyright meta, matching LICENSE");
  ok(html.includes(`<title>${BRAND_PRODUCT}`), "index.html still titles the page with the product");
}

console.log("\n=== the documentation attributes the work ===");
{
  for (const [file, what] of [
    ["README.md", "the front door"],
    ["LICENSING.md", "the licensing explainer"],
    ["CONTRIBUTING.md", "the contribution guide"],
    ["SECURITY.md", "the disclosure policy"],
  ] as const) {
    ok(read(file).includes(BRAND_VENDOR), `${file} names the publisher (${what})`);
  }
  const readme = read("README.md");
  ok(readme.includes(BRAND_COPYRIGHT_NOTICE), "README carries the same copyright notice as LICENSE");
}

console.log("\n=== nothing re-hardcodes either name behind the constants' back ===");
{
  // The vendor must not appear as a bare literal outside the files that are
  // allowed to spell it: the brand module, LICENSE, prose docs, and this test.
  const CODE = [
    "server/ocsf.ts", "server/otlpExporter.ts",
    "client/src/components/BrandFooter.tsx", "client/src/components/EulaModal.tsx",
  ];
  for (const f of CODE) {
    const body = read(f).replace(/^\s*\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
    ok(!body.includes(`"${BRAND_VENDOR}"`) && !body.includes(`'${BRAND_VENDOR}'`),
      `${f}: the vendor comes from shared/brand.ts, never a re-typed literal`);
  }
  // shared/brand.ts is the one module allowed to write either name.
  const brand = read("shared/brand.ts");
  ok(brand.includes(`"${BRAND_VENDOR}"`) && brand.includes(`"${BRAND_PRODUCT}"`),
    "shared/brand.ts is where both names are defined");
}

console.log("\n=== the house tag is present, and stays out of the two places it must not go ===");
{
  ok(BRAND_HASHTAG === "#StumpIndustriesLLC;)", `the tag is defined once (${BRAND_HASHTAG})`);

  // Present: it should genuinely be sprinkled around, not declared and unused.
  const { readdirSync, statSync } = await import("fs");
  const walk = (dir: string, out: string[] = []): string[] => {
    for (const e of readdirSync(join(ROOT, dir))) {
      const rel = `${dir}/${e}`;
      if (e === "node_modules" || e.startsWith(".")) continue;
      if (statSync(join(ROOT, rel)).isDirectory()) walk(rel, out);
      else if (/\.(ts|tsx|js)$/.test(e)) out.push(rel);
    }
    return out;
  };
  const sources = [...walk("server"), ...walk("shared"), ...walk("client/src"), ...walk("agent")];
  const tagged = sources.filter((f) => read(f).includes(BRAND_HASHTAG));
  // DOCUMENTATION, and it says so: the hashtag lives in comment headers by
  // design, so this assertion is ABOUT the comments. Stripping them is meant
  // to break it; that is the subject, not a defect.
  ok(tagged.length >= 150, `documentation: the tag is carried in the source header comments (${tagged.length} files)`);
  ok(read("client/src/components/BrandFooter.tsx").includes("BRAND_HASHTAG"),
    "…and rendered in the UI footer from the constant, not re-typed");
  ok(/log\(`\$\{BRAND_PRODUCT\} — \$\{BRAND_VENDOR\} \$\{BRAND_HASHTAG\}`\)/.test(read("server/index.ts")),
    "…and on the boot line");

  // ── Guard 1: never in a machine-read wire field. ──────────────────────────
  // A customer's SIEM parses these. Render real records and prove the tag is
  // absent from every byte of them — a source grep would miss an interpolation.
  const { alertToCef, alertToLeef, alertsToWebhookPayload, alertsToHecPayload, alertsToOtlpLogs } =
    await import("../server/otlpExporter");
  const { toOcsf } = await import("../server/ocsf");
  const a = { ruleId: "r-1", ruleName: "Test", severity: "high", message: "m", tenantId: "t1",
              timestamp: "2026-01-01T00:00:00.000Z" };
  const emitted: Array<[string, string]> = [
    ["CEF record", alertToCef(a as any)],
    ["LEEF record", alertToLeef(a as any)],
    ["webhook JSON batch", JSON.stringify(alertsToWebhookPayload([a as any], "json"))],
    ["webhook CEF batch", String(alertsToWebhookPayload([a as any], "cef"))],
    ["webhook LEEF batch", String(alertsToWebhookPayload([a as any], "leef"))],
    ["Splunk HEC batch", String(alertsToHecPayload([a as any], {} as any))],
    ["OTLP logs batch", JSON.stringify(alertsToOtlpLogs([a as any]))],
    ["OCSF event", JSON.stringify(toOcsf({ id: "l-1", message: "m", source: "s",
      category: "authentication", severity: "high" } as any))],
  ];
  for (const [what, wire] of emitted) {
    ok(!wire.includes(BRAND_HASHTAG) && !wire.includes("StumpIndustries"),
      `no house tag anywhere in an emitted ${what} — downstream parsers read this`);
  }

  // ── Guard 2: never in legal text. ─────────────────────────────────────────
  ok(!read("LICENSE").includes(BRAND_HASHTAG), "no house tag in LICENSE");
  ok(!read("NOTICE").includes(BRAND_HASHTAG), "…nor in NOTICE, which is the Free Software Notice");
  const eula = read("client/src/components/EulaModal.tsx");
  const eulaText = eula.slice(eula.indexOf("const EULA_TEXT"), eula.indexOf("export function") >>> 0 || eula.length);
  ok(!eulaText.includes(BRAND_HASHTAG),
    "no house tag in the Free Software Notice — a copyright notice is not the place for a joke");
  ok(!BRAND_COPYRIGHT_NOTICE.includes(BRAND_HASHTAG) && !brandCopyright().includes(BRAND_HASHTAG),
    "…nor in the copyright strings themselves");
  ok(JSON.parse(read("package.json")).author === BRAND_VENDOR,
    "…nor in the package author, which registries and SBOM tools read");
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("\nFailures:\n  - " + fails.join("\n  - ")); process.exit(1); }
process.exit(0);
