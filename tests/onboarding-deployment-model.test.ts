/**
 * The wizard has to believe the answer it just asked for.
 *
 * A Build 60 engineer setting up an INTERNAL security operations centre selected
 * "Enterprise Security" on the industry step. The wizard carried on describing
 * the deployment as an MSSP setup: "Tell us about your MSSP business", a welcome
 * promising to connect "your first clients", and a "Number of Clients" field
 * whose smallest option is 1-10 — for an organisation with no external clients
 * at all. Both Build 60 documents raised it; the worklog put it plainly: "An
 * internal security organization must choose 1–10 clients despite having no
 * external clients."
 *
 * The specific defect is not the vocabulary, it is that the form offered NO TRUE
 * ANSWER. A required-looking field with no correct option can only be left blank
 * or filled in wrongly, and either way the platform learns nothing from it while
 * telling the operator this product was not built for them.
 *
 * The industry select already knows which model this is. Everything downstream
 * now reads it, and the internal-SOC path gets an option that is true of them.
 *
 * Usage: npx tsx tests/onboarding-deployment-model.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const page = readFileSync(join(ROOT, "client/src/pages/onboarding.tsx"), "utf8");

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (cond: any, msg: string) => {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
};

async function main(): Promise<void> {
  console.log("\n=== the wizard reads the deployment model the operator chose ===");
  {
    ok(/function isServiceProvider\(industry\?: string\): boolean \{[\s\S]{0,140}industry === "mssp" \|\| industry === "consulting"/.test(page),
      "one predicate decides it, from the industry select that already exists");
    // Both of the non-provider industries the select offers must land on the
    // internal path — "government" is a public-sector internal SOC, not an MSSP.
    for (const v of ["enterprise", "government", "other"]) {
      ok(new RegExp(`SelectItem value="${v}"`).test(page), `    the industry select still offers "${v}"`);
    }
    ok(!/isServiceProvider[\s\S]{0,140}"enterprise"/.test(page),
      "…and enterprise is NOT treated as a service provider");
  }

  console.log("\n=== an internal SOC gets an answer that is true of it ===");
  {
    ok(/<SelectItem value="internal-soc">Single organization — no external clients<\/SelectItem>/.test(page),
      "the client-count field offers 'no external clients' — the option that was missing");
    ok(/serviceProvider \? "Number of Clients" : "Monitored Business Units"/.test(page),
      "…and the field is labelled in the operator's own terms");
    ok(/2-10 business units/.test(page),
      "…with the remaining ranges starting where the single-organization option leaves off, not overlapping it");
    ok(/A single-organization SOC needs only one\./.test(page),
      "…and the helper text says what the answer means for tenancy");
    ok(/serviceProvider \? \(\s*<>[\s\S]{0,400}1-10 clients[\s\S]{0,400}<\/>\s*\) : \(/.test(page),
      "…while a real MSSP still sees the client ranges unchanged");
  }

  console.log("\n=== and the surrounding copy stops asserting a business model ===");
  {
    ok(!/Tell us about your MSSP business/.test(page),
      "the step list no longer calls every deployment an MSSP business");
    // "connecting your first clients" survives — but only on the branch that is
    // talking to an actual service provider.
    const clientPromises = page.split("\n").filter((l) => /connecting your first clients/.test(l));
    ok(clientPromises.length === 1 && /^\s*\? "Let's get your managed security platform/.test(clientPromises[0]),
      "…and 'connecting your first clients' survives only on the service-provider branch");
    ok(/connecting your first log sources/.test(page),
      "…offering the internal SOC the thing it will actually connect");
    ok(/serviceProvider \? "Company Information" : "Organization Information"/.test(page),
      "the heading follows the model");
    ok(/serviceProvider \? "Company Name \*" : "Organization Name \*"/.test(page),
      "…as does the name field, down to its placeholder");
    ok(/e\.g\., Northstar Engineering/.test(page),
      "…which now suggests an organisation, not only an MSSP brand");
    ok(/Add the networks and assets you monitor/.test(page) && !/Add your client networks and assets/.test(page),
      "the assets step asks about monitored networks rather than client networks");
    ok(/serviceProvider \? "Built for MSSPs" : "Isolated business units"/.test(page),
      "…and the multi-tenant pitch means something to both readers");

    // The MSSP framing is not erased — it is correct for the customers it
    // describes, and this must not turn into the opposite bug.
    ok(/<SelectItem value="mssp">Managed Security Service Provider<\/SelectItem>/.test(page),
      "control: MSSP is still an industry a customer can choose");
    ok(/managed security platform set up/.test(page),
      "control: …and still gets its own welcome copy");
    ok(/Each client becomes an isolated tenant/.test(page),
      "control: …and its own explanation of tenancy");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} onboarding-deployment-model: ${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
