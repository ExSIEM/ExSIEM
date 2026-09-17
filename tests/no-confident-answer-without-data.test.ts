/**
 * Four places that answered confidently without the data to answer at all.
 *
 * EXECUTIVE RISK. buildRiskSummary initialised alert counts, log volume and
 * detection coverage to 0, wrapped each query in a catch whose whole body was
 * the comment "gracefully skip", then computed a risk score from those zeroes,
 * awarded a letter grade, estimated a breach cost and returned HTTP 200.
 * Measured by renaming the tables out from under it: an unreadable `alerts`
 * table produced **200, grade A, risk score 0** — a board briefing to match. The
 * weekly-trend fallback separately invented a week of history as a decay curve
 * off the current score, with incidents: 0 on every day, rendered as a chart of
 * a week nobody measured. The same file had already learned this once, for MTTD
 * and MTTR; the three inputs that feed the score kept their zeros.
 *
 * SSRF POLICY. EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS returned true before any
 * check ran, so a deployment that enabled it for an on-prem Splunk also accepted
 * http://169.254.169.254/ — and safeFetchJson dropped the connect-time resolver
 * entirely under the same flag, removing the DNS-rebinding control from exactly
 * the deployments that had widened the policy. Measured: with the flag set, all
 * three cloud metadata endpoints were ALLOWED before, blocked after, while both
 * intended RFC1918 targets still connect.
 *
 * FLAG CONSISTENCY. WEBHOOK_ALLOW_PRIVATE let a private webhook be SAVED while
 * send time called a public-only check that ignored the flag, so it saved and
 * never delivered; EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS was honoured at EDR
 * poll time but not by create/update/test, so the documented switch could not
 * get a collector configured.
 *
 * TENANT READINESS. POST /api/tenants launched five baseline seeds
 * fire-and-forget, each with a .catch that logged a warning, then returned 201.
 * A transient error left a tenant the API had called a success with no RBAC
 * roles — and in MSSP automation the caller's next request assigns a role.
 *
 * Usage: npx tsx tests/no-confident-answer-without-data.test.ts
 */
import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { randomBytes } from "crypto";
import { readRouteSource } from "./_route-source";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const stripCode = (src: string) =>
  src.replace(/\/\*[\s\S]*?\*\//g, "").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
const readCode = (p: string) => stripCode(read(p));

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
  const exec = readCode("server/executiveRiskRoutes.ts");
  // The route corpus: the EDR handlers and isAllowedFetchUrl() no longer share
  // one file (server/routes/shared.ts holds the guard), and they will keep moving.
  const routes = stripCode(readRouteSource());

  console.log("\n=== a required risk input that cannot be read is not a zero ===");
  {
    ok(/export class RiskDataUnavailable extends Error/.test(exec),
      "an unreadable input has a type of its own");
    for (const input of ["alert-counts", "log-volume", "detection-coverage"]) {
      ok(new RegExp(`throw new RiskDataUnavailable\\("${input}", e\\)`).test(exec),
        `    the ${input} query propagates instead of leaving its variable at 0`);
    }
    ok(!/catch \(_e\) \{ \/\* gracefully skip/.test(read("server/executiveRiskRoutes.ts")),
      "…and no 'gracefully skip' catch remains over a required input");
    ok(/status\(503\)[\s\S]{0,220}dataAvailable: false/.test(exec),
      "the summary route answers 503 with an explicit unavailable state");
    ok(/unavailableInput: err\.input/.test(exec),
      "…naming which input, so the operator knows what to fix");
    ok(/This is not a low-risk result/.test(exec),
      "…and says outright that this is not a low-risk result");
  }

  console.log("\n=== …and the board briefing refuses rather than guesses ===");
  {
    ok(!/buildRiskSummary\(tenantId\)\.catch\(\(\) => \(\{\}\)\)/.test(exec),
      "the report no longer swallows a failed summary into an empty object");
    ok(!/summary\.securityPostureGrade \?\? "C"/.test(exec) && !/\?\? "\$0\.21M"/.test(exec),
      "…so the grade-C / $0.21M defaults can no longer be printed as measurement");
    ok(/SECURITY POSTURE EXECUTIVE BRIEFING — NOT AVAILABLE/.test(exec),
      "an unavailable briefing says so in its title");
    ok(/No grade, risk score, breach probability or financial exposure is shown/.test(exec),
      "…and shows none of the numbers it could not measure");
  }

  console.log("\n=== an unmeasured series is empty, not synthesised ===");
  {
    ok(/weeklyTrend\.length = 0;/.test(exec),
      "a failed weekly-trend query yields no trend");
    ok(!/const fraction = \(6 - i\) \/ 6;/.test(exec),
      "…rather than a decay curve invented from the current score");
  }

  console.log("\n=== private outbound targets never include cloud metadata ===");
  {
    const guard: any = await import("../server/lib/ssrfGuard");
    const saved = process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS;
    try {
      process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";
      for (const meta of [
        "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/latest/meta-data/",
      ]) {
        ok((await guard.isPublicFetchUrlSafe(meta)) === false,
          `    blocked with the private flag ON: ${meta.slice(0, 52)}…`);
      }
      // …while the thing the flag exists for still works.
      for (const priv of ["http://10.0.0.5:8088/services/collector", "https://192.168.1.20:9200/"]) {
        ok((await guard.isPublicFetchUrlSafe(priv)) === true,
          `    still reachable, which is the point of the flag: ${priv}`);
      }
      ok(typeof guard.privateOutboundAllowed === "function" && guard.privateOutboundAllowed() === true,
        "one shared policy answers the question for every caller");
    } finally {
      if (saved === undefined) delete process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS;
      else process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = saved;
    }

    const src = readCode("server/lib/ssrfGuard.ts");
    ok(!/if \(process\.env\.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS === "true"\) return true;/.test(src),
      "the flag no longer short-circuits every check");
    ok(/lookup: allowPrivate \? guardedLookupMetadataOnly : guardedLookup,/.test(src),
      "…and the socket keeps a resolver guard under the flag, so rebinding is still refused");
  }

  console.log("\n=== the same URL decision at config time and at run time ===");
  {
    const integ = readCode("server/integrationService.ts");
    ok(/if \(!privateOutboundAllowed\(\) && !isAllowedWebhookUrl\(raw\)\) return false;/.test(integ),
      "webhook SEND honours the flag its create route already honoured");
    ok(/isAllowedFetchUrl\(String\(body\.baseUrl\), undefined, true\)/.test(routes),
      "EDR create/update/test honour the flag the poller already honoured");
    ok((routes.match(/isAllowedFetchUrl\(String\(body\.baseUrl\), undefined, true\)/g) ?? []).length === 3,
      `…on all three of them  [${(routes.match(/isAllowedFetchUrl\(String\(body\.baseUrl\), undefined, true\)/g) ?? []).length}]`);
    ok(/allowPrivateIntegration && privateOutboundAllowed\(\)\) return !isMetadataHost\(h\)/.test(routes),
      "…and that path still blocks metadata");
  }

  console.log("\n=== 'created' and 'ready' are different claims ===");
  {
    ok(/const provisioningFailed: string\[\] = \[\];/.test(routes),
      "tenant creation tracks which required baselines succeeded");
    ok(/try \{ await run\(\); \} catch \(e: any\) \{\s*provisioningFailed\.push\(name\);/.test(routes),
      "…awaiting each one rather than launching it");
    ok(/ready: provisioningFailed\.length === 0/.test(routes),
      "…and the 201 body reports readiness as a measurement");
    ok(/pending: contentSeeds\.map/.test(routes),
      "…with the still-running content seeds named rather than assumed");
    ok(!/seedDefaultRoles\(tenant\.id\)\.catch\(/.test(routes),
      "the required RBAC seed is no longer fire-and-forget");
  }

  console.log("\n=== coverage counts what an engine runs ===");
  {
    // detection_rules is a content/authoring table: the pipeline compiles
    // correlation_rules, the agents use agent_detection_rules, and nothing
    // evaluates detection_rules against a log. Every tenant is seeded with six
    // enabled rows, so counting them credited a brand-new tenant with six rules
    // of detection posture that had never examined an event.
    const zt = readCode("server/zeroTrustEngine.ts");
    const rg = readCode("server/reportGenerator.ts");
    ok(/FROM correlation_rules WHERE tenant_id = \$\{tenantId\} AND is_enabled = true/.test(zt),
      "Zero Trust posture counts correlation_rules");
    ok(!/FROM detection_rules/.test(zt), "…and no longer counts the unevaluated table");
    ok(/FROM correlation_rules\s*\n\s*WHERE tenant_id = \$\{tenantId\} AND is_enabled = true/.test(rg),
      "the compliance report counts correlation_rules");
    ok(!/FROM detection_rules/.test(rg), "…and no longer counts the unevaluated table");
    ok(/union\\\\s\+all\?\\\\s\*select/.test(routes) || /union\\s\+all\?\\s\*select/.test(readRouteSource()),
      "the seeded SQLi baseline matches attack syntax, not the word SELECT");
    ok(!/operator: "contains", value: "SELECT"/.test(routes),
      "…and the `contains SELECT` rule is gone");
    ok(!/conditions: \[\{ field: "category", operator: "equals", value: "auth" \}\], threshold: 5/.test(routes),
      "the brute-force baseline no longer counts five successful logins");
  }

  console.log(`\n${failed === 0 ? "✅" : "❌"} no-confident-answer-without-data: ${passed} passed, ${failed} failed`);
  if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
  process.exit(failed === 0 ? 0 : 1);
}

main().catch((e) => { console.error(e); process.exit(1); });
