/**
 * B41 audit — the five confirmed findings stay closed.
 *
 * P1-01  deploy/ai-service fabricated structured threat findings: threat_level
 *        always "medium", confidence always 0.7, the indicator always the
 *        literal 192.168.1.100, recommendations fixed strings — identical
 *        "evidence" for unrelated inputs. Now: the model is instructed to
 *        answer strict JSON, the answer is schema-validated, and anything
 *        malformed fails CLOSED (available=false, no indicators) instead of
 *        inventing analysis. (Behavioral IOC coverage lives in
 *        ioc-global-detection-count; the Python service's runtime deps are not
 *        part of this repo's test environment, so its mechanism is pinned at
 *        source.)
 * P2-01  global IOC (tenant_id IS NULL) hits never updated detection
 *        telemetry — pinned here at source; proven live by
 *        tests/ioc-global-detection-count.test.ts (6/6).
 * P3-01  the purple-team 202 lacked the run identifier the client needs to
 *        poll — the route now allocates runId synchronously and returns
 *        {runId, status, pollUrl}.
 * P3-02  tests imported winston-transport without declaring it — now an
 *        explicit dependency, so strict pnpm clean installs resolve it.
 * P4-01  the deb postinst's sd_booted() marker is injectable
 *        (EXSIEM_SYSTEMD_MARKER_DIR, defaulting to /run/systemd/system), so
 *        the no-systemd branch is faithfully testable on a systemd host.
 *
 * Run: npx tsx tests/b41-audit-findings.test.ts
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");

console.log("=== P1-01: the AI service extracts, validates, and fails closed ===");
{
  const py = read("deploy/ai-service/main.py");
  // The literal may legitimately appear as sample INPUT (the /models/test
  // endpoint's example auth logs) — what must be gone is the fabricated
  // OUTPUT: a ThreatIndicator constructed from the hardcoded value.
  ok(!/value="192\.168\.1\.100"/.test(py), "no ThreatIndicator is constructed from the hardcoded literal");
  ok(!/threat_level = "medium"\s*#/.test(py) && !/confidence_score = 0\.7\s*#/.test(py),
    "the fabricated fixed severity/confidence are gone");
  ok(/_parse_model_analysis\(analysis_text\)/.test(py) && /model_validate_json/.test(py),
    "the model response is parsed and pydantic-validated against a strict schema");
  ok(/_VALID_THREAT_LEVELS = \{"low", "medium", "high", "critical"\}/.test(py),
    "threat_level is constrained to the documented ladder");
  ok(/available = False[\s\S]{0,200}threat_level = "unknown"[\s\S]{0,200}threat_indicators = \[\]/.test(py),
    "failed extraction fails CLOSED: available=false, unknown level, NO indicators");
  ok(/Respond with ONLY a JSON object/.test(py) && /never invent values/.test(py),
    "the prompt demands strict JSON and forbids invented indicators");
  ok(/available: bool = True/.test(py), "AnalysisResult declares the available flag consumers key on");
}

console.log("\n=== P2-01: global IOC telemetry updates by matched scope ===");
{
  const rp = read("server/realtimePipeline.ts");
  // Since the coalescing refactor the matched row's tenant is captured at
  // enqueue (queueIocDetectionBump(matchedIoc.tenantId || null, …)) and the
  // flush scopes its UPDATE by that queued tenant — same matched-row semantics,
  // carried through the buffer as b.tenantId.
  ok(/queueIocDetectionBump\(matchedIoc\.tenantId \|\| null/.test(rp)
     && /b\.tenantId \? sql`tenant_id = \$\{b\.tenantId\}` : sql`tenant_id IS NULL`/.test(rp),
    "the detection_count bump scopes by the MATCHED row (tenant_id IS NULL for global hits)");
  ok(!/SET detection_count[\s\S]{0,120}WHERE tenant_id = \$\{tenantId\}/.test(rp),
    "the old event-tenant predicate (which a NULL-tenant row can never satisfy) is gone");
}

console.log("\n=== P3-01: the purple-team 202 carries the poll identity ===");
{
  const routes = read("server/purpleTeamRoutes.ts");
  // Bounded gap, not adjacency: B48-UI-P1-04 inserted the durable
  // createRunRecord await between allocation and hand-off, which is exactly
  // the kind of correct change this invariant must survive. The facts pinned
  // are unchanged — runId is allocated synchronously and handed to the engine.
  ok(/const runId = randomUUID\(\);[\s\S]{0,600}?const simulationPromise = runSimulation\(tenantId, resolvedIds, \{ dryRun, delayMs, runId \}\)/.test(routes),
    "the route allocates runId synchronously and hands it to the engine");
  ok(/res\.status\(202\)\.json\(\{\s*\n\s*runId,\s*\n\s*status: "running",\s*\n\s*pollUrl: `\/api\/purple-team\/runs\/\$\{runId\}`/.test(routes),
    "the 202 body returns runId, status and the exact pollUrl");
  const engine = read("server/purpleTeamEngine.ts");
  ok(/runId\?: string/.test(engine) && /options\.runId \?\? randomUUID\(\)/.test(engine),
    "the engine honors a caller-allocated runId");
}

console.log("\n=== P3-02: winston-transport is a declared dependency ===");
{
  const pkg = JSON.parse(read("package.json"));
  const declared = pkg.dependencies?.["winston-transport"] ?? pkg.devDependencies?.["winston-transport"];
  ok(!!declared, `package.json declares winston-transport (${declared}) — strict pnpm installs resolve the test's direct import`);
  const lock = JSON.parse(read("package-lock.json"));
  ok(!!lock.packages?.["node_modules/winston-transport"], "…and the lockfile carries it");
}

console.log("\n=== P4-01: the postinst systemd marker is injectable for tests ===");
{
  const inst = read("server/agentInstaller.ts");
  ok(/EXSIEM_SYSTEMD_MARKER_DIR:-\/run\/systemd\/system/.test(inst),
    "postinst reads EXSIEM_SYSTEMD_MARKER_DIR with the real sd_booted() path as default");
  ok(/\[ ! -d "\$SD_MARKER" \]/.test(inst), "…and the branch tests the injectable marker");
  const t = read("tests/deb-postinst-failure-semantics.test.ts");
  ok(/EXSIEM_SYSTEMD_MARKER_DIR: sdDir/.test(t) && !/createdSdDir/.test(t),
    "the packaging test injects its sandbox marker and no longer touches the real /run");
}

console.log(`\n=== b41-audit-findings: ${passed} passed, ${failed} failed ===`);
if (failed) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
process.exit(0);
