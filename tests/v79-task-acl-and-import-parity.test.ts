/**
 * Gate for the two v79 findings. Both are the same failure in different clothes:
 * a second, laxer path around a control that the primary path enforces correctly.
 *
 * V79-CR-002 (High) — the per-user AI task allowlist governed only the callers
 * that remembered to declare themselves. `AIModelProvider.chat()` ran
 * `isTaskAllowedForUser` only when BOTH `userId` and `taskType` were present, and
 * `isTaskAllowedForUser` itself returned `true` outright for an absent task. So a
 * caller that omitted its `taskType` did not FAIL the authorization check — it
 * SKIPPED one. `aiDashboardGenerator.generateDashboardWithModel` omitted it, so an
 * analyst deliberately restricted to `log_search` still got a model-backed
 * dashboard draft (HTTP 200, `modelInvoked: true`), with the prompt sent to the
 * configured provider and the tenant's AI budget spent on a capability nobody
 * granted. It also fell through to the generic fallback model rather than the
 * tenant's assignment for the task.
 *
 * This is the same conflation `server/aiAclState.ts` was written to kill, one
 * level up: that file stopped "no restriction" and "no answer" being the same
 * value; this stops "no restriction" and "no question asked" being the same value.
 *
 * V79-CR-001 (Medium) — the Network Segment CSV importer hand-built its row and
 * passed it straight to storage, so `networkRange: "not-a-cidr"` imported as a
 * SUCCESS while `POST /api/network-segments` rejected the identical value with
 * 400. Note whose bug this is: 2.1189.0 routed the *asset* importer through its
 * shared schema and its commit message claimed both importers were closed. They
 * were not. One validity rule per column, or the CSV path stays a way in for
 * exactly what the API refuses.
 *
 * ─── What is behavioural here ───────────────────────────────────────────────
 * Section A runs the REAL provider against a REAL mock model endpoint with a REAL
 * ACL row in PostgreSQL. The discriminator needs no assertion about internals: an
 * allowed call returns the mock's content, a denied call returns null. Before the
 * fix, the no-taskType call returns content — the model was actually invoked.
 * Section B runs the shipped schema on the report's literal CSV values.
 *
 * Section C is structural and says so: it walks the TS AST of the importer to
 * prove the row reaches that schema before storage. Driving the importer for real
 * needs a multipart upload on an authenticated session against a live server,
 * which this gate does not have. (That path WAS exercised by hand against a live
 * instance for 2.1189.0's asset importer; see the release notes.)
 *
 * Run:  DATABASE_URL=... npx tsx tests/v79-task-acl-and-import-parity.test.ts
 */
import http from "http";
import { readFileSync } from "fs";
import { routeSourceFiles } from "./_route-source";
import { dirname, resolve } from "path";
import { fileURLToPath } from "url";
import { randomUUID } from "crypto";
import { sql } from "drizzle-orm";
import ts from "typescript";

import { db } from "../server/db";
import { aiModelProvider } from "../server/aiModelProvider";
import { setUserTaskAccess, isTaskAllowedForUser } from "../server/aiTaskAcl";
import { AI_TASK_TYPES, insertNetworkSegmentSchema } from "../shared/schema";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const T = "v79acl00-2222-3333-4444-555566660000";
const U = "v79user0-0000-0000-0000-000000000001";
// Assigned by startMock from the port the kernel actually handed out — a
// hard-coded number cannot run beside another copy of this test.
let AI_PORT = 0;

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: boolean, label: string) {
  if (cond) { passed++; console.log(`  ✓ ${label}`); }
  else { failed++; failures.push(label); console.log(`  ✗ ${label}`); }
}

/** A model endpoint that always answers, so "was a model invoked" is observable. */
async function startMockModel(): Promise<http.Server> {
  const srv = http.createServer((req, res) => {
    let b = ""; req.on("data", (c) => (b += c)); req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        choices: [{ index: 0, message: { role: "assistant", content: "ok" }, finish_reason: "stop" }],
        usage: {},
      }));
    });
  });
  await new Promise<void>((res) => srv.listen(0, "127.0.0.1", () => res()));
  AI_PORT = (srv.address() as any).port;
  return srv;
}

async function main() {
  if (!process.env.DATABASE_URL) { console.error("DATABASE_URL required"); process.exit(2); }
  process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";
  delete process.env.ANTHROPIC_API_KEY;
  delete process.env.OPENAI_API_KEY;

  console.log("\n══ v79 task-ACL and import-parity gate ══");

  const mock = await startMockModel();
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${T}, 'v79acl', 'v79@test') ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`INSERT INTO users (id, email, role, tenant_id) VALUES (${U}, ${"v79-" + Date.now() + "@test"}, 'analyst', ${T}) ON CONFLICT (id) DO NOTHING`);
  await db.execute(sql`DELETE FROM ai_task_user_access WHERE user_id = ${U}`).catch(() => {});
  await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});
  await db.execute(sql`INSERT INTO ai_models (id, name, display_name, model_type, endpoint, is_enabled, priority, tenant_id)
    VALUES (${randomUUID()}, ${"v79mock-" + Date.now()}, 'Mock', 'vllm', ${`http://127.0.0.1:${AI_PORT}/v1`}, true, 1, ${T})`);

  /** A model reply means the model was invoked; null means the ACL denied first. */
  const callChat = (taskType?: any) =>
    aiModelProvider.chat([{ role: "user", content: "x" }], { tenantId: T, userId: U, taskType });

  try {
    // ── A. task authorization (EXPANDED behaviour, real provider + real model) ──
    console.log("\n── A. AI task authorization (V79-CR-002) ──");

    ok((AI_TASK_TYPES as readonly string[]).includes("dashboard_generation"),
       "dashboard_generation is registered in the canonical AI_TASK_TYPES");

    // Baseline: an unrestricted user is unaffected by any of this.
    ok((await callChat("anomaly_detection")) !== null, "control: unrestricted user reaches the model for a named task");
    ok((await callChat(undefined)) !== null, "control: unrestricted user reaches the model for an unnamed task");

    await setUserTaskAccess(U, T, ["log_search"]);

    ok((await isTaskAllowedForUser(U, "log_search")) === true, "restricted user: granted task allowed");
    ok((await isTaskAllowedForUser(U, "dashboard_generation")) === false, "restricted user: dashboard_generation denied");
    // The heart of it: no grant can name a task that was never named.
    ok((await isTaskAllowedForUser(U, undefined)) === false, "restricted user: an UNNAMED task is denied, not waved through");
    ok((await isTaskAllowedForUser(U, null)) === false, "restricted user: a null task is denied");

    ok((await callChat("log_search")) !== null, "restricted user: granted task still reaches the model");
    ok((await callChat("dashboard_generation")) === null, "restricted user: dashboard_generation returns null — no model invoked");
    // THE REGRESSION. Before the fix this returned the mock's content, which is
    // exactly how the dashboard generator reached a model it was not granted.
    ok((await callChat(undefined)) === null, "restricted user: a call that names NO task invokes no model");

    // The restriction must not leak sideways.
    ok((await isTaskAllowedForUser("v79-unknown-user", undefined)) === true, "a different user is unaffected by this user's ACL");

    await setUserTaskAccess(U, T, []);
    ok((await isTaskAllowedForUser(U, "dashboard_generation")) === true, "clearing the ACL restores every task");
    ok((await callChat(undefined)) !== null, "after clearing, an unnamed task reaches the model again");

    // The generator must name its task — that is what puts it under the check above.
    const gen = readFileSync(resolve(ROOT, "server/aiDashboardGenerator.ts"), "utf8");
    ok(/taskType:\s*["']dashboard_generation["']/.test(gen),
       "aiDashboardGenerator declares taskType: 'dashboard_generation'");

    // ── B. segment CSV validity (behavioural, real schema) ──────────────────
    console.log("\n── B. network-segment validation (V79-CR-001) ──");
    const VALID = { name: "seg", networkRange: "10.0.0.0/16", segmentType: "production", securityZone: "trusted", tenantId: T };
    ok(insertNetworkSegmentSchema.safeParse(VALID).success, "control: a valid segment row parses");
    for (const bad of ["not-a-cidr", "10.0.0.256/24", "192.168.1.0/99", "2001:db8::/129", "192.168.1.0", ""]) {
      ok(!insertNetworkSegmentSchema.safeParse({ ...VALID, networkRange: bad }).success,
         `malformed networkRange ${JSON.stringify(bad)} rejected`);
    }
    for (const bad of ["", "   "]) {
      ok(!insertNetworkSegmentSchema.safeParse({ ...VALID, name: bad }).success, `blank name ${JSON.stringify(bad)} rejected`);
    }
    for (const good of ["10.0.0.0/8", "2001:db8::/32"]) {
      ok(insertNetworkSegmentSchema.safeParse({ ...VALID, networkRange: good }).success, `valid CIDR ${good} accepted`);
    }

    // ── C. importer wiring (STRUCTURAL — see the header) ────────────────────
    console.log("\n── C. CSV importer wiring (structural AST check, not execution) ──");
    checkImporterWiring();
  } finally {
    await db.execute(sql`DELETE FROM ai_task_user_access WHERE user_id = ${U}`).catch(() => {});
    await db.execute(sql`DELETE FROM ai_models WHERE tenant_id = ${T}`).catch(() => {});
    try { mock.close(); } catch { /* already closed */ }
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  v79 task-ACL and import-parity gate: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) { console.log("\nFailures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("\n✅ An unnamed AI task is governed like any other, and both CSV importers validate through the shared schema.");
  process.exit(0);
}

/**
 * Both CSV importers must reach their shared insert schema BEFORE storage. Scoped
 * to each `app.post('<path>', …)` handler rather than matched file-wide, so this
 * cannot pass on an unrelated occurrence elsewhere in a 24,000-line file.
 */
function checkImporterWiring() {
  // The route corpus, not routes.ts alone: the asset importer moved to
  // server/routes/networkAssets.ts in the split (the segment importer did not),
  // and a finder pinned to one file reported it "not located" while the wiring
  // itself was intact.
  const corpus = routeSourceFiles().map((p) =>
    ts.createSourceFile(p, readFileSync(resolve(ROOT, p), "utf8"), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS));

  function handlerBody(verb: string, pathRe: RegExp): string | null {
    for (const sf of corpus) {
      let found: string | null = null;
      const visit = (node: ts.Node) => {
        if (found) return;
        if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)
            && node.expression.name.text === verb && node.expression.expression.getText(sf) === "app") {
          const first = node.arguments[0];
          const paths = first
            ? (ts.isArrayLiteralExpression(first) ? first.elements.map((e) => e.getText(sf)) : [first.getText(sf)])
            : [];
          if (paths.some((p) => pathRe.test(p))) {
            const handler = node.arguments[node.arguments.length - 1];
            if (handler) found = handler.getText(sf);
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(sf);
      if (found) return found;
    }
    return null;
  }

  const cases: [RegExp, string, RegExp, string][] = [
    [/^'\/api\/network-segments\/import-csv'$/, "insertNetworkSegmentSchema", /storage\.createNetworkSegment\(/, "segment CSV import"],
    [/^'\/api\/network-assets\/import-csv'$/,   "insertNetworkAssetSchema",   /storage\.createNetworkAsset\(/,   "asset CSV import"],
  ];
  for (const [pathRe, schema, writeRe, label] of cases) {
    const body = handlerBody("post", pathRe);
    ok(body !== null, `${label} handler located in the AST`);
    if (!body) continue;
    const schemaIdx = body.indexOf(schema);
    ok(schemaIdx !== -1, `${label} validates through ${schema}`);
    const writeIdx = body.search(writeRe);
    ok(writeIdx === -1 || (schemaIdx !== -1 && schemaIdx < writeIdx), `${label} validates before it writes to storage`);
    // A rejected row must be reported and skipped, never counted as imported.
    ok(/results\.failed\+\+/.test(body) && /continue;/.test(body), `${label} records a row-level failure and skips the row`);
  }
}

main().catch((e) => { console.error("crash:", e); process.exit(2); });
