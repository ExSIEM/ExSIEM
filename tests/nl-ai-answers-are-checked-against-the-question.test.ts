/** ExSIEM — release regression test. */
/**
 * A model's translation of a plain-English search is checked against the
 * question before it runs — found on 2026-12-13:
 *
 *   1. Beyond syntax, the model path checked only that each IP, hash and CVE
 *      in the question reached the query. A model answer that dropped the user
 *      the analyst named ("failed logins for jdoe" → every failed login),
 *      searched FOR an excluded address ("not from 10.0.0.5" → only 10.0.0.5),
 *      required every item of an "or" list, or ran over another window was
 *      valid ExQL — and it ran instead of the built-in translation, which reads
 *      all of those correctly. Now each such problem is named back to the model
 *      once, and if the corrected answer still has it, the built-in
 *      translation runs and the page says why (server/nlFacts.ts).
 *   2. The model was given the question cold. It now sees the built-in
 *      reading as a draft to keep or improve.
 *   3. A model query the ENGINE refused (alerts carry no user field) ended the
 *      search with the refusal; the built-in translation runs instead now.
 *   4. A learned exact-match answer was replayed without any check.
 *
 * The model is a scripted OpenAI-compatible mock. Needs DATABASE_URL.
 * Run: npx tsx tests/nl-ai-answers-are-checked-against-the-question.test.ts
 */
import http from "node:http";
import { randomBytes, randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";

if (!requireLiveDb("the model-answer checks")) process.exit(0);
process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.EXSIEM_ALLOW_PRIVATE_INTEGRATION_URLS = "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const TENANT = `nl-ai-check-${randomUUID().slice(0, 8)}`;

/** question → [first answer, answer after the correction turn]. */
const SCRIPT: Record<string, [string, string]> = {
  "failed logins for jdoe": ["auth message:fail last 24h", "auth user:jdoe message:fail last 24h"],
  "failed logins not from 10.0.0.5": ["auth ip:10.0.0.5 message:fail last 24h", "auth ip:10.0.0.5 message:fail last 24h"],
  "mimikatz or psexec on web01": [`"mimikatz" "psexec" host:web01 last 24h`, `("mimikatz" OR "psexec") host:web01 last 24h`],
  "errors from yesterday": ["level=error last 7d", "level=error yesterday"],
  "rdp sessions for svc_admin": ["rdp user:svc_admin last 24h", "rdp user:svc_admin last 24h"],
  "logins by jdoe": [`auth "jdoe" last 24h`, `auth "jdoe" last 24h`],
  "failed logins not from 10.9.9.9": ["auth NOT ip:10.9.9.9 message:fail last 24h", "auth NOT ip:10.9.9.9 message:fail last 24h"],
  "alerts about jdoe": ["alerts user:jdoe last 24h", "alerts user:jdoe last 24h"],
  // Right answers in another form than the draft's: never second-guessed.
  "top 10 users by failed logins": ["auth outcome=failure last 24h | stats count by user | sort count desc | head 10", ""],
  "errors on web01": ["logs severity:error host:web01 last 24h", ""],
  "oldest events first": ["logs last 24h | sort timestamp", ""],
  "ssh or rdp sessions": ["logs (protocol=ssh OR protocol=rdp) last 24h", ""],
  // A question with no value in it, answered with nothing: rejected.
  "ssh or rdp logins": ["logs last 24h", "logs last 24h"],
  "how many failed logins per user": ["auth message:fail last 24h", "auth message:fail last 24h"],
};
const calls: Array<{ question: string; userTurns: string[] }> = [];

async function startMock(): Promise<{ server: http.Server; port: number }> {
  const server = http.createServer((req, res) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => {
      let content = "logs last 24h";
      try {
        const msgs = (JSON.parse(b).messages ?? []) as Array<{ role: string; content: string }>;
        const users = msgs.filter((m) => m.role === "user").map((m) => m.content);
        const question = (users[0] ?? "").split("\n")[0].trim();
        calls.push({ question, userTurns: users });
        const s = SCRIPT[question];
        if (s) content = users.length > 1 ? s[1] : s[0];
      } catch { /* default answer */ }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        id: "cmpl", object: "chat.completion", created: Math.floor(Date.now() / 1000), model: "mock",
        choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "stop" }],
        usage: { prompt_tokens: 50, completion_tokens: 10, total_tokens: 60 },
      }));
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  return { server, port: (server.address() as { port: number }).port };
}

async function main(): Promise<void> {
  const pg = (await import("pg")).default;
  const { purgeTenant } = await import("./_tenant-cleanup");
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
  const { server, port } = await startMock();
  const { generateExQL, recordSuccessfulGeneration, ensureExqlLearningTable } = await import("../server/exqlGenerator");
  const { performAiLogSearch } = await import("../server/routes");
  const callsFor = (q: string) => calls.filter((c) => c.question === q);

  try {
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, [TENANT, "model answer checks", `${TENANT}@example.test`]);
    await pool.query(`INSERT INTO ai_models (id, name, display_name, model_type, endpoint, is_enabled, priority, tenant_id) VALUES ($1,$2,'Mock','vllm',$3,true,1,$4)`,
      [randomUUID(), `mock-${randomUUID().slice(0, 8)}`, `http://127.0.0.1:${port}/v1`, TENANT]);
    await pool.query(`INSERT INTO alerts (id, tenant_id, title, description, severity, category, status) VALUES ($1,$2,'Brute force against jdoe','probe','high','probe','new')`, [`${TENANT}-a1`, TENANT]);
    await pool.query(`INSERT INTO alerts (id, tenant_id, title, description, severity, category, status) VALUES ($1,$2,'Port scan from guest network','probe','low','probe','new')`, [`${TENANT}-a2`, TENANT]);
    await ensureExqlLearningTable();

    const gen = async (q: string) => { const diag: { fallbackReason?: string; problems?: string[] } = {}; const r = await generateExQL(q, TENANT, null, diag as any, { timeRange: "24h" }); return { r, diag }; };

    console.log("\n=== 1. the model sees the built-in reading as a draft ===");
    {
      const { r } = await gen("rdp sessions for svc_admin");
      ok(r?.exql === "rdp user:svc_admin last 24h" && r.corrected === false && callsFor("rdp sessions for svc_admin").length === 1, `a right first answer is used as given, with one model call (${r?.exql})`);
      const turn = callsFor("rdp sessions for svc_admin")[0]?.userTurns[0] ?? "";
      ok(/Draft from ExSIEM's rule-based reader: .*svc_admin/.test(turn), "the question carries the built-in translation as a draft");
      const { r: r2 } = await gen("logins by jdoe");
      ok(r2?.exql === `auth "jdoe" last 24h` && !r2.corrected, "an answer that keeps the name in another form is not second-guessed");
      for (const q of ["top 10 users by failed logins", "errors on web01", "oldest events first", "ssh or rdp sessions"]) {
        const { r: r3 } = await gen(q);
        ok(r3?.exql === SCRIPT[q][0] && !r3.corrected, `a right answer in another form than the draft's is used as given: "${q}" → ${r3?.exql}`);
      }
    }

    console.log("\n=== 2. what the answer gets wrong is named back once, and a fixed answer runs ===");
    {
      const { r } = await gen("failed logins for jdoe");
      const c = callsFor("failed logins for jdoe");
      ok(r?.exql.includes("user:jdoe") && r.corrected, `a dropped name is corrected (${r?.exql})`);
      ok(c.length === 2 && /drops "jdoe"/.test(c[1].userTurns.at(-1) ?? ""), "the correction turn names the dropped value");
      const { r: r2 } = await gen("mimikatz or psexec on web01");
      ok(r2?.exql.includes("OR") && r2.corrected, `an "or" list written as AND is corrected (${r2?.exql})`);
      ok(/requires ALL of/.test(callsFor("mimikatz or psexec on web01")[1]?.userTurns.at(-1) ?? ""), "the correction turn says the list was ANDed");
      const { r: r3 } = await gen("errors from yesterday");
      ok(r3?.exql === "level=error yesterday" && r3.corrected, `a wrong window is corrected (${r3?.exql})`);
    }

    console.log("\n=== 3. an answer still wrong after the correction does not run ===");
    {
      const { r, diag } = await gen("failed logins not from 10.0.0.5");
      ok(r === null && diag.fallbackReason === "model-rejected", "an inverted exclusion is rejected after one correction");
      ok((diag.problems ?? []).some((p) => /EXCLUDES it/.test(p)), `the reason says the question excludes the address (${(diag.problems ?? []).join(" ")})`);
      const { r: none, diag: d2 } = await gen("ssh or rdp logins");
      ok(none === null && (d2.problems ?? []).some((p) => /searches every event/.test(p)), `an answer that narrows nothing is rejected when the question names no value (${(d2.problems ?? []).join(" ")})`);
      const { r: flat, diag: d3 } = await gen("how many failed logins per user");
      ok(flat === null && (d3.problems ?? []).some((p) => /count, ranking or chart/.test(p)), "an answer that lists events for a counting question is rejected");
      const res: any = await performAiLogSearch("failed logins not from 10.0.0.5", { tenantId: TENANT, timeRange: "24h" });
      ok(res.queryOrigin === "heuristic" && res.aiFallbackReason === "model-rejected" && /NOT ip:10\.0\.0\.5/.test(res.exqlQuery), `the search runs the built-in translation instead (${res.exqlQuery})`);
      ok(Array.isArray(res.aiRejectedBecause) && res.aiRejectedBecause.length > 0, "the search result says why the model's answer was rejected");
    }

    console.log("\n=== 4. a model query the engine refuses falls back instead of ending the search ===");
    {
      const res: any = await performAiLogSearch("alerts about jdoe", { tenantId: TENANT, timeRange: "24h" })
        .catch((e: Error) => ({ refused: e.message }));
      ok(!res.refused, `the search is not ended by the refusal${res.refused ? ` (it was: ${String(res.refused).slice(0, 80)})` : ""}`);
      ok(res.queryOrigin === "heuristic" && res.aiFallbackReason === "model-rejected", `the built-in translation ran (${res.exqlQuery})`);
      ok(res.totalCount === 1 && /jdoe/.test(res.exqlQuery), `and found only the alert about jdoe (${res.totalCount})`);
      ok((res.aiRejectedBecause ?? []).some((p: string) => /engine refused/.test(p)), "the reason names the engine's refusal");
    }

    console.log("\n=== 5. a learned answer that misreads the question is not replayed ===");
    {
      await recordSuccessfulGeneration("failed logins not from 10.9.9.9", "auth ip:10.9.9.9 last 24h", 3, TENANT);
      const before = callsFor("failed logins not from 10.9.9.9").length;
      const { r } = await gen("failed logins not from 10.9.9.9");
      ok(r?.origin === "ai" && callsFor("failed logins not from 10.9.9.9").length === before + 1 && /NOT ip:10\.9\.9\.9/.test(r.exql), `the model is asked instead of the stored answer (${r?.origin}: ${r?.exql})`);
    }
  } finally {
    await pool.query(`DELETE FROM exql_learned_queries WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
    await pool.query(`DELETE FROM ai_models WHERE tenant_id = $1`, [TENANT]).catch(() => undefined);
    await purgeTenant(pool as any, TENANT).catch(() => undefined);
    await pool.end().catch(() => undefined);
    server.close();
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
