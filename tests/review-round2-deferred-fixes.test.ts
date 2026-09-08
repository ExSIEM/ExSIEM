/**
 * Round-two fixes for items the September 2026 review deferred
 * (REVIEW_2026-09_FULL_CODEBASE.md, D-03 / D-04 / D-08 / D-09 / D-11 / D-12 / D-13)
 * plus the WebSocket flood reply from round one's client review.
 *
 * Each block names the defect it pins; a block going red means that defect
 * is back.
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }
const read = (p: string) => readFileSync(new URL("../" + p, import.meta.url), "utf8");
const strip = (s: string) => s.replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");

async function main() {
  console.log("\n── D-03: ExQL in-flight cap (per user + per worker) ──");
  {
    process.env.EXQL_MAX_INFLIGHT_PER_USER = "2";
    process.env.EXQL_MAX_INFLIGHT = "3";
    const { acquireExqlSlot, exqlInflightStats } = await import("../server/routes/featureRoutes");
    const a1 = acquireExqlSlot("alice"), a2 = acquireExqlSlot("alice");
    ok(!!a1 && !!a2, "a user gets up to EXQL_MAX_INFLIGHT_PER_USER concurrent queries");
    ok(acquireExqlSlot("alice") === null, "the next one for the same user is refused");
    const b1 = acquireExqlSlot("bob");
    ok(!!b1, "another user still gets a slot");
    ok(acquireExqlSlot("carol") === null, "…until the per-worker cap (EXQL_MAX_INFLIGHT) is reached");
    a1!(); a1!();
    ok(exqlInflightStats().inflight === 2, "release is idempotent (double release does not free two slots)");
    ok(!!acquireExqlSlot("carol"), "a freed slot is reusable");
    a2!(); b1!();
    const fr = strip(read("server/routes/featureRoutes.ts"));
    const route = fr.slice(fr.indexOf('router.post("/exql/execute"'), fr.indexOf("async function attachZeroResultConsistency"));
    ok(/const release = acquireExqlSlot\(userKey\)/.test(route) && /res\.status\(429\)/.test(route), "/exql/execute acquires a slot and answers 429 when none is free");
    ok(/finally \{\s*release\(\);\s*\}/.test(route), "…and releases it in a finally");
  }

  console.log("\n── D-04: retention purges the secondary tables in id batches ──");
  {
    const src = strip(read("server/retentionEngine.ts"));
    for (const t of ["alerts", "ai_insights", "login_events", "ueba_anomalies", "soar_playbook_executions"]) {
      ok(new RegExp(`batchedDelete\\("${t}"`).test(src), `${t} goes through batchedDelete`);
      ok(!new RegExp(`DELETE FROM ${t}\\s*\\n?\\s*WHERE tenant_id = \\$\\{tenantId\\}`).test(src), `${t}: no single-statement DELETE remains`);
    }
    ok(/LIMIT \$\{BATCH_SIZE\}/.test(src.slice(src.indexOf("export async function batchedDelete"))), "batchedDelete deletes BATCH_SIZE ids per statement");
    ok(/BATCHED_PURGE_TABLES\.has\(table\)/.test(src), "the table name is confined to an allow-list before sql.raw");
  }

  console.log("\n── D-08: approval-required playbooks are QUEUED by the auto-trigger, not skipped ──");
  {
    const src = strip(read("server/soarEngine.ts"));
    const fn = src.slice(src.indexOf("export async function checkPlaybookTriggers("), src.indexOf("export async function", src.indexOf("export async function checkPlaybookTriggers(") + 10));
    ok(!/if \(playbook\.requiresApproval\) \{\s*slog\.info\([^)]*\);\s*continue;/.test(fn), "the `requiresApproval → continue` skip is gone");
    ok(/status: queueForApproval \? "waiting_approval" : "running"/.test(fn), "the pre-inserted execution row is waiting_approval for such playbooks");
    ok(/if \(queueForApproval\) \{[\s\S]{0,400}continue;/.test(fn), "…and executePlaybook is NOT called until an analyst approves");
    ok(fn.indexOf("const queueForApproval") < fn.indexOf("db.transaction("), "the dedup/cooldown transaction still guards the queue insert");
  }

  console.log("\n── D-09: threshold recount yields to the event loop ──");
  {
    const src = strip(read("server/realtimePipeline.ts"));
    ok(!/rows\.map\(hydrateThresholdRow\)\.filter\(/.test(src), "no synchronous map+filter over the whole candidate set");
    ok(/for \(let i = 0; i < rows\.length; i\+\+\) \{\s*if \(\(i & 63\) === 0\) await yieldIfSliceExpired\(\);\s*const c = hydrateThresholdRow\(rows\[i\]\)/.test(src),
      "candidates are hydrated/evaluated in a loop that calls yieldIfSliceExpired");
  }

  console.log("\n── D-13: custom-parser CPU budget has a per-evaluation ceiling ──");
  {
    const src = strip(read("server/customParserEngine.ts"));
    ok(/const CUSTOM_PARSER_HARD_MS = /.test(src), "CUSTOM_PARSER_HARD_MS is defined");
    ok(/const overCeiling = elapsedMs > CUSTOM_PARSER_HARD_MS;/.test(src) && /\(overAverage \|\| overCeiling\)/.test(src),
      "one evaluation over the ceiling disables the parser regardless of the windowed average");
  }

  console.log("\n── D-12: runtime state survives re-install; logrotate matches the log dir; redaction gaps ──");
  {
    const install = read("install.sh");
    for (const p of [".ingest-spool", ".exsiem-state", ".cluster-node", "data/geoip"]) {
      ok(new RegExp(`SYNC_EXCLUDES=\\([^)]*'${p.replace(".", "\\.")}'`).test(install), `install.sh sync excludes ${p}`);
      ok(new RegExp(`_upd_excludes=\\([^)]*'${p.replace(".", "\\.")}'`).test(install), `exsiem-update excludes ${p}`);
    }
    const lr = read("deploy/exsiem-logrotate");
    ok(!/^\/var\/log\/ExSIEM/m.test(lr) && /^\/var\/log\/exsiem\/ExSIEM-\*\.log/m.test(lr), "logrotate stanzas point at /var/log/exsiem/ (where the logger writes)");

    const { redact } = await import("../tools/exsiem-issue-report.mjs");
    const key = "exs_" + "a1b2c3d4".repeat(8);
    ok(!redact(`x-api-key: ${key}`).includes(key.slice(4)), "an exs_<64 hex> API key in header form is redacted");
    ok(!redact(`api-key: ${key}`).includes(key.slice(4)), "…also under a hyphenated api-key field");
    ok(!redact("REDIS_URL text redis://:hunter2@redis:6379/0").includes("hunter2"), "a user-less redis://:password@ URL is redacted");
  }

  console.log("\n── WebSocket: an over-limit frame is answered through the backpressure cap and a flood is closed ──");
  {
    const src = strip(read("server/websocket.ts"));
    const handler = src.slice(src.indexOf('ws.on("message"'), src.indexOf("this.handleMessage(ws, message)"));
    ok(!/ws\.send\(JSON\.stringify\(\{ type: "error", payload: \{ message: "Rate limit exceeded"/.test(handler), "no raw ws.send for the rate-limit reply");
    ok(/this\.safeSend\(ws, JSON\.stringify\(\{ type: "error", payload: \{ message: "Rate limit exceeded"/.test(handler), "the reply goes through safeSend");
    ok(/ws\.close\(1008, "Rate limit exceeded"\)/.test(handler), "a client that keeps flooding is closed with 1008");
  }

  console.log("\n── client: an error boundary sits above AppShell ──");
  {
    const main = strip(read("client/src/main.tsx"));
    ok(/<ErrorBoundary>\s*<ThemeProvider>\s*<App \/>/.test(main), "main.tsx wraps the whole tree in an ErrorBoundary");
  }

  console.log(`\n  Review round-2 deferred fixes: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error(e); process.exit(1); });
