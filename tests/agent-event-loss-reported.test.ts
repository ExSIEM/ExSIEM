/**
 * An event the agent throws away must be REPORTED, not just counted.
 *
 * WHAT WAS WRONG. The agent has four paths that discard events it will never
 * send. All four incremented `stats.totalDropped`, and three of them stopped
 * there — the number reached the agent's own stdout via `console.log("[status]
 * … dropped=…")` and nowhere else. No event, so no log row, so no rule, so no
 * alert, so no operator.
 *
 * Why counting is not enough. The server-side ingest accounting reconciles what
 * ARRIVED: generated = accepted + refused. A drop that happens on the endpoint,
 * before the POST, never enters that identity at all — the events were never
 * generated as far as the server is concerned. So the 72-hour soak can report
 * "no unexplained event loss" with complete honesty while endpoints discard
 * events the whole time. tools/soak-ingest-accounting.ts cannot see this and was
 * never able to; the only place the loss is known is the agent.
 *
 * The four paths:
 *   1. pushToQueue spills a batch under memory pressure and the spool append
 *      itself fails — disk full, read-only filesystem, permissions.
 *   2. The flush path fails delivery with no spool to fall back on and the
 *      in-memory queue already at its 5000 cap.
 *   3. The disk spool hits its configured cap and discards its oldest segments.
 *   4. An operator lowers queueMaxDiskMb at runtime and the spool trims to fit.
 *
 * Only (3) reported. This asserts all four do, in wording one rule can match,
 * and that the recovery event carries the cumulative total in its MESSAGE —
 * because these fire exactly when delivery is broken, so the per-drop notice may
 * be lost with everything else. The recovery event is the one report guaranteed
 * to arrive, and it has to carry the number in text rather than metadata alone.
 *
 * Source-invariant: the agent autostarts on require (it exits without
 * EXSIEM_URL), so its internals cannot be imported.
 *   npx tsx tests/agent-event-loss-reported.test.ts
 */
import { readFileSync, readdirSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const src = readFileSync(join(ROOT, "agent", "exsiem-agent.js"), "utf8");

/** The body between two anchors, so each assertion is scoped to one call site. */
function between(from: string, to: string): string {
  const i = src.indexOf(from);
  const j = src.indexOf(to, i + 1);
  return i < 0 || j < 0 ? "" : src.slice(i, j);
}

console.log("\n═══════════════════════════════════════════════════════════════");
console.log("  Every discarded event is reported, not just counted");
console.log("═══════════════════════════════════════════════════════════════");

// ── The reporter exists and says something a rule can key on ────────────────
{
  const fn = between("function reportEventLoss", "function queueMetaEvent");
  ok(fn.length > 0, "reportEventLoss() exists");
  ok(/discarded and unrecoverable/.test(fn),
    "it uses one phrase — 'discarded and unrecoverable' — so a single rule covers every cause");
  ok(/"error"/.test(fn),
    "it reports at error level: unrecoverable loss of security events is not a warning");
  ok(/totalDropped: stats\.totalDropped/.test(fn),
    "it carries the CUMULATIVE total, not only this drop, so one surviving report tells the whole story");
  ok(/queueMetaEvent\(/.test(fn),
    "it goes through queueMetaEvent, inheriting the per-cause rate limit that stops a flapping link looping");
}

// ── All four drop sites report ──────────────────────────────────────────────
//
// Each is checked at its own call site rather than by counting occurrences: a
// count passes if one site reports four times.
{
  const spill = between("function pushToQueue", "// Queue-health meta events");
  ok(/stats\.totalDropped \+= batch\.length/.test(spill),
    "path 1 (spool append failed) still COUNTS the drop");
  ok(/reportEventLoss\(\s*\n?\s*"drop-spool-unwritable"/.test(spill),
    "path 1 now REPORTS it — a read-only filesystem used to eat events in silence");

  const flush = between("if (!logSpool.enabled() || !spoolFailedBatch(batch))", "return; // delivery just failed");
  ok(/stats\.totalDropped \+= batch\.length/.test(flush),
    "path 2 (queue full, no spool) still COUNTS the drop");
  ok(/reportEventLoss\(\s*\n?\s*"drop-queue-full"/.test(flush),
    "path 2 now REPORTS it");

  const cap = between("function spoolFailedBatch", "// Replay spooled segments");
  ok(/reportEventLoss\(\s*\n?\s*"spool-drop"/.test(cap),
    "path 3 (spool cap reached) reports through the same phrase as the others");
  ok(!/queueMetaEvent\(\s*\n?\s*"spool-drop"/.test(cap),
    "…and no longer has its own separate wording, which would have needed a second rule");

  const lowered = between('changedKeys.includes("queueMaxDiskMb")', "// Active response:");
  ok(/stats\.totalDropped \+= dropped/.test(lowered),
    "path 4 (cap lowered at runtime) still COUNTS the drop");
  ok(/reportEventLoss\(\s*\n?\s*"drop-cap-lowered"/.test(lowered),
    "path 4 now REPORTS it — an operator shrinking the cap discards events, and used to be told nothing");
}

// ── The recovery event carries the total in its MESSAGE ─────────────────────
{
  const leave = between('"spool-leave"', "// Reentrancy guard");
  ok(/discarded and unrecoverable/.test(leave),
    "delivery-restored states the loss in the MESSAGE — the per-drop notices fire while the link is down and may be lost with everything else");
  ok(/stats\.totalDropped > 0\s*\?\s*"error"\s*:\s*"info"/.test(leave),
    "…and it is only an error when something was actually lost, so a clean reconnect stays info");
  ok(/totalDropped > 0/.test(leave),
    "a recovery with zero loss does not claim any");
}

// ── A rule exists, and it is the ONLY route for this category ───────────────
{
  // Rule definitions live in the server/rules/packNN-*.ts split of outOfBoxRules.ts.
  const rules = [join(ROOT, "server", "outOfBoxRules.ts"),
    ...readdirSync(join(ROOT, "server", "rules")).filter((f) => /^pack\d+.*\.ts$/.test(f)).sort()
      .map((f) => join(ROOT, "server", "rules", f))]
    .map((p) => readFileSync(p, "utf8")).join("\n");
  const i = rules.indexOf('name: "Endpoint Agent Discarded Security Events"');
  ok(i > 0, "a shipped rule reacts to it");
  const rule = rules.slice(i, rules.indexOf("\n  },", i));
  ok(/discarded and unrecoverable/.test(rule),
    "the rule keys on the same phrase the agent emits");
  ok(/outputSeverity: "critical"/.test(rule),
    "losing security events is critical — it is one of the five beta gates");

  // agent-health is not in AGENT_DETECTION_CATEGORIES, so nothing promotes these
  // events on category alone. Checked, because a rule for a promoted category
  // would double-alert (see tests/agent-telemetry-rules.test.ts).
  const alerts = readFileSync(join(ROOT, "server", "agentDetectionAlerts.ts"), "utf8");
  const set = alerts.slice(alerts.indexOf("AGENT_DETECTION_CATEGORIES"), alerts.indexOf("]);", alerts.indexOf("AGENT_DETECTION_CATEGORIES")));
  ok(!/"agent-health"/.test(set),
    "a rule is the ONLY route for category agent-health — this does not double-alert");
  ok(/category: "agent-health"/.test(src),
    "…and the loss events really are emitted under that category");
}

console.log("\n═══════════════════════════════════════════════════");
console.log(`  Agent event-loss reporting: ${passed} passed, ${failed} failed`);
console.log("═══════════════════════════════════════════════════");
if (failed > 0) {
  console.log("\nFailures:\n  - " + fails.join("\n  - "));
  console.log("\nA drop the server never hears about cannot appear in the ingest");
  console.log("accounting, so the soak reports a clean run while events are lost.");
  process.exit(1);
}
console.log("\n✅ every path that discards an event says so.");
