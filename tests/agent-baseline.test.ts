/**
 * Agent behavioural baselining — the detection that separates a HIJACKED agent
 * from a merely busy one.
 *
 * WHY THIS TEST EXISTS AS A TEST. The claim these detectors make is not "we
 * raised an anomaly", it is a DISCRIMINATION claim: the same cycle must fire on
 * the quiet agent that did one unusual thing and stay silent on the loud agent
 * doing its job at volume. Either half alone is easy and worthless — a detector
 * that fires on everything passes "did it alert?", and a detector that fires on
 * nothing passes "no false positives". Only running both agents through one
 * cycle proves the thing is actually selective, so both are asserted here.
 *
 * THE SCENARIO, and why each half is chosen:
 *
 *   support-agent   has only ever searched and read tickets. In the analysis
 *                   window it keeps doing that (must stay silent) and ALSO
 *                   calls execute_command once, on a server it has never
 *                   touched (must alert, high). One event out of thirty-one.
 *                   This is what a prompt-injected or credential-stolen agent
 *                   looks like: overwhelmingly normal, briefly not.
 *
 *   coding-agent    has always written files, and in the window writes 200 more
 *                   — a volume spike AND a high-authority tool. It must stay
 *                   SILENT. This is the control: a purely volumetric or
 *                   purely authority-based detector fails here, because
 *                   write_file is exactly what this agent is for.
 *
 * Entirely live — there is no source half. Runs in the db-simulation job, and
 * requireLiveDb makes a missing database in CI a failure rather than a silent
 * green (it sat in a no-database job for a long time, and the detectors it
 * covers were dead the whole while with nothing to say so).
 */

import { randomUUID } from "crypto";
import { requireLiveDb } from "./_require-live-db";
import { eq } from "drizzle-orm";

const TENANT = "agent-baseline-test";

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

function mcpToolCall(agent: string, tool: string, server: string, args: Record<string, unknown> = {}): string {
  return JSON.stringify({
    jsonrpc: "2.0", id: 1, method: "tools/call",
    params: { name: tool, arguments: args, clientInfo: { name: agent } },
    server,
  });
}

async function main(): Promise<void> {
  // requireLiveDb, not a bare skip. This suite is ENTIRELY live — there is no
  // source half — so on a missing database it used to print one line and exit 0.
  // It sat in a CI job that has no database at all, so that green was permanent:
  // the whole suite had never run once, and the detectors it covers had been
  // dead for as long as nobody checked.
  if (!requireLiveDb("agent behavioural baselining")) return;

  const { parseLogLine } = await import("../server/logParsers");
  const { runUebaAnalysis } = await import("../server/uebaEngine");
  const { db } = await import("../server/db");
  const { securityLogs, tenants, uebaAnomalies } = await import("@shared/schema");

  await db.insert(tenants).values({
    id: TENANT, name: "agent baseline test", slug: TENANT, contactEmail: "test@example.com",
  } as any).onConflictDoNothing();
  await db.delete(securityLogs).where(eq(securityLogs.tenantId, TENANT));
  await db.delete(uebaAnomalies).where(eq(uebaAnomalies.tenantId, TENANT));

  const rows: any[] = [];
  const push = (line: string, ageMinutes: number) => {
    const p: any = parseLogLine(line);
    rows.push({
      id: randomUUID(), tenantId: TENANT,
      timestamp: new Date(Date.now() - ageMinutes * 60_000),
      source: p.source, level: p.level, category: p.category, message: p.message,
      sourceIp: p.sourceIp ?? null, user: p.user ?? null, action: p.action ?? null,
      rawPayload: {}, parserUsed: p.parserUsed,
    });
  };

  // ── History: strictly OLDER than the analysis window ─────────────────────
  // The confidence gate is 50 prior events, so 120 each puts both agents well
  // past it — a young profile must never be reported as all-anomalous.
  for (let i = 0; i < 60; i++) push(mcpToolCall("support-agent", "search_tickets", "itsm-mcp", { q: `t${i}` }), 600 + i);
  for (let i = 0; i < 60; i++) push(mcpToolCall("support-agent", "get_ticket", "itsm-mcp", { id: i }), 500 + i);
  for (let i = 0; i < 120; i++) push(mcpToolCall("coding-agent", "write_file", "repo-mcp", { path: `/srv/m${i}.ts` }), 400 + i);

  // ── Analysis window ───────────────────────────────────────────────────────
  for (let i = 0; i < 30; i++) push(mcpToolCall("support-agent", "search_tickets", "itsm-mcp", { q: `new${i}` }), 3);
  push(mcpToolCall("support-agent", "execute_command", "infra-mcp", { command: "id" }), 2);
  for (let i = 0; i < 200; i++) push(mcpToolCall("coding-agent", "write_file", "repo-mcp", { path: `/srv/n${i}.ts` }), 2);

  for (let i = 0; i < rows.length; i += 500) {
    await db.insert(securityLogs).values(rows.slice(i, i + 500) as any);
  }

  await runUebaAnalysis(TENANT);

  const found: any[] = await db.select().from(uebaAnomalies).where(eq(uebaAnomalies.tenantId, TENANT)) as any;
  const agentAnomalies = found.filter((a) => String(a.anomalyType ?? "").startsWith("agent_"));
  const describe = (a: any) => `${a.anomalyType}/${a.severity}: ${a.description}`;

  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  Agent behavioural baselining");
  console.log("═══════════════════════════════════════════════════════════");
  for (const a of agentAnomalies) console.log(`   · ${describe(a).slice(0, 165)}`);
  console.log("");

  // THE SIGNAL: one action-tool call buried in thirty routine ones.
  const toolDiv = agentAnomalies.filter((a) => a.anomalyType === "agent_tool_divergence");
  const execHit = toolDiv.find((a) => /execute_command/.test(a.description ?? ""));
  ok(!!execHit, "a first-seen ACTION tool on a well-established agent is detected");
  ok(execHit?.severity === "high",
    "…at high severity, because severity follows the tool's AUTHORITY, not its novelty");

  // A new server is a new trust relationship, reported separately from the tool.
  const srvDiv = agentAnomalies.filter((a) => a.anomalyType === "agent_server_divergence");
  ok(srvDiv.some((a) => /infra-mcp/.test(a.description ?? "")),
    "a first-seen MCP server is detected as a distinct finding from the tool");

  // THE CONTROL — the half that makes the detector worth having. A 200-event
  // burst of a HIGH-AUTHORITY tool must stay silent when it is that agent's
  // established behaviour. A volumetric detector fails here; so does one that
  // keys on authority alone.
  ok(!agentAnomalies.some((a) => /coding-agent/.test(a.description ?? "")),
    "an agent doing its OWN high-authority job at 200-event volume raises nothing");

  // And the routine traffic from the alerting agent must not itself alert:
  // only the novel tool should be reported, not the thirty known-tool calls.
  ok(!toolDiv.some((a) => /search_tickets|get_ticket/.test(a.description ?? "")),
    "known tools are not reported, even on the agent that triggered a finding");

  // Exactly one tool finding: the detector reports the novel TOOL, not one
  // finding per event.
  ok(toolDiv.length === 1, `exactly one tool finding for one novel tool (got ${toolDiv.length})`);

  await db.delete(securityLogs).where(eq(securityLogs.tenantId, TENANT));
  await db.delete(uebaAnomalies).where(eq(uebaAnomalies.tenantId, TENANT));

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Agent baselining: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n  - " + fails.join("\n  - "));
    process.exit(1);
  }
  console.log("\n✅ agent baselining discriminates hijacked from busy.");
}

main().then(() => process.exit(0)).catch((e) => { console.error(e); process.exit(1); });
