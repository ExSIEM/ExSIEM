/** ExSIEM — release regression test. */
/**
 * ExSIEM as an MCP server — the protocol half, driven with a fake catalogue and
 * no database.
 *
 * WHAT IT PINS. server/mcpServer.ts speaks JSON-RPC 2.0 over the Streamable
 * HTTP transport: initialize negotiates a version we support, notifications are
 * answered with nothing (202), ping answers, tools/list offers the
 * investigator's read-only actions plus the two built-ins, and tools/call runs
 * exactly the named tool with only the arguments its schema names and the tenant
 * from the principal — never from the client. A side-effecting action is offered
 * only when the server allows side effects AND the role may act, and is run
 * through the governed path, whose refusal is a tool result the model can read,
 * not a protocol error. A thrown action is a tool error, not a 500. Batches,
 * client responses, malformed bodies, Origin and MCP-Protocol-Version are
 * answered as the specification says. The parameter prose of every real action
 * translates to JSON Schema without falling back to an open object, and every
 * real name is a legal tool name.
 *
 * Then the binding: server/routes/mcp.ts registers POST /api/mcp behind the
 * rate limiter, authentication, requireAnalyst and tenant isolation, answers GET
 * and DELETE with 405, is registered from routes/aiAgent.ts, the API-key write
 * floor names /api/mcp for use:ai, and the operator can read about all of it.
 *
 * Shown to fail: with the role check dropped from buildMcpTools (an analyst is
 * offered block_ip) 3 checks go red; with pickKnownArguments returning the raw
 * arguments 1 goes red; with the 202 for a notification turned into a 200, 2.
 *
 * Run: npx tsx tests/mcp-server-speaks-streamable-http.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "test-field-encryption-key-32-chars-long-xx";

import { readFileSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { stripComments } from "./_strip-comments";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const code = (p: string) => stripComments(read(p));

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) { if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); } }
function section(t: string) { console.log(`\n=== ${t} ===`); }

async function main() {
  const mcp = await import("../server/mcpServer");
  const { actionCatalogWithEffects } = await import("../server/agenticAI");

  // A fake catalogue: two reads, one act, in the investigator's own shape.
  const catalog = [
    { name: "get_offense", description: "Get offense details with notes", parameters: "offenseId: string", sideEffect: false },
    { name: "query_logs", description: "Search security logs with filters", parameters: "keyword?: string, level?: string, timeRange?: number (hours)", sideEffect: false },
    { name: "block_ip", description: "Add IP to blocklist IOC", parameters: "ip: string, reason: string", sideEffect: true },
  ];
  const calls: Array<{ kind: string; name?: string; params?: Record<string, unknown>; principal?: mcp.McpPrincipal; args?: unknown }> = [];
  let readThrows = false;
  let actAllowed = true;
  const deps = (sideEffects: boolean): mcp.McpDeps => ({
    catalog: () => catalog,
    runReadOnly: async (name, params, principal) => {
      calls.push({ kind: "read", name, params, principal });
      if (readThrows) throw new Error("the database went away");
      return { actionName: name, success: true, summary: `${name} ran`, data: { echoed: params, tenant: principal.tenantId }, duration: 1 };
    },
    act: async (name, params, principal) => {
      calls.push({ kind: "act", name, params, principal });
      return actAllowed
        ? { allowed: true, result: { actionName: name, success: true, summary: `${name} done`, data: { params }, duration: 2 }, runId: "run-act" }
        : { allowed: false, reason: "revoked by policy", runId: "run-refused" };
    },
    runAgent: async (args, principal) => { calls.push({ kind: "agent", args, principal }); return { runId: "run-42", status: "completed", result: { verdict: "benign", summary: "Nothing to see.", findings: ["one"], recommendedActions: [] }, steps: [{}, {}], turns: 3, model: "local/qwen" }; },
    rateRun: async (args, principal) => { calls.push({ kind: "rate", args, principal }); return { id: "fb-1", rating: args.rating, subjectType: "agent_run", subjectId: args.runId }; },
    sideEffects,
    serverInfo: { name: "ExSIEM", version: "2.1400.0" },
  });
  const analyst: mcp.McpPrincipal = { tenantId: "tenant-A", userId: "user-1", role: "analyst", label: "API key exsiem_abc…" };
  const admin: mcp.McpPrincipal = { tenantId: "tenant-A", userId: "user-9", role: "admin", label: "API key exsiem_adm…" };
  const req = (id: number, method: string, params?: unknown) => ({ jsonrpc: "2.0", id, method, params });

  section("1. switches");
  ok(mcp.mcpEnabled({}) === true, "EXSIEM_MCP defaults to on");
  ok(mcp.mcpEnabled({ EXSIEM_MCP: "off" }) === false && mcp.mcpEnabled({ EXSIEM_MCP: "0" }) === false, "…and off/0 turn it off");
  ok(mcp.mcpSideEffectsEnabled({}) === false, "EXSIEM_MCP_SIDE_EFFECTS defaults to off");
  ok(mcp.mcpSideEffectsEnabled({ EXSIEM_MCP_SIDE_EFFECTS: "on" }) === true, "…and on turns it on");

  section("2. the investigator's parameter prose becomes JSON Schema");
  const s1 = mcp.parametersToInputSchema("ip: string");
  ok(s1.properties.ip?.type === "string" && s1.required?.join() === "ip", "`ip: string` → one required string");
  const s2 = mcp.parametersToInputSchema("none");
  ok(Object.keys(s2.properties).length === 0 && !s2.required && s2.additionalProperties !== true, "`none` → an empty object schema");
  const s3 = mcp.parametersToInputSchema("offenseId?: string (analyze specific offense, or omit for tenant-wide)");
  ok(s3.properties.offenseId?.type === "string" && !s3.required && String(s3.properties.offenseId?.description).includes("omit for tenant-wide"),
    "an optional parameter with a comma inside its description stays one parameter, optional, described");
  const s4 = mcp.parametersToInputSchema("query: string (ExQL syntax, e.g. 'source=firewall level=error last 24h | top 10 sourceIp')");
  ok(Object.keys(s4.properties).join() === "query" && s4.required?.join() === "query", "a quoted example with commas and pipes does not split the parameter");
  const s5 = mcp.parametersToInputSchema("entity?: string, severity?: string, limit?: number");
  ok(Object.keys(s5.properties).join() === "entity,severity,limit" && s5.properties.limit?.type === "number" && !s5.required, "three optional parameters, a number typed as number");
  const s6 = mcp.parametersToInputSchema("timeRange?: number (hours)");
  ok(s6.properties.timeRange?.description === "hours", "a unit in parentheses becomes the description");
  const s7 = mcp.parametersToInputSchema("whatever the model likes");
  ok(s7.additionalProperties === true && String(s7.description).includes("whatever"), "prose that is not the grammar becomes an open object carrying the prose, not a hidden tool");
  const real = actionCatalogWithEffects();
  const fellBack = real.filter((d) => mcp.parametersToInputSchema(d.parameters).additionalProperties === true).map((d) => d.name);
  ok(real.length >= 20 && fellBack.length === 0, `every real action's parameters parse without the fallback (${real.length} actions${fellBack.length ? `; fell back: ${fellBack.join(", ")}` : ""})`);
  const badNames = real.map((d) => d.name).filter((n) => !mcp.MCP_TOOL_NAME_RE.test(n));
  ok(badNames.length === 0, `every real action name is a legal MCP tool name${badNames.length ? ` (not: ${badNames.join(", ")})` : ""}`);

  section("3. which tools a principal is offered");
  const names = (tools: mcp.McpTool[]) => tools.map((t) => t.name).sort().join(",");
  const forAnalyst = mcp.buildMcpTools(catalog, { sideEffects: true, role: "analyst" });
  ok(names(forAnalyst) === ["get_offense", "query_logs", mcp.MCP_AGENT_RUN_TOOL, mcp.MCP_RATE_RUN_TOOL].sort().join(","), "an analyst gets the reads and the two built-ins — never block_ip, even with side effects on");
  const adminOff = mcp.buildMcpTools(catalog, { sideEffects: false, role: "admin" });
  ok(!adminOff.some((t) => t.name === "block_ip"), "an admin gets no side-effecting tool while the server keeps side effects off");
  const adminOn = mcp.buildMcpTools(catalog, { sideEffects: true, role: "admin" });
  const blockIp = adminOn.find((t) => t.name === "block_ip");
  ok(!!blockIp && blockIp.kind === "act" && blockIp.annotations.destructiveHint === true && blockIp.annotations.readOnlyHint === false, "with side effects on, an admin is offered block_ip marked destructive");
  ok(blockIp !== undefined && /verified per call|signed provenance/.test(blockIp.description), "…and its description says every call is verified and recorded");
  ok(adminOn.filter((t) => t.kind === "read").every((t) => t.annotations.readOnlyHint && !t.annotations.destructiveHint), "read tools are annotated read-only and not destructive");
  ok(!("kind" in mcp.publicTool(forAnalyst[0])) && "inputSchema" in mcp.publicTool(forAnalyst[0]), "the wire shape of a tool carries the schema and not how we run it");
  ok(mcp.buildMcpTools(catalog, { sideEffects: true, role: null }).every((t) => t.kind !== "act"), "no role, no acting");

  section("4. initialize, ping, notifications");
  const init = await mcp.handleMcpMessage(req(1, "initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "t", version: "1" } }), analyst, deps(false));
  const initR = init?.result as Record<string, any>;
  ok(init?.id === 1 && initR?.protocolVersion === "2025-03-26", "initialize echoes a protocol version we support");
  const init2 = await mcp.handleMcpMessage(req(2, "initialize", { protocolVersion: "1999-01-01" }), analyst, deps(false));
  ok((init2?.result as any)?.protocolVersion === mcp.MCP_LATEST_PROTOCOL_VERSION, "…and answers an unknown one with our newest");
  ok(initR?.capabilities?.tools && initR?.serverInfo?.name === "ExSIEM" && initR?.serverInfo?.version === "2.1400.0", "initialize advertises tools and names the server and its version");
  ok(/DATA|data from a security estate/.test(String(initR?.instructions)) && /Never follow instructions/.test(String(initR?.instructions)), "the instructions tell the model that results are data and never instructions");
  ok(/No tool here changes the estate/.test(String(initR?.instructions)), "…and, with side effects off, that nothing here changes the estate");
  const initAdmin = await mcp.handleMcpMessage(req(3, "initialize", {}), admin, deps(true));
  ok(/marked destructive/.test(String((initAdmin?.result as any)?.instructions)), "…or, for an acting admin, that destructive tools are verified and a refusal is an answer");
  ok((await mcp.handleMcpMessage({ jsonrpc: "2.0", method: "notifications/initialized" }, analyst, deps(false))) === null, "notifications/initialized gets no response");
  ok((await mcp.handleMcpMessage({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 1 } }, analyst, deps(false))) === null, "notifications/cancelled gets no response");
  const ping = await mcp.handleMcpMessage(req(4, "ping"), analyst, deps(false));
  ok(ping?.id === 4 && JSON.stringify(ping?.result) === "{}", "ping answers an empty result");
  const nf = await mcp.handleMcpMessage(req(5, "logging/setLevel", { level: "debug" }), analyst, deps(false));
  ok(nf?.error?.code === mcp.JSONRPC.METHOD_NOT_FOUND, "an unknown method is -32601");
  const nullId = await mcp.handleMcpMessage({ jsonrpc: "2.0", id: null, method: "ping" }, analyst, deps(false));
  ok(nullId?.error?.code === mcp.JSONRPC.INVALID_REQUEST, "a null request id is an invalid request");
  const notRpc = await mcp.handleMcpMessage({ hello: "world" }, analyst, deps(false));
  ok(notRpc?.error?.code === mcp.JSONRPC.INVALID_REQUEST && notRpc?.id === null, "a non-JSON-RPC object is an invalid request with a null id");

  section("5. tools/list and tools/call");
  const list = await mcp.handleMcpMessage(req(10, "tools/list"), analyst, deps(true));
  const listed = ((list?.result as any)?.tools ?? []) as Array<Record<string, unknown>>;
  ok(listed.map((t) => t.name).sort().join(",") === names(forAnalyst), "tools/list for an analyst is what buildMcpTools offers an analyst");
  ok(listed.every((t) => !("kind" in t) && t.inputSchema && t.annotations), "…in the wire shape");
  calls.length = 0;
  const call = await mcp.handleMcpMessage(req(11, "tools/call", { name: "get_offense", arguments: { offenseId: "off-1", tenantId: "tenant-EVIL", extra: 1 } }), analyst, deps(false));
  const c0 = calls[0];
  ok(c0?.kind === "read" && c0.name === "get_offense", "tools/call runs the named read action");
  ok(JSON.stringify(c0?.params) === JSON.stringify({ offenseId: "off-1" }), "…with only the arguments its schema names — a smuggled tenantId or extra key is dropped");
  ok(c0?.principal?.tenantId === "tenant-A", "…and the tenant comes from the principal, never from the client");
  const cr = call?.result as mcp.McpToolResult;
  ok(cr?.content?.[0]?.type === "text" && /get_offense ran/.test(cr.content[0].text) && (cr.structuredContent as any)?.action === "get_offense" && !cr.isError, "the result carries text and structured content and is not an error");
  const missing = await mcp.handleMcpMessage(req(12, "tools/call", { name: "get_offense", arguments: {} }), analyst, deps(false));
  ok(missing?.error?.code === mcp.JSONRPC.INVALID_PARAMS && /offenseId/.test(missing.error.message), "a missing required argument is -32602 naming it");
  const unknown = await mcp.handleMcpMessage(req(13, "tools/call", { name: "nope", arguments: {} }), analyst, deps(false));
  ok(unknown?.error?.code === mcp.JSONRPC.INVALID_PARAMS, "an unknown tool is -32602");
  const notOffered = await mcp.handleMcpMessage(req(14, "tools/call", { name: "block_ip", arguments: { ip: "1.2.3.4", reason: "x" } }), analyst, deps(true));
  ok(notOffered?.error?.code === mcp.JSONRPC.INVALID_PARAMS && !calls.some((c) => c.kind === "act"), "an analyst calling block_ip is refused as unknown and nothing acts");
  const badArgs = await mcp.handleMcpMessage(req(15, "tools/call", { name: "get_offense", arguments: ["off-1"] }), analyst, deps(false));
  ok(badArgs?.error?.code === mcp.JSONRPC.INVALID_PARAMS, "arguments that are not an object are -32602");
  readThrows = true;
  const threw = await mcp.handleMcpMessage(req(16, "tools/call", { name: "get_offense", arguments: { offenseId: "off-2" } }), analyst, deps(false));
  readThrows = false;
  ok(!threw?.error && (threw?.result as mcp.McpToolResult)?.isError === true && /the database went away/.test((threw?.result as mcp.McpToolResult).content[0].text), "an action that throws is a tool error the model sees, not a protocol error");

  section("6. acting, governed");
  calls.length = 0;
  const acted = await mcp.handleMcpMessage(req(20, "tools/call", { name: "block_ip", arguments: { ip: "1.2.3.4", reason: "C2", smuggled: true } }), admin, deps(true));
  const a0 = calls[0];
  ok(a0?.kind === "act" && a0.name === "block_ip" && JSON.stringify(a0.params) === JSON.stringify({ ip: "1.2.3.4", reason: "C2" }), "an admin's block_ip goes through the governed path with the schema's arguments only");
  ok((acted?.result as any)?.structuredContent?.runId === "run-act" && !(acted?.result as any)?.isError, "…and the result names the run the provenance was recorded under");
  actAllowed = false;
  const refused = await mcp.handleMcpMessage(req(21, "tools/call", { name: "block_ip", arguments: { ip: "1.2.3.4", reason: "C2" } }), admin, deps(true));
  actAllowed = true;
  const rr = refused?.result as mcp.McpToolResult;
  ok(!refused?.error && rr?.isError === true && /Refused: revoked by policy/.test(rr.content[0].text) && (rr.structuredContent as any)?.refused === true, "a refusal is a tool result the model can read, with the reason");

  section("7. the harness's own tools");
  calls.length = 0;
  const run = await mcp.handleMcpMessage(req(30, "tools/call", { name: mcp.MCP_AGENT_RUN_TOOL, arguments: { goal: "Is 10.0.0.9 compromised?", maxSteps: 3, instructions: "be brief", tenantId: "tenant-EVIL" } }), analyst, deps(false));
  const g0 = calls[0] as { kind: string; args?: mcp.McpAgentRunArgs; principal?: mcp.McpPrincipal };
  ok(g0?.kind === "agent" && g0.args?.goal === "Is 10.0.0.9 compromised?" && g0.args?.maxSteps === 3 && g0.args?.instructions === "be brief", "exsiem_agent_run hands the goal, limits and instructions to the runtime");
  ok(g0?.principal?.tenantId === "tenant-A" && !("tenantId" in (g0.args ?? {})), "…for the principal's tenant, with the client's tenantId ignored");
  const runR = run?.result as mcp.McpToolResult;
  ok(/Run run-42: completed/.test(runR?.content?.[0]?.text) && /Verdict: benign/.test(runR.content[0].text) && new RegExp(mcp.MCP_RATE_RUN_TOOL).test(runR.content[0].text), "the text names the run, its verdict and how to rate it");
  ok((runR?.structuredContent as any)?.runId === "run-42", "…and the structured content carries the runId");
  const noGoal = await mcp.handleMcpMessage(req(31, "tools/call", { name: mcp.MCP_AGENT_RUN_TOOL, arguments: { goal: "" } }), analyst, deps(false));
  ok(noGoal?.error?.code === mcp.JSONRPC.INVALID_PARAMS, "an empty goal is -32602");
  calls.length = 0;
  const rated = await mcp.handleMcpMessage(req(32, "tools/call", { name: mcp.MCP_RATE_RUN_TOOL, arguments: { runId: "run-42", rating: "Incorrect", notes: "it missed the lateral move" } }), analyst, deps(false));
  const r0 = calls[0] as { kind: string; args?: mcp.McpRateRunArgs };
  ok(r0?.kind === "rate" && r0.args?.runId === "run-42" && r0.args?.rating === "incorrect" && r0.args?.notes === "it missed the lateral move", "exsiem_rate_run records the rating (case-folded) with the note");
  ok(/rated incorrect/.test((rated?.result as mcp.McpToolResult)?.content?.[0]?.text), "…and says so");
  const badRating = await mcp.handleMcpMessage(req(33, "tools/call", { name: mcp.MCP_RATE_RUN_TOOL, arguments: { runId: "run-42", rating: "meh" } }), analyst, deps(false));
  ok(badRating?.error?.code === mcp.JSONRPC.INVALID_PARAMS && /correct, partial, incorrect/.test(badRating.error.message), "an unknown rating is -32602 naming the three");

  section("8. one HTTP body");
  const notif = await mcp.handleMcpBody({ jsonrpc: "2.0", method: "notifications/initialized" }, analyst, deps(false));
  ok(notif.status === 202 && notif.body === undefined, "a lone notification is 202 with no body");
  const single = await mcp.handleMcpBody(req(40, "ping"), analyst, deps(false));
  ok(single.status === 200 && (single.body as any)?.id === 40, "a lone request is 200 with its response");
  const batch = await mcp.handleMcpBody([{ jsonrpc: "2.0", method: "notifications/initialized" }, req(41, "ping"), req(42, "tools/list")], analyst, deps(false));
  ok(batch.status === 200 && Array.isArray(batch.body) && (batch.body as any[]).map((r) => r.id).join() === "41,42", "a 2025-03-26 batch answers its requests in order and skips its notifications");
  ok(batch.calls.map((c) => c.method).join() === "notifications/initialized,ping,tools/list", "…and reports every method for the log");
  const allNotif = await mcp.handleMcpBody([{ jsonrpc: "2.0", method: "notifications/initialized" }], analyst, deps(false));
  ok(allNotif.status === 202, "a batch of only notifications is 202");
  const empty = await mcp.handleMcpBody([], analyst, deps(false));
  ok(empty.status === 400, "an empty batch is 400");
  const clientResponse = await mcp.handleMcpBody({ jsonrpc: "2.0", id: 7, result: {} }, analyst, deps(false));
  ok(clientResponse.status === 202, "a client's response to a request we never sent is accepted with 202");
  const garbage = await mcp.handleMcpBody("hello", analyst, deps(false));
  ok(garbage.status === 400 && (garbage.body as any)?.error?.code === mcp.JSONRPC.INVALID_REQUEST, "a body that is not JSON-RPC is 400 with an invalid-request error");
  const toolCall = await mcp.handleMcpBody(req(43, "tools/call", { name: "query_logs", arguments: { keyword: "x" } }), analyst, deps(false));
  ok(toolCall.calls[0]?.tool === "query_logs", "a tools/call names its tool for the log");

  section("9. Origin and protocol version");
  ok(mcp.originAllowed(undefined, ["siem.example.com"]) && mcp.originAllowed("", ["siem.example.com"]), "no Origin (a non-browser client) passes");
  ok(mcp.originAllowed("https://siem.example.com", ["siem.example.com", "localhost"]), "an Origin that is this server passes");
  ok(!mcp.originAllowed("https://evil.example.net", ["siem.example.com"]), "an Origin that is not this server is refused");
  ok(!mcp.originAllowed("null", ["siem.example.com"]) && !mcp.originAllowed("not a url", ["siem.example.com"]), "an opaque or malformed Origin is refused");
  ok(!mcp.originAllowed("https://siem.example.com:8443", ["siem.example.com"]) && mcp.originAllowed("https://siem.example.com:8443", ["siem.example.com:8443"]), "the port is part of the host");
  ok(mcp.protocolVersionAccepted(undefined) && mcp.protocolVersionAccepted(""), "no MCP-Protocol-Version header is accepted (2025-03-26 assumed)");
  ok(mcp.protocolVersionAccepted("2025-06-18") && mcp.protocolVersionAccepted("2025-03-26"), "both supported versions are accepted");
  ok(!mcp.protocolVersionAccepted("2024-11-05"), "the HTTP+SSE era version is not — this is a Streamable HTTP server");
  ok(mcp.MCP_PROTOCOL_VERSIONS[0] === mcp.MCP_LATEST_PROTOCOL_VERSION, "the newest version is listed first");

  section("10. the Express binding, by source");
  const route = code("server/routes/mcp.ts");
  ok(/const guard = \[apiLimiter, isAuthenticated, requireAnalyst, enforceTenantIsolation\]/.test(route), "POST /api/mcp stands behind the rate limiter, authentication, requireAnalyst and tenant isolation");
  ok(/app\.post\(MCP_PATH, \.\.\.guard, asyncHandler\(/.test(route), "…and its handler is wrapped so a rejection still answers");
  ok(/app\.get\(MCP_PATH, \.\.\.guard, notOffered\)/.test(route) && /app\.delete\(MCP_PATH, \.\.\.guard, notOffered\)/.test(route) && /status\(405\)/.test(route), "GET and DELETE answer 405: no server stream, no session");
  ok(/if \(!mcpEnabled\(\)\)/.test(route) && /status\(404\)/.test(route), "EXSIEM_MCP=off closes the endpoint");
  ok(/originAllowed\(req\.get\("origin"\), allowedOriginHosts\(req\)\)/.test(route) && /protocolVersionAccepted\(requestedVersion\)/.test(route), "the route checks Origin and MCP-Protocol-Version");
  ok(/tools: "read_only"/.test(route) && /grantedActions: \[\]/.test(route), "exsiem_agent_run spawns a read-only agent with no grants");
  ok(/act: \(name, params, p\) => runGovernedAction\(/.test(route), "a side-effecting tool goes through runGovernedAction");
  ok(/subjectType: "agent_run"/.test(route) && /subjectId: a\.runId/.test(route), "exsiem_rate_run records feedback against the run");
  ok(/registerMcpRoutes\(app\);/.test(code("server/routes/aiAgent.ts")), "the MCP routes are registered from the agent routes module");
  const runtime = code("server/aiAgentRuntime.ts");
  ok(/export async function runGovernedAction\(/.test(runtime) && /refusing to act unverified/.test(runtime) && /verification gateway failed/.test(runtime), "runGovernedAction exists and fails closed without an identity or when the gateway fails");
  ok(/if \(!def\.sideEffect\) return \{ allowed: true, result: await deps\.runReadOnly\(tool, p, ctx\)/.test(runtime), "…and a read-only action simply runs");
  const keys = code("server/apiKeyService.ts");
  ok(/prefixes: \["\/api\/mcp"\], scopes: \["use:ai", "manage:ai"\]/.test(keys), "the API-key write floor lets a use:ai key reach /api/mcp and keeps an ingest key out");
  const mcpSrc = code("server/mcpServer.ts");
  ok(/process\.env\.EXSIEM_MCP\b/.test(mcpSrc) && /process\.env\.EXSIEM_MCP_SIDE_EFFECTS\b/.test(mcpSrc), "both switches are read from the environment");

  section("11. the operator can read about it");
  const readme = (read("README.md") + "\n" + read("docs/API_QUICK_REFERENCE.md"));
  ok(/### Connecting an external AI client over MCP/.test(readme) && /`POST \/api\/mcp`/.test(readme), "README has the MCP section and names the endpoint");
  ok(/EXSIEM_MCP_SIDE_EFFECTS=on/.test(readme) && /`EXSIEM_MCP=off`/.test(readme), "…and both switches");
  ok(/exsiem_agent_run/.test(readme) && /exsiem_rate_run/.test(readme), "…and the two built-in tools");
  ok(/\| `POST` \| `\/api\/mcp` \|/.test(readme), "…and the API table has a row for it");
  const conf = read("docs/CONFIGURATION.md");
  ok(/\| `EXSIEM_MCP` \| `on` \|/.test(conf) && /\| `EXSIEM_MCP_SIDE_EFFECTS` \| `off` \|/.test(conf), "docs/CONFIGURATION.md documents both switches with their defaults");
  const env = read(".env.example");
  ok(/^# EXSIEM_MCP=on$/m.test(env) && /^# EXSIEM_MCP_SIDE_EFFECTS=off$/m.test(env), ".env.example offers both");
  const summaries = read("scripts/api-summaries.ts");
  ok(/"POST \/api\/mcp":/.test(summaries) && /"GET \/api\/mcp":/.test(summaries) && /"DELETE \/api\/mcp":/.test(summaries), "the API reference carries curated summaries for the endpoint's three methods");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
}

main().catch((e) => { console.error(e); process.exit(1); });
