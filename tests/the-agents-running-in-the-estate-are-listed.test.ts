/** ExSIEM — release regression test. */
/**
 * The AI agents running in the estate are listed, from logs the SIEM already
 * has — and ordinary programs are not listed as agents.
 *
 * WHY. Nobody deploys "an AI agent" the way they deploy a server. A developer
 * installs a coding assistant, a script calls a model API, somebody wires a
 * tool server into a chat client; each has a shell or a key and a person's
 * permissions, and none is in an asset register.
 *
 * WHAT IS PINNED.
 *   1. What a log is evidence of: an agent runtime or model server started —
 *      directly, through a shell, through an interpreter or a package runner;
 *      a tool server launched; a model API reached. A compiler, git, a shell
 *      opened to type into, and a line that merely mentions a name are not.
 *   2. The list: one row per host, user and agent with first/last seen and the
 *      evidence behind it; model API traffic from a host is attached to the
 *      agent seen there, or is its own "unidentified" row; a paced shell is
 *      attached to the named agent of that user and host, or is its own row.
 *   3. Live: the route returns the caller's tenant's list from real rows —
 *      including a paced shell the behaviour engine recorded — and nothing of
 *      another tenant's; no session, no list.
 *   4. The pattern the database is asked with admits every line the
 *      classifier would accept.
 *
 * Not shown: completeness. The list is what the logs record and what the
 * catalogue of names knows.
 *
 * Run: npx tsx --env-file=.env tests/the-agents-running-in-the-estate-are-listed.test.ts
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";
import { sightingOf, buildAgentInventory, INVENTORY_SQL_PREFILTER, type InventoryLog } from "../server/agentInventory";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };
const NOW = Date.now();
const proc = (cmd: string, o: Partial<InventoryLog> = {}): InventoryLog => ({ timestamp: new Date(NOW - 60_000), source: "dev-11", user: "dana", processCommandLine: cmd, ...o });
const net = (message: string, o: Partial<InventoryLog> = {}): InventoryLog => ({ timestamp: new Date(NOW - 30_000), source: "dns-01", sourceIp: "10.4.4.11", message, ...o });
const id = (l: InventoryLog) => sightingOf(l)?.kind?.id ?? (sightingOf(l) ? `net:${sightingOf(l)!.modelHost}` : null);

const AGENT_LINES: Array<[string, string]> = [
  ["/usr/local/bin/claude --model sonnet", "claude-code"],
  ["node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js -p 'fix the build'", "claude-code"],
  ["codex exec 'add a test'", "codex-cli"],
  ["bash -c 'codex exec \"add a test\"'", "codex-cli"],
  ["npx gemini", "gemini-cli"],
  ["python3 -m aider --model sonnet src/app.py", "aider"],
  ["/usr/bin/python3 /home/dev/.local/bin/aider", "aider"],
  ["C:\\Users\\dev\\AppData\\Local\\Programs\\Ollama\\ollama.exe run llama3", "ollama"],
  ["ollama serve", "ollama"],
  ["npx -y @modelcontextprotocol/server-filesystem /srv/data", "mcp-server"],
  ["uvx mcp-server-git --repository .", "mcp-server"],
  ["node /opt/tools/github-mcp-server/dist/index.js", "mcp-server"],
];
const ORDINARY = ["/usr/bin/gcc -c main.c", "git status", "/bin/bash", "bash --login", "ls -la /srv", "python3 manage.py migrate", "node server.js", "npm install", "npx tsc --noEmit", "curl -s https://example.com", "vim notes-about-claude.txt", "grep -r ollama /etc"];

console.log("\n=== 1. what a log is evidence of ===");
{
  for (const [cmd, want] of AGENT_LINES) ok(id(proc(cmd)) === want, `${want.padEnd(11)} ← ${cmd.slice(0, 78)}`);
  ok(ORDINARY.every((c) => sightingOf(proc(c)) === null), `none of ${ORDINARY.length} ordinary command lines is — a compiler, git, a shell, a file or a search that merely names one`);
  ok(sightingOf(proc("npx -y @modelcontextprotocol/server-filesystem /srv"))?.toolServer === "@modelcontextprotocol/server-filesystem", "a tool server is named");
  ok(id({ timestamp: new Date(), source: "edr", user: "dana", message: 'Process Create: Image: /usr/local/bin/claude CommandLine: /usr/local/bin/claude -p "summarise" CurrentDirectory: /home/dana User: dana' }) === "claude-code", "read from Sysmon text as well as the parsed field");
  ok(id(net("query[A] api.anthropic.com from 10.4.4.11")) === "net:api.anthropic.com" && id(net("CONNECT api.openai.com:443 200 user=dana")) === "net:api.openai.com"
    && id(net("TCP_TUNNEL/200 CONNECT mycorp-eastus.openai.azure.com:443")) === "net:*.openai.azure.com" && id(net("dns query bedrock-runtime.us-east-1.amazonaws.com A")) === "net:bedrock-runtime.*.amazonaws.com",
    "a model API reached, by host name in DNS and proxy lines");
  ok(sightingOf(net("query[A] www.example.com from 10.4.4.11")) === null && sightingOf(net("GET https://docs.anthropic.com/en/docs 200")) === null, "another host, or a documentation site, is not");
}

console.log("\n=== 2. the list ===");
{
  const logs: InventoryLog[] = [
    proc("/usr/local/bin/claude --model sonnet", { id: "a1", timestamp: new Date(NOW - 3 * 3600_000) }),
    proc("/usr/local/bin/claude -p 'again'", { id: "a2", timestamp: new Date(NOW - 600_000) }),
    proc("npx -y @modelcontextprotocol/server-filesystem /srv", { id: "a3" }),
    proc("uvx mcp-server-git --repository .", { id: "a4" }),
    proc("ollama serve", { id: "a5", source: "gpu-02", user: "svc-ml" }),
    net("query[A] api.anthropic.com", { id: "n1", sourceIp: "dev-11" }),
    net("CONNECT api.openai.com:443", { id: "n2", sourceIp: "10.9.9.9" }),
    proc("git status", { id: "x1" }),
  ];
  const inv = buildAgentInventory(logs, [
    { host: "dev-11", user: "dana", firstTs: NOW - 500_000, lastTs: NOW - 100_000, calls: 40, sample: "bash -c ls -la" },
    { host: "db-02", user: "mallory", firstTs: NOW - 400_000, lastTs: NOW - 50_000, calls: 30, sample: "bash -c whoami" },
  ]);
  const find = (agentId: string, host: string) => inv.find((r) => r.agentId === agentId && r.host === host);
  const cc = find("claude-code", "dev-11");
  ok(cc && cc.user === "dana" && cc.role === "coding agent" && new Date(cc.lastSeen).getTime() - new Date(cc.firstSeen).getTime() > 2 * 3600_000, `one row for the agent on that host as that user, first to last seen  [${cc?.events} events]`);
  ok(cc?.evidence.join(",") === "process,pace,network" && cc.modelHosts.join(",") === "api.anthropic.com", `the paced shell and the model API traffic from that host are attached to it  [${cc?.evidence.join(", ")}; ${cc?.modelHosts}]`);
  const mcp = find("mcp-server", "dev-11");
  ok(mcp?.toolServers.join(",") === "@modelcontextprotocol/server-filesystem,mcp-server-git" && mcp.modelHosts.length === 0, "its tool servers are a row of their own, each named, and are not credited with the traffic");
  ok(find("ollama", "gpu-02")?.role === "model server", "a local model server on another host is its own row");
  const un = find("unidentified-model-client", "10.9.9.9");
  ok(un?.role === "unidentified" && un.modelHosts.join(",") === "api.openai.com" && un.evidence.join(",") === "network", "a host that reached a model API with no agent seen on it is listed as unidentified");
  const sh = find("unidentified-shell-agent", "db-02");
  ok(sh?.user === "mallory" && sh.evidence.join(",") === "pace" && sh.sampleCommand === "bash -c whoami", "a paced shell with no named agent is listed as an unidentified agent");
  ok(inv.length === 5 && !inv.some((r) => /git/.test(r.sampleCommand ?? "") && r.agentId !== "mcp-server"), `five rows, and git is not one of them  [${inv.map((r) => r.agentId).join(", ")}]`);
}

console.log("\n=== 4. the database pattern admits what the classifier accepts ===");
{
  const re = new RegExp(INVENTORY_SQL_PREFILTER, "i");
  const all = AGENT_LINES.map(([c]) => c).concat(["query[A] api.anthropic.com", "CONNECT api.openai.com:443", "x mycorp.openai.azure.com", "bedrock-runtime.us-east-1.amazonaws.com", "generativelanguage.googleapis.com", "api.mistral.ai", "openrouter.ai", "api.groq.com", "api.deepseek.com", "api.x.ai", "api.cohere.com", "api.together.xyz", "api.perplexity.ai", "us-central1-aiplatform.googleapis.com"]);
  const missed = all.filter((l) => !re.test(l));
  ok(missed.length === 0, `every one of ${all.length} evidence lines passes it  [missed: ${missed.join(" | ") || "none"}]`);
}

if (!requireLiveDb("the route on a real database")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

console.log("\n=== 3. live: the route ===");
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomUUID().replace(/-/g, "") + randomUUID().replace(/-/g, "");
process.env.EXSIEM_OFFLINE ||= "true";
const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { registerAgentInventoryRoutes } = await import("../server/agentInventoryRoutes");
const S = randomUUID().slice(0, 8);
const tenantA = randomUUID(), tenantB = randomUUID(), userA = randomUUID(), userB = randomUUID();
let SESSION: Record<string, any> | null = null;
const app = express();
app.use(express.json());
app.use((req: any, _res, next) => { req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() }; next(); });
registerAgentInventoryRoutes(app as any);
const server = app.listen(0);
await new Promise<void>((r) => server.once("listening", () => r()));
const port = (server.address() as any).port;
const get = async (path: string) => { const r = await fetch(`http://127.0.0.1:${port}${path}`); let b: any = null; try { b = await r.json(); } catch { /* not json */ } return { status: r.status, body: b }; };
try {
  for (const [t, n] of [[tenantA, "A"], [tenantB, "B"]] as const) await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${t}, ${`inv-${n}-${S}`}, ${`${n}-${S}@example.test`})`);
  await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES (${userA}, ${`a-${S}@example.test`}, 'Ann', 'Analyst', ${tenantA}, 'analyst')`);
  await db.execute(sql`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES (${userB}, ${`b-${S}@example.test`}, 'Bo', 'Analyst', ${tenantB}, 'analyst')`);
  const ins = async (tenant: string, source: string, user: string | null, message: string, cmd: string | null, ip: string | null = null) =>
    db.execute(sql`INSERT INTO security_logs (id, tenant_id, timestamp, source, level, message, category, "user", source_ip, normalized_payload)
                   VALUES (${randomUUID()}, ${tenant}, now() - interval '5 minutes', ${source}, 'info', ${message}, 'process', ${user}, ${ip},
                           ${cmd ? JSON.stringify({ process: { command_line: cmd } }) : null}::jsonb)`);
  await ins(tenantA, "dev-11", "dana", "process started", "/usr/local/bin/claude --model sonnet");
  await ins(tenantA, "dev-11", "dana", "process started", "npx -y @modelcontextprotocol/server-filesystem /srv");
  await ins(tenantA, "dev-11", "dana", "process started", "git status");
  await ins(tenantA, "edr", "omar", 'Process Create: Image: /usr/bin/ollama CommandLine: ollama serve CurrentDirectory: / User: omar', null);
  await ins(tenantA, "dns-01", null, "query[A] api.openai.com from 10.9.9.9", null, "10.9.9.9");
  await ins(tenantB, "b-host", "zed", "process started", "codex exec 'x'");
  await db.execute(sql`INSERT INTO ueba_anomalies (id, tenant_id, anomaly_type, anomaly_category, severity, description, detected_at, evidence_data, status)
                       VALUES (${randomUUID()}, ${tenantA}, 'agent_pace', 'Execution', 'critical', ${'"mallory" on db-02 started 30 separate shells in 2 min'}, now() - interval '3 minutes',
                               ${JSON.stringify({ host: "db-02", calls: 30, spanSeconds: 120, sample: ["bash -c whoami"] })}::jsonb, 'new')`);

  SESSION = null;
  ok((await get("/api/ai-security/agent-inventory")).status === 401, "no session, no list");
  SESSION = { nativeUserId: userA, loginAt: Date.now() };
  const a = await get("/api/ai-security/agent-inventory?hours=24");
  const ids = (a.body?.agents ?? []).map((r: any) => `${r.agentId}@${r.host}`).sort();
  ok(a.status === 200 && a.body?.truncated === false && ids.join(" ") === "claude-code@dev-11 mcp-server@dev-11 ollama@edr unidentified-model-client@10.9.9.9 unidentified-shell-agent@db-02",
    `the tenant's list, from real rows: the agent, its tool server, a model server read from Sysmon text, a model API client, and the paced shell  [${a.status}: ${ids.join(" ")}]`);
  ok(!JSON.stringify(a.body).includes("b-host") && !JSON.stringify(a.body).includes("codex"), "nothing of another tenant's");
  SESSION = { nativeUserId: userB, loginAt: Date.now() };
  const b = await get("/api/ai-security/agent-inventory?hours=24");
  ok(b.status === 200 && b.body?.agents?.length === 1 && b.body.agents[0].agentId === "codex-cli", "and the other tenant sees only its own");
  ok((await get("/api/ai-security/agent-inventory?hours=999999")).body?.hours === 168 && (await get("/api/ai-security/agent-inventory?hours=abc")).body?.hours === 24, "the window is bounded to a week and defaults to a day");
} finally {
  for (const t of [tenantA, tenantB]) {
    await db.execute(sql`DELETE FROM ueba_anomalies WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM security_logs WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM users WHERE tenant_id = ${t}`).catch(() => {});
    await db.execute(sql`DELETE FROM tenants WHERE id = ${t}`).catch(() => {});
  }
  server.close();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
process.exit(failed ? 1 : 0);
