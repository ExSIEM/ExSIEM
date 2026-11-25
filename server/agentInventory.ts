/**
 * ExSIEM — which AI agents are running in the estate, who started them, and
 * what they reached. Built from logs the SIEM already has.
 *
 * Nobody decides to deploy "an AI agent" the way they decide to deploy a
 * server. A developer installs a coding assistant; a script calls a model API;
 * somebody wires a tool server into a chat client. Each is a program with a
 * shell or an API key and a person's permissions, and none of them is in an
 * asset register. This reads three kinds of evidence out of process and
 * network logs and puts them in one list:
 *
 *   PROCESS   a known agent runtime or model server was started (by its
 *             command name), or a tool server was launched for one (an MCP
 *             server, by the way those are started).
 *   NETWORK   a host talked to a model API (by host name in DNS, proxy or
 *             firewall logs).
 *   PACE      a shell was driven at a model's pace (agentPace.ts) — an agent
 *             with no recognisable name.
 *
 * One row per host, user and agent, with first and last seen, the evidence
 * behind it, the model APIs and tool servers seen with it, and a sample
 * command.
 *
 * ── LIMITS, WHICH THE SCREEN ALSO STATES ────────────────────────────────
 * It finds what the logs record. Without process-creation logs that carry
 * command lines there is no PROCESS or PACE evidence; without DNS or proxy logs
 * there is no NETWORK evidence. The catalogue of names below is a list of what
 * is known today and goes stale — an agent that is not on it shows up only by
 * its pace or its traffic, as "unidentified". A browser tab talking to a chat
 * product and an agent calling the same API look the same on the network. And
 * "what it reached" is what was logged beside it, not a capability analysis.
 */
import { parseShellCall, verbsOf } from "./agentPace";

export type AgentEvidence = "process" | "network" | "pace";

export interface AgentKind {
  id: string;
  label: string;
  /** What kind of thing it is, for the reader. */
  role: "coding agent" | "agent framework" | "model server" | "tool server";
}

// Command names as they appear in a process-creation log: the executable's
// base name, or the first argument of an interpreter (`python -m aider`,
// `npx @scope/pkg`). Lower case.
const PROCESS_NAMES: Array<{ re: RegExp; kind: AgentKind }> = [
  { re: /^claude(?:-code)?$/, kind: { id: "claude-code", label: "Claude Code", role: "coding agent" } },
  { re: /^codex$/, kind: { id: "codex-cli", label: "Codex CLI", role: "coding agent" } },
  { re: /^gemini$/, kind: { id: "gemini-cli", label: "Gemini CLI", role: "coding agent" } },
  { re: /^aider$/, kind: { id: "aider", label: "Aider", role: "coding agent" } },
  { re: /^cursor-agent$/, kind: { id: "cursor-agent", label: "Cursor agent", role: "coding agent" } },
  { re: /^goose$/, kind: { id: "goose", label: "Goose", role: "coding agent" } },
  { re: /^opencode$/, kind: { id: "opencode", label: "opencode", role: "coding agent" } },
  { re: /^(?:open-interpreter|interpreter)$/, kind: { id: "open-interpreter", label: "Open Interpreter", role: "coding agent" } },
  { re: /^(?:autogpt|auto-gpt)$/, kind: { id: "autogpt", label: "AutoGPT", role: "agent framework" } },
  { re: /^crewai$/, kind: { id: "crewai", label: "CrewAI", role: "agent framework" } },
  { re: /^ollama$/, kind: { id: "ollama", label: "Ollama", role: "model server" } },
  { re: /^(?:llama-server|llama-cli)$/, kind: { id: "llama-cpp", label: "llama.cpp", role: "model server" } },
  { re: /^(?:lms|lm-studio)$/, kind: { id: "lm-studio", label: "LM Studio", role: "model server" } },
];
const MCP_KIND: AgentKind = { id: "mcp-server", label: "MCP tool server", role: "tool server" };
/**
 * A tool server started for an agent, by the way those are named and started:
 * `npx -y @modelcontextprotocol/server-filesystem`, `uvx mcp-server-git`,
 * `node …/github-mcp-server`. The scoped official packages by their scope; the
 * rest by a name that begins or ends with "mcp".
 */
const MCP_SCOPED = /@modelcontextprotocol\/server-[a-z0-9._-]+/i;
const MCP_NAMED = /^(?:mcp-server-[a-z0-9._-]+|[a-z0-9._-]+-mcp(?:-server)?|mcp-[a-z0-9._-]+)$/;

/** Model API hosts, as they appear in DNS, proxy and firewall logs. */
const MODEL_HOSTS: Array<{ re: RegExp; label: string }> = [
  { re: /\bapi\.anthropic\.com\b/i, label: "api.anthropic.com" },
  { re: /\bapi\.openai\.com\b/i, label: "api.openai.com" },
  { re: /\b[a-z0-9-]+\.openai\.azure\.com\b/i, label: "*.openai.azure.com" },
  { re: /\bgenerativelanguage\.googleapis\.com\b/i, label: "generativelanguage.googleapis.com" },
  { re: /\b[a-z0-9-]+-aiplatform\.googleapis\.com\b/i, label: "*-aiplatform.googleapis.com" },
  { re: /\bbedrock-runtime\.[a-z0-9-]+\.amazonaws\.com\b/i, label: "bedrock-runtime.*.amazonaws.com" },
  { re: /\bapi\.mistral\.ai\b/i, label: "api.mistral.ai" },
  { re: /\bapi\.cohere\.(?:com|ai)\b/i, label: "api.cohere.com" },
  { re: /\bapi\.groq\.com\b/i, label: "api.groq.com" },
  { re: /\bopenrouter\.ai\b/i, label: "openrouter.ai" },
  { re: /\bapi\.x\.ai\b/i, label: "api.x.ai" },
  { re: /\bapi\.deepseek\.com\b/i, label: "api.deepseek.com" },
  { re: /\bapi\.together\.xyz\b/i, label: "api.together.xyz" },
  { re: /\bapi\.perplexity\.ai\b/i, label: "api.perplexity.ai" },
];

/**
 * One regular expression, for the database: a line that cannot match this
 * cannot be evidence, so only lines that do are read. Case-insensitive.
 */
export const INVENTORY_SQL_PREFILTER =
  "(claude|codex|gemini|aider|cursor-agent|goose|opencode|interpreter|autogpt|auto-gpt|crewai|ollama|llama-server|llama-cli|lm-studio|mcp|modelcontextprotocol|"
  + "anthropic\\.com|openai\\.com|openai\\.azure\\.com|generativelanguage\\.googleapis|aiplatform\\.googleapis|bedrock-runtime|mistral\\.ai|cohere\\.|groq\\.com|openrouter\\.ai|api\\.x\\.ai|deepseek\\.com|together\\.xyz|perplexity\\.ai)";

export interface InventoryLog {
  id?: string;
  timestamp: Date | string | number;
  source?: string | null;
  user?: string | null;
  sourceIp?: string | null;
  message?: string | null;
  processCommandLine?: string | null;
}

export interface AgentSighting {
  kind: AgentKind | null;          // null: a model API was reached, by nothing recognisable
  evidence: AgentEvidence;
  modelHost?: string;
  toolServer?: string;
  command?: string;
}

function commandLineOf(l: InventoryLog): string {
  if (typeof l.processCommandLine === "string" && l.processCommandLine) return l.processCommandLine;
  const msg = typeof l.message === "string" ? l.message.slice(0, 6000) : "";
  const m = /"(?:command_line|CommandLine|cmdline|commandLine)"\s*:\s*"((?:[^"\\]|\\.){3,4000})"/.exec(msg)
    ?? /\bProcess Command Line:\s*(.{3,4000}?)(?:\s{2,}|\r|\n|$)/.exec(msg)
    ?? /\bCommandLine[:=]\s*(.{3,4000}?)(?:\s+(?:CurrentDirectory|User|LogonGuid|ParentImage|ParentCommandLine)[:=]|\r|\n|$)/.exec(msg);
  return m ? m[1].replace(/\\(["\\/])/g, "$1") : "";
}

/**
 * The names a command line could be known by: the program, or — past an
 * interpreter or a package runner — what it was asked to run, and for a script
 * path the directories it sits in (`node …/@anthropic-ai/claude-code/cli.js`
 * is known by "claude-code", not by "cli").
 */
function namesOf(cmd: string): string[] {
  const words = cmd.trim().split(/\s+/).map((w) => w.replace(/^["']|["']$/g, ""));
  const base = (w: string) => w.toLowerCase().replace(/^.*[\\/]/, "").replace(/\.(?:exe|cmd|js|mjs|cjs|py)$/, "");
  const first = base(words[0] ?? "");
  let i = 1;
  if (/^(?:python\d?(?:\.\d+)?|py)$/.test(first) && words[1] === "-m") return [base(words[2] ?? "")];
  if (/^(?:npx|bunx|uvx|pipx|pnpm|yarn|npm)$/.test(first)) {
    while (i < words.length && (/^-/.test(words[i]) || /^(?:dlx|exec|run|x)$/.test(words[i]))) i++;
    return [base((words[i] ?? "").replace(/@[\d.^~x*-]+$|@latest$/, ""))];
  }
  if (/^(?:node|bun|deno|python\d?(?:\.\d+)?|py)$/.test(first)) {
    while (i < words.length && /^-/.test(words[i])) i++;
    const script = words[i] ?? "";
    const dirs = script.toLowerCase().split(/[\\/]+/).slice(0, -1).reverse().filter((d) => d && !/^(?:dist|bin|lib|build|src|node_modules|\.local|site-packages|scripts)$/.test(d) && !d.startsWith("@"));
    return [base(script), ...dirs.slice(0, 3)];
  }
  return [first];
}

/** What, if anything, this log is evidence of. */
export function sightingOf(l: InventoryLog): AgentSighting | null {
  const cmd = commandLineOf(l);
  if (cmd) {
    // An agent runs its commands through a shell; what the shell was asked to
    // run is the program that matters, not the shell.
    const inner = parseShellCall(cmd);
    const line = inner ? inner.command : cmd;
    const names = namesOf(line).filter(Boolean);
    if (inner && names.length === 0) names.push(...verbsOf(line).slice(0, 1));
    for (const n of names) for (const p of PROCESS_NAMES) if (p.re.test(n)) return { kind: p.kind, evidence: "process", command: cmd.slice(0, 240) };
    const scoped = MCP_SCOPED.exec(line);
    if (scoped) return { kind: MCP_KIND, evidence: "process", toolServer: scoped[0].toLowerCase(), command: cmd.slice(0, 240) };
    const named = names.find((n) => MCP_NAMED.test(n));
    if (named) return { kind: MCP_KIND, evidence: "process", toolServer: named, command: cmd.slice(0, 240) };
    return null;
  }
  const msg = typeof l.message === "string" ? l.message.slice(0, 4000) : "";
  for (const h of MODEL_HOSTS) if (h.re.test(msg)) return { kind: null, evidence: "network", modelHost: h.label };
  return null;
}

export interface InventoryEntry {
  host: string;
  user: string | null;
  agentId: string;
  agent: string;
  role: AgentKind["role"] | "unidentified";
  evidence: AgentEvidence[];
  firstSeen: string;
  lastSeen: string;
  events: number;
  modelHosts: string[];
  toolServers: string[];
  sampleCommand: string | null;
  sampleLogIds: string[];
}

/**
 * The list. A model API reached from a host where a named agent was also seen
 * is attached to that agent's row; reached from a host with none, it is its
 * own "unidentified" row — something there talks to a model.
 */
export function buildAgentInventory(logs: InventoryLog[], paced: Array<{ host: string; user: string; firstTs: number; lastTs: number; calls: number; sample: string }> = []): InventoryEntry[] {
  type Acc = InventoryEntry & { _ev: Set<AgentEvidence>; _mh: Set<string>; _ts: Set<string>; _first: number; _last: number };
  const rows = new Map<string, Acc>();
  const row = (host: string, user: string | null, agentId: string, agent: string, role: InventoryEntry["role"]): Acc => {
    const key = `${host}\u0000${user ?? ""}\u0000${agentId}`;
    let r = rows.get(key);
    if (!r) {
      r = { host, user, agentId, agent, role, evidence: [], firstSeen: "", lastSeen: "", events: 0, modelHosts: [], toolServers: [], sampleCommand: null, sampleLogIds: [],
            _ev: new Set(), _mh: new Set(), _ts: new Set(), _first: Infinity, _last: -Infinity };
      rows.set(key, r);
    }
    return r;
  };
  const touch = (r: Acc, t: number, ev: AgentEvidence, id?: string) => {
    r.events++; r._ev.add(ev);
    if (t < r._first) r._first = t;
    if (t > r._last) r._last = t;
    if (id && r.sampleLogIds.length < 5) r.sampleLogIds.push(id);
  };

  const network: Array<{ host: string; t: number; modelHost: string; id?: string }> = [];
  for (const l of logs) {
    const s = sightingOf(l);
    if (!s) continue;
    const t = new Date(l.timestamp).getTime();
    if (!Number.isFinite(t)) continue;
    const host = String(l.source || l.sourceIp || "unknown");
    if (s.evidence === "network") { network.push({ host: String(l.sourceIp || l.source || "unknown"), t, modelHost: s.modelHost!, id: l.id }); continue; }
    const r = row(host, l.user ? String(l.user) : null, s.kind!.id, s.kind!.label, s.kind!.role);
    touch(r, t, "process", l.id);
    if (s.toolServer) r._ts.add(s.toolServer);
    if (!r.sampleCommand && s.command) r.sampleCommand = s.command;
  }
  for (const p of paced) {
    // A paced shell on a host and user where a named agent was seen is that agent at work.
    const named = [...rows.values()].find((r) => r.host === p.host && r.user === p.user && r.role !== "tool server" && r.role !== "model server");
    const r = named ?? row(p.host, p.user, "unidentified-shell-agent", "Unidentified agent (shell driven at a model's pace)", "unidentified");
    r._ev.add("pace"); r.events += p.calls;
    if (p.firstTs < r._first) r._first = p.firstTs;
    if (p.lastTs > r._last) r._last = p.lastTs;
    if (!r.sampleCommand) r.sampleCommand = p.sample;
  }
  for (const n of network) {
    const onHost = [...rows.values()].filter((r) => r.host === n.host && r.role !== "tool server");
    const targets = onHost.length ? onHost : [row(n.host, null, "unidentified-model-client", "Unidentified model API client", "unidentified")];
    for (const r of targets) { r._mh.add(n.modelHost); if (!onHost.length) touch(r, n.t, "network", n.id); else r._ev.add("network"); }
  }

  return [...rows.values()].map((r) => ({
    host: r.host, user: r.user, agentId: r.agentId, agent: r.agent, role: r.role,
    evidence: (["process", "pace", "network"] as AgentEvidence[]).filter((e) => r._ev.has(e)),
    firstSeen: new Date(r._first).toISOString(), lastSeen: new Date(r._last).toISOString(), events: r.events,
    modelHosts: [...r._mh].sort(), toolServers: [...r._ts].sort(), sampleCommand: r.sampleCommand, sampleLogIds: r.sampleLogIds,
  })).sort((a, b) => b.lastSeen.localeCompare(a.lastSeen) || a.host.localeCompare(b.host));
}
