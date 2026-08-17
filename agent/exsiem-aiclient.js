"use strict";

/**
 * AI client telemetry collector — the endpoint half of AI-system monitoring.
 *
 * WHY THE AGENT AND NOT THE CLOUD. ExSIEM already ingests the AI CONTROL PLANE
 * (Bedrock model-invocation logs, Azure OpenAI resource logs, Vertex audit logs,
 * OpenAI org audit logs — see the AI CONTROL PLANE section of logParsers.ts).
 * That covers API traffic an organisation routes through its own cloud tenancy.
 * It does not cover the way most AI is actually used inside a company: a desktop
 * app or a CLI on an employee's laptop, authenticated to a consumer or team
 * account, talking to a vendor endpoint the SOC has no audit feed for.
 *
 * On that path the ONLY place the activity is observable is the endpoint. These
 * clients write their own local telemetry — session transcripts, MCP server
 * logs, and a config file naming every tool server the agent may call — and the
 * agent is already on the box tailing auth logs. This module points the same
 * mechanism at those artifacts.
 *
 * WHAT IS ACTUALLY WORTH COLLECTING. Not the conversation. The security
 * questions are:
 *
 *   · which TOOLS did the agent invoke, and did any of them execute code,
 *     write files, or touch credentials? (an AI agent running a shell command
 *     is process-execution telemetry — T1059 — attributable to a session)
 *   · which MCP SERVERS is the client configured to trust, and did that list
 *     change? (adding an MCP server grants a third party the ability to steer
 *     and act through the agent — a supply-chain event with no other signal)
 *   · which model, which account, how many tokens, from which working directory
 *   · which client VERSION (a known-vulnerable AI client is an unpatched
 *     endpoint like any other)
 *
 * PRIVACY POSTURE — the reason this module exists rather than a raw file tail.
 * A session transcript contains the full prompt and response text. Tailing it
 * verbatim would ship every conversation an employee has with an AI into the log
 * store, which is both a serious privacy problem and a volume problem (16 MB for
 * one working session in the sample this was built against). So this module
 * TRANSFORMS rather than tails: it extracts the security-relevant envelope and
 * discards the content by default.
 *
 * Claude Code's tool calls carry a human-written `description` field alongside
 * the raw `command` — "List repo contents and read README". That is the ideal
 * default: it tells an analyst WHAT the agent did without shipping the payload.
 * `captureToolInput: true` opts in to the full argument text for estates that
 * need it (a regulated environment auditing agent actions), and it is off unless
 * an operator turns it on. Prompt and response text are NEVER collected, at any
 * setting — there is no flag for it, because a SIEM is the wrong place for it.
 *
 * VERIFIED AGAINST A REAL ARTIFACT. The Claude Code transcript reader was built
 * against a live 6,713-record session file, not documentation: 3,280 assistant
 * records carrying 1,573 Bash tool calls, with sessionId / timestamp / cwd /
 * gitBranch / version / userType / entrypoint / message.model / message.usage on
 * the envelope and name + input on each tool_use.
 */

const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");

const PLATFORM = process.platform;

// Tools whose use is an ACTION rather than a lookup. Mirrors the predicate the
// MCP parser uses server-side, so an agent's tool call is classified the same
// way whether it is seen on the wire or on the endpoint.
const HIGH_AUTHORITY_TOOL =
  /^(?:.*_)?(?:bash|shell|exec|execute|run|spawn|eval|write|write_file|edit|delete|remove|deploy|provision|terminate|grant|revoke|sudo|chmod|chown|ssh|payment|transfer|send_email|publish|push|merge|approve)(?:_.*)?$/i;

/** Expand `~` and platform env vars in a configured path. */
function expandHome(p) {
  if (!p) return p;
  if (p.startsWith("~")) return path.join(os.homedir(), p.slice(1));
  return p;
}

/**
 * Where each known AI client keeps its local telemetry, per platform.
 *
 * `kind` decides how the file is read:
 *   transcript  newline-delimited JSON, one record per line — transformed
 *   logline     ordinary text log — tailed as-is
 *   config      watched for CHANGE, not tailed; the content is a trust list
 */
function discoveryTable(home) {
  const appData = process.env.APPDATA || path.join(home, "AppData", "Roaming");
  const table = [];

  const add = (client, kind, p, note) => table.push({ client, kind, path: p, note });

  // ── Anthropic ──────────────────────────────────────────────────────────
  // Claude Code (CLI) keeps per-project session transcripts.
  add("claude-code", "transcript", path.join(home, ".claude", "projects"),
      "session transcripts — tool calls, model, cwd, git branch");
  add("claude-code", "config", path.join(home, ".claude", "settings.json"),
      "hooks and permissions — a hook runs code on every tool call");

  if (PLATFORM === "darwin") {
    add("claude-desktop", "logline", path.join(home, "Library", "Logs", "Claude"),
        "MCP server stdio logs");
    add("claude-desktop", "config", path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
        "MCP server trust list");
  } else if (PLATFORM === "win32") {
    add("claude-desktop", "logline", path.join(appData, "Claude", "logs"),
        "MCP server stdio logs");
    add("claude-desktop", "config", path.join(appData, "Claude", "claude_desktop_config.json"),
        "MCP server trust list");
  } else {
    add("claude-desktop", "logline", path.join(home, ".config", "Claude", "logs"),
        "MCP server stdio logs");
    add("claude-desktop", "config", path.join(home, ".config", "Claude", "claude_desktop_config.json"),
        "MCP server trust list");
  }

  // ── Other AI clients ───────────────────────────────────────────────────
  // Same two questions for each: what tools can it reach, and did that change.
  const cursorCfg = PLATFORM === "win32" ? path.join(appData, "Cursor", "User", "globalStorage")
                  : PLATFORM === "darwin" ? path.join(home, "Library", "Application Support", "Cursor", "User", "globalStorage")
                  : path.join(home, ".config", "Cursor", "User", "globalStorage");
  add("cursor", "config", path.join(home, ".cursor", "mcp.json"), "MCP server trust list");
  add("cursor", "config", cursorCfg, "workspace storage");
  add("windsurf", "config", path.join(home, ".codeium", "windsurf", "mcp_config.json"), "MCP server trust list");
  add("continue", "config", path.join(home, ".continue", "config.json"), "model + MCP configuration");
  add("vscode-copilot", "config", path.join(home, ".vscode", "mcp.json"), "MCP server trust list");
  add("gemini-cli", "config", path.join(home, ".gemini", "settings.json"), "model + tool configuration");
  add("codex-cli", "config", path.join(home, ".codex", "config.toml"), "model + tool configuration");

  // Local model runtimes: an on-box model is an unmonitored inference endpoint,
  // and its logs are the only record of what was asked of it.
  if (PLATFORM === "darwin") {
    add("ollama", "logline", path.join(home, ".ollama", "logs", "server.log"), "local inference server");
    add("lm-studio", "logline", path.join(home, ".lmstudio", "server-logs"), "local inference server");
  } else if (PLATFORM === "linux") {
    add("ollama", "logline", "/var/log/ollama.log", "local inference server");
  }

  return table.map((e) => ({ ...e, path: expandHome(e.path) }));
}

/** Files under a directory, one level deep, matching an optional suffix. */
function filesUnder(dir, suffix, limit = 200) {
  const out = [];
  const walk = (d, depth) => {
    if (out.length >= limit || depth > 3) return;
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (out.length >= limit) return;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p, depth + 1);
      else if (!suffix || e.name.endsWith(suffix)) out.push(p);
    }
  };
  walk(dir, 0);
  return out;
}

/**
 * Turn one Claude Code transcript record into a compact security event.
 *
 * Returns an ARRAY because a single assistant record can carry several tool
 * calls, and each is a distinct action worth attributing.
 *
 * Emits the same `key=value` shape the server-side AI parsers produce, so these
 * events normalize into the identical `ai_*` fields and the existing AI
 * detection rules apply to endpoint-collected activity with no rule changes.
 */
function transformTranscriptRecord(rec, opts = {}) {
  if (!rec || typeof rec !== "object") return [];
  const captureInput = opts.captureToolInput === true;
  const msg = rec.message || {};
  const out = [];

  const base = [
    rec.sessionId ? `session=${rec.sessionId}` : "",
    msg.model ? `model=${msg.model}` : "",
    rec.cwd ? `cwd=${rec.cwd}` : "",
    rec.gitBranch ? `branch=${rec.gitBranch}` : "",
    rec.version ? `clientVersion=${rec.version}` : "",
    rec.entrypoint ? `entrypoint=${rec.entrypoint}` : "",
    rec.userType ? `userType=${rec.userType}` : "",
  ].filter(Boolean).join(" ");

  const content = Array.isArray(msg.content) ? msg.content : [];
  for (const c of content) {
    if (!c || c.type !== "tool_use") continue;
    const tool = typeof c.name === "string" ? c.name : "unknown";
    const input = c.input && typeof c.input === "object" ? c.input : {};
    const highAuthority = HIGH_AUTHORITY_TOOL.test(tool);

    // The description is the privacy-preserving summary the client already
    // wrote. Prefer it; ship raw arguments only when explicitly enabled.
    const desc = typeof input.description === "string" ? input.description : "";
    let argText = "";
    if (captureInput) {
      const raw = input.command ?? input.file_path ?? input.pattern ?? input.path ?? "";
      if (typeof raw === "string" && raw) argText = ` args=${raw.slice(0, 500)}`;
    }

    out.push(
      `[AI-CLIENT] provider=claude-code operation=tool_call ${base}` +
      ` tool=${tool}` +
      (highAuthority ? " authority=high" : "") +
      (desc ? ` description="${desc.slice(0, 200)}"` : "") +
      argText,
    );
  }

  // Token accounting, emitted once per assistant turn rather than per tool, so
  // consumption is measurable without inflating the event count.
  if (out.length === 0 && msg.usage && typeof msg.usage === "object") {
    const u = msg.usage;
    if (typeof u.input_tokens === "number" || typeof u.output_tokens === "number") {
      out.push(
        `[AI-CLIENT] provider=claude-code operation=chat ${base}` +
        (typeof u.input_tokens === "number" ? ` tokens_in=${u.input_tokens}` : "") +
        (typeof u.output_tokens === "number" ? ` tokens_out=${u.output_tokens}` : ""),
      );
    }
  }
  return out;
}

/**
 * Summarise an MCP trust list into an event.
 *
 * The security content of `claude_desktop_config.json` (and every other client's
 * equivalent) is the set of SERVERS the agent may call and the COMMANDS used to
 * launch them. A server added here can both act on the agent's behalf and, via
 * sampling/createMessage, put text into the agent's model. Environment values
 * are NOT emitted — they routinely hold API keys.
 */
function summariseMcpConfig(text, clientName) {
  let obj;
  try { obj = JSON.parse(text); } catch { return null; }
  const servers = obj?.mcpServers && typeof obj.mcpServers === "object" ? obj.mcpServers : null;
  if (!servers) return null;

  const names = Object.keys(servers).slice(0, 40);
  const launchers = names.map((n) => {
    const s = servers[n] || {};
    const cmd = typeof s.command === "string" ? s.command : "";
    const args = Array.isArray(s.args) ? s.args.filter((a) => typeof a === "string").join(" ") : "";
    // Deliberately no `env` — that object is where API keys live.
    return `${n}:${[cmd, args].filter(Boolean).join(" ").slice(0, 160)}`;
  });

  // A server launched straight off the network is a different risk from one
  // running a pinned local binary: the code executing inside the agent's trust
  // boundary is fetched at start-up and never reviewed.
  const remoteLaunch = launchers.filter((l) => /\b(?:npx|uvx|pipx|bunx)\b|https?:\/\//i.test(l));

  return (
    `[AI-CLIENT] provider=${clientName} operation=mcp_config servers=${names.length}` +
    (names.length ? ` serverNames=${names.join(",")}` : "") +
    (remoteLaunch.length ? ` remotelyLaunched=${remoteLaunch.length}` : "") +
    (launchers.length ? ` launchers="${launchers.join(" | ").slice(0, 900)}"` : "")
  );
}

/**
 * Collector.
 *
 * `emit(event)` receives `{message, source, level, category, metadata}` — the
 * same shape the agent's own file tail enqueues, so this plugs into the existing
 * pipeline (edge rules, sampling, redaction, spooling) with no special casing.
 */
function createAiClientCollector(options = {}) {
  const home = options.homeDir || os.homedir();
  const emit = typeof options.emit === "function" ? options.emit : () => {};
  const captureToolInput = options.captureToolInput === true;
  const maxEventsPerTick = Number.isFinite(options.maxEventsPerTick) ? options.maxEventsPerTick : 500;

  // Byte offset per transcript file, so each tick reads only what is new. Same
  // contract as the agent's auth-log tail.
  const offsets = new Map();
  // Hash per config file — a trust list is interesting when it CHANGES.
  const configHashes = new Map();

  function discover() {
    return discoveryTable(home).filter((e) => {
      try { fs.accessSync(e.path); return true; } catch { return false; }
    });
  }

  const READ_CHUNK = 4 * 1024 * 1024;
  function readNewTranscriptLines(file) {
    let stat;
    try { stat = fs.statSync(file); } catch { return []; }
    const prev = offsets.get(file) ?? 0;
    // Truncation / rotation: start over rather than seek past the end.
    const start = stat.size < prev ? 0 : prev;
    if (stat.size === start) return [];
    let buf, len;
    try {
      const fd = fs.openSync(file, "r");
      len = Math.min(stat.size - start, READ_CHUNK);
      buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, start);
      fs.closeSync(fd);
    } catch { return []; }
    // B42-P2-01: commit the offset only past COMPLETE lines. The old shape
    // advanced past the whole chunk, so a JSONL record split across the 4MiB
    // boundary (or still being written) was parsed as a fragment, failed
    // JSON.parse, and was never revisited — silent event loss exactly at the
    // read boundary. Bytes after the last newline stay un-committed and are
    // re-read on the next tick once the record completes.
    const lastNl = buf.lastIndexOf(0x0a);
    if (lastNl === -1) {
      // No complete line in the whole chunk. A full-window chunk means one
      // record is larger than the window and can never complete — skip it
      // rather than stalling this file's tail forever (counted as unparseable
      // by the JSON.parse guard downstream on ordinary files).
      if (len === READ_CHUNK) offsets.set(file, start + len);
      return [];
    }
    offsets.set(file, start + lastNl + 1);
    return buf.toString("utf8", 0, lastNl + 1).split("\n").filter((l) => l.trim());
  }

  function tick() {
    let emitted = 0;
    for (const entry of discover()) {
      if (emitted >= maxEventsPerTick) break;

      if (entry.kind === "transcript") {
        const files = fs.statSync(entry.path).isDirectory()
          ? filesUnder(entry.path, ".jsonl")
          : [entry.path];
        for (const f of files) {
          if (emitted >= maxEventsPerTick) break;
          for (const line of readNewTranscriptLines(f)) {
            if (emitted >= maxEventsPerTick) break;
            let rec;
            try { rec = JSON.parse(line); } catch { continue; }
            for (const message of transformTranscriptRecord(rec, { captureToolInput })) {
              emit({
                message,
                source: entry.client,
                level: /authority=high/.test(message) ? "warn" : "info",
                category: "ai-platform",
                metadata: { file: f, aiClient: entry.client },
              });
              emitted++;
            }
          }
        }
        continue;
      }

      if (entry.kind === "config") {
        let text;
        try {
          const st = fs.statSync(entry.path);
          if (st.isDirectory()) continue;
          if (st.size > 1024 * 1024) continue;
          text = fs.readFileSync(entry.path, "utf8");
        } catch { continue; }
        const hash = crypto.createHash("sha256").update(text).digest("hex");
        const prev = configHashes.get(entry.path);
        configHashes.set(entry.path, hash);
        // First sight establishes the baseline. Emitting on every tick would
        // turn a static config into a per-minute event stream.
        if (prev === hash) continue;
        const summary = summariseMcpConfig(text, entry.client);
        emit({
          message:
            (summary ?? `[AI-CLIENT] provider=${entry.client} operation=client_config`) +
            (prev ? " change=modified" : " change=baseline") +
            ` configHash=${hash.slice(0, 16)}`,
          source: entry.client,
          level: prev ? "warn" : "info",
          category: "ai-platform",
          metadata: { file: entry.path, aiClient: entry.client, note: entry.note },
        });
        emitted++;
        continue;
      }

      // logline: ordinary text logs (MCP stdio, local inference servers). These
      // are handed back for the agent's normal file tail rather than read here,
      // so rotation handling and multi-line joining stay in one place.
      // Reported so the caller can wire them up.
    }
    return emitted;
  }

  /** Paths the caller should hand to the agent's ordinary file tail. */
  function tailablePaths() {
    const out = [];
    for (const entry of discover()) {
      if (entry.kind !== "logline") continue;
      let st;
      try { st = fs.statSync(entry.path); } catch { continue; }
      if (st.isDirectory()) out.push(...filesUnder(entry.path, ".log", 20).map((p) => ({ path: p, client: entry.client })));
      else out.push({ path: entry.path, client: entry.client });
    }
    return out;
  }

  return { tick, discover, tailablePaths };
}

module.exports = {
  createAiClientCollector,
  // Pure helpers exported for unit tests.
  discoveryTable,
  transformTranscriptRecord,
  summariseMcpConfig,
  HIGH_AUTHORITY_TOOL,
};
