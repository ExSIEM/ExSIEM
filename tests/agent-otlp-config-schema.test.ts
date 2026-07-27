/**
 * The agent OTLP receiver config keys must be accepted by updateAgentConfigSchema
 * (shared/schema.ts) so an operator can remotely enable/configure them.
 *
 * agent/exsiem-agent.js lists enableOtlp/otlpPort/otlpBind/otlpMaxBodyMb in
 * REMOTE_CONFIG_KEYS (server-pushable) and consumes them to run an OTLP/HTTP receiver.
 * updateAgentConfigSchema is `.strict()` on the push path, so any key it does not
 * define is rejected — the four OTLP keys were missing, so a config push enabling the
 * receiver failed validation (agent<->server contract drift). This pins the contract.
 *
 * Pure - no DB. Run: npx tsx tests/agent-otlp-config-schema.test.ts
 */
import { readFileSync } from "fs";
import { join } from "path";
import { updateAgentConfigSchema } from "../shared/schema";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(c: any, m: string) { if (c) { passed++; console.log("  PASS", m); } else { failed++; failures.push(m); console.log("  FAIL", m); } }

function main() {
  // A valid OTLP config push is accepted.
  const good = updateAgentConfigSchema.safeParse({ enableOtlp: true, otlpPort: 4318, otlpBind: "127.0.0.1", otlpMaxBodyMb: 16 });
  ok(good.success, "a valid OTLP config (enable/port/bind/maxBodyMb) is accepted");
  if (good.success) {
    ok((good.data as any).enableOtlp === true && (good.data as any).otlpPort === 4318, "the OTLP fields survive parsing (not stripped)");
  }

  // Bounds are enforced.
  ok(updateAgentConfigSchema.safeParse({ otlpPort: 70000 }).success === false, "otlpPort > 65535 is rejected");
  ok(updateAgentConfigSchema.safeParse({ otlpPort: 0 }).success === false, "otlpPort < 1 is rejected");
  ok(updateAgentConfigSchema.safeParse({ otlpMaxBodyMb: 0 }).success === false, "otlpMaxBodyMb < 1 is rejected");
  ok(updateAgentConfigSchema.safeParse({ enableOtlp: "yes" as any }).success === false, "enableOtlp non-boolean is rejected");

  // Contract: every OTLP key the agent advertises as remote-pushable is in the schema.
  const agent = readFileSync(join(process.cwd(), "agent/exsiem-agent.js"), "utf8");
  const m = agent.match(/REMOTE_CONFIG_KEYS\s*=\s*\[([\s\S]*?)\]/);
  ok(!!m, "found the agent REMOTE_CONFIG_KEYS array");
  const keys = m ? Array.from(m[1].matchAll(/"([^"]+)"/g)).map((x) => x[1]) : [];
  for (const k of ["enableOtlp", "otlpPort", "otlpMaxBodyMb"]) {
    ok(keys.includes(k), `agent REMOTE_CONFIG_KEYS advertises '${k}'`);
    ok(updateAgentConfigSchema.safeParse({ [k]: k === "enableOtlp" ? true : 8 }).success,
      `updateAgentConfigSchema accepts '${k}'`);
  }
  // otlpBind is the network-EXPOSURE lever for a listener on the customer's host: a
  // server able to set it to 0.0.0.0 would widen that host's attack surface on its own
  // authority. It is deliberately local-only (env / agent-config.json). The server schema
  // may still accept the field (older agents), but the agent must not honour it remotely.
  ok(!keys.includes("otlpBind"),
    "agent REMOTE_CONFIG_KEYS must NOT advertise 'otlpBind' (a server cannot widen this host's exposure)");

  console.log("");
  console.log("  Agent OTLP config schema: " + passed + " passed, " + failed + " failed");
  if (failed > 0) { console.log("Failures:\n  - " + failures.join("\n  - ")); process.exit(1); }
  console.log("OK - updateAgentConfigSchema accepts the agent's OTLP receiver config keys; contract restored.");
  process.exit(0);
}

main();
