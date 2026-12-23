/** ExSIEM — release regression test. */
/**
 * A shipped playbook's `$user` is filled in before the step runs.
 *
 * Found on a 90-day replay: a password spray triggered "Compromised Credential
 * Response", which opened a ticket titled "Compromised Credential - Account
 * Secured: $user", searched the logs for the literal text
 * `user:$user AND (login OR session.created)` and reported that search a
 * success. The engine fills `{{path}}`; the first twelve shipped playbooks say
 * `$user`, `$attacker_ip`, `$user_email` — 31 places — and nothing read them.
 *
 *   npx tsx tests/a-shipped-playbook-placeholder-is-filled.test.ts
 */
import { readFileSync } from "node:fs";
import { upgradeLegacyPlaceholders, LEGACY_PLACEHOLDER_NAMES } from "../server/lib/soarLegacyPlaceholders";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const at = new Date("2026-12-23T10:00:00Z");

console.log("\n1. each legacy name becomes the token for the fact it meant");
{
  const up = (v: any, type = "create_ticket") => upgradeLegacyPlaceholders(type, v, at);
  ok(up({ title: "Compromised Credential - Account Secured: $user" }).title === "Compromised Credential - Account Secured: {{triggerData.user}}", "$user → {{triggerData.user}}");
  ok(up({ query: "user:$flagged_user AND session.created" }, "query_logs").query === "user:{{triggerData.user}} AND session.created", "$flagged_user is the same person");
  ok(up({ query: "sourceIp:$attacker_ip AND (exploit OR injection)" }, "query_logs").query === "sourceIp:{{triggerData.sourceIp}} AND (exploit OR injection)", "$attacker_ip → the alert's source address");
  ok(up({ endpoint: "/api/users/$user_id/suspend" }, "api_call").endpoint === "/api/users/{{triggerData.user}}/suspend", "$user_id inside a path");
  ok(up({ subject: "Daily SOC Threat Summary - $date" }, "send_notification").subject === "Daily SOC Threat Summary - 2026-12-23", "$date is the day of the run");
  const nested = up({ recipients: ["$user_email", "$manager_email"], payload: { users: "$affected_users", n: 3, on: true } }, "send_notification") as any;
  ok(nested.recipients[0] === "{{triggerData.userEmail}}" && nested.recipients[1] === "{{triggerData.managerEmail}}" && nested.payload.users === "{{triggerData.affectedUsers}}",
    "arrays and nested settings are rewritten too");
  ok(nested.payload.n === 3 && nested.payload.on === true, "…and what is not text is left as it was");
}

console.log("\n2. what the trigger cannot supply stays a token the executors already treat as absent");
{
  const out = upgradeLegacyPlaceholders("send_notification", { recipients: ["$manager_email"] }, at) as any;
  ok(/^\{\{[^}]+\}\}$/.test(out.recipients[0]), `an unknowable value is a {{…}} token, never a dollar sign  [${out.recipients[0]}]`);
}

console.log("\n3. only the known names, and never inside a program");
{
  const up = (v: any, type = "create_ticket") => upgradeLegacyPlaceholders(type, v, at);
  ok(up({ title: "Cost was $5 for $username and $users" }).title === "Cost was $5 for $username and $users", "a dollar amount and longer names are left alone");
  ok(up({ title: "$hostname is not $host" }).title === "$hostname is not {{triggerData.sourceIp}}", "a name is matched whole");
  const script = { script: "for h in $host; do echo $user $date; done" };
  ok(upgradeLegacyPlaceholders("run_script", script, at) === script, "a script step keeps its own shell variables");
}

console.log("\n4. the engine applies it, to the settings that run and to the ones it decides on");
{
  const src = readFileSync("server/soarEngine.ts", "utf8");
  ok(/const authored = upgradeLegacyPlaceholders\(step\.actionType, decryptActionConfigSecrets\(/.test(src), "the step's settings are upgraded after decryption");
  ok(/const resolved = resolveConfig\(authored, context\)/.test(src), "…and interpolation runs on the upgraded settings");
  ok(/normalizeActionConfig\(step\.actionType, authored\)\.config/.test(src), "…as does the authored-config path");
}

console.log("\n5. every `$name` the shipped playbooks use is one the engine knows");
{
  const src = readFileSync("server/outOfBoxPlaybooks.ts", "utf8");
  const used = new Set<string>();
  for (const m of src.matchAll(/["'`][^"'`\n]*\$([a-z][a-z0-9_]*)/g)) {
    // every $name on that line, not only the first
    for (const n of m[0].matchAll(/\$([a-z][a-z0-9_]*)/g)) used.add(n[1]);
  }
  const unknown = [...used].filter((n) => !LEGACY_PLACEHOLDER_NAMES.includes(n));
  ok(used.size >= 10, `the shipped file still carries the legacy spelling this gate is about  [${used.size} names]`);
  ok(unknown.length === 0, `none is unknown to the engine  [${unknown.join(", ") || "all known"}]`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} a-shipped-playbook-placeholder-is-filled: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
