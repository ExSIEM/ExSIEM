/** ExSIEM — release regression test. */
/**
 * What the Git configuration backup writes — and what it never writes.
 *
 * server/lib/configSnapshot.ts turns a tenant's configuration rows into files.
 * Three properties matter, and each is checked against the real module:
 *
 *   1. No secret reaches a file. A Git remote keeps history forever, so a
 *      credential pushed once cannot be recalled.
 *   2. Unchanged configuration produces identical bytes — otherwise every
 *      scheduled run would push a commit that says nothing changed.
 *   3. Every tenant-scoped table in shared/schema.ts is classified as
 *      configuration or as not-configuration with a reason. A new table is in
 *      neither list, and this gate fails until someone decides.
 *
 * No database, no git. Run: npx tsx tests/config-git-backup-snapshot.test.ts
 */
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { getTableConfig, PgTable } from "drizzle-orm/pg-core";
import * as schema from "../shared/schema";
import {
  CONFIG_SETS, NOT_CONFIGURATION, REDACTED, REVIEWED_NOT_SECRET_COLUMNS, buildSnapshot, redactSecrets, isSecretKey, canonicalJson, slug,
  type SnapshotInput,
} from "../server/lib/configSnapshot";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0;
const failures: string[] = [];
function check(name: string, ok: boolean, detail = "") {
  if (ok) { passed++; console.log(`  ✓ ${name}`); }
  else { failures.push(name); console.log(`  ✗ ${name}${detail ? `\n      ${detail}` : ""}`); }
}
const red = (v: unknown, key: string | null = null) => { let n = 0; const out = redactSecrets(v, key, () => { n++; }); return { out, n }; };

// ── 1. Secrets ─────────────────────────────────────────────────────────────
console.log("\n── secrets are replaced ──");
{
  // Every secret-bearing column name the configuration tables actually have.
  const MUST_REDACT = ["api_key", "api_secret", "password", "client_secret", "api_token", "hec_token", "secret", "token_value",
    "webhook_token", "poll_credentials", "verification_code", "authentication", "auth_token", "apiKey", "X-Api-Key", "Authorization",
    "botToken", "private_key", "signingKey", "aws_secret_access_key", "Cookie", "passphrase", "emergency_unlock_code",
    "connection_string", "sas_token", "account_key", "secret_access_key", "access_key_id"];
  for (const k of MUST_REDACT) check(`a value under "${k}" is redacted`, red("s3cr3t-value", k).out === REDACTED);
  // …and the ones that contain the same words without holding a secret.
  const MUST_KEEP = ["max_tokens", "max_tokens_per_log", "max_context_tokens", "cost_per_token", "credential_id", "credential_secret_id",
    "token_prefix", "name", "description", "conditions", "url", "priority", "auth_method"];
  for (const k of MUST_KEEP) check(`a value under "${k}" is kept`, red("4096", k).out === "4096", String(isSecretKey(k)));

  const SALT = "a".repeat(32), IV = "b".repeat(24), TAG = "c".repeat(32);
  check("stored ciphertext is redacted whatever its key is called", red(`${SALT}:${IV}:${TAG}:deadbeef`, "notes").out === REDACTED);
  check("a private key block is redacted", red("-----BEGIN RSA PRIVATE KEY-----\nMIIE…", "certificate").out === REDACTED);
  check("a chat webhook URL (the URL is the credential) is redacted",
    red("https://hooks.slack.com/services/T000/B000/XXXXXXXX", "url").out === REDACTED);
  const withCreds = red("https://svc:hunter2@siem.example.com/hook?token=abc123&room=soc", "endpoint").out as string;
  check("credentials inside any other URL are removed, the rest kept",
    !withCreds.includes("hunter2") && !withCreds.includes("abc123") && withCreds.includes("siem.example.com/hook") && withCreds.includes("room=soc"), withCreds);
  check("an ordinary URL is untouched", red("https://siem.example.com/api/v1/events?limit=50", "endpoint").out === "https://siem.example.com/api/v1/events?limit=50");

  const nested = red({ type: "webhook", config: { url: "https://example.com/x", headers: { Authorization: "Bearer abc", "Content-Type": "application/json" }, retries: 3, smtp: [{ host: "mail", password: "pw" }] } });
  const s = JSON.stringify(nested.out);
  check("secrets nested inside JSON columns are redacted, at any depth", !s.includes("Bearer abc") && !s.includes('"pw"') && nested.n === 2, s);
  check("…and their non-secret neighbours are kept", s.includes("application/json") && s.includes('"retries":3') && s.includes('"host":"mail"'));
  check("an empty secret, a null one and a flag are not counted as secrets",
    red("", "api_key").n === 0 && red(null, "api_key").n === 0 && red(true, "require_token").out === true);
}

// ── 2. Files ───────────────────────────────────────────────────────────────
console.log("\n── files are stable and safe ──");
const rulesSet = CONFIG_SETS.find((s) => s.table === "correlation_rules")!;
const chanSet = CONFIG_SETS.find((s) => s.table === "notification_channels")!;
const refSet = CONFIG_SETS.find((s) => s.table === "referencesets")!;
const pbSet = CONFIG_SETS.find((s) => s.table === "soar_playbooks")!;
function input(over: { triggerCount?: number; updatedAt?: string; reverse?: boolean; ruleName?: string } = {}): SnapshotInput {
  const rules = [
    { id: "11111111-aaaa", tenant_id: "t1", name: over.ruleName ?? "Brute force: SSH", is_enabled: true, conditions: { b: 2, a: 1 }, trigger_count: over.triggerCount ?? 5, last_triggered: "2026-01-01", updated_at: over.updatedAt ?? "2026-01-02", created_at: "2025-12-01" },
    { id: "22222222-bbbb", tenant_id: "t1", name: "../../etc/passwd", is_enabled: false, conditions: {}, trigger_count: 0, updated_at: "2026-01-02", created_at: "2025-12-01" },
  ];
  return {
    tenant: { id: "t1", name: "Acme", settings: { id: "t1", name: "Acme", alert_threshold: 7, forwarder_secret_hash: "abc", bindplane_agent_id: "x" } },
    exsiemVersion: "9.9.9",
    sets: [
      { set: rulesSet, rows: over.reverse ? [...rules].reverse() : rules },
      { set: chanSet, rows: [{ id: "c1", tenant_id: "t1", name: "SOC Slack", type: "slack", config: { webhookUrl: "https://hooks.slack.com/services/T/B/X", channel: "#soc" }, last_test_ok: true, last_delivery_at: "2026-01-03" }] },
      { set: refSet, rows: [{ id: "r1", tenant_id: "t1", name: "Known scanners", category: "ip" }],
        children: { reference_set_entries: [{ id: "e2", reference_set_id: "r1", value: "10.0.0.9" }, { id: "e1", reference_set_id: "r1", value: "10.0.0.1" }, { id: "e3", reference_set_id: "other", value: "9.9.9.9" }] } },
      { set: pbSet, rows: [{ id: "p1", tenant_id: "t1", name: "Isolate host", category: "containment", trigger_type: "manual", execution_count: 3 }],
        children: { soar_playbook_steps: [{ id: "s2", playbook_id: "p1", step_order: 2, name: "notify", action_type: "notify", action_config: { apiKey: "k" } }, { id: "s1", playbook_id: "p1", step_order: 1, name: "isolate", action_type: "isolate", action_config: {} }] } },
    ],
  };
}
{
  const a = buildSnapshot(input());
  const paths = [...a.files.keys()];
  check("one file per object, under its kind's directory",
    paths.includes("detection/correlation-rules/brute-force-ssh--11111111-aaaa.json") && paths.includes("notifications/channels/soc-slack--c1.json"), paths.join(", "));
  check("a hostile object name cannot leave its directory",
    paths.every((p) => !p.includes("..") && !p.startsWith("/") && /^[A-Za-z0-9._/-]+$/.test(p)) && paths.includes("detection/correlation-rules/etc-passwd--22222222-bbbb.json"), paths.join(", "));
  const rule = JSON.parse(a.files.get("detection/correlation-rules/brute-force-ssh--11111111-aaaa.json")!);
  check("counters and last-run columns are not written", !("trigger_count" in rule) && !("last_triggered" in rule) && !("updated_at" in rule));
  check("the tenant id is not written into every file", !("tenant_id" in rule));
  check("what an administrator set IS written", rule.name === "Brute force: SSH" && rule.is_enabled === true && rule.created_at === "2025-12-01");
  check("keys are sorted, so a diff is the change and nothing else",
    a.files.get("detection/correlation-rules/brute-force-ssh--11111111-aaaa.json")!.indexOf('"a": 1') < a.files.get("detection/correlation-rules/brute-force-ssh--11111111-aaaa.json")!.indexOf('"b": 2'));
  const chan = a.files.get("notifications/channels/soc-slack--c1.json")!;
  check("the channel's webhook URL is not in its file, its channel name is", !chan.includes("hooks.slack.com") && chan.includes("#soc") && chan.includes(REDACTED));
  const ref = JSON.parse(a.files.get("reference-sets/known-scanners--r1.json")!);
  check("a reference set carries its own entries, sorted, and nobody else's", JSON.stringify(ref.entries) === '["10.0.0.1","10.0.0.9"]', JSON.stringify(ref.entries));
  const pb = JSON.parse(a.files.get("response/soar-playbooks/isolate-host--p1.json")!);
  check("a playbook carries its steps in step order, secrets in step config redacted",
    pb.steps.map((s: any) => s.name).join(",") === "isolate,notify" && pb.steps[1].action_config.apiKey === REDACTED && !("execution_count" in pb));
  const tenant = JSON.parse(a.files.get("tenant.json")!);
  check("the tenant's own settings are written without its forwarder secret or agent ids",
    tenant.alert_threshold === 7 && !("forwarder_secret_hash" in tenant) && !("bindplane_agent_id" in tenant));
  const manifest = JSON.parse(a.files.get("manifest.json")!);
  check("the manifest counts objects per kind and carries no timestamp",
    manifest.objects["detection/correlation-rules"] === 2 && manifest.tenant.name === "Acme" && !/\d{4}-\d{2}-\d{2}T/.test(a.files.get("manifest.json")!));
  check("the redactions are counted", a.redactions === 2, String(a.redactions));

  const same = (x: Map<string, string>, y: Map<string, string>) => x.size === y.size && [...x].every(([k, v]) => y.get(k) === v);
  check("the same configuration twice is the same bytes", same(a.files, buildSnapshot(input()).files));
  check("rows arriving in another order are the same bytes", same(a.files, buildSnapshot(input({ reverse: true })).files));
  check("a rule firing (counter, last-run, updated_at) changes nothing", same(a.files, buildSnapshot(input({ triggerCount: 999, updatedAt: "2027-01-01" })).files));
  const renamed = buildSnapshot(input({ ruleName: "Brute force: SSH (tuned)" }));
  check("a real change changes exactly that object's file",
    [...renamed.files.keys()].filter((k) => !a.files.has(k)).length === 1 && [...a.files.keys()].filter((k) => !renamed.files.has(k)).length === 1);
  const cut = buildSnapshot({ ...input(), sets: [{ set: rulesSet, rows: [], truncated: true }] });
  check("a kind that hit the row cap is named as incomplete in the manifest",
    JSON.parse(cut.files.get("manifest.json")!).incomplete.includes("detection/correlation-rules"));
  check("canonicalJson ends in exactly one newline", canonicalJson({ a: 1 }).endsWith("}\n") && !canonicalJson({ a: 1 }).endsWith("\n\n"));
  check("slug never returns an empty or dotted segment", slug("...") === "unnamed" && slug("") === "unnamed" && slug("Ünïcode Name!") === "unicode-name");
}

// ── 3. Classification ──────────────────────────────────────────────────────
console.log("\n── every tenant table is classified ──");
{
  const tenantTables = new Map<string, string[]>();
  for (const v of Object.values(schema)) {
    if (!(v instanceof PgTable)) continue;
    const cfg = getTableConfig(v);
    const cols = cfg.columns.map((c) => c.name);
    if (cols.includes("tenant_id")) tenantTables.set(cfg.name, cols);
  }
  check(`shared/schema.ts was read (${tenantTables.size} tenant-scoped tables)`, tenantTables.size > 100);
  const inSets = new Set(CONFIG_SETS.map((s) => s.table));
  const unclassified = [...tenantTables.keys()].filter((t) => !inSets.has(t) && !(t in NOT_CONFIGURATION));
  check("no tenant-scoped table is left undecided", unclassified.length === 0,
    `add to CONFIG_SETS, or to NOT_CONFIGURATION with the reason: ${unclassified.join(", ")}`);
  // Some seventy tenant tables are created by `CREATE TABLE IF NOT EXISTS` inside
  // server/ and never appear in shared/schema.ts. Read them from the source, so
  // one that only exists after its feature is first used is still decided here.
  const runtime = new Map<string, string>();
  const walk = (dir: string) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith(".ts")) {
        const text = fs.readFileSync(p, "utf8");
        for (const m of text.matchAll(/CREATE TABLE IF NOT EXISTS\s+"?([a-z_0-9]+)"?\s*\(/g)) {
          const rest = text.slice(m.index! + m[0].length, m.index! + m[0].length + 6000);
          const body = rest.slice(0, rest.indexOf("`") > 0 ? rest.indexOf("`") : rest.length);
          if (/\btenant_id\b/.test(body) && !runtime.has(m[1])) runtime.set(m[1], path.relative(ROOT, p));
        }
      }
    }
  };
  walk(path.join(ROOT, "server"));
  check(`the runtime-created tenant tables were found in server/ (${runtime.size})`, runtime.size > 50);
  const undecidedRuntime = [...runtime].filter(([t]) => !inSets.has(t) && !(t in NOT_CONFIGURATION)).map(([t, f]) => `${t} (${f})`);
  check("no runtime-created tenant table is left undecided", undecidedRuntime.length === 0,
    `add to CONFIG_SETS, or to NOT_CONFIGURATION with the reason: ${undecidedRuntime.join(", ")}`);
  const both = [...inSets].filter((t) => t in NOT_CONFIGURATION);
  check("no table is in both lists", both.length === 0, both.join(", "));
  check("every reason is stated", Object.values(NOT_CONFIGURATION).every((r) => typeof r === "string" && r.length >= 4));
  const dirs = CONFIG_SETS.map((s) => s.dir);
  check("no two kinds share a directory", new Set(dirs).size === dirs.length);
  check("every directory is a safe relative path", dirs.every((d) => /^[a-z0-9-]+(\/[a-z0-9-]+)*$/.test(d)));
  check("every identifier is plain (it is interpolated into SQL)",
    CONFIG_SETS.every((s) => /^[a-z_][a-z0-9_]*$/.test(s.table) && (s.children ?? []).every((c) => /^[a-z_][a-z0-9_]*$/.test(c.table) && /^[a-z_][a-z0-9_]*$/.test(c.fk))));

  // The secret rule, run over every real column of every configuration table:
  // a column is either redacted or on the reviewed list below. A new column
  // with a secret-like name that the rule misses fails here.
  const SECRETISH = /(pass|secret|token|key|cred|auth|cookie|unlock|verification_code)/i;
  const missed: string[] = [];
  for (const set of CONFIG_SETS) {
    for (const col of tenantTables.get(set.table) ?? []) {
      if (SECRETISH.test(col) && !isSecretKey(col) && !REVIEWED_NOT_SECRET_COLUMNS.has(col) && !(set.omit ?? []).includes(col)) missed.push(`${set.table}.${col}`);
    }
  }
  check("every secret-looking column of a configuration table is redacted or reviewed", missed.length === 0, missed.join(", "));
}

console.log(`\n${"─".repeat(60)}`);
if (failures.length === 0) { console.log(`✓ config git backup snapshot: ${passed} assertions passed`); process.exit(0); }
console.log(`✗ ${failures.length} failed: ${failures.join("; ")}`);
process.exit(1);
