/**
 * A redaction placeholder is never stored as a credential.
 *
 * WHY THIS GATE EXISTS. Every credential-holding integration in ExSIEM masks its
 * secret on read, which leaves two questions on write:
 *
 *   UPDATE — the client posted the mask back. That means "I didn't touch this",
 *            not "set the secret to ***".
 *   CREATE — the client posted the mask with nothing stored behind it. There is
 *            no value to keep, so it is not a credential and never will be.
 *
 * Eight modules answered the first, each spelling the placeholder out by hand at
 * the comparison site ("***", "***hidden***", "••••••••"). NONE answered the
 * second. Measured against the real CloudTrail create path before the fix —
 * the clone flow, where a GET returns the mask and the operator saves it as new:
 *
 *   PROBE create with secretAccessKey='***' -> ACCEPTED
 *   PROBE stored (at rest)      = 8cda06edf535beba254cdfc2 [encrypted]
 *   PROBE decrypted credential  = "***"
 *
 * The collector then signs every AWS request with "***" while the API reports
 * `secretAccessKey: "***", hasSecretAccessKey: true` — byte-for-byte what a
 * correctly configured collector returns. Nothing in the product can tell the
 * operator which one they have; they find out when the audit trail is missing.
 *
 * The same shape applies to an AI model (401s at the provider, console says
 * configured), a MISP sync, a firewall connector, and a webhook whose deliveries
 * are signed with the placeholder.
 *
 * WHAT IS CHECKED. Each create route is driven for real, twice: once with the
 * placeholder (must be refused) and once with a genuine secret (must be stored
 * and readable back). The control matters — an assertion that a POST returns 400
 * would also pass if the route were simply broken for every input.
 *
 * Usage: npx tsx tests/credential-mask-round-trip.test.ts   (needs DATABASE_URL)
 */
import express from "express";
import { randomUUID } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import pg from "pg";
import {
  SECRET_MASKS, SECRET_MASK, isSecretMask, stripMaskedFields,
  firstMaskedField, maskedFieldError, maskedConfigKey,
} from "../server/lib/secretMask";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real create routes against a real database.");
  process.exit(1);
}

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
let SESSION: Record<string, any> | null = null;

const SUFFIX = randomUUID().slice(0, 8);
const tenantId = randomUUID();
const superUser = randomUUID();

// ── 1. The vocabulary itself ────────────────────────────────────────────────
function unitChecks(): void {
  console.log("\n── what counts as a placeholder ──");
  for (const m of SECRET_MASKS) {
    ok(isSecretMask(m), `"${m}" is recognised as a placeholder — it is a spelling some ExSIEM API already returns`);
  }
  ok(SECRET_MASKS.includes(SECRET_MASK as any), "the preferred mask is one of the recognised spellings");

  // Near-misses. Treating any of these as a mask would DISCARD a real secret,
  // which is the same class of silent damage this module exists to prevent.
  for (const near of ["****", "***x", "x***", " *** ", "***hidden", "***HIDDEN***", "••••", "", "*"]) {
    ok(!isSecretMask(near), `${JSON.stringify(near)} is a real secret, not a placeholder — no trimming, no prefix matching`);
  }
  for (const notAString of [null, undefined, 0, false, {}, ["***"]]) {
    ok(!isSecretMask(notAString), `${JSON.stringify(notAString) ?? "undefined"} is not a placeholder — only exact strings are`);
  }

  console.log("\n── update semantics: the mask means 'unchanged' ──");
  {
    const patch = { name: "edited", apiKey: "***hidden***", other: "***", keep: "real-secret" };
    const out = stripMaskedFields(patch, ["apiKey", "other", "keep"]);
    ok(!("apiKey" in out) && !("other" in out), "masked fields are removed, so the stored secret survives the write");
    ok(out.keep === "real-secret", "a genuine secret in the same patch is left alone");
    ok(out.name === "edited", "non-secret fields are untouched");
    ok((patch as any).apiKey === "***hidden***", "the caller's object is not mutated — routes hold on to the parsed body");
    ok(!("apiKey" in stripMaskedFields({} as any, ["apiKey"])), "a patch without the field stays without it");
  }

  console.log("\n── create semantics: the mask is never a credential ──");
  {
    ok(firstMaskedField({ apiKey: "***" }, ["apiKey"]) === "apiKey", "a masked field is named, so the message can say which one");
    ok(firstMaskedField({ apiKey: "real" }, ["apiKey"]) === null, "a genuine secret is not flagged");
    ok(firstMaskedField(null, ["apiKey"]) === null, "a null input is not an error");
    ok(firstMaskedField({ other: "***" }, ["apiKey"]) === null, "only the named credential fields are checked");
    const msg = maskedFieldError({ secretAccessKey: "***" }, ["secretAccessKey"]);
    ok(typeof msg === "string" && msg.includes("secretAccessKey"), "the refusal names the field");
    ok(typeof msg === "string" && /omit the field/.test(msg),
      "…and tells the caller what to do instead, because a UI cannot tell a placeholder from a credential by looking");
    ok(maskedFieldError({ secretAccessKey: "AKIAREAL" }, ["secretAccessKey"]) === null, "a clean create produces no message");
    ok(maskedConfigKey({ password: "***", label: "***" }, (k) => k === "password") === "password",
      "inside a free-form bag only the SECRET keys are checked — a non-secret field may legitimately be three asterisks");
    ok(maskedConfigKey({ password: "real" }, () => true) === null, "a clean bag produces nothing");
    ok(maskedConfigKey(null, () => true) === null, "a missing bag is not an error");
  }
}

// ── 2. No module may invent a ninth spelling ────────────────────────────────
function vocabularyIsClosed(): void {
  console.log("\n── the vocabulary has one home ──");
  const files = [
    ...readdirSync(join(ROOT, "server")).filter((f) => f.endsWith(".ts")).map((f) => `server/${f}`),
    ...readdirSync(join(ROOT, "server", "routes")).filter((f) => f.endsWith(".ts")).map((f) => `server/routes/${f}`),
    ...readdirSync(join(ROOT, "server", "lib")).filter((f) => f.endsWith(".ts")).map((f) => `server/lib/${f}`),
  ];
  const declared = new Map<string, string[]>();
  for (const rel of files) {
    if (rel === "server/lib/secretMask.ts") continue;              // the home itself
    const src = readFileSync(join(ROOT, rel), "utf8");
    // `const SOMETHING_MASK = "<literal>"` — how every one of these was written.
    for (const m of src.matchAll(/\b[A-Z_]*MASK[A-Z_]*\s*=\s*(["'])([^"']+)\1/g)) {
      const spelling = m[2];
      if (!declared.has(spelling)) declared.set(spelling, []);
      declared.get(spelling)!.push(rel);
    }
  }
  for (const [spelling, where] of declared) {
    ok((SECRET_MASKS as readonly string[]).includes(spelling),
      `the placeholder ${JSON.stringify(spelling)} declared in ${where[0]} is one server/lib/secretMask.ts knows about — ` +
      `a spelling it does not know is a field no create path can refuse`);
  }
  ok(declared.size > 0, `the scan found placeholder declarations at all  [${declared.size} distinct spelling(s)]`);
}

// ── 3. The real create routes ───────────────────────────────────────────────
async function routeChecks(): Promise<void> {
  const app = express();
  app.use(express.json());
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`,
      [tenantId, `mask-gate-${SUFFIX}`, `mask-${SUFFIX}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, tenant_id, role) VALUES ($1,$2,$3,'superadmin')`,
      [superUser, `mask-${SUFFIX}@example.test`, tenantId]);
    SESSION = { nativeUserId: superUser, loginAt: Date.now() };

    async function post(path: string, body: unknown) {
      const res = await fetch(`http://127.0.0.1:${port}${path}`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-selected-tenant": tenantId },
        body: JSON.stringify(body),
      });
      let parsed: any;
      const text = await res.text();
      try { parsed = JSON.parse(text); } catch { parsed = { raw: text }; }
      return { status: res.status, body: parsed };
    }

    /** Each surface: the create path, a masked body, and the same body made real. */
    const surfaces: Array<{
      label: string; path: string; masked: any; real: any; field: string;
      /** Where the stored secret lands, so the control can prove it was kept. */
      check?: (created: any) => Promise<string | null>;
      /** After the real create: an UPDATE that must also refuse a placeholder. */
      update?: { method: string; path: (created: any) => string; body: any; names: string };
    }> = [
      {
        label: "CloudTrail collector", path: "/api/cloudtrail-collectors", field: "secretAccessKey",
        masked: { name: `ct-mask-${SUFFIX}`, mode: "s3", bucket: "gate-ct-bucket", region: "us-east-1",
                  accessKeyId: "AKIAGATEGATEGATEGATE", secretAccessKey: "***" },
        real:   { name: `ct-real-${SUFFIX}`, mode: "s3", bucket: "gate-ct-bucket", region: "us-east-1",
                  accessKeyId: "AKIAGATEGATEGATEGATE", secretAccessKey: "a-genuine-aws-secret-key" },
        check: async (c) => (await pool.query(
          `SELECT secret_access_key FROM cloudtrail_collectors WHERE id=$1`, [c.id])).rows[0]?.secret_access_key ?? null,
        // A key that is NOT yet stored has nothing to restore behind the mask, so
        // PUT must refuse it exactly as create does — it used to store the mask.
        update: { method: "PUT", path: (c) => `/api/cloudtrail-collectors/${c.id}`, body: { extraConfig: { externalToken: "***" } }, names: "extraConfig.externalToken" },
      },
      {
        label: "EDR collector", path: "/api/edr-collectors", field: "clientSecret",
        masked: { name: `edr-mask-${SUFFIX}`, platform: "crowdstrike", baseUrl: "https://api.crowdstrike.com",
                  clientId: "gate-client", clientSecret: "***" },
        real:   { name: `edr-real-${SUFFIX}`, platform: "crowdstrike", baseUrl: "https://api.crowdstrike.com",
                  clientId: "gate-client", clientSecret: "a-genuine-client-secret" },
      },
      {
        label: "AI model", path: "/api/ai-models", field: "apiKey",
        masked: { name: `ai-mask-${SUFFIX}`, modelType: "anthropic", endpoint: "https://api.anthropic.com",
                  apiKey: "***hidden***" },
        real:   { name: `ai-real-${SUFFIX}`, modelType: "anthropic", endpoint: "https://api.anthropic.com",
                  apiKey: "a-genuine-provider-key" },
      },
      {
        label: "MISP configuration", path: "/api/misp-configs", field: "apiKey",
        masked: { name: `misp-mask-${SUFFIX}`, url: "https://misp.example.test", apiKey: "***hidden***" },
        real:   { name: `misp-real-${SUFFIX}`, url: "https://misp.example.test", apiKey: "a-genuine-misp-key" },
      },
      {
        label: "firewall connector", path: "/api/firewall-connectors", field: "apiKey",
        masked: { name: `fw-mask-${SUFFIX}`, vendor: "panos", baseUrl: "https://fw.example.test", apiKey: "***" },
        real:   { name: `fw-real-${SUFFIX}`, vendor: "panos", baseUrl: "https://fw.example.test", apiKey: "a-genuine-panos-key" },
        check: async (c) => (await pool.query(
          `SELECT api_key FROM firewall_connectors WHERE id=$1`, [c?.id ?? c?.connector?.id])).rows[0]?.api_key ?? null,
      },
      {
        label: "Azure collector", path: "/api/azure-collectors", field: "sasToken",
        masked: { name: `az-mask-${SUFFIX}`, mode: "blob", storageAccount: "gatestorage", container: "insights",
                  sasToken: "***" },
        real:   { name: `az-real-${SUFFIX}`, mode: "blob", storageAccount: "gatestorage", container: "insights",
                  sasToken: "sv=2021-06-08&ss=b&srt=sco&sp=rl&sig=Z2F0ZXNpZ25hdHVyZQ%3D%3D" },
      },
      {
        label: "SOAR playbook step", path: "/api/soar/playbooks", field: "apiToken",
        masked: { name: `soar-mask-${SUFFIX}`, steps: [{ name: "notify", actionType: "webhook", actionConfig: { url: "https://hooks.example.test/x", apiToken: "••••••••" } }] },
        real:   { name: `soar-real-${SUFFIX}`, steps: [{ name: "notify", actionType: "webhook", actionConfig: { url: "https://hooks.example.test/x", apiToken: "a-genuine-soar-token" } }] },
      },
      {
        label: "webhook", path: "/api/webhooks", field: "secret",
        masked: { name: `wh-mask-${SUFFIX}`, url: "https://hooks.example.test/a", secret: "***hidden***" },
        real:   { name: `wh-real-${SUFFIX}`, url: "https://hooks.example.test/a", secret: "a-genuine-signing-secret" },
      },
    ];

    console.log("\n── every create route refuses the placeholder ──");
    for (const s of surfaces) {
      const r = await post(s.path, s.masked);
      ok(r.status === 400,
        `${s.label}: POST with ${s.field} = the placeholder is refused (got ${r.status} ${JSON.stringify(r.body).slice(0, 120)})`);
      // Surfaces differ on the envelope key ({message} vs {error}); the gate is
      // about whether the operator is told WHICH field, not about the wrapper.
      const said = String(r.body?.message ?? r.body?.error ?? "");
      ok(said.includes(s.field),
        `${s.label}: …and the refusal names ${s.field}, so the operator knows which value to supply (said: ${JSON.stringify(said).slice(0, 90)})`);
      ok(r.status !== 500,
        `${s.label}: the refusal is an operator-facing 4xx, not a 500 that discards the message`);
    }

    console.log("\n── …and still accepts a genuine secret (the control) ──");
    for (const s of surfaces) {
      const r = await post(s.path, s.real);
      ok(r.status === 200 || r.status === 201,
        `${s.label}: POST with a real secret still succeeds (got ${r.status} ${JSON.stringify(r.body).slice(0, 120)}) — ` +
        `without this the refusal above could just be a broken route`);
      if (s.check && (r.status === 200 || r.status === 201)) {
        const stored = await s.check(r.body);
        ok(stored != null && stored !== "***" && stored !== "***hidden***",
          `${s.label}: the stored credential is the real one, not the placeholder`);
      }
      ok(typeof r.body?.[s.field] !== "string" || isSecretMask(r.body[s.field]),
        `${s.label}: the response masks ${s.field} rather than echoing it back in cleartext`);
      if (s.update && (r.status === 200 || r.status === 201)) {
        const u = await fetch(`http://127.0.0.1:${port}${s.update.path(r.body)}`, {
          method: s.update.method, headers: { "content-type": "application/json", "x-selected-tenant": tenantId }, body: JSON.stringify(s.update.body),
        });
        let ub: any = null; try { ub = await u.json(); } catch { /* none */ }
        const said = String(ub?.message ?? ub?.error ?? "");
        ok(u.status === 400 && said.includes(s.update.names),
          `${s.label}: ${s.update.method} with a placeholder for a NEW secret key is refused and named (got ${u.status} ${JSON.stringify(said).slice(0, 80)})`);
      }
    }
  } finally {
    for (const t of ["cloudtrail_collectors", "edr_collectors", "ai_models", "misp_configurations", "integration_webhooks", "firewall_connectors", "azure_collectors", "soar_playbooks"]) {
      await pool.query(`DELETE FROM ${t} WHERE tenant_id = $1`, [tenantId]).catch(() => {});
    }
    await pool.query(`DELETE FROM users WHERE id = $1`, [superUser]).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id = $1`, [tenantId]).catch(() => {});
    server.close();
    await pool.end().catch(() => {});
  }
}

unitChecks();
vocabularyIsClosed();
await routeChecks();

console.log(`\n${"═".repeat(64)}`);
console.log(`  Credential mask round-trip: ${passed} passed, ${failed} failed`);
console.log(`${"═".repeat(64)}`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
console.log(failed
  ? "\n❌ A redaction placeholder can be stored as a credential."
  : "\n✅ No create path will store a placeholder as a secret, and a real secret still round-trips.");
process.exit(failed ? 1 : 0);
