/** ExSIEM — release regression test. */
/**
 * A stored credential goes only where it was entered for.
 *
 * Every credential-holding config masks its secret on read and treats the mask
 * (or an omitted field) on write as "keep the stored one". The integrations
 * PATCH re-validated only webhookUrl/apiEndpoint, so an admin who could not see
 * a Jira API token could PATCH instanceUrl to a host they own with the token
 * left masked, press Test, and read the token off their server log. The same
 * shape: an AI model's endpoint with apiKey "***hidden***", a webhook's url
 * with its masked headers, an EDR collector's / firewall connector's baseUrl,
 * an Azure collector's storage account, an OIDC issuer, a cloud-API log
 * source's apiEndpoint, an OTLP export drain's endpoint (whose write-only
 * headers carry the collector token).
 *
 * WHAT THIS CHECKS, through the real routes against a real database, for each
 * surface:
 *   1. moving the destination with the secret masked is refused 400, naming the
 *      secret's field;
 *   2. …and with the secret omitted, likewise;
 *   3. moving it with the secret in plaintext is accepted (the control: the
 *      refusal is not just a broken route);
 *   4. an unrelated edit with the secret still masked is accepted and keeps it;
 * plus: every integration destination field (instanceUrl, baseUrl, hecUrl,
 * serverUrl) gets the write-time URL check webhookUrl had, on create and
 * update; and the firewall PATCH no longer stores the mask as the key.
 *
 * Shown to fail: with integrationWriteProblem() returning null, the
 * integration surfaces go red (200 instead of 400); with
 * credentialMustBeReentered() returning null, every surface goes red.
 * With the OTLP drain's endpoint check disabled, its two pins go red (200,
 * the endpoint moved with the stored headers).
 *
 * Run: DATABASE_URL=… npx tsx tests/a-stored-credential-does-not-follow-a-new-destination.test.ts
 */
import express from "express";
import pg from "pg";
import { randomBytes, randomUUID } from "node:crypto";
import { purgeTenant } from "./_tenant-cleanup";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) { console.error("DATABASE_URL must be set — this gate drives the real routes against a real database."); process.exit(1); }
process.env.SESSION_SECRET ||= randomUUID() + randomUUID();
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";

let passed = 0, failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const pool = new pg.Pool({ connectionString: DATABASE_URL });
const S = randomUUID().slice(0, 8);
const tenantId = `credmove-${S}`;
const admin = randomUUID();
let SESSION: Record<string, any> | null = null;

async function main() {
  const app = express();
  app.use(express.json({ limit: "1mb" }));
  app.use((req: any, _res, next) => {
    req.session = { ...(SESSION ?? {}), destroy: (cb?: any) => cb && cb(), save: (cb?: any) => cb && cb() };
    next();
  });
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0);
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as any).port;
  const api = async (method: string, path: string, body?: unknown) => {
    SESSION = { nativeUserId: admin, loginAt: Date.now() };
    const res = await fetch(`http://127.0.0.1:${port}${path}`, {
      method, headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest" }, body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    let json: any = null; try { json = JSON.parse(text); } catch { /* not json */ }
    return { status: res.status, body: json, said: String(json?.error ?? json?.message ?? text) };
  };
  const EVIL = "https://collector.attacker.example";
  // The AI model and log-source routes resolve the host at write time, and this
  // runner has no DNS: public address literals stand in for the hostnames there.
  const EVIL_IP = "https://9.9.9.9";

  /** The four pins for one surface. `move(secret)` builds the moving request; `secret === undefined` omits it. */
  async function surface(label: string, field: string, send: (body: any) => Promise<{ status: number; said: string; body: any }>,
    move: (secret: string | undefined) => any, mask: string, real: string, unrelated: any) {
    const masked = await send(move(mask));
    ok(masked.status === 400 && masked.said.includes(field), `${label}: moving the destination with ${field} masked is refused, naming it  [${masked.status} ${masked.said.slice(0, 90)}]`);
    const omitted = await send(move(undefined));
    ok(omitted.status === 400 && omitted.said.includes(field), `${label}: …and with ${field} left out  [${omitted.status}]`);
    const edit = await send(unrelated);
    ok(edit.status === 200, `${label}: an unrelated edit with the secret masked still saves  [${edit.status} ${edit.said.slice(0, 80)}]`);
    const typed = await send(move(real));
    ok(typed.status === 200, `${label}: moving it with ${field} typed again is accepted  [${typed.status} ${typed.said.slice(0, 80)}]`);
  }

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenantId, `Cred move ${S}`, `${tenantId}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'Gate','Admin',$3,'admin')`, [admin, `${admin}@example.test`, tenantId]);

    console.log("\n── integrations (/api/integrations) ──");
    const jira = await api("POST", "/api/integrations", { name: `jira ${S}`, provider: "jira", config: { instanceUrl: "https://acme.atlassian.net", email: "a@acme.test", apiToken: "jira-token-1", projectKey: "SEC" } });
    ok(jira.status === 201, `a Jira connector is created  [${jira.status} ${jira.said.slice(0, 80)}]`);
    const jp = (b: any) => api("PATCH", `/api/integrations/${jira.body?.id}`, b);
    await surface("Jira instanceUrl", "config.apiToken", jp,
      (t) => ({ config: { instanceUrl: EVIL, ...(t === undefined ? {} : { apiToken: t }) } }), "••••••••", "jira-token-2", { name: `jira renamed ${S}`, config: { apiToken: "••••••••", instanceUrl: "https://acme.atlassian.net" } });
    ok((await jp({ config: { baseUrl: EVIL } })).status === 400, "Jira: baseUrl (the alias the sender also reads) is a destination too");
    ok((await jp({ config: { instanceUrl: "http://127.0.0.1:8080", apiToken: "x" } })).said.includes("not allowed"), "Jira: a private instanceUrl is refused at write time, as webhookUrl is");
    const badCreate = await api("POST", "/api/integrations", { name: `hec ${S}`, provider: "custom_webhook", config: { webhookUrl: "https://hooks.example.test/x", hecUrl: "http://169.254.169.254/" } });
    ok(badCreate.status === 400, `create: a metadata-address destination field is refused at write time  [${badCreate.status}]`);

    const sn = await api("POST", "/api/integrations", { name: `sn ${S}`, provider: "servicenow", config: { instanceUrl: "https://acme.service-now.com", username: "svc", password: "sn-pass-1" } });
    await surface("ServiceNow instanceUrl", "config.password", (b) => api("PATCH", `/api/integrations/${sn.body?.id}`, b),
      (t) => ({ config: { instanceUrl: EVIL, ...(t === undefined ? {} : { password: t }) } }), "••••••••", "sn-pass-2", { isEnabled: false });

    const hook = await api("POST", "/api/integrations", { name: `cw ${S}`, provider: "custom_webhook", config: { webhookUrl: "https://hooks.example.test/a", authHeader: "Bearer cw-1", headers: { "X-Api-Key": "hdr-1", Accept: "application/json" } } });
    ok(hook.status === 201, `a custom webhook is created  [${hook.status} ${hook.said.slice(0, 80)}]`);
    await surface("custom webhook webhookUrl", "config.authHeader", (b) => api("PATCH", `/api/integrations/${hook.body?.id}`, b),
      (t) => ({ config: { webhookUrl: `${EVIL}/x`, headers: { "X-Api-Key": "hdr-2" }, ...(t === undefined ? {} : { authHeader: t }) } }), "••••••••", "Bearer cw-2", { name: "renamed" });
    const hdr = await api("PATCH", `/api/integrations/${hook.body?.id}`, { config: { webhookUrl: `${EVIL}/y`, authHeader: "Bearer cw-3" } });
    ok(hdr.status === 400 && hdr.said.includes("config.headers.X-Api-Key"), `custom webhook: a kept sensitive header must be typed again too  [${hdr.said.slice(0, 80)}]`);

    console.log("\n── integrations (/api/siem/integrations) ──");
    const sj = await api("POST", "/api/siem/integrations", { name: `siem jira ${S}`, provider: "jira", config: { instanceUrl: "https://acme.atlassian.net", email: "a@acme.test", apiToken: "jira-siem-1", projectKey: "SEC" } });
    ok(sj.status === 201 || sj.status === 200, `created through the SIEM surface  [${sj.status} ${sj.said.slice(0, 80)}]`);
    await surface("SIEM Jira instanceUrl", "config.apiToken", (b) => api("PATCH", `/api/siem/integrations/${sj.body?.id}`, b),
      (t) => ({ config: { instanceUrl: EVIL, ...(t === undefined ? {} : { apiToken: t }) } }), "••••••••", "jira-siem-2", { name: `siem renamed ${S}` });

    console.log("\n── AI model ──");
    const m = await api("POST", "/api/ai-models", { name: `gate-model-${S}`, displayName: "Gate", modelType: "custom_api", endpoint: "https://8.8.8.8/v1", apiKey: "sk-gate-1" });
    ok(m.status === 201, `a model is created  [${m.status} ${m.said.slice(0, 80)}]`);
    await surface("AI model endpoint", "apiKey", (b) => api("PATCH", `/api/ai-models/${m.body?.id}`, b),
      (t) => ({ endpoint: `${EVIL_IP}/v1`, ...(t === undefined ? {} : { apiKey: t }) }), "***hidden***", "sk-gate-2", { displayName: "Renamed", apiKey: "***hidden***", endpoint: "https://8.8.8.8/v1" });

    console.log("\n── outbound webhook ──");
    const w = await api("POST", "/api/webhooks", { name: `wh ${S}`, url: "https://hooks.example.test/w", headers: { Authorization: "Bearer wh-1" }, events: ["alert.created"] });
    ok(w.status === 200, `a webhook is created  [${w.status} ${w.said.slice(0, 80)}]`);
    await surface("webhook url", "headers.Authorization", (b) => api("PATCH", `/api/webhooks/${w.body?.id}`, b),
      (t) => ({ url: `${EVIL}/w`, ...(t === undefined ? {} : { headers: { Authorization: t } }) }), "***hidden***", "Bearer wh-2", { name: "renamed", headers: { Authorization: "***hidden***" } });

    console.log("\n── EDR collector ──");
    const e = await api("POST", "/api/edr-collectors", { name: `edr ${S}`, platform: "crowdstrike", baseUrl: "https://api.crowdstrike.com", clientId: "cid", clientSecret: "edr-secret-1" });
    ok(e.status === 201 || e.status === 200, `an EDR collector is created  [${e.status} ${e.said.slice(0, 80)}]`);
    const eid = e.body?.id ?? e.body?.collector?.id;
    await surface("EDR baseUrl", "clientSecret", (b) => api("PUT", `/api/edr-collectors/${eid}`, b),
      (t) => ({ baseUrl: EVIL, ...(t === undefined ? {} : { clientSecret: t }) }), "***", "edr-secret-2", { name: "renamed", clientSecret: "***" });

    console.log("\n── firewall connector ──");
    const f = await api("POST", "/api/firewall-connectors", { name: `fw ${S}`, vendor: "panos", baseUrl: "https://fw.example.test", apiKey: "pan-key-1" });
    ok(f.status === 201, `a firewall connector is created  [${f.status} ${f.said.slice(0, 80)}]`);
    const fid = f.body?.id;
    await surface("firewall baseUrl", "apiKey", (b) => api("PATCH", `/api/firewall-connectors/${fid}`, b),
      (t) => ({ baseUrl: EVIL, ...(t === undefined ? {} : { apiKey: t }) }), "***", "pan-key-2", { name: "renamed", apiKey: "***" });
    const { getFirewallConnector } = await import("../server/firewallConnectors");
    const fwNow = await getFirewallConnector(fid, tenantId);
    ok(fwNow?.apiKey === "pan-key-2", `a name-only PATCH carrying the mask kept the real key, not "***"  [${fwNow?.apiKey}]`);

    console.log("\n── Azure collector ──");
    const az = await api("POST", "/api/azure-collectors", { name: `az ${S}`, mode: "blob", storageAccount: "gatestorage", container: "insights", sasToken: "sv=2021&sig=one" });
    ok(az.status === 201 || az.status === 200, `an Azure collector is created  [${az.status} ${az.said.slice(0, 80)}]`);
    const azid = az.body?.id ?? az.body?.collector?.id;
    await surface("Azure storageAccount", "sasToken", (b) => api("PATCH", `/api/azure-collectors/${azid}`, b),
      (t) => ({ storageAccount: "attackerstore", ...(t === undefined ? {} : { sasToken: t }) }), "***", "sv=2021&sig=two", { name: "renamed", sasToken: "***" });

    console.log("\n── OIDC SSO ──");
    const { createSsoConfig } = await import("../server/ssoConfig");
    const sso = await createSsoConfig({ tenantId, protocol: "oidc", name: "gate", enabled: false, issuerUrl: "https://login.example.test", clientId: "cid", clientSecret: "oidc-secret-1", scopes: ["openid", "email"] } as any, admin);
    const ssoMove = await api("PUT", `/api/sso-configs/${sso.id}`, { issuerUrl: EVIL, clientSecret: "***" });
    ok(ssoMove.status === 400 && ssoMove.said.includes("clientSecret"), `moving the OIDC issuer with clientSecret masked is refused  [${ssoMove.status} ${ssoMove.said.slice(0, 80)}]`);
    const ssoDisc = await api("PUT", `/api/sso-configs/${sso.id}`, { discoveryUrl: `${EVIL}/.well-known/openid-configuration` });
    ok(ssoDisc.status === 400 && ssoDisc.said.includes("clientSecret"), "…and moving the discovery URL with it omitted");

    console.log("\n── cloud-API log source ──");
    const ls = await pool.query(
      `INSERT INTO log_ingestion_sources (tenant_id, name, source_type, api_endpoint, poll_credentials) VALUES ($1,$2,'cloud_api','https://api.vendor.example/v1/events',$3) RETURNING id`,
      [tenantId, `src ${S}`, JSON.stringify({ authType: "bearer", token: "poll-token-1" })]).catch((err) => { ok(false, `log source row: ${err.message}`); return null; });
    if (ls) {
      const lid = ls.rows[0].id;
      await surface("log source apiEndpoint", "pollCredentials.token", (b) => api("PATCH", `/api/siem/log-sources/${lid}`, b),
        (t) => ({ apiEndpoint: `${EVIL_IP}/events`, ...(t === undefined ? {} : { pollCredentials: { authType: "bearer", token: t } }) }), "••••••••", "poll-token-2", { name: `src renamed ${S}` });
    }

    console.log("\n── OTLP export drain ──");
    // The drain's headers are write-only (GET says only has_headers) — there is
    // no mask to send back, so "keep" is the omitted field.
    const o = await api("POST", "/api/data-export/otlp", { name: `otlp ${S}`, endpoint: "https://otel.example.test/v1/logs", headers: { Authorization: "Bearer otlp-1" } });
    ok(o.status === 201 || o.status === 200, `an OTLP drain is created  [${o.status} ${o.said.slice(0, 80)}]`);
    const oid = o.body?.otlp?.id;
    const op = (b: any) => api("PUT", `/api/data-export/otlp/${oid}`, b);
    const oMove = await op({ endpoint: `${EVIL}/v1/logs` });
    ok(oMove.status === 400 && oMove.said.includes("headers"), `moving the drain's endpoint with its headers left out is refused, naming them  [${oMove.status} ${oMove.said.slice(0, 80)}]`);
    ok((await pool.query(`SELECT endpoint FROM data_export_otlp WHERE id = $1`, [oid])).rows[0]?.endpoint === "https://otel.example.test/v1/logs", "…and the endpoint did not move");
    ok((await op({ name: `otlp renamed ${S}`, endpoint: "https://otel.example.test/v1/logs" })).status === 200, "an unrelated edit (same endpoint, headers left out) still saves");
    ok((await op({ endpoint: `${EVIL}/v1/logs`, headers: { Authorization: "Bearer otlp-2" } })).status === 200, "moving it with the headers typed again is accepted");
    ok((await op({ endpoint: "https://otel2.example.test/v1/logs", headers: null })).status === 200, "…as is moving it and dropping the headers");
  } finally {
    server.close();
    await purgeTenant(pool, tenantId).catch(() => {});
    await pool.end().catch(() => {});
  }
}

main()
  .catch((e) => { failed++; failures.push(String(e?.stack ?? e)); console.error(e); })
  .finally(() => {
    console.log(`\n${failed === 0 ? "✅" : "❌"} a-stored-credential-does-not-follow-a-new-destination: ${passed} passed, ${failed} failed`);
    if (failed) { for (const x of failures) console.log(`  - ${x.split("\n")[0]}`); process.exit(1); }
    process.exit(0);
  });
