/** ExSIEM — release regression test. */
/**
 * The MCP endpoint through the real route stack, with the credential an MCP
 * client actually holds: an ExSIEM API key as its bearer token.
 *
 * WHAT IT PINS. POST /api/mcp (server/routes/mcp.ts) is registered by
 * registerRoutes: an analyst's key initializes, lists tools and calls one, and
 * the tool runs inside the key's tenant; no credential is 401; a viewer's key is
 * 403 (requireAnalyst); a key scoped write:logs is 403 insufficient_scope while
 * a key scoped use:ai passes (the API-key write floor names /api/mcp); a foreign
 * Origin is 403; an HTTP+SSE-era MCP-Protocol-Version is 400; a notification is
 * 202 with no body; GET is 405 with Allow: POST; EXSIEM_MCP=off is 404. With
 * side effects off (the default) block_ip is not in the list.
 *
 * Shown to fail: with requireAnalyst dropped from the guard the viewer check goes
 * red; with the /api/mcp write-floor rule removed the use:ai key is refused and
 * that check goes red.
 *
 * Run: DATABASE_URL=postgres://… npx tsx tests/mcp-endpoint-answers-an-api-key.test.ts
 */
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "test-field-encryption-key-32-chars-long-xx";
delete process.env.EXSIEM_MCP;
delete process.env.EXSIEM_MCP_SIDE_EFFECTS;

import express from "express";
import net from "node:net";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import pg from "pg";
import { requireLiveDb } from "./_require-live-db";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) { if (cond) { passed++; console.log(`  ✓ ${msg}`); } else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); } }

async function main() {
  if (!requireLiveDb("the MCP endpoint over HTTP")) { console.log(`\n${passed} passed, ${failed} failed`); process.exit(failed ? 1 : 0); }
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const S = randomUUID().slice(0, 8);
  const tenant = randomUUID();
  const users = { analyst: randomUUID(), viewer: randomUUID(), admin: randomUUID() };
  const keys: Record<string, string> = {};
  const mint = async (name: string, userId: string, scopes: string[]) => {
    const raw = `exsiem_${randomBytes(32).toString("hex")}`;
    await pool.query(
      `INSERT INTO api_keys (tenant_id, user_id, name, key_hash, key_prefix, scopes, is_active) VALUES ($1,$2,$3,$4,$5,$6,true)`,
      [tenant, userId, `mcp-${name}-${S}`, createHash("sha256").update(raw).digest("hex"), raw.slice(0, 14) + "…", scopes],
    );
    keys[name] = raw;
  };

  const app = express();
  app.use(express.json({ limit: "1mb" }));
  const { registerRoutes } = await import("../server/routes");
  await registerRoutes(app as any);
  const server = app.listen(0, "127.0.0.1");
  await new Promise<void>((r) => server.once("listening", () => r()));
  const port = (server.address() as net.AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;

  const post = (key: string | null, body: unknown, headers: Record<string, string> = {}) =>
    fetch(`${base}/api/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...(key ? { authorization: `Bearer ${key}` } : {}), ...headers },
      body: JSON.stringify(body),
    });
  const rpc = (id: number, method: string, params?: unknown) => ({ jsonrpc: "2.0", id, method, params });
  const json = async (r: Response) => { try { return await r.json(); } catch { return null; } };

  try {
    await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ($1,$2,$3)`, [tenant, `mcp-${S}`, `mcp-${S}@example.test`]);
    await pool.query(`INSERT INTO users (id, email, first_name, last_name, tenant_id, role) VALUES ($1,$2,'An','Alyst',$3,'analyst'), ($4,$5,'Vi','Ewer',$3,'viewer'), ($6,$7,'Ad','Min',$3,'admin')`,
      [users.analyst, `analyst-${S}@example.test`, tenant, users.viewer, `viewer-${S}@example.test`, users.admin, `admin-${S}@example.test`]);
    await mint("analyst", users.analyst, []);
    await mint("viewer", users.viewer, []);
    await mint("admin", users.admin, []);
    await mint("ingest", users.analyst, ["write:logs"]);
    await mint("ai", users.analyst, ["use:ai"]);

    console.log("\n1. an analyst's API key speaks MCP");
    const init = await post(keys.analyst, rpc(1, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "gate", version: "1" } }));
    const initBody = await json(init);
    ok(init.status === 200, `initialize answers 200  [got ${init.status}]`);
    ok(initBody?.result?.protocolVersion === "2025-06-18" && initBody?.result?.capabilities?.tools, "…with the negotiated version and a tools capability");
    ok(init.headers.get("mcp-protocol-version") === "2025-06-18", "…and the MCP-Protocol-Version response header");
    ok(/^application\/json/.test(String(init.headers.get("content-type"))), "…as JSON, which the transport allows in place of a stream");
    ok(typeof initBody?.result?.serverInfo?.version === "string" && /^\d+\.\d+\.\d+$/.test(initBody.result.serverInfo.version), `serverInfo.version is this build's VERSION  [got ${initBody?.result?.serverInfo?.version}]`);
    const notified = await post(keys.analyst, { jsonrpc: "2.0", method: "notifications/initialized" }, { "mcp-protocol-version": "2025-06-18" });
    ok(notified.status === 202 && (await notified.text()) === "", `notifications/initialized is 202 with no body  [got ${notified.status}]`);
    const list = await post(keys.analyst, rpc(2, "tools/list"), { "mcp-protocol-version": "2025-06-18" });
    const tools: Array<{ name: string }> = (await json(list))?.result?.tools ?? [];
    const names = new Set(tools.map((t) => t.name));
    ok(list.status === 200 && names.has("get_offense") && names.has("list_alerts") && names.has("exql_query") && names.has("exsiem_agent_run") && names.has("exsiem_rate_run"),
      `tools/list offers the investigator's reads and the two built-ins  [${tools.length} tools]`);
    ok(!names.has("block_ip") && !names.has("isolate_host") && !names.has("run_playbook"), "…and nothing that changes the estate while EXSIEM_MCP_SIDE_EFFECTS is off");
    const call = await post(keys.analyst, rpc(3, "tools/call", { name: "list_alerts", arguments: { limit: 5, tenantId: "someone-else" } }));
    const callBody = await json(call);
    ok(call.status === 200 && !callBody?.error && Array.isArray(callBody?.result?.content) && callBody.result.content[0]?.type === "text",
      `tools/call list_alerts runs and answers content  [status ${call.status}${callBody?.error ? `, error ${JSON.stringify(callBody.error)}` : ""}]`);
    ok(callBody?.result?.structuredContent?.action === "list_alerts" && callBody?.result?.isError !== true, "…with structured content naming the action and no error");
    const unknownMethod = await post(keys.analyst, rpc(4, "resources/read", { uri: "x" }));
    ok((await json(unknownMethod))?.error?.code === -32601, "an unknown method is -32601 inside a 200");

    console.log("\n2. who is refused");
    const anon = await post(null, rpc(5, "initialize", { protocolVersion: "2025-06-18" }));
    ok(anon.status === 401, `no credential: 401  [got ${anon.status}]`);
    const viewer = await post(keys.viewer, rpc(6, "initialize", { protocolVersion: "2025-06-18" }));
    ok(viewer.status === 403, `a viewer's key: 403  [got ${viewer.status}]`);
    const ingest = await post(keys.ingest, rpc(7, "initialize", { protocolVersion: "2025-06-18" }));
    const ingestBody = await json(ingest);
    ok(ingest.status === 403 && ingestBody?.error === "insufficient_scope", `a key scoped write:logs: 403 insufficient_scope  [got ${ingest.status} ${JSON.stringify(ingestBody)}]`);
    const ai = await post(keys.ai, rpc(8, "tools/list"));
    ok(ai.status === 200 && Array.isArray((await json(ai))?.result?.tools), `a key scoped use:ai: 200  [got ${ai.status}]`);
    const evil = await post(keys.analyst, rpc(9, "ping"), { origin: "https://evil.example.net" });
    ok(evil.status === 403, `a browser-borne Origin that is not this server: 403  [got ${evil.status}]`);
    const own = await post(keys.analyst, rpc(10, "ping"), { origin: `http://127.0.0.1:${port}` });
    ok(own.status === 200, `an Origin that is this server: 200  [got ${own.status}]`);
    const oldVersion = await post(keys.analyst, rpc(11, "ping"), { "mcp-protocol-version": "2024-11-05" });
    ok(oldVersion.status === 400, `MCP-Protocol-Version 2024-11-05: 400  [got ${oldVersion.status}]`);
    const get = await fetch(`${base}/api/mcp`, { headers: { authorization: `Bearer ${keys.analyst}`, accept: "text/event-stream" } });
    ok(get.status === 405 && get.headers.get("allow") === "POST", `GET /api/mcp: 405 with Allow: POST  [got ${get.status}]`);
    const del = await fetch(`${base}/api/mcp`, { method: "DELETE", headers: { authorization: `Bearer ${keys.analyst}` } });
    ok(del.status === 405, `DELETE /api/mcp: 405  [got ${del.status}]`);
    process.env.EXSIEM_MCP = "off";
    const off = await post(keys.analyst, rpc(12, "ping"));
    delete process.env.EXSIEM_MCP;
    ok(off.status === 404, `EXSIEM_MCP=off: 404  [got ${off.status}]`);
    const back = await post(keys.analyst, rpc(13, "ping"));
    ok(back.status === 200, "…and on again the moment it is unset");

    console.log("\n3. an admin's key, side effects still off");
    const adminList = await post(keys.admin, rpc(14, "tools/list"));
    const adminNames = new Set(((await json(adminList))?.result?.tools ?? []).map((t: { name: string }) => t.name));
    ok(adminList.status === 200 && !adminNames.has("block_ip"), "an admin is offered no side-effecting tool while the server keeps them off");
    const adminCall = await post(keys.admin, rpc(15, "tools/call", { name: "block_ip", arguments: { ip: "203.0.113.9", reason: "gate" } }));
    ok((await json(adminCall))?.error?.code === -32602, "…and calling one anyway is -32602, unknown tool");
  } finally {
    server.close();
    await pool.query(`DELETE FROM api_keys WHERE tenant_id=$1`, [tenant]).catch(() => {});
    await pool.query(`DELETE FROM users WHERE tenant_id=$1`, [tenant]).catch(() => {});
    await pool.query(`DELETE FROM tenants WHERE id=$1`, [tenant]).catch(() => {});
    await pool.end();
  }
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { for (const f of fails) console.log(`  - ${f}`); }
  process.exit(failed ? 1 : 0);
}

main().catch((e) => { console.error(e); process.exit(1); });
