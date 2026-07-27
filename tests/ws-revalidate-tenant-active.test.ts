/**
 * WebSocket revalidation must re-check the user's CURRENT tenant + active status.
 *
 * A socket authenticates once at handshake and its (userId, tenantId) are then fixed
 * for the socket's lifetime. revalidateSession() periodically re-checked that the
 * session still existed and still mapped to the same userId — but NOT the user's
 * current tenantId or isActive. So an admin who SUSPENDS or RE-TENANTS a still-logged-in
 * user (without revoking their session) left the socket streaming its ORIGINAL tenant's
 * live security feed until it happened to disconnect — a stale cross-tenant / suspended
 * feed the connect-time path (authenticateFromSession) already guards against.
 *
 * The decision is factored into the pure, exported socketDropReasonForUserState(); this
 * unit-tests that policy directly (no live WS/DB), plus a source-invariant that
 * revalidateSession actually re-derives db state and drops on it.
 *
 * Usage: npx tsx tests/ws-revalidate-tenant-active.test.ts
 */
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";
process.env.FIELD_ENCRYPTION_KEY = process.env.FIELD_ENCRYPTION_KEY || "0".repeat(64);
process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";
const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");

const { socketDropReasonForUserState } = await import("../server/websocket");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const DEF = "default-tenant";
const client = { userId: "u1", tenantId: "tenantA" };

console.log("socketDropReasonForUserState policy:");
// Keep: same tenant, still active.
ok(socketDropReasonForUserState(client, { id: "u1", isActive: true, tenantId: "tenantA" }, DEF) === null,
  "keeps an active, same-tenant user");
ok(socketDropReasonForUserState(client, { id: "u1", isActive: null as any, tenantId: "tenantA" }, DEF) === null,
  "keeps a user whose isActive is null/undefined (only explicit false is suspension)");

// Drop: suspended.
ok(socketDropReasonForUserState(client, { id: "u1", isActive: false, tenantId: "tenantA" }, DEF) === "User deactivated",
  "drops a SUSPENDED user (isActive === false) even in the same tenant");

// Drop: re-tenanted.
ok(socketDropReasonForUserState(client, { id: "u1", isActive: true, tenantId: "tenantB" }, DEF) === "User re-tenanted",
  "drops a RE-TENANTED user (current tenant no longer matches the socket's)");

// Drop: user gone.
ok(socketDropReasonForUserState(client, null, DEF) === "User no longer exists",
  "drops when the user row is gone (deleted)");
ok(socketDropReasonForUserState(client, undefined, DEF) === "User no longer exists",
  "drops when the db lookup returns undefined");

// NULL db tenant resolves to the default tenant (matches authenticateFromSession).
ok(socketDropReasonForUserState({ userId: "u1", tenantId: DEF }, { id: "u1", isActive: true, tenantId: null }, DEF) === null,
  "keeps a user whose db tenant is NULL when the socket is on the default tenant");
ok(socketDropReasonForUserState(client, { id: "u1", isActive: true, tenantId: null }, DEF) === "User re-tenanted",
  "drops when db tenant is NULL (→ default) but the socket is on a non-default tenant");

// Suspension takes precedence over a tenant change (either way it's a drop).
ok(socketDropReasonForUserState(client, { id: "u1", isActive: false, tenantId: "tenantB" }, DEF) === "User deactivated",
  "suspended + re-tenanted → drops (suspension checked first)");

console.log("\nrevalidateSession wires the policy (source-invariant):");
const src = readFileSync(join(ROOT, "server", "websocket.ts"), "utf8");
ok(/private revalidateSession[\s\S]*?await storage\.getUser\(client\.userId!\)/.test(src),
  "revalidateSession re-derives the user's current db row");
ok(/private revalidateSession[\s\S]*?socketDropReasonForUserState\(client, dbUser, DEFAULT_TENANT_ID\)/.test(src),
  "revalidateSession drops the socket via socketDropReasonForUserState");
ok(/export function socketDropReasonForUserState/.test(src),
  "socketDropReasonForUserState is exported for this test");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
