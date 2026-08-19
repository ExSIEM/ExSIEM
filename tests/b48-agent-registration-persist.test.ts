/**
 * B48-UI-P1-01 — manual agent registration must persist a tenant-scoped agent.
 *
 * The Build 48 audit filled every visible field, clicked Create Agent, and got
 * nothing: no request, no toast, zero rows. Root cause was the client form
 * resolving against the DB insert schema (which requires the server-owned
 * tenantId), so react-hook-form blocked the submit on an invisible field. The
 * client fix (UI-only schema + surfaced errors) is pinned in b47-ui-defects.
 *
 * This is the SERVER half: creating an agent with only operator-provided fields
 * persists exactly one tenant-scoped row whose credential is hash-only, and the
 * row is invisible from another tenant (AGENT-UI-01, AGENT-UI-03, AGENT-UI-04).
 *
 * Run: npx tsx tests/b48-agent-registration-persist.test.ts   (needs DATABASE_URL)
 */
import { randomUUID } from "crypto";
import { db } from "../server/db";
import { storage } from "../server/storage";
import { tenants, agents } from "@shared/schema";
import { eq, and } from "drizzle-orm";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

async function main() {
  const tenantB = randomUUID();
  const tenantC = randomUUID();
  await db.insert(tenants).values([
    { id: tenantB, name: "audit-b48-b", contactEmail: "b@test.local" },
    { id: tenantC, name: "audit-b48-c", contactEmail: "c@test.local" },
  ]);

  try {
    // Exactly the payload the create route builds from operator fields + the
    // session-derived tenant (no client-supplied tenantId/apiKey).
    const created = await storage.createAgent({
      name: "audit-b48-endpoint-agent",
      type: "endpoint",
      description: "Audit-only endpoint enrollment validation fixture.",
      hostname: "audit-b48-host.local",
      operatingSystem: "Ubuntu 24.04",
      tenantId: tenantB,
      apiKey: "pending",
    } as any);

    ok(!!created?.id, "createAgent returns the persisted agent");
    ok(created.tenantId === tenantB, "the agent is scoped to the selected tenant (B)");
    ok(typeof (created as any).apiKey === "string" && (created as any).apiKey.startsWith("exs_"),
      "the plaintext credential is surfaced to the caller exactly once");

    const rows = await db.select().from(agents)
      .where(and(eq(agents.tenantId, tenantB), eq(agents.name, "audit-b48-endpoint-agent")));
    ok(rows.length === 1, `exactly one Tenant B row persisted (found ${rows.length}) — the Build 48 repro found zero`);
    ok(rows[0]?.apiKey === null, "no plaintext credential is stored at rest (apiKey column is null)");
    ok(typeof rows[0]?.apiKeyHash === "string" && rows[0].apiKeyHash.length === 64,
      "only the SHA-256 hash is persisted");

    // AGENT-UI-04: the agent is not visible under another tenant.
    const cRows = await db.select().from(agents)
      .where(and(eq(agents.tenantId, tenantC), eq(agents.name, "audit-b48-endpoint-agent")));
    ok(cRows.length === 0, "the Tenant B agent is absent under Tenant C");
  } finally {
    await db.delete(agents).where(eq(agents.tenantId, tenantB)).catch(() => {});
    await db.delete(agents).where(eq(agents.tenantId, tenantC)).catch(() => {});
    await db.delete(tenants).where(eq(tenants.id, tenantB)).catch(() => {});
    await db.delete(tenants).where(eq(tenants.id, tenantC)).catch(() => {});
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
  console.log("ALL PASS");
  process.exit(0);
}

main().catch((err) => { console.error(err); process.exit(1); });
