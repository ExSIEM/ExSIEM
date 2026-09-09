/**
 * Agent groups + version-manifest server-side tests
 *
 * Covers the server half of Fleet Ergonomics without a live DB or full Express
 * app:
 *  - agent-group CRUD + tenant isolation against MemStorage
 *  - assign / unassign an agent to a group (member counts, unassign-on-delete)
 *  - the effective config resolution the machine config-pull returns
 *    (group template deep-merged with agent overrides) + max configUpdatedAt
 *  - a group config bump propagating to members (re-pull trigger)
 *  - RBAC gate (requireContentDev) on the management routes
 *  - the signed version manifest: shape + HMAC signature roundtrip (server-side
 *    verify with the same secret), incl. that exsiem-selfupdate.js is shipped
 *
 * Same standalone style as tests/threat-rules-api.test.ts.
 */

process.env.SESSION_SECRET = process.env.SESSION_SECRET || "test-session-secret-at-least-16-chars-long";
process.env.DATABASE_URL = process.env.DATABASE_URL || "postgresql://t:t@localhost:5432/t";

import { createHash } from "crypto";
import { existsSync, readFileSync } from "fs";
import { resolve as pathResolve } from "path";

let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }

async function main() {
  const { MemStorage } = await import("../server/storage");
  const { requireContentDev } = await import("../server/rbac");
  const { resolveAgentConfig, effectiveConfigUpdatedAt } = await import("../server/agentConfig");
  const { buildAgentVersionManifest, canonicalManifest } = await import("../server/agentVersion");
  const { agentManifestHmac: agentSecretHmac } = await import("../server/activeResponse");
  const { AGENT_VERSION, RUNTIME_JS } = await import("../server/agentInstaller");

  // ── Group CRUD + tenant isolation ─────────────────────────────────────────
  section("agent-group lifecycle (storage)");
  const storage = new MemStorage();
  const g1 = await storage.createAgentGroup({ tenantId: "t1", name: "linux-servers", description: "prod linux", config: { enableFim: true, fimIntervalSecs: 600 } } as any);
  const g2 = await storage.createAgentGroup({ tenantId: "t1", name: "workstations", config: { enableAutoUpgrade: true } } as any);
  await storage.createAgentGroup({ tenantId: "t2", name: "other-tenant", config: {} } as any);
  assert(!!g1.id && !!g1.configUpdatedAt, "createAgentGroup returns a persisted row with configUpdatedAt");

  const t1Groups = await storage.getAgentGroups("t1");
  assert(t1Groups.length === 2, "getAgentGroups is tenant-scoped (2 for t1)");
  assert((await storage.getAgentGroups("t2")).length === 1, "t2 sees only its own group");

  // ── Assign / unassign + member counts ─────────────────────────────────────
  section("assign / unassign + member counts");
  const a1 = await storage.createAgent({ tenantId: "t1", name: "web-01", type: "custom", config: { intervalSecs: 15 } } as any);
  const a2 = await storage.createAgent({ tenantId: "t1", name: "web-02", type: "custom", config: {} } as any);
  await storage.assignAgentToGroup(a1.id, g1.id);
  await storage.assignAgentToGroup(a2.id, g1.id);
  let counts = await storage.getAgentGroupMemberCounts("t1");
  assert(counts[g1.id] === 2, "member count reflects two assigned agents");
  assert((counts[g2.id] ?? 0) === 0, "empty group has no members");

  await storage.assignAgentToGroup(a2.id, null);
  counts = await storage.getAgentGroupMemberCounts("t1");
  assert(counts[g1.id] === 1, "unassign (null) drops the member count");

  // Deleting a group unassigns members, never deletes agents.
  await storage.assignAgentToGroup(a2.id, g1.id);
  await storage.deleteAgentGroup(g1.id, "t1");
  assert((await storage.getAgentGroupById(g1.id)) === undefined, "group deleted");
  const stillA1 = await storage.getAgentById(a1.id);
  const stillA2 = await storage.getAgentById(a2.id);
  assert(!!stillA1 && !!stillA2, "member agents still exist after group delete");
  assert((stillA1 as any).groupId === null && (stillA2 as any).groupId === null, "members unassigned (groupId null) after group delete");

  // Cross-tenant delete guard
  await storage.deleteAgentGroup(g2.id, "t2");
  assert(!!(await storage.getAgentGroupById(g2.id)), "delete refuses cross-tenant id/tenant mismatch");

  // ── Effective config resolution (what config-pull returns) ────────────────
  section("effective config = group template ⊕ agent overrides");
  const grp = await storage.createAgentGroup({ tenantId: "t1", name: "fleet", config: { enableFim: true, fimIntervalSecs: 600, enableAutoUpgrade: true } } as any);
  const agt = await storage.createAgent({ tenantId: "t1", name: "srv-a", type: "custom", config: { fimIntervalSecs: 120, intervalSecs: 20 } } as any);
  await storage.assignAgentToGroup(agt.id, grp.id);
  const agtRow = await storage.getAgentById(agt.id);
  const groupRow = await storage.getAgentGroupById(grp.id);
  const resolved = resolveAgentConfig(groupRow!.config as any, agtRow!.config as any);
  assert(resolved.enableFim === true, "group-only key (enableFim) inherited");
  assert(resolved.enableAutoUpgrade === true, "group-only key (enableAutoUpgrade) inherited — fleet-wide flip works");
  assert(resolved.fimIntervalSecs === 120, "agent override wins on a conflicting key");
  assert(resolved.intervalSecs === 20, "agent-only key preserved");

  // ── max configUpdatedAt = re-pull trigger ─────────────────────────────────
  section("effective configUpdatedAt = max(agent, group) — the re-pull trigger");
  const agentTs = new Date("2026-03-01T00:00:00.000Z");
  await storage.updateAgent(agt.id, { configUpdatedAt: agentTs } as any);
  const before = await storage.getAgentById(agt.id);
  const grpBefore = await storage.getAgentGroupById(grp.id);
  const eff1 = effectiveConfigUpdatedAt((before as any).configUpdatedAt, grpBefore!.configUpdatedAt);
  // Bump the GROUP config → its configUpdatedAt advances → effective ts advances
  await new Promise((r) => setTimeout(r, 5));
  await storage.updateAgentGroup(grp.id, { config: { enableFim: true, fimIntervalSecs: 900 }, configUpdatedAt: new Date() } as any);
  const grpAfter = await storage.getAgentGroupById(grp.id);
  const eff2 = effectiveConfigUpdatedAt((before as any).configUpdatedAt, grpAfter!.configUpdatedAt);
  assert(eff2 !== eff1 && new Date(eff2!).getTime() > new Date(eff1!).getTime(),
    "bumping the group config advances the effective configUpdatedAt (members re-pull)");
  // Resolve again → the new group value flows through (agent didn't override it now)
  const agtAfter = await storage.getAgentById(agt.id);
  const resolved2 = resolveAgentConfig(grpAfter!.config as any, (agtAfter as any).config);
  assert(resolved2.fimIntervalSecs === 120, "agent still overrides fimIntervalSecs after group bump");

  // ── RBAC gate on management routes ────────────────────────────────────────
  section("RBAC gate (requireContentDev)");
  function runGate(role: string | undefined): number {
    let statusCode = 200;
    let nexted = false;
    const req: any = { user: role ? { role } : undefined };
    const res: any = { status: (c: number) => { statusCode = c; return { json: () => {} }; } };
    requireContentDev(req, res, () => { nexted = true; });
    return nexted ? 200 : statusCode;
  }
  assert(runGate("viewer") === 403, "viewer denied (403)");
  assert(runGate("analyst") === 403, "analyst denied (403)");
  assert(runGate("content_developer") === 200, "content_developer allowed");
  assert(runGate("admin") === 200, "admin allowed");
  assert(runGate(undefined) === 403, "unauthenticated denied");

  // ── Signed version manifest: shape + signature roundtrip ──────────────────
  section("signed agent version manifest");
  const agentDir = [
    pathResolve(process.cwd(), "agent"),
    pathResolve(process.cwd(), "..", "agent"),
  ].find((p) => existsSync(p))!;
  const manifest = buildAgentVersionManifest(agentDir);
  assert(manifest.version === AGENT_VERSION, "manifest version matches AGENT_VERSION");
  assert(Array.isArray(manifest.files) && manifest.files.length > 0, "manifest lists files");
  assert(manifest.files.every((f) => typeof f.name === "string" && /^[0-9a-f]{64}$/.test(f.sha256) && f.size >= 0),
    "each file has {name, sha256(hex64), size}");
  assert(manifest.files.some((f) => f.name === "exsiem-selfupdate.js"), "self-upgrade module is shipped in the manifest");
  assert(manifest.files.some((f) => f.name === "exsiem-agent.js"), "main agent is in the manifest");
  // The manifest only lists files that exist on disk (subset of RUNTIME_JS).
  assert(manifest.files.every((f) => RUNTIME_JS.includes(f.name)), "manifest files are all in RUNTIME_JS");

  // sha256 of a listed file matches the real file on disk.
  {
    const f = manifest.files.find((x) => x.name === "exsiem-selfupdate.js")!;
    const real = createHash("sha256").update(readFileSync(pathResolve(agentDir, f.name))).digest("hex");
    assert(real === f.sha256, "manifest sha256 matches the actual file bytes");
  }

  // Signature roundtrip: recompute with the same server secret + canonical form.
  const expectedSig = agentSecretHmac(canonicalManifest(manifest.version, manifest.files));
  assert(expectedSig === manifest.signature, "manifest HMAC signature verifies server-side (roundtrip)");
  // A tampered file hash breaks the signature.
  const tampered = { ...manifest, files: manifest.files.map((f, i) => i === 0 ? { ...f, sha256: "0".repeat(64) } : f) };
  const tamperedSig = agentSecretHmac(canonicalManifest(tampered.version, tampered.files));
  assert(tamperedSig !== manifest.signature, "tampering a file hash changes the signature");

  console.log("\n═══════════════════════════════════════════════════");
  console.log(`  Agent groups + version-manifest tests: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════\n");
  if (failed > 0) {
    console.log("Failures:\n" + failures.map((f) => `  - ${f}`).join("\n"));
    process.exit(1);
  }
  console.log("✅ All agent groups + version-manifest tests passed!");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(2); });
