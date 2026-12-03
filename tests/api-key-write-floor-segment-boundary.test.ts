/** ExSIEM — release regression test. */
/**
 * The API-key write floor matches a rule's prefix on a SEGMENT boundary.
 *
 * keyAllowsWriteToPath accepted `p.startsWith(pre)` beside `pre` and
 * `pre + "/"`, so a rule captured every namespace that merely began with the
 * same letters. What that did, per namespace:
 *   - "/api/config" (manage:config) took /api/config-backup/*: a manage:config
 *     key could repoint the configuration backup at its own repository and run
 *     it, while the export:data rule written for that namespace never matched.
 *   - "/api/ai" (use:ai) took /api/ai-agent/*, /api/ais/*, /api/ai-analyst/*,
 *     /api/ai-analyses: an invoke-only use:ai key could rewrite the AI agent's
 *     tool policy or lift a revocation (admin routes), and register or revoke
 *     AI-agent identities. Under EXSIEM_APIKEY_STRICT_WRITE_FLOOR=1 it still
 *     could, because the path counted as mapped.
 *   - "/api/misp" and "/api/dark-web" took /api/misp-configs and
 *     /api/dark-web-mentions — the right scope by accident; mapped by name now.
 *
 * Three halves:
 *   1. Source: every prefix test in apiKeyService.ts goes through pathUnder(),
 *      and no bare `startsWith(pre)` remains.
 *   2. The floor's decision for each re-mapped namespace, with the strict
 *      floor off and on, plus the namespaces whose scope must NOT change.
 *   3. Live: a manage:config key is refused the config-backup settings and a
 *      use:ai key the agent policy and revocations (403 insufficient_scope);
 *      export:data and manage:ai keys pass the floor.
 *
 * RED-PROOF: put `|| p.startsWith(pre)` back in the write-rule match — half 1
 * names it, half 2 fails on config-backup, ai-agent and ais (strict mode
 * included), half 3 sees the manage:config key reach PUT
 * /api/config-backup/git and the use:ai key reach PUT /api/ai-agent/policy.
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { keyAllowsWriteToPath } from "../server/apiKeyService";
import { requireLiveDb } from "./_require-live-db";
import { LiveServer } from "./_live-api-key-server";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n── 1. source: one boundary-aware matcher ──");
const src = readFileSync(join(ROOT, "server/apiKeyService.ts"), "utf8")
  .split("\n").filter((l) => !/^\s*(\/\/|\*)/.test(l)).join("\n");
ok(/function pathUnder\(p: string, pre: string\)/.test(src), "pathUnder() exists");
ok(!/startsWith\(pre\)/.test(src), "no bare startsWith(pre) remains");
ok((src.match(/rule\.prefixes\.some\(\(pre\) => pathUnder\(p, pre\)\)/g) ?? []).length === 3,
  "the write rules, classifyReadPath and the read floor all match through pathUnder");

console.log("\n── 2. the floor, per namespace ──");
const W = (scopes: string[], p: string) => keyAllowsWriteToPath(scopes, p);
function both(label: string, f: () => void) {
  for (const strict of ["", "1"]) {
    process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR = strict;
    console.log(`  [strict floor ${strict ? "on" : "off"}] ${label}`);
    f();
  }
  delete process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR;
}
both("config backup is export:data", () => {
  for (const p of ["/api/config-backup/git", "/api/config-backup/git/run", "/api/config-backup/git/test"]) {
    ok(!W(["manage:config"], p), `manage:config cannot write ${p}`);
    ok(W(["export:data"], p), `export:data can write ${p}`);
  }
  ok(W(["manage:config"], "/api/config") && W(["manage:config"], "/api/config/x"), "…/api/config itself stays manage:config");
});
both("the AI agent's controls are manage:ai", () => {
  for (const p of ["/api/ai-agent/policy", "/api/ai-agent/revocations", "/api/ai-agent/revocations/r1"]) {
    ok(!W(["use:ai"], p), `use:ai cannot write ${p}`);
    ok(W(["manage:ai"], p), `manage:ai can write ${p}`);
    ok(!W(["manage:config"], p) && !W(["write:logs"], p), `…and no unrelated scope can`);
  }
  ok(W(["use:ai"], "/api/ai-agent/runs") && !W(["write:logs"], "/api/ai-agent/runs"), "starting an agent run stays use:ai");
  for (const p of ["/api/ais/register", "/api/ais/revoke", "/api/ais/revoke-type", "/api/ais/override"]) {
    ok(!W(["use:ai"], p) && W(["manage:ai"], p) && W(["manage:config"], p) && !W(["write:logs"], p),
      `${p}: manage:ai or manage:config, not use:ai`);
  }
  for (const p of ["/api/ai-analyst/investigate", "/api/ai-analyses", "/api/ai/chat"]) {
    ok(W(["use:ai"], p) && !W(["write:logs"], p), `${p}: invocation, use:ai`);
  }
});
both("threat-intel siblings keep manage:threat-intel", () => {
  for (const p of ["/api/misp-configs", "/api/misp-configs/m1/sync", "/api/dark-web-mentions", "/api/dark-web-mentions/d1"]) {
    ok(W(["manage:threat-intel"], p) && !W(["write:logs"], p) && !W(["manage:config"], p), `${p}: manage:threat-intel only`);
  }
});
both("prefixes written with a trailing slash still cover their namespace", () => {
  ok(W(["respond:actions"], "/api/response/block-ip") && !W(["write:logs"], "/api/response/block-ip"), "/api/response/block-ip: respond:actions");
  ok(W(["respond:actions"], "/api/v1/response/isolate-host"), "…at the /api/v1 spelling too");
});
ok(W(["write:logs"], "/api/logs/ingest") && W(["write:logs"], "/api/ingest") && W(["write:logs"], "/api/v1/logs"), "ingestion unchanged: write:logs");

if (requireLiveDb("api-key-write-floor-segment-boundary (live half)")) {
  console.log("\n── 3. live ──");
  const srv = new LiveServer();
  try {
    ok(await srv.start(), "server boots");
    const t = await srv.tenant("wb");
    const admin = await srv.user("wb-admin", "admin", t);
    const keys: Record<string, string> = {};
    for (const s of ["manage:config", "export:data", "use:ai", "manage:ai"]) keys[s] = await srv.key(admin.id, t, [s], "admin");
    const scopeDenied = (r: { status: number; json: any }) => r.status === 403 && r.json?.error === "insufficient_scope";
    const gitBody = { remoteUrl: "https://example.invalid/x.git", branch: "main" };

    const a = await srv.request("PUT", "/api/config-backup/git", { key: keys["manage:config"] }, gitBody);
    ok(scopeDenied(a), `manage:config key is refused PUT /api/config-backup/git (got ${a.status} ${a.json?.error ?? ""})`);
    const b = await srv.request("PUT", "/api/config-backup/git", { key: keys["export:data"] }, gitBody);
    ok(!scopeDenied(b), `export:data key passes the floor on PUT /api/config-backup/git (got ${b.status})`);
    const c = await srv.request("PUT", "/api/ai-agent/policy", { key: keys["use:ai"] }, {});
    ok(scopeDenied(c), `use:ai key is refused PUT /api/ai-agent/policy (got ${c.status} ${c.json?.error ?? ""})`);
    const d = await srv.request("POST", "/api/ai-agent/revocations", { key: keys["use:ai"] }, {});
    ok(scopeDenied(d), `use:ai key is refused POST /api/ai-agent/revocations (got ${d.status} ${d.json?.error ?? ""})`);
    const e = await srv.request("PUT", "/api/ai-agent/policy", { key: keys["manage:ai"] }, {});
    ok(!scopeDenied(e), `manage:ai key passes the floor on PUT /api/ai-agent/policy (got ${e.status})`);
  } finally {
    await srv.teardown();
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
