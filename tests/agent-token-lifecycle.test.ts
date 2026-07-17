/**
 * Agent enrollment / ingest-auth audit — FIND-1 (MEDIUM).
 *
 * The Bearer machine-ingest path (`POST /v1/logs`, `/api/otlp/v1/logs`,
 * `/api/logs/ingest`) resolves its tenant via `storage.getAgentByTokenHash(hash)`,
 * which used to select the `log_agent_configs` row by `authTokenHash` equality ALONE.
 * The table carries token-lifecycle columns — `isEnabled`, `isActive`,
 * `tokenRevokedAt`, `tokenExpiresAt` — but none were checked, so revoke / disable /
 * expire were PHANTOM controls: a leaked-then-"revoked" agent token kept ingesting,
 * and a hard DELETE was the only real kill switch. (Confined to the token's own
 * tenant — no cross-tenant break — hence MEDIUM.) This is the exact enforcement the
 * sibling X-API-Key path already did in `authorizeIngestApiKey`.
 *
 * Fix: `getAgentByTokenHash` now selects only a LIVE row — enabled, active, not
 * revoked, not expired — so both Bearer call sites (which use the resolved
 * `.tenantId`) fail closed on a dead token.
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgres://ci:ci@127.0.0.1:5432/ci_novalue";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "test-secret-novalue";

import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import { dirname, join } from "path";

const __dirname = dirname(fileURLToPath(import.meta.url));
const read = (rel: string) => readFileSync(join(__dirname, "..", rel), "utf8");

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Faithful model of the FIXED SQL predicate: a token resolves ONLY when live.
// Mirrors: authTokenHash = h AND isEnabled != false AND isActive != false
//          AND tokenRevokedAt IS NULL AND (tokenExpiresAt IS NULL OR tokenExpiresAt > now)
function isLive(row: any, now: Date): boolean {
  if (row.isEnabled === false) return false;
  if (row.isActive === false) return false;
  if (row.tokenRevokedAt != null) return false;
  if (row.tokenExpiresAt != null && !(new Date(row.tokenExpiresAt) > now)) return false;
  return true;
}

const NOW = new Date("2026-07-17T00:00:00Z");
const base = { authTokenHash: "h", isEnabled: true, isActive: true, tokenRevokedAt: null, tokenExpiresAt: null };

console.log("\n=== a live agent token resolves (steady state unchanged) ===");
{
  ok(isLive({ ...base }, NOW) === true, "enabled + active + not-revoked + no-expiry → resolves");
  ok(isLive({ ...base, tokenExpiresAt: "2026-08-01T00:00:00Z" }, NOW) === true, "future expiry → still resolves");
  // Drizzle defaults are `true`; a row with these columns NULL/undefined (legacy seed) still resolves.
  ok(isLive({ authTokenHash: "h" }, NOW) === true, "legacy row with unset lifecycle columns still resolves (no regression)");
}

console.log("\n=== a dead agent token does NOT resolve (revocation is now real) ===");
{
  ok(isLive({ ...base, tokenRevokedAt: "2026-07-16T00:00:00Z" }, NOW) === false, "revoked token → does NOT resolve");
  ok(isLive({ ...base, isEnabled: false }, NOW) === false, "disabled (isEnabled=false) → does NOT resolve");
  ok(isLive({ ...base, isActive: false }, NOW) === false, "deactivated (isActive=false) → does NOT resolve");
  ok(isLive({ ...base, tokenExpiresAt: "2026-07-16T23:59:59Z" }, NOW) === false, "expired token → does NOT resolve");
  ok(isLive({ ...base, tokenExpiresAt: "2026-07-17T00:00:00Z" }, NOW) === false, "expired exactly at `now` → does NOT resolve (strict >)");
}

console.log("\n=== source invariant: BOTH getAgentByTokenHash impls enforce lifecycle ===");
{
  const src = read("server/storage.ts");
  const impls = src.split("async getAgentByTokenHash(").slice(1);
  ok(impls.length >= 2, `found ${impls.length} getAgentByTokenHash implementations (expected ≥2)`);
  for (let i = 0; i < impls.length; i++) {
    const body = impls[i].slice(0, 1400);
    const enforcesEnabled = /ne\(logAgentConfigs\.isEnabled, false\)/.test(body);
    const enforcesActive = /ne\(logAgentConfigs\.isActive, false\)/.test(body);
    const enforcesRevoked = /isNull\(logAgentConfigs\.tokenRevokedAt\)/.test(body);
    const enforcesExpiry = /or\(isNull\(logAgentConfigs\.tokenExpiresAt\), gt\(logAgentConfigs\.tokenExpiresAt, new Date\(\)\)\)/.test(body);
    ok(enforcesEnabled && enforcesActive && enforcesRevoked && enforcesExpiry,
      `impl #${i + 1} enforces isEnabled + isActive + tokenRevokedAt + tokenExpiresAt`);
    ok(/eq\(logAgentConfigs\.authTokenHash, tokenHash\)/.test(body), `impl #${i + 1} still keys on the token hash`);
  }
  // gt operator must be imported for the expiry predicate to compile.
  ok(/import \{[^}]*\bgt\b[^}]*\} from "drizzle-orm";/.test(src), "gt is imported from drizzle-orm");
}

console.log(`\n=== agent-token-lifecycle: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ Bearer machine-ingest resolves only LIVE agent tokens — revoke/disable/expire are real kill switches.");
process.exit(0);
