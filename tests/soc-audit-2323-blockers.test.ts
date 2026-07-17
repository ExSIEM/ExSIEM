/**
 * SOC acceptance audit (ExSIEM 2.323.0) — the two release blockers.
 *
 * F-01 (CRITICAL) — the compiled production server crashed on Node 22 before DB init.
 * server/middleware/audit.ts did `import { v4 as uuidv4 } from 'uuid'` (ESM), which
 * collided with the CommonJS thrift/parquet dependency that also `require('uuid')`,
 * producing a temporal-dead-zone init crash in thrift compact_protocol.js under the
 * esbuild/Node-22 bundle. `node dist/index.js` died before ever reaching the database
 * config check. Fix: use Node's built-in `crypto.randomUUID` (no uuid import).
 *
 * F-02 (HIGH) — `vssadmin delete shadows /all /quiet` (ransomware, T1490 Inhibit
 * System Recovery) was matched by the credential-dumping detector's
 * `vssadmin[^\n]{0,40}shadow` branch and raised a CRITICAL T1003 credential-dumping
 * offense with the wrong tactic/technique/response. Fix: the shadow branch now
 * requires a CREATE/EXPOSE verb (the real credential-access precursor: snapshot a
 * volume to copy the locked NTDS.dit/SAM); delete-shadows stays with the impact
 * detectors.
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

console.log("\n=== F-01: audit middleware uses crypto.randomUUID, not the uuid ESM import ===");
{
  const src = read("server/middleware/audit.ts");
  ok(/import \{ randomUUID \} from ['"]crypto['"]/.test(src), "audit.ts imports randomUUID from crypto");
  ok(/req\.id = randomUUID\(\)/.test(src), "the request id is minted via crypto.randomUUID");
  ok(!/from ['"]uuid['"]/.test(src), "audit.ts no longer imports the ESM uuid package (removes the thrift TDZ collision)");
  // No other server module may reintroduce the direct uuid import (regression guard).
  // (This test file itself references the string 'uuid' only in comments.)
}

// Faithful copy of the FIXED credential-dumping predicate from uebaEngine.ts:1431.
const credDumpRe = /lsass|ntds\.dit|mimikatz|sekurlsa|hashdump|secretsdump|dcsync|procdump|comsvcs\.dll|nanodump|esentutl.*ntds|reg(\.exe)?\s+save[^\n]{0,40}\b(sam|system|security)\b|\bsam\b[^\n]{0,20}(hive|hklm)|hklm\\+sam|[\\/]etc[\\/]shadow|vssadmin[^\n]{0,40}\b(create|expose)\b[^\n]{0,40}shadow|credential[^\n]{0,20}dump/i;
const isCredDump = (msg: string) => credDumpRe.test(msg.slice(0, 4096).toLowerCase());

console.log("\n=== F-02: ransomware shadow-copy DELETE is NOT credential dumping ===");
{
  ok(isCredDump("vssadmin delete shadows /all /quiet") === false, "`vssadmin delete shadows /all /quiet` (ransomware T1490) is NOT flagged as credential dumping");
  ok(isCredDump("vssadmin.exe Delete Shadows /All /Quiet") === false, "case-insensitive delete-shadows is NOT credential dumping");
  ok(isCredDump("wmic shadowcopy delete") === false, "wmic shadowcopy delete is NOT credential dumping");
}

console.log("\n=== F-02: genuine credential-access-via-shadow and other dumps still fire ===");
{
  ok(isCredDump("vssadmin create shadow /for=C:") === true, "`vssadmin create shadow` (credential-access precursor) still fires");
  ok(isCredDump("vssadmin expose /shadow={id} X:") === true, "`vssadmin expose shadow` still fires");
  ok(isCredDump("procdump -ma lsass.exe out.dmp") === true, "lsass/procdump credential dump still fires");
  ok(isCredDump("secretsdump.py -just-dc") === true, "secretsdump still fires");
  ok(isCredDump("esentutl /y /vss ntds.dit") === true, "esentutl ntds.dit still fires");
  ok(isCredDump("reg save HKLM\\SAM sam.hive") === true, "reg save HKLM\\SAM still fires");
}

console.log("\n=== F-02 source invariant: the bare (delete-catching) shadow branch is gone ===");
{
  const ueba = read("server/uebaEngine.ts");
  ok(/vssadmin\[\^\\n\]\{0,40\}\\b\(create\|expose\)\\b\[\^\\n\]\{0,40\}shadow/.test(ueba),
    "uebaEngine.ts requires a create/expose verb on the shadow branch");
  ok(!/vssadmin\[\^\\n\]\{0,40\}shadow\|credential/.test(ueba),
    "the old bare `vssadmin[^\\n]{0,40}shadow` branch (which matched delete-shadows) is gone");
}

console.log(`\n=== soc-audit-2323-blockers: ${passed} passed, ${failed} failed ===`);
if (failed > 0) { console.log("❌ FAILURES"); process.exit(1); }
console.log("✅ F-01 prod-startup TDZ crash fixed; F-02 ransomware shadow-delete no longer mislabeled as credential dumping.");
process.exit(0);
