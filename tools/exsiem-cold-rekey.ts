/**
 * Re-wrap the per-object data keys of envelope-encrypted cold objects to the
 * CURRENT primary cold-tier key (server/storageTieringEngine.ts rewrapColdTierKeys).
 * Only the small wrapped-key metadata in log_object_references changes; no
 * archived file is read or rewritten.
 *
 * The last step of a cold-tier key rotation (docs/CONFIGURATION.md, "Cold-tier
 * key rotation"): with the NEW key as EXSIEM_COLD_MASTER_KEY and the OLD key still
 * in EXSIEM_COLD_MASTER_KEY_RING, run
 *
 *   sudo -u exsiem env $(cat /etc/exsiem/exsiem.env | xargs) \
 *     npx tsx tools/exsiem-cold-rekey.ts [--tenant <id>]
 *
 * and only when it reports 0 failed, remove the old key from the ring.
 *
 * Exit codes: 0 every object is on the primary key · 2 some objects could not be
 * re-wrapped (listed in the log; keep the old key in the ring) · 1 nothing done
 * (no key configured, or no database).
 */
process.env.EXSIEM_OFFLINE ||= "true";

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : undefined;
}

async function main(): Promise<number> {
  if (process.argv.includes("--help") || process.argv.includes("-h")) {
    console.log("usage: exsiem-cold-rekey [--tenant <id>]");
    return 0;
  }
  const { coldPrimaryKeyId } = await import("../server/coldTierEncryption");
  const primary = coldPrimaryKeyId();
  if (!primary) { console.error("no cold-tier master key is configured (EXSIEM_COLD_MASTER_KEY / _FILE) — nothing to re-wrap to"); return 1; }
  const { rewrapColdTierKeys } = await import("../server/storageTieringEngine");
  const r = await rewrapColdTierKeys({ tenantId: arg("tenant") });
  console.log(`re-wrapped ${r.rewrapped} of ${r.scanned} envelope-encrypted object key(s) not yet on primary key '${primary}'; ${r.failed} failed`);
  if (r.failed > 0) {
    console.error("Some objects could not be re-wrapped: keep every old key in EXSIEM_COLD_MASTER_KEY_RING until this reports 0 failed.");
    return 2;
  }
  console.log("Every envelope-encrypted cold object's key is now wrapped by the primary key.");
  return 0;
}

main().then((code) => process.exit(code), (e) => { console.error(e?.stack ?? e); process.exit(1); });
