/**
 * A secure backup is confidential as a WHOLE, not just in its credential
 * columns (EX-SEC-001, High).
 *
 * Formats 2.x/3.0 field-encrypted six credential columns and wrote everything
 * else — offenses, alerts, IOCs, rules, login and audit events, user emails —
 * as formatted JSON. The file's own header said so, and the operator was told
 * to protect the file at rest; mode 0600 did that on the original host and
 * nowhere else. For a SIEM that telemetry is the sensitive part. Format 4.0
 * seals the entire serialized body with AES-256-GCM (16-byte tag, AAD binding
 * the format, version and backup id) under a key HKDF-derived from the same
 * passphrase master; only a small envelope header is cleartext.
 *
 * Part 1 needs no database: it drives the exported seal/open helpers with a
 * body full of marker strings and proves none of them reach the file, that a
 * single flipped byte anywhere fails closed with no output, that a wrong
 * passphrase fails before decryption, and that a truncated tag or a re-labelled
 * envelope is refused.
 *
 * Part 2 runs when DATABASE_URL is reachable: a real createSecureBackup of a
 * tenant seeded with marker rows, the file is scanned for every marker, and
 * verify/decrypt/restore round-trip through the sealed format. Skips otherwise.
 *
 * Run: [DATABASE_URL=…] npx tsx tests/secure-backup-whole-file.test.ts
 */
import { randomBytes, randomUUID } from "node:crypto";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const __dirname = dirname(fileURLToPath(import.meta.url));

process.env.NODE_ENV ??= "test";
process.env.SESSION_SECRET ??= "backup-gate-secret-0123456789abcdef0123456789abcdef";
process.env.FIELD_ENCRYPTION_KEY ??= randomBytes(32).toString("hex");
const DB_GIVEN = !!process.env.DATABASE_URL;
process.env.DATABASE_URL ??= "postgresql://gate:gate@127.0.0.1:1/gate_import_only";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const MARKERS = [
  "offense-title-MARKER-7f3a", "alert-msg-MARKER-1c9e", "analyst.marker@example.test", "203.0.113.77",
  "ioc-MARKER-9b2d.example", "rule-name-MARKER-4e8f", "hostname-MARKER-dc01", "audit-event-MARKER-6a1b",
];
const PASS = "Correct-Horse-Battery-Staple-42";

async function part1() {
  const sb = await import("../server/secureBackupService");
  console.log("\n=== Part 1 — the envelope itself (no database) ===");
  const salt = randomBytes(32);
  const master = await sb.deriveKey(PASS, salt);
  const keys = sb.deriveBackupKeys(master);
  const inner = {
    metadata: { backupId: "secure-test-1", encryption: { salt: salt.toString("hex"), version: 3, verificationHash: keys.verifier } },
    data: { offenses: [{ title: MARKERS[0], srcIp: MARKERS[3] }], alerts: [{ message: MARKERS[1], host: MARKERS[6] }],
            users: [{ email: MARKERS[2] }], iocEntries: [{ value: MARKERS[4] }], correlationRules: [{ name: MARKERS[5] }],
            securityAuditEvents: [{ detail: MARKERS[7] }] },
    mac: "not-checked-here",
  };
  const innerJson = JSON.stringify(inner);
  const file = sb.sealBackupEnvelope(innerJson, keys, salt, "secure-test-1");

  const leaked = MARKERS.filter(m => file.includes(m));
  ok(leaked.length === 0, `none of ${MARKERS.length} seeded operational strings appears in the sealed file${leaked.length ? " — leaked: " + leaked.join(", ") : ""}`);
  ok(!/"offenses"|"alerts"|"loginEvents"|"data"\s*:/.test(file), "not even the table names or the data key are visible");
  const env = JSON.parse(file);
  ok(sb.isSealedBackupEnvelope(env), "the file is a recognised format-4 envelope");
  const topKeys = Object.keys(env).sort().join(",");
  ok(topKeys === "backupId,ciphertext,ciphertextLength,encryption,format,formatVersion", `the cleartext header carries only format/version/id/KDF/iv/length + ciphertext [${topKeys}]`);
  ok(env.encryption.tagLength === 16 && env.encryption.iterations === 600000 && /^[0-9a-f]{64}$/.test(env.encryption.salt) && /^[0-9a-f]{24}$/.test(env.encryption.iv), "16-byte tag, 600k PBKDF2 iterations, 32-byte salt, 12-byte IV are declared in the header");
  ok(env.encryption.aad === "exsiem-secure-backup:4.0:secure-test-1", "AAD binds format, version and backup id");
  ok(!file.includes(keys.enc.toString("hex")) && !file.includes(keys.file.toString("hex")), "no key material is in the file");

  const open = async (e: any, pw = PASS) => sb.openBackupEnvelope(e, pw);
  let r = await open(env);
  ok(r.ok && JSON.stringify(r.inner) === innerJson, "the correct passphrase opens it to exactly the sealed body");

  r = await open(env, "Wrong-Passphrase-Entirely-99");
  ok(!r.ok && /Incorrect passphrase/.test(r.ok ? "" : r.error), "a wrong passphrase is refused at the verifier — no partial output");

  // Flip one byte in the ciphertext body, then in the tag region.
  const blob = Buffer.from(env.ciphertext, "base64");
  for (const [where, idx] of [["ciphertext", 10], ["auth tag", blob.length - 3]] as const) {
    const t = Buffer.from(blob); t[idx] ^= 0x01;
    r = await open({ ...env, ciphertext: t.toString("base64") });
    ok(!r.ok && /authentication failed|modified/.test(r.ok ? "" : r.error), `one flipped byte in the ${where} fails closed`);
  }
  {
    const t = blob.subarray(0, blob.length - 12);   // tag cut to 4 bytes
    r = await open({ ...env, ciphertext: t.toString("base64"), ciphertextLength: env.ciphertextLength - 12 });
    ok(!r.ok, "a tag truncated to 4 bytes is refused (16 bytes are required, not whatever Node would accept)");
  }
  r = await open({ ...env, backupId: "secure-test-OTHER" });
  ok(!r.ok && /format, version or backup id/.test(r.ok ? "" : r.error), "re-labelling the envelope with another backup id is refused (AAD)");
  r = await open({ ...env, encryption: { ...env.encryption, iv: randomBytes(12).toString("hex") } });
  ok(!r.ok, "swapping the IV is refused");
  r = await open({ ...env, ciphertextLength: env.ciphertextLength + 1 });
  ok(!r.ok && /malformed|truncated/.test(r.ok ? "" : r.error), "a length that disagrees with the ciphertext is refused as malformed");
  {
    // An inner body sealed under a DIFFERENT master (salt mismatch) is refused
    // even when the envelope itself authenticates — one master per file.
    const other = { ...inner, metadata: { ...inner.metadata, encryption: { ...inner.metadata.encryption, salt: randomBytes(32).toString("hex") } } };
    const f2 = JSON.parse(sb.sealBackupEnvelope(JSON.stringify(other), keys, salt, "secure-test-1"));
    r = await open(f2);
    ok(!r.ok && /does not belong/.test(r.ok ? "" : r.error), "an inner body from another master is refused even under a valid envelope");
  }
  // Legacy files are still recognised as NOT envelopes (the read path keeps them).
  ok(!sb.isSealedBackupEnvelope({ metadata: { encryption: { salt: "aa" } }, data: {} }), "a legacy (format 2/3) document is not mistaken for an envelope");
  const src = readFileSync(join(__dirname, "..", "server", "secureBackupService.ts"), "utf8");
  ok(/LEGACY_PLAINTEXT_WARNING/.test(src) && /legacy plaintext-bearing backup format/.test(src), "verify/restore of a legacy file warns that it is plaintext-bearing");
  ok(!/only credential fields are encrypted; offenses\/alerts\/logs\/audit\/user records are PLAINTEXT\. Store this file/.test(src), "the old 'this file is PLAINTEXT' write-time warning is gone because it is no longer true");
}

async function part2() {
  console.log("\n=== Part 2 — a real backup of a seeded tenant (needs DATABASE_URL) ===");
  if (!DB_GIVEN) { console.log("  ⏭  DATABASE_URL not set — skipped (CI's database lanes run this part)"); return; }
  const pg = (await import("pg")).default;
  const probe = new pg.Client({ connectionString: process.env.DATABASE_URL });
  try { await probe.connect(); await probe.query("select 1"); await probe.end(); }
  catch (e: any) { console.log(`  ⏭  no reachable Postgres (${e?.message ?? e}) — skipped`); return; }

  const dir = mkdtempSync(join(tmpdir(), "exsiem-sb-"));
  process.env.BACKUP_DIR = dir;
  try {
    const sb = await import("../server/secureBackupService");
    const { db } = await import("../server/db");
    const { correlationRules, offenses } = await import("../shared/schema");
    const { eq, sql } = await import("drizzle-orm");
    const TENANT = "default";

    // Seed the tenant ROW, not just its id. Everything below is tenant-scoped
    // and correlation_rules.tenant_id carries an FK to tenants(id), so without
    // this the very first insert dies with
    //   23503 … Key (tenant_id)=(default) is not present in table "tenants"
    // and Part 2 never runs. "default" exists on a real install because the
    // application creates it at boot; the db-simulation job applies the schema
    // and never boots the app, so nothing had ever created it there — this
    // step has failed on main for weeks for exactly that reason, and being the
    // job's 8th step it took every DB-backed gate after it down with it.
    // Idempotent, and the same shape every other DB-backed test here uses.
    await db.execute(sql`
      INSERT INTO tenants (id, name, contact_email)
      VALUES (${TENANT}, 'default', 'default@local') ON CONFLICT (id) DO NOTHING`);

    const ruleId = randomUUID(), offId = randomUUID();
    await db.insert(correlationRules).values({ id: ruleId, tenantId: TENANT, name: MARKERS[5], description: MARKERS[7],
      ruleType: "threshold", conditions: { field: "message", op: "contains", value: MARKERS[6] }, severity: "medium", enabled: true } as any).onConflictDoNothing();
    let offSeeded = true;
    try {
      await db.insert(offenses).values({ id: offId, tenantId: TENANT, title: MARKERS[0], description: `${MARKERS[1]} from ${MARKERS[3]}`,
        severity: "high", status: "open", category: "test", source: MARKERS[4], riskScore: 10 } as any).onConflictDoNothing();
    } catch { offSeeded = false; }
    const meta = await sb.createSecureBackup(PASS, "whole-file-gate", TENANT);
    ok(meta.status === "completed" && !!meta.storagePath, `createSecureBackup completed (${meta.totalRecords} records, format ${meta.formatVersion})`);
    ok(meta.formatVersion === "4.0", "the recorded format version is 4.0");
    const file = readFileSync(meta.storagePath!, "utf8");
    const present = [MARKERS[5], MARKERS[7], MARKERS[6], ...(offSeeded ? [MARKERS[0], MARKERS[1], MARKERS[3], MARKERS[4]] : [])];
    const leaked = present.filter(m => file.includes(m));
    ok(leaked.length === 0, `none of the ${present.length} seeded marker strings appears in the backup file on disk${leaked.length ? " — leaked: " + leaked.join(", ") : ""}`);
    ok(!/"passwordHash"|"email"|"offenses"/.test(file), "no column or table names are visible either");
    const v = await sb.verifyBackupPassphrase(meta.storagePath!, PASS);
    ok(v.valid === true && !v.warning, `verify: correct passphrase is valid with no legacy warning${v.warning ? " — got: " + v.warning : ""}`);
    const vw = await sb.verifyBackupPassphrase(meta.storagePath!, "Wrong-Passphrase-Entirely-99");
    ok(vw.valid === false && /Incorrect passphrase/.test(vw.error ?? ""), "verify: wrong passphrase → Incorrect passphrase");
    const dec = await sb.decryptBackup(meta.storagePath!, PASS);
    ok(!!dec && (dec.tables.correlationRules ?? []).some((r: any) => r.id === ruleId && r.name === MARKERS[5]), "decrypt: the seeded rule comes back with its marker intact");
    // Tamper one byte of the stored file and prove both verify and decrypt refuse.
    const env = JSON.parse(file); const blob = Buffer.from(env.ciphertext, "base64"); blob[Math.floor(blob.length / 2)] ^= 0x01;
    const tampered = join(dir, "tampered.json"); writeFileSync(tampered, JSON.stringify({ ...env, ciphertext: blob.toString("base64") }));
    const vt = await sb.verifyBackupPassphrase(tampered, PASS);
    ok(vt.valid === false && /modified|authentication failed/.test(vt.error ?? ""), "verify: a one-byte modification is reported as tampering");
    ok((await sb.decryptBackup(tampered, PASS)) === null, "decrypt: the tampered file yields nothing");
    // Restore round-trip through the sealed format: delete the rule, restore, it is back.
    await db.delete(correlationRules).where(eq(correlationRules.id, ruleId));
    const res = await sb.restoreSecureBackup(meta.storagePath!, PASS, TENANT, { mode: "merge" });
    const back = await db.select().from(correlationRules).where(eq(correlationRules.id, ruleId));
    ok(res.ok && back.length === 1 && back[0].name === MARKERS[5], `restore through the sealed format recovers the deleted row (restored ${res.totalRestored})`);
    await db.delete(correlationRules).where(eq(correlationRules.id, ruleId));
    if (offSeeded) await db.delete(offenses).where(eq(offenses.id, offId));
    await sb.deleteSecureBackup(meta.id, TENANT);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function main() {
  await part1();
  await part2();
  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) process.exit(1);
  console.log("✅ a secure backup is confidential as a whole; any modification fails closed.");
  process.exit(0);
}
main().catch((e) => { console.error(e); process.exit(1); });
