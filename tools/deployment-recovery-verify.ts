/**
 * Whole-deployment recovery verifier (OPS-20) — run by `exsiem-recovery`, as the
 * service account, never by hand against a live install you do not mean to read.
 *
 * Reads the deployment's settings as KEY=VALUE lines on STDIN (the restored
 * .env, plus the overrides exsiem-recovery adds: the staging DATABASE_URL, the
 * staged COLD_STORAGE_PATH, an inline EXSIEM_COLD_MASTER_KEY read from the
 * restored key file). Stdin and not argv or `env A=B`, because argv is readable
 * by every account on the host through ps.
 *
 *   --audit   re-derive EVERY audit checkpoint (verifyAuditLog, unbounded) with
 *             the restored signing key. A deployment that holds checkpoints but
 *             no key to verify them is a failure: the history cannot be proved.
 *   --cold    read every LOCAL cold object a log_object_references row points
 *             at: present, the recorded size, and — when encrypted — decrypted
 *             (AES-GCM authenticated) under the restored keyring, exactly the
 *             path the cold-tier reader takes. Remote-bucket objects are counted
 *             and not fetched (the data never left that store).
 *
 * EXSIEM_RECOVERY_COLD_ORIGIN: the cold directory the archive was captured
 * from. A local bucket whose base_path lay under it is read from the same
 * relative place under the staged COLD_STORAGE_PATH; one outside it was not in
 * the archive and is reported as `not-captured`, which fails the check.
 *
 * Output: one `audit …` / `cold …` summary line each, and one `FAIL …` line per
 * problem. Exit 0 when every requested check passed, 1 when one failed, 2 when
 * the verifier itself could not run.
 */
import { readFileSync } from "node:fs";
import * as path from "node:path";

function parseEnvLines(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let v = line.slice(eq + 1);
    if (v.length >= 2 && ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'")))) v = v.slice(1, -1);
    out[key] = v; // later lines win, as `tail -1` does in the shell helpers
  }
  return out;
}

async function main(): Promise<number> {
  const args = new Set(process.argv.slice(2));
  const wantAudit = args.has("--audit");
  const wantCold = args.has("--cold");
  if (!wantAudit && !wantCold) {
    console.error("usage: deployment-recovery-verify.ts [--audit] [--cold]  < settings (KEY=VALUE lines)");
    return 2;
  }
  const settings = parseEnvLines(readFileSync(0, "utf8"));
  // The verifier sees the deployment's settings and nothing of the caller's.
  for (const k of ["FIELD_ENCRYPTION_KEY", "SESSION_SECRET", "EXSIEM_COLD_MASTER_KEY", "EXSIEM_COLD_MASTER_KEY_FILE",
    "EXSIEM_COLD_MASTER_KEY_ID", "EXSIEM_COLD_MASTER_KEY_RING", "COLD_STORAGE_PATH", "COLD_EXPORT_DIR", "DATABASE_URL"]) {
    delete process.env[k];
  }
  Object.assign(process.env, settings);
  // The verdict lines are the output; the server's startup chatter is not.
  process.env.LOG_LEVEL = "error";
  if (!process.env.DATABASE_URL) { console.error("FAIL settings carry no DATABASE_URL"); return 2; }

  // The server pins UTC at boot; the checkpoint canonicalisation reads
  // timestamps through it, so the verifier must too.
  await import("../server/bootTimezone");
  const { db, pool } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const rows = async (q: any): Promise<any[]> => { const r: any = await db.execute(q); return (r.rows ?? r) as any[]; };
  let failed = false;

  try {
    if (wantAudit) {
      const { verifyAuditLog, auditSealEnabled } = await import("../server/auditSeal");
      const [{ n }] = await rows(sql`SELECT count(*)::bigint AS n FROM audit_checkpoints`);
      const checkpoints = Number(n);
      if (!auditSealEnabled()) {
        if (checkpoints > 0) {
          failed = true;
          console.log(`FAIL audit: ${checkpoints} checkpoint(s) but no signing key (FIELD_ENCRYPTION_KEY / SESSION_SECRET) in the settings — the audit history cannot be verified`);
        }
        console.log(`audit ${checkpoints > 0 ? "FAILED" : "ok"} checkpoints=${checkpoints} events=0 signing-key=absent`);
      } else {
        const v = await verifyAuditLog({});
        for (const f of v.failures) console.log(`FAIL audit checkpoint seq=${f.seq}: ${f.reason}`);
        if (!v.ok) failed = true;
        console.log(`audit ${v.ok ? "ok" : "FAILED"} checkpoints=${v.checkpoints} events=${v.eventsVerified} late-arrivals=${v.lateArrivals.length}${v.lateArrivalsTruncated ? "+" : ""}`);
      }
    }

    if (wantCold) {
      const fs = await import("node:fs/promises");
      const enc = await import("../server/coldTierEncryption");
      enc._resetColdKeyCaches();
      const coldRoot = path.resolve(process.env.COLD_STORAGE_PATH || process.env.COLD_EXPORT_DIR || "/var/lib/exsiem/cold");
      const origin = process.env.EXSIEM_RECOVERY_COLD_ORIGIN ? path.resolve(process.env.EXSIEM_RECOVERY_COLD_ORIGIN) : coldRoot;
      const refs = await rows(sql`
        SELECT r.id, r.tenant_id, r.object_key, r.storage_backend, r.file_size_bytes,
               r.encryption_algorithm, r.encryption_iv, r.encryption_auth_tag, r.encryption_key_id,
               b.base_path
        FROM log_object_references r LEFT JOIN log_storage_buckets b ON b.id = r.bucket_id
        ORDER BY r.id`);
      let local = 0, readable = 0, encrypted = 0, remote = 0, notCaptured = 0, bad = 0;
      for (const r of refs) {
        const backend = r.storage_backend ?? "local";
        if (backend !== "local") { remote++; continue; }
        local++;
        // The reader resolves a local ref under its bucket's base_path, else the
        // cold root. Map the captured origin onto the staged root.
        let base = r.base_path ? path.resolve(String(r.base_path)) : coldRoot;
        if (r.base_path) {
          if (base === origin || base.startsWith(origin + path.sep)) base = path.join(coldRoot, path.relative(origin, base));
          else if (!(base === coldRoot || base.startsWith(coldRoot + path.sep))) {
            notCaptured++; failed = true;
            console.log(`FAIL cold ref=${r.id}: local bucket directory ${base} is outside the captured cold directory ${origin} — not in the archive`);
            continue;
          }
        }
        const full = path.resolve(base, String(r.object_key));
        if (full !== base && !full.startsWith(base + path.sep)) {
          bad++; failed = true; console.log(`FAIL cold ref=${r.id}: object key escapes its directory`); continue;
        }
        let buf: Buffer;
        try { buf = await fs.readFile(full); }
        catch (e: any) { bad++; failed = true; console.log(`FAIL cold ref=${r.id}: ${full} unreadable (${e?.code ?? e?.message})`); continue; }
        const want = Number(r.file_size_bytes);
        if (Number.isFinite(want) && want > 0 && buf.length !== want) {
          bad++; failed = true; console.log(`FAIL cold ref=${r.id}: ${buf.length} bytes on disk, ${want} recorded`); continue;
        }
        if (r.encryption_algorithm) {
          encrypted++;
          try {
            if (!r.encryption_iv || !r.encryption_auth_tag) throw new Error("encryption metadata (iv/auth_tag) missing");
            enc.decryptColdBlobAuto(buf, Buffer.from(r.encryption_iv, "hex"), Buffer.from(r.encryption_auth_tag, "hex"),
              r.encryption_algorithm, r.encryption_key_id, `${r.tenant_id}:${r.object_key}`);
          } catch (e: any) {
            bad++; failed = true; console.log(`FAIL cold ref=${r.id}: does not decrypt under the restored keyring (${e?.message ?? e})`); continue;
          }
        }
        readable++;
      }
      console.log(`cold ${bad === 0 && notCaptured === 0 ? "ok" : "FAILED"} local=${local} readable=${readable} encrypted=${encrypted} unreadable=${bad} not-captured=${notCaptured} remote-not-fetched=${remote}`);
    }
  } finally {
    await pool.end().catch(() => {});
  }
  return failed ? 1 : 0;
}

main().then((code) => process.exit(code), (e) => { console.error(`FAIL verifier error: ${e?.message ?? e}`); process.exit(2); });
