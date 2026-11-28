/**
 * Every alert is fingerprinted as it is written, and the fingerprint is signed.
 *
 * An alert is evidence: what was seen, when, by which rule, on which events.
 * It was also an ordinary row. Anyone with write access to the database — or
 * any code path with an UPDATE — could change what an alert said it saw, and
 * nothing would show that it had ever said anything else. The signed forensic
 * bundle (server/forensicExporter.ts) proves a bundle was not altered after it
 * was EXPORTED; it says nothing about the months before the export.
 *
 * Two steps, because the two halves need different things:
 *
 *   AT THE INSERT, in the same transaction — a database trigger writes the
 *   alert's evidence fields as they were at that instant to `alert_creation`,
 *   with their SHA-256. A trigger, so that it holds for every one of the many
 *   places that insert an alert, including ones not written yet, and so that
 *   there is no moment at which the alert exists and its fingerprint does not.
 *
 *   WITHIN SECONDS, by the application — the sealer signs each new fingerprint
 *   with a key that is not in the database (HMAC-SHA-256), chained per tenant
 *   to the one before it, into `alert_seals`.
 *
 * Verifying an alert then answers three separate questions:
 *   - is the record of what it said at creation intact?  (hash and signature)
 *   - is the chain around it intact?  (nothing before it removed or reordered)
 *   - does the alert still say what it said at creation?  (and if not, which
 *     fields differ — a triage that raised its severity is a change, not a
 *     forgery, and is reported as exactly that)
 *
 * WHAT IT DOES NOT PROVE.
 *   - Between the insert and the signature (SEAL_INTERVAL_MS, ten seconds by
 *     default) the fingerprint is protected by nothing but the database. Someone
 *     who can write to the database in that window can change both.
 *   - Someone who holds the signing key can forge a seal. The key is the
 *     server's FIELD_ENCRYPTION_KEY (or SESSION_SECRET); it is not in the database.
 *   - An alert written while the trigger was missing has no fingerprint. That is
 *     reported as "not sealed", never as verified.
 *   - Only the evidence fields below are covered. Status, assignee and notes
 *     are meant to change.
 */
import crypto from "node:crypto";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { cycleWatch } from "./cycleWatch";

const log = createChildLogger("alert-seal");
const database = async () => (await import("./db")).db;

/** The fields that are evidence. The trigger and the comparison below are generated from this one list. */
export const SEALED_ALERT_COLUMNS: ReadonlyArray<[key: string, column: string]> = [
  ["id", "id"], ["tenantId", "tenant_id"], ["title", "title"], ["description", "description"], ["severity", "severity"],
  ["category", "category"], ["createdAt", "created_at"], ["sourceLogIds", "source_log_ids"],
  ["correlationRuleId", "correlation_rule_id"], ["sourceRuleId", "source_rule_id"], ["mitreTechniqueIds", "mitre_technique_ids"],
];
const snapshotExpr = (row: string) => `jsonb_build_object(${SEALED_ALERT_COLUMNS.map(([k, c]) => `'${k}', to_jsonb(${row}.${c})`).join(", ")})`;

/** The channel the insert trigger notifies on. */
export const SEAL_NOTIFY_CHANNEL = "exsiem_alert_created";
export const SEAL_INTERVAL_MS = Math.max(1_000, parseInt(process.env.ALERT_SEAL_INTERVAL_MS ?? "10000", 10) || 10_000);
const SEAL_BATCH = 2_000;
const GENESIS = crypto.createHash("sha256").update("EXSIEM-ALERT-SEAL-GENESIS").digest("hex");
const _raw = process.env.FIELD_ENCRYPTION_KEY ?? process.env.SESSION_SECRET;
/** Domain-separated from every other use of the same secret. Absent → nothing is signed, and verification says so. */
const KEY: Buffer | null = _raw && _raw.length > 0 ? crypto.createHmac("sha256", _raw).update("exsiem:alert-seal:v1").digest() : null;
export function alertSealEnabled(): boolean { return KEY !== null && process.env.ALERT_SEAL !== "off"; }

export function signSeal(tenantId: string, seq: number, hash: string, prevSignature: string): string {
  if (!KEY) throw new Error("no signing key");
  return crypto.createHmac("sha256", KEY).update(`${tenantId}\n${seq}\n${hash}\n${prevSignature}`, "utf8").digest("hex");
}

let ensured = false;
/** The two tables, the trigger function and the trigger. Idempotent. */
export async function ensureAlertSeal(): Promise<boolean> {
  if (ensured) return true;
  // One at a time. The sealer and its listener both start with this, and so
  // does every worker: two CREATE OR REPLACE FUNCTION statements at once fail
  // with "tuple concurrently updated" — which is what this did at every start
  // once the listener existed, leaving sealing off until a later run retried.
  ensuring ??= ensureAlertSealOnce().finally(() => { ensuring = null; });
  return ensuring;
}
let ensuring: Promise<boolean> | null = null;
/** Tests only: forget that setup ran, so it can be run again. */
export function _resetAlertSealSetupForTest(): void { ensured = false; }
async function ensureAlertSealOnce(): Promise<boolean> {
  if (ensured) return true;
  try {
    const db = await database();
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS alert_creation (
        alert_id   VARCHAR PRIMARY KEY,
        tenant_id  VARCHAR NOT NULL,
        created    JSONB NOT NULL,
        hash       TEXT NOT NULL,
        written_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
      )`);
    await db.execute(sql`CREATE INDEX IF NOT EXISTS alert_creation_tenant_idx ON alert_creation (tenant_id, written_at)`);
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS alert_seals (
        tenant_id      VARCHAR NOT NULL,
        seq            BIGINT NOT NULL,
        alert_id       VARCHAR NOT NULL UNIQUE,
        hash           TEXT NOT NULL,
        prev_signature TEXT NOT NULL,
        signature      TEXT NOT NULL,
        sealed_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (tenant_id, seq)
      )`);
    // The function never lets its own failure fail the alert: an alert that is
    // written without a fingerprint is reported as not sealed; an alert that is
    // not written is lost.
    // The function and the trigger, under a lock other processes take too
    // (the single-flight above only covers this one).
    await db.transaction(async (tx: any) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtext('exsiem:alert_seal_setup'))`);
    await tx.execute(sql.raw(`
      CREATE OR REPLACE FUNCTION exsiem_alert_created() RETURNS trigger AS $fn$
      DECLARE snap jsonb;
      BEGIN
        BEGIN
          snap := ${snapshotExpr("NEW")};
          INSERT INTO alert_creation (alert_id, tenant_id, created, hash)
          VALUES (NEW.id, NEW.tenant_id, snap, encode(sha256(convert_to(snap::text, 'UTF8')), 'hex'))
          ON CONFLICT (alert_id) DO NOTHING;
          -- Delivered when the insert commits: the signer is woken then, not
          -- up to ALERT_SEAL_INTERVAL_MS later.
          PERFORM pg_notify('${SEAL_NOTIFY_CHANNEL}', '');
        EXCEPTION WHEN OTHERS THEN
          NULL;
        END;
        RETURN NEW;
      END
      $fn$ LANGUAGE plpgsql`));
    await tx.execute(sql.raw(`
      DO $do$ BEGIN
        IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'exsiem_alert_created' AND tgrelid = 'alerts'::regclass) THEN
          CREATE TRIGGER exsiem_alert_created AFTER INSERT ON alerts FOR EACH ROW EXECUTE FUNCTION exsiem_alert_created();
        END IF;
      END $do$`));
    });
    ensured = true;
  } catch (e: any) { log.warn(`[AlertSeal] could not set up alert sealing: ${e?.message ?? String(e)}`); }
  return ensured;
}

const stats = { sealed: 0, runs: 0, errors: 0, lastError: null as string | null, lastSealAt: 0, woken: 0, listening: false };
/** Set by a run that found another signer at work: what it was woken for may not have been visible to that signer. */
let lockWasBusy = false;
export function getAlertSealStats() { return { enabled: alertSealEnabled(), ...stats }; }

const _watch = cycleWatch("alert-seal");
let sealing = false;

/**
 * Sign every fingerprint that has no seal yet, oldest first, chained per tenant.
 * One sealer at a time across the cluster (a transaction-scoped advisory lock):
 * two would hand out the same sequence number.
 */
export async function sealNewAlerts(): Promise<number> {
  if (!alertSealEnabled()) return 0;
  if (_watch.busy(sealing)) return 0;
  sealing = true;
  let done = 0;
  try {
    if (!(await ensureAlertSeal())) return 0;
    const db = await database();
    await db.transaction(async (tx: any) => {
      const got: any = await tx.execute(sql`SELECT pg_try_advisory_xact_lock(hashtext('exsiem:alert_seal')) AS ok`);
      if (!((got.rows ?? got)[0]?.ok)) { lockWasBusy = true; return; }
      const r: any = await tx.execute(sql`
        SELECT c.alert_id, c.tenant_id, c.hash
          FROM alert_creation c LEFT JOIN alert_seals s ON s.alert_id = c.alert_id
         WHERE s.alert_id IS NULL
         ORDER BY c.written_at, c.alert_id
         LIMIT ${SEAL_BATCH}`);
      const rows: any[] = (r.rows ?? r) as any[];
      if (rows.length === 0) return;
      const tails = new Map<string, { seq: number; signature: string }>();
      for (const row of rows) {
        let tail = tails.get(row.tenant_id);
        if (!tail) {
          const t: any = await tx.execute(sql`SELECT seq, signature FROM alert_seals WHERE tenant_id = ${row.tenant_id} ORDER BY seq DESC LIMIT 1`);
          const last = ((t.rows ?? t) as any[])[0];
          tail = last ? { seq: Number(last.seq), signature: String(last.signature) } : { seq: 0, signature: GENESIS };
        }
        const seq = tail.seq + 1;
        const signature = signSeal(row.tenant_id, seq, row.hash, tail.signature);
        await tx.execute(sql`INSERT INTO alert_seals (tenant_id, seq, alert_id, hash, prev_signature, signature) VALUES (${row.tenant_id}, ${seq}, ${row.alert_id}, ${row.hash}, ${tail.signature}, ${signature})`);
        tails.set(row.tenant_id, { seq, signature });
        done++;
      }
    });
    stats.sealed += done; stats.runs++; if (done > 0) stats.lastSealAt = Date.now();
    return done;
  } catch (e: any) {
    stats.errors++; stats.lastError = e?.message ?? String(e);
    log.warn(`[AlertSeal] sealing failed: ${stats.lastError}`);
    return 0;
  } finally { sealing = false; }
}

// ── Signing as the alert is written ──────────────────────────────────────────
//
// Until its record is signed, an alert is only as protected as the database:
// someone who can write to it could change the alert and the record together.
// The timer left that open for up to ALERT_SEAL_INTERVAL_MS (10 s). The trigger
// now notifies on insert, the notification is delivered when the insert
// commits, and one process — listening on a connection of its own — signs
// then. Measured: tens of milliseconds. It is not zero, and cannot be without
// the signing key being in the database, which is what it is kept out of. The
// timer stays, for an alert written while nothing was listening.

let listener: any = null, listenerStarting = false, listenerStopped = false, wake: NodeJS.Timeout | null = null, retryListen: NodeJS.Timeout | null = null;

function sealSoon(attempt = 0): void {
  if (wake) return;
  wake = setTimeout(() => {
    wake = null;
    lockWasBusy = false;
    void sealNewAlerts().then(() => {
      // Another signer held the lock: the alert this wake-up was for may have
      // been committed after that signer looked. Look again shortly.
      if (lockWasBusy && attempt < 5) sealSoon(attempt + 1);
    });
  }, attempt === 0 ? 5 : 60);
  wake.unref();
}

/** Listen for the trigger's notification. One process per node does; never throws. */
export async function startAlertSealListener(): Promise<boolean> {
  if (!alertSealEnabled() || listener || listenerStarting) return listener !== null;
  listenerStarting = true; listenerStopped = false;
  let client: any = null;
  try {
    if (!(await ensureAlertSeal())) return false;
    const url = process.env.DATABASE_URL;
    if (!url) return false;
    // A dedicated connection, not a pool client: it is held for the life of the process.
    const { Client } = await import("pg");
    const c: any = new Client({ connectionString: url, application_name: "exsiem-alert-seal-listen" });
    client = c;
    const lost = () => {
      if (listener !== c) return;
      listener = null; stats.listening = false;
      if (!listenerStopped && !retryListen) { retryListen = setTimeout(() => { retryListen = null; void startAlertSealListener(); }, 5_000); retryListen.unref(); }
    };
    c.on("error", lost); c.on("end", lost);
    c.on("notification", (m: any) => { if (m?.channel === SEAL_NOTIFY_CHANNEL) { stats.woken++; sealSoon(); } });
    await c.connect();
    await c.query(`LISTEN ${SEAL_NOTIFY_CHANNEL}`);
    try { c.connection?.stream?.unref?.(); } catch { /* best effort */ }
    if (listenerStopped) { await c.end().catch(() => {}); return false; }
    listener = c; stats.listening = true;
    sealSoon();          // whatever was written while nothing was listening
    return true;
  } catch (e: any) {
    if (client) client.end().catch(() => {});
    log.warn(`[AlertSeal] could not listen for new alerts (they are still signed on the timer): ${e?.message ?? String(e)}`);
    return false;
  } finally { listenerStarting = false; }
}
export async function stopAlertSealListener(): Promise<void> {
  listenerStopped = true;
  if (retryListen) { clearTimeout(retryListen); retryListen = null; }
  if (wake) { clearTimeout(wake); wake = null; }
  const c = listener; listener = null; stats.listening = false;
  if (!c) return;
  // The connection was unref'd so that it alone would not keep the process
  // alive; closing it needs the loop to stay for the reply, briefly.
  try { c.connection?.stream?.ref?.(); } catch { /* best effort */ }
  await Promise.race([c.end().catch(() => {}), new Promise<void>((r) => setTimeout(r, 2_000))]);
}

let timer: NodeJS.Timeout | null = null;
export function startAlertSealer(opts: { listen?: boolean } = {}): void {
  if (opts.listen !== false) void startAlertSealListener();
  if (timer) return;
  if (!alertSealEnabled()) { log.warn("[AlertSeal] no signing key (FIELD_ENCRYPTION_KEY or SESSION_SECRET): alerts are fingerprinted but not signed"); }
  void ensureAlertSeal();
  timer = setInterval(() => { void sealNewAlerts(); }, SEAL_INTERVAL_MS);
  timer.unref();
}
export async function stopAlertSealer(): Promise<void> {
  if (timer) { clearInterval(timer); timer = null; }
  await stopAlertSealListener();
  await sealNewAlerts().catch(() => 0);
}

export interface AlertSealVerdict {
  alertId: string;
  /** "sealed" — the creation record is intact and signed · "pending" — fingerprinted, not yet signed ·
   *  "not_sealed" — no fingerprint exists · "tampered" — the creation record or its seal does not verify */
  state: "sealed" | "pending" | "not_sealed" | "tampered";
  reason: string;
  sealedAt: string | null;
  seq: number | null;
  /** Evidence fields whose value now differs from what was recorded at creation. */
  changedSinceCreation: Array<{ field: string; atCreation: unknown; now: unknown }>;
  /** The evidence as it was at creation, when there is a record of it. */
  atCreation: Record<string, unknown> | null;
}

export async function verifyAlertSeal(tenantId: string, alertId: string): Promise<AlertSealVerdict | null> {
  if (!(await ensureAlertSeal())) return null;
  const db = await database();
  const a: any = await db.execute(sql`SELECT ${sql.raw(snapshotExpr("a"))} AS now FROM alerts a WHERE a.id = ${alertId} AND a.tenant_id = ${tenantId}`);
  const nowRow = ((a.rows ?? a) as any[])[0];
  if (!nowRow) return null;
  const c: any = await db.execute(sql`
    SELECT c.created, c.created::text AS created_text, c.hash, s.seq, s.signature, s.prev_signature, s.hash AS sealed_hash, s.sealed_at,
           (SELECT p.signature FROM alert_seals p WHERE p.tenant_id = c.tenant_id AND p.seq = s.seq - 1) AS actual_prev
      FROM alert_creation c LEFT JOIN alert_seals s ON s.alert_id = c.alert_id
     WHERE c.alert_id = ${alertId} AND c.tenant_id = ${tenantId}`);
  const rec = ((c.rows ?? c) as any[])[0];
  const base = { alertId, sealedAt: null as string | null, seq: null as number | null, changedSinceCreation: [] as AlertSealVerdict["changedSinceCreation"], atCreation: null as Record<string, unknown> | null };
  if (!rec) {
    const orphan: any = await db.execute(sql`SELECT 1 FROM alert_seals WHERE alert_id = ${alertId} AND tenant_id = ${tenantId} LIMIT 1`);
    if (((orphan.rows ?? orphan) as any[]).length > 0) return { ...base, state: "tampered", reason: "This alert has a seal, and the record of what it said at creation is gone." };
    return { ...base, state: "not_sealed", reason: "There is no record of what this alert said at creation. It was written before sealing was set up, or while the trigger was missing." };
  }
  const atCreation = rec.created as Record<string, unknown>;
  const changed = SEALED_ALERT_COLUMNS.map(([k]) => k).filter((k) => JSON.stringify(atCreation[k] ?? null) !== JSON.stringify((nowRow.now as any)[k] ?? null))
    .map((k) => ({ field: k, atCreation: atCreation[k] ?? null, now: (nowRow.now as any)[k] ?? null }));
  const withRec = { ...base, atCreation, changedSinceCreation: changed };
  const recomputed = crypto.createHash("sha256").update(String(rec.created_text), "utf8").digest("hex");
  if (recomputed !== rec.hash) return { ...withRec, state: "tampered", reason: "The record of what this alert said at creation does not match its own fingerprint: it has been altered." };
  if (rec.seq === null || rec.seq === undefined) {
    return { ...withRec, state: "pending", reason: alertSealEnabled() ? "Fingerprinted at creation; the signature is added within seconds." : "Fingerprinted at creation, but this server has no signing key, so nothing is signed." };
  }
  const seq = Number(rec.seq);
  const sealed = { ...withRec, seq, sealedAt: new Date(rec.sealed_at).toISOString() };
  if (rec.sealed_hash !== rec.hash) return { ...sealed, state: "tampered", reason: "The fingerprint that was signed is not the fingerprint on record: the creation record was replaced after it was sealed." };
  if (!alertSealEnabled()) return { ...sealed, state: "tampered", reason: "This alert has a seal, and this server has no signing key to check it with." };
  if (signSeal(tenantId, seq, rec.hash, rec.prev_signature) !== rec.signature) return { ...sealed, state: "tampered", reason: "The seal's signature does not verify: it was not made by this server's key, or it has been altered." };
  const expectedPrev = seq === 1 ? GENESIS : rec.actual_prev;
  if (expectedPrev !== rec.prev_signature) return { ...sealed, state: "tampered", reason: seq === 1 ? "The first seal of this tenant does not start the chain." : "The seal before this one is missing or is not the one this seal was chained to: a seal has been removed or replaced." };
  return { ...sealed, state: "sealed", reason: changed.length === 0 ? "The alert says what it said when it was created, and the record of that is signed." : `The record of what the alert said at creation is intact and signed. ${changed.length} field(s) have changed since: ${changed.map((x) => x.field).join(", ")}.` };
}

/** A tenant's whole chain: every seal verifies and follows the one before it. */
export async function verifyAlertChain(tenantId: string, limit = 100_000): Promise<{ checked: number; ok: boolean; brokenAtSeq: number | null; reason: string; unsealed: number; alertsWithoutRecord: number }> {
  if (!(await ensureAlertSeal())) return { checked: 0, ok: false, brokenAtSeq: null, reason: "Alert sealing is not set up.", unsealed: 0, alertsWithoutRecord: 0 };
  const db = await database();
  const r: any = await db.execute(sql`
    SELECT s.seq, s.alert_id, s.hash, s.prev_signature, s.signature, c.hash AS creation_hash, c.created::text AS created_text
      FROM alert_seals s LEFT JOIN alert_creation c ON c.alert_id = s.alert_id
     WHERE s.tenant_id = ${tenantId} ORDER BY s.seq LIMIT ${limit}`);
  const rows: any[] = (r.rows ?? r) as any[];
  const u: any = await db.execute(sql`SELECT count(*)::int AS n FROM alert_creation c WHERE c.tenant_id = ${tenantId} AND NOT EXISTS (SELECT 1 FROM alert_seals s WHERE s.alert_id = c.alert_id)`);
  const m: any = await db.execute(sql`SELECT count(*)::int AS n FROM alerts a WHERE a.tenant_id = ${tenantId} AND NOT EXISTS (SELECT 1 FROM alert_creation c WHERE c.alert_id = a.id)`);
  const extra = { unsealed: Number(((u.rows ?? u) as any[])[0]?.n ?? 0), alertsWithoutRecord: Number(((m.rows ?? m) as any[])[0]?.n ?? 0) };
  if (!alertSealEnabled()) return { checked: 0, ok: false, brokenAtSeq: null, reason: "This server has no signing key.", ...extra };
  let prev = GENESIS, expect = 1;
  for (const row of rows) {
    const seq = Number(row.seq);
    const bad = (reason: string) => ({ checked: expect - 1, ok: false, brokenAtSeq: seq, reason, ...extra });
    if (seq !== expect) return bad(`Seal ${expect} is missing: the chain jumps to ${seq}.`);
    if (row.prev_signature !== prev) return bad("This seal is not chained to the one before it.");
    if (signSeal(tenantId, seq, row.hash, row.prev_signature) !== row.signature) return bad("This seal's signature does not verify.");
    if (row.creation_hash === null) return bad("The creation record this seal signed is gone.");
    if (row.creation_hash !== row.hash || crypto.createHash("sha256").update(String(row.created_text), "utf8").digest("hex") !== row.hash) return bad("The creation record this seal signed has been altered.");
    prev = row.signature; expect++;
  }
  return { checked: rows.length, ok: true, brokenAtSeq: null, reason: rows.length === 0 ? "No alert of this tenant has been sealed yet." : "Every seal verifies and follows the one before it.", ...extra };
}
