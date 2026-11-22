/**
 * The server-side file tailer, driven against real files and real ingestion.
 *
 * WHY THIS GATE EXISTS. server/fileTailer.ts documents rotation, truncation,
 * partial lines and watermark semantics carefully — and the only test that
 * mentioned it read its source text. Executing it for the first time found
 * four ways it lost data or lied about it, none of which raised an error:
 *
 *   1. THE GATE ATE EVERYTHING. Every line went through the ingest gate's
 *      security-score heuristic, which drops score-0 lines. An nginx 200, a
 *      JSON app event, a plain INFO line all score 0. Measured: nginx 3/6,
 *      JSON 3/5, plain 3/5 dropped, every one `low-score:0` — and the tailer,
 *      correctly treating a policy drop as final, advanced past them. The
 *      feature's own header names nginx access logs and app JSON logs as its
 *      purpose. A tailed file is operator-curated input; it now skips the
 *      score-based drops and nothing else.
 *   2. `start_at` CHANGES WERE IGNORED. It only ever applied at a file's first
 *      sighting, so switching end -> beginning (the obvious fix for "nothing is
 *      arriving") wrote the row and collected nothing.
 *   3. COPYTRUNCATE + REGROW WAS INVISIBLE. `size < offset` only catches a
 *      truncation the poll sees while the file is still short. Regrown past
 *      the offset before the next poll: same inode, no detection, the tailer
 *      resumed mid-line inside brand-new content — D1's first 20 bytes never
 *      ingested, its tail landed as a bare "xxxxxxxx…" event. 0 drops, 0 errors.
 *   4. THE PERSIST FLOOR IGNORED THE INODE. After a rotation the in-flight
 *      anchor still held the OLD inode's offset; the 5-second persist wrote
 *      min(newOffset, oldOffset) against the NEW inode, so a crash resumed past
 *      bytes of the new file that were never flushed.
 *
 * Every section below drives the real tailer (files on disk, the real gate, the
 * real batch writer, rows read back from security_logs). Sections compare SETS
 * of messages: rows in one flush share a chunk offset, so their order is not
 * meaningful.
 *
 * Usage: npx tsx tests/file-tailer-live.test.ts   (needs DATABASE_URL)
 */
import { mkdtempSync, writeFileSync, appendFileSync, renameSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";

// This file pins what the gate does when volume reduction is switched ON
// (LOG_GATE_REDUCTION=on). Off — the default — the gate's own heuristics drop
// nothing; tests/the-gate-keeps-every-accepted-log.test.ts pins that.
process.env.LOG_GATE_REDUCTION = "on";


// The tailer reads these ONCE at import, so they are set before the dynamic import.
const DIR = mkdtempSync(join(tmpdir(), "ft-gate-"));
process.env.FILE_WATCH_ALLOWED_ROOTS = DIR;
process.env.FILE_WATCH_STATE_PATH = join(DIR, "state.json");
process.env.FILE_WATCH_ENABLED = "true";

const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error("DATABASE_URL must be set — this gate drives the real tailer through real ingestion.");
  process.exit(1);
}

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const same = (a: string[], b: string[]) => JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());
const SFX = randomUUID().slice(0, 6);
const tenantId = "default";

async function main() {
  const ft = await import("../server/fileTailer");
  const { batchLogWriter } = await import("../server/batchLogWriter");
  const pg = (await import("pg")).default;
  const pool = new pg.Pool({ connectionString: DATABASE_URL });
  // Every real install has the `default` tenant (boot creates it). A CI database
  // that was only pushed does not, and security_logs.tenant_id is a foreign key:
  // without it every line the tailer read was dead-lettered and this gate read
  // as a tailer that collects nothing.
  await pool.query(`INSERT INTO tenants (id, name, contact_email) VALUES ('default', 'Default', 'ci@example.com') ON CONFLICT (id) DO NOTHING`);
  const sources: string[] = [];

  async function stored(sourceId: string): Promise<string[]> {
    await batchLogWriter.flushAll();
    const r = await pool.query(
      `SELECT message FROM security_logs WHERE raw_payload->'exsiem'->>'watch_source_id' = $1`, [sourceId]);
    return r.rows.map((x: any) => x.message);
  }
  async function settle(ms = 1400) { await sleep(ms); await batchLogWriter.flushAll(); }
  async function row(sourceId: string) {
    await ft._reportSourceProgressForTest();
    return ft.getFileWatchSource(sourceId, tenantId);
  }
  const mk = async (name: string, pathGlob: string, extra: Record<string, unknown> = {}) => {
    const s = await ft.createFileWatchSource({ tenantId, name: `${name}-${SFX}`, pathGlob, startAt: "beginning", pollIntervalMs: 250, ...extra } as any);
    sources.push(s.id);
    return s;
  };

  try {
    ft.startFileTailer();
    await sleep(300);
    const stats0 = ft.getFileTailerStats() as any;

    // ── A. Control: rotation, with an unterminated final line ─────────────────
    console.log("\n── rotation (logrotate `create`): nothing lost, nothing doubled ──");
    {
      const app = join(DIR, "app.log");
      writeFileSync(app, `E1-${SFX}\nE2-${SFX}\nE3-${SFX}\nPARTIAL-${SFX}`);
      const src = await mk("rot", app);
      await settle();
      ok(same(await stored(src.id), [`E1-${SFX}`, `E2-${SFX}`, `E3-${SFX}`]),
        "the three terminated lines land; the unterminated tail is held, not emitted");
      renameSync(app, `${app}.1`);
      appendFileSync(`${app}.1`, `-DONE\nE4-${SFX}\n`);          // the app's last writes go to the OLD inode
      writeFileSync(app, `N1-${SFX}\nN2-${SFX}\n`);               // a fresh file appears at the same path
      await settle(2000);
      const got = await stored(src.id);
      ok(same(got, [`E1-${SFX}`, `E2-${SFX}`, `E3-${SFX}`, `PARTIAL-${SFX}-DONE`, `E4-${SFX}`, `N1-${SFX}`, `N2-${SFX}`]),
        `after rotation: the held partial line completes, the old inode's tail is recovered, the new file is read from the top — 7 lines, each once (got ${got.length})`);
      const s = ft.getFileTailerStats() as any;
      ok(s.rotationsDetected - stats0.rotationsDetected === 1 && s.rotatedTailsRecovered - stats0.rotatedTailsRecovered === 1 && s.rotatedTailBytesLost === stats0.rotatedTailBytesLost,
        "stats: one rotation detected, its tail recovered, zero bytes reported lost");
    }

    // ── B. Curated input passes the gate; explicit policy still applies ───────
    console.log("\n── a tailed file is curated input: the score heuristic no longer eats it ──");
    {
      const web = join(DIR, "web.log");
      const nginx = `10.0.0.5 - - [16/Sep/2026:12:00:01 +0000] "GET /index-${SFX}.html HTTP/1.1" 200 1043 "-" "Mozilla/5.0"`;
      const json = `{"ts":"2026-09-16T12:00:01Z","level":"info","msg":"order created ${SFX}","orderId":"A-1001"}`;
      const plain = `2026-09-16 12:00:01 INFO  Starting worker pool size=8 run=${SFX}`;
      const probe = `10.0.0.5 - - [16/Sep/2026:12:00:06 +0000] "GET /healthz HTTP/1.1" 200 2 "-" "kube-probe/1.29"`;
      writeFileSync(web, [nginx, json, plain, probe].join("\n") + "\n");
      const src = await mk("web", web, { sourceLabel: `web-${SFX}` });
      await settle();
      const got = await stored(src.id);
      // The stored message is the gate's PARSED form (a recognised format may be
      // normalised), so match each line by the token only it carries.
      const has = (t: string) => got.some((m) => m.includes(t));
      ok(has(`index-${SFX}`) && has(`order created ${SFX}`) && has(`run=${SFX}`),
        `an nginx 200, a JSON app event and a plain INFO line all land — each scores 0 and used to be dropped as \`low-score:0\` (stored: ${JSON.stringify(got)})`);
      ok(!got.includes(probe),
        "a built-in noise pattern (kube-probe health check) is STILL dropped — curated skips the score heuristic, not explicit policy");
      const r = await row(src.id);
      ok(r?.eventsRead === 3 && r?.eventsDropped === 1,
        `the source row says what happened: eventsRead=3, eventsDropped=1 (got ${r?.eventsRead}/${r?.eventsDropped}) — "0 events, no error" can no longer hide a gate that ate the file`);
    }

    // ── C. start_at end -> beginning backfills ────────────────────────────────
    console.log("\n── changing start_at takes effect ──");
    {
      const b = join(DIR, "b.log");
      writeFileSync(b, `B1-${SFX}\nB2-${SFX}\nB3-${SFX}\n`);
      const src = await mk("late", b, { startAt: "end" });
      await settle();
      ok((await stored(src.id)).length === 0, "start_at=end on an existing file collects nothing yet (by design)");
      await ft.updateFileWatchSource(src.id, tenantId, { name: `late-renamed-${SFX}` });
      await settle();
      ok((await stored(src.id)).length === 0, "control: updating an unrelated field (name) does not re-read the file");
      await ft.updateFileWatchSource(src.id, tenantId, { startAt: "beginning" });
      await settle(2000);
      ok(same(await stored(src.id), [`B1-${SFX}`, `B2-${SFX}`, `B3-${SFX}`]),
        "switching to start_at=beginning forgets the saved offset and backfills the file — it used to write the row and collect nothing");
    }

    // ── D. copytruncate, regrown past the old offset before the next poll ─────
    console.log("\n── truncation is detected by content, not only by size ──");
    {
      const c = join(DIR, "c.log");
      writeFileSync(c, `C1-${SFX}\nC2-${SFX}\n`);                    // 20 bytes
      const src = await mk("trunc", c);
      await settle();
      ok(same(await stored(src.id), [`C1-${SFX}`, `C2-${SFX}`]), "the small file is read");
      const tBefore = (ft.getFileTailerStats() as any).truncationsDetected;
      const fresh = Array.from({ length: 12 }, (_, i) => `D${i + 1}-${SFX}-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx`);
      writeFileSync(c, fresh.join("\n") + "\n");                     // O_TRUNC + write: never observed at size 0, ends far past offset 20
      await settle(2000);
      const got = await stored(src.id);
      ok(same(got, [`C1-${SFX}`, `C2-${SFX}`, ...fresh]),
        `every new line lands intact, D1 included, and no bare fragment appears (got ${got.length}: ${JSON.stringify(got.filter((l) => !/^[CD]\d/.test(l)).slice(0, 2))})`);
      ok((ft.getFileTailerStats() as any).truncationsDetected - tBefore === 1,
        "stats: the rewrite was counted as a truncation (same inode, size ≥ offset, head changed)");
    }

    // ── E. Restart resumes from the persisted watermark, partial line excluded ─
    console.log("\n── stop/start resumes exactly where it left off ──");
    {
      const x = join(DIR, "x.log");
      writeFileSync(x, `X1-${SFX}\nX2-${SFX}\nPART`);
      const src = await mk("resume", x);
      await settle();
      ok(same(await stored(src.id), [`X1-${SFX}`, `X2-${SFX}`]), "two lines land, the partial one is held");
      await ft.stopFileTailer();                                     // persists offset - remainder
      appendFileSync(x, `IAL-${SFX}\nX3-${SFX}\n`);
      ft.startFileTailer();
      await settle(2500);
      const after = await stored(src.id);
      ok(same(after, [`X1-${SFX}`, `X2-${SFX}`, `PARTIAL-${SFX}`, `X3-${SFX}`]),
        `after a restart the completed partial line and the new line arrive once; X1/X2 are not re-ingested (stored: ${JSON.stringify(after)})`);
    }

    // ── F. The persist floor respects inode identity ──────────────────────────
    console.log("\n── the persisted offset never points into the wrong file ──");
    {
      const base = { sourceId: "s1", path: join(DIR, "floor.log"), size: 1500 };
      const sameIno = await ft._persistScenarioForTest({ key: "s1::same", entry: { ...base, dev: 1, ino: 100, offset: 1500 }, anchor: { offset: 900, dev: 1, ino: 100 } });
      ok(sameIno?.offset === 900, `same inode, flush in flight: the anchor is the floor → 900 persisted (got ${sameIno?.offset})`);
      const rotated = await ft._persistScenarioForTest({ key: "s1::rot", entry: { ...base, dev: 1, ino: 200, offset: 1500 }, anchor: { offset: 900, dev: 1, ino: 100 } });
      ok(rotated?.offset === 0, `rotated mid-window: the anchor belongs to the OLD inode, so the new file's floor is 0 → 0 persisted (got ${rotated?.offset}); 900 would skip its first 900 bytes after a crash`);
      const rem = await ft._persistScenarioForTest({ key: "s1::rem", entry: { ...base, dev: 1, ino: 300, offset: 1500 }, remainderBytes: 37 });
      ok(rem?.offset === 1463, `no anchor: offset minus the held partial line → 1463 persisted (got ${rem?.offset})`);
    }
  } finally {
    await ft.stopFileTailer().catch(() => {});
    for (const id of sources) {
      await pool.query(`DELETE FROM security_logs WHERE raw_payload->'exsiem'->>'watch_source_id' = $1`, [id]).catch(() => {});
      await ft.deleteFileWatchSource(id, tenantId).catch(() => {});
    }
    await pool.end().catch(() => {});
    rmSync(DIR, { recursive: true, force: true });
  }
}

await main();

console.log(`\n${"═".repeat(64)}`);
console.log(`  File tailer, live: ${passed} passed, ${failed} failed`);
console.log(`${"═".repeat(64)}`);
if (failed) { console.log("\nFailures:"); for (const f of fails) console.log(`  - ${f}`); }
console.log(failed
  ? "\n❌ The file tailer can lose lines, or report a source as fine while it collects nothing."
  : "\n✅ Rotation, truncation, restart and start_at all keep every line exactly once, and the row says what the gate discarded.");
process.exit(failed ? 1 : 0);
