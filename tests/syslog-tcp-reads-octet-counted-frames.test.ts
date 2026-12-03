/** ExSIEM — release regression test. */
/**
 * The syslog TCP listener reads RFC 6587 octet-counted framing.
 *
 * `MSG-LEN SP SYSLOG-MSG`, with no newline anywhere, is what syslog-ng's
 * `syslog()` driver, rsyslog with `TCP_Framing="octet-counted"` and PAN-OS
 * "IETF over TCP" send. The listener split on LF only, so the frames piled up
 * in the line buffer until its cap and the connection was destroyed: nothing
 * from such a sender was ever stored.
 *
 * Part 1 drives SyslogTcpFramer directly (byte-split frames, multibyte
 * characters counted in octets, an oversized frame skipped by its count, a
 * sender that breaks framing, LF framing unchanged, linear cost). Part 2 starts
 * the real listener and checks that octet-counted frames sent over a socket
 * land in security_logs — and that a newline-framed connection beside it still
 * does. Part 2 needs DATABASE_URL (a migrated database); without one the gate
 * fails rather than reporting a check it never ran.
 *
 * Run: npx tsx tests/syslog-tcp-reads-octet-counted-frames.test.ts
 */
import net from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { SyslogTcpFramer, sniffFraming } from "../server/syslogTcpFraming";
import { freePort } from "./_free-port";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const frame = (msg: string) => { const b = Buffer.from(msg, "utf8"); return Buffer.concat([Buffer.from(`${b.length} `), b]); };
const MAX = 64 * 1024;

console.log("1. the framer");
{
  const msgs = ["<34>1 2026-11-14T22:13:20Z fw01 app - - - first", "<13>Nov 14 22:13:20 fw01 app: zweite Nachricht — ünïcödé ✓", "<14>third"];
  const wire = Buffer.concat(msgs.map(frame));
  // One byte at a time: every header and body boundary falls inside a chunk.
  const f = new SyslogTcpFramer(MAX, MAX + 4096);
  const got: string[] = [];
  for (let i = 0; i < wire.length; i++) got.push(...f.push(wire.subarray(i, i + 1)).lines);
  ok(f.framing === "octet", "a connection opening with `N <` is octet-counted");
  ok(JSON.stringify(got) === JSON.stringify(msgs), `three frames, fed one byte at a time, come out whole  [${got.length}]`);

  const g = new SyslogTcpFramer(MAX, MAX + 4096);
  const out = g.push(Buffer.concat([wire, Buffer.from("\n"), frame("<14>after a stray LF")]));
  ok(out.lines.length === 4 && out.lines[3] === "<14>after a stray LF", "a frame whose count includes a trailing LF, or an LF between frames, is tolerated");

  const h = new SyslogTcpFramer(1024, 1024 + 4096);
  const big = frame("<14>" + "x".repeat(5000));
  const r = h.push(Buffer.concat([frame("<14>before"), big, frame("<14>after")]));
  ok(r.oversized === 1 && JSON.stringify(r.lines) === JSON.stringify(["<14>before", "<14>after"]) && !r.overflow,
    "a frame over the limit is skipped by its count and the next one is read");

  const k = new SyslogTcpFramer(MAX, MAX + 4096);
  const e = k.push(Buffer.concat([frame("<14>ok"), Buffer.from("garbage line\n<14>plain line\n")]));
  ok(e.framingError && e.lines.join("|") === "<14>ok|garbage line|<14>plain line", "a sender that stops octet-counting is read as newline-framed from there on");

  const lf = new SyslogTcpFramer(MAX, MAX + 4096);
  const l1 = lf.push(Buffer.from("<14>Nov 14 22:13:20 h a: one\r\n<14>Nov 14 22:13:20 h a: tw"));
  const l2 = lf.push(Buffer.from("o\n"));
  ok(lf.framing === "lf" && l1.lines.join("|") === "<14>Nov 14 22:13:20 h a: one" && l2.lines.join("|") === "<14>Nov 14 22:13:20 h a: two", "newline framing is unchanged");
  ok(new SyslogTcpFramer(MAX, MAX + 4096).push(Buffer.from("2026-11-14 22:13:20 plain\n")).lines.length === 1, "a newline-framed line that starts with digits is not mistaken for a count");
  const ov = new SyslogTcpFramer(1024, 2048);
  ok(ov.push(Buffer.from("<14>" + "y".repeat(3000))).overflow, "newline framing still closes a connection whose partial line outgrows the cap");

  ok(sniffFraming(Buffer.from("12")) === undefined && sniffFraming(Buffer.from("12 ")) === undefined
    && sniffFraming(Buffer.from("12 <")) === "octet" && sniffFraming(Buffer.from("12 x")) === "lf"
    && sniffFraming(Buffer.from("<14>")) === "lf" && sniffFraming(Buffer.from("012 <")) === "lf", "framing is decided from the first bytes, waiting while they are a header prefix");

  // Cost: one 60 KB frame dribbled in 16-byte segments must be linear.
  const d = new SyslogTcpFramer(MAX, MAX + 4096);
  const w = frame("<14>" + "z".repeat(60_000));
  const t0 = process.hrtime.bigint();
  let n = 0;
  for (let i = 0; i < w.length; i += 16) n += d.push(w.subarray(i, i + 16)).lines.length;
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  ok(n === 1 && ms < 300, `a 60 KB frame in 16-byte segments is reassembled in ${ms.toFixed(1)} ms (<300)`);
}

async function realListener(): Promise<void> {
  console.log("\n2. the real listener");
  if (!process.env.DATABASE_URL) { console.error("  DATABASE_URL must be set for part 2 (the real listener); failing rather than skipping."); process.exit(1); }
  const port = await freePort();
  const base = mkdtempSync(join(tmpdir(), "exsiem-octet-"));
  Object.assign(process.env, {
    SYSLOG_PORT: String(port), SYSLOG_TCP_PORT: String(port), INGEST_SPOOL_DIR: join(base, "spool"),
    EXSIEM_LOG_DIR: join(base, "logs"), EXSIEM_OFFLINE: "true", LOG_LEVEL: "error",
  });
  const pg = (await import("pg")).default;
  const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
  const stored = async (marker: string) => Number((await pool.query(`SELECT count(*)::int AS n FROM security_logs WHERE message LIKE $1`, [`%${marker}%`])).rows[0].n);
  const sys = await import("../server/syslogServer");
  const { batchLogWriter } = await import("../server/batchLogWriter");
  batchLogWriter.start();               // as server/index.ts does at boot
  sys.startSyslogServer();
  for (let i = 0; i < 100 && sys.getSyslogListenerState().down.length > 0; i++) await sleep(100);
  const run = Date.now().toString(36);
  const O = `octet-${run}`, L = `lf-${run}`;
  const send = (buf: Buffer) => new Promise<void>((res) => {
    const s = net.createConnection({ host: "127.0.0.1", port }, () => {
      // Two writes that cut a frame in half, as a real sender's segments do.
      const cut = Math.floor(buf.length / 2) + 3;
      s.write(buf.subarray(0, cut), () => setTimeout(() => s.end(buf.subarray(cut), () => res()), 50));
    });
    s.once("error", () => res());
  });
  const ts = new Date().toISOString();
  await send(Buffer.concat(Array.from({ length: 20 }, (_, i) => frame(`<14>1 ${ts} octet-host app 1 - - ${O} n=${i} end`))));
  await send(Buffer.from(Array.from({ length: 5 }, (_, i) => `<14>1 ${ts} lf-host app 1 - - ${L} n=${i} end\n`).join("")));
  const t0 = Date.now();
  while (Date.now() - t0 < 60_000 && ((await stored(O)) < 20 || (await stored(L)) < 5)) await sleep(500);
  const nO = await stored(O), nL = await stored(L);
  ok(nO === 20, `20 octet-counted frames sent on one connection are stored  [${nO}/20]`);
  ok(nL === 5, `newline-framed lines on another connection still are  [${nL}/5]`);
  await pool.query(`DELETE FROM security_logs WHERE message LIKE $1 OR message LIKE $2`, [`%${O}%`, `%${L}%`]);
  await pool.end();
  try { rmSync(base, { recursive: true, force: true }); } catch { /* best effort */ }
}

await realListener();
console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
