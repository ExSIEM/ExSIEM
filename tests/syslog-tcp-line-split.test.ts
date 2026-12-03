/**
 * Syslog TCP stream reassembly is linear in the bytes received.
 *
 * The TCP data handler used to do `buf += chunk; buf.split(/\r?\n/)` on every
 * chunk, re-walking the ENTIRE retained partial line each time. A client that
 * dribbles one newline-free line in 16-byte segments therefore cost O(n²) on
 * the main event loop — measured 2.2 s of CPU per connection to reach the
 * 256 KB cap, with up to 100 connections per source IP and reconnects free.
 * The listener is unauthenticated by default, and this thread also serves
 * HTTP, so a handful of source addresses stalled every tenant's API.
 *
 * splitCompleteLines() scans only the newly appended bytes. This gate pins the
 * behaviour (correctness across LF / CRLF / partial lines) AND the cost.
 */
let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

async function main() {
  const { splitCompleteLines } = await import("../server/syslogServer");
  const fs = await import("fs");
  const src = fs.readFileSync(new URL("../server/syslogServer.ts", import.meta.url), "utf8");

  console.log("\n── correctness ──");
  let r = splitCompleteLines("", "a\nb\r\nc");
  ok(JSON.stringify(r.lines) === JSON.stringify(["a", "b"]) && r.rest === "c", "LF and CRLF both terminate; trailing partial retained");
  r = splitCompleteLines("par", "tial\nnext");
  ok(JSON.stringify(r.lines) === JSON.stringify(["partial"]) && r.rest === "next", "retained tail is joined with the new chunk");
  r = splitCompleteLines("abc", "def");
  ok(r.lines.length === 0 && r.rest === "abcdef", "no newline → nothing emitted, everything retained");
  r = splitCompleteLines("abc\r", "\nxyz\n");
  ok(JSON.stringify(r.lines) === JSON.stringify(["abc", "xyz"]) && r.rest === "", "a CR retained from the previous chunk still pairs with the LF that follows");
  r = splitCompleteLines("", "\n\n");
  ok(r.lines.length === 2 && r.lines.every((l) => l === "") && r.rest === "", "empty lines are emitted (the caller filters blanks)");

  console.log("\n── cost: 16-byte segments up to the 256 KB cap ──");
  const seg = "x".repeat(16);
  const cap = 256 * 1024;
  let buf = "";
  let events = 0;
  const t0 = process.hrtime.bigint();
  while (buf.length < cap) {
    const out = splitCompleteLines(buf, seg);
    buf = out.rest;
    events++;
  }
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  // The quadratic version measured ~2200 ms here; linear is a few ms. A
  // generous bound keeps the gate stable on a slow CI runner while still
  // failing by an order of magnitude on a regression.
  ok(ms < 300, `${events} chunks reassembled in ${ms.toFixed(1)} ms (<300 ms; the re-split version took ~2200 ms)`);

  console.log("\n── the TCP handler is wired to it ──");
  const noComments = src.replace(/\/\/[^\n]*/g, "");
  const tcp = noComments.slice(noComments.indexOf("tcpServer = net.createServer("), noComments.indexOf("tcpServer.maxConnections"));
  // The handler frames through SyslogTcpFramer (RFC 6587 octet counting was
  // added beside the newline path); its newline path is what calls the split.
  const framing = fs.readFileSync(new URL("../server/syslogTcpFraming.ts", import.meta.url), "utf8").replace(/\/\/[^\n]*/g, "");
  ok(/framer\.push\(chunk\)/.test(tcp), "socket 'data' handler frames through SyslogTcpFramer");
  ok(/splitCompleteLines\(this\.partial, decoded\)/.test(framing), "…whose newline path calls splitCompleteLines(partial, decoded)");
  ok(!/\.split\(/.test(tcp) && !/partial\.split\(|\bbuf\.split\(/.test(framing), "…and nothing re-splits the whole retained buffer");

  console.log(`\n  Syslog TCP line split: ${passed} passed, ${failed} failed`);
  // End the run explicitly with the verdict as the exit code, like every other
  // test that imports server modules. This line once also worked around the
  // pg pool holding the event loop open after the last assertion — pool `min`
  // is 2 and nothing set allowExitOnIdle, so the idle connection to Postgres
  // was the one ref'd handle left (measured with a live database: 8/8 passed
  // and the file never exited; Piscina was not it, it unrefs an idle worker).
  // server/db.ts now sets allowExitOnIdle on every pool, and
  // tests/db-pool-exits-on-idle.test.ts holds that, so an importer that simply
  // returns exits too; the explicit exit here is the exit CODE, not the exit.
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
