/** ExSIEM — release regression test. */
/**
 * A process that opens the early syslog intake and does nothing else — the
 * stand-in for a server that is still starting. Driven over stdin by
 * tests/an-early-line-outlives-the-process-that-read-it.test.ts:
 *
 *   stats            print the intake's counters
 *   fork <n|all>     fork a worker that asks for the socket and the lines, and
 *                    acknowledges <n> chunks before exiting (all: every chunk)
 *   take             single process: take the socket and the lines
 *   stored           single process: say the taken lines are journaled
 *   stopper <how>    install a second stop-signal listener, as the server does
 *                    early in its start: "drain" reads the socket until it is
 *                    quiet and then leaves (server/index.ts stopWhileStarting);
 *                    "now" leaves in the turn the signal arrives in, as it did
 *   block <ms>       hold the event loop for <ms>, as loading modules does
 */
import cluster from "node:cluster";

const say = (o: unknown) => process.stdout.write(JSON.stringify(o) + "\n");

if (cluster.isPrimary) {
  const m = await import("../../server/syslogEarlyIntake");
  await m.openEarlyIntake();
  let taken: ReturnType<typeof m.takeEarlySocket> = null;
  cluster.on("message", (_w, msg: any) => { if (msg?.type === "worker-report") say(msg); });
  cluster.on("exit", (w, code) => say({ type: "worker-exit", id: w.id, code }));
  let buf = "";
  process.stdin.on("data", (d) => {
    buf += String(d);
    for (;;) {
      const nl = buf.indexOf("\n"); if (nl < 0) break;
      const [cmd, arg] = buf.slice(0, nl).trim().split(" "); buf = buf.slice(nl + 1);
      if (cmd === "stats") say({ type: "stats", ...m.getEarlyIntakeStats(), file: process.env[m.EARLY_FILE_ENV] });
      else if (cmd === "fork") cluster.fork({ ACK_CHUNKS: arg });
      else if (cmd === "take") { taken = m.takeEarlySocket(); say({ type: "taken", lines: taken?.lines.length ?? -1 }); }
      else if (cmd === "stored") { taken?.stored(); say({ type: "stored" }); }
      else if (cmd === "stopper") {
        process.on("SIGTERM", () => { if (arg === "drain") void m.drainEarlyIntake().then(() => process.exit(0)); else process.exit(0); });
        say({ type: "stopper", how: arg });
      } else if (cmd === "block") {
        say({ type: "blocking", ms: Number(arg) });
        const until = Date.now() + Number(arg);
        while (Date.now() < until) { /* the event loop is not turning */ }
        say({ type: "unblocked" });
      }
    }
  });
  say({ type: "ready", file: process.env[m.EARLY_FILE_ENV] });
} else {
  const ackAll = process.env.ACK_CHUNKS === "all";
  const limit = ackAll ? Infinity : Number(process.env.ACK_CHUNKS);
  let chunks = 0, lines = 0, socket = false, first = "", last = "";
  let done: ReturnType<typeof setTimeout> | null = null;
  process.on("message", (msg: any, handle: any) => {
    if (msg?.type === "syslog-early-socket") { socket = !!handle; return; }
    if (msg?.type !== "syslog-early-lines") return;
    chunks++; lines += msg.items.length;
    if (!first) first = msg.items[0].d;
    last = msg.items[msg.items.length - 1].d;
    if (chunks <= limit) process.send!({ type: "syslog-early-ack", n: msg.items.length });
    // A worker that goes away part-way: it has acknowledged `limit` chunks and no more.
    if (!ackAll && chunks > limit) { process.send!({ type: "worker-report", chunks, lines, socket, first, last, acked: limit }, () => process.exit(1)); return; }
    if (done) clearTimeout(done);
    done = setTimeout(() => process.send!({ type: "worker-report", chunks, lines, socket, first, last, acked: chunks }), 300);
  });
  process.send!({ type: "syslog-intake-open" });
}
