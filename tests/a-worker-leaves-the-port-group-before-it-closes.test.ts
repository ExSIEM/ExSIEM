/** ExSIEM — release regression test. */
/**
 * A worker's own syslog socket leaves the port's group before it is closed.
 *
 * Sockets bound to one UDP port with SO_REUSEPORT share its datagrams. Closing
 * one discards what it was handed and had not read, and reading "until it is
 * quiet" cannot shut the gap between the last read and the close. On
 * 2026-12-28 `tests/the-syslog-socket-outlives-a-restart.test.ts` lost one
 * line that way — sent 9 ms after the stop signal, to a worker that was closing
 * its own socket — and the bare mechanism lost 8 of 16,668 lines over 12
 * trials.
 *
 * server/lib/udpPortGroup.ts connects the socket to a peer nobody sends from:
 * the kernel then hands it nothing more, what is queued stays readable, and
 * the lines go to the socket the workers share.
 *
 * This is the mechanism itself, on real sockets and a real stream, and the
 * rule about which socket may be detached read out of the listener's source.
 * Linux only: SO_REUSEPORT means something else on other kernels.
 *
 *   npx tsx tests/a-worker-leaves-the-port-group-before-it-closes.test.ts
 */
import dgram from "node:dgram";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { stripComments } from "./_strip-comments";
import { freePort } from "./_free-port";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const { detachFromPortGroup } = await import("../server/lib/udpPortGroup");

type Member = dgram.Socket & { got: number[]; label: string };
const member = (port: number, label: string) => new Promise<Member>((resolve) => {
  const s = dgram.createSocket({ type: "udp4", reusePort: true } as any) as Member;
  s.got = []; s.label = label;
  s.on("message", (m) => s.got.push(Number(String(m))));
  s.bind(port, "127.0.0.1", () => resolve(s));
});

/** Three sockets on one port, one sender at about four lines a millisecond; the socket it hashes to stops. */
async function trial(how: "detach" | "close"): Promise<{ sent: number; lost: number; readAfter: number; detached: boolean }> {
  const port = await freePort();
  const socks = [await member(port, "a"), await member(port, "b"), await member(port, "c")];
  const tx = dgram.createSocket("udp4");
  await new Promise<void>((r) => tx.bind(0, "127.0.0.1", () => r()));
  let n = 0, sending = true;
  const sender = (async () => { while (sending) { tx.send(String(n++), port, "127.0.0.1"); if (n % 4 === 0) await sleep(1); } })();
  await sleep(150);
  const target = socks.reduce((x, y) => (x.got.length >= y.got.length ? x : y));
  let detached = false, mark = n;
  if (how === "detach") {
    detached = await detachFromPortGroup(target);
    mark = n;
    await sleep(60);                 // what was queued is read; what is sent now goes elsewhere
  }
  target.close();
  await sleep(200);
  sending = false; await sender; await sleep(120);
  const all = new Set(socks.flatMap((s) => s.got));
  // A line already in flight when the call returned may still land on the socket: allow those.
  const readAfter = target.got.filter((x) => x > mark + 8).length;
  for (const s of socks) if (s !== target) s.close();
  tx.close();
  return { sent: n, lost: n - all.size, readAfter, detached };
}

if (process.platform !== "linux") {
  console.log("  (SO_REUSEPORT shares a port's datagrams this way on Linux only — the socket trials are skipped here)");
} else {
  console.log("\n1. A socket that leaves the group is handed nothing more, and loses nothing");
  {
    const runs: Array<Awaited<ReturnType<typeof trial>>> = [];
    for (let i = 0; i < 10; i++) runs.push(await trial("detach"));
    const sent = runs.reduce((a, r) => a + r.sent, 0), lost = runs.reduce((a, r) => a + r.lost, 0), after = runs.reduce((a, r) => a + r.readAfter, 0);
    ok(runs.every((r) => r.detached), "the kernel takes the connection every time");
    ok(after === 0, `no line sent after it left was read by it  [${after} over ${runs.length} trials]`);
    ok(lost === 0 && sent > 5_000, `and none was lost: ${sent.toLocaleString("en-US")} sent across ${runs.length} trials, each closing the socket the sender was hashed to  [${lost} lost]`);
    const control: Array<Awaited<ReturnType<typeof trial>>> = [];
    for (let i = 0; i < 10; i++) control.push(await trial("close"));
    console.log(`    for comparison, closing it without leaving first: ${control.reduce((a, r) => a + r.lost, 0)} lost of ${control.reduce((a, r) => a + r.sent, 0).toLocaleString("en-US")} over ${control.length} trials (a race: often 0)`);
  }

  console.log("\n2. What it does with a socket it cannot detach");
  {
    const unbound = dgram.createSocket("udp4");
    ok(await detachFromPortGroup(unbound, 100) === false, "an unbound socket: false, no throw");
    unbound.close();
    const port = await freePort();
    const s = await member(port, "x");
    ok(await detachFromPortGroup(s) === true && await detachFromPortGroup(s, 100) === false, "a second call on the same socket: false — it has already left");
    s.close();
    const closed = await member(await freePort(), "y");
    await new Promise<void>((r) => closed.close(() => r()));
    ok(await detachFromPortGroup(closed, 100) === false, "a closed socket: false");
  }
}

console.log("\n3. Which socket the listener detaches, and when");
{
  const src = stripComments(readFileSync(join(root, "server", "syslogServer.ts"), "utf8"));
  const leave = /export async function leaveSyslogPortGroup\(\): Promise<void> \{([\s\S]*?)\n\}/.exec(src)?.[1] ?? "";
  ok(leave.length > 100, "leaveSyslogPortGroup is there to read");
  ok(/const own = udpServer;/.test(leave) && /detachFromPortGroup\(own\)/.test(leave) && !/detachFromPortGroup\(udpAdopted\)/.test(src) && (src.match(/detachFromPortGroup\(/g) ?? []).length === 1,
    "only the socket the process bound itself is ever detached — never the one it was handed, which other processes hold");
  ok(/!cluster\.isWorker/.test(leave) && /!udpAdopted/.test(leave) && /!_ownUdp\.has\(own\)/.test(leave), "and only in a worker, while the shared socket is there to take what follows, and only a socket this process created");
  ok(/if \(!early\) _ownUdp\.add\(sock\);/.test(src), "a socket taken over from the early intake (the one the service manager may be keeping) is not marked as the process's own");
  ok(/quiet < 2/.test(leave) && /_udpRead/.test(leave), "after leaving, it is read until two turns bring nothing");
  const close = /export async function closeSyslogIntake\(\): Promise<void> \{([\s\S]*?)\n\}/.exec(src)?.[1] ?? "";
  ok(close.indexOf("await leaveSyslogPortGroup()") >= 0 && close.indexOf("await leaveSyslogPortGroup()") < close.indexOf("closeSyslogIntakeNow()"), "a stop leaves the group before it closes the socket");
  const index = stripComments(readFileSync(join(root, "server", "index.ts"), "utf8"));
  const stop = /const stopWhileStarting = \(signal: NodeJS\.Signals\) => \{([\s\S]*?)\n  \};/.exec(index)?.[1] ?? "";
  ok(stop.indexOf("leaveSyslogPortGroup()") > 0 && stop.indexOf("leaveSyslogPortGroup()") < stop.indexOf("stopSyslogServerKeepingEverything()"), "so does a stop that arrives while the process is still starting");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed > 0 ? 1 : 0);
