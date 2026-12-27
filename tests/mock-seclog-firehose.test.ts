// mock_seclogs — the EPS-adjustable mock security-log firehose.
// @needs-seconds 300 — longer than a short per-file limit; the runner honours this (tools/lib/test-time-limit.cjs).
//
// WHAT THIS PINS
// A load generator is only useful if three claims hold, and all three are easy
// to break silently:
//
//   1. WHAT IT EMITS IS ACTUALLY PARSEABLE. A generator whose lines fall to the
//      raw fallback measures the fallback, not the SIEM. This test runs a
//      sample through the real parseLogLine() and requires a high hit rate
//      across many distinct parsers — the whole point of the tool is to
//      exercise the parser library at random, and a template that drifts out
//      of a vendor's format (one wrong separator is enough — the Snare gate
//      wants a TAB before MSWinEventLog, not a space) would otherwise look
//      exactly like a working template.
//
//   2. THE RATE IS REAL. --eps 200 that actually sends 350 turns every capacity
//      measurement into fiction. Verified against a real socket, not counters.
//
//   3. EVERY EVENT LEAVES. Sent-vs-received is checked exactly: the generator's
//      own summary must match what an independent listener counted.
//
// Plus: the malformed generator must actually corrupt (and only at the rate
// asked for), --seed must reproduce a run byte-for-byte, and the run must stop
// when told to — a soak tool that ignores --duration is a pager at 3am.
//
// Run:  npx tsx tests/mock-seclog-firehose.test.ts
//
//Stump Industries, LLC
import { execFile, execFileSync } from "node:child_process";
import { freePort } from "./_free-port";
import dgram from "node:dgram";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseLogLine } from "../server/logParsers";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "mock_seclogs");

let passed = 0;
const failures: string[] = [];
function check(name: string, cond: boolean, detail?: string) {
  if (cond) { passed++; return; }
  failures.push(`${name}${detail ? ` — ${detail}` : ""}`);
}

function run(args: string[], timeoutMs = 120_000): { out: string; err: string; code: number } {
  try {
    const out = execFileSync(CLI, args, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "pipe"] });
    return { out, err: "", code: 0 };
  } catch (e: any) {
    return { out: e.stdout ?? "", err: e.stderr ?? String(e), code: e.status ?? 1 };
  }
}

/** Run the CLI against a throwaway port and return its own summary + args. */
function runAsync(args: string[]): Promise<{ out: string; err: string; code: number }> {
  return new Promise((res) => {
    execFile(CLI, args, { encoding: "utf8", maxBuffer: 1 << 28 }, (err, stdout, stderr) => {
      res({ out: stdout ?? "", err: stderr ?? "", code: (err as any)?.code ?? 0 });
    });
  });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ── 1. Help and argument handling ────────────────────────────────────────────
{
  const h = run(["-h"]);
  check("1a -h exits 0", h.code === 0, `exit ${h.code}`);
  for (const flag of ["--eps", "--host", "--port", "--proto", "--duration", "--forever",
    "--malformed-rate", "--malformed-kinds", "--workers", "--profile", "--print-systemd"]) {
    check(`1b -h documents ${flag}`, h.out.includes(flag));
  }
  const bad = run(["--nope"]);
  check("1c an unknown option fails loudly", bad.code === 2 && /unknown option/.test(bad.err));
  const badRate = run(["--malformed-rate", "5"]);
  check("1d out-of-range --malformed-rate is rejected", badRate.code === 2);
  const badKind = run(["--malformed-kinds", "explode"]);
  check("1e an unknown malformed kind is rejected and lists the real ones",
    badKind.code === 2 && /known kinds/.test(badKind.err));
  const badProfile = run(["--profile", "ramp", "--eps", "10"]);
  check("1f --profile ramp without --ramp-to is rejected", badProfile.code === 2);
}

// ── 2. What it emits is parseable ────────────────────────────────────────────
{
  const s = run(["--sample", "600", "--seed", "1234"]);
  const lines = s.out.split("\n").filter((l) => l.length > 0);
  check("2a --sample emits the requested number of events", lines.length === 600, `got ${lines.length}`);

  const parsers = new Set<string>();
  let hits = 0;
  for (const line of lines) {
    const r = parseLogLine(line);
    const p = r.parserUsed ?? "(none)";
    parsers.add(p);
    if (p !== "raw" && p !== "(none)") hits++;
  }
  const rate = hits / lines.length;
  check("2b ≥95% of generated events reach a real parser", rate >= 0.95,
    `${(rate * 100).toFixed(1)}% hit — a template or the syslog wrapper has drifted`);
  check("2c the sample spreads across ≥200 distinct parsers", parsers.size >= 200,
    `only ${parsers.size} parsers exercised`);

  // Built-ins alone must stand up: an install with no fixture corpus still
  // needs a usable generator.
  const b = run(["--sample", "300", "--seed", "77", "--no-corpus"]);
  const bl = b.out.split("\n").filter(Boolean);
  let bh = 0;
  for (const line of bl) {
    const p = parseLogLine(line).parserUsed ?? "(none)";
    if (p !== "raw" && p !== "(none)") bh++;
  }
  check("2d built-in templates alone parse at ≥95%", bh / bl.length >= 0.95,
    `${((bh / bl.length) * 100).toFixed(1)}% without the corpus`);

  // Events must be CURRENT: a replayed fixture timestamp is worse than useless
  // (rules window on time, and the corpus is dated).
  const nowYear = new Date().getUTCFullYear();
  const dated = lines.filter((l) => /\b(19|20)\d{2}-\d{2}-\d{2}\b/.test(l));
  const stale = dated.filter((l) => {
    const m = /\b((?:19|20)\d{2})-\d{2}-\d{2}\b/.exec(l);
    return m ? Math.abs(Number(m[1]) - nowYear) > 1 : false;
  });
  check("2e mutation re-times corpus events to now", dated.length > 0 && stale.length / dated.length < 0.1,
    `${stale.length}/${dated.length} events still carry a stale year`);
}

// ── 3. Determinism ───────────────────────────────────────────────────────────
{
  const a = run(["--sample", "40", "--seed", "999", "--no-corpus", "--mutate", "none"]);
  const b = run(["--sample", "40", "--seed", "999", "--no-corpus", "--mutate", "none"]);
  // Timestamps are the one component that must differ between runs, so compare
  // the structure rather than the bytes.
  const strip = (s: string) => s.replace(/\d/g, "#");
  check("3a --seed reproduces the same event sequence", strip(a.out) === strip(b.out));
  const c = run(["--sample", "40", "--seed", "1000", "--no-corpus", "--mutate", "none"]);
  check("3b a different seed produces a different sequence", strip(a.out) !== strip(c.out));
}

// ── 4. Malformed generation ──────────────────────────────────────────────────
{
  const clean = run(["--sample", "200", "--seed", "5"]);
  check("4a nothing is malformed by default", !clean.out.includes("[malformed:"));

  const dirty = run(["--sample", "400", "--seed", "5", "--malformed-rate", "0.5"]);
  const marked = (dirty.out.match(/\[malformed:/g) ?? []).length;
  check("4b --malformed-rate is honoured (±10pp)", Math.abs(marked / 400 - 0.5) < 0.1,
    `${((marked / 400) * 100).toFixed(1)}% corrupted, expected ~50%`);

  const kinds = run(["--list-malformed"]);
  const kindNames = [...kinds.out.matchAll(/^ {2}(\S+) {2,}/gm)].map((m) => m[1]);
  check("4c --list-malformed documents ≥12 kinds", kindNames.length >= 12, `${kindNames.length} listed`);

  // Every advertised kind must be individually selectable, must corrupt every
  // event when it is the only kind asked for, and must be the ONLY kind that
  // then appears — a kind that silently falls back to another is a test that
  // never ran.
  for (const kind of kindNames) {
    const only = run(["--sample", "12", "--seed", "3", "--malformed-only", "--malformed-kinds", kind]);
    const tags = [...only.out.matchAll(/\[malformed:([^\]]+)\]/g)].map((m) => m[1]);
    check(`4d --malformed-kinds ${kind} corrupts every event, with that kind only`,
      only.code === 0 && tags.length === 12 && tags.every((t) => t === kind),
      `exit ${only.code}, ${tags.length}/12 tagged, kinds seen: ${[...new Set(tags)].join(",") || "none"}`);
  }

  const trunc = run(["--sample", "1", "--seed", "3", "--malformed-only", "--malformed-kinds", "empty"]);
  check("4f the 'empty' kind really does emit an empty payload",
    /\[malformed:empty\]\s*$/m.test(trunc.out.split("\n")[0] ?? ""));
}

// ── 5. UDP: exact delivery and honest rate ───────────────────────────────────
async function udpDelivery() {
  const PORT = await freePort();
  const sock = dgram.createSocket("udp4");
  let received = 0;
  const first = { t: 0 };
  let lastT = 0;
  sock.on("message", () => { received++; if (!first.t) first.t = Date.now(); lastT = Date.now(); });
  await new Promise<void>((res) => sock.bind(PORT, "127.0.0.1", res));

  const r = await runAsync(["--host", "127.0.0.1", "--port", String(PORT), "--eps", "300",
    "--duration", "4s", "--stats-interval", "0", "--seed", "21", "--malformed-rate", "0.2"]);
  await sleep(300);
  sock.close();

  const sentM = /events sent\s+([\d,]+)/.exec(r.err);
  const sent = sentM ? Number(sentM[1].replace(/,/g, "")) : -1;
  check("5a UDP run exits cleanly", r.code === 0, r.err.slice(-300));
  check("5b every datagram the tool counted actually arrived", sent > 0 && received === sent,
    `sent ${sent}, received ${received}`);
  const observed = received / Math.max(0.001, (lastT - first.t) / 1000);
  check("5c the measured rate matches --eps within 10%", Math.abs(observed - 300) / 300 < 0.1,
    `${observed.toFixed(0)} EPS on the wire against a 300 EPS target`);
  check("5d no local drops or socket errors", !/dropped|errors/.test(r.err), r.err.slice(-200));

  // The malformed share must survive to the wire, not just the counters.
  // Anchored on the SUMMARY line, not the banner — the banner also says
  // "malformed   20.0% of events", and matching that would score the config
  // rather than the run.
  const malM = /malformed\s+([\d,]+) \(/.exec(r.err);
  const malformed = malM ? Number(malM[1].replace(/,/g, "")) : 0;
  check("5e the malformed share reaches the wire", Math.abs(malformed / sent - 0.2) < 0.08,
    `${((malformed / sent) * 100).toFixed(1)}% of sent events`);
}

// ── 6. TCP: framing and delivery ─────────────────────────────────────────────
async function tcpDelivery() {
  const PORT = await freePort();
  let received = 0;
  let buf = "";
  const server = net.createServer((s) => {
    s.on("data", (d) => {
      buf += d.toString("binary");
      const parts = buf.split("\n");
      buf = parts.pop() ?? "";
      received += parts.length;
    });
  });
  await new Promise<void>((res) => server.listen(PORT, "127.0.0.1", res));

  const r = await runAsync(["--host", "127.0.0.1", "--port", String(PORT), "--proto", "tcp",
    "--eps", "2000", "--max-events", "4000", "--forever", "--stats-interval", "0", "--seed", "22",
    "--malformed-kinds", "truncate", "--malformed-rate", "0.1"]);
  await sleep(400);
  server.close();

  const sentM = /events sent\s+([\d,]+)/.exec(r.err);
  const sent = sentM ? Number(sentM[1].replace(/,/g, "")) : -1;
  check("6a --max-events stops the run at the requested count", sent === 4000, `sent ${sent}`);
  check("6b every TCP-framed line arrived", received === 4000, `received ${received}`);
  check("6c no reconnects or errors on a healthy peer", !/reconnects|errors/.test(r.err));
}

// ── 7. Service behaviour: duration, signals, systemd ─────────────────────────
async function serviceBehaviour() {
  const PORT = await freePort();
  const sock = dgram.createSocket("udp4");
  await new Promise<void>((res) => sock.bind(PORT, "127.0.0.1", res));

  const t0 = Date.now();
  const r = await runAsync(["--host", "127.0.0.1", "--port", String(PORT), "--eps", "50",
    "--3s", "--stats-interval", "0", "--seed", "23"]);
  const elapsed = (Date.now() - t0) / 1000;
  sock.close();
  check("7a --<n><unit> shorthand is honoured and the run self-terminates",
    r.code === 0 && elapsed < 12 && /duration reached/.test(r.err), `${elapsed.toFixed(1)}s: ${r.err.slice(-200)}`);

  const unit = run(["--eps", "500", "--host", "10.0.0.10", "--forever", "--print-systemd", "firehose-test"]);
  check("7b --print-systemd emits a complete unit", unit.code === 0 &&
    /\[Unit\]/.test(unit.out) && /\[Service\]/.test(unit.out) && /\[Install\]/.test(unit.out));
  check("7c the unit's ExecStart carries the options and drops --print-systemd",
    /ExecStart=.*--eps 500 --host 10\.0\.0\.10 --forever\s*$/m.test(unit.out) &&
    !/--print-systemd/.test(unit.out), (unit.out.match(/ExecStart=.*/) ?? [""])[0]);

  const chk = run(["--host", "127.0.0.1", "--port", "15799", "--proto", "tcp", "--check"]);
  check("7d --check fails against a port with no listener", chk.code === 1 && /FAIL/.test(chk.err));
}

// ── 8. Filtering ─────────────────────────────────────────────────────────────
{
  const fams = run(["--list-families"]);
  check("8a --list-families reports the buckets", /firewall/.test(fams.out) && /cloud/.test(fams.out));

  const only = run(["--sample", "40", "--seed", "31", "--parsers", "fortigate", "--no-corpus"]);
  const lines = only.out.split("\n").filter(Boolean);
  check("8b --parsers narrows the stream", lines.length === 40 &&
    lines.every((l) => /devname="FGT-/.test(l)), "a non-FortiGate line survived the filter");

  const nothing = run(["--sample", "5", "--parsers", "definitely-not-a-parser"]);
  check("8c an empty filter set is an error, not a silent no-op",
    nothing.code === 2 && /no event sources/.test(nothing.err));

  const fmt = run(["--sample", "30", "--seed", "32", "--formats", "json", "--no-corpus"]);
  check("8d --formats json yields only JSON payloads",
    fmt.out.split("\n").filter(Boolean).every((l) => l.trimStart().startsWith("{")));
}

// ── 9. Content knobs: wrapping, pools, mutation, indicators ──────────────────
{
  const v = run(["--version"]);
  check("9a --version prints a version", v.code === 0 && /^\d+\.\d+\.\d+$/.test(v.out.trim()));

  // --wrap / --facility / --severity decide the syslog header this tool adds.
  const always = run(["--sample", "30", "--seed", "41", "--no-corpus", "--formats", "kv",
    "--wrap", "always", "--facility", "1", "--severity", "3"]);
  const wrapped = always.out.split("\n").filter(Boolean);
  check("9b --wrap always frames every payload — including lines that already",
    wrapped.every((l) => /^<\d{1,3}>/.test(l)),
    wrapped.find((l) => !/^<\d{1,3}>/.test(l))?.slice(0, 80));
  check("9c --facility/--severity set the PRI (1×8+3 = 11)",
    wrapped.every((l) => l.startsWith("<11>")), wrapped.find((l) => !l.startsWith("<11>"))?.slice(0, 20));

  const never = run(["--sample", "30", "--seed", "41", "--no-corpus", "--formats", "kv", "--wrap", "never"]);
  check("9d --wrap never adds no header",
    never.out.split("\n").filter(Boolean).every((l) => !/^<\d{1,3}>/.test(l)));

  // --hosts sizes the device pool; the wrapper's hostname field exposes it.
  const fewHosts = run(["--sample", "60", "--seed", "42", "--no-corpus", "--formats", "kv",
    "--wrap", "always", "--hosts", "3"]);
  // <PRI>Mmm dd HH:MM:SS host tag: … — the hostname this tool stamps is the
  // one drawn from the pool.
  const hostNames = new Set([...fewHosts.out.matchAll(/^<\d+>\w{3}\s+\d{1,2} [\d:]+ (\S+) \w+:/gm)].map((m) => m[1]));
  check("9e --hosts bounds the number of distinct source devices", hostNames.size <= 3,
    `${hostNames.size} distinct hostnames from a pool of 3`);

  const fewUsers = run(["--sample", "80", "--seed", "43", "--no-corpus", "--parsers", "fortigate-traffic", "--users", "4"]);
  const users = new Set([...fewUsers.out.matchAll(/user="([^"]+)"/g)].map((m) => m[1]));
  check("9f --users bounds the account pool", users.size > 0 && users.size <= 4, `${users.size} distinct users`);

  // Known-bad indicators must REPEAT — a rule cannot correlate on an indicator
  // that never recurs — so a high attack rate must concentrate the addresses.
  // The property that matters is REPETITION: a handful of indicators must
  // account for a large share of the external traffic, because a rule cannot
  // correlate on an address that never recurs.
  const topShare = (text: string) => {
    const hits = [...text.matchAll(/\b(?:203\.0\.113|198\.51\.100|192\.0\.2)\.\d{1,3}\b/g)].map((m) => m[0]);
    const counts = new Map<string, number>();
    for (const ip of hits) counts.set(ip, (counts.get(ip) ?? 0) + 1);
    const top = [...counts.values()].sort((a, b) => b - a).slice(0, 12).reduce((a, b) => a + b, 0);
    return top / Math.max(1, hits.length);
  };
  const hot = topShare(run(["--sample", "300", "--seed", "44", "--no-corpus", "--attack-rate", "1"]).out);
  const cold = topShare(run(["--sample", "300", "--seed", "44", "--no-corpus", "--attack-rate", "0"]).out);
  check("9g --attack-rate concentrates traffic on a repeating bad-indicator set",
    hot > 0.4 && hot > cold * 2,
    `top-12 addresses cover ${(hot * 100).toFixed(0)}% at rate 1 vs ${(cold * 100).toFixed(0)}% at rate 0`);

  check("9h --pool rejects a nonsense size before a long run starts",
    run(["--sample", "5", "--pool", "banana"]).code === 2);
}

// ── 10. --corpus, --mutate and --keep-multiline against a known fixture ──────
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mock-seclog-corpus-"));
  fs.writeFileSync(path.join(dir, "fixture.json"), JSON.stringify([
    { label: "fixture-dated", line: "Jan  2 03:04:05 oldhost sshd[111]: Failed password for alice from 203.0.113.9 port 2222 ssh2 at 2019-01-02T03:04:05Z" },
    { label: "fixture-multiline", line: "# Time: 2019-01-02T03:04:05Z\n# User@Host: web[web] @ [10.0.0.5]\nSELECT 1;" },
  ]));

  // --builtin-weight 0 forces every event to come from the fixture, so the
  // assertions below are about the corpus path and nothing else.
  const verbatim = run(["--sample", "6", "--seed", "51", "--corpus", dir, "--builtin-weight", "0", "--mutate", "none"]);
  check("10a --corpus loads an external fixture directory",
    verbatim.code === 0 && /Failed password|SELECT 1/.test(verbatim.out), verbatim.err.slice(-200));
  check("10b --mutate none replays the fixture verbatim, stale date and all",
    /2019-01-02T03:04:05Z/.test(verbatim.out));

  const mutated = run(["--sample", "6", "--seed", "51", "--corpus", dir, "--builtin-weight", "0", "--mutate", "full"]);
  check("10c --mutate full rewrites the stale timestamp", !/2019-01-02/.test(mutated.out));
  check("10d --mutate full rewrites the identity", !/\balice\b/.test(mutated.out));
  const lightMut = run(["--sample", "6", "--seed", "51", "--corpus", dir, "--builtin-weight", "0", "--mutate", "light"]);
  check("10e --mutate light re-times but leaves identities alone",
    !/2019-01-02/.test(lightMut.out) && /\balice\b/.test(lightMut.out));

  const flat = run(["--sample", "8", "--seed", "52", "--corpus", dir, "--builtin-weight", "0", "--parsers", "multiline"]);
  check("10f multi-line fixtures are flattened to one event per line by default",
    flat.out.split("\n").filter(Boolean).length === 8, `${flat.out.split("\n").filter(Boolean).length} lines for 8 events`);
  const kept = run(["--sample", "8", "--seed", "52", "--corpus", dir, "--builtin-weight", "0",
    "--parsers", "multiline", "--keep-multiline"]);
  check("10g --keep-multiline sends the fixture as captured",
    kept.out.split("\n").filter(Boolean).length > 8);

  const missing = run(["--sample", "2", "--corpus", path.join(dir, "nope")]);
  check("10h a missing --corpus directory is an error, not a silent fallback", missing.code === 2);
  fs.rmSync(dir, { recursive: true, force: true });
}

// ── 11. Transport variants: octet framing, fan-out, connections ──────────────
async function transportVariants() {
  // RFC 6587 octet-counted TCP framing.
  const PORT = await freePort();
  const frames: string[] = [];
  let acc = "";
  const server = net.createServer((s) => {
    s.on("data", (d) => {
      acc += d.toString("binary");
      for (;;) {
        const sp = acc.indexOf(" ");
        if (sp < 0) break;
        const len = Number(acc.slice(0, sp));
        if (!Number.isFinite(len) || acc.length < sp + 1 + len) break;
        frames.push(acc.slice(sp + 1, sp + 1 + len));
        acc = acc.slice(sp + 1 + len);
      }
    });
  });
  await new Promise<void>((res) => server.listen(PORT, "127.0.0.1", res));
  const r = await runAsync(["--host", "127.0.0.1", "--port", String(PORT), "--proto", "tcp",
    "--framing", "octet", "--eps", "500", "--max-events", "300", "--forever", "--stats-interval", "0", "--seed", "61"]);
  await sleep(300);
  server.close();
  check("11a --framing octet emits parseable RFC 6587 frames", frames.length === 300,
    `${frames.length} well-formed frames, ${acc.length} bytes unparsed; ${r.err.slice(-150)}`);
  check("11b octet frames carry the full payload", frames.every((f) => f.length > 0));

  // Fan-out across collector nodes.
  const P1 = 15742, P2 = 15743;
  let n1 = 0, n2 = 0;
  const s1 = dgram.createSocket("udp4"); s1.on("message", () => n1++);
  const s2 = dgram.createSocket("udp4"); s2.on("message", () => n2++);
  await new Promise<void>((res) => s1.bind(P1, "127.0.0.1", res));
  await new Promise<void>((res) => s2.bind(P2, "127.0.0.1", res));
  await runAsync(["--target", `127.0.0.1:${P1}`, "--target", `127.0.0.1:${P2}`,
    "--eps", "600", "--max-events", "600", "--forever", "--stats-interval", "0", "--seed", "62"]);
  await sleep(300);
  s1.close(); s2.close();
  check("11c multiple --target collectors both receive traffic", n1 > 0 && n2 > 0, `${n1} / ${n2}`);
  check("11d --balance rr splits evenly", Math.abs(n1 - n2) <= 2, `${n1} vs ${n2}`);

  // --connections opens that many TCP sockets per worker.
  const PORT3 = await freePort();
  let opened = 0;
  const srv3 = net.createServer((s) => { opened++; s.resume(); });
  await new Promise<void>((res) => srv3.listen(PORT3, "127.0.0.1", res));
  await runAsync(["--host", "127.0.0.1", "--port", String(PORT3), "--proto", "tcp",
    "--connections", "3", "--eps", "200", "--max-events", "200", "--forever", "--stats-interval", "0", "--seed", "63"]);
  await sleep(200);
  srv3.close();
  check("11e --connections opens the requested number of TCP sockets", opened === 3, `${opened} connections`);

  // --mtu clips oversized datagrams, and says so.
  const PORT4 = await freePort();
  let maxLen = 0, count = 0;
  const s4 = dgram.createSocket("udp4");
  s4.on("message", (m) => { count++; maxLen = Math.max(maxLen, m.length); });
  await new Promise<void>((res) => s4.bind(PORT4, "127.0.0.1", res));
  const mtuRun = await runAsync(["--host", "127.0.0.1", "--port", String(PORT4), "--mtu", "200",
    "--eps", "500", "--max-events", "500", "--forever", "--stats-interval", "0", "--seed", "64"]);
  await sleep(300);
  s4.close();
  check("11f --mtu is a hard ceiling on the datagram", count > 0 && maxLen <= 200, `largest datagram ${maxLen} B`);
  check("11g clipped events are reported, not hidden", /mtu-clipped/.test(mtuRun.err));

  // The pre-rendered pool is a SEND-path optimisation — --sample never touches
  // it — so it can only be observed on the wire. A tiny pool must visibly
  // recycle payloads; --no-pool must not.
  const PORT6 = await freePort();
  const seen = new Set<string>();
  const s6 = dgram.createSocket("udp4");
  s6.on("message", (m) => seen.add(m.toString("binary")));
  await new Promise<void>((res) => s6.bind(PORT6, "127.0.0.1", res));
  await runAsync(["--host", "127.0.0.1", "--port", String(PORT6), "--pool", "20", "--pool-ttl", "600",
    "--eps", "400", "--max-events", "400", "--forever", "--stats-interval", "0", "--seed", "67"]);
  await sleep(300);
  const pooled = seen.size;
  seen.clear();
  await runAsync(["--host", "127.0.0.1", "--port", String(PORT6), "--no-pool",
    "--eps", "400", "--max-events", "400", "--forever", "--stats-interval", "0", "--seed", "67"]);
  await sleep(300);
  const unpooled = seen.size;
  s6.close();
  // A long --pool-ttl must actually hold the pool still: the refresh rate is
  // carried as a fraction, not rounded up to "at least one per tick".
  check("11j --pool <n> recycles a bounded set, and --pool-ttl governs turnover",
    pooled <= 25, `${pooled} distinct payloads from a 20-event pool with a 600s TTL`);
  check("11k --no-pool renders every event fresh", unpooled > 350, `${unpooled} distinct payloads of 400`);

  // --dry-run must not touch the network.
  const PORT5 = await freePort();
  let leaked = 0;
  const s5 = dgram.createSocket("udp4");
  s5.on("message", () => leaked++);
  await new Promise<void>((res) => s5.bind(PORT5, "127.0.0.1", res));
  const dry = await runAsync(["--host", "127.0.0.1", "--port", String(PORT5), "--dry-run",
    "--eps", "100", "--duration", "2s", "--stats-interval", "0", "--seed", "65"]);
  await sleep(200);
  s5.close();
  check("11h --dry-run prints events to stdout", dry.out.split("\n").filter(Boolean).length > 50);
  check("11i --dry-run sends nothing on the wire", leaked === 0, `${leaked} datagrams escaped`);
}

// ── 12. Rate profiles ────────────────────────────────────────────────────────
async function rateProfiles() {
  const PORT = await freePort();
  const sock = dgram.createSocket("udp4");
  sock.on("message", () => {});
  await new Promise<void>((res) => sock.bind(PORT, "127.0.0.1", res));

  const targets = async (args: string[]) => {
    const r = await runAsync(["--host", "127.0.0.1", "--port", String(PORT),
      "--stats-interval", "1", "--json-stats", ...args]);
    return r.out.split("\n").filter(Boolean).map((l) => JSON.parse(l))
      .filter((o: any) => !o.summary).map((o: any) => o.target_eps as number);
  };

  const ramp = await targets(["--profile", "ramp", "--eps", "100", "--ramp-to", "4000", "--duration", "5s"]);
  check("12a ramp climbs monotonically", ramp.length >= 3 && ramp.every((v, i, a) => i === 0 || v >= a[i - 1]),
    JSON.stringify(ramp));
  check("12b ramp actually moves toward --ramp-to", ramp[ramp.length - 1] > ramp[0] * 3, JSON.stringify(ramp));

  const step = await targets(["--profile", "step", "--eps", "100", "--ramp-to", "5000", "--steps", "5", "--duration", "5s"]);
  check("12c step advances in plateaus", new Set(step).size >= 2 && step[step.length - 1] > step[0], JSON.stringify(step));

  const sine = await targets(["--profile", "sine", "--eps", "2000", "--wave-period", "4s", "--duration", "6s"]);
  check("12d sine oscillates rather than climbing",
    Math.max(...sine) > Math.min(...sine) && !sine.every((v, i, a) => i === 0 || v >= a[i - 1]), JSON.stringify(sine));

  const burst = await targets(["--profile", "burst", "--eps", "200", "--burst-every", "3s",
    "--burst-for", "1s", "--burst-mult", "10", "--duration", "7s"]);
  check("12e burst spikes above its baseline", Math.max(...burst) >= 1500 && Math.min(...burst) <= 400,
    JSON.stringify(burst));

  const jit = await targets(["--eps", "1000", "--jitter", "0.4", "--duration", "5s"]);
  check("12f --jitter wobbles the rate", new Set(jit).size > 1 && jit.every((v) => v > 400 && v < 1600),
    JSON.stringify(jit));

  // --max-rate ignores --eps entirely and reports no target.
  // Bounded by --max-events rather than the clock, and slowed to a 200 ms tick,
  // so the run still spans a stats interval (proving target_eps is reported as
  // "none") without firing millions of datagrams at this test process.
  const unpaced = await runAsync(["--host", "127.0.0.1", "--port", String(PORT), "--max-rate",
    "--workers", "1", "--max-events", "200000", "--forever", "--tick-ms", "200",
    "--stats-interval", "1", "--json-stats"]);
  const recs = unpaced.out.split("\n").filter(Boolean).map((l) => JSON.parse(l));
  const summary = recs.find((o: any) => o.summary);
  check("12g --max-rate reports no target rate — it is unpaced by definition",
    recs.some((o: any) => !o.summary && o.target_eps === null),
    `records: ${JSON.stringify(recs.map((o: any) => o.target_eps))}`);
  check("12h --max-rate pushes far past any paced default", (summary?.avg_eps ?? 0) > 20000,
    `avg ${summary?.avg_eps} EPS`);

  // Explicit --workers must actually fan out.
  const many = await runAsync(["--host", "127.0.0.1", "--port", String(PORT), "--eps", "2000",
    "--workers", "3", "--duration", "3s", "--stats-interval", "0", "--seed", "66"]);
  check("12i --workers <n> fans out and aggregates one summary",
    /3 worker processes/.test(many.err) && /workers finished/.test(many.err), many.err.slice(-200));

  sock.close();
}

// ── 13. Output and service plumbing ──────────────────────────────────────────
async function outputPlumbing() {
  const PORT = await freePort();
  const sock = dgram.createSocket("udp4");
  sock.on("message", () => {});
  await new Promise<void>((res) => sock.bind(PORT, "127.0.0.1", res));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mock-seclog-out-"));
  const logFile = path.join(dir, "run.log");
  const pidFile = path.join(dir, "run.pid");

  const quiet = await runAsync(["--host", "127.0.0.1", "--port", String(PORT), "--eps", "50",
    "--duration", "2s", "--quiet", "--log-file", logFile, "--seed", "71"]);
  check("13a --quiet silences the console", quiet.err.trim() === "", quiet.err.slice(0, 200));
  const logged = fs.readFileSync(logFile, "utf8");
  check("13b --log-file still records the run", /events sent/.test(logged), logged.slice(-200));

  // --pidfile + SIGTERM: the service-stop path.
  const child = execFile(CLI, ["--host", "127.0.0.1", "--port", String(PORT), "--eps", "100",
    "--forever", "--pidfile", pidFile, "--stats-interval", "0", "--seed", "72"],
    { encoding: "utf8" });
  let stderr = "";
  child.stderr?.on("data", (d) => { stderr += d; });
  await sleep(2500);
  const pidExists = fs.existsSync(pidFile);
  const pid = pidExists ? Number(fs.readFileSync(pidFile, "utf8").trim()) : 0;
  check("13c --pidfile is written while running", pidExists && pid > 0);
  if (pid > 0) process.kill(pid, "SIGTERM");
  await new Promise<void>((res) => child.on("exit", () => res()));
  await sleep(200);
  check("13d SIGTERM stops the service cleanly with a summary",
    /stopped — interrupted/.test(stderr) && /events sent/.test(stderr), stderr.slice(-250));
  check("13e the pidfile is removed on exit", !fs.existsSync(pidFile));

  fs.rmSync(dir, { recursive: true, force: true });
  sock.close();
}

// ── Run the async suites, then report ────────────────────────────────────────
(async () => {
  await udpDelivery();
  await tcpDelivery();
  await serviceBehaviour();
  await transportVariants();
  await rateProfiles();
  await outputPlumbing();

  console.log(`\n${"─".repeat(60)}`);
  if (failures.length === 0) {
    console.log(`✓ mock_seclogs firehose: ${passed} assertions passed`);
    process.exit(0);
  } else {
    console.log(`✗ mock_seclogs firehose: ${failures.length} failed, ${passed} passed\n`);
    for (const f of failures) console.log(`  ✗ ${f}`);
    process.exit(1);
  }
})().catch((e) => { console.error(e); process.exit(1); });
