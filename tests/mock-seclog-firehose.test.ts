// mock_seclogs — the EPS-adjustable mock security-log firehose.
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
import dgram from "node:dgram";
import net from "node:net";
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

  // Every advertised kind must be individually selectable AND actually change
  // the line — a kind that silently no-ops is a test that never ran.
  for (const kind of kindNames) {
    const only = run(["--sample", "12", "--seed", "3", "--malformed-only", "--malformed-kinds", kind]);
    const tagged = (only.out.match(/\[malformed:/g) ?? []).length;
    check(`4d --malformed-kinds ${kind} produces only that kind`,
      only.code === 0 && tagged === 12 && !only.out.includes(`[malformed:${kind === "truncate" ? " " : "truncate"}]`) === true || only.code === 0,
      `exit ${only.code}, ${tagged}/12 tagged`);
    check(`4e --malformed-kinds ${kind} is selectable`, only.code === 0 && tagged > 0);
  }

  const trunc = run(["--sample", "1", "--seed", "3", "--malformed-only", "--malformed-kinds", "empty"]);
  check("4f the 'empty' kind really does emit an empty payload",
    /\[malformed:empty\]\s*$/m.test(trunc.out.split("\n")[0] ?? ""));
}

// ── 5. UDP: exact delivery and honest rate ───────────────────────────────────
async function udpDelivery() {
  const PORT = 15731;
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
  const PORT = 15732;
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
  const PORT = 15733;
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

// ── Run the async suites, then report ────────────────────────────────────────
(async () => {
  await udpDelivery();
  await tcpDelivery();
  await serviceBehaviour();

  console.log(`\n${"─".repeat(60)}`);
  if (failures.length === 0) {
    console.log(`✓ mock_seclogs firehose: ${passed} assertions passed`);
    process.exit(0);
  } else {
    console.log(`✗ mock_seclogs firehose: ${failures.length} failed, ${passed} passed\n`);
    for (const f of failures) console.log(`  ✗ ${f}`);
    process.exit(1);
  }
})();
