// Collect every ExSIEM-relevant log into one uploadable archive.
//
//     npm run logs:collect
//     → /var/log/exsiem/exsiem-logs-2026-08-07T23-55-02Z.tar.gz   (4.2MB)
//
// One command, one file, upload it. Where `npm run issue:report` produces a
// summary of what is wrong, this produces the evidence: the actual log files,
// trimmed to a time window, redacted, with a manifest saying exactly what was
// included and what was left out.
//
// WHAT GOES IN
//   00-ISSUE-REPORT.md      a freshly generated issue report, so the archive
//                           opens with the summary rather than raw logs
//   00-MANIFEST.txt         every file collected: original size, bytes kept,
//                           lines dropped, why
//   exsiem/                 ExSIEM.log, ExSIEM.error, the audit/security/
//                           performance streams, ExSIEM-health.jsonl
//   postgres/               the PostgreSQL server log(s)
//   redis/                  the Redis log(s)
//   system/                 syslog/messages, dmesg if readable
//
// BOUNDED ON PURPOSE
// /var/log/exsiem on a busy box reaches gigabytes — this container's is 1.4 GB
// with a single 481 MB file in it. An archive nobody can upload is useless, so
// each file is capped (default 25MB of its tail) and the archive as a whole is
// capped (default 200MB). Nothing is ever dropped silently: the manifest records
// every truncation, with the original size, so you always know what you are NOT
// looking at.
//
// REDACTED BY DEFAULT
// Every line passes through the same two-layer redaction as the issue report —
// by name and by shape — because this archive is built to leave the machine.
// `--raw` disables it for local-only use and the manifest records loudly that it
// was disabled.
//
// USAGE
//   npm run logs:collect                            # last 24h, redacted
//   npm run logs:collect -- --hours=2               # narrow the window
//   npm run logs:collect -- --note="what happened"  # describe the problem
//   npm run logs:collect -- --max-file-mb=100       # keep more of each file
//   npm run logs:collect -- --out=./bundle.tar.gz   # somewhere specific
//   npm run logs:collect -- --raw                   # no redaction (local only)
//
// Exit codes: 0 = archive written   2 = could not write an archive
//
//Stump Industries, LLC
import fs from "fs";
import os from "os";
import path from "path";
import { execFileSync } from "child_process";
import { fileURLToPath } from "url";
import { redact } from "./exsiem-issue-report.mjs";
import { buildReport } from "./exsiem-issue-report.mjs";
import { resolveLogDir } from "./service-health-recorder.mjs";

const MB = 1024 * 1024;

// ── What we look for ─────────────────────────────────────────────────────────
// Directories rather than exact filenames: version numbers change
// (postgresql-16-main.log → -17-), and a collector that misses the log because
// the major version moved is a collector that fails exactly when it is needed.

function sources(logDir) {
  return [
    { group: "exsiem", dir: logDir, match: /^ExSIEM.*\.(log|error|jsonl)(\.\d+)?$/i, why: "ExSIEM application logs" },
    { group: "postgres", dir: "/var/log/postgresql", match: /\.log(\.\d+)?$/, why: "PostgreSQL server log" },
    { group: "redis", dir: "/var/log/redis", match: /\.log(\.\d+)?$/, why: "Redis server log" },
    { group: "clickhouse", dir: "/var/log/clickhouse-server", match: /\.log(\.\d+)?$/, why: "ClickHouse server log" },
    { group: "system", dir: "/var/log", match: /^(syslog|messages|kern\.log|dmesg)(\.\d+)?$/, why: "system log" },
  ];
}

// Extra single files worth grabbing wherever they happen to live.
function extraFiles(logDir) {
  const out = [];
  const add = (p, group, why) => { if (p) out.push({ file: p, group, why }); };
  add(process.env.HEALTH_PG_LOG, "postgres", "PostgreSQL log (HEALTH_PG_LOG)");
  add(process.env.INGEST_SPOOL_DIR && path.join(process.env.INGEST_SPOOL_DIR, "spool.state"), "exsiem", "ingest spool state");
  // The local fallback log dir, when /var/log was not writable at some point and
  // the app wrote here instead. Easy to forget and often where the answer is.
  const local = path.join(process.cwd(), "logs");
  if (local !== logDir) {
    try {
      for (const f of fs.readdirSync(local)) {
        if (/\.(log|error|jsonl)$/i.test(f)) add(path.join(local, f), "exsiem-local", "fallback log dir (./logs)");
      }
    } catch { /* absent is the normal case */ }
  }
  return out;
}

// ── Time-window filtering ────────────────────────────────────────────────────
// Two formats matter: winston's JSON lines ({"timestamp":"YYYY-MM-DD HH:mm:ss.SSS"})
// and PostgreSQL's plain text ("2026-08-07 05:12:01.001 UTC [123] LOG: ..."). A
// line we cannot date is KEPT, never dropped — guessing wrong in the direction
// of discarding evidence is the one mistake this tool must not make.

export function lineTimestamp(line) {
  if (!line) return null;
  if (line.charCodeAt(0) === 123 /* { */) {
    const m = line.match(/"timestamp"\s*:\s*"([^"]+)"/);
    if (m) return parseLoose(m[1]);
    return null;
  }
  const m = line.match(/^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})/);
  return m ? parseLoose(m[1]) : null;
}

function parseLoose(s) {
  const m = String(s).match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/);
  if (!m) return null;
  const [, y, mo, d, h, mi, sec] = m.map(Number);
  const t = new Date(y, mo - 1, d, h, mi, sec).getTime();
  return Number.isFinite(t) ? t : null;
}

// Read the tail of a file, keep lines inside the window, redact them.
// Returns the text plus an honest account of what was dropped and why.
export function collectFile(file, { sinceMs, maxBytes, doRedact = true }) {
  const stat = (() => { try { return fs.statSync(file); } catch (e) { return { error: e?.code ?? String(e) }; } })();
  if (stat.error) return { error: stat.error, originalBytes: 0, keptBytes: 0, keptLines: 0, droppedOld: 0, truncatedHead: false };

  const start = Math.max(0, stat.size - maxBytes);
  let text = "";
  try {
    const fd = fs.openSync(file, "r");
    try {
      const buf = Buffer.alloc(stat.size - start);
      fs.readSync(fd, buf, 0, buf.length, start);
      text = buf.toString("utf8");
    } finally { fs.closeSync(fd); }
  } catch (e) {
    return { error: e?.code ?? String(e), originalBytes: stat.size, keptBytes: 0, keptLines: 0, droppedOld: 0, truncatedHead: false };
  }
  // Mid-file start leaves a partial first line; drop it rather than emit a
  // fragment that will not parse.
  if (start > 0) text = text.slice(text.indexOf("\n") + 1);

  const kept = [];
  let droppedOld = 0, undated = 0;
  for (const line of text.split("\n")) {
    if (!line) continue;
    const t = lineTimestamp(line);
    if (t === null) undated++;
    else if (sinceMs && t < sinceMs) { droppedOld++; continue; }
    kept.push(doRedact ? redact(line) : line);
  }
  const body = kept.join("\n") + (kept.length ? "\n" : "");
  return {
    error: null,
    originalBytes: stat.size,
    keptBytes: Buffer.byteLength(body),
    keptLines: kept.length,
    droppedOld,
    undated,
    truncatedHead: start > 0,
    mtime: stat.mtimeMs,
    body,
  };
}

// ── Archive ──────────────────────────────────────────────────────────────────

function stamp() {
  return new Date().toISOString().replace(/[:.]/g, "-").replace(/-\d{3}Z$/, "Z");
}

// Report sizes at a scale that stays informative: "0.0MB" for a 47KB report
// tells the reader nothing and looks like a failure.
function fmtMb(bytes) {
  if (bytes < 1024) return `${bytes}B`;
  if (bytes < MB) return `${Math.round(bytes / 1024)}KB`;
  return `${(bytes / MB).toFixed(1)}MB`;
}

async function main(argv) {
  const value = (name, dflt) => {
    const hit = argv.find((a) => a.startsWith(`--${name}=`));
    return hit ? hit.slice(name.length + 3) : dflt;
  };
  const flag = (name) => argv.includes(`--${name}`);

  const hours = parseInt(value("hours", "24"), 10) || 24;
  const maxFileMb = parseInt(value("max-file-mb", "25"), 10) || 25;
  const maxTotalMb = parseInt(value("max-total-mb", "200"), 10) || 200;
  const note = value("note", "");
  const doRedact = !flag("raw");
  const logDir = resolveLogDir();
  const sinceMs = Date.now() - hours * 3600_000;
  const outPath = path.resolve(value("out", path.join(logDir, `exsiem-logs-${stamp()}.tar.gz`)));

  const workRoot = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-collect-"));
  const bundleName = path.basename(outPath).replace(/\.tar\.gz$|\.tgz$/, "");
  const work = path.join(workRoot, bundleName);
  fs.mkdirSync(work, { recursive: true });

  console.log(`\nCollecting ExSIEM logs — last ${hours}h${doRedact ? ", redacted" : ", RAW (not redacted)"}\n`);

  const manifest = [];
  const record = (line) => manifest.push(line);
  record(`ExSIEM log collection`);
  record(`generated      ${new Date().toISOString()}`);
  record(`host           ${redact(os.hostname())}`);
  record(`window         last ${hours}h (since ${new Date(sinceMs).toISOString()})`);
  record(`redaction      ${doRedact ? "ENABLED — secrets removed by name and by shape" : "*** DISABLED (--raw) — THIS ARCHIVE MAY CONTAIN SECRETS. DO NOT UPLOAD. ***"}`);
  record(`per-file cap   ${maxFileMb}MB of each file's tail`);
  record(`archive cap    ${maxTotalMb}MB`);
  if (note) record(`note           ${redact(note)}`);
  record("");

  // ── the issue report goes in first ──
  try {
    const report = await buildReport({ hours, logDir, note });
    fs.writeFileSync(path.join(work, "00-ISSUE-REPORT.md"), report);
    console.log(`  ✓ 00-ISSUE-REPORT.md                     ${fmtMb(Buffer.byteLength(report))}`);
    record(`00-ISSUE-REPORT.md    ${Buffer.byteLength(report)} bytes   freshly generated summary`);
  } catch (e) {
    console.log(`  ✗ 00-ISSUE-REPORT.md — ${e?.message ?? e}`);
    record(`00-ISSUE-REPORT.md    FAILED: ${e?.message ?? e}`);
  }

  // ── enumerate every candidate file ──
  const candidates = [];
  for (const src of sources(logDir)) {
    let names;
    try { names = fs.readdirSync(src.dir); }
    catch (e) { record(`${src.dir.padEnd(34)} SKIPPED (${e?.code ?? e}) — ${src.why}`); continue; }
    for (const name of names) {
      if (!src.match.test(name)) continue;
      const full = path.join(src.dir, name);
      try { if (!fs.lstatSync(full).isFile()) continue; } catch { continue; }
      candidates.push({ file: full, group: src.group, why: src.why });
    }
  }
  for (const extra of extraFiles(logDir)) {
    try { if (fs.statSync(extra.file).isFile()) candidates.push(extra); } catch { /* absent */ }
  }

  // Newest first: if we hit the archive cap, the most recent evidence is the
  // evidence that survives.
  for (const c of candidates) {
    try { c.mtime = fs.statSync(c.file).mtimeMs; } catch { c.mtime = 0; }
  }
  candidates.sort((a, b) => b.mtime - a.mtime);

  record("");
  record(`file                                    original      kept  lines   dropped(old)  note`);
  record(`${"-".repeat(100)}`);

  let totalBytes = 0;
  let capped = 0;
  let included = 0;      // files actually written — NOT the candidate count, which
  let emptyInWindow = 0; // includes everything skipped, unreadable or out of window
  let unreadable = 0;
  const totalLimit = maxTotalMb * MB;

  for (const c of candidates) {
    const rel = path.join(c.group, path.basename(c.file));
    if (totalBytes >= totalLimit) {
      capped++;
      record(`${rel.padEnd(38)} ${"—".padStart(9)} ${"—".padStart(9)} ${"—".padStart(6)} ${"—".padStart(13)}  SKIPPED: archive cap reached`);
      continue;
    }
    const res = collectFile(c.file, { sinceMs, maxBytes: maxFileMb * MB, doRedact });
    if (res.error) {
      unreadable++;
      console.log(`  ✗ ${rel.padEnd(38)} ${res.error}`);
      record(`${rel.padEnd(38)} ${"—".padStart(9)} ${"—".padStart(9)} ${"—".padStart(6)} ${"—".padStart(13)}  UNREADABLE: ${res.error}`);
      continue;
    }
    if (res.keptLines === 0) {
      emptyInWindow++;
      record(`${rel.padEnd(38)} ${fmtMb(res.originalBytes).padStart(9)} ${"0".padStart(9)} ${"0".padStart(6)} ${String(res.droppedOld).padStart(13)}  nothing inside the ${hours}h window`);
      continue;
    }
    included++;
    const dest = path.join(work, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, res.body);
    totalBytes += res.keptBytes;
    const notes = [];
    if (res.truncatedHead) notes.push(`only the last ${maxFileMb}MB of the file was read`);
    if (res.undated) notes.push(`${res.undated} undated line(s) kept`);
    record(`${rel.padEnd(38)} ${fmtMb(res.originalBytes).padStart(9)} ${fmtMb(res.keptBytes).padStart(9)} ${String(res.keptLines).padStart(6)} ${String(res.droppedOld).padStart(13)}  ${notes.join("; ") || c.why}`);
    console.log(`  ✓ ${rel.padEnd(38)} ${fmtMb(res.keptBytes).padStart(8)}  (of ${fmtMb(res.originalBytes)})`);
  }

  record("");
  record(`${candidates.length} candidate file(s) examined:`);
  record(`  ${included} included (${fmtMb(totalBytes)})`);
  record(`  ${emptyInWindow} had nothing inside the ${hours}h window`);
  record(`  ${unreadable} could not be read`);
  record(`  ${capped} skipped at the archive cap`);
  if (capped > 0) {
    record(`*** ${capped} file(s) were SKIPPED because the ${maxTotalMb}MB archive cap was reached.`);
    record(`*** Re-run with --max-total-mb=${maxTotalMb * 2} or --hours=${Math.max(1, Math.round(hours / 4))} to include them.`);
  }
  record("");
  record(`Read 00-ISSUE-REPORT.md first — it summarises what is wrong.`);
  fs.writeFileSync(path.join(work, "00-MANIFEST.txt"), manifest.join("\n") + "\n");

  // ── pack ──
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  let packed = false;
  try {
    execFileSync("tar", ["-czf", outPath, "-C", workRoot, bundleName], { stdio: ["ignore", "ignore", "pipe"], timeout: 300_000 });
    packed = true;
  } catch (e) {
    console.error(`\n  ! tar failed (${e?.message ?? e}) — leaving the collected files as a directory instead.`);
  }

  if (packed) {
    fs.rmSync(workRoot, { recursive: true, force: true });
    const size = fs.statSync(outPath).size;
    console.log(`\n✓ Log bundle written\n`);
    console.log(`    ${outPath}  (${fmtMb(size)})\n`);
    console.log(`  ${included} log file(s) + the issue report + a manifest, from ${candidates.length} examined.`);
    if (emptyInWindow) console.log(`  ${emptyInWindow} file(s) had nothing in the last ${hours}h (widen with --hours=N).`);
    if (unreadable) console.log(`  ! ${unreadable} file(s) could not be read — see 00-MANIFEST.txt.`);
    if (capped) console.log(`  ! ${capped} file(s) skipped at the ${maxTotalMb}MB cap — see 00-MANIFEST.txt.`);
    if (!doRedact) console.log(`\n  *** --raw was used: this archive is NOT redacted and may contain secrets. ***`);
    else console.log(`  Secrets redacted by name and by shape. Safe to upload.`);
    console.log("");
    return 0;
  }

  const dirDest = outPath.replace(/\.tar\.gz$|\.tgz$/, "");
  try {
    fs.rmSync(dirDest, { recursive: true, force: true });
    fs.renameSync(work, dirDest);
    fs.rmSync(workRoot, { recursive: true, force: true });
    console.log(`\n✓ Logs collected to a directory (tar unavailable)\n`);
    console.log(`    ${dirDest}\n`);
    return 0;
  } catch (e) {
    console.error(`✗ Could not write the bundle: ${e?.message ?? e}`);
    console.error(`  The collected files are still at ${work}`);
    return 2;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  main(process.argv.slice(2))
    .then((code) => process.exit(code ?? 0))
    .catch((e) => { console.error(`✗ collect failed: ${e?.stack ?? e}`); process.exit(2); });
}
