// ExSIEM support bundle collector — one command, one uploadable file.
//
//     ./logs_collect --note="alerts stopped after the upgrade"
//     → ~/Downloads/exsiem-support-3f9a1c-2026-08-08T00-14-52Z.tar.xz
//
// WHERE IT LANDS
// The Downloads directory of whoever ran the command — under `sudo`, the human
// in $SUDO_USER rather than root, and the finished file is chowned back to them.
// A bundle is written to be picked up and sent onward, so it goes somewhere the
// operator can find and scp it, not into root-owned /var/log where every bundle
// also got swept into the next one by log discovery. `--out=` still wins,
// EXSIEM_SUPPORT_DIR sets a different default, and a host with no usable home
// falls back to the log directory and says so. See resolveBundleDir().
//
// A client runs this and sends the bundle onward — to their MSSP, to whoever
// maintains the platform. It passes through hands that were not there when the
// problem happened, so it carries everything needed to diagnose ANY part of the
// stack without a follow-up "can you also send me X".
//
// WHAT GOES IN
//   00-README.txt      what this bundle is and how to read it
//   00-BUNDLE.json     machine-readable, SCHEMA VERSIONED: full platform
//                      inventory plus an index of everything in the archive
//   00-ISSUE-REPORT.md what is wrong right now, most severe first
//   00-MANIFEST.txt    every file: original size, bytes kept, lines dropped, why
//   inventory/         version, git build, node, every dependency (declared vs
//                      installed), deployment mode, license/cluster state, config
//   database/          PostgreSQL: settings, activity, locks, table sizes, bloat,
//                      index usage, migrations applied, audit chain state
//   diagnostics/       ~45 read-only commands: OS, kernel, cgroups, disk, network,
//                      systemd, containers, journald, PostgreSQL, Redis, nginx
//   logs/              EVERY log under /var/log, found by walking the tree
//
// EXHAUSTIVE BY DISCOVERY
// /var/log is walked recursively rather than enumerated. The log you need is
// always the one that was not on the hardcoded list — a vendor agent, a sidecar,
// something installed last month. Discovery costs nothing and misses nothing;
// files are grouped by their directory, so a service nobody anticipated still
// lands in logs/<its-name>/.
//
// BOUNDED ON PURPOSE
// This system's /var/log/exsiem alone is 1.4GB with a single 481MB file. An
// archive nobody can upload is useless, so each file is capped at its last 25MB,
// each command at 15s and 512KB, and the archive at 200MB — newest-first, so if
// the cap is reached the most recent evidence is what survives.
//
// NOTHING IS DROPPED SILENTLY
// Every truncation, skip, unreadable file and failed command is recorded in
// 00-MANIFEST.txt with the original size. A bundle that quietly omits something
// is worse than one that says it could not collect it.
//
// REDACTED BY DEFAULT
// Every line passes through the same two-layer redaction as the issue report —
// by name and by shape — because this archive is built to leave the machine.
// `--raw` disables it for local-only use, and the manifest says so loudly.
//
// USAGE
//   ./logs_collect                       # everything, last 24h, redacted
//   ./logs_collect --hours=2             # narrow the window
//   ./logs_collect --note="what broke"   # describe the problem
//   ./logs_collect --no-commands         # logs only, skip diagnostics
//   ./logs_collect --help                # all options
//
// Exit codes: 0 = bundle written   2 = could not write a bundle
//
//Stump Industries, LLC
import fs from "fs";
import os from "os";
import zlib from "zlib";
import path from "path";
import { execFileSync } from "child_process";
import { fileURLToPath } from "url";
import { redact, buildReport } from "./exsiem-issue-report.mjs";
import { resolveLogDir } from "./service-health-recorder.mjs";
import {
  BUNDLE_SCHEMA_VERSION, buildInventory, collectDatabaseInventory,
  commandRegistry, runCommand, discoverLogFiles, extraLogLocations, pickCompressor,
  resolveBundleDir, invokingAccount, giveTo,
} from "./support-bundle.mjs";

const MB = 1024 * 1024;

// Log DISCOVERY lives in support-bundle.mjs (discoverLogFiles / extraLogLocations).
// This file used to carry a hardcoded list of directories to look in; that is
// exactly the design that misses the one log you need, so it walks the tree now.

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
  const m = line.match(/^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)/);
  return m ? parseLoose(m[1]) : null;
}

function parseLoose(s) {
  const str = String(s);
  // B42-P3-06: honor an explicit timezone marker. The old shape ALWAYS built a
  // local-time Date, so a UTC-marked timestamp ("...Z" / "+00:00") on a
  // non-UTC host was shifted by the whole UTC offset and the age-window filter
  // kept/dropped the wrong lines. With a marker, Date.parse is exact; only
  // marker-less strings keep the local-time interpretation (matching how local
  // log formats are written).
  if (/(?:Z|[+-]\d{2}:?\d{2})$/.test(str)) {
    const t = Date.parse(str);
    return Number.isFinite(t) ? t : null;
  }
  const m = str.match(/^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})/);
  if (!m) return null;
  const [, y, mo, d, h, mi, sec] = m.map(Number);
  const t = new Date(y, mo - 1, d, h, mi, sec).getTime();
  return Number.isFinite(t) ? t : null;
}

// Is this actually gzip? Trust the magic bytes, not the extension — logrotate
// on this very system produced seven zero-byte ".gz" files that are not gzip at
// all, and a stray non-.gz file can still be compressed.
function isGzip(file) {
  try {
    const fd = fs.openSync(file, "r");
    try {
      const buf = Buffer.alloc(2);
      if (fs.readSync(fd, buf, 0, 2, 0) < 2) return false;
      return buf[0] === 0x1f && buf[1] === 0x8b;
    } finally { fs.closeSync(fd); }
  } catch { return false; }
}

// Read the tail of a file, keep lines inside the window, redact them.
// Returns the text plus an honest account of what was dropped and why.
//
// `decompress` handles rotated .gz archives (--all mode). A compressed file
// cannot be tail-read — you have to inflate the whole thing — so it is read
// entirely and then the tail is taken from the DECOMPRESSED text. That matters
// for safety, not just completeness: passing an archive through untouched would
// put unredacted history straight into the bundle.
export function collectFile(file, { sinceMs, maxBytes, doRedact = true, decompress = false }) {
  const stat = (() => { try { return fs.statSync(file); } catch (e) { return { error: e?.code ?? String(e) }; } })();
  if (stat.error) return { error: stat.error, originalBytes: 0, keptBytes: 0, keptLines: 0, droppedOld: 0, truncatedHead: false };

  let text = "";
  let start = 0;
  let inflated = false;

  if (decompress && isGzip(file)) {
    try {
      text = zlib.gunzipSync(fs.readFileSync(file), { finishFlush: zlib.constants.Z_SYNC_FLUSH }).toString("utf8");
      inflated = true;
      // Bound the DECOMPRESSED text: a 40MB log compresses to ~2MB, so the
      // on-disk size says nothing about how much comes out.
      if (text.length > maxBytes) {
        start = text.length - maxBytes;
        text = text.slice(start);
      }
    } catch (e) {
      // A truncated or corrupt archive is worth reporting rather than skipping
      // silently — it is itself evidence that rotation is broken.
      return { error: `gunzip failed: ${e?.code ?? e?.message ?? e}`, originalBytes: stat.size, keptBytes: 0, keptLines: 0, droppedOld: 0, truncatedHead: false };
    }
  } else {
    start = Math.max(0, stat.size - maxBytes);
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
    inflated,
    mtime: stat.mtimeMs,
    body,
  };
}

// ── Archive assembly ─────────────────────────────────────────────────────────

function stamp() {
  return new Date().toISOString().replace(/[:.]/g, "-").replace(/-\d{3}Z$/, "Z");
}

// Report sizes at a scale that stays informative: "0.0MB" for a 47KB file tells
// the reader nothing and looks like a failure.
function fmtSize(bytes) {
  if (bytes < 1024) return `${bytes}B`;
  if (bytes < MB) return `${Math.round(bytes / 1024)}KB`;
  return `${(bytes / MB).toFixed(1)}MB`;
}

function writeInto(work, rel, content) {
  const dest = path.join(work, rel);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, content);
  return Buffer.byteLength(content);
}

const README = (info) => `ExSIEM SUPPORT BUNDLE
${"=".repeat(72)}

WHAT THIS IS
  A snapshot of one ExSIEM deployment, collected so someone who was not present
  when the problem happened can diagnose it. Generated by \`./logs_collect\`.

  Generated       ${info.generatedAt}
  ExSIEM version  ${info.version ?? "unknown"}
  Build           ${info.commit ?? "unknown"}${info.dirty ? " (working tree modified)" : ""}
  Deployment id   ${info.deploymentId}   (stable, anonymous - correlates bundles from the same install)
  Window          the last ${info.hours} hours
  Schema          ${info.schemaVersion}
  Compression     ${info.compression}   (open with: ${info.extract} <this file>)
${info.note ? `\n  Reported problem\n    ${info.note}\n` : ""}
READ IN THIS ORDER
  1. 00-ISSUE-REPORT.md    what is wrong right now, most severe first
  2. 00-BUNDLE.json        machine-readable inventory: versions, config, database,
                           cluster, dependencies, and an index of everything here
  3. 00-MANIFEST.txt       every file collected, its original size, what was kept,
                           what was dropped and why
  4. logs/                 the logs themselves, one directory per service
  5. diagnostics/          output of read-only diagnostic commands
  6. database/             PostgreSQL inventory: settings, activity, sizes, migrations

REDACTION
  Every string here has passed through two independent layers of redaction: by
  variable name, and by value shape (tokens, keys, JWTs, PEM bodies, passwords in
  URLs). Hostnames are hashed. Credentials should not be present.

  If you find anything in this bundle that should not have left the machine,
  that is a bug - please report it.

  Kept deliberately, because they are needed to diagnose anything: host names of
  dependencies, ports, database and user names, tenant ids, IP addresses, file
  paths, versions, and stack traces.

COMPLETENESS
  Nothing is truncated silently. If a file was too large, too old, or unreadable,
  00-MANIFEST.txt says so and gives its original size. If a command failed or
  timed out, its file records that instead of the output.
`;

async function main(argv) {
  const value = (name, dflt) => {
    const hit = argv.find((a) => a.startsWith(`--${name}=`));
    return hit ? hit.slice(name.length + 3) : dflt;
  };
  const flag = (name) => argv.includes(`--${name}`);

  if (flag("help") || flag("h")) {
    console.log(`
ExSIEM support bundle collector

  ./logs_collect                                collect everything, last 24h
  ./logs_collect -a                             EVERYTHING: all history, no caps
  ./logs_collect --note="what went wrong"       describe the problem
  ./logs_collect --hours=2                      narrow the window
  ./logs_collect --max-file-mb=100              keep more of each log file
  ./logs_collect --max-total-mb=500             raise the archive cap
  ./logs_collect --out=/tmp/bundle.tar.gz       write somewhere specific
  ./logs_collect --no-commands                  skip diagnostic commands (logs only)
  ./logs_collect --no-db                        skip the database inventory
  ./logs_collect --raw                          NO redaction (local use only)
  ./logs_collect --compress=max                 smallest possible (xz -9e, slow)
  ./logs_collect --compress=fast                fastest (gzip, ~4.6x larger)

Writes to your Downloads directory by default (~/Downloads, or the XDG one if
your desktop moved it). Under sudo that is $SUDO_USER's Downloads, not root's,
and the bundle is chowned back to you. Set EXSIEM_SUPPORT_DIR to change the
default; a host with no usable home falls back to the log directory.

  -a, --all   Complete archive for your own use: no time window, no per-file cap,
              rotated and .gz archives included (decompressed so they are still
              redacted), binary logs rendered via last/lastb, every journald boot,
              deeper walk, longer command timeouts. Produces a MUCH larger file.
              Redaction stays ON - combine with --raw only if you understand it.

Produces one .tar.gz containing platform inventory, every log under /var/log,
service and system state, and a PostgreSQL inventory. Safe to upload.
See docs/DIAGNOSTICS.md.
`);
    return 0;
  }

  // -a / --all: completeness over portability. Explicit flags still win, so
  // `-a --max-total-mb=500` means "everything, but stop at 500MB".
  const all = flag("all") || argv.includes("-a");
  const given = (name) => argv.some((a) => a.startsWith(`--${name}=`));

  const hours = given("hours") ? (parseInt(value("hours", "24"), 10) || 24) : (all ? 87600 : 24);   // 10 years
  const maxFileMb = given("max-file-mb") ? (parseInt(value("max-file-mb", "25"), 10) || 25) : (all ? 100_000 : 25);
  const maxTotalMb = given("max-total-mb") ? (parseInt(value("max-total-mb", "200"), 10) || 200) : (all ? 100_000 : 200);
  const note = value("note", "");
  const doRedact = !flag("raw");
  const doCommands = !flag("no-commands");
  const doDb = !flag("no-db");
  const logDir = resolveLogDir();
  const sinceMs = Date.now() - hours * 3600_000;

  // The bundle lands in the Downloads directory of whoever ran the command —
  // under sudo, the human rather than root — with the log directory as the
  // fallback when there is no usable home. See resolveBundleDir(). An explicit
  // --out skips the resolution entirely rather than creating a Downloads
  // directory the caller just said they did not want; the account is still
  // resolved, because the file still has to end up owned by the human.
  const outGiven = value("out", null);
  const dest = outGiven
    ? { dir: null, source: "--out", account: invokingAccount(), ok: true, rejected: [] }
    : resolveBundleDir({ fallbackDir: logDir });

  const inventory = await buildInventory({ hours });
  const depId = inventory.deployment.deploymentId;
  // If --out names a known archive extension, honour it — the caller has told
  // us what the recipient can open. Otherwise pick the best available.
  const extMatch = outGiven && outGiven.match(/\.tar\.(xz|zst|bz2|gz)$|\.tgz$/);
  const byExt = { xz: "xz", zst: "zstd", bz2: "bzip2", gz: "gzip" };
  const comp = pickCompressor(
    extMatch ? (byExt[extMatch[1]] ?? "gzip") : value("compress", "auto")
  );
  // `let`: the gzip compressor-fallback renames the output to .tar.gz so the
  // extension always matches the actual format (B42-P3-06).
  let outPath = path.resolve(outGiven ?? path.join(dest.dir ?? logDir, `exsiem-support-${depId}-${stamp()}.${comp.ext}`));

  const workRoot = fs.mkdtempSync(path.join(os.tmpdir(), "exsiem-bundle-"));
  const bundleName = path.basename(outPath).replace(/\.tar\.(xz|zst|bz2|gz)$|\.tgz$/, "");
  const work = path.join(workRoot, bundleName);
  fs.mkdirSync(work, { recursive: true });

  console.log(`\nExSIEM support bundle`);
  console.log(`  version ${inventory.platform.version ?? "unknown"} · build ${inventory.platform.build.shortCommit ?? "unknown"} · deployment ${depId}`);
  // Say where it is going BEFORE spending minutes collecting. On a box where
  // the home is missing or full, the fallback is something the operator wants
  // to know now, not after the archive has been written somewhere else.
  console.log(`  writing to     ${path.dirname(outPath)}${outGiven ? "  (--out)" : `  (${dest.source})`}`);
  if (!outGiven && !dest.ok) {
    console.log(`  ! Downloads is not usable here (${dest.why}).`);
    console.log(`    Falling back to the log directory. Set EXSIEM_SUPPORT_DIR or pass --out= to choose.`);
  }
  if (all) {
    console.log(`  MODE: --all — complete archive, no time window, no per-file cap.`);
    console.log(`        Rotated and compressed archives are included and decompressed so`);
    console.log(`        they are still redacted. This produces a much larger file and`);
    console.log(`        takes longer. Ctrl-C is safe.`);
  }
  console.log(`  window: ${all ? "all history" : `last ${hours}h`} · redaction: ${doRedact ? "on" : "*** OFF (--raw) ***"}\n`);

  const manifest = [];
  const index = { logs: [], diagnostics: [], database: [], inventory: [] };
  let totalBytes = 0;
  const totalLimit = maxTotalMb * MB;
  const stats = { logsIncluded: 0, logsEmpty: 0, logsUnreadable: 0, logsCapped: 0, commandsRun: 0, commandsFailed: 0 };

  manifest.push(`ExSIEM support bundle manifest`);
  manifest.push(`generated       ${new Date().toISOString()}`);
  manifest.push(`exsiem version  ${inventory.platform.version ?? "unknown"}`);
  manifest.push(`build           ${inventory.platform.build.commit ?? "unknown"}${inventory.platform.build.dirty ? " (DIRTY)" : ""}`);
  manifest.push(`deployment id   ${depId}`);
  manifest.push(`mode            ${all ? "ALL — complete archive, no time window, no per-file cap" : "standard"}`);
  manifest.push(`window          ${all ? "all history" : `last ${hours}h (since ${new Date(sinceMs).toISOString()})`}`);
  manifest.push(`redaction       ${doRedact ? "ENABLED - by name and by shape" : "*** DISABLED (--raw) - MAY CONTAIN SECRETS. DO NOT UPLOAD. ***"}`);
  manifest.push(`per-file cap    ${maxFileMb}MB of each file's tail`);
  manifest.push(`archive cap     ${maxTotalMb}MB`);
  manifest.push(`compression     ${comp.name} (${comp.program}) — open with: ${comp.extract} <file>`);
  if (note) manifest.push(`reported problem ${redact(note)}`);
  manifest.push("");

  // ── 1. inventory ──
  process.stdout.write("  inventory      ");
  totalBytes += writeInto(work, "inventory/platform.json", JSON.stringify(inventory, null, 2));
  index.inventory.push("inventory/platform.json");
  console.log(`✓ version, build, ${Object.keys(inventory.dependencies).length} dependencies, config shape`);

  // ── 2. the issue report ──
  process.stdout.write("  issue report   ");
  try {
    const report = await buildReport({ hours, logDir, note });
    totalBytes += writeInto(work, "00-ISSUE-REPORT.md", report);
    console.log(`✓ ${fmtSize(Buffer.byteLength(report))}`);
    manifest.push(`00-ISSUE-REPORT.md    ${Buffer.byteLength(report)} bytes   generated summary of current faults`);
  } catch (e) {
    console.log(`✗ ${e?.message ?? e}`);
    manifest.push(`00-ISSUE-REPORT.md    FAILED: ${e?.message ?? e}`);
  }

  // ── 3. database inventory ──
  if (doDb) {
    process.stdout.write("  database       ");
    const db = await collectDatabaseInventory();
    totalBytes += writeInto(work, "database/postgres-inventory.json", JSON.stringify(db, null, 2));
    index.database.push("database/postgres-inventory.json");
    if (db.available) {
      const ok = Object.values(db.results).filter((r) => !r.error).length;
      const failed = Object.entries(db.results).filter(([, r]) => r.error);
      console.log(`✓ ${ok}/${Object.keys(db.results).length} queries`);
      manifest.push(`database/postgres-inventory.json   ${ok} of ${Object.keys(db.results).length} queries succeeded`);
      for (const [name, r] of failed) manifest.push(`  query "${name}" failed: ${r.error}`);
    } else {
      console.log(`— unavailable (${db.error})`);
      manifest.push(`database/postgres-inventory.json   UNAVAILABLE: ${db.error}`);
    }
  }

  // ── 4. diagnostic commands ──
  if (doCommands) {
    const registry = commandRegistry({ hours, all });
    process.stdout.write(`  diagnostics    `);
    let ran = 0, skipped = 0;
    for (const entry of registry) {
      if (entry.when && !entry.when()) { skipped++; continue; }
      const res = runCommand(entry.cmd, {
        timeoutMs: entry.timeoutMs ?? (all ? 120_000 : 15_000),
        maxBytes: entry.maxBytes ?? (all ? 32 * MB : 512 * 1024),
      });
      ran++;
      stats.commandsRun++;
      if (!res.ok && !res.output) stats.commandsFailed++;
      const header =
        `# ${entry.group}/${entry.name}\n` +
        `# why: ${entry.why}\n` +
        `# cmd: ${entry.cmd}\n` +
        `# ${res.ok ? "ok" : `FAILED (exit ${res.exitCode ?? "?"}${res.timedOut ? ", TIMED OUT" : ""}: ${res.error ?? ""})`} in ${res.elapsedMs}ms\n` +
        `${res.truncated ? "# OUTPUT TRUNCATED - see the cap in 00-MANIFEST.txt\n" : ""}` +
        `${"-".repeat(72)}\n`;
      const body = header + (doRedact ? redact(res.output ?? "") : (res.output ?? ""));
      const rel = `diagnostics/${entry.group}/${entry.name}.txt`;
      totalBytes += writeInto(work, rel, body);
      index.diagnostics.push(rel);
      manifest.push(`${rel.padEnd(46)} ${String(Buffer.byteLength(body)).padStart(9)}B  ${res.ok ? "" : "[FAILED] "}${entry.why}`);
    }
    console.log(`✓ ${ran} commands (${skipped} skipped - tool not installed, ${stats.commandsFailed} produced no output)`);
    manifest.push("");
  }

  // ── 5. every log, discovered ──
  process.stdout.write("  discovering    ");
  const discovered = discoverLogFiles("/var/log", all
    ? { maxDepth: 8, maxFiles: 20_000, includeArchives: true, includeRotated: true }
    : {});
  const extras = extraLogLocations(logDir);
  const candidates = [...discovered.found, ...extras];
  for (const c of candidates) {
    if (c.mtime === undefined) { try { c.mtime = fs.statSync(c.file).mtimeMs; } catch { c.mtime = 0; } }
  }
  // Newest first: if the cap is hit, the most recent evidence survives.
  candidates.sort((a, b) => b.mtime - a.mtime);
  console.log(`✓ ${candidates.length} log files across ${new Set(candidates.map((c) => c.group)).size} services`);
  manifest.push(`log discovery: walked /var/log, found ${discovered.found.length} log files`);
  manifest.push(`  skipped ${discovered.skipped.compressed} compressed/rotated, ${discovered.skipped.binary} binary, ${discovered.skipped.unreadable} unreadable dirs`);
  if (discovered.truncated) manifest.push(`  *** discovery hit its file cap - more logs exist than were examined ***`);
  manifest.push(`  plus ${extras.length} file(s) outside /var/log (fallback dir, crash reports, ExSIEM state)`);
  manifest.push("");
  manifest.push(`file                                            original      kept  lines  dropped(old)  note`);
  manifest.push("-".repeat(112));

  process.stdout.write("  logs           ");
  for (const c of candidates) {
    const rel = path.join("logs", c.group, path.basename(c.file));
    if (totalBytes >= totalLimit) {
      stats.logsCapped++;
      manifest.push(`${rel.padEnd(46)} ${"-".padStart(9)} ${"-".padStart(9)} ${"-".padStart(6)} ${"-".padStart(13)}  SKIPPED: archive cap reached`);
      continue;
    }
    const res = collectFile(c.file, { sinceMs, maxBytes: maxFileMb * MB, doRedact, decompress: all });
    if (res.error) {
      stats.logsUnreadable++;
      manifest.push(`${rel.padEnd(46)} ${"-".padStart(9)} ${"-".padStart(9)} ${"-".padStart(6)} ${"-".padStart(13)}  UNREADABLE: ${res.error}`);
      continue;
    }
    if (res.keptLines === 0) {
      stats.logsEmpty++;
      manifest.push(`${rel.padEnd(46)} ${fmtSize(res.originalBytes).padStart(9)} ${"0".padStart(9)} ${"0".padStart(6)} ${String(res.droppedOld).padStart(13)}  ${all ? "no readable lines" : `nothing inside the ${hours}h window`}`);
      continue;
    }
    stats.logsIncluded++;
    totalBytes += writeInto(work, rel, res.body);
    index.logs.push(rel);
    const notes = [];
    if (res.inflated) notes.push("decompressed from .gz and redacted");
    if (res.truncatedHead) notes.push(`only the last ${maxFileMb}MB read`);
    if (res.undated) notes.push(`${res.undated} undated line(s) kept`);
    manifest.push(`${rel.padEnd(46)} ${fmtSize(res.originalBytes).padStart(9)} ${fmtSize(res.keptBytes).padStart(9)} ${String(res.keptLines).padStart(6)} ${String(res.droppedOld).padStart(13)}  ${notes.join("; ") || c.why}`);
  }
  console.log(`✓ ${stats.logsIncluded} collected, ${stats.logsEmpty} ${all ? "with no readable lines" : "empty in window"}, ${stats.logsUnreadable} unreadable${stats.logsCapped ? `, ${stats.logsCapped} SKIPPED at cap` : ""}`);

  // ── 6. machine-readable bundle descriptor ──
  const bundle = {
    schemaVersion: BUNDLE_SCHEMA_VERSION,
    component: "platform",
    generatedAt: new Date().toISOString(),
    generator: "exsiem support-bundle",
    reportedProblem: note ? redact(note) : null,
    mode: all ? "all" : "standard",
    compression: { name: comp.name, program: comp.program, extract: `${comp.extract} <file>` },
    window: all ? { hours: null, since: null, note: "all history — no time window (--all)" }
                : { hours, since: new Date(sinceMs).toISOString() },
    redacted: doRedact,
    inventory,
    collection: {
      logsIncluded: stats.logsIncluded,
      logsEmptyInWindow: stats.logsEmpty,
      logsUnreadable: stats.logsUnreadable,
      logsSkippedAtCap: stats.logsCapped,
      logDiscovery: { examined: discovered.found.length, skipped: discovered.skipped, hitFileCap: discovered.truncated },
      commandsRun: stats.commandsRun,
      commandsWithNoOutput: stats.commandsFailed,
      caps: { perFileMb: maxFileMb, archiveMb: maxTotalMb },
      approxBytes: totalBytes,
    },
    index,
  };
  totalBytes += writeInto(work, "00-BUNDLE.json", JSON.stringify(bundle, null, 2));

  writeInto(work, "00-README.txt", README({
    generatedAt: bundle.generatedAt,
    version: inventory.platform.version,
    commit: inventory.platform.build.shortCommit,
    dirty: inventory.platform.build.dirty,
    deploymentId: depId,
    hours, note: note ? redact(note) : null,
    schemaVersion: BUNDLE_SCHEMA_VERSION,
    compression: comp.name, extract: comp.extract,
  }));

  manifest.push("");
  manifest.push(`${candidates.length} log file(s) examined:`);
  manifest.push(`  ${stats.logsIncluded} included`);
  manifest.push(`  ${stats.logsEmpty} ${all ? "had no readable lines" : `had nothing inside the ${hours}h window`}`);
  manifest.push(`  ${stats.logsUnreadable} could not be read`);
  manifest.push(`  ${stats.logsCapped} skipped at the archive cap`);
  manifest.push(`${stats.commandsRun} diagnostic command(s) run`);
  if (stats.logsCapped > 0) {
    manifest.push("");
    manifest.push(`*** ${stats.logsCapped} file(s) were SKIPPED at the ${maxTotalMb}MB archive cap.`);
    manifest.push(`*** Re-run with --max-total-mb=${maxTotalMb * 2} or --hours=${Math.max(1, Math.round(hours / 4))} to include them.`);
  }
  manifest.push("");
  manifest.push(`Read 00-README.txt first, then 00-ISSUE-REPORT.md.`);
  writeInto(work, "00-MANIFEST.txt", manifest.join("\n") + "\n");

  // ── 7. pack ──
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  let packed = false;
  // Uncompressed size, so the ratio reported below is real rather than guessed.
  let rawBytes = 0;
  try {
    rawBytes = Number(execFileSync("/bin/sh", ["-c", `du -sb ${JSON.stringify(work)} | cut -f1`],
      { encoding: "utf8", timeout: 60_000 }).trim()) || 0;
  } catch { /* ratio is a nicety, not worth failing over */ }

  process.stdout.write(`  compressing    (${comp.name}) `);
  const packStarted = Date.now();
  try {
    execFileSync("tar", ["-I", comp.program, "-cf", outPath, "-C", workRoot, bundleName],
      { stdio: ["ignore", "ignore", "pipe"], timeout: 1_800_000 });
    packed = true;
  } catch (e) {
    // A missing or failing compressor must not cost the whole bundle. Fall back
    // to gzip, which is on every system that has tar at all.
    console.log(`✗ ${comp.name} failed, falling back to gzip`);
    try {
      // B42-P3-06: the fallback writes GZIP data — the output name must say
      // so. Keeping the .tar.xz/.tar.zst/.tar.bz2 name produced an archive
      // whose extension lied about its format and whose documented extract
      // command failed.
      if (!/\.tar\.gz$|\.tgz$/.test(outPath)) {
        outPath = outPath.replace(/\.tar\.(xz|zst|bz2)$|\.t(xz|zst|bz2)$/, "") + ".tar.gz";
      }
      execFileSync("tar", ["-czf", outPath, "-C", workRoot, bundleName], { stdio: ["ignore", "ignore", "pipe"], timeout: 900_000 });
      packed = true;
      comp.name = "gzip (fallback)";
      comp.extract = "tar -xzf";
    } catch (e2) {
      console.error(`  ! tar failed (${e2?.message ?? e2}) - leaving the collected files as a directory.`);
    }
  }
  if (packed) {
    // Under sudo the archive was written by root into the human's Downloads.
    // Hand it back, or they cannot scp, mail or delete their own bundle.
    giveTo(outPath, dest.account);
    const packedBytes = fs.statSync(outPath).size;
    const ratio = rawBytes > 0 ? (rawBytes / packedBytes) : 0;
    console.log(`✓ ${fmtSize(rawBytes)} → ${fmtSize(packedBytes)}${ratio ? ` (${ratio.toFixed(1)}x)` : ""} in ${((Date.now() - packStarted) / 1000).toFixed(1)}s`);
  }

  if (packed) {
    fs.rmSync(workRoot, { recursive: true, force: true });
    const size = fs.statSync(outPath).size;
    console.log(`\n✓ Support bundle written\n`);
    console.log(`    ${outPath}  (${fmtSize(size)})\n`);
    console.log(`  ExSIEM ${inventory.platform.version ?? "?"} · ${stats.logsIncluded} logs · ${stats.commandsRun} diagnostics · full inventory`);
    // Whoever receives this may not know what .tar.xz is, and the whole point
    // is that it opens without a conversation.
    console.log(`  Open with:  ${comp.extract} ${path.basename(outPath)}`);
    if (stats.logsCapped) console.log(`  ! ${stats.logsCapped} file(s) skipped at the ${maxTotalMb}MB cap - see 00-MANIFEST.txt`);
    if (!doRedact) console.log(`\n  *** --raw was used: NOT redacted, may contain secrets. Do not upload. ***`);
    else console.log(`  Redacted by name and by shape. Safe to upload.`);
    console.log("");
    return 0;
  }

  const dirDest = outPath.replace(/\.tar\.(xz|zst|bz2|gz)$|\.tgz$/, "");
  try {
    fs.rmSync(dirDest, { recursive: true, force: true });
    fs.renameSync(work, dirDest);
    giveTo(dirDest, dest.account, { recursive: true });
    fs.rmSync(workRoot, { recursive: true, force: true });
    console.log(`\n✓ Bundle collected to a directory (tar unavailable)\n    ${dirDest}\n`);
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
