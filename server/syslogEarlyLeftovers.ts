/**
 * Early syslog lines a previous process received and never handed on.
 *
 * The process that opens the UDP port first keeps what arrives in memory and,
 * since EXSIEM-SYSLOG-122-01, in a file (server/syslogEarlyIntake.ts). A
 * process that is stopped or killed before a listener has acknowledged those
 * lines leaves the file behind. This is the other half: the next listener to
 * start finds it, feeds its lines through the normal path — which journals
 * them — and only then deletes it.
 *
 * Whose file may be taken:
 *   - never the one this service's own primary is still writing (its path is
 *     in EXSIEM_SYSLOG_EARLY_FILE, which every worker inherits);
 *   - any other file in this instance's own directory, at once: it was written
 *     by an earlier process of this instance, and that process is gone;
 *   - a file in another instance's directory (a shared spool volume) only once
 *     nobody has touched it for a lease — its writer refreshes it every 15 s
 *     while it lives.
 * A file is claimed by renaming it, so of several ingest workers exactly one
 * replays it. A claim left by a listener that died is taken the same way once
 * it is a lease old.
 *
 * A file that cannot be read, or whose lines did not reach the journal, is put
 * back under its own name and tried again: an unreadable file is not an empty
 * one (EXSIEM-SYSLOG-122-02).
 *
 * tests/an-early-line-outlives-the-process-that-read-it.test.ts
 */
import fs from "node:fs";
import path from "node:path";
import type { EarlyLine } from "./syslogEarlyIntake";

const EARLY_RE = /^early-\d+-\d+-[a-z0-9]+\.ndjson$/;
const CLAIM_RE = /^(early-\d+-\d+-[a-z0-9]+\.ndjson)\.claim-(\d+)$/;

export type EarlyFileRead = { ok: true; lines: EarlyLine[]; torn: number } | { ok: false; error: string };

/** Read an early file. A torn line (the kill landed mid-write) is counted, not hidden. */
export function readEarlyFile(file: string): EarlyFileRead {
  let text: string;
  try { text = fs.readFileSync(file, "utf8"); }
  catch (e: any) { return { ok: false, error: String(e?.code ?? e?.message ?? e) }; }
  const lines: EarlyLine[] = [];
  let torn = 0;
  for (const row of text.split("\n")) {
    if (!row) continue;
    try {
      const v = JSON.parse(row);
      if (v && typeof v.ip === "string" && typeof v.d === "string") lines.push({ ip: v.ip, d: v.d }); else torn++;
    } catch { torn++; }
  }
  return { ok: true, lines, torn };
}

export interface LeftoverOptions {
  /** <spool>/syslog-early */
  root: string;
  /** This instance's directory under it. */
  own: string;
  /** The file this service's primary is writing now, if any. */
  live: string | null;
  /** How long an untouched file in ANOTHER instance's directory (or a claim) must sit before it is taken. */
  leaseMs: number;
  pid?: number;
  now?: number;
}

/**
 * Claim every early file this listener may take; returns the claimed paths
 * (each renamed to `<name>.claim-<pid>`), oldest first.
 */
export function claimEarlyLeftovers(o: LeftoverOptions): string[] {
  const pid = o.pid ?? process.pid, now = o.now ?? Date.now();
  const live = o.live ? path.resolve(o.live) : null;
  let dirs: string[];
  try { dirs = fs.readdirSync(o.root).map((d) => path.join(o.root, d)).filter((d) => { try { return fs.statSync(d).isDirectory(); } catch { return false; } }); }
  catch { return []; }
  const claimed: string[] = [];
  for (const dir of dirs) {
    const mine = path.resolve(dir) === path.resolve(o.own);
    let names: string[];
    try { names = fs.readdirSync(dir).sort(); } catch { continue; }
    for (const name of names) {
      const file = path.join(dir, name);
      const claim = CLAIM_RE.exec(name);
      if (!claim && !EARLY_RE.test(name)) continue;
      if (live && path.resolve(file) === live) continue;
      if (claim && Number(claim[2]) === pid) continue;           // being replayed by this process right now
      let age: number;
      try { age = now - fs.statSync(file).mtimeMs; } catch { continue; }
      // Another instance's file, or anybody's claim: only once it has sat for a lease.
      if ((claim || !mine) && age < o.leaseMs) continue;
      const to = path.join(dir, `${claim ? claim[1] : name}.claim-${pid}`);
      try {
        fs.renameSync(file, to);
        const t = new Date(now); fs.utimesSync(to, t, t);
        claimed.push(to);
      } catch { /* another listener took it first */ }
    }
  }
  return claimed;
}

/** Give a claimed file back its own name, so it is found and tried again. */
export function releaseEarlyClaim(claimed: string): void {
  const m = CLAIM_RE.exec(path.basename(claimed));
  if (!m) return;
  try { fs.renameSync(claimed, path.join(path.dirname(claimed), m[1])); } catch { /* gone, or taken */ }
}

export interface AdoptResult { files: number; lines: number; torn: number; kept: number }

/**
 * Replay every leftover early file through `feed`, which returns true when the
 * lines are durably the listener's (journaled, and the write landed). Only
 * then is the file deleted.
 */
export function adoptEarlyLeftovers(o: LeftoverOptions, feed: (lines: EarlyLine[]) => boolean, warn: (m: string) => void = () => {}): AdoptResult {
  const out: AdoptResult = { files: 0, lines: 0, torn: 0, kept: 0 };
  for (const file of claimEarlyLeftovers(o)) {
    const read = readEarlyFile(file);
    if (!read.ok) {
      warn(`could not read early-intake file ${file}: ${read.error} — it stays on disk and is tried again`);
      releaseEarlyClaim(file); out.kept++;
      continue;
    }
    let landed = false;
    try { landed = read.lines.length === 0 || feed(read.lines); }
    catch (e: any) { warn(`early-intake file ${file} could not be replayed: ${e?.message ?? e} — it stays on disk and is tried again`); }
    if (!landed) { releaseEarlyClaim(file); out.kept++; continue; }
    try { fs.unlinkSync(file); } catch (e: any) { warn(`early-intake file ${file} was replayed but could not be deleted (${e?.code ?? e?.message}): its lines may be stored a second time`); }
    out.files++; out.lines += read.lines.length; out.torn += read.torn;
  }
  return out;
}
