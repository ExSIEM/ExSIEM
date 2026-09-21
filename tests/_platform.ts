/**
 * The small vocabulary the platform lanes share.
 *
 * .github/workflows/platform-gates.yml runs the DB-free agent gates on
 * windows-latest and macos-latest, so the branches those gates could only
 * simulate on Linux — a scheduled task registered as SYSTEM, an icacls DACL,
 * a PowerShell script handed to Windows PowerShell's own parser, `log show`
 * asked for the last two minutes of a real unified log, a launchd plist put
 * through plutil — run for real somewhere. A gate marks such a section with
 * `onlyOn`, which runs it on that platform and, anywhere else, prints ONE
 * line saying where it does run. Never a tick: a Linux run that printed a
 * pass for a Windows branch it skipped would be the "green over nothing"
 * this repository has shipped before.
 */
import { execFileSync } from "node:child_process";
import { rmSync } from "node:fs";

export const IS_WIN = process.platform === "win32";
export const IS_MAC = process.platform === "darwin";

/** The platform-gates.yml job that runs on `platform`. */
export function laneOf(platform: NodeJS.Platform): string {
  if (platform === "win32") return "windows";
  if (platform === "darwin") return "macos";
  return platform;
}

/**
 * True on `platform`, where the section must then pass. Elsewhere it prints
 * where the section is exercised and returns false, and the caller skips it
 * without counting anything.
 */
export function onlyOn(platform: "win32" | "darwin", what: string): boolean {
  if (process.platform === platform) return true;
  console.log(`  ⏭  ${what} — runs only on the ${laneOf(platform)} lane of .github/workflows/platform-gates.yml; not verified here`);
  return false;
}

export interface CommandResult { ok: boolean; out: string; err: string }

/**
 * Windows PowerShell 5.1 — powershell.exe, the one every supported edition
 * carries — with its output KEPT, the way agent/exsiem-agent-sea.js runs it.
 * A failure comes back as { ok:false } with stderr, never as a throw: the
 * assertion that reads it should name what Windows said.
 */
export function powershell(script: string, timeoutMs = 120_000): CommandResult {
  try {
    const out = execFileSync("powershell.exe",
      ["-NonInteractive", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: timeoutMs, windowsHide: true });
    return { ok: true, out: String(out ?? "").trim(), err: "" };
  } catch (e) {
    const err = e as { stdout?: string | Buffer; stderr?: string | Buffer; message?: string };
    return { ok: false, out: String(err.stdout ?? "").trim(), err: String(err.stderr || err.message || "").trim() };
  }
}

/**
 * The access-control entries icacls prints for one path, e.g.
 * `NT AUTHORITY\SYSTEM:(OI)(CI)(F)`, without the path that icacls prefixes to
 * the first one. Names are as Windows prints them on this machine (en-US on
 * the hosted runner); the SID forms `*S-1-5-18` appear only when a name
 * cannot be resolved, so callers match either.
 */
export function icaclsEntries(target: string): string[] {
  const out = execFileSync("icacls.exe", [target], { encoding: "utf8", windowsHide: true });
  const entries: string[] = [];
  for (const rawLine of out.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line.includes(":(")) continue;
    if (line.toLowerCase().startsWith(target.toLowerCase())) line = line.slice(target.length).trim();
    entries.push(line);
  }
  return entries;
}

/** Every ACE names SYSTEM or the Administrators group, by name or SID. */
export function onlySystemAndAdministrators(entries: string[]): boolean {
  return entries.length > 0
    && entries.every((e) => /SYSTEM|S-1-5-18|Administrators|S-1-5-32-544/i.test(e))
    && !entries.some((e) => /Users|Everyone|Authenticated|INTERACTIVE|S-1-1-0|S-1-5-11|S-1-5-32-545/i.test(e));
}

/**
 * Remove a directory a child process just used, waiting out the handles
 * Windows releases only after the process is gone: rmSync straight after
 * kill() failed EBUSY on the Windows lane. Retries on the transient codes and
 * rethrows anything else; the last failure is rethrown too, so a directory
 * that never frees is a loud test failure, not a leak.
 */
export async function removeDirWhenFree(dir: string, attempts = 25, delayMs = 200): Promise<void> {
  let last: unknown;
  for (let i = 0; i < attempts; i++) {
    try { rmSync(dir, { recursive: true, force: true }); return; } catch (e) {
      const code = (e as { code?: string }).code;
      if (code !== "EBUSY" && code !== "EPERM" && code !== "ENOTEMPTY") throw e;
      last = e;
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }
  throw last;
}

/** Resolve once the child has exited (or at once when it already has), bounded. */
export function waitForExit(child: { exitCode: number | null; once: (ev: "exit", fn: () => void) => unknown }, timeoutMs = 10_000): Promise<void> {
  if (child.exitCode !== null) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const t = setTimeout(resolve, timeoutMs);
    child.once("exit", () => { clearTimeout(t); resolve(); });
  });
}
