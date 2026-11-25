/**
 * ExSIEM — "is something other than a person driving this shell?", answered
 * from the timing and shape of the commands.
 *
 * ── THE OBSERVATION ───────────────────────────────────────────────────
 * Three things run commands on a host, and they leave different marks in
 * process-creation logs:
 *
 *   A PERSON types into a shell that stays open. Their commands are children
 *   of that shell; they are not each a fresh `bash -c "…"`.
 *
 *   A SCRIPT (make, a package manager, a CI step, cron) does start a fresh
 *   shell per command — in bursts, many inside one second, and mostly the same
 *   few commands over and over.
 *
 *   AN LLM AGENT also starts a fresh shell per command, because each tool call
 *   is one `sh -c`. But it does it at the pace of a model thinking: one call
 *   every few seconds, for minutes, and nearly every call DIFFERENT — list a
 *   directory, read a file, check who it is, search, fetch, edit. No person is
 *   that steady and no script is that varied.
 *
 * That third shape is what this module recognises. It is the same whether the
 * agent is a developer's coding assistant or an intruder's operator, which is
 * the point: an agent driving a shell on a host where none has before is
 * something a defender wants to hear about, and what it then runs (discovery
 * commands, credential files) says which of the two it is likely to be.
 *
 * ── WHAT IT IS NOT ─────────────────────────────────────────────────────
 * It does not identify a model, read a prompt, or prove intent. It is a
 * fingerprint of cadence and variety, and it can be evaded by an operator who
 * slows the agent down, batches its commands into scripts, or drives a
 * long-lived shell through a pty. It needs process-creation telemetry that
 * carries command lines (Sysmon 1, Windows 4688 with command-line auditing,
 * auditd/EDR exec events); without it this module sees nothing and says nothing.
 *
 * Every threshold is a named constant below, with the reason for its value.
 */

/** One fresh shell started to run one command. */
export interface ShellCall {
  ts: number;
  /** bash, sh, cmd, powershell, … (lower case, no path, no .exe). */
  shell: string;
  /** What the shell was asked to run. */
  command: string;
  /** The programs that command names, e.g. `cd /srv && ls -la | head` → ["ls", "head"]. */
  verbs: string[];
  id?: string;
}

export interface PaceVerdict {
  /** Fresh-shell commands in the window. */
  calls: number;
  /** Of them, how many differ from every other. */
  distinctCommands: number;
  /** Different programs named across them. */
  distinctVerbs: number;
  /** Seconds between the first and the last. */
  spanSeconds: number;
  /** Median seconds between one call and the next. */
  medianGapSeconds: number;
  /** Share of calls that fell in a second holding three or more — a script's mark. */
  burstShare: number;
  /** Discovery programs among the verbs (whoami, net, ipconfig, …). */
  reconVerbs: string[];
  /** A command named a credential store or key file. */
  touchesSecrets: boolean;
  severity: "medium" | "high" | "critical";
  /** Sample commands, for the alert. */
  sample: string[];
}

// ── Thresholds ────────────────────────────────────────────────────────────────
/** Fewer than this in ten minutes is a person running a few one-liners, or a short job. */
export const MIN_CALLS = 20;
/** A loop repeats itself. Below this share of distinct commands it is a loop. */
export const MIN_DISTINCT_RATIO = 0.7;
/** A build runs the compiler and the linker. An agent exploring runs many different programs. */
export const MIN_VERBS = 8;
/** Sustained, not one flurry. */
export const MIN_SPAN_SECONDS = 90;
/** A model's turn takes time: quicker than this between calls, typically, is a script. */
export const MIN_MEDIAN_GAP_SECONDS = 0.4;
/** Slower than this is too sparse to call a session. */
export const MAX_MEDIAN_GAP_SECONDS = 45;
/** Parallel tool calls happen; a quarter of all calls arriving three-to-a-second is a script. */
export const MAX_BURST_SHARE = 0.25;
/** Discovery verbs at or above this make it look like reconnaissance rather than work. */
export const RECON_VERBS_FOR_HIGH = 4;
/** Days on which this user on this host has shown the pattern before, at which it is established and no longer reported. */
export const ESTABLISHED_DAYS = 3;

const SHELLS = /^(bash|sh|zsh|dash|ksh|fish|cmd|powershell|pwsh)$/;
const RECON = new Set([
  "whoami", "id", "hostname", "uname", "ipconfig", "ifconfig", "ip", "net", "net1", "nltest", "systeminfo", "ps", "tasklist",
  "netstat", "ss", "arp", "route", "getent", "dsquery", "klist", "cmdkey", "nmap", "nslookup", "dig", "quser", "qwinsta",
  "w", "who", "last", "lsblk", "mount", "df", "env", "printenv", "set", "wmic", "get-aduser", "get-adcomputer", "get-process",
  "get-localuser", "get-localgroup", "get-netipconfiguration", "sudo-l", "crontab", "schtasks", "sc", "reg", "find", "locate",
]);
const SECRETS = /\/etc\/shadow|\/etc\/sudoers|\.ssh\/|id_rsa|id_ed25519|\.aws\/credentials|\.kube\/config|\.docker\/config\.json|\.npmrc|\.git-credentials|\.netrc|\blsass\b|\\sam\b|\\ntds\.dit|\bsecurity\.evtx|\bmimikatz\b|\bvault\s+token|\.env\b|\bkeychain\b|\blogin data\b/i;
/** Words that start a segment without being the program it runs. */
const NOT_A_VERB = new Set(["cd", "echo", "sudo", "export", "set", "time", "nohup", "exec", "command", "env", "then", "do", "if", "fi", "done", "true", ":", "&", "start"]);

function unquote(s: string): string {
  const t = s.trim();
  if (t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")))) return t.slice(1, -1);
  return t;
}

/** The programs a command line names, one per `&&` / `;` / `|` segment. */
export function verbsOf(command: string): string[] {
  const out: string[] = [];
  for (const seg of command.split(/&&|\|\||[;|\n]/)) {
    const words = seg.trim().split(/\s+/).filter(Boolean);
    let i = 0;
    while (i < words.length) {
      const w = words[i].replace(/^["'(]+|["')]+$/g, "");
      const lower = w.toLowerCase();
      if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) { i++; continue; }          // FOO=bar cmd
      if (lower === "sudo" && words[i + 1] === "-l") { out.push("sudo-l"); break; }
      if (lower === "cd") break;                                           // the whole segment is the cd
      if (NOT_A_VERB.has(lower) || /^-/.test(w)) { i++; continue; }
      const base = lower.replace(/^.*[\\/]/, "").replace(/\.exe$/, "");
      if (base && /^[a-z0-9][a-z0-9._+-]*$/.test(base)) out.push(base);
      break;
    }
  }
  return out;
}

/**
 * `bash -c "…"`, `/bin/sh -lc '…'`, `cmd.exe /d /s /c "…"`,
 * `powershell -NoProfile -Command "…"` → the shell and what it was asked to run.
 * Anything else — a shell opened to be typed into, a program that is not a
 * shell — is null.
 */
export function parseShellCall(commandLine: string): { shell: string; command: string } | null {
  if (typeof commandLine !== "string" || commandLine.length < 5 || commandLine.length > 8192) return null;
  const m = /^\s*"?(?:[^\s"]*[\\/])?([A-Za-z]+)(?:\.exe)?"?\s+([\s\S]+)$/i.exec(commandLine);
  if (!m) return null;
  const shell = m[1].toLowerCase();
  if (!SHELLS.test(shell)) return null;
  const rest = m[2];
  let inner: RegExpExecArray | null;
  if (shell === "cmd") inner = /(?:^|\s)\/[ck]\s+([\s\S]+)$/i.exec(rest);
  else if (shell === "powershell" || shell === "pwsh") inner = /(?:^|\s)-(?:c|command|encodedcommand|enc|e)\s+([\s\S]+)$/i.exec(rest);
  else inner = /(?:^|\s)-[a-zA-Z]*c\s+([\s\S]+)$/.exec(rest);
  if (!inner) return null;
  const command = unquote(inner[1]);
  return command.length >= 2 ? { shell, command } : null;
}

/** A command line out of a log line that carries one in text, when there is no parsed field. */
const IN_MESSAGE: RegExp[] = [
  /"(?:command_line|CommandLine|cmdline|commandLine)"\s*:\s*"((?:[^"\\]|\\.){5,4000})"/,
  /\bProcess Command Line:\s*(.{5,4000}?)(?:\s{2,}|\r|\n|$)/,
  /\bCommandLine[:=]\s*(.{5,4000}?)(?:\s+(?:CurrentDirectory|User|LogonGuid|ParentImage|ParentCommandLine)[:=]|\r|\n|$)/,
];

/** The fresh-shell command a log records, if it records one. */
export function shellCallOf(log: { timestamp: Date | string | number; message?: string | null; processCommandLine?: string | null; id?: string }): ShellCall | null {
  let line = typeof log.processCommandLine === "string" && log.processCommandLine ? log.processCommandLine : "";
  if (!line && typeof log.message === "string") {
    const msg = log.message.length > 6000 ? log.message.slice(0, 6000) : log.message;
    for (const re of IN_MESSAGE) {
      const m = re.exec(msg);
      if (m) { line = m[1].includes("\\") && re === IN_MESSAGE[0] ? m[1].replace(/\\(["\\/])/g, "$1") : m[1]; break; }
    }
  }
  if (!line) return null;
  const parsed = parseShellCall(line);
  if (!parsed) return null;
  const ts = new Date(log.timestamp).getTime();
  if (!Number.isFinite(ts)) return null;
  return { ts, shell: parsed.shell, command: parsed.command, verbs: verbsOf(parsed.command), id: log.id };
}

/**
 * Do these calls — one user, one host, one window — have an agent's pace?
 * null when they do not; a verdict with the numbers when they do.
 */
export function assessPace(callsIn: ShellCall[]): PaceVerdict | null {
  if (callsIn.length < MIN_CALLS) return null;
  const calls = [...callsIn].sort((a, b) => a.ts - b.ts);
  const distinct = new Set(calls.map((c) => c.command));
  if (distinct.size < MIN_CALLS || distinct.size / calls.length < MIN_DISTINCT_RATIO) return null;

  const verbs = new Set<string>();
  for (const c of calls) for (const v of c.verbs) verbs.add(v);
  if (verbs.size < MIN_VERBS) return null;

  const spanSeconds = (calls[calls.length - 1].ts - calls[0].ts) / 1000;
  if (spanSeconds < MIN_SPAN_SECONDS) return null;

  const gaps: number[] = [];
  for (let i = 1; i < calls.length; i++) gaps.push((calls[i].ts - calls[i - 1].ts) / 1000);
  gaps.sort((a, b) => a - b);
  const medianGapSeconds = gaps[Math.floor(gaps.length / 2)];
  if (medianGapSeconds < MIN_MEDIAN_GAP_SECONDS || medianGapSeconds > MAX_MEDIAN_GAP_SECONDS) return null;

  // Counted by the second, so a source that only records whole seconds is
  // judged the same way as one with milliseconds.
  const perSecond = new Map<number, number>();
  for (const c of calls) { const s = Math.floor(c.ts / 1000); perSecond.set(s, (perSecond.get(s) ?? 0) + 1); }
  let inBursts = 0;
  for (const n of perSecond.values()) if (n >= 3) inBursts += n;
  const burstShare = inBursts / calls.length;
  if (burstShare > MAX_BURST_SHARE) return null;

  const reconVerbs = [...verbs].filter((v) => RECON.has(v)).sort();
  const touchesSecrets = calls.some((c) => SECRETS.test(c.command));
  const recon = reconVerbs.length >= RECON_VERBS_FOR_HIGH;
  const severity = recon && touchesSecrets ? "critical" : recon || touchesSecrets ? "high" : "medium";

  return {
    calls: calls.length, distinctCommands: distinct.size, distinctVerbs: verbs.size,
    spanSeconds: Math.round(spanSeconds), medianGapSeconds: Math.round(medianGapSeconds * 10) / 10,
    burstShare: Math.round(burstShare * 100) / 100, reconVerbs, touchesSecrets, severity,
    sample: calls.slice(0, 6).map((c) => `${c.shell} -c ${c.command.slice(0, 160)}`),
  };
}

/** What the alert says. */
export function describePace(user: string, host: string, v: PaceVerdict, priorDays: number): string {
  const what = v.reconVerbs.length >= RECON_VERBS_FOR_HIGH
    ? `, ${v.reconVerbs.length} of them discovery commands (${v.reconVerbs.slice(0, 6).join(", ")})`
    : "";
  const secrets = v.touchesSecrets ? " At least one command names a credential store or key file." : "";
  const before = priorDays === 0
    ? "This user has not shown this pattern on this host before."
    : `This user showed this pattern on this host on ${priorDays} earlier day${priorDays === 1 ? "" : "s"}; it is reported until it has been seen on ${ESTABLISHED_DAYS}.`;
  return `"${user}" on ${host} started ${v.calls} separate shells in ${Math.round(v.spanSeconds / 60)} min, one about every ${v.medianGapSeconds}s, `
    + `${v.distinctCommands} of them different commands naming ${v.distinctVerbs} different programs${what}. `
    + `A person types into one open shell; a script fires in bursts and repeats itself. Steady, varied, one-shell-per-command is how an LLM agent drives a host — `
    + `a coding assistant or an intruder's operator, and the commands are what tell them apart.${secrets} ${before}`;
}
