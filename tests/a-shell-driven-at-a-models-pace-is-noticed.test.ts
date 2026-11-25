/** ExSIEM — release regression test. */
/**
 * A shell driven at a model's pace is noticed — and a person, a build and a
 * loop are not mistaken for one.
 *
 * WHY. An LLM agent that has a shell runs each command as its own fresh
 * `sh -c "…"`, one every few seconds, for minutes, nearly every one different.
 * A person types into one open shell; a script fires in bursts and repeats
 * itself. That steady, varied, one-shell-per-command shape is the agent's, and
 * it is the same for a developer's coding assistant and for an intruder's
 * operator. ExSIEM had rules for what an agent framework looks like and nothing
 * for how an agent BEHAVES at a shell.
 *
 * WHAT IS PINNED.
 *   1. The command a log records is read from the parsed field and from the
 *      three text shapes process logs arrive in; a shell opened to be typed
 *      into, or a program that is not a shell, is not one.
 *   2. The verdict, on generated sessions with real commands:
 *        a model's pace             → reported
 *        …that does discovery and reads credential files → critical
 *        a build (bursts, few programs)                  → not
 *        a loop (one command, repeated)                  → not
 *        a person's handful of one-liners                → not
 *        configuration management (steady, few programs) → not
 *        a fast script (varied, but milliseconds apart)  → not
 *        just under each threshold                       → not
 *      and a source that records only whole seconds is judged the same.
 *   3. Live, through the real analysis cycle and database: the session raises
 *      one agent_pace anomaly naming the user and host; a user who has shown
 *      the pattern on that host on three earlier days is not reported; the
 *      same commands arriving only as Sysmon text are read just the same.
 *
 * What this cannot show: that a given real agent produces this shape. The
 * sessions here are generated to the description in server/agentPace.ts, not
 * captured from one.
 *
 * Run: npx tsx --env-file=.env tests/a-shell-driven-at-a-models-pace-is-noticed.test.ts
 */
import { randomUUID } from "node:crypto";
import { requireLiveDb } from "./_require-live-db";
import {
  parseShellCall, verbsOf, shellCallOf, assessPace, describePace,
  MIN_CALLS, MIN_VERBS, MIN_SPAN_SECONDS, ESTABLISHED_DAYS, type ShellCall,
} from "../server/agentPace";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };

// Commands of the kind a coding assistant runs while working in a repository.
const WORK = [
  "ls -la", "cat package.json", "git status", "grep -rn 'TODO' src | head -20", "sed -n 1,80p src/index.ts", "npm test -- --run", "node scripts/check.js",
  "git diff --stat", "wc -l src/*.ts", "head -40 README.md", "python3 tools/gen.py --dry-run", "find src -name '*.test.ts'", "git log --oneline -5",
  "npx tsc --noEmit", "cat tsconfig.json", "tail -30 build.log", "rg -n 'export function' src/lib", "mkdir -p out/tmp", "cp src/a.ts out/tmp/a.ts", "diff src/a.ts out/tmp/a.ts",
  "npm run lint", "awk '{print $1}' data.txt | sort | uniq -c", "jq '.scripts' package.json", "git branch --show-current", "stat src/index.ts", "curl -s http://localhost:3000/health",
  "cat .gitignore", "sort -u names.txt", "touch out/done", "du -sh node_modules", "tree -L 2 src", "git show --stat HEAD", "node -v", "cut -d, -f1 rows.csv | head",
  "sed -n 80,160p src/index.ts", "grep -c 'it(' tests/a.test.ts", "cat src/lib/util.ts", "npm ls --depth=0", "git stash list", "ls tests",
];
// What an operator's agent runs after landing on a host.
const INTRUDE = [
  "whoami", "id", "hostname", "uname -a", "ip addr", "netstat -tlnp", "ps aux | head -50", "cat /etc/passwd", "sudo -l", "cat /etc/shadow", "ls -la ~/.ssh/",
  "cat ~/.ssh/id_rsa", "cat ~/.aws/credentials", "find / -perm -4000 -type f 2>/dev/null", "getent group sudo", "crontab -l", "arp -a", "cat /etc/hosts", "df -h", "mount",
  "ss -tnp", "last -20", "w", "env", "ls /home", "cat ~/.bash_history | tail -50", "nslookup dc01", "route -n", "ls -la /opt", "cat /etc/crontab",
];
const BASE = Date.UTC(2026, 10, 20, 14, 0, 0);
/** `commands`, one fresh shell each, `gapMs` apart with a little jitter. */
function session(commands: string[], gapMs: number, opts: { start?: number; shell?: string; jitter?: number; wholeSeconds?: boolean } = {}): ShellCall[] {
  let t = opts.start ?? BASE;
  return commands.map((c, i) => {
    t += gapMs + ((i * 7919) % (opts.jitter ?? Math.max(1, Math.floor(gapMs / 3))));
    const ts = opts.wholeSeconds ? Math.floor(t / 1000) * 1000 : t;
    return { ts, shell: opts.shell ?? "bash", command: c, verbs: verbsOf(c), id: `c${i}` };
  });
}

console.log("\n=== 1. the command a log records ===");
{
  ok(parseShellCall('/bin/bash -c "ls -la /srv"')?.command === "ls -la /srv", "bash -c \"…\"");
  ok(parseShellCall("/usr/bin/zsh -lc 'git status'")?.command === "git status", "zsh -lc '…'");
  ok(parseShellCall("sh -c whoami")?.shell === "sh", "sh -c …");
  ok(parseShellCall('"C:\\Windows\\System32\\cmd.exe" /d /s /c "whoami /all"')?.command === "whoami /all", "cmd.exe /d /s /c \"…\"");
  ok(parseShellCall('powershell.exe -NoProfile -Command "Get-Process | Select -First 5"')?.shell === "powershell", "powershell -NoProfile -Command \"…\"");
  ok(parseShellCall("pwsh -c Get-ChildItem")?.command === "Get-ChildItem", "pwsh -c …");
  ok(parseShellCall("/bin/bash") === null && parseShellCall("bash --login") === null, "a shell opened to be typed into is not a call");
  ok(parseShellCall("/usr/bin/python3 -c 'print(1)'") === null && parseShellCall("gcc -c main.c") === null, "a program that is not a shell is not one, whatever its -c means");
  ok(verbsOf("cd /srv/app && ls -la | head -5").join(",") === "ls,head", "cd is where, not what: `cd /srv/app && ls -la | head -5` runs ls and head");
  ok(verbsOf("FOO=1 sudo /usr/bin/systemctl status nginx; echo done").join(",") === "systemctl", "assignments, sudo, a path and echo are not the program");
  ok(verbsOf("sudo -l").join(",") === "sudo-l", "`sudo -l` is its own thing");
  const at = new Date(BASE);
  ok(shellCallOf({ timestamp: at, processCommandLine: "bash -c 'id'" })?.command === "id", "read from the parsed process field");
  ok(shellCallOf({ timestamp: at, message: "Process Create: UtcTime: 2026-11-20 14:00:00.123 Image: /usr/bin/bash CommandLine: /usr/bin/bash -c uname -a CurrentDirectory: /home/dev User: dev" })?.command === "uname -a", "…from Sysmon's text");
  ok(shellCallOf({ timestamp: at, message: 'A new process has been created. New Process Name: C:\\Windows\\System32\\cmd.exe  Process Command Line: cmd.exe /c "net user"  Token Elevation Type: %%1936' })?.command === "net user", "…from a Windows 4688 line");
  ok(shellCallOf({ timestamp: at, message: '{"event":"exec","user":"dev","command_line":"sh -c \\"cat /etc/hosts\\"","pid":4411}' })?.command === "cat /etc/hosts", "…and from JSON");
  ok(shellCallOf({ timestamp: at, message: "sshd[311]: Accepted publickey for dev from 10.0.0.5 port 50112" }) === null, "a log that records no command is not one");
}

console.log("\n=== 2. the verdict ===");
{
  const work = assessPace(session(WORK, 6000));
  ok(work && work.calls === 40 && work.severity === "medium", `a model's pace — 40 different commands, one about every 7 s — is reported, at medium  [${work ? `${work.calls} calls, ${work.distinctVerbs} programs, median ${work.medianGapSeconds}s, burst ${work.burstShare}` : "not reported"}]`);
  const intr = assessPace(session(INTRUDE, 4000));
  ok(intr?.severity === "critical" && intr.touchesSecrets && intr.reconVerbs.length >= 4, `discovery commands and credential files make it critical  [${intr?.severity}; recon: ${intr?.reconVerbs.slice(0, 6).join(", ")}]`);
  const reconOnly = assessPace(session(INTRUDE.filter((c) => !/shadow|\.ssh|\.aws|history/.test(c)).concat(["ls /srv", "cat /etc/os-release", "ls /var/www", "cat /etc/resolv.conf"]), 4000));
  ok(reconOnly?.severity === "high", `discovery alone is high  [${reconOnly?.severity}]`);
  ok(/started 40 separate shells/.test(describePace("dev", "build-07", work!, 0)) && /has not shown this pattern on this host before/.test(describePace("dev", "build-07", work!, 0)),
    "the alert says what was seen and that it is new for this user on this host");

  const build = Array.from({ length: 240 }, (_, i) => `gcc -O2 -c src/mod${i}.c -o obj/mod${i}.o`);
  ok(assessPace(session(build, 90, { jitter: 20, shell: "sh" })) === null, "a build — 240 compiler runs in bursts — is not");
  ok(assessPace(session(Array.from({ length: 60 }, () => "curl -s http://127.0.0.1:9100/metrics"), 5000)) === null, "a loop — one command every 5 s — is not");
  ok(assessPace(session(WORK.slice(0, 7), 40_000)) === null, "a person's handful of one-liners is not");
  const cm = Array.from({ length: 50 }, (_, i) => i % 3 === 0 ? `mkdir -p /tmp/.cm/t${i}` : i % 3 === 1 ? `python3 /tmp/.cm/t${i}/module.py` : `rm -rf /tmp/.cm/t${i}`);
  ok(assessPace(session(cm, 3000)) === null, "configuration management — steady, different every time, three programs — is not");
  ok(assessPace(session(WORK, 40, { jitter: 10 })) === null, "a fast script — the same varied commands, milliseconds apart — is not");
  ok(assessPace(session(WORK.slice(0, MIN_CALLS - 1), 6000)) === null, `${MIN_CALLS - 1} calls is one too few`);
  ok(assessPace(session(WORK.slice(0, 24), Math.floor(((MIN_SPAN_SECONDS - 10) * 1000) / 24), { jitter: 1 })) === null, `24 calls inside ${MIN_SPAN_SECONDS - 10} s is a flurry, not a session`);
  const fewVerbs = WORK.filter((c) => /^(ls|cat|git|sed|head|grep|wc)\b/.test(c)).concat(Array.from({ length: 14 }, (_, i) => `cat src/file${i}.ts`));
  ok(new Set(fewVerbs.flatMap(verbsOf)).size < MIN_VERBS && assessPace(session(fewVerbs, 6000)) === null, `fewer than ${MIN_VERBS} different programs is not`);
  const secs = assessPace(session(WORK, 3300, { wholeSeconds: true }));
  ok(secs && secs.calls === 40, `a source that records only whole seconds is judged the same  [${secs ? `median ${secs.medianGapSeconds}s, burst ${secs.burstShare}` : "not reported"}]`);
}

// Fails closed in CI when there is no database, rather than passing on the pure half alone.
if (!requireLiveDb("the live analysis cycle")) {
  console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

console.log("\n=== 3. live: the real analysis cycle on a real database ===");
const TENANT = `pace-${randomUUID().slice(0, 13)}`;
const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { runUebaAnalysis } = await import("../server/uebaEngine");
const cleanup = async () => {
  // The cycle escalates in the background (an offense, then a case for it); let that land before removing the tenant.
  await new Promise((r) => setTimeout(r, 2500));
  for (const t of ["cases", "ueba_anomalies", "ueba_user_profiles", "alerts", "offenses", "security_logs"])
    await db.execute(sql.raw(`DELETE FROM ${t} WHERE tenant_id='${TENANT}'`)).catch(() => {});
  await db.execute(sql.raw(`DELETE FROM tenants WHERE id='${TENANT}'`)).catch(() => {});
};
try {
  await db.execute(sql`INSERT INTO tenants (id, name, contact_email) VALUES (${TENANT}, 'agent pace', 'pace@example.test') ON CONFLICT (id) DO NOTHING`);
  const q = (x: string) => `'${x.replace(/'/g, "''")}'`;
  const rows: string[] = [];
  /** One process-creation log per command: `parsed` puts the command line in the normalized record, otherwise it is only in Sysmon's text. */
  const add = (user: string, host: string, commands: string[], startMs: number, gapMs: number, parsed: boolean) => {
    for (const c of session(commands, gapMs, { start: startMs })) {
      const line = `/bin/bash -c ${JSON.stringify(c.command)}`;
      const payload = parsed ? q(JSON.stringify({ process: { name: "bash", command_line: line } })) + "::jsonb" : "NULL";
      const msg = parsed ? `process started pid=${4000 + rows.length}` : `Process Create: Image: /bin/bash CommandLine: ${line} CurrentDirectory: /home/${user} User: ${user}`;
      rows.push(`('${randomUUID()}','${TENANT}',to_timestamp(${c.ts / 1000}),${q(host)},'info',${q(msg)},'process',${q(user)},${payload})`);
    }
  };
  const now = Date.now();
  const inWindow = now - 8 * 60_000;
  add("dana", "build-07", WORK, inWindow, 6000, true);                        // new on this host
  add("mallory", "db-02", INTRUDE, inWindow, 4000, false);                    // only Sysmon text
  add("omar", "dev-11", WORK, inWindow, 6000, true);                          // …and on three earlier days
  for (let d = 1; d <= ESTABLISHED_DAYS; d++) add("omar", "dev-11", WORK, Math.floor((now - d * 86_400_000) / 600_000) * 600_000 + 30_000, 6000, true);
  add("pat", "build-07", Array.from({ length: 200 }, (_, i) => `gcc -c m${i}.c`), inWindow, 100, true);   // a build
  await db.execute(sql.raw(`INSERT INTO security_logs (id,tenant_id,timestamp,source,level,message,category,"user",normalized_payload) VALUES ${rows.join(",")}`));

  await runUebaAnalysis(TENANT);
  const got = ((await db.execute(sql`SELECT anomaly_type, severity, description, evidence_data FROM ueba_anomalies WHERE tenant_id = ${TENANT} AND anomaly_type = 'agent_pace'`)) as any).rows as any[];
  const of = (u: string) => got.filter((r) => r.description.includes(`"${u}"`));
  ok(of("dana").length === 1 && /on build-07 started 40 separate shells/.test(of("dana")[0].description), `the session raises one anomaly naming the user and the host  [${of("dana").length}: ${of("dana")[0]?.description.slice(0, 90)}…]`);
  ok(of("dana")[0]?.severity === "medium" && of("dana")[0]?.evidence_data?.host === "build-07" && of("dana")[0]?.evidence_data?.calls === 40, "…at medium, with the numbers on it as fields");
  ok(of("mallory").length === 1 && of("mallory")[0].severity === "critical", `the same shape arriving only as Sysmon text is read, and its discovery and credential commands make it critical  [${of("mallory")[0]?.severity}]`);
  ok(of("omar").length === 0, `a user who showed the pattern on that host on ${ESTABLISHED_DAYS} earlier days is not reported  [${of("omar").length}]`);
  ok(of("pat").length === 0, "and the build beside them is not");
} finally {
  await cleanup();
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed) console.log("FAILURES:\n - " + fails.join("\n - "));
process.exit(failed ? 1 : 0);
