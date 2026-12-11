/** ExSIEM — release regression test. */
/**
 * Plain-English search, measured: a corpus of the ways analysts actually
 * phrase a question, each run through the built-in translator (the path every
 * search takes when no AI model is consulted) and read back through the
 * ENGINE's own parser — so what is checked is what the query will do, not the
 * string it happens to be.
 *
 * Measured on 2026-12-11 before the change this gate shipped with, 33 of the
 * 60 phrasings below came out wrong, and some of them dangerously so:
 *
 *   - "failed logins except from 10.0.0.5" searched for that address ONLY;
 *     "all traffic not from 10.0.0.0/8" searched inside that network.
 *   - "sudo commands run by root" grouped by a column called `root`.
 *   - "processes spawned by winword.exe" lost the binary: the words after
 *     "by" were skipped as an aggregation that was never emitted.
 *   - "were there any account lockouts this morning", "users added to domain
 *     admins", "connections from china or north korea" became an OR of every
 *     word in the sentence ("account OR lockouts OR morning").
 *   - "ssh logins as root", "logins by svc_backup", "alerts for jdoe" dropped
 *     the account; "logs for user alice.smith from monday" dropped the day;
 *     "show events where the destination is 8.8.8.8" matched either end.
 *   - "apache 500 errors" required level=error, which an access log never
 *     writes for a 500.
 *
 * Each case passes only if the parse has NO errors, carries the filters the
 * question asked for, and carries no filter on a word of grammar. The
 * "honest limits" section pins what the engine cannot express (clock time of
 * day, sequences, distinct-count thresholds): those degrade to the topic and
 * the window, never to a keyword soup.
 *
 * DB-free. Run: npx tsx tests/nl-plain-english-benchmark.test.ts
 */
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

process.env.SESSION_SECRET ||= randomBytes(48).toString("hex");
process.env.FIELD_ENCRYPTION_KEY ||= randomBytes(32).toString("hex");
process.env.EXSIEM_OFFLINE ||= "true";
process.env.DATABASE_URL ||= "postgresql://unused:unused@127.0.0.1:1/unused";

let passed = 0;
let failed = 0;
const failures: string[] = [];
function ok(cond: unknown, msg: string): void {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; failures.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

interface F { field: string; operator: string; value: unknown }
interface Parsed {
  source?: string;
  filters?: F[];
  pipes?: Array<{ type: string; args: Record<string, unknown> }>;
  timeRange?: { start?: Date; end?: Date };
  parseErrors?: string[];
}

/** [field ("*" = any), value (substring, case-insensitive), operator?] */
type Has = [string, string, string?];
interface Want {
  /** The virtual source (auth, ssh, web, …) or the parsed source (alerts, anomalies). */
  src?: string;
  /** No virtual source at all. */
  noSrc?: boolean;
  has?: Has[];
  lacks?: Array<[string, string?]>;
  /** A pipe of this type whose args mention this text. */
  pipe?: [string, string?];
  noPipes?: boolean;
  /** Same window as this engine time token. */
  win?: string;
  /** Window start equals this Date (UTC midnight). */
  startsAt?: Date;
}

const WEEKDAYS = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];
function mostRecent(day: string, skipToday = false): Date {
  const now = new Date();
  let back = (now.getUTCDay() - WEEKDAYS.indexOf(day) + 7) % 7;
  if (back === 0 && skipToday) back = 7;
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - back));
}

/** Words of grammar: a message filter on one of these is the translator giving up. */
const GRAMMAR = new Set([
  "who", "what", "which", "were", "was", "there", "any", "show", "me", "logged", "into", "after", "hours",
  "account", "accounts", "lockouts", "morning", "since", "9am", "traffic", "connections", "outbound", "except",
  "not", "from", "to", "added", "users", "user", "new", "created", "past", "cleared", "security", "event",
  "log", "large", "uploads", "over", "external", "hosts", "processes", "spawned", "by", "encoded", "commands",
  "service", "installs", "servers", "outside", "business", "impossible", "travel", "noisiest", "sources",
  "talk", "most", "password", "changes", "privileged", "run", "logins", "logon", "type", "events", "give",
  "all", "logs", "monday", "tuesday", "destination", "where", "is", "only", "warnings", "errors", "today",
  "or", "north", "network", "between", "and", "2am", "5am", "more", "than", "countries", "that", "failed",
  "then", "succeeded", "same", "ip", "excluding", "host", "blocked", "last", "night", "on", "for", "as",
]);

const CASES: Array<[string, Want]> = [
  // ── Who, where, when: the everyday shapes ──
  ["failed logins from 10.0.0.5 yesterday", { src: "auth", has: [["sourceIp", "10.0.0.5"], ["message", "fail"]], win: "yesterday" }],
  ["who logged into dc01 after hours", { src: "auth", has: [["_hostname", "dc01"]] }],
  ["did jsmith log in from a new country this week", { has: [["user", "jsmith"]], win: "this week" }],
  ["show me everything 10.1.2.3 talked to in the last 24 hours", { has: [["sourceIp", "10.1.2.3"]], win: "last 24h" }],
  ["what happened on srv-web-02 between 2026-12-01 and 2026-12-02", { has: [["_hostname", "srv-web-02"]] }],
  ["events from host fin-ws-17 in the last hour", { has: [["_hostname", "fin-ws-17"]], win: "last 1h" }],
  ["what did 192.168.1.50 do", { has: [["sourceIp", "192.168.1.50"]] }],
  ["show me events since 9am", { win: "today", noSrc: true, noPipes: true }],
  ["were there any account lockouts this morning", { src: "auth", has: [["message", "lock"]], win: "today" }],
  ["failed vpn logins last night", { src: "vpn", has: [["message", "fail"]], win: "last 24h" }],
  ["give me all the logs for user alice.smith from monday", { has: [["user", "alice.smith"]], startsAt: mostRecent("monday") }],
  ["rdp logins on last tuesday", { src: "rdp", startsAt: mostRecent("tuesday", true) }],

  // ── The account, however it is introduced ──
  ["logins by svc_backup outside business hours", { src: "auth", has: [["user", "svc_backup"]] }],
  ["ssh logins as root", { src: "ssh", has: [["user", "root"]] }],
  ["sudo commands run by root yesterday", { src: "privileged", has: [["user", "root"]], noPipes: true }],
  ["failed logins for admin", { src: "auth", has: [["user", "admin"], ["message", "fail"]] }],
  ["show me last week's critical alerts for jdoe", { src: "alerts", has: [["message", "jdoe"], ["severity", "critical"]], lacks: [["user"]] }],
  // …and the words after "by"/"for" that are NOT an account.
  ["logins by country", { src: "auth", lacks: [["user"]], pipe: ["count", "country"] }],
  ["events by severity", { lacks: [["user"]], pipe: ["count", "level"] }],
  ["dns lookups for weird long domains", { src: "dns", lacks: [["user"]] }],
  ["scheduled tasks created by non-admins", { src: "scheduler", lacks: [["user"]] }],
  ["processes spawned by winword.exe", { has: [["message", "winword.exe"]], noPipes: true }],

  // ── Account and audit activity, named by what happened ──
  ["new user accounts created in the past week", { has: [["np.winlog.event_id", "4720"], ["message", "account was created"]], win: "last 7d" }],
  ["users added to domain admins", { has: [["np.winlog.event_id", "4728"], ["np.winlog.event_id", "4732"], ["message", "domain admins"]] }],
  ["who cleared the security event log", { has: [["np.winlog.event_id", "1102"]], lacks: [["_virtual_winlog"]] }],
  ["password changes for privileged accounts", { src: "privileged", has: [["np.winlog.event_id", "4723"], ["np.winlog.event_id", "4724"]] }],
  ["service installs on servers last 3 days", { has: [["np.winlog.event_id", "7045"]], win: "last 3d" }],
  ["show logon type 10 events", { src: "auth", has: [["np.winlog.logon_type", "10"]] }],
  ["show powershell with encoded commands", { src: "powershell", has: [["message", "-enc"]] }],
  ["impossible travel for any user", { src: "anomalies", pipe: ["where", "travel"] }],

  // ── Negation: the analyst excluding something ──
  ["failed logins except from 10.0.0.5", { src: "auth", has: [["sourceIp", "10.0.0.5", "!="], ["message", "fail"]], lacks: [["sourceIp", "="]] }],
  ["all traffic not from 10.0.0.0/8", { has: [["_cidr", "10.0.0.0/8", "!="]] }],
  ["logins by user jdoe excluding host dc01", { src: "auth", has: [["user", "jdoe", "="], ["_hostname", "dc01", "not_contains"]] }],
  ["ssh logins not from china", { src: "ssh", has: [["message", "china", "not_contains"]] }],
  ["firewall traffic that was not blocked", { src: "firewall", has: [["action", "allow"]], lacks: [["action", "block"]] }],

  // ── Direction, size, geography, status ──
  ["show events where the destination is 8.8.8.8", { has: [["destinationIp", "8.8.8.8"]], lacks: [["sourceIp"]] }],
  ["source ip 10.9.9.9 failed logins", { src: "auth", has: [["sourceIp", "10.9.9.9"]], lacks: [["destinationIp"]] }],
  ["large uploads over 100 MB to external hosts", { pipe: ["where", "104857600"] }],
  ["outbound traffic to russia", { has: [["message", "russia"]] }],
  ["connections from china or north korea", { has: [["message", "china"], ["message", "north korea"]], pipe: ["where_or"] }],
  ["connections on port 3389 from outside the network", { has: [["*", "3389"]] }],
  ["apache 500 errors today", { src: "web", has: [["message", "500"], ["message", "apache"]], lacks: [["level"]], win: "today" }],
  ["show me only warnings from nginx", { src: "web", has: [["level", "warn"], ["message", "nginx"]] }],

  // ── Ranking and counting ──
  ["top 10 users with the most failed logins today", { src: "auth", pipe: ["top", "user"], win: "today" }],
  ["how many failed ssh attempts per source ip in the last 6 hours", { src: "ssh", pipe: ["count", "sourceIp"], win: "last 6h" }],
  ["show me the noisiest log sources", { pipe: ["top", "source"] }],
  ["which hosts talk the most", { pipe: ["top", "host.name"] }],
  ["list unique source ips hitting the vpn", { src: "vpn", pipe: ["dedup", "sourceIp"] }],
  ["average bytes sent per host", { pipe: ["stats", "avg"] }],
  ["count events by hour today", { pipe: ["timechart"], win: "today" }],
  ["how many alerts did we get this month", { src: "alerts", pipe: ["count"], win: "this month" }],

  // ── Topics and evidence that already worked, held where they are ──
  ["brute force attacks in the last hour", { src: "bruteforce", win: "last 1h" }],
  ["windows 4625 events from yesterday", { src: "winlog", has: [["np.winlog.event_id", "4625"]], win: "yesterday" }],
  ["events with threat score over 80", { has: [["threatScore", "80", ">"]] }],
  ["any mimikatz activity", { has: [["message", "mimikatz"]] }],
  ["cve-2024-3400 exploitation attempts", { src: "exploit", has: [["message", "CVE-2024-3400"]] }],
  ["rdp sessions from 10.20.0.0/16", { src: "rdp", has: [["_cidr", "10.20.0.0/16"]] }],
  ["firewall denies to port 445 this week", { src: "firewall", has: [["action", "deny"], ["*", "445"]] }],
  ["lateral movement using psexec", { src: "lateral", has: [["message", "psexec"]] }],
   // `okta` is the engine's word for its identity family.
  ["okta mfa push denied", { src: "iam", has: [["action", "deny"]] }],
];

/**
 * Round two, held out: written AFTER round one passed, then measured against
 * that translator — 46 of these 50 came out wrong. Typos, abbreviations,
 * lists of values, alert severity and status, limits and ordering, volumes.
 */
const CASES_2: Array<[string, Want]> = [
  // Typos and abbreviations
  ["faild ssh logins", { src: "ssh", has: [["message", "fail"]] }],
  ["failed loginz from 10.0.0.9", { src: "auth", has: [["sourceIp", "10.0.0.9"], ["message", "fail"]] }],
  ["show me erors from yesterday", { has: [["level", "error"]], win: "yesterday" }],
  ["auth fails from 10.1.1.1 last 30 mins", { src: "auth", has: [["message", "fail"], ["sourceIp", "10.1.1.1"]], win: "last 30m" }],
  ["fw denies from 10.2.2.2", { src: "firewall", has: [["action", "deny"]] }],
  ["account locked after failed attempts", { src: "auth", has: [["message", "lock"]] }],
  // Time
  ["events from 2 hours ago", { win: "last 2h", noSrc: true }],
  ["anything since yesterday", { startsAt: (() => { const n = new Date(); return new Date(Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate() - 1)); })() }],
  ["show failed logins in the last fortnight", { src: "auth", win: "last 14d" }],
  ["show me logins over the weekend", { src: "auth" }],
  // Lists of values
  ["logins from 10.0.0.1 or 10.0.0.2", { src: "auth", has: [["sourceIp", "10.0.0.1"], ["sourceIp", "10.0.0.2"]], pipe: ["where_or"] }],
  ["traffic between 10.0.0.5 and 10.0.0.9", { has: [["sourceIp", "10.0.0.5"], ["sourceIp", "10.0.0.9"]] }],
  ["traffic on port 22 or 3389", { has: [["port", "22"], ["port", "3389"]] }],
  ["connections to ports 80 and 443", { has: [["port", "80"], ["port", "443"]] }],
  ["everything except port 443", { has: [["port", "443", "!="]] }],
  ["events for users alice or bob", { has: [["user", "alice"], ["user", "bob"]] }],
  ["logs where user is not system", { has: [["user", "system", "!="]] }],
  // Evidence named by kind
  ["command line contains invoke-webrequest", { has: [["np.process.command_line", "invoke-webrequest"]] }],
  ["process lsass.exe accessed", { has: [["_process", "lsass.exe"]], lacks: [["message"]] }],
  ["show me powershell.exe executions on fin-ws-12", { has: [["_process", "powershell.exe"], ["_hostname", "fin-ws-12"]] }],
  ["anything weird with svc_backup", { has: [["message", "svc_backup"]], lacks: [["message", "weird"]] }],
  ["logins from 10.0.0.5 to dc01", { src: "auth", has: [["_hostname", "dc01"]] }],
  ["usb devices plugged in", { has: [["np.winlog.event_id", "6416"], ["message", "usb"]] }],
  ["access to admin shares", { src: "smb", has: [["message", "admin$"]] }],
  ["registry run key changes", { src: "registry", has: [["np.registry.key", "currentversion"]] }],
  ["kerberos tgs requests for svc_sql", { src: "kerberos", has: [["np.winlog.event_id", "4769"], ["user", "svc_sql"]] }],
  ["o365 mailbox forwarding rules", { src: "o365", has: [["message", "forward"]] }],
  ["cloudtrail console logins", { src: "aws", has: [["message", "consolelogin"]] }],
  ["github repo deletions", { src: "devops", has: [["message", "delet"]] }],
  // Alerts: severity, status, assignee, subject
  ["show me high severity alerts", { src: "alerts", has: [["severity", "high"]] }],
  ["critical and high alerts this week", { src: "alerts", has: [["severity", "high", ">="]], win: "this week" }],
  ["medium alerts", { src: "alerts", has: [["severity", "medium"]] }],
  ["unacknowledged alerts", { src: "alerts", has: [["status", "new"]] }],
  ["open alerts", { src: "alerts", has: [["status", "resolved", "!="], ["status", "closed", "!="]] }],
  ["alerts assigned to jdoe", { src: "alerts", has: [["assignedTo", "jdoe"]] }],
  ["ransomware alerts in the last 3 days", { src: "alerts", has: [["message", "ransomware"]], win: "last 3d" }],
  ["events with severity >= high", { has: [["level", "error"]], noSrc: true }],
  // Counting, ranking, limits, ordering
  ["how many unique users logged in today", { src: "auth", pipe: ["stats", "dc"] }],
  ["failed logins per user per day", { src: "auth", pipe: ["timechart", "user"] }],
  ["show the latest 50 events", { pipe: ["head", "50"] }],
  ["show 20 failed logins", { src: "auth", pipe: ["head", "20"] }],
  ["oldest events first", { pipe: ["sort", "asc"] }],
  ["sort failed logins by time", { src: "auth", pipe: ["sort", "timestamp"], lacks: [["timestamp"]] }],
  ["top source ips by bytes", { pipe: ["stats", "sum"] }],
  ["top 5 destinations for 10.0.0.5", { pipe: ["top", "destinationIp"] }],
  ["which users failed to log in the most", { src: "auth", pipe: ["top", "user"] }],
  ["who downloaded the most data", { pipe: ["stats", "sum"] }],
  ["timechart of failed logins over the last week", { src: "auth", pipe: ["timechart", "1440"] }],
  ["top 10 domains queried", { src: "dns", pipe: ["top", "dns.question.name"] }],
  ["first seen domains today", { src: "dns", win: "today" }],
];

/** What the engine cannot express. Each degrades to topic + window, never to a keyword soup. */
const HONEST_LIMITS: Array<[string, string, string]> = [
  ["logins between 2am and 5am", "auth", "clock time of day: the engine has no hour-of-day filter"],
  ["users who logged in from more than 3 countries", "auth", "a distinct-count threshold per user"],
  ["logins that failed and then succeeded from the same ip", "auth", "an ordered sequence of events"],
];

async function main(): Promise<void> {
  const T = await import("../server/nlHeuristicTranslator");
  const E = await import("../server/exqlEngine");

  const all = (p: Parsed): F[] => {
    const out: F[] = [...(p.filters ?? [])];
    for (const x of p.pipes ?? []) {
      if (x.type === "where") out.push(x.args as unknown as F);
      else if (x.type === "where_or") for (const g of (x.args.orGroups as F[][]) ?? []) out.push(...g);
    }
    return out;
  };
  const src = (p: Parsed): string | null =>
    p.filters?.find((f) => f.field.startsWith("_virtual_"))?.field.replace("_virtual_", "") ?? (p.source && p.source !== "logs" ? p.source : null);
  const matchVal = (f: F, v: string): boolean => String(f.value).toLowerCase().split("|").some((x) => x.includes(v.toLowerCase()));
  const sameWindow = (p: Parsed, token: string): boolean => {
    const ref = E.parseTimeRange(token);
    return !!p.timeRange?.start && !!ref.start && Math.abs(p.timeRange.start.getTime() - ref.start.getTime()) < 5000;
  };

  const check = (q: string, w: Want): string[] => {
    const exql = T.translateNaturalLanguageToExQL(q, { timeRange: "24h" });
    const p = E.parseExQLQuery(exql) as Parsed;
    const fs = all(p);
    const why: string[] = [];
    if (p.parseErrors?.length) why.push(`parse error: ${p.parseErrors.join("; ")}`);
    if (w.src && src(p) !== w.src) why.push(`source ${src(p)} ≠ ${w.src}`);
    if (w.noSrc && src(p)) why.push(`unexpected source ${src(p)}`);
    for (const [field, v, op] of w.has ?? []) {
      if (!fs.some((f) => (field === "*" || f.field === field) && matchVal(f, v) && (!op || f.operator === op))) why.push(`missing ${field} ${op ?? ""} ${v}`);
    }
    for (const [field, op] of w.lacks ?? []) {
      if (fs.some((f) => f.field === field && (!op || f.operator === op) || (field === "level" && f.field === "level"))) why.push(`unexpected ${field}${op ? " " + op : ""}`);
    }
    if (w.pipe && !(p.pipes ?? []).some((x) => x.type === w.pipe![0] && (!w.pipe![1] || JSON.stringify(x.args).includes(w.pipe![1])))) why.push(`no ${w.pipe.join(" ")} pipe`);
    if (w.noPipes && (p.pipes ?? []).length) why.push(`unexpected pipes ${p.pipes!.map((x) => x.type).join(",")}`);
    if (w.win && !sameWindow(p, w.win)) why.push(`window ≠ ${w.win}`);
    if (w.startsAt && p.timeRange?.start?.getTime() !== w.startsAt.getTime()) why.push(`window starts ${p.timeRange?.start?.toISOString()} ≠ ${w.startsAt.toISOString()}`);
    // Base filters and `where` leaves only: an activity rule's OR legs are its
    // own chosen phrases ("account was created"), not the question's grammar.
    const plain = [...(p.filters ?? []), ...(p.pipes ?? []).filter((x) => x.type === "where").map((x) => x.args as unknown as F)];
    const noise = plain.filter((f) => f.field === "message" && String(f.value).toLowerCase().split(/[|\s]+/).every((x) => GRAMMAR.has(x)));
    if (noise.length) why.push(`grammar searched as keywords: ${noise.map((f) => f.value).join(", ")}`);
    if (why.length) why.unshift(`→ ${exql}`);
    return why;
  };

  console.log(`\n── 1. ${CASES.length} analyst phrasings, read back through the engine ──`);
  let right = 0;
  for (const [q, w] of CASES) {
    const why = check(q, w);
    if (!why.length) right++;
    ok(why.length === 0, `"${q}"${why.length ? "  " + why.join(" | ") : ""}`);
  }
  console.log(`\n  benchmark: ${right}/${CASES.length} phrasings understood`);

  console.log(`\n── 1b. round two: ${CASES_2.length} held-out phrasings ──`);
  let right2 = 0;
  for (const [q, w] of CASES_2) {
    const why = check(q, w);
    if (!why.length) right2++;
    ok(why.length === 0, `"${q}"${why.length ? "  " + why.join(" | ") : ""}`);
  }
  console.log(`\n  benchmark round two: ${right2}/${CASES_2.length} phrasings understood`);

  console.log("\n── 2. honest limits: the topic and the window, never a keyword soup ──");
  for (const [q, lead, reason] of HONEST_LIMITS) {
    const why = check(q, { src: lead });
    ok(why.length === 0, `"${q}" (${reason})${why.length ? "  " + why.join(" | ") : ""}`);
  }

  console.log("\n── 3. the rule tables ──");
  for (const r of T.NL_ACTIVITY_RULES) {
    const probe = r.filter ? `${r.lead ?? ""} ${r.filter} last 1h ${r.pipe ? "| " + r.pipe : ""}` : `${r.lead} last 1h | ${r.pipe}`;
    const p = E.parseExQLQuery(probe.trim()) as Parsed;
    ok(!p.parseErrors?.length && (all(p).length > 0 || (p.pipes ?? []).length > 0), `activity rule ${r.re.source.slice(0, 40)}… parses to filters: ${probe.trim()}`);
    // Beside an ip: filter too — the engine refuses a BARE keyword as one OR alternative there.
    const withIp = E.parseExQLQuery(r.filter ? `${r.lead ?? ""} ip:10.1.1.1 ${r.filter} last 1h`.trim() : `${r.lead} ip:10.1.1.1 last 1h | ${r.pipe}`) as Parsed;
    ok(!withIp.parseErrors?.length, `activity rule still parses beside ip: (${r.filter || r.pipe})`);
  }

  console.log("\n── 4. the front door says so ──");
  const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
  const para = readme.split(/\n\s*\n/).find((x) => x.includes("tests/nl-plain-english-benchmark.test.ts")) ?? "";
  ok(/\bexcept\b/.test(para) && /\bexcluding\b/.test(para) && /account lockouts/i.test(para) && /this morning/.test(para),
    "README has one paragraph naming the benchmark, negation, account activity and the new time phrases");

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed) { console.log("\nFailures:"); for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
