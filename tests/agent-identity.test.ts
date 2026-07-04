/**
 * Agent Identity / Account & Logon Monitor Tests
 * (MITRE T1136 Create Account / T1098 Account Manipulation / T1078 Valid
 * Accounts / T1548 Sudo).
 *
 * Exercises agent/exsiem-identity.js with fully injected fs/exec/clock
 * collaborators — no live OS needed:
 *  - pure parsers: parsePasswd, parseGroup, parseAuthorizedKeys (+ SSH
 *    fingerprint, no key-blob leak), parseSudoers (NOPASSWD flag), parseNetUsers,
 *    parseNetLocalGroup, parseWinSecurityEvent, classifyWinEvent, isNologinShell,
 *    techniqueFamily, baseName
 *  - diffAccounts added / changed (detail differs for same id) / removed
 *  - baseline-then-diff lifecycle: first poll seeds silently (no events, a count
 *    log), later polls emit added(warning)/priv-change(error)/removed(info)
 *  - per-platform enumeration with injected fakes: Linux passwd/group/sudoers/
 *    ssh keys; Windows net user + Administrators + Security event log; macOS dscl
 *  - UID→0 escalation and nologin→shell change reclassified to T1078.003
 *  - each emitted event carries source/category 'identity' + MITRE technique +
 *    mitre{} + correct level (error for UID→0 / NOPASSWD / new priv-group member)
 *  - the offending subject/detail is fed through pre-detection (added/changed
 *    only; removed is not fed)
 *  - the emit path is rate-limited with a drop-count summary
 *  - garbage / throwing fs + exec never propagate out of poll()/enumerate()
 *
 * Same standalone style as tests/agent-persist.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createIdentity,
  TECHNIQUES,
  PRIV_GROUPS,
  HIGH_GROUPS,
  parsePasswd,
  parseGroup,
  parseAuthorizedKeys,
  parseSudoers,
  parseNetUsers,
  parseNetLocalGroup,
  parseWinSecurityEvent,
  classifyWinEvent,
  diffAccounts,
  techniqueFamily,
  baseName,
  isNologinShell,
  sshFingerprint,
  makeRecord,
} = requireCjs("../agent/exsiem-identity.js");
const { createPreDetect } = requireCjs("../agent/exsiem-predetect.js");

// ── Test framework ────────────────────────────────────────────────────────────
let passed = 0;
let failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function assertEq(a: any, e: any, name: string) {
  const ok = JSON.stringify(a) === JSON.stringify(e);
  if (!ok) process.stdout.write(`     got: ${JSON.stringify(a)}  expected: ${JSON.stringify(e)}\n`);
  assert(ok, name);
}
function section(n: string) { console.log(`\n── ${n} ──`); }

// ── Harness: an injectable virtual fs + exec ──────────────────────────────────
interface Sys {
  platform?: string;
  files?: Record<string, string>;
  dirs?: Record<string, string[]>;
  exec?: Record<string, string>;   // command-substring -> output
  evalProcess?: (rec: any) => any[];
  maxEventsPerSec?: number;
  homeRoot?: string;
  startAt?: number;
}
interface Harness {
  p: any;
  events: any[];
  logs: string[];
  fed: any[];
  clock: { t: number };
  files: Record<string, string>;
  dirs: Record<string, string[]>;
  execMap: Record<string, string>;
}
function makeIdentity(sys: Sys = {}): Harness {
  const events: any[] = [];
  const logs: string[] = [];
  const fed: any[] = [];
  const clock = { t: sys.startAt ?? 1_800_000_000_000 };
  const files = sys.files || {};
  const dirs = sys.dirs || {};
  const execMap = sys.exec || {};
  const p = createIdentity({
    platform: sys.platform || "linux",
    now: () => clock.t,
    maxEventsPerSec: sys.maxEventsPerSec,
    homeRoot: sys.homeRoot || "/home",
    log: (m: string) => logs.push(m),
    emit: (ev: any) => events.push(ev),
    evalProcess: (rec: any) => { fed.push(rec); return sys.evalProcess ? sys.evalProcess(rec) : []; },
    exec: (cmd: string) => {
      for (const key of Object.keys(execMap)) if (cmd.includes(key)) return execMap[key];
      return "";
    },
    readFileSync: (path: string) => {
      if (Object.prototype.hasOwnProperty.call(files, path)) return files[path];
      throw new Error("ENOENT " + path);
    },
    readdirSync: (path: string) => {
      if (Object.prototype.hasOwnProperty.call(dirs, path)) return dirs[path];
      throw new Error("ENOTDIR " + path);
    },
    existsSync: (path: string) =>
      Object.prototype.hasOwnProperty.call(files, path) ||
      Object.prototype.hasOwnProperty.call(dirs, path),
  });
  return { p, events, logs, fed, clock, files, dirs, execMap };
}

const changes = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.changeType);
const byType = (h: Harness, t: string) => changes(h).filter((e) => e.metadata.changeType === t);
const dropSummaries = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.droppedCount != null);
const detections = (h: Harness) => h.events.filter((e) => e.source === "pre-detection");
const bySurface = (h: Harness, s: string) => changes(h).filter((e) => e.metadata.surface === s);

// ── Pure parsers: passwd ──────────────────────────────────────────────────────
section("Pure parsers: /etc/passwd");
{
  const text = [
    "# comment line",
    "root:x:0:0:root:/root:/bin/bash",
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
    "eve:x:1001:1001:Eve:/home/eve:/bin/bash",
    "garbage-line-no-colons",
  ].join("\n");
  const u = parsePasswd(text);
  assertEq(u.length, 3, "passwd: 3 valid users (comment + garbage skipped)");
  assertEq(u[0].name, "root", "passwd: name parsed");
  assertEq(u[0].uid, 0, "passwd: uid parsed (0)");
  assertEq(u[0].shell, "/bin/bash", "passwd: shell parsed");
  assertEq(u[0].home, "/root", "passwd: home parsed");
  assertEq(u[1].shell, "/usr/sbin/nologin", "passwd: nologin shell parsed");
  assertEq(u[2].uid, 1001, "passwd: high uid parsed");
  assertEq(parsePasswd("").length, 0, "passwd: empty -> []");
  assertEq(parsePasswd(null as any).length, 0, "passwd: null -> [] (no throw)");
}

// ── Pure parsers: group ───────────────────────────────────────────────────────
section("Pure parsers: /etc/group");
{
  const text = [
    "root:x:0:",
    "sudo:x:27:alice,bob",
    "docker:x:998:eve",
    "# comment",
    "adm:x:4:syslog",
  ].join("\n");
  const g = parseGroup(text);
  assertEq(g.length, 4, "group: 4 groups (comment skipped)");
  const sudo = g.find((x: any) => x.name === "sudo");
  assertEq(sudo.members, ["alice", "bob"], "group: sudo members parsed");
  assertEq(sudo.gid, 27, "group: gid parsed");
  const root = g.find((x: any) => x.name === "root");
  assertEq(root.members, [], "group: empty member list -> []");
  const docker = g.find((x: any) => x.name === "docker");
  assertEq(docker.members, ["eve"], "group: docker member parsed");
  assertEq(parseGroup("").length, 0, "group: empty -> []");
}

// ── Pure parsers: authorized_keys ─────────────────────────────────────────────
section("Pure parsers: authorized_keys (+ fingerprint, no blob leak)");
{
  const blob = "AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterialForTesting01234567";
  const text = [
    "# a comment",
    `ssh-ed25519 ${blob} eve@laptop`,
    `command="/bin/backup",no-pty ssh-rsa AAAAB3NzaC1yc2EAAAADrestrictedkeyblobxyz root@ops`,
    "not-a-key-line junk here",
    "",
  ].join("\n");
  const keys = parseAuthorizedKeys(text);
  assertEq(keys.length, 2, "authkeys: 2 keys (comment + junk skipped)");
  assertEq(keys[0].type, "ssh-ed25519", "authkeys: key type parsed");
  assertEq(keys[0].comment, "eve@laptop", "authkeys: comment parsed");
  assertEq(keys[0].options, null, "authkeys: no options -> null");
  assert(/^SHA256:/.test(keys[0].keyId), "authkeys: keyId is a SHA256 fingerprint");
  assert(!keys[0].keyId.includes(blob), "authkeys: keyId does NOT contain the raw key blob");
  assertEq(keys[1].type, "ssh-rsa", "authkeys: type parsed past options prefix");
  assert(keys[1].options != null && keys[1].options.includes("command="), "authkeys: options prefix captured");
  assert(keys[1].comment === "root@ops", "authkeys: comment after options+blob");
  assertEq(parseAuthorizedKeys("").length, 0, "authkeys: empty -> []");

  // fingerprint determinism + garbage tolerance
  assertEq(sshFingerprint(blob), sshFingerprint(blob), "fingerprint: deterministic");
  assert(sshFingerprint("") === "SHA256:invalid", "fingerprint: empty -> invalid marker");
  assert(sshFingerprint(blob) !== sshFingerprint("AAAAdifferentkeymaterial=="), "fingerprint: distinct blobs distinct ids");
}

// ── Pure parsers: sudoers ─────────────────────────────────────────────────────
section("Pure parsers: sudoers (NOPASSWD flag)");
{
  const text = [
    "# sudoers",
    "Defaults env_reset",
    "User_Alias ADMINS = alice, bob",
    "root ALL=(ALL:ALL) ALL",
    "%sudo ALL=(ALL:ALL) ALL",
    "deploy ALL=(ALL) NOPASSWD: ALL",
    "#includedir /etc/sudoers.d",
  ].join("\n");
  const grants = parseSudoers(text);
  assertEq(grants.length, 3, "sudoers: 3 grants (Defaults/alias/comment/include skipped)");
  assertEq(grants[0].spec, "root", "sudoers: root spec");
  assertEq(grants[0].nopasswd, false, "sudoers: root not NOPASSWD");
  assertEq(grants[1].spec, "%sudo", "sudoers: %group spec");
  assertEq(grants[2].spec, "deploy", "sudoers: deploy spec");
  assertEq(grants[2].nopasswd, true, "sudoers: NOPASSWD flag detected");
  assertEq(parseSudoers("").length, 0, "sudoers: empty -> []");
}

// ── Pure parsers: net user / net localgroup ───────────────────────────────────
section("Pure parsers: net user / net localgroup");
{
  const netUser = [
    "User accounts for \\\\HOST",
    "",
    "-------------------------------------------------------------------------------",
    "Administrator            DefaultAccount           Guest",
    "eviladmin                WDAGUtilityAccount",
    "The command completed successfully.",
    "",
  ].join("\n");
  const users = parseNetUsers(netUser);
  assert(users.includes("Administrator") && users.includes("eviladmin"), "net user: names across columns parsed");
  assert(!users.some((u: string) => /command completed/i.test(u)), "net user: footer excluded");
  assert(!users.some((u: string) => /^-+$/.test(u)), "net user: dashed rule excluded");
  assertEq(users.length, 5, "net user: 5 account names");

  const localGroup = [
    "Alias name     administrators",
    "Comment        Administrators have complete access",
    "",
    "Members",
    "",
    "-------------------------------------------------------------------------------",
    "Administrator",
    "eviladmin",
    "The command completed successfully.",
    "",
  ].join("\n");
  const members = parseNetLocalGroup(localGroup);
  assertEq(members, ["Administrator", "eviladmin"], "net localgroup: members after the rule, footer excluded");
  assertEq(parseNetLocalGroup("").length, 0, "net localgroup: empty -> []");
}

// ── Pure parsers: Windows Security event + classification ─────────────────────
section("Pure parsers: Windows Security event + classifyWinEvent");
{
  const evt4720 = [
    "Event[0]:",
    "  Log Name: Security",
    "  Event ID: 4720",
    "  Description:",
    "  A user account was created.",
    "  Subject:",
    "     Account Name: admin",
    "  New Account:",
    "     Account Name: backdoor",
  ].join("\n");
  const p1 = parseWinSecurityEvent(evt4720);
  assertEq(p1.eventId, 4720, "winevent: EventID parsed");
  assertEq(p1.subjectUser, "admin", "winevent: subject (first Account Name)");
  assertEq(p1.targetUser, "backdoor", "winevent: target (last Account Name)");
  assert(parseWinSecurityEvent("no id here") === null, "winevent: no id -> null");

  const evt4732 = [
    "  Event ID: 4732",
    "  Subject:",
    "     Account Name: admin",
    "  Member:",
    "     Account Name: eve",
    "  Group:",
    "     Group Name: Administrators",
  ].join("\n");
  const p2 = parseWinSecurityEvent(evt4732);
  assertEq(p2.groupName, "Administrators", "winevent: Group Name parsed");

  assertEq(classifyWinEvent(4720).techniqueId, "T1136.001", "classify: 4720 -> T1136.001");
  assertEq(classifyWinEvent(4720).changeType, "added", "classify: 4720 changeType added");
  assertEq(classifyWinEvent(4722).techniqueId, "T1136.001", "classify: 4722 (enabled) -> T1136.001");
  assertEq(classifyWinEvent(4724).techniqueId, "T1098", "classify: 4724 (password reset) -> T1098");
  assertEq(classifyWinEvent(4728).techniqueId, "T1098", "classify: 4728 (global group add) -> T1098");
  assertEq(classifyWinEvent(4732, "Administrators").high, true, "classify: 4732 into Administrators is high");
  assertEq(classifyWinEvent(4732, "Users").high, false, "classify: 4732 into Users is not high");
  assertEq(classifyWinEvent(4672).techniqueId, "T1078", "classify: 4672 (special privs) -> T1078");
  assert(classifyWinEvent(9999) === null, "classify: unknown id -> null");
}

// ── Helpers: isNologinShell / techniqueFamily / baseName / makeRecord ─────────
section("Helpers: isNologinShell / techniqueFamily / baseName / makeRecord");
{
  assert(isNologinShell("/usr/sbin/nologin"), "nologin: /usr/sbin/nologin -> true");
  assert(isNologinShell("/bin/false"), "nologin: /bin/false -> true");
  assert(isNologinShell(""), "nologin: empty shell -> true");
  assert(!isNologinShell("/bin/bash"), "nologin: /bin/bash -> false");
  assertEq(techniqueFamily("T1078.003"), "T1078", "techniqueFamily: sub -> family");
  assertEq(techniqueFamily("T1098"), "T1098", "techniqueFamily: family unchanged");
  assertEq(baseName("/home/eve/.ssh/authorized_keys"), "authorized_keys", "baseName: posix");
  const r = makeRecord("local-user", "local-user|eve", "eve", "  uid=0   shell=x  ", "eve", "T1136.001", { uid: 0 });
  assertEq(r.techniqueName, TECHNIQUES["T1136.001"], "makeRecord: technique name resolved");
  assertEq(r.detail, "uid=0 shell=x", "makeRecord: detail whitespace-collapsed");
  assertEq(r.uid, 0, "makeRecord: extra fields merged");
  assert(PRIV_GROUPS.includes("docker") && HIGH_GROUPS.has("docker"), "consts: docker is privileged + high");
}

// ── diffAccounts ──────────────────────────────────────────────────────────────
section("diffAccounts: added / changed / removed");
{
  const a = makeRecord("local-user", "u|a", "a", "uid=1000 shell=/bin/bash", "a", "T1136.001", { uid: 1000 });
  const b = makeRecord("local-user", "u|b", "b", "uid=1001 shell=/bin/bash", "b", "T1136.001", { uid: 1001 });
  const bMod = makeRecord("local-user", "u|b", "b", "uid=0 shell=/bin/bash", "b", "T1136.001", { uid: 0 });
  const c = makeRecord("ssh-authorized-key", "k|c", "c", "ssh-ed25519 SHA256:x", "c", "T1098.004", {});

  const d = diffAccounts([a, b], [a, bMod, c]);
  assertEq(d.added.map((x: any) => x.id), ["k|c"], "diff: added = the new id");
  assertEq(d.added[0].changeType, "added", "diff: added changeType tag");
  assertEq(d.changed.map((x: any) => x.id), ["u|b"], "diff: changed = the id whose detail differs");
  assertEq(d.changed[0].changeType, "changed", "diff: changed changeType tag");
  assertEq(d.changed[0].previousDetail, "uid=1001 shell=/bin/bash", "diff: changed carries previousDetail");
  assert(d.changed[0].previous && d.changed[0].previous.uid === 1001, "diff: changed carries previous record");
  assertEq(d.removed.length, 0, "diff: nothing removed here");

  const d2 = diffAccounts([a, b], [a]);
  assertEq(d2.removed.map((x: any) => x.id), ["u|b"], "diff: removed = id gone from current");
  assertEq(d2.removed[0].changeType, "removed", "diff: removed changeType tag");

  const d3 = diffAccounts([a, b], [a, b]);
  assert(d3.added.length === 0 && d3.changed.length === 0 && d3.removed.length === 0, "diff: identical lists -> no changes");

  const d4 = diffAccounts(null as any, undefined as any);
  assert(d4.added.length === 0 && d4.removed.length === 0, "diff: null/undefined inputs -> empty (no throw)");
}

// ── Linux enumeration ─────────────────────────────────────────────────────────
section("Linux enumeration: passwd / group / sudoers / ssh keys");
{
  const keyBlob = "AAAAC3NzaC1lZDI1NTE5AAAAIEnumTestKeyMaterial0123456789abcdef";
  const h = makeIdentity({
    platform: "linux",
    dirs: { "/etc/sudoers.d": ["deploy", "README"] },
    files: {
      "/etc/passwd": [
        "root:x:0:0:root:/root:/bin/bash",
        "svc:x:999:999:svc:/var/lib/svc:/usr/sbin/nologin",
        "eve:x:1001:1001:Eve:/home/eve:/bin/bash",
      ].join("\n"),
      "/etc/group": [
        "root:x:0:",
        "sudo:x:27:eve",
        "docker:x:998:eve",
        "users:x:100:eve",
      ].join("\n"),
      "/etc/sudoers": "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n",
      "/etc/sudoers.d/deploy": "deploy ALL=(ALL) NOPASSWD: ALL\n",
      "/home/eve/.ssh/authorized_keys": `ssh-ed25519 ${keyBlob} eve@laptop\n`,
    },
  });
  const recs = h.p.enumerate();
  const surf = (s: string) => recs.filter((r: any) => r.surface === s);

  assertEq(surf("local-user").length, 3, "linux: 3 local users");
  const eve = surf("local-user").find((r: any) => r.subject === "eve");
  assertEq(eve.techniqueId, "T1136.001", "linux: user -> T1136.001");
  assert(eve.detail.includes("shell=/bin/bash"), "linux: user detail carries shell");

  const gm = surf("group-member");
  // eve is in sudo + docker (privileged); users group is NOT privileged.
  assertEq(gm.length, 2, "linux: 2 privileged group memberships (users group ignored)");
  assert(gm.every((r: any) => r.techniqueId === "T1098"), "linux: group-member -> T1098");
  const dockerMem = gm.find((r: any) => r.group === "docker");
  assert(dockerMem.high === true, "linux: docker membership flagged high");
  assert(dockerMem.detail.includes("root-equivalent"), "linux: docker noted root-equivalent");

  const sudoers = surf("sudoers");
  assertEq(sudoers.length, 3, "linux: 3 sudoers grants (2 main + 1 drop-in; README skipped)");
  const nopass = sudoers.find((r: any) => r.nopasswd);
  assert(nopass && nopass.high === true, "linux: NOPASSWD grant flagged high");
  assert(sudoers.every((r: any) => r.techniqueId === "T1548.003"), "linux: sudoers -> T1548.003");

  const keys = surf("ssh-authorized-key");
  assertEq(keys.length, 1, "linux: 1 ssh authorized key");
  assertEq(keys[0].techniqueId, "T1098.004", "linux: ssh key -> T1098.004");
  assertEq(keys[0].subject, "eve", "linux: ssh key attributed to home owner");
  assert(!keys[0].detail.includes(keyBlob), "linux: ssh key detail does NOT leak the blob");
  assert(keys[0].detail.includes("SHA256:"), "linux: ssh key detail carries fingerprint id");
}

// ── Baseline → diff lifecycle (Linux) ─────────────────────────────────────────
section("Baseline then diff lifecycle + escalations");
{
  const h = makeIdentity({
    platform: "linux",
    dirs: {},
    files: {
      "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nsvc:x:999:999:svc:/var/lib/svc:/usr/sbin/nologin\n",
      "/etc/group": "sudo:x:27:\n",
    },
  });
  assertEq(h.p.isPollDriven(), true, "lifecycle: isPollDriven true");
  assertEq(h.p.start(), "identity-poll", "lifecycle: start() source identity-poll");
  assertEq(h.p.getSource(), "identity-poll", "lifecycle: getSource identity-poll");

  h.p.poll(); // baseline
  assertEq(changes(h).length, 0, "lifecycle: first poll emits nothing (baseline)");
  assert(h.logs.some((l) => /baseline established/.test(l)), "lifecycle: baseline count logged");
  assert(h.p.baselineSize() >= 2, "lifecycle: baseline holds records");

  // 1) New account appears -> ADDED (warning, T1136.001).
  h.files["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\nsvc:x:999:999:svc:/var/lib/svc:/usr/sbin/nologin\nmallory:x:1002:1002::/home/mallory:/bin/bash\n";
  h.p.poll();
  let added = byType(h, "added").filter((e) => e.metadata.surface === "local-user");
  assertEq(added.length, 1, "lifecycle: new account emits one added event");
  assertEq(added[0].level, "warning", "lifecycle: added account is warning");
  assertEq(added[0].source, "identity", "lifecycle: event source identity");
  assertEq(added[0].category, "identity", "lifecycle: event category identity");
  assertEq(added[0].metadata.techniqueId, "T1136.001", "lifecycle: added carries T1136.001");
  assertEq(added[0].metadata.mitre.techniqueName, TECHNIQUES["T1136.001"], "lifecycle: added carries mitre{} name");
  assert(typeof added[0].timestamp === "string", "lifecycle: event carries a timestamp");

  // 2) svc account's UID flipped to 0 -> priv-esc (error, T1078.003).
  h.files["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\nsvc:x:0:999:svc:/var/lib/svc:/usr/sbin/nologin\nmallory:x:1002:1002::/home/mallory:/bin/bash\n";
  h.p.poll();
  let changed = byType(h, "changed").filter((e) => e.metadata.surface === "local-user");
  assertEq(changed.length, 1, "lifecycle: UID change emits one changed event");
  assertEq(changed[0].level, "error", "lifecycle: UID->0 escalated to error");
  assertEq(changed[0].metadata.techniqueId, "T1078.003", "lifecycle: UID->0 reclassified to T1078.003");
  assert(/UID changed to 0/.test(changed[0].metadata.detail), "lifecycle: UID->0 detail explains the escalation");

  // 3) svc shell moved from nologin -> real shell (T1078.003, warning).
  // (reset svc uid back to 999 first so THIS change is only the shell)
  h.files["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\nsvc:x:0:999:svc:/var/lib/svc:/usr/sbin/nologin\nmallory:x:1002:1002::/home/mallory:/bin/bash\n";
  h.p.poll(); // rebaseline svc at uid=0/nologin
  h.events.length = 0;
  h.files["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\nsvc:x:0:999:svc:/var/lib/svc:/bin/bash\nmallory:x:1002:1002::/home/mallory:/bin/bash\n";
  h.p.poll();
  changed = byType(h, "changed").filter((e) => e.metadata.surface === "local-user");
  assertEq(changed.length, 1, "lifecycle: shell change emits one changed event");
  assertEq(changed[0].metadata.techniqueId, "T1078.003", "lifecycle: nologin->shell -> T1078.003");
  assert(/login shell enabled/.test(changed[0].metadata.detail), "lifecycle: shell-change detail explains it");

  // 4) mallory removed -> REMOVED (info).
  h.events.length = 0;
  h.files["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\nsvc:x:0:999:svc:/var/lib/svc:/bin/bash\n";
  h.p.poll();
  const removed = byType(h, "removed").filter((e) => e.metadata.surface === "local-user");
  assertEq(removed.length, 1, "lifecycle: removed account emits one event");
  assertEq(removed[0].level, "info", "lifecycle: removed is level info");
}

// ── New privileged group member -> error ──────────────────────────────────────
section("New privileged-group member escalates to error");
{
  const h = makeIdentity({
    platform: "linux",
    dirs: {},
    files: {
      "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
      "/etc/group": "sudo:x:27:\n",
    },
  });
  h.p.poll(); // baseline (sudo empty)
  h.files["/etc/group"] = "sudo:x:27:mallory\n";
  h.p.poll();
  const gm = byType(h, "added").filter((e) => e.metadata.surface === "group-member");
  assertEq(gm.length, 1, "priv-group: new member emits one event");
  assertEq(gm[0].level, "error", "priv-group: new sudo member escalated to error");
  assertEq(gm[0].metadata.techniqueId, "T1098", "priv-group: -> T1098");
  assertEq(gm[0].metadata.group, "sudo", "priv-group: group in metadata");
}

// ── New account created directly with UID 0 -> error (root-equivalent backdoor) ─
section("New UID-0 local account escalates to error (T1078.003)");
{
  const h = makeIdentity({
    platform: "linux",
    dirs: {},
    files: {
      "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
      "/etc/group": "root:x:0:\n",
    },
  });
  h.p.poll(); // baseline
  // Attacker appends a second UID-0 account — not an existing account's UID flip,
  // but a fresh backdoor. Must escalate to error and attribute to T1078.003.
  h.files["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/bash\n";
  h.p.poll();
  const added = byType(h, "added").filter((e) => e.metadata.surface === "local-user");
  assertEq(added.length, 1, "uid0-add: new UID-0 account emits one added event");
  assertEq(added[0].level, "error", "uid0-add: new UID-0 account escalated to error");
  assertEq(added[0].metadata.techniqueId, "T1078.003", "uid0-add: reclassified to T1078.003");
  assert(/UID 0/.test(added[0].metadata.detail), "uid0-add: detail names UID 0 / root-equivalent");
}

// ── New NOPASSWD sudo grant -> error ──────────────────────────────────────────
section("New NOPASSWD sudo grant escalates to error");
{
  const h = makeIdentity({
    platform: "linux",
    dirs: { "/etc/sudoers.d": [] },
    files: {
      "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
      "/etc/sudoers": "root ALL=(ALL:ALL) ALL\n",
    },
  });
  h.p.poll(); // baseline
  h.files["/etc/sudoers"] = "root ALL=(ALL:ALL) ALL\nmallory ALL=(ALL) NOPASSWD: ALL\n";
  h.p.poll();
  const grant = byType(h, "added").filter((e) => e.metadata.surface === "sudoers");
  assertEq(grant.length, 1, "sudoers: new grant emits one event");
  assertEq(grant[0].level, "error", "sudoers: NOPASSWD grant escalated to error");
  assertEq(grant[0].metadata.techniqueId, "T1548.003", "sudoers: -> T1548.003");
  assertEq(grant[0].metadata.nopasswd, true, "sudoers: nopasswd flag in metadata");
}

// ── New SSH key -> warning (not error) ────────────────────────────────────────
section("New SSH authorized_key -> warning");
{
  const blob = "AAAAC3NzaC1lZDI1NTE5AAAAINewKeyMaterialForLifecycleTest0011223";
  const h = makeIdentity({
    platform: "linux",
    dirs: {},
    files: {
      "/etc/passwd": "eve:x:1001:1001:Eve:/home/eve:/bin/bash\n",
      "/home/eve/.ssh/authorized_keys": "",
    },
  });
  h.p.poll(); // baseline (no keys)
  h.files["/home/eve/.ssh/authorized_keys"] = `ssh-ed25519 ${blob} attacker@evil\n`;
  h.p.poll();
  const key = byType(h, "added").filter((e) => e.metadata.surface === "ssh-authorized-key");
  assertEq(key.length, 1, "ssh-key: new key emits one event");
  assertEq(key[0].level, "warning", "ssh-key: new key is warning (persistence, not error)");
  assertEq(key[0].metadata.techniqueId, "T1098.004", "ssh-key: -> T1098.004");
  assert(!JSON.stringify(key[0]).includes(blob), "ssh-key: event never contains the raw blob");
}

// ── Pre-detection feed ────────────────────────────────────────────────────────
section("Identity change -> pre-detection feed");
{
  const pre = createPreDetect({ now: () => 1 });
  pre.load({ rules: [{ id: "id-mallory", name: "new mallory account", severity: "high", target: "process", mitre: "T1136",
    match: { any: [{ field: "cmd", contains: "mallory", nocase: true }] } }] });
  const h = makeIdentity({
    platform: "linux",
    dirs: {},
    files: { "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n" },
    evalProcess: (rec: any) => pre.evalProcess(rec),
  });
  h.p.poll(); // baseline
  h.files["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\nmallory:x:1002:1002::/home/mallory:/bin/bash\n";
  h.p.poll();
  assert(h.fed.some((r) => /mallory/.test(r.cmd) || r.subject === "mallory"), "predetect-feed: added account is fed");
  assertEq(detections(h).length, 1, "predetect-feed: matching rule verdict emitted");

  // Removed entries are NOT fed to pre-detection.
  const before = h.fed.length;
  h.files["/etc/passwd"] = "root:x:0:0:root:/root:/bin/bash\n";
  h.p.poll();
  assertEq(byType(h, "removed").filter((e) => e.metadata.surface === "local-user").length, 1, "predetect-feed: removal detected");
  assertEq(h.fed.length, before, "predetect-feed: removed account NOT fed to pre-detection");
}

// ── Windows enumeration (net user + Administrators) ───────────────────────────
section("Windows enumeration: net user + Administrators diff");
{
  const h = makeIdentity({
    platform: "win32",
    dirs: {},
    exec: {
      "net user": [
        "User accounts for \\\\HOST",
        "-------------------------------------------------------------------------------",
        "Administrator            Guest",
        "The command completed successfully.",
      ].join("\n"),
      "net localgroup administrators": [
        "Alias name     administrators",
        "Members",
        "-------------------------------------------------------------------------------",
        "Administrator",
        "The command completed successfully.",
      ].join("\n"),
    },
  });
  const recs = h.p.enumerate();
  assert(recs.filter((r: any) => r.surface === "win-local-user").length >= 2, "windows: local users enumerated");
  assert(recs.some((r: any) => r.surface === "win-local-user" && r.techniqueId === "T1136.001"), "windows: win user -> T1136.001");
  const admins = recs.filter((r: any) => r.surface === "win-admin-member");
  assertEq(admins.length, 1, "windows: 1 administrators member");
  assertEq(admins[0].techniqueId, "T1098", "windows: admin member -> T1098");
  assert(admins[0].high === true, "windows: admin member flagged high");

  // Baseline then a new admin appears -> error.
  h.p.poll(); // baseline
  h.execMap["net localgroup administrators"] = [
    "Members",
    "-------------------------------------------------------------------------------",
    "Administrator",
    "eviladmin",
    "The command completed successfully.",
  ].join("\n");
  h.p.poll();
  const newAdmin = byType(h, "added").filter((e) => e.metadata.surface === "win-admin-member");
  assertEq(newAdmin.length, 1, "windows: new admin emits one event");
  assertEq(newAdmin[0].level, "error", "windows: new admin escalated to error");
}

// ── Windows Security event log handling ───────────────────────────────────────
section("Windows Security event log -> identity events");
{
  const h = makeIdentity({ platform: "win32" });
  h.p.handleWinSecurityEvent([
    "Event[0]:",
    "  Event ID: 4720",
    "  Subject:",
    "     Account Name: admin",
    "  New Account:",
    "     Account Name: backdoor",
  ].join("\n"));
  const created = h.events.filter((e) => e.metadata && e.metadata.eventId === 4720);
  assertEq(created.length, 1, "winlog: 4720 emits one identity event");
  assertEq(created[0].metadata.techniqueId, "T1136.001", "winlog: 4720 -> T1136.001");
  assertEq(created[0].metadata.subject, "backdoor", "winlog: 4720 subject = the created account");
  assertEq(created[0].level, "warning", "winlog: 4720 is warning");

  h.p.handleWinSecurityEvent([
    "  Event ID: 4732",
    "  Member:",
    "     Account Name: eve",
    "  Group:",
    "     Group Name: Administrators",
  ].join("\n"));
  const grpAdd = h.events.filter((e) => e.metadata && e.metadata.eventId === 4732);
  assertEq(grpAdd.length, 1, "winlog: 4732 emits one identity event");
  assertEq(grpAdd[0].level, "error", "winlog: 4732 into Administrators is error");
  assertEq(grpAdd[0].metadata.techniqueId, "T1098", "winlog: 4732 -> T1098");

  h.p.handleWinSecurityEvent([
    "  Event ID: 4672",
    "  Subject:",
    "     Account Name: SYSTEMADMIN",
  ].join("\n"));
  const priv = h.events.filter((e) => e.metadata && e.metadata.eventId === 4672);
  assertEq(priv.length, 1, "winlog: 4672 emits one identity event");
  assertEq(priv[0].metadata.techniqueId, "T1078", "winlog: 4672 -> T1078");
  assertEq(priv[0].metadata.subject, "SYSTEMADMIN", "winlog: 4672 subject = the logon account");

  // Unknown event ids are ignored.
  const before = h.events.length;
  h.p.handleWinSecurityEvent("  Event ID: 4634\n  Account Name: x");
  assertEq(h.events.length, before, "winlog: unrelated id emits nothing");
}

// ── Windows Security event poll (wevtutil, injected) ──────────────────────────
section("Windows Security event poll via injected wevtutil");
{
  const h = makeIdentity({
    platform: "win32",
    exec: {
      "wevtutil qe Security": [
        "Event[0]:",
        "  Event ID: 4720",
        "     Account Name: admin",
        "     Account Name: newguy",
      ].join("\n"),
    },
  });
  h.p.pollWinEvents();
  const created = h.events.filter((e) => e.metadata && e.metadata.eventId === 4720);
  assertEq(created.length, 1, "winpoll: wevtutil 4720 parsed + emitted");
  assertEq(created[0].metadata.subject, "newguy", "winpoll: created account subject");
}

// ── macOS enumeration ─────────────────────────────────────────────────────────
section("macOS enumeration: dscl users + admin group");
{
  const h = makeIdentity({
    platform: "darwin",
    exec: {
      "dscl . -list /Users": ["_mdnsresponder", "daemon", "eve", "root"].join("\n"),
      "dscl . -read /Groups/admin GroupMembership": "GroupMembership: root eve",
    },
  });
  const recs = h.p.enumerate();
  const users = recs.filter((r: any) => r.surface === "mac-local-user");
  assert(users.some((r: any) => r.subject === "eve"), "macos: user eve enumerated");
  assert(!users.some((r: any) => r.subject === "_mdnsresponder"), "macos: underscore service accounts skipped");
  assert(users.every((r: any) => r.techniqueId === "T1136.001"), "macos: user -> T1136.001");
  const admins = recs.filter((r: any) => r.surface === "mac-admin-member");
  assertEq(admins.length, 2, "macos: 2 admin members (root, eve)");
  assert(admins.every((r: any) => r.techniqueId === "T1098" && r.high === true), "macos: admin members -> T1098 high");
}

// ── Rate limiting ─────────────────────────────────────────────────────────────
section("Rate limiting");
{
  const h = makeIdentity({ platform: "linux", maxEventsPerSec: 2, dirs: {}, files: { "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n" } });
  h.p.poll(); // baseline
  const lines = ["root:x:0:0:root:/root:/bin/bash"];
  for (let i = 0; i < 6; i++) lines.push(`user${i}:x:${2000 + i}:${2000 + i}::/home/user${i}:/bin/bash`);
  h.files["/etc/passwd"] = lines.join("\n") + "\n";
  h.p.poll();
  assertEq(byType(h, "added").filter((e) => e.metadata.surface === "local-user").length, 2, "rate-limit: at most 2 change events/sec");
  assert(dropSummaries(h).length >= 1, "rate-limit: a drop-count summary is emitted");
}

// ── Resilience ────────────────────────────────────────────────────────────────
section("Resilience — garbage / throwing fs+exec isolated");
{
  const h = makeIdentity({ platform: "linux" }); // no files/dirs => all reads throw
  let threw = false;
  try {
    h.p.start();
    h.p.poll(); // baseline (empty enumeration)
    h.p.poll(); // diff (still empty)
    h.p.enumerate();
    h.p.stop();
  } catch { threw = true; }
  assert(!threw, "resilience: throwing fs never propagates out of poll()/enumerate()");
  assertEq(changes(h).length, 0, "resilience: no spurious change events");

  let threw2 = false;
  try {
    parsePasswd(null as any);
    parseGroup(undefined as any);
    parseAuthorizedKeys(null as any);
    parseSudoers(undefined as any);
    parseNetUsers(null as any);
    parseNetLocalGroup(undefined as any);
    parseWinSecurityEvent(null as any);
    classifyWinEvent("bogus" as any);
    diffAccounts("x" as any, 5 as any);
    sshFingerprint(null as any);
  } catch { threw2 = true; }
  assert(!threw2, "resilience: pure parsers tolerate null/garbage");
}

// ── Summary ───────────────────────────────────────────────────────────────────
console.log(`\n${"═".repeat(60)}`);
console.log(`Identity tests: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`  ❌ ${f}`);
  process.exit(1);
}
console.log("All identity tests passed ✅");
