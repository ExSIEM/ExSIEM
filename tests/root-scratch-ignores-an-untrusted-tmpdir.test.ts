/** ExSIEM — release regression test. */
/**
 * The installer's root scratch directory never lives under a TMPDIR someone
 * else controls (EXSIEM-109-014).
 *
 * WHAT WAS WRONG. EXSIEM-108-002 moved the installer's root-written logs into
 * a private `mktemp -d` directory — but created it under `${TMPDIR:-/tmp}`, the
 * TMPDIR the root shell inherited. `sudo -E`, `su` without `-`, or a root shell
 * with TMPDIR set all carry the caller's. A 0700 directory is private only while
 * its PARENT is: reproduced on main 087584c3, with install.sh's own declaration
 * line run as root under TMPDIR=<a directory owned by uid 65534, mode 755>, that
 * account renamed root's exsiem-install.XXXXXXXX away and put its own directory
 * in its place, holding a symlink at drizzle-push.log — the name root's schema
 * step later redirects into. Six more mktemp sites (the NodeSource and
 * TimescaleDB signing keys, the git pull/stage/clone directories the installer
 * syncs into /opt/exsiem, the nginx test log) used the inherited TMPDIR too,
 * explicitly or as mktemp's default.
 *
 * WHAT THIS PINS — by EXECUTING install.sh's own block, extracted verbatim:
 *   1. an inherited TMPDIR that another account owns, that is writable by
 *      group/others without the sticky bit, or that sits under such a
 *      directory, is not used: the scratch directory goes under /tmp and the
 *      installer says why;
 *   2. a TMPDIR only root (or the caller) can change — including a sticky one,
 *      and a symlink to one — is honoured, resolved;
 *   3. TMPDIR is exported as the CHECKED parent, so npm, git and gpg inherit it;
 *   4. every other mktemp in install.sh creates inside the 0700 scratch
 *      directory, and none reads TMPDIR on its own.
 *
 * Run: npx tsx tests/root-scratch-ignores-an-untrusted-tmpdir.test.ts
 */
import { execFileSync } from "node:child_process";
import { chmodSync, chownSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync, statSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const install = readFileSync(join(ROOT, "install.sh"), "utf8");
let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: unknown, m: string) => {
  if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); }
};

// install.sh's own block: the check, the choice, the export and the declaration.
const startAt = install.indexOf("exsiem_trusted_tmp_parent() {");
const endMarker = 'chmod 700 "$EXSIEM_TMPDIR" 2>/dev/null || true';
const endAt = install.indexOf(endMarker, startAt);
const block = startAt >= 0 && endAt > startAt ? install.slice(startAt, endAt + endMarker.length) : "";

const work = mkdtempSync(join(tmpdir(), "exsiem-tmpdir-gate-"));
chmodSync(work, 0o700);
const made: string[] = [];
const euid = process.geteuid?.() ?? -1;

/** Run the block as install.sh does (set -e), with TMPDIR as given; report what it chose. */
function runBlock(tmp: string | undefined): { dir: string; mode: string; exported: string; note: string; err?: string } {
  const script = join(work, "block.sh");
  writeFileSync(script, [
    "set -e",
    block,
    'printf "dir=%s\\n" "$EXSIEM_TMPDIR"',
    'printf "mode=%s\\n" "$(stat -c %a "$EXSIEM_TMPDIR")"',
    // What a CHILD process (npm, git, gpg) sees, not just this shell's variable.
    'printf "exported=%s\\n" "$(env | sed -n "s/^TMPDIR=//p")"',
    'printf "note=%s\\n" "$_EXSIEM_TMP_NOTE"',
  ].join("\n"));
  const env: NodeJS.ProcessEnv = { PATH: process.env.PATH, HOME: process.env.HOME };
  if (tmp !== undefined) env.TMPDIR = tmp;
  try {
    const out = execFileSync("bash", [script], { encoding: "utf8", env, stdio: ["ignore", "pipe", "pipe"] });
    const get = (k: string) => (out.match(new RegExp(`^${k}=(.*)$`, "m")) || [])[1] ?? "";
    const dir = get("dir");
    if (dir) made.push(dir);
    return { dir, mode: get("mode"), exported: get("exported"), note: get("note") };
  } catch (e: any) {
    return { dir: "", mode: "", exported: "", note: "", err: `${e.stdout ?? ""}${e.stderr ?? ""}`.trim() || String(e) };
  }
}
const under = (child: string, parent: string) => child.startsWith(parent.replace(/\/$/, "") + "/");

console.log("\n── 0. install.sh's block is there to execute ──");
ok(block.length > 0, "install.sh holds exsiem_trusted_tmp_parent() through the EXSIEM_TMPDIR chmod");

console.log("\n── 1. an inherited TMPDIR someone else can change is not used ──");
{
  const cases: Array<[string, string]> = [];

  // World-writable, not sticky: any account can rename what root puts in it.
  const open = join(work, "open"); mkdirSync(open); chmodSync(open, 0o777); cases.push(["mode 0777 (writable by others, no sticky bit)", open]);
  // Group-writable, not sticky.
  const grp = join(work, "group"); mkdirSync(grp); chmodSync(grp, 0o770); cases.push(["mode 0770 (writable by its group)", grp]);
  // Fine itself, but its PARENT is world-writable without the sticky bit: the
  // parent's users can rename the whole directory away.
  const lax = join(work, "lax"); mkdirSync(lax); chmodSync(lax, 0o777);
  const inner = join(lax, "inner"); mkdirSync(inner); chmodSync(inner, 0o700); cases.push(["mode 0700 under a 0777 parent", inner]);
  // Owned by another account — the service user — with an ordinary 0755.
  let foreignNote = "";
  if (euid === 0) {
    const svc = join(work, "svc"); mkdirSync(svc); chmodSync(svc, 0o755); chownSync(svc, 65534, 65534);
    cases.push(["owned by uid 65534 (a service account), mode 0755", svc]);
  } else {
    // Not root: any directory owned by a third account will do.
    const pick = ["/var/cache/man", "/var/lib/postgresql", "/var/spool/cron/crontabs", "/var/lib/polkit-1", "/run/systemd/resolve"]
      .find((d) => { try { const s = statSync(d); return s.isDirectory() && s.uid !== 0 && s.uid !== euid; } catch { return false; } });
    if (pick) cases.push([`owned by another account (${pick})`, pick]);
    else foreignNote = "no directory owned by a third account was found on this machine";
  }
  for (const [label, dir] of cases) {
    const r = runBlock(dir);
    ok(!r.err && under(r.dir, "/tmp") && !under(r.dir, dir),
      `TMPDIR ${label}: the scratch directory is NOT under it — it is ${r.dir || r.err}`);
    ok(r.mode === "700" && r.exported === "/tmp", `…it is 0700, and children inherit TMPDIR=/tmp  [mode ${r.mode}, exported ${r.exported}]`);
    ok(/is not a directory only root can change/.test(r.note) && r.note.includes(dir), "…and the installer says it ignored the TMPDIR it was given");
  }
  if (foreignNote) console.log(`  - NOT EXERCISED: TMPDIR owned by a third account (${foreignNote}); the mode and parent cases above run everywhere`);
  ok(/if \[\[ -n "\$_EXSIEM_TMP_NOTE" \]\]; then echo "\[WARN\]  \$_EXSIEM_TMP_NOTE"; fi/.test(install),
    "the note is printed into the install log once logging has started");
}

console.log("\n── 2. a TMPDIR only root (or the caller) can change is honoured ──");
{
  const none = runBlock(undefined);
  ok(!none.err && under(none.dir, "/tmp") && none.mode === "700" && none.note === "", `TMPDIR unset: /tmp, 0700, no note  [${none.dir}]`);
  const priv = join(work, "private"); mkdirSync(priv); chmodSync(priv, 0o700);
  const p = runBlock(priv);
  ok(!p.err && under(p.dir, priv) && p.exported === priv && p.note === "", `a private 0700 TMPDIR of the caller's own is used and exported  [${p.dir}]`);
  const sticky = join(work, "sticky"); mkdirSync(sticky); chmodSync(sticky, 0o1777);
  const s = runBlock(sticky);
  ok(!s.err && under(s.dir, sticky) && s.note === "", `a sticky 1777 TMPDIR (like /var/tmp) is used  [${s.dir}]`);
  const link = join(work, "link-to-private"); symlinkSync(priv, link);
  const l = runBlock(link);
  ok(!l.err && under(l.dir, priv) && l.exported === priv, `a symlink to a trusted directory is followed once and the RESOLVED path is used  [${l.dir}]`);
  const missing = runBlock(join(work, "does-not-exist"));
  ok(!missing.err && under(missing.dir, "/tmp") && /is not a directory only root can change/.test(missing.note), "a TMPDIR that does not exist falls back to /tmp too");
}

console.log("\n── 3. the attack the parent check prevents ──");
{
  // The service account cannot reach into a root-only parent. Shown with a
  // parent THIS process owns but leaves world-writable: before the fix the
  // scratch directory was created inside it; now it is not.
  const shared = join(work, "shared"); mkdirSync(shared); chmodSync(shared, 0o777);
  const r = runBlock(shared);
  const inShared = readdirSync(shared).filter((n) => n.startsWith("exsiem-install."));
  ok(inShared.length === 0 && !under(r.dir, shared), `nothing is created in a world-writable TMPDIR an attacker could rename entries of  [${inShared.join(", ") || "empty"}]`);
}

console.log("\n── 4. every other root temp file lives inside the private directory ──");
{
  const code = install.split("\n").filter((l) => !/^\s*#/.test(l));
  const mktemps = code.filter((l) => /\bmktemp\b/.test(l));
  const declaration = mktemps.filter((l) => /EXSIEM_TMPDIR="\$\(mktemp -d "\$TMPDIR\/exsiem-install\.X{8}"\)"/.test(l));
  const inside = mktemps.filter((l) => /mktemp (-d )?"\$\{EXSIEM_TMPDIR:-\/tmp\}\/[a-z-]+\.X{6}"/.test(l));
  const other = mktemps.filter((l) => !declaration.includes(l) && !inside.includes(l));
  ok(declaration.length === 1, "the scratch directory is declared once, under the checked TMPDIR");
  ok(inside.length >= 6, `${inside.length} other mktemp sites create inside "\${EXSIEM_TMPDIR:-/tmp}" (NodeSource key, TimescaleDB key, pull, stage, clone, nginx log)`);
  ok(other.length === 0, `no mktemp in install.sh uses TMPDIR or mktemp's default  [${other.map((l) => l.trim()).join(" | ") || "none"}]`);
  ok(!/\$\{TMPDIR:-\//.test(code.join("\n")), "no line falls back from TMPDIR to a path itself (${TMPDIR:-/…}) any more");
  const declAt = install.indexOf('EXSIEM_TMPDIR="$(mktemp -d "$TMPDIR/');
  ok(install.indexOf('export TMPDIR="$_exsiem_tmp_parent"') > 0 && install.indexOf('export TMPDIR="$_exsiem_tmp_parent"') < declAt,
    "TMPDIR is exported as the checked parent before the directory is made");
  ok(declAt > 0 && declAt < install.indexOf('INSTALL_LOG="$EXSIEM_TMPDIR/install.log"'), "…and before the install-log fallback uses it");
}

for (const d of made) { try { rmSync(d, { recursive: true, force: true }); } catch { /* best effort */ } }
try { rmSync(work, { recursive: true, force: true }); } catch { /* best effort */ }

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
