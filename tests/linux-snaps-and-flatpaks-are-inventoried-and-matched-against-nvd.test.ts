/** ExSIEM — release regression test. */
/**
 * A Linux host's snaps and Flatpaks — the applications it installed OUTSIDE its
 * distribution — are inventoried and matched against NVD, each finding naming
 * the snap or Flatpak to update; its distribution's packages stay OSV's.
 *
 * Found: the Linux inventory read dpkg, else rpm, else apk, and nothing else.
 * On Ubuntu 22.04 and later Firefox and Chromium are snaps (dpkg holds only a
 * transitional "firefox 1:1snap1-0ubuntu…" package), Thunderbird is one on
 * 24.04, and Flatpak is how Fedora, Mint and the Steam Deck install desktop
 * applications. None of it was listed; OSV's distribution advisories do not
 * cover it; and runSoftwareScan (NVD) returned null for every host that was not
 * Windows or macOS. A Ubuntu desktop's browser was never checked.
 *
 * Now:
 *   agent/exsiem-inventory.js — readSnaps (<mount>/<name>/current → its
 *   meta/snap.yaml, /snap and /var/lib/snapd/snap), readFlatpaks (the system
 *   installation and every user's, <inst>/app/<id>/<arch>/<branch>/active, the
 *   version from its AppStream data the way Flatpak picks it); entries carry
 *   manager "snap" / "flatpak"; an unreadable read makes the list partial.
 *   server/vulnScanner.ts — runAssetScan (OSV) sees only the distribution's
 *   packages; runSoftwareScan on a Linux host matches only snaps and Flatpaks.
 *   server/nvdFeed.ts — LINUX_APP_CPE maps snap names and Flatpak IDs whose
 *   CPE is certain; "131.0.3-1" is 131.0.3; an ESR build is firefox_esr; a
 *   Mozilla beta is undecided; the host's platform is "linux" for target_sw and
 *   for a configuration's "running on" node.
 *
 * Every snap.yaml, AppStream document and NVD document here is built in the
 * test in its real format (NVD's CVE API 2.0 shape). No network.
 *
 * Run: npx tsx tests/linux-snaps-and-flatpaks-are-inventoried-and-matched-against-nvd.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);
process.env.OSV_MIRROR_ENABLED = "false";            // the OSV scan asks the fake feed below, never a mirror
process.env.NVD_STORE_ENABLED = "false";
process.env.NVD_API_KEY = "gate-key";               // the fake NVD's pace: 0.6 s between requests, not 6 s
delete process.env.NVD_MATCHING_ENABLED;
delete process.env.EXSIEM_OFFLINE;

import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { tmpdir } from "os";
import { gzipSync } from "zlib";
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, chmodSync, rmSync, symlinkSync } from "fs";
import { createRequire } from "module";
import {
  LINUX_APP_CPE, curatedProducts, hostPlatformOf, linuxAppRelease, matchesForVersion, productKeyOf, targetFor, clearNvdCache, type NvdFetchLike,
} from "../server/nvdFeed";
import { runAssetScan, runSoftwareScan, clearVulnCaches, type FetchLike, type VulnFindingStore } from "../server/vulnScanner";
import { clearVulnerabilityAlertCache } from "../server/vulnerabilityAlerts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const inv = createRequire(import.meta.url)("../agent/exsiem-inventory.js");
let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}
const list = (pk: any[]) => pk.map((p) => `${p.manager ?? "os"}:${p.name}@${p.version}`).join(" ");

const tmp = mkdtempSync(join(tmpdir(), "exsiem-linux-apps-"));
const put = (p: string, body: string | Buffer) => { mkdirSync(dirname(p), { recursive: true }); writeFileSync(p, body); };

// ── a stand-in snapd mount directory (/snap), in snapd's layout
const snapRoot = join(tmp, "snap");
const snapYaml = (name: string, version: string, extra = "") => `name: ${name}\nversion: ${version}\nsummary: ${name}\ndescription: |\n  The ${name} snap.\n${extra}`;
const snap = (name: string, rev: string, yaml: string, current = true) => {
  put(join(snapRoot, name, rev, "meta", "snap.yaml"), yaml);
  if (current) symlinkSync(rev, join(snapRoot, name, "current"));
};
// Firefox: the active revision 4955, and the previous one snapd keeps for `snap revert`.
put(join(snapRoot, "firefox", "4848", "meta", "snap.yaml"), snapYaml("firefox", "130.0.1-1"));
snap("firefox", "4955", snapYaml("firefox", "131.0.3-1", "architectures:\n- amd64\nbase: core22\nconfinement: strict\ngrade: stable\napps:\n  firefox:\n    command: firefox.launcher\n    environment:\n      version: not-the-snap-version\n"));
snap("chromium", "2965", snapYaml("chromium", "'130.0.6723.58'  ", "base: core22\n"));
snap("thunderbird", "573", snapYaml("thunderbird", "\"128.3.1esr-1\" # the ESR line"));
snap("core22", "1663", snapYaml("core22", "'20241001'", "type: base\n"));
snap("firefox_esr", "5017", snapYaml("firefox", "128.3.1esr-1"));            // a parallel install: instance "firefox_esr"
snap("vlc", "3777", snapYaml("vlc", "3.0.20-1-g2617de71b6"), false);        // `snap disable vlc`: no current
mkdirSync(join(snapRoot, "bin"), { recursive: true });                       // /snap/bin: command links, no snap
symlinkSync("/usr/bin/snap", join(snapRoot, "bin", "firefox"));
put(join(snapRoot, "README"), "This directory presents installed snap packages.\n");
// Fedora's layout: /var/lib/snapd/snap, with /snap a symlink to it.
const fedoraSnap = join(tmp, "var-lib-snapd-snap");
put(join(fedoraSnap, "certbot", "4105", "meta", "snap.yaml"), snapYaml("certbot", "2.11.0"));
symlinkSync("4105", join(fedoraSnap, "certbot", "current"));
const fedoraSlashSnap = join(tmp, "fedora-slash-snap");
symlinkSync(fedoraSnap, fedoraSlashSnap);

// ── stand-in Flatpak installations
const appstream = (id: string, releases: string, extra = "") => `<?xml version="1.0" encoding="UTF-8"?>
<components version="0.14" origin="flatpak">
  <component type="desktop-application">
    <id>${id}</id>
    <name>${id}</name>
    <project_license>MPL-2.0</project_license>
    <provides><id>not-${id}.desktop</id></provides>
    ${extra}
    <releases>
${releases}
    </releases>
    <launchable type="desktop-id">${id}.desktop</launchable>
  </component>
</components>
`;
const deploy = (inst: string, id: string, branch = "stable", commit = "4fb6c2d0e7a1") => {
  const base = join(inst, "app", id, "x86_64", branch);
  put(join(base, commit, "metadata"), `[Application]\nname=${id}\nruntime=org.freedesktop.Platform/x86_64/24.08\nsdk=org.freedesktop.Sdk/x86_64/24.08\n`);
  symlinkSync(commit, join(base, "active"));
  try { symlinkSync(`x86_64/${branch}`, join(inst, "app", id, "current")); } catch { /* a second branch: current stays the first */ }
  return join(base, commit);
};
const system = join(tmp, "var-lib-flatpak");
// Firefox: Flatpak's own source, the composed app-info/xmls/<id>.xml.gz — releases out of
// order, so the NEWEST BY DATE (as Flatpak picks it), not the first listed, is the version.
const ff = deploy(system, "org.mozilla.firefox");
put(join(ff, "files/share/app-info/xmls/org.mozilla.firefox.xml.gz"), gzipSync(appstream("org.mozilla.firefox",
  `      <release version="131.0.2" timestamp="1728432000"/>\n      <release version="131.0.3" timestamp="1728864000"/>\n      <release version="999.0" />`)));
// Google Chrome: the newer composer's swcatalog, Flathub's version spelling ("-1").
const chrome = deploy(system, "com.google.Chrome");
put(join(chrome, "files/share/swcatalog/xml/com.google.Chrome.xml.gz"), gzipSync(appstream("com.google.Chrome",
  `      <release version="156.0.8078.47-1" date="2026-10-21"/>\n      <release version="155.0.8059.84-1" date="2026-10-15"/>`)));
// Chromium: only the app's own metainfo file, as Flathub's org.chromium.Chromium ships it.
const chromium = deploy(system, "org.chromium.Chromium");
put(join(chromium, "files/share/metainfo/org.chromium.Chromium.metainfo.xml"), appstream("org.chromium.Chromium",
  `      <release version="156.0.8078.47" date="2026-10-20">\n        <description><p>Stable release</p></description>\n      </release>\n      <release version="155.0.8059.84" date="2026-10-15"/>`,
  "<developer_name>The Chromium Authors</developer_name>"));
// An application being installed (no active deployment yet), and a runtime: neither listed.
mkdirSync(join(system, "app", "org.gnome.Calculator", "x86_64", "stable", "9e1d7c0"), { recursive: true });
put(join(system, "runtime", "org.freedesktop.Platform", "x86_64", "24.08", "aa11", "metadata"), "[Runtime]\nname=org.freedesktop.Platform\n");
symlinkSync("aa11", join(system, "runtime", "org.freedesktop.Platform", "x86_64", "24.08", "active"));
// Users: alice installed Thunderbird for herself (the legacy ".desktop" id, appdata
// file); bob has no Flatpak at all.
const homes = join(tmp, "home");
const tb = deploy(join(homes, "alice", ".local/share/flatpak"), "org.mozilla.Thunderbird");
put(join(tb, "files/share/appdata/org.mozilla.Thunderbird.appdata.xml"), appstream("org.mozilla.Thunderbird.desktop",
  `      <release version="128.3.1esr" date="2024-10-08"/>`));
mkdirSync(join(homes, "bob", ".config"), { recursive: true });
const rootHome = join(tmp, "root");
mkdirSync(rootHome, { recursive: true });
const flatpakOpts = { flatpakSystemDir: system, homeParents: [homes], extraHomes: [rootHome] };
const allOpts = { snapMountDirs: [snapRoot, fedoraSlashSnap, fedoraSnap], ...flatpakOpts };

const realPath = process.env.PATH;
try {
  // ───────────────────────── 1. snaps, from what snapd writes
  console.log("\n1. snaps: <mount>/<name>/current and its meta/snap.yaml");
  {
    const y = inv.parseSnapYaml(snapYaml("firefox", "131.0.3-1", "apps:\n  firefox:\n    version: nested\n"));
    ok(y.name === "firefox" && y.version === "131.0.3-1", `snap.yaml's top-level version, not a nested key's (${JSON.stringify(y)})`);
    ok(inv.parseSnapYaml("version: '130.0.6723.58'\n").version === "130.0.6723.58" && inv.parseSnapYaml('version: "128.3.1esr-1" # esr\n').version === "128.3.1esr-1"
      && inv.parseSnapYaml("version: 2.11.0 # certbot\n").version === "2.11.0", "…quoted, double-quoted or followed by a comment");

    const s = inv.readSnaps([snapRoot]);
    ok(list(s.packages) === "snap:chromium@130.0.6723.58 snap:core22@20241001 snap:firefox@131.0.3-1 snap:firefox_esr@128.3.1esr-1 snap:thunderbird@128.3.1esr-1",
      `every snap with an active revision, at the version snap.yaml gives (${list(s.packages)})`);
    ok(!s.packages.some((p: any) => p.version === "130.0.1-1"), "only the ACTIVE revision: the one snapd keeps for `snap revert` is not a second install");
    ok(!s.packages.some((p: any) => p.name === "vlc" || p.name === "bin" || p.name === "README"),
      "a disabled snap (no `current`), /snap/bin and /snap/README are not snaps");
    ok(s.complete === true, "a mount directory read whole: complete");
    ok(s.packages.every((p: any) => p.manager === "snap"), "each entry carries manager \"snap\"");

    const fedora = inv.readSnaps([fedoraSlashSnap, fedoraSnap]);
    ok(list(fedora.packages) === "snap:certbot@2.11.0" && fedora.complete, "Fedora's /var/lib/snapd/snap, with /snap a symlink to it: each snap once");
    const none = inv.readSnaps([join(tmp, "no-snap"), join(tmp, "no-var-lib-snapd-snap")]);
    ok(none.packages.length === 0 && none.complete === true, "snapd not installed (no mount directory): nothing, and complete");

    const loop = join(tmp, "snap-loop");
    symlinkSync(loop, loop);                        // as root, permissions cannot fail a read; a symlink loop can
    const unreadable = inv.readSnaps([loop]);
    ok(unreadable.complete === false, "a mount directory that exists and cannot be read: partial — a read that failed is not \"nothing installed\"");
    const unmounted = join(tmp, "snap-unmounted");
    mkdirSync(join(unmounted, "firefox", "4955"), { recursive: true });   // `current` there, its squashfs not mounted yet
    symlinkSync("4955", join(unmounted, "firefox", "current"));
    const early = inv.readSnaps([unmounted]);
    ok(early.complete === false && list(early.packages) === "snap:firefox@null", `a current revision whose snap.yaml cannot be read: listed without a version, and partial (${list(early.packages)})`);
  }

  // ───────────────────────── 2. Flatpaks, system and per user
  console.log("\n2. Flatpaks: every installation, system and per user, the version as Flatpak picks it");
  {
    ok(inv.appstreamVersion(appstream("org.example.App", '<release version="1.2" date="2024-01-01"/><release version="1.10" date="2024-06-01"/>'), "org.example.App") === "1.10",
      "the release with the newest date, whatever its place in the list (Flatpak's rule)");
    const two = `<components>${appstream("org.other.App", '<release version="9.9" date="2025-01-01"/>').replace(/<\?xml[^>]*>|<\/?components[^>]*>/g, "")}${appstream("org.example.App", '<release version="2.0" date="2024-01-01"/>').replace(/<\?xml[^>]*>|<\/?components[^>]*>/g, "")}</components>`;
    ok(inv.appstreamVersion(two, "org.example.App") === "2.0", "…of the component whose own <id> is the app's, not the first component's or a <provides> id's");
    ok(inv.appstreamVersion(appstream("org.example.App", '<release version="3.0"/>'), "org.example.App") === null, "a release with no date or timestamp is not chosen: no version");

    const where = inv.flatpakInstallations(system, [homes], [rootHome]);
    ok(JSON.stringify(where.dirs) === JSON.stringify([system, join(homes, "alice", ".local/share/flatpak"), join(homes, "bob", ".local/share/flatpak"), join(rootHome, ".local/share/flatpak")]) && where.complete,
      `the system installation, then each user's ~/.local/share/flatpak under /home and /root (${where.dirs.length})`);

    const f = inv.readFlatpaks(where.dirs);
    ok(list(f.packages) === "flatpak:com.google.Chrome@156.0.8078.47-1 flatpak:org.chromium.Chromium@156.0.8078.47 flatpak:org.mozilla.firefox@131.0.3 flatpak:org.mozilla.Thunderbird@128.3.1esr",
      `the system's and alice's applications, by application ID (${list(f.packages)})`);
    ok(f.packages.some((p: any) => p.name === "org.mozilla.Thunderbird"), "a user's own installation (~/.local/share/flatpak) is read: alice's Thunderbird is listed");
    ok(f.packages.find((p: any) => p.name === "org.mozilla.firefox")?.version === "131.0.3", "Firefox's version is its composed AppStream's newest-dated release (131.0.3, not 131.0.2 listed first, nor an undated 999.0)");
    ok(!f.packages.some((p: any) => /Calculator|freedesktop/.test(p.name)), "an app without an active deployment, and a runtime, are not listed");
    ok(f.complete === true && f.packages.every((p: any) => p.manager === "flatpak"), "read whole: complete; each entry carries manager \"flatpak\"");
    ok(inv.readFlatpaks([join(tmp, "no-flatpak")]).complete === true, "Flatpak not installed: nothing, and complete");

    const broken = join(tmp, "broken-flatpak");
    const bad = deploy(broken, "org.example.Corrupt");
    put(join(bad, "files/share/app-info/xmls/org.example.Corrupt.xml.gz"), Buffer.from("not gzip at all"));
    const corrupt = inv.readFlatpaks([broken]);
    ok(corrupt.complete === false && list(corrupt.packages) === "flatpak:org.example.Corrupt@null", "an AppStream file that cannot be read: listed without a version, and partial");
    const bomb = join(tmp, "bomb-flatpak");
    const bb = deploy(bomb, "org.example.Bomb");
    put(join(bb, "files/share/app-info/xmls/org.example.Bomb.xml.gz"), gzipSync(Buffer.alloc(16 * 1024 * 1024, 0x20)));
    ok(inv.readFlatpaks([bomb]).complete === false, "a user's AppStream file that inflates past its bound is not read (partial), and does not exhaust the agent");
    const notFile = join(tmp, "dir-flatpak");
    const nf = deploy(notFile, "org.example.Dir");
    mkdirSync(join(nf, "files/share/app-info/xmls/org.example.Dir.xml.gz"), { recursive: true });
    ok(inv.readFlatpaks([notFile]).complete === false, "…nor is one that is not a regular file");
    const userLoop = join(tmp, "home-loop");
    mkdirSync(join(userLoop, "carol", ".local/share/flatpak"), { recursive: true });
    symlinkSync(join(userLoop, "carol", ".local/share/flatpak", "app"), join(userLoop, "carol", ".local/share/flatpak", "app"));
    const loopRead = inv.collectLinuxAppPackages({ snapMountDirs: [], flatpakSystemDir: join(tmp, "no-flatpak"), homeParents: [userLoop], extraHomes: [] });
    ok(loopRead.complete === false, "a user's installation that exists and cannot be read: partial");
  }

  // ───────────────────────── 3. the agent's Linux branch
  console.log("\n3. collectPackagesDetailed(linux): the distribution's packages, then the snaps and Flatpaks");
  {
    const bin = join(tmp, "bin"); mkdirSync(bin);
    const fake = (n: string, body: string) => { writeFileSync(join(bin, n), `#!/bin/sh\n${body}\n`); chmodSync(join(bin, n), 0o755); };
    fake("dpkg-query", "printf 'install ok installed\\tfirefox\\t1:1snap1-0ubuntu5\\t\\t\\ninstall ok installed\\tlibssl3t64\\t3.0.13-0ubuntu3.4\\topenssl\\t\\n'");
    process.env.PATH = `${bin}:${realPath}`;
    const whole = inv.collectPackagesDetailed({ platform: "linux", timeoutMs: 5000, ...allOpts });
    ok(list(whole.packages) === "os:firefox@1:1snap1-0ubuntu5 os:libssl3t64@3.0.13-0ubuntu3.4 snap:chromium@130.0.6723.58 snap:core22@20241001 snap:firefox@131.0.3-1 snap:firefox_esr@128.3.1esr-1 snap:thunderbird@128.3.1esr-1 snap:certbot@2.11.0 flatpak:com.google.Chrome@156.0.8078.47-1 flatpak:org.chromium.Chromium@156.0.8078.47 flatpak:org.mozilla.firefox@131.0.3 flatpak:org.mozilla.Thunderbird@128.3.1esr",
      `dpkg's packages (no manager), then every snap and Flatpak (${list(whole.packages)})`);
    ok(whole.complete === true, "every read whole: complete");
    const partial = inv.collectPackagesDetailed({ platform: "linux", timeoutMs: 5000, ...allOpts, snapMountDirs: [join(tmp, "snap-loop")] });
    ok(partial.complete === false && partial.packages.some((p: any) => p.name === "libssl3t64"), "an unreadable snap directory makes the whole package list partial — dpkg's rows are still sent");
    fake("dpkg-query", "exit 1");
    fake("rpm", "printf 'openssl\\t1:3.2.2-9.fc41\\topenssl-3.2.2-9.fc41.src.rpm\\n'");
    const fedora = inv.collectPackagesDetailed({ platform: "linux", timeoutMs: 5000, ...allOpts });
    ok(fedora.packages[0].name === "openssl" && fedora.packages.some((p: any) => p.manager === "flatpak" && p.name === "org.mozilla.firefox"), "an rpm host's Flatpaks are listed beside rpm's packages too");
    process.env.PATH = realPath;
    const src = read("agent/exsiem-inventory.js");
    ok(/const SNAP_MOUNT_DIRS = \["\/snap", "\/var\/lib\/snapd\/snap"\];/.test(src) && /const FLATPAK_SYSTEM_DIR = "\/var\/lib\/flatpak";/.test(src) && /const HOME_PARENTS = \["\/home"\];/.test(src) && /const EXTRA_HOMES = \["\/root"\];/.test(src),
      "the real paths: /snap and /var/lib/snapd/snap, /var/lib/flatpak, /home/* and /root");
    ok(/packages: pk\.packages,/.test(src) && /packages: data\.packages,/.test(read("agent/exsiem-agent.js")), "the agent sends the package objects as they are, manager included");
  }

  // ───────────────────────── 4. the server: a snap or Flatpak is matched by its ID
  console.log("\n4. a snap or Flatpak is matched by its snap name or application ID, and named for where it is patched");
  {
    const t = (origin: "snap" | "flatpak", name: string, version: string) => {
      const x = targetFor({ name, version, origin });
      return x ? `${x.cpes.map(productKeyOf).join("+")} | ${x.label} | ${x.version}${x.unassessable ? " | undecided" : ""}` : null;
    };
    for (const [origin, name, version, want] of [
      ["snap", "firefox", "131.0.3-1", "mozilla:firefox | Mozilla Firefox (snap firefox) | 131.0.3"],
      ["snap", "thunderbird", "128.3.1esr-1", "mozilla:thunderbird | Mozilla Thunderbird (snap thunderbird) | 128.3.1esr"],
      ["snap", "thunderbird", "153.0-1", "mozilla:thunderbird | Mozilla Thunderbird (snap thunderbird) | 153.0"],
      ["snap", "chromium", "130.0.6723.58", "google:chrome | Chromium (snap chromium) | 130.0.6723.58"],
      ["flatpak", "org.mozilla.firefox", "131.0.3", "mozilla:firefox | Mozilla Firefox (Flatpak org.mozilla.firefox) | 131.0.3"],
      ["flatpak", "org.mozilla.Thunderbird", "128.3.1esr", "mozilla:thunderbird | Mozilla Thunderbird (Flatpak org.mozilla.Thunderbird) | 128.3.1esr"],
      ["flatpak", "com.google.Chrome", "156.0.8078.47-1", "google:chrome | Google Chrome (Flatpak com.google.Chrome) | 156.0.8078.47"],
      ["flatpak", "org.chromium.Chromium", "156.0.8078.47", "google:chrome | Chromium (Flatpak org.chromium.Chromium) | 156.0.8078.47"],
    ] as const) ok(t(origin, name, version) === want, `${origin} ${name} ${version} → ${want} (${t(origin, name, version)})`);
    ok(t("snap", "firefox", "128.3.1esr-1") === "mozilla:firefox_esr | Mozilla Firefox ESR (snap firefox) | 128.3.1esr"
      && t("snap", "firefox_esr", "128.3.1esr-1") === "mozilla:firefox_esr | Mozilla Firefox ESR (snap firefox_esr) | 128.3.1esr",
      `Firefox from the esr/stable channel (or a parallel install of it) is Firefox ESR, mozilla:firefox_esr (${t("snap", "firefox", "128.3.1esr-1")})`);
    ok(t("snap", "firefox", "132.0b9-1") === " | Mozilla Firefox (snap firefox) | 132.0b9 | undecided" && t("snap", "firefox", "133.0a1") === " | Mozilla Firefox (snap firefox) | 133.0a1 | undecided",
      `a Firefox beta or nightly is recognised and decided by nothing: its findings stand (${t("snap", "firefox", "132.0b9-1")})`);
    ok(["code", "vlc", "certbot", "docker", "core22", "slack", "zoom-client", "firefox-esr"].every((n) => t("snap", n, "1.0") === null)
      && ["org.mozilla.Firefox", "org.videolan.VLC", "com.visualstudio.code", "org.mozilla.firefox.Locale"].every((n) => t("flatpak", n, "1.0") === null),
      "an ID whose CPE is not certain is matched to nothing (VS Code's snap version is a commit, VLC's a git describe; IDs are exact, case included)");
    ok(targetFor({ name: "firefox", version: "1:1snap1-0ubuntu5" })?.label === "Mozilla Firefox", "(a display name is not a package ID: without origin the display-name map answers — which is why a dpkg entry must never reach the scan)");
    ok(linuxAppRelease("131.0.3-1") === "131.0.3" && linuxAppRelease("128.3.1esr-1") === "128.3.1esr" && linuxAppRelease("156.0.8078.47-1") === "156.0.8078.47" && linuxAppRelease("130.0.6723.58") === "130.0.6723.58",
      "the packager's iteration is not the release: 131.0.3-1 is 131.0.3");
    ok(hostPlatformOf("Ubuntu 24.04.1 LTS 6.8.0-45-generic") === "linux" && hostPlatformOf("Fedora Linux 40 (Workstation Edition) 6.10.6-200.fc40.x86_64") === "linux"
      && hostPlatformOf("SteamOS 6.5.0-valve22-1-neptune-65") === "linux" && hostPlatformOf("Pop!_OS 22.04 LTS 6.9.3-76060903-generic") === "linux"
      && hostPlatformOf("Linux 6.8.0") === "linux" && hostPlatformOf("Windows_NT 10.0.22631") === "windows" && hostPlatformOf("FreeBSD 14.1-RELEASE") === null,
      "a Linux host's OS string is the platform \"linux\" (what the agent writes: PRETTY_NAME and the kernel)");
  }

  // ───────────────────────── 5. a Linux host gets Linux's CVEs only
  console.log("\n5. target_sw and \"running on\": a Linux host's snap is not filed with Windows' or Android's CVEs");
  {
    const app = (c: string, r: any = { versionEndExcluding: "132.0" }) => ({ vulnerable: true, criteria: c, ...r });
    const os = (c: string) => ({ vulnerable: false, criteria: c });
    const cve = (id: string, nodes: any[], operator?: string) => ({ cve: { id, descriptions: [], metrics: {}, configurations: [{ ...(operator ? { operator } : {}), nodes }] } });
    const doc = { vulnerabilities: [
      cve("CVE-ANY", [{ operator: "OR", cpeMatch: [app("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*")] }]),
      cve("CVE-TSW-LINUX", [{ operator: "OR", cpeMatch: [app("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:linux:*:*")] }]),
      cve("CVE-TSW-WINDOWS", [{ operator: "OR", cpeMatch: [app("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:windows:*:*")] }]),
      cve("CVE-TSW-ANDROID", [{ operator: "OR", cpeMatch: [app("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:android:*:*")] }]),
      cve("CVE-AND-WINDOWS", [{ operator: "OR", cpeMatch: [app("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*")] }, { operator: "OR", cpeMatch: [os("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*")] }], "AND"),
      cve("CVE-AND-LINUX", [{ operator: "OR", cpeMatch: [app("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*")] }, { operator: "OR", cpeMatch: [os("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*")] }], "AND"),
      cve("CVE-AND-DESKTOPS", [{ operator: "OR", cpeMatch: [app("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*")] }, { operator: "OR", cpeMatch: [os("cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"), os("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"), os("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*")] }], "AND"),
      cve("CVE-AND-ANDROID", [{ operator: "OR", cpeMatch: [app("cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*")] }, { operator: "OR", cpeMatch: [os("cpe:2.3:o:google:android:-:*:*:*:*:*:*:*")] }], "AND"),
    ] };
    const ids = (p: any) => matchesForVersion(doc, LINUX_APP_CPE.snap.firefox, "131.0.3", p).map((m) => m.cveId).sort().join(",");
    ok(ids("linux") === "CVE-AND-DESKTOPS,CVE-AND-LINUX,CVE-ANY,CVE-TSW-LINUX", `a Linux host: any platform, target_sw linux, an AND with the Linux kernel — never Windows' or Android's (${ids("linux")})`);
    ok(ids("windows") === "CVE-AND-DESKTOPS,CVE-AND-WINDOWS,CVE-ANY,CVE-TSW-WINDOWS", `…and Windows' rule is unchanged (${ids("windows")})`);
  }

  // NVD as the scan will ask it: per CPE, one document each, in NVD's 2.0 shape.
  const nvdCve = (id: string, score: number, matches: any[], extraConf: any[] = []) => ({ cve: {
    id, descriptions: [{ lang: "en", value: id }], metrics: { cvssMetricV31: [{ cvssData: { baseScore: score } }] },
    configurations: [{ nodes: [{ operator: "OR", negate: false, cpeMatch: matches.map((m) => ({ vulnerable: true, ...m })) }] }, ...extraConf],
  } });
  const docs: Record<string, any> = {
    // CVE-2024-10458: Firefox < 132, Firefox ESR < 128.4, Thunderbird < 128.4 and < 132 (NVD writes Thunderbird's two lines on one CPE).
    "a:mozilla:firefox": { totalResults: 2, vulnerabilities: [
      nvdCve("CVE-2024-10458", 8.8, [{ criteria: "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*", versionEndExcluding: "132.0" }]),
      nvdCve("CVE-2026-7102", 7.5, [{ criteria: "cpe:2.3:a:mozilla:firefox:*:*:*:*:*:windows:*:*", versionEndExcluding: "133.0" }]),
    ] },
    "a:mozilla:firefox_esr": { totalResults: 1, vulnerabilities: [nvdCve("CVE-2024-10458", 8.8, [{ criteria: "cpe:2.3:a:mozilla:firefox_esr:*:*:*:*:*:*:*:*", versionEndExcluding: "128.4.0" }])] },
    "a:mozilla:thunderbird": { totalResults: 1, vulnerabilities: [nvdCve("CVE-2024-10458", 8.8, [
      { criteria: "cpe:2.3:a:mozilla:thunderbird:*:*:*:*:*:*:*:*", versionEndExcluding: "128.4.0" },
      { criteria: "cpe:2.3:a:mozilla:thunderbird:*:*:*:*:*:*:*:*", versionStartIncluding: "129.0", versionEndExcluding: "132.0" }])] },
    // CVE-2024-10229: Chrome < 130.0.6723.69 (Chromium's CVEs are filed here). And one for Chrome on Android only.
    "a:google:chrome": { totalResults: 3, vulnerabilities: [
      nvdCve("CVE-2024-10229", 8.1, [{ criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", versionEndExcluding: "130.0.6723.69" }]),
      nvdCve("CVE-2026-7104", 9.6, [{ criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", versionEndExcluding: "156.0.8078.70" }]),
      nvdCve("CVE-2026-7105", 6.5, [{ criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:android:*:*", versionEndExcluding: "157.0" }]),
    ] },
  };
  const asked: string[] = [];
  let nvdDown = false;
  const nvd: NvdFetchLike = async (url) => {
    const k = decodeURIComponent(new URL(url).searchParams.get("virtualMatchString") ?? "").split(":").slice(2, 5).join(":");
    asked.push(k);
    if (nvdDown) return { ok: false, status: 503, json: async () => ({}) } as any;
    return { ok: true, status: 200, json: async () => docs[k] ?? { totalResults: 0, vulnerabilities: [] } } as any;
  };
  const rows: any[] = [];
  const store: VulnFindingStore = {
    async getVulnerabilityFindings(_t, f: any = {}) {
      return rows.filter((r) => r.hostname === f.hostname && (!f.status || r.status === f.status) && (!f.source || r.source === f.source)) as any;
    },
    async createVulnerabilityFinding(d: any) { const r = { id: `f${rows.length}`, ...d }; rows.push(r); return r; },
    async updateVulnerabilityFinding(id, d) { const r = rows.find((x) => x.id === id); Object.assign(r, d); return r; },
    async createAlert(a: any) { return a; },
  };
  const UBUNTU = "Ubuntu 24.04.1 LTS 6.8.0-45-generic";
  process.env.PATH = `${join(tmp, "bin")}:${realPath}`;
  const bin = join(tmp, "bin");
  writeFileSync(join(bin, "dpkg-query"), "#!/bin/sh\nprintf 'install ok installed\\tfirefox\\t1:1snap1-0ubuntu5\\t\\t\\ninstall ok installed\\tlibssl3t64\\t3.0.13-0ubuntu3.4\\topenssl\\t\\n'\n");
  chmodSync(join(bin, "dpkg-query"), 0o755);
  const collected = inv.collectPackagesDetailed({ platform: "linux", timeoutMs: 5000, ...allOpts });
  process.env.PATH = realPath;

  // ───────────────────────── 6. the OSV scan sees only the distribution's packages
  console.log("\n6. runAssetScan (OSV) is asked only about the distribution's packages");
  {
    const queried: string[] = [];
    const osv: FetchLike = async (url: string, init?: any) => {
      if (url.endsWith("/v1/querybatch")) {
        const qs = JSON.parse(init.body).queries;
        for (const q of qs) queried.push(`${q.package.ecosystem}/${q.package.name}@${q.version}`);
        return { ok: true, status: 200, json: async () => ({ results: qs.map(() => ({})) }) };
      }
      return { ok: true, status: 200, json: async () => ({}) };
    };
    clearVulnCaches();
    await runAssetScan({ tenantId: "t", hostname: "desk-01", operatingSystem: UBUNTU, packages: JSON.parse(JSON.stringify(collected.packages)), packagesComplete: collected.complete }, store, osv);
    ok(queried.sort().join(" ") === "Ubuntu:24.04/firefox@1:1snap1-0ubuntu5 Ubuntu:24.04/openssl@3.0.13-0ubuntu3.4",
      `OSV is asked about dpkg's packages and nothing else — never Ubuntu's tracker about "firefox 131.0.3-1" or org.mozilla.firefox (${queried.join(" ")})`);
  }

  // ───────────────────────── 7. the software scan matches a Linux host's snaps and Flatpaks
  console.log("\n7. runSoftwareScan on a Linux host: its snaps and Flatpaks, never its distribution's packages");
  {
    const scan = async (packages: any[], complete = true) => {
      asked.length = 0; clearNvdCache(); clearVulnerabilityAlertCache();
      // As the route hands them over: the agent's package objects, verbatim.
      return runSoftwareScan({ tenantId: "t", hostname: "desk-01", operatingSystem: UBUNTU, packages: JSON.parse(JSON.stringify(packages)), packagesComplete: complete }, store, nvd);
    };
    const active = () => rows.filter((r) => r.status === "active" && r.source === "nvd").map((r) => `${r.vulnId} ${r.packageName} ${r.packageVersion}`).sort();
    rows.push({ id: "osv-1", tenantId: "t", hostname: "desk-01", status: "active", source: "osv", vulnId: "UBUNTU-CVE-2024-9143", packageName: "openssl", packageVersion: "3.0.13-0ubuntu3.4", cveIds: ["CVE-2024-9143"] });
    const n = await scan(collected.packages);
    ok(JSON.stringify(active()) === JSON.stringify([
      "CVE-2024-10229 Chromium (snap chromium) 130.0.6723.58",
      "CVE-2024-10458 Mozilla Firefox (Flatpak org.mozilla.firefox) 131.0.3",
      "CVE-2024-10458 Mozilla Firefox (snap firefox) 131.0.3",
      "CVE-2024-10458 Mozilla Firefox ESR (snap firefox_esr) 128.3.1esr",
      "CVE-2024-10458 Mozilla Thunderbird (Flatpak org.mozilla.Thunderbird) 128.3.1esr",
      "CVE-2024-10458 Mozilla Thunderbird (snap thunderbird) 128.3.1esr",
      "CVE-2026-7104 Chromium (Flatpak org.chromium.Chromium) 156.0.8078.47",
      "CVE-2026-7104 Chromium (snap chromium) 130.0.6723.58",
      "CVE-2026-7104 Google Chrome (Flatpak com.google.Chrome) 156.0.8078.47",
    ]) && n === 9, `the stand-in Ubuntu desktop: every mapped snap and Flatpak assessed, each finding named for where it is patched (${n}: ${JSON.stringify(active())})`);
    ok(!active().some((a) => /CVE-2026-7102|CVE-2026-7105/.test(a)), "a Firefox CVE for Windows (target_sw windows) and a Chrome one for Android are not filed against a Linux host");
    ok(!asked.includes("a:openssl:openssl") && !active().some((a) => / Mozilla Firefox 1:1snap/.test(a) || /^\S+ Mozilla Firefox \d/.test(a)),
      `dpkg's packages never reach NVD: no openssl lookup, and the transitional "firefox 1:1snap1" package is not a Firefox (${asked.join(",")})`);
    ok(asked.includes("a:mozilla:firefox_esr") && active().includes("CVE-2024-10458 Mozilla Firefox ESR (snap firefox_esr) 128.3.1esr"),
      "the ESR snap is looked up as mozilla:firefox_esr, and its 128.3.1 is below ESR's 128.4 fix");
    ok(!active().some((a) => /Thunderbird.*CVE-2026|ESR.*CVE-2026-7102/.test(a)), "(Thunderbird 128.3.1 sits under 128.4, not in the 129–132 range: one line's range, not the other's)");
    ok(rows.find((r) => r.id === "osv-1")?.status === "active", "an OSV finding on the same host is never touched by the software scan");

    const before = rows.length;
    await scan(collected.packages);
    ok(rows.length === before && active().length === 9, "the next inventory, unchanged: the same findings, none duplicated (the names are stable)");

    const refreshed = collected.packages.map((p: any) => (p.manager === "snap" && p.name === "firefox" ? { ...p, version: "132.0-1" } : p));
    await scan(refreshed);
    ok(!active().includes("CVE-2024-10458 Mozilla Firefox (snap firefox) 131.0.3") && active().includes("CVE-2024-10458 Mozilla Firefox (Flatpak org.mozilla.firefox) 131.0.3"),
      "`snap refresh firefox` to 132.0-1 resolves the snap's finding; the Flatpak Firefox, still 131.0.3, keeps its own");

    const partialSnaps = refreshed.filter((p: any) => !(p.manager === "snap" && p.name === "chromium"));
    await scan(partialSnaps, false);
    ok(active().includes("CVE-2024-10229 Chromium (snap chromium) 130.0.6723.58"), "a partial snap listing that did not reach chromium resolves nothing: Chromium's finding stays");

    nvdDown = true;
    await scan(partialSnaps, true);
    nvdDown = false;
    ok(active().includes("CVE-2024-10229 Chromium (snap chromium) 130.0.6723.58"), "NVD unreachable: the scan is incomplete and resolves nothing — a whole list without chromium does not close its finding");

    const dpkgOnly = collected.packages.filter((p: any) => !p.manager);
    await scan(dpkgOnly, false);
    ok(active().length === 8, "a partial list that shows no snap at all resolves nothing either");
    const gone = await scan(dpkgOnly, true);
    ok(active().length === 0 && gone === 0, `every snap and Flatpak removed, in a whole list: their findings resolve (${gone})`);
    ok(rows.find((r) => r.id === "osv-1")?.status === "active", "…and the OSV finding still stands: the software scan resolves only its own (source nvd)");

    asked.length = 0;
    const server = await runSoftwareScan({ tenantId: "t", hostname: "web-02", operatingSystem: "Ubuntu 22.04.3 LTS 5.15.0-1-generic", packages: [{ name: "openssl", version: "3.0.2-0ubuntu1.18" }] }, store, nvd);
    ok(server === null && asked.length === 0, "a Linux server with neither snaps nor Flatpaks, and nothing to close: null (not assessed here), and NVD is never asked");

    // A host whose OS string names no platform is not read as "Linux without snaps":
    // that would close every NVD finding a Windows host or a Mac had.
    rows.push({ id: "win-1", tenantId: "t", hostname: "pc-07", status: "active", source: "nvd", vulnId: "CVE-2024-10229", packageName: "Google Chrome", packageVersion: "130.0.6723.58", cveIds: ["CVE-2024-10229"] });
    for (const unknownOs of ["", "Unknown"]) {
      const r = await runSoftwareScan({ tenantId: "t", hostname: "pc-07", operatingSystem: unknownOs, packages: [{ name: "Google Chrome", version: "130.0.6723.58" }], packagesComplete: true }, store, nvd);
      ok(r === null && rows.find((x) => x.id === "win-1")?.status === "active", `an OS string that names no platform (${JSON.stringify(unknownOs)}) and no snap or Flatpak: null, and nothing resolved`);
    }
  }

  // ───────────────────────── 8. the store holds what a snap or Flatpak is matched as
  console.log("\n8. every CPE a snap or Flatpak can be matched as is in the store's product set");
  {
    const curated = new Set(curatedProducts().map(productKeyOf));
    const matchedAs = new Set<string>();
    for (const origin of ["snap", "flatpak"] as const) {
      for (const name of Object.keys(LINUX_APP_CPE[origin])) {
        for (const version of ["131.0.3-1", "128.3.1esr-1", "156.0.8078.47"]) for (const c of targetFor({ name, version, origin })?.cpes ?? []) matchedAs.add(productKeyOf(c));
      }
    }
    ok([...matchedAs].sort().join(",") === "google:chrome,mozilla:firefox,mozilla:firefox_esr,mozilla:thunderbird", `the CPEs the snaps and Flatpaks are matched as (${[...matchedAs].sort().join(",")})`);
    ok([...matchedAs].every((k) => curated.has(k)), "…each is held and refreshed by the store (curatedProducts)");
    // Read from the map itself, not from a copy: a new entry is in the store's set the moment it is mapped.
    (LINUX_APP_CPE.flatpak as any)["org.example.Probe"] = { vendor: "exsiem-gate", product: "probe", label: "Probe" };
    const withProbe = curatedProducts().map(productKeyOf);
    delete (LINUX_APP_CPE.flatpak as any)["org.example.Probe"];
    ok(withProbe.includes("exsiem-gate:probe"), "curatedProducts reads LINUX_APP_CPE itself: an ID mapped to a new CPE is in the store's product set");
  }

  // ───────────────────────── 9. docs and CI
  console.log("\n9. docs and CI");
  {
    const flat = (p: string) => read(p).replace(/\s+/g, " ");
    ok(/A Linux host's snaps and Flatpaks are inventoried and matched too/.test(flat("README.md")) && /each finding names the snap or Flatpak to update/.test(flat("README.md")),
      "README says a Linux host's snaps and Flatpaks are inventoried and matched, each finding naming the snap or Flatpak");
    const agentReadme = flat("agent/README.md");
    ok(/`\/snap\/<name>\/current`/.test(agentReadme) && /`\/var\/lib\/snapd\/snap`/.test(agentReadme) && /Only the \*\*active\*\* revision is listed/.test(agentReadme)
      && /`\/var\/lib\/flatpak`/.test(agentReadme) && /~\/\.local\/share\/flatpak/.test(agentReadme) && /manager: "snap"/.test(agentReadme) && /manager: "flatpak"/.test(agentReadme)
      && /snapd is not installed/.test(agentReadme),
      "agent/README.md's Asset Inventory: where snaps and Flatpaks are read, the active revision, every user's installation, the manager field, absent vs unreadable");
    const conf = flat("docs/CONFIGURATION.md");
    ok(/A Linux host's snaps and Flatpaks/.test(conf) && /Mozilla Firefox \(snap firefox\)/.test(conf) && /`google:chrome`/.test(conf) && /`mozilla:firefox_esr`/.test(conf)
      && /never through OSV/.test(conf) && /chromium:chromium/.test(conf),
      "docs/CONFIGURATION.md: the IDs and their CPEs, the finding's name, Chromium's CPE and why, OSV not asked about them");
    ok(/npx tsx tests\/linux-snaps-and-flatpaks-are-inventoried-and-matched-against-nvd\.test\.ts/.test(read(".github/workflows/ci.yml")), "ci.yml runs this gate");
  }
} finally {
  process.env.PATH = realPath;
  rmSync(tmp, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
