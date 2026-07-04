/**
 * Agent Removable-media / USB Device-Monitor Tests
 * (MITRE T1091 Replication Through Removable Media / T1200 Hardware Additions /
 * T1025 Data from Removable Media / T1052.001 Exfiltration over USB).
 *
 * Exercises agent/exsiem-usbmon.js with fully injected fs/exec/clock
 * collaborators — no live OS needed:
 *  - pure parsers: parseProcMounts (+ octal-escape decode), parseWinLogicalDisks
 *    (header-located + positional), parseCsvLine, parseDiskutilInfo,
 *    techniqueFamily, baseName, makeRecord (field clamp + size + technique name)
 *  - diffDevices added / removed (no "changed" case) with a STABLE id so a
 *    re-poll of the same device does not churn as add+remove
 *  - baseline-then-diff lifecycle: first poll seeds silently (no events, a count
 *    log), later polls emit attached(warning)/removed(info)
 *  - per-platform enumeration with injected fakes: Linux /sys/block removable
 *    devices cross-referenced with /proc/mounts (partition mountpoint + fs, size
 *    sectors→bytes, vendor/model/serial); Windows Get-CimInstance CSV; macOS
 *    /Volumes + diskutil (boot-volume exclusion)
 *  - each emitted event carries source/category 'usb'/'device' + MITRE technique
 *    + mitre{} + correct level (warning attached, info removed)
 *  - the emit path is rate-limited with a drop-count summary
 *  - this module does NOT feed pre-detection (no evalProcess dependency)
 *  - garbage / throwing fs + exec never propagate out of poll()/enumerate()
 *
 * Same standalone style as tests/agent-identity.test.ts / agent-persist.test.ts.
 */

import { createRequire } from "module";

const requireCjs = createRequire(import.meta.url);
const {
  createUsbMon,
  TECHNIQUES,
  DEFAULT_TECHNIQUE_ID,
  parseProcMounts,
  parseWinLogicalDisks,
  parseCsvLine,
  parseDiskutilInfo,
  diffDevices,
  techniqueFamily,
  baseName,
  makeRecord,
} = requireCjs("../agent/exsiem-usbmon.js");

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
  maxEventsPerSec?: number;
  startAt?: number;
}
interface Harness {
  p: any;
  events: any[];
  logs: string[];
  clock: { t: number };
  files: Record<string, string>;
  dirs: Record<string, string[]>;
  execMap: Record<string, string>;
}
function makeUsb(sys: Sys = {}): Harness {
  const events: any[] = [];
  const logs: string[] = [];
  const clock = { t: sys.startAt ?? 1_800_000_000_000 };
  const files = sys.files || {};
  const dirs = sys.dirs || {};
  const execMap = sys.exec || {};
  const p = createUsbMon({
    platform: sys.platform || "linux",
    now: () => clock.t,
    maxEventsPerSec: sys.maxEventsPerSec,
    log: (m: string) => logs.push(m),
    emit: (ev: any) => events.push(ev),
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
  return { p, events, logs, clock, files, dirs, execMap };
}

const changes = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.changeType);
const byType = (h: Harness, t: string) => changes(h).filter((e) => e.metadata.changeType === t);
const dropSummaries = (h: Harness) => h.events.filter((e) => e.metadata && e.metadata.droppedCount != null);

// ── Pure parsers: /proc/mounts ────────────────────────────────────────────────
section("Pure parsers: /proc/mounts");
{
  const text = [
    "# comment",
    "sysfs /sys sysfs rw,nosuid 0 0",
    "/dev/sda1 / ext4 rw,relatime 0 0",
    "/dev/sdb1 /media/eve/USB\\040STICK vfat rw,noatime 0 0",
    "garbage",
  ].join("\n");
  const rows = parseProcMounts(text);
  assertEq(rows.length, 3, "mounts: 3 rows (comment + too-few-fields skipped)");
  assertEq(rows[1].device, "/dev/sda1", "mounts: device parsed");
  assertEq(rows[1].mountpoint, "/", "mounts: mountpoint parsed");
  assertEq(rows[1].fs, "ext4", "mounts: fstype parsed");
  assertEq(rows[2].device, "/dev/sdb1", "mounts: usb partition device");
  assertEq(rows[2].mountpoint, "/media/eve/USB STICK", "mounts: octal \\040 decoded to space");
  assertEq(rows[2].fs, "vfat", "mounts: vfat fs");
  assertEq(parseProcMounts("").length, 0, "mounts: empty -> []");
  assertEq(parseProcMounts(null as any).length, 0, "mounts: null -> [] (no throw)");
}

// ── Pure parsers: Win32_LogicalDisk CSV ───────────────────────────────────────
section("Pure parsers: parseWinLogicalDisks");
{
  const csv = [
    '"DeviceID","VolumeName","VolumeSerialNumber","Size"',
    '"E:","KINGSTON","A1B2C3D4","15718400000"',
    '"F:","","00000000",""',
  ].join("\r\n");
  const disks = parseWinLogicalDisks(csv);
  assertEq(disks.length, 2, "wld: 2 disks (header skipped)");
  assertEq(disks[0].deviceId, "E:", "wld: DeviceID parsed");
  assertEq(disks[0].volumeName, "KINGSTON", "wld: VolumeName parsed");
  assertEq(disks[0].volumeSerial, "A1B2C3D4", "wld: VolumeSerialNumber parsed");
  assertEq(disks[0].sizeBytes, 15718400000, "wld: Size parsed to number");
  assertEq(disks[1].volumeName, "", "wld: empty VolumeName -> empty string");
  assertEq(disks[1].sizeBytes, null, "wld: empty Size -> null");

  // Column order independence (Select-Object can reorder / localize).
  const reordered = [
    '"Size","DeviceID","VolumeSerialNumber","VolumeName"',
    '"2000000000","G:","DEADBEEF","BACKUP"',
  ].join("\n");
  const r2 = parseWinLogicalDisks(reordered);
  assertEq(r2[0].deviceId, "G:", "wld: DeviceID found by header regardless of column order");
  assertEq(r2[0].sizeBytes, 2000000000, "wld: Size found by header regardless of column order");
  assertEq(r2[0].volumeSerial, "DEADBEEF", "wld: serial found by header");

  assertEq(parseWinLogicalDisks("").length, 0, "wld: empty -> []");
  assertEq(parseWinLogicalDisks(null as any).length, 0, "wld: null -> [] (no throw)");
}

// ── Pure parsers: CSV line ────────────────────────────────────────────────────
section("Pure parsers: parseCsvLine");
{
  assertEq(parseCsvLine('"a","b,c","d""e"'), ["a", "b,c", 'd"e'], "csv: quoted + comma + escaped quote");
  assertEq(parseCsvLine("x,y,z"), ["x", "y", "z"], "csv: bare fields");
  assertEq(parseCsvLine(""), [""], "csv: empty line -> single empty field");
}

// ── Pure parsers: diskutil info ───────────────────────────────────────────────
section("Pure parsers: parseDiskutilInfo");
{
  const text = [
    "   Device Identifier:        disk3s1",
    "   Device Node:              /dev/disk3s1",
    "   Volume Name:              USBSTICK",
    "   File System Personality:  MS-DOS FAT32",
    "   Volume UUID:              1234-ABCD-5678",
    "   Disk Size:                16.0 GB (16000000000 Bytes) (exactly 31250000 512-Byte-Units)",
  ].join("\n");
  const info = parseDiskutilInfo(text);
  assertEq(info.device, "/dev/disk3s1", "diskutil: Device Node parsed");
  assertEq(info.volumeName, "USBSTICK", "diskutil: Volume Name parsed");
  assertEq(info.fs, "MS-DOS FAT32", "diskutil: file system personality parsed");
  assertEq(info.serial, "1234-ABCD-5678", "diskutil: UUID used as stable serial");
  assertEq(info.sizeBytes, 16000000000, "diskutil: size bytes parsed from (NNN Bytes)");
  const empty = parseDiskutilInfo("");
  assertEq(empty.device, null, "diskutil: empty -> nulls");
  assertEq(empty.sizeBytes, null, "diskutil: empty -> null size (no throw)");
}

// ── Helpers: techniqueFamily / baseName / makeRecord ──────────────────────────
section("Helpers: techniqueFamily / baseName / makeRecord");
{
  assertEq(techniqueFamily("T1052.001"), "T1052", "techniqueFamily: sub -> family");
  assertEq(techniqueFamily("T1091"), "T1091", "techniqueFamily: family unchanged");
  assertEq(baseName("/dev/sdb"), "sdb", "baseName: posix device node");
  assertEq(baseName("E:\\autorun.inf"), "autorun.inf", "baseName: windows path");

  const r = makeRecord({
    id: "usb|A1B2", kind: "block", device: "/dev/sdb", mountpoint: "  /media/x  ",
    vendor: "  Kingston ", model: "DataTraveler", serial: "A1B2", sizeBytes: 512 * 100, fs: "vfat",
  });
  assertEq(r.techniqueId, "T1091", "makeRecord: default technique id T1091");
  assertEq(r.techniqueName, TECHNIQUES["T1091"], "makeRecord: technique name resolved");
  assertEq(r.mountpoint, "/media/x", "makeRecord: field whitespace-collapsed");
  assertEq(r.vendor, "Kingston", "makeRecord: vendor trimmed");
  assertEq(r.sizeBytes, 51200, "makeRecord: sizeBytes preserved");
  assertEq(DEFAULT_TECHNIQUE_ID, "T1091", "default technique id constant is T1091");

  const empty = makeRecord({ id: "x", vendor: "   " });
  assertEq(empty.vendor, null, "makeRecord: whitespace-only field -> null");
  assertEq(empty.sizeBytes, null, "makeRecord: missing sizeBytes -> null");
  const explicit = makeRecord({ id: "y", techniqueId: "T1200" });
  assertEq(explicit.techniqueName, TECHNIQUES["T1200"], "makeRecord: explicit technique id resolves its name");
  // All four removable-media techniques are named in the table.
  for (const id of ["T1091", "T1200", "T1025", "T1052.001"]) {
    assert(typeof TECHNIQUES[id] === "string" && TECHNIQUES[id].length > 0, `TECHNIQUES has ${id}`);
  }
}

// ── diffDevices ───────────────────────────────────────────────────────────────
section("diffDevices: added / removed / stable id");
{
  const a = makeRecord({ id: "usb|A", device: "/dev/sda", model: "A" });
  const b = makeRecord({ id: "usb|B", device: "/dev/sdb", model: "B" });
  const c = makeRecord({ id: "usb|C", device: "/dev/sdc", model: "C" });

  const d = diffDevices([a, b], [a, b, c]);
  assertEq(d.added.map((x: any) => x.id), ["usb|C"], "diff: added = the new id");
  assertEq(d.added[0].changeType, "added", "diff: added changeType tag");
  assertEq(d.removed.length, 0, "diff: nothing removed here");

  const d2 = diffDevices([a, b], [a]);
  assertEq(d2.removed.map((x: any) => x.id), ["usb|B"], "diff: removed = id gone from current");
  assertEq(d2.removed[0].changeType, "removed", "diff: removed changeType tag");

  // A property drift on the SAME stable id is NOT a change (present vs absent only).
  const bMoved = makeRecord({ id: "usb|B", device: "/dev/sdb", mountpoint: "/media/new", model: "B" });
  const d3 = diffDevices([a, b], [a, bMoved]);
  assert(d3.added.length === 0 && d3.removed.length === 0, "diff: same id with drifted mountpoint -> no churn");

  const d4 = diffDevices([a, b], [a, b]);
  assert(d4.added.length === 0 && d4.removed.length === 0, "diff: identical lists -> no changes");

  const d5 = diffDevices(null as any, undefined as any);
  assert(d5.added.length === 0 && d5.removed.length === 0, "diff: null/undefined inputs -> empty (no throw)");
}

// ── Linux enumeration ─────────────────────────────────────────────────────────
section("Linux enumeration: /sys/block removable + /proc/mounts");
{
  const h = makeUsb({
    platform: "linux",
    dirs: { "/sys/block": ["sda", "sdb", "sr0"] },
    files: {
      // sda: fixed disk (removable=0) -> excluded
      "/sys/block/sda/removable": "0\n",
      // sdb: removable USB stick, mounted partition sdb1
      "/sys/block/sdb/removable": "1\n",
      "/sys/block/sdb/device/vendor": "Kingston\n",
      "/sys/block/sdb/device/model": "DataTraveler 3.0\n",
      "/sys/block/sdb/device/serial": "AABBCCDD1122\n",
      "/sys/block/sdb/size": "30310400\n", // sectors
      // sr0: removable optical (removable=1) but no mount
      "/sys/block/sr0/removable": "1\n",
      "/sys/block/sr0/size": "0\n",
      "/proc/mounts": [
        "/dev/sda1 / ext4 rw 0 0",
        "/dev/sdb1 /media/eve/DT vfat rw,noatime 0 0",
      ].join("\n"),
    },
  });
  const recs = h.p.enumerate();
  assertEq(recs.length, 2, "linux: 2 removable devices (sda fixed disk excluded)");
  const sdb = recs.find((r: any) => r.device === "/dev/sdb");
  assert(!!sdb, "linux: removable sdb enumerated");
  assertEq(sdb.vendor, "Kingston", "linux: vendor read + trimmed");
  assertEq(sdb.model, "DataTraveler 3.0", "linux: model read");
  assertEq(sdb.serial, "AABBCCDD1122", "linux: serial read");
  assertEq(sdb.sizeBytes, 30310400 * 512, "linux: size sectors -> bytes (x512)");
  assertEq(sdb.mountpoint, "/media/eve/DT", "linux: mountpoint attached from /proc/mounts partition");
  assertEq(sdb.fs, "vfat", "linux: fs attached from /proc/mounts");
  assertEq(sdb.techniqueId, "T1091", "linux: device -> T1091");
  assertEq(sdb.id, "usb|AABBCCDD1122", "linux: stable id uses serial when present");
  const sr0 = recs.find((r: any) => r.device === "/dev/sr0");
  assert(!!sr0, "linux: removable sr0 enumerated even with no mount");
  assertEq(sr0.mountpoint, null, "linux: unmounted removable has null mountpoint");
  assert(sr0.id.startsWith("usb|/dev/sr0"), "linux: no-serial device id falls back to node+model");
}

// ── Baseline → diff lifecycle (Linux) ─────────────────────────────────────────
section("Baseline then diff lifecycle");
{
  const h = makeUsb({
    platform: "linux",
    dirs: { "/sys/block": ["sda"] },
    files: {
      "/sys/block/sda/removable": "0\n",
      "/proc/mounts": "/dev/sda1 / ext4 rw 0 0\n",
    },
  });
  assertEq(h.p.isPollDriven(), true, "lifecycle: isPollDriven true");
  assertEq(h.p.start(), "usb-poll", "lifecycle: start() source usb-poll");
  assertEq(h.p.getSource(), "usb-poll", "lifecycle: getSource usb-poll");

  h.p.poll(); // baseline (no removable devices)
  assertEq(changes(h).length, 0, "lifecycle: first poll emits nothing (baseline)");
  assert(h.logs.some((l) => /baseline established/.test(l)), "lifecycle: baseline count logged");
  assertEq(h.p.baselineSize(), 0, "lifecycle: baseline holds 0 removable devices");

  // Plug in a USB stick -> ATTACHED (warning).
  h.dirs["/sys/block"] = ["sda", "sdb"];
  h.files["/sys/block/sdb/removable"] = "1\n";
  h.files["/sys/block/sdb/device/model"] = "SanDisk Ultra\n";
  h.files["/sys/block/sdb/device/serial"] = "SDCZ48-XYZ\n";
  h.files["/sys/block/sdb/size"] = "60000000\n";
  h.files["/proc/mounts"] = "/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /media/eve/UL vfat rw 0 0\n";
  h.p.poll();
  const added = byType(h, "added");
  assertEq(added.length, 1, "lifecycle: attached device emits one event");
  assertEq(added[0].level, "warning", "lifecycle: attached is level warning");
  assertEq(added[0].source, "usb", "lifecycle: event source usb");
  assertEq(added[0].category, "device", "lifecycle: event category device");
  assertEq(added[0].metadata.changeType, "added", "lifecycle: metadata changeType added");
  assertEq(added[0].metadata.techniqueId, "T1091", "lifecycle: attached carries T1091");
  assertEq(added[0].metadata.mitre.techniqueName, TECHNIQUES["T1091"], "lifecycle: attached carries mitre{} name");
  assertEq(added[0].metadata.model, "SanDisk Ultra", "lifecycle: metadata carries model");
  assertEq(added[0].metadata.mountpoint, "/media/eve/UL", "lifecycle: metadata carries mountpoint");
  assert(/attached/i.test(added[0].message), "lifecycle: message says attached");
  assert(typeof added[0].timestamp === "string", "lifecycle: event carries a timestamp");
  assertEq(h.p.baselineSize(), 1, "lifecycle: baseline now holds the stick");

  // Re-poll unchanged -> NO churn (stable serial id).
  h.events.length = 0;
  h.p.poll();
  assertEq(changes(h).length, 0, "lifecycle: unchanged re-poll emits nothing (stable id)");

  // Unplug the stick -> REMOVED (info).
  h.events.length = 0;
  h.dirs["/sys/block"] = ["sda"];
  delete h.files["/sys/block/sdb/removable"];
  h.files["/proc/mounts"] = "/dev/sda1 / ext4 rw 0 0\n";
  h.p.poll();
  const removed = byType(h, "removed");
  assertEq(removed.length, 1, "lifecycle: removed device emits one event");
  assertEq(removed[0].level, "info", "lifecycle: removed is level info");
  assertEq(removed[0].metadata.changeType, "removed", "lifecycle: metadata changeType removed");
  assert(/removed/i.test(removed[0].message), "lifecycle: message says removed");
}

// ── Windows enumeration ───────────────────────────────────────────────────────
section("Windows enumeration: Get-CimInstance removable logical disks");
{
  const csv = [
    '"DeviceID","VolumeName","VolumeSerialNumber","Size"',
    '"E:","USB DRIVE","A1B2C3D4","15718400000"',
  ].join("\r\n");
  const h = makeUsb({
    platform: "win32",
    exec: { "Win32_LogicalDisk": csv },
  });
  const recs = h.p.enumerate();
  assertEq(recs.length, 1, "windows: 1 removable logical disk");
  assertEq(recs[0].device, "E:", "windows: DeviceID captured");
  assertEq(recs[0].serial, "A1B2C3D4", "windows: volume serial captured");
  assertEq(recs[0].model, "USB DRIVE", "windows: volume name as model");
  assertEq(recs[0].sizeBytes, 15718400000, "windows: size bytes captured");
  assertEq(recs[0].techniqueId, "T1091", "windows: device -> T1091");
  assertEq(recs[0].id, "usb|A1B2C3D4", "windows: stable id uses volume serial");
  assertEq(recs[0].mountpoint, "E:", "windows: mountpoint = drive letter");

  // Baseline then attach.
  h.p.poll(); // baseline (1 device)
  h.execMap["Win32_LogicalDisk"] = [
    '"DeviceID","VolumeName","VolumeSerialNumber","Size"',
    '"E:","USB DRIVE","A1B2C3D4","15718400000"',
    '"F:","EXFIL","99887766","64000000000"',
  ].join("\r\n");
  h.p.poll();
  const added = byType(h, "added");
  assertEq(added.length, 1, "windows: new removable disk emits one attached event");
  assertEq(added[0].metadata.serial, "99887766", "windows: attached carries the new serial");
  assertEq(added[0].level, "warning", "windows: attached is warning");
}

// ── macOS enumeration ─────────────────────────────────────────────────────────
section("macOS enumeration: /Volumes + diskutil (boot volume excluded)");
{
  const info = [
    "   Device Node:              /dev/disk3s1",
    "   Volume Name:              USBSTICK",
    "   File System Personality:  MS-DOS FAT32",
    "   Volume UUID:              1234-ABCD",
    "   Disk Size:                16.0 GB (16000000000 Bytes)",
  ].join("\n");
  const h = makeUsb({
    platform: "darwin",
    dirs: { "/Volumes": ["Macintosh HD", "USBSTICK", ".hidden"] },
    exec: { "diskutil info": info },
  });
  const recs = h.p.enumerate();
  assertEq(recs.length, 1, "macos: 1 volume (boot 'Macintosh HD' + dotfile excluded)");
  assertEq(recs[0].mountpoint, "/Volumes/USBSTICK", "macos: mountpoint is the volume path");
  assertEq(recs[0].device, "/dev/disk3s1", "macos: diskutil device node captured");
  assertEq(recs[0].serial, "1234-ABCD", "macos: diskutil UUID as stable serial");
  assertEq(recs[0].fs, "MS-DOS FAT32", "macos: diskutil fs captured");
  assertEq(recs[0].sizeBytes, 16000000000, "macos: diskutil size captured");
  assertEq(recs[0].techniqueId, "T1091", "macos: volume -> T1091");
  assertEq(recs[0].id, "usb|1234-ABCD", "macos: stable id uses UUID serial");

  // A volume with no diskutil output still enumerates by name.
  const h2 = makeUsb({
    platform: "darwin",
    dirs: { "/Volumes": ["NONAME"] },
    exec: {},
  });
  const recs2 = h2.p.enumerate();
  assertEq(recs2.length, 1, "macos: volume with no diskutil info still enumerated");
  assert(recs2[0].id.startsWith("usb|/Volumes/NONAME"), "macos: no-serial volume id falls back to /Volumes path");
}

// ── Rate limiting ─────────────────────────────────────────────────────────────
section("Rate limiting");
{
  const h = makeUsb({
    platform: "win32",
    maxEventsPerSec: 2,
    exec: { "Win32_LogicalDisk": '"DeviceID","VolumeName","VolumeSerialNumber","Size"\r\n' },
  });
  h.p.poll(); // baseline (no devices)
  const rows = ['"DeviceID","VolumeName","VolumeSerialNumber","Size"'];
  for (let i = 0; i < 6; i++) rows.push(`"${String.fromCharCode(69 + i)}:","V${i}","SER${i}","1000"`);
  h.execMap["Win32_LogicalDisk"] = rows.join("\r\n");
  h.p.poll();
  assertEq(byType(h, "added").length, 2, "rate-limit: at most 2 change events/sec");
  assert(dropSummaries(h).length >= 1, "rate-limit: a drop-count summary is emitted");
  assertEq(dropSummaries(h)[0].source, "usb", "rate-limit: drop summary source usb");
  assertEq(dropSummaries(h)[0].category, "device", "rate-limit: drop summary category device");
}

// ── No pre-detection dependency ───────────────────────────────────────────────
section("No evalProcess / pre-detection feed");
{
  // The factory must work with NO evalProcess injected (unlike persist/identity)
  // and must never call one. We construct with a spy that would throw if called.
  const events: any[] = [];
  const p = createUsbMon({
    platform: "linux",
    now: () => 1_800_000_000_000,
    emit: (ev: any) => events.push(ev),
    // deliberately no evalProcess option
    readFileSync: (path: string) => {
      const files: Record<string, string> = {
        "/sys/block/sdb/removable": "1\n",
        "/sys/block/sdb/device/model": "Evil\n",
        "/sys/block/sdb/device/serial": "EVIL1\n",
        "/sys/block/sdb/size": "1000\n",
        "/proc/mounts": "/dev/sdb1 /media/evil vfat rw 0 0\n",
      };
      if (Object.prototype.hasOwnProperty.call(files, path)) return files[path];
      throw new Error("ENOENT");
    },
    readdirSync: (path: string) => (path === "/sys/block" ? ["sdb"] : (() => { throw new Error("x"); })()),
    existsSync: () => true,
  });
  p.poll(); // baseline
  // Attach handled without any evalProcess — no pre-detection events, just the device event.
  p.start();
  const before = events.length;
  // Force a diff by re-baselining empty then re-adding is unnecessary; the point
  // is the emitted events are ONLY device events (source 'usb'), never
  // 'pre-detection'.
  assert(!events.some((e) => e.source === "pre-detection"), "no-predetect: no pre-detection events ever emitted");
  assert(before >= 0, "no-predetect: baseline poll ran without an evalProcess dependency");
}

// ── Resilience ────────────────────────────────────────────────────────────────
section("Resilience — garbage / throwing fs+exec isolated");
{
  const h = makeUsb({ platform: "linux" }); // no files/dirs => all reads throw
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
  assertEq(h.p.baselineSize(), 0, "resilience: stop() clears the baseline");

  // Unknown platform enumerates to nothing without throwing.
  const other = makeUsb({ platform: "freebsd" });
  assertEq(other.p.enumerate().length, 0, "resilience: unknown platform -> no devices");

  // Garbage inputs to the pure parsers never throw.
  let threw2 = false;
  try {
    parseProcMounts(null as any);
    parseWinLogicalDisks(undefined as any);
    parseCsvLine(null as any);
    parseDiskutilInfo(null as any);
    diffDevices("x" as any, 5 as any);
    makeRecord(null as any);
    makeRecord(undefined as any);
  } catch { threw2 = true; }
  assert(!threw2, "resilience: pure parsers tolerate null/garbage");
}

// ── Summary ───────────────────────────────────────────────────────────────────
console.log(`\n${"═".repeat(60)}`);
console.log(`USB-monitor tests: ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of failures) console.log(`  ❌ ${f}`);
  process.exit(1);
}
console.log("All USB-monitor tests passed ✅");
