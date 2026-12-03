/**
 * ExSIEMAgent.pkg — a macOS Installer package, built on this server per agent.
 *
 * WHY THE SERVER BUILDS IT. A Mac user expects to double-click a .pkg. The
 * macOS .command script does the install well but has to be run from Terminal:
 * a browser saves it without permission to run, and macOS blocks a downloaded
 * script. Apple's `pkgbuild`/`productbuild` only run on a Mac, and ExSIEM's
 * repository was private during the beta, so nothing could depend on a package
 * built in CI and downloaded from it (CLAUDE.md). So this server writes the
 * package itself, the way it already writes the .deb (ar + tar by hand) and the
 * Windows .exe — with this agent's address, key and the server's certificate
 * inside.
 *
 * WHAT IS IN IT — the layout `productbuild` produces around a `pkgbuild
 * --root <empty> --scripts <dir>` component, nothing more:
 *
 *   Distribution          installer-gui-script: title, hostArchitectures
 *                         "x86_64,arm64" (without it an Apple Silicon Mac asks
 *                         to install Rosetta before running the script), and the
 *                         local-system domain only (the startup disk)
 *   ExSIEMAgent.pkg/
 *     PackageInfo         identifier com.exsiem.agent, auth root, install
 *                         location /opt/exsiem-agent, one postinstall
 *     Bom                 the bill of materials: the install root only
 *     Payload             gzip'd cpio (odc) holding "." — Installer creates the
 *                         agent directory, root:wheel 0755, and records a
 *                         receipt (pkgutil --pkgs), which is what MDM tools read
 *     Scripts             gzip'd cpio: postinstall, and the macOS .command it
 *                         runs — the same generated script the Terminal path
 *                         uses, carrying the same certificate, so the two
 *                         install paths cannot drift
 *
 * The container is a xar archive (zlib TOC, SHA-1 checksums). The BOM follows a
 * real Apple BOM block for block (see buildRootOnlyBom).
 * tests/a-mac-pkg-is-a-valid-installer-package.test.ts reads the whole package
 * back and compares the BOM's layout with that Apple file.
 *
 * NOT APPLE-SIGNED. Gatekeeper says it "could not verify" the package the first
 * time; the user opens it from System Settings → Privacy & Security → Open
 * Anyway (on macOS 14 and earlier, Control-click → Open). Signing needs an
 * Apple Developer ID and is not done here.
 */
import { createHash } from "crypto";
import { deflateSync, gzipSync } from "zlib";

export const PKG_DOWNLOAD_FILENAME = "ExSIEMAgent.pkg";
export const PKG_CONTENT_TYPE = "application/octet-stream";
export const PKG_IDENTIFIER = "com.exsiem.agent";
/** The component package's name inside the product archive. */
const COMPONENT = "ExSIEMAgent.pkg";
/** Where Installer creates the agent directory (the .command installs there too). */
export const PKG_INSTALL_LOCATION = "/opt/exsiem-agent";

// ── cpio, "odc" (POSIX.1 portable ASCII) — what Installer's Payload/Scripts use ─
export interface CpioEntry { name: string; mode: number; data?: Buffer; mtime: number }
const oct = (n: number, width: number) => {
  const s = Math.floor(n).toString(8);
  if (s.length > width) throw new Error(`cpio field overflow: ${n} in ${width} octal digits`);
  return s.padStart(width, "0");
};
export function cpioOdc(entries: CpioEntry[]): Buffer {
  const parts: Buffer[] = [];
  let ino = 1;
  const push = (name: string, mode: number, data: Buffer, mtime: number, nlink: number, inode: number) => {
    const nameBuf = Buffer.from(`${name}\0`, "utf8");
    parts.push(Buffer.from(
      "070707" + oct(0, 6) + oct(inode, 6) + oct(mode, 6) + oct(0, 6) + oct(0, 6) + oct(nlink, 6) + oct(0, 6) +
      oct(mtime, 11) + oct(nameBuf.length, 6) + oct(data.length, 11), "ascii"));
    parts.push(nameBuf, data);
  };
  for (const e of entries) {
    const isDir = (e.mode & 0o170000) === 0o040000;
    push(e.name, e.mode, isDir ? Buffer.alloc(0) : (e.data ?? Buffer.alloc(0)), e.mtime, isDir ? 2 : 1, ino++);
  }
  push("TRAILER!!!", 0, Buffer.alloc(0), 0, 1, 0);
  return Buffer.concat(parts);
}

// ── BOM ───────────────────────────────────────────────────────────────────────
// The bill of materials for a payload holding only its root ("."). Laid out the
// way Apple's own mkbom lays one out — block for block the first fourteen
// blocks of a real Apple BOM (tests/fixtures/apple-python-applications.bom,
// from Python.org's macOS installer, via apple-bom's test data):
//
//    1  BomInfo           version 1, paths 2, one (zero) architecture entry
//    2  tree "Paths"      -> 3, block size 4096, 1 path
//    3  paths (leaf)      [(13, 12)], padded to 4096
//    4  tree "HLIndex"    -> 5, 4096, 0 paths;   5  empty leaf, 4096
//    6  VIndex            -> 7;   7  tree -> 8, block size 128;   8  empty leaf, 128
//    9  tree "Size64"     -> 10, 4096, 0 paths;  10  empty leaf, 4096
//   11  path record       directory, arch 15, mode 040755, root:wheel
//   12  file              parent 0, "."
//   13  path info         id 1 -> record 11
//
// Variables point AT their tree (or VIndex) block and are stored without a NUL,
// as Apple's are; Paths blocks are padded to their tree's block size; the block
// index is followed by a free list. This follows Apple's file rather than
// apple-bom 0.3.0's BomBuilder, which is not a usable reference: it panics
// building its first entry, and would point the variables one block late.
// Its parser, which reads Apple's file, is what the gate checks against.
// Big-endian throughout.
class Out {
  private bufs: Buffer[] = [];
  length = 0;
  u8(v: number) { const b = Buffer.alloc(1); b.writeUInt8(v); return this.raw(b); }
  u16(v: number) { const b = Buffer.alloc(2); b.writeUInt16BE(v); return this.raw(b); }
  u32(v: number) { const b = Buffer.alloc(4); b.writeUInt32BE(v >>> 0); return this.raw(b); }
  u64(v: number) { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(v)); return this.raw(b); }
  raw(b: Buffer) { this.bufs.push(b); this.length += b.length; return this; }
  zeros(n: number) { return n > 0 ? this.raw(Buffer.alloc(n)) : this; }
  done() { return Buffer.concat(this.bufs); }
}
const tree = (paths: number, blockSize: number, count: number) =>
  new Out().raw(Buffer.from("tree", "ascii")).u32(1).u32(paths).u32(blockSize).u32(count).u8(0).done();
const leaf = (blockSize: number, entries: Array<[number, number]>) => {
  const o = new Out().u16(1).u16(entries.length).u32(0).u32(0);
  for (const [a, b] of entries) o.u32(a).u32(b);
  return o.zeros(blockSize - o.length).done();
};

export function buildRootOnlyBom(mtime: number): Buffer {
  const blocks: Buffer[] = [
    Buffer.alloc(0),                                                     // 0  null
    new Out().u32(1).u32(2).u32(1).u32(0).u32(0).u32(0).u32(0).done(),   // 1  BomInfo
    tree(3, 4096, 1),                                                    // 2  Paths
    leaf(4096, [[13, 12]]),                                              // 3
    tree(5, 4096, 0),                                                    // 4  HLIndex
    leaf(4096, []),                                                      // 5
    new Out().u32(1).u32(7).u32(0).u8(0).done(),                         // 6  VIndex
    tree(8, 128, 0),                                                     // 7
    leaf(128, []),                                                       // 8
    tree(10, 4096, 0),                                                   // 9  Size64
    leaf(4096, []),                                                      // 10
    new Out().u8(2).u8(1).u16(15).u16(0o040755).u32(0).u32(0).u32(mtime).u32(0).u8(1).u32(0).u32(0).done(), // 11 "."
    new Out().u32(0).raw(Buffer.from(".\0", "ascii")).done(),           // 12
    new Out().u32(1).u32(11).done(),                                     // 13
  ];
  const vars: Array<[number, string]> = [[1, "BomInfo"], [2, "Paths"], [4, "HLIndex"], [6, "VIndex"], [9, "Size64"]];

  const VARS_INDEX_OFFSET = 128;
  const BLOCK_DATA_FILE_OFFSET = 512;
  const data = new Out();
  const index = new Out().u32(blocks.length);
  for (const b of blocks) {
    const start = data.length;
    data.raw(b);
    index.u32(b.length ? BLOCK_DATA_FILE_OFFSET + start : 0).u32(b.length);
  }
  index.u32(2).u32(0).u32(0).u32(0).u32(0); // the free list: two empty slots
  const blocksData = data.done();
  const indexData = index.done();
  const varsOut = new Out().u32(vars.length);
  for (const [idx, name] of vars) varsOut.u32(idx).u8(name.length).raw(Buffer.from(name, "ascii"));
  const varsData = varsOut.done();
  const indexOffset = BLOCK_DATA_FILE_OFFSET + blocksData.length + (64 - (blocksData.length % 64));

  // number_of_blocks counts the populated blocks, not the null one (as Apple's does).
  const out = new Out().raw(Buffer.from("BOMStore", "ascii")).u32(1).u32(blocks.length - 1)
    .u32(indexOffset).u32(indexData.length).u32(VARS_INDEX_OFFSET).u32(varsData.length);
  out.zeros(VARS_INDEX_OFFSET - out.length).raw(varsData);
  out.zeros(BLOCK_DATA_FILE_OFFSET - out.length).raw(blocksData);
  out.zeros(indexOffset - out.length).raw(indexData);
  return out.done();
}

// ── xar ───────────────────────────────────────────────────────────────────────
export interface XarNode { name: string; data?: Buffer; mode?: number; children?: XarNode[] }
const xmlEsc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const sha1 = (b: Buffer) => createHash("sha1").update(b).digest("hex");

export function buildXar(nodes: XarNode[], when: Date): Buffer {
  const iso = when.toISOString().replace(/\.\d{3}Z$/, "");
  const heap: Buffer[] = [Buffer.alloc(20)]; // the TOC checksum, filled in below
  let heapLen = 20;
  let nextId = 1;
  const fileXml = (n: XarNode, indent: string): string => {
    const id = nextId++;
    const isDir = !!n.children;
    let x = `${indent}<file id="${id}">\n`;
    if (!isDir) {
      const d = n.data ?? Buffer.alloc(0);
      const sum = sha1(d);
      x += `${indent} <data>\n${indent}  <length>${d.length}</length>\n${indent}  <offset>${heapLen}</offset>\n${indent}  <size>${d.length}</size>\n` +
        `${indent}  <encoding style="application/octet-stream"/>\n` +
        `${indent}  <extracted-checksum style="sha1">${sum}</extracted-checksum>\n${indent}  <archived-checksum style="sha1">${sum}</archived-checksum>\n${indent} </data>\n`;
      heap.push(d); heapLen += d.length;
    }
    x += `${indent} <ctime>${iso}Z</ctime>\n${indent} <mtime>${iso}Z</mtime>\n${indent} <atime>${iso}Z</atime>\n` +
      `${indent} <group>wheel</group>\n${indent} <gid>0</gid>\n${indent} <user>root</user>\n${indent} <uid>0</uid>\n` +
      `${indent} <mode>${(n.mode ?? (isDir ? 0o755 : 0o644)).toString(8).padStart(4, "0")}</mode>\n` +
      `${indent} <deviceno>0</deviceno>\n${indent} <inode>${id}</inode>\n` +
      `${indent} <type>${isDir ? "directory" : "file"}</type>\n${indent} <name>${xmlEsc(n.name)}</name>\n`;
    for (const c of n.children ?? []) x += fileXml(c, `${indent} `);
    return `${x}${indent}</file>\n`;
  };
  let files = "";
  for (const n of nodes) files += fileXml(n, "  ");
  const toc = Buffer.from(
    `<?xml version="1.0" encoding="UTF-8"?>\n<xar>\n <toc>\n  <creation-time>${iso}</creation-time>\n` +
    `  <checksum style="sha1">\n   <offset>0</offset>\n   <size>20</size>\n  </checksum>\n${files} </toc>\n</xar>\n`, "utf8");
  const tocZ = deflateSync(toc);
  heap[0] = createHash("sha1").update(tocZ).digest();
  const header = new Out().u32(0x78617221).u16(28).u16(1).u64(tocZ.length).u64(toc.length).u32(1).done();
  return Buffer.concat([header, tocZ, ...heap]);
}

// ── the package ──────────────────────────────────────────────────────────────
/**
 * The postinstall. Installer runs it as root with $1 the package, $2 the
 * install location, $3 the target volume, $4 the startup disk; the install
 * takes none of them, and installs on the startup disk only. Its output goes to
 * /var/log/install.log — so the last line says where to look.
 */
export function pkgPostinstall(): string {
  return `#!/bin/bash
# ExSIEM agent — macOS Installer postinstall (server/agentPkg.ts).
# Installer passes: $1 package, $2 install location, $3 target volume, $4 startup disk.
set -euo pipefail
if [ "\${3:-/}" != "/" ]; then
  echo "The ExSIEM agent installs on the startup disk only (the target was \${3})." >&2
  exit 1
fi
# The same script the Terminal path runs, carried beside this one.
if /bin/bash "$(dirname "$0")/exsiem-agent-install-macos.command"; then
  exit 0
fi
echo "ExSIEM agent install failed — the lines above say why (also in /var/log/install.log)." >&2
exit 1
`;
}

export function pkgPackageInfo(version: string): string {
  return `<?xml version="1.0" encoding="utf-8"?>
<pkg-info overwrite-permissions="true" relocatable="false" identifier="${PKG_IDENTIFIER}" postinstall-action="none" version="${xmlEsc(version)}" format-version="2" generator-version="ExSIEM agentPkg 1" install-location="${PKG_INSTALL_LOCATION}" auth="root">
    <payload numberOfFiles="1" installKBytes="0"/>
    <bundle-version/>
    <upgrade-bundle/>
    <update-bundle/>
    <atomic-update-bundle/>
    <strict-identifier/>
    <relocate/>
    <scripts>
        <postinstall file="./postinstall"/>
    </scripts>
</pkg-info>
`;
}

export function pkgDistribution(version: string): string {
  return `<?xml version="1.0" encoding="utf-8"?>
<installer-gui-script minSpecVersion="2">
    <title>ExSIEM Agent</title>
    <pkg-ref id="${PKG_IDENTIFIER}"/>
    <options customize="never" require-scripts="true" hostArchitectures="x86_64,arm64"/>
    <domains enable_anywhere="false" enable_currentUserHome="false" enable_localSystem="true"/>
    <choices-outline>
        <line choice="default">
            <line choice="${PKG_IDENTIFIER}"/>
        </line>
    </choices-outline>
    <choice id="default"/>
    <choice id="${PKG_IDENTIFIER}" visible="false">
        <pkg-ref id="${PKG_IDENTIFIER}"/>
    </choice>
    <pkg-ref id="${PKG_IDENTIFIER}" version="${xmlEsc(version)}" onConclusion="none" installKBytes="0">#${COMPONENT}</pkg-ref>
</installer-gui-script>
`;
}

/**
 * The package around a generated macOS install script. `when` fixes every
 * timestamp, so the same inputs give the same bytes.
 */
export function buildMacPkg(commandScript: Buffer, version: string, when = new Date()): Buffer {
  const mtime = Math.floor(when.getTime() / 1000);
  const payload = gzipSync(cpioOdc([{ name: ".", mode: 0o040755, mtime }]));
  const scripts = gzipSync(cpioOdc([
    { name: ".", mode: 0o040755, mtime },
    { name: "./exsiem-agent-install-macos.command", mode: 0o100755, data: commandScript, mtime },
    { name: "./postinstall", mode: 0o100755, data: Buffer.from(pkgPostinstall(), "utf8"), mtime },
  ]));
  return buildXar([
    { name: "Distribution", data: Buffer.from(pkgDistribution(version), "utf8") },
    {
      name: COMPONENT, children: [
        { name: "Bom", data: buildRootOnlyBom(mtime) },
        { name: "PackageInfo", data: Buffer.from(pkgPackageInfo(version), "utf8") },
        { name: "Payload", data: payload },
        { name: "Scripts", data: scripts },
      ],
    },
  ], when);
}
