/** ExSIEM — release zip completeness check. */
/**
 * Is this zip a whole ExSIEM release? Run it on a zip BEFORE you send it to
 * anyone or install from it:
 *
 *   node tools/check-release-zip.mjs ExSIEM-fixed-main.zip
 *   node tools/check-release-zip.mjs some.zip --commit v2.1400.0   # a re-packed zip has no commit on it
 *
 * WHY. The 2.1399.0 release assessment was run on a zip that held 2,138 of the
 * tree's 2,701 files: GitHub's own download was complete, and the copy that was
 * re-packed before sending was cut off part-way — every file from
 * tests/offense-status-on-the-page.test.ts on was gone, tools/, tsconfig.json,
 * vite.config.ts and uninstall.sh with them. Nothing said so; the assessor
 * found out one failed command at a time and held the release over it.
 *
 * WHAT IT CHECKS, without extracting anything (Node only, any OS):
 *   1. The file is a whole zip: the central directory is where the end record
 *      says, every entry's local header is where the directory says, and its
 *      data ends before the directory starts. A download or copy cut short fails.
 *   2. Against the commit it came from — the commit `git archive` (and so
 *      GitHub's Download ZIP) writes as the zip comment, or --commit — when run
 *      inside a clone that has it: every file git would put in that zip is in
 *      this one, with the same CRC-32, and nothing else is. A file missing,
 *      added or changed (a CRLF checkout on Windows changes every script) fails.
 *   3. Whatever the commit: the files a release cannot work without
 *      (RELEASE_SENTINELS), and every file its CI workflows, package scripts
 *      and Dockerfiles name (tools/lib/release-tree.mjs — the rules
 *      tests/every-file-ci-and-the-package-scripts-run-is-in-the-tree.test.ts
 *      applies to the checkout). VERSION agrees with package.json.
 *   4. Every shell script still has Unix line endings — bash refuses install.sh
 *      with CRLF ($'\r': command not found).
 *   5. Every name extracts on Windows: no characters Windows forbids, no
 *      reserved device names (con, aux, nul, …), no two names differing only by
 *      case. A long path is a warning: extracted under a deep folder it can
 *      pass Windows' 260-character limit.
 *   6. Every member's payload, not just the ones the checks above happen to
 *      read, inflates to its declared size and matches its CRC-32 (2.1402.0
 *      audit, RG-03: a corrupted shared/schema.ts passed, because only
 *      manifests, workflows and shell scripts were ever decompressed). Against
 *      a commit, contents are compared by SHA-256 of the inflated bytes — the
 *      archive's CRC-32 is metadata the archive itself supplies, and a CRC is
 *      trivially forged.
 *   7. No path appears twice and no path is both a file and a directory
 *      (RG-04: a second, different shared/schema.ts silently replaced the
 *      first in the checker's map while extractors disagree on which wins).
 *
 * Exit 0 when the zip is a whole release, 1 when it is not, 2 on usage error.
 */
import { readFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { inflateRawSync, crc32 } from "node:zlib";
import { createHash } from "node:crypto";
import { RELEASE_SENTINELS, missingReferences } from "./lib/release-tree.mjs";

const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");

const SIG_EOCD = 0x06054b50, SIG_Z64_LOC = 0x07064b50, SIG_Z64_EOCD = 0x06064b50, SIG_CD = 0x02014b50, SIG_LOCAL = 0x04034b50;

/**
 * Read a zip's central directory, checking it is whole. Returns
 * { entries: [{ name, method, crc, csize, usize, localOffset, dataStart }], comment }
 * or throws an Error saying what is wrong with the file.
 */
export function readZip(buf) {
  if (buf.length < 22) throw new Error(`${buf.length} bytes — too short to be a zip`);
  // The end record is the last 22 bytes plus its comment (at most 65,535 bytes).
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 22 - 0xffff); i--) {
    if (buf.readUInt32LE(i) === SIG_EOCD && i + 22 + buf.readUInt16LE(i + 20) === buf.length) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("no end-of-central-directory record at the end of the file — the zip is cut off or is not a zip");
  const comment = buf.subarray(eocd + 22, eocd + 22 + buf.readUInt16LE(eocd + 20)).toString("utf8");
  let total = buf.readUInt16LE(eocd + 10), cdSize = buf.readUInt32LE(eocd + 12), cdOffset = buf.readUInt32LE(eocd + 16);
  let cdEnd = eocd;
  if (eocd >= 20 && buf.readUInt32LE(eocd - 20) === SIG_Z64_LOC) {
    const z = Number(buf.readBigUInt64LE(eocd - 12));
    if (z + 56 > eocd || buf.readUInt32LE(z) !== SIG_Z64_EOCD) throw new Error("the zip64 end record is not where its locator says");
    total = Number(buf.readBigUInt64LE(z + 32)); cdSize = Number(buf.readBigUInt64LE(z + 40)); cdOffset = Number(buf.readBigUInt64LE(z + 48));
    cdEnd = z;
  }
  if (cdOffset + cdSize > cdEnd) throw new Error(`the central directory (offset ${cdOffset}, ${cdSize} bytes) runs past the end of the file — the zip is cut off`);
  const entries = [];
  let p = cdOffset;
  for (let n = 0; n < total; n++) {
    if (p + 46 > cdOffset + cdSize || buf.readUInt32LE(p) !== SIG_CD) throw new Error(`central directory entry ${n + 1} of ${total} is missing or damaged`);
    const flags = buf.readUInt16LE(p + 8), method = buf.readUInt16LE(p + 10), crc = buf.readUInt32LE(p + 16);
    let csize = buf.readUInt32LE(p + 20), usize = buf.readUInt32LE(p + 24), localOffset = buf.readUInt32LE(p + 42);
    const nameLen = buf.readUInt16LE(p + 28), extraLen = buf.readUInt16LE(p + 30), commentLen = buf.readUInt16LE(p + 32);
    const name = buf.subarray(p + 46, p + 46 + nameLen).toString(flags & 0x800 ? "utf8" : "latin1");
    // Zip64 extra field: the 64-bit sizes and offset, for each 32-bit field that is saturated.
    for (let e = p + 46 + nameLen; e + 4 <= p + 46 + nameLen + extraLen;) {
      const id = buf.readUInt16LE(e), len = buf.readUInt16LE(e + 2);
      if (id === 0x0001) {
        let q = e + 4;
        if (usize === 0xffffffff) { usize = Number(buf.readBigUInt64LE(q)); q += 8; }
        if (csize === 0xffffffff) { csize = Number(buf.readBigUInt64LE(q)); q += 8; }
        if (localOffset === 0xffffffff) { localOffset = Number(buf.readBigUInt64LE(q)); }
      }
      e += 4 + len;
    }
    if (localOffset + 30 > cdOffset || buf.readUInt32LE(localOffset) !== SIG_LOCAL) throw new Error(`${name}: its data is not where the central directory says — the zip is damaged`);
    const dataStart = localOffset + 30 + buf.readUInt16LE(localOffset + 26) + buf.readUInt16LE(localOffset + 28);
    if (dataStart + csize > cdOffset) throw new Error(`${name}: its data runs into the central directory — the zip is damaged`);
    entries.push({ name, method, crc, csize, usize, localOffset, dataStart });
    p += 46 + nameLen + extraLen + commentLen;
  }
  return { entries, comment };
}

/**
 * Resource limits for reading payloads. A release is a source tree: its largest
 * files are a few MB. These bound what a hostile or damaged archive can make
 * this check allocate — a declared size above the limit is refused before
 * anything is inflated, and inflation itself stops at the declared size.
 */
export const MAX_ENTRY_BYTES = 256 * 1024 * 1024;
export const MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024;

/** One entry's bytes (stored or deflated), size- and CRC-checked. */
export function entryData(buf, e) {
  if (e.usize > MAX_ENTRY_BYTES) throw new Error(`${e.name}: declares ${e.usize} bytes, over this check's ${MAX_ENTRY_BYTES}-byte limit for one file`);
  const raw = buf.subarray(e.dataStart, e.dataStart + e.csize);
  let data;
  // maxOutputLength: inflation stops one byte past the declared size, so a
  // member that expands beyond what it declares (a zip bomb) cannot.
  try { data = e.method === 0 ? raw : e.method === 8 ? inflateRawSync(raw, { maxOutputLength: e.usize + 1 }) : null; }
  catch (err) { throw new Error(`${e.name}: cannot be decompressed (${err.message}) — the zip is damaged`); }
  if (!data) throw new Error(`${e.name}: compression method ${e.method} is not one this check reads`);
  if (data.length !== e.usize) throw new Error(`${e.name}: holds ${data.length} bytes but declares ${e.usize} — the zip is damaged`);
  if (crc32(data) >>> 0 !== e.crc) throw new Error(`${e.name}: its contents do not match their CRC-32 — the zip is damaged`);
  return data;
}

const sha256 = (data) => createHash("sha256").update(data).digest("hex");

/** The single top folder every entry sits in (GitHub's "ExSIEM-fixed-main/"), or "". */
function commonPrefix(names) {
  const firsts = new Set(names.map((n) => n.split("/")[0]));
  if (firsts.size !== 1) return "";
  const top = [...firsts][0];
  return names.every((n) => n.startsWith(`${top}/`) || n === top) ? `${top}/` : "";
}

const WIN_RESERVED = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$/i;
const WIN_ILLEGAL = /[<>:"|?*\\\x00-\x1f]/;

/** What would stop this name extracting on Windows, or null. */
export function windowsNameProblem(path) {
  for (const seg of path.split("/").filter(Boolean)) {
    if (WIN_ILLEGAL.test(seg)) return `"${seg}" holds a character Windows does not allow in a name`;
    if (WIN_RESERVED.test(seg)) return `"${seg}" is a device name Windows reserves`;
    if (/[ .]$/.test(seg)) return `"${seg}" ends in a space or a dot, which Windows drops`;
  }
  return null;
}

/** The files `git archive` would put in a zip of `commit` (path → SHA-256 of the contents), or a reason it cannot say. */
const archiveCache = new Map();
function gitArchiveFiles(repoDir, commit) {
  try {
    const sha = execFileSync("git", ["rev-parse", "--verify", "--quiet", `${commit}^{commit}`], { cwd: repoDir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    const key = `${repoDir}\0${sha}`;
    if (!archiveCache.has(key)) {
      const zip = execFileSync("git", ["archive", "--format=zip", sha], { cwd: repoDir, maxBuffer: 1 << 30, stdio: ["ignore", "pipe", "ignore"] });
      const files = new Map();
      for (const e of readZip(zip).entries) if (!e.name.endsWith("/")) files.set(e.name, sha256(entryData(zip, e)));
      archiveCache.set(key, files);
    }
    return { sha, files: archiveCache.get(key) };
  } catch {
    return { reason: `commit ${commit} is not in the clone at ${repoDir} (fetch it, or run this from a clone that has it)` };
  }
}

/**
 * Check a zip. Options: commit (overrides the zip comment), useGit (default
 * true), repoDir (default: the clone this tool sits in).
 * Returns { ok, failures: string[], warnings: string[], info: string[] }.
 */
export function checkReleaseZip(buf, { commit, useGit = true, repoDir = REPO } = {}) {
  const failures = [], warnings = [], info = [];
  let zip;
  try { zip = readZip(buf); } catch (err) { return { ok: false, failures: [String(err.message)], warnings, info }; }
  const prefix = commonPrefix(zip.entries.map((e) => e.name));
  const byPath = new Map();
  const dirs = new Set([""]);
  const dupes = new Set();
  for (const e of zip.entries) {
    const rel = e.name.slice(prefix.length);
    if (rel === "" ) continue;
    if (rel.endsWith("/")) { dirs.add(rel.slice(0, -1)); continue; }
    // 7. A path twice is refused BEFORE it can replace the first in the map:
    //    which copy an extractor keeps (first, last, or a prompt) varies by tool.
    if (byPath.has(rel)) { dupes.add(rel); continue; }
    byPath.set(rel, e);
    for (let d = rel; d.includes("/");) { d = d.slice(0, d.lastIndexOf("/")); dirs.add(d); }
  }
  info.push(`${byPath.size} files${prefix ? ` under ${prefix}` : ""}`);
  for (const rel of [...dupes].sort()) failures.push(`${rel} appears more than once in the zip — extractors disagree on which copy wins`);
  for (const rel of byPath.keys()) if (dirs.has(rel)) failures.push(`${rel} is both a file and a directory in the zip — it cannot extract`);

  // 6. Every payload: inflated, size- and CRC-checked, and digested for the
  //    commit comparison. Nothing below reads a member this has not verified.
  const digests = new Map();
  let total = 0;
  for (const [rel, e] of byPath) {
    total += e.usize;
    if (total > MAX_TOTAL_BYTES) { failures.push(`the zip declares more than ${MAX_TOTAL_BYTES} bytes of contents — over this check's limit`); break; }
    try { digests.set(rel, sha256(entryData(buf, e))); } catch (err) { failures.push(String(err.message)); }
  }

  // 5. Names Windows cannot extract, and names that collide when case is ignored.
  const seen = new Map();
  for (const rel of [...byPath.keys(), ...dirs]) {
    const problem = windowsNameProblem(rel);
    if (problem) failures.push(`${rel}: ${problem}`);
    const k = rel.toLowerCase();
    if (seen.has(k) && seen.get(k) !== rel) failures.push(`${rel} and ${seen.get(k)} differ only by case — one overwrites the other on Windows and macOS`);
    else seen.set(k, rel);
    if (prefix.length + rel.length > 150) warnings.push(`${prefix}${rel} is ${prefix.length + rel.length} characters — extracted under a deep folder it can pass Windows' 260-character path limit`);
  }

  // Damage was already reported once by the payload pass above.
  const read = (p) => { const e = byPath.get(p); if (!e || !digests.has(p)) return null; try { return entryData(buf, e).toString("utf8"); } catch { return null; } };
  const exists = (p) => byPath.has(p.replace(/\/$/, "")) || dirs.has(p.replace(/\/$/, ""));
  const listDir = (d) => {
    const base = d === "" || d === "." ? "" : `${d.replace(/\/$/, "")}/`;
    const out = new Set();
    for (const p of [...byPath.keys(), ...dirs]) if (p !== "" && p.startsWith(base)) out.add(p.slice(base.length).split("/")[0]);
    out.delete("");
    return [...out];
  };

  // 2. Against the commit it came from.
  const wantCommit = commit ?? (/^[0-9a-f]{40}$/.test(zip.comment.trim()) ? zip.comment.trim() : null);
  if (useGit && wantCommit) {
    const git = gitArchiveFiles(repoDir, wantCommit);
    if (git.reason) warnings.push(`not compared file by file: ${git.reason}`);
    else {
      const missing = [...git.files.keys()].filter((p) => !byPath.has(p)).sort();
      const extra = [...byPath.keys()].filter((p) => !git.files.has(p)).sort();
      // SHA-256 of the verified contents on both sides, never the zip's own CRC
      // field: a member can carry the commit's CRC-32 over different bytes.
      const changed = [...git.files].filter(([p, d]) => byPath.has(p) && digests.has(p) && digests.get(p) !== d).map(([p]) => p).sort();
      const list = (xs) => xs.slice(0, 15).join(", ") + (xs.length > 15 ? `, … ${xs.length - 15} more` : "");
      info.push(`compared with commit ${git.sha.slice(0, 12)} (${git.files.size} files)`);
      if (missing.length) failures.push(`${missing.length} of the commit's ${git.files.size} files are not in the zip — first missing in order: ${list(missing)}`);
      if (changed.length) failures.push(`${changed.length} file(s) differ from the commit (edited, or line endings converted): ${list(changed)}`);
      if (extra.length) failures.push(`${extra.length} file(s) are not in the commit (a working directory was zipped?): ${list(extra)}`);
    }
  } else if (useGit) {
    warnings.push("not compared file by file: the zip names no commit (re-packed zips lose it) — pass --commit <tag or sha>");
  }

  // 3. What a release cannot work without, and what its own contracts name.
  const absent = RELEASE_SENTINELS.filter((p) => !byPath.has(p));
  if (absent.length) failures.push(`files every release holds are missing: ${absent.join(", ")}`);
  const refs = missingReferences({ read, exists, listDir });
  info.push(`${refs.references} files named by CI and package scripts, ${refs.copies} Dockerfile COPY sources`);
  if (refs.missing.length) {
    const names = [...new Set(refs.missing.map(([, p]) => p))];
    failures.push(`${names.length} file(s) the release's CI, package scripts or Dockerfiles run are not in the zip: ${names.slice(0, 15).join(", ")}${names.length > 15 ? `, … ${names.length - 15} more` : ""}`);
  }
  const version = read("VERSION")?.trim();
  let pkgVersion;
  try { pkgVersion = JSON.parse(read("package.json") ?? "null")?.version; } catch { failures.push("package.json is not valid JSON"); }
  if (version && pkgVersion && version !== pkgVersion) failures.push(`VERSION says ${version} but package.json says ${pkgVersion}`);
  if (version) info.push(`version ${version}`);

  // 4. Shell scripts keep Unix line endings.
  for (const p of byPath.keys()) {
    if (!/\.sh$/.test(p)) continue;
    const text = read(p);
    if (text != null && text.includes("\r\n")) failures.push(`${p} has Windows line endings (CRLF) — bash will refuse it; re-check-out with core.autocrlf=false or use the GitHub download as-is`);
  }

  return { ok: failures.length === 0, failures, warnings, info };
}

function main(argv) {
  const args = argv.slice(2);
  const file = args.find((a) => !a.startsWith("--") && args[args.indexOf(a) - 1] !== "--commit");
  const ci = args.indexOf("--commit");
  const commit = ci >= 0 ? args[ci + 1] : undefined;
  if (!file || (ci >= 0 && !commit)) {
    console.error("usage: node tools/check-release-zip.mjs <release.zip> [--commit <tag or sha>] [--no-git]");
    return 2;
  }
  if (!existsSync(file)) { console.error(`${file}: no such file`); return 2; }
  const r = checkReleaseZip(readFileSync(file), { commit, useGit: !args.includes("--no-git") });
  for (const l of r.info) console.log(`  · ${l}`);
  for (const w of r.warnings) console.log(`  ! ${w}`);
  for (const f of r.failures) console.log(`  ✗ ${f}`);
  console.log(r.ok ? `PASS: ${file} is a whole ExSIEM release` : `FAIL: ${file} is not a whole ExSIEM release — send or install GitHub's download as-is, or re-make it with git archive (CONTRIBUTING.md → Sending a release archive)`);
  return r.ok ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exit(main(process.argv));
