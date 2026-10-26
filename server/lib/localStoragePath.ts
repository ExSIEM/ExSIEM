/**
 * Validation for an operator-supplied LOCAL storage base path (log storage
 * config / storage buckets with storageBackend "local").
 *
 * `basePath` was stored as any string. The object-key traversal guard only
 * constrains what is joined UNDER it, so a tenant admin could point cold-tier
 * exports (raw log data, plaintext when the tenant's encryption is off) at
 * /tmp or /etc and later purges would unlink inside whatever tree they chose.
 * Absolute, normalized, no traversal, and not a system directory.
 *
 * And a path that passes all of that can still be one the service cannot use.
 * "Adding a bucket locally is broken" (beta report): the Storage Settings dialog
 * shows no bucket-name field for Local, so it sent `bucketName: ""` — which the
 * create route's `?? name` fallback never replaced, so every local bucket was
 * refused as "bucket name … required". Behind that, the directory it would have
 * got was `/logs`, which a default install can never write: the service runs as
 * its own user under systemd ProtectSystem=strict, writable only under
 * /var/lib/exsiem, /var/log/exsiem and the install directory. So a local bucket
 * now gets a directory of its own under the cold-storage root when none is
 * given (defaultLocalBucketDir), and is probed with the operations a cold-tier
 * export performs before it is saved (probeLocalDirectory) — the Test button
 * runs the same probe instead of answering "Local storage is available"
 * without touching the disk. tests/local-storage-bucket-can-be-added.test.ts.
 */
import path from "path";
import os from "os";
import { promises as fsp } from "fs";
import { randomBytes } from "crypto";

const FORBIDDEN_ROOTS = [
  "/", "/etc", "/proc", "/sys", "/dev", "/boot", "/bin", "/sbin", "/lib", "/lib64",
  "/usr", "/root", "/run", "/tmp", "/var/tmp", "/var/run", "/var/lib/postgresql",
];

export function localStoragePathProblem(p: unknown): string | null {
  if (typeof p !== "string" || !p.trim()) return "basePath is required for local storage";
  if (!path.isAbsolute(p)) return "basePath must be an absolute path";
  if (p.includes("\0")) return "basePath contains a NUL byte";
  if (p.split(/[\\/]+/).includes("..")) return "basePath must not contain '..'";
  const norm = path.resolve(p);
  for (const root of FORBIDDEN_ROOTS) {
    if (norm === root || (root !== "/" && norm.startsWith(root + path.sep))) {
      return `basePath must not be under ${root}`;
    }
  }
  return null;
}

/**
 * The cold-storage root: where cold-tier exports land when no bucket says
 * otherwise. install.sh creates /var/lib/exsiem/cold for the service user and
 * the boot preflight (coldStorageStartupPreflight) checks it, so it is the one
 * directory a default install is known to be able to write. Read per call.
 */
export function coldStorageRoot(env: NodeJS.ProcessEnv = process.env): string {
  return env.COLD_STORAGE_PATH || env.COLD_EXPORT_DIR || "/var/lib/exsiem/cold";
}

/** Where local buckets get their own directories: `<cold-storage root>/buckets`. */
export function localBucketsRoot(env: NodeJS.ProcessEnv = process.env): string {
  return path.join(path.resolve(coldStorageRoot(env)), "buckets");
}

/**
 * The directory a new local bucket gets when none is given: one of its own,
 * `<cold-storage root>/buckets/<name>`. Never one that already exists — two
 * bucket rows on one directory are one physical store (samePhysicalStore), and
 * a cold and a frozen bucket sharing one would delete each other's objects —
 * so a name already taken (or left behind by a deleted bucket) gets `-2`, `-3`…
 */
export async function defaultLocalBucketDir(name: unknown, env: NodeJS.ProcessEnv = process.env): Promise<string> {
  const slug = String(name ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48) || "bucket";
  const parent = localBucketsRoot(env);
  for (let n = 1; n <= 100; n++) {
    const dir = path.join(parent, n === 1 ? slug : `${slug}-${n}`);
    try { await fsp.lstat(dir); } catch { return dir; }
  }
  return path.join(parent, `${slug}-${randomBytes(4).toString("hex")}`);
}

/**
 * The directory a local bucket is saved with: its own default when none was
 * given (absent, null or blank), otherwise what the operator typed — returned
 * as given, so localStoragePathProblem still refuses a value that is not a path.
 */
export async function localBucketDir(basePath: unknown, name: unknown): Promise<unknown> {
  if (basePath === undefined || basePath === null || (typeof basePath === "string" && !basePath.trim())) return defaultLocalBucketDir(name);
  return typeof basePath === "string" ? basePath.trim() : basePath;
}

export interface LocalDirectoryProbe {
  success: boolean;
  message: string;
  details: { path: string; code?: string };
}

function serviceIdentity(): string {
  try { const u = os.userInfo(); return `${u.username} (uid ${u.uid})`; } catch { /* no passwd entry in some containers */ }
  return typeof process.getuid === "function" ? `uid ${process.getuid()}` : "its service user";
}

/** Why a directory cannot be used, in words an operator can act on. */
export function explainLocalDirectoryError(dir: string, err: unknown): string {
  const code = (err as { code?: string } | null)?.code;
  const instead = `Leave the directory blank and ExSIEM creates one under ${coldStorageRoot()}, or choose one the service can write`;
  switch (code) {
    case "EACCES":
    case "EPERM":
      return `ExSIEM runs as ${serviceIdentity()} and is not allowed to create or write ${dir}. ${instead} — or give that user ownership of ${dir}.`;
    case "EROFS":
      return `${dir} is read-only to the ExSIEM service. An install made by install.sh runs it under systemd with ProtectSystem=strict, ` +
        `so it can write only under /var/lib/exsiem, /var/log/exsiem and its install directory. ${instead}, or add ${dir} to ReadWritePaths in exsiem.service.`;
    case "ENOTDIR":
    case "EEXIST":
      return `${dir} cannot be used as a directory: part of that path is an existing file. ${instead}.`;
    case "ENOSPC":
    case "EDQUOT":
      return `${dir} has no space left for ExSIEM to write to.`;
    default:
      return `ExSIEM could not write to ${dir}: ${(err as Error)?.message ?? String(err)}.`;
  }
}

const PROBE_BYTES = Buffer.from("exsiem local storage probe\n");

/**
 * mkdir -p 0700, reporting the REAL reason it failed. Node's recursive mkdir
 * answers ENOENT ("no such file or directory, mkdir …") when a missing parent
 * cannot be created on a read-only file system — which is exactly what a path
 * outside ReadWritePaths is under systemd ProtectSystem=strict — so on ENOENT
 * this creates the missing levels one at a time, and the one that fails throws
 * its own errno (EROFS, EACCES…).
 */
async function makeDirectory(target: string): Promise<void> {
  try {
    await fsp.mkdir(target, { recursive: true, mode: 0o700 });
    return;
  } catch (e) {
    if ((e as { code?: string })?.code !== "ENOENT") throw e;
  }
  const missing: string[] = [];
  for (let p = target; ; p = path.dirname(p)) {
    try { await fsp.stat(p); break; } catch { missing.unshift(p); }
    if (path.dirname(p) === p) break;
  }
  for (const dir of missing) {
    await fsp.mkdir(dir, { mode: 0o700 }).catch((err) => { if ((err as { code?: string })?.code !== "EEXIST") throw err; });
  }
}

/**
 * Can the service use this directory as a bucket? Performs what a cold-tier
 * export does there (writeToBucket → writeLocalVerified): create it 0700 if it
 * is missing, open a new file O_EXCL 0600, write, fsync, read it back — then
 * removes the probe file. Re-checks localStoragePathProblem first, so no caller
 * can probe (and so create) a system directory. Never throws.
 */
export async function probeLocalDirectory(dir: unknown): Promise<LocalDirectoryProbe> {
  const problem = localStoragePathProblem(dir);
  if (problem) return { success: false, message: problem, details: { path: String(dir ?? "") } };
  const target = path.resolve(dir as string);
  const probe = path.join(target, `.exsiem-probe-${randomBytes(8).toString("hex")}`);
  try {
    await makeDirectory(target);
    const fh = await fsp.open(probe, "wx", 0o600);
    try { await fh.writeFile(PROBE_BYTES); await fh.sync(); } finally { await fh.close(); }
    const back = await fsp.readFile(probe);
    if (!back.equals(PROBE_BYTES)) throw new Error("a file written there did not read back identically");
    return { success: true, message: `ExSIEM can write to ${target}`, details: { path: target } };
  } catch (e) {
    return { success: false, message: explainLocalDirectoryError(target, e), details: { path: target, code: (e as { code?: string })?.code } };
  } finally {
    await fsp.unlink(probe).catch(() => { /* never created */ });
  }
}

/** probeLocalDirectory, as the null-or-reason the create/update routes check. */
export async function localDirectoryProblem(dir: unknown): Promise<string | null> {
  const r = await probeLocalDirectory(dir);
  return r.success ? null : r.message;
}
