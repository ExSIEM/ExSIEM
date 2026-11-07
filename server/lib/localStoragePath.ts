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

/**
 * WHO MAY CHOOSE THE DIRECTORY. Everything above refuses system roots, and
 * nothing more: a tenant `admin` could point a local bucket at /opt, /home, or
 * ANOTHER TENANT's bucket directory under the cold-storage root, and the
 * tiering engine then wrote that tenant's exports there, read objects back from
 * there, and purged inside it. On a shared (MSSP) server the base directory is
 * not the tenant's to pick.
 *
 * So a local directory now has to lie inside the tenant's own storage area,
 * `<cold-storage root>/tenants/<tenant id>`, which the SERVER chooses: the
 * cold-storage root is the deployment's COLD_STORAGE_PATH and the tenant id
 * comes from the session (create) or the bucket row (use), never the request.
 * Containment is checked twice — lexically, and again after resolving symlinks
 * on the part of the path that exists — so neither `..` nor a symlink inside
 * the area that leads out of it gets through.
 *
 * Nobody, superadmin included, can configure a local directory outside that
 * area through the API. A deployment that wants local buckets on another disk
 * moves the whole cold-storage root there (COLD_STORAGE_PATH) — a host-level
 * decision made where host-level decisions are made — rather than giving any
 * web role a per-bucket escape hatch whose only check would be a role name.
 *
 * And it is checked again every time a directory is USED (write, read, delete,
 * Test): a bucket saved before this check existed, or restored from a database
 * dump, that points outside its tenant's area is refused there too — never
 * silently written to, read from or purged in. See usableLocalBucketDir.
 */
const TENANT_ID_SHAPE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** `<cold-storage root>/tenants/<tenant id>`, or null for an id that cannot name a directory safely. */
export function tenantLocalStorageRoot(tenantId: unknown, env: NodeJS.ProcessEnv = process.env): string | null {
  if (typeof tenantId !== "string" || !TENANT_ID_SHAPE.test(tenantId)) return null;
  return path.join(path.resolve(coldStorageRoot(env)), "tenants", tenantId);
}

/**
 * The real path of `p`: symlinks resolved on the part that exists, the part
 * that does not yet exist appended as written. A dangling symlink anywhere on
 * the way is an error — mkdir would follow it to wherever it points.
 */
async function realpathOfExistingPrefix(p: string): Promise<string> {
  let cur = path.resolve(p);
  const rest: string[] = [];
  for (;;) {
    try {
      return path.join(await fsp.realpath(cur), ...rest);
    } catch (e) {
      const code = (e as { code?: string })?.code;
      if (code !== "ENOENT" && code !== "ENOTDIR") throw e;
      let dangling = false;
      try { dangling = (await fsp.lstat(cur)).isSymbolicLink(); } catch { /* genuinely absent */ }
      if (dangling) throw Object.assign(new Error(`${cur} is a symbolic link to a path that does not exist`), { code: "ELOOP" });
      const parent = path.dirname(cur);
      if (parent === cur) return path.join(cur, ...rest);
      rest.unshift(path.basename(cur));
      cur = parent;
    }
  }
}

const strictlyInside = (child: string, parent: string) => child.startsWith(parent + path.sep) && child.length > parent.length + 1;

/**
 * Why `p` may not be this tenant's local storage directory, or null. Includes
 * every check localStoragePathProblem makes. Never touches the disk beyond
 * lstat/realpath — it creates nothing.
 */
export async function tenantLocalStoragePathProblem(p: unknown, tenantId: unknown, env: NodeJS.ProcessEnv = process.env): Promise<string | null> {
  const basic = localStoragePathProblem(p);
  if (basic) return basic;
  const root = tenantLocalStorageRoot(tenantId, env);
  if (!root) return "local storage needs a tenant: this request has no tenant whose storage area the directory could belong to";
  const outside = `basePath must be a directory inside this tenant's storage area ${root} — leave it blank and ExSIEM creates one there`;
  const lexical = path.resolve(p as string);
  if (!strictlyInside(lexical, root)) return outside;
  let realDir: string, realRoot: string;
  try {
    [realDir, realRoot] = await Promise.all([realpathOfExistingPrefix(lexical), realpathOfExistingPrefix(root)]);
  } catch (e) {
    return `basePath ${lexical} cannot be checked: ${(e as Error)?.message ?? String(e)}`;
  }
  if (!strictlyInside(realDir, realRoot)) return `${outside} (${lexical} resolves to ${realDir} through a symbolic link)`;
  return null;
}

/** A local bucket whose stored directory may not be used. Thrown by usableLocalBucketDir. */
export class LocalStorageDirectoryRefused extends Error {
  readonly code = "EXSIEM_LOCAL_DIR_REFUSED";
}

/**
 * The directory a local bucket (or a tenant's log storage config) may be
 * written to, read from or deleted in — checked at the moment of USE.
 *
 * A blank basePath means the server's own default directory (`fallback`, the
 * cold-storage root), as it always has. Anything else must pass
 * tenantLocalStoragePathProblem for the ROW's tenant; otherwise this throws
 * LocalStorageDirectoryRefused naming the bucket, the directory and what to
 * do, and the caller fails closed: a cold export is not written (the rows stay
 * hot and the cycle logs the error), a cold read counts the object unreadable
 * (the answer is marked partial), a purge keeps the reference for retry, and
 * Test reports the reason. Nothing is moved or rewritten automatically.
 */
export async function usableLocalBucketDir(
  row: { tenantId?: string | null; basePath?: string | null; name?: string | null; id?: string | null },
  fallback: string,
  env: NodeJS.ProcessEnv = process.env,
): Promise<string> {
  const base = typeof row.basePath === "string" ? row.basePath.trim() : "";
  if (!base) return path.resolve(fallback);
  const problem = await tenantLocalStoragePathProblem(base, row.tenantId, env);
  if (problem) {
    const label = row.name ? `"${row.name}"` : row.id ? `id ${row.id}` : "(unnamed)";
    const area = tenantLocalStorageRoot(row.tenantId, env) ?? `${path.resolve(coldStorageRoot(env))}/tenants/<tenant>`;
    throw new LocalStorageDirectoryRefused(
      `Local storage bucket ${label} points at ${base}, which is not inside its tenant's storage area ${area}, so ExSIEM will not write, read or delete there (${problem}). ` +
      `To use it again, move its files under ${area} and set the bucket's directory to the new location.`,
    );
  }
  return path.resolve(base);
}

/**
 * For the bucket list: a local bucket whose directory would be refused at use
 * is shown as failed, with the reason, every time it is listed — not only after
 * someone presses Test or reads the tiering job's log.
 */
export async function refusedLocalBucketStatus(
  row: { storageBackend?: string | null; tenantId?: string | null; basePath?: string | null; name?: string | null; id?: string | null },
): Promise<{ connectionStatus?: "failed"; connectionErrorMessage?: string }> {
  if ((row.storageBackend || "local") !== "local") return {};
  try { await usableLocalBucketDir(row, coldStorageRoot()); return {}; }
  catch (e) { return e instanceof LocalStorageDirectoryRefused ? { connectionStatus: "failed", connectionErrorMessage: e.message } : {}; }
}

/** Where local buckets get their own directories: `<cold-storage root>/buckets` — shared by every tenant, so no
 * longer where a new bucket goes (see defaultLocalBucketDir); kept for the directories made there before. */
export function localBucketsRoot(env: NodeJS.ProcessEnv = process.env): string {
  return path.join(path.resolve(coldStorageRoot(env)), "buckets");
}

/**
 * The directory a new local bucket gets when none is given: one of its own,
 * `<cold-storage root>/tenants/<tenant id>/<name>`. Never one that already
 * exists — two bucket rows on one directory are one physical store
 * (samePhysicalStore), and a cold and a frozen bucket sharing one would delete
 * each other's objects — so a name already taken (or left behind by a deleted
 * bucket) gets `-2`, `-3`… Returns null when the tenant id cannot name a directory.
 */
export async function defaultLocalBucketDir(name: unknown, tenantId: unknown, env: NodeJS.ProcessEnv = process.env): Promise<string | null> {
  const slug = String(name ?? "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48) || "bucket";
  const parent = tenantLocalStorageRoot(tenantId, env);
  if (!parent) return null;
  for (let n = 1; n <= 100; n++) {
    const dir = path.join(parent, n === 1 ? slug : `${slug}-${n}`);
    try { await fsp.lstat(dir); } catch { return dir; }
  }
  return path.join(parent, `${slug}-${randomBytes(4).toString("hex")}`);
}

/**
 * The directory a local bucket is saved with: its own default when none was
 * given (absent, null or blank), otherwise what the operator typed — returned
 * as given, so tenantLocalStoragePathProblem still refuses a value that is not
 * a path or not inside the tenant's area.
 */
export async function localBucketDir(basePath: unknown, name: unknown, tenantId: unknown): Promise<unknown> {
  if (basePath === undefined || basePath === null || (typeof basePath === "string" && !basePath.trim())) return defaultLocalBucketDir(name, tenantId);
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
  const instead = `Leave the directory blank and ExSIEM creates one in this tenant's storage area under ${path.join(path.resolve(coldStorageRoot()), "tenants")}, or choose one there that the service can write`;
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
 * removes the probe file. Re-checks tenantLocalStoragePathProblem first, so no
 * caller can probe (and so create) a system directory, or one outside the
 * tenant's own storage area. Never throws.
 */
export async function probeLocalDirectory(dir: unknown, tenantId: unknown): Promise<LocalDirectoryProbe> {
  const problem = await tenantLocalStoragePathProblem(dir, tenantId);
  if (problem) return { success: false, message: problem, details: { path: String(dir ?? "") } };
  return probeServerChosenDirectory(dir as string);
}

/**
 * The write probe without the tenant-area check, for a directory the SERVER
 * chose — the cold-storage root a blank-directory bucket uses, or a tenant's
 * own storage area where a blank directory would be created. Never pass it
 * anything taken from a request or a bucket row: that is probeLocalDirectory.
 */
export async function probeServerChosenDirectory(dir: string): Promise<LocalDirectoryProbe> {
  const problem = localStoragePathProblem(dir);
  if (problem) return { success: false, message: problem, details: { path: String(dir ?? "") } };
  const target = path.resolve(dir);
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
export async function localDirectoryProblem(dir: unknown, tenantId: unknown): Promise<string | null> {
  const r = await probeLocalDirectory(dir, tenantId);
  return r.success ? null : r.message;
}
