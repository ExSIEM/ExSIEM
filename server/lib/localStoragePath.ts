/**
 * Validation for an operator-supplied LOCAL storage base path (log storage
 * config / storage buckets with storageBackend "local").
 *
 * `basePath` was stored as any string. The object-key traversal guard only
 * constrains what is joined UNDER it, so a tenant admin could point cold-tier
 * exports (raw log data, plaintext when the tenant's encryption is off) at
 * /tmp or /etc and later purges would unlink inside whatever tree they chose.
 * Absolute, normalized, no traversal, and not a system directory.
 */
import path from "path";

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
