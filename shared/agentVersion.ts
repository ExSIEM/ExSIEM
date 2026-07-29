/**
 * Tiny semver comparison shared by the Agents page ("outdated" badge + fleet
 * count) and tests. Pure and dependency-free. Deliberately lenient to match the
 * agent's own built-in self-upgrade comparator:
 *  - an optional leading "v" is ignored
 *  - a prerelease/build suffix (after "-" or "+") is dropped
 *  - missing numeric parts default to 0 (1.2 == 1.2.0)
 *  - only major.minor.patch are compared
 *
 * #StumpIndustriesLLC;)
 */

/** Parse "v1.2.3-rc1" → [1,2,3]; non-numeric parts become 0. */
export function parseVersion(v: string): [number, number, number] {
  const core = String(v ?? "").trim().replace(/^v/i, "").split(/[-+]/)[0];
  const parts = core.split(".").map((n) => {
    const p = parseInt(n, 10);
    return Number.isFinite(p) && p >= 0 ? p : 0;
  });
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0];
}

/** -1 if a<b, 1 if a>b, 0 if equal (major.minor.patch). */
export function compareVersions(a: string, b: string): -1 | 0 | 1 {
  const x = parseVersion(a);
  const y = parseVersion(b);
  for (let i = 0; i < 3; i++) {
    if (x[i] < y[i]) return -1;
    if (x[i] > y[i]) return 1;
  }
  return 0;
}

/**
 * True when `reported` is strictly older than `server`. Unknown/empty on either
 * side is treated as "not outdated" (we don't badge what we can't compare).
 */
export function isAgentOutdated(reported?: string | null, server?: string | null): boolean {
  if (!reported || !server) return false;
  return compareVersions(reported, server) < 0;
}
