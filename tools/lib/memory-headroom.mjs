/**
 * How much memory a new child process can actually have, in bytes.
 *
 * os.freemem() is the HOST's MemAvailable. Inside a memory cgroup — a CI
 * container, a sandbox shared by several jobs — the limit that matters is the
 * cgroup's, and it can be far smaller: measured here, 7 GB free on the host
 * and a 6 GB cgroup with other work in it, and the kernel OOM-killed the second
 * of two test runs that os.freemem() said would fit. So: the smaller of the
 * host's figure and the cgroup's (limit minus what is in use, not counting
 * reclaimable page cache). cgroup v2 and v1 are both read; anything unreadable
 * falls back to os.freemem().
 *
 * Used by tools/lint-ratchet.mjs and tools/comment-only-assertions.mjs to size
 * their process pools. It decides how MANY children run at once, never what a
 * child computes — so a wrong answer costs time (or an OOM kill those tools
 * then retry alone), not a different verdict.
 */
import { readFileSync } from "node:fs";
import { freemem } from "node:os";

const read = (p) => { try { return readFileSync(p, "utf8").trim(); } catch { return null; } };
const num = (s) => (s != null && /^\d+$/.test(s) ? Number(s) : null);

function cgroupHeadroom() {
  const lines = (read("/proc/self/cgroup") ?? "").split("\n");
  // cgroup v2: "0::/path"
  const v2 = lines.find((l) => l.startsWith("0::"));
  if (v2) {
    const dir = `/sys/fs/cgroup${v2.slice(3)}`;
    const max = num(read(`${dir}/memory.max`));
    const cur = num(read(`${dir}/memory.current`));
    if (max != null && cur != null) {
      const inactive = num(/(?:^|\n)inactive_file (\d+)/.exec(read(`${dir}/memory.stat`) ?? "")?.[1] ?? null) ?? 0;
      return Math.max(0, max - Math.max(0, cur - inactive));
    }
  }
  // cgroup v1: "N:memory:/path"
  const v1 = lines.find((l) => /^\d+:([^:]*,)?memory(,[^:]*)?:/.test(l));
  if (v1) {
    const dir = `/sys/fs/cgroup/memory${v1.slice(v1.lastIndexOf(":") + 1)}`;
    const limit = num(read(`${dir}/memory.limit_in_bytes`));
    const usage = num(read(`${dir}/memory.usage_in_bytes`));
    // An unlimited v1 cgroup reports a limit near 2^63.
    if (limit != null && usage != null && limit < 2 ** 60) {
      const inactive = num(/(?:^|\n)total_inactive_file (\d+)/.exec(read(`${dir}/memory.stat`) ?? "")?.[1] ?? null) ?? 0;
      return Math.max(0, limit - Math.max(0, usage - inactive));
    }
  }
  return Infinity;
}

/** Bytes a new child can use: min(host MemAvailable, this cgroup's headroom). */
export function memoryHeadroom() {
  return Math.min(freemem(), cgroupHeadroom());
}
