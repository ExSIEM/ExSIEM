/**
 * How long one test file may run.
 *
 * The runner kills a file after `--timeout` (300 s by default). A handful of
 * files legitimately need longer than a tester's chosen limit — the lint
 * ratchet lints the whole tree — and the release report on 2.1406.0 ran the
 * suite at 60 s per file and recorded five "failures" that were the limit, not
 * the tests. A limit is only useful if it is longer than the work.
 *
 * So a file may say what it needs, in its leading comment:
 *
 *     @needs-seconds 900
 *
 * and the runner gives it the larger of that and `--timeout`. A declaration
 * never SHORTENS a limit, and is capped, so it cannot be used to wedge a run.
 */
const fs = require("node:fs");

const MAX_DECLARED_SECONDS = 1800;

/** Seconds a file declares it needs, or 0. Read from its first 4 KB only. */
function declaredSeconds(file) {
  let head;
  try {
    const fd = fs.openSync(file, "r");
    try { const buf = Buffer.alloc(4096); head = buf.toString("utf8", 0, fs.readSync(fd, buf, 0, 4096, 0)); } finally { fs.closeSync(fd); }
  } catch { return 0; }
  const m = /@needs-seconds\s+(\d{1,5})\b/.exec(head);
  return m ? Math.min(MAX_DECLARED_SECONDS, parseInt(m[1], 10)) : 0;
}

/** The kill limit for a file, in ms: the run's limit, or the file's declared need when that is longer. */
function timeLimitMs(file, runLimitMs) {
  return Math.max(runLimitMs, declaredSeconds(file) * 1000);
}

module.exports = { declaredSeconds, timeLimitMs, MAX_DECLARED_SECONDS };
