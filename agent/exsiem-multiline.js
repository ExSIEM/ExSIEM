/**
 * ExSIEM agent — multi-line event joiner (opt-in: config.multilineJoin).
 *
 * A Java stack trace or wrapped dump used to ship as N separate events,
 * wrecking message context and downstream detection. When enabled, a tailed
 * line that does NOT match the event-start pattern is folded into the previous
 * event, bounded (50 lines / 16KB / 1.5s flush) so a quiet source never
 * strands its final event and a pathological stream can't grow memory.
 *
 * Default start heuristic (a line that BEGINS a new event): syslog PRI,
 * ISO/BSD timestamp, bracketed date, or JSON object start. Everything else —
 * leading whitespace, "at ...", "Caused by:", continuation dumps — joins the
 * open event. Override with config.multilineStartPattern (regex string).
 *
 * #StumpIndustriesLLC;)
 */
const MULTILINE_DEFAULT_START = /^(?:<\d{1,3}>|\d{4}-\d{2}-\d{2}[T ]|\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\[\d{4}-\d{2}-\d{2}|\{)/;
const MULTILINE_MAX_LINES = 50;
const MULTILINE_MAX_BYTES = 16 * 1024;
const MULTILINE_FLUSH_MS = 1500;

function createMultilineJoiner(emit, startPattern, opts = {}) {
  let re = MULTILINE_DEFAULT_START;
  if (startPattern) {
    // The start pattern is .test()ed against EVERY tailed line on the agent's
    // single event loop, and the lines are written by whatever logs to the
    // tailed file — a web server's access log carries attacker-chosen text. A
    // catastrophic-backtracking pattern therefore lets anyone who can get one
    // long line into that file freeze the agent. Gate it through the same ReDoS
    // guard the pipeline rules use (exsiem-logpipe.js compilableRegex), as the
    // server's syslog multiline path does with isSafeRegex.
    const src = String(startPattern).slice(0, 512);
    const refused = require("./exsiem-logpipe.js").compilableRegex(src);
    if (refused) {
      console.warn(`[tail] multilineStartPattern refused (${refused}) — using default heuristic`);
    } else {
      try { re = new RegExp(src); }
      catch { console.warn(`[tail] invalid multilineStartPattern — using default heuristic`); }
    }
  }
  const maxLines = opts.maxLines ?? MULTILINE_MAX_LINES;
  const maxBytes = opts.maxBytes ?? MULTILINE_MAX_BYTES;
  const flushMs = opts.flushMs ?? MULTILINE_FLUSH_MS;
  let cur = [];
  let curBytes = 0;
  let timer = null;
  const complete = () => {
    if (timer) { clearTimeout(timer); timer = null; }
    if (cur.length > 0) { emit(cur.join("\n")); cur = []; curBytes = 0; }
  };
  return {
    push(line) {
      if (re.test(line)) {
        complete();
        cur = [line]; curBytes = line.length;
      } else if (cur.length > 0) {
        cur.push(line); curBytes += line.length + 1;
        if (cur.length >= maxLines || curBytes >= maxBytes) { complete(); return; }
      } else {
        emit(line); // continuation with no open event — emit as-is
        return;
      }
      if (timer) clearTimeout(timer);
      timer = setTimeout(complete, flushMs);
      if (timer.unref) timer.unref();
    },
    flush: complete,
  };
}

module.exports = { createMultilineJoiner, MULTILINE_DEFAULT_START };
