/**
 * ExSIEM Windows Event Log channel collection.
 *
 * The agent already pulled fourteen Security event ids (logons, privilege use,
 * account and group changes) and Sysmon 1/10 for the process tree. Everything
 * else Windows records — service failures and crashes in System, application
 * faults, PowerShell script blocks, Defender detections, scheduled-task
 * creation, WinRM sessions — never reached the SIEM at all. That is the bulk of
 * what a Windows analyst asks for after an alert, and no amount of correlation
 * recovers a channel nobody collected.
 *
 * This module tails whole CHANNELS, with a per-channel cursor:
 *
 *   - The cursor is the channel's EventRecordID, which Windows increments
 *     monotonically. `EventRecordID > N` is exact — no time-window overlap, so
 *     no duplicate shipping and no gap when a poll runs late. (The Security
 *     poll elsewhere uses a time filter and has to tolerate both.)
 *   - It is persisted, so a restart resumes where the last poll stopped rather
 *     than re-shipping the channel or skipping what arrived while the agent was
 *     down.
 *   - On a channel with no stored cursor, collection starts at the NEWEST
 *     record. A fresh agent ships what happens next, not a year of history.
 *
 * Volume is the reason the defaults are what they are: System and Application
 * are collected at Warning and worse (Level <= 3), the security-relevant
 * operational channels in full because they are low-rate by nature, and the
 * Sysmon channel is NOT collected here — exsiem-proctree.js already carries
 * Sysmon 1 and 10 with process lineage, and collecting the channel too would
 * ship every process start twice. Operators who want the rest of Sysmon add it
 * to WINLOG_CHANNELS.
 *
 * PowerShell script blocks (4104 on Microsoft-Windows-PowerShell/Operational)
 * get one extra step on the same path. Windows splits a block larger than a
 * page across several 4104 records that share a ScriptBlockId and carry
 * MessageNumber/MessageTotal; a rule that reads one record sees a fragment.
 * When every part of a block is in the same poll batch the parts are shipped
 * as ONE event, in order, tagged reassembled; when they are not (the block
 * straddled a poll, or a part was already shipped) each part ships on its own
 * with its id and position so the analyst can still join them. The script text
 * is kept whole up to SCRIPT_BLOCK_TEXT_CHARS in metadata.script_block.text,
 * and the message carries the first SCRIPT_BLOCK_MESSAGE_CHARS of it: the
 * server's rule regexes read the first 4 KB of a message, so a longer message
 * would only be storage. 4103 (module logging) needs nothing special — its
 * Payload/ContextInfo fields already arrive as named event_data.
 *
 * Every event goes through the agent's normal enqueue(), so the edge log
 * pipeline (exsiem-logpipe.js) can drop, sample and redact before anything is
 * shipped or spooled.
 *
 * Zero dependencies, pure + fully injectable (exec / clock / state / emit), so
 * tests drive it with fixture XML on any platform — the same shape
 * exsiem-identity.js and exsiem-credguard.js use.
 *
 * #StumpIndustriesLLC;)
 */
"use strict";

const { execSync } = require("child_process");
const fs = require("fs");

// A channel spec is "Name" or "Name|<extra XPath predicate>". The predicate is
// ANDed inside System[...] alongside the cursor.
const DEFAULT_CHANNELS = [
  // Service control manager, disk and driver failures, unexpected shutdowns.
  "System|(Level=1 or Level=2 or Level=3)",
  // Application crashes and faults (.NET, WER), at the same severity floor.
  "Application|(Level=1 or Level=2 or Level=3)",
  // 4104 script block, 4103 module logging — where fileless PowerShell shows up.
  "Microsoft-Windows-PowerShell/Operational",
  // Defender detections, remediations and its own tamper/disable events.
  "Microsoft-Windows-Windows Defender/Operational",
  // Task creation/registration and execution — a classic persistence surface.
  "Microsoft-Windows-TaskScheduler/Operational",
  // Remote management sessions: lateral movement over WinRM.
  "Microsoft-Windows-WinRM/Operational",
];

const DEFAULT_MAX_EVENTS_PER_POLL = 400;   // per channel, per poll
const DEFAULT_MAX_EVENTS_PER_SEC = 50;     // module-wide shipping ceiling
const DEFAULT_EXEC_TIMEOUT_MS = 20000;
const MAX_CHANNELS = 24;
const MAX_MESSAGE_CHARS = 4000;
const MAX_DATA_FIELDS = 40;
const MAX_FIELD_CHARS = 1000;

// PowerShell script-block logging. The text is the payload, so it is kept far
// past the generic field cap — 8 KB, the largest per-event text the agent
// ships anywhere — while the message stays under the 4 KB the server's rule
// regexes read (head + SCRIPT_BLOCK_MESSAGE_CHARS < 4096).
const SCRIPT_BLOCK_CHANNEL = "microsoft-windows-powershell/operational";
const SCRIPT_BLOCK_EVENT_ID = 4104;
const SCRIPT_BLOCK_TEXT_CHARS = 8192;
const SCRIPT_BLOCK_MESSAGE_CHARS = 3800;
const SCRIPT_BLOCK_MAX_PARTS = 64;
const FIELD_CAPS = { ScriptBlockText: SCRIPT_BLOCK_TEXT_CHARS };

// Windows Level → the agent's event level. 0 ("LogAlways") carries no severity
// and is treated as informational rather than promoted.
const LEVEL_NAMES = { 0: "info", 1: "critical", 2: "error", 3: "warning", 4: "info", 5: "info" };
const LEVEL_LABELS = { 0: "LogAlways", 1: "Critical", 2: "Error", 3: "Warning", 4: "Information", 5: "Verbose" };

// Channel names and predicates are SERVER-PUSHED and land in a shell command, so
// both are whitelisted rather than escaped. A name is what Windows accepts for a
// channel; a predicate is XPath over numbers, names and comparison operators.
// Anything with a quote, backtick, ampersand, pipe or redirect is refused
// outright — there is no legitimate channel or predicate that needs one.
const CHANNEL_RE = /^[A-Za-z0-9][A-Za-z0-9 _.%\-/]{0,120}$/;
const PREDICATE_RE = /^[A-Za-z0-9 ()<>=_'.,\-/*[\]]{1,200}$/;

/** Split "Name|predicate" into its parts, or null when either side is unusable. */
function parseChannelSpec(raw) {
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  if (!s) return null;
  const bar = s.indexOf("|");
  const name = (bar === -1 ? s : s.slice(0, bar)).trim();
  const predicate = bar === -1 ? "" : s.slice(bar + 1).trim();
  if (!CHANNEL_RE.test(name)) return null;
  if (predicate) {
    if (!PREDICATE_RE.test(predicate)) return null;
    // An XPath predicate compares or groups. Requiring one of those characters
    // turns a typo ("System|more") into a refusal at parse time rather than a
    // query wevtutil rejects on every poll for the life of the config.
    if (!/[=<>()[\]]/.test(predicate)) return null;
  }
  return { name, predicate };
}

/** The wevtutil query for one channel past `afterRecordId`. */
function buildQuery(spec, afterRecordId, maxEvents) {
  const parts = [];
  if (Number.isFinite(afterRecordId) && afterRecordId > 0) parts.push(`EventRecordID>${Math.floor(afterRecordId)}`);
  if (spec.predicate) parts.push(spec.predicate);
  const where = parts.length ? `[System[${parts.join(" and ")}]]` : "";
  // /rd:false = oldest first, so the highest record id is the LAST one parsed and
  // becomes the next cursor even when the cap truncates the batch.
  return `wevtutil qe "${spec.name}" /q:"*${where}" /f:xml /rd:false /c:${maxEvents} /e:Events 2>nul`;
}

// ── XML ──────────────────────────────────────────────────────────────────────
// wevtutil /f:xml emits a sequence of <Event>…</Event> blocks. A real parser is
// not available (zero dependencies) and not needed: the schema is fixed.

const ENTITIES = { "&lt;": "<", "&gt;": ">", "&amp;": "&", "&quot;": '"', "&apos;": "'" };
function unescapeXml(s) {
  return String(s).replace(/&(lt|gt|amp|quot|apos);/g, (m) => ENTITIES[m] ?? m);
}
function tagText(block, tag) {
  const m = block.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`));
  return m ? unescapeXml(m[1]).trim() : null;
}
function attrOf(block, tag, attr) {
  const m = block.match(new RegExp(`<${tag}\\b[^>]*\\b${attr}=['"]([^'"]*)['"]`));
  return m ? unescapeXml(m[1]) : null;
}

/**
 * Parse one wevtutil XML batch into normalized records, oldest first.
 * Tolerates a truncated trailing block (the 16MB exec buffer) by ignoring it.
 */
function parseEvents(xml, channelName) {
  const out = [];
  if (typeof xml !== "string" || !xml) return out;
  const blocks = xml.match(/<Event\b[\s\S]*?<\/Event>/g) || [];
  for (const block of blocks) {
    const recordId = parseInt(tagText(block, "EventRecordID") ?? "", 10);
    const eventId = parseInt((tagText(block, "EventID") ?? "").replace(/\D+/g, ""), 10);
    if (!Number.isFinite(recordId) || !Number.isFinite(eventId)) continue;
    const levelNum = parseInt(tagText(block, "Level") ?? "4", 10);
    const level = Number.isFinite(levelNum) ? levelNum : 4;
    const data = {};
    let fields = 0;
    for (const m of block.matchAll(/<Data\b([^>]*)>([\s\S]*?)<\/Data>/g)) {
      if (fields >= MAX_DATA_FIELDS) break;
      const nameAttr = m[1].match(/\bName=['"]([^'"]*)['"]/);
      const key = nameAttr ? unescapeXml(nameAttr[1]) : `Data${fields}`;
      const value = unescapeXml(m[2]).trim();
      if (!key) continue;
      const k = key.slice(0, 100);
      data[k] = value.slice(0, FIELD_CAPS[k] ?? MAX_FIELD_CHARS);
      fields++;
    }
    out.push({
      channel: tagText(block, "Channel") || channelName,
      recordId,
      eventId,
      level,
      levelLabel: LEVEL_LABELS[level] ?? String(level),
      provider: attrOf(block, "Provider", "Name"),
      timeCreated: attrOf(block, "TimeCreated", "SystemTime"),
      computer: tagText(block, "Computer"),
      processId: parseInt(attrOf(block, "Execution", "ProcessID") ?? "", 10) || null,
      userId: attrOf(block, "Security", "UserID"),
      task: tagText(block, "Task"),
      opcode: tagText(block, "Opcode"),
      data,
    });
  }
  // Windows returns them in query order; sort so the cursor advance is correct
  // whatever order the tool actually emitted.
  out.sort((a, b) => a.recordId - b.recordId);
  return out;
}

/** A one-line human summary; the structured fields stay in metadata. */
function summarize(rec) {
  const head = `${rec.channel} EventID ${rec.eventId}${rec.provider ? ` (${rec.provider})` : ""} ${rec.levelLabel}`;
  const pairs = Object.entries(rec.data)
    .filter(([, v]) => v !== "" && v != null)
    .slice(0, 12)
    .map(([k, v]) => `${k}=${String(v).replace(/\s+/g, " ").slice(0, 200)}`);
  return `${head}${pairs.length ? ` — ${pairs.join(" ")}` : ""}`.slice(0, MAX_MESSAGE_CHARS);
}

/**
 * The script-block fields of a record, or null for anything that is not a
 * 4104 on the PowerShell operational channel. Part numbers default to 1/1
 * when the fields are absent (older hosts), so a lone record is a whole block.
 */
function scriptBlockOf(rec) {
  if (!rec || rec.eventId !== SCRIPT_BLOCK_EVENT_ID) return null;
  if (String(rec.channel || "").toLowerCase() !== SCRIPT_BLOCK_CHANNEL) return null;
  const d = rec.data || {};
  const number = parseInt(d.MessageNumber ?? "1", 10);
  const total = parseInt(d.MessageTotal ?? "1", 10);
  return {
    id: String(d.ScriptBlockId || "").trim() || null,
    part: Number.isFinite(number) && number > 0 ? number : 1,
    parts: Number.isFinite(total) && total > 0 ? total : 1,
    path: String(d.Path || "").trim() || null,
    text: String(d.ScriptBlockText ?? ""),
  };
}

/**
 * Plan the reassembly of multi-part script blocks in one batch (oldest first).
 * Returns Map(recordId → { merged: record } | { skip: true }): a group whose
 * every part 1..MessageTotal is present is shipped as ONE record at the FIRST
 * part's position (its text the parts concatenated in order), and the other
 * parts are skipped — the cursor still advances past them. Shipping at the
 * first part means a rate-limited merged event stops the cursor BEFORE any of
 * its parts, so the next poll re-reads the whole group; shipping at the last
 * would have let the earlier parts slip past the cursor unshipped. A group
 * with a part missing (in an earlier poll, or beyond the batch cap) is not
 * planned: each part ships on its own, carrying its id and position.
 */
function reassembleScriptBlocks(recs) {
  const plan = new Map();
  const groups = new Map();
  for (const rec of Array.isArray(recs) ? recs : []) {
    const sb = scriptBlockOf(rec);
    if (!sb || !sb.id || sb.parts <= 1 || sb.parts > SCRIPT_BLOCK_MAX_PARTS) continue;
    const g = groups.get(sb.id) || { parts: sb.parts, byPart: new Map(), order: [] };
    if (g.parts !== sb.parts) continue; // two blocks reusing an id with different totals: leave both alone
    if (!g.byPart.has(sb.part)) { g.byPart.set(sb.part, rec); g.order.push(rec); }
    groups.set(sb.id, g);
  }
  for (const [id, g] of groups) {
    if (g.byPart.size !== g.parts) continue;
    let complete = true;
    for (let i = 1; i <= g.parts; i++) if (!g.byPart.has(i)) { complete = false; break; }
    if (!complete) continue;
    const first = g.order[0];
    let text = "";
    let chars = 0;
    for (let i = 1; i <= g.parts; i++) {
      const t = scriptBlockOf(g.byPart.get(i)).text;
      chars += t.length;
      if (text.length < SCRIPT_BLOCK_TEXT_CHARS) text += t.slice(0, SCRIPT_BLOCK_TEXT_CHARS - text.length);
    }
    const merged = {
      ...first,
      data: { ...first.data, ScriptBlockText: text, MessageNumber: "1", MessageTotal: String(g.parts) },
      scriptBlockMerged: { id, parts: g.parts, chars, recordIds: g.order.map((r) => r.recordId).sort((a, b) => a - b) },
    };
    plan.set(first.recordId, { merged });
    for (const rec of g.order) if (rec !== first) plan.set(rec.recordId, { skip: true });
  }
  return plan;
}

/**
 * The event for a script-block record (single part, lone part, or merged).
 * The message is a fixed sentence: channel and id first so rules keyed on
 * "4104" still hit, then id / position / origin, then the text.
 */
function scriptBlockEvent(rec, sb, level) {
  const merged = rec.scriptBlockMerged || null;
  const chars = merged ? merged.chars : sb.text.length;
  const text = sb.text.slice(0, SCRIPT_BLOCK_TEXT_CHARS);
  // parseEvents already capped a single part's ScriptBlockText at the field cap,
  // so an over-long single block arrives at exactly the cap — flag it truncated;
  // for a merged block the true concatenated length is known and compared.
  const truncated = chars > text.length || sb.text.length >= SCRIPT_BLOCK_TEXT_CHARS;
  return {
    message: `${rec.channel} EventID ${rec.eventId} PowerShell script block ${sb.id || "(no id)"} ${merged ? `reassembled from ${merged.parts} parts` : `part ${sb.part}/${sb.parts}`} ${!sb.path ? "in-memory (no script file)" : `from ${sb.path}`}: ${text.slice(0, SCRIPT_BLOCK_MESSAGE_CHARS)}`.slice(0, MAX_MESSAGE_CHARS),
    source: "windows-eventlog",
    level,
    category: "endpoint",
    metadata: {
      collector: "winlog",
      channel: rec.channel,
      event_id: rec.eventId,
      record_id: rec.recordId,
      provider: rec.provider,
      level: rec.levelLabel,
      event_time: rec.timeCreated,
      computer: rec.computer,
      process_id: rec.processId,
      user_sid: rec.userId,
      task: rec.task,
      opcode: rec.opcode,
      script_block: {
        id: sb.id,
        part: merged ? 1 : sb.part,
        parts: sb.parts,
        reassembled: !!merged,
        record_ids: merged ? merged.recordIds : [rec.recordId],
        path: sb.path,
        chars,
        truncated,
        text,
      },
      event_data: { ...rec.data, ScriptBlockText: undefined },
    },
  };
}

/**
 * @param {{
 *   platform?: string,
 *   channels?: string[],
 *   maxEventsPerPoll?: number,
 *   maxEventsPerSec?: number,
 *   execTimeoutMs?: number,
 *   statePath?: string,
 *   exec?: (cmd: string, timeoutMs: number) => string,
 *   emit?: (event: object) => void,
 *   log?: (msg: string) => void,
 *   now?: () => number,
 *   readState?: () => string,
 *   writeState?: (text: string) => void,
 * }} options
 */
function createWinLog(options = {}) {
  const platform = options.platform || process.platform;
  const maxPerPoll = Math.max(1, Math.min(5000, parseInt(options.maxEventsPerPoll, 10) || DEFAULT_MAX_EVENTS_PER_POLL));
  const maxPerSec = Math.max(1, Math.min(10000, parseInt(options.maxEventsPerSec, 10) || DEFAULT_MAX_EVENTS_PER_SEC));
  const execTimeoutMs = Math.max(1000, parseInt(options.execTimeoutMs, 10) || DEFAULT_EXEC_TIMEOUT_MS);
  const statePath = options.statePath || "agent-winlog-cursors.json";
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = options.log || ((m) => console.warn("[winlog] " + m));
  const emit = typeof options.emit === "function" ? options.emit : () => {};

  const exec = options.exec || ((cmd, timeoutMs) => {
    try {
      return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, stdio: ["ignore", "pipe", "ignore"] });
    } catch (e) {
      // wevtutil exits non-zero for a channel that does not exist on this
      // edition (no Defender, no Sysmon). Its stdout is the honest answer.
      return (e && typeof e.stdout === "string") ? e.stdout : "";
    }
  });
  const readState = options.readState || (() => { try { return fs.readFileSync(statePath, "utf8"); } catch { return ""; } });
  const writeState = options.writeState || ((text) => {
    // Atomic: a half-written cursor file read at the next boot would re-ship or
    // skip a channel, which is exactly what the cursor exists to prevent.
    const tmp = `${statePath}.tmp`;
    try { fs.writeFileSync(tmp, text); fs.renameSync(tmp, statePath); }
    catch (e) { try { fs.unlinkSync(tmp); } catch { /* may not exist */ } throw e; }
  });

  const specs = [];
  const seen = new Set();
  for (const raw of (Array.isArray(options.channels) && options.channels.length ? options.channels : DEFAULT_CHANNELS)) {
    if (specs.length >= MAX_CHANNELS) break;
    const spec = parseChannelSpec(raw);
    if (!spec) { log(`ignoring unusable channel spec ${JSON.stringify(raw)}`); continue; }
    const key = `${spec.name}|${spec.predicate}`;
    if (seen.has(key)) continue;
    seen.add(key);
    specs.push(spec);
  }

  // The cursor is keyed by the SPEC (name, or "name|predicate"), not the bare
  // channel name. Specs are de-duplicated by name|predicate, so two specs on
  // one channel ("System|(Level=1 or Level=2)" and "System|EventID=7045") are
  // both legitimate — and with one cursor per NAME they fought over it: the
  // first spec's poll advanced the cursor past everything the second spec's
  // predicate selects, so the second silently lost its events every poll.
  function cursorKey(spec) { return spec.predicate ? `${spec.name}|${spec.predicate}` : spec.name; }

  let started = false;
  let cursors = new Map();     // cursorKey(spec) → last shipped EventRecordID
  const missing = new Set();   // channels this host does not have
  // The ceiling is a token bucket: maxPerSec tokens a second of wall time, held
  // up to one poll's worth (maxPerPoll). It was a one-second window, and a poll
  // spends its whole batch inside one second — so every poll shipped at most
  // maxPerSec events whatever its interval: 50 per 15 s poll, 3.3 a second, and
  // a busy Security log (any build or CI machine) fell further behind on every
  // poll, reporting what happened there later and later. The average stays
  // maxPerSec; only the per-poll lumping is allowed.
  let tokens = maxPerSec;
  let tokensAt = now();
  let dropped = 0;         // dropped inside the current reporting window
  let totalDropped = 0;    // cumulative, for the health surface
  let totalShipped = 0;

  function loadCursors() {
    try {
      const parsed = JSON.parse(readState() || "{}");
      if (parsed && typeof parsed === "object") {
        for (const [k, v] of Object.entries(parsed)) {
          const n = Number(v);
          if (typeof k === "string" && Number.isFinite(n) && n >= 0) cursors.set(k, Math.floor(n));
        }
        // One-time migration from the name-keyed file: a predicate spec with no
        // cursor of its own continues from the channel's shared one rather
        // than re-seeding at the newest record, so nothing that arrived while
        // the agent was down is skipped. From here on it keeps its own.
        for (const spec of specs) {
          const key = cursorKey(spec);
          if (!cursors.has(key) && spec.predicate && cursors.has(spec.name)) cursors.set(key, cursors.get(spec.name));
        }
      }
    } catch {
      // A corrupt cursor file is not a reason to refuse to collect. Every
      // channel re-seeds at its newest record: no duplicates, and the only cost
      // is whatever arrived while the file was broken.
      log("cursor file unreadable — re-seeding each channel at its newest record");
      cursors = new Map();
    }
  }

  function saveCursors() {
    try { writeState(JSON.stringify(Object.fromEntries(cursors))); }
    catch (e) { log(`could not persist cursors (${e && e.message}) — a restart will re-seed`); }
  }

  /** The newest EventRecordID present in a channel, or null if unreadable. */
  function newestRecordId(spec) {
    const xml = exec(`wevtutil qe "${spec.name}" /c:1 /rd:true /f:xml /e:Events 2>nul`, execTimeoutMs);
    const recs = parseEvents(xml, spec.name);
    return recs.length ? recs[recs.length - 1].recordId : null;
  }

  function allowedByRate() {
    const t = now();
    if (t > tokensAt) {
      tokens = Math.min(Math.max(maxPerSec, maxPerPoll), tokens + ((t - tokensAt) / 1000) * maxPerSec);
      tokensAt = t;
    }
    if (tokens < 1) { dropped++; totalDropped++; return false; }
    tokens -= 1;
    return true;
  }

  function ship(rec) {
    if (!allowedByRate()) return false;
    const sb = scriptBlockOf(rec);
    if (sb) {
      emit(scriptBlockEvent(rec, sb, LEVEL_NAMES[rec.level] ?? "info"));
      totalShipped++;
      return true;
    }
    emit({
      message: summarize(rec),
      source: "windows-eventlog",
      level: LEVEL_NAMES[rec.level] ?? "info",
      category: "endpoint",
      metadata: {
        collector: "winlog",
        channel: rec.channel,
        event_id: rec.eventId,
        record_id: rec.recordId,
        provider: rec.provider,
        level: rec.levelLabel,
        event_time: rec.timeCreated,
        computer: rec.computer,
        process_id: rec.processId,
        user_sid: rec.userId,
        task: rec.task,
        opcode: rec.opcode,
        event_data: rec.data,
      },
    });
    totalShipped++;
    return true;
  }

  /** One pass over every configured channel. Never throws. */
  function poll() {
    if (!started || platform !== "win32") return 0;
    let shipped = 0;
    for (const spec of specs) {
      if (missing.has(spec.name)) continue;
      const key = cursorKey(spec);
      try {
        if (!cursors.has(key)) {
          // First sight of this channel: start at its newest record so a fresh
          // agent ships what happens NEXT rather than the whole history.
          const newest = newestRecordId(spec);
          if (newest == null) {
            // No events at all, or the channel does not exist here. Either way
            // there is nothing to seed from; try again next poll, but stop
            // asking after the channel has proven absent.
            const exists = exec(`wevtutil gl "${spec.name}" 2>nul`, execTimeoutMs);
            if (!exists || !/enabled/i.test(exists)) {
              missing.add(spec.name);
              log(`channel not present on this host, skipping: ${spec.name}`);
            }
            continue;
          }
          cursors.set(key, newest);
          saveCursors();
          continue;
        }
        const after = cursors.get(key);
        const recs = parseEvents(exec(buildQuery(spec, after, maxPerPoll), execTimeoutMs), spec.name);
        if (!recs.length) continue;
        const plan = reassembleScriptBlocks(recs);
        let advanced = after;
        for (const rec of recs) {
          const step = plan.get(rec.recordId);
          // A later part of a block already shipped whole at its first part:
          // nothing to emit, but the cursor moves past it.
          if (step && step.skip) { advanced = rec.recordId; continue; }
          // Only advance the cursor past an event that was actually shipped, so
          // a rate-limited batch is re-read next poll instead of being lost.
          if (!ship(step && step.merged ? step.merged : rec)) break;
          advanced = rec.recordId;
          shipped++;
        }
        if (advanced !== after) { cursors.set(key, advanced); saveCursors(); }
      } catch (e) {
        log(`channel ${spec.name} failed this poll (${e && e.message}) — cursor unchanged, retried next poll`);
      }
    }
    if (dropped > 0) {
      // Report the loss rather than dropping silently; the rate limit exists so
      // one noisy channel cannot flood the queue.
      log(`${dropped} event(s) held back by the ${maxPerSec}/s ceiling and read again next poll — if this repeats, the agent is falling behind: raise WINLOG_MAX_EVENTS_PER_SEC or narrow WINLOG_CHANNELS`);
      dropped = 0;
    }
    return shipped;
  }

  function start() {
    if (platform !== "win32") return false;
    if (started) return true;
    loadCursors();
    started = true;
    return true;
  }

  function stop() { if (started) { saveCursors(); started = false; } }

  return {
    start, stop, poll,
    isStarted: () => started,
    channels: () => specs.map((s) => (s.predicate ? `${s.name}|${s.predicate}` : s.name)),
    cursors: () => Object.fromEntries(cursors),
    missingChannels: () => [...missing],
    shipped: () => totalShipped,
    droppedCount: () => totalDropped,
  };
}

module.exports = {
  createWinLog,
  DEFAULT_CHANNELS,
  DEFAULT_MAX_EVENTS_PER_POLL,
  DEFAULT_MAX_EVENTS_PER_SEC,
  LEVEL_NAMES,
  SCRIPT_BLOCK_TEXT_CHARS,
  SCRIPT_BLOCK_MESSAGE_CHARS,
  SCRIPT_BLOCK_MAX_PARTS,
  // Pure helpers, exported for the gate
  parseChannelSpec,
  buildQuery,
  parseEvents,
  summarize,
  scriptBlockOf,
  reassembleScriptBlocks,
  scriptBlockEvent,
};
