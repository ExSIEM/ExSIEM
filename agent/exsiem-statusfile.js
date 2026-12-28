/**
 * status.json — what the running agent last heard from ExSIEM, for the people
 * at the machine.
 *
 * The agent runs as SYSTEM with no window, so until now the only way to learn
 * whether an endpoint was really talking to ExSIEM was an elevated
 * `ExSIEMAgent.exe --status`. This file is the answer the agent itself keeps
 * current:
 *
 *   - the installer waits on it to CONFIRM an install: "installed" means the
 *     server accepted this agent's registration or heartbeat, not merely that a
 *     task is running;
 *   - the notification-area icon (ExSIEMAgent.exe --tray) reads it to show
 *     connected / not connected without needing Administrator rights.
 *
 * It sits in the install directory, which only SYSTEM and Administrators can
 * write. The installer creates it once and grants the Users group READ on this
 * one file; the agent then rewrites it IN PLACE (truncate + write), which keeps
 * that ACL — a write-then-rename would replace the file with one inheriting the
 * directory's SYSTEM+Administrators-only DACL, and the icon would go blind.
 *
 * WHAT IT NEVER HOLDS, because any signed-in user can read it: the API key, an
 * enrolment token, the uninstall token, the signing key, and anything about the
 * deception layer — a local user who could read which ports are decoys and which
 * files are canaries could walk around them.
 */
"use strict";

const fs = require("fs");

const SCHEMA = 1;
// Keys that must never appear, checked on every write rather than trusted to
// the callers — a field added later is the way a secret would get in.
const FORBIDDEN_KEY = /key|token|secret|password|decoy|canary|honey/i;

function originOf(url) {
  try { const u = new URL(String(url)); return `${u.protocol}//${u.host}`; } catch { return ""; }
}

function assertPublic(obj, at) {
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_KEY.test(k)) throw new Error(`status.json must not carry "${at}${k}"`);
    if (v && typeof v === "object" && !Array.isArray(v)) assertPublic(v, `${at}${k}.`);
  }
}

/**
 * @param {{ path: string, agentVersion: string, hostname: string, serverUrl: string,
 *           installDir?: string, now?: () => Date, fsimpl?: typeof fs }} options
 */
function createStatusFile(options) {
  const fsimpl = options.fsimpl || fs;
  const now = options.now || (() => new Date());
  const state = {
    schema: SCHEMA,
    agentVersion: String(options.agentVersion || ""),
    hostname: String(options.hostname || ""),
    serverUrl: originOf(options.serverUrl),
    installDir: options.installDir ? String(options.installDir) : undefined,
    pid: process.pid,
    startedAt: now().toISOString(),
    agentId: null,
    registeredAt: null,
    lastContactAt: null,
    lastContactKind: null,
    lastFailureAt: null,
    lastFailure: null,
    eventsSent: 0,
    eventsQueued: 0,
    eventsDropped: 0,
    updatedAt: null,
  };
  let lastWriteError = null;

  function write() {
    state.updatedAt = now().toISOString();
    assertPublic(state, "");
    try {
      // "w": open the existing file truncated, which keeps its ACL (see header).
      fsimpl.writeFileSync(options.path, JSON.stringify(state, null, 2) + "\n", { flag: "w" });
      lastWriteError = null;
      return true;
    } catch (e) {
      lastWriteError = e && e.message ? e.message : String(e);
      return false;
    }
  }

  return {
    /** The server answered a register or a heartbeat with a 2xx. */
    contactOk(kind, agentId) {
      const t = now().toISOString();
      state.lastContactAt = t;
      state.lastContactKind = String(kind);
      if (agentId) state.agentId = String(agentId);
      if (kind === "register" && !state.registeredAt) state.registeredAt = t;
      state.lastFailure = null;
      return write();
    },
    /** A register or heartbeat failed; the message says why (no secrets: it is an error text). */
    contactFailed(kind, message) {
      state.lastFailureAt = now().toISOString();
      state.lastFailure = `${kind}: ${String(message || "unknown error").replace(/\s+/g, " ").slice(0, 300)}`;
      return write();
    },
    counters(c) {
      if (c && typeof c === "object") {
        if (Number.isFinite(c.sent)) state.eventsSent = c.sent;
        if (Number.isFinite(c.queued)) state.eventsQueued = c.queued;
        if (Number.isFinite(c.dropped)) state.eventsDropped = c.dropped;
        // Which side is slow when events back up: the server (delivery time)
        // or this agent (event-loop stalls). Milliseconds.
        if (Number.isFinite(c.deliveryMsAvg)) state.deliveryMsAvg = c.deliveryMsAvg;
        if (Number.isFinite(c.deliveryMsMax)) state.deliveryMsMax = c.deliveryMsMax;
        if (Number.isFinite(c.loopLagMaxMs)) state.loopLagMaxMs = c.loopLagMaxMs;
      }
      return write();
    },
    snapshot() { return JSON.parse(JSON.stringify(state)); },
    lastWriteError() { return lastWriteError; },
  };
}

/**
 * The verdict a reader draws from the file: connected when the server answered
 * within `staleMs` (three heartbeats by default). Shared by the installer's
 * confirmation and the gate; the icon applies the same rule in PowerShell.
 */
function contactVerdict(status, nowMs, staleMs) {
  const limit = staleMs || 3 * 60 * 1000;
  const at = status && status.lastContactAt ? Date.parse(status.lastContactAt) : NaN;
  if (!Number.isFinite(at)) return { connected: false, reason: status && status.lastFailure ? status.lastFailure : "no answer from ExSIEM yet" };
  const age = (nowMs || Date.now()) - at;
  if (age > limit) return { connected: false, reason: `last answer from ExSIEM ${Math.round(age / 60000)} min ago` + (status.lastFailure ? ` (${status.lastFailure})` : "") };
  return { connected: true, reason: `ExSIEM answered ${Math.max(0, Math.round(age / 1000))}s ago` };
}

module.exports = { createStatusFile, contactVerdict, originOf, SCHEMA, FORBIDDEN_KEY };
