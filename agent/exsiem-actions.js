/**
 * ExSIEM Active Response — server-commanded endpoint actions.
 *
 * Lets an analyst (or a SOAR playbook) tell this agent to block an IP, kill a
 * process, disable a user, or isolate the host. Zero dependencies, native OS
 * tooling only (iptables/ip6tables/netsh/usermod/kill), so it ships alongside
 * exsiem-agent.js with nothing extra to install.
 *
 * ── TRUST MODEL ────────────────────────────────────────────────────────────────
 * The agent authenticates every request to the SIEM with its Bearer API key
 * over TLS. Each action then carries three signatures:
 *   - `sigEd25519V2` — Ed25519 under the server's agent signing key over the
 *     version-2 string (canonicalCommandPayloadV2): the action's ID, this
 *     agent's id, the type, the params and the signed expiry. THE AGENT
 *     VERIFIES THIS LOCALLY (verifyActionEd25519 -> verifyCommandV2) against
 *     the public key it pins as serverSigningKey. With a key pinned, an action
 *     without a valid v2 signature — including one carrying only v1 — is
 *     refused and the refusal is reported to the server as a failed result.
 *     No server secret is on the endpoint.
 *   - `sigEd25519` — version 1, over agentId | actionType | sorted params |
 *     createdAt | ttlSecs. It does not bind the action's id, so a captured
 *     action could be replayed under another id. The server still sends it
 *     for agents older than this one; THIS agent never accepts it.
 *   - `signature` — HMAC-SHA256 under a secret the agent does NOT hold, which
 *     the SERVER re-verifies when the agent reports the result (tamper/replay
 *     of the action row between enqueue and completion).
 * A verified action is then claimed in the executed-command ledger
 * (createCommandLedger) before it runs: the same id never runs twice, across
 * restarts, and a redelivery re-reports the first outcome instead.
 * While no key is pinned, the agent says so once and validates only the action
 * STRUCTURE: an allowlisted actionType, well-formed params, and that the action
 * has not expired by its TTL — plus a hard set of execution GUARDRAILS below,
 * which apply in every case.
 *
 * This module also holds the agent's check of the CONFIG DOCUMENT
 * (verifyConfigEd25519): not an action, but the other instruction the server
 * sends, on every heartbeat, and the one that decides which of these checks
 * are even switched on. It lives here so the core imports every Ed25519
 * verdict it acts on from one place. A live query is verified by its own
 * module, exsiem-livequery.js, with the same helpers.
 *
 * ── NO SHELL, EVER ─────────────────────────────────────────────────────────────
 * Every command is spawned as an argv array (execFileSync), never as a string
 * for /bin/sh or cmd.exe to parse. That is what makes the guardrails sound: the
 * name compared against PROTECTED_USERS is byte-for-byte the name usermod will
 * receive. An earlier version built shell strings, and a server-supplied
 * "ro\ot" passed the name regex, passed the protected-name compare, and then
 * had its backslash stripped by /bin/sh — locking root.
 *
 * ── GUARDRAILS (refused before any command runs) ──────────────────────────────
 *  - kill_process: never PID 0/1, never a kernel thread, never the agent's own
 *    PID, never the agent's own process by name.
 *  - disable_user: never root/Administrator/SYSTEM, never the agent's own
 *    service account.
 *  - block_ip: never loopback, never the SIEM server IP, never the default
 *    gateway, never one of this host's own addresses (which would cut it off).
 *    An IPv6 address is blocked through ip6tables; an IPv4 one through iptables.
 *  - isolate_host: refused outright if the SIEM server IP can't be determined
 *    (isolation MUST keep the SIEM link, DNS and DHCP reachable). The restrictive
 *    policy explicitly allowlists SIEM ip:port + DNS + DHCP + established +
 *    loopback, and snapshots the prior policy so unisolate_host can restore it.
 *    On Linux BOTH families are isolated (iptables and ip6tables); a host
 *    without ip6tables is isolated for IPv4 only and the result SAYS so.
 *  - isolate_host is idempotent: the pre-isolation snapshot is the "isolated"
 *    marker, and an isolate while it exists re-applies the ruleset WITHOUT
 *    overwriting the snapshot. (Otherwise the second isolate captured the
 *    isolation ruleset itself, and unisolate then "restored" isolation.)
 *    unisolate_host removes the snapshot once the ruleset is back.
 *
 * Off by default (config.enableActiveResponse === false) and requires root /
 * Administrator to actually execute the privileged commands.
 *
 * All I/O (exec, fs, clock, host facts) is injectable through createActions()
 * so the guardrails, structural validation and command construction are fully
 * unit-testable without touching a live firewall (same pattern as
 * exsiem-rootcheck.js / exsiem-whodata.js).
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

const os = require("os");
const net = require("net");
const path = require("path");
const crypto = require("crypto");
// ONE implementation of the asymmetric check, shared with self-upgrade.
const { verifyEd25519Signature, signingKeyIdOf, isEd25519PublicKey } = require("./exsiem-selfupdate");
const nodeFs = require("fs");
const { execFileSync } = require("child_process");

const ACTION_TYPES = [
  "block_ip", "unblock_ip", "kill_process", "disable_user",
  "isolate_host", "unisolate_host",
];

// Accounts we never disable, whatever the server asks.
const PROTECTED_USERS = new Set([
  "root", "administrator", "admin", "system", "localsystem",
  "networkservice", "localservice", "daemon", "sync", "shutdown", "halt",
]);

// Firewall rule/name prefixes so our rules are identifiable and cleanly removed.
const WIN_BLOCK_RULE = (ip) => `ExSIEM Block ${ip}`;
const WIN_ISOLATE_PREFIX = "ExSIEM Isolate";
const WIN_ISOLATE_RULES = ["SIEM", "SIEM-in", "DNS", "DHCP"].map((n) => `${WIN_ISOLATE_PREFIX} ${n}`);

// Hard local bound on a server-supplied action TTL — a compromised/hostile
// server cannot widen the replay window beyond this. Actions are meant to be
// acted on promptly; 1h is generous. Small clock-skew allowance for future dates.
const MAX_ACTION_TTL_SECS = 3600;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;

// ── Pure helpers (exported for tests) ─────────────────────────────────────────

function isValidIp(ip) {
  return typeof ip === "string" && net.isIP(ip) !== 0;
}

function isLoopbackIp(ip) {
  if (typeof ip !== "string") return false;
  if (ip === "::1") return true;
  return /^127\./.test(ip);
}

// Strict username/process-name charset: letters, digits, `.` `_` `@` `-`, and
// `$` ONLY as a single trailing char (Windows MACHINE$ accounts). A leading `-`
// is refused so the value can't be parsed as a flag (arg injection).
//
// Names are never handed to a shell (every command is an argv array, see the
// header), so this is not the injection barrier it once had to be. It is still
// deliberately narrow because the protected-name guard compares a STRING and
// the OS resolves a NAME: any character a layer between the two could drop or
// re-interpret (a backslash under /bin/sh, whitespace, quotes, metacharacters)
// is a way to make "ro\ot" compare unequal to root and then act on root.
const NAME_RE = /^[A-Za-z0-9._@-]+\$?$/;
function isSafeName(n) {
  return typeof n === "string" && n.length > 0 && n.length <= 256 && n[0] !== "-" && NAME_RE.test(n);
}

/** The IPv6 sibling of an IPv4 snapshot path: x.rules -> x.v6.rules. */
function ipv6SnapshotPath(p) {
  const s = String(p || "");
  return s.endsWith(".rules") ? `${s.slice(0, -".rules".length)}.v6.rules` : `${s}.v6`;
}

// ── Ed25519 action verification ───────────────────────────────────────────────
// MUST match server/activeResponse.ts canonicalizeParams + canonicalActionPayload
// exactly: top-level keys sorted, JSON.stringify, then the five fields joined
// with "|". createdAt is used as the string the server sent (its Date's ISO
// form), never re-parsed — a re-serialised timestamp is a different string.
function canonicalizeParams(params) {
  const sorted = {};
  for (const key of Object.keys(params || {}).sort()) sorted[key] = params[key];
  return JSON.stringify(sorted);
}

function canonicalActionPayload(action, agentId) {
  return [
    String(agentId),
    String(action.actionType),
    canonicalizeParams(action.params),
    String(action.createdAt),
    String(action.ttlSecs),
  ].join("|");
}

// ── Version 2: the signature binds the command's id and expiry ───────────────
// MUST match server/agentCommandSigning.ts canonicalAgentCommandV2 exactly.
//
// The v1 string above does not contain the action's id, so a signed action
// captured once could be presented again under another id and still verify —
// run twice, or have its result reported against another action. v2 signs
//   "exsiem-agent-command-v2\n" + canonical JSON of
//     { kind, id, agentId, type, params, createdAt, ttlSecs, expiresAt }
// (createdAt/expiresAt as integer ms, keys sorted at every depth — the
// canonicalConfigJson form below). This agent REQUIRES v2 once a key is
// pinned and never falls back to v1; the server sends both so agents older
// than this one keep working (agent/README.md, "Command signatures v2").
const COMMAND_SIG_V2 = "exsiem-agent-command-v2";

function wireMs(value) {
  if (value === undefined || value === null || value === "") return NaN;
  return typeof value === "number" ? value : new Date(value).getTime();
}

/**
 * The v2 canonical string for a command as the wire delivered it, bound to
 * THIS agent's id. `kind` is "action" or "query"; `type` is read from
 * actionType or queryType accordingly.
 */
function canonicalCommandPayloadV2(kind, cmd, agentId) {
  const createdAt = wireMs(cmd && cmd.createdAt);
  const expiresAt = wireMs(cmd && cmd.expiresAt);
  return `${COMMAND_SIG_V2}\n${canonicalConfigJson({
    kind: String(kind),
    id: String(cmd && cmd.id),
    agentId: String(agentId),
    type: String(cmd && (kind === "query" ? cmd.queryType : cmd.actionType)),
    params: (cmd && cmd.params) || {},
    createdAt,
    ttlSecs: Number(cmd && cmd.ttlSecs),
    expiresAt,
  })}`;
}

/**
 * The pinned-key verdict for one action or query under v2. Never throws.
 * Refuses: an unusable pinned key, an unknown agent id, a command without an
 * id, a command with only the v1 signature (an older server — never a
 * fallback), missing/unparseable createdAt/expiresAt, a signature that does not
 * verify over (id, this agent, type, params, createdAt, ttl, expiresAt), a
 * command dated in the future, and one past its signed expiry — or past
 * createdAt + maxTtlSecs, the local cap a server cannot widen.
 * @returns {{ok:boolean, reason?:string, keyId:string|null, expiresAtMs?:number, createdAtMs?:number}}
 */
function verifyCommandV2(kind, cmd, agentId, publicKeyBase64, opts = {}) {
  const noun = kind === "query" ? "query" : "action";
  const keyId = signingKeyIdOf(publicKeyBase64);
  const nowMs = typeof opts.now === "number" ? opts.now : Date.now();
  const maxTtlSecs = typeof opts.maxTtlSecs === "number" ? opts.maxTtlSecs : MAX_ACTION_TTL_SECS;
  const maxSkewMs = typeof opts.maxSkewMs === "number" ? opts.maxSkewMs : MAX_CLOCK_SKEW_MS;
  if (!isEd25519PublicKey(publicKeyBase64)) {
    return { ok: false, keyId, reason: "the pinned serverSigningKey in agent-config.json is not a valid Ed25519 public key — fix it or remove it and reinstall" };
  }
  if (!cmd || typeof cmd !== "object") return { ok: false, keyId, reason: `${noun} is not an object` };
  if (typeof agentId !== "string" || !agentId) {
    return { ok: false, keyId, reason: `this agent does not know its agent id yet (registration has not answered), so the ${noun}'s signature cannot be bound to it` };
  }
  if (typeof cmd.id !== "string" || !cmd.id || cmd.id.length > 256) {
    return { ok: false, keyId, reason: `the ${noun} has no id to bind the signature to` };
  }
  if (typeof cmd.sigEd25519V2 !== "string" || !cmd.sigEd25519V2) {
    const why = typeof cmd.sigEd25519 === "string" && cmd.sigEd25519
      ? "carries only a version-1 signature, which does not bind its id (the server is older than this agent — upgrade the server)"
      : "carries no Ed25519 signature";
    return { ok: false, keyId, reason: `the ${noun} ${why} — this agent pins the server's signing key (${keyId}) and requires a version-2 signature` };
  }
  const createdAtMs = wireMs(cmd.createdAt);
  const expiresAtMs = wireMs(cmd.expiresAt);
  if (!Number.isFinite(createdAtMs) || !Number.isFinite(expiresAtMs) || !(Number(cmd.ttlSecs) > 0)) {
    return { ok: false, keyId, reason: `the ${noun} has no valid createdAt/ttlSecs/expiresAt to bind the signature to` };
  }
  if (!verifyEd25519Signature(canonicalCommandPayloadV2(kind, cmd, agentId), cmd.sigEd25519V2, publicKeyBase64)) {
    return { ok: false, keyId, reason: `the ${noun}'s Ed25519 signature does not verify under the pinned server key (${keyId}) for this agent and ${noun} id — refused` };
  }
  if (createdAtMs - nowMs > maxSkewMs) {
    return { ok: false, keyId, reason: `the ${noun}'s createdAt is in the future (bogus timestamp)` };
  }
  const effectiveExpiry = Math.min(expiresAtMs, createdAtMs + maxTtlSecs * 1000);
  if (nowMs >= effectiveExpiry) {
    return { ok: false, keyId, reason: `the ${noun} expired at ${new Date(effectiveExpiry).toISOString()} — refused` };
  }
  return { ok: true, keyId, createdAtMs, expiresAtMs: effectiveExpiry };
}

/**
 * The pinned-key verdict for one action: the v2 check above, kind "action".
 * Kept under its old name because the agent core and the gates call it.
 * @returns {{ok:boolean, reason?:string, keyId:string|null}}
 */
function verifyActionEd25519(action, agentId, publicKeyBase64, opts) {
  return verifyCommandV2("action", action, agentId, publicKeyBase64, opts);
}

// ── Executed-command ledger: the same id never runs twice ─────────────────────
// A valid signature proves the server issued the command; it does not stop
// the same command being DELIVERED twice — a redelivery after a lost result
// report, or a replay. The ledger records each id BEFORE the command runs
// (at-most-once: a crash mid-run never re-runs it on restart) and its outcome
// after, persisted to a JSON file in the agent's working directory. An id is
// kept until the command could no longer pass the expiry check anyway (its
// expiry + clock skew), which keeps the file bounded by what one TTL window
// can hold. A full ledger refuses new commands rather than forgetting live ids.
const LEDGER_MAX_ENTRIES = 10000;
const LEDGER_MAX_OUTCOME_BYTES = 64 * 1024;

function createCommandLedger(options = {}) {
  const fs = options.fs || nodeFs;
  const statePath = options.statePath || null;
  const now = typeof options.now === "function" ? options.now : () => Date.now();
  const log = typeof options.log === "function" ? options.log : () => {};
  const skewMs = typeof options.maxSkewMs === "number" ? options.maxSkewMs : MAX_CLOCK_SKEW_MS;
  const maxEntries = typeof options.maxEntries === "number" ? options.maxEntries : LEDGER_MAX_ENTRIES;
  let entries = null;
  let writeWarned = false;

  function load() {
    if (entries) return;
    entries = new Map();
    if (!statePath) return;
    try {
      if (!fs.existsSync(statePath)) return;
      const doc = JSON.parse(fs.readFileSync(statePath, "utf8"));
      const src = doc && typeof doc.entries === "object" && doc.entries ? doc.entries : {};
      for (const id of Object.keys(src)) {
        const e = src[id];
        if (e && typeof e === "object" && Number.isFinite(e.keepUntil)) entries.set(id, e);
      }
    } catch (e) {
      log(`executed-command ledger ${statePath} could not be read (${e.message}); starting empty`);
    }
  }
  function prune() {
    const t = now();
    for (const [id, e] of entries) if (e.keepUntil < t) entries.delete(id);
  }
  function save() {
    if (!statePath) return;
    try {
      const doc = { version: 1, entries: Object.fromEntries(entries) };
      const tmp = `${statePath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(doc), { mode: 0o600 });
      if (typeof fs.renameSync === "function") fs.renameSync(tmp, statePath);
      else fs.writeFileSync(statePath, JSON.stringify(doc), { mode: 0o600 });
    } catch (e) {
      if (!writeWarned) {
        writeWarned = true;
        log(`executed-command ledger ${statePath} could not be written (${e.message}); a command id is still never run twice while this process lives, but that will not survive a restart`);
      }
    }
  }
  function keepUntilFor(cmd, expiresAtMs) {
    const created = wireMs(cmd && cmd.createdAt);
    const capped = Number.isFinite(created) ? created + MAX_ACTION_TTL_SECS * 1000 : now() + MAX_ACTION_TTL_SECS * 1000;
    const exp = Number.isFinite(expiresAtMs) ? Math.max(expiresAtMs, capped) : capped;
    return exp + skewMs;
  }

  return {
    /** What the ledger knows about this id, or null. */
    lookup(id) {
      load();
      return entries.get(String(id)) || null;
    },
    /**
     * Claim the id before running the command. {ok:true} means run it;
     * {ok:false, entry} means it was seen before (entry.outcome, when present,
     * is what it reported then; entry.outcomeDropped, that it finished but the
     * outcome was too large to keep); {ok:false, reason} means it cannot be
     * claimed.
     */
    claim(cmd, expiresAtMs) {
      load();
      if (!cmd || typeof cmd.id !== "string" || !cmd.id) return { ok: false, reason: "the command has no id, so it cannot be recorded against running twice" };
      const prior = entries.get(cmd.id);
      if (prior) return { ok: false, entry: prior };
      prune();
      if (entries.size >= maxEntries) {
        return { ok: false, reason: `the executed-command ledger is full (${maxEntries} unexpired ids) — refusing rather than forgetting an id that could be replayed` };
      }
      entries.set(cmd.id, { at: now(), keepUntil: keepUntilFor(cmd, expiresAtMs) });
      save();
      return { ok: true };
    },
    /** Record what the command reported, so a redelivery re-reports it instead of running again. */
    settle(id, outcome) {
      load();
      const e = entries.get(String(id));
      if (!e) return;
      let size = Infinity;
      try { size = JSON.stringify(outcome).length; } catch { /* unserialisable: not kept */ }
      if (size <= LEDGER_MAX_OUTCOME_BYTES) e.outcome = outcome;
      else e.outcomeDropped = true;
      e.settledAt = now();
      save();
    },
    size() { load(); return entries.size; },
  };
}

// ── Ed25519 config-document verification ──────────────────────────────────────
// MUST match server/agentConfig.ts canonicalConfigJson + canonicalAgentConfigPayload
// exactly. The document is a NESTED object (group template ⊕ agent overrides,
// rule lists, path lists), so the top-level-only sort of canonicalizeParams
// above is not enough: keys are sorted at EVERY depth, no whitespace, arrays in
// order, `undefined` members dropped, a value with toJSON() (a Date) serialised
// through it — the form docs/AGENT_IDENTITY_SERVICE.md documents. The string
// signed is agentId | "config" | sha256(canonical JSON) | configUpdatedAt as
// integer milliseconds ("none" when the server sent null), so the signature
// binds the instant, not the spelling of the timestamp.
function canonicalConfigJson(value) {
  if (value !== null && typeof value === "object" && typeof value.toJSON === "function") {
    return canonicalConfigJson(value.toJSON());
  }
  if (value === null || typeof value !== "object") {
    const scalar = JSON.stringify(value);
    return scalar === undefined ? "null" : scalar;
  }
  if (Array.isArray(value)) return `[${value.map(canonicalConfigJson).join(",")}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalConfigJson(value[k])}`).join(",")}}`;
}

function configUpdatedAtMs(value) {
  if (value === null || value === undefined || value === "") return null;
  const t = value instanceof Date ? value.getTime() : typeof value === "number" ? value : new Date(value).getTime();
  return Number.isFinite(t) ? t : null;
}

function canonicalConfigPayload(doc, agentId) {
  const hash = crypto.createHash("sha256").update(canonicalConfigJson((doc && doc.config) || {}), "utf8").digest("hex");
  const ms = configUpdatedAtMs(doc && doc.configUpdatedAt);
  return [String(agentId), "config", hash, ms === null ? "none" : String(ms)].join("|");
}

/**
 * The pinned-key verdict for a config document as GET /api/agents/config
 * returned it: `doc.config` + `doc.configUpdatedAt` + `doc.sigEd25519` (+ the
 * server's `doc.signingKeyId` claim of which key signed). Never throws. The
 * reason is a short code, as the manifest verdicts use, because the core
 * reports it as agent-tamper metadata a detection rule can key on;
 * describeEd25519Failure() in exsiem-selfupdate.js turns it into the sentence:
 *   pinned-key-invalid      the local serverSigningKey is unusable
 *   no-agent-id             registration has not answered, nothing to bind to
 *   no-ed25519-signature    an older server, or a signature stripped in flight
 *   other-key               signed by a key this agent does not pin
 *   invalid                 does not verify: tampered, re-stamped, or for another agent
 * @returns {{ok:boolean, reason?:string, keyId:string|null, signingKeyId:any}}
 */
function verifyConfigEd25519(doc, agentId, publicKeyBase64) {
  const keyId = signingKeyIdOf(publicKeyBase64);
  const signingKeyId = doc && typeof doc === "object" ? doc.signingKeyId : undefined;
  if (!isEd25519PublicKey(publicKeyBase64)) return { ok: false, reason: "pinned-key-invalid", keyId, signingKeyId };
  if (!doc || typeof doc !== "object") return { ok: false, reason: "invalid", keyId, signingKeyId };
  if (typeof agentId !== "string" || !agentId) return { ok: false, reason: "no-agent-id", keyId, signingKeyId };
  if (typeof doc.sigEd25519 !== "string" || !doc.sigEd25519) return { ok: false, reason: "no-ed25519-signature", keyId, signingKeyId };
  if (typeof signingKeyId === "string" && signingKeyId && signingKeyId !== keyId) return { ok: false, reason: "other-key", keyId, signingKeyId };
  if (!verifyEd25519Signature(canonicalConfigPayload(doc, agentId), doc.sigEd25519, publicKeyBase64)) {
    return { ok: false, reason: "invalid", keyId, signingKeyId };
  }
  return { ok: true, keyId, signingKeyId };
}

/**
 * Structural validation the agent CAN do without the server secret:
 * allowlisted actionType, well-formed params, and not past its TTL.
 * @returns {{ok: boolean, reason?: string}}
 */
function validateStructure(action, now) {
  if (!action || typeof action !== "object") return { ok: false, reason: "action is not an object" };
  if (!ACTION_TYPES.includes(action.actionType)) {
    return { ok: false, reason: `unknown actionType '${action.actionType}'` };
  }
  const nowMs = typeof now === "number" ? now : Date.now();
  const createdMs = action.createdAt ? new Date(action.createdAt).getTime() : NaN;
  // The Ed25519 check (verifyActionEd25519) proves who signed; the TTL is the
  // replay bound, and the only bound while no key is pinned. A missing or
  // unparseable createdAt therefore must FAIL CLOSED — otherwise a captured
  // or forged action could be replayed forever simply by omitting the field.
  if (!Number.isFinite(createdMs)) {
    return { ok: false, reason: "action has no valid createdAt (cannot bound replay)" };
  }
  // Clamp the server-supplied TTL to a hard local maximum so a compromised
  // server cannot set an unbounded replay window; reject clearly future-dated
  // actions (bogus clock / attempt to defer expiry).
  let ttl = Number(action.ttlSecs);
  if (!(ttl > 0)) ttl = 900;
  if (ttl > MAX_ACTION_TTL_SECS) ttl = MAX_ACTION_TTL_SECS;
  if (createdMs - nowMs > MAX_CLOCK_SKEW_MS) {
    return { ok: false, reason: "action createdAt is in the future (bogus timestamp)" };
  }
  if ((nowMs - createdMs) / 1000 >= ttl) {
    return { ok: false, reason: "action expired (past TTL)" };
  }
  const p = action.params || {};
  switch (action.actionType) {
    case "block_ip":
    case "unblock_ip":
      if (!isValidIp(p.ip)) return { ok: false, reason: "params.ip is not a valid IP" };
      break;
    case "kill_process":
      if (p.pid === undefined && p.processName === undefined) {
        return { ok: false, reason: "kill_process needs pid or processName" };
      }
      if (p.pid !== undefined && !(Number.isInteger(p.pid) && p.pid > 0)) {
        return { ok: false, reason: "params.pid must be a positive integer" };
      }
      if (p.processName !== undefined && !isSafeName(p.processName)) {
        return { ok: false, reason: "params.processName has disallowed characters" };
      }
      break;
    case "disable_user":
      if (!isSafeName(p.username)) return { ok: false, reason: "params.username is invalid" };
      break;
    case "isolate_host":
    case "unisolate_host":
      break;
  }
  return { ok: true };
}

// ── Factory ───────────────────────────────────────────────────────────────────

/**
 * @param {{
 *   platform?: string,
 *   exec?: (file: string, args: string[], opts: {timeoutMs:number, input?:string}) => {code:number, stdout:string, stderr:string, missing?:boolean},
 *   fs?: object,                  // existsSync/readFileSync/writeFileSync/rmSync (snapshots)
 *   siemServerIp?: string|null,   // resolved SIEM host IP (isolation allowlist)
 *   siemServerPort?: number,
 *   selfPid?: number,             // agent's own PID (kill guardrail)
 *   agentUser?: string,           // agent's service account (disable guardrail)
 *   localIps?: string[],          // this host's own IPs (block guardrail)
 *   gatewayIp?: string|null,      // default gateway (block guardrail)
 *   snapshotPath?: string,        // where isolate_host snapshots prior policy
 *   log?: (msg: string) => void,
 *   execTimeoutMs?: number,
 * }} options
 */
function createActions(options = {}) {
  const platform = options.platform || process.platform;
  const execTimeoutMs = options.execTimeoutMs > 0 ? options.execTimeoutMs : 15_000;
  const log = options.log || ((m) => console.warn(m));
  const fs = options.fs || nodeFs;
  const selfPid = options.selfPid || process.pid;
  const agentUser = (options.agentUser || safeUser()).toLowerCase();
  // Process names that a name-based kill (`pkill -x` / `taskkill /IM`) would
  // match to the agent itself. The agent runs as `node exsiem-agent.js`, so its
  // comm is the interpreter ("node"/"node.exe"), NOT "exsiem" — a kill_process
  // with processName:"node" would otherwise pass the "exsiem" guard and take out
  // the agent (and every other Node process). Refuse the interpreter and script
  // basenames; PID-targeted kills of a specific hostile process are still
  // allowed (and guarded against selfPid).
  const selfProcNames = new Set(
    [options.selfProcName, path.basename(process.execPath || ""), path.basename(process.argv[1] || "")]
      .filter(Boolean)
      .map((s) => String(s).toLowerCase())
  );
  const siemPort = Number(options.siemServerPort) > 0 ? Number(options.siemServerPort) : 443;
  const siemIp = options.siemServerIp || null;
  const siemFamily = siemIp ? net.isIP(siemIp) : 0;
  const snapshotPath = options.snapshotPath
    || path.join(process.cwd(), platform === "win32" ? "agent-isolation-snapshot.wfw" : "agent-isolation-snapshot.rules");
  const snapshotPath6 = ipv6SnapshotPath(snapshotPath);

  const exec = options.exec || defaultExec;

  function exists(p) {
    try { return !!fs.existsSync(p); } catch { return false; }
  }

  function safeLocalIps() {
    if (Array.isArray(options.localIps)) return options.localIps;
    try {
      const out = [];
      const ifaces = os.networkInterfaces();
      for (const list of Object.values(ifaces)) {
        for (const a of list || []) out.push(a.address);
      }
      return out;
    } catch { return []; }
  }

  // ── Guardrails ───────────────────────────────────────────────────────────
  // @returns {{ok:boolean, reason?:string}}
  function checkGuardrails(action) {
    const p = action.params || {};
    switch (action.actionType) {
      case "block_ip": {
        if (isLoopbackIp(p.ip)) return { ok: false, reason: "refusing to block a loopback address" };
        if (siemIp && p.ip === siemIp) {
          return { ok: false, reason: "refusing to block the SIEM server IP (would sever the SIEM link)" };
        }
        if (options.gatewayIp && p.ip === options.gatewayIp) {
          return { ok: false, reason: "refusing to block the default gateway" };
        }
        if (safeLocalIps().includes(p.ip)) {
          return { ok: false, reason: "refusing to block one of this host's own addresses" };
        }
        return { ok: true };
      }
      case "unblock_ip":
        return { ok: true };
      case "kill_process": {
        if (p.pid !== undefined) {
          if (p.pid <= 1) return { ok: false, reason: "refusing to kill PID 0/1 (init/kernel)" };
          if (p.pid === selfPid) return { ok: false, reason: "refusing to kill the agent's own PID" };
        }
        if (p.processName !== undefined) {
          // The string compared here is the string pkill/taskkill receives —
          // there is no shell in between to rewrite it.
          if (!isSafeName(p.processName)) return { ok: false, reason: "processName has disallowed characters" };
          const n = String(p.processName).toLowerCase();
          const nBase = n.replace(/\.exe$/, "");
          if (n.includes("exsiem-agent") || n === "exsiem" ||
              selfProcNames.has(n) || selfProcNames.has(nBase) || selfProcNames.has(nBase + ".exe")) {
            return { ok: false, reason: "refusing to kill the agent's own process/interpreter" };
          }
        }
        return { ok: true };
      }
      case "disable_user": {
        // Same principle: `u` is exactly what usermod / net user will be handed.
        if (!isSafeName(p.username)) return { ok: false, reason: "username has disallowed characters" };
        const u = String(p.username).toLowerCase();
        if (PROTECTED_USERS.has(u)) return { ok: false, reason: `refusing to disable protected account '${p.username}'` };
        if (u === agentUser) return { ok: false, reason: "refusing to disable the agent's own service account" };
        return { ok: true };
      }
      case "isolate_host": {
        if (!siemIp) {
          return { ok: false, reason: "refusing to isolate: SIEM server IP could not be determined (isolation must preserve the SIEM link)" };
        }
        return { ok: true };
      }
      case "unisolate_host":
        return { ok: true };
    }
    return { ok: false, reason: "unhandled actionType" };
  }

  // ── Command construction (exported via buildCommands for tests) ──────────
  // Each step is { file, args, required, family, captureTo, inputFrom, display }.
  // A non-zero exit on a required step fails the action; best-effort steps
  // (required:false) are allowed to fail (e.g. conntrack not installed).
  // `family` ("ipv4"/"ipv6") lets execute() drop the IPv6 half of an isolate
  // honestly when ip6tables is absent. `captureTo` writes the step's stdout to
  // a file; `inputFrom` feeds a file to its stdin — the shell-free forms of
  // `iptables-save > f` and `iptables-restore < f`.
  function step(file, args, o = {}) {
    const argv = (args || []).map(String);
    let display = [file, ...argv].map(displayQuote).join(" ");
    if (o.captureTo) display += ` > ${o.captureTo}`;
    if (o.inputFrom) display += ` < ${o.inputFrom}`;
    return {
      file, args: argv, required: o.required !== false, family: o.family || null,
      captureTo: o.captureTo || null, inputFrom: o.inputFrom || null, display,
    };
  }

  function buildCommands(action) {
    const p = action.params || {};
    if (platform === "linux") return buildLinux(action.actionType, p);
    if (platform === "win32") return buildWindows(action.actionType, p);
    return null; // unsupported platform
  }

  function buildLinux(type, p) {
    switch (type) {
      case "block_ip": {
        const v6 = net.isIP(p.ip) === 6;
        const tables = v6 ? "ip6tables" : "iptables";
        const fam = v6 ? ["-f", "ipv6"] : [];
        return [
          step(tables, ["-I", "INPUT", "-s", p.ip, "-j", "DROP"]),
          step(tables, ["-I", "OUTPUT", "-d", p.ip, "-j", "DROP"]),
          step("conntrack", ["-D", ...fam, "-s", p.ip], { required: false }),
          step("conntrack", ["-D", ...fam, "-d", p.ip], { required: false }),
        ];
      }
      case "unblock_ip": {
        const tables = net.isIP(p.ip) === 6 ? "ip6tables" : "iptables";
        return [
          step(tables, ["-D", "INPUT", "-s", p.ip, "-j", "DROP"]),
          step(tables, ["-D", "OUTPUT", "-d", p.ip, "-j", "DROP"], { required: false }),
        ];
      }
      case "kill_process":
        return p.pid !== undefined
          ? [step("kill", ["-9", String(p.pid)])]
          : [step("pkill", ["-9", "-x", p.processName])];
      case "disable_user":
        return [
          step("usermod", ["-L", p.username]),
          step("usermod", ["--expiredate", "1", p.username], { required: false }),
        ];
      case "isolate_host": {
        const plan = [];
        for (const fam of [4, 6]) {
          const t = fam === 6 ? "ip6tables" : "iptables";
          const family = fam === 6 ? "ipv6" : "ipv4";
          const snap = fam === 6 ? snapshotPath6 : snapshotPath;
          // Snapshot the current ruleset first so unisolate can restore it —
          // UNLESS a snapshot is already there: then the host is already
          // isolated and what we would capture is the isolation itself.
          if (!exists(snap)) plan.push(step(`${t}-save`, [], { family, captureTo: snap }));
          plan.push(
            step(t, ["-F"], { family }),
            step(t, ["-P", "INPUT", "DROP"], { family }),
            step(t, ["-P", "OUTPUT", "DROP"], { family }),
            step(t, ["-P", "FORWARD", "DROP"], { family }),
            step(t, ["-A", "INPUT", "-i", "lo", "-j", "ACCEPT"], { family }),
            step(t, ["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"], { family }),
            step(t, ["-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"], { family }),
            step(t, ["-A", "OUTPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"], { family }),
          );
          // SIEM link (the allowlist that makes isolation survivable) — in the
          // family the SIEM address belongs to; the other table has no route to
          // the SIEM and gets none.
          if (siemFamily === fam) {
            plan.push(
              step(t, ["-A", "OUTPUT", "-d", siemIp, "-p", "tcp", "--dport", String(siemPort), "-j", "ACCEPT"], { family }),
              step(t, ["-A", "INPUT", "-s", siemIp, "-j", "ACCEPT"], { family }),
            );
          }
          if (fam === 6) {
            // Neighbour/router discovery: without it an IPv6 link is dead even
            // for the allowlisted SIEM address. Best-effort.
            for (const [chain, kind] of [
              ["INPUT", "neighbour-solicitation"], ["INPUT", "neighbour-advertisement"], ["INPUT", "router-advertisement"],
              ["OUTPUT", "neighbour-solicitation"], ["OUTPUT", "neighbour-advertisement"], ["OUTPUT", "router-solicitation"],
            ]) {
              plan.push(step(t, ["-A", chain, "-p", "icmpv6", "--icmpv6-type", kind, "-j", "ACCEPT"], { family, required: false }));
            }
          }
          // DNS
          plan.push(
            step(t, ["-A", "OUTPUT", "-p", "udp", "--dport", "53", "-j", "ACCEPT"], { family }),
            step(t, ["-A", "OUTPUT", "-p", "tcp", "--dport", "53", "-j", "ACCEPT"], { family, required: false }),
          );
          // DHCP (v4) / DHCPv6 (v6)
          if (fam === 4) {
            plan.push(
              step(t, ["-A", "OUTPUT", "-p", "udp", "--dport", "67", "-j", "ACCEPT"], { family, required: false }),
              step(t, ["-A", "INPUT", "-p", "udp", "--sport", "67", "-j", "ACCEPT"], { family, required: false }),
              step(t, ["-A", "OUTPUT", "-p", "udp", "--dport", "68", "-j", "ACCEPT"], { family, required: false }),
            );
          } else {
            plan.push(
              step(t, ["-A", "OUTPUT", "-p", "udp", "--dport", "547", "-j", "ACCEPT"], { family, required: false }),
              step(t, ["-A", "INPUT", "-p", "udp", "--dport", "546", "-j", "ACCEPT"], { family, required: false }),
            );
          }
        }
        return plan;
      }
      case "unisolate_host": {
        const plan = [];
        for (const fam of [4, 6]) {
          const t = fam === 6 ? "ip6tables" : "iptables";
          const family = fam === 6 ? "ipv6" : "ipv4";
          const snap = fam === 6 ? snapshotPath6 : snapshotPath;
          plan.push(
            step(`${t}-restore`, [], { family, inputFrom: snap }),
            step(t, ["-P", "INPUT", "ACCEPT"], { family, required: false }),
            step(t, ["-P", "OUTPUT", "ACCEPT"], { family, required: false }),
            step(t, ["-P", "FORWARD", "ACCEPT"], { family, required: false }),
          );
        }
        return plan;
      }
    }
    return null;
  }

  function buildWindows(type, p) {
    const fw = ["advfirewall", "firewall"];
    switch (type) {
      case "block_ip":
        return [
          step("netsh", [...fw, "add", "rule", `name=${WIN_BLOCK_RULE(p.ip)}`, "dir=in", "action=block", `remoteip=${p.ip}`]),
          step("netsh", [...fw, "add", "rule", `name=${WIN_BLOCK_RULE(p.ip)}`, "dir=out", "action=block", `remoteip=${p.ip}`]),
        ];
      case "unblock_ip":
        return [step("netsh", [...fw, "delete", "rule", `name=${WIN_BLOCK_RULE(p.ip)}`])];
      case "kill_process":
        return p.pid !== undefined
          ? [step("taskkill", ["/F", "/PID", String(p.pid)])]
          : [step("taskkill", ["/F", "/IM", p.processName])];
      case "disable_user":
        return [step("net", ["user", p.username, "/active:no"])];
      case "isolate_host": {
        const plan = [];
        if (!exists(snapshotPath)) {
          plan.push(step("netsh", ["advfirewall", "export", snapshotPath]));
        } else {
          // Already isolated: keep the snapshot, and drop our own rules before
          // re-adding them so a repeat does not stack duplicates.
          for (const name of WIN_ISOLATE_RULES) plan.push(step("netsh", [...fw, "delete", "rule", `name=${name}`], { required: false }));
        }
        plan.push(
          step("netsh", ["advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"]),
          step("netsh", [...fw, "add", "rule", `name=${WIN_ISOLATE_PREFIX} SIEM`, "dir=out", "action=allow", "protocol=TCP", `remoteip=${siemIp}`, `remoteport=${siemPort}`]),
          step("netsh", [...fw, "add", "rule", `name=${WIN_ISOLATE_PREFIX} SIEM-in`, "dir=in", "action=allow", "protocol=TCP", `remoteip=${siemIp}`]),
          step("netsh", [...fw, "add", "rule", `name=${WIN_ISOLATE_PREFIX} DNS`, "dir=out", "action=allow", "protocol=UDP", "remoteport=53"], { required: false }),
          step("netsh", [...fw, "add", "rule", `name=${WIN_ISOLATE_PREFIX} DHCP`, "dir=out", "action=allow", "protocol=UDP", "remoteport=67"], { required: false }),
        );
        return plan;
      }
      case "unisolate_host":
        return [
          step("netsh", ["advfirewall", "import", snapshotPath]),
          step("netsh", ["advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"], { required: false }),
        ];
    }
    return null;
  }

  // ── Execute one action end to end ────────────────────────────────────────
  /**
   * Never throws. Returns { status: 'completed'|'failed', result }.
   * result = { stdout, stderr, exitCode, message, commands, warnings? }.
   */
  function execute(action) {
    try {
      const structure = validateStructure(action);
      if (!structure.ok) {
        return fail(`structural validation failed: ${structure.reason}`);
      }
      const guard = checkGuardrails(action);
      if (!guard.ok) {
        return fail(`guardrail refused: ${guard.reason}`);
      }
      const type = action.actionType;
      // The snapshot is the "isolated by this agent" marker. Restoring without
      // one would mean feeding iptables-restore nothing, or worse, flushing a
      // ruleset this agent never changed.
      if (type === "unisolate_host" && !exists(snapshotPath)) {
        return fail(`this host is not isolated by this agent (no pre-isolation snapshot at ${snapshotPath}) — nothing was changed`);
      }
      const alreadyIsolated = type === "isolate_host" && exists(snapshotPath);

      const plan = buildCommands(action);
      if (!plan) {
        return fail(`action '${type}' is not supported on platform '${platform}'`);
      }

      const outParts = [];
      const errParts = [];
      const warnings = [];
      const skippedFamilies = new Set();
      let worstCode = 0;
      let failedRequired = null;
      for (const s of plan) {
        if (s.family && skippedFamilies.has(s.family)) continue;
        let input;
        let readError = null;
        if (s.inputFrom) {
          if (!exists(s.inputFrom)) {
            if (s.family === "ipv6") {
              // The isolate that preceded this could not touch IPv6 (no
              // ip6tables), so there is nothing of ours to undo there.
              skippedFamilies.add("ipv6");
              warnings.push(`no IPv6 snapshot at ${s.inputFrom} — the IPv6 ruleset was not changed by isolation and was left as it is`);
              continue;
            }
            return fail(`snapshot ${s.inputFrom} is missing — nothing was changed`);
          }
          try { input = String(fs.readFileSync(s.inputFrom, "utf8")); } catch (e) {
            readError = (e && e.message) || String(e);
          }
        }
        let r;
        if (readError !== null) {
          r = { code: 1, stdout: "", stderr: `cannot read ${s.inputFrom}: ${readError}` };
        } else {
          try {
            r = exec(s.file, s.args, { timeoutMs: execTimeoutMs, input });
          } catch (e) {
            r = { code: 1, stdout: "", stderr: (e && e.message) || String(e), missing: !!(e && e.code === "ENOENT") };
          }
        }
        r = r && typeof r === "object" ? r : { code: 1, stdout: "", stderr: "exec returned nothing" };
        if (r.missing && s.family === "ipv6") {
          // Degrade honestly: no ip6tables means IPv6 stays unfiltered, and the
          // result must say so rather than report a contained host.
          skippedFamilies.add("ipv6");
          warnings.push(`${s.file} is not installed — IPv6 traffic is NOT filtered on this host`);
          errParts.push(`$ ${s.display}\n${r.stderr || `${s.file}: not found`}`.trim());
          continue;
        }
        if (r.code === 0 && s.captureTo) {
          try {
            fs.writeFileSync(s.captureTo, String(r.stdout || ""), { mode: 0o600 });
            r = { code: 0, stdout: "", stderr: "" }; // the ruleset went to the file, not the result
          } catch (e) {
            r = { code: 1, stdout: "", stderr: `cannot write ${s.captureTo}: ${(e && e.message) || String(e)}` };
          }
        }
        if (r.stdout) outParts.push(`$ ${s.display}\n${r.stdout}`.trim());
        if (r.stderr) errParts.push(`$ ${s.display}\n${r.stderr}`.trim());
        if (r.code !== 0) {
          worstCode = r.code;
          if (s.required && failedRequired === null) failedRequired = s.display;
        }
      }

      const result = {
        stdout: outParts.join("\n").slice(0, 8000),
        stderr: errParts.join("\n").slice(0, 8000),
        exitCode: worstCode,
        commands: plan.map((s) => s.display),
      };
      if (warnings.length) result.warnings = warnings;
      if (failedRequired !== null) {
        result.message = `Command failed: ${failedRequired} (exit ${worstCode})`;
        return { status: "failed", result };
      }
      const notes = warnings.slice();
      if (alreadyIsolated) {
        result.alreadyIsolated = true;
        notes.unshift(`host was already isolated: the pre-isolation snapshot at ${snapshotPath} was kept and the isolation ruleset re-applied`);
      }
      if (type === "unisolate_host") {
        // The ruleset is back; the marker goes, so the next isolate takes a
        // fresh snapshot instead of finding this one and skipping it.
        for (const snap of [snapshotPath, snapshotPath6]) {
          if (!exists(snap)) continue;
          try { fs.rmSync(snap, { force: true }); }
          catch (e) { notes.push(`could not remove the snapshot ${snap}: ${(e && e.message) || String(e)} — remove it by hand or the next isolate will keep it`); }
        }
      }
      result.message = `${type} applied${notes.length ? ` — ${notes.join("; ")}` : ""}`;
      return { status: "completed", result };
    } catch (e) {
      // Absolute backstop — a bug here still reports failed, never throws.
      return fail(`unexpected error: ${(e && e.message) || String(e)}`);
    }
  }

  function fail(message) {
    log(`[active-response] ${message}`);
    return { status: "failed", result: { stdout: "", stderr: "", exitCode: null, message, commands: [] } };
  }

  return { execute, buildCommands, checkGuardrails, validateStructure, snapshotPath, snapshotPath6 };
}

// ── Defaults ──────────────────────────────────────────────────────────────────

function displayQuote(a) {
  const s = String(a);
  return /[\s"]/.test(s) || s === "" ? `"${s.replace(/"/g, '\\"')}"` : s;
}

/**
 * argv in, { code, stdout, stderr, missing } out. No shell: `file` is looked
 * up on PATH and `args` reach it exactly as given. `missing` is set when the
 * binary itself is absent (ENOENT), which isolate_host uses to degrade to IPv4
 * only when ip6tables is not installed.
 */
function defaultExec(file, args, opts = {}) {
  const o = {
    encoding: "utf8",
    timeout: opts.timeoutMs > 0 ? opts.timeoutMs : 15_000,
    maxBuffer: 4 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  };
  if (opts.input !== undefined && opts.input !== null) o.input = String(opts.input);
  try {
    const stdout = execFileSync(file, args || [], o);
    return { code: 0, stdout: String(stdout || ""), stderr: "" };
  } catch (e) {
    const missing = !!(e && e.code === "ENOENT");
    return {
      code: typeof e.status === "number" ? e.status : (missing ? 127 : 1),
      stdout: e && typeof e.stdout === "string" ? e.stdout : (e && e.stdout ? String(e.stdout) : ""),
      stderr: e && typeof e.stderr === "string" && e.stderr ? e.stderr : (e && e.stderr ? String(e.stderr) : (e && e.message) || ""),
      missing,
    };
  }
}

function safeUser() {
  try { return os.userInfo().username || ""; } catch { return ""; }
}

module.exports = {
  createActions,
  ACTION_TYPES,
  PROTECTED_USERS,
  // Pure helpers exported for unit tests
  isValidIp,
  isLoopbackIp,
  isSafeName,
  ipv6SnapshotPath,
  validateStructure,
  // Ed25519 action verification (the agent core calls this before dispatch).
  canonicalizeParams,
  canonicalActionPayload,
  verifyActionEd25519,
  // Version 2 (binds the command's id and expiry) — actions AND live queries —
  // and the ledger that keeps one id from running twice.
  COMMAND_SIG_V2,
  canonicalCommandPayloadV2,
  verifyCommandV2,
  createCommandLedger,
  // Ed25519 config-document verification (the agent core calls this before
  // applying what GET /api/agents/config returned).
  canonicalConfigJson,
  canonicalConfigPayload,
  configUpdatedAtMs,
  verifyConfigEd25519,
};
