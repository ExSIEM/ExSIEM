/**
 * ExSIEM Historical Reparse / Backfill
 *
 * Re-runs the CURRENT parser chain over already-stored raw log text and repairs
 * the extracted fields IN PLACE. The payoff for all the parsing work: when a
 * parser is fixed, a shadowing collision resolved, or a dead vendor parser
 * wired in, the improvement can be applied RETROACTIVELY to logs already
 * ingested — a capability most SIEMs lack (their historical index is frozen at
 * ingest-time parse quality).
 *
 * Safe by construction:
 *   - Dry-run by DEFAULT (apply=false): reports how many rows WOULD change and
 *     the before/after parser distribution, changing nothing.
 *   - Updates rows IN PLACE by id (never re-ingests — no duplication, timestamps
 *     and ids preserved).
 *   - Tenant-scoped and bounded (hard row cap per call).
 *   - Only writes fields the reparse actually improved; a row whose reparse is
 *     identical is skipped.
 *
 * Source of raw text, in priority order: rawPayload.rawLine / rawPayload.raw
 * (the original line, hot tier) → the stored `message`. Reparsing `message`
 * still helps: many vendor parsers match on the message body, so a newly-wired
 * parser can recognize a line that previously fell to a generic parse.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { securityLogs } from "@shared/schema";
import { and, eq, gte, lte, sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { parseLogLine } from "./logParsers";
import { normalizeParsedLine } from "./logNormalizer";
import { clickhouse } from "./clickhouseClient";

const log = createChildLogger("reparse");

const MAX_ROWS = parseInt(process.env.REPARSE_MAX_ROWS ?? "50000", 10);
// ClickHouse mutations are far heavier than a PG UPDATE (one background merge
// per ALTER), so the CH apply path is capped much lower than the read/report
// path. Reporting (dry-run) over CH is cheap and unbounded up to MAX_ROWS.
const CH_APPLY_MAX = parseInt(process.env.REPARSE_CH_APPLY_MAX ?? "2000", 10);

export interface ReparseOptions {
  since?: Date;
  until?: Date;
  limit?: number;
  apply?: boolean;      // false (default) = dry run
}

export interface ReparseFieldChange {
  id: string;
  field: string;
  before: unknown;
  after: unknown;
}

export interface ReparseResult {
  scanned: number;
  changed: number;         // rows whose reparse differs from what's stored
  applied: number;         // rows actually updated (apply mode only)
  dryRun: boolean;
  parserBefore: Record<string, number>;
  parserAfter: Record<string, number>;
  sampleChanges: ReparseFieldChange[]; // up to 20, for operator review
}

// The fields the reparse can repair. `category`/`level`/`message` are re-derived
// too but only OVERWRITE when the reparse produced a NON-generic result — a
// reparse must never DOWNGRADE a good stored parse to a generic one (e.g. if a
// row's raw text is missing and only the generic message remains).
const GENERIC_PARSERS = new Set(["raw", "json", "unknown", "empty", "syslog", "kv", "keyvalue", "kv-generic", "error"]);

// What the patch below is allowed to correct, and what it deliberately is not.
//
// It used to carry only sourceIp/destinationIp/port/protocol/action/user/
// category, so a reparse that reported "applied" still left the row's LEVEL,
// IOCS, MESSAGE and event TIMESTAMP exactly as the buggy parser had written
// them: a rule keyed on level=error could not see a row the fixed parser now
// classifies as an error, an IOC the fixed parser extracts stayed out of
// security_logs.iocs (threat-intel and detection pivot on that column, not on a
// LIKE over message), and a row the old parser stamped with INGEST time stayed
// in the wrong bucket for every time-windowed query and rule.
//
// Deliberately NOT written back:
//   - `source` — the operator-declared source identity, and the parser-affinity
//     key; a parser is not entitled to rename the log source it was handed.
//   - `threatScore` — produced by ingestThreatScoring, not by the parser chain.
//     The reparse holds no value for it, so it must not invent one.
//   - severity / risk score / signature id — no column on either tier. They live
//     inside `normalized_payload` (event.severity, event.risk_score, rule.id),
//     which the patch already rewrites in full from the fresh parse.
//   - hostname / application. Postgres security_logs has no such columns;
//     `parsed.hostname` reaches normalized_payload as host.name / host.hostname
//     (normalizeParsedLine emits both), and `parsed.application` reaches it
//     nowhere at all — nothing in logNormalizer reads that field. ClickHouse DOES
//     have `hostname String` and `application LowCardinality(String)`, but its
//     ingest path does not fill them from the parse: batchLogWriter's
//     toClickHouseRow writes `hostname: log.source` and never writes
//     `application`. Repairing them here would make one column mean two different
//     things depending on whether a row happened to be reparsed, and an analyst
//     filtering `hostname=` would get the reparsed subset while believing they
//     had the whole set. Converging those two columns is an ingest-side change.
//   - deviceVendor / deviceProduct, raised in the original review. There is no
//     such normalized field to repair: neither name appears in logNormalizer at
//     all, and the single hit anywhere under server/ is pack18-pingone.ts reading
//     `obj.deviceVendor` off an ArcSight-shaped INPUT record. A reparse cannot
//     write a field the normalizer does not produce.

// security_logs.level is enum-typed in the schema, and the level facet, the
// level filters and idx_security_logs_tenant_level_ts all key on these four
// values. A parser may return something outside them ("critical", "notice"); at
// ingest that is stored as-is because there is nothing to lose, but a reparse
// that rewrote a row's level to an off-enum value would take that row OUT of
// the filters that can currently see it. Correct level only within the set.
const LEVELS = new Set(["error", "warn", "info", "debug"]);

// A parser that finds no time in the record stamps `new Date()` (see the
// timestamp backfill at the end of parseLogLine). During a reparse that clock
// reads REPARSE time, not event time — writing it back would move the row from
// when it happened to when we re-read it, silently rewriting the answer to
// every time-window query and every rule window the row participates in. Treat
// a stamp landing within this window of the parse call as "no event time
// recovered" and keep what is stored; parseLogLine itself uses the same near-now
// test to recognise its own fallback (1s in the backfill, 2s in
// _preferEnvelopeTs), widened here only to cover the parse call's own duration.
const TS_FALLBACK_WINDOW_MS = 2000;

function recoveredEventTime(parsed: { timestamp?: Date | string }, parsedAtMs: number): Date | undefined {
  const raw = parsed?.timestamp;
  if (raw == null) return undefined;
  const d = raw instanceof Date ? raw : new Date(raw as any);
  const t = d.getTime();
  if (!Number.isFinite(t)) return undefined;
  return Math.abs(t - parsedAtMs) <= TS_FALLBACK_WINDOW_MS ? undefined : d;
}

// The parser-affinity hint key (logParsers' per-source memo). NUL-joined, the
// shape every other caller uses — logGate `${tenantId}\u0000${source}`, the
// syslog worker `${ip}\u0000${host}\u0000${app}` — and no field may contain a
// NUL, so two different (tenant, source) pairs can never collapse into one key.
// The two reparse backends built this string separately and the ClickHouse one
// joined with a SPACE, so the same source reparsed over CH addressed a different
// memo slot than the same source reparsed over PG, and than the ingest path that
// filled the memo in the first place — the affinity hint never hit there at all.
// One constructor, both callers.
function parserSourceKey(tenantId: string, source: string | null | undefined): string {
  return `${tenantId}\u0000${source ?? ""}`;
}

// The raw text to reparse, plus WHERE it came from. `fromPayload` is load-bearing:
// when the only surviving copy of the line is the stored `message`, the reparse
// must not overwrite `message` (see the message guard in reparseSecurityLogs).
function rawTextOf(row: { message: string; rawPayload: any }): { text: string; fromPayload: boolean } {
  const rp = row.rawPayload;
  if (rp && typeof rp === "object") {
    if (typeof rp.rawLine === "string" && rp.rawLine) return { text: rp.rawLine, fromPayload: true };
    if (typeof rp.raw === "string" && rp.raw) return { text: rp.raw, fromPayload: true };
    if (typeof rp.originalMessage === "string" && rp.originalMessage) return { text: rp.originalMessage, fromPayload: true };
  }
  return { text: row.message ?? "", fromPayload: false };
}

/**
 * Reparse stored security_logs for a tenant. Dry-run by default.
 */
export async function reparseSecurityLogs(tenantId: string, opts: ReparseOptions = {}): Promise<ReparseResult> {
  const apply = opts.apply === true;
  const limit = Math.max(1, Math.min(opts.limit ?? 1000, MAX_ROWS));

  const conds = [eq(securityLogs.tenantId, tenantId)];
  if (opts.since) conds.push(gte(securityLogs.timestamp, opts.since));
  if (opts.until) conds.push(lte(securityLogs.timestamp, opts.until));

  const rows = await db.select({
    id: securityLogs.id,
    // timestamp/level/iocs are selected because the patch can now repair them —
    // without the stored value there is nothing to diff against, and a blind
    // write would report every row as changed.
    timestamp: securityLogs.timestamp,
    level: securityLogs.level,
    iocs: securityLogs.iocs,
    message: securityLogs.message,
    source: securityLogs.source,
    sourceIp: securityLogs.sourceIp,
    destinationIp: securityLogs.destinationIp,
    port: securityLogs.port,
    protocol: securityLogs.protocol,
    action: securityLogs.action,
    user: securityLogs.user,
    category: securityLogs.category,
    rawPayload: securityLogs.rawPayload,
  }).from(securityLogs).where(and(...conds)).limit(limit);

  const result: ReparseResult = {
    scanned: 0, changed: 0, applied: 0, dryRun: !apply,
    parserBefore: {}, parserAfter: {}, sampleChanges: [],
  };

  for (const row of rows) {
    result.scanned++;
    const raw = rawTextOf(row as any);
    const rawText = raw.text;
    if (!rawText) continue;

    const before = ((row.rawPayload as any)?.parserUsed ?? "unknown") as string;
    result.parserBefore[before] = (result.parserBefore[before] ?? 0) + 1;

    // Read the clock BEFORE the parse: recoveredEventTime() tells a real event
    // time apart from the parser's new Date() fallback by how close the result
    // lands to this instant, so the reference point has to be taken here.
    const parsedAtMs = Date.now();
    const { parsed, after, changes, corrections } = scoreReparse(rawText, tenantId, row.source ?? "", {
      sourceIp: row.sourceIp, destinationIp: row.destinationIp, port: row.port,
      protocol: row.protocol, action: row.action, user: row.user, category: row.category,
      level: row.level, message: row.message,
      parserBefore: before, rawIsStoredMessage: !raw.fromPayload,
    });
    result.parserAfter[after] = (result.parserAfter[after] ?? 0) + 1;

    // Never DOWNGRADE: if the stored parse was a real vendor parser and the
    // reparse is generic, leave the row alone (raw text may have been lost).
    const wasSpecific = !GENERIC_PARSERS.has(before);
    const nowGeneric = GENERIC_PARSERS.has(after);
    if (wasSpecific && nowGeneric) continue;

    // Corrections only the POSTGRES tier can store, scored on top of the columns
    // scoreReparse scores for both backends. `level`, `message` and `category`
    // are NOT in this group — ClickHouse has all three as ordinary mutable
    // columns, so they moved into the shared scorer and both tiers now repair the
    // same set. Splitting them was how a fixed parser came to produce two
    // different histories: reparse a tenant on PG and its rows got the corrected
    // level, reparse the same tenant on the CH tier and they kept the buggy
    // parser's, so a level-keyed rule matched or missed depending only on which
    // store the tenant's history happened to live in.
    //
    // What genuinely cannot cross to ClickHouse:
    //   - `iocs` and `normalizedPayload` — no such column exists there. The CH
    //     security_logs columns are id, tenant_id, timestamp, source, level,
    //     category, message, source_ip, dest_ip, port, protocol, action, user,
    //     hostname, application, raw_line, parser_used and five ai_* columns
    //     (clickhouseClient.initSchema).
    //   - `timestamp` — the column exists, but it is CH's partition key and part
    //     of its sort key, and the server refuses to mutate it: an ALTER TABLE
    //     security_logs UPDATE on it returns "Code: 420 … Cannot UPDATE key
    //     column `timestamp` (CANNOT_UPDATE_COLUMN)".
    // Keeping these three out of the shared scorer is what stops a CH dry-run
    // from counting rows as `changed` that the CH apply can never write —
    // `changed` is the number an operator reads to decide whether to run the
    // apply, so inflating it there would be lying to that decision.

    // IOCs. A reparse must be able to CLEAR this column, not only overwrite it.
    // A row whose stored IOC is a FABRICATION — a truncated URL a buggy parser
    // emitted, say — keeps it forever if an empty fresh result is read as
    // "nothing to say": threat-intel matching and the IOC pivot keep pointing an
    // analyst at an indicator that was never in the log. Clearing is only sound
    // when the reparse read the ORIGINAL line: extraction runs over the parse's
    // `message`, so an empty result off the stored message (rawTextOf's lossy
    // fallback) is absence of evidence, not evidence of absence, and deleting on
    // it would destroy real indicators.
    const parsedIocs: string[] = parsed && Array.isArray(parsed.iocs) ? (parsed.iocs as string[]) : [];
    const storedIocs: string[] = Array.isArray(row.iocs) ? (row.iocs as string[]) : [];
    const iocsDiffer = parsedIocs.length !== storedIocs.length || parsedIocs.some((v, i) => v !== storedIocs[i]);
    const iocs = parsed && iocsDiffer && (parsedIocs.length > 0 || raw.fromPayload) ? parsedIocs : undefined;
    if (iocs) changes.push(["iocs", storedIocs, iocs]);

    // Event time, only when the reparse actually recovered one from the record.
    const eventTime = parsed ? recoveredEventTime(parsed, parsedAtMs) : undefined;
    const storedTime = row.timestamp instanceof Date ? row.timestamp : (row.timestamp ? new Date(row.timestamp as any) : null);
    const tsCorrection = eventTime && (!storedTime || isNaN(storedTime.getTime()) || storedTime.getTime() !== eventTime.getTime())
      ? eventTime : undefined;
    if (tsCorrection) changes.push(["timestamp", storedTime?.toISOString() ?? null, tsCorrection.toISOString()]);

    if (changes.length === 0 || !parsed) continue;
    result.changed++;
    for (const [field, b, a] of changes) {
      if (result.sampleChanges.length < 20) result.sampleChanges.push({ id: row.id, field, before: b, after: a });
    }

    if (apply) {
      const normalized = normalizeParsedLine(parsed as any, undefined, rawText);
      const patch: Record<string, unknown> = {
        // Only set columns the reparse actually improved; leave others intact.
        ...(parsed.sourceIp != null && parsed.sourceIp !== "" ? { sourceIp: parsed.sourceIp } : {}),
        ...(parsed.destinationIp != null && parsed.destinationIp !== "" ? { destinationIp: parsed.destinationIp } : {}),
        ...(parsed.port != null ? { port: parsed.port } : {}),
        ...(parsed.protocol != null && parsed.protocol !== "" ? { protocol: parsed.protocol } : {}),
        ...(parsed.action != null && parsed.action !== "" ? { action: parsed.action } : {}),
        ...(parsed.user != null && parsed.user !== "" ? { user: parsed.user } : {}),
        // The detection-facing columns the patch used to omit, so a reparse no
        // longer leaves rules keyed on level, IOC pivots and every time-window
        // query reading the buggy parser's values. Each is set only when the
        // scorer accepted it (see the guards in scoreReparse and above); an
        // absent correction leaves the stored column untouched rather than
        // guessing at one. `iocs` is the one field allowed to be written EMPTY —
        // that is the clear-a-fabrication case, and `[]` is truthy here.
        ...(corrections.category ? { category: corrections.category } : {}),
        ...(corrections.level ? { level: corrections.level } : {}),
        ...(corrections.message ? { message: corrections.message } : {}),
        ...(iocs ? { iocs } : {}),
        ...(tsCorrection ? { timestamp: tsCorrection } : {}),
        ...(normalized ? { normalizedPayload: normalized as any } : {}),
        // Stamp the new parser + a reparse marker into rawPayload so the change
        // is auditable and a re-run is idempotent.
        rawPayload: {
          ...((row.rawPayload as any) ?? {}),
          parserUsed: after,
          reparsedAt: new Date().toISOString(),
        },
      };
      try {
        await db.update(securityLogs).set(patch as any).where(eq(securityLogs.id, row.id));
        result.applied++;
      } catch (err: any) {
        // security_logs is converted to a TimescaleDB hypertable partitioned on
        // `timestamp` (timescaledbSetup), and chunks older than a day are
        // compressed. Moving a row's time outside its chunk's range is refused
        // by that chunk's CHECK constraint — and that rejection takes the WHOLE
        // patch with it, so a row would lose its source-IP/user/action repairs
        // too, over a column that is not even the point of the reparse. Retry
        // once without the event-time correction, and say what was dropped.
        if (tsCorrection) {
          delete patch.timestamp;
          try {
            await db.update(securityLogs).set(patch as any).where(eq(securityLogs.id, row.id));
            result.applied++;
            log.warn(`Reparse kept the stored timestamp for row ${row.id}: the event-time correction was rejected (${err?.message ?? String(err)}); the field repairs were applied`);
          } catch (err2: any) {
            log.warn(`Reparse update failed for row ${row.id}: ${err2?.message ?? String(err2)}`);
          }
        } else {
          log.warn(`Reparse update failed for row ${row.id}: ${err?.message ?? String(err)}`);
        }
      }
    }
  }

  log.info(`Reparse ${apply ? "applied" : "dry-run"} for tenant ${tenantId}: scanned=${result.scanned} changed=${result.changed} applied=${result.applied}`);
  return result;
}

// The corrections whose write policy is identical on both backends, so both
// backends get them from one place. `undefined` means "the scorer refused this
// one" — a caller must leave the stored column alone, not blank it.
interface SharedCorrections { level?: string; message?: string; category?: string }

// Shared diff logic: given the raw text and the stored fields, run the current
// parser and return { after, changes, downgrade, corrections }. Extracted so the
// PG and CH paths score identically — and BOTH now call it. The PG path used to
// carry its own copy of this loop, which is how the two ended up building the
// parser source key with different separators; the copy is gone. Postgres then
// appends only what its tier can store and ClickHouse's cannot (iocs, the
// normalized payload, the event timestamp) — see the field policy declared
// just under GENERIC_PARSERS.
function scoreReparse(
  rawText: string,
  tenantId: string,
  source: string,
  stored: {
    sourceIp?: any; destinationIp?: any; port?: any; protocol?: any; action?: any; user?: any;
    category?: any; level?: any; message?: any;
    parserBefore: string;
    // TRUE when `rawText` IS the row's stored message — the last-resort fallback
    // both backends take when no copy of the original line survived. Gates the
    // `message` correction below.
    rawIsStoredMessage: boolean;
  },
): {
  parsed: ReturnType<typeof parseLogLine> | null; after: string;
  changes: Array<[string, unknown, unknown]>; downgrade: boolean; corrections: SharedCorrections;
} {
  let parsed;
  try {
    parsed = parseLogLine(rawText, tenantId, parserSourceKey(tenantId, source));
  } catch {
    return { parsed: null, after: stored.parserBefore, changes: [], downgrade: false, corrections: {} };
  }
  const after = parsed.parserUsed ?? "unknown";
  const nowGeneric = GENERIC_PARSERS.has(after);
  const downgrade = !GENERIC_PARSERS.has(stored.parserBefore) && nowGeneric;
  const changes: Array<[string, unknown, unknown]> = [];
  const cmp = (field: string, s: unknown, n: unknown) => {
    if (n != null && n !== "" && String(n) !== String(s ?? "")) changes.push([field, s, n]);
  };
  cmp("sourceIp", stored.sourceIp, parsed.sourceIp);
  cmp("destinationIp", stored.destinationIp, parsed.destinationIp);
  cmp("port", stored.port, parsed.port);
  cmp("protocol", stored.protocol, parsed.protocol);
  cmp("action", stored.action, parsed.action);
  cmp("user", stored.user, parsed.user);

  // category / level / message share one no-downgrade rule: a GENERIC parse says
  // nothing about the event — `raw` returns category "raw", level "info" and the
  // input line verbatim as the message, `json` returns category "application" and
  // level "info" — so letting one write these back would replace a vendor
  // parser's classification with a placeholder. Deciding them here, rather than
  // at each call site, is also what keeps the dry-run honest: `changes` is built
  // from the SAME values the apply writes, so a field can no longer be counted as
  // changed and then quietly not written.
  const corrections: SharedCorrections = {};
  if (!nowGeneric) {
    if (parsed.category) corrections.category = parsed.category;
    if (typeof parsed.level === "string" && LEVELS.has(parsed.level)) corrections.level = parsed.level;
    // `message` only when a copy of the original line survives elsewhere. Where
    // the stored message IS the only copy of the raw text, replacing it with the
    // parser's rendering throws away the input the NEXT reparse has to read: the
    // repair stops being repeatable and each run degrades the row further.
    if (!stored.rawIsStoredMessage && parsed.message) corrections.message = parsed.message;
  }
  cmp("category", stored.category, corrections.category);
  cmp("level", stored.level, corrections.level);
  cmp("message", stored.message, corrections.message);
  if (after !== stored.parserBefore) changes.push(["parserUsed", stored.parserBefore, after]);
  return { parsed, after, changes, downgrade, corrections };
}

/**
 * Reparse stored ClickHouse rows (the at-scale event store). Same safety rules
 * as the PG path: dry-run by default, in-place by id, never downgrade a good
 * vendor parse. CH mutations are heavy, so the APPLY count is capped at
 * REPARSE_CH_APPLY_MAX (reporting is unbounded up to REPARSE_MAX_ROWS).
 */
export async function reparseClickHouse(tenantId: string, opts: ReparseOptions = {}): Promise<ReparseResult> {
  const apply = opts.apply === true;
  const limit = Math.max(1, Math.min(opts.limit ?? 1000, MAX_ROWS));
  const result: ReparseResult = {
    scanned: 0, changed: 0, applied: 0, dryRun: !apply,
    parserBefore: {}, parserAfter: {}, sampleChanges: [],
  };
  if (!clickhouse.isEnabled) {
    log.warn("reparseClickHouse called but ClickHouse is not enabled");
    return result;
  }

  const rows = await clickhouse.selectForReparse({ tenantId, since: opts.since, until: opts.until, limit });

  for (const row of rows) {
    result.scanned++;
    // CH raw text: raw_line is JSON.stringify(rawPayload) on the dual-write path,
    // or the original line on the go-processor path. Try to unwrap a JSON
    // rawLine; else use raw_line as-is; else the message.
    let rawText = row.raw_line || row.message || "";
    // Whether we fell through to the stored message, which is the CH twin of
    // rawTextOf's fallback on the PG side: it gates the `message` correction so a
    // reparse cannot consume the only surviving copy of the line.
    const rawIsStoredMessage = !row.raw_line;
    if (rawText.startsWith("{")) {
      try { const o = JSON.parse(rawText); if (typeof o.rawLine === "string" && o.rawLine) rawText = o.rawLine; } catch { /* keep as-is */ }
    }
    if (!rawText) continue;

    const before = row.parser_used || "unknown";
    result.parserBefore[before] = (result.parserBefore[before] ?? 0) + 1;

    const { parsed, after, changes, downgrade, corrections } = scoreReparse(rawText, tenantId, row.source, {
      sourceIp: row.source_ip, destinationIp: row.dest_ip, port: row.port, protocol: row.protocol,
      action: row.action, user: row.user, category: row.category,
      level: row.level, message: row.message,
      parserBefore: before, rawIsStoredMessage,
    });
    result.parserAfter[after] = (result.parserAfter[after] ?? 0) + 1;
    if (downgrade || changes.length === 0 || !parsed) continue;

    result.changed++;
    for (const [field, b, a] of changes) {
      if (result.sampleChanges.length < 20) result.sampleChanges.push({ id: row.id, field, before: b, after: a });
    }

    if (apply && result.applied < CH_APPLY_MAX) {
      try {
        await clickhouse.applyReparseRow(row.id, tenantId, {
          source_ip: parsed.sourceIp, dest_ip: parsed.destinationIp,
          port: typeof parsed.port === "number" ? parsed.port : undefined,
          protocol: parsed.protocol, action: parsed.action, user: parsed.user,
          // The same corrections the PG patch writes, from the same scorer, so a
          // tenant's history reads the same after a reparse whichever tier it
          // lives on. `iocs` is absent because this table has no such column and
          // `timestamp` because ClickHouse refuses to mutate a key column; both
          // are spelled out in reparseSecurityLogs, where they are applied.
          category: corrections.category, level: corrections.level, message: corrections.message,
          parser_used: after,
        });
        result.applied++;
      } catch (err: any) {
        log.warn(`CH reparse update failed for row ${row.id}: ${err?.message ?? String(err)}`);
      }
    }
  }

  log.info(`CH reparse ${apply ? "applied" : "dry-run"} for tenant ${tenantId}: scanned=${result.scanned} changed=${result.changed} applied=${result.applied} (cap ${CH_APPLY_MAX})`);
  return result;
}
