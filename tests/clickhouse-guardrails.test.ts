/**
 * ClickHouse guardrails: the search predicate must mean what it says, and no
 * read may escape the per-query cost limits.
 *
 * Both properties fail INVISIBLY, which is why they get a test rather than a
 * comment:
 *
 *   • A LIKE pattern built without escaping still returns rows. It returns the
 *     WRONG rows, and looks exactly like a search that found different things.
 *     An analyst searching `user_name` silently gets `username` too; searching
 *     `%` returns the tenant's entire retention window.
 *   • A query issued without the cost limits still works — right up until the
 *     day several analysts run broad searches at once and the tier holding every
 *     log the company owns stops answering. The failure appears under incident
 *     load, which is the worst possible time to discover it.
 *
 * Run:
 *   npx tsx tests/clickhouse-guardrails.test.ts
 */
import { readFileSync, existsSync } from "fs";
import { dirname, join } from "path";
import { fileURLToPath } from "url";
import { escapeLikeNeedle, messageContainsPredicate } from "../server/clickhouseClient";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; fails.push(msg); console.log("  ❌ " + msg); } }

const here = dirname(fileURLToPath(import.meta.url));
const src = readFileSync(join(here, "..", "server", "clickhouseClient.ts"), "utf8");

// ── LIKE escaping ───────────────────────────────────────────────────────────
// ClickHouse LIKE: `%` = any sequence, `_` = any single char, `\` escapes.
ok(escapeLikeNeedle("plain") === "plain", "an ordinary needle is unchanged");
ok(escapeLikeNeedle("100%") === "100\\%",
  "a literal % is escaped — unescaped it is a wildcard, and a search for \"100%\" would match anything starting 100");
ok(escapeLikeNeedle("user_name") === "user\\_name",
  "a literal _ is escaped — unescaped it matches any single character, so user_name would also match username");
ok(escapeLikeNeedle("C:\\Windows") === "C:\\\\Windows",
  "a literal backslash is escaped — Windows paths are routine in security logs");
ok(escapeLikeNeedle("%") === "\\%",
  "a bare % is escaped rather than becoming match-everything: that one is a whole-tenant scan AND a wrong answer");

// Order matters: backslash must be escaped before the characters we introduce.
ok(escapeLikeNeedle("a\\%b") === "a\\\\\\%b",
  "backslash is escaped FIRST — escaping % first would then double-escape the backslash we just added and change the meaning");

// ── The predicate as a whole ────────────────────────────────────────────────
const p = messageContainsPredicate("Failed Password");
ok(p.sql === "lowerUTF8(message) LIKE {search:String}",
  "the predicate is a bound-parameter LIKE — the needle never reaches the SQL text, so it cannot be injected");
ok(p.param === "%failed password%",
  "the needle is lowercased and wrapped for a substring match, preserving the case-insensitive `contains` semantics the old positionCaseInsensitive had");

const tricky = messageContainsPredicate("50%_off\\x");
ok(tricky.param === "%50\\%\\_off\\\\x%",
  "a needle full of LIKE metacharacters is fully escaped inside the wrapping wildcards");

ok(messageContainsPredicate("").param === "%%",
  "an empty needle degenerates to match-all rather than throwing — callers gate on opts.search being non-empty");

// ── The index must be declared on the SAME expression the predicate uses ────
// This is the whole reason the swap is worth anything: ClickHouse only considers
// a skip index when the query expression matches the index expression. A
// mismatch here does not fail — it silently reverts to a full scan.
ok(/INDEX idx_message_lower lowerUTF8\(message\) TYPE ngrambf_v1/.test(src),
  "the search index is declared on lowerUTF8(message), matching the predicate exactly — a mismatch silently degrades to a full scan with no error");
const codeOnly = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "").replace(/^\s*--.*$/gm, "");
ok(!/TYPE tokenbf_v1/.test(codeOnly),
  "the tokenbf_v1 index is gone: no predicate in this codebase could use it, so it was write amplification on every insert for zero reads");
ok(/DROP INDEX IF EXISTS idx_message\b/.test(src),
  "…and an already-created table has it dropped, or existing deployments keep paying for it forever");
ok(/ADD INDEX IF NOT EXISTS idx_message_lower/.test(src),
  "…and gains the new one");
ok(!/positionCaseInsensitive/.test(codeOnly),
  "no live code path still uses positionCaseInsensitive — one straggler would be an unindexable full scan hiding behind an indexed sibling");

// ── Every read carries the cost limits ──────────────────────────────────────
for (const setting of [
  "max_execution_time",
  "cancel_http_readonly_queries_on_client_close",
  "max_memory_usage",
  "max_bytes_before_external_group_by",
]) {
  ok(new RegExp(setting).test(src), `read guard ${setting} is set`);
}

// The guards are worthless if a call site can bypass them, so every read must go
// through the wrapper. `this.client.query(` outside the wrapper is the bypass.
const bodyWithoutComments = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
const directReads = (bodyWithoutComments.match(/this\.client\.query\(/g) ?? []).length;
ok(directReads === 0,
  `no read bypasses the guard wrapper (found ${directReads} direct this.client.query calls) — a bypassed read is an unbounded query nobody notices until it is the one that saturates the cluster`);
ok(/private read\(/.test(src) && /this\.client!\.query\(/.test(src),
  "…the wrapper itself is the single place that touches the raw client");

// DDL and maintenance must NOT inherit a 30-second cap: OPTIMIZE, MATERIALIZE
// and TTL reconciles legitimately run for minutes, and killing them looks like
// corruption.
ok(/command\(\{/.test(src),
  "maintenance still goes through command(), which the read guards deliberately do not touch");
const guardBlock = src.slice(src.indexOf("const CH_READ_SETTINGS"), src.indexOf("class ClickHouseService"));
ok(!/command/.test(guardBlock),
  "…and the guard definition does not reach commands");

// ── The bootstrap SQL and the code DDL must define the SAME table ───────────
// Both use CREATE TABLE IF NOT EXISTS, so they never conflict — whichever runs
// first wins and the other silently does nothing. A divergence therefore does
// not error; it makes the physical layout of the product's largest table depend
// on whether a Go ingest node or the Node app booted first. This diffs the
// properties that actually change the physical table.
const bootstrap = readFileSync(join(here, "..", "clickhouse", "001_init.sql"), "utf8");
const sqlNoComments = bootstrap.replace(/^\s*--.*$/gm, "");

const norm = (x: string) => x.replace(/\s+/g, " ").trim();
const codeOrderBy = (src.match(/ORDER BY \((tenant_id[^)]*)\)/) ?? [])[1];
const sqlOrderBy  = (sqlNoComments.match(/ORDER BY \((tenant_id, timestamp[^)]*)\)/) ?? [])[1];
ok(!!codeOrderBy && !!sqlOrderBy && norm(codeOrderBy) === norm(sqlOrderBy),
  `security_logs ORDER BY matches in both definitions (code: ${codeOrderBy}, sql: ${sqlOrderBy}) — the sort key is the single most consequential physical property, and a mismatch is decided by boot order`);

// Match against comment-stripped code, exactly as the SQL side already does:
// a // comment in clickhouseClient.ts that *mentions* "PARTITION BY …" would
// otherwise be the first match and compare comment prose against the real DDL.
const srcNoComments = src.replace(/^\s*\/\/.*$/gm, "");
const codePartition = (srcNoComments.match(/PARTITION BY ([^\n]+)/) ?? [])[1];
const sqlPartition  = (sqlNoComments.match(/PARTITION BY ([^\n]+)/) ?? [])[1];
ok(!!codePartition && !!sqlPartition && norm(codePartition) === norm(sqlPartition),
  "…and so does PARTITION BY");

for (const idx of ["idx_source_ip", "idx_message_lower", "idx_source"]) {
  ok(sqlNoComments.includes(idx), `bootstrap SQL declares ${idx}, matching the code's index set`);
}
ok(!/tokenbf_v1/.test(sqlNoComments),
  "…and no longer declares a tokenbf_v1 the query layer cannot use");
ok(/raw_line[^\n]*ZSTD\(3\)/.test(sqlNoComments),
  "raw_line uses the same codec in both — a differing codec silently changes compression ratio and CPU per insert depending on who created the table");
ok(/tenant_id\s+String,/.test(sqlNoComments),
  "tenant_id has the same type in both — it is the leading sort key, so a LowCardinality/String mismatch changes the index layout");

// ── Ingest path: the write side must not amplify its own failures ───────────
const writer = readFileSync(join(here, "..", "server", "batchLogWriter.ts"), "utf8");
const indexTs = readFileSync(join(here, "..", "server", "index.ts"), "utf8");
const classifier = readFileSync(join(here, "..", "server", "aiStreamClassifier.ts"), "utf8");

// One flush per lane. The critical lane ticks every 10ms and flush() awaits two
// databases; without a guard, slowness stacks concurrency onto the thing that is
// already slow.
ok(/if \(lane\.flushing\) \{ lane\.skippedTicks\+\+; return; \}/.test(writer),
  "a lane skips its tick while its own flush is still running — otherwise a slow database is answered with MORE concurrent writes, which is a feedback loop, not backpressure");
ok(/lane\.flushing = true;[\s\S]{0,400}finally \{[\s\S]{0,120}lane\.flushing = false;/.test(writer),
  "…and the flag is cleared in a finally, so one thrown flush cannot wedge the lane forever");
ok(/flushSkippedTicks/.test(writer),
  "…and skipped ticks are reported, because a silently skipping lane looks exactly like a healthy idle one");

// Spool replay must reach ClickHouse. Postgres-only replay silently loses the
// raw line for every event that was in flight during a crash.
ok(/toClickHouseRow/.test(writer) && /export function toClickHouseRow/.test(writer),
  "the entry -> ClickHouse row mapping is extracted, so every writer shares one shape");
// Scope the three claims below to the body of replayFromSpoolDualWrite itself,
// rather than to the whole file: matching file-wide is how this repository once
// shipped an assertion that still passed after the behaviour it pinned had been
// deleted. Within that body the pins are on BEHAVIOUR — a ClickHouse insert
// happens, Postgres is written first, and the rows excluded from the CH leg are
// excluded — not on the exact spelling of the expression, which has since grown
// dedup tokens and per-group loss accounting.
const dualWriteBody = (writer.match(/async replayFromSpoolDualWrite\([\s\S]*?\n  \}/) ?? [""])[0];
ok(dualWriteBody.length > 0, "replayFromSpoolDualWrite exists and its body was located for the checks below");
ok(/clickhouse\.insertLogs\([^;]*toClickHouseRow\(/.test(dualWriteBody),
  "the canonical replay writer DUAL-writes: replaying only into Postgres left every spooled event permanently absent from the raw store of record — i.e. exactly the events in flight during a crash");
ok(dualWriteBody.indexOf("createSecurityLogBatch(logs, { idempotent: true })") >= 0 &&
   dualWriteBody.indexOf("createSecurityLogBatch(logs, { idempotent: true })") < dualWriteBody.indexOf("clickhouse.insertLogs("),
  "…with the durable Postgres write FIRST, so a ClickHouse outage cannot stall the spool drain or replay a batch forever");
ok(/logs\.filter\(\(l: any\) => l\._pgOnly !== true/.test(dualWriteBody),
  "…and _pgOnly retries are excluded from the ClickHouse leg — their rows are already in CH, and MergeTree has no id dedup, so re-inserting them duplicates rows permanently");
ok(/_chStored !== true/.test(dualWriteBody),
  "…as are rows already stored in ClickHouse before they were spilled: a replay can run hours later, past the engine's dedup window, so the token cannot be trusted for them");
ok(/replayFromSpoolDualWrite\(\)/.test(indexTs),
  "boot replay (index.ts) uses the canonical dual-write replay");
const capacityMonitorSrc = readFileSync(join(here, "..", "server", "capacityMonitor.ts"), "utf8");
ok(/replayFromSpoolDualWrite\(\{ maxBatches: 4 \}\)/.test(capacityMonitorSrc) && !/replayFromSpool\(\s*\(logs\)/.test(capacityMonitorSrc),
  "the capacity monitor's freed-capacity replay uses the canonical dual-write replay too — it used to hand in a Postgres-only writer, so every backpressure spill that didn't involve a restart lost its ClickHouse copy for good");

// AI enrichment must not mutate per event.
ok(/queueAIEnrichment/.test(classifier) && !/updateAIEnrichment/.test(classifier.replace(/\/\/.*$/gm, "")),
  "the classifier QUEUES enrichment instead of issuing one ALTER…UPDATE per classified event — each of those is a mutation that rewrites every part, and the rate of them tracked the rate of interesting events");
ok(/multiIf\(/.test(src) && /flushEnrichment/.test(src),
  "…and the client coalesces the queue into one mutation per window using multiIf over the batch");
ok(/CH_ENRICH_MAX_PENDING/.test(src),
  "…with a bounded queue, so a classifier storm costs a capped amount of memory rather than an unbounded one");

// Retries must not duplicate rows.
ok(/async_insert_deduplicate/.test(src),
  "async inserts are deduplicated — without it a retried block is stored twice, and plain MergeTree has no key to collapse the duplicate, so every count an analyst sees is quietly inflated");

// Retention horizon must not be extended silently.
ok(/CH_TTL_ONLY_DROP_PARTS/.test(src),
  "ttl_only_drop_parts is opt-in: dropping whole parts is far cheaper than rewriting them, but it lets rows outlive the stated retention horizon, and this product states that horizon to operators");
ok(/compliance decision rather than a performance/.test(src),
  "…and the trade is written down where the setting is defined, not left for an auditor to discover");

// ── Dedup must be real, not merely requested ────────────────────────────────
// `async_insert_deduplicate` is a session setting that opts an insert INTO the
// dedup mechanism. It does not CREATE one. A non-replicated MergeTree keeps a
// block-hash log only when the TABLE setting non_replicated_deduplication_window
// is non-zero (default 0), so without it the session setting is inert and both
// writers' retry loops can store a batch twice — permanently, since plain
// MergeTree has no key to collapse it.
ok(/non_replicated_deduplication_window/.test(src),
  "the table sets a dedup window for the single-node engine, so async_insert_deduplicate is not inert");
ok(/MODIFY SETTING non_replicated_deduplication_window/.test(src),
  "…and already-created tables are reconciled, or every existing deployment keeps a 0 window while the code looks fixed");
ok(/!_CH_REPLICATED/.test(src),
  "…applied to the non-replicated engine specifically — ReplicatedMergeTree keeps its own dedup log in Keeper");
const goWriter = readFileSync(join(here, "..", "go-processor", "internal", "writer", "clickhouse.go"), "utf8");
ok(/async_insert_deduplicate/.test(goWriter),
  "the Go processor opts in too — it has a 3-attempt retry loop, which is precisely how the same block gets presented twice");
ok(/non_replicated_deduplication_window/.test(bootstrap),
  "and the bootstrap SQL sets it, so a Go-only ingest node does not create a table without a dedup log");

// ── A projection with no consumer is pure write amplification ───────────────
ok(/ADD PROJECTION IF NOT EXISTS proj_by_source_ip/.test(src),
  "the source_ip pivot projection is created — queryLogs really does push a sourceIp predicate");
ok(!/ADD PROJECTION IF NOT EXISTS proj_by_user/.test(src),
  "the user pivot is NOT created: no read path in this codebase filters ClickHouse on `user`, so it was a second sorted copy of 20 of 22 columns maintained on every write for a query shape that cannot occur");
ok(/DROP PROJECTION IF EXISTS proj_by_user/.test(src),
  "…and existing tables shed it");
const dropIdx = src.indexOf("DROP PROJECTION IF EXISTS proj_by_user");
const gateIdx = src.indexOf("if (_CH_PIVOT_PROJECTIONS)");
const gateEnd = src.indexOf("}", src.indexOf("proj_by_source_ip", gateIdx));
ok(!(dropIdx > gateIdx && dropIdx < gateEnd),
  "…with the drop OUTSIDE the projections gate — gated, it would never run on a deployment using the default (projections ON), which is exactly the population paying the cost");

// A comment must not claim a test that does not exist.
// Assert the CORRECTION is present rather than the absence of the old phrase:
// the corrected comment quotes the false claim in order to explain it, so a
// naive "substring is gone" check fails on the very text that fixes it.
ok(/There is no EXPLAIN anywhere in/.test(src),
  "the projection column list no longer claims to be locked by an EXPLAIN assertion, and says why — there is no EXPLAIN in the live suite, and citing a check that does not exist is how the dead projection survived review");
const liveSuite = join(here, "clickhouse-live.test.ts");
ok(!existsSync(liveSuite) || !/EXPLAIN/.test(readFileSync(liveSuite, "utf8")),
  "…and that remains true: if an EXPLAIN assertion is ever added, this pairing must be revisited rather than left asserting the opposite");

// ── The raw-log horizon must cover what tenants were promised ───────────────
// ClickHouse's table TTL is ONE global expression. After the warm window
// ClickHouse holds the ONLY copy of the raw log line — batchLogWriter nulls
// Postgres's rawPayload once the ClickHouse insert succeeds, and the cold export
// never carried it. So a tenant with logRetentionDays=730, or one under legal
// hold, had its raw evidence deleted at the global 90 days while the console and
// the retention log said otherwise.
const retention = readFileSync(join(here, "..", "server", "retentionEngine.ts"), "utf8");

ok(/export async function reconcileClickHouseHorizon/.test(retention),
  "there is a reconcile that raises the ClickHouse horizon to cover the longest tenant retention — the table TTL is the safety net under per-tenant deletion, and a net must be at least as long as what it catches");
ok(/setRawRetentionDays/.test(src) && /want <= _chEffectiveTtlDays\) return false/.test(src),
  "…and the horizon is RAISE-ONLY: silently shortening the net is how evidence disappears, so lowering stays an explicit operator act via CH_RAW_TTL_DAYS");
ok(/_chEffectiveTtlDays/.test(src) && !/INTERVAL \$\{CH_RAW_TTL_DAYS\} DAY/.test(src),
  "…and the TTL clause reads the EFFECTIVE horizon, not the raw env constant — otherwise the reconcile would update a number the DDL never consults");
ok(/retention_hold_exceeds_raw_horizon/.test(retention),
  "a legal hold that outruns the horizon raises a critical audit event: a hold has no end date, so it cannot be satisfied by a day count and an operator must act");
ok(/holds\.length/.test(retention) && /rlog\.error/.test(retention),
  "…and is logged at error, because silently deleting evidence under a preservation order is the one outcome worth being loud about");

// The old wording promised something this engine does not control.
const retentionCode = retention.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
ok(!/data retained regardless of window/.test(retentionCode),
  "the legal-hold log line no longer claims 'data retained regardless of window' — this engine's purge is skipped, but ClickHouse's global TTL is not, and it holds the only copy");
ok(/SKIPPED by this engine/.test(retention),
  "…it now scopes the claim to what it actually controls");

// It must run even for tenants the purge loop skips — those are precisely the
// ones at risk.
ok(/reconcileClickHouseHorizon\(\)[\s\S]{0,200}runRetentionEnforcement\(\)/.test(retention),
  "the reconcile runs on the retention cadence and BEFORE the purge loop, which returns early for auto-delete-off and held tenants — the exact population whose evidence the global TTL would destroy");

// ── The count fan-out must partition at PG's ACTUAL data boundary ───────────
// The fan-out adds ClickHouse's count for the old part of the range to
// Postgres's count for the WHOLE range. Those two are disjoint only if the
// ClickHouse window stops exactly where Postgres's data starts. Cutting at
// `now - warmRetentionDays` assumes the warm->cold transition job is caught up;
// whenever it is behind, disabled, or rolling back on a dead bucket, Postgres
// still physically holds older rows and ClickHouse holds them too — so they were
// counted TWICE, and stripIfComplete then removed the coverage warning and
// presented the inflated number as authoritative. Wrong counts that look exact
// are the failure mode this whole file exists to prevent.
const exqlSrc = readFileSync(join(here, "..", "server", "exqlEngine.ts"), "utf8");
const fanoutAt = exqlSrc.indexOf("async function fanoutCountAggregation");
const fanoutEnd = fanoutAt >= 0 ? exqlSrc.indexOf("\n}\n", fanoutAt) : -1;
const fanoutRaw = fanoutAt >= 0 && fanoutEnd > fanoutAt ? exqlSrc.slice(fanoutAt, fanoutEnd) : "";
// Comment-insensitive: the assertions are about control flow, not prose. The
// explanatory comment quotes the wording it replaced, so matching raw text here
// would assert the opposite of what it means.
const fanoutCode = fanoutRaw.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

ok(fanoutCode.length > 0, "fanoutCountAggregation is still locatable — if it is renamed these assertions must move with it, not silently pass on an empty string");
ok(/min\(\$\{securityLogs\.timestamp\}\)/.test(fanoutCode),
  "the partition asks Postgres where its data ACTUALLY starts (one indexed MIN) instead of assuming the transition job kept up with the configured policy");
ok(/pgOldest[\s\S]{0,40}?getTime\(\) < chUntil\.getTime\(\)/.test(fanoutCode) &&
   (fanoutCode.match(/chUntil = pgOldest/g) || []).length === 1,
  "…and the probe only ever moves the ClickHouse cut EARLIER: if Postgres holds more than its policy says, ClickHouse must stop sooner; it must never be able to extend the window and re-open the overlap");
// Bound the catch to its own closing brace — a fixed-length slice runs on into
// the next statement and would read ITS stripIfComplete as the catch's.
// Anchor to the catch that guards the PROBE. Taking the first `} catch` in the
// function finds the outer one, whose `return result` satisfies this assertion
// whether or not a probe exists at all — it passed on the unfixed code.
const probeAt = fanoutCode.indexOf("securityLogs.timestamp");
const catchAt = probeAt >= 0 ? fanoutCode.indexOf("} catch", probeAt) : -1;
let catchBlock = "";
if (catchAt >= 0) {
  const open = fanoutCode.indexOf("{", fanoutCode.indexOf("catch", catchAt));
  let depth = 0;
  for (let i = open; i < fanoutCode.length; i++) {
    if (fanoutCode[i] === "{") depth++;
    else if (fanoutCode[i] === "}" && --depth === 0) { catchBlock = fanoutCode.slice(open, i + 1); break; }
  }
}
ok(catchBlock.length > 0 && /return result;/.test(catchBlock) && !/stripIfComplete/.test(catchBlock),
  "a FAILED probe returns the partial result with its coverage warning intact — falling back to the configured boundary and stripping the warning would restore exactly the silent double count, only now on the path where we know least");
// The windows bound how far apart the three anchors may drift, not their
// exact spacing — the code between the probe and the count legitimately grew
// past the old 800-char cap while keeping the order this invariant pins.
ok(/let chUntil[\s\S]{0,1500}?securityLogs\.timestamp[\s\S]{0,2000}?clickhouse\.count/.test(fanoutCode),
  "…and the probe runs BEFORE the ClickHouse count, not after it — an adjustment made after the query has already been issued adjusts nothing");

// ── dest_ip must be queryable, not merely stored ───────────────────────────
// The column existed from the first CREATE TABLE and every insert populated it,
// but nothing could FILTER on it: neither CHQueryOptions nor CHCountOptions had
// the field. `dst:X` therefore refused the count fan-out outright, and the row
// fan-out asked ClickHouse for an UNFILTERED newest-N page and dropped the
// non-matches in memory — so a dest-side hit older than that page silently did
// not exist. "Who talked to this C2 address?" is not an exotic query.
ok(/destIp\?: string;/.test(src) && (src.match(/destIp\?: string;/g) || []).length >= 2,
  "both CHQueryOptions and CHCountOptions accept a destIp — a column you cannot put in a WHERE clause is storage, not a queryable field");
ok(/conditions\.push\("dest_ip = \{destIp:String\}"\)/.test(src),
  "…and both the row query and the count builder emit a bound-parameter dest_ip equality");
// The two paths used to emit this predicate separately, and the pin counted the
// two copies. They now share applyEntityPushdowns, so counting copies would
// FORBID the very refactor that makes them agree by construction. What has to
// stay true is that both callers go through it — that is what makes the row
// path and the count path filter identically, and it cannot drift the way two
// hand-maintained copies could.
ok((src.match(/dest_ip = \{destIp:String\}/g) || []).length === 1,
  "…emitted in ONE shared place (applyEntityPushdowns), not copied per call site");
const pushdownCallers = (src.match(/applyEntityPushdowns\(conditions, params, opts\)/g) || []).length;
ok(pushdownCallers === 2,
  `…which BOTH queryLogs and buildCountWhere (countTotal + countBy share the latter) call, so the row path and the count path agree on what was filtered (callers: ${pushdownCallers})`);
ok(/private buildCountWhere\(opts: CHCountOptions\)[\s\S]{0,1500}?applyEntityPushdowns\(conditions, params, opts\)/.test(src),
  "…and the count builder is demonstrably one of them — a count that skipped a filter the row query applied would report more rows than the page it accompanies");
ok(/INDEX idx_dest_ip dest_ip TYPE bloom_filter/.test(src),
  "dest_ip gets the same bloom_filter skip index source_ip has — the sort key is (tenant_id, timestamp, source), so an equality on dest_ip prunes nothing without one");
ok(/ADD INDEX IF NOT EXISTS idx_dest_ip/.test(src),
  "…and it is reconciled onto ALREADY-existing tables: CREATE TABLE IF NOT EXISTS is a no-op there, so every pre-existing deployment would otherwise keep full-scanning");
const initSql = join(here, "..", "clickhouse", "001_init.sql");
ok(!existsSync(initSql) || /INDEX idx_dest_ip/.test(readFileSync(initSql, "utf8")),
  "…and the bootstrap SQL declares it too, so a table created by 001_init.sql is not missing an index the code assumes");

// The trap this opened, and the guard that closes it.
ok(/_srcEq && _dstEq && String\(_srcEq\.value\) === String\(_dstEq\.value\)\) return \{ ok: false \}/.test(exqlSrc),
  "the ip:X pair — an equal-valued sourceIp+destinationIp meaning source OR destination — still REFUSES the count fan-out: every pushed filter is ANDed, so pushing both halves would count only self-to-self traffic, and stripIfComplete would then present that undercount as exact");
ok((exqlSrc.match(/_ipEitherPair \? undefined : parsed\.filters\.find\(f => f\.field === "destinationIp"/g) || []).length === 3,
  "…and all three row-path push-down sites (ClickHouse, cold gap-fill, cold main) suppress dest_ip under that same pair, exactly as they already did for source_ip");
// Both sites hand their filters to one builder now (exqlTierResidual.coldPushDown), which
// also pushes user, action and protocol — tests/the-cold-archive-filters-as-it-reads.
ok(/coldPushDown\(\{[^}]*destination_ip: gDestIp[^}]*\}, _eqPush\)/.test(exqlSrc) && /coldPushDown\(\{[^}]*destination_ip: destIpFilter[^}]*\}, _eqPush\)/.test(exqlSrc),
  "the cold tier gets the push-down too — its Parquet reader has accepted a destination_ip filter all along (ColdQuery.filters); the ExQL call sites simply never passed one");

// ── Work on the ingest path must buy something ─────────────────────────────
// Every materialized view runs its SELECT on EVERY inserted block. That is CPU
// on the hottest path in the product, and it is only worth paying when someone
// reads the result.
ok(/DROP VIEW IF EXISTS threat_hourly_mv/.test(src),
  "threat_hourly_mv is DROPPED, not created: AI fields are applied post-insert by an ALTER…UPDATE mutation, and ClickHouse mutations do not fire materialized views — so every row reached it with ai_category='' and was removed by its own WHERE. It was permanently empty BY CONSTRUCTION while still running on every block");
ok(!/CREATE MATERIALIZED VIEW IF NOT EXISTS threat_hourly_mv/.test(src),
  "…and it is not re-created alongside the drop");
const initSql2 = join(here, "..", "clickhouse", "001_init.sql");
ok(!existsSync(initSql2) || !/^CREATE MATERIALIZED VIEW IF NOT EXISTS threat_hourly_mv/m.test(readFileSync(initSql2, "utf8")),
  "…and the bootstrap SQL does not create it either, or a table built from 001_init.sql would carry the view the code drops");
ok(/_CH_ROLLUP_MVS/.test(src) && /CH_ROLLUP_MVS/.test(src),
  "the other two rollup views are gateable: their reader methods exist but NOTHING in this repo calls getTimeSeries or getSourceBreakdown, so on a stock deployment the per-block cost is paid and the benefit never collected");
ok(/const _CH_ROLLUP_MVS = !\/\^\(0\|off\|false\)\$\/i/.test(src),
  "…and the gate defaults ON: unlike the dead proj_by_user projection these have complete read paths someone intended to wire, and an out-of-repo consumer could read the rollup tables directly");
ok(/DROP VIEW IF EXISTS \$\{mv\}/.test(src),
  "…and turning it off actually sheds the views on an existing deployment rather than only skipping creation");

// ── The codec reconcile must cover the column the bytes are in ──────────────
ok(/MODIFY COLUMN raw_line String DEFAULT '' CODEC\(ZSTD\(3\)\)/.test(src),
  "raw_line is in the codec reconcile — it was declared with ZSTD(3) in the DDL but MISSING here, so on every upgraded deployment the LARGEST and most compressible column in the table stayed on default LZ4 while the two smaller ones were reconciled");

// ── A silently-disabled S3 tier must not read as a working one ──────────────
const srcCode = src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
ok(/CH_S3_TIER is ON but CH_S3_TIER_DAYS/.test(src),
  "an S3 tier that can never fire — CH_S3_TIER_DAYS at or beyond the raw horizon, so nothing reaches the volume before deletion — is WARNED about rather than silently omitted");
ok(!/must be < the delete horizon \(clamped\)/.test(src),
  "…and the comment no longer claims the horizon is 'clamped'. Nothing clamps: the move rule is omitted entirely, and an operator reading 'clamped' would assume their value had been adjusted to fit");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) { console.log("FAILURES:\n - " + fails.join("\n - ")); process.exit(1); }
console.log("ALL PASS");
