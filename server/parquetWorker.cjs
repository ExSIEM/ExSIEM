// Worker process for parallel Parquet reads.
//
// Each worker is its own V8 isolate, so the cursor.next() loop runs in
// true parallel across CPU cores rather than being serialised on the
// main thread. Used by parquetColdReader.searchParquetFiles when the
// caller asks for worker-pool concurrency.
//
// Plain JS (not TS) so the parent can pass the absolute file path
// directly without needing tsx to be on the worker's resolver.
const { parentPort, workerData } = require("node:worker_threads");
const parquet = require("@dsnp/parquetjs");

const FAST_COLUMNS = [
  "id", "timestamp", "tenant_id", "source", "level", "category",
  "source_ip", "destination_ip", "user", "action", "protocol",
  "port", "threat_score", "message", "storage_tier",
];
// The writer's column is `normalized_payload`. This list said `normalized` — a
// name no file has — after the in-process reader had been corrected, so on the
// worker path (WORKER_POOL_THRESHOLD files or more) a caller's request for the
// document was silently dropped and every document predicate saw none.
const ALL_COLUMNS = new Set([...FAST_COLUMNS, "destination_ip", "iocs", "custom_fields", "raw_payload", "hostname", "application", "threat_level", "geo", "event_id", "rule_id", "normalized_payload", "message_hash"]);

// Bare search keywords (q.keywords, ANDed): the same rule as
// server/lib/keywordText.ts — a term matches when it occurs, case-insensitively,
// in the message, source, user, either IP, category or action, or in a string
// VALUE of the normalized document or the raw record (never a key name, never
// the raw record's own bookkeeping keys). Repeated here because this worker is
// plain JS loaded without tsx; tests/keyword-search-finds-a-word-anywhere.test.ts
// runs both readers over one file and requires the same rows.
const KEYWORD_COLD_COLUMNS = ["message", "source", "user", "source_ip", "destination_ip", "category", "action", "normalized_payload", "raw_payload"];
const RAW_BOOKKEEPING_KEYS = ["parserUsed", "gateReason"];
function keywordDocument(v) {
  if (v == null || v === "") return undefined;
  if (typeof v === "object") return v;
  if (typeof v !== "string") return undefined;
  try { return JSON.parse(v); } catch { return undefined; }
}
function documentHasText(doc, needle, skipTopKeys) {
  if (doc == null) return false;
  if (typeof doc === "string") return doc.toLowerCase().includes(needle);
  if (typeof doc !== "object") return false;
  const stack = [];
  if (Array.isArray(doc)) stack.push(...doc);
  else for (const [k, v] of Object.entries(doc)) { if (skipTopKeys && skipTopKeys.includes(k)) continue; stack.push(v); }
  while (stack.length > 0) {
    const v = stack.pop();
    if (typeof v === "string") { if (v.toLowerCase().includes(needle)) return true; }
    else if (Array.isArray(v)) stack.push(...v);
    else if (v != null && typeof v === "object") stack.push(...Object.values(v));
  }
  return false;
}
function rowHasKeywords(row, terms) {
  const cols = [row.message, row.source, row.user, row.source_ip, row.destination_ip, row.category, row.action];
  const nd = keywordDocument(row.normalized_payload);
  const rd = keywordDocument(row.raw_payload);
  return terms.every((term) => {
    const needle = String(term).toLowerCase();
    if (!needle) return true;
    for (const c of cols) if (c != null && String(c).toLowerCase().includes(needle)) return true;
    return documentHasText(nd, needle) || documentHasText(rd, needle, RAW_BOOKKEEPING_KEYS);
  });
}

async function readOne(filePath, q) {
  const limit = q.limit ?? 10000;
  const startMs = q.startTime ? new Date(q.startTime).getTime() : -Infinity;
  const endMs = q.endTime ? new Date(q.endTime).getTime() : Infinity;
  const textNeedle = q.textContains ? q.textContains.toLowerCase() : null;
  const keywords = Array.isArray(q.keywords) ? q.keywords : [];
  const filters = q.filters || {};
  const filterPairs = Object.entries(filters).filter(
    ([, v]) => v !== undefined && v !== null && String(v).length > 0,
  );

  let reader;
  try {
    reader = await parquet.ParquetReader.openFile(filePath);
  } catch (err) {
    return { rows: [], error: String(err && err.message || err) };
  }
  const out = [];
  try {
    // Mirror parquetColdReader.readParquetFile: the per-row guards read
    // tenant_id / timestamp / message / filter columns directly, so a caller
    // projection that omits any of them would leave the value undefined and
    // silently NO-OP that guard — dropping tenant_id disables the tenant re-check
    // (cross-tenant leak on a shared bucket prefix), dropping timestamp disables
    // the time-range filter. Always decode the columns the query needs on top of
    // the caller's projection.
    let decodeCols;
    if (q.columns && q.columns.length) {
      const s = new Set(q.columns.filter((c) => ALL_COLUMNS.has(c)));
      s.add("tenant_id");
      s.add("timestamp");
      if (textNeedle) s.add("message");
      if (keywords.length) for (const c of KEYWORD_COLD_COLUMNS) s.add(c);
      for (const [k] of filterPairs) if (FAST_COLUMNS.includes(k)) s.add(k);
      decodeCols = Array.from(s);
    } else {
      decodeCols = keywords.length ? Array.from(new Set([...FAST_COLUMNS, ...KEYWORD_COLD_COLUMNS])) : FAST_COLUMNS;
    }
    const cursor = reader.getCursor(decodeCols);
    for (;;) {
      const row = await cursor.next();
      if (!row) break;

      // parquetjs decodes INT64 columns (port, threat_score) as BigInt. Mirror
      // readParquetFile: normalize to Number so returned rows are
      // JSON-serializable (postMessage/HTTP JSON.stringify throws on BigInt) and
      // so the exact-match filter below compares correctly.
      for (const k in row) {
        if (typeof row[k] === "bigint") row[k] = Number(row[k]);
      }

      if (row.timestamp) {
        const t = row.timestamp instanceof Date ? row.timestamp.getTime() : new Date(row.timestamp).getTime();
        if (t < startMs || t > endMs) continue;
      }
      // Fail CLOSED (match parquetColdReader): a row written without a tenant_id
      // (the column is optional; the writer drops empty values) must NOT slip
      // through into another tenant's results on a shared-prefix bucket. The old
      // `&& row.tenant_id` admitted tenant-less rows — a cross-tenant leak.
      if (q.tenantId && row.tenant_id !== q.tenantId) continue;
      // Compare as strings so a string filter value from the query (e.g.
      // port:"443") matches a numeric column value (443) — strict !== never
      // matched INT64 columns.
      let skip = false;
      for (const [k, v] of filterPairs) {
        if (String(row[k]) !== String(v)) { skip = true; break; }
      }
      if (skip) continue;
      if (textNeedle) {
        const m = (row.message || "").toLowerCase();
        if (!m.includes(textNeedle)) continue;
      }
      if (keywords.length && !rowHasKeywords(row, keywords)) continue;
      // INT64 columns (port, threat_score) come back as BigInt, which
      // JSON.stringify can't serialize; coerce to Number. Restore iocs (stored
      // comma-joined) to an array when projected.
      for (const k in row) {
        if (typeof row[k] === "bigint") row[k] = Number(row[k]);
      }
      if (typeof row.iocs === "string") row.iocs = row.iocs ? row.iocs.split(",") : [];
      out.push(row);
      // Q15: with an order the whole file is read and the time extremes kept
      // (parquetColdReader.keepTimeExtremes); without one, the first N matches.
      if (!q.order) { if (out.length >= limit) break; }
      else if (out.length >= limit * 2 + 1000) keepTimeExtremes(out, limit, q.order, q.idAsc);
    }
  } finally {
    try { await reader.close(); } catch {}
  }
  return { rows: q.order ? keepTimeExtremes(out, limit, q.order, q.idAsc) : out };
}

// Same comparator as parquetColdReader.keepTimeExtremes, id tie-break included (Q-R01).
function keepTimeExtremes(rows, limit, order, idAsc) {
  const t = (r) => (r.timestamp instanceof Date ? r.timestamp.getTime() : new Date(r.timestamp ?? 0).getTime());
  rows.sort((a, b) => {
    const d = order === "newest" ? t(b) - t(a) : t(a) - t(b);
    if (d !== 0) return d;
    const ai = String(a.id ?? ""), bi = String(b.id ?? "");
    const c = ai < bi ? 1 : ai > bi ? -1 : 0;
    return idAsc ? -c : c;
  });
  if (rows.length > limit) rows.length = limit;
  return rows;
}

(async () => {
  const { filePath, q } = workerData;
  try {
    const result = await readOne(filePath, q);
    parentPort.postMessage(result);
  } catch (err) {
    parentPort.postMessage({ rows: [], error: String(err && err.message || err) });
  }
})();
