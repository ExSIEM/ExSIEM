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
const ALL_COLUMNS = new Set([...FAST_COLUMNS, "destination_ip", "iocs", "custom_fields", "raw_payload", "hostname", "application", "threat_level", "geo", "event_id", "rule_id", "normalized", "message_hash"]);

async function readOne(filePath, q) {
  const limit = q.limit ?? 10000;
  const startMs = q.startTime ? new Date(q.startTime).getTime() : -Infinity;
  const endMs = q.endTime ? new Date(q.endTime).getTime() : Infinity;
  const textNeedle = q.textContains ? q.textContains.toLowerCase() : null;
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
      for (const [k] of filterPairs) if (FAST_COLUMNS.includes(k)) s.add(k);
      decodeCols = Array.from(s);
    } else {
      decodeCols = FAST_COLUMNS;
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
      // INT64 columns (port, threat_score) come back as BigInt, which
      // JSON.stringify can't serialize; coerce to Number. Restore iocs (stored
      // comma-joined) to an array when projected.
      for (const k in row) {
        if (typeof row[k] === "bigint") row[k] = Number(row[k]);
      }
      if (typeof row.iocs === "string") row.iocs = row.iocs ? row.iocs.split(",") : [];
      out.push(row);
      if (out.length >= limit) break;
    }
  } finally {
    try { await reader.close(); } catch {}
  }
  return { rows: out };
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
