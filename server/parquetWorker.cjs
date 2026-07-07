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
    const cursor = q.columns && q.columns.length
      ? reader.getCursor(q.columns)
      : reader.getCursor(FAST_COLUMNS);
    for (;;) {
      const row = await cursor.next();
      if (!row) break;
      if (row.timestamp) {
        const t = row.timestamp instanceof Date ? row.timestamp.getTime() : new Date(row.timestamp).getTime();
        if (t < startMs || t > endMs) continue;
      }
      if (q.tenantId && row.tenant_id && row.tenant_id !== q.tenantId) continue;
      let skip = false;
      for (const [k, v] of filterPairs) {
        if (row[k] !== v) { skip = true; break; }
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
