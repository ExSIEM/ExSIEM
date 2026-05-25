import { Pool } from 'pg';
import { from as pgCopyFrom } from 'pg-copy-streams';
import { pipeline } from 'stream/promises';
import { Readable } from 'stream';
import { randomUUID } from 'crypto';

const DATABASE_URL = process.env.DATABASE_URL!;
const pool = new Pool({ connectionString: DATABASE_URL, max: 10 });

const TENANT_ID = '6e94a352-1e4f-42c4-8d5b-48471b6bfc74';
const now = new Date().toISOString();

async function copyRows(count: number, msg: string) {
  const rows: string[] = [];
  for (let i = 0; i < count; i++) {
    rows.push(`${randomUUID()},${now},bench-src,info,bench ${i},,,,,,,syslog,,,${TENANT_ID},,,,,,,,,syslog,,,,,${now}`);
  }
  const csvData = rows.join('\n') + '\n';
  
  const t0 = Date.now();
  const client = await pool.connect();
  const connectMs = Date.now() - t0;
  try {
    await client.query("SET synchronous_commit = 'off'");
    const t1 = Date.now();
    const copyStream = client.query(pgCopyFrom(
      `COPY security_logs (id, timestamp, source, level, message, source_ip, destination_ip, port, protocol, action, "user", category, threat_score, iocs, tenant_id, storage_tier, object_key, encryption_key_id, compression_format, ai_priority_score, is_security_relevant, ai_triage_model, ai_triaged_at, source_agent_type, source_agent_id, ingest_batch_id, raw_payload, normalized_payload, created_at) FROM STDIN WITH (FORMAT csv, NULL '')`
    ));
    await pipeline(Readable.from(csvData), copyStream);
    const copyMs = Date.now() - t1;
    const totalMs = Date.now() - t0;
    console.log(`[${msg}] connect=${connectMs}ms copy=${copyMs}ms total=${totalMs}ms → ${Math.round(count / (totalMs/1000))} rows/sec`);
  } finally {
    client.release();
  }
}

// Single COPY
await copyRows(1280, 'single-1280');
await copyRows(5000, 'single-5000');

// 5 concurrent COPYs of 1280 rows each
const t2 = Date.now();
await Promise.all([
  copyRows(1280, 'conc-1'),
  copyRows(1280, 'conc-2'),
  copyRows(1280, 'conc-3'),
  copyRows(1280, 'conc-4'),
  copyRows(1280, 'conc-5'),
]);
console.log(`5 concurrent COPY(1280) done in ${Date.now()-t2}ms`);

await pool.end();
