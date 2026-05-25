/**
 * COPY benchmark comparing indexed main table vs UNLOGGED staging table.
 * Run with: DATABASE_URL=... npx tsx copy_bench_staging.ts
 */
import { Pool } from 'pg';
import { from as pgCopyFrom } from 'pg-copy-streams';
import { pipeline } from 'stream/promises';
import { Readable } from 'stream';
import { randomUUID } from 'crypto';

const DATABASE_URL = process.env.DATABASE_URL!;
const pool = new Pool({ connectionString: DATABASE_URL, max: 20 });

const TENANT_ID = '6e94a352-1e4f-42c4-8d5b-48471b6bfc74';
const now = new Date().toISOString();

function makeRow(i: number): string {
  return `${randomUUID()},${now},bench-src,info,bench ${i},,,,,,,syslog,,,${TENANT_ID},,,,,,,,,syslog,,,,,${now}`;
}

async function copyToTable(count: number, table: string, label: string) {
  const rows: string[] = [];
  for (let i = 0; i < count; i++) rows.push(makeRow(i));
  const csvData = rows.join('\n') + '\n';

  const t0 = Date.now();
  const client = await pool.connect();
  const connectMs = Date.now() - t0;
  try {
    await client.query("SET synchronous_commit = 'off'");
    const t1 = Date.now();
    const copyStream = client.query(pgCopyFrom(
      `COPY ${table} (id, timestamp, source, level, message, source_ip, destination_ip, port, protocol, action, "user", category, threat_score, iocs, tenant_id, storage_tier, object_key, encryption_key_id, compression_format, ai_priority_score, is_security_relevant, ai_triage_model, ai_triaged_at, source_agent_type, source_agent_id, ingest_batch_id, raw_payload, normalized_payload, created_at) FROM STDIN WITH (FORMAT csv, NULL '')`
    ));
    await pipeline(Readable.from(csvData), copyStream);
    const copyMs = Date.now() - t1;
    const totalMs = Date.now() - t0;
    console.log(`[${label}] table=${table} connect=${connectMs}ms copy=${copyMs}ms total=${totalMs}ms → ${Math.round(count / (totalMs/1000)).toLocaleString()} rows/sec`);
  } finally {
    client.release();
  }
}

console.log('=== COPY benchmark: main (indexed) vs staging (UNLOGGED, no indexes) ===\n');

// Main table (with btree indexes)
await copyToTable(1_000,  'security_logs',         'main-1k   ');
await copyToTable(5_000,  'security_logs',         'main-5k   ');
await copyToTable(25_000, 'security_logs',         'main-25k  ');

console.log('');

// Staging table (UNLOGGED, no indexes)
await copyToTable(1_000,  'security_logs_staging', 'staging-1k ');
await copyToTable(5_000,  'security_logs_staging', 'staging-5k ');
await copyToTable(25_000, 'security_logs_staging', 'staging-25k');
await copyToTable(100_000,'security_logs_staging', 'staging-100k');

// Cleanup staging rows from bench
await pool.query("TRUNCATE security_logs_staging");
console.log('\nStaging table truncated after bench.');
await pool.end();
