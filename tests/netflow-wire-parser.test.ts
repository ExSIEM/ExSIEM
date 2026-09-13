// `require` is not defined in an ES module: this line threw at import time, so
// this suite had never actually run once.
import { randomBytes as _randomBytes } from "node:crypto";

/**
 * NetFlow / IPFIX wire-parser field-attribution regression test.
 *
 * The existing netflow tests (netflow-event-time-anchor, netflow-horizontal-scan)
 * exercise only the exported `computeThreatScore` heuristic. Nothing exercised the
 * actual BYTE PARSER — parseNetflowV5 / parseNetflowV9 / parseIpfix → persistFlow →
 * network_flows — so a field-number swap (src↔dst, port swap), a wrong IANA field
 * id, a stride desync from mishandled IPFIX enterprise / variable-length fields, or
 * a direction/protocol mapping error would mis-attribute every flow with NO test
 * catching it. This drives real UDP datagrams into a live collector and asserts the
 * persisted row's field-for-field attribution.
 *
 * Live-PG. Run:
 *   DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem \
 *   SESSION_SECRET=<high-entropy> FIELD_ENCRYPTION_KEY=<64 hex> \
 *   npx tsx tests/netflow-wire-parser.test.ts
 *
 * Uses non-default UDP ports (set BEFORE the collector module is dynamically
 * imported, so its port constants pick them up) to avoid clashing with a real
 * running collector on 2055/4739.
 */

import dgram from "dgram";

if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://exsiem:exsiem@localhost:5432/exsiem";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = _randomBytes(48).toString("hex");
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "a".repeat(64);
// Must be set BEFORE the netflowCollector module is imported (its port constants
// are read at module-eval time).
process.env.NETFLOW_PORT = process.env.NETFLOW_PORT ?? "22155";
process.env.IPFIX_PORT = process.env.IPFIX_PORT ?? "24839";
const NF_PORT = parseInt(process.env.NETFLOW_PORT, 10);
const IPFIX_PORT = parseInt(process.env.IPFIX_PORT, 10);

let passed = 0;
let failed = 0;
const failures: string[] = [];
function ok(cond: any, msg: string): void {
  if (cond) { passed++; process.stdout.write(`  ✅ ${msg}\n`); }
  else { failed++; failures.push(msg); process.stdout.write(`  ❌ ${msg}\n`); }
}

function ip2buf(ip: string): Buffer { return Buffer.from(ip.split(".").map(Number)); }
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ── Datagram builders ─────────────────────────────────────────────────────────

function buildV5(): Buffer {
  const hdr = Buffer.alloc(24);
  hdr.writeUInt16BE(5, 0);
  hdr.writeUInt16BE(1, 2);                              // count
  hdr.writeUInt32BE(1_000_000, 4);                     // sysUptime
  hdr.writeUInt32BE(Math.floor(Date.now() / 1000), 8); // unix secs
  const rec = Buffer.alloc(48);
  ip2buf("8.8.4.4").copy(rec, 0);   // srcaddr
  ip2buf("1.2.3.4").copy(rec, 4);   // dstaddr
  ip2buf("9.9.9.9").copy(rec, 8);   // nexthop
  rec.writeUInt16BE(3, 12);         // input
  rec.writeUInt16BE(4, 14);         // output
  rec.writeUInt32BE(10, 16);        // dPkts
  rec.writeUInt32BE(5000, 20);      // dOctets
  rec.writeUInt32BE(500_000, 24);   // first (uptime)
  rec.writeUInt32BE(999_000, 28);   // last (uptime)
  rec.writeUInt16BE(1111, 32);      // srcport
  rec.writeUInt16BE(2222, 34);      // dstport
  rec.writeUInt8(0x1b, 37);         // tcp flags
  rec.writeUInt8(6, 38);            // protocol TCP
  rec.writeUInt8(0, 39);            // tos
  rec.writeUInt16BE(64512, 40);     // src as
  rec.writeUInt16BE(65000, 42);     // dst as
  return Buffer.concat([hdr, rec]);
}

// v9: template FlowSet (id 0) defining IANA fields, then one data record.
function buildV9(): Buffer {
  const hdr = Buffer.alloc(20);
  hdr.writeUInt16BE(9, 0);
  hdr.writeUInt16BE(2, 2);
  hdr.writeUInt32BE(2_000_000, 4);
  hdr.writeUInt32BE(Math.floor(Date.now() / 1000), 8);
  hdr.writeUInt32BE(1, 12);
  hdr.writeUInt32BE(7, 16);                             // sourceId
  const FIELDS: [number, number][] = [
    [8, 4], [12, 4], [7, 2], [11, 2], [4, 1], [1, 4], [2, 4], [22, 4], [21, 4], [6, 1],
  ];
  const tplBody = Buffer.alloc(4 + FIELDS.length * 4);
  tplBody.writeUInt16BE(256, 0);
  tplBody.writeUInt16BE(FIELDS.length, 2);
  FIELDS.forEach(([t, l], i) => { tplBody.writeUInt16BE(t, 4 + i * 4); tplBody.writeUInt16BE(l, 6 + i * 4); });
  const tplLen = 4 + tplBody.length;
  const tpl = Buffer.alloc(tplLen);
  tpl.writeUInt16BE(0, 0); tpl.writeUInt16BE(tplLen, 2); tplBody.copy(tpl, 4);

  const recLen = FIELDS.reduce((s, [, l]) => s + l, 0);
  const rec = Buffer.alloc(recLen);
  let o = 0;
  ip2buf("10.0.0.5").copy(rec, o); o += 4;
  ip2buf("93.184.216.34").copy(rec, o); o += 4;
  rec.writeUInt16BE(51000, o); o += 2;
  rec.writeUInt16BE(443, o); o += 2;
  rec.writeUInt8(6, o); o += 1;
  rec.writeUInt32BE(1200, o); o += 4;
  rec.writeUInt32BE(8, o); o += 4;
  rec.writeUInt32BE(1_500_000, o); o += 4;
  rec.writeUInt32BE(1_999_000, o); o += 4;
  rec.writeUInt8(0x18, o); o += 1;
  const dsLen = 4 + rec.length;
  const ds = Buffer.alloc(dsLen);
  ds.writeUInt16BE(256, 0); ds.writeUInt16BE(dsLen, 2); rec.copy(ds, 4);
  return Buffer.concat([hdr, tpl, ds]);
}

// IPFIX (v10) with a template set (id 2) that places an ENTERPRISE field and a
// VARIABLE-LENGTH field BEFORE the real fields — a stride desync there would
// corrupt every field after it.
function buildIpfix(): Buffer {
  const tfields: [number, number, boolean][] = [
    [0x8001, 4, true], [100, 0xffff, false],
    [8, 4, false], [12, 4, false], [7, 2, false], [11, 2, false],
    [4, 1, false], [1, 4, false], [2, 4, false], [22, 4, false], [21, 4, false],
  ];
  let trLen = 4;
  for (const [, , ent] of tfields) trLen += 4 + (ent ? 4 : 0);
  const tr = Buffer.alloc(trLen);
  tr.writeUInt16BE(256, 0);
  tr.writeUInt16BE(tfields.length, 2);
  let p = 4;
  for (const [type, len, ent] of tfields) {
    tr.writeUInt16BE(type, p); tr.writeUInt16BE(len, p + 2); p += 4;
    if (ent) { tr.writeUInt32BE(12345, p); p += 4; } // Private Enterprise Number
  }
  const tsLen = 4 + tr.length;
  const tset = Buffer.alloc(tsLen);
  tset.writeUInt16BE(2, 0); tset.writeUInt16BE(tsLen, 2); tr.copy(tset, 4);

  const parts: Buffer[] = [];
  const ent = Buffer.alloc(4); ent.writeUInt32BE(0xdeadbeef, 0); parts.push(ent);   // enterprise value
  parts.push(Buffer.from([3, 0x61, 0x62, 0x63]));                                    // varlen: len=3 "abc"
  parts.push(ip2buf("172.16.0.9"));
  parts.push(ip2buf("8.8.8.8"));
  const sp = Buffer.alloc(2); sp.writeUInt16BE(40000, 0); parts.push(sp);
  const dp = Buffer.alloc(2); dp.writeUInt16BE(53, 0); parts.push(dp);
  parts.push(Buffer.from([17])); // UDP
  const by = Buffer.alloc(4); by.writeUInt32BE(20000, 0); parts.push(by);
  const pk = Buffer.alloc(4); pk.writeUInt32BE(100, 0); parts.push(pk);
  const fs = Buffer.alloc(4); fs.writeUInt32BE(1_500_000, 0); parts.push(fs);
  const ls = Buffer.alloc(4); ls.writeUInt32BE(1_999_000, 0); parts.push(ls);
  const rec = Buffer.concat(parts);
  const dsLen = 4 + rec.length;
  const dset = Buffer.alloc(dsLen);
  dset.writeUInt16BE(256, 0); dset.writeUInt16BE(dsLen, 2); rec.copy(dset, 4);

  const body = Buffer.concat([tset, dset]);
  const hdr = Buffer.alloc(16);
  hdr.writeUInt16BE(10, 0);
  hdr.writeUInt16BE(16 + body.length, 2);
  hdr.writeUInt32BE(Math.floor(Date.now() / 1000), 4);
  hdr.writeUInt32BE(1, 8);
  hdr.writeUInt32BE(7, 12);
  return Buffer.concat([hdr, body]);
}

async function sendRepeated(buf: Buffer, port: number): Promise<void> {
  const sock = dgram.createSocket("udp4");
  // First datagram is dropped while the collector resolves its tenant id
  // (documented behaviour); repeat so a later one lands after resolution.
  for (let i = 0; i < 4; i++) {
    await new Promise<void>((res) => sock.send(buf, port, "127.0.0.1", () => res()));
    await sleep(250);
  }
  sock.close();
}

// Poll for the persisted row rather than sleep a guessed interval: the
// collector batches its writes, and a fixed 1.2 s was enough here and not
// necessarily on a slower runner. Returns the query result once a row exists,
// or the last (empty) result after `ms` so the assertions below name what is
// missing.
async function awaitRow(query: () => Promise<any>, ms = 15_000): Promise<any> {
  const t0 = Date.now();
  for (;;) {
    const rows = await query();
    if (rows?.rows?.[0] || Date.now() - t0 > ms) return rows;
    await sleep(250);
  }
}

async function main(): Promise<void> {
  const { db } = await import("../server/db");
  const { sql } = await import("drizzle-orm");
  const { startNetflowCollector, stopNetflowCollector } = await import("../server/netflowCollector");

  startNetflowCollector();
  await sleep(1500); // sockets bind + firstTenantId resolves

  try {
    // ── NetFlow v5 ────────────────────────────────────────────────────────────
    await db.execute(sql`DELETE FROM network_flows WHERE src_ip='8.8.4.4' AND dst_ip='1.2.3.4'`);
    await sendRepeated(buildV5(), NF_PORT);
    {
      const rows = await awaitRow(() => db.execute(sql`SELECT src_ip,dst_ip,src_port,dst_port,protocol,protocol_name,bytes,packets,flow_direction,src_asn,dst_asn,duration_ms,flow_version FROM network_flows WHERE src_ip='8.8.4.4' AND dst_ip='1.2.3.4' ORDER BY created_at DESC LIMIT 1`));
      const r = rows.rows[0] as any;
      ok(!!r, "v5: flow persisted");
      ok(r?.src_ip === "8.8.4.4" && r?.dst_ip === "1.2.3.4", "v5: src/dst IP not swapped");
      ok(Number(r?.src_port) === 1111 && Number(r?.dst_port) === 2222, "v5: src/dst port not swapped");
      ok(Number(r?.protocol) === 6 && r?.protocol_name === "TCP", "v5: protocol 6 -> TCP");
      ok(Number(r?.bytes) === 5000, "v5: bytes (dOctets, field@20) correct");
      ok(Number(r?.packets) === 10, "v5: packets (dPkts, field@16) correct");
      ok(Number(r?.src_asn) === 64512 && Number(r?.dst_asn) === 65000, "v5: src/dst ASN not swapped");
      ok(Number(r?.duration_ms) === 499000, "v5: duration = last-first");
      ok(r?.flow_direction === "external", "v5: public->public = external");
      ok(Number(r?.flow_version) === 5, "v5: flow_version=5");
    }

    // ── NetFlow v9 (template-based) ───────────────────────────────────────────
    await db.execute(sql`DELETE FROM network_flows WHERE src_ip='10.0.0.5' AND dst_ip='93.184.216.34'`);
    await sendRepeated(buildV9(), NF_PORT);
    {
      const rows = await awaitRow(() => db.execute(sql`SELECT src_ip,dst_ip,src_port,dst_port,protocol,protocol_name,bytes,packets,flow_direction,duration_ms,flow_version FROM network_flows WHERE src_ip='10.0.0.5' AND dst_ip='93.184.216.34' ORDER BY created_at DESC LIMIT 1`));
      const r = rows.rows[0] as any;
      ok(!!r, "v9: flow persisted");
      ok(r?.src_ip === "10.0.0.5" && r?.dst_ip === "93.184.216.34", "v9: src(field8)/dst(field12) IP correct");
      ok(Number(r?.src_port) === 51000 && Number(r?.dst_port) === 443, "v9: src(field7)/dst(field11) port correct");
      ok(Number(r?.protocol) === 6 && r?.protocol_name === "TCP", "v9: protocol(field4) -> TCP");
      ok(Number(r?.bytes) === 1200, "v9: bytes (IN_BYTES field1) correct");
      ok(Number(r?.packets) === 8, "v9: packets (IN_PKTS field2) correct");
      ok(Number(r?.duration_ms) === 499000, "v9: duration = LAST_SWITCHED(21) - FIRST_SWITCHED(22)");
      ok(r?.flow_direction === "egress", "v9: private->public = egress");
      ok(Number(r?.flow_version) === 9, "v9: flow_version=9");
    }

    // ── IPFIX (enterprise + variable-length fields) ───────────────────────────
    await db.execute(sql`DELETE FROM network_flows WHERE src_ip='172.16.0.9' AND dst_ip='8.8.8.8'`);
    await sendRepeated(buildIpfix(), IPFIX_PORT);
    {
      const rows = await awaitRow(() => db.execute(sql`SELECT src_ip,dst_ip,src_port,dst_port,protocol,protocol_name,bytes,packets,flow_direction,tags,flow_version FROM network_flows WHERE src_ip='172.16.0.9' AND dst_ip='8.8.8.8' ORDER BY created_at DESC LIMIT 1`));
      const r = rows.rows[0] as any;
      ok(!!r, "ipfix: flow persisted (enterprise/varlen stride not desynced)");
      ok(r?.src_ip === "172.16.0.9" && r?.dst_ip === "8.8.8.8", "ipfix: src/dst IP correct after enterprise+varlen fields");
      ok(Number(r?.src_port) === 40000 && Number(r?.dst_port) === 53, "ipfix: src/dst port correct after variable-length field");
      ok(Number(r?.protocol) === 17 && r?.protocol_name === "UDP", "ipfix: protocol 17 -> UDP");
      ok(Number(r?.bytes) === 20000, "ipfix: bytes correct");
      ok(Number(r?.packets) === 100, "ipfix: packets correct");
      ok(r?.flow_direction === "egress", "ipfix: private->public = egress");
      ok(Number(r?.flow_version) === 9, "ipfix: parsed via v9 code path (flow_version=9)");
      ok(Array.isArray(r?.tags) && r.tags.includes("dns-tunneling"), "ipfix: dst 53 + >10KB -> dns-tunneling tag (fields correctly attributed to detector)");
    }

    // Cleanup
    await db.execute(sql`DELETE FROM network_flows WHERE src_ip IN ('8.8.4.4','10.0.0.5','172.16.0.9')`);
  } finally {
    await stopNetflowCollector();
  }

  await sleep(300);
  console.log(`\n=== netflow-wire-parser: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) {
    console.log("FAILURES:\n" + failures.map((f) => `  - ${f}`).join("\n"));
    process.exit(1);
  }
  console.log("✅ NetFlow/IPFIX wire parser attributes every field to the correct column and detector.");
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
