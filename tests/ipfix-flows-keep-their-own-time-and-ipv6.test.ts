/** ExSIEM — release regression test. */
/**
 * IPFIX flows keep their own start/end time, and IPv6 flows keep their
 * addresses.
 *
 * The IPFIX path reuses the NetFlow v9 record mapper behind a synthesised v9
 * header whose sysUpTime is 0, and the mapper read time only from the v9
 * uptime-relative FIRST/LAST_SWITCHED (22/21):
 *
 *   · a flow carrying flowStart/EndMilliseconds (152/153) — what nProbe, YAF,
 *     ipt_NETFLOW and most IPFIX exporters send — was dated to the export time
 *     with a duration of 0;
 *   · a flow carrying 22/21 was dated export time PLUS the exporter's uptime:
 *     in the future by however long the box had been up.
 *
 * And neither v9 nor IPFIX read sourceIPv6Address/destinationIPv6Address
 * (27/28): every IPv6 flow was stored as 0.0.0.0 -> 0.0.0.0.
 *
 * Drives real datagrams into the live collector and reads network_flows.
 * Needs DATABASE_URL (a migrated database).
 *
 * Run: npx tsx tests/ipfix-flows-keep-their-own-time-and-ipv6.test.ts
 */
import dgram from "node:dgram";
import { freePort } from "./_free-port";

if (!process.env.DATABASE_URL) { console.error("DATABASE_URL must be set"); process.exit(2); }
process.env.NETFLOW_PORT = String(await freePort());
process.env.IPFIX_PORT = String(await freePort());
const IPFIX_PORT = Number(process.env.IPFIX_PORT);

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

type F = [type: number, len: number, value: Buffer];
const u = (n: number, len: number) => { const b = Buffer.alloc(len); b.writeUIntBE(n, 0, Math.min(len, 6)); if (len === 8) { b.fill(0); b.writeBigUInt64BE(BigInt(n)); } return b; };
const v4 = (ip: string) => Buffer.from(ip.split(".").map(Number));
const v6 = (ip: string) => {             // expand :: and pack
  const [h, t] = ip.split("::"); const hs = h ? h.split(":") : [], ts = t ? t.split(":") : [];
  const all = [...hs, ...Array(8 - hs.length - ts.length).fill("0"), ...ts];
  return Buffer.concat(all.map((g) => u(parseInt(g, 16), 2)));
};
function ipfix(templateId: number, fields: F[], exportSecs: number): Buffer {
  const tr = Buffer.alloc(4 + fields.length * 4);
  tr.writeUInt16BE(templateId, 0); tr.writeUInt16BE(fields.length, 2);
  fields.forEach(([t, l], i) => { tr.writeUInt16BE(t, 4 + i * 4); tr.writeUInt16BE(l, 6 + i * 4); });
  const tset = Buffer.concat([u(2, 2), u(4 + tr.length, 2), tr]);
  const rec = Buffer.concat(fields.map(([, , v]) => v));
  const dset = Buffer.concat([u(templateId, 2), u(4 + rec.length, 2), rec]);
  const body = Buffer.concat([tset, dset]);
  return Buffer.concat([u(10, 2), u(16 + body.length, 2), u(exportSecs, 4), u(1, 4), u(templateId, 4), body]);
}
async function send(buf: Buffer) {
  const s = dgram.createSocket("udp4");
  for (let i = 0; i < 4; i++) { await new Promise<void>((r) => s.send(buf, IPFIX_PORT, "127.0.0.1", () => r())); await sleep(250); }
  s.close();
}

const { db } = await import("../server/db");
const { sql } = await import("drizzle-orm");
const { startNetflowCollector, stopNetflowCollector } = await import("../server/netflowCollector");
startNetflowCollector();
await sleep(1500);

const now = Date.now();
const exportSecs = Math.floor(now / 1000);
const startMs = now - 90_000, endMs = now - 30_000;
const row = async (port: number) => {
  const t0 = Date.now();
  for (;;) {
    const r: any = await db.execute(sql`SELECT src_ip, dst_ip, duration_ms, flow_start_at, flow_end_at, flow_direction FROM network_flows WHERE src_port = ${port} ORDER BY created_at DESC LIMIT 1`);
    const x = (r.rows ?? r)[0];
    if (x || Date.now() - t0 > 15_000) return x;
    await sleep(250);
  }
};
const ms = (d: any) => new Date(d instanceof Date ? d : String(d) + (/[zZ]|[+-]\d\d:?\d\d$/.test(String(d)) ? "" : "Z")).getTime();
const P1 = 41000 + (now % 1000), P2 = P1 + 1, P3 = P1 + 2;

try {
  console.log("IPFIX with flowStart/EndMilliseconds (152/153)");
  await send(ipfix(300, [[8, 4, v4("10.9.8.7")], [12, 4, v4("93.184.216.34")], [7, 2, u(P1, 2)], [11, 2, u(443, 2)], [4, 1, u(6, 1)],
    [1, 4, u(5000, 4)], [2, 4, u(10, 4)], [152, 8, u(startMs, 8)], [153, 8, u(endMs, 8)]], exportSecs));
  const a = await row(P1);
  ok(!!a, "the flow is stored");
  ok(a && Math.abs(ms(a.flow_start_at) - startMs) < 1000, `start is flowStartMilliseconds  [${a && new Date(ms(a.flow_start_at)).toISOString()} vs ${new Date(startMs).toISOString()}]`);
  ok(a && Math.abs(ms(a.flow_end_at) - endMs) < 1000, `end is flowEndMilliseconds  [${a && new Date(ms(a.flow_end_at)).toISOString()}]`);
  ok(a && Number(a.duration_ms) === endMs - startMs, `duration is end - start  [${a?.duration_ms}]`);

  console.log("IPFIX with uptime-relative 22/21 and no systemInitTime");
  await send(ipfix(301, [[8, 4, v4("10.9.8.7")], [12, 4, v4("93.184.216.34")], [7, 2, u(P2, 2)], [11, 2, u(443, 2)], [4, 1, u(6, 1)],
    [1, 4, u(5000, 4)], [2, 4, u(10, 4)], [22, 4, u(86_400_000 * 3, 4)], [21, 4, u(86_400_000 * 3 + 20_000, 4)]], exportSecs));
  const b = await row(P2);
  ok(!!b && ms(b.flow_end_at) <= now + 5000, `not dated by the exporter's uptime into the future  [end ${b && new Date(ms(b.flow_end_at)).toISOString()}]`);
  ok(!!b && Number(b.duration_ms) === 20_000, `duration from the pair  [${b?.duration_ms}]`);

  console.log("IPv6 (27/28)");
  await send(ipfix(302, [[27, 16, v6("fd00::5")], [28, 16, v6("2001:db8::25")], [7, 2, u(P3, 2)], [11, 2, u(25, 2)], [4, 1, u(6, 1)],
    [1, 4, u(900, 4)], [2, 4, u(3, 4)], [152, 8, u(startMs, 8)], [153, 8, u(endMs, 8)]], exportSecs));
  const c = await row(P3);
  ok(!!c && c.src_ip === "fd00::5" && c.dst_ip === "2001:db8::25", `IPv6 addresses are stored  [${c?.src_ip} -> ${c?.dst_ip}]`);
  ok(!!c && c.flow_direction === "egress", `unique-local -> global is egress  [${c?.flow_direction}]`);
  await db.execute(sql`DELETE FROM network_flows WHERE src_port IN (${P1}, ${P2}, ${P3})`);
} finally {
  try { await stopNetflowCollector(); } catch { /* stopped */ }
}
console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
