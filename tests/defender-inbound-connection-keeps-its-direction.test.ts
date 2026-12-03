/** ExSIEM — release regression test. */
/**
 * A Defender for Endpoint inbound connection is stored with the remote host as
 * the source and the device's listening port as the port.
 *
 * DeviceNetworkEvents names the device's end (LocalIP/LocalPort) and the peer's
 * (RemoteIP/RemotePort); the ActionType says who connected. Both Defender
 * parsers — the streaming-API `AdvancedHunting-*` envelope and the flat
 * advanced-hunting row — wrote LocalIP as the source and RemoteIP:RemotePort as
 * the destination on every row, so an RDP connection INTO a server from the
 * internet was stored as the server connecting OUT to the attacker's ephemeral
 * port. Rules on an external source reaching 3389/445 saw nothing.
 *
 * Run: npx tsx tests/defender-inbound-connection-keeps-its-direction.test.ts
 */
if (!process.env.DATABASE_URL) process.env.DATABASE_URL = "postgresql://test:test@localhost:5432/test";
if (!process.env.SESSION_SECRET) process.env.SESSION_SECRET = "x".repeat(32);
if (!process.env.FIELD_ENCRYPTION_KEY) process.env.FIELD_ENCRYPTION_KEY = "x".repeat(64);

import { parseLogLine } from "../server/logParsers";

let passed = 0, failed = 0;
const ok = (c: boolean, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ FAIL: ${m}`); } };

const row = (actionType: string) => ({
  Timestamp: "2026-08-09T14:22:31.000Z", DeviceId: "d3a1f0c2b4e5f60718293a4b5c6d7e8f9a0b1c2d", DeviceName: "fin-app-01.corp.local",
  ActionType: actionType, LocalIP: "10.20.30.40", LocalPort: 3389, RemoteIP: "203.0.113.9", RemotePort: 51544,
  Protocol: "Tcp", InitiatingProcessFileName: "svchost.exe", InitiatingProcessAccountName: "network service",
});
const streamed = (actionType: string) => JSON.stringify({
  time: "2026-08-09T14:22:31.000Z", tenantId: "7a6b5c4d-0000-1111-2222-333344445555", operationName: "Publish",
  category: "AdvancedHunting-DeviceNetworkEvents", properties: row(actionType),
});
const flat = (actionType: string) => JSON.stringify(row(actionType));

for (const [shape, make] of [["streaming API (AdvancedHunting-DeviceNetworkEvents)", streamed], ["flat advanced-hunting row", flat]] as const) {
  console.log(shape);
  const inb: any = parseLogLine(make("InboundConnectionAccepted"));
  ok(/defender/.test(inb.parserUsed), `claimed by a Defender parser  [${inb.parserUsed}]`);
  ok(inb.sourceIp === "203.0.113.9", `InboundConnectionAccepted: the remote host is the source  [${inb.sourceIp}]`);
  ok(inb.destinationIp === "10.20.30.40", `…the device is the destination  [${inb.destinationIp}]`);
  ok(inb.port === 3389, `…on the device's port, not the peer's ephemeral one  [${inb.port}]`);
  const out: any = parseLogLine(make("ConnectionSuccess"));
  ok(out.sourceIp === "10.20.30.40" && out.destinationIp === "203.0.113.9" && out.port === 51544,
    `ConnectionSuccess stays outbound: device → remote:RemotePort  [${out.sourceIp} → ${out.destinationIp}:${out.port}]`);
  const lis: any = parseLogLine(make("ListeningConnectionCreated"));
  ok(lis.destinationIp === "10.20.30.40" && lis.port === 3389 && lis.sourceIp !== "10.20.30.40",
    `ListeningConnectionCreated: the device listens on LocalPort  [${lis.sourceIp} → ${lis.destinationIp}:${lis.port}]`);
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
