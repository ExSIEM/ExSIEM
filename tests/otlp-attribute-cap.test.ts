/**
 * The OTLP decoder bounds attribute WIDTH, not just record count and body size.
 *
 * /v1/logs caps the body at 16 MB and the LogRecord count at 10 000, but one
 * record may carry any number of KeyValues: a 16 MB body of ~1.9 M minimal
 * attributes on ONE record passed both caps and cost ~600 ms of main-thread
 * decode plus ~255 MB of transient heap per request, then landed as a
 * 1.9 M-key rawPayload.attributes. Deep nesting already fails safe
 * (RangeError → 400); width now does too.
 */
let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

// Minimal protobuf encoder: varint + length-delimited.
function varint(n: number): number[] {
  const out: number[] = [];
  while (n >= 0x80) { out.push((n & 0x7f) | 0x80); n = Math.floor(n / 128); }
  out.push(n);
  return out;
}
function ld(field: number, payload: Uint8Array): Uint8Array {
  const head = [...varint((field << 3) | 2), ...varint(payload.length)];
  const out = new Uint8Array(head.length + payload.length);
  out.set(head, 0); out.set(payload, head.length);
  return out;
}
function concat(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
const str = (s: string) => new TextEncoder().encode(s);

// KeyValue { key(1)="k" } — value omitted (decoder tolerates it).
const kv = ld(1, str("k"));
function request(attrCount: number): Buffer {
  const attrs = concat(Array.from({ length: attrCount }, () => ld(6, kv)));          // LogRecord.attributes (6)
  const record = concat([ld(5, ld(1, str("body"))), attrs]);                         // LogRecord.body (5: AnyValue.string_value) + attributes
  const scopeLogs = ld(2, record);                                                   // ScopeLogs.log_records (2)
  const resourceLogs = ld(2, scopeLogs);                                             // ResourceLogs.scope_logs (2)
  return Buffer.from(ld(1, resourceLogs));                                           // ExportLogsServiceRequest.resource_logs (1)
}

async function main() {
  const { decodeOtlpLogs, MAX_KEY_VALUES_PER_DECODE } = await import("../server/otlpProtobuf");

  console.log("\n── a normal record decodes ──");
  const small = decodeOtlpLogs(request(100));
  const rec = small.resourceLogs[0].scopeLogs[0].logRecords[0];
  ok(rec.attributes.length === 100, "100 attributes decode intact");

  console.log("\n── an attribute flood is refused ──");
  const flood = request(MAX_KEY_VALUES_PER_DECODE + 1);
  let threw: any = null;
  const t0 = Date.now();
  try { decodeOtlpLogs(flood); } catch (e) { threw = e; }
  ok(threw instanceof RangeError, `${MAX_KEY_VALUES_PER_DECODE + 1} attributes on one record throws RangeError (the route maps that to 400)`);
  ok(/attributes/.test(String(threw?.message)), "…naming the attribute cap");
  ok(Date.now() - t0 < 2000, "…and does so promptly");

  console.log("\n── the budget is per decode, not cumulative ──");
  const again = decodeOtlpLogs(request(100));
  ok(again.resourceLogs[0].scopeLogs[0].logRecords[0].attributes.length === 100, "a following normal request still decodes");

  console.log(`\n  OTLP attribute cap: ${passed} passed, ${failed} failed`);
  if (failed > 0) process.exit(1);
}
main().catch((e) => { console.error(e); process.exit(1); });
