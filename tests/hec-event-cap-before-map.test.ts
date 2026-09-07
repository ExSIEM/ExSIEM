/**
 * HEC enforces MAX_EVENTS_PER_REQUEST BEFORE mapping events into log objects.
 *
 * Both collector handlers classified/split the body and mapped EVERY line or
 * event into a full log object, then called ingest(), which is where the
 * 10 000-event cap returned 413. A 20 MB body of "a\n" (10 M lines) cost
 * ~1 s to classify and ~9.5 s to map on the main thread, plus ~380 MB of
 * transient heap — all paid by any holder of a valid HEC token before the
 * request was refused. The count is known as soon as the split is; check it
 * first.
 */
import { readFileSync } from "fs";

let passed = 0, failed = 0;
function ok(cond: any, msg: string) { if (cond) passed++; else { failed++; console.log("  ❌ " + msg); } }

const src = readFileSync(new URL("../server/hecReceiver.ts", import.meta.url), "utf8");
const stripped = src.replace(/\/\/[^\n]*/g, "").replace(/\/\*[\s\S]*?\*\//g, "");

function handlerBody(name: string): string {
  const start = stripped.indexOf(`const ${name} = async (req: Request, res: Response) =>`);
  ok(start > 0, `${name} found`);
  const rest = stripped.slice(start);
  const end = rest.indexOf("\n  };");
  return rest.slice(0, end > 0 ? end : undefined);
}

for (const [name, mapper] of [["eventHandler", ".map("], ["rawHandler", ".map("]] as const) {
  const body = handlerBody(name);
  const capAt = body.indexOf("MAX_EVENTS_PER_REQUEST");
  const mapAt = body.indexOf(mapper);
  ok(capAt > 0, `${name}: checks MAX_EVENTS_PER_REQUEST itself (not only inside ingest())`);
  ok(mapAt > 0 && capAt < mapAt, `${name}: the cap check comes BEFORE the per-event map (cap@${capAt}, map@${mapAt})`);
  ok(/res\.status\(413\)/.test(body.slice(0, mapAt)), `${name}: an oversized batch is refused with 413 before any mapping`);
}

// The shared tail keeps its own check (defence in depth for any future caller).
ok(/const ingest = async[\s\S]{0,400}MAX_EVENTS_PER_REQUEST/.test(stripped), "ingest() still enforces the cap too");

console.log(`\n  HEC event cap before map: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
