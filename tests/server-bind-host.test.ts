/**
 * The server binds where HOST says, and refuses a HOST it cannot bind safely.
 *
 * The API listener bound 0.0.0.0 unconditionally, and the HOST variable the
 * deployables passed was read by nothing — tests/env-example-documented struck
 * it from .env.example for that reason. On a bare-metal install that meant
 * nginx was never the only way in: the Node port was reachable from the
 * network beside it, skipping the proxy's TLS, its rate-limit zones and its
 * X-Forwarded-* rewriting, and — with the default of one trusted proxy hop —
 * letting a direct caller forge req.ip through X-Forwarded-For (audit M-02).
 * install.sh now writes HOST=127.0.0.1 for a standalone host; this gate pins
 * the half that makes the line mean something.
 *
 * Three properties, in the one module that answers the question:
 *   1. unset / empty → 0.0.0.0, so nothing changes for an existing install;
 *   2. an IP literal (v4 or v6) is bound as given, whitespace tolerated;
 *   3. anything else is refused rather than resolved or defaulted — a hostname
 *      would go through DNS at bind time, and falling back to every interface
 *      on a typo would silently widen a port the operator meant to close.
 * And in server/index.ts: both listen sites take the resolved host, and no
 * literal "0.0.0.0" bind survives there.
 *
 * Red-proof: make resolveListenHost return the default for an invalid value
 * (3 fails), or put `host: "0.0.0.0"` back into either listen call (1 fail).
 *
 * Run: npx tsx tests/server-bind-host.test.ts
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { resolveListenHost, describeListenHost, DEFAULT_LISTEN_HOST, InvalidListenHostError } from "../server/lib/listenAddress";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0; const fails: string[] = [];
const ok = (c: any, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; fails.push(m); console.log(`  ✗ FAIL: ${m}`); } };
const throws = (fn: () => unknown): Error | null => { try { fn(); return null; } catch (e) { return e as Error; } };

console.log("\n── 1. unset or empty keeps every interface (no change for existing installs) ──");
ok(DEFAULT_LISTEN_HOST === "0.0.0.0", "the default is 0.0.0.0");
for (const v of [undefined, "", "   "]) {
  const r = resolveListenHost(v);
  ok(r.host === "0.0.0.0" && r.source === "default", `HOST=${JSON.stringify(v)} → 0.0.0.0 (source: default)`);
}

console.log("\n── 2. an IP literal is bound as given ──");
for (const [v, want] of [["127.0.0.1", "127.0.0.1"], [" 127.0.0.1 ", "127.0.0.1"], ["0.0.0.0", "0.0.0.0"], ["10.0.0.5", "10.0.0.5"], ["::1", "::1"], ["::", "::"], ["fd00::1", "fd00::1"]] as const) {
  const r = resolveListenHost(v);
  ok(r.host === want && r.source === "env", `HOST=${JSON.stringify(v)} → ${want} (source: env)`);
}
ok(/loopback only/.test(describeListenHost(resolveListenHost("127.0.0.1"))), "the boot-line description calls 127.0.0.1 loopback only");
ok(/every interface/.test(describeListenHost(resolveListenHost(undefined))), "…and 0.0.0.0 every interface");

console.log("\n── 3. anything that is not an IP literal is refused, never defaulted ──");
for (const v of ["localhost", "exsiem.example.com", "0.0.0.0:5000", "127.0.0.1:5000", "[::1]", "http://127.0.0.1", "127.0.0.256", "*"]) {
  const e = throws(() => resolveListenHost(v));
  ok(e instanceof InvalidListenHostError && /not an IP literal/.test(e.message) && e.message.includes(v),
    `HOST=${JSON.stringify(v)} → refused with a message naming the value`);
}

console.log("\n── 4. server/index.ts binds through the module ──");
const index = readFileSync(join(ROOT, "server/index.ts"), "utf8");
ok(/import \{[^}]*resolveListenHost[^}]*\} from "\.\/lib\/listenAddress"/.test(index), "index.ts imports resolveListenHost from ./lib/listenAddress");
ok(/const _apiHost = \(\(\) => \{\s*try \{ return resolveListenHost\(\); \}/.test(index), "the host is resolved once at startup");
ok(/process\.exit\(1\);\s*\}\s*\}\)\(\);/.test(index.slice(index.indexOf("const _apiHost"))), "…and an invalid HOST exits the process (fails closed) rather than falling back");
const listens = [...index.matchAll(/server\.listen\(([^;]*?)\);/gs)].map((m) => m[1]);
ok(listens.length === 2, `two server.listen sites (found ${listens.length})`);
for (const l of listens) {
  ok(/_apiHost\.host|host: _listenHost/.test(l), `listen site binds the resolved host: ${l.replace(/\s+/g, " ").slice(0, 90)}`);
}
ok(!/host: "0\.0\.0\.0"/.test(index), "no literal host: \"0.0.0.0\" bind remains in index.ts");
ok(/_listenHost = _role === "ingest" \? "127\.0\.0\.1" : _apiHost\.host/.test(index), "the ingest worker still binds loopback; the API role binds HOST");
ok(/bound to \$\{describeListenHost\(_apiHost\)\}/.test(index), "the boot line says which socket was bound");

console.log(`\n═══════════════════════════════════════════════════\n  Server bind host: ${passed} passed, ${failed} failed\n═══════════════════════════════════════════════════`);
if (failed) { for (const f of fails) console.log(`  - ${f}`); process.exit(1); }
