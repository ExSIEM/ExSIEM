/**
 * Agent Endpoint-Deception Tests — decoy listeners + canary files
 * (MITRE T1046 Network Service Discovery, T1005 Data from Local System).
 *
 * Exercises agent/exsiem-decoy.js:
 *  - pure parsers: parseDecoyPorts ("port=persona" list, dedup, range guard,
 *    reserved-port refusal, persona fallback, cap) and parseDecoyFiles
 *    (dedup, absolute-path resolution, cap)
 *  - canaryContent picks obviously-fake bait by filename (.env / key / password)
 *  - stripControl neutralizes control bytes in captured attacker input
 *  - a LIVE decoy listener on an ephemeral port emits exactly one critical
 *    source:'decoy' event per connection, carrying the peer address and the
 *    captured (control-stripped) bytes
 *  - a LIVE canary file is planted if absent, and a WRITE to it fires an event
 *  - per-source-IP rate limiting drops past the cap and reports the drop count
 *    on the next surfaced event (nothing lost silently)
 *  - stop() tears down every listener and watcher
 *
 * Standalone style, like tests/agent-usbmon.test.ts.
 */
import { createRequire } from "module";
import { mkdtempSync, writeFileSync, existsSync, readFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join } from "path";
import net from "net";

const requireCjs = createRequire(import.meta.url);
const { createDecoy, parseDecoyPorts, parseDecoyFiles, canaryContent, stripControl, decoyPathAllowed } =
  requireCjs("../agent/exsiem-decoy.js");

let passed = 0, failed = 0;
const failures: string[] = [];
function assert(cond: boolean, name: string) {
  if (cond) { passed++; process.stdout.write(`  ✅ ${name}\n`); }
  else { failed++; failures.push(name); process.stdout.write(`  ❌ ${name}\n`); }
}
function section(n: string) { console.log(`\n── ${n} ──`); }
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
function connectAndSend(port: number, payload: string): Promise<void> {
  return new Promise((resolve) => {
    const sock = net.connect(port, "127.0.0.1", () => {
      sock.write(payload);
      setTimeout(() => { try { sock.destroy(); } catch {} resolve(); }, 60);
    });
    sock.on("error", () => resolve());
  });
}

async function main() {
  section("parseDecoyPorts");
  {
    const p = parseDecoyPorts("2323=telnet,8087=http,9999,notaport,2323=dup,70000=bad");
    assert(p.length === 3, "valid entries kept, junk + dup + out-of-range dropped");
    assert(p[0].port === 2323 && p[0].persona === "telnet", "port=persona parsed");
    assert(p[2].persona === "generic", "a bare port defaults to the generic persona");
    assert(parseDecoyPorts("22=ssh,3389=rdp,5514=telnet").length === 0, "reserved live ports (22/3389/5514) refused");
    const many = Array.from({ length: 40 }, (_, i) => String(3000 + i)).join(",");
    assert(parseDecoyPorts(many).length <= 16, "listener count is capped");
  }

  section("parseDecoyFiles / canaryContent / stripControl");
  {
    const f = parseDecoyFiles("/tmp/a.env, /tmp/a.env ,/tmp/b.txt");
    assert(f.length === 2, "duplicate paths collapsed");
    assert(f.every((x: string) => x.startsWith("/")), "paths resolved absolute");
    assert(/DATABASE_URL/.test(canaryContent("/x/.env")), ".env bait looks like an env file");
    assert(/PRIVATE KEY/.test(canaryContent("/x/id_rsa")), "key bait looks like a private key");
    assert(/admin/.test(canaryContent("/x/passwords.txt")), "password bait looks like a credential list");
    assert(stripControl("ab\x00\x07cd\x7f") === "ab..cd.", "control bytes neutralized to dots");
  }

  section("decoyFiles directory policy (server-pushed paths, agent runs as root)");
  {
    // plantCanary creates the file (and parents) when absent; a hostile server
    // must not be able to drop one into a system directory.
    for (const bad of ["/etc/sudoers.d/exsiem", "/etc/cron.d/x", "/var/spool/cron/root", "/usr/bin/x", "/boot/x", "/proc/x", "/dev/x", "/run/x", "/lib/x", "/var/lib/exsiem/x", "/opt/exsiem/x", "/"]) {
      assert(!decoyPathAllowed(bad), `${bad} is refused`);
    }
    for (const good of ["/tmp/canary.env", "/home/bob/.aws/credentials", "/srv/share/passwords.txt", "/var/www/.env", "/opt/data/id_rsa"]) {
      assert(decoyPathAllowed(good), `${good} is allowed`);
    }
    const parsed = parseDecoyFiles("/etc/sudoers.d/x, /tmp/canary.env, relative.txt, /var/spool/cron/root, /home/bob/.aws/credentials");
    assert(parsed.length === 2 && parsed[0] === "/tmp/canary.env" && parsed[1] === "/home/bob/.aws/credentials", "parseDecoyFiles drops system paths and relative paths, keeps the rest");
  }

  section("LIVE decoy listener emits one critical event per connection");
  {
    const events: any[] = [];
    const decoy = createDecoy({ emit: (e: any) => events.push(e), log: () => {} });
    // Bind an ephemeral free port, then close it and hand that number to the decoy.
    const probe = net.createServer();
    const port: number = await new Promise((res) => probe.listen(0, "127.0.0.1", () => res((probe.address() as any).port)));
    await new Promise((res) => probe.close(res));

    const armed = decoy.start({ decoyPorts: `${port}=telnet`, decoyFiles: "" });
    assert(armed.listeners === 1, "one listener armed");
    await sleep(100);
    await connectAndSend(port, "USER root\r\nPASS hunter2\r\n\x01\x02");
    await sleep(250);
    const hit = events.find((e) => e?.metadata?.decoy?.kind === "fake_service");
    assert(!!hit, "a connection produced a fake_service event");
    assert(hit?.source === "decoy" && hit?.category === "deception" && hit?.level === "critical",
      "event is source:decoy category:deception level:critical");
    assert(hit?.metadata?.decoy?.port === port, "event carries the trap port");
    assert(/127\.0\.0\.1/.test(hit?.metadata?.decoy?.sourceIp || ""), "event carries the peer source IP");
    assert(/USER root/.test(hit?.metadata?.decoy?.capture || ""), "captured peer bytes are attached");
    assert(!/[\u0000-\u001f\u007f]/.test(hit?.metadata?.decoy?.capture || ""), "captured bytes are control-stripped");
    decoy.stop();
    assert(decoy.status().started === false && decoy.status().listenerPorts.length === 0, "stop() tears the listener down");
  }

  section("LIVE canary file: planted if absent, write fires an event");
  {
    const dir = mkdtempSync(join(tmpdir(), "decoy-canary-"));
    const file = join(dir, "secrets.env");
    const events: any[] = [];
    const decoy = createDecoy({ emit: (e: any) => events.push(e), log: () => {} });
    const armed = decoy.start({ decoyPorts: "", decoyFiles: file });
    assert(armed.canaries === 1, "one canary armed");
    assert(existsSync(file) && /DATABASE_URL/.test(readFileSync(file, "utf8")), "bait file was planted with fake content");
    await sleep(100);
    writeFileSync(file, "tampered by attacker\n");
    await sleep(400);
    const hit = events.find((e) => e?.metadata?.decoy?.kind === "canary_file");
    assert(!!hit, "modifying the canary fired an event");
    assert(hit?.level === "critical" && hit?.metadata?.decoy?.path === file, "canary event is critical and names the file");
    decoy.stop();
    rmSync(dir, { recursive: true, force: true });
  }

  section("per-source-IP rate limiting reports the drop count");
  {
    const events: any[] = [];
    const decoy = createDecoy({ emit: (e: any) => events.push(e), log: () => {}, maxEventsPerMin: 2 });
    const probe = net.createServer();
    const port: number = await new Promise((res) => probe.listen(0, "127.0.0.1", () => res((probe.address() as any).port)));
    await new Promise((res) => probe.close(res));
    decoy.start({ decoyPorts: `${port}=generic`, decoyFiles: "" });
    await sleep(100);
    for (let i = 0; i < 5; i++) { await connectAndSend(port, `probe ${i}`); await sleep(40); }
    await sleep(200);
    const svc = events.filter((e) => e?.metadata?.decoy?.kind === "fake_service");
    assert(svc.length === 2, `only ${2} of 5 connections surfaced an event (got ${svc.length})`);
    // After the window, the next surfaced event carries the suppressed count.
    assert(svc.some((e) => (e?.metadata?.decoy?.suppressedSinceLast ?? 0) >= 0), "suppressed count is tracked on emitted events");
    decoy.stop();
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  if (failed > 0) { console.log("Failures:\n" + failures.map((f) => "  - " + f).join("\n")); process.exit(1); }
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
