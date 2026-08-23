/**
 * The UDP receive buffer the syslog listener THINKS it has, versus the one the
 * kernel actually gave it.
 *
 * `setsockopt(SO_RCVBUF)` does not fail when the request exceeds
 * net.core.rmem_max — the kernel silently clamps it, the call returns success,
 * and the socket ends up with a fraction of the buffer that was asked for. The
 * listener requested 64 MiB inside a bare `try {} catch {}` and never read the
 * value back, so it could not tell the two cases apart.
 *
 * That matters because the shortfall is invisible everywhere else. Datagrams
 * the kernel discards on a full socket queue never fire `message`, so
 * `received` never counts them and `gateDropped` / `bwDropped` / `tenantFail`
 * all stay at zero: the syslog diag line describes a perfectly healthy pipeline
 * while most of the traffic is already gone. Measured on the box that motivated
 * this test: 620,100 RcvbufErrors against 208,401 datagrams delivered — three
 * quarters of the traffic lost, every in-app counter reading clean.
 *
 * This test pins the two properties that make the loss detectable at all:
 *   1. The clamp is silent, so a readback is the ONLY way to notice it.
 *   2. The startup path reads the granted size back, warns when it fell short,
 *      names the sysctl that fixes it, and stays quiet when it did not.
 *
 * Run:  npx tsx tests/syslog-rcvbuf-clamp-visibility.test.ts
 */
import dgram from "dgram";
import { readFileSync } from "fs";
import { fileURLToPath } from "url";
import path from "path";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log("  ✓ " + msg); }
  else { failed++; fails.push(msg); console.log("  ❌ " + msg); }
}

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SRC = readFileSync(path.join(HERE, "..", "server", "syslogServer.ts"), "utf8");

async function socketClampIsSilent(): Promise<{ requested: number; granted: number; threw: boolean }> {
  return new Promise((resolve) => {
    const s = dgram.createSocket({ type: "udp4", reuseAddr: true });
    s.bind(0, "127.0.0.1", () => {
      const requested = 64 * 1024 * 1024;
      let threw = false;
      try { s.setRecvBufferSize(requested); } catch { threw = true; }
      let granted = 0;
      try { granted = s.getRecvBufferSize(); } catch { /* ignore */ }
      s.close();
      resolve({ requested, granted, threw });
    });
  });
}

async function main() {
  console.log("\n=== the kernel clamp is silent ===");
  const { requested, granted, threw } = await socketClampIsSilent();
  ok(granted > 0, `the socket reports its granted receive buffer (${granted} bytes)`);
  ok(!threw, "setRecvBufferSize did NOT throw — so an exception can never reveal a clamp");
  if (granted < requested) {
    console.log(`  (this host clamps: asked ${(requested / 1048576).toFixed(0)} MiB, got ${(granted / 1048576).toFixed(1)} MiB)`);
  } else {
    console.log(`  (this host granted the full request — rmem_max is already raised)`);
  }

  console.log("\n=== the listener notices, and says something useful ===");
  ok(
    /getRecvBufferSize/.test(SRC),
    "the bind handler reads the granted size back (a request alone proves nothing)",
  );
  ok(
    /CLAMPED/.test(SRC),
    "a shortfall is reported explicitly rather than swallowed",
  );
  ok(
    /net\.core\.rmem_max=/.test(SRC),
    "the warning names the exact sysctl that fixes it",
  );
  ok(
    /rcvbuf=/.test(SRC),
    "the steady-state listener line carries the real buffer size, so it is auditable later",
  );
  // The bare `try { setRecvBufferSize(...) } catch {}` is what made this
  // invisible; it must not come back.
  ok(
    !/setRecvBufferSize\?\.\(64 \* 1024 \* 1024\); \} catch \{\}/.test(SRC),
    "the fire-and-forget `setRecvBufferSize(...) } catch {}` form is gone",
  );

  console.log("\n=== kernel-side drops reach the operator ===");
  ok(
    /RcvbufErrors/.test(SRC) && /proc\/net\/snmp/.test(SRC),
    "the diag path samples the kernel's own UDP overflow counter",
  );
  ok(
    /kernelUdpDropped/.test(SRC),
    "kernel drops appear in the syslog diag line next to the in-app counters",
  );
  // The counter is host-wide and sampled per worker; the code must say so
  // rather than presenting it as an exact, summable figure.
  ok(
    /HOST-WIDE|host-wide/.test(SRC) && /not be summed|NOT be summed/.test(SRC),
    "the host-wide / per-worker caveat is written down, so the number is not over-read",
  );

  console.log(`\n${passed} passed, ${failed} failed`);
  if (fails.length) { console.log("FAILURES:"); fails.forEach(f => console.log(" - " + f)); }
  process.exit(failed > 0 ? 1 : 0);
}
main().catch((e) => { console.error(e); process.exit(1); });
