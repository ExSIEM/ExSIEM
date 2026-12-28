/** ExSIEM — release regression test. */
/**
 * The service can read the public TLS certificate the installer puts in place.
 *
 * install.sh created /etc/exsiem/tls as root:root 0750. The certificate inside
 * is public (0644) and nginx serves it — but the application runs as an
 * unprivileged user, could not enter the directory, and System Health's
 * certificate card read "EACCES: permission denied, open
 * '/etc/exsiem/tls/server.crt'" on a working HTTPS install (EXSIEM-121-09).
 * The directory is 0755 now; the private key's own mode (0600, root) is what
 * protects the key, and this checks that too.
 *
 *   npx tsx tests/the-service-can-read-its-public-certificate.test.ts
 */
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, chmodSync, statSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

let passed = 0, failed = 0;
const ok = (c: unknown, m: string) => { if (c) { passed++; console.log(`  ✓ ${m}`); } else { failed++; console.log(`  ✗ ${m}`); } };
const sh = readFileSync(new URL("../install.sh", import.meta.url), "utf8");

console.log("\n1. Every place the installer creates the TLS directory");
{
  const dirs = [...sh.matchAll(/^.*install -d -o root -g root -m (\d{4}) (?:\/etc\/exsiem\/tls\b|"\$dir").*$/gm)].filter((m) => /exsiem\/tls|"\$dir"/.test(m[0]));
  ok(dirs.length >= 4, `the directory is created in ${dirs.length} places (self-signed, staged upload, supplied certificate, cluster CA)`);
  ok(dirs.every((m) => m[1] === "0755"), `each makes it 0755 — enterable by the service  [${dirs.map((m) => m[1]).join(", ")}]`);
  ok(!/install -d[^\n]*-m 0750[^\n]*(?:exsiem\/tls|"\$dir")/.test(sh), "none is left at 0750");
}

console.log("\n2. The private key is still root's alone");
{
  const keys = [...sh.matchAll(/install -o root -g root -m (\d{4}) [^\n]*(?:server\.key|\$KEY_DST)/g)];
  ok(keys.length >= 2 && keys.every((m) => m[1] === "0600"), `every key install is 0600  [${keys.map((m) => m[1]).join(", ")}]`);
  ok(/chown root:root "\$crt" "\$key"; chmod 0644 "\$crt"; chmod 0600 "\$key"/.test(sh), "the self-signed pair is 0644 certificate, 0600 key");
  const certs = [...sh.matchAll(/install -o root -g root -m (\d{4}) [^\n]*server\.crt/g)];
  ok(certs.length >= 2 && certs.every((m) => m[1] === "0644"), "the certificate is 0644");
}

console.log("\n3. What those modes mean on a real filesystem");
{
  // The same layout under a temp root: a 0755 directory, a 0644 certificate, a 0600 key.
  const root = mkdtempSync(join(tmpdir(), "exsiem-tls-"));
  const dir = join(root, "tls"); mkdirSync(dir);
  writeFileSync(join(dir, "server.crt"), "-----BEGIN CERTIFICATE-----\n"); writeFileSync(join(dir, "server.key"), "-----BEGIN PRIVATE KEY-----\n");
  chmodSync(join(dir, "server.crt"), 0o644); chmodSync(join(dir, "server.key"), 0o600);
  const other = (mode: number, file: string) => {
    chmodSync(dir, mode);
    // "other" may enter the directory and read the file iff the directory has o+x and the file o+r.
    const d = statSync(dir).mode, f = statSync(join(dir, file)).mode;
    return (d & 0o001) !== 0 && (f & 0o004) !== 0;
  };
  ok(other(0o755, "server.crt") === true, "0755: another user can read the certificate");
  ok(other(0o755, "server.key") === false, "0755: and still cannot read the key");
  ok(other(0o750, "server.crt") === false, "0750 (the old mode): another user cannot reach even the certificate");
  // Where a second unprivileged account exists to try it with, try it.
  if (process.getuid?.() === 0 && spawnSync("id", ["nobody"]).status === 0) {
    chmodSync(root, 0o755); chmodSync(dir, 0o755);
    const crt = spawnSync("su", ["nobody", "-s", "/bin/sh", "-c", `cat ${JSON.stringify(join(dir, "server.crt"))}`], { encoding: "utf8" });
    const key = spawnSync("su", ["nobody", "-s", "/bin/sh", "-c", `cat ${JSON.stringify(join(dir, "server.key"))}`], { encoding: "utf8" });
    if (crt.error || /cannot|not found|Authentication/i.test(crt.stderr ?? "") && crt.status !== 0 && !/Permission denied/.test(crt.stderr ?? "")) console.log("  · (no usable second account on this host — the mode-bit check above stands)");
    else {
      ok(crt.status === 0 && /BEGIN CERTIFICATE/.test(crt.stdout), "as the unprivileged account `nobody`: the certificate is readable");
      ok(key.status !== 0, "as `nobody`: the key is not");
    }
  }
  rmSync(root, { recursive: true, force: true });
}

console.log(`\n${failed === 0 ? "✅" : "❌"} the-service-can-read-its-public-certificate: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
