/**
 * An upgrade that cannot reach its own database must STOP, not carry on.
 *
 * WHAT WENT WRONG. `setup_database()` rotates the app user's password on every
 * run — including a reinstall over a working install:
 *
 *     DB_PASSWORD=$(openssl rand -hex 32)
 *     sudo -u postgres psql -c "ALTER USER ${DB_USER} WITH PASSWORD '…';" 2>/dev/null || true
 *
 * When that ALTER does not take, the new password is in .env and the old one is
 * in the database. A credential smoke test right below catches exactly this —
 * and then said so with `print_error`, which in this script only prints:
 *
 *     print_error()   { echo -e "${RED}[ERROR]${NC} $1" >&2; }
 *
 * So the installer continued. It wrote the .env holding the rejected password,
 * ran db:push (which could not connect), built, and restarted the service,
 * producing a SIEM that boots and cannot reach its own database — with the real
 * cause hundreds of lines up the scroll and the banner long gone. The same
 * shape as the apt-index failure that reported "System up to date", and the
 * same reason it is dangerous: the box was working five minutes earlier, and
 * its own upgrade broke it.
 *
 * Stopping at the smoke test leaves it recoverable: the database still holds
 * its data and its previous password, and the old .env is in the .env.bak.*
 * the installer wrote beside it.
 *
 * HOW THIS TESTS IT. The real smoke-test block is lifted out of install.sh and
 * run against a shimmed `psql` that refuses the password, with the installer's
 * own print_* helpers. It asserts on the EXIT STATUS, because "it printed
 * something red" is what the defect already did.
 *
 * Run:
 *   npx tsx tests/install-stops-on-rejected-db-password.test.ts
 */
import { execFileSync } from "child_process";
import { mkdtempSync, writeFileSync, chmodSync, rmSync, readFileSync } from "fs";
import { tmpdir } from "os";
import { dirname, join } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
function ok(cond: any, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ✗ FAIL: ${msg}`); }
}

const here = dirname(fileURLToPath(import.meta.url));
const script = readFileSync(join(here, "..", "install.sh"), "utf8");

/**
 * The smoke-test block, byte for byte from install.sh: from its banner comment
 * to the `fi` that closes the outer `if`. Taken from the source rather than
 * restated, so a rewrite that drops the exit is caught here.
 *
 * Found by MATCHING if/fi, not by searching for the `exit 1`. The first version
 * of this did search for it, which meant that with the defect reintroduced the
 * extractor ran on past the block to some later `exit 1` in install.sh and
 * pulled in unrelated code — so the gate went red in the wrong place and said
 * nothing about the behaviour it exists to pin. A gate must not depend on the
 * thing it is checking for in order to find what to check.
 */
function extractSmokeTest(): string {
  const lines = script.split("\n");
  const from = lines.findIndex((l) => l.startsWith("    # ── DB credential smoke test ─"));
  if (from < 0) throw new Error("smoke-test block not found in install.sh");
  let depth = 0;
  for (let i = from; i < lines.length; i++) {
    const t = lines[i].trim();
    if (t.startsWith("if ")) depth++;
    else if (t === "fi") {
      depth--;
      if (depth === 0) return lines.slice(from, i + 1).join("\n") + "\n";
    }
  }
  throw new Error("could not find the end of the smoke-test block");
}

const block = extractSmokeTest();
ok(block.includes("PGPASSWORD"), "extracted the credential smoke test from install.sh");
ok(/exit 1/.test(block), "the extracted block contains the stop — a print alone is what the defect did");

/** Run the real block with `psql` shimmed to accept or reject the password. */
function run(psqlAccepts: boolean): { status: number; out: string } {
  const dir = mkdtempSync(join(tmpdir(), "dbsmoke-"));
  try {
    // `psql` succeeds only when the password matches CORRECT_PASSWORD; the
    // shim also stands in for `sudo -u postgres psql`, whose GRANT repair runs
    // between the two attempts and must not rescue a wrong password.
    writeFileSync(join(dir, "psql"), `#!/usr/bin/env bash
for a in "$@"; do case "$a" in "SELECT 1;") sel=1 ;; esac; done
if [[ "\${sel:-}" == "1" ]]; then
  if [[ "\${PGPASSWORD:-}" == "\${CORRECT_PASSWORD:-}" ]]; then echo 1; exit 0; fi
  echo "psql: error: connection failed: FATAL:  password authentication failed for user \\"exsiem\\"" >&2
  exit 2
fi
exit 0
`);
    writeFileSync(join(dir, "sudo"), `#!/usr/bin/env bash
# strip: sudo -u postgres <cmd> ...
shift 2; exec "$@"
`);
    chmodSync(join(dir, "psql"), 0o755);
    chmodSync(join(dir, "sudo"), 0o755);

    const prog = `#!/usr/bin/env bash
set -e
export PATH="${dir}:$PATH"
RED=''; NC=''; YELLOW=''; GREEN=''
print_success() { echo "[OK] $1"; }
print_warning() { echo "[WARN] $1"; }
print_error()   { echo "[ERROR] $1" >&2; }
DB_HOST=localhost; DB_PORT=5432; DB_NAME=exsiem; DB_USER=exsiem
SERVICE_USER=exsiem; INSTALL_DIR="${dir}/opt"
mkdir -p "$INSTALL_DIR"
DB_PASSWORD="the-new-one"
export CORRECT_PASSWORD="${psqlAccepts ? "the-new-one" : "the-old-one"}"
_alter_err="FATAL:  must be superuser to alter superusers"
${block}
echo "REACHED-THE-NEXT-STEP"
`;
    const f = join(dir, "run.sh");
    writeFileSync(f, prog);
    try {
      const out = execFileSync("bash", [f], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
      return { status: 0, out };
    } catch (e: any) {
      return { status: e?.status ?? -1, out: String(e?.stdout ?? "") + String(e?.stderr ?? "") };
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log("\n=== a database that rejects the rotated password stops the install ===");
{
  const r = run(false);
  // THE ASSERTION THAT MATTERS. Not "did it warn" — it always warned.
  ok(r.status !== 0, `the installer exits non-zero (got ${r.status}) instead of continuing`);
  ok(!r.out.includes("REACHED-THE-NEXT-STEP"),
    "nothing after the smoke test runs — no .env written, no schema push, no service restart");
  ok(/rotates this password on every run/.test(r.out),
    "…and the message says WHY a working box just broke: the password was rotated");
  ok(/env\.bak/.test(r.out),
    "…and where the previous .env is, so the operator can recover rather than guess");
  ok(/must be superuser to alter superusers/.test(r.out),
    "…and what PostgreSQL actually said when the password was set, which 2>/dev/null used to discard");
  ok(/ALTER USER/.test(r.out) && /DATABASE_URL=/.test(r.out),
    "…and both commands needed to fix it by hand");
}

console.log("\n=== a database that accepts it carries straight on ===");
{
  const r = run(true);
  ok(r.status === 0, "a healthy reinstall is untouched — it exits 0");
  ok(r.out.includes("REACHED-THE-NEXT-STEP"), "…and the install continues to the next step");
  ok(/smoke test passed/.test(r.out), "…having reported the smoke test passed");
  ok(!/\[ERROR\]/.test(r.out), "…with nothing printed in red");
}

console.log(`\n${failed === 0 ? "✅" : "❌"} ${passed} passed, ${failed} failed`);
if (failed > 0) {
  console.log("\nFailures:");
  for (const f of fails) console.log(`  - ${f}`);
  process.exit(1);
}
