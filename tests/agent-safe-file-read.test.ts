/**
 * The root agent must not be hangable or leakable through user-owned file paths.
 *
 * exsiem-persist.js reads shell init files inside user-owned home dirs (~/.bashrc,
 * ~/.profile, ~/.zshrc, ~/.bash_profile) and exsiem-identity.js reads
 * ~/.ssh/authorized_keys — both AS ROOT, both via a plain fs.readFileSync with no
 * O_NOFOLLOW, no regular-file check and no size cap. An unprivileged local user owns
 * those paths, which gave them two attacks:
 *
 *  1. PERMANENT EDR BLACKOUT — `mkfifo ~/.bashrc`. open(2) on a FIFO with no writer
 *     blocks FOREVER; fs.readFileSync never returns, so the caller's try/catch never
 *     runs. These collectors are driven synchronously on the agent's single event loop,
 *     so ONE mkfifo froze the whole root agent: no heartbeat, no log shipping, no spool
 *     flush, no other collectors, no remote config or kill-switch — the host's EDR
 *     silently dead while the process still looked alive.
 *  2. ROOT-PRIVILEGED ARBITRARY READ — `ln -sf /etc/shadow ~/.bashrc`. Root followed the
 *     symlink and the contents were shipped into the log stream.
 *
 * Fix: the modules' DEFAULT reader is now safeReadTextSync — O_NOFOLLOW (refuse a
 * symlinked final component) + O_NONBLOCK (never block on a FIFO) + fstat S_ISREG
 * (refuse FIFO/device/socket/dir) + a size cap — returning null on refusal.
 *
 * This exercises the REAL modules against a REAL FIFO and a REAL symlink.
 *
 * Usage: npx tsx tests/agent-safe-file-read.test.ts
 */
import { execFileSync } from "child_process";
import { mkdtempSync, writeFileSync, symlinkSync, rmSync, mkdirSync, readFileSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, "..");
const require_ = createRequire(import.meta.url);

let passed = 0, failed = 0;
function ok(cond: boolean, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// Evaluate the WHOLE real module in a CommonJS wrapper and hand back its module-private
// safeReadTextSync. Evaluating the entire file (rather than regex-extracting the function)
// means the reader runs with its real module-scope constants and its real `fs` — i.e. the
// exact code that ships, not a reconstruction.
function loadSafeReader(relPath: string): (p: string) => string | null {
  const abs = join(ROOT, relPath);
  const src = readFileSync(abs, "utf8");
  const factory = new Function(
    "require", "module", "exports", "__filename", "__dirname",
    `${src}\n;return safeReadTextSync;`,
  );
  const mod: any = { exports: {} };
  return factory(require_, mod, mod.exports, abs, dirname(abs));
}

const tmp = mkdtempSync(join(tmpdir(), "exsiem-safe-read-"));
try {
  const secret = join(tmp, "secret.txt");
  writeFileSync(secret, "TOP-SECRET-SHADOW-CONTENT");

  for (const relPath of ["agent/exsiem-persist.js", "agent/exsiem-identity.js"]) {
    const label = relPath.split("/").pop();
    const safeRead = loadSafeReader(relPath);

    // ── 1. A regular file still reads normally (no functional regression) ──────
    const normal = join(tmp, `normal-${label}`);
    writeFileSync(normal, "export PATH=/usr/bin\n");
    ok(safeRead(normal) === "export PATH=/usr/bin\n", `${label}: a normal regular file still reads correctly`);

    // ── 2. A FIFO must be refused IMMEDIATELY, not block ──────────────────────
    const fifo = join(tmp, `fifo-${label}`);
    execFileSync("mkfifo", [fifo]);
    const t0 = Date.now();
    const fifoResult = safeRead(fifo);
    const elapsed = Date.now() - t0;
    ok(fifoResult === null, `${label}: a FIFO (mkfifo ~/.bashrc) is refused → null, not treated as content`);
    ok(elapsed < 2000, `${label}: the FIFO open returned in ${elapsed}ms instead of blocking the root agent forever`);

    // ── 3. A symlink to a sensitive file must be refused (O_NOFOLLOW) ─────────
    const link = join(tmp, `link-${label}`);
    symlinkSync(secret, link);
    const linkResult = safeRead(link);
    ok(linkResult === null, `${label}: a symlink (ln -sf /etc/shadow ~/.bashrc) is refused → null`);
    ok(linkResult !== "TOP-SECRET-SHADOW-CONTENT", `${label}: the symlink target's contents are NOT read as root`);

    // ── 4. A directory is refused (not a regular file) ────────────────────────
    const dir = join(tmp, `dir-${label}`);
    mkdirSync(dir);
    ok(safeRead(dir) === null, `${label}: a directory is refused → null`);

    // ── 5. A missing path is refused (unchanged failure contract) ─────────────
    ok(safeRead(join(tmp, `nope-${label}`)) === null, `${label}: a missing path returns null (contract unchanged)`);
  }

  // ── 6. readText must pass null through, not stringify it to "null" ──────────
  // The hardened reader signals refusal by RETURNING null rather than throwing; if
  // readText still did String(v) the callers' `text == null` checks would see the
  // literal string "null" and record it as real file content.
  for (const relPath of ["agent/exsiem-persist.js", "agent/exsiem-identity.js"]) {
    const src = readFileSync(join(ROOT, relPath), "utf8");
    const label = relPath.split("/").pop();
    ok(/const v = deps\.readFileSync\(p\);\s*\n\s*return v == null \? null : String\(v\);/.test(src),
      `${label}: readText passes a null refusal through instead of String(null) → "null"`);
    ok(/readFileSync: options\.readFileSync \|\| \(\(p\) => safeReadTextSync\(p\)\)/.test(src),
      `${label}: the DEFAULT reader dep is safeReadTextSync (injected mocks still honored)`);
    ok(/O_NOFOLLOW/.test(src) && /O_NONBLOCK/.test(src) && /st\.isFile\(\)/.test(src),
      `${label}: the reader uses O_NOFOLLOW + O_NONBLOCK + a regular-file check`);
  }
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

console.log(`\n${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
