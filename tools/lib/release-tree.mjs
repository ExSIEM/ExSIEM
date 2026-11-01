/** ExSIEM — what a complete release tree must hold. */
/**
 * The files a release's own contracts name: every repository path a CI
 * workflow `run:` line or a package script runs, and every source a Dockerfile
 * COPYs. A tree missing any of them is not a release — 2.1399.0 reached an
 * assessor cut off part-way, and each missing file surfaced only as its own
 * failure deep in a job. Read by two checks, so they cannot drift apart:
 *
 *   - tests/every-file-ci-and-the-package-scripts-run-is-in-the-tree.test.ts,
 *     on the checked-out tree;
 *   - tools/check-release-zip.mjs, on a zip before it is sent or installed.
 *
 * Pure: the caller says how to test a path and list a directory, so the same
 * rules run against a filesystem or a zip's entry list.
 */

// A repository path in a command: a top-level source directory, then a file
// with a code or script extension. Not when it follows "/", "$", "{" or "." —
// "$INSTALL_DIR/tools/x.cjs" or "./dist/…" is a path somewhere else.
const TOP = "tests|tools|scripts|deploy|agent|agent-addons|packaging|server|client|shared|docker|bench|art-runner|go-processor|migrations";
export const PATH_RE = new RegExp(`(?<![\\w$./{-])((?:${TOP})/[\\w./@+-]+\\.(?:ts|tsx|mts|mjs|cjs|js|sh|py|ps1|go|sql))\\b`, "g");

/** The repository paths a command line names (globs and variables left out). */
export const pathsIn = (text) => [...text.matchAll(PATH_RE)].map((m) => m[1]).filter((p) => !/[*$]/.test(p));

/** The Dockerfiles a release builds from. */
export const DOCKERFILES = ["Dockerfile", "Dockerfile.art-runner", "deploy/Dockerfile", "deploy/Dockerfile.ai-service", "go-processor/Dockerfile"];

/**
 * Files whose absence means the tree is not a release, whatever else it holds:
 * the manifest and both lockfiles, the TypeScript and Vite configuration, the
 * installer pair, the schema applier and test runner, the two gates `npm test`
 * and `npm run test:gate` run. All of them were missing from the 2.1399.0
 * archive the assessor received.
 */
export const RELEASE_SENTINELS = [
  "package.json", "VERSION", "package-lock.json", "pnpm-lock.yaml", "pnpm-workspace.yaml",
  "tsconfig.json", "vite.config.ts", "install.sh", "uninstall.sh", ".env.example", "README.md",
  "server/index.ts", "tools/db-push.cjs", "tools/run-tests.cjs",
  "tests/smoke.test.ts", "tests/security-regression.test.ts",
];

/** The COPY sources of a Dockerfile (not --from stages), each a path or a glob. */
export function copySources(dockerfile) {
  const out = [];
  for (const raw of dockerfile.split("\n")) {
    const line = raw.trim();
    if (!/^COPY\s/i.test(line) || /--from=/i.test(line)) continue;
    const args = line.replace(/^COPY\s+/i, "").split(/\s+/).filter((a) => !a.startsWith("--"));
    out.push(...args.slice(0, -1));   // the last argument is the destination
  }
  return out;
}

const posixDirname = (p) => { const i = p.lastIndexOf("/"); return i < 0 ? "." : p.slice(0, i); };
const join = (a, b) => (a === "." || a === "" ? b : `${a}/${b}`);

/**
 * Whether a COPY source exists in the build context: the repository root or
 * the Dockerfile's own directory. `exists(path)` tests a file or directory;
 * `listDir(dir)` names a directory's entries (for a glob source).
 */
export function copySourceFound(src, dockerfileDir, { exists, listDir }) {
  const clean = src.replace(/\/$/, "").replace(/^\.\//, "");
  if (clean === "." || clean === "") return true;   // `COPY . .` — the build context itself
  for (const base of [".", dockerfileDir]) {
    if (clean.includes("*") || clean.includes("?")) {
      const re = new RegExp(`^${clean.split("/").pop().replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`);
      const sub = posixDirname(clean);
      const dir = sub === "." ? base : join(base, sub);
      if ((listDir(dir === "." ? "" : dir) ?? []).some((n) => re.test(n))) return true;
    } else if (exists(join(base, clean))) return true;
  }
  return false;
}

/**
 * Every path the tree's own contracts name that the tree does not hold.
 * `read(path)` returns a file's text or null; `list(dir)` names the files in a
 * directory ("" is the root). Returns [where, path] pairs, and how many
 * references were read, so a caller can tell "none missing" from "none read".
 */
export function missingReferences({ read, exists, listDir }) {
  const refs = [];
  for (const f of (listDir(".github/workflows") ?? []).filter((n) => /\.ya?ml$/.test(n)).sort()) {
    (read(`.github/workflows/${f}`) ?? "").split("\n").forEach((line, i) => {
      for (const p of pathsIn(line)) refs.push([`.github/workflows/${f}:${i + 1}`, p]);
    });
  }
  let scripts = {};
  try { scripts = JSON.parse(read("package.json") ?? "{}").scripts ?? {}; } catch { /* reported by the caller's sentinel check */ }
  for (const [name, cmd] of Object.entries(scripts)) for (const p of pathsIn(String(cmd))) refs.push([`package.json scripts.${name}`, p]);
  const missing = refs.filter(([, p]) => !exists(p));
  let copies = 0;
  for (const df of DOCKERFILES) {
    const text = read(df);
    if (text == null) continue;
    for (const src of copySources(text)) {
      copies++;
      if (!copySourceFound(src, posixDirname(df), { exists, listDir })) missing.push([df, src]);
    }
  }
  return { missing, references: refs.length, copies };
}
