/**
 * Release-age audit — how old is what this release is actually shipping?
 *
 * THE GAP THIS FILLS. `minimumReleaseAge` in pnpm-workspace.yaml stops pnpm
 * RESOLVING onto a too-new package, which is the right place for the guard and
 * covers the ordinary path. It does not cover a lockfile edited by hand, one
 * produced by a different package manager, one carried over from a machine
 * where the setting was overridden, or an entry sitting inside the exclusion
 * list. Build 52 shipped a lockfile carrying three packages published the day
 * before the artifact was cut (B52-INST-001), and the way that was discovered
 * was an auditor's own install failing — not anything in the repo.
 *
 * So this asks the registry directly: for each locked package, when was THIS
 * version published, and is it older than the window the repo declares?
 *
 * BOTH LOCKFILES, because the repo ships two and the customer installs from the
 * one this gate was not reading. `install.sh` runs `npm ci` whenever it finds a
 * package-lock.json, so that file — not pnpm-lock.yaml — is the resolution a
 * paying customer actually gets, and npm has no `minimumReleaseAge` to hold it
 * back. The paragraph above already named "a lockfile produced by a different
 * package manager" as the gap this tool exists to close, and for two builds the
 * code did not look at one. Regenerating the npm lock to clear the Build 57
 * EOVERRIDE blocker pulled 21 entries inside the window, three of them 25 hours
 * old, while `pnpm audit:age` reported clean — correctly, about the other file.
 *
 * WHAT IT CHECKS BY DEFAULT: EVERYTHING. It used to default to "only what this
 * branch changed", with `--all` available for release artifacts — and that is
 * precisely how Build 54 shipped a lockfile carrying 34 versions younger than
 * the window. The gate ran, reported clean, and had never looked at the entries
 * nobody touched. A policy check that grades its own subset is not a gate, so
 * the expensive-but-honest mode is now the default and `--changed` is opt-in
 * for a quick pre-review pass.
 *
 * AN EXCLUDED PACKAGE IS STILL REPORTED, just not failed on: an exclusion means
 * "we decided about this one", and the decision is worth seeing. A package
 * excluded from the policy and NOT pinned to an exact version is failed
 * regardless, because then nothing at all is choosing which version ships.
 *
 * READ BEFORE QUOTING. A young package is not a compromised one. What this
 * measures is exposure: how long the ecosystem has had to notice a bad release
 * before it reaches this build. That is the whole claim.
 *
 * IT FAILS CLOSED, AND THAT IS WHY IT NEEDS THE NETWORK. Every answer here
 * comes from the registry, so a package whose publish time cannot be read has
 * not been checked — and for two years the tool PRINTED those under "could not
 * be checked" and then exited 0 anyway. Run with no network, that is 1,415
 * unchecked packages and a green tick: precisely the shape of gate the 2.1339.0
 * audit (M-06) asked to see wired into CI, which would have made an offline
 * runner look like a clean supply chain. An unresolved package is now a
 * FAILURE. When every package is unresolved the message says so plainly —
 * that is what "offline" looks like from in here, and it is not a pass.
 *
 * `--allow-unresolved` downgrades that to a warning, for the one legitimate
 * case: a dependency on a private or internal registry this host cannot reach.
 * It is opt-in, it is printed loudly, and no workflow passes it.
 *
 *   node tools/supply-chain-age-audit.mjs [--changed] [--json] [--allow-unresolved]
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
// `--all` is retained as a no-op alias so existing invocations keep working.
const checkChangedOnly = process.argv.includes("--changed");
const checkAll = !checkChangedOnly;
const asJson = process.argv.includes("--json");
// A package the registry would not answer for is a package this audit did not
// check. Failing on it is the default; see the header for the one exception.
const allowUnresolved = process.argv.includes("--allow-unresolved");
const REGISTRY = (process.env.NPM_CONFIG_REGISTRY ?? "https://registry.npmjs.org").replace(/\/$/, "");

// ── The policy the repo declares ─────────────────────────────────────────────
const workspaceSrc = readFileSync(join(ROOT, "pnpm-workspace.yaml"), "utf8");
const minAgeMinutes = Number(/^minimumReleaseAge:\s*(\d+)/m.exec(workspaceSrc)?.[1] ?? 0);
if (!minAgeMinutes) {
  console.error("✗ pnpm-workspace.yaml declares no minimumReleaseAge — nothing to audit against.");
  process.exit(2);
}
const excludeBlock = /^minimumReleaseAgeExclude:\s*$((?:\n\s+-\s*\S+)*)/m.exec(workspaceSrc)?.[1] ?? "";
const excluded = new Set([...excludeBlock.matchAll(/-\s*(\S+)/g)].map((m) => m[1]));
const windowMs = minAgeMinutes * 60_000;

// ── What is locked ───────────────────────────────────────────────────────────
/**
 * `packages:` keys are `name@version` — scoped names carry a leading `@`.
 *
 * pnpm QUOTES any key that starts with `@`, so a scoped entry is written
 * `'@aws-sdk/client-s3@3.1113.0':`. The first version of this matcher required
 * the name to follow the indent directly and therefore skipped every scoped
 * package in the file — 496 of 1,065 entries, including the entire AWS SDK.
 * It reported the remainder as clean, which is worse than not having run: a
 * gate that silently covers half the artifact reads exactly like one that
 * covers all of it (B54-INST-001).
 *
 * The map is keyed by `name@version`, not by name. Keyed by name, a package
 * locked at several versions collapsed to ONE entry and the rest were never
 * age-checked — esbuild alone is locked four times here. That hid a further 151
 * versions on top of the scoped ones.
 *
 * So the parse is now checked against the file rather than trusted. Every
 * package block carries exactly one `resolution:` line, which gives an
 * independent count of what SHOULD have been found; a shortfall throws instead
 * of quietly narrowing the audit.
 */
function lockedVersions(src) {
  const out = new Map();
  const start = src.indexOf("\npackages:");
  if (start < 0) throw new Error("pnpm-lock.yaml has no packages: section");
  // `snapshots:` repeats every key with its resolved dependency graph; parsing
  // it too would double-count without adding a single new package version.
  const snapAt = src.indexOf("\nsnapshots:", start);
  const section = src.slice(start, snapAt > 0 ? snapAt : undefined);

  for (const m of section.matchAll(/^ {2}'?((?:@[^/\s']+\/)?[^@\s'/][^@\s']*)@([^:\s']+)'?:$/gm)) {
    // Peer-suffixed keys (`foo@1.2.3(bar@4.5.6)`) resolve to the same publish.
    const version = m[2].replace(/\(.*$/, "");
    out.set(`${m[1]}@${version}`, { name: m[1], version });
  }

  const expected = (section.match(/^ {4}resolution: \{/gm) ?? []).length;
  if (expected > 0 && out.size < expected) {
    throw new Error(
      `lockfile parse found ${out.size} package(s) but the file declares ${expected} ` +
      `— refusing to audit a subset and call it clean. Fix the key matcher in lockedVersions().`,
    );
  }
  return out;
}

/**
 * The npm lockfile. Its `packages` keys are install PATHS, not `name@version`:
 * `node_modules/a/node_modules/b` is one entry for `b`, so the name is the
 * segment after the LAST `node_modules/` (or the entry's own `name`, which npm
 * writes for aliased and scoped installs). The root project is the empty key
 * and `link: true` entries point at workspace directories — neither is a
 * published version and neither is age-checkable.
 *
 * The same version can appear at many paths, so unlike the pnpm parse a smaller
 * map than the entry count is CORRECT here, and the shortfall check that guards
 * lockedVersions() would fire on every healthy lockfile. What must not happen
 * is an entry silently yielding no name or no version — that is the shape of
 * under-counting this file can actually take, so it throws instead.
 */
function lockedVersionsNpm(src) {
  const out = new Map();
  const packages = JSON.parse(src).packages;
  if (!packages) {
    throw new Error("package-lock.json has no packages section — lockfileVersion < 2?");
  }

  const unreadable = [];
  for (const [path, entry] of Object.entries(packages)) {
    if (path === "" || entry?.link) {
      continue;
    }
    const marker = path.lastIndexOf("node_modules/");
    const name = entry?.name ?? (marker < 0 ? "" : path.slice(marker + "node_modules/".length));
    if (!name || !entry?.version) {
      unreadable.push(path);
      continue;
    }
    out.set(`${name}@${entry.version}`, { name, version: entry.version });
  }

  if (unreadable.length) {
    throw new Error(
      `package-lock.json: ${unreadable.length} entr(ies) yielded no name@version ` +
      `(${unreadable.slice(0, 3).join(", ")}) — refusing to audit a subset and call it clean. ` +
      `Fix the path handling in lockedVersionsNpm().`,
    );
  }
  return out;
}

// Both lockfiles, each parsed in its own format. A version present in both is
// one subject carrying both filenames, so the registry is asked once and the
// report still says where it ships.
const LOCKFILES = [
  { file: "pnpm-lock.yaml", parse: lockedVersions },
  { file: "package-lock.json", parse: lockedVersionsNpm },
];

function lockedEverywhere(read) {
  const out = new Map();
  const found = [];
  for (const { file, parse } of LOCKFILES) {
    let src;
    try {
      src = read(file);
    } catch {
      continue; // absent here (or at HEAD, in --changed mode) — not an error
    }
    found.push(file);
    for (const [key, pkg] of parse(src)) {
      const seen = out.get(key);
      if (seen) {
        seen.locks.push(file);
      } else {
        out.set(key, { ...pkg, locks: [file] });
      }
    }
  }
  return { locked: out, found };
}

const { locked: current, found: lockFilesRead } = lockedEverywhere((f) => readFileSync(join(ROOT, f), "utf8"));
if (lockFilesRead.length === 0) {
  console.error("✗ no lockfile found — nothing to audit. Expected pnpm-lock.yaml and/or package-lock.json.");
  process.exit(2);
}

let subjects;
if (checkAll) {
  subjects = [...current.values()].map((p) => [p.name, p.version, p.locks]);
} else {
  const { locked: baseline } = lockedEverywhere((f) =>
    execFileSync("git", ["show", `HEAD:${f}`], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 << 20 }));
  if (baseline.size === 0) {
    console.log("  (no committed lockfile to diff against — checking everything)");
  }
  subjects = [...current.entries()]
    .filter(([key]) => !baseline.has(key))
    .map(([, p]) => [p.name, p.version, p.locks]);
}

if (subjects.length === 0) {
  console.log(`\n✅ No locked version changed against HEAD — nothing to age-check.`);
  console.log(`   (--changed mode: this says nothing about the rest of the lockfile. Run without it before a release.)\n`);
  process.exit(0);
}

console.log(`\n  Release-age audit — window ${minAgeMinutes} minutes (${(minAgeMinutes / 1440).toFixed(1)} days)`);
console.log(`  lockfiles: ${lockFilesRead.join(", ")}`);
console.log(`  ${subjects.length} package version(s)${checkAll ? " (every locked entry)" : " changed against HEAD — PARTIAL"}\n`);

// ── Ask the registry when each was published ─────────────────────────────────
async function publishedAt(name, version) {
  const res = await fetch(`${REGISTRY}/${name.replace("/", "%2f")}`, {
    headers: { accept: "application/json" },
  });
  if (!res.ok) throw new Error(`registry ${res.status}`);
  const doc = await res.json();
  const t = doc?.time?.[version];
  if (!t) throw new Error(`no publish time for ${version}`);
  return { at: new Date(t), versionCount: Object.keys(doc.time).length - 2 };
}

const CONCURRENCY = 12;
const findings = [];
const unknown = [];
const now = Date.now();

let cursor = 0;
await Promise.all(Array.from({ length: Math.min(CONCURRENCY, subjects.length) }, async () => {
  while (cursor < subjects.length) {
    const [name, version, locks] = subjects[cursor++];
    try {
      const { at, versionCount } = await publishedAt(name, version);
      const ageMs = now - at.getTime();
      if (ageMs < windowMs) {
        findings.push({ name, version, locks, at: at.toISOString(), ageHours: +(ageMs / 3_600_000).toFixed(1), versionCount, excluded: excluded.has(name) });
      }
    } catch (e) {
      unknown.push({ name, version, locks, why: e?.message ?? String(e) });
    }
  }
}));

findings.sort((a, b) => a.ageHours - b.ageHours);

if (asJson) {
  console.log(JSON.stringify({ minAgeMinutes, checked: subjects.length, findings, unknown, allowUnresolved }, null, 2));
}

// A package excluded from the policy must be pinned exactly, or nothing decides
// its version at all — the exclusion would be a hole rather than a decision.
const overrideBlock = workspaceSrc.slice(workspaceSrc.indexOf("\noverrides:"));
const unpinnedExclusions = [...excluded].filter(
  (name) => !new RegExp(`^\\s+${name.replace(/[.*+?^\${}()|[\\]\\\\]/g, "\\\\$&")}:\\s*\\d+\\.\\d+\\.\\d+\\s*$`, "m").test(overrideBlock),
);

if (!asJson) {
  if (unknown.length) {
    const verb = allowUnresolved ? "⚠ WARNING (--allow-unresolved)" : "❌";
    console.log(`  ${verb} ${unknown.length} package(s) could not be checked against the registry:`);
    for (const u of unknown.slice(0, 10)) console.log(`      ${u.name}@${u.version} — ${u.why}`);
    if (unknown.length > 10) console.log(`      … and ${unknown.length - 10} more`);
    // Every subject unresolved is not "some packages are odd", it is "this host
    // has no registry". Saying which one it is saves the next reader the
    // fifteen minutes it cost the first.
    if (unknown.length === subjects.length) {
      console.log("");
      console.log(`      Every one of the ${subjects.length} package(s) failed the same way, which is what`);
      console.log("      no network access to the registry looks like from in here. This audit");
      console.log("      cannot pass offline: an unchecked package is not an aged package.");
      console.log(`      Registry: ${REGISTRY}`);
    }
    console.log("");
  }

  if (findings.length === 0) {
    console.log(`✅ Every checked package predates the ${(minAgeMinutes / 1440).toFixed(1)}-day window.\n`);
  } else {
    console.log(`  ${findings.length} package version(s) inside the window:\n`);
    for (const f of findings) {
      const tag = f.excluded ? "  [excluded — pinned deliberately]" : "";
      console.log(`   ${`${f.name}@${f.version}`.padEnd(42)} ${String(f.ageHours).padStart(7)}h old   ${f.at}${tag}`);
      // Which artifact ships it decides what to do about it: pnpm-lock.yaml is
      // fixed by re-resolving, package-lock.json by `npm run lock:npm`.
      console.log(`      └ in ${f.locks.join(" + ")}`);
      // A package with very few releases, or a long-dormant one waking up, is the
      // shape worth a second look — it is how read-cache 1.0.1 reached Build 52.
      if (f.versionCount <= 5) console.log(`      └ only ${f.versionCount} version(s) ever published — check provenance before accepting`);
    }
    console.log("");
  }
}

const blocking = findings.filter((f) => !f.excluded);
// Unresolved == unchecked. See the header: printing these and exiting 0 is how
// an offline runner reported a clean supply chain.
const unresolvedBlocks = allowUnresolved ? 0 : unknown.length;
if (unresolvedBlocks) {
  console.log(`❌ ${unknown.length} package version(s) could not be checked, so they were not checked.`);
  console.log("   Restore registry access and re-run, or — only for a genuinely unreachable");
  console.log("   private registry — re-run with --allow-unresolved, which says in the log that");
  console.log("   these packages went unaudited.\n");
}
if (unpinnedExclusions.length) {
  console.log(`❌ ${unpinnedExclusions.length} package(s) are excluded from the age policy but carry no exact pin:`);
  for (const n of unpinnedExclusions) console.log(`   ${n}`);
  console.log("   An exclusion says \"do not age-check this\" — something still has to choose the version.\n");
}
if (blocking.length) {
  console.log(`❌ ${blocking.length} package version(s) are younger than the declared window.`);
  console.log("   Pin to a version that predates it, wait for the window to pass before cutting");
  console.log("   the release, or — if it must ship — record a time-bound exception naming the");
  console.log("   package, version, integrity hash, dependency path, reviewer and expiry.");
  if (blocking.some((f) => f.locks.includes("package-lock.json"))) {
    console.log("   For package-lock.json entries: `npm run lock:npm` re-resolves it with npm's");
    console.log("   own --before set to this window, which is how the npm side obeys a policy");
    console.log("   npm itself has no setting for.");
  }
  console.log("");
}
process.exit(blocking.length || unpinnedExclusions.length || unresolvedBlocks ? 1 : 0);
