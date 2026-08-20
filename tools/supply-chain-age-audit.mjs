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
 * WHAT IT CHECKS BY DEFAULT. The versions this branch changed, against
 * `git show HEAD:pnpm-lock.yaml` — the entries a reviewer is being asked to
 * accept. `--all` checks every locked package instead, which is the right mode
 * for a release artifact and much slower (one registry document per package).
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
 *   node tools/supply-chain-age-audit.mjs [--all] [--json]
 *
 * #StumpIndustriesLLC;)
 */
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const checkAll = process.argv.includes("--all");
const asJson = process.argv.includes("--json");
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
/** `packages:` keys are `name@version` — scoped names carry a leading `@`. */
function lockedVersions(src) {
  const out = new Map();
  const section = src.slice(src.indexOf("\npackages:"));
  for (const m of section.matchAll(/^ {2}((?:@[^/\s]+\/)?[^@\s/][^@\s]*)@([^:\s]+):$/gm)) {
    // Peer-suffixed keys (`foo@1.2.3(bar@4.5.6)`) resolve to the same publish.
    out.set(m[1], m[2].replace(/\(.*$/, ""));
  }
  return out;
}

const current = lockedVersions(readFileSync(join(ROOT, "pnpm-lock.yaml"), "utf8"));
let subjects;
if (checkAll) {
  subjects = [...current.entries()];
} else {
  let baseline = new Map();
  try {
    baseline = lockedVersions(execFileSync("git", ["show", "HEAD:pnpm-lock.yaml"], { cwd: ROOT, encoding: "utf8", maxBuffer: 64 << 20 }));
  } catch {
    console.log("  (no committed lockfile to diff against — checking everything)");
    baseline = new Map();
  }
  subjects = [...current.entries()].filter(([name, ver]) => baseline.get(name) !== ver);
}

if (subjects.length === 0) {
  console.log(`\n✅ No locked version changed against HEAD — nothing to age-check.\n`);
  process.exit(0);
}

console.log(`\n  Release-age audit — window ${minAgeMinutes} minutes (${(minAgeMinutes / 1440).toFixed(1)} days)`);
console.log(`  ${subjects.length} package version(s)${checkAll ? " (all locked)" : " changed against HEAD"}\n`);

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
    const [name, version] = subjects[cursor++];
    try {
      const { at, versionCount } = await publishedAt(name, version);
      const ageMs = now - at.getTime();
      if (ageMs < windowMs) {
        findings.push({ name, version, at: at.toISOString(), ageHours: +(ageMs / 3_600_000).toFixed(1), versionCount, excluded: excluded.has(name) });
      }
    } catch (e) {
      unknown.push({ name, version, why: e?.message ?? String(e) });
    }
  }
}));

findings.sort((a, b) => a.ageHours - b.ageHours);

if (asJson) {
  console.log(JSON.stringify({ minAgeMinutes, checked: subjects.length, findings, unknown }, null, 2));
}

// A package excluded from the policy must be pinned exactly, or nothing decides
// its version at all — the exclusion would be a hole rather than a decision.
const overrideBlock = workspaceSrc.slice(workspaceSrc.indexOf("\noverrides:"));
const unpinnedExclusions = [...excluded].filter(
  (name) => !new RegExp(`^\\s+${name.replace(/[.*+?^\${}()|[\\]\\\\]/g, "\\\\$&")}:\\s*\\d+\\.\\d+\\.\\d+\\s*$`, "m").test(overrideBlock),
);

if (!asJson) {
  if (unknown.length) {
    console.log(`  ℹ ${unknown.length} package(s) could not be checked (private registry, unpublished, network):`);
    for (const u of unknown.slice(0, 10)) console.log(`      ${u.name}@${u.version} — ${u.why}`);
    if (unknown.length > 10) console.log(`      … and ${unknown.length - 10} more`);
    console.log("");
  }

  if (findings.length === 0) {
    console.log(`✅ Every checked package predates the ${(minAgeMinutes / 1440).toFixed(1)}-day window.\n`);
  } else {
    console.log(`  ${findings.length} package version(s) inside the window:\n`);
    for (const f of findings) {
      const tag = f.excluded ? "  [excluded — pinned deliberately]" : "";
      console.log(`   ${`${f.name}@${f.version}`.padEnd(42)} ${String(f.ageHours).padStart(7)}h old   ${f.at}${tag}`);
      // A package with very few releases, or a long-dormant one waking up, is the
      // shape worth a second look — it is how read-cache 1.0.1 reached Build 52.
      if (f.versionCount <= 5) console.log(`      └ only ${f.versionCount} version(s) ever published — check provenance before accepting`);
    }
    console.log("");
  }
}

const blocking = findings.filter((f) => !f.excluded);
if (unpinnedExclusions.length) {
  console.log(`❌ ${unpinnedExclusions.length} package(s) are excluded from the age policy but carry no exact pin:`);
  for (const n of unpinnedExclusions) console.log(`   ${n}`);
  console.log("   An exclusion says \"do not age-check this\" — something still has to choose the version.\n");
}
if (blocking.length) {
  console.log(`❌ ${blocking.length} package version(s) are younger than the declared window.`);
  console.log("   Pin to a version that predates it, wait for the window to pass before cutting");
  console.log("   the release, or — if it must ship — record a time-bound exception naming the");
  console.log("   package, version, integrity hash, dependency path, reviewer and expiry.\n");
}
process.exit(blocking.length || unpinnedExclusions.length ? 1 : 0);
