/** ExSIEM — release regression test. */
/**
 * Every container image the repository builds from or runs is pinned to its
 * digest, with the tag beside it.
 *
 * A tag is a pointer its publisher moves: `node:22-alpine` named a different
 * image on most days of 2026, so the same ExSIEM release built twice could ship
 * two different Node runtimes, OpenSSLs and musl libcs, and nobody could say
 * which one a customer was running. The December 2026 assessment (RG-11) found
 * every base and service image floating except the osslsigncode build stage —
 * which meant the binary built there was copied into a production stage on a
 * different, unpinned base.
 *
 * So every `FROM` in a tracked Dockerfile and every `image:` in a tracked
 * compose file must read `name:tag@sha256:<64 hex>`:
 *   - the digest is what is pulled (Docker ignores the tag when both are given);
 *   - the tag is what a reader and Dependabot understand. Dependabot's `docker`
 *     and `docker-compose` entries in .github/dependabot.yml move the digest
 *     within its tag and never the tag itself (majors and minors ignored: the
 *     first run proposed ubuntu 22.04 → 22.10, python 3.11 → 3.13 and
 *     ClickHouse 24.3 → 24.12). A pin nobody bumps stops receiving the base
 *     image's security fixes, so the Dependabot coverage is checked here too.
 *   - one name:tag has one digest everywhere, so the two Dockerfiles and the
 *     two compose stacks cannot drift onto different images under one label.
 *
 * Compose images are collected two ways — a line scan and the parsed YAML — and
 * the two must agree, so a spelling the scan does not recognise cannot pass as
 * "not an image line".
 *
 * Run: npx tsx tests/container-images-are-digest-pinned.test.ts
 */
import { load as loadYaml, DEFAULT_SCHEMA, Type } from "js-yaml";
import { execFileSync } from "child_process";
import { readFileSync, existsSync } from "fs";
import { dirname, join, posix } from "path";
import { fileURLToPath } from "url";

let passed = 0, failed = 0;
const fails: string[] = [];
const ok = (c: boolean, msg: string) => {
  if (c) { passed++; console.log(`  ✅ ${msg}`); }
  else { failed++; fails.push(msg); console.log(`  ❌ ${msg}`); }
};

// Compose's own merge tags (`ports: !reset []`, `!override`) — read as plain values.
const COMPOSE_SCHEMA = DEFAULT_SCHEMA.extend(
  ["!reset", "!override"].flatMap((tag) =>
    (["scalar", "sequence", "mapping"] as const).map((kind) => new Type(tag, { kind, construct: (d: unknown) => d })),
  ),
);

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

// Directories outside the rule, each with the reason. An exemption that no
// longer matches a tracked file fails, so the list cannot outlive its files.
const EXEMPT: Record<string, string> = {
  "bench/pb-harness/":
    "benchmark harness, never shipped or run by an install; it pulls from Redpanda's own registry and names MinIO tags Docker Hub no longer serves",
};

const tracked = execFileSync("git", ["ls-files"], { cwd: ROOT, encoding: "utf8" }).split("\n").filter(Boolean);
const isDockerfile = (f: string) => /(^|\/)Dockerfile[^/]*$/.test(f);
const isCompose = (f: string) => /(^|\/)[^/]*compose[^/]*\.ya?ml$/.test(f);
const exemptFor = (f: string) => Object.keys(EXEMPT).find((p) => f.startsWith(p));

const dockerfiles = tracked.filter((f) => isDockerfile(f) && !exemptFor(f)).sort();
const composes = tracked.filter((f) => isCompose(f) && !exemptFor(f)).sort();

const PINNED = /^(?<name>[a-z0-9][a-z0-9._\/-]*(?::\d+)?\/?[a-z0-9._\/-]*):(?<tag>[A-Za-z0-9._-]+)@sha256:[0-9a-f]{64}$/;
const digestOf = new Map<string, { digest: string; where: string }>();

function checkRef(ref: string, where: string) {
  const m = ref.match(PINNED);
  ok(!!m, `${where}: ${ref.length > 90 ? ref.slice(0, 90) + "…" : ref} is name:tag@sha256:<digest>`);
  if (!m) return;
  const [nameTag, digest] = ref.split("@");
  const seen = digestOf.get(nameTag);
  if (!seen) digestOf.set(nameTag, { digest, where });
  else ok(seen.digest === digest, `${where}: ${nameTag} has the same digest as ${seen.where}`);
}

console.log(`\n── exemptions still name tracked files ──`);
for (const [prefix, why] of Object.entries(EXEMPT)) {
  ok(tracked.some((f) => f.startsWith(prefix) && (isDockerfile(f) || isCompose(f))), `${prefix} — ${why}`);
}

console.log(`\n── ${dockerfiles.length} Dockerfile(s): every FROM is pinned ──`);
ok(dockerfiles.length >= 5, `found ${dockerfiles.length} Dockerfiles (${dockerfiles.join(", ")})`);
for (const f of dockerfiles) {
  const stages = new Set<string>();
  let froms = 0;
  readFileSync(join(ROOT, f), "utf8").split("\n").forEach((line, i) => {
    const m = line.match(/^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*$/i);
    if (!m) {
      if (/^\s*FROM\s/i.test(line)) ok(false, `${f}:${i + 1} FROM line is in a form this gate reads: ${line.trim()}`);
      return;
    }
    froms++;
    const [, ref, stage] = m;
    // FROM <earlier stage> builds on that stage, which is itself pinned.
    if (!stages.has(ref.toLowerCase())) checkRef(ref, `${f}:${i + 1}`);
    if (stage) stages.add(stage.toLowerCase());
  });
  ok(froms > 0, `${f} has at least one FROM`);
}

console.log(`\n── ${composes.length} compose file(s): every image: is pinned, and the YAML agrees ──`);
ok(composes.length >= 4, `found ${composes.length} compose files (${composes.join(", ")})`);
for (const f of composes) {
  const src = readFileSync(join(ROOT, f), "utf8");
  const byLine: string[] = [];
  src.split("\n").forEach((line, i) => {
    const m = line.match(/^\s*image:\s*["']?([^"'\s#]+)["']?\s*(#.*)?$/);
    if (m) { byLine.push(m[1]); checkRef(m[1], `${f}:${i + 1}`); }
  });
  const doc = loadYaml(src, { schema: COMPOSE_SCHEMA }) as { services?: Record<string, { image?: unknown; build?: unknown }> };
  const byYaml: string[] = [];
  for (const [name, svc] of Object.entries(doc?.services ?? {})) {
    if (svc && typeof svc.image === "string") byYaml.push(svc.image);
    else if (svc && svc.image !== undefined) ok(false, `${f}: service ${name} has a non-string image`);
  }
  ok(JSON.stringify([...byLine].sort()) === JSON.stringify([...byYaml].sort()),
    `${f}: line scan (${byLine.length}) and parsed YAML (${byYaml.length}) see the same images`);
}

console.log(`\n── Dependabot moves every pin ──`);
type Update = { "package-ecosystem": string; directory?: string; directories?: string[]; ignore?: { "dependency-name": string; "update-types"?: string[] }[] };
const dep = loadYaml(readFileSync(join(ROOT, ".github", "dependabot.yml"), "utf8")) as { updates: Update[] };
for (const [eco, files] of [["docker", dockerfiles], ["docker-compose", composes]] as const) {
  const entries = dep.updates.filter((u) => u["package-ecosystem"] === eco);
  ok(entries.length > 0, `dependabot.yml has a ${eco} entry`);
  const dirs = new Set(entries.flatMap((u) => u.directories ?? (u.directory ? [u.directory] : [])));
  for (const d of new Set(files.map((f) => "/" + posix.dirname(f).replace(/^\.$/, "")))) {
    const dir = d === "/" ? "/" : d.replace(/\/$/, "");
    ok(dirs.has(dir), `${eco} entry covers ${dir}`);
  }
  for (const u of entries) {
    // Only the digest may move. A "minor" image tag change is a real version
    // change: the first run proposed ubuntu 22.04 → 22.10 (out of support),
    // python 3.11 → 3.13 (breaks the hash-locked requirements) and ClickHouse
    // 24.3 → 24.12. A postgres major cannot open the previous data directory.
    for (const level of ["major", "minor"]) {
      ok(!!u.ignore?.some((r) => r["dependency-name"] === "*" && r["update-types"]?.includes(`version-update:semver-${level}`)),
        `${eco} entry ignores ${level} versions, so only the digest moves and the tag never does`);
    }
  }
}

ok(existsSync(join(ROOT, "Dockerfile")), "the root Dockerfile is in scope");

console.log(`\n${passed} passed, ${failed} failed`);
if (failed) { console.log(fails.map((m) => `  - ${m}`).join("\n")); process.exit(1); }
