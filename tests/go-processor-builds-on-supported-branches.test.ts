/** ExSIEM — release regression test. */
/**
 * The Go processor is built and run on branches their upstreams still patch.
 *
 * WHY. go-processor/Dockerfile built with golang:1.22 and ran on alpine:3.20
 * until November 2026 — Go 1.22 had been out of support since February 2025
 * (Go supports a major release until two newer ones exist) and Alpine 3.20
 * since 1 April 2026. Rebuilding an image from a tag on a dead branch looks
 * like maintenance and brings in no security fixes. Nothing failed, because
 * nothing compared the tags with a calendar.
 *
 * WHAT IS PINNED.
 *   - The builder's Go release and the runtime's Alpine branch are in the
 *     SUPPORT table below, and today is before the day their support ends.
 *     When that day comes this gate goes red and says what to move to — that
 *     is its purpose, not a flake. Move the Dockerfile, go.mod and the table
 *     together.
 *   - go.mod requires that same Go release (so CI, which reads go.mod, and a
 *     developer's machine build on it too, not only the image), and names a
 *     toolchain patch release of it.
 *   - The builder stage's Alpine is the runtime stage's Alpine.
 *   - CI builds the image, runs govulncheck and records the digests.
 *
 * Not checked here: that the tags exist and the image builds (CI's
 * go-processor job does that, with Docker), and what a scan of the built image
 * finds.
 *
 * Run: npx tsx tests/go-processor-builds-on-supported-branches.test.ts
 *      (GO_PROCESSOR_SUPPORT_TODAY=YYYY-MM-DD overrides the date, for the red-proof)
 */
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

// End of routine security support, from the upstream pages. A branch that is
// not in this table is not known to be supported, and fails.
//   Go:     https://go.dev/doc/devel/release — "supported until there are two
//           newer major releases". 1.27 came out 2026-08-19; 1.29 is due
//           August 2027, and the date below is the first of that month, so the
//           gate asks for the move before the release rather than after it.
//   Alpine: https://alpinelinux.org/releases/ — the "End of support" column.
const SUPPORT: { go: Record<string, string>; alpine: Record<string, string> } = {
  go: { "1.27": "2027-08-01" },
  alpine: { "3.24": "2028-06-01" },
};

const today = process.env.GO_PROCESSOR_SUPPORT_TODAY ?? new Date().toISOString().slice(0, 10);
const dockerfile = readFileSync(join(root, "go-processor", "Dockerfile"), "utf8");
const gomod = readFileSync(join(root, "go-processor", "go.mod"), "utf8");
const ci = readFileSync(join(root, ".github", "workflows", "ci.yml"), "utf8");

const froms = dockerfile.split("\n").filter((l) => /^FROM\s/.test(l)).map((l) => l.replace(/^FROM\s+(--platform=\S+\s+)?/, "").split(/\s+/)[0]);
console.log(`\n=== go-processor/Dockerfile (${froms.join(", ") || "no FROM lines"}), as of ${today} ===`);
ok(froms.length === 2, `the Dockerfile has a builder stage and a runtime stage (${froms.length} FROM line(s))`);

const builder = /^golang:(\d+\.\d+)(?:\.\d+)?-alpine(\d+\.\d+)(?:@sha256:[0-9a-f]{64})?$/.exec(froms[0] ?? "");
const runtime = /^alpine:(\d+\.\d+)(?:\.\d+)?(?:@sha256:[0-9a-f]{64})?$/.exec(froms[1] ?? "");
ok(builder, `the builder names its Go release AND its Alpine branch (golang:<go>-alpine<branch>), not a tag that moves between branches  [${froms[0] ?? "absent"}]`);
ok(runtime, `the runtime names its Alpine branch (alpine:<branch>)  [${froms[1] ?? "absent"}]`);

const goRel = builder?.[1] ?? "", builderAlpine = builder?.[2] ?? "", runtimeAlpine = runtime?.[1] ?? "";
const goEnds = SUPPORT.go[goRel], alpineEnds = SUPPORT.alpine[runtimeAlpine];
ok(goEnds !== undefined && today < goEnds,
  goEnds === undefined
    ? `Go ${goRel || "?"} is not a release this gate knows to be supported — add it to SUPPORT with its end date from go.dev/doc/devel/release, or move to one that is`
    : `Go ${goRel} is supported until ${goEnds}${today < goEnds ? "" : ` — that has passed: move the Dockerfile and go.mod to a supported release (go.dev/doc/devel/release) and update SUPPORT`}`);
ok(alpineEnds !== undefined && today < alpineEnds,
  alpineEnds === undefined
    ? `Alpine ${runtimeAlpine || "?"} is not a branch this gate knows to be supported — add it to SUPPORT with its end date from alpinelinux.org/releases, or move to one that is`
    : `Alpine ${runtimeAlpine} is supported until ${alpineEnds}${today < alpineEnds ? "" : ` — that has passed: move both stages to a supported branch (alpinelinux.org/releases) and update SUPPORT`}`);
ok(builderAlpine !== "" && builderAlpine === runtimeAlpine, `both stages are on the same Alpine branch (builder ${builderAlpine || "?"}, runtime ${runtimeAlpine || "?"})`);

console.log("\n=== go.mod builds on the same release everywhere ===");
const goLine = /^go (\d+\.\d+)(?:\.\d+)?$/m.exec(gomod);
const toolchain = /^toolchain go(\d+\.\d+)\.(\d+)$/m.exec(gomod);
ok(goLine?.[1] === goRel && goRel !== "", `go.mod requires Go ${goRel} — the release the image is built with  [go ${goLine?.[1] ?? "absent"}]`);
ok(toolchain?.[1] === goRel && goRel !== "", `go.mod names a toolchain patch release of it, which is what CI installs (a bare "go ${goRel}.0" would pin the unpatched .0)  [${toolchain?.[0] ?? "no toolchain line"}]`);

console.log("\n=== CI builds, scans and records the image ===");
const job = ci.slice(ci.indexOf("\n  go-processor:\n"), ci.indexOf("\n  # ── 2.1402.0 audit (assessment 110)"));
ok(/go-version-file: go-processor\/go\.mod/.test(job), "the go-processor job takes its Go version from go.mod");
ok(/docker build --pull -t exsiem-processor:ci \./.test(job), "…builds the image from the committed Dockerfile");
ok(/govulncheck@v[\d.]+\n\s+"\$\(go env GOPATH\)\/bin\/govulncheck" \.\/\.\.\./.test(job), "…runs govulncheck over the module, failing on a reachable vulnerability");
ok(/RepoDigests/.test(job) && /GITHUB_STEP_SUMMARY/.test(job), "…and records the digests of the built image and its bases");
// The writer is exercised against a real ClickHouse, at the version the product
// ships, and a skipped test fails the job (it skipped everywhere until
// 2026-11-22, so the client library had only ever been compiled).
const goTest = readFileSync(join(root, "go-processor", "internal", "writer", "clickhouse_live_test.go"), "utf8");
ok(/EXSIEM_CH_TEST_DSN: clickhouse:\/\//.test(job) && /docker-compose\.clickhouse-only\.yml/.test(job) && /clickhouse\/001_init\.sql/.test(job),
  "…starts ClickHouse at the version docker-compose.clickhouse-only.yml pins, with the shipped schema");
ok(/--- PASS: TestLiveInsertAckAndReadBack/.test(job) && /--- SKIP/.test(job) && /func TestLiveInsertAckAndReadBack/.test(goTest) && /uniqExact\(id\)/.test(goTest),
  "…and runs the real writer against it, reading the rows back, where a skip is a failure");

console.log("\n=== the agent add-ons are built on a supported Go too ===");
{
  // They were built with Go 1.25.0 while the processor was being moved off
  // 1.22: the same finding, one directory over, and nothing compared it either.
  const addons = readFileSync(join(root, ".github", "workflows", "agent-addons.yml"), "utf8");
  const v = /^\s*GO_VERSION:\s*"(\d+\.\d+)\.(\d+)"/m.exec(addons);
  const rel = v?.[1] ?? "";
  const ends = SUPPORT.go[rel];
  ok(ends !== undefined && today < ends,
    ends === undefined
      ? `agent-addons.yml builds with Go ${v ? `${v[1]}.${v[2]}` : "?"}, which is not a release this gate knows to be supported`
      : `agent-addons.yml builds with Go ${v![1]}.${v![2]}, supported until ${ends}${today < ends ? "" : " — that has passed: move GO_VERSION"}`);
  ok(v !== null && Number(v[2]) > 0, `…a patch release of it, not the unpatched .0  [${v ? `${v[1]}.${v[2]}` : "absent"}]`);
  for (const mod of ["ebpf-linux", "etw-windows"]) {
    const need = /^go (\d+)\.(\d+)/m.exec(readFileSync(join(root, "agent-addons", mod, "go.mod"), "utf8"));
    const [maj, min] = rel.split(".").map(Number);
    ok(need !== null && (Number(need[1]) < maj || (Number(need[1]) === maj && Number(need[2]) <= min)),
      `…which is at least what agent-addons/${mod}/go.mod requires  [go ${need ? `${need[1]}.${need[2]}` : "?"}]`);
  }
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
