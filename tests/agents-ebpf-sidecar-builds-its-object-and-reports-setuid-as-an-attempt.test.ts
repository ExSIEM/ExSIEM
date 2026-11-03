/** ExSIEM — release regression test. */
/**
 * The Linux eBPF sidecar's build produces the BPF object it embeds, and its
 * setuid events say they are attempts (2.1402.0 audit: the eBPF build path,
 * and AGT-15).
 *
 * WHAT WAS WRONG.
 *   build   main.go go:embed's bpf/exsiem_ktel.bpf.o, a build product that is
 *           not checked in. A plain `go test ./...` / `go build` on a clean
 *           checkout failed with "pattern bpf/exsiem_ktel.bpf.o: no matching
 *           files found" and nothing said how to produce it; the Makefile also
 *           compiled the arm64 object with the HOST's __TARGET_ARCH.
 *   AGT-15  The probe is sys_enter_setuid — it fires before the kernel
 *           decides — yet the line read as a completed change ("kernel
 *           setuid: su → uid 0"); a refused setuid(0) looked granted. And
 *           setuid(0) itself lost its newuid to omitempty ("→ uid ?").
 *
 * WHAT THIS PINS. From source: go:generate runs the same rule as `make bpf`;
 * the CI job builds the object before testing and building; the Makefile
 * follows GOARCH. When clang, the libbpf headers and Go are present, a clean
 * copy of the module is generated, tested (including a test that parses the
 * embedded object for every attached program) and cross-built for arm64. The
 * agent's normalizer is exercised on attempt / success / failure lines.
 */
import { readFileSync, existsSync, mkdtempSync, cpSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";
import { spawnSync } from "child_process";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MOD = join(ROOT, "agent-addons/ebpf-linux");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const require = createRequire(import.meta.url);

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

console.log("\n1. the build path produces (or plainly requires) the embedded object");
const main = read("agent-addons/ebpf-linux/main.go");
const make = read("agent-addons/ebpf-linux/Makefile");
ok(/\/\/go:generate make -s bpf\n\/\/go:embed bpf\/exsiem_ktel\.bpf\.o/.test(main), "go:generate runs `make bpf` right beside the go:embed");
ok(/^test: \$\(BPF_OBJ\)/m.test(make) && /^\$\(BINARY\): \$\(BPF_OBJ\)/m.test(make), "make test / make build the object first");
ok(/ARCH\s*:= \$\(if \$\(GOARCH\),/.test(make), "the BPF target architecture follows GOARCH for a cross-build");
{
  const wf = read(".github/workflows/agent-addons.yml");
  const job = wf.slice(wf.indexOf("\n  ebpf-linux:"), wf.indexOf("\n  etw-windows:"));
  const bpfAt = job.indexOf("run: make bpf");
  const testAt = job.search(/run: go test/);
  const buildAt = job.search(/run: go build/);
  ok(bpfAt > 0 && testAt > bpfAt && buildAt > bpfAt, "CI's ebpf-linux job compiles the object before go test and go build");
}
ok(/`go generate \.\/\.\.\.`/.test(read("agent-addons/ebpf-linux/README.md")), "the add-on README says how to produce it");
ok(/\.\.\/\.\.\/agent-addons|bpf\/\*\.o/.test(read("agent-addons/ebpf-linux/.gitignore")), "the object stays a build product (ignored), not a checked-in binary");

const wrapper = process.env.EXSIEM_GO_WRAPPER;
const haveGo = wrapper ? existsSync(wrapper) : spawnSync("go", ["version"]).status === 0;
const haveClang = spawnSync("clang", ["--version"]).status === 0 && existsSync("/usr/include/bpf/bpf_helpers.h");
if (!haveGo || !haveClang) {
  console.log(`  - ${!haveClang ? "clang + libbpf headers" : "Go"} not available here: the clean-checkout build runs in agent-addons.yml (make bpf; go test; go build per arch).`);
} else {
  const W = mkdtempSync(join(tmpdir(), "exsiem-agents-ebpf-"));
  try {
    cpSync(MOD, W, { recursive: true, filter: (src) => !src.endsWith(".bpf.o") && !src.endsWith("exsiem-ktel-ebpf") });
    const go = (args: string[], env: Record<string, string> = {}) => wrapper
      ? spawnSync(wrapper, [W, ...args], { encoding: "utf8", timeout: 600000, env: { ...process.env, ...env } })
      : spawnSync("go", args, { cwd: W, encoding: "utf8", timeout: 600000, env: { ...process.env, ...env } });
    ok(!existsSync(join(W, "bpf/exsiem_ktel.bpf.o")), "a clean copy has no object");
    const gen = go(["generate", "./..."]);
    ok(gen.status === 0 && existsSync(join(W, "bpf/exsiem_ktel.bpf.o")), `go generate produces it${gen.status === 0 ? "" : `: ${gen.stderr.slice(-400)}`}`);
    const test = go(["test", "-count=1", "./..."]);
    ok(test.status === 0, `go test passes on the generated object (incl. the embedded-object and setuid decode tests)${test.status === 0 ? "" : `\n${test.stdout}${test.stderr}`}`);
    const arm = go(["build", "-o", "/dev/null", "."], { GOOS: "linux", GOARCH: "arm64", CGO_ENABLED: "0" });
    ok(arm.status === 0, `the linux/arm64 cross-build succeeds${arm.status === 0 ? "" : `: ${arm.stderr.slice(-400)}`}`);
  } finally {
    rmSync(W, { recursive: true, force: true });
  }
}

console.log("\n2. AGT-15: a setuid seen at syscall entry is an attempt");
{
  ok(/Newuid\s+\*int\s+`json:"newuid,omitempty"`/.test(main) && /Attempt:\s*true, Result: "unobserved"/.test(main), "the sidecar emits newuid as a pointer (0 survives) and labels the event an attempt");
  const { normalizeEvent } = require("../agent/exsiem-ktelemetry.js");
  const a = normalizeEvent({ t: "setuid", pid: 9, comm: "su", newuid: 0, olduid: 1000, attempt: true, result: "unobserved", source: "ebpf" }, {}).event;
  ok(/attempt/.test(a.message) && /not observed/.test(a.message) && !/→ uid 0$/.test(a.message), `the message says attempt, not change ("${a.message}")`);
  ok(a.metadata.result === "unobserved" && a.metadata.attempted === true && a.metadata.olduid === 1000 && a.metadata.newuid === 0, "metadata: result unobserved, attempted, olduid 1000, newuid 0");
  const s = normalizeEvent({ t: "setuid", pid: 9, comm: "su", newuid: 0, olduid: 1000, result: "success" }, {}).event;
  ok(!/attempt|refused/.test(s.message) && s.metadata.attempted === false && s.metadata.result === "success", "a sensor that reports success is rendered as a change");
  const f = normalizeEvent({ t: "setuid", pid: 9, comm: "su", newuid: 0, olduid: 1000, result: "failed", errno: 1 }, {}).event;
  ok(/refused/.test(f.message) && /errno 1/.test(f.message) && f.metadata.result === "failed", "a reported failure is rendered as refused");
  const legacy = normalizeEvent({ t: "setuid", pid: 9, comm: "sudo", newuid: 0 }, {}).event;
  ok(legacy.metadata.result === "unknown" && legacy.metadata.attempted === true && !/→ uid 0$/.test(legacy.message), "an outcome nobody reported is never presented as a granted change");
  ok(a.category === "identity" && a.metadata.mitre.techniqueId === "T1548", "category and MITRE mapping unchanged");
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
