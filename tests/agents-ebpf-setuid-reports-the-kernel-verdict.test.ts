/** ExSIEM — release regression test. */
/**
 * The Linux eBPF sidecar reports whether the kernel GRANTED a setuid, not just
 * that one was asked for (2.1402.0 AGT-15, round 2).
 *
 * WHAT WAS WRONG. The only setuid probe was sys_enter_setuid. It fires before
 * the kernel decides, so a refused setuid(0) (EPERM) and a granted one were the
 * same event. 2.1403.0 relabelled it an attempt with an unobserved result —
 * honest, but the outcome was still missing — and setresuid/setreuid were not
 * watched at all.
 *
 * WHAT THIS PINS.
 *   1. The object remembers each setuid/setreuid/setresuid request per thread
 *      (an LRU map keyed by the full pid_tgid) at sys_enter_* and emits one
 *      result event at the matching sys_exit_*, carrying the syscall's return.
 *      main.go attaches each enter/exit as a PAIR (both or neither) and falls
 *      back to the entry-only, attempt-labelled program only when no pair
 *      attaches.
 *   2. The agent's normalizer renders those lines as a change or a refusal,
 *      naming the call and the errno.
 *   3. When clang + libbpf headers + Go are here: a clean copy of the module
 *      builds its object and passes `go test` (decode, wire and object tests).
 *   4. When additionally running as root with the syscalls tracepoints exposed:
 *      the sidecar is started for real, a child drops to uid 65534 and asks for
 *      uid 0 with setuid and setresuid, and the stream must say "failed",
 *      errno 1 for both, and "success" for the drop itself. Elsewhere (CI runs
 *      unprivileged) this part says it was skipped.
 */
import { readFileSync, existsSync, mkdtempSync, cpSync, rmSync } from "fs";
import { tmpdir } from "os";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { createRequire } from "module";
import { spawn, spawnSync } from "child_process";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const MOD = join(ROOT, "agent-addons/ebpf-linux");
const read = (p: string) => readFileSync(join(ROOT, p), "utf8");
const require = createRequire(import.meta.url);

let passed = 0, failed = 0;
function ok(cond: unknown, msg: string) {
  if (cond) { passed++; console.log(`  ✓ ${msg}`); }
  else { failed++; console.log(`  ✗ FAIL: ${msg}`); }
}

const bpf = read("agent-addons/ebpf-linux/bpf/exsiem_ktel.bpf.c");
const main = read("agent-addons/ebpf-linux/main.go");

console.log("\n1. the object matches each setuid-family exit to its entry");
for (const sc of ["setuid", "setreuid", "setresuid"]) {
  ok(new RegExp(`SEC\\("tracepoint/syscalls/sys_enter_${sc}"\\)\\s*int ktel_${sc}_enter\\b`).test(bpf), `sys_enter_${sc} remembers the request (ktel_${sc}_enter)`);
  ok(new RegExp(`SEC\\("tracepoint/syscalls/sys_exit_${sc}"\\)\\s*int ktel_${sc}_exit\\(struct sys_exit_ctx \\*ctx\\) \\{ return report_setuid\\(ctx\\); \\}`).test(bpf), `sys_exit_${sc} reports it (ktel_${sc}_exit → report_setuid)`);
}
{
  const remember = bpf.slice(bpf.indexOf("static __always_inline int remember_setuid"), bpf.indexOf("SEC(\"tracepoint/syscalls/sys_enter_setuid\")"));
  ok(/__u64 tid = bpf_get_current_pid_tgid\(\);/.test(remember) && /bpf_map_update_elem\(&setuid_pending, &tid,/.test(remember), "entry is keyed by the calling thread's full pid_tgid");
  ok(!/bpf_ringbuf_reserve/.test(remember), "entry emits nothing on its own (no attempt event beside the result)");
  const report = bpf.slice(bpf.indexOf("static __always_inline int report_setuid"), bpf.indexOf("SEC(\"tracepoint/syscalls/sys_exit_setuid\")"));
  ok(/bpf_map_lookup_elem\(&setuid_pending, &tid\);\s*if \(!r\)\s*return 0;/.test(report), "an exit with no remembered entry emits nothing (no invented request)");
  ok(/bpf_map_delete_elem\(&setuid_pending, &tid\)/.test(report), "the entry is consumed at exit");
  ok(/e->kind = KTEL_SETUID_RESULT;/.test(report) && /e->family = \(__u32\)\(__s32\)ctx->ret;/.test(report), "the result event carries the syscall's return value");
  ok(/__uint\(type, BPF_MAP_TYPE_LRU_HASH\);[\s\S]{0,120}__type\(key, __u64\);[\s\S]{0,160}setuid_pending SEC/.test(bpf), "the pending map is an LRU (abandoned entries age out) keyed by u64");
}
{
  ok(/for _, sc := range \[\]string\{"setuid", "setreuid", "setresuid"\} \{\s*pairs \+= attachPair\("ktel_"\+sc\+"_enter", "sys_enter_"\+sc, "ktel_"\+sc\+"_exit", "sys_exit_"\+sc\)/.test(main), "main.go attaches the three enter/exit pairs");
  const ap = main.slice(main.indexOf("attachPair := func"), main.indexOf("attach(\"ktel_exec\""));
  ok(/lx, err := link\.Tracepoint\("syscalls", exitTp/.test(ap) && /le, err := link\.Tracepoint\("syscalls", enterTp[\s\S]*?lx\.Close\(\)/.test(ap), "a pair is both-or-neither (exit first; a failed entry closes the exit)");
  ok(/if pairs == 0 \{\s*attach\("ktel_setuid", "syscalls", "sys_enter_setuid"\) \/\/ attempt-only fallback\s*\}/.test(main), "the attempt-only program is attached only when no pair attaches");
  ok((main.match(/attach\("ktel_setuid", /g) || []).length === 1, "and nowhere else");
  ok(/case ktelSetuidResult:[\s\S]*?if ret == 0 \{\s*l\.Result = "success"\s*\} else \{\s*e := -ret\s*l\.Result, l\.Errno, l\.ErrnoName = "failed", &e, errnoNames\[e\]/.test(main), "decode: ret 0 → success, -errno → failed with errno");
}

console.log("\n2. the agent renders the kernel's verdict");
{
  const { normalizeEvent } = require("../agent/exsiem-ktelemetry.js");
  const refused = normalizeEvent({ t: "setuid", pid: 9, comm: "python3", newuid: 0, olduid: 65534, result: "failed", errno: 1, errnoname: "EPERM", syscall: "setresuid", reqruid: -1, reqeuid: 0, reqsuid: -1, uidafter: 65534, source: "ebpf" }, {}).event;
  ok(/^kernel setresuid refused: python3 \(uid 65534\) asked for uid 0 \(errno 1 EPERM\)$/.test(refused.message), `refusal names the call and errno ("${refused.message}")`);
  ok(refused.metadata.result === "failed" && refused.metadata.attempted === true && refused.metadata.syscall === "setresuid" && refused.metadata.errno === 1 && refused.metadata.errnoName === "EPERM" && refused.metadata.uidAfter === 65534, "metadata: failed, syscall, errno, errnoName, uidAfter");
  const granted = normalizeEvent({ t: "setuid", pid: 9, comm: "su", newuid: 0, olduid: 1000, result: "success", syscall: "setuid", uidafter: 0, source: "ebpf" }, {}).event;
  ok(granted.message === "kernel setuid: su (uid 1000) → uid 0" && granted.metadata.attempted === false && granted.metadata.uidAfter === 0, `a granted call is a change ("${granted.message}")`);
  const junk = normalizeEvent({ t: "setuid", pid: 9, comm: "x", newuid: 0, result: "failed", errno: 1, errnoname: "<script>", syscall: "rm -rf" }, {}).event;
  ok(junk.metadata.syscall === null && junk.metadata.errnoName === null && /^kernel setuid refused/.test(junk.message), "an unrecognised syscall / errno name is not echoed into the message");
}

const wrapper = process.env.EXSIEM_GO_WRAPPER;
const haveGo = wrapper ? existsSync(wrapper) : spawnSync("go", ["version"]).status === 0;
const haveClang = spawnSync("clang", ["--version"]).status === 0 && existsSync("/usr/include/bpf/bpf_helpers.h");

async function main3() {
  console.log("\n3. a clean copy builds and passes go test; 4. live kernel run when root");
  if (!haveGo || !haveClang) {
    console.log(`  - ${!haveClang ? "clang + libbpf headers" : "Go"} not available here: the clean-checkout build runs in agent-addons.yml.`);
    return;
  }
  const W = mkdtempSync(join(tmpdir(), "exsiem-agt15-"));
  try {
    cpSync(MOD, W, { recursive: true, filter: (src) => !src.endsWith(".bpf.o") && !src.endsWith("exsiem-ktel-ebpf") });
    const go = (args: string[]) => wrapper
      ? spawnSync(wrapper, [W, ...args], { encoding: "utf8", timeout: 600000 })
      : spawnSync("go", args, { cwd: W, encoding: "utf8", timeout: 600000 });
    const gen = go(["generate", "./..."]);
    ok(gen.status === 0, `go generate builds the object${gen.status === 0 ? "" : `: ${gen.stderr.slice(-400)}`}`);
    const test = go(["test", "-count=1", "-run", "Setuid|Setresuid|EmbeddedBPFObject|ABI|Wire", "./..."]);
    ok(test.status === 0, `go test (setuid result decode + embedded object) passes${test.status === 0 ? "" : `\n${test.stdout}${test.stderr}`}`);

    const isRoot = typeof process.getuid === "function" && process.getuid() === 0;
    const tracefs = ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"].find((d) => existsSync(join(d, "events/syscalls/sys_exit_setuid")));
    const py = spawnSync("python3", ["-c", "1"]).status === 0;
    if (!isRoot || !tracefs || !py) {
      console.log(`  - live kernel run skipped (${!isRoot ? "not root" : !tracefs ? "syscalls tracepoints not exposed" : "no python3"}): attach + EPERM outcome not exercised here.`);
      return;
    }
    const bin = join(W, "ktel");
    const b = go(["build", "-o", bin, "."]);
    ok(b.status === 0, `sidecar binary builds${b.status === 0 ? "" : `: ${b.stderr.slice(-400)}`}`);
    if (b.status !== 0) return;
    const child = spawn(bin, [], { stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    child.stdout.on("data", (d) => { out += d; });
    child.stderr.on("data", (d) => { err += d; });
    const t0 = Date.now();
    while (!/streaming kernel events|FATAL/.test(err) && Date.now() - t0 < 20000) await new Promise((r) => setTimeout(r, 100));
    ok(/syscalls:sys_enter_setuid\+sys_exit_setuid/.test(err) && /sys_enter_setresuid\+sys_exit_setresuid/.test(err), `the sidecar attached the setuid pairs (${err.trim().slice(0, 300)})`);
    // Single-threaded child: drop to nobody (granted), then ask for root twice (refused).
    const script = [
      "import os",
      "pid=os.fork()",
      "if pid==0:",
      "    os.setresuid(65534,65534,65534)",
      "    for f in (lambda: os.setuid(0), lambda: os.setresuid(-1,0,-1)):",
      "        try: f()",
      "        except PermissionError: pass",
      "    os._exit(0)",
      "print(pid)",
      "os.waitpid(pid,0)",
    ].join("\n");
    const r = spawnSync("python3", ["-I", "-c", script], { encoding: "utf8" });
    const pid = Number(r.stdout.trim());
    await new Promise((res) => setTimeout(res, 1500));
    child.kill("SIGTERM");
    await new Promise((res) => { const k = setTimeout(() => { child.kill("SIGKILL"); res(null); }, 3000); child.on("exit", () => { clearTimeout(k); res(null); }); });
    const lines = out.split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } })
      .filter((l) => l && l.t === "setuid" && l.pid === pid);
    const drop = lines.find((l) => l.syscall === "setresuid" && l.newuid === 65534);
    const su0 = lines.find((l) => l.syscall === "setuid" && l.newuid === 0);
    const sres0 = lines.find((l) => l.syscall === "setresuid" && l.newuid === 0);
    ok(drop && drop.result === "success" && drop.olduid === 0 && drop.uidafter === 65534, `live: the granted drop reads success (${JSON.stringify(drop)})`);
    ok(su0 && su0.result === "failed" && su0.errno === 1 && su0.errnoname === "EPERM" && su0.olduid === 65534 && su0.uidafter === 65534, `live: the refused setuid(0) reads failed/EPERM (${JSON.stringify(su0)})`);
    ok(sres0 && sres0.result === "failed" && sres0.errno === 1 && sres0.reqeuid === 0 && sres0.reqruid === -1, `live: the refused setresuid(-1,0,-1) reads failed/EPERM (${JSON.stringify(sres0)})`);
    ok(!lines.some((l) => l.attempt), "live: no attempt-only line beside the results");
  } finally {
    rmSync(W, { recursive: true, force: true });
  }
}

main3().then(() => {
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}, (err) => {
  console.error(err);
  process.exit(1);
});
