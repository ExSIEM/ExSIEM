# ExSIEM Linux eBPF Telemetry Sidecar (optional add-on)

Real-time, **kernel-level** process, network, and credential-access telemetry
for the ExSIEM endpoint agent — the event-driven visibility that closes the
between-poll gaps of the userland modules with kernel-level, event-driven
visibility.

This is a **standalone, opt-in add-on**. The ExSIEM Node.js agent stays pure-JS
and zero-dependency; it *supervises* this native binary and consumes its output.
The agent runs fully without it — if the sidecar is absent or the kernel can't
support eBPF, the agent degrades gracefully to its userland poll/tail modules.

## What it does

It loads a small eBPF program (embedded in the binary) that attaches to up to
six stable kernel tracepoints and streams events over a BPF ring buffer:

| Kernel tracepoint | Event | Emitted as (`t`) | MITRE |
|---|---|---|---|
| `sched:sched_process_exec` | every successful `execve` (no sampling gaps) | `exec` | T1059 |
| `sock:inet_sock_set_state` (SYN_SENT) | every outbound TCP connect | `connect` | T1071 |
| `sched:sched_process_exit` | process death (completes exec→exit lineage) | `exit` | — |
| `signal:signal_generate` | one process sending a terminate/stop signal to another (kill a security tool / stop a service) | `kill` | T1562.001 / T1489 |
| `syscalls:sys_enter_ptrace` | a process attaching to/reading another (Linux cred-theft primitive) | `ptrace` | T1003 |
| `syscalls:sys_enter_*` + `sys_exit_*` for `setuid`, `setreuid`, `setresuid` | a process changing its uid (privilege change). The entry probe remembers the request per thread; the matching exit probe reports the kernel's verdict: `result: "success"` or `"failed"` with `errno`/`errnoname` (EPERM for a refused `setuid(0)`), plus `syscall`, the caller's `olduid`, the requested `newuid` (and `reqruid`/`reqeuid`/`reqsuid` for setre*/setres*, -1 = unchanged) and `uidafter`. Each enter/exit pair attaches both-or-neither; only if no pair attaches does the entry-only fallback run, whose lines say `attempt: true`, `result: "unobserved"` | `setuid` | T1548 |

The first four are **regular tracepoints** (present on every Linux ≥ 5.8). The
last two are **syscall tracepoints**; on hosts that don't expose the `syscalls`
tracepoint group (some containers) they are skipped best-effort while the rest
keep streaming — a missing probe never disables the others.

The `kill` probe forwards only **cross-process control/terminate signals**
(`SIGINT`/`SIGQUIT`/`SIGABRT`/`SIGKILL`/`SIGTERM`/`SIGSTOP`; self-signals filtered
in-kernel). The agent consumer elevates a `kill` to a **warning (T1562.001
tamper)** when the target process looks like a security / monitoring tool, and
treats the rest as low-noise process telemetry.

Each event is enriched in userland (`ppid`, real `exe` path, resolved `user`
from `/proc` + `/etc/passwd`) and written to **stdout as the KTEL NDJSON
contract** — one JSON object per line — which the agent's `exsiem-ktelemetry.js`
consumer normalizes into the existing detection pipeline (feeding pre-detection
so lineage / C2 rules fire in real time). Example line:

```json
{"t":"exec","ts":1783207384696,"pid":8219,"ppid":7805,"comm":"whoami","exe":"/usr/bin/whoami","args":"/usr/bin/whoami","user":"root","source":"ebpf"}
{"t":"connect","ts":1783207384721,"pid":8221,"comm":"python3","process":"python3","raddr":"127.0.0.1","rport":5432,"proto":"tcp","direction":"outbound","source":"ebpf"}
```

## Design notes

- **No CO-RE / no `vmlinux.h` / no BTF required.** It attaches to tracepoints
  whose field layout is a stable kernel ABI (verified against the kernel's own
  `/sys/kernel/tracing/events/.../format`). That means one prebuilt binary loads
  across kernels **≥ 5.8** (ring buffer) without per-host compilation or BTF —
  broader host coverage than a CO-RE build, at the cost of not walking
  `task_struct` in-kernel (ppid/exe are filled from `/proc` instead).
- **Read-only observation.** No LSM hooks, no blocking, no kernel writes. The BPF
  verifier guarantees the programs cannot crash the kernel.
- **Best-effort per-probe attach.** The sidecar attaches each tracepoint
  independently and requires at least one to succeed; hosts missing the
  `syscalls` group still get exec/connect/exit. The attached set is logged to
  stderr at startup.
- **Requires** root (or `CAP_BPF` + `CAP_PERFMON` + `CAP_SYS_RESOURCE`) and a
  kernel with the `sched`/`sock` tracepoints above (ubiquitous on Linux ≥ 5.8).
- Zero runtime dependencies — a single static-ish Go binary with the eBPF object
  embedded via `go:embed`.

## Build

```sh
# Debian/Ubuntu:  apt-get install -y clang libbpf-dev golang
# RHEL/Fedora:    dnf install -y clang libbpf-devel golang
make            # → ./exsiem-ktel-ebpf  (compiles the BPF object, then the Go binary)
make test       # pure decode unit tests (no kernel)
make probe      # build, then check whether this host can load the eBPF programs
```

The compiled BPF object (`bpf/exsiem_ktel.bpf.o`) is **embedded** in the binary
and is a build product, not a checked-in file: a plain `go build` / `go test`
on a clean checkout stops at `pattern bpf/exsiem_ktel.bpf.o: no matching files
found` — deliberately, because a sidecar without its programs must never be
built. Produce it first with `make bpf`, or `go generate ./...` (which runs the
same rule). `make` honours `GOARCH` for a cross-build (`GOARCH=arm64 make`).

## Run / integrate

Standalone (writes NDJSON to stdout):

```sh
sudo ./exsiem-ktel-ebpf            # stream real kernel events
./exsiem-ktel-ebpf --synthetic     # emit sample events (pipeline self-test, no eBPF)
./exsiem-ktel-ebpf --probe         # 0 = programs load AND at least one tracepoint attaches; prints which
./exsiem-ktel-ebpf --version
```

With the agent — install the binary on the host, then point the agent at it
(off by default):

```json
// agent-config.json (or via server remote config)
{
  "enableKernelTelemetry": true,
  "kernelTelemetrySidecarPath": "/opt/exsiem-agent/exsiem-ktel-ebpf"
}
```

The agent spawns and supervises it (restart-with-backoff), reads its NDJSON, and
routes the kernel events through detection + alert promotion + SOAR — the same
path every other capability uses.

## Roadmap

- More tracepoints behind the same contract: `process_vm_readv` (T1003),
  `finit_module` (T1547.006), `mount` (T1611), file opens on sensitive paths
  (T1552). (`ptrace`/`setuid` shipped in 0.2.0; `kill`/`signal` in 0.3.0.)
- Optional **LSM-BPF prevention** (kernel ≥ 5.7) — *deny* a flagged `execve`
  before it runs. Gated separately; observation ships first. See
  [../../docs/KERNEL_TELEMETRY_SCOPING.md](../../docs/KERNEL_TELEMETRY_SCOPING.md).

The Go loader is AGPL-3.0-only, like the rest of ExSIEM. The eBPF kernel
program (`bpf/*.c`) is GPL-2.0, because it uses GPL-only kernel helpers and the
kernel refuses those to a program that does not declare a GPL-compatible
licence — see [LICENSING.md](../../LICENSING.md).
