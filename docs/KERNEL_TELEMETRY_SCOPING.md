# Kernel-Level Telemetry — Scoping (Linux eBPF + Windows)

**Status: Linux eBPF add-on BUILT & live-verified (`agent-addons/ebpf-linux/` v0.3.0 — 6 tracepoints: exec/connect/exit/kill/ptrace/setuid) + Windows ETW add-on BUILT (`agent-addons/etw-windows/` v0.1.0 — Kernel-Process + Kernel-Network; cross-compiled + unit-tested, live ETW capture validated on Windows) + the agent-side consumer (`exsiem-ktelemetry.js`, agent 1.29.0), platform 2.40.0. All off by default. Sidecars are delivered through a SIGNED, ZERO-TOUCH SUPPLY CHAIN: a signed server manifest (`GET /api/agents/addons`) + cross-arch, cosign-keyless-signed CI (`.github/workflows/agent-addons.yml`); the agent AUTO-PROVISIONS the matching os/arch sidecar (`exsiem-ktelfetch.js`) and VERIFIES each binary's sha256 both at download and again before executing it (fails closed on mismatch). Inline-prevention (LSM-BPF / signed driver) phases below remain proposal / not yet built.** This document scopes two future capabilities
that would move the ExSIEM agent from *userland poll-and-tail* toward *kernel-level
real-time telemetry* — the single biggest architectural gap between our lean agent
and kernel-EDR products (CrowdStrike, SentinelOne, Defender for Endpoint).

It exists so the trade-offs are on the table **before** we write code, because both
waves deliberately break the agent's defining constraint — *zero external
dependencies, pure Node.js* — and that is a decision to make consciously, not by
accident.

## Live end-to-end verification (whole pipeline, real server + real binary)

The full **distribution → provision → verify → spawn** pipeline was exercised
against a running stack (real PostgreSQL + the ExSIEM server) with the actual
compiled eBPF sidecar staged in `agent-addons/dist/`:

1. **Signed manifest** — `GET /api/agents/addons` (Bearer-auth'd) returned the
   staged sidecar with its **real sha256** and an HMAC signature.
2. **Download route** — `GET /downloads/agent-addons/<name>` served the exact
   bytes (sha256 matched); a non-whitelisted name → **404**, a traversal attempt
   → **400**.
3. **Auto-provisioner** (`exsiem-ktelfetch.js`, real HTTP) — downloaded, verified
   the sha256, `chmod +x`, and atomically installed the binary; a second run was
   **idempotent** (`current`, no re-download); corrupting the on-disk binary was
   **detected and re-provisioned** from the verified good copy (fail-closed).
4. **Consumer** (`exsiem-ktelemetry.js`) — verified the sha256 pin **before
   spawn**, launched the provisioned sidecar, and **real kernel-telemetry events
   flowed** into the agent; a **wrong pin refused to spawn** (`ktel-disabled(
   hash-mismatch)`).
5. **Operator console** — the Agents → Configure "Kernel Telemetry" section was
   headless-Chromium-driven (render + reactive enable/disable of the manual
   path/sha256 fields) and a `PATCH /api/agents/:id/config` round-trip persisted
   the new keys. Screenshot: [kernel-telemetry-config-ui.png](kernel-telemetry-config-ui.png).

Unit coverage backs each stage: `tests/agent-ktelemetry.test.ts` (211),
`tests/agent-ktelfetch.test.ts` (44), `tests/agent-addons.test.ts` (21), plus the
Go decode suites for both sidecars — all green alongside `tsc` and the 13,882-check
smoke suite.

---

## 1. The gap we are closing

Every current capability module reads state from userland on a timer (`/proc`,
`/sys`, `wevtutil`, `netsh`, `Get-CimInstance`, …) or tails a log. That is why the
agent is < 1 MB and installs without a reboot — but it has three inherent limits,
documented honestly on every module:

1. **Between-poll blindness.** A process that spawns and exits, a file
   touched-and-deleted, or a socket opened-and-closed *inside one poll interval* is
   never seen. Kernel telemetry is **event-driven** — nothing is missed.
2. **No inline prevention.** We detect and respond *after the fact* (kill / block /
   isolate). A kernel agent can block a malicious `execve`/file-write **before it
   completes**.
3. **Tamperability.** A userland agent is easier for malware to blind than a
   kernel-enforced one.

Kernel telemetry addresses (1) fully, (2) optionally, and (3) partially.

### Design principle that preserves what makes us lean

> **The Node.js agent core stays pure-JS and zero-dependency.** The kernel-adjacent
> work is done by an **optional, separately-distributed native sidecar** that streams
> normalized JSON events into the agent's existing pipeline over a local channel
> (stdout / unix socket / named pipe). The agent *supervises* the sidecar and treats
> it as just another event source — the same `enqueue()` + pre-detection path every
> module already uses. If the sidecar is absent or the kernel can't support it, the
> agent **degrades gracefully to the existing poll-based modules.**

This keeps the ¾ MB pure-JS agent intact and makes kernel telemetry an *opt-in,
hash+HMAC-verified add-on* rather than a rewrite.

---

## 2. Wave K-1 — Linux eBPF telemetry

> **✅ BUILT & LIVE-VERIFIED (`agent-addons/ebpf-linux/`, v0.3.0).** A real Go +
> `cilium/ebpf` sidecar that attaches (best-effort, per-probe) to
> `sched:sched_process_exec`, `sock:inet_sock_set_state`,
> `sched:sched_process_exit`, `signal:signal_generate`,
> `syscalls:sys_enter_ptrace`, and `syscalls:sys_enter_setuid`, drains a BPF ring
> buffer, and emits the KTEL NDJSON contract. Confirmed end-to-end on a live
> kernel: real `exec`/`connect`/`exit`/`kill` events were captured and flowed
> through the agent's `exsiem-ktelemetry.js` consumer into pre-detection (the
> syscalls-group probes attach where the host exposes them). The `kill` probe
> gives kernel-level **tamper visibility** — a terminate signal aimed at a
> security/monitoring tool is promoted to a T1562.001 warning. It is an
> **optional add-on** (off by default; the agent degrades to polling without it).
> Remaining below: more tracepoints (module-load/mount/sensitive file opens) and
> the optional LSM-BPF prevention phase.

### Approach options considered

| Option | How | Verdict |
|---|---|---|
| **A. Go sidecar** (`cilium/ebpf`) — **BUILT** in `agent-addons/ebpf-linux/`, live-verified | A small statically-linked Go binary loads prebuilt CO-RE BPF objects, attaches to tracepoints/kprobes, emits JSON. No libbcc, no clang-at-runtime, no kernel headers. | **Recommended** |
| B. bcc/bpftrace scripts | Shell out to `bpftrace`. | Rejected — requires bcc + per-kernel headers installed; fragile, heavy. |
| C. Node native N-API addon (libbpf) | A compiled C addon in the agent. | Rejected — breaks pure-JS core, needs per-arch prebuilds inside the agent. |

**CO-RE (Compile Once, Run Everywhere)** + BTF means *one* prebuilt binary per CPU
arch runs across kernels ~5.4+ without per-host compilation. The Go sidecar is a
single static binary, ~4–8 MB per arch.

### What eBPF gives us that polling cannot

Attach points (tracepoints preferred for stability; kprobes where needed):

| Kernel event | Attach point | Closes gap on | MITRE | Status |
|---|---|---|---|---|
| Process exec (every one, with argv/cwd/creds) | `tracepoint/sched/sched_process_exec` | proctree between-poll misses | T1059, T1055 | ✅ shipped 0.1.0 |
| Process exit | `tracepoint/sched/sched_process_exit` | lineage completeness | — | ✅ shipped 0.2.0 |
| Signal / kill (one process → another) | `tracepoint/signal/signal_generate` | real-time tamper (kill a security tool) / service stop | T1562.001, T1489 | ✅ shipped 0.3.0 |
| Outbound/inbound connect | `tracepoint/sock` or kprobe `tcp_connect` | netmon real-time + short-lived conns | T1071, T1571 | ✅ shipped 0.1.0 |
| File open on sensitive paths | `tracepoint/syscalls/sys_enter_openat` (path-filtered in BPF) | FIM real-time who-touched | T1552, T1005 | planned |
| `ptrace` / `process_vm_readv` | syscall tracepoints | credguard real-time (LSASS-equiv) | T1003 | ✅ shipped 0.2.0 (ptrace) |
| `bpf()` / `init_module` / `finit_module` | syscall tracepoints | kmod/rootkit real-time | T1547.006, T1014 | planned |
| `setuid`/`setgid` / cred changes | tracepoint | identity/priv-esc real-time | T1548, T1078 | ✅ shipped 0.2.0 (setuid); setuid/setreuid/setresuid now matched entry→exit per thread, so each line carries the kernel's verdict (`result: "success"`/`"failed"`, `errno`, `uidafter`). Only where the `sys_exit_*` tracepoints cannot attach does the entry-only fallback report an **attempt** with `result: "unobserved"`. setgid-family calls are not watched. |
| `mount` / `umount` | syscall tracepoint | container escape, removable media | T1611, T1091 | planned |

All of these feed the **existing** pre-detection engine and detection modules — eBPF
becomes a *higher-fidelity, real-time source* behind the same detections, not a new
parallel stack.

### Distribution & safety

- Prebuilt per-arch static binaries (`x86_64`, `aarch64`) served from
  `/downloads/agent-ebpf/`, **hash + HMAC verified** exactly like the JS runtime
  manifest (reuse `selfupdate` machinery).
- Requires **root + `CAP_BPF`/`CAP_SYS_ADMIN`** and a **BTF-enabled kernel**
  (`/sys/kernel/btf/vmlinux`). The agent probes for this at start; if absent it logs
  honestly and stays on `/proc` polling.
- **Off by default.** New config: `enableEbpf`, `ebpfEvents` (allowlist of attach
  points), rate-limits per event class (a fork-bomb must not flood the ring buffer).
- BPF programs are **bounded and read-only** (observation only in Phase 1). The
  kernel verifier guarantees they can't crash the kernel.

### Optional Phase 2 (advanced): inline prevention via **LSM BPF**

`BPF_PROG_TYPE_LSM` hooks (kernel 5.7+) can *deny* an operation (e.g. block an
`execve` of a flagged binary) — real prevention, not just detection. High value, but
gated behind explicit config and careful policy (a bad deny rule can brick a host).
Recommend shipping observation first, prevention as a later, separately-gated step.

### Effort / risk

- **Effort:** Medium-High. New Go build toolchain + CI cross-compile, BPF objects,
  the supervisor/parser in the Node agent (small), config + wiring (familiar), tests.
- **Risk:** Low for observation (verifier-guaranteed safe; graceful fallback).
  The real cost is *build/distribution pipeline* (cross-arch, CO-RE), not runtime risk.

---

## 3. Wave K-2 — Windows kernel-level telemetry

> **✅ ETW consumer BUILT (`agent-addons/etw-windows/`, v0.1.0).** A real Go ETW
> sidecar (built on `github.com/0xrawsec/golang-etw`) that subscribes to
> `Microsoft-Windows-Kernel-Process` (process start/stop) and
> `Microsoft-Windows-Kernel-Network` (outbound TCP connect) and emits the
> **identical KTEL NDJSON contract** the Linux eBPF sidecar produces — so the
> agent's `exsiem-ktelemetry.js` consumer ingests it with no platform-specific
> code (only `source:"etw"` vs `"ebpf"`). The KTEL mapping is OS-independent and
> **unit-tested on any host**; the ETW field-extraction is `//go:build windows`
> and **cross-compiles cleanly** to a real `PE32+` binary (verified via
> `GOOS=windows go build` in CI). **Live ETW capture is validated out-of-band on
> a Windows host** (this repo's CI is Linux-only); the event-ID/field mapping is
> defensive (multiple candidate keys) for that reason. Chose **Go over .NET-AOT**
> (below) to keep a single sidecar toolchain with the Linux eBPF add-on and
> cross-compile Windows binaries from Linux CI. Off by default; best-effort
> per-provider enable. Remaining: more providers (File/Registry/Image-Load/TI)
> and the optional signed-driver inline-prevention phase.

Windows has **no eBPF-equivalent in-box** (eBPF-for-Windows exists but isn't
deployable broadly yet). The pragmatic path is **ETW-first, driver-later**.

### Phase 1 — ETW consumer (recommended first)

**Event Tracing for Windows** is a real-time, push-based kernel telemetry bus that
requires **no kernel driver**. A small native sidecar subscribes to kernel providers
and streams normalized JSON to the Node agent.

| ETW provider | Events | Closes gap on | MITRE |
|---|---|---|---|
| `Microsoft-Windows-Kernel-Process` | process/thread start-stop, **image load** | proctree real-time, DLL-injection | T1055, T1059 |
| `Microsoft-Windows-Kernel-Network` | TCP/UDP connect/accept with PID | netmon real-time | T1071, T1571 |
| `Microsoft-Windows-Kernel-File` | file create/write/delete | FIM real-time | T1552, T1005 |
| `Microsoft-Windows-Kernel-Registry` | registry set/delete | registry-FIM real-time | T1547, T1112 |
| `Microsoft-Windows-Threat-Intelligence` | in-memory / injection primitives | credential theft, injection | T1003, T1055 |
| Sysmon channel (if installed) | rich, curated | augments all of the above | many |

> The **Threat-Intelligence** provider is the crown jewel (it's what commercial EDR
> uses for LSASS/injection visibility) but requires the consumer to run as a
> **Protected Process Light (PPL)** — an advanced, signing-gated step. Phase-1 can
> ship the non-PPL providers (Process/Network/File/Registry/Image-Load) and add TI
> later.

**Sidecar language options:** .NET (using the `TraceEvent` library, NativeAOT-compiled
to a self-contained ~5–15 MB exe, no .NET runtime install needed), or Rust/C++ using
`StartTrace`/`ProcessTrace` directly (smaller, more work). **.NET NativeAOT
recommended** — fastest to a correct, maintainable ETW consumer.

This alone closes the *majority* of the Windows polling gap (real-time process,
network, image-load, registry, file) **without a signed kernel driver.**

### Phase 2 — kernel minifilter / callback driver (heavy, optional, likely out-of-scope)

For the *deepest* visibility and **inline blocking**, a signed WDM **minifilter**
(file) + **kernel callbacks** (`PsSetCreateProcessNotifyRoutineEx`,
`ObRegisterCallbacks` for handle-stripping, e.g. protecting LSASS). This is what buys
true pre-execution prevention. Costs:

- **EV code-signing certificate + Microsoft attestation / WHQL signing** (Windows
  won't load an unsigned kernel driver on modern builds).
- Driver dev toolchain (WDK), and *serious* stability engineering — **a bad driver
  BSODs the host.**
- Ongoing maintenance across Windows builds.

**Recommendation:** ETW (Phase 1) delivers ~80% of the value at ~5% of the cost and
zero BSOD risk. Pursue a kernel driver **only** if a specific deployment requires
kernel-**enforced** prevention (blocking) rather than fast detection + userland
response. For an open-source, easy-deploy agent, ETW-only is the sweet spot.

### Distribution & safety

- Prebuilt signed `x64`/`arm64` sidecar exe served from `/downloads/agent-etw/`,
  hash + HMAC verified. Runs as SYSTEM under the same scheduled task.
- **Off by default.** Config: `enableEtw`, provider allowlist, per-provider rate
  limits (Kernel-File/Registry are *very* high volume — must be filtered in the
  consumer, not shipped raw).
- No driver, no reboot, no WHQL for Phase 1.

### Effort / risk

- **Phase 1 (ETW):** Medium. New .NET NativeAOT build + CI, the consumer, supervisor
  + config + wiring in the agent, tests. Low runtime risk (userland).
- **Phase 2 (driver):** High-to-Very-High effort, real BSOD risk, signing overhead.
  Explicitly a separate decision.

---

## 4. What this changes about the agent (the honest cost)

| Property | Today | With kernel telemetry |
|---|---|---|
| Agent core | Pure Node.js, 0 deps, < 1 MB | **Unchanged** (still pure JS) |
| Added components | — | Optional native **sidecar(s)**: Go (~4–8 MB/arch) for eBPF, .NET-AOT (~5–15 MB/arch) for ETW |
| "Zero external binaries" claim | True | **No longer strictly true** when a sidecar is enabled — this is the real departure |
| Install | copy JS, no reboot | + download the opt-in sidecar; needs root/SYSTEM + kernel support |
| Visibility | poll/tail, between-poll gaps | **event-driven, real-time**, no gaps on covered events |
| Prevention | after-the-fact response | detection real-time; **inline blocking** only with LSM-BPF / a Windows driver (later phases) |
| Build/CI | tsc + node | + cross-arch Go and/or .NET-AOT compile & sign pipeline |

The marketing line changes from *"one zero-dependency agent"* to *"a zero-dependency
core with optional, verified, kernel-telemetry sidecars"* — still far leaner than a
monolithic kernel-EDR, and honest about what the sidecar adds.

---

## 5. Recommended sequencing

1. **K-1 Phase 1 — Linux eBPF observation** via a Go CO-RE sidecar (biggest bang;
   Linux is where eBPF is cleanest and where servers live).
2. **K-2 Phase 1 — Windows ETW consumer** via a .NET-AOT sidecar (closes the Windows
   gap without a driver).
3. *(Later, if required)* K-1 Phase 2 LSM-BPF prevention; K-2 Phase 2 signed driver.

Each Phase-1 is an independent, shippable, off-by-default capability that feeds the
existing detection pipeline and degrades gracefully.

---

## 6. Open decisions (need a call before building)

1. **Accept the zero-external-binary departure?** Kernel telemetry *requires* a
   compiled sidecar. This is the load-bearing decision.
2. **eBPF sidecar language:** Go + `cilium/ebpf` (recommended) vs Rust + `aya`.
3. **Windows path:** ETW-consumer-first (recommended) vs commit to a kernel driver
   (signing + BSOD risk).
4. **Prevention now or later:** observation-only Phase 1, or include LSM-BPF /
   driver-based blocking from the start.
5. **Build/distribution:** are we willing to stand up cross-arch Go/.NET build + code-
   signing in CI and serve per-arch signed binaries from the server?
