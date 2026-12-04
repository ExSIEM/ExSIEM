# ExSIEM Windows ETW Telemetry Sidecar (optional add-on)

Real-time, **kernel-level** process and network telemetry for the ExSIEM
endpoint agent on Windows — the event-driven visibility that closes the
between-poll gaps of the userland modules and moves ExSIEM toward kernel-EDR
parity (CrowdStrike / SentinelOne class). This is the **Windows counterpart** to
the [Linux eBPF add-on](../ebpf-linux/README.md), emitting the *identical* KTEL
NDJSON wire contract so the agent consumer (`exsiem-ktelemetry.js`) needs no
platform-specific handling.

This is a **standalone, opt-in add-on**. The ExSIEM Node.js agent stays pure-JS
and zero-dependency; it *supervises* this native binary and consumes its output.
The agent runs fully without it — if the sidecar is absent or ETW can't attach,
the agent degrades gracefully to its userland poll/tail modules.

## What it does

It opens a real-time **ETW** (Event Tracing for Windows) session and subscribes
to Windows kernel providers, streaming normalized events to stdout:

| ETW provider | Event | Emitted as (`t`) | MITRE |
|---|---|---|---|
| `Microsoft-Windows-Kernel-Process` | process start (image + command line + ppid) | `exec` | T1059 |
| `Microsoft-Windows-Kernel-Process` | process stop (completes exec→exit lineage) | `exit` | — |
| `Microsoft-Windows-Kernel-Network` | outbound TCP connect (IPv4/IPv6) | `connect` | T1071 |

Each event is written to **stdout as the KTEL NDJSON contract** — one JSON object
per line, the same shape the Linux eBPF sidecar produces (only `source` differs:
`"etw"` vs `"ebpf"`) — which the agent's `exsiem-ktelemetry.js` consumer
normalizes into the existing detection pipeline (feeding pre-detection so lineage
/ C2 rules fire in real time). Example line:

```json
{"t":"exec","ts":1783207384696,"pid":8219,"ppid":7805,"comm":"powershell.exe","exe":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","args":"powershell -enc ZQ==","source":"etw"}
{"t":"connect","ts":1783207384721,"pid":8221,"comm":"powershell.exe","process":"powershell.exe","raddr":"203.0.113.9","rport":4444,"proto":"tcp","direction":"outbound","source":"etw"}
```

## Design notes

- **Same wire contract as Linux.** The KTEL mapping (`ktel.go`) is OS-independent
  and unit-tested on any build host; the ETW field-extraction (`etw_windows.go`)
  is Windows-only (`//go:build windows`). That means `go test` verifies the
  mapping everywhere, and `GOOS=windows go build` verifies the ETW path compiles
  — even in CI on Linux runners.
- **Best-effort per-provider enable.** Process and network providers are enabled
  independently; one failing (e.g. a locked-down host) does not disable the other
  — the same resilience the Linux sidecar uses per-tracepoint.
- **Read-only observation.** ETW is a pure telemetry facility — no injection, no
  hooking, no kernel driver. (A signed minifilter/WFP driver for *inline
  prevention* is a separate, later, gated phase.)
- **Requires Administrator** — kernel ETW providers need elevation. Without it
  the sidecar exits non-zero with an honest reason and the agent degrades to
  polling.
- Zero external runtime — a single static Go binary (ETW consumer built on
  `github.com/0xrawsec/golang-etw`).

## Build

Cross-compile from any OS (no Windows toolchain needed):

```sh
make            # → ./exsiem-ktel-etw.exe  (CGO-free, GOOS=windows GOARCH=amd64)
make test       # portable KTEL-mapping unit tests (no ETW / no Windows needed)
make vet        # go vet the Windows build (compile-checks etw_windows.go)
```

## Run / integrate

Standalone (writes NDJSON to stdout — run elevated):

```powershell
.\exsiem-ktel-etw.exe            # stream real kernel events (Administrator)
.\exsiem-ktel-etw.exe --synthetic  # emit sample events (pipeline self-test, no ETW)
.\exsiem-ktel-etw.exe --probe      # 0 = ETW supported + elevation OK on this host
.\exsiem-ktel-etw.exe --version
```

With the agent — install the binary on the host, then point the agent at it
(off by default):

```json
// agent-config.json (or via server remote config)
{
  "enableKernelTelemetry": true,
  "kernelTelemetrySidecarPath": "C:\\Program Files\\ExSIEM Agent\\exsiem-ktel-etw.exe"
}
```

The agent spawns and supervises it (restart-with-backoff), reads its NDJSON, and
routes the kernel events through detection + alert promotion + SOAR — the same
path every other capability uses, and the same path the Linux eBPF sidecar feeds.

## Status & verification

- ✅ **Portable KTEL mapping unit-tested** (`go test`), and the Windows ETW
  consumer **cross-compiles cleanly** to a real `PE32+` binary
  (`GOOS=windows go build`).
- ⏳ **Live ETW capture** (real process/network events on a Windows host) is
  pending validation on a Windows machine — this repo's CI builds and unit-tests
  it on Linux runners; end-to-end ETW capture is verified out-of-band on Windows.
  The ETW event-ID/field mapping is defensive (multiple candidate property keys)
  precisely because it is finalized against a live Windows host.

## Roadmap

- More providers behind the same contract: `Microsoft-Windows-Kernel-Registry`
  (registry-run-key persistence, T1547.001), `Microsoft-Windows-Kernel-File`
  (sensitive file access, T1552), remote-thread / image-load for injection
  (T1055), and Threat-Intelligence-provider calls for credential access (T1003).
- Optional signed **minifilter / WFP driver** for inline prevention. Gated
  separately; observation ships first. See
  [../../docs/KERNEL_TELEMETRY_SCOPING.md](../../docs/KERNEL_TELEMETRY_SCOPING.md).

AGPL-3.0-only (see [LICENSING.md](../../LICENSING.md)).
