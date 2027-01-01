# ExSIEM Endpoint Agent — Specifications

**Agent version 1.29.10** · Platform 2.47.0 · AGPLv3 open source

The ExSIEM endpoint agent is a single, zero-dependency Node.js program that turns
a host into an XDR sensor: it collects telemetry and runs on-device detections
across endpoint, network, cloud, container, and identity, then ships findings to
the ExSIEM server over an authenticated channel. Every capability is **off by
default** and opt-in, remotely toggled from the server.

---

## Footprint & size

| Metric | Value |
|---|---|
| Runtime files | **30** (`.js`) — 1 core orchestrator + 1 durable spool + 28 capability & telemetry modules |
| Total source size | **≈ 753 KB** |
| Total lines of code | **≈ 17,900** |
| Over-the-wire download (all modules, gzipped) | **≈ 214 KB** |
| External npm dependencies | **0** — pure Node.js core only (no supply-chain surface) |
| On-disk install (agent files + policies) | **< 1 MB** (≈ 761 KB) |
| Additional prerequisite | **Node.js 18+** on the host (≈ 50–90 MB; usually already present) |
| Durable spool (offline buffer) | disk-bounded, operator-capped via `queueMaxDiskMb` (default modest; 0 = disabled) |

**Resource usage while running:** a single Node.js process. Idle/typical
resident memory is on the order of **~50–90 MB RSS** (dominated by the Node
runtime baseline, not the agent code). CPU is near-zero at rest — capabilities
run on independent poll/tail timers at their configured intervals rather than
busy-looping, and high-volume sources (process-exec, DNS) are rate-limited with
drop summaries so a burst can't flood the host or the SIEM. Actual figures scale
with how many capabilities are enabled and their poll intervals; the defaults are
deliberately conservative.

> Sizes are for the committed runtime set. The agent self-reports its version at
> `GET /api/agents/version`; the server's installer bakes the same `RUNTIME_JS`
> manifest, and signed self-upgrade verifies a hashed, HMAC-signed manifest
> before swapping atomically with a `.bak` rollback.

---

## Platform support

| OS | Versions | Service manager | Install dir |
|---|---|---|---|
| **Linux** | any systemd distro (Ubuntu, Debian, RHEL, Rocky, Alma, openSUSE, …) | systemd (`exsiem-agent.service`) | `/opt/exsiem-agent` |
| **Windows** | 10, 11, Server 2016 / 2019 / 2022 / 2025 | Scheduled Task `ExSIEM Agent` (SYSTEM, at-boot, restart-on-crash, no 72h limit, battery-safe) | `C:\ExSIEM-Agent` |
| **macOS** | current releases | launchd (`com.exsiem.agent`, `KeepAlive`) | `/opt/exsiem-agent` |

The agent uses only **universally-available OS tooling** per platform (Linux:
`/proc`, `/sys`, `auditd`, `iptables`/`ufw`, `net`/`reg`/`wevtutil`/`sc`/
`schtasks`/`driverquery`/`Get-CimInstance` on Windows, `dscl`/`kextstat`/`pfctl`/
`socketfilterfw` on macOS) so all capabilities run on every supported edition
without extra runtime dependencies. Each OS-specific collector degrades
gracefully when a source is unavailable.

---

## Installers

Generated per-agent from the Agents page with the server URL + a freshly-minted
API key baked in (`GET /api/agents/:id/installer?os=…`):

| Target | Artifact | Notes |
|---|---|---|
| Linux (universal) | `exsiem-agent-install-linux.sh` | systemd; works on RHEL & Ubuntu alike |
| Debian/Ubuntu | `exsiem-agent.deb` | native package, dependency-free `ar`+`tar`+`gzip` writer |
| Windows | `exsiem-agent-install-windows.ps1` | TLS 1.2 forced, `-UseBasicParsing`, Node 18+ check |
| macOS | `ExSIEMAgent.pkg` | Installer package built by the server (`server/agentPkg.ts`); runs the `.command` below as its postinstall |
| macOS | `exsiem-agent-install-macos.command` | launchd; run from Terminal |
| Docker | `docker-compose` snippet | containerized agent |

Requirements: root/Administrator to install, Node.js 18+, and `curl`/`wget`
(Linux/macOS) or PowerShell 5.1+ (Windows).

---

## Capability modules & MITRE ATT&CK coverage

All capabilities are **off by default** and independently toggled via remote
config. Detection findings that carry a MITRE technique auto-promote to a
first-class alert (and thence a SOAR response playbook, if an admin has enabled a
matching one).

### Detection capabilities

| Capability | Module | What it detects | MITRE |
|---|---|---|---|
| File Integrity Monitoring | `exsiem-regfim` / `exsiem-whodata` | directory-recursive FIM with auditd/SACL who-data attribution | T1547, T1543, T1546, T1565, T1070.004, T1112 |
| Rootkit / anomaly checks | `exsiem-rootcheck` | hidden processes & ports, SUID baseline (cross-view) | T1014, T1564, T1548.001 |
| Kernel-module / driver load | `exsiem-kmod` | new kernel modules/drivers; unsigned/out-of-tree → error (rootkit/BYOVD) | T1547.006, T1014, T1068 |
| Windows event channels | `exsiem-winlog` | whole-channel collection (System, Application, PowerShell, Defender, Task Scheduler, WinRM) from a saved per-channel cursor | — (visibility) |
| Account & identity monitor | `exsiem-identity` | new users/UID-0 backdoors, sudo/SSH-key/admin-group changes, Windows 47xx/4672 | T1136, T1098, T1078.003, T1548.003 |
| Removable-media / USB | `exsiem-usbmon` | newly-attached USB/removable storage (insider-threat / malware-via-USB) | T1091, T1200, T1025, T1052 |
| Process-exec lineage | `exsiem-proctree` | every process exec with parent→child lineage & cmdline | T1059, T1055, T1053, T1543, T1036 |
| Credential-theft guard | `exsiem-credguard` | LSASS/SAM/`/etc/shadow` access, memory reads | T1003, T1003.001/.002, T1555 |
| On-endpoint threat scan | `exsiem-threatscan` | hash + built-in YARA-subset on FIM-flagged files | T1027, T1105, T1204 |
| Agent-side pre-detection | `exsiem-predetect` | server-pushed + 42 built-in content-pack rules (works offline) | broad (per rule) |
| Network connection monitor | `exsiem-netmon` | new external connections, C2 beaconing by cadence | T1071, T1071.001, T1571 |
| DNS DGA / tunneling / exfil | `exsiem-dnsmon` | algorithmic domains, DNS tunneling/exfil, C2 blocklist | T1568, T1048.003, T1071.004 |
| Container runtime monitor | `exsiem-container` | docker/podman risky config, escapes | T1610, T1611 |
| Host firewall monitor | `exsiem-fwmon` | firewall disabled / new inbound allow-rule | T1562, T1562.004 |
| Cryptominer / resource hijack | `exsiem-cryptomine` | miner signatures + sustained-CPU-from-suspicious-path (low-FP) | T1496 |
| Cloud / IMDS enrichment | `exsiem-cloudmeta` | AWS/GCP/Azure instance identity, IMDSv1 misconfig | — (enrichment) |
| CVE / app-dependency SCA | `exsiem-deps` / `exsiem-inventory` | OS packages + lockfiles + Java archives (pom.properties) correlated vs OSV | — (vuln mgmt) |
| Configuration assessment | `exsiem-sca` | SCA policy compliance checks | — (compliance) |

### Response, reliability & operations

| Capability | Module | Purpose |
|---|---|---|
| Active response | `exsiem-actions` | block IP / kill proc / isolate host / quarantine (signed, admin-gated) |
| Live query | `exsiem-livequery` | on-demand read-only interrogation (signed, TTL-bound) |
| Durable disk queue | `exsiem-spool` | crash/outage-proof at-least-once event delivery |
| Self-protection / anti-tamper | `exsiem-selfprotect` | hashes its own modules, reports tampering & kill signals |
| Signed self-upgrade | `exsiem-selfupdate` | hash+HMAC-verified atomic upgrade with `.bak` rollback |
| Kernel-telemetry consumer | `exsiem-ktelemetry` | supervises the optional eBPF/ETW sidecar, normalizes KTEL events, verify-before-spawn integrity gate |
| Sidecar auto-provisioner | `exsiem-ktelfetch` | fetches the signed add-ons manifest, downloads + sha256-verifies the matching sidecar, turnkey enable (fail-closed) |
| Certificate-pinned auth | `exsiem-mtls` | mTLS defense-in-depth over Bearer |
| Edge log pipeline | `exsiem-logpipe` | drop / sample / redact secrets / enrich before events ship |
| Asset inventory | `exsiem-inventory` | packages · ports · users · patches |

---

## Communication & security

- **Transport:** HTTPS to the ExSIEM server. Endpoints include
  `POST /api/agents/logs` (telemetry + detections), `/register`, `/heartbeat`,
  `GET /api/agents/config` (remote config pull), `/api/agents/detection-rules`,
  `/api/agents/threat-rules`, `/api/agents/actions`, `/api/agents/version`.
- **Authentication:** Bearer API key (server-stored hash-only; the plaintext key
  is minted at installer-download time and never persisted server-side).
  Optionally **certificate-pinned mTLS** for defense-in-depth.
- **Config:** `agent-config.json` (local: url, apiKey, tenantId, hostname) plus
  centrally-pushed runtime config for every capability toggle and interval.
  Local-only fields are never sent or overwritten by a remote push.
- **Least privilege / safety:** everything off by default; all detection modules
  are **read-only enumeration** (they never modify the host); dangerous response
  actions are admin-gated, signed, TTL-bound, and guardrailed so isolation never
  severs the SIEM link.

---

## Configuration surface

The agent exposes **~29 `enable*` capability toggles** plus per-capability
interval / path / signature options, all validated server-side by
`updateAgentConfigSchema` and pushable centrally (see `REMOTE_CONFIG_KEYS`).
Representative knobs: `enableFim`/`fimPaths`, `enableProcessExec`, `enableIdentity`,
`enableUsbMonitor`, `enableFirewallMonitor`, `enableKernelMonitor`,
`enableDnsMonitor`/`dnsQueryLogPath`/`dnsBlocklist`, `enableCryptominerMonitor`/
`cryptoCpuThreshold`/`minerSignatures`, `enableNetworkMonitor`,
`enableCredentialGuard`, `enableThreatScan`, `enableLocalDetection`,
`enableActiveResponse`, `enableLiveQuery`, `queueMaxDiskMb`,
`enableWinEventLog`/`winlogChannels`.

---

## Quality

- **~1,300+ CI assertions** across the agent module test suite
  (`tests/agent-*.test.ts`), every module unit-tested with injected fakes.
- Each capability is additionally **live-verified** end-to-end against a real
  Postgres + server stack before release.
- Zero external dependencies means **no supply-chain attack surface** in the
  agent runtime.

*Full per-release detail is in [CHANGELOG.md](../CHANGELOG.md); the capability
overview image is [docs/exsiem-xdr-agent-capabilities.jpg](exsiem-xdr-agent-capabilities.jpg).*
