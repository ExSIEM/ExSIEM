# ExSIEM Endpoint Agent

Lightweight Node.js agent (v1.29.10) for shipping logs, system metrics, and security events to ExSIEM. Runs on Windows, Linux, macOS, and AIX with Node.js 18+.

## Features

- **System Metrics** — CPU, RAM, disk, process count every 30 seconds
- **Auth Log Monitoring** — Tails `/var/log/auth.log` (Linux), `/var/log/system.log` (macOS), the configured syslog/auth paths (AIX), Windows Security Event Log (4624/4625)
- **Syslog Forwarding** — Optional UDP :514 listener, forwards to ExSIEM
- **Custom Log Files** — Tail any files you specify; rotation-aware. The agent remembers where it read each file up to (`agent-tail-state.json`, beside the agent), so lines written while it was stopped — a restart, an upgrade, a reboot — are collected when it starts again (up to 32 MB per file; a longer gap is reported). A file it has never seen is read from its end, not its history. A listed path that does not exist yet is watched for and read from its first line once it appears. Collection starts within about 20 seconds of the agent starting even when the server is not answering; what is collected meanwhile goes to the disk spool
- **Process Monitor** — Detects suspicious new processes (encoded PowerShell, reverse shells, etc.)
- **Process-Exec Telemetry + Lineage** — a process *execution* event stream (not just a periodic list sample): every new process exec with its **parent chain** (who spawned what), command line, and user. Source per OS, best-first: **Linux + auditd** (an `execve` audit rule — the only source that reliably catches *short-lived* processes) → else a **`/proc` poller** (honest limit: misses sub-interval processes); **Windows** Security **4688** (parent = Creator Process; command line only when the "Include command line in process creation events" audit policy is on) plus **Sysmon EventID 1** (richer: full cmdline, parent image, hashes, user) when the Sysmon channel exists; **macOS** a best-effort **`ps` diff**. Each exec also flows through the pre-detection engine, so **lineage rules** like `parentName == 'winword.exe' AND cmd contains 'powershell'` fire. Rate-limited (a fork-bomb / build server can't flood the SIEM). **Off by default.** See the dedicated section below
- **Credential-Theft / Memory-Access Detection (MITRE T1003)** — focused, high-signal detection of OS credential dumping per platform: **Windows LSASS access** (Sysmon **EventID 10** ProcessAccess where the target is `lsass.exe` and `GrantedAccess` grants `PROCESS_VM_READ` / a known mimikatz-procdump mask → **T1003.001**; Security **4656/4663** handle-to-lsass as a fallback when Sysmon is absent), **SAM / registry hive dump** cmdlines (`reg save HKLM\SAM|SYSTEM`, `esentutl …\SAM`, `vssadmin create shadow`, procdump/comsvcs MiniDump lsass, and tool names — mimikatz, gsecdump, pwdump, lsassy, nanodump → **T1003.001/.002**) from 4688/Sysmon-1; **Linux** `ptrace` / `process_vm_readv` cross-process memory reads and **`/etc/shadow`** reads via an **auditd** rule set (key `exsiem_cred`, coexisting with FIM/exec rules → **T1003.007/.008**), plus `/proc/<pid>/mem`, gcore, gdb-attach, mimipenguin, LaZagne, unshadow cmdline heuristics; **macOS** best-effort `dscl` / `security dump-keychain` heuristics. Each finding is a `source: "credential-guard"`, `level: "error"`, `category: "credential-access"` event mapped to a T1003 sub-technique, and is fed through the pre-detection engine. Benign LSASS accessors (Defender, wininit, csrss, taskmgr, …) are whitelisted to cut noise. **Off by default.** See the dedicated section below
- **File Integrity Monitoring (FIM)** — SHA-256 baseline + periodic re-hash of high-value config/auth files; reports added/modified/deleted changes
- **FIM who-data (Linux)** — optional auditd-based attribution: FIM change events carry *who* made the change (user, auid, pid, exe, comm, syscall) when auditd is available
- **Windows Registry FIM** — poll-based value diffing of the classic persistence keys (Run/RunOnce, Services, Image File Execution Options, Winlogon), reported as registry-kind file-integrity events
- **Configuration Assessment (SCA)** — runs small JSON policy checks (file/process/command-based) against the host and reports pass/fail per check
- **Asset Inventory** — installed packages (dpkg, rpm and Alpine apk; each with the source package it was built from and, on rpm, its epoch — the form OSV's advisories are keyed on), listening ports, local users, pending OS updates, and firewall status, on a slow interval; feeds the SIEM's network asset inventory and its vulnerability matching
- **Application-Dependency Scanning (SCA)** — walks deployed code roots for dependency *lockfiles* (npm, PyPI, Go, RubyGems, Packagist, crates.io, NuGet, Maven), and for Python and npm packages *installed* without one (virtualenvs and other site-packages, `node_modules`, global npm), and for deployed Java archives (`.jar`/`.war`/`.ear`, read for the `pom.properties` Maven builds into them), and reports `{name, version, ecosystem}` for OSV CVE matching. Files only — no code execution, no installs, nothing extracted, no network. **Off by default.**
- **Windows Missing-Update Inventory** — installed hotfix KBs plus, best-effort, pending Windows updates from the Windows Update Agent. The server records each missing update as a finding (source `windows-update`) and maps its KB to the CVEs it fixes, with CVSS scores, through Microsoft's monthly MSRC security-release feed; installed Windows and macOS software is matched against NVD by CPE through a curated product map (source `nvd`). The agent itself does no CVE matching, and the Windows OS is never matched against OSV, which has no Windows ecosystem
- **Rootkit & Anomaly Checks (rootcheck)** — cross-view detection: hidden processes (`/proc` vs `ps`), hidden listening ports (`/proc/net` vs `ss`/`netstat`), new SUID/SGID binaries against a persisted baseline, world-writable directories missing the sticky bit, unowned files, LD_PRELOAD injection (`ld.so.preload`, profile and unit environments, live process environments), fileless executables (`memfd:` and deleted images) and non-debugger ptrace attachments
- **Host Firewall Monitoring** — the firewall switched off (error, T1562.004), back on (info), and inbound allow rules added (warning, T1562.004: it may expose a listener) or removed, from `ufw`, `iptables`, `firewalld`, Windows Firewall or the macOS application firewall. On Linux, ufw is read when it is active; when it is installed but inactive (stock Ubuntu) the monitor reads iptables, the firewall then in force, and still reports ufw being switched off. Off by default (`enableFirewallMonitor`)
- **On-Endpoint Threat Scanning** — when FIM flags a file as added/modified, scans it against server-distributed known-bad hash lists (MD5/SHA-1/SHA-256) and a built-in **YARA-subset** engine (no external `yara` binary). Matches raise a higher-severity `threat-scan`/`malware` event. **Off by default.** See the dedicated section below for the rule schema and honest limits
- **Edge Log Pipeline (filter / sample / redact / enrich)** — an ordered, server-distributable rule set that runs **at the edge, inside `enqueue()`, BEFORE events are shipped**, so a noisy host stops flooding the SIEM (cost + bandwidth + storage): **drop** low-value noise, **sample** high-volume sources (deterministic hash-based, reproducible), **redact** secrets/PII (built-in email/ipv4/credit-card/jwt/aws-key/`password=…` sets + custom regex), and **enrich** with static tags/fields. **Off by default (pure passthrough — zero behavior change).** The agent's *own* operational/health events always bypass. **Fail-open**: a bad rule can never lose data. See the dedicated section below for the rule schema, examples, and honest limits
- **Local Offline Detection (pre-detection)** — a compiled detection-rule engine that evaluates new processes, tailed log lines, and network connections **on the endpoint**, so high-confidence threats are flagged locally *even when the SIEM manager is unreachable*; the verdicts ride the durable spool and sync on reconnect (unlike a dumb log shipper where every rule runs on the manager). The 11 formerly-hardcoded process patterns ship as built-in rules; server-managed + inline rules add to them. **On by default.** See the dedicated section below for the rule schema and honest limits
- **Network Connection Monitoring + C2 Detection** — enumerates the host's live connections each cycle and turns three signals into events: **new external connections** (first-seen established connection to a public remote), **possible C2 beaconing** (a destination that re-connects at a roughly regular cadence), and **rule-matched connections** (each connection is evaluated by the pre-detection engine's `connection`-target rules — e.g. `remotePort == 4444`, a bad-CIDR `remoteIp` regex, or `powershell` outbound). **Off by default.** See the dedicated section below for what it catches and its honest limits
- **Container / Docker Runtime Monitoring** — enumerates the running containers from the local `docker`/`podman`/`nerdctl` CLI each cycle and turns three signals into events: **risky configurations** (`--privileged`, host network / PID namespaces, the docker socket bind-mounted in, root user, dangerous capabilities — each reported once per container), **lifecycle changes** (containers that started or stopped/were removed), and **rule-matched containers** (each container is evaluated by the pre-detection engine's `container`-target rules — e.g. `privileged == true`, `mountsSock == true`, or an untrusted-registry `image` regex). Read-only; disables itself honestly when no runtime is reachable. **Off by default.** See the dedicated section below for what it catches and its honest limits
- **Agent Self-Protection / Anti-Tamper** — hashes the agent's own runtime files and config into a baseline and **reports tampering**: a swapped runtime `.js` module (HIGH severity), monitoring **disabled locally** in `agent-config.json` (an `enable*` flag flipped `true → false`), a **deliberate stop** (recorded before flush so a kill is captured), and an **unclean prior termination** (a missing clean-exit marker catches `kill -9`). A legitimate signed self-upgrade re-baselines silently (handshake), so a real upgrade never trips the alarm. **Tamper-evident, not tamper-proof** — off by default; recommended **on** behind a protected systemd service. See the dedicated section below
- **Cloud Metadata / IMDS Enrichment** — detects the cloud from the link-local Instance Metadata Service (AWS → GCP → Azure, first responder wins), collects instance identity **once** at startup, and **stamps it onto every reported event** (`metadata.cloud`) plus the asset inventory and register/heartbeat, so every alert carries which cloud/instance/region/account/role it came from. Also flags the **AWS IMDSv1-enabled misconfig** (metadata reachable without a session token — an SSRF-to-credential-theft exposure). **Credential-safe: only the IAM *role name* is collected, never the temporary keys.** A non-cloud host **fails fast** (link-local address unreachable, ~sub-second) and the whole thing is a no-op. **Off by default; recommended on in any cloud deployment.** See the dedicated section below
- **Active Response** — optional, server-commanded privileged actions (block IP, kill process, disable user, isolate/un-isolate host) executed with native OS tooling under strict agent-side guardrails. **Off by default; requires root/Administrator.** See the dedicated section below for the honest trust model
- **Live Query** — optional, osquery-style on-demand READ-ONLY interrogation: an analyst asks a live endpoint a one-shot question (running processes, live connections, a file + its sha256, an installed package, loaded kernel modules, …) and gets rows back within one poll interval. An allowlist of collectors only — **no arbitrary command execution. Off by default.** See the dedicated section below
- **Fleet Health SLA (server-side)** — the agent heartbeats and reports cheap resource metrics (cpu/ram/disk) on every heartbeat; the **server** watches for an agent that misses its heartbeat window (crashed, killed, network-cut, or an attacker who disabled it → **stale**) or reports degraded resource health (over the tenant thresholds → **degraded**), and raises alerts through the normal alert pipeline. This is **mostly a server feature** — see the server's Fleet Health page + SLA policy. **Honest limit:** a *silent* agent cannot be remotely quarantined (a dead agent can't execute a command), so silent agents are **detect + alert + status-change only**; optional auto-quarantine (isolate_host) targets a *still-reachable but tamper-flagged* agent and is **off by default**.
- **SIEM-Managed** — registers and checks in with the server (capabilities, OS, version) and pulls centrally-pushed config (FIM paths/intervals, etc.) on every heartbeat, no local file edits required to change settings
- **Self-Registration** — POSTs agent metadata to `/api/agents/register` on startup
- **Retry & Backoff** — Exponential backoff up to 3 retries
- **Durable Disk Spool** — undeliverable log batches are journaled to disk (bounded, oldest-first eviction) and replayed once the server is reachable again, so an outage or crash doesn't drop queued events. A write the disk cuts short is rolled back to the last whole event, and while live events keep arriving one spooled batch is still replayed after every ten live ones
- **State Files Written Whole** — `agent-config.json` (the server's address and this agent's API key), the upgrade marker, the pushed configuration and the integrity baselines are replaced by rename, never rewritten in place, so a full disk or a power cut mid-write leaves the previous file intact. A configuration that will not parse is kept as `agent-config.json.unreadable-<time>` before it is rewritten
- **Graceful Shutdown** — Flushes queue on SIGTERM/SIGINT; anything still undelivered is persisted to the disk spool for the next start — including a batch the server has received but not yet answered (the request is ended and the batch spooled; the server may then see those events twice, never zero times)

---

## Prerequisites

- Node.js 18 or newer (`node --version`) — **only for running the agent
  manually / from source.** The generated installers (Agents page → Download)
  auto-provision Node when it's missing: they download the official prebuilt
  runtime (checksum-verified), preferring the ExSIEM server's cache
  (`/downloads/node/`) and falling back to nodejs.org. The `.deb` pulls it via
  apt and the Docker image bundles it.
- Network access to your ExSIEM server
- An agent API key: in ExSIEM, go to **Agents** and create a new agent — this
  generates the key the agent authenticates with (`Authorization: Bearer`).
  The agent record must exist before the agent process is started; the agent
  enriches that existing record (hostname, OS, version, capabilities) on
  every startup rather than creating its own record.

---

## Configuration

Configuration is read from **environment variables** first, then from `agent-config.json` in the working directory.

### Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `EXSIEM_URL` | Yes | — | ExSIEM base URL, e.g. `https://siem.company.com` |
| `EXSIEM_API_KEY` | Yes | — | API key from ExSIEM |
| `EXSIEM_TENANT_ID` | No | — | Tenant ID (multi-tenant setups) |
| `AGENT_INTERVAL` | No | `30` | Seconds between metric collections |
| `AGENT_HOSTNAME` | No | `os.hostname()` | Override reported hostname |
| `LOG_SOURCES` | No | `[]` | JSON array of extra log paths to watch, e.g. `["/var/log/nginx/access.log"]` (a comma-separated list is not accepted). A path that does not exist yet is watched for |
| `ENABLE_SYSLOG` | No | `false` | Set `true` to enable UDP syslog listener |
| `SYSLOG_PORT` | No | `514` | UDP syslog port |
| `ENABLE_OTLP` | No | `false` | Set `true` to embed an OpenTelemetry (OTLP/HTTP) receiver — apps/SDKs on this host POST native OTLP (JSON or protobuf) to `/v1/{logs,metrics,traces}` and it rides the agent's spool→server path. The server reads each relayed record's semantic-convention attributes through the same normalizer as its own OTLP receiver, so ports, protocol, process/URL/host fields and the normalized document are stored the same either way |
| `OTLP_PORT` | No | `4318` | OTLP/HTTP port (the OTLP standard) |
| `OTLP_BIND` | No | `127.0.0.1` | Bind address for the OTLP receiver. Loopback by default; a non-loopback bind exposes the port off-host and is warned at boot |
| `OTLP_MAX_BODY_MB` | No | `16` | Max size of a single OTLP request body (larger → 413) |
| `ENABLE_PROCESS_MONITOR` | No | `true` | Set `false` to disable process monitoring |
| `ENABLE_PROCESS_EXEC` | No | `false` | Set `true` to stream process-execution telemetry + lineage (auditd/`/proc`/4688/Sysmon/`ps`) |
| `PROC_EXEC_POLL_SECS` | No | `5` | Poll interval for the `/proc` + `ps` exec fallbacks (minimum 2; auditd/eventlog self-drive) |
| `ENABLE_CREDENTIAL_GUARD` | No | `false` | Set `true` to enable credential-theft / memory-access detection (MITRE T1003: LSASS / SAM / `/etc/shadow` / `/proc` memory) |
| `CRED_GUARD_POLL_SECS` | No | `30` | Poll interval for the Linux/macOS cmdline heuristic `ps` diff (minimum 10; Windows/auditd self-drive) |
| `CRED_SIGNATURES` | No | — | JSON array of extra cmdline signatures `{id, pattern, sub, detail}` merged with the built-ins |
| `CRED_LSASS_WHITELIST` | No | — | JSON array of extra benign LSASS-accessor process names merged with the built-in whitelist |
| `ENABLE_FIM` | No | `true` | Set `false` to disable file integrity monitoring |
| `FIM_PATHS` | No | platform default* | JSON array of absolute file paths to baseline and watch |
| `FIM_INTERVAL_SECS` | No | `300` | Seconds between file integrity re-scans |
| `ENABLE_WHODATA` | No | `false` | Set `true` to attribute FIM changes via auditd (Linux only; needs auditd) |
| `REGISTRY_PATHS` | No | persistence keys*** | **Semicolon**-separated registry keys for Windows registry FIM (registry paths contain backslashes, so the env form is `;`-separated, not JSON; set to an empty string to disable) |
| `ENABLE_SCA` | No | `false` | Set `true` to enable configuration assessment scanning |
| `SCA_POLICIES` | No | platform baseline | JSON array of policy filenames (in `sca-policies/`) to run. Defaults to `["windows-baseline.json"]` on Windows and `["linux-baseline.json"]` elsewhere |
| `SCA_INTERVAL_SECS` | No | `86400` | Seconds between configuration assessment scans |
| `ENABLE_INVENTORY` | No | `true` | Asset inventory — the installed packages the server checks for vulnerabilities. Set `false` to turn it off |
| `INVENTORY_INTERVAL_SECS` | No | `86400` | Seconds between inventory collection runs |
| `ENABLE_DEP_SCAN` | No | `false` | Set `true` to scan deployed code roots for dependency lockfiles, installed Python/npm packages and Java archives (app SCA); reported with the inventory snapshot |
| `DEP_SCAN_PATHS` | No | platform default**** | JSON array of directory roots to walk for lockfiles, installed packages and Java archives |
| `ENABLE_ROOTCHECK` | No | `false` | Set `true` to enable rootkit & anomaly checks |
| `ROOTCHECK_INTERVAL_SECS` | No | `3600` | Seconds between rootcheck scans (minimum 300) |
| `ROOTCHECK_PATHS` | No | built-in list** | JSON array of directories for the SUID/world-writable audit |
| `ENABLE_ACTIVE_RESPONSE` | No | `false` | Set `true` to let the SIEM command privileged actions on this endpoint (**requires root/Administrator**) |
| `ACTION_POLL_SECS` | No | `30` | Seconds between polls for pending actions (minimum 10) |
| `ENABLE_LIVE_QUERY` | No | `false` | Set `true` to answer on-demand READ-ONLY analyst queries (processes, connections, a file + its sha256, an installed package, …) via an allowlist of collectors — no arbitrary command execution |
| `QUERY_POLL_SECS` | No | `30` | Seconds between polls for pending live queries (minimum 10) |
| `ENABLE_LOCAL_CONSOLE` | No | `true` | Set `false` to turn off the agent console (a page on `127.0.0.1` for debugging this agent — see [Agent console](#agent-console)). Local only: never set from ExSIEM |
| `LOCAL_CONSOLE_PORT` | No | `0` | The console's port on `127.0.0.1`; `0` lets the kernel choose one (it is written to `console.json`) |
| `ENABLE_THREAT_SCAN` | No | `false` | Set `true` to scan FIM-flagged files against known-bad hashes + YARA-subset rules |
| `THREAT_SCAN_MAX_BYTES` | No | `10485760` | Max file size (bytes) content-scanned for MD5/SHA-1/YARA (minimum 4096; SHA-256 hash lookups run regardless of size) |
| `ENABLE_LOCAL_DETECTION` | No | `true` | Set `false` to disable the on-endpoint pre-detection engine (built-in + server + inline rules over new processes and log lines) |
| `LOCAL_DETECTION_RULES` | No | — | Inline JSON array of extra detection rules merged with the built-in defaults and the server-pulled set (normally managed centrally) |
| `ENABLE_LOG_PIPELINE` | No | `false` | Set `true` to run the edge log pipeline (drop/sample/redact/enrich) inside `enqueue()` before shipping. Default off = passthrough. Agent-own events always bypass |
| `LOG_PIPELINE_RULES` | No | — | Inline JSON array of extra pipeline rules merged with the server-pulled set (normally managed centrally on the Log Pipeline page) |
| `ENABLE_NETWORK_MONITOR` | No | `false` | Set `true` to enumerate live connections each cycle and report new external connections, possible C2 beaconing, and rule-matched connections |
| `NET_MONITOR_INTERVAL_SECS` | No | `60` | Seconds between network-monitor scans (minimum 15) |
| `NET_MONITOR_INCLUDE_INTERNAL` | No | `false` | Set `true` to also report new connections to RFC1918 / link-local peers (loopback is always skipped) |
| `ENABLE_CONTAINER_MONITOR` | No | `false` | Set `true` to enumerate running containers each cycle (docker/podman/nerdctl) and report risky configurations, lifecycle changes, and rule-matched containers |
| `CONTAINER_MONITOR_INTERVAL_SECS` | No | `120` | Seconds between container-monitor scans (minimum 30) |
| `ENABLE_DECOY` | No | `false` | Set `true` to plant **endpoint deception** on this host — decoy TCP listeners on unused ports and watched canary bait files. Any touch is high-signal (nothing legitimate connects to these ports or edits these files) and rides the spool→server path into the platform Deception dashboard as a **critical** alert. See **Endpoint deception** below. **Opt-in — it opens listeners and writes bait files on the host.** |
| `DECOY_PORTS` | No | `2323=telnet,8087=http` | Comma-separated `port=persona` decoy listeners. Personas: `telnet`, `ssh`, `http`, `redis`, `generic` (persona sets the banner a scanner sees). Ports 22/3389/5514 (the agent's own live services) are refused; up to 16 listeners |
| `DECOY_FILES` | No | — | Comma-separated absolute paths of canary bait files. Each is planted with obviously-fake content (chosen by name: `.env`→fake creds, `id_rsa`/`.key`→fake key, `password`→fake list) if absent and then watched; a write/rename/delete fires an event and the bait is re-planted. Up to 32 files. **Note:** `fs.watch` surfaces writes/renames/deletes portably, not pure reads — pair with `ENABLE_WHODATA` where read auditing matters |
| `DECOY_MAX_EVENTS_PER_MIN` | No | `30` | Per-source-IP cap on decoy events per minute (a port sweep can't flood the pipeline); suppressed hits are counted and the count rides the next surfaced event |
| `ENABLE_WATCHDOG` | No | `true` | Restore the service or scheduled task if it is removed while the agent is running, and report it either way. |
| `WATCHDOG_INTERVAL_SECS` | No | `300` | How often to check (min 60). |
| `ENABLE_AI_CLIENT_MONITOR` | No | `false` | Collect metadata about local AI desktop/CLI client activity (session transcripts' tool calls, MCP stdio logs, MCP trust-list changes). Prompt and response text are never collected. |
| `AI_CLIENT_POLL_SECS` | No | `120` | How often to read the AI clients' local artifacts (min 30). |
| `AI_CLIENT_CAPTURE_TOOL_INPUT` | No | `false` | Also emit raw tool arguments (still never prompt/response text). Read when the collector is built, so a change needs a restart. |
| `EXSIEM_UNINSTALL_TOKEN` | No | _(unset)_ | When set, a local `--uninstall` must present it. The console's Uninstall & remove does not need it. |
| `EXSIEM_PROXY` | No | _(unset)_ | Outbound proxy for everything the agent sends. Unset, it follows `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` like the rest of the box; set, it wins. **Also stored in `agent-config.json` at install time**, because a systemd unit or a scheduled task starts with essentially no environment — an agent that only read the variable at run time would work during the install and never again. https goes through a `CONNECT` tunnel, so TLS still terminates at your server and certificate pinning is unaffected. Credentials may be embedded (`http://user:pass@proxy:8080`) and are never logged. An `https://` proxy is reached over TLS (port 443 unless given) for an `http://` server too; a proxy scheme other than `http://`/`https://` is refused before any credential is sent. The `CONNECT` hop is bounded by the request's own timeout (10 s by default): a proxy that accepts the connection but never answers `CONNECT`, or hangs up without answering, fails the request with `proxy <host>:<port> did not answer CONNECT … within N ms` (or `… closed the connection before answering CONNECT`) and the normal retry applies, instead of stalling every heartbeat, flush and action poll behind it forever. |
| `NO_PROXY` | No | _(unset)_ | Hosts to reach directly. Exact host, `.suffix` or bare suffix, `host:port`, or `*`. A suffix is a suffix, not a substring — `corp.local` does not match `notcorp.local`. |
| `ENABLE_REMOTE_UPGRADE` | No | `true` | Whether an admin can press **Update agent** in the console and have this agent upgrade itself. Same signed manifest, sha256 and rollback as the timer below — it only skips `enableAutoUpgrade`. Set `false` for a host whose software must change only through your own change process. |
| `ENABLE_AUTO_UPGRADE` | No | `false` | Set `true` to let the agent self-upgrade to a newer signed runtime the server advertises (verifies each file's sha256, swaps + restarts with a `.bak` rollback). **Powerful — opt-in.** |
| `UPGRADE_CHECK_SECS` | No | `3600` | Seconds between signed-version checks (minimum 300) |
| `UPDATE_VERIFY_TOKEN` | No | — | Pre-shared secret (== the server's `AGENT_MANIFEST_SIGNING_KEY`, or the derived key from `GET /api/agents/manifest-key`) — an optional **additional** HMAC check on the upgrade manifest beside the Ed25519 signature; with no `serverSigningKey` pinned yet it is what stands between the agent and an unsigned upgrade (else `allowUnsignedUpgrade` locally) |
| `EXSIEM_SERVER_SIGNING_KEY` | No | _(pinned on first contact)_ | The server's Ed25519 agent-signing public key (base64; `serverSigningKey` in agent-config.json). Installers bake it in; otherwise the agent pins what the server offers on first contact (trust-on-first-use) and never changes it from a remote source. Rotates on its own when the server is in a rotation window (`AGENT_SIGNING_PREVIOUS_SEED`) and the key already pinned vouches for the new one (event `signing-key-rotated`); otherwise edit the file or reinstall. |
| `ENABLE_SELF_PROTECTION` | No | `false` | Set `true` to detect + report tampering with the agent's own runtime files / config and record deliberate or unclean (kill -9) stops. **Recommended on** behind a protected systemd service |
| `SELF_PROTECTION_INTERVAL_SECS` | No | `120` | Seconds between self-protection integrity checks (minimum 30) |
| `ENABLE_MTLS` | No | `false` | Set `true` to present a client certificate and pin its fingerprint with the SIEM (mTLS-style defense-in-depth). See **Certificate pinning / mTLS** below. **Opt-in.** |
| `CLIENT_CERT_PATH` | No | `agent-client-cert.pem` (next to config) | Path to the PEM client certificate to present on HTTPS requests |
| `CLIENT_KEY_PATH` | No | `agent-client-key.pem` (next to config) | Path to the PEM private key for the client certificate |
| `ENABLE_CLOUD_METADATA` | No | `false` | Set `true` to detect the cloud (AWS→GCP→Azure) via IMDS, collect instance identity once, stamp it onto every event + the inventory + register/heartbeat, and flag the AWS IMDSv1-enabled misconfig. **Recommended on** in any cloud deployment (pure context + fast; a non-cloud host fails fast to a no-op). Only the IAM **role name** is collected — never the temporary credentials |
| `CLOUD_METADATA_REFRESH_SECS` | No | `3600` | Seconds between IMDS re-collections (minimum 300). Instance identity is stable; this picks up a rotated IAM role / tags (or a fixed IMDSv1 misconfig) without a restart |
| `QUEUE_MAX_DISK_MB` | No | `50` | Disk cap in MB for spooling undeliverable logs (`0` disables spooling) |

Hash lists (`threatHashes`) and YARA-subset rules (`threatYaraRules`) are normally managed centrally (see the **On-endpoint threat scanning** section) and pulled from the server, but can also be supplied inline via `THREAT_HASHES` / `THREAT_YARA_RULES` (JSON arrays) or `agent-config.json`; the agent merges the pulled and local sets.

\* Default watch list: Linux — `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/group`, `/etc/hosts`, `/etc/crontab`, `/etc/ssh/sshd_config`. macOS — `/etc/passwd`, `/etc/sudoers`, `/etc/hosts`, `/etc/ssh/sshd_config`. Windows — the hosts file. Only paths that actually exist on the host are baselined; missing ones are silently skipped.

\*\* Default rootcheck audit paths: `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`, `/bin`, `/sbin`, `/tmp`, `/var/tmp`, `/dev/shm`. Missing directories are skipped; the walk never crosses filesystems or descends into `/proc`/`/sys`.

\*\*\* Default registry watch list: `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` + `RunOnce`, the `HKCU` equivalents, `HKLM\SYSTEM\CurrentControlSet\Services`, `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`, and `...\Winlogon`. In `agent-config.json` / remote config, `registryPaths` is a normal JSON string array; an explicitly empty array disables registry FIM (unset means the defaults).

\*\*\*\* Default dependency-scan roots: Linux — `/var/www`, `/opt`, `/srv`, `/home`, each packaged servlet container's `/var/lib/tomcat*`, `/var/lib/tomcats` and `/var/lib/jetty*` that exists, plus where installers put packages outside any app: `/usr/local/lib/python3*/dist-packages` and `/usr/local/lib/python3*/site-packages` (`sudo pip install`), `/usr/local/lib64/python3*/site-packages`, `/usr/local/lib/node_modules` and `/usr/lib/node_modules` (global npm), `/root/.local`, `/root/.nvm/versions/node/*/lib/node_modules`. macOS — `/Users`, `/opt`, `/srv`, `/Library/WebServer`, plus `/usr/local/lib/python3*/site-packages`, `/usr/local/lib/node_modules`, `/Library/Frameworks/Python.framework/Versions/*/lib/python3*/site-packages`, `/Library/Python/*/site-packages`. Windows — `C:\inetpub\wwwroot`, `C:\Apps`, `C:\Users`, `C:\Program Files\Apache Software Foundation` (Tomcat's installer default), plus `C:\Program Files\Python3*\Lib\site-packages`, `C:\Python3*\Lib\site-packages`, `C:\Program Files\nodejs\node_modules`. A `*` in a root matches the directories that exist. Setting `depScanPaths` replaces the defaults, these included (add `/usr/local/lib` to keep the system-wide installs). In `agent-config.json` / remote config, `depScanPaths` is a normal JSON string array. Nonexistent roots are skipped.

### agent-config.json

```json
{
  "url": "https://siem.company.com",
  "apiKey": "your-api-key-here",
  "tenantId": "tenant-abc",
  "intervalSecs": 30,
  "hostname": "webserver-01",
  "logSources": [
    "/var/log/nginx/access.log",
    "/var/log/app/application.log"
  ],
  "enableSyslog": false,
  "syslogPort": 514,
  "enableProcessMonitor": true,
  "enableFim": true,
  "fimPaths": ["/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config"],
  "fimIntervalSecs": 300
}
```

### File Integrity Monitoring (FIM)

On startup, the agent SHA-256-hashes every existing path in `fimPaths` and writes a
local baseline to `agent-fim-baseline.json` next to the agent (no events fire on
this first scan). On every `fimIntervalSecs` interval afterward, it re-hashes and
reports any `added`, `modified`, or `deleted` paths as `file-integrity` category
events through the normal log pipeline. The baseline persists across restarts, so
restarting the agent doesn't generate false "added" events for files it already
knew about.

### FIM who-data (Linux, via auditd)

With `enableWhodata` on (and FIM on), `exsiem-whodata.js` installs one auditd
watch rule per FIM path — `auditctl -w <path> -p wa -k exsiem_fim` — tails
`/var/log/audit/audit.log` (rotation-aware), and correlates SYSCALL/CWD/PATH
record groups by audit event id into a short ring buffer of
path → recent actors (~5 minute window). When the FIM scan then reports an
added/modified/deleted path, the freshest matching record is joined into the
event as `metadata.who`:

```json
"who": { "user": "alice", "auid": 1000, "uid": 0, "pid": 4242,
         "exe": "/usr/bin/vim", "comm": "vim", "syscall": "openat",
         "timestamp": "2026-07-02T12:34:56.789Z" }
```

`user` resolves the **login** uid (`auid`) via `/etc/passwd` — so a change
made under `sudo` is attributed to the human who logged in, not to root. An
unset auid (4294967295 — daemons, boot-time changes) falls back to resolving
the effective uid. Honest limits:

- **Linux + auditd only.** If `auditctl` is missing or unresponsive, who-data
  disables itself with a single console line and FIM continues exactly as
  before — events simply have no `who` field. Nothing retries or errors.
- Attribution is a **best-effort join by path and time**, not a kernel
  guarantee: if several actors touch the same file within one FIM interval,
  the most recent one wins; if the change is older than the window (5 min),
  the event ships without `who`, unchanged.
- Rule hygiene: the agent tracks exactly which watch rules it added and
  removes only those on shutdown (`auditctl -W` per path). It never flushes
  the audit ruleset (`auditctl -D` is never issued). A leftover
  `exsiem_fim`-keyed rule from a crashed run is adopted and cleaned up on the
  next shutdown.
- Running as root (or with CAP_AUDIT_CONTROL + read access to audit.log) is
  required — the same privilege FIM on `/etc/shadow` already needs.

### Process-exec telemetry + process-tree lineage

The periodic **Process Monitor** only *samples* the live process list every
metrics interval, so it misses short-lived processes and carries no lineage.
With `enableProcessExec` on, `exsiem-proctree.js` adds a proper process
*execution* event stream — every new exec, with its parent chain, command line,
and user — emitted as `source: "process-exec"`, `category: "process"`,
`level: "info"` events whose `metadata` is the normalized exec record:

```json
{ "pid": 2000, "ppid": 1000, "uid": 0, "user": "alice",
  "exe": "/usr/bin/dash", "comm": "sh", "cmdline": "/bin/sh -c ls -la",
  "cwd": "/home/alice", "parentName": "bash", "parentCmd": "bash -i",
  "execSource": "auditd" }
```

Each exec is **also fed through the pre-detection engine**, so process *and*
lineage rules fire on the richer stream. The `process` rule target gains four
optional fields — `ppid`, `parentName`, `exe`, `cwd` — alongside the existing
`cmd`/`user`, so an admin can author a lineage rule such as:

```json
{ "id": "office-spawns-powershell", "name": "Office spawned PowerShell",
  "severity": "critical", "target": "process",
  "match": { "all": [
    { "field": "parentName", "equals": "winword.exe", "nocase": true },
    { "field": "cmd", "contains": "powershell", "nocase": true } ] } }
```

Detections ride the durable spool (offline-capable), exactly like every other
pre-detection verdict.

**Rate limit.** Execs are shipped at up to 50 a second sustained, with a
burst allowance of 20 seconds of that (1,000 at once), counted by when each
process started. So a patch install or logon storm that starts several hundred
processes in a second arrives whole, and only a flood that lasts is held back.
A held-back exec is counted in a `rate limit exceeded` summary, and it is
**still checked by on-host detection**: a malicious process inside a burst
still raises its detection. The agent's own helpers (the PowerShell, `reg`,
`wevtutil` it starts to collect) are detected the same way but not shipped one
by one, so a busy collection cycle cannot crowd out the host's own processes.

**Exec source, best-first per OS** (the chosen source is shown on the startup
banner and via the `process-exec` capability):

- **Linux + auditd** — installs an `execve` audit rule
  (`-a always,exit -F arch=b64 -S execve -F key=exsiem_exec`, plus `b32`), tails
  `/var/log/audit/audit.log`, correlates the `SYSCALL`+`EXECVE`+`CWD`+`PATH`
  record group by event id, reconstructs the command line from the `EXECVE`
  argv (`a0..aN`, hex-decoded), resolves `auid`/`uid` → username via
  `/etc/passwd`, and resolves the parent from `/proc/<ppid>`. **This is the only
  source that reliably catches sub-interval (very short-lived) processes.** It
  reuses the exact audit-tail + parse machinery of the FIM who-data module, and
  **coexists** with it: distinct key (`exsiem_exec` vs `exsiem_fim`), each module
  removes only *its own* rules on stop, and the ruleset is **never** flushed
  (`auditctl -D` is never issued). Chosen only when the audit **daemon** runs
  (`auditctl -s` reports a `pid` above 0): with the tools installed and no
  daemon, nothing writes `audit.log`, and the agent polls `/proc` instead of
  tailing an empty file.
- **Linux, no auditd** — a lightweight **`/proc` poller**: it diffs the pid set
  between ticks and, for each new pid, reads `/proc/<pid>/{stat,comm,cmdline,
  status,loginuid,exe}` and resolves the parent from `/proc/<ppid>`. **Honest
  limit: this misses any process that lives and dies inside one poll interval**
  (`procExecPollSecs`, default 5s, min 2s) — auditd is strictly better.
- **Windows** — Security **EventID 4688** (process creation) via the same
  `wevtutil` polling the agent already uses: New Process Name, Creator Process
  (= parent), and Command Line **only when** the *"Include command line in
  process creation events"* audit policy is enabled. When the **Sysmon** channel
  (`Microsoft-Windows-Sysmon/Operational`) is present, **EventID 1** is consumed
  too for a richer record (full cmdline, ParentImage, hashes, resolved user).
- **macOS** — **best-effort** periodic `ps -o pid,ppid,user,comm,command` diff
  for new pids with ppid lineage. There is no cheap kernel exec stream without
  Endpoint Security Framework / a native helper.

For auditd and the Windows event log the module runs its own tail/poll timer;
for the `/proc` and `ps` fallbacks the agent drives it on the managed
`procExecPollSecs` interval. **Rate-limited**: emits are capped per second so a
fork-bomb or a busy build server can't flood the SIEM — excess execs are dropped
and summarized in a periodic `droppedCount` warning event. Everything is wrapped
and bounded; a missing collector, garbage input, or a throwing rule never
propagates. **Off by default.** On shutdown only *our* `exsiem_exec` execve rule
is removed.

### Credential-theft / memory-access detection (MITRE T1003)

Credential dumping — reading **LSASS** memory on Windows, another process's memory
or **`/etc/shadow`** on Linux — is one of the highest-signal attacker techniques,
and the periodic monitors can't see it. With `enableCredentialGuard` on,
`exsiem-credguard.js` adds focused detection for the concrete, high-confidence
behaviors per OS. Each finding is emitted as `source: "credential-guard"`,
`level: "error"`, `category: "credential-access"`, with
`metadata: { technique: "T1003", subTechnique, detail, pid, process, user, target }`,
and the offending process/cmdline is **also fed through the pre-detection engine**
so cmdline rules fire on top of the module's built-in checks (verdicts ride the
durable spool, offline-capable).

**Per-OS detections and their MITRE T1003 sub-technique mapping:**

| OS | Behavior detected | Source | Sub-technique |
|----|-------------------|--------|---------------|
| Windows | LSASS opened with `PROCESS_VM_READ` / a mimikatz-procdump `GrantedAccess` mask (`0x1010`, `0x1410`, `0x1438`, `0x143a`, `0x1fffff`) | Sysmon **EventID 10** (ProcessAccess) | **T1003.001** |
| Windows | Handle to `lsass.exe` opened with read access (Sysmon-absent fallback) | Security **4656 / 4663** | **T1003.001** |
| Windows | `reg save HKLM\SAM\|SYSTEM\|SECURITY`, `esentutl …\SAM`, `vssadmin create shadow`, gsecdump / pwdump / fgdump | 4688 / Sysmon 1 cmdline | **T1003.002** |
| Windows | procdump / `comsvcs.dll MiniDump` of lsass, mimikatz / sekurlsa / lsadump, lsassy, nanodump | 4688 / Sysmon 1 cmdline | **T1003.001** |
| Linux | `ptrace` (ATTACH/SEIZE/PEEK*) of another process, `process_vm_readv` | auditd (`exsiem_cred`) | **T1003.007** |
| Linux | read of `/etc/shadow` / `/etc/gshadow` | auditd (`-w /etc/shadow -p r`) | **T1003.008** |
| Linux | `cat /proc/<pid>/mem`, `/proc/<pid>/maps`, `gcore`, `gdb -p …`, `strings /proc/…` | cmdline heuristic | **T1003.007** |
| Linux | mimipenguin, LaZagne, `unshadow`, `cat /etc/shadow` | cmdline heuristic | **T1003.008** |
| macOS | `dscl … ShadowHashData`, `security dump-keychain` | cmdline heuristic | **T1003.008 / T1555.001** |

**The Windows `GrantedAccess` mask logic.** Sysmon EventID 10 fires on *every*
process-to-process open, so the mask is the discriminator: a finding is raised
only when the granted access includes `PROCESS_VM_READ` (`0x10`) or is one of the
known mimikatz / procdump / MiniDump masks (which all include memory read). A
**QUERY-only** mask (`PROCESS_QUERY_(LIMITED_)INFORMATION`, e.g. `0x1400` — what
Task Manager and benign tooling use to enumerate processes) is **not** dangerous
and never fires. To further cut noise, a **whitelist of benign LSASS accessors**
(`wininit.exe`, `csrss.exe`, `services.exe`, `svchost.exe`, `taskmgr.exe`,
Defender's `MsMpEng.exe` / `MsSense.exe`, …) suppresses even a read from those
images; a `VM_READ` from any **unusual** image still fires. Add your own trusted
EDR/AV process names via `credLsassWhitelist` (merged with the built-ins).

**The Linux auditd rules and coexistence.** With auditd present the module installs
its own rules under the distinct key **`exsiem_cred`**:
`-a always,exit -F arch=b64 -S ptrace -F key=exsiem_cred` (plus `b32` and
`process_vm_readv`), and `-w /etc/shadow -p r -k exsiem_cred` (plus `/etc/gshadow`).
It tails `/var/log/audit/audit.log` (rotation-aware) and correlates
`SYSCALL`+`PATH` record groups by event id, reusing the who-data parse machinery.
This **coexists** with FIM who-data (`exsiem_fim`) and process-exec (`exsiem_exec`):
each module removes **only its own** rules on stop, and the ruleset is **never**
flushed (`auditctl -D` is never issued).

**The cmdline heuristic signatures** are a built-in list (regex, case-insensitive)
extensible via `credSignatures` — a `{ id, pattern, sub, detail }` array merged
with the built-ins (server-pushable via central config, like FIM paths).
`ptrace` requests that don't read memory (e.g. `PTRACE_TRACEME`) are ignored, and
`ptrace`/`process_vm_readv` of *self* is ignored.

**Sources per OS, best-first** (shown on the startup banner and the
`credential-guard` capability): Windows runs its own `wevtutil` poll; Linux+auditd
runs its own audit-tail timer *and* a light `ps`-diff poll for tool cmdlines;
Linux-without-auditd and macOS are the `ps`-diff cmdline poll only (agent-driven
on the `credGuardPollSecs` interval). **Rate-limited** (findings are capped per
second with a periodic `droppedCount` summary) and **deduplicated** over a short
window. Everything is wrapped and bounded; garbage input or a throwing collector
never propagates. **Off by default.** On shutdown only *our* `exsiem_cred` rules
are removed.

**Honest limits — this is high-signal but not exhaustive.**

- **Windows LSASS detection needs Sysmon** (EventID 10) for the strong signal, or
  the "Audit Handle Manipulation" policy + a SACL on lsass for the 4656/4663
  fallback. With neither, only the *cmdline* signatures (SAM dump / tool names)
  apply.
- **Linux memory-read detection needs auditd.** Without it, only the cmdline
  heuristics run — and a `ps` diff **misses a process that lives and dies inside
  one poll interval**.
- **Cmdline heuristics can be evaded by renaming** a tool or obfuscating its
  arguments; they catch the common, named tooling, not a bespoke in-memory
  implant. The auditd/Sysmon behavioral rules (ptrace / VM_READ) are the
  evasion-resistant layer.
- **The LSASS whitelist trades a little coverage for far less noise** — a truly
  malicious read from a whitelisted (e.g. impersonated) image name would be
  suppressed; keep the whitelist tight and rely on other layers (image hash,
  path) where that matters.

### Windows registry FIM

On win32, the FIM interval also polls the registry keys in `registryPaths`
(default: the persistence classics — HKLM/HKCU `Run` + `RunOnce`,
`Services`, `Image File Execution Options`, `Winlogon`) via
`reg query <key> /s`, parses the value lines, and diffs them against a
baseline persisted in `agent-registry-baseline.json` (sibling of the file
baseline). The first scan of each key is silent; afterwards every
added/removed/changed **value** is reported as a `file-integrity` event with
`metadata.kind = "registry"`, the value name, and old/new data truncated to
200 characters. Changes under Run/RunOnce/IFEO/Winlogon are level `error`;
the high-churn `Services` tree is `warn`. Honest limits: this is
**poll-based**, not real-time (a change reverted between scans is
invisible), there is no who-data for registry changes (no SACL auditing is
configured), a failed/empty `reg query` never wipes the baseline (warned
once, no false "removed" flood), and events are capped at 50 per key per
scan. On Linux/macOS the registry scan is a silent no-op.

### Centralized configuration

The agent is managed from the SIEM, not just by hand-editing
`agent-config.json`. On every heartbeat (every 60s), it calls
`GET /api/agents/config` and applies anything an admin pushed from the
**Agents** page's Configure dialog: `fimPaths`, `fimIntervalSecs`,
`enableFim`, `intervalSecs`, `logSources`, `enableSyslog`, `syslogPort`,
`enableProcessMonitor`, `enableProcessExec`, `procExecPollSecs`,
`queueMaxDiskMb`, `enableWhodata`, `registryPaths`,
`enableActiveResponse`, `actionPollSecs`,
`enableLiveQuery`, `queryPollSecs`, `enableThreatScan`,
`threatScanMaxBytes`, `threatHashes`, `threatYaraRules`,
`enableLocalDetection`, `localDetectionRules`,
`enableLogPipeline`, `logPipelineRules`,
`enableNetworkMonitor`, `netMonitorIntervalSecs`, `netMonitorIncludeInternal`,
`enableContainerMonitor`, `containerMonitorIntervalSecs`,
`enableAutoUpgrade`, `enableRemoteUpgrade`, `upgradeCheckSecs`,
`enableSelfProtection`, `selfProtectionIntervalSecs`, plus the
SCA/inventory/rootcheck toggles described below. `serverSigningKey`,
`updateVerifyToken` and `allowUnsignedUpgrade` are never pushable: a push
carrying `serverSigningKey` is recorded as an `agent-tamper` event, and the
other two are simply ignored (see *Signed self-upgrade*).

**The document is signed.** `GET /api/agents/config` returns the effective
document with `sigEd25519` and `signingKeyId`: an Ed25519 signature over
`agentId | config | sha256(canonical JSON of the document, keys sorted at every
depth) | configUpdatedAt (ms)` under the server's agent signing key. With
`serverSigningKey` pinned, the agent verifies it before applying **anything**;
a document whose signature is missing (an older server), from another key, for
another agent, altered in flight, or re-stamped with a different
`configUpdatedAt` is **not applied** — the last applied configuration stays in
force — and the refusal is logged and reported as an `agent-tamper` event
(`config-signature`, with the reason `no-ed25519-signature`, `other-key`,
`invalid` or `pinned-key-invalid`) **once per `configUpdatedAt`**, not once per
heartbeat. With no key pinned yet the agent applies the document as before and
says so once. The key is pinned from the register answer, which precedes the
first config pull, so a fresh install with no baked key still applies its first
document. Enabling/disabling active
response and changing its poll interval take effect live (the poll loop is
(dis)armed on the next heartbeat). Toggling threat scanning or changing its
rule set recompiles the engine and re-pulls the tenant's server-managed rules
live.
Interval changes (`intervalSecs`, `fimIntervalSecs`) take effect immediately,
without a restart; log source and syslog changes are picked up the next time
the agent restarts. Whatever was last pushed is cached in
`agent-runtime-config.json` (next to the agent, separate from the
operator-authored `agent-config.json`) so a restart — even offline — starts
from the last known-good centrally-managed settings instead of reverting to
local defaults.

Values the collectors capture at construction (credential-guard signatures,
Windows channels, journald units, the DNS blocklist, miner signatures and CPU
threshold, prevention mode, the CPU budget, AI-client tool-input capture) are
re-applied from the persisted push on every restart *before* the collectors
are built, so a pushed change that needs a restart really does take effect at
the next one. A pushed list-valued setting that is not a list (for example
`logSources: {}`) is ignored with a warning instead of stopping the agent. A
pushed change to `enableWatchdog` / `watchdogIntervalSecs` takes effect live;
interval values that do not parse fall back to their defaults (watchdog 300 s,
action poll 30 s, upgrade check 3600 s). The AI-client monitor
(`enableAiClientMonitor`, `aiClientPollSecs`, `aiClientCaptureToolInput`) is
pushable like the other collectors.

### Agent groups (shared config templates)

Rather than configuring every endpoint one at a time, an admin can create an
**agent group** (SIEM → **Agent Groups**) that carries a *partial* config
**template**, then assign agents to it (from the **Agents** page's per-agent
group selector). The agent never sees the group directly — the server resolves
it. When the agent calls `GET /api/agents/config`, the server returns the agent's
**effective** config:

```
effective = deepMerge(group template, agent's own config overrides)
```

Merge semantics (deliberate):

- **Plain objects** merge key-by-key, recursively.
- **The agent's own value always wins** on a conflicting key (the group is the
  fleet default; the agent override is the exception).
- **Arrays are replaced wholesale**, never element-merged or concatenated — an
  agent that sets `fimPaths` overrides the group's `fimPaths` list entirely.
- A group-only key (e.g. `enableAutoUpgrade`) that the agent doesn't set is
  inherited — so an admin can flip one setting across a whole fleet at once.

**Re-pull trigger.** The effective `configUpdatedAt` the server returns is the
**maximum** of the agent's own `configUpdatedAt` and its group's. The agent
re-pulls whenever that value is newer than what it last applied — so editing a
group's template (which bumps the group's `configUpdatedAt`) makes **every
member** re-pull and re-apply on its next heartbeat. Deleting a group unassigns
its members (sets their group to none); it never deletes agents.

### Collecting and quarantining a file

Three actions on the same audited channel as containment, gated by
`enableActiveResponse`:

| | |
|---|---|
| **collect_file** | reads the file, hashes it, uploads it. Changes nothing on the endpoint. Symlinks refused, 64 MB cap. |
| **quarantine_file** | MOVES it into `<install dir>/quarantine`, named by its sha256, mode `0600`, with a sidecar recording where it came from. |
| **restore_file** | puts it back — from the server's record, or from the sidecar alone if that record is lost. |

Three rules the endpoint enforces itself, because the server cannot:

- **It refuses to quarantine what the machine needs to boot** (`/usr/bin`,
  `/boot`, `System32`, …) and **anything belonging to the agent** — an agent that
  can be told to quarantine itself is a remote uninstall with no audit trail. The
  server can check a path is well-formed; only the endpoint knows what is on it.
  The protected-path check is made on what the path **resolves to**, not how it
  is spelled: a `..` segment is refused outright, symlinked parents are followed
  (`/tmp/link/ls` where `link → /usr/bin` is `/usr/bin/ls`), and on macOS the
  comparison is case-insensitive like the filesystem (`/System`,
  `/Library/LaunchDaemons`). Also protected on Linux: `/lib64`, `/usr/lib64`,
  `/lib32`, `/libx32`, `/usr/lib32`, `/usr/libx32`, `/usr/libexec`; on macOS
  `/usr/libexec` and `/usr/sbin`. The same rule governs where `restore_file`
  may put a file back.
- **Symlinks are refused.** `collect /tmp/innocent` pointing at `/etc/shadow` is
  the oldest trick there is, and the endpoint is the only place that can see it.
- **Restore never overwrites.** If something now occupies the original path the
  restore is refused: recovery must not become destruction.

A collected artifact downloads as an **opaque blob named by its sha256**, never
under the name it had on the endpoint — it is frequently the malware itself, and
"invoice.pdf.exe" is how a sample gets double-clicked by the person investigating
it. Every download is audited.

**collect_diagnostics** runs the agent's own support-bundle collector in-process
(secrets redacted) and uploads the result, so support does not start by asking
someone to email logs from a machine they cannot reach.

### Tamper resistance

`enableSelfProtection` makes tampering tamper-**evident**. It cannot put anything
back, so the cheapest way to blind an endpoint stayed open — one line
(`schtasks /delete`, `systemctl disable --now`) and the agent keeps running until
the next reboot, with nothing looking wrong until the endpoint simply never
returns.

A pushed configuration that turns off a security control (FIM, local
detection, threat scan, the network/DNS/USB/firewall/kernel monitors,
credential guard, rootcheck, persistence, process-exec, cryptominer, decoys,
kernel telemetry, the watchdog itself) is recorded as an `agent-tamper` event
the edge log pipeline cannot drop. On systemd hosts the watchdog recognises a
unit that was disabled or masked (`systemctl` reports those with a non-zero
exit) and re-enables a disabled unit.

**`enableWatchdog`** (env `ENABLE_WATCHDOG`, **on** by default, interval
`WATCHDOG_INTERVAL_SECS`, min 60s) checks that the service or scheduled task
which starts the agent still exists, and restores it. On Windows it re-runs the
installer's own registration (`ExSIEMAgent.exe --register-task`) rather than a
copy kept in the watchdog; under systemd/launchd it re-enables a unit that still
exists. When the unit file itself is gone it says so and names the fix, because
inventing one would be worse. It is **silent when healthy** and reports a
high-severity `agent-tamper` event when it is not — including when it repaired
the damage, because the removal still happened. It suspends itself during an
upgrade and during an authorised uninstall.

A probe that fails for a reason other than "absent" is treated as **unknown** and
does nothing. A watchdog that "repairs" a healthy service on a bad probe is worse
than no watchdog.

**`EXSIEM_UNINSTALL_TOKEN`** makes local removal need authorisation: with it set,
`ExSIEMAgent.exe --uninstall` requires `--token <value>`. Agents with no token
set are unaffected. The console's **Uninstall & remove** never needs it — that
path is already authenticated, and requiring a local secret there would mean an
operator could not remove their own agent.

**Honest scope.** Both raise the cost of a casual or scripted removal, which is
the common case. Neither makes the agent unkillable: anything running as SYSTEM
or root can stop the process and delete the files without going near this code,
and nothing running as an ordinary process can prevent that. What they guarantee
is that a removal which leaves the agent alive is undone, and reported.

### The Windows single executable

`ExSIEMAgent.exe` is the whole agent — runtime included — in one file. It is both
the installer and the thing the scheduled task runs:

| | |
|---|---|
| `ExSIEMAgent.exe` | install: copy into `%ProgramFiles%\\ExSIEM Agent`, write a SYSTEM+Administrators-only `agent-config.json`, register and start the SYSTEM task, then **wait for ExSIEM to confirm** it accepted the running agent. Double-clicked, this runs in a setup window |
| `ExSIEMAgent.exe --console` | the same install as text in the console window, never the setup window |
| `ExSIEMAgent.exe --with-tray` / `--no-tray` | install the notification-area status icon, or not (the window offers it ticked; unattended installs leave it off) |
| `ExSIEMAgent.exe --status` | what is installed, the scheduled task's state read back from Windows, and what ExSIEM last answered the running agent |
| `ExSIEMAgent.exe --restart` | restart the task and wait for ExSIEM to answer the agent |
| `ExSIEMAgent.exe --tray` | show the status icon (what `ExSIEMAgentTray.exe` runs at sign-in) |
| `ExSIEMAgent.exe --uninstall` | remove everything: the task, the running agent, the icon, the Settings → Apps entry and the install folder |
| `ExSIEMAgent.exe --version` | the agent version baked in |
| `ExSIEMAgent.exe --force` | install even though the server could not be reached (a machine imaged before it can see ExSIEM) |
| `ExSIEMAgent.exe --url <addr>` | dial ExSIEM at this address instead of the one baked in at download time |
| `ExSIEMAgent.exe --silent` | no window held open (`/S`, `/quiet`, `/qn` too) — for GPO / Intune / SCCM |
| `ExSIEMAgent.exe --run` | the agent itself; what the task invokes, not for hand use |

**What "confirmed" means.** The agent writes `status.json` beside itself each
time ExSIEM accepts its registration or a heartbeat, and each time a contact
fails (with the reason). The installer's last step waits — up to two minutes,
`EXSIEM_CONFIRM_SECS` to change it — for an answer given *after the install
began*, and only then prints `CONFIRMED by ExSIEM — agent id …`. Without one it
says `NOT CONFIRMED`, names the agent's last recorded problem and exits 1
(0 under `--force`, where an unreachable server was the stated expectation).
`status.json` is the one file in the folder the Users group may read, because the
status icon runs as the signed-in person: it holds the agent's version, host,
server origin, agent id, contact times and event counters, and the agent refuses
to write any field whose name looks like a key, token, password or decoy
(`exsiem-statusfile.js`). It is rewritten in place so that ACL survives.

**The status icon** (`ExSIEMAgentTray.exe`, a copy of the executable marked as a
GUI program, so no console opens) is green when ExSIEM answered in the last three
minutes and red otherwise, with a notification when that changes. Its menu shows
the status, opens ExSIEM, and runs `--status` or `--restart` through the UAC
prompt; it can do nothing else with the agent, and each user can stop it starting
for themselves. It is started from `HKLM\\...\\Run` for every user.

**The install directory is a trust boundary, and is treated as one.** The
executable copies itself into the install directory and registers *that copy* as
a SYSTEM task at every boot, so whoever can write there chooses what runs as
SYSTEM. `EXSIEM_INSTALL_DIR` used to be taken as given after nothing more than
an elevation check. It now has to be a subdirectory of Program Files
(`%ProgramFiles%`, `%ProgramW6432%` or `%ProgramFiles(x86)%`); anything else is
refused by name, before the first byte is written. A build lab or a test runner
that needs somewhere else sets `EXSIEM_ALLOW_UNTRUSTED_INSTALL_DIR=1`, which
moves the directory and nothing else.

Wherever it ends up, before anything is written the installer refuses a path
reached through a junction or symbolic link, refuses a directory that already
exists and is owned by anyone other than SYSTEM, the Administrators group or the
elevated operator running it, and then applies an inheritance-free
SYSTEM+Administrators-only DACL **and reads it back** — the same rules the
PowerShell installer's `Initialize-SecureInstallDir` applies to
`C:\\ExSIEM-Agent`, which now refuses a junction and reads its DACL back too.
`packaging/msi/msi-configure.js` applies them to `INSTALLFOLDER` for the MSI's
elevated custom action.

**No path is ever part of a PowerShell program.** Registering the scheduled task
used to build its script by interpolating the executable and the directory into
single-quoted PowerShell — and `'` is a legal character in a Windows directory
name, so one there closed the literal and the rest of the name ran as code in an
elevated installer. Every script the executable and the MSI configurator run is
now a fixed constant, delivered through `-EncodedCommand` as UTF-16LE base64,
with the paths passed as environment values the script reads with `$env:`. An
apostrophe, a backtick, a `$`, a `$( )`, a `;` or a newline in a path is inert
because none of them is ever in the program. The installers refuse to start
PowerShell at all if a value has reached the script text.

**The address is correctable without a new download.** `--url` overrides what the
server baked in, because the address is not a credential and the machine holding
the file often knows the network better than the server did. Installers generated
before ExSIEM resolved this properly can carry `http://127.0.0.1:<port>` — the
address of whatever machine runs them — and the preflight now says exactly that
rather than reporting a port that is not listening. `-Url` does the same for the
PowerShell installer and `--url` for the Linux `.sh` and macOS `.command`;
`tlsVerify` follows the scheme actually in force, so re-pointing an HTTP-generated
installer at HTTPS verifies the certificate. On the server, `PUBLIC_BASE_URL` is
the durable fix — see **docs/CONFIGURATION.md → Public Address**.

**It finds a previous install that used a different directory.** All three
Windows installers register the same scheduled task, so a later install replaces
the earlier one's task and only one agent ever runs — but the PowerShell
installer uses `C:\\ExSIEM-Agent` while the MSI and the executable use
`%ProgramFiles%\\ExSIEM Agent`. Its files are therefore orphaned, and one of them
is `agent-config.json` holding a **live agent key** that nothing rotates. Install
and `--status` both report it, name the folder, and say to revoke that agent on
the Agents page if it is still listed.

**It verifies the endpoint can reach ExSIEM before it changes anything.** The
install calls `GET /api/health` and then `GET /api/agents/config` with this
agent's own key — a real authenticated round trip from that machine, over that
network. A failure is classified rather than passed through raw (DNS, connection
refused, timeout/firewall, an untrusted certificate, a rejected key) and
**nothing is installed**, so a refusal leaves the endpoint untouched. An
enrolment token cannot be checked this way — redeeming it is what proves it, and
redeeming it here would consume a use and register a duplicate agent — so that
is stated rather than glossed over. After registering the task it waits for the
task to reach `Running`, because a started task is not a surviving process.

`--status` asks the same questions of an existing install, reading the config
that is on disk rather than what was baked in — so it reports on an agent that
enrolled its own key after install.

Because it is a console-subsystem binary, launching it from Explorer opens a
console window that closes when the process exits — which made a successful
install and a failed one look the same. So an interactive run **holds the window
open** (five-minute cap, so a deployment tool that allocates a console can never
be left waiting), every run **appends to `install.log`**, task registration is
**verified** with `Get-ScheduledTask` rather than assumed, and a failure exits
non-zero with the reason Windows gave.

`--run` also sets `EXSIEM_SERVICE_MANAGED=1`, which is what tells the agent to
exit 75 rather than 0 after an upgrade so the task restarts it.

### Removing an agent from the console

An admin can press **Uninstall & remove** on the Agents page. The agent
unregisters its own systemd unit / launchd daemon / scheduled task, deletes its
install directory, and stops.

Two details are load-bearing:

- **On Linux the outcome is reported after the removal, by the cleanup.** The
  agent starts the cleanup as a systemd unit of its own (inside the agent's
  service it would be stopped with it) and says nothing itself. The cleanup
  stops the service, starts a small reporter from the agent's own runtime,
  removes the package or the files, checks each step, and the reporter sends
  the result: `completed` only when the service is stopped and the unit file
  and directory are gone, otherwise `failed` with what is left. When the
  service will not stop or `dpkg --purge` fails, nothing further is removed and
  the service is started again. The server deletes the record on `completed`
  and returns the agent to service on `failed`.
- **On Windows and macOS it reports first, then removes itself.** A running
  Windows image cannot delete itself, so a short detached helper deletes the
  files once the process is gone; the report therefore says the removal was
  started. On Windows the agent exits `0` — never the `75` an upgrade uses to
  *ask* for a restart, which is the one thing that would undo the request.
- **It always arrives.** The action queue is read even with
  `enableActiveResponse` and `enableRemoteUpgrade` both off; every other action
  is still checked against its own switch.

The agent never refuses an uninstall: an agent that could decline to be removed
is the harder problem. It is rate-capped on the server instead, alongside the
containment actions.

### Updating an agent from the console

`enableRemoteUpgrade` (env `ENABLE_REMOTE_UPGRADE`, **on** by default) lets an
admin press **Update agent** on the Agents page — one endpoint, a selection, or
every agent the fleet card counts as outdated — and have the agent upgrade
itself on its next command poll.

It is a separate switch from `enableAutoUpgrade` because it answers a different
question. `enableAutoUpgrade` is *"may this agent replace itself on a timer,
unattended"* — a real risk on a locked-down host, so it is opt-in.
`enableRemoteUpgrade` is *"may a named admin, over the authenticated channel
that can already isolate this host, ask it to upgrade"* — strictly less powerful
than the containment commands the same channel carries.

The command rides the active-response queue (HMAC-signed, TTL'd, a mandatory
reason, and the outcome reported back), but it has **its own** capability gate:
an update never requires arming `enableActiveResponse` first, and an agent with
`enableRemoteUpgrade=false` reports the refusal rather than going quiet. The
action carries **no parameters** — no target version, no URL — so a console can
never aim an agent's root-privileged self-replacement at something the server
did not sign. Everything below still applies: same signed manifest, same
per-file sha256, same all-or-nothing swap and rollback. Pressing Update skips
the *timer*, never a *check*.

**An agent installed as `ExSIEMAgent.exe` upgrades its executable.** A single
executable carries the whole agent compiled inside it, so the `.js` files beside
it are never loaded. Such an agent asks for `GET /api/agents/version?kind=sea`
and receives a manifest whose one file is `ExSIEMAgent.exe`; it verifies that
file's sha256, and because Windows will not overwrite a running image, it renames
the running one aside before moving the new one into the name the scheduled task
launches. A rollback restores from the `.bak` backup the same way (by rename);
the displaced copy is deleted once the new version has booted healthy or a
rollback has put the backup back in place. If the server has not built the
credential-free executable yet, the manifest lists **no files** and the agent
says so instead of restarting into the same code and reporting a new version.

### Signed self-upgrade

Off by default (`enableAutoUpgrade`; opt-in — it replaces the running agent
binaries). Flip it on per-agent from the Configure dialog, or fleet-wide via a
group template. When enabled, on an interval (`upgradeCheckSecs`, default 3600s,
min 300s) the agent:

1. `GET /api/agents/version` → a signed manifest
   `{ version, files:[{name, sha256, size}], signature }`. If the server's
   `version` is a newer semver than the agent's `AGENT_VERSION` (a tiny built-in
   comparator — no dependency), it proceeds; otherwise it's a cheap no-op.
2. Downloads every manifest file to a **staging dir** and verifies each file's
   **sha256**. This is **all-or-nothing**: any bad entry or mismatch aborts
   *before any file is swapped* into the install dir.
3. Only if all files verify: backs up the current files to a `.bak` **rollback
   dir**, writes an "upgrade-in-progress" marker, atomically swaps the staged
   files into the install dir, and **restarts**.

**Trust model.** The per-file **sha256** gives integrity against a corrupted or
truncated download — but it comes from the same server that serves the files,
so it proves nothing about *who* published the manifest. Authenticity comes
from the manifest's **Ed25519 signature** (`signatureEd25519`, plus
`signingKeyId` naming the key), which the agent verifies **locally** against
the server's public key it holds as `serverSigningKey` in `agent-config.json`.
**No server secret is on the endpoint**: the private key never leaves the
server, so a compromised endpoint cannot sign an upgrade for the fleet, and a
manager cluster derives one key from the secret it already shares — nothing to
configure.

**How the key gets onto the agent.** Every installer the SIEM generates (Linux,
macOS, Windows script, `.exe` and MSI — the MSI as the `EXSIEM_SERVER_SIGNING_KEY`
property — `.deb`, Docker — as `EXSIEM_SERVER_SIGNING_KEY`) bakes the key in. An
agent installed without one (a hand-written config, or the generic MSI run
without `EXSIEM_SERVER_SIGNING_KEY` on the `msiexec` line) **pins the key the
server offers in its first
register/heartbeat answer** over TLS with the agent's API key and logs it once.
That is trust-on-first-use — the same tradeoff as mTLS self-enroll below: an
attacker who could answer that first request already held the key, so it is no
worse than before, and every manifest and action after it is verified. To avoid
TOFU, read the key from `GET /api/agents/signing-key` (or the register response,
or `GET /api/agents/manifest-key` as a superadmin) and put it in
`agent-config.json` before first start. **A pinned key never changes from a
remote source**: a server offering a different key is refused and recorded as
an `agent-tamper` event (`signing-key-mismatch`), and a config push carrying
`serverSigningKey` is recorded as tamper.

**Rotation without a reinstall.** A server in a rotation window
(`AGENT_SIGNING_SEED` set to the new seed, `AGENT_SIGNING_PREVIOUS_SEED` to the
value the old key was derived from) offers its new key with a `continuity`
block: the old key's id and a signature the **old** private key made over
`exsiem-agent-signing-continuity-v1|<newKeyId>|<newPublicKey>`. The agent
(`exsiem-keypin.js`, `evaluateOfferedKey`) verifies that signature with the key
it already pins — the only party that can vouch for a rotation is the key being
retired — and only then replaces `serverSigningKey` in `agent-config.json`,
re-baselines self-protection and reports an `agent-health` event
`signing-key-rotated` with `previousKeyId` and `keyId`. Everything else is
still refused as `signing-key-mismatch` (the event now carries a `reason`): a
new key with no continuity, continuity naming some other key (an agent that
slept through a whole window), or a signature that does not verify under the
pinned key. No continuity signature, no rotation — and never from a config
push. An agent that missed the window is rotated by hand: edit
`serverSigningKey` or reinstall.

With a key pinned, a manifest whose Ed25519 signature is missing, from another
key, or invalid is refused (`verify-failed / bad-signature`, an error-level
`agent-upgrade` event naming the key ids) and nothing is swapped.
`updateVerifyToken` (env `UPDATE_VERIFY_TOKEN`, the server's
`AGENT_MANIFEST_SIGNING_KEY`) is now an **additional** HMAC check when set —
never required and never a substitute. With **no** key pinned yet the agent
says so once and the previous rule stands: it refuses an unsigned manifest
unless `updateVerifyToken` verifies it or `allowUnsignedUpgrade=true` (env
`ALLOW_UNSIGNED_UPGRADE`) is set locally, which is logged as a warning on every
upgrade it admits. The token, `allowUnsignedUpgrade`, `serverSigningKey` and
`ENABLE_SELF_PROTECTION` are never remote-pushable — accepting them over the
channel they distrust would defeat them — and a push that turns any other
security control off (FIM, local detection, threat scan, …) is itself recorded
as an `agent-tamper` event. This mirrors the kernel-telemetry sidecar's
`kernelTelemetryAllowUnsignedManifest`.

**Rollback.** The in-progress marker is written *before* the swap. At startup the
new process calls a startup hook that counts the boot attempt; once it's healthy
(registered + pulled config) it **confirms** the upgrade, clearing the marker and
the `.bak` backup. If the new version keeps failing to reach a healthy state
(attempts exceed a small threshold), or the running version isn't the upgrade
target at all, the startup hook **rolls back** from `.bak` and restarts. It never
throws — a failed upgrade can't take down the agent.

**A swap that fails part-way is undone at once.** If moving the verified files
into place fails after the first file (a permission, a full disk, a locked
file), every file already swapped is put back from the backup before the error
is reported, the marker is cleared, and the agent keeps running the version it
was (`swap-failed-restored` event). If that restore fails too, the marker stays
armed, a `rollback-failed` event names the files, and the agent restarts so the
bootstrap retries it.

**The bootstrap: a runtime that cannot even load is rolled back too.**
Installers (the Linux script, the `.deb`, the macOS command and `.pkg`, the
Windows PowerShell script, Docker) run `exsiem-boot.js`, a small loader that is
never replaced by an upgrade — it is not in the signed manifest, and the
updater refuses a manifest that names it. Before it loads `exsiem-agent.js` it
counts the boot under an armed marker; if loading throws (a syntax error, a
module that throws while loading, a file the manifest did not ship) it restores
the backup and loads the restored runtime in the same process; and after three
unconfirmed boots it restores before loading at all. Without it, the startup
hook above lives inside the runtime it guards and is never reached by a runtime
that cannot load.

**Agents installed before the bootstrap existed.** An upgrade never ships
`exsiem-boot.js` (it would then be replaceable by the thing it guards), so an
agent installed before 2.1403.0 keeps a service that starts `exsiem-agent.js`
directly. Where it can be done safely the upgraded agent adopts the bootstrap
itself, once, after the upgrade has confirmed healthy and with no other upgrade
in flight:

| Install | What happens |
|---|---|
| Linux, systemd (`install-linux.sh`, `.deb`) | Adopted. Only if systemd itself reports `ExecStart=<node> <dir>/exsiem-agent.js` for `exsiem-agent.service`, from `/etc/systemd/system/exsiem-agent.service`, with exactly one `ExecStart=` line and paths that need no quoting. `exsiem-boot.js` is downloaded from the server and kept only if its sha256 equals the pin in the (signed) runtime, and only after the unit's own `node` has loaded it. Then that one line is rewritten — a comment above it records the old command — `systemctl daemon-reload` runs, and systemd is asked again; unless it now reports the bootstrap, the original unit is written back. Nothing is restarted: the bootstrap takes over at the next restart. Events: `bootstrap-adopted`, `bootstrap-adoption-reverted`; a refusal is logged with its reason and changes nothing. |
| macOS, launchd (the `.command` and `.pkg`) | Adopted, **from the job's next load**. Only if `launchctl print system/com.exsiem.agent` reports this process's pid, `/Library/LaunchDaemons/com.exsiem.agent.plist` as the job's file and `<node> <dir>/exsiem-agent.js` as its arguments, and `plutil` reads the plist as exactly what the installer wrote (`Label`, `ProgramArguments`, `WorkingDirectory`, `RunAtLoad`, `KeepAlive`, nothing else) with the runtime path in it once. The bootstrap is obtained and verified as on Linux. The one `ProgramArguments` string is rewritten — an XML comment above it records the old command — in a file beside the plist with the plist's owner and mode, `plutil -lint`ed and read back before it replaces the plist; then `plutil` and `launchctl print` are asked again, and unless both agree the original bytes are written back. **The job is not reloaded**: launchd reads a plist only when it loads the job, and `launchctl bootout`/`bootstrap` would stop this agent first, so the bootstrap takes over at the next load — the next reboot, or an operator's `sudo launchctl bootout system/com.exsiem.agent && sudo launchctl bootstrap system /Library/LaunchDaemons/com.exsiem.agent.plist`. Until then a KeepAlive restart still runs `exsiem-agent.js`, as before. |
| Windows, scheduled task `\ExSIEM Agent` (PowerShell installer, MSI) | Adopted, from the task's next start. Only if the task (root folder) runs as SYSTEM, is running, and has exactly one action whose program is this agent's `node.exe`, whose working directory is the install directory, and whose argument is `<dir>\exsiem-agent.js` (bare, as the PowerShell installer wrote it, or quoted). The bootstrap is obtained and verified as on Linux, with the task's own `node.exe`. The task is exported to `<dir>\agent-task.before-bootstrap.xml`, then only that action's argument is set — to `"<dir>\exsiem-boot.js"`, quoted — through the ScheduledTasks cmdlets, and the task is read back: if anything but that argument differs, the argument is put back, and if the task still differs it is re-registered from the exported XML, and checked again (`bootstrap-adoption-revert-failed`, an error event naming that file, if even that fails). The PowerShell programs are constants; every path travels as environment data. Nothing is started or stopped. |
| Docker | **Nothing to adopt.** The container's command belongs to the compose file on the host — the agent inside cannot, and should not, change it. A compose file generated by 2.1403.0 or later already fetches and runs `exsiem-boot.js`; an older one keeps running `exsiem-agent.js` (startup hook only) until it is regenerated from the Agents page and applied with `docker compose up -d`. |

What was exercised: on Linux, against `launchctl`, `plutil` and `powershell.exe`
test doubles on `PATH` (the PowerShell programs themselves run in PowerShell 7
over mock ScheduledTasks cmdlets when `pwsh` is available) —
`tests/agents-installed-agents-adopt-the-bootstrap-on-every-platform.test.ts`.
Not exercised: a real Mac, Windows PowerShell 5.1, or the real ScheduledTasks
module on a SYSTEM task.

**The MSI's task argument.** Until this release the MSI registered its task
with the script path unquoted, and the MSI installs only under Program Files —
a path with a space — so Task Scheduler handed `node.exe` `C:\Program` as its
script. It is quoted now (`msi-configure.js`); a task registered by an older
MSI is fixed by installing (or repairing with) the current MSI. Adoption takes
the quoted form, and the bare one only where the path has no space — a bare
path with a space cannot have started the agent that is asking. (Derived from
how Task Scheduler passes arguments; not observed on a Windows host here.)

**`ExSIEMAgent.exe`.** The single executable has the bootstrap's guard
compiled in: `--run` loads the agent through the same `bootGuard`, so under an
armed upgrade marker the boot is counted before the agent loads, and an agent
that throws while loading (or a fourth unconfirmed boot) restores the backed-up
executable — renaming the running image aside, as Windows requires — and exits
75 for the scheduled task to start the restored one. The limit is inherent to
one file: the guard lives inside the image it guards, so an executable that
cannot reach its own entry point at all (a corrupt blob, a Node runtime that
does not start) is covered only by the task's restart, not by a rollback.

**Rollback of a running executable.** On Windows the rollback restores
`ExSIEMAgent.exe` the same way the upgrade installed it: Windows will not let a
running image be overwritten, so the failed image is renamed aside and the
backup is renamed into the name the scheduled task launches, and the agent
restarts into it. (Earlier releases restored with a plain copy, which Windows
refused for the running executable — the rollback failed with `EBUSY`, the
marker stayed armed and the broken version kept running, on the one platform
the single-executable path exists for.) The image that was still running when
the rollback happened survives beside the executable as
`ExSIEMAgent.exe.old-<timestamp>`; it is stale and safe to delete. A rollback
that genuinely cannot restore emits an error-level `rollback-failed` event
(`source: "agent-upgrade"`) and leaves the marker in place so the next start
retries.

**systemd vs bare.** Under a service manager (systemd sets `INVOCATION_ID`;
launchd/Windows SCM via the installer, or `EXSIEM_SERVICE_MANAGED=1`) the agent
exits with code **75** (`EX_TEMPFAIL`) so the manager restarts it — a clean exit 0
is *not* restarted by `Restart=on-failure` units or by the Windows task's
`-RestartCount`, which is how an earlier fleet-wide upgrade left hosts stopped.
Installers now emit `Restart=always`; the non-zero exit covers units already
deployed. A bare `node exsiem-agent.js` run just exits and logs "restart me" —
no service manager means nothing restarts it automatically.

Every step emits an agent event (`source: "agent-upgrade"`, category
`agent-health`): upgrade available, staged/verified, applied (old→new), verify
failure, and rollback — so the whole lifecycle is visible in the SIEM.

### Durable disk spool

Normally the agent batches events in memory and POSTs them every few seconds.
When delivery fails (server unreachable, or a non-2xx after the retries), the
failed batch is journaled to NDJSON segment files under `agent-spool/` (next
to the agent, one JSON event per line, ~5 MB per segment) instead of being
dropped. Once delivery works again, spooled segments are replayed
oldest-first — a few batches per flush cycle so live traffic isn't starved —
and each segment file is deleted only after the server has acknowledged its
events. On SIGTERM/SIGINT anything still queued in memory is persisted to the
spool, and leftover segments (including from a crash) are replayed on the
next start. Total spool size is capped by `queueMaxDiskMb` (default 50 MB;
`0` disables spooling and restores the old in-memory-only behavior); at the
cap the oldest segments are deleted first and the drop is reported. Spool
state changes (entering/leaving spool mode, drops) are reported as
rate-limited `agent-queue` / `agent-health` events through the normal
pipeline. `exsiem-spool.js` must be deployed next to `exsiem-agent.js` (the
installers do this automatically).

### Configuration Assessment (SCA)

`exsiem-sca.js` ships alongside `exsiem-agent.js` (both files must be deployed
together) and evaluates small JSON policy files from `sca-policies/` against
the local host — file checks, command-output checks, and process-running
checks, combined with `all`/`any`/`none` conditions per check. Disabled by
default; enable via `enableSca` in the Configure dialog. `scaPolicies`
defaults to the baseline for the host's platform, so enabling the switch
assesses something without further configuration — set it explicitly to run a
different or additional policy. Results are reported as `compliance-sca`
category events on the `scaIntervalSecs` interval (default daily), and are
aggregated per framework control in the compliance coverage report.

**A check that cannot be evaluated is never a pass.** Each rule is tri-state:
true, false, or *unevaluatable* — a missing command, an unreadable file, a
policy aimed at another OS. A check whose verdict depends on a rule that could
not run reports `error` with the reason, and is excluded from pass rates rather
than counted either way. A definitive answer still decides the check (one true
rule satisfies `any`; one false rule fails `all`), so real verdicts are
unaffected. Policy file format:

```json
{
  "id": "linux-baseline",
  "title": "ExSIEM Linux Security Baseline",
  "checks": [
    {
      "id": "ssh_root_login_disabled",
      "title": "SSH: PermitRootLogin should be disabled",
      "condition": "all",
      "rules": ["f:/etc/ssh/sshd_config -> r:^\\s*PermitRootLogin\\s+no\\b"]
    }
  ]
}
```

Rule prefixes: `f:<path>` (file exists), `f:<path> -> r:<regex>` (file
content match), `d:<path>` (directory exists), `p:<name>` (a running
process's command line contains `<name>`), `c:<command> -> r:<regex>`
(command output match). Each check may also carry a `controls` map
(`{"SOC2": ["CC6.1"], "CIS": ["5.2.7"], ...}`) naming the framework controls it
evidences; the compliance coverage report groups results by those ids.

Two baselines ship, and **each OS is given the one written for it** —
`linux-baseline.json` for Linux/macOS/Docker, `windows-baseline.json` for
Windows. Nine starter checks each (SSH/RDP hardening, password policy,
sensitive file permissions, firewall state, legacy protocols, expected
services) — original content, not derived from any third-party benchmark file;
expand them or add more policy files as needed. A policy aimed at the wrong OS
now reports `error` for every check rather than manufacturing passes from rules
that could not run.

### Asset Inventory

`exsiem-inventory.js` ships alongside the other two files and collects
installed packages (`dpkg`/`rpm`/`Get-Package`, and Linux snaps and Flatpaks), listening ports
(`ss`/`netstat`, listening sockets only), every local account — service
accounts included, flagged `canLogin: false` rather than omitted — with
admin/sudo/wheel membership, pending OS updates
(`apt`/`dnf`/`yum`/`Get-HotFix`), and firewall status
(`firewalld`/`ufw`/`iptables`/Windows Firewall) — all native commands, no
bundled binaries. Every collector degrades to an empty/neutral result rather
than failing the scan if the underlying command isn't available. **On by
default** — it is what the server's vulnerability matching reads — and off via
`enableInventory` in the Configure dialog. A summary is reported as an
`asset-inventory` category event on the `inventoryIntervalSecs` interval
(default daily), and the full snapshot is recorded against the matching network
asset (matched by hostname) in ExSIEM.

The first inventory runs **a random one to five minutes after the agent
starts**, not a full interval later, and the time of the last delivered
inventory is kept in `agent-schedule-state.json` next to the agent: after a
restart the next run comes when it is due, so a host that is rebooted daily is
still inventoried daily. The compliance assessment (SCA, below) is scheduled the
same way. An inventory the server did not receive does not count as run.

On Windows the installed software comes from `Get-Package` **and** the
uninstall registry — the machine's, in both registry views, and every user's
(`HKEY_USERS\<SID>\…\Uninstall`), signed in or not. The agent runs as SYSTEM,
whose own hive is all `Get-Package` reads as "the current user", so the Chrome,
Zoom, Slack, Teams or VS Code a user installed for themselves used to be
missing. A signed-in user's hive is loaded, and read where it is. A user who is
signed out has their hive on disk, in `C:\Users\<name>\NTUSER.DAT`: the agent
**copies** it (with its `.LOG1`/`.LOG2` transaction logs) into a new directory
only SYSTEM and Administrators can open, loads the copy as `HKU\ExSIEM_<sid>`,
reads its Uninstall key, unloads it and deletes the copy — never the live
file, because a user who signs in while their own hive is loaded by someone
else can get a temporary profile. The profiles are the `S-1-5-21-…` (local and
domain) and `S-1-12-1-…` (Entra ID) SIDs in `ProfileList`; no profile is
started after 40 seconds, and a copy left loaded by a run that was stopped at
its time limit is unloaded and deleted at the start of the next. Entries
Windows hides, updates to another product and Windows updates are left out, and
the listing is written as UTF-8 so a non-ASCII name arrives intact.

A Store or MSIX app is in neither the uninstall registry nor `Get-Package` — the
new Microsoft Teams (`MSTeams`, MSIX only), the Store's Python, Windows
Terminal, PowerShell 7 from the Store, WhatsApp, Spotify — so the agent also
runs `Get-AppxPackage -AllUsers` (every user's packages; it needs an
administrator, and the agent runs as SYSTEM), in its own PowerShell run.
Frameworks and resource packages (parts of other packages), bundles, and the
inbox system apps (`SignatureKind` `System`, serviced by Windows Update and
assessed through it) are left out. Each entry is the package's identity name
and version (`PythonSoftwareFoundation.Python.3.12`, `3.12.2032.0`) with
`manager: "msix"`. The listing is whole only when it returned without an error:
one user's registration that could not be read, a denied `-AllUsers`, a
`Get-AppxPackage` that cannot be loaded, or a run cut off at its limit makes
the package list partial; a Windows without the AppX Deployment Service has no
packaged apps, and that is whole.

On a Mac the installed software is the applications `system_profiler` lists
**and** what Homebrew and MacPorts installed. `brew` refuses to run as root,
and the agent runs as root under launchd, so Homebrew is read from its Cellar —
`/opt/homebrew/Cellar/<formula>/<version>/` on Apple silicon,
`/usr/local/Cellar/…` on Intel — listing **every keg on disk**, not only the
linked one: `brew upgrade` leaves the old keg until `brew cleanup` runs, and
an old keg is still runnable by its path. A keg's revision suffix is not part
of the release (`8.10.1_1` is `8.10.1`), and a `HEAD` build carries no
version. Casks (`…/Caskroom`) are not read: a cask's application is in
`/Applications`, where `system_profiler` already lists it with its own
version. MacPorts is asked with `/opt/local/bin/port -q installed` (named in
full: launchd's `PATH` does not reach `/opt/local/bin`), and only **active**
ports are listed — an inactive one is a compressed archive, not installed
files. Each entry carries `manager: "homebrew"` or `"macports"`. A Cellar that
exists but cannot be read, a formula directory that cannot, or a `port`
listing that failed or ran past its 60-second limit makes the package list
partial (`packagesComplete: false`, below) — a read that failed is not
"nothing installed"; a Mac without Homebrew or MacPorts is simply without them.

On Linux the installed software is the distribution's packages (`dpkg`, `rpm`
or `apk`) **and** the snaps and Flatpaks installed beside them: on Ubuntu 22.04
and later Firefox and Chromium are snaps (`dpkg` holds only a transitional
`firefox 1:1snap1-0ubuntu…` package), and Flatpak is how Fedora, Mint and the
Steam Deck install desktop applications. Both are read from the files their
daemons write, not by running `snap` or `flatpak` — no daemon, `PATH` or output
format to depend on. A snap is read from `/snap/<name>/current`, the symlink to
its active revision, and that revision's `meta/snap.yaml` (`version:`, what
`snap list` shows), under `/snap` and under `/var/lib/snapd/snap` (Fedora,
Arch, openSUSE). Only the **active** revision is listed: snapd keeps the
previous one mounted for `snap revert`, but every command a snap provides runs
the current one. A disabled snap has no `current` and is not listed; a parallel
install is listed under its instance name (`firefox_esr`). A Flatpak is read
from every installation — the system's (`/var/lib/flatpak`) and each user's
(`~/.local/share/flatpak`, for every home under `/home` and for `/root`) — as
`<installation>/app/<app-id>/<arch>/<branch>/active`, every installed branch,
with the version `flatpak list` shows: the newest dated release in the app's
AppStream data. Runtimes are shared platforms, not applications, and are not
listed. Each entry carries `manager: "snap"` or `manager: "flatpak"`, named by
the snap (`firefox`) or the application ID (`org.mozilla.firefox`). snapd is not
installed, or Flatpak is not: nothing, and the list is whole. A mount
directory, an installation, `/home` or a snap's `snap.yaml` that exists but
cannot be read — or an AppStream file that is not a regular file of bounded
size, or is not well-formed enough to read in one bounded pass (an unclosed
tag, a character reference to no character, more than 4,096 components,
64 levels or 50,000 tags) — makes the package list partial (`packagesComplete: false`, below), and
with it no finding on the host is marked fixed from that inventory, the
distribution packages' included. A home directory that is not mounted when the
agent runs (an automounted or network home) is not seen at all.

On a Mac the inventory's OS string — `macOS 14.2.1 (23C71) Darwin 23.2.0`, from
`sw_vers` — is what the server matches the **macOS release** itself against NVD
from (`apple:macos`, or `apple:mac_os_x` for 10.x), beside the applications. An
agent that cannot read `sw_vers` sends the kernel alone (`Darwin 23.2.0`), and
the OS is then not assessed: nothing is raised for it and nothing resolved.

The inventory says whether its package list is **whole** (`packagesComplete`).
A package listing gets 60 seconds; one cut off at that limit hands back only
its first rows, and the list is then sent as `packagesComplete: false` — as is
a list longer than the server's 6,000-package cap, and a Mac's fallback to
`pkgutil --pkgs` (identifiers without versions) when `system_profiler` cannot
be read. The server records every finding such a list shows and marks **none**
fixed from it, because a package the list never reached is not an uninstalled
one; the Agent Hub shows the inventory as *(partial)*. A program listed without
a version keeps its findings open the same way, and a Windows list is partial
when the registry listing came back empty or was cut off. A Windows list is
whole only when every signed-out profile was read (a profile without an
`NTUSER.DAT` has nothing to read): a hive that could not be copied, loaded or
read, or a profile the 40 seconds did not reach, makes the list partial, so a
program that user installed keeps its findings instead of reading as
uninstalled. The cost is stated: a host with a hive that can never be read (a
corrupt `NTUSER.DAT`) or with more signed-out profiles than 40 seconds reach is
partial on every inventory, and nothing on it is marked fixed until a whole one
arrives. Get-Package runs without a shell in front of it, so its time limit
stops PowerShell itself.

### Application-dependency scanning (SCA)

`exsiem-deps.js` walks a configurable set of filesystem roots (`depScanPaths`,
per-platform defaults above) looking for **lockfiles** — the resolved, pinned
dependency manifests package managers write — and for **Java archives**
(below), and reports each dependency as
`{name, version, ecosystem}` on the inventory POST (`dependencies` field,
separate from OS `packages`). The server groups them by ecosystem and matches
each against OSV, producing findings with source `osv-dep` alongside the
OS-package (`osv`) findings — answered from the manager's own OSV mirror once
it holds the ecosystem, so an offline or air-gapped manager assesses them too
(`docs/CONFIGURATION.md`, "Application dependencies from the mirror"), and from
api.osv.dev until then. Off by default; enable via `enableDepScan`. This
is endpoint SCA of the *code* deployed on a host — most agents don't do it.

Ecosystems and lockfiles supported (OSV ecosystem in parentheses):

- **npm** (`npm`) — `package-lock.json` / `npm-shrinkwrap.json` (v1
  `dependencies{}` and v2/v3 `packages{}`), `yarn.lock` (best-effort),
  `pnpm-lock.yaml` (best-effort)
- **Python** (`PyPI`) — `requirements.txt` (**pinned `==` only**),
  `poetry.lock`, `Pipfile.lock`
- **Go** (`Go`) — `go.mod` require blocks (preferred), `go.sum`
- **Ruby** (`RubyGems`) — `Gemfile.lock`
- **PHP** (`Packagist`) — `composer.lock`
- **Rust** (`crates.io`) — `Cargo.lock`
- **.NET** (`NuGet`) — `packages.lock.json`
- **Java/Kotlin** (`Maven`) — `gradle.lockfile`, and the `.jar`, `.war` and
  `.ear` files themselves (below)

#### Java archives (.jar, .war, .ear)

A deployed Java application has no lockfile: it is its archives — jars in
`/opt/app/lib`, a `.war` in Tomcat's `webapps/`, a Spring Boot fat jar. Maven
writes each artifact's coordinates into the archive it builds, as
`META-INF/maven/<groupId>/<artifactId>/pom.properties`, and the walk reports
every one it finds as the Maven dependency `groupId:artifactId` (the name OSV
files it under) at its version — so `log4j-core-2.14.1.jar` on disk is
`org.apache.logging.log4j:log4j-core` 2.14.1, which the server matches to
CVE-2021-44228 (Log4Shell) and the fix in its own release line (2.15.0; a
2.12.1 host is told 2.12.2).

- **What is read.** Each archive's own `pom.properties` — a shaded (uber) jar
  carries several, and each is reported — and the archives nested in it:
  a war's `WEB-INF/lib`, a Spring Boot jar's `BOOT-INF/lib`, an ear's `lib/`
  and its web modules, and any other `.jar`, `.war` or `.ear` inside an
  archive, up to three levels down. The same artifact found in several
  places is one dependency. A fully executable Spring Boot jar, with its
  launch script in front, reads like any other.
- **How.** A small zip reader built into the agent (Node's own `fs` and
  `zlib`, no dependency) reads the end of the file, the central directory, and
  then only the entries it needs. An archive is **never read whole**: a 200 MB
  war costs the agent its directory and a few small entries. A nested archive
  *stored* in its parent (Spring Boot requires that) is read in place; one
  *deflated* in it is inflated into memory, up to 64 MiB. Nothing is extracted
  to disk and nothing is executed — no `java`, `jar` or `mvn`.
- **Bounds.** Per archive: 65,535 entries, a 16 MiB central directory, a
  64 KiB `pom.properties`, and a compression ratio of 100:1 for any entry over
  1 MiB — a zip bomb is refused before it is inflated, and every inflate stops
  at the size the entry's header declares. Per walk: 20,000 archives opened
  (nested ones included) and 1 GiB inflated; past either, the walk is cut
  short and flagged truncated like any other budget, so nothing is resolved
  from it. A zip64, spanned, encrypted, damaged or otherwise unreadable archive
  (or entry) is skipped with a warning; it never stops the walk — but Maven is
  then reported *incomplete* (`dependencyScan.incomplete`), and the server
  resolves none of the host's Maven findings from that walk: an archive it
  could not read may hold the very coordinates a finding names.
- **A jar without `pom.properties` is not identified, and nothing is reported
  for it.** Its file name gives an artifactId and a version but no groupId,
  and its manifest does not state one either: in Apache's own
  `struts2-showcase-2.5.26.war`, 19 of 68 libraries carry no `pom.properties`
  — Spring's manifests say only `Implementation-Title: spring-core` and a
  version, `Implementation-Vendor-Id` is `org.apache` in commons-chain and
  velocity (neither is the groupId), ASM's `Bundle-SymbolicName` is
  `org.objectweb.asm` while its groupId is `org.ow2.asm`, and `dom4j-1.1.jar`
  says it is version 1.2. A guessed groupId is how one project's advisories
  are filed against another's artifact, so the walk counts such jars instead
  (`javaArchivesUnidentified` on the inventory event) and names them in its
  warnings. The cost: a library built without Maven's descriptor — Spring
  Framework's own jars among them — is not assessed.
- **Not opened.** Jars in a distribution's own jar directories
  (`/usr/share/java`, `/usr/lib/java`, `/usr/share/maven-repo`, `/usr/lib/jvm`)
  belong to dpkg/rpm packages that the OS-package scan already matches against
  the distribution's advisories — reading them again would report each CVE
  twice. Homebrew's `Cellar` and `Caskroom` likewise: the inventory reports
  each formula's keg (and a cask's application from `/Applications`), and a
  jar a formula bundles is fixed by upgrading the formula, not the jar — the
  cost is that such a bundled jar is not assessed on its own. Java download caches (`.m2`, `.gradle`, `.ivy2`, `.sbt`,
  `.coursier`) hold every version a build ever fetched, none of them deployed.
  A symlinked jar is not followed, as no symlink is anywhere in the walk. No
  default root is under `/usr`, and `/usr/share/tomcat*` is not one: there
  the distribution keeps Tomcat itself and `webapps/` is a symlink to
  `/var/lib/tomcat*`, which is.
- **Where else to look.** Jenkins (`/var/lib/jenkins`) is not a default root:
  its workspaces and build records hold every project built there, not what
  is deployed. To cover Jenkins itself and its plugins' libraries, add the
  directory it unpacks its war into (its `--webroot`) and
  `$JENKINS_HOME/plugins` to `depScanPaths` (`.hpi` / `.jpi` files are not
  opened; the directories Jenkins unpacks plugins into are walked like any
  other). Add any other install location the same way.
- **Two versions of one artifact on one host** are one finding per advisory
  (the server keys a dependency finding by advisory, package and ecosystem):
  it names one installed version and its fix, and stays open until no
  affected version is left.

**Installed packages without a lockfile.** What is installed is what runs, and
much deployed code has no lockfile: an app pip-installed into a virtualenv from
unpinned requirements (`Django>=3`) or none, packages pip-installed system-wide
or per user, global npm packages, a Node app shipped with `node_modules` and no
lockfile. So the walk also reads what the installers wrote beside what they
installed:

- **Python** (`PyPI`) — every `site-packages` / `dist-packages` directory the
  walk reaches: a virtualenv (`pyvenv.cfg`), pipx, pipenv, conda, pyenv,
  `~/.local/lib/python3.X/site-packages`, and the system-wide pip locations the
  default roots add. Each `*.dist-info/METADATA` — its `Name:` and `Version:`
  headers; the directory name is only a fallback — and legacy
  `*.egg-info/PKG-INFO` and `*.egg-info` files, names in PEP 503 canonical
  form. **Not** `/usr/lib/python3/dist-packages`, `/usr/lib/python3.X/site-packages`
  or `/usr/lib64/python3.X/site-packages`: dpkg and rpm own those, and the
  OS-package scan already matches them against the distribution's own
  advisories — read again, every distro Python package would be reported a
  second time as a PyPI finding. (On Arch, `sudo pip` installs into that same
  pacman-owned directory, so those are not read either.) conda's package cache
  (`<conda>/pkgs`) and test environments (`.tox`, `.nox`) are not read.
- **npm** (`npm`) — `node_modules/<pkg>/package.json` and
  `node_modules/@scope/<pkg>/package.json`, nested `node_modules` included (a
  transitive copy is code that runs), in a `node_modules` with no npm lockfile
  (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`)
  beside it: an app shipped without one, and the global prefixes —
  `/usr/lib/node_modules`, `/usr/local/lib/node_modules`,
  `~/.nvm/versions/node/*/lib/node_modules`, Homebrew's,
  `%APPDATA%\npm\node_modules` — npm's own bundled packages included. Beside a
  lockfile, the lockfile stays the source and `node_modules` is not read:
  `npm ci` installs exactly it, pnpm's `node_modules` is a farm of symlinks, and
  reading every locked project twice would double the walk on the hosts with
  the most of them. A package is reported by its `package.json` name (an alias
  folder installs the real package).
- **Which version, when both describe the app.** Where a virtualenv sits in
  the directory that holds a lockfile (`app/.venv` beside
  `app/requirements.txt`) and both name a package at different versions, the
  installed version is the one reported — it is what runs, whichever is older;
  the lockfile's pin for it is dropped. A package the lockfile pins that the
  virtualenv does not hold is still reported, and one at the same version in
  both is reported once. A virtualenv kept away from its app (pipenv's in
  `~/.local/share/virtualenvs`) cannot be tied to the app's lockfile, so there
  both versions are reported.
- **Symlinks are never followed** (npm link, workspaces, pnpm), so a reader
  cannot loop or leave the tree.

Honest limits — read before enabling:

- **Files only. Nothing is executed.** The agent never runs
  `npm`/`pip`/`mvn`/`java`/`go`/`bundler`/etc., never installs or extracts
  anything, and never reaches the network. It reads and parses files —
  lockfiles, the installers' own records and Java archives' own descriptors —
  with no arbitrary-code execution surface.
- **Unpinned manifests are skipped, not guessed.** `pom.xml` has no resolved
  versions, so it is skipped with a note (add a `gradle.lockfile`, or let the
  walk read the built `.jar`/`.war`, for Maven coverage). `requirements.txt` lines without an exact `==` pin, `package.json`
  ranges, and git/url/`file:` versions are ignored — only resolved versions
  are queryable against OSV.
- **`vendor`, `.git`** and download caches are pruned, and a `node_modules`
  beside an npm lockfile is not read — the lockfile already lists that tree.
  PHP's `vendor` and Ruby's installed gems are not read as installed trees.
- **Bounded.** Walk depth (and `node_modules` nesting), directories visited (a
  reader's included), lockfiles parsed, total dependencies (cap 5000), and
  wall-clock time are all capped; a truncated result is flagged, and resolves
  nothing on the server. A 400-package virtualenv and a 1,500-package
  `node_modules` fit well inside them. A directory left unread below the depth
  bound makes the walk truncated too. A malformed or oversized lockfile is
  skipped with a warning and its ecosystem reported incomplete (nothing in it
  resolved) — the collector never throws into the ingest path. Every file is
  opened non-blocking without following a symlink and read only when it is a
  regular file, so a FIFO named `METADATA` or `package-lock.json` cannot hold
  the walk.
- **A removed app's findings close on evidence, not on absence.** The agent
  keeps the lockfiles and installed trees (each `site-packages` and
  `node_modules` it read) of its last finished walk the server received in
  `agent-deps-state.json` — every Java archive on disk the walk opened counts
  as a Maven one, readable or not. On the next finished walk, an ecosystem whose
  every lockfile and installed tree from that walk is gone from disk — each
  looked up again by its exact path, and the filesystem says it does not exist — is reported
  removed, with the paths, and the server resolves that ecosystem's findings:
  deleting a host's only virtualenv closes its PyPI findings. A virtualenv
  still on disk with one package uninstalled still lists the rest, and the
  server resolves just that package's findings.
  A lockfile that is still there but unreadable, a walk cut short, or the
  first walk after install reports nothing removed. An ecosystem that is
  merely missing from a list is never evidence: an empty or junk list
  resolves nothing.

### Windows: missing security updates (KB → CVE through MSRC)

OSV has **no Windows-OS ecosystem**, so Windows OS packages are never matched
against OSV. What IS matched, server-side:

- **Linux OS packages** against OSV.dev by source package and release (Ubuntu,
  Debian, Alpine, Rocky Linux, AlmaLinux, openSUSE/SUSE, Red Hat Enterprise
  Linux) — source `osv`.
- **Application dependencies** from lockfiles, installed Python/npm
  packages and Java archives against OSV.dev by ecosystem — source `osv-dep`.
- **Windows missing updates** — the agent reports installed hotfix KBs
  (`Get-HotFix`), the OS build and, best-effort, the pending (missing) updates
  from the Windows Update Agent COM API (`Microsoft.Update.Session`). The
  server records each as a finding (source `windows-update`, "Missing security
  updates" in the UI) and maps its KB to the CVE identifiers it fixes and the
  highest CVSS base score among them from Microsoft's monthly security-release
  documents (MSRC CVRF, the last `MSRC_LOOKBACK_MONTHS` months, default 6).
  Severity is the update's `MsrcSeverity` when present, else MSRC's rating for
  its CVEs, else the CVSS score, else `unknown`. A KB older than the window, or
  recorded under `EXSIEM_OFFLINE=true` or while the feed was unreachable, keeps
  the KB and label alone — no CVSS is fabricated, and a later lookup only ever
  adds.
- **A host that is behind on updates** — the Windows Update Agent offers it only
  the LATEST cumulative update (it supersedes the older ones), and that
  update's own month lists only that month's CVEs. So the agent also reports
  the host's full build (`patches.windowsBuild`: major.minor.build.**UBR**,
  `InstallationType`, `DisplayVersion` and `ProductName` from
  `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, and the machine's
  `PROCESSOR_ARCHITECTURE`) — `[System.Environment]::OSVersion`, which
  `osBuild` still carries, says revision 0 on Windows 10 and 11. The server
  names the host's product as MSRC does ("Windows 11 Version 23H2 for x64-based
  Systems", "Windows Server 2022 (Server Core installation)"), and every MSRC
  remediation states, per product, the build that carries its fix
  (`FixedBuild`). The pending cumulative update's finding then carries every
  CVE of the window whose fix for that product is in a build newer than the
  host's, up to the update's own build; a CVE fixed in a build the host already
  has is not attached. The finding stays keyed by the update's KB, so a re-scan
  updates it: the list is recomputed only by a scan that read the build and
  every month of the window (it shrinks when the host installs an older update),
  and any other scan only adds to it.
- **A host Windows Update cannot help** — a server on **WSUS** whose newer
  updates are not approved is offered nothing, and a search that failed
  (WSUS unreachable, no internet, its time limit) reports nothing. Either can
  be months behind, so the build is evidence on its own: a host lacking fixes
  that no pending update carries gets one `WIN-OS-BEHIND` finding (source
  `windows-update`) with every CVE of the window fixed in a newer build for its
  product, the newest cumulative update as its fix, and a summary saying why
  nothing was offered. It is resolved only when a scan that read every MSRC
  month finds the host current, or when a pending cumulative update carries
  those CVEs instead. A failed search never resolves a pending-update finding.
- **How the agent searches** — PowerShell directly (never behind `cmd.exe`, so
  its time limit stops the search itself), without blocking the agent (up to
  10 minutes for a first online scan), with UTF-8 output. It asks **Microsoft
  Update** when that service is registered, so SQL Server, Office (MSI) and
  Exchange updates are offered too, and reports the WSUS server when policy
  names one. Software updates only: drivers are not vulnerabilities, and
  Defender's definition updates (several a day) are left out. It also reports
  a pending reboot and the last successful install; a failed search reports
  its HRESULT (`0x8024401C` WSUS timeout, `0x80072EE2` no network) and the
  inventory event says "Windows Update not searched" rather than "0 pending".
- **Installed software on Windows and macOS** (`Get-Package`,
  `system_profiler`) against NVD by CPE through a curated name → CPE map
  (`NVD_MATCHING_ENABLED`, `NVD_API_KEY`); software not in the map is counted
  and reported, never guessed at — source `nvd`.

Honest limits: the pending-update query kicks off an online scan that is slow
and can be unavailable (WSUS policy, no network, hardened/older builds). When
it can't run, the agent reports `pendingAvailable: false` and the server emits
**no** missing-update findings and resolves none — a scan that didn't run is
never treated as a clean bill of health. A host behind on updates is matched
to the CVEs of the last `MSRC_LOOKBACK_MONTHS` months (default 6, counting the
current month, which is not published until its Patch Tuesday) — a host
further behind than that carries the window's CVEs, not older ones. Only Windows 10, Windows 11 and
Windows Server 2016 and later are matched by build; Windows 8.1, Server 2012 R2
and older, a host whose build could not be read (the registry read failed, an
agent from before the build was reported) and a product MSRC does not list
under the name the server derives keep each update's own month's CVEs — never
"fully patched". A fix shipped only in a build newer than the update the host
is offered (a WSUS that has not approved the latest update yet) is not
attached to the update it is offered, because that update does not fix it. A
fix MSRC lists without a `FixedBuild` stays with its own month's update.
Releases are named from the build (22631 is 23H2, 26100 is 24H2 or Windows
Server 2025); a release newer than 25H2 is named from its `DisplayVersion`.

### Rootkit & anomaly checks (rootcheck)

`exsiem-rootcheck.js` ships alongside the other modules and runs cross-view
anomaly checks on the `rootcheckIntervalSecs` interval (default hourly,
minimum 300s). Disabled by default; enable via `enableRootcheck` in the
Configure dialog. Each finding is reported as a `rootcheck` category event
(with a `metadata.check` discriminator), plus one summary event per scan.
What each check does — and honestly, what it can't do:

- **hidden-process** (Linux) — enumerates `/proc/[pid]` and diffs it against
  `ps` output. Catches userland rootkits that filter `ps`/`readdir` but
  leave `/proc` intact. Kernel threads (empty cmdline) are excluded, and
  every suspect is double-checked against a fresh `ps` and a fresh `/proc`
  lookup so short-lived processes don't false-positive. Can't catch a
  kernel rootkit that hides the PID from `/proc` itself — no userland scan
  can. Level `error`, includes pid, cmdline, and the `/proc/[pid]/exe`
  target when readable.
- **hidden-port** (Linux) — parses listening sockets straight out of
  `/proc/net/tcp`, `tcp6`, `udp`, `udp6` and diffs them against `ss -lntu`
  (fallback `netstat -lntu`). A socket the kernel reports but the tool
  doesn't suggests the tool (or its libraries) is hooked. Suspects are
  re-checked against fresh snapshots, and the owning PID is resolved via
  `/proc/[pid]/fd` socket inodes when permissions allow. Skipped (with a
  one-time console warning) when neither tool produces usable output —
  no comparison, no verdict. Can't catch hiding done inside `/proc/net`
  itself. Level `error`.
- **suid-new** (Linux/macOS) — `find`s SUID/SGID files across
  `rootcheckPaths` (capped runtime, `-xdev`, never descends into
  `/proc`/`/sys`) and diffs against a baseline persisted in
  `agent-rootcheck-baseline.json` (next to the agent, like the FIM
  baseline). The first scan establishes the baseline silently; later scans
  report only NEW binaries — level `error` when they appear in `/tmp`,
  `/var/tmp`, `/dev/shm`, or under a user home, `warn` elsewhere. Binaries
  that disappear are pruned from the baseline. A SUID walk that did not
  finish within its 30-second cap (a first scan on a cold disk cache can
  take longer) compares nothing and leaves the baseline as it is — its
  partial list used to become the baseline, and the next scan then called
  every stock SUID binary it had missed "new". The scan summary says when
  the walk was cut, and the next scan tries again. This only sees the
  configured paths — a SUID file elsewhere on disk is out of scope.
- **world-writable** (Linux) — flags directories in `rootcheckPaths` that
  are world-writable without the sticky bit (a `chmod 777` waiting to be
  abused). Cheap stat spot-check of the configured dirs only, not a
  recursive sweep. Level `warn`.
- **unowned** (Linux) — files under `/usr/local` owned by a nonexistent
  uid/gid (deleted-account leftovers or attacker-dropped files), capped at
  20 findings per scan. Level `warn`.
- **ld-preload** (Linux) — dynamic-linker hijacking (T1574.006): any entry in
  `/etc/ld.so.preload`; `LD_PRELOAD=` set in `/etc/environment`, `/etc/profile`,
  `/etc/profile.d/*`, `/etc/bash.bashrc`, or a systemd unit's
  `Environment=`/`EnvironmentFile=` (drop-ins included); and `LD_PRELOAD` in the
  environment of a running process (`/proc/<pid>/environ`, readable for other
  users' processes only as root). Reports the library and whether it exists /
  is world-writable. `ld.so.preload` entries are level `error`; others escalate
  on a scratch/home/world-writable/missing library. The finding promotes to an
  alert on its own, so no server rule duplicates it.
- **fileless** (Linux) — a process whose `/proc/<pid>/exe` is a `memfd:` or
  `(deleted)` target (T1620), or with executable `/proc/<pid>/maps` entries
  backed by a memfd/deleted file (T1055): code no file on disk accounts for.
  Reports pid, comm, cmdline, target. Limits: a binary or library replaced on
  disk by a package upgrade looks identical, so a deleted target under a core
  OS path (`/usr`, `/lib*`, `/bin`, `/sbin`) is reported at info with no
  technique (a restart reminder, never an alert), and known runtime memfds
  (.NET `doublemapper`, `libffi` trampolines) are allowlisted.
- **ptrace** (Linux) — `/proc/<pid>/status` `TracerPid` set to a tracer whose
  comm is not a known debugger (`gdb`, `lldb`, `strace`, `ltrace`, `rr`,
  `perf`, … — a short, configurable allowlist), level `error`, T1055.008. Plus
  a config-level finding (info, no technique) when `kernel.yama.ptrace_scope`
  is 0, which the server's *Linux Yama ptrace Restrictions Disabled* rule
  raises.

  The three share one bounded `/proc` walk (capped at 2048 processes, each
  file read once and never past 256 KB), never throw on a vanished pid or
  EACCES, and dedupe against the persisted baseline: a finding is reported when
  it appears, remembered while it persists, and reported again if it recurs.
- **Windows** — only the hidden-process cross-view runs (`wmic`/PowerShell
  process list vs `tasklist`, with the same double-check). Hidden-port,
  SUID, and ownership checks are deliberately not attempted: there is no
  `/proc/net` second view to diff against and NTFS ACLs don't map to the
  SUID/world-writable model, so faking them would only produce noise.
- **macOS** — only the SUID audit runs (no procfs to diff against).

Every collector is individually wrapped: a missing or broken tool logs one
console warning and the rest of the scan continues — a rootcheck scan never
crashes the agent.

---

### On-endpoint threat scanning (hash + YARA-subset)

`exsiem-threatscan.js` turns a File Integrity Monitoring change into a detection
opportunity: whenever FIM flags a watched file as **added or modified**, the
agent scans that one file (it *piggybacks* FIM — there is no separate
filesystem walk) against two server-distributed sources. **Off by default;**
enable per-agent with `enableThreatScan`. Rules are managed centrally on the
SIEM's **Threat-Scan Rules** page and pulled by the agent
(`GET /api/agents/threat-rules`, merged with any inline `threatHashes` /
`threatYaraRules` in local config).

A fresh install has no tenant rules, so the agent also carries four built-in
rules, which load after the tenant's (a tenant rule with the same id replaces
one): the **EICAR** anti-malware test file (`builtin-eicar`, the harmless way to
check scanning works end to end), a **PHP webshell** that passes request input
to `eval` or a shell (`builtin-php-webshell`, critical), an interactive
**reverse shell** redirected to `/dev/tcp` (`builtin-reverse-shell`, critical)
and an **XMRig** miner `config.json` (`builtin-xmrig-config`). Each matches a
thing rather than a topic; the agent's own files and ExSIEM's documentation are
checked against them in CI and do not match.

1. **Known-bad hash lists.** FIM already computes a SHA-256 of every watched
   file, so a SHA-256 match is a free O(1) set lookup that runs regardless of
   file size. MD5/SHA-1 digests are computed **lazily and only when the loaded
   hash list actually contains entries of that algorithm** — a pure-SHA-256
   list never re-reads or re-hashes a file.

2. **A YARA-subset engine** — a pure-JS matcher (no external `yara` binary, no
   native addon) over a compact JSON rule format the server ships. File content
   is only *searched*, never executed.

On a match the agent emits a distinct `source: "threat-scan"`,
`category: "malware"` event at the rule/hash severity (defaulting to `error`
level), carrying `{ path, hash, matchType, ruleId/ruleName or hashName,
severity, who }` (reusing the same FIM who-data attribution). The normal FIM
event is still emitted. These events flow through the SIEM's security-log /
alert pipeline (not the endpoint-telemetry fast path), so they are eligible for
correlation and alerting.

**YARA-subset JSON rule schema**

```json
{
  "id": "eicar_test",
  "name": "EICAR test string",
  "severity": "critical",
  "meta": { "author": "soc", "ref": "internal-123" },
  "strings": [
    { "id": "$a", "text": "X5O!P%@AP", "nocase": true },
    { "id": "$b", "hex": "4D 5A ?? 00" },
    { "id": "$c", "regex": "http://[a-z0-9.]+/[a-z]{6,}", "nocase": true },
    { "id": "$d", "text": "unicode", "wide": true }
  ],
  "condition": "$a and ($b or $c)"
}
```

- **String types:** `text` (with `nocase`, `wide` = UTF-16LE, `ascii`
  modifiers), `hex` (fixed bytes with `??` single-byte wildcards), and `regex`
  (JavaScript `RegExp`; `nocase` adds the `i` flag).
- **Conditions:** `"any"`, `"all"`, `"N of them"` (also `"all of them"` /
  `"any of them"`), and boolean expressions over the string ids using
  `and` / `or` / `not` and parentheses, e.g. `"$a and ($b or $c)"`.

**Guardrails / caps.** File size cap (`threatScanMaxBytes`, default 10 MB, min
4 KB) — larger files skip content/MD5/SHA-1 matching (their SHA-256 lookup
still runs); a per-file YARA wall-clock budget; a max rule count; a per-scan-
cycle event cap. String patterns are compiled once per rule-set load. A scan
failure is caught inside the module, logged once, and never breaks FIM.

**Honest limits vs. real YARA.**

- This is **not** the YARA language: no modules (`pe`, `math`, `hash`), no
  offset conditions (`$a at 0`, `in (0..100)`), no `filesize`, no string counts
  (`#a > 3`), and only fixed-length hex with `??` byte wildcards (no `[4-6]`
  jumps). Rules are validated JSON — never `.yar` source.
- `regex` uses JavaScript `RegExp` semantics against a Latin-1 byte view; the
  `wide` modifier is ignored for regex strings.
- It only ever sees files on the FIM watch list, and only when they are
  added/modified — a file that is already malicious at first baseline is not
  scanned until it next changes.

---

### Edge log pipeline (filter / sample / redact / enrich before ship)

Without this, the agent ships every tailed/collected event as-is — a single
noisy host can flood the SIEM with low-value events (cost + bandwidth +
storage). The edge log pipeline (see `exsiem-logpipe.js`) runs an ordered rule
set **inside `enqueue()`, BEFORE events hit the queue/spool and get shipped**, so
reduction happens at the source.

**Off by default** (`enableLogPipeline`) — disabled means pure passthrough with
**zero behavior change**. Rules come from the inline `logPipelineRules` list PLUS
the server (`GET /api/agents/log-pipeline`, managed on the **Log Pipeline** admin
page), merged (server rules first). Toggling it or changing the rule set
recompiles the engine and re-pulls the tenant's rules live.

**What always bypasses the pipeline.** The agent's *own* operational/health
signals are **never** filtered — `agent-queue`, `agent-selfprotect`/tamper,
`agent-upgrade`, `agent-logpipe`, `live-query`, `active-response`, and anything
in the `agent-health` category. Operators must always see what the fleet is
doing; the pipeline only applies to collected/tailed log + security telemetry.

**Rule model** — an ordered list; each rule:

```json
{
  "id": "drop-nginx-health",
  "enabled": true,
  "match": {
    "source": "nginx",
    "category": "web",
    "level": "debug",
    "messageRegex": "GET /healthz",
    "field": { "name": "path", "regex": "^/ping$" }
  },
  "action": { "type": "drop" }
}
```

All `match` keys are optional; an empty/absent `match` matches every (filterable)
event. Rules apply in order; the first `drop` or sampled-out event
short-circuits the rest, while `redact`/`enrich` mutate the event and continue.

**Actions** (exactly one per rule):

- `{"type":"drop"}` — discard the event entirely (noise reduction).
- `{"type":"sample","rate":0.1}` — keep only ~`rate` (0..1) of matching events,
  chosen **deterministically** by a fast hash of `message`+`source` (not
  `Math.random`) so the same event key always makes the same keep/drop decision,
  reproducibly across hosts and restarts. `rate=0` drops all, `rate=1` keeps all.
- `{"type":"redact","patterns":["email","aws-key"],"replacement":"***"}` — mask
  matches in the message **and every string-valued metadata field** (non-string
  metadata is untouched). `patterns` entries are a built-in set name or a custom
  JS RegExp source. Built-in sets: `email`, `ipv4`, `credit-card`, `jwt`,
  `aws-key`, `secret` (the last masks `password=…`/`token=…`-style assignments,
  keeping the key and masking only the value).
- `{"type":"enrich","tags":{"environment":"prod"},"fields":{"dc":"us-east"}}` —
  add static `tags` (into `metadata.tags`) and `fields` (into `metadata`).
  Existing metadata keys are **not** clobbered unless `"overwrite": true`.

**Examples:**

```json
[
  { "id": "drop-debug",   "match": { "level": "debug" }, "action": { "type": "drop" } },
  { "id": "sample-access","match": { "source": "nginx-access" }, "action": { "type": "sample", "rate": 0.05 } },
  { "id": "redact-pii",   "action": { "type": "redact", "patterns": ["email", "credit-card", "secret"] } },
  { "id": "tag-env",      "action": { "type": "enrich", "tags": { "environment": "prod", "dc": "us-east-1" } } }
]
```

**Stats.** When enabled, the agent emits a periodic `agent-logpipe` /
`agent-health` event summarizing what the pipeline did that window (dropped /
sampled-out / redacted / enriched / errors) so operators can see the reduction.
That stats event itself **bypasses** the pipeline.

**Guardrails / caps.** Bounded rule count (256), a per-event wall-clock budget,
compile-once regexes, and a hard **fail-open** contract: on any per-rule error
the event passes through unchanged by that rule (logged once); on any engine
error the whole event passes through. The pipeline can only ever make you ship
*less* or *cleaner* — never lose an event to a bug.

**Honest limits.**

- Applies **only to events the agent ships** — it is edge reduction, not a
  server-side retention/parsing/routing policy.
- Deterministic sampling is **approximate**: ~`rate` over many distinct keys, and
  identical `message`+`source` events share one decision by design (that is what
  makes it reproducible, not statistically independent per event).
- Redaction is **regex-based, not semantic**: it masks exactly what the patterns
  match — no more, no less. A novel secret format slips through until a pattern
  covers it. Tune patterns to your data.

---

### Local offline detection (pre-detection engine)

`exsiem-predetect.js` is a compiled detection-rule engine that runs **on the
endpoint**. It evaluates a compact JSON rule format against two event streams
the agent already produces — **new processes** (`{cmd, user, pid}` from the
process monitor) and the **log lines it already tails** (auth log, syslog,
custom tails) — and raises a detection the moment a rule matches. Because the
logic runs locally, a high-confidence threat is flagged *even when the SIEM
manager is unreachable*; the resulting event rides the **durable disk spool**
and is delivered when connectivity returns. (Contrast a dumb log shipper, where
every rule runs on the manager and nothing is detected during an outage.)

**On by default** (`enableLocalDetection`) — it *replaces* the agent's formerly
hardcoded process patterns, which now ship as **11 built-in process rules** so
out-of-the-box coverage is preserved with zero server configuration. Rules from
three sources are merged: the **built-in defaults**, the tenant's
server-managed rules (`GET /api/agents/detection-rules`, managed on the SIEM's
**Agent Detection Rules** page), and any inline `localDetectionRules` in local
config. The process monitor gate (`enableProcessMonitor`) still governs whether
processes are listed at all.

On a match the agent emits a distinct `source: "pre-detection"`,
`category: "detection"` event at the rule severity (mapped to `error`/`warn`/
`info` level), carrying `{ ruleId, ruleName, severity, target, mitre,
matchedOn (truncated), pid/user (process) or sourceLog (log), count/windowSecs
(thresholded) }`. These flow through the normal security-log / alert pipeline,
so they are eligible for correlation and alerting. The engine never re-ingests
its own output (a `source: "pre-detection"` line is skipped), so there is no
feedback loop.

**Rule schema**

```json
{
  "id": "brute_force_ssh",
  "name": "SSH brute force",
  "severity": "high",
  "target": "log",
  "match": {
    "any": [
      { "field": "line", "contains": "Failed password", "nocase": true }
    ]
  },
  "threshold": { "count": 5, "windowSecs": 60 },
  "mitre": "T1110",
  "enabled": true
}
```

- **`target`:** `"process"` (condition fields `cmd`, `user`) or `"log"`
  (condition fields `line`, `source`).
- **Conditions:** each has exactly one matcher — `regex` (JavaScript `RegExp`),
  `contains` (substring), or `equals` (exact) — plus an optional `nocase`.
  `match` holds exactly one of `any` (OR of conditions) or `all` (AND).
- **Thresholding (optional):** with `threshold`, the rule counts matches in a
  bounded in-memory sliding window and fires **once** when the Nth match lands
  inside `windowSecs` (e.g. 5 failed logins in 60s → one brute-force event),
  then resets and re-arms for the next burst. Without `threshold` a rule is
  single-shot: it fires immediately on every match.

**Process example (single-shot):**

```json
{
  "id": "curl_pipe_shell",
  "name": "curl piped to shell",
  "severity": "high",
  "target": "process",
  "match": { "any": [{ "field": "cmd", "regex": "curl.*\\|\\s*sh", "nocase": true }] },
  "mitre": "T1059.004"
}
```

**Guardrails / caps.** Regex/matchers are compiled once per rule-set load; a max
rule count, a per-condition pattern-length cap, a per-event wall-clock budget
across rules, and a bounded per-rule window keep evaluation cheap. Matched
content is only ever *searched* — never executed or shelled out. Malformed rules
are rejected at load (logged, skipped) rather than thrown.

**Honest limits.**

- This is **not** a full SIEM correlation language: conditions are regex /
  substring / exact only. There are no cross-event joins, no field arithmetic,
  and no reference to prior events beyond a single rule's threshold counter.
- Sliding windows live **in memory** — an agent restart resets every counter, so
  a brute force that straddles a restart may not fire.
- The engine only sees processes the process monitor lists and log lines the
  agent already tails; it does not open new log sources of its own.
- The 11 built-in process rules preserve the previous hardcoded behavior;
  server + inline rules add to them but cannot remove a built-in.

---

### Network connection monitoring + C2 detection

`exsiem-netmon.js` gives the agent **active network visibility** alongside its
file (FIM) and process (pre-detect) coverage. Every `netMonitorIntervalSecs`
(default 60s, minimum 15s) it enumerates the host's live connections from native
OS interfaces — no packet capture, no bundled binaries — and turns three signals
into events. **Off by default** (`enableNetworkMonitor`); enable per-agent or
fleet-wide from the Configure dialog.

**Enumeration per OS.**

- **Linux (fullest)** — parses `/proc/net/{tcp,tcp6,udp,udp6}`. TCP state `01`
  = ESTABLISHED (→ `outbound`), `0A` = LISTEN (→ `listen`); UDP `01` connected
  (→ `outbound`), `07` bound (→ `listen`). Local/remote `ip:port` are hex-decoded
  (v4 + v6). The owning **pid + process** is resolved by mapping the socket inode
  to a `/proc/<pid>/fd` socket link, then reading `/proc/<pid>/comm`. The fd walk
  is bounded (cap on pids + fds + a wall-clock budget) so a busy host can't stall
  a cycle.
- **Windows** — `netstat -ano` (ESTABLISHED/LISTENING rows → local, remote, pid),
  with `tasklist /fo csv` mapping pid → process image.
- **macOS (best-effort)** — `netstat -anv -p tcp` for the endpoints, `lsof -i -n
  -P` for the owning process when available; degrades honestly (process `null`)
  when `lsof` isn't present.

**What it catches.**

- **New external connections** — a first-seen established connection to a
  **public** remote endpoint (loopback / RFC1918 / link-local / multicast are
  skipped unless `netMonitorIncludeInternal` is set). Only **new**
  `remoteIp:remotePort:pid` tuples since the last cycle are reported, capped per
  cycle; the first scan seeds the baseline silently. Emits a
  `source: "network-monitor"`, `category: "network"`, level `info` event with the
  remote endpoint, protocol, process, and pid.
- **Possible C2 beaconing** — a destination (`process → remoteIp:remotePort`)
  that **re-establishes at a roughly regular cadence** over several observations
  (low coefficient of variation on the inter-arrival intervals) raises a level
  `warn` beaconing event carrying the estimated interval and observation count.
  A single long-lived connection has one rising edge and never beacons; the
  signal is the drop/re-connect rhythm classic implants exhibit.
- **Rule-matched connections** — every enumerated connection is fed through the
  pre-detection engine's **`connection`-target** rules, so admin-authored
  detection rules fire and ride the same durable spool as other pre-detect
  events. Condition fields: `remoteIp`, `remotePort`, `localPort`, `proto`,
  `direction` (`outbound`|`listen`), `process`, `pid`, `state`. Example — a rule
  with `{ "field": "remotePort", "equals": "4444" }`, or `{ "field": "remoteIp",
  "regex": "^203\\.0\\.113\\." }`, or `all` of `process contains powershell` +
  `direction equals outbound`.

**Honest limits.**

- **Poll-based snapshots** — a connection that opens *and* closes entirely
  between two polls is never seen, and beacons faster than the poll interval can
  be missed or aliased. This is a periodic snapshot, not a flow/pcap sensor.
- **Linux is the fullest** (full pid + process attribution via `/proc`);
  **macOS is best-effort** (process resolution depends on `lsof` being present).
- Direction is inferred from socket **state**, not from who initiated the socket,
  so an inbound ESTABLISHED connection is also labelled `outbound`.
- The beaconing math is deliberately simple (mean interval + coefficient of
  variation) — a heuristic, not a classifier.
- Bounded by design: the seen-tuple baseline, the beacon-state map, the per-cycle
  new-connection + rule-event caps, and the fd-walk budget all have hard ceilings
  with oldest-first eviction. A scan failure is isolated inside the module,
  logged once, and never throws into the loop.

---

### Container / Docker runtime monitoring

`exsiem-container.js` extends the agent's visibility into the **container
runtime** that sits alongside its process, file, and network coverage. A
workload running inside a container — and especially a **dangerously configured**
one (`--privileged`, `--network=host`, the docker socket bind-mounted straight
in) — was previously invisible to the host-level collectors. Every
`containerMonitorIntervalSecs` (default 120s, minimum 30s) it enumerates the
running containers from the local runtime CLI — no daemon library, no bundled
binaries — and turns three signals into events. **Off by default**
(`enableContainerMonitor`); enable per-agent or fleet-wide from the Configure
dialog.

**Runtime detection.** Prefers `docker`, then `podman`, then `nerdctl` (they
share a compatible `ps`/`inspect` surface). A runtime is considered usable only
when its `<rt> version --format '{{.Server.Version}}'` probe returns a server
version — so a docker CLI whose **daemon is not running** is honestly treated as
unavailable rather than half-detected. When none is present/reachable the monitor
logs once and disables itself (zero events).

**Enumeration.** `<rt> ps --format '{{json .}}'` lists running containers; a
single batched `<rt> inspect <id…>` supplies the security-relevant fields
(`Config.Cmd`/`User`/`Image`, `HostConfig.Privileged`/`NetworkMode`/`PidMode`/
`Binds`/`CapAdd`, the `Mounts` array, `State`). The two are merged into flat
rows; a container that `inspect` can't resolve still enumerates in a degraded
(config-unknown) form.

**What it catches.**

- **Risky configurations** — a running container with a container-escape /
  privilege-escalation posture. Each `(container, risk)` pair is reported
  **once** (a still-running container with an unchanged posture is not re-flagged
  every cycle; a restart gets a new id and is re-assessed). Emits a
  `source: "container-monitor"`, `category: "container"` event with
  `{containerId, name, image, risk, detail}`:
  - `--privileged` (**error**), `--network=host` (**error**), `--pid=host`
    (**error**), the runtime socket `docker.sock` bind-mounted in (**error** — the
    classic container-escape vector),
  - runs as **root** / UID 0 (**warn**),
  - a dangerous added capability — `SYS_ADMIN` (**error**), `SYS_PTRACE` /
    `NET_ADMIN` (**warn**).
- **Lifecycle changes** — a container that **started** (a running id not seen last
  cycle) or **stopped / was removed** (a previously-running id now gone), as a
  level `info` event. The first scan seeds the baseline silently.
- **Rule-matched containers** — every enumerated container is fed through the
  pre-detection engine's **`container`-target** rules, so admin-authored detection
  rules fire and ride the same durable spool. Condition fields: `image`,
  `imageId`, `name`, `containerId`, `command`, `ports`, `privileged`,
  `hostNetwork`, `hostPid`, `rootUser`, `mountsSock`, `capabilities`, `state`,
  `runtime`. Boolean fields stringify, so `{ "field": "privileged", "equals":
  "true" }` or `{ "field": "mountsSock", "equals": "true" }` match; `image`
  takes a `regex`/`contains` (e.g. an untrusted-registry match).

**Honest limits.**

- **Poll-based snapshots** — a container that starts *and* stops entirely between
  two polls is never seen.
- **Needs a reachable `docker`/`podman`/`nerdctl` CLI.** With no runtime the
  monitor is disabled, not partial — it does not read the containerd/OCI state
  directly.
- **Read-only.** It only ever runs `ps`/`inspect`/`version`; it never starts,
  stops, execs into, or otherwise mutates a container.
- Bounded by design: capped container count, capped events per cycle, and bounded
  lifecycle-baseline + reported-risk state with oldest-first eviction. A scan
  failure is isolated inside the module, logged once, and never throws into the
  loop.

---

### Endpoint deception (decoy listeners + canary files)

`exsiem-decoy.js` moves deception **out to the endpoints**. The platform's own
Deception layer (server-side honeypot HTTP routes and honey tokens) lives on the
SIEM's web origin — valuable, but an attacker moving laterally through the estate
never touches it unless they probe the SIEM itself. This module plants the traps
where the attacker actually is, on the monitored host, run by the agent.

Two trap kinds, both **off by default** (`ENABLE_DECOY=true` arms them):

- **Decoy service listeners** (`DECOY_PORTS`, e.g. `2323=telnet,8087=http`) —
  plain TCP sockets on ports nothing legitimate serves. A connection is hostile
  by construction: there is no benign reason to reach these ports, so unlike
  most detections there is no false-positive story beyond an authorized scanner.
  The persona sets the banner a scanner sees (`telnet`/`ssh`/`http`/`redis`/
  `generic`) and up to 512 bytes of what the peer sends are captured (control
  bytes stripped) for the analyst. Ports 22/3389/5514 — the agent's own live
  services — are refused.
- **Canary bait files** (`DECOY_FILES`, absolute paths) — the module creates each
  file with obviously-fake content if it is absent (fake `.env` credentials, a
  fake SSH key, a fake password list, chosen by filename) and then watches it.
  A write, rename, or delete fires an event and the bait is re-planted. Honest
  limitation: `fs.watch` surfaces writes/renames/deletes on every platform but
  **not pure reads** — pair with `ENABLE_WHODATA` (auditd) where read auditing is
  required.

A trap touch is emitted as an ordinary agent event (`source:"decoy"`,
`category:"deception"`, level **critical**) so it inherits the agent's durable
spool and batching and arrives at `POST /api/agents/logs` like all telemetry. The
server recognizes that shape and routes each hit into the deception engine: the
endpoint trap **auto-registers as a honeypot** (so it appears in the Deception
dashboard next to the server-side traps, and its trigger count accrues) and every
hit runs the same critical-alert path — which means decoy hits can drive SOAR
playbooks like any other alert. Per-source-IP rate limiting
(`DECOY_MAX_EVENTS_PER_MIN`, default 30) keeps a port sweep from flooding the
pipeline; suppressed hits are counted and the count rides the next surfaced event,
so nothing is dropped silently. Dependency-free (`net`/`fs`/`path` only), like
every agent module.

### Agent self-protection / anti-tamper

`exsiem-selfprotect.js` closes the "an attacker who lands on the host just blinds
the agent" gap. An intruder with local access could otherwise kill the agent,
edit `agent-config.json` to switch monitoring off, or swap out a runtime `.js`
module — silently. This layer makes all three **tamper-evident**: it detects
them and **reports** them through the same durable spool every other event rides,
so the alert survives even if the agent is stopped right after. **Off by default
(`enableSelfProtection`); `selfProtectionIntervalSecs` floors at 30s.** Every
event is `source: "agent-selfprotect"`, `category: "agent-tamper"`.

**What it detects**

1. **Runtime-integrity tamper.** On start it sha256-hashes the agent's own
   runtime files — the exact `RUNTIME_JS` set the signed self-upgrade manages,
   plus the `sca-policies` it loads, **including `exsiem-selfprotect.js` itself**
   — into a baseline next to `agent-fim-baseline.json`
   (`agent-selfprotect-baseline.json`). Each cycle it re-hashes and diffs: a
   **modified**, **added**, or **removed** runtime `.js` is a HIGH-severity
   (`level: "error"`) event with `metadata { file, action, previousHash, hash }`.
   After reporting it re-baselines, so a change is reported **once**.

2. **Config tamper.** It baselines the on-disk `agent-config.json` hash plus a
   snapshot of its `enable*` flags (**no secrets are stored** — only the boolean
   toggles). When the file changes it reports a before/after diff. Turning a
   monitor **off** locally (`enableFim` / `enableThreatScan` /
   `enableNetworkMonitor` / … `true → false`) is `level: "error"` ("monitoring
   was disabled locally"); any other edit is a `warn`. An operator editing local
   config is legitimate and an attacker disabling monitoring is not — the agent's
   job is to **surface it honestly** and let the server/analyst decide.

3. **Stop / unclean-shutdown recording.** The agent records a deliberate stop in
   its SIGTERM/SIGINT path **before** flushing, so the event is captured and
   delivered (via the spool) on the next round trip even if it's killed right
   after. A managed stop (systemd/launchd, or an in-progress upgrade restart) is
   `info`; an unexpected one is a `warn` — it never **blocks** the stop, only
   records intent. A hard `kill -9` fires no handler, so the agent writes a
   clean-exit marker on graceful stop; on the next start a **missing** marker
   means the previous run died unexpectedly → "agent previously terminated
   unexpectedly" (`warn`), catching `kill -9`.

**The self-upgrade handshake (why a real upgrade never false-alarms)**

A signed self-upgrade legitimately rewrites those exact runtime files, so a naive
integrity check would fire on every upgrade. The agent injects an
`isUpgradeInProgress()` probe that is true whenever the self-upgrade marker exists
(the window from a swap's restart until `confirmUpgrade()` commits it). While that
is true, the integrity check **re-baselines silently instead of alerting**. The
agent also calls `selfProtect.rebaseline()` explicitly when
`selfUpdate.confirmUpgrade()` confirms the new version healthy, and when a
rollback restores the previous files — so the trusted baseline always tracks the
**authorized** file set. (FIM watching the install dir, if an operator configured
it, is a different `source` and reports independently — no double-attribution.)

**Honest limits — tamper-EVIDENT, not tamper-PROOF**

This does **not** make the agent unkillable; nothing running as an ordinary
process on a box a root attacker owns can be. A root attacker who stops the agent
**and** wipes the on-disk spool before it flushes can still evade detection, and
could rewrite the baseline file too. What this buys you is that the *ordinary*
tamper attempts — kill it, disable a monitor, swap a module — now leave a recorded
trail that reaches the SIEM. It raises the bar and records intent. For real
resilience, run the agent as a **protected systemd service** (`Restart=always`, a
hardened unit) so a kill is auto-restarted and the unclean-shutdown event fires on
the way back up. A scan failure is isolated inside the module, logged once, and
never throws into the loop or breaks shutdown.

---

### Certificate pinning / mTLS (defense-in-depth for agent auth)

By default an agent authenticates to the SIEM with a **static Bearer API key**
only. That is simple and works everywhere, but a *leaked* key = full agent
impersonation. Certificate pinning adds an **optional, per-agent second factor**:
the agent enrolls a client certificate, the server pins its SHA-256 fingerprint,
and from then on that agent's requests must present a **matching client-cert
fingerprint IN ADDITION to** the Bearer key. A stolen Bearer key **alone** is
then useless — the attacker also needs the private key backing the pinned cert.

**Off by default. Fully backward compatible.** An agent's `authMethod` defaults
to `api_key`; Bearer-only agents keep working exactly as before and are never
affected by this feature. Pinning is additive and opt-in *per agent*.

#### Honest scope — what this implements vs. what the proxy/operator does

This feature implements the **verification + enrollment + pinning** logic, which
is fully testable and backward compatible. It does **not** itself terminate the
TLS client-certificate handshake. In a real deployment the handshake is done by
one of:

- **A reverse proxy** (recommended) that verifies the client cert during
  *its* TLS handshake and forwards a **SHA-256** fingerprint in the header the
  SIEM reads. Pins are SHA-256. nginx's `$ssl_client_fingerprint` is **SHA-1**
  and nginx has no SHA-256 fingerprint variable, so forwarding
  `$ssl_client_fingerprint` as the pin header makes the SIEM refuse every
  enrolled agent (the refusal now says so). Use one of:
  Caddy, whose `{http.request.tls.client.fingerprint}` placeholder is SHA-256;
  nginx with njs (`js_set` a SHA-256 over `$ssl_client_raw_cert`, then
  `proxy_set_header X-SSL-Client-Fingerprint $that;`); or terminate agent mTLS
  on the app's own TLS listener (next option). In every case the proxy keeps
  `ssl_verify_client on` (or `optional_no_ca` for self-signed clients) and
  strips the header from inbound requests.
- **A Node HTTPS server** started with `{ requestCert: true }`, where
  `req.socket.getPeerCertificate()` exposes the peer cert once the socket is
  `authorized`. The SIEM reads the fingerprint straight from the TLS layer — no
  header, always trusted.

Either way, the fingerprint reaches the SIEM, which pins/verifies it. The
security win is real regardless of *which* terminates TLS: an agent pinned to
`mtls` rejects any request whose presented client-cert fingerprint doesn't match
the pinned one.

#### The trusted-proxy-header switch (spoof protection)

The SIEM only reads the `X-SSL-Client-Fingerprint` / `X-Client-Cert-Fingerprint`
header when the server env `TRUSTED_PROXY_CERT_HEADER=true` is set (**default
OFF**). Without that flag, ANY client could spoof the header and defeat the pin,
so it is ignored. Set it **only** when a trusted reverse proxy terminates
client-cert TLS and overwrites/strips that header on inbound requests. The Node
peer-cert path is always trusted (it comes from the handshake, not a header).

#### Enrolling a certificate

Three ways to pin a fingerprint, all idempotent (re-enrolling rotates the pin):

1. **Admin API (no TOFU, recommended):**
   `POST /api/agents/:id/enroll-cert` with `{ "certificateFingerprint": "AB:CD:…" }`
   (SHA-256 hex, colons optional) **or** `{ "certificatePem": "-----BEGIN…" }`
   (the server computes the fingerprint). Sets `authMethod='mtls'`.
2. **Admin API — revert:** `POST /api/agents/:id/unpin-cert` clears the pin and
   sets `authMethod` back to `api_key` (Bearer-only). Use this for recovery if a
   cert is lost.
3. **Agent self-enroll (TOFU):** `POST /api/agents/enroll-cert` (Bearer machine
   endpoint). When `ENABLE_MTLS=true`, the agent loads (or, if absent and
   `openssl` is installed, **generates**) a self-signed client cert+key next to
   its config, then self-pins its fingerprint on startup.

#### Trust-on-first-use (TOFU) tradeoff — stated honestly

Self-enroll pins whatever cert the agent presents on its **first** authenticated
Bearer request. That is convenient (zero-touch) but it means: if a
leaked-but-never-yet-used key reached an attacker *before* the real agent ever
checked in, the attacker's first request would pin *their* cert. This is
**strictly no worse than the Bearer-only status quo** (the attacker already has
the key), and every subsequent request is then hardened. To avoid TOFU entirely,
enroll via the **admin API** and leave `ALLOW_AGENT_SELF_ENROLL` unset — self
re-enroll of an already-pinned agent is refused unless
`ALLOW_AGENT_SELF_ENROLL=true` on the server. Self-enroll of an agent with **no
pin yet** (first use) is always permitted.

#### Agent cert handling + graceful degradation

- Over an **https://** SIEM URL the agent attaches `{cert, key}` to its requests
  so a `requestCert` HTTPS server / client-cert-verifying proxy sees the peer
  cert.
- Over **http://** (dev / proxy-terminated TLS) there is no handshake, so the
  agent sends the fingerprint in `X-SSL-Client-Fingerprint` instead — honored
  only when `TRUSTED_PROXY_CERT_HEADER=true` on the server.
- If `ENABLE_MTLS=true` but no cert files exist **and** `openssl` is not
  installed, the agent **logs once and stays Bearer-only** (nothing is pinned;
  authentication is unchanged) — honest degradation, never a hard failure.
- An existing cert+key pair is **never regenerated**. The agent generates a
  pair only when *neither* file exists. If the files exist but cannot be read
  (`EACCES`, a directory in the way) or the certificate cannot be parsed, the
  agent logs the reason (`read-failed`, `compute-failed`, or `incomplete` when
  only one of the two files is present), leaves both files untouched and stays
  Bearer-only — because the fingerprint of the pair on disk is the identity the
  server pinned, and replacing it would lock the agent out of every request,
  including the enrol call that could re-pin. To rotate the identity on
  purpose, delete **both** files and re-pin the new fingerprint (admin API, or
  `ALLOW_AGENT_SELF_ENROLL=true`).

`enableMtls` is remote-config pushable (a config push can toggle the agent-side
behavior fleet-wide); the pin itself lives on the agent record and is set only
via the enroll routes. Reported capability: `mtls`.

---

### Cloud metadata / IMDS enrichment

A cloud VM carries a lot of identity/context the SIEM would otherwise never
know — which cloud, the instance id, region/zone, owning account/project/
subscription, machine type, private IP, the attached IAM role / service account,
and the base image — all served locally over the **Instance Metadata Service
(IMDS)**, a link-local HTTP endpoint (`http://169.254.169.254`, or GCP's
`metadata.google.internal`) the VM can query with **no credentials**. With
`ENABLE_CLOUD_METADATA=true` the agent detects the cloud **once** at startup,
collects this context, **stamps it onto every reported event** (`metadata.cloud`),
and surfaces it on the asset inventory and register/heartbeat so the SIEM can
show which cloud/instance an agent is. **Off by default; recommended on in any
cloud deployment** (it's pure context and fast, and a non-cloud host fails fast
to a no-op). Reported capability: `cloud-metadata`.

**What is collected per cloud** (all best-effort, short ~1s timeouts, never
blocking):

- **AWS** — **IMDSv2 token-first**: `PUT /latest/api/token`
  (`X-aws-ec2-metadata-token-ttl-seconds: 21600`), then the metadata GETs carry
  the returned `X-aws-ec2-metadata-token`: `instance-id`, `instance-type`,
  `placement/region`, `placement/availability-zone`, `local-ipv4`, `ami-id`,
  `iam/security-credentials/` (the **role NAME** — see below), and
  `/latest/dynamic/instance-identity/document` for the `accountId`. Falls back to
  **IMDSv1** (no token) if v2 is refused.
- **GCP** — `GET http://metadata.google.internal/computeMetadata/v1/…` with the
  **required** header `Metadata-Flavor: Google`: `instance/id`, `instance/zone`
  (region derived), `instance/machine-type`, `project/project-id`,
  `instance/service-accounts/default/email`, `instance/network-interfaces/0/ip`.
- **Azure** — `GET http://169.254.169.254/metadata/instance?api-version=2021-02-01`
  with the **required** header `Metadata: true`: `compute.vmId`, `location`,
  `resourceGroupName`, `subscriptionId`, `vmSize`, `osType`, and the first
  private IP from the network interface list.

Detection precedence is **AWS → GCP → Azure**; the first service that responds
wins (AWS and Azure share the `169.254.169.254` address, so AWS is probed with
its token PUT / v1 marker first and a non-AWS box falls through fast). The result
is cached and refreshed on a long interval (`CLOUD_METADATA_REFRESH_SECS`,
default `3600`, minimum `300`) since instance identity is stable but the IAM
role / tags can rotate.

**Credential safety (role name only).** For AWS the agent reads **only the IAM
role NAME** from the `iam/security-credentials/` listing — it **never** descends
into `iam/security-credentials/<role>`, which would return the temporary
`AccessKeyId` / `SecretAccessKey` / `Token`. As defense-in-depth the normalized
context is scrubbed of any field whose name looks credential-shaped, and the
server re-sanitizes the reported object (whitelist + secret-key drop) before
storing it — so a temporary credential can never leak into an event, the
inventory, or the agent record even if a client tried to send it.

**IMDSv1 misconfig check.** On AWS, if the metadata service is reachable
**without** a session token (a tokenless GET of `instance-id` succeeds), the
agent emits a `cloud-posture` / `cloud` finding: **IMDSv1 is still enabled** — an
SSRF on the instance could reach IMDS and, if a role is attached, steal its
credentials. Remediation: set `HttpTokens=required` (IMDSv2-only). Severity is
`error` when a role is attached, `warn` otherwise. The finding is emitted **once
per boot** (and again only if it changes). We report only what is actually
observable from inside the instance — the IMDS **hop-limit** is not reliably
discernible from the guest, so it is **not** fabricated.

**Fast-fail on non-cloud.** On bare metal / on-prem / a laptop, the link-local
address is unreachable or refuses, every probe fails within its short timeout
(measured **sub-second** end-to-end), and `collect()` resolves with `cloud=null`:
no enrichment, no findings, no delay — the agent is entirely unaffected.

`enableCloudMetadata` and `cloudMetadataRefreshSecs` are remote-config pushable,
so a fleet can be switched on centrally.

---

### Active Response (server-commanded actions)

`exsiem-actions.js` lets an analyst (or a SOAR playbook) in the SIEM tell this
agent to take a privileged containment action on the endpoint. **It is off by
default (`enableActiveResponse`), and the agent must run as root/Administrator
to execute the commands.** When enabled, the agent polls
`GET /api/agents/actions/pending` every `actionPollSecs` (default 30s, min 10s),
executes each action, reports the outcome to
`POST /api/agents/actions/:id/result`, and emits one `active-response` audit
event per action.

**Supported actions and the exact commands run:**

| Action | Linux | Windows |
|---|---|---|
| `block_ip` | `iptables -I INPUT -s <ip> -j DROP` + `-I OUTPUT -d <ip> -j DROP` (+ best-effort `conntrack -D`) | `netsh advfirewall firewall add rule … action=block remoteip=<ip>` (in + out) |
| `unblock_ip` | `iptables -D INPUT/-D OUTPUT …` | `netsh advfirewall firewall delete rule name="ExSIEM Block <ip>"` |
| `kill_process` | `kill -9 <pid>` or `pkill -9 -x <name>` | `taskkill /F /PID <pid>` or `taskkill /F /IM <name>` |
| `disable_user` | `usermod -L <u>` + `usermod --expiredate 1 <u>` | `net user <u> /active:no` |
| `isolate_host` | snapshots the current ruleset with `iptables-save` **and** `ip6tables-save`, then a default-drop policy in both families that permits only the SIEM link, DNS, DHCP/DHCPv6, ICMPv6 neighbour discovery, loopback and established connections. A host without `ip6tables` is isolated for IPv4 only and the result says so (`warnings`). Idempotent: an isolate while already isolated re-applies the ruleset and **keeps** the original snapshot. | `netsh advfirewall export` snapshot, then `blockinbound,blockoutbound` + allow rules for SIEM/DNS/DHCP; a repeat keeps the export and re-creates the `ExSIEM Isolate` rules without duplicates |
| `unisolate_host` | `iptables-restore` / `ip6tables-restore` from the snapshots, which are then removed. Fails explicitly if there is no snapshot (the host is not isolated by this agent). | `netsh advfirewall import` the snapshot, then remove it |

`disable_user` and isolation are **reversible-ish**: `disable_user` locks and
expires the account (re-enable with `usermod -U` / `net user … /active:yes`);
isolation restores the exact ruleset snapshotted at isolate time. Actions are
**not** auto-reverted on agent shutdown — they are deliberate containment.

**Trust model.** The agent authenticates every request with its Bearer API key
over TLS. Each action also carries an Ed25519 signature under the server's
agent signing key that **the agent verifies locally** against the
`serverSigningKey` it pins (see *Signed self-upgrade* for how the key arrives
and why it never changes remotely), and `signature`, an HMAC the agent does not
hold the key for, which the *server* re-verifies when the result is reported
(tamper of the row between enqueue and completion). The Ed25519 signature the
agent requires is **version 2** (`sigEd25519V2`, see *Command signatures v2*
below): it binds the action's **own id**, the agent's id, the type, the params
and a signed `expiresAt`, so a captured action cannot be replayed under another
id, at another endpoint, with other params or after it expires. With a key
pinned, an action without a valid v2 signature — unsigned, v1-only, tampered,
signed by another key, for another agent, or expired — is refused **before**
the permission check and reported as a failed result (`refused: …`) that the
server records. Every action that passes is recorded by id in
`agent-executed-actions.json` (in the agent's working directory) **before** it
runs, and the same id is never run twice — a restart included; a redelivery
(say, after a lost result report) gets the first run's outcome re-reported
instead. With no key pinned yet the agent says so once and accepts actions on
the authenticated channel alone, as before (the run-once ledger still applies).
In every case it validates the action **structure** —
an allowlisted `actionType`, well-formed params, not past its TTL — plus a hard
set of **guardrails**:

- **kill_process** — never PID 0/1, never a kernel thread, never the agent's own
  PID, never the agent's own process by name.
- **disable_user** — never `root`/`Administrator`/`SYSTEM` (or other built-in
  service accounts), never the agent's own service account.
- **block_ip** — never loopback, never the SIEM server IP, never the default
  gateway, never one of this host's own addresses (any of which would cut the
  host or the agent off).
- **isolate_host** — refused outright if the SIEM server IP can't be determined;
  the restrictive policy explicitly allowlists the SIEM `ip:port`, DNS and DHCP
  so isolation never severs the SIEM link, and the prior policy is snapshotted so
  `unisolate_host` can restore it.
- **No shell, ever.** Every action runs as an argv array (`execFileSync`); the
  agent never hands a username, process name or address to `/bin/sh` or
  `cmd.exe`. Names are limited to `A–Z a–z 0–9 . _ @ -` (plus a trailing `$`
  for Windows machine accounts): a backslash or any shell metacharacter is
  refused before anything runs, and the name compared against the
  protected-account list is byte-for-byte the name `usermod`/`pkill` receive.
- **`block_ip` of an IPv6 address uses `ip6tables`**; if it is not installed the
  action fails and names the tool rather than reporting a block that did not
  happen.
- **Upgrading from an agent older than this change:** the old `unisolate_host`
  left `agent-isolation-snapshot.rules` in the agent's working directory. If
  that file exists on a host that is *not* isolated, delete it once — otherwise
  the next `isolate_host` treats the host as already isolated and keeps that
  stale file as its restore target.

Every action is fully wrapped: a failed command reports status `failed` with the
error (stdout/stderr/exitCode/message), and an executor bug or a thrown `exec`
still reports `failed` — a failed action **never** crashes the poll loop.
Server-side, a periodic sweep marks any `pending`/`sent` action past its TTL as
`expired`, so a long-offline endpoint never wakes up and runs a stale command.

The **Response** button appears on an agent card in the SIEM's Agents page only
for admins and only once the agent reports the `active-response` capability; each
action requires a free-text **reason** that is stored for audit, viewable in the
per-agent **History** dialog.

---

**remove_persistence** takes the `{surface, id}` the agent itself reported and
acts only on an entry it can still see. For systemd it runs `systemctl disable
--now` (never deletes the unit file) **and refuses** any unit whose file lives
under `/lib/systemd`, `/usr/lib/systemd`, `/usr/local/lib/systemd` or
`/run/systemd` (the distribution's units, not an attacker's — those go under
`/etc/systemd/system`), and any unit the host boots, logs in, reaches the
network or reports with (`sshd`, `systemd-*`, `dbus*`, `network*`/NetworkManager,
`cron*`, `getty@*`, `polkit`, `udev`, rsyslog/journald, auditd, the firewall
services, display managers, `exsiem*`, …). The refusal is a failed result that
says why; nothing runs. A crontab entry is matched by re-parsing the file with
the same parser that produced the record (so `/etc/crontab`, `/etc/cron.d/*`
and tab-separated lines match), and the whole-file backup under
`<install dir>/quarantine/persistence/` is written only when exactly one line
matches.

#### Command signatures v2 — upgrade notes

Up to agent 1.29.7, the Ed25519 signature on an action or a live query
(`sigEd25519`, now called **v1**) covered `agentId | type | sorted params |
createdAt | ttlSecs` and **not the command's id**. A signed command captured once
could be presented again under another id inside its TTL — run a second time,
or have its result reported against a different action — and still verify.

**v2** (`sigEd25519V2`, beside a new `expiresAt` field) signs
`"exsiem-agent-command-v2\n"` followed by the canonical JSON (keys sorted at
every depth, no whitespace) of
`{kind, id, agentId, type, params, createdAt, ttlSecs, expiresAt}`, with
`kind` = `action` or `query` and both times as integer milliseconds.
`server/agentCommandSigning.ts` signs it; `verifyCommandV2` in
`agent/exsiem-actions.js` checks it. The agent also caps the expiry at
createdAt + 1 h whatever the server signed, refuses a command dated more than
5 minutes ahead, and keeps every id it has run (actions in
`agent-executed-actions.json`, live queries in `agent-executed-queries.json`)
until that id could no longer pass the expiry check. If that file cannot be
written the agent says so once and still refuses a repeat while it runs, but
the protection does not then survive a restart.

**Rollout.**

1. **Upgrade the server first.** It sends v1 *and* v2 on every pending action
   and live query. Agents already installed read only `sigEd25519` and ignore
   the new fields, so they keep running actions exactly as before — and keep
   the old weakness until they are upgraded.
2. **Then upgrade the agents** (*Updating an agent from the console*, or
   reinstall). An upgraded agent with a pinned key **requires v2** and never
   falls back to v1: a v1-only command is refused with
   `refused: … carries only a version-1 signature … upgrade the server`. So an
   upgraded agent pointed at a server older than this change cannot run
   actions or live queries until the server is upgraded — that refusal is the
   point, not a fault.
3. There is no switch to stop sending v1. It is harmless to an upgraded agent
   (which ignores it) and is what keeps an older one working; it goes away
   when no agent older than this change remains supported.

Agents downloaded as built files from the public release repository are the
same code; an agent in the field runs whatever version it was installed or
last upgraded to, so check the **Agent version** column before relying on v2.

### Live Query (osquery-style on-demand interrogation)

`exsiem-livequery.js` lets an analyst ask a live endpoint a **one-shot READ-ONLY
question** and get an answer back within one poll interval — without waiting for
the next scheduled scan (processes, live connections, listening ports, a file +
its sha256, an installed package, …). It is a top IR capability, and it is
**off by default (`enableLiveQuery`).** When enabled, the agent advertises the
`live-query` capability, polls `GET /api/agents/queries/pending` every
`queryPollSecs` (default 30s, min 10s), executes each query, reports the answer
rows to `POST /api/agents/queries/:id/result`, and emits one `live-query`
audit event (`category: agent-audit`) per query. It **reuses the agent's
existing collectors** (`listProcesses`, the netmon connection enumeration, the
inventory ports/users/packages collectors, and the FIM `sha256` hasher) — no
collection logic is duplicated.

**Allowlisted query types (READ-ONLY — this is the safety boundary):**

| Query type | Params | Returns (rows of flat objects) |
|---|---|---|
| `processes` | — | `{pid, cmd}` for each running process |
| `connections` | — | live connections via netmon: `{proto, localIp, localPort, remoteIp, remotePort, state, direction, pid, process}` |
| `listening_ports` | — | `{port, protocol}` for each bound listener |
| `users` | — | local accounts: `{name, uid?, isAdmin}` |
| `installed_package` | `{name}` | `{name, version, present}` (exact match, else fuzzy; `{name, present:false}` if absent) |
| `file` | `{path}` | `{path, exists, isFile, size, mtime, mode, sha256}` (sha256 skipped with a note for files over the byte cap) |
| `find_file` | `{dir, namePattern}` | matching `{path, size, mtime}` — bounded depth, match count and time budget |
| `service_status` | `{name}` | `{name, state, running}` (Linux `systemctl is-active`, Windows `sc query`, macOS `launchctl`) |
| `kernel_modules` | — | loaded modules: `{name, size, instances, usedBy}` (Linux `/proc/modules`) |

**Trust model + read-only boundary.** Same anchor as Active Response: the
agent authenticates every request to the SIEM with its Bearer API key over TLS.
Each query then carries the version-2 Ed25519 signature (`sigEd25519V2`, see
*Command signatures v2* above), which **the agent verifies locally** against
the `serverSigningKey` it pins, bound to the query's **own id**, its **own**
agent id and a signed expiry — so with a key pinned, a query that is unsigned,
v1-only, signed by another key, signed for another endpoint or another query
id, expired, or altered in flight is refused **before any collector runs** and
reported as a failed result (`refused: …`) the server records; and an
HMAC-SHA256 `signature` the server computed with a secret the agent does not
hold, which the *server* re-verifies on the result callback (tamper/replay
detection of the stored row). With no key pinned yet the agent says so once and
the previous rule stands. In every case it enforces the query **structure** (an
allowlisted `queryType`, well-formed params, not past TTL) and a **read-only
allowlist**: each `queryType` maps to exactly ONE fixed collector. There is
**no arbitrary command execution**, no shell interpolation of a caller-supplied
command, and no writes. A `queryType` outside the allowlist is refused.

**Bounds & honest limits.** Rows are capped (default 5000) with a per-query
wall-clock budget; `file` only hashes files up to a byte cap (larger files
report their size with a `null` sha256 and a note); `find_file` is bounded by
depth, match count and time. The server also bounds the reported result (row
count + serialized bytes) as defence in depth, truncating oversized answers with
a note. It is **async / poll-based** — the answer arrives within one
`queryPollSecs` interval, not instantly — and **read-only by design** (use
Active Response for anything that changes state). Every query is fully wrapped: a
failing query reports status `failed` with the error and **never** crashes the
poll loop, and a periodic server sweep marks any `pending`/`sent` query past its
TTL as `expired`.

The **Live Query** button appears on an agent card in the SIEM's Agents page
only for admins and only once the agent reports the `live-query` capability; the
result rows render in a table and the per-agent query history (status, row count,
timestamp) is shown alongside.

**Fleet-wide broadcast (same allowlist, one aggregated answer).** The SIEM's
**Fleet Query** page (admins only) lets an analyst ask the SAME read-only
question of MANY agents at once — all active agents, a group, or a hand-picked
set — to answer "which of my hosts has this file / this process / a connection
to this IP?". This requires **no agent-side changes**: the server fans a
broadcast out into N individually-signed per-agent queries that arrive through
the exact `GET /api/agents/queries/pending` / `POST
/api/agents/queries/:id/result` path each agent already serves. The **same
read-only allowlist, HMAC signing, and TTL** apply per query, and answers
aggregate as agents report — the page shows a per-host result table and a
rollup (X/Y agents answered, how many hosts matched). A fan-out cap bounds how
many endpoints one broadcast can touch.

---

## Installation

### Easiest: download a ready-to-run installer from the SIEM

In ExSIEM, open **Agents**, create (or pick) an agent, and click **Install**.
Choose your OS (Windows / Linux / Debian-Ubuntu / macOS / Docker) and download
the generated installer — it already has this agent's server URL and API key
baked in, so you just run it:

- **Windows**: `powershell -ExecutionPolicy Bypass -File exsiem-agent-install-windows.ps1` (elevated) — registers a startup scheduled task.
- **Linux**: `sudo bash exsiem-agent-install-linux.sh` — installs a systemd service.
- **Debian/Ubuntu**: `sudo dpkg -i exsiem-agent.deb` (or `sudo apt install ./exsiem-agent.deb`) — installs + starts a systemd service.
- **macOS**: double-click `exsiem-agent-install-macos.command` — installs a launchd daemon.
- **Docker**: `docker compose up -d` with the downloaded `docker-compose.yml`.

All installers require **Node.js 18+** on the target (the scripts check for it;
the `.deb` declares it as a dependency). The companion modules
(`exsiem-sca.js`, `exsiem-inventory.js`, `exsiem-spool.js`,
`exsiem-rootcheck.js`, `exsiem-whodata.js`, `exsiem-regfim.js`,
`exsiem-predetect.js`, `exsiem-netmon.js`, `exsiem-container.js`) are
fetched/installed alongside `exsiem-agent.js` automatically. The installer contains the agent's API key — treat it as a
secret.

The Linux and macOS scripts run as root, so they adopt a Node already on `PATH`
only when root alone controls it — the binary, every link on the way to it and
every directory above them root-owned and not group/world-writable — and they
decide that **before running it** (a `node` in a user-writable directory is
never executed, not even for `node -v`). Otherwise they install a private copy,
and only one they can verify against `SHASUMS256.txt`: a host with no SHA-256
tool at all (`sha256sum`, `shasum` or `openssl`) gets a clear refusal instead of
an unverified runtime.

Every installer announces its steps as it runs — the machine check, the
connection check (before anything is written), the Node runtime, each agent file
as it downloads, what it writes, and whether the service actually started — and
appends the same lines to `install.log` beside the agent. If it looks stuck, the
last line says what it is waiting on.

The manual steps below do the same thing by hand if you prefer.

### Linux (with pm2)

```bash
# Install Node.js 18+ if needed
curl -fsSL https://deb.nodesource.com/setup_18.x | sudo -E bash -
sudo apt-get install -y nodejs

# Create agent directory
sudo mkdir -p /opt/exsiem-agent
cd /opt/exsiem-agent

# Download the agent
sudo wget -O exsiem-agent.js https://your-exsiem-server/downloads/agent/exsiem-agent.js

# Configure
sudo tee agent-config.json > /dev/null <<'EOF'
{
  "url": "https://siem.company.com",
  "apiKey": "YOUR_API_KEY_HERE",
  "intervalSecs": 30,
  "logSources": ["/var/log/syslog", "/var/log/auth.log"]
}
EOF

# Install pm2 globally
sudo npm install -g pm2

# Start the agent
sudo pm2 start exsiem-agent.js --name exsiem-agent

# Save pm2 configuration and enable on boot
sudo pm2 save
sudo pm2 startup

# Check status
sudo pm2 status exsiem-agent
sudo pm2 logs exsiem-agent
```

### Linux (with systemd)

```bash
# Create the agent directory and download (same as above)
sudo mkdir -p /opt/exsiem-agent
cd /opt/exsiem-agent
sudo wget -O exsiem-agent.js https://your-exsiem-server/downloads/agent/exsiem-agent.js
# The stable bootstrap the unit below runs (rolls back an upgrade that cannot load)
sudo wget -O exsiem-boot.js https://your-exsiem-server/downloads/agent/exsiem-boot.js

# Create config
sudo tee /opt/exsiem-agent/agent-config.json > /dev/null <<'EOF'
{
  "url": "https://siem.company.com",
  "apiKey": "YOUR_API_KEY_HERE"
}
EOF

# Create systemd service unit
sudo tee /etc/systemd/system/exsiem-agent.service > /dev/null <<'EOF'
[Unit]
Description=ExSIEM Endpoint Agent
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/exsiem-agent
# exsiem-boot.js (downloaded beside exsiem-agent.js) loads the runtime and rolls
# back an upgrade whose runtime cannot load; running exsiem-agent.js directly
# also works, without that protection.
ExecStart=/usr/bin/node /opt/exsiem-agent/exsiem-boot.js
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=exsiem-agent

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable exsiem-agent
sudo systemctl start exsiem-agent

# Check status
sudo systemctl status exsiem-agent
sudo journalctl -u exsiem-agent -f
```

### Windows

The Security-log logon feed (4624/4625/4634) reads in pages of 500 records
with a 16 MB buffer; a burst larger than a page drains over the following
polls, and if the poll fails outright the agent sends an `agent-health` event
(`Windows Security log poll failed`) and another when it recovers, instead of
silently stopping.

PowerShell script-block logging (event 4104 on
`Microsoft-Windows-PowerShell/Operational`, a default channel) is reassembled:
Windows splits a block larger than a page across several 4104 records sharing a
`ScriptBlockId`. When every part is in one poll they ship as one event;
otherwise each part ships with its id and `MessageNumber/MessageTotal` so an
analyst can join them. The script text is kept up to 8 KB and the message stays
under the 4 KB a server rule reads; a multi-part block with no script file
behind it raises the *PowerShell In-Memory Script Block Spanning Multiple
Parts* rule.

WMI event subscriptions (T1546.003) are enumerated with the other persistence
surfaces: `root\subscription` `__EventFilter`, `CommandLineEventConsumer`,
`ActiveScriptEventConsumer` and `__FilterToConsumerBinding`, read with one
`Get-CimInstance` call (never the deprecated `wmic`). Each binding is one
autorun — the consumer's command plus the filter's trigger query — and a
consumer staged without a binding is reported on its own. Baselined and diffed
like scheduled tasks, services and Run keys.

```powershell
# Create agent directory
New-Item -ItemType Directory -Force -Path "C:\ExSIEM-Agent"
Set-Location "C:\ExSIEM-Agent"

# Download the agent (replace URL with your ExSIEM server)
Invoke-WebRequest -Uri "https://siem.company.com/downloads/agent/exsiem-agent.js" -OutFile "exsiem-agent.js"

# Create config file
@"
{
  "url": "https://siem.company.com",
  "apiKey": "YOUR_API_KEY_HERE",
  "intervalSecs": 30
}
"@ | Set-Content -Path "agent-config.json" -Encoding UTF8

# Run manually (for testing)
node exsiem-agent.js
```

#### Install as Windows Service (using node-windows)

```powershell
# Install node-windows
npm install -g node-windows

# Create install script: install-service.js
@"
const Service = require('node-windows').Service;
const svc = new Service({
  name: 'ExSIEM Agent',
  description: 'ExSIEM Endpoint Security Agent',
  script: 'C:\\ExSIEM-Agent\\exsiem-agent.js',
  workingDirectory: 'C:\\ExSIEM-Agent',
  env: [
    { name: 'EXSIEM_URL', value: 'https://siem.company.com' },
    { name: 'EXSIEM_API_KEY', value: 'YOUR_API_KEY_HERE' }
  ]
});
svc.on('install', () => svc.start());
svc.install();
"@ | Set-Content -Path "install-service.js" -Encoding UTF8

node install-service.js

# Verify the service
Get-Service "ExSIEM Agent"
```

### macOS

```bash
# Install Node.js 18+ via Homebrew
brew install node@18

# Create agent directory
sudo mkdir -p /opt/exsiem-agent
cd /opt/exsiem-agent
sudo curl -o exsiem-agent.js https://siem.company.com/downloads/agent/exsiem-agent.js

# Configure
sudo tee agent-config.json > /dev/null <<'EOF'
{
  "url": "https://siem.company.com",
  "apiKey": "YOUR_API_KEY_HERE",
  "intervalSecs": 30
}
EOF

# Install pm2 and start
sudo npm install -g pm2
sudo pm2 start exsiem-agent.js --name exsiem-agent
sudo pm2 save
sudo pm2 startup
```

### Docker

```bash
docker run -d \
  --name exsiem-agent \
  --restart unless-stopped \
  --net host \
  -e EXSIEM_URL=https://siem.company.com \
  -e EXSIEM_API_KEY=YOUR_API_KEY_HERE \
  -e AGENT_HOSTNAME=$(hostname) \
  -v /var/log:/var/log:ro \
  node:18-alpine \
  sh -c "wget -q -O /agent.js https://siem.company.com/downloads/agent/exsiem-agent.js && node /agent.js"
```

Or with a custom config file:

```bash
# Create config
mkdir -p /etc/exsiem-agent
cat > /etc/exsiem-agent/agent-config.json <<'EOF'
{
  "url": "https://siem.company.com",
  "apiKey": "YOUR_API_KEY_HERE",
  "logSources": ["/var/log/syslog"]
}
EOF

docker run -d \
  --name exsiem-agent \
  --restart unless-stopped \
  --net host \
  -v /var/log:/var/log:ro \
  -v /etc/exsiem-agent:/app:ro \
  -w /app \
  node:18-alpine \
  sh -c "wget -q -O /agent.js https://siem.company.com/downloads/agent/exsiem-agent.js && node /agent.js"
```

---

## Uninstallation

### Linux (pm2)
```bash
sudo pm2 stop exsiem-agent
sudo pm2 delete exsiem-agent
sudo rm -rf /opt/exsiem-agent
```

### Linux (systemd)
```bash
sudo systemctl stop exsiem-agent
sudo systemctl disable exsiem-agent
sudo rm /etc/systemd/system/exsiem-agent.service
sudo systemctl daemon-reload
sudo rm -rf /opt/exsiem-agent
```

### Windows
```powershell
# If installed as a service
node C:\ExSIEM-Agent\uninstall-service.js
Remove-Item -Recurse -Force "C:\ExSIEM-Agent"
```

---

## Agent console

Every agent serves a small page for the person debugging it, on its own
loopback address — and the same overview in a terminal, for a server with no
browser.

| Where | Open it |
|---|---|
| Linux, macOS | `sudo exsiem-console` prints the page's address (with its key). From a workstation: `ssh -L 8765:127.0.0.1:<port> you@host`, then open `http://127.0.0.1:8765/#t=<key>`. |
| Windows | `ExSIEMAgent.exe --agent-console` (asks for Administrator), or **Agent console** in the notification-area icon's menu. It opens your browser and puts the address on the clipboard. |
| Anywhere, as root / Administrator | `node <install dir>/exsiem-console.js` — the command the two above run (`EXSIEM_INSTALL_DIR` points it at another install). |

What the page shows, refreshed every five seconds:

- **Overview** — connected to ExSIEM or not, and why (the last answer, the last
  failure), the agent id, events sent, waiting, spooled to disk and dropped,
  delivery time, the last error, memory, the version of the central configuration
  in force.
- **Modules** — every module and what it is doing, with the source it runs
  from (auditd or `/proc`, iptables or ufw, …): the same lines as the startup banner.
- **Settings** — every setting in force and where it came from: **ExSIEM**
  (the signed central configuration), **agent-config.json**, **environment** or
  **default**. Read-only: a central setting is changed in ExSIEM (Agents →
  Configure), a local one in `agent-config.json`. A setting whose name says it
  is a secret (key, token, secret, password, certificate) shows only as `(set)`.
- **Log** — the agent's last 1,000 log lines, filterable, scrubbed of every
  secret value before they are kept.
- **Debug tools** — contact ExSIEM now (one heartbeat, no retries, with the
  time it took or the exact error and the egress path), pull the central
  configuration, deliver the queue now, run the inventory, configuration
  assessment or rootcheck now (when that module is on), and **detailed delivery
  logging**: every batch, heartbeat and replay logged with its timing, turning
  itself off after 30 minutes. Each tool is written to the agent's log.

The same from a terminal:

```
sudo exsiem-console status          connection, counters, every module (exit 1 when not connected)
sudo exsiem-console settings        each setting, its source and value
sudo exsiem-console logs 200        the last 200 log lines
sudo exsiem-console test            contact ExSIEM now
sudo exsiem-console run pull-config | flush | inventory | sca | rootcheck
sudo exsiem-console debug on        detailed delivery logging for 30 minutes
```

**Who can open it.** The agent writes `console.json` beside `agent-config.json`
on every start: the port and a fresh 256-bit key, mode `0600` (root only) on
Linux and macOS, and on Windows in the install directory only SYSTEM and
Administrators can read. Every API call carries the key in an `Authorization`
header — never a cookie, so another web page cannot make your browser send it —
and the page takes it from the address's `#fragment`, which a browser sends
nowhere, then removes it from the address bar. Twenty wrong keys in a minute
lock the console for a minute. The file is removed when the agent stops.

**Where it listens.** `127.0.0.1` only, on a port the kernel chooses
(`localConsolePort` / `LOCAL_CONSOLE_PORT` names one instead). It answers only
requests whose `Host` is a loopback name (`127.0.0.1`, `localhost`, `[::1]`, any
port), so a web page that points its own domain at `127.0.0.1` is refused; a
request from another origin is refused; the page is served with a strict
Content-Security-Policy and loads nothing from the internet.

**What it cannot do.** Change a setting, run a command you type, or show a
secret. On by default; `enableLocalConsole: false` in `agent-config.json` (or
`ENABLE_LOCAL_CONSOLE=false`) turns it off. It is local-only: ExSIEM can never
turn it on or move it.

## Troubleshooting

**First: the agent console.** `sudo exsiem-console status` (Windows:
`ExSIEMAgent.exe --agent-console`) says whether the agent is talking to ExSIEM
and why not, and `sudo exsiem-console test` tries once, now, and prints the
exact error. See [Agent console](#agent-console).

**Agent won't start**
- Check Node.js version: `node --version` (must be 18+)
- Verify `EXSIEM_URL` and `EXSIEM_API_KEY` are set correctly
- Test connectivity: `curl https://siem.company.com/api/health`

**Logs not appearing in ExSIEM**
- Check agent output for `[HTTP]` errors
- Ensure the API key is valid and has write permissions
- Check ExSIEM's log ingest API: `POST /api/agents/logs`

**High memory usage**
- Reduce `LOG_SOURCES` to fewer files
- Set `ENABLE_PROCESS_MONITOR=false` if process scanning is slow
- Increase `AGENT_INTERVAL` to reduce collection frequency

**Syslog not forwarding**
- Set `ENABLE_SYSLOG=true`
- On Linux, UDP port 514 requires root or `CAP_NET_BIND_SERVICE`
- Use port 5514 as an alternative and configure senders accordingly

**Windows: system facts (processes, disk, CPU) and wmic**
- The agent no longer depends on `wmic`, which is deprecated and absent from Windows 11 24H2 and Windows Server 2025. The process list and the fixed-disk usage come from PowerShell's `Get-CimInstance` (`Win32_Process`, `Win32_LogicalDisk`), with `wmic` as the fallback on an older build where PowerShell is blocked; CPU load is read from the process's own tick counters and starts no process at all.
- When neither source answers, the fact is reported as unknown (0%, or an empty process list) and the agent prints one `[winsys]` line per fact per boot on stderr naming both failures — it is never skipped silently. An empty process list also silences the process monitor and the SCA `p:` rules, so treat that line as an alert.
- Windows Event Log collection requires the agent to run as Administrator.

---

## Security Notes

- The agent **verifies the SIEM's TLS certificate by default** (`rejectUnauthorized: true` against the system CA store). No configuration is needed for a publicly-trusted certificate. For a **self-signed** SIEM, pin the leaf certificate with `serverFingerprint` (recommended) or trust a private CA with `serverCaPath` — either verifies server identity without weakening TLS. Verification is **only** disabled by an explicit opt-out, `TLS_INSECURE_SKIP_VERIFY=true` (config `tlsInsecure`), which logs a prominent one-time security warning and is intended for lab use only — never production.
- The API key is stored in plain text in `agent-config.json`. Protect this file with `chmod 600 /opt/exsiem-agent/agent-config.json`.
- On Linux, running as `root` is required to read `/var/log/auth.log`. Consider creating a dedicated `exsiem` user with read permissions to log files only.
- Process monitoring on Linux reads `ps` output. No kernel modules or elevated privileges are required beyond what `ps` needs.
