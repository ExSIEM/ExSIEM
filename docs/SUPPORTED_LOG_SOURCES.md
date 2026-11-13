# ExSIEM Supported Log Sources

ExSIEM ships **3,891 parser implementations** (`server/logParsers.ts`) with
auto-detection. Send any log via syslog, HTTP API, or file upload — ExSIEM
identifies the format and normalizes it automatically. **This document catalogs the
major vendor families** as a curated, human-readable reference; the table below is a
highlighted subset, **not** the full parser list.

> **Parser counts, defined** (these measure different things — see SOC audit F-12):
> - **Parser implementations:** ~3,856 `parseXxx` functions in `server/logParsers.ts`
>   (the number in the README headline and the `## Log Parser Coverage` section).
> - **Documented vendor families:** the curated table in this file (a readable subset
>   of the most common vendors/formats, not every implementation).
> - **Completeness cases:** 195 canonical-field assertions in
>   `tests/parser-completeness.test.ts`.
> - **Real-data corpus lines:** 397 authentic vendor log lines in
>   `tests/fixtures/parser-corpus/` (`tests/parser-corpus.test.ts`).
>
> The README implementation count is verified against the source in CI
> (`tests/parser-count-consistency.test.ts`) so the headline can never overstate the
> real number.

## How It Works

ExSIEM's parser engine tries its parsers in priority order against each log line. The first parser that matches wins. Every parsed log includes a `parserUsed` field showing which parser was applied. Unknown formats get best-effort keyword-based level detection and fall through to the raw fallback.

**Ingestion methods:** Syslog UDP/TCP (port 5514), HTTP API (`POST /api/agents/logs`), universal HTTP/HEC collector (`POST /services/collector[/event|/raw]`, below), file upload (web UI), FluentBit agent, BindPlane agent.

## Universal HTTP/HEC Collector

`POST /services/collector/event`, `/services/collector/raw`, and the bare
`/services/collector` (also mounted under `/api/hec/…`) accept **any** body and
run it through the parser universe — the endpoint chosen does not restrict the
format:

- **Splunk HEC envelopes** — a single `{"event": …}` object, a JSON array, or
  Splunk's real-world *concatenated* objects stream. Anything already speaking
  HEC (Fluentd/Fluent Bit `splunk_hec`, Vector, OTel's Splunk HEC exporter,
  Docker's Splunk logging driver) ships to ExSIEM by changing only the URL.
- **Bare JSON / NDJSON** that is not a HEC envelope (appliance webhooks, a
  PAN-OS/Panorama HTTP server profile's JSON payload format) — each object is
  the event itself; nothing is rejected for lacking an `event` wrapper.
- **Line-oriented text** — PAN-OS CSV (every record type), CEF, LEEF, syslog,
  or plain text: one event per line, format auto-detected per line.

**Auth:** `Authorization: Splunk <token>` (Bearer and Basic-password also
accepted), `X-Api-Key: <token>`, or `?token=<token>` for devices that cannot
set headers (prefer a header — query strings can land in access logs). The
token is an ExSIEM API key with the `write:logs` scope, or an agent token.

**Sending PAN-OS logs straight from a firewall or Panorama** (no forwarder):
create an HTTP(S) server profile (Device → Server Profiles → HTTP) pointed at
`https://<exsiem>/services/collector/raw`, method POST, with an
`Authorization: Splunk <api-key>` header, and select the default (CSV) payload
format for each log type — or keep forwarding CSV syslog to port 5514; both
paths land in the same parser.

---

## Standards & Protocols

| # | Format | Protocol | Vendors / Products | Event Format | Auto-Detected |
|---|--------|----------|-------------------|--------------|---------------|
| 1 | **CEF** (Common Event Format) | Syslog, HTTP | ArcSight, McAfee, Symantec, Imperva, F5 ASM, FireEye, Trend Micro, many SIEMs | `CEF:0\|Vendor\|Product\|...\|Extension` | Yes — `CEF:` prefix |
| 2 | **LEEF** (Log Event Extended Format) | Syslog, HTTP | IBM QRadar, Check Point, CrowdStrike, Aruba ClearPass, ESET | `LEEF:1.0\|Vendor\|Product\|...\|Extension` | Yes — `LEEF:` prefix |
| 3 | **Syslog RFC 5424** | Syslog | rsyslog, syslog-ng, systemd-journal, all modern syslog | `<PRI>VERSION TIMESTAMP HOSTNAME APP PROCID MSGID [SD] MSG` | Yes — `<PRI>VERSION` pattern |
| 4 | **Syslog RFC 3164** | Syslog | Traditional BSD syslog, older devices, Cisco, Fortinet | `<PRI>Mon DD HH:MM:SS HOSTNAME TAG: MSG` | Yes — `<PRI>Mon` pattern |

## Operating Systems

| # | Format | Protocol | Versions | Events Parsed | Auto-Detected |
|---|--------|----------|----------|---------------|---------------|
| 5 | **Linux auth.log / secure** | Syslog, file | All Linux (Ubuntu, RHEL, Debian, SUSE, etc.) | PAM, sshd, sudo, su, useradd, usermod, passwd, login failures | Yes — BSD syslog pattern |
| 6 | **Linux auditd** | Syslog, file | All Linux with audit framework | USER_AUTH, USER_LOGIN, EXECVE, SYSCALL, AVC, SELINUX_ERR, ANOM_* | Yes — `type=WORD msg=audit()` |
| 7 | **Windows Event Log** | Syslog, file, WinCollect | Windows Server 2008+, Windows 10/11 | 30+ EventIDs mapped: 4624/4625 (login), 4720/4726 (account), 4732 (group), 4688 (process), 4697/7045 (service), 1102 (log clear), 5140/5145 (file access) | Yes — `EventID:` or `<EventID>` |

## Firewalls & Network Security

| # | Format | Protocol | Versions | Events Parsed | Auto-Detected |
|---|--------|----------|----------|---------------|---------------|
| 11 | **Palo Alto PAN-OS** | Syslog, HTTP (direct from firewall/Panorama) | PAN-OS 6.x–11.x | TRAFFIC, THREAT, SYSTEM, CONFIG, GLOBALPROTECT, USERID, HIP-MATCH, AUTHENTICATION, DECRYPTION, TUNNEL, CORRELATION, IPTAG, GTP, SCTP CSV records (quote-aware split) with full field extraction | Yes — `,<TYPE>,` CSV column + PAN-OS timestamp |
| 12 | **Cisco IOS/ASA/Firepower** | Syslog | IOS 12.x+, ASA 7.x+, FTD 5.x+ | All `%PRODUCT-SEV-MSGID:` format events. ACL deny, session build/teardown, VPN, IPS. IOS XR (`RP/0/RSP0/CPU0:… %SECURITY-SSHD-4-INFO_FAILURE : …`) and NX-OS logins, configuration sessions and AAA accounting commands | Yes — `%WORD-N-NNNN:` pattern |
| 13 | **Fortinet FortiGate** | Syslog | FortiOS 5.x–7.6 | traffic, utm, event, anomaly subtypes. Full KV extraction: srcip, dstip, action, user | Yes — `logid=\|devname=` |
| 14 | **iptables / nftables / UFW** | Syslog, file | All Linux | BLOCK, DROP, ACCEPT, REJECT with SRC, DST, DPT, PROTO extraction | Yes — `SRC=\|DST=\|DPT=\|IN=\|OUT=` |
| 30 | **Juniper SRX / JUNOS** | Syslog | JUNOS 12.x+, SRX series, MX, EX | RT_FLOW (session create/close/deny), RT_IDS, RT_UTM — both the plain form and structured-data syslog (`[junos@2636… source-address="…"]`); administration records (UI_LOGIN_EVENT, UI_COMMIT, UI_CMDLINE_READ_LINE, SSHD_LOGIN_FAILED) | Yes — `RT_FLOW\|RT_IDS\|RT_UTM` |
| 31 | **SonicWall** | Syslog | SonicOS 5.x+ | Firewall, VPN, anti-virus, IPS events. KV format: src, dst, proto, action | Yes — `id=firewall\|sslvpn` with KV fields |
| 32 | **pfSense / OPNsense** | Syslog | pfSense 2.x+, OPNsense 19.x+ | filterlog CSV: block, pass, match with full IP/port/protocol | Yes — `filterlog` prefix |
| 33 | **Sophos UTM/XG** | Syslog | UTM 9.x, XG/XGS 17.x+ | firewall, ips, web, email, authentication events. KV: srcip, dstip, action | Yes — `device=` with `srcip=` fields |
| 34 | **WatchGuard Firebox** | Syslog | Fireware OS 11.x+ | Deny, Allow, proxy events with msg_id, src_ip, dst_ip | Yes — `msg_id=\|Firebox` |
| 35 | **F5 BIG-IP** | Syslog, CEF | LTM 9.x+, ASM 10.x+, AFM 11.x+ | WAF violations, firewall events, load balancer events, management logins and failures (`pam_audit`), APM access-policy sessions (`apmd` 0149xxxx: user, client, policy result). CEF events use CEF parser. | Yes — `ASM\|AFM\|tmm\|ltm` keywords |

## IDS / IPS / NDR

| # | Format | Protocol | Versions | Events Parsed | Auto-Detected |
|---|--------|----------|----------|---------------|---------------|
| 15 | **Suricata EVE** | Syslog, file | Suricata 4.x+ | alert, dns, http, tls, flow, fileinfo event types. Full signature and severity extraction | Yes — `event_type` field in JSON |
| 16 | **Zeek/Bro** | File | Zeek 3.x+, Bro 2.x+ | conn.log, dns.log, http.log, files.log, ssl.log (TSV format) | Yes — epoch timestamp TAB-separated |
| 36 | **Snort** | Syslog, file | Snort 2.x, 3.x | Alert log format: `[**] [sid:rev] signature [**] {proto} src->dst` | Yes — `[**] [N:N:N]` pattern |

## Cloud Platforms

| # | Format | Protocol | Service | Events Parsed | Auto-Detected |
|---|--------|----------|---------|---------------|---------------|
| 17 | **AWS CloudTrail** | S3, Syslog, HTTP | IAM, EC2, S3, Lambda, all AWS services | API calls with userIdentity, eventSource, errorCode, sourceIPAddress | Yes — `eventSource + eventName` in JSON |
| 18 | **AWS VPC Flow Logs** | S3, CloudWatch | VPC | ACCEPT/REJECT with src/dst IP, ports, packets, bytes, protocol mapping | Yes — `version account eni-` prefix |
| 19 | **Azure Activity / Diagnostic** | Event Hub, HTTP | All Azure services | operationName, callerIpAddress, resultType, category | Yes — `operationName + category` in JSON |
| 20 | **GCP Cloud Audit Logs** | Pub/Sub, HTTP | All GCP services | protoPayload.methodName, authenticationInfo, requestMetadata | Yes — `protoPayload.methodName` in JSON |
| 21 | **Cloudflare** | S3, HTTP | WAF, Firewall, CDN | ClientIP, Action (block/challenge/allow), Source (waf/firewall), request details | Yes — `ClientIP + Action` in JSON |

## Endpoint / EDR

| # | Format | Protocol | Versions | Events Parsed | Auto-Detected |
|---|--------|----------|----------|---------------|---------------|
| 22 | **CrowdStrike Falcon** | Syslog, LEEF, HTTP | Falcon 5.x+ | DetectionSummaryEvent, severity, ComputerName, UserName, LocalIP; Falcon Data Replicator raw sensor events (ProcessRollup2, NetworkConnectIP4, DnsRequest, UserLogon — keyed by `event_simpleName` + `aid`) | Yes — `metadata.eventType\|DetectName` in JSON |
| 23 | **Microsoft Defender / 365** | HTTP, Syslog | Defender for Endpoint, M365 | AlertId, Severity, Title, MachineName, MachineIp, UserName | Yes — `AlertId + Severity` in JSON |
| 37 | **SentinelOne** | HTTP, Syslog | SentinelOne 2.x+ | agentDetectedAt, threatInfo, classification, agentComputerName | Yes — `agentDetectedAt + threatInfo` in JSON |
| 38 | **Carbon Black** | Syslog, HTTP | CB Response, CB Defense, Cloud | watchlist_id, alert_type, device_name, severity, device_internal_ip | Yes — `watchlist_id + device_name` in JSON |

## Identity & Authentication

| # | Format | Protocol | Versions | Events Parsed | Auto-Detected |
|---|--------|----------|----------|---------------|---------------|
| 39 | **Okta** | HTTP | Okta Identity Cloud | eventType, actor, outcome (SUCCESS/FAILURE/DENY), client.ipAddress | Yes — `eventType + actor.alternateId` in JSON |
| 40 | **Cisco Duo** | HTTP | Duo Security | Authentication result (SUCCESS/FAILURE/FRAUD), factor, access_device.ip | Yes — `result + factor + integration` in JSON |

## Web / Proxy

| # | Format | Protocol | Versions | Events Parsed | Auto-Detected |
|---|--------|----------|----------|---------------|---------------|
| 9 | **Apache / Nginx** | Syslog, file | Apache 2.x+, Nginx 1.x+ | Combined Log Format: IP, user, timestamp, method, path, status, bytes | Yes — `IP - user [date] "METHOD` pattern |
| 10 | **HAProxy** | Syslog | HAProxy 1.x+ | HTTP log format: client IP, timings, status codes, backend | Yes — `IP:port [date] backend` |
| 41 | **Zscaler** | HTTP, Syslog | ZIA, ZPA | ClientIP, action (Allowed/Blocked), url, threatname, user | Yes — `ClientIP + company` in JSON |
| 42 | **Squid Proxy** | File, Syslog | Squid 3.x+ | epoch, duration, client IP, TCP_STATUS/code, bytes, method, URL | Yes — `epoch.ms duration IP TCP_` pattern |

## Email Security

| # | Format | Protocol | Versions | Events Parsed | Auto-Detected |
|---|--------|----------|----------|---------------|---------------|
| 43 | **Microsoft Office 365** | HTTP | Exchange Online, SharePoint, Azure AD | Workload, Operation, UserId, ClientIP, ResultStatus | Yes — `Workload + Operation + UserId` in JSON |
| 49 | **M365 Message Trace (JSON)** | HTTP, File | Exchange Online (REST API, Graph API, PowerShell) | SenderAddress, RecipientAddress, Subject, Status (Delivered/Failed/Quarantined/FilteredAsSpam), FromIP, Size, MessageTraceId, MessageId, Organization | Yes — `SenderAddress + RecipientAddress + Status` in JSON |
| 50 | **M365 Message Trace (CSV)** | File | Exchange Online Enhanced/Extended reports | Same fields as JSON, parsed from CSV export. Auto-detects header layout. Supports both standard and alternate column orders. | Yes — email addresses + delivery status in CSV |
| 44 | **Proofpoint** | HTTP, Syslog | Proofpoint TAP | spamScore, phishScore, threatsInfoMap, sender, recipient, senderIP | Yes — `spamScore + phishScore` in JSON |

## Databases

| # | Format | Protocol | Versions | Events Parsed | Auto-Detected |
|---|--------|----------|----------|---------------|---------------|
| 28 | **PostgreSQL** | File, Syslog | PostgreSQL 9.x+ | LOG, ERROR, WARNING, FATAL, PANIC with user@db, statement extraction | Yes — `YYYY-MM-DD [pid] user LOG:` |
| 29 | **MySQL / MariaDB** | File | MySQL 5.x+, MariaDB 10.x+ | Slow query log, general log, error log | Yes — `# Time:` prefix |
| 45 | **Oracle Database** | File, Syslog | Oracle 11g+ | Audit trail: ACTION, DATABASE USER, CLIENT USER, SESSIONID | Yes — `ACTION : [n] 'stmt'` pattern |
| 46 | **Microsoft SQL Server** | File, Syslog | SQL Server 2012+ | Login failed, AUDIT_*, action_id events | Yes — `Login failed\|AUDIT_` patterns |
| 47 | **MongoDB** | File, HTTP | MongoDB 3.x+ | Audit log JSON: atype, param, result, users, remote IP | Yes — `atype + param + result` in JSON |

## Infrastructure

| # | Format | Protocol | Versions | Events Parsed | Auto-Detected |
|---|--------|----------|----------|---------------|---------------|
| 24 | **Docker** | File, HTTP | Docker 17.x+ | JSON log driver: log message, stream (stdout/stderr), container tag | Yes — `log + stream` fields in JSON |
| 25 | **Kubernetes** | File, HTTP | K8s 1.18+ | Structured JSON: pod, namespace, container, node, level, message | Yes — `pod + namespace` fields in JSON |
| 26 | **DNS (BIND / Unbound)** | Syslog, file | BIND 9.x+, Unbound 1.x+ | Query logs: client IP, query name, record type (A, AAAA, MX, TXT, etc.) | Yes — `query:` or `IN A/AAAA/MX` |
| 27 | **DHCP** | Syslog, file | ISC DHCPD, Windows DHCP | DHCPACK, DHCPOFFER, DHCPREQUEST, DHCPNAK with IP and MAC | Yes — `DHCPACK/OFFER/REQUEST` |
| 48 | **NetFlow / IPFIX** | Text export | Cisco, Juniper, all NetFlow-capable | nfdump text format: timestamp, duration, proto, src, dst, packets, bytes | Yes — `Date Proto SrcIP:Port -> DstIP:Port` |

---

## Ingestion Methods

| Method | Protocol | Use Case |
|--------|----------|----------|
| **Syslog** | UDP/TCP port 5514 | Real-time forwarding from network devices, servers, firewalls |
| **HTTP API** | POST `/api/agents/logs` | Agent-based collection, cloud log forwarding, custom integrations |
| **File Upload** | Web UI | Manual log analysis, forensic investigation, historical import |
| **FluentBit Agent** | POST `/api/fluentbit/logs/:agentId` | Lightweight log collection from servers and containers |
| **BindPlane Agent** | POST `/api/bindplane/logs/:agentId` | Observability pipeline integration |

## Adding Custom Parsers

ExSIEM's parser library is extensible. To add a new parser:

1. Add a `parseMyFormat(line: string): NormalizedLog | null` function to `server/logParsers.ts`
2. Add detection logic to the `parseLogLine()` master parser
3. Add an entry to `PARSER_REGISTRY` for documentation
4. Add test cases to `tests/smoke.test.ts`

All parsers must return `null` if the line doesn't match their format, and include `parserUsed: "myformat"` when they do match.

---

## API

```
GET /api/parsers
```

Returns the full parser registry with format names, vendors, and detection patterns.

## McAfee / Trellix (Full Suite)

| # | Format | Protocol | Products | Events Parsed | Auto-Detected |
|---|--------|----------|----------|---------------|---------------|
| 76 | **McAfee/Trellix ePO (syslog)** | Syslog (TCP/TLS) | ePO, ENS, VirusScan Enterprise, HIPS, Web Gateway, Application Control | ThreatName, ThreatSeverity, TargetHostName, ThreatActionTaken from XML/text ePO event forwarding | Yes — McAfee/Trellix/EPOEvent/VirusScan keywords |
| 77 | **Trellix EDR / MVISION (JSON)** | HTTP, S3 | EDR, MVISION, XDR | Threats, severity, hostname, sourceIp from REST API or cloud push | Yes — EPOEvents/Threats/traceId in JSON |
| 78 | **Trellix DLP (JSON)** | HTTP, Syslog | DLP, Data Loss Prevention | IncidentId, ViolatedRuleName, PolicyName, UserName, MachineName | Yes — IncidentId + ViolatedRuleName in JSON |

**Note:** McAfee/Trellix products typically send events through ePO which forwards to syslog. The parser auto-identifies the source product (ENS, VSE, EDR, DLP, NSM, HIPS, MWG, Application Control) from the event content and maps each to the appropriate security category.

## Fortinet (Full Product Suite — 16 Products)

The Fortinet parser handles ALL Fortinet products through a single unified parser. All Fortinet products use the same `key=value` syslog format with `logid=`, `devname=`, `type=`, `subtype=` fields. The parser auto-identifies the specific product by `devid` prefix and `devname` pattern.

| Product | devid Prefix | Security Categories Detected |
|---------|-------------|------------------------------|
| **FortiGate** | FG | firewall, traffic, utm, ids, web_filtering, application_control |
| **FortiWeb** | FW | waf, web attacks, bot detection |
| **FortiMail** | — | email_security, spam, virus, encryption |
| **FortiSandbox** | FSA | sandbox, malware analysis |
| **FortiEDR / XDR** | — | edr, endpoint detection and response |
| **FortiClient** | FCT | endpoint, vpn, web_filtering |
| **FortiAnalyzer** | FL | system, audit |
| **FortiAuthenticator** | FAC | authentication, identity |
| **FortiNAC** | — | network_access_control |
| **FortiProxy** | FPX | proxy, web_filtering, ssl_inspection |
| **FortiADC** | FAD | loadbalancer, waf, ddos |
| **FortiDLP** | — | data_loss_prevention |
| **FortiNDR** | — | network detection, deception |
| **FortiDeceptor** | — | deception, honeypot |
| **FortiSwitch** | S | switch, network |
| **FortiAP** | FAP | wireless, rogue_ap |

---

## Custom Parsers (User-Defined)

ExSIEM includes a **Custom Parser Engine**. Analysts can create, test, and deploy regex-based log parsers without code changes or server restarts.

### How Custom Parsers Work

1. **Detection**: A `detectRegex` (and optional `detectContains`) determines if a log line belongs to this parser
2. **Field Extraction**: An array of `fieldRules` with regex patterns and capture groups extracts individual fields
3. **Priority**: Custom parsers run BEFORE all built-in parsers. Lower priority number = tried first.
4. **Override**: Set `overridesBuiltIn` to replace a specific built-in parser with your custom one

### Field Extraction Rule Format

```json
[
  { "field": "sourceIp",  "regex": "src=([\\d.]+)",     "group": 1 },
  { "field": "message",   "regex": "msg=\"([^\"]+)\"",  "group": 1 },
  { "field": "level",     "regex": "severity=(\\w+)",   "group": 1,
    "map": { "critical": "error", "high": "warn", "medium": "info" } },
  { "field": "port",      "regex": "dpt=(\\d+)",        "group": 1, "type": "number" },
  { "field": "user",      "value": "static-value" }
]
```

### Supported Fields

Core fields (first-class SIEM columns): `timestamp`, `source`, `level`, `category`, `message`, `sourceIp`, `destinationIp`, `port`, `protocol`, `action`, `user`, `hostname`, `application`

**Custom fields**: any OTHER field name (e.g. `sessionId`, `deviceSerial`, `detectName`) is extracted as a custom field. Custom fields flow into `normalizedPayload.labels` on the hot tier and the `custom_fields` Map column on the ClickHouse tier, where:

- **Detection rules** can match on them (condition `field: "sessionId"`) and group/threshold on them (`groupBy`/`uniqueField`) — offenses form on custom fields exactly like core fields
- **ExQL** queries them as `np.labels.<name>` on every storage tier — the ClickHouse fan-out pushes equality down as `custom_fields['name']`, and `stats count` over them is complete across the full retention window
- Names are validated (letters/digits/`_`/`.`/`-`, must start with a letter, max 64 chars, no reserved names) and bounded (32 fields per event, 512-char values)

### API

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/custom-parsers` | List all custom parsers |
| GET | `/api/custom-parsers/:id` | Get single parser |
| POST | `/api/custom-parsers` | Create (validates regex, hot-reloads) |
| PATCH | `/api/custom-parsers/:id` | Update (hot-reloads) |
| DELETE | `/api/custom-parsers/:id` | Delete (hot-reloads) |
| POST | `/api/custom-parsers/test` | Live test against sample lines (doesn't save) |
| POST | `/api/custom-parsers/ai-generate` | AI-draft (or refine) a parser from sample lines (doesn't save) |
| GET | `/api/custom-parsers/stats` | Engine stats |

### AI-Generated Parsers (Charlotte-AI-style)

Paste sample log lines from an unsupported product — a CrowdStrike JSON event, a proprietary firewall format, anything — into **Log Sources → Custom Parsers → Generate with AI**, and the model assigned to the `parser_generation` AI task drafts the whole parser: detection regex, field extraction (core AND custom fields), severity mapping, and timestamp format. The draft is never trusted: every regex passes the same ReDoS gate as hand-written parsers, and the draft is executed against your own samples with measured match/field coverage before it is shown. If it missed something, type a change request into the **Refine** box ("also extract SensorId and ComputerName", "map action deny to blocked") and the AI revises the draft, keeping the rules that already work. Nothing is saved until you review, test, and click Save & Deploy.

The **AI log gate** does the same automatically: when logs in an unknown format arrive, the gate names the format, stores a skeleton parser, and a background stage runs the full generator over the batch's sample lines to upgrade it to rich field extraction (accepted only if it re-validates against the live samples; `LOG_GATE_RICH_PARSERS=off` disables).

**Backfill**: after saving a parser for a source you were already collecting, admins can re-run the parser chain over stored logs from the same tab (dry-run preview first) — historical events gain the new fields.

**Both ingest lanes**: custom parsers execute on the Node ingest path AND the high-throughput Go/ClickHouse lane (the active set is distributed over the compacted `exsiem.custom-parsers` Redpanda topic; Go's RE2 engine is immune to ReDoS by construction, and the rare JS-only regex it can't compile still runs on the Node lane via the punt path).
