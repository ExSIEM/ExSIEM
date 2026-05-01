# ExSIEM — Open Source SIEM Platform

**Version 1.4.2** | Free & Open Source | Enterprise-Grade Security | **3,867+ Log Parsers (360 Batches)**

ExSIEM is a fully open-source Security Information and Event Management platform that rivals commercial SIEMs like Splunk, QRadar, and Palo Alto XSIAM. It runs on anything from a single laptop with CPU-only AI to massive GPU farms processing millions of events per second.

---

## Install on Ubuntu

**Ubuntu 22.04 or 24.04 LTS — one command, fully automated:**

```bash
curl -fsSL https://raw.githubusercontent.com/Arkus626/ExSIEM-fixed/main/install.sh | sudo bash
```

Or if you downloaded the ZIP:
```bash
cd ExSIEM-fixed-main
sudo bash install.sh
```

Installs everything automatically: Node.js 22, PostgreSQL, Nginx, systemd service. Takes ~5 minutes. When done, the installer prints your server's IP address — open it in a browser and register your admin account.

**To uninstall:**
```bash
sudo bash uninstall.sh
```

---

## Development Setup

```bash
git clone https://github.com/Arkus626/ExSIEM-fixed.git
cd ExSIEM-fixed
cp .env.example .env   # fill in DATABASE_URL + SESSION_SECRET
npm install
npm run db:push        # creates all tables
npm run dev            # hot-reload on http://localhost:5000
```

---

## First Steps After Install

### 1. Register your admin account

On first visit to `http://localhost:5000` you'll be taken to the registration page. Create your account — it becomes the system admin.

### 2. Load demo data (recommended for pilots)

After logging in, seed realistic demo security events:

```bash
curl -X POST http://localhost:5000/api/demo/seed \
  -H "Content-Type: application/json" \
  -H "Cookie: <your-session-cookie>" \
  -d '{"scenario": "all"}'
```

Or from the browser console (after logging in):
```js
fetch('/api/demo/seed', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({scenario:'all'})})
```

This generates SSH brute force, ransomware, insider threat, and data exfiltration scenarios that flow through the full engine pipeline — producing logs, alerts, offenses, BLADE anomalies, and IOCs.

**Scenarios:** `ssh_brute_force` | `ransomware` | `insider_threat` | `data_exfil` | `all`

### 3. Connect a log source

**Syslog (any device that supports syslog):**
```bash
# Send a test log
echo '<134>Mar 28 10:15:22 server sshd[1234]: Failed password for root from 192.0.2.45 port 22' \
  | nc -u localhost 5514
```

**REST API ingest:**
```bash
curl -X POST http://localhost:5000/api/logs/ingest \
  -H "Content-Type: application/json" \
  -H "Cookie: <your-session-cookie>" \
  -d '{"raw": "Mar 28 10:15:22 server sshd[1234]: Failed password for root from 192.0.2.45"}'
```

**CEF (ArcSight format):**
```bash
echo 'CEF:0|Palo Alto Networks|PAN-OS|10.1|threat|Threat Detected|7|src=10.1.2.3 dst=203.0.113.45 act=block' \
  | nc -u localhost 5514
```

**LEEF (IBM QRadar format):**
```bash
echo 'LEEF:2.0|Cisco|ASA|9.14|106023|src=10.1.2.3	dst=203.0.113.45	proto=TCP	spt=45231	dpt=443' \
  | nc -u localhost 5514
```

**File upload:** Use the web UI → Log Sources → Upload File (CSV, JSON, NDJSON, CEF, LEEF, plain text).

### 4. Configure an AI model (optional but recommended)

Go to **Settings → AI Models** and add one of:

| Provider | What you need |
|----------|--------------|
| **Anthropic Claude** | `ANTHROPIC_API_KEY` in `.env` |
| **OpenAI** | `OPENAI_API_KEY` in `.env` |
| **Ollama** (free, local) | `docker run -d -p 11434:11434 ollama/ollama` |
| Any OpenAI-compatible | Endpoint URL + API key |

Without an AI model, ExSIEM still works fully — correlation rules, BLADE detection, alert stitching, and SOAR all run without AI. AI adds: agentic investigation, AI file analysis, and natural language dashboard generation.

### 5. Use the AI Analyst

Navigate to **AI Analyst** and type a natural language query:
- *"Investigate the SSH brute force from 192.0.2.45"*
- *"Show me all critical alerts from the last 24 hours"*
- *"What accounts were targeted in the ransomware scenario?"*

---

## What Makes ExSIEM Different

- **100% Free** — no license fees, no EPS caps, no feature gates
- **AI-Native** — MITRE ATT&CK threat detection built into the ingestion pipeline
- **Works Day One** — 42 out-of-box correlation rules, 3,867+ log parsers, 60 MITRE technique detectors
- **Any AI Model** — OpenAI, Anthropic, Ollama (local CPU), vLLM, llamafile, or any OpenAI-compatible API
- **Universal Log Ingestion** — syslog (RFC 3164/5424), JSON/NDJSON, CEF (ArcSight), LEEF (QRadar), file upload, REST API — all normalized to the same schema
- **Splunk-Style Storage** — hot/warm/cold/frozen tiering with automatic data lifecycle
- **XSIAM-Style Intelligence** — alert stitching, SmartScore risk prioritization, agentic AI investigation
- **SOAR Built-In** — 16 action types (block_ip, isolate_host, disable_user, rate_limit, add_to_watchlist, collect_evidence, tag_entity, set_variable, run_script, api_call, query_logs, enrichment, send_notification, create_ticket, condition, wait), 5 built-in response templates, variable interpolation (`{{triggerData.sourceIp}}`), playbook import/export, and a real async execution engine with per-step retry, timeout, and on-failure branching

---

## Architecture

```
                    ┌─────────────────────────────────────────────┐
  Syslog UDP/TCP    │              ExSIEM Server                  │
  ──────────────────►  Log Parser (3,867+ parsers, all formats)   │
                    │       │                                     │
  HTTP API Ingest   │       ▼  NormalizedLog schema               │
  ──────────────────►  Real-Time Pipeline                         │
                    │    ├─ Correlation Engine (42 rules)          │
  CEF / LEEF        │    ├─ AI Sampler → AI Models                │
  ──────────────────►    ├─ MITRE Pattern Matcher (60 techniques) │
                    │    ├─ Alert → SOAR Auto-Trigger             │
  File Upload       │    ├─ Alert → Notification Dispatch          │
  ──────────────────►    └─ WebSocket → Real-Time UI               │
                    │                                             │
                    │  Background Engines:                        │
                    │    ├─ Alert Stitching + SmartScore (60s)    │
                    │    ├─ Artifact Lifecycle (5min/hourly)      │
                    │    ├─ BLADE Anomaly Detection (5min)         │
                    │    ├─ Dark Web Monitor (15min)              │
                    │    ├─ Storage Tiering (hourly)              │
                    │    ├─ Retention Enforcement (hourly)        │
                    │    ├─ SOAR Playbook Execution (on trigger)  │
                    │    └─ AI Resource Manager (adaptive)        │
                    │                                             │
                    │  Storage:                                   │
                    │    ├─ PostgreSQL (hot + warm)                │
                    │    ├─ S3 / GCS / MinIO (cold)               │
                    │    └─ S3 / GCS / local (frozen archive)     │
                    └─────────────────────────────────────────────┘
```

---

## Key Features by Page

| Page | What It Does |
|------|-------------|
| **Dashboard** | Live alert counts, event timeline, threat map |
| **SIEM Alerts** | Alert triage, bulk acknowledge/close/escalate |
| **Offenses** | Grouped incidents with timeline, notes, artifacts |
| **AI Analyst** | Agentic natural language investigation |
| **Log Search (ExQL)** | Splunk-style query language |
| **Threat Intel** | IOC management, STIX/TAXII feeds |
| **BLADE / UEBA** | 22 behavioral anomaly detectors (Z-score baselines, impossible travel, lateral hopping, data staging, off-hours privileged access, mass file access) |
| **Network Hierarchy** | Asset and segment management |
| **SOAR** | Playbook automation, 16 action types, 5 built-in templates, import/export, real execution engine |
| **Reports** | Compliance and executive reports |
| **Settings** | AI models, notification channels, retention |

---

## Out-of-Box Detection

**42 Correlation Rules** covering 9 MITRE ATT&CK tactics: brute force (low + critical threshold), password spray, account lockout, sudo/su abuse, admin group add, SQLi, web shells, CVE exploits, encoded PowerShell, reverse shells, log clearing, AV/security tool disabled, credential dumping, shadow file access, PsExec, pass-the-hash, ransomware, shadow copy deletion, data exfiltration, DNS tunneling, port scan — plus: Kerberos ticket attacks (pass-the-ticket, golden/silver ticket), DCOM lateral movement, SMB admin share abuse, LSASS dump, SAM/NTDS access, scheduled task persistence, registry run key persistence, new service installation, AMSI/ETW bypass, UAC bypass, timestomping, Cobalt Strike beacon, C2 beaconing, VPN brute force, phishing link clicked, Active Directory enumeration (BloodHound/SharpHound), cloud storage public exposure, cloud IAM privilege escalation, suspicious cloud API activity, container escape.

**60 MITRE Techniques** across all 14 tactics.

**3,867+ Log Parsers** — see [Log Parser Coverage](#log-parser-coverage) below.

---

## Log Parser Coverage

ExSIEM ships with **3,867+ log parsers** built across **360 parser batches** in `server/logParsers.ts`. Every parser normalizes its input — regardless of format — into a unified `NormalizedLog` schema for downstream correlation, AI analysis, and storage.

### Supported Input Formats

| Format | Description | Handled By |
|--------|-------------|-----------|
| **Syslog RFC 3164** | Traditional BSD syslog | `parseLogLine()` dispatch |
| **Syslog RFC 5424** | Structured syslog with MSGID | `parseLogLine()` dispatch |
| **JSON / NDJSON** | Native JSON events from APIs, agents, cloud services | `parseJSON()` dispatch |
| **CEF** | ArcSight Common Event Format (`CEF:0\|vendor\|product\|...`) | CEF parser → `NormalizedLog` |
| **LEEF** | IBM QRadar Log Event Extended Format (`LEEF:2.0\|vendor\|...`) | LEEF parser → `NormalizedLog` |
| **Key-Value (KV)** | Space-separated `key=value` pairs (Palo Alto, Fortinet, etc.) | Per-vendor syslog parsers |
| **CSV / TSV** | Delimited log exports | File upload pipeline |

All formats produce the same normalized output:

```json
{
  "timestamp": "2024-03-15T10:23:44.000Z",
  "source": "palo-alto-firewall",
  "level": "error",
  "category": "firewall",
  "message": "Traffic blocked: src=10.1.2.3 dst=203.0.113.45 port=443 action=deny",
  "sourceIp": "10.1.2.3",
  "destinationIp": "203.0.113.45",
  "port": 443,
  "protocol": "TCP",
  "action": "deny",
  "user": null,
  "hostname": "fw-edge-01",
  "rawLine": "<original log line preserved>",
  "parserUsed": "parsePaloAltoSyslog"
}
```

### Parser Batch Summary (Batches 1–113)

| Batch Range | Platform Categories |
|-------------|-------------------|
| 1–10 | Network/Firewall, IDS/IPS, Cloud (AWS/Azure/GCP) |
| 11–20 | EDR/AV, Identity & Access Management |
| 21–30 | Email Security, Web Proxy, CASB |
| 31–40 | SIEM/Logging platforms, observability |
| 41–50 | DevOps, CI/CD, container platforms |
| 51–60 | Databases, middleware, messaging |
| 61–70 | Application security, DAST/SAST/SCA |
| 71–80 | Vulnerability management, compliance |
| 81–90 | Industrial/OT, IoT, physical security |
| 91–100 | DLP, PAM, fraud detection, API security |
| 101–110 | Risk analytics, identity fraud, behavioral security |
| 111–113 | IoT/Medical device security, Network Access Control, SOAR platforms |
| 114 | Infrastructure monitoring (Icinga, LogicMonitor, OpManager, NetCrunch, Observium) |
| 115 | Network performance (WhatsUp Gold, SevOne, Cisco Crosswork, ThousandEyes, Riverbed) |
| 116 | EDR/Monitoring (VMware NSX, HarfangLab, Centreon, Cylance OPTICS, Cisco Secure Endpoint) |
| 117 | SASE/Container/NSM (Prisma Access, KubeArmor, Security Onion, Packetbeat, Rancher) |
| 118 | Cloud audit (Microsoft Teams, Azure Storage, Azure Event Hub, GCP IAM, GCP Cloud SQL) |
| 119 | AWS managed services (Lambda, RDS, EKS, Cognito, Redshift) |
| 120 | AWS data services (Glue, ElastiCache, SNS, SQS, Kinesis) |
| 121 | Azure/GCP cloud services (ACR, Azure Monitor, GCP Pub/Sub, Dataflow, Spanner) |
| 122 | SaaS/Collaboration (Mattermost, Notion, Trello, Asana, HubSpot) |
| 123 | VoIP/Communications (Asterisk, FreeSWITCH, Kamailio, Twilio, Vonage) |
| 124 | ITSM/Customer Support (Freshdesk, Intercom, Ivanti ITSM, Matrix42) |
| 125 | Config Mgmt/ITSM (HashiCorp Consul, Puppet, Chef, SysAid, HaloITSM) |
| 126 | OT/ICS Security (Dragos, Nozomi Networks, Claroty, Armis, Medigate) |
| 127 | GRC/Compliance (ServiceNow GRC, MetricStream, Archer RSA, LogicGate, OneTrust) |
| 128 | CASB/SSE (Netskope, Zscaler ZIA, McAfee MVISION Cloud, Symantec CloudSOC, MS Defender Cloud Apps) |
| 129 | Email Security AI (Abnormal Security, Area 1, Agari, IRONSCALES, Vade Secure) |
| 130 | NDR/Open XDR (Stamus Networks, Gatewatcher, Awake Security, Lastline, Stellar Cyber) |
| 131 | ITSM Extended (Jira Service Management, Zendesk, Salesforce Service Cloud, SAP Solution Manager, ManageEngine ServiceDesk) |
| 132 | MDM/UEM (Microsoft Intune, Jamf Pro, VMware Workspace ONE, BlackBerry UEM, Ivanti MobileIron) |
| 133 | Vulnerability Management (Rapid7 InsightVM, Tenable.sc, Qualys VMDR, OpenVAS/Greenbone, Axonius) |
| 134 | SIEM Platforms (Devo, Exabeam, LogSentinel, AT&T USM Anywhere, FortiSIEM) |
| 135 | Network Infrastructure (Cisco Nexus, Arista EOS, Juniper EX, HPE Aruba, Extreme Networks) |
| 136 | PAM/Secrets Extended (HashiCorp Vault extended, Senhasegura, Wallix Bastion, Arcon PAM, CyberArk PTA) |
| 137 | Deception/Honeypot Extended (Attivo BotDefense, TrapX, Illusive Networks, Cymmetria, CounterCraft) |
| 138 | SAST/Code Security (Checkmarx SAST, Veracode, Semgrep, GitGuardian, Snyk SAST) |
| 139 | Backup/DR (Veeam, Cohesity, Rubrik, Commvault extended, Zerto) |
| 140 | API Security (Salt Security, Noname Security, Traceable AI, Apigee, Cequence) |
| 141 | Bot/Fraud Detection (DataDome, HUMAN Security, PerimeterX, Kount, Riskified) |
| 142 | DLP Extended (Forcepoint DLP, Digital Guardian, Nightfall, Cyberhaven, BigID) |
| 143 | SD-WAN / SASE (Cisco Viptela, VMware VeloCloud, Palo Alto Prisma SD-WAN, Fortinet SD-WAN, Cato Networks) |
| 144 | PKI / Certificate Management (Venafi, DigiCert, Sectigo, AppViewX, cert-manager) |
| 145 | Wireless / WiFi Security (Cisco WLC ext, Aruba ClearPass, Ruckus ext, Juniper Mist ext, FortiAP) |
| 146 | Container/K8s Runtime Security (Falco ext, Sysdig, Aqua Security, Anchore, Snyk Container) |
| 147 | Log Management / SIEM Aggregators (Logstash, Fluentd, Vector, Cribl Stream, Graylog ext) |
| 148 | Zero Trust / Identity (BeyondCorp, Cloudflare Access, Zscaler ZPA, Netskope ZTNA, Illumio) |
| 149 | Financial Services / PCI (Actimize, NICE Actimize, Bottomline, Featurespace, BioCatch) |
| 150 | Healthcare / HIPAA (Epic EHR, Cerner, Meditech, Imprivata, Nuance) |
| 151 | SCADA / Industrial Protocols (OSIsoft PI, GE Proficy, Honeywell Experion, Emerson DeltaV, Yokogawa Centum) |
| 152 | Cloud Security Posture Extended (Wiz ext, Orca ext, Lacework ext, Prisma Cloud ext, Aqua Wave) |
| 153 | Observability / APM Extended (Datadog APM, New Relic ext, Dynatrace ext, AppDynamics, Elastic APM) |
| 154 | Data Warehouse / Analytics Security (Snowflake ext, Databricks, BigQuery ext, Redshift ext, Palantir) |
| 155 | Security Awareness / Phishing (KnowBe4, Proofpoint SA, Cofense, Infosec IQ, Mimecast Awareness) |
| 156 | Supply Chain Security (SLSA, Sigstore, in-toto, FOSSA, Dependency-Track) |
| 157 | Git / SCM Security (GitHub Advanced Security, GitLab SAST, Bitbucket, Azure DevOps, Gerrit) |
| 158 | Messaging / Event Streaming (Kafka, RabbitMQ, ActiveMQ, NATS, Apache Pulsar) |
| 159 | Service Mesh Security (Istio, Envoy, Linkerd, Consul Connect, AWS App Mesh) |
| 160 | Serverless / FaaS Security (AWS Lambda, Azure Functions, GCP Cloud Functions, Cloudflare Workers, Fastly) |
| 161 | CDN / Edge Security (Akamai, Fastly WAF, AWS CloudFront, Azure CDN, Imperva CDN) |
| 162 | Runtime Application Self-Protection (Sqreen, Contrast Security, Datadog ASM, Signal Sciences, Jscrambler) |
| 163 | Browser / Endpoint Isolation (Menlo Security, Authentic8, Garrison, Ericom Shield, Symantec RBI) |
| 164 | AI / ML Security (Protect AI, HiddenLayer, Robust Intelligence, CalypsoAI, ModelScan) |
| 165 | Quantum-Safe / PQC (IBM Quantum-Safe, Thales PQC, Entrust PQC, Palo Alto PQC, AWS KMS PQC) |
| 166 | DevSecOps / Pipeline IaC Security (Snyk IaC, Checkov, KICS, Terrascan, tfsec) |
| 167 | Runtime Security Extended (Tracee, Tetragon, KubeArmor ext, Sysdig Secure, Falcosidekick) |
| 168 | Privileged Session Management (CyberArk PSM, BeyondTrust PSM, Wallix Session, Centrify, SSH Bastion) |
| 169 | Network Traffic Analysis Extended (Corelight ext, ExtraHop ext, Gigamon, Plixer Scrutinizer, NetFlow) |
| 170 | Satellite / IoT Extended (Iridium, Inmarsat, SpaceX Starlink, AWS IoT Core, Azure IoT Hub) |
| 171 | SOAR Extended (Tines ext, Torq ext, Swimlane, Shuffle, D3 Security) |
| 172 | DLP Extended (Symantec DLP ext, McAfee DLP ext, Zscaler DLP, Netskope DLP, Broadcom DLP) |
| 173 | Cyber Threat Intelligence Extended (Recorded Future ext, Mandiant Advantage, ThreatQ ext, Anomali ext, Cyware) |
| 174 | Retail / POS Security (Verifone, Ingenico, NCR, Toast POS, Square) |
| 175 | Legal / eDiscovery (Relativity, Nuix, Exterro, ZL Technologies, Veritas eDiscovery) |
| 176 | Energy / Utilities SCADA (GE Grid Solutions, Siemens Energy, Schneider Electric, ABB, Honeywell Forge) |
| 177 | Automotive / Connected Vehicle (Argus Cyber, GuardKnox, Upstream Security, C2A Security, AUTOCRYPT) |
| 178 | Smart Building / BMS (Johnson Controls, Siemens Desigo CC, Honeywell BMS, Schneider BMS, Delta Controls) |
| 179 | Gaming / Esports Security (Akamai Game Shield, AWS GameLift, Cloudflare Gaming, Riot Vanguard, Steam Guard) |
| 180 | Telecommunications (Ericsson OSS, Nokia NetAct, Huawei U2000, Cisco IOS XR, Juniper JunOS ext) |
| 181 | Database Activity Monitoring (Imperva DAM, IBM Guardium ext, Oracle Audit Vault, McAfee DAM, Trustwave DbProtect) |
| 182 | Mainframe Security (IBM z/OS, IBM RACF ext, CA ACF2, CA Top Secret, Broadcom zSecure) |
| 183 | Application Delivery Controller (Citrix ADC/NetScaler, F5 BIG-IP ext, Radware, A10 Networks, Avi Networks) |
| 184 | Storage Security (NetApp ONTAP ext, Pure Storage, Dell PowerStore, HPE Nimble, IBM Spectrum) |
| 185 | Physical Security / Access Control (Lenel, Software House CCure, Genetec, Milestone XProtect, Bosch Video) |
| 186 | HR / Insider Threat Platforms (Veriato, Teramind, Awareness Technologies, ObserveIT, Dtex Systems) |
| 187 | Network Access Control Extended (Cisco ISE ext, Aruba ClearPass ext, Forescout ext, Bradford Networks, Pulse) |
| 188 | Endpoint Detection Extended (Tanium ext, Carbon Black ext, Cybereason ext, ReaQta ext, Morphisec ext) |
| 189 | Cloud Infrastructure Extended (Terraform Cloud, Pulumi, AWS CDK, Crossplane, Ansible Tower ext) |
| 190 | Privacy / Consent Management (OneTrust ext, TrustArc, Privitar, BigID ext, Securiti.ai ext) |
| 191 | Threat Hunting Platforms (Cyborg Security, EclecticIQ, Recorded Future Hunt, ThreatQ Hunt, MITRE Navigator) |
| 192 | Security Ratings / Risk (BitSight, SecurityScorecard, RiskRecon, Panorays, UpGuard) |
| 193 | Email Security Extended (Proofpoint TAP ext, Mimecast ext, Barracuda Email ext, Cisco Email ext, Agari ext) |
| 194 | Kubernetes Security Extended (kube-bench, kube-hunter, Polaris, OPA Gatekeeper, Kyverno) |
| 195 | Malware Detection Extended (Minerva Labs, Deep Instinct ext, Malwarebytes ext, Bitdefender ext, GridinSoft) |
| 196 | Cloud Workload Protection Extended (Sysdig, Lacework, Prisma Cloud Compute, Aqua Wave, Orca) |
| 197 | Backup / DR Extended (Veeam ext, Cohesity ext, Rubrik ext, Druva, Acronis) |
| 198 | DNS Security (Infoblox ext, BlueCat, Men&Mice, EfficientIP, Cisco Umbrella ext) |
| 199 | Vulnerability Intelligence (Vulners, VulnDB, NVD Feed, EPSS, AttackerKB) |
| 200 | Extended Cloud SIEM (AWS Security Lake, Azure Sentinel ext, GCP Chronicle, Google SecOps, Elastic Security ext) |
| 201 | Extended IAM (Okta ext, Azure AD ext, Ping Identity ext, ForgeRock ext, OneLogin ext) |
| 202 | Extended SIEM (IBM QRadar ext, Splunk ext, ArcSight ext, LogRhythm ext, Securonix ext) |
| 203 | Mobile Security (Zimperium zIPS, Lookout, MobileIron/Ivanti, Wandera/Jamf, Ivanti Neurons MDM) |
| 204 | Operational Risk / GRC Extended (ServiceNow GRC ext, MetricStream, RSA Archer ext, LogicGate, Riskonnect) |
| 205 | Extended Network Security (Arbor/NETSCOUT DDoS, Radware DefensePro, A10 Networks, F5 AFM ext, Imperva WAF ext) |
| 206 | Cloud Access Security Extended (Netskope ext, Skyhigh Security, McAfee MVISION CASB, Symantec CloudSOC, MS Defender Cloud Apps ext) |
| 207 | Identity Analytics (Gurucul, Securonix UBA ext, Exabeam ext, Splunk UBA, Microsoft Entra ID Governance) |
| 208 | Fraud Detection (TransUnion TruValidate, NICE Actimize, SAS Fraud Management, Featurespace ARIC, BioCatch) |
| 209 | Industrial IoT / OT Extended (Honeywell Forge ext, Yokogawa OpreX, ABB Ability, Emerson DeltaV, Schneider EcoStruxure ext) |
| 210 | Container Runtime Security (Falco ext, Aqua Runtime, Sysdig Falco, NeuVector, StackRox ext) |
| 211 | Privileged Access Workstation / PAW (BeyondTrust EPM ext, CyberArk EPM ext, Ivanti App Control, Thycotic Secret Server ext, Centrify Privilege ext) |
| 212 | Digital Risk Protection (Digital Shadows, Recorded Future Digital Risk, ZeroFox, IntSights/Rapid7, Terbium Labs) |
| 213 | Asset Management / CMDB (ServiceNow CMDB, Axonius, Armis ext, Claroty ext, Forescout eyeControl ext) |
| 214 | Security Chaos Engineering (Gremlin, Chaos Monkey, Netflix Chaos, LitmusChaos, Steadybit) |
| 215 | Extended Endpoint (Tanium ext, BigFix/HCL, Workspace ONE ext, Microsoft Intune ext, Jamf Pro ext) |
| 216 | Extended Cloud Workload (Wiz ext, Orca ext, Lacework ext, Prisma Cloud ext, Sysdig Cloud ext) |
| 217 | Threat Intelligence Extended (VirusTotal Enterprise, Shodan Monitor, Censys, BinaryEdge, GreyNoise Intelligence) |
| 218 | Extended WAF / Bot (Cloudflare WAF ext, AWS WAF ext, Akamai Kona ext, Fastly WAF, Signal Sciences ext) |
| 219 | Security Metrics / KPI (Splunk ITSI, ServiceNow SecOps ext, Devo ext, Swimlane ext, Rapid7 InsightOps) |
| 220 | Extended Authentication (Duo Security ext, RSA SecurID ext, HYPR, Secret Double Octopus, Beyond Identity) |
| 221 | API Gateway Security (Kong Gateway, Apigee/Google, AWS API Gateway ext, Azure API Management, MuleSoft Anypoint) |
| 222 | Database Activity Monitoring Extended (IBM Guardium ext, McAfee Database Security, Imperva Sonar, Trustwave DbProtect, DataSunrise) |
| 223 | Extended Firewall (Palo Alto ext analytics, FortiGate ext, Check Point ext, Cisco Firepower ext, Juniper SRX ext) |
| 224 | Security Orchestration Extended (Cortex XSOAR ext, Splunk SOAR ext, Microsoft Sentinel SOAR, IBM SOAR ext, ServiceNow ITSM Security) |
| 225 | Extended Log Collection (Elastic Beats ext, Fluentd ext, Logstash ext, Vector/Datadog, OpenTelemetry Collector) |
| 226 | Extended Network Detection (Corelight ext, ExtraHop Reveal(x) ext, Darktrace ext, Vectra AI ext, IronNet CyberDefense) |
| 227 | Cloud Storage Security (Varonis ext, Digital Guardian ext, Nightfall AI, Polymer DLP, Elastica/Broadcom) |
| 228 | Extended VPN / Remote Access (Cisco AnyConnect ext, GlobalProtect ext, Pulse Secure ext, Fortinet SSL-VPN ext, Citrix Gateway ext) |
| 229 | HR / Workforce Systems (Workday Security, SAP SuccessFactors, Oracle HCM Cloud, ADP Workforce Now, UKG Pro) |
| 230 | Extended Compliance (Qualys Policy Compliance ext, Tenable SC ext, Rapid7 Nexpose ext, Tripwire IP360 ext, Nessus Network Monitor ext) |
| 231 | Cloud Security Posture Extended (Wiz CSPM ext, Orca CSPM ext, Tenable Cloud Security, Lacework CSPM ext, Prisma Cloud CSPM ext) |
| 232 | Microsegmentation (Illumio ASP, Guardicore/Akamai, Cisco Tetration Analytics, ColorTokens Xshield, Edgewise Networks) |
| 233 | Extended Email Security (Mimecast ext, Proofpoint ext, Abnormal Security ext, Barracuda Email Security ext, Ironscales) |
| 234 | Extended Cloud Identity (Google Cloud Identity, AWS IAM ext, Azure Entra ext, Okta Workflows, JumpCloud ext) |
| 235 | Industrial Control Systems (Siemens SINEC NMS, GE Digital APM, Honeywell OneWireless, Emerson Plantweb, Yokogawa CENTUM) |
| 236 | Extended Threat Hunting (Cyborg Security ext, EclecticIQ ext, ThreatConnect ext, MISP ext, OpenCTI ext) |
| 237 | SASE Extended (Zscaler ext, Netskope SSE ext, Palo Alto Prisma SASE ext, Cato Networks ext, Versa Networks ext) |
| 238 | Vulnerability Prioritization (Vulcan Cyber, NopSec, Kenna Security/Cisco, RiskSense, Brinqa) |
| 239 | Extended IDS/IPS (Snort ext, Suricata ext, Cisco IDS ext, TippingPoint ext, Palo Alto NGFW IPS ext) |
| 240 | Attack Surface Management (CyCognito, RiskIQ/Microsoft, Censys ASM, Mandiant Attack Surface, BitDiscovery) |
| 241 | Cloud-Native EDR (CrowdStrike Falcon Cloud, SentinelOne Singularity Cloud, Microsoft Defender XDR Cloud, Cortex XDR Cloud, Trend Micro Cloud One Workload Security) |
| 242 | Extended SIEM Aggregation (Devo Platform ext, Sumo Logic Cloud SIEM ext, Securonix SNYPR ext, Hunters XDR, Panther Labs) |
| 243 | SaaS Security Posture (AppOmni, Adaptive Shield, Obsidian Security ext, Valence Security, Grip Security) |
| 244 | Extended Cloud Forensics (Cado Security, Magnet AXIOM Cyber, EnCase eDiscovery, AWS GuardDuty Forensics, Sumo Logic Cloud SIEM Forensics) |
| 245 | Extended Container Security (Snyk Container ext, Aqua Trivy ext, Anchore Enterprise ext, Twistlock/Prisma ext, Sysdig Secure ext) |
| 246 | Generative AI Security (Lakera AI, Robust Intelligence, HiddenLayer, Lasso Security, Prompt Security) |
| 247 | Quantum Cryptography Extended (IBM Quantum Safe, ID Quantique ext, Toshiba QKD ext, QuintessenceLabs ext, Crypta Labs) |
| 248 | Web3 / Blockchain Security (Chainalysis Reactor ext, TRM Labs ext, Elliptic ext, CipherTrace ext, Coinfirm) |
| 249 | Extended Patch Management (Ivanti Patch, ManageEngine Patch Manager Plus, Tanium Patch ext, Microsoft WSUS, Red Hat Satellite) |
| 250 | Extended Backup / Recovery (Commvault HyperScale ext, Veritas NetBackup ext, Dell PowerProtect ext, HYCU Cloud Native, NAKIVO Backup) |
| 251 | Cloud Detection & Response (Stream Security, Mitiga, Sweet Security, Permiso Security, Gem Security) |
| 252 | Extended OT/ICS Detection (Tenable OT Security, MS Defender for IoT ext, Forescout eyeInspect ext, Dragos Platform ext, Claroty xDome ext) |
| 253 | AI / ML Model Security (Protect AI, CalypsoAI, ML Security Inc, BlobAI, Adversa AI) |
| 254 | Extended NDR (Vectra Cognito ext, Darktrace Detect ext, ExtraHop Reveal(x) NDR, Corelight NDR ext, Stamus Networks) |
| 255 | Cyber Insurance Telemetry (Coalition Insurance, At-Bay, Resilience Insurance, Corvus Insurance, Cowbell Cyber) |
| 256 | Extended SaaS Logging (Salesforce Shield ext, ServiceNow Security Events, Workday Audit ext, Microsoft Graph Audit, Slack Enterprise Audit) |
| 257 | Extended Cloud Database (Snowflake Security ext, Databricks Lakehouse Audit, AWS Redshift Audit, Azure Synapse Audit, Google BigQuery Audit) |
| 258 | Extended Browser Security (Talon Cyber Security, Island Browser, Surf Security, Menlo Security ext, LayerX Security) |
| 259 | Embedded Device Security (Trustwave Vista, Trend Micro IoT Security, Fortinet FortiNAC IoT, Armis Centrix ext, Forescout eyeSegment IoT) |
| 260 | Extended Cloud Logging (AWS CloudTrail ext, Azure Activity Logs ext, GCP Cloud Audit Logs ext, Oracle Cloud Audit, IBM Cloud Activity Tracker) |
| 261 | Extended Sandboxing (Joe Sandbox, Hybrid Analysis/CrowdStrike, Any.Run Cloud, FireEye AX ext, Lastline/VMware Sandbox) |
| 262 | Extended OT Compliance (IEC 62443 Auditor, NERC CIP Auditor, NIS2 Auditor, ISA/IEC Conformance, ICS-CERT Compliance) |
| 263 | Privileged Threat Analytics (CyberArk PTA ext, BeyondTrust PRA, Centrify Threat Analytics, Quest TPAM, Wallix Bastion) |
| 264 | SOAR Orchestration Platforms (Tines ext, Torq HyperAutomation, Mindflow, D3 Smart SOAR, Rapid7 Komand) |
| 265 | Extended Vulnerability Scanning (Greenbone OpenVAS ext, Trivy Vulnerability ext, Grype Anchore, Acunetix ext, Burp Suite Enterprise ext) |
| 266 | Extended Cloud IAM (AWS IAM Access Analyzer, Azure PIM, GCP IAM Recommender, Oracle Cloud IAM, Akeyless Vault) |
| 267 | Network Visibility / Packet Brokers (Gigamon ext, Keysight Ixia Vision, Cubro Network Visibility, Niagara Networks, NETSCOUT InfiniStreamNG) |
| 268 | Cloud Cost / FinOps Security (Cloudability/Apptio, Spot.io, Densify, ProsperOps, Vantage Cloud Cost) |
| 269 | Extended Endpoint Forensics (KAPE/Kroll, Velociraptor/Rapid7, Volatility Foundation, Plaso/log2timeline, Autopsy/Sleuth Kit) |
| 270 | Cloud Service Mesh Security (Istio ext, Linkerd ext, Consul Connect ext, AWS App Mesh, Open Service Mesh) |
| 271 | Operational Technology Asset (Tenable Nessus OT, Claroty CTD ext, Nozomi Networks Vantage, Dragos OT Watch, SCADAfence) |
| 272 | Extended Memory Forensics (Volatility 3, Memoryze/FireEye, Rekall, MemPro Comae/Magnet, VolDiff) |
| 273 | Distributed Tracing Security (Jaeger Tracing, Zipkin, AWS X-Ray, Azure Application Insights Tracing, Lightstep/ServiceNow) |
| 274 | Extended IoT Device Management (Azure IoT Hub Security, AWS IoT Device Defender, GCP IoT Core, Cisco Kinetic IoT, IBM Watson IoT Platform) |
| 275 | Cloud Backup Security (AWS Backup, Azure Backup, GCP Backup and DR, Veeam for AWS, Druva CloudRanger) |
| 276 | Extended Microsegmentation (Akamai Guardicore ext, Illumio Core ext, Cisco Secure Workload ext, VMware NSX Advanced TP, Zscaler Cloud Connector) |
| 277 | Extended OT Network Monitoring (SCADAfence Platform, Verve Industrial Protection, OPSWAT MetaDefender ICS, Indegy/Tenable.ot, Bayshore Networks) |
| 278 | Cloud Compliance Reporting (Drata, Vanta, Secureframe, Tugboat Logic/OneTrust, Strike Graph) |
| 279 | Extended Threat Intelligence Platforms (Recorded Future ext, Anomali ThreatStream ext, ThreatQuotient ext, CrowdStrike Falcon X, Mandiant Advantage TI) |
| 280 | Software Bill of Materials (CycloneDX ext, SPDX, FOSSA, Syft/Anchore, Tern/Linux Foundation) |
| 281 | Extended File Integrity Monitoring (Tripwire Enterprise ext, OSSEC ext, Wazuh FIM ext, Qualys FIM ext, BeyondTrust FIM) |
| 282 | Cloud Workload Identity (SPIFFE/SPIRE, HashiCorp Boundary, Azure Workload Identity, AWS IAM Roles Anywhere, GCP Workload Identity Federation) |
| 283 | Database Encryption (Vormetric/Thales CipherTrust, Voltage SecureData, IBM Guardium DPE, Protegrity, comforte AG) |
| 284 | Extended Web Filtering (Forcepoint Web Security ext, Symantec WSS, Cisco Umbrella DNS Filtering, Sophos Web Gateway, Trend Micro InterScan Web Security) |
| 285 | Cloud Native Audit (Falco Audit ext, KubeAudit, Audit2RBAC, StackRox Compliance/RHACS, Tracee Aqua) |
| 286 | Extended Anti-Phishing (Cofense Triage, KnowBe4 PhishER, IRONSCALES ext, Avanan Email Security, Vade Secure ext) |
| 287 | API Discovery & Posture (Salt Security ext, Noname Security/Akamai, Wallarm, Traceable AI, Apiiro) |
| 288 | Container Image Signing (Sigstore Cosign, Notary v2 ext, Docker Content Trust, OPA Conftest, Open Policy Agent Container) |
| 289 | Extended Privileged Session (CyberArk PSM ext, BeyondTrust PRA ext, Centrify Cloud Suite ext, Senhasegura Crypto Appliance, Saviynt PAM) |
| 290 | Cloud Identity Threat Detection (Push Security, Permiso Identity Detection, Authomize, Sweet ITDR, Spera Identity) |
| 291 | Extended IGA (SailPoint IdentityNow, SailPoint IdentityIQ ext, Saviynt EIC ext, Omada Identity Suite, IBM Security Verify Governance) |
| 292 | Extended Cloud Storage (AWS S3 Access Logs ext, Azure Blob Storage Audit, GCP Cloud Storage Audit, MinIO Audit, Wasabi Object Storage Audit) |
| 293 | Extended SaaS (Atlassian Cloud Audit ext, GitHub Enterprise Audit ext, GitLab Enterprise Audit ext, Bitbucket Cloud Audit, Linear Audit) |
| 294 | Extended Container Registry (Harbor ext, JFrog Artifactory ext, Sonatype Nexus ext, GitHub Container Registry, Docker Hub Audit) |
| 295 | Cloud Network Security (AWS VPC Flow Logs ext, Azure NSG Flow Logs ext, GCP VPC Flow Logs ext, AWS Network Firewall, Azure Firewall) |
| 296 | Extended Cloud Compliance (AWS Audit Manager, Azure Compliance Manager, GCP SCC Compliance, Oracle Cloud Compliance, IBM Cloud Security and Compliance Center) |
| 297 | Extended Privileged Access Audit (CyberArk Audit ext, BeyondTrust SmartRules, Centrify Audit Trail, Senhasegura Audit, Wallix Privileged Access Audit) |
| 298 | Extended Vulnerability Assessment (Tenable Lumin ext, Qualys VMDR ext, Rapid7 InsightVM ext, Tripwire IP360 ext, Frontline.Cloud Digital Defense) |
| 299 | Cloud-Native Application Protection Platform (Wiz CNAPP ext, Orca CNAPP ext, Lacework CNAPP ext, Prisma Cloud CNAPP ext, Sysdig Secure CNAPP ext) |
| 300 | Universal Log Coverage Wrap-Up (Suricata IDS Audit, Zeek/Bro Audit, Wazuh Manager Audit, Graylog Audit, Elastic Stack Audit) |
| 301 | Extended Build Pipeline Security (Jenkins ext, CircleCI Audit, GitHub Actions Audit, GitLab CI Audit, Buildkite Audit) |
| 302 | Extended Secrets Management (HashiCorp Vault ext, AWS Secrets Manager ext, Azure Key Vault ext, GCP Secret Manager, Doppler Secrets) |
| 303 | Extended Threat Modeling (Microsoft Threat Modeling Tool, OWASP Threat Dragon, IriusRisk, ThreatModeler, SD Elements/Security Compass) |
| 304 | Extended Cloud Networking (AWS Transit Gateway Logs, Azure Virtual WAN Logs, GCP Cloud Router Logs, AWS Direct Connect Logs, Azure ExpressRoute Logs) |
| 305 | Extended IAM Privilege (AWS Permission Boundaries Audit, Azure RBAC Audit, GCP IAM Conditions Audit, Cyclops Identity Verification, Veza Authorization Platform) |
| 306 | Extended Cryptocurrency Forensics (Crystal Blockchain/Bitfury, Merkle Science, Coinpath/Bitquery, Whale Alert, Glassnode On-Chain) |
| 307 | Extended Mobile Threat Defense (Lookout MTD ext, Zimperium MTD ext, Pradeo Mobile Security, Better Mobile Security, Wandera/Jamf MTD ext) |
| 308 | Extended SaaS Audit (DocuSign Audit, Box Enterprise Audit, Egnyte Audit, Citrix ShareFile Audit, Asana Enterprise Audit) |
| 309 | Extended IoT Threat Detection (MS Defender for IoT ext, Armis ext, Forescout eyeInspect ext, Claroty xDome ext, Nozomi Vantage ext) |
| 310 | Extended Vulnerability Disclosure (HackerOne, Bugcrowd, Synack, Intigriti, YesWeHack) |
| 311 | Extended Authentication Tokens (JWT Audit ext, OAuth Token Audit, OIDC Token Audit, SAML Audit ext, Kerberos Audit ext) |
| 312 | Extended Database Auditing (Oracle Database Vault, MySQL Enterprise Audit, PostgreSQL Audit ext, MongoDB Audit ext, MS SQL Server Audit ext) |
| 313 | Extended Cloud Database Security (Snowflake Access History ext, Databricks Unity Catalog ext, AWS DynamoDB Audit, Azure Cosmos DB Audit, GCP Spanner Audit) |
| 314 | Extended Browser Telemetry (Google Chrome Enterprise ext, Microsoft Edge for Business ext, Mozilla Firefox Enterprise, Brave Browser Enterprise, Vivaldi Browser Enterprise) |
| 315 | Extended File Sharing Audit (OneDrive for Business ext, Google Drive Enterprise ext, Dropbox Business ext, Box Governance ext, SharePoint Online Audit ext) |
| 316 | Extended Code Security (Snyk Code ext, Checkmarx CxSAST ext, Veracode SAST ext, SonarQube ext, Fortify Static Code/OpenText) |
| 317 | Extended Penetration Testing (Cobalt.io, Synack Crowdsourced Pentest, NetSPI Resolve, Bishop Fox Cosmos, Pentera Automated Pentest) |
| 318 | Extended Bug Bounty (HackerOne ext, Bugcrowd ext, Synack ext, YesWeHack ext, Open Bug Bounty) |
| 319 | Extended OT Network Security (Tenable.ot ext, Claroty CTD ext analytics, Nozomi Guardian ext, Dragos Sitestore, Forescout SilentDefense ext) |
| 320 | Extended Encryption Keys (AWS KMS ext audit, Azure Key Vault ext audit, GCP Cloud KMS ext audit, HashiCorp Vault Transit ext, Thales CipherTrust Manager ext) |
| 321 | Extended Cloud DLP (Microsoft Purview DLP ext, Google Cloud DLP, AWS Macie ext, Symantec DLP Cloud ext, Forcepoint DLP Cloud) |
| 322 | Extended Web Application Security (F5 Distributed Cloud Web App, Imperva DDoS Protection, Cloudflare Bot Management, AWS Shield Advanced, Azure DDoS Protection) |
| 323 | Extended Active Directory Security (MS Defender for Identity ext, Quest Active Roles ext, Tenable.ad, Semperis ADFR, Netwrix Auditor for AD) |
| 324 | Extended Cloud Workload Telemetry (AWS GuardDuty ext, Azure Defender ext, GCP Security Command Center ext, Falco Cloud Provider, Sysdig Cloud Native ext) |
| 325 | Extended Container Orchestration (Red Hat OpenShift Audit ext, Rancher Audit ext, VMware Tanzu Audit, Mirantis Container Cloud, Nomad/HashiCorp Audit) |
| 326 | Extended Hardware Security Modules (Thales Luna HSM, Entrust nShield ext, AWS CloudHSM ext audit, Azure Dedicated HSM, Utimaco SecurityServer) |
| 327 | Extended Privacy / Data Subject Requests (OneTrust DSAR, BigID Privacy Suite ext, TrustArc DSR, DataGrail, Privya AI) |
| 328 | Extended Endpoint Telemetry (CrowdStrike Falcon LogScale, SentinelOne Storyline, MS Defender XDR Telemetry, Cortex XDR Telemetry, Trend Micro Vision One Telemetry) |
| 329 | Extended Cloud Logging Aggregators (Datadog Logs, New Relic Logs, Logz.io, Sumo Logic Logs ext, Better Stack/Logtail) |
| 330 | Extended CTI Feeds (AlienVault OTX ext, Mandiant Threat Intelligence ext, CrowdStrike Falcon Intel, Recorded Future Intel ext, IBM X-Force Exchange ext) |
| 331 | Extended Identity Providers (Okta Workforce Identity ext, Microsoft Entra ID ext, Google Workspace Cloud Identity ext, Ping Identity DaVinci, Auth0/Okta Audit) |
| 332 | Extended Mainframe Security (IBM RACF ext, CA ACF2/Broadcom, CA Top Secret/Broadcom, z/OS Audit ext, BMC AMI Security) |
| 333 | Extended Storage Security (Pure Storage Audit, NetApp ONTAP Audit ext, Dell EMC Audit ext, HPE 3PAR Audit, Hitachi Vantara Audit) |
| 334 | Extended Backup Verification (Veeam Backup Verification ext, Cohesity DataLock, Rubrik Air-Gap, Commvault Air-Gap Backup, Druva Inviolable Backup) |
| 335 | Extended Cloud Network Detection (AWS GuardDuty Network ext, Azure Network Watcher Threat, GCP VPC Service Controls ext, AWS VPC Lattice, Azure Application Gateway WAF ext) |
| 336 | Extended XDR (CrowdStrike Falcon Insight XDR, SentinelOne Singularity XDR, Microsoft Sentinel XDR, Cortex XDR ext, Trellix XDR/FireEye-McAfee) |
| 337 | Extended Email Gateway (Proofpoint Email Protection ext, Mimecast Email Security ext, Cisco Secure Email ext, MS Defender for O365 ext, Barracuda Email Gateway ext) |
| 338 | Extended Cloud Audit Logs (AWS CloudTrail Lake, Azure Monitor Activity Logs, GCP Cloud Logging Audit, Oracle Cloud Activity, IBM Cloud Activity Tracker ext) |
| 339 | Extended Identity Threat Detection (MS Defender for Identity ext ITDR, CrowdStrike Falcon Identity Protection, Silverfort, Authomize ITDR, Oort Identity) |
| 340 | Extended Public Cloud Native Security (AWS Inspector ext, AWS Detective ext, Azure Sentinel Fusion, GCP Chronicle ext, AWS Config Conformance Pack) |
| 341 | Extended Email Encryption (Virtru Email Encryption, Zix Encrypt/OpenText, Echoworx, Voltage SecureMail/OpenText, Trustifi) |
| 342 | Extended Threat Hunting Platforms (Hunters AI Threat Hunting, Cyborg Security HUNTER ext, Recorded Future Hunting Pack, Vectra Cognito Recall, Sumo Logic Cloud SIEM Hunting) |
| 343 | Extended GDPR / DPIA Tools (OneTrust Privacy Assessment ext, TrustArc DPIA, BigID DPIA, Privya DPIA, IAPP Privacy Templates) |
| 344 | Extended OT Asset Management (Tenable OT Asset Management, Claroty xDome Asset Inventory, Nozomi Networks Asset Intelligence, Forescout Asset Inventory OT, Armis OT Asset Discovery) |
| 345 | Extended Encryption-at-Rest (Bitlocker Audit, FileVault Audit, LUKS Audit, VMware vSAN Encryption Audit, Azure Disk Encryption Audit) |
| 346 | Extended Threat Detection (Vectra AI Detect ext, Darktrace Antigena ext, CrowdStrike Falcon Insight ext, Microsoft Sentinel Detect, Cortex XDR Detect ext) |
| 347 | Extended Cloud Container Network (Cilium NetworkPolicy Audit ext, Calico Cloud/Tigera, AWS App Mesh Control Plane, Azure Service Fabric Mesh, GCP Cloud Service Mesh) |
| 348 | Extended Application Performance Security (New Relic Vulnerability Mgmt, Datadog ASM ext, AppDynamics Cisco Secure, Dynatrace AppSec ext, Sumo Logic Application Observability) |
| 349 | Extended Cloud Multi-Cloud Posture (Wiz Multi-Cloud ext, Orca Multi-Cloud ext, Lacework Multi-Cloud ext, Prisma Cloud Multi-Cloud ext, CrowdStrike Falcon Cloud Security ext) |
| 350 | Universal Coverage Final Pass (Open Source SIEM Federation, Cross-Cloud Audit Aggregation, Unified Identity Risk Score, Universal Asset Telemetry, Federated Threat Intelligence Mesh) |
| 351 | Quantum Resistant Cryptography Telemetry (NIST PQC Algorithm Audit/Kyber-Dilithium, CRYSTALS-Kyber Key Exchange, FALCON Signature Audit, SPHINCS+ Hash-Based Signature, BIKE/HQC Code-Based Crypto Audit) |
| 352 | Distributed Ledger Audit (Hyperledger Fabric Audit, R3 Corda Audit, Ethereum Enterprise Audit, Quorum/ConsenSys Audit, Hedera Hashgraph Audit) |
| 353 | Confidential Computing Audit (Intel SGX Attestation, AMD SEV-SNP Audit, Azure Confidential VMs Audit, AWS Nitro Enclaves Audit, GCP Confidential VMs Audit) |
| 354 | Extended Industrial Cybersecurity (TXOne Networks, Otorio RAM2, Mission Secure, OPSWAT Industrial, Owl Cyber Defense Diodes) |
| 355 | Edge Computing Security (AWS IoT Greengrass, Azure IoT Edge, Google Distributed Cloud Edge, Cisco Edge Intelligence, Cloudflare Workers Audit) |
| 356 | Extended Application Workload Protection (Aqua Security Workload, Sysdig Falco Workload ext, CrowdStrike Falcon for Workloads, MS Defender for Servers, Trend Micro Workload Security) |
| 357 | Extended Cloud SOAR (MS Sentinel SOAR ext, Splunk SOAR Cloud ext, Cortex XSOAR Cloud ext, IBM SOAR Cloud, ServiceNow SecOps SOAR Cloud) |
| 358 | Extended Public Cloud DLP (AWS Macie ext classification, Azure Information Protection Cloud, Google Cloud DLP Discovery, Oracle Cloud Data Safe, IBM Cloud Pak for Security DLP) |
| 359 | Extended Cloud Container Build (Sysdig Image Scanner, Aqua Image Scanner, Snyk Container Image, Anchore Container Image, Twistlock/Prisma Image) |
| 360 | Extended Cloud Audit Visualization (AWS Security Hub Findings, Azure Defender Recommendations, GCP SCC Findings, Falco Sidekick Visualization, Wazuh Dashboard Visualization) |

### Platform Coverage by Category

**Firewalls & Network Security**
Palo Alto Networks (PAN-OS), Cisco ASA / FTD / IOS / Meraki, Fortinet FortiGate, Juniper SRX / NetScreen, SonicWall, pfSense / OPNsense, Sophos XG / UTM, WatchGuard, F5 BIG-IP, Barracuda CloudGen, Netgate, Check Point, Stormshield, VMware NSX (micro-segmentation / distributed firewall)

**IDS / IPS / NDR**
Suricata, Snort, Zeek (Bro), Darktrace, ExtraHop Reveal(x), Vectra AI, Corelight, IronNet, Stamus Networks, Gatewatcher, Awake Security (Arista), Lastline (VMware), Stellar Cyber Open XDR

**Cloud Platforms**
AWS (CloudTrail, VPC Flow Logs, GuardDuty, WAF, Security Hub, Config, Inspector), Azure (AD / Entra ID, Sentinel, Defender for Cloud, Activity Log, NSG Flow), GCP (Audit Logs, VPC Flow, Security Command Center, Cloud Armor), Cloudflare (Firewall, Access, Gateway, WAF), Fastly, Akamai, Alibaba Cloud, Oracle Cloud

**EDR / AV / XDR**
CrowdStrike Falcon, Microsoft Defender (Endpoint/Identity/Office), SentinelOne, Carbon Black (VMware), Cylance / Cylance OPTICS, Symantec Endpoint, Trend Micro XDR, ESET, Malwarebytes, Trellix (FireEye/McAfee), Cortex XDR (Palo Alto), Deep Instinct, Cybereason, Bitdefender GravityZone, Tanium, HarfangLab, Cisco Secure Endpoint (AMP for Endpoints), ReaQta

**Identity & Access Management**
Okta, Duo Security, Azure AD / Entra ID, Ping Identity, OneLogin, JumpCloud, Auth0, SailPoint, CyberArk, BeyondTrust, Delinea (Thycotic), ForgeRock, SecureAuth, RSA SecurID, Imprivata

**Email & Web Security**
Proofpoint, Mimecast, Barracuda Email Security, Microsoft 365 (Exchange Online, Defender for Office), Google Workspace, Zscaler (ZIA/ZPA), Netskope, Symantec Web Security / CloudSOC, Blue Coat / Broadcom, Cisco Email Security, IronPort, Abnormal Security, Area 1 (Cloudflare Email Security), Agari Email Fraud Protection, IRONSCALES, Vade Secure, Microsoft Defender for Cloud Apps (CASB), McAfee MVISION Cloud, Palo Alto Prisma Access (SASE/SSE)

**SIEM / Logging / Observability**
Splunk Enterprise, IBM QRadar, LogRhythm, Elastic SIEM, Graylog, Datadog, New Relic, Dynatrace, Grafana / Loki, Sumo Logic, Humio / Falcon LogScale, Securonix, LogPoint, Microsoft Sentinel, Devo, Exabeam, LogSentinel, AT&T USM Anywhere, FortiSIEM

**SOAR & Incident Response**
Palo Alto XSOAR (Demisto), Splunk SOAR (Phantom), IBM Resilient, Siemplify (Google SecOps), Tines, Torq, SwimLane, Shuffle SOAR, D3 Security SecureOps, TheHive, Cortex XSOAR, PagerDuty, VictorOps/Splunk On-Call, Google Chat, Slack, Microsoft Teams, Jira, ServiceNow, OpsGenie, Splunk HEC

**DevOps / CI/CD / Cloud-Native**
Docker, Kubernetes (API Server, kubelet, audit), AWS ECS, GitLab, GitHub Actions, Jenkins, Terraform Cloud, HashiCorp Vault / Consul, ArgoCD, Ansible Tower, Chef, Puppet, CircleCI, Travis CI, Rancher / Rancher Desktop, KubeArmor (runtime security), Security Onion (NSM), Elastic Packetbeat

**ITSM & Service Management**
Freshdesk, Intercom, Ivanti ITSM (Cherwell), Matrix42 Workspace Management, SysAid, HaloITSM, Jira Service Management, Zendesk, Salesforce Service Cloud, SAP Solution Manager, ManageEngine ServiceDesk Plus

**MDM / UEM**
Microsoft Intune, Jamf Pro, VMware Workspace ONE, BlackBerry UEM, Ivanti MobileIron

**Databases**
PostgreSQL, MySQL, MongoDB, Redis, Elasticsearch, Apache Cassandra, Oracle DB, Microsoft SQL Server, Snowflake, BigQuery, ClickHouse, CockroachDB, Couchbase, Apache Druid

**Application Security (DAST/SAST/SCA)**
OWASP ZAP, Burp Suite Enterprise, Veracode, Checkmarx, SonarQube, Snyk, Qualys WAS, Rapid7 InsightAppSec, HCL AppScan, Brakeman, Semgrep, GitLeaks, TruffleHog

**Vulnerability Management**
Tenable (Nessus / Tenable.io / Tenable.sc), Qualys VMDR, Rapid7 InsightVM, OpenVAS / Greenbone, Microsoft Defender Vulnerability Management, Wiz, Orca Security, Lacework, Prisma Cloud, Aqua Security, Sysdig, Trivy, Axonius (asset intelligence)

**Network Infrastructure / Switching**
Cisco Nexus (NX-OS), Arista EOS, Juniper EX Series, HPE Aruba (ArubaOS-Switch), Extreme Networks (ExtremeXOS)

**Industrial / OT / ICS**
Claroty, Dragos Platform, Nozomi Networks, Armis, Radiflow, Siemens SINEMA, Rockwell Automation, Honeywell Forge, Bayshore Networks, Indegy (Tenable OT), CyberX (Microsoft Defender for IoT), Medigate (Claroty Health), Ordr, Zingbox

**GRC / Risk & Compliance**
ServiceNow GRC, MetricStream, RSA Archer, LogicGate Risk Cloud, OneTrust

**Compliance / DLP / Data Security**
Forcepoint (DLP/UEBA), Digital Guardian, Varonis, Spirion (Identity Finder), BigID, OneTrust, Nightfall, Cyberhaven, Securiti.ai, Lookout

**PAM / Privileged Access**
CyberArk, BeyondTrust, Delinea (Thycotic Secret Server), Centrify, Wallix, HashiCorp Vault, Senhasegura, Arcon PAM

**Fraud / Risk / Identity Verification**
Featurespace ARIC, NICE Actimize, Jumio, Sumsub, DataDome, HUMAN Security, PerimeterX, ThreatMetrix (LexisNexis), Kount, Riskified

**Threat Intelligence**
CrowdStrike Falcon Intelligence, Mandiant (Google), Recorded Future, ThreatConnect, ThreatQ, Anomali, MISP, OpenCTI, VirusTotal, AlienVault OTX

**Network Access Control**
Cisco ISE, FreeRADIUS, PacketFence NAC, Cisco WLC, Microsoft NPS, Ruckus SmartZone, Aruba ClearPass

**Managed Detection & Response**
Alert Logic MDR, Secureworks, eSentire, Arctic Wolf, Expel, Rapid7 MDR

**Infrastructure Monitoring / NPM / APM**
Icinga 2, LogicMonitor, ManageEngine OpManager, AdRem NetCrunch, Observium, Nagios / Nagios XI, Zabbix, LibreNMS, PRTG Network Monitor, SolarWinds NPM, ntopng, Prometheus Alertmanager, WhatsUp Gold, SevOne NMS, Cisco Crosswork, Cisco ThousandEyes, Riverbed SteelCentral / AppResponse, Centreon, AppDynamics, Dynatrace, New Relic

**Deception / Honeypot**
OpenCanary (Thinkst), Attivo BotDefense, TrapX, Illusive Networks, Cymmetria MazeHunter, CounterCraft Deception Director

**API Security**
Salt Security, Noname Security, Traceable AI, Google Apigee, Cequence Security

**Bot / Fraud Detection**
DataDome, HUMAN Security, PerimeterX (HUMAN), Kount (Equifax), Riskified

**SD-WAN / SASE**
Cisco Viptela (SD-WAN), VMware VeloCloud, Palo Alto Prisma SD-WAN (CloudGenix), Fortinet Secure SD-WAN, Cato Networks SASE

**PKI / Certificate Management**
Venafi TLS Protect, DigiCert CertCentral, Sectigo Certificate Manager, AppViewX CERT+, cert-manager (Kubernetes)

**Wireless / WiFi Security**
Cisco WLC (Wireless LAN Controller), Aruba ClearPass Policy Manager, Ruckus SmartZone, Juniper Mist AI, Fortinet FortiAP

**Zero Trust / Identity Fabric**
Google BeyondCorp Enterprise, Cloudflare Access / Gateway, Zscaler ZPA (Zero Trust Network Access), Netskope ZTNA, Illumio (micro-segmentation)

**Log Management / Pipeline**
Logstash (Elastic), Fluentd / Fluent Bit, Vector (Datadog), Cribl Stream, Graylog

**Financial Services / Fraud**
NICE Actimize, Bottomline Technologies, Featurespace ARIC, BioCatch (behavioral biometrics)

**Healthcare / HIPAA**
Epic EHR, Cerner PowerChart, Meditech Expanse, Imprivata OneSign, Nuance Dragon Medical

**SCADA / Industrial DCS**
OSIsoft PI Server, GE Proficy iFIX/Historian, Honeywell Experion PKS, Emerson DeltaV, Yokogawa CENTUM

**Security Awareness / Phishing Simulation**
KnowBe4, Proofpoint Security Awareness Training, Cofense PhishMe, Infosec IQ, Mimecast Awareness Training

**Supply Chain Security**
SLSA (Supply Chain Levels for Software Artifacts), Sigstore (cosign/rekor/fulcio), in-toto, FOSSA, OWASP Dependency-Track

**Git / SCM Security**
GitHub Advanced Security (GHAS), GitLab SAST/DAST, Bitbucket, Azure DevOps Pipelines, Gerrit Code Review

**Messaging / Event Streaming**
Apache Kafka, RabbitMQ, ActiveMQ, NATS Server, Apache Pulsar

**Service Mesh Security**
Istio, Envoy Proxy, Linkerd, Consul Connect, AWS App Mesh

**Serverless / FaaS**
AWS Lambda, Azure Functions, GCP Cloud Functions, Cloudflare Workers, Fastly Compute@Edge

**CDN / Edge Security**
Akamai (WAF/KSD), Fastly WAF (Signal Sciences), AWS CloudFront, Azure CDN, Imperva Incapsula CDN

**Runtime Application Self-Protection (RASP)**
Sqreen (Datadog), Contrast Security, Datadog Application Security Management, Signal Sciences (Fastly), Jscrambler

**Browser / Remote Browser Isolation**
Menlo Security, Authentic8 Silo, Garrison Technology, Ericom Shield, Symantec RBI

**AI / ML Security**
Protect AI (ML security), HiddenLayer (model protection), Robust Intelligence, CalypsoAI, ModelScan

**Post-Quantum Cryptography (PQC)**
IBM Quantum-Safe, Thales Luna PQC, Entrust PQC, Palo Alto Networks PQC, AWS KMS (ML-KEM/hybrid)

**IaC / Pipeline Security**
Snyk IaC, Bridgecrew Checkov, KICS (Keeping Infrastructure as Code Secure), Accurics Terrascan, tfsec (Aqua)

**Privileged Session Management**
CyberArk Privileged Session Manager, BeyondTrust PSM, Wallix Bastion Session Manager, Centrify, SSH jump hosts

**Network Traffic Analysis / NPM**
Corelight (Zeek-based), ExtraHop Reveal(x) 360, Gigamon ThreatINSIGHT, Plixer Scrutinizer, NetFlow/IPFIX

**Satellite / IoT**
Iridium satellite, Inmarsat BGAN, SpaceX Starlink, AWS IoT Core, Azure IoT Hub

**Retail / POS Security**
Verifone payment terminals, Ingenico (Worldline), NCR Aloha POS, Toast POS, Square (Block)

**Legal / eDiscovery / Information Governance**
Relativity (kCura), Nuix, Exterro FTK Connect, ZL Technologies eDiscovery, Veritas Enterprise Vault eDiscovery

**Energy / Utilities SCADA**
GE Grid Solutions (EMARK/PowerLink), Siemens Energy Management, Schneider Electric EcoStruxure, ABB Ability, Honeywell Forge Energy

**Automotive / Connected Vehicle (V2X)**
Argus Cyber Security, GuardKnox, Upstream Security, C2A Security, AUTOCRYPT V2X

**Smart Building / Building Management Systems**
Johnson Controls OpenBlue, Siemens Desigo CC, Honeywell Niagara/BMS, Schneider Electric SmartStruxure, Delta Controls ORCAview

**Gaming / Esports**
Akamai Game Shield, AWS GameLift, Cloudflare Gaming DDoS, Riot Games Vanguard anti-cheat, Valve Steam Guard

**Telecommunications / OSS**
Ericsson OSS/BSS, Nokia NetAct, Huawei U2000, Cisco IOS XR, Juniper JunOS (extended)

**Database Activity Monitoring (DAM)**
Imperva SecureSphere DAM, IBM Guardium, Oracle Audit Vault and DB Firewall, McAfee DAM, Trustwave DbProtect

**Mainframe Security**
IBM z/OS (SMF records), IBM RACF, CA ACF2 (Broadcom), CA Top Secret (Broadcom), Broadcom zSecure

**Application Delivery Controllers**
Citrix ADC / NetScaler, F5 BIG-IP (ASM/APM/LTM), Radware Alteon/AppWall, A10 Thunder, VMware Avi Vantage

**Storage Security**
NetApp ONTAP, Pure Storage FlashArray, Dell PowerStore, HPE Nimble Storage, IBM Spectrum Protect/Scale

**Physical Security / Video Surveillance**
Lenel OnGuard (Carrier), Software House C•CURE 9000, Genetec Security Center, Milestone XProtect, Bosch VMS

**HR / Insider Threat Monitoring**
Veriato Cerebral, Teramind, Awareness Technologies ISPY, ObserveIT (Proofpoint), Dtex Systems InTERCEPT

**Privacy / Consent Management**
OneTrust, TrustArc, Privitar, BigID, Securiti.ai

**Threat Hunting**
Cyborg Security, EclecticIQ Platform, Recorded Future Threat Hunting, ThreatQuotient TDM, MITRE ATT&CK Navigator

**Security Ratings / Third-Party Risk**
BitSight Security Ratings, SecurityScorecard, RiskRecon (Mastercard), Panorays, UpGuard

**Kubernetes / Cloud-Native Security**
kube-bench (CIS), kube-hunter, Fairwinds Polaris, OPA Gatekeeper, Kyverno

**Cloud Workload Protection Extended**
Sysdig Secure (extended), Lacework Polygraph (extended), Prisma Cloud Compute, Aqua Wave, Orca Security Cloud

**Backup / DR Extended**
Veeam Backup (extended), Cohesity DataProtect (extended), Rubrik Security Cloud (extended), Druva inSync, Acronis Cyber Protect

**DNS Security**
Infoblox BloxOne (extended), BlueCat Networks DNS, Men&Mice Micetro, EfficientIP SOLIDserver, Cisco Umbrella (extended)

**Vulnerability Intelligence**
Vulners Vulnerability Database, Risk Based Security VulnDB, NIST NVD Feed, EPSS (Exploit Prediction Scoring System), AttackerKB

**Extended Cloud SIEM**
AWS Security Lake (OCSF), Azure Sentinel (extended analytics), Google Chronicle SIEM, Google Security Operations, Elastic Security (extended)

**Extended IAM**
Okta (extended), Azure Active Directory (extended), Ping Identity (extended), ForgeRock Identity Platform, OneLogin (extended)

**Extended SIEM**
IBM QRadar (extended), Splunk Enterprise (extended), ArcSight (extended), LogRhythm (extended), Securonix (extended)

**Mobile Security**
Zimperium zIPS, Lookout Mobile Security, MobileIron / Ivanti Endpoint Manager, Wandera (Jamf), Ivanti Neurons MDM

**Operational Risk / GRC Extended**
ServiceNow GRC (extended), MetricStream, RSA Archer (extended), LogicGate Risk Cloud, Riskonnect

**Extended Network Security**
Arbor / NETSCOUT DDoS Protection, Radware DefensePro, A10 Networks Thunder, F5 AFM (extended), Imperva WAF (extended)

**Cloud Access Security Extended**
Netskope (extended), Skyhigh Security, McAfee MVISION CASB, Symantec CloudSOC, Microsoft Defender for Cloud Apps (extended)

**Identity Analytics**
Gurucul UEBA, Securonix UBA (extended), Exabeam (extended), Splunk UBA, Microsoft Entra ID Governance

**Fraud Detection**
TransUnion TruValidate, NICE Actimize, SAS Fraud Management, Featurespace ARIC, BioCatch Behavioral Biometrics

**Industrial IoT / OT Extended**
Honeywell Forge (extended), Yokogawa OpreX, ABB Ability, Emerson DeltaV, Schneider EcoStruxure (extended)

**Container Runtime Security**
Falco (extended), Aqua Security Runtime, Sysdig Falco, NeuVector, StackRox / Red Hat ACS (extended)

**Privileged Access Workstation / PAW**
BeyondTrust EPM (extended), CyberArk EPM (extended), Ivanti Application Control, Thycotic Secret Server (extended), Centrify Privilege Service (extended)

**Digital Risk Protection**
Digital Shadows SearchLight, Recorded Future Digital Risk, ZeroFox, IntSights (Rapid7), Terbium Labs

**Asset Management / CMDB**
ServiceNow CMDB, Axonius Asset Intelligence, Armis (extended), Claroty (extended), Forescout eyeControl (extended)

**Security Chaos Engineering**
Gremlin, Chaos Monkey, Netflix Chaos Engineering, LitmusChaos, Steadybit

**Extended Endpoint Management**
Tanium (extended), BigFix / HCL BigFix, VMware Workspace ONE (extended), Microsoft Intune (extended), Jamf Pro (extended)

**Extended Cloud Workload**
Wiz (extended), Orca Security (extended), Lacework (extended), Prisma Cloud (extended), Sysdig Cloud (extended)

**Threat Intelligence Extended**
VirusTotal Enterprise, Shodan Monitor, Censys, BinaryEdge, GreyNoise Intelligence

**Extended WAF / Bot**
Cloudflare WAF (extended), AWS WAF (extended), Akamai Kona (extended), Fastly WAF, Signal Sciences (extended)

**Security Metrics / KPI**
Splunk ITSI, ServiceNow SecOps (extended), Devo (extended), Swimlane (extended), Rapid7 InsightOps

**Extended Authentication**
Duo Security (extended), RSA SecurID (extended), HYPR Passwordless, Secret Double Octopus, Beyond Identity

**API Gateway Security**
Kong Gateway, Apigee (Google Cloud), AWS API Gateway (extended), Azure API Management, MuleSoft Anypoint

**Database Activity Monitoring Extended**
IBM Guardium (extended), McAfee Database Security, Imperva Sonar, Trustwave DbProtect, DataSunrise

**Extended Firewall**
Palo Alto Networks (extended analytics), Fortinet FortiGate (extended), Check Point (extended), Cisco Firepower (extended), Juniper SRX (extended)

**Security Orchestration Extended**
Cortex XSOAR (extended), Splunk SOAR (extended), Microsoft Sentinel SOAR, IBM SOAR / Resilient (extended), ServiceNow ITSM Security

**Extended Log Collection**
Elastic Beats (extended), Fluentd (extended), Logstash (extended), Vector (Datadog), OpenTelemetry Collector

**Extended Network Detection**
Corelight (extended), ExtraHop Reveal(x) (extended), Darktrace (extended), Vectra AI (extended), IronNet CyberDefense

**Cloud Storage Security**
Varonis (extended), Digital Guardian (extended), Nightfall AI, Polymer DLP, Elastica (Broadcom)

**Extended VPN / Remote Access**
Cisco AnyConnect (extended), GlobalProtect (extended), Pulse Secure (extended), Fortinet SSL-VPN (extended), Citrix Gateway (extended)

**HR / Workforce Systems**
Workday Security, SAP SuccessFactors, Oracle HCM Cloud, ADP Workforce Now, UKG Pro

**Extended Compliance**
Qualys Policy Compliance (extended), Tenable SC (extended), Rapid7 Nexpose (extended), Tripwire IP360 (extended), Nessus Network Monitor (extended)

**Cloud Security Posture Extended**
Wiz CSPM (extended), Orca CSPM (extended), Tenable Cloud Security, Lacework CSPM (extended), Palo Alto Prisma Cloud CSPM (extended)

**Microsegmentation**
Illumio ASP, Guardicore (Akamai), Cisco Tetration Analytics, ColorTokens Xshield, Edgewise Networks

**Extended Email Security**
Mimecast (extended), Proofpoint (extended), Abnormal Security (extended), Barracuda Email Security (extended), Ironscales

**Extended Cloud Identity**
Google Cloud Identity, AWS IAM (extended), Azure Entra (extended), Okta Workflows, JumpCloud

**Industrial Control Systems**
Siemens SINEC NMS, GE Digital APM, Honeywell OneWireless, Emerson Plantweb, Yokogawa CENTUM VP

**Extended Threat Hunting**
Cyborg Security (extended), EclecticIQ (extended), ThreatConnect (extended), MISP (extended), OpenCTI (extended)

**SASE Extended**
Zscaler (extended), Netskope SSE (extended), Palo Alto Prisma SASE (extended), Cato Networks (extended), Versa Networks (extended)

**Vulnerability Prioritization**
Vulcan Cyber, NopSec, Kenna Security (Cisco), RiskSense, Brinqa

**Extended IDS/IPS**
Snort (extended), Suricata (extended), Cisco IDS (extended), TippingPoint (extended), Palo Alto NGFW IPS (extended)

**Attack Surface Management**
CyCognito, RiskIQ (Microsoft), Censys ASM, Mandiant Attack Surface Management, BitDiscovery

**Cloud-Native EDR**
CrowdStrike Falcon Cloud, SentinelOne Singularity Cloud, Microsoft Defender XDR Cloud, Palo Alto Cortex XDR Cloud, Trend Micro Cloud One Workload Security

**Extended SIEM Aggregation**
Devo Platform (extended), Sumo Logic Cloud SIEM (extended), Securonix SNYPR (extended), Hunters XDR, Panther Labs

**SaaS Security Posture**
AppOmni, Adaptive Shield, Obsidian Security (extended), Valence Security, Grip Security

**Extended Cloud Forensics**
Cado Security, Magnet AXIOM Cyber, EnCase eDiscovery, AWS GuardDuty Forensics, Sumo Logic Cloud SIEM Forensics

**Extended Container Security**
Snyk Container (extended), Aqua Trivy (extended), Anchore Enterprise (extended), Twistlock/Prisma (extended), Sysdig Secure (extended)

**Generative AI Security**
Lakera AI, Robust Intelligence, HiddenLayer, Lasso Security, Prompt Security

**Quantum Cryptography Extended**
IBM Quantum Safe, ID Quantique (extended), Toshiba QKD (extended), QuintessenceLabs (extended), Crypta Labs

**Web3 / Blockchain Security**
Chainalysis Reactor (extended), TRM Labs (extended), Elliptic (extended), CipherTrace (extended), Coinfirm

**Extended Patch Management**
Ivanti Patch Management, ManageEngine Patch Manager Plus, Tanium Patch (extended), Microsoft WSUS, Red Hat Satellite

**Extended Backup / Recovery**
Commvault HyperScale (extended), Veritas NetBackup (extended), Dell PowerProtect (extended), HYCU Cloud Native, NAKIVO Backup & Replication

**Cloud Detection & Response**
Stream Security, Mitiga, Sweet Security, Permiso Security, Gem Security

**Extended OT/ICS Detection**
Tenable OT Security, Microsoft Defender for IoT (extended), Forescout eyeInspect (extended), Dragos Platform (extended), Claroty xDome (extended)

**AI / ML Model Security**
Protect AI, CalypsoAI, ML Security Inc, BlobAI, Adversa AI

**Extended NDR**
Vectra Cognito (extended), Darktrace Detect (extended), ExtraHop Reveal(x) NDR, Corelight NDR (extended), Stamus Networks

**Cyber Insurance Telemetry**
Coalition Insurance, At-Bay, Resilience Insurance, Corvus Insurance, Cowbell Cyber

**Extended SaaS Logging**
Salesforce Shield (extended), ServiceNow Security Events, Workday Audit (extended), Microsoft Graph Audit, Slack Enterprise Audit

**Extended Cloud Database**
Snowflake Security (extended), Databricks Lakehouse Audit, AWS Redshift Audit, Azure Synapse Audit, Google BigQuery Audit

**Extended Browser Security**
Talon Cyber Security, Island Browser, Surf Security, Menlo Security (extended), LayerX Security

**Embedded Device Security**
Trustwave Vista, Trend Micro IoT Security, Fortinet FortiNAC IoT, Armis Centrix (extended), Forescout eyeSegment IoT

**Extended Cloud Logging**
AWS CloudTrail (extended), Azure Activity Logs (extended), GCP Cloud Audit Logs (extended), Oracle Cloud Audit, IBM Cloud Activity Tracker

**Extended Sandboxing**
Joe Sandbox, Hybrid Analysis (CrowdStrike), Any.Run Cloud, FireEye AX (extended), Lastline (VMware) Sandbox

**Extended OT Compliance**
IEC 62443 Auditor, NERC CIP Auditor, NIS2 Auditor, ISA/IEC Conformance, ICS-CERT Compliance

**Privileged Threat Analytics**
CyberArk PTA (extended), BeyondTrust PRA, Centrify Threat Analytics, Quest TPAM, Wallix Bastion

**SOAR Orchestration Platforms**
Tines (extended), Torq HyperAutomation, Mindflow, D3 Smart SOAR, Rapid7 Komand

**Extended Vulnerability Scanning**
Greenbone OpenVAS (extended), Trivy Vulnerability (extended), Grype (Anchore), Acunetix (extended), Burp Suite Enterprise (extended)

**Extended Cloud IAM**
AWS IAM Access Analyzer, Azure Privileged Identity Management (PIM), GCP IAM Recommender, Oracle Cloud IAM, Akeyless Vault

**Network Visibility / Packet Brokers**
Gigamon (extended), Keysight Ixia Vision, Cubro Network Visibility, Niagara Networks, NETSCOUT InfiniStreamNG

**Cloud Cost / FinOps Security**
Cloudability (Apptio), Spot.io, Densify, ProsperOps, Vantage Cloud Cost

**Extended Endpoint Forensics**
KAPE (Kroll Artifact Parser), Velociraptor (Rapid7), Volatility Foundation, Plaso / log2timeline, Autopsy / Sleuth Kit

**Cloud Service Mesh Security**
Istio (extended), Linkerd (extended), Consul Connect (extended), AWS App Mesh, Open Service Mesh

**Operational Technology Asset**
Tenable Nessus OT, Claroty CTD (extended), Nozomi Networks Vantage, Dragos OT Watch, SCADAfence

**Extended Memory Forensics**
Volatility 3, Memoryze (FireEye), Rekall, MemPro Comae (Magnet Forensics), VolDiff

**Distributed Tracing Security**
Jaeger Tracing, Zipkin, AWS X-Ray, Azure Application Insights Tracing, Lightstep (ServiceNow)

**Extended IoT Device Management**
Azure IoT Hub Security, AWS IoT Device Defender, GCP IoT Core, Cisco Kinetic IoT, IBM Watson IoT Platform

**Cloud Backup Security**
AWS Backup, Azure Backup, GCP Backup and DR, Veeam for AWS, Druva CloudRanger

**Extended Microsegmentation**
Akamai Guardicore (extended), Illumio Core (extended), Cisco Secure Workload (extended), VMware NSX Advanced Threat Prevention, Zscaler Cloud Connector

**Extended OT Network Monitoring**
SCADAfence Platform, Verve Industrial Protection, OPSWAT MetaDefender ICS, Indegy / Tenable.ot, Bayshore Networks

**Cloud Compliance Reporting**
Drata, Vanta, Secureframe, Tugboat Logic (OneTrust), Strike Graph

**Extended Threat Intelligence Platforms**
Recorded Future Platform (extended), Anomali ThreatStream (extended), ThreatQuotient (extended), CrowdStrike Falcon X, Mandiant Advantage Threat Intelligence

**Software Bill of Materials**
CycloneDX (extended), SPDX, FOSSA, Syft (Anchore), Tern (Linux Foundation)

**Extended File Integrity Monitoring**
Tripwire Enterprise (extended), OSSEC (extended), Wazuh FIM (extended), Qualys FIM (extended), BeyondTrust File Integrity Monitor

**Cloud Workload Identity**
SPIFFE / SPIRE, HashiCorp Boundary, Azure Workload Identity, AWS IAM Roles Anywhere, GCP Workload Identity Federation

**Database Encryption**
Vormetric / Thales CipherTrust, Voltage SecureData (Micro Focus / OpenText), IBM Guardium Data Protection Encryption, Protegrity, comforte AG

**Extended Web Filtering**
Forcepoint Web Security (extended), Symantec Web Security Service, Cisco Umbrella DNS Filtering, Sophos Web Gateway, Trend Micro InterScan Web Security

**Cloud Native Audit**
Falco Audit (extended), KubeAudit, Audit2RBAC, StackRox Compliance / Red Hat ACS, Tracee (Aqua Security)

**Extended Anti-Phishing**
Cofense Triage, KnowBe4 PhishER, IRONSCALES (extended), Avanan Email Security, Vade Secure (extended)

**API Discovery & Posture**
Salt Security (extended), Noname Security (Akamai), Wallarm, Traceable AI, Apiiro

**Container Image Signing**
Sigstore Cosign, Notary v2 (extended), Docker Content Trust, OPA Conftest, Open Policy Agent (Container policies)

**Extended Privileged Session**
CyberArk PSM (extended), BeyondTrust Privileged Remote Access (extended), Centrify Cloud Suite (extended), Senhasegura Crypto Appliance, Saviynt PAM

**Cloud Identity Threat Detection**
Push Security, Permiso Identity Detection, Authomize, Sweet ITDR, Spera Identity

**Extended IGA (Identity Governance)**
SailPoint IdentityNow, SailPoint IdentityIQ (extended), Saviynt EIC (extended), Omada Identity Suite, IBM Security Verify Governance

**Extended Cloud Storage**
AWS S3 Access Logs (extended), Azure Blob Storage Audit, GCP Cloud Storage Audit, MinIO Audit, Wasabi Object Storage Audit

**Extended SaaS**
Atlassian Cloud Audit (extended), GitHub Enterprise Audit (extended), GitLab Enterprise Audit (extended), Bitbucket Cloud Audit, Linear Audit

**Extended Container Registry**
Harbor (extended), JFrog Artifactory (extended), Sonatype Nexus (extended), GitHub Container Registry, Docker Hub Audit

**Cloud Network Security**
AWS VPC Flow Logs (extended), Azure NSG Flow Logs (extended), GCP VPC Flow Logs (extended), AWS Network Firewall, Azure Firewall

**Extended Cloud Compliance**
AWS Audit Manager, Azure Compliance Manager, GCP Security Command Center Compliance, Oracle Cloud Compliance, IBM Cloud Security and Compliance Center

**Extended Privileged Access Audit**
CyberArk Audit (extended), BeyondTrust SmartRules, Centrify Audit Trail, Senhasegura Audit, Wallix Privileged Access Audit

**Extended Vulnerability Assessment**
Tenable Lumin (extended), Qualys VMDR (extended), Rapid7 InsightVM (extended), Tripwire IP360 (extended), Frontline.Cloud (Digital Defense)

**Cloud-Native Application Protection Platform (CNAPP)**
Wiz CNAPP (extended), Orca CNAPP (extended), Lacework CNAPP (extended), Prisma Cloud CNAPP (extended), Sysdig Secure CNAPP (extended)

**Universal Log Coverage Wrap-Up**
Suricata IDS Audit, Zeek / Bro Audit, Wazuh Manager Audit, Graylog Audit, Elastic Stack Audit

**Extended Build Pipeline Security**
Jenkins (extended), CircleCI Audit, GitHub Actions Audit, GitLab CI Audit, Buildkite Audit

**Extended Secrets Management**
HashiCorp Vault (extended), AWS Secrets Manager (extended), Azure Key Vault (extended), GCP Secret Manager, Doppler Secrets

**Extended Threat Modeling**
Microsoft Threat Modeling Tool, OWASP Threat Dragon, IriusRisk, ThreatModeler, SD Elements (Security Compass)

**Extended Cloud Networking**
AWS Transit Gateway Logs, Azure Virtual WAN Logs, GCP Cloud Router Logs, AWS Direct Connect Logs, Azure ExpressRoute Logs

**Extended IAM Privilege**
AWS Permission Boundaries Audit, Azure RBAC Audit, GCP IAM Conditions Audit, Cyclops Identity Verification, Veza Authorization Platform

**Extended Cryptocurrency Forensics**
Crystal Blockchain (Bitfury), Merkle Science, Coinpath (Bitquery), Whale Alert, Glassnode On-Chain

**Extended Mobile Threat Defense**
Lookout MTD (extended), Zimperium MTD (extended), Pradeo Mobile Security, Better Mobile Security, Wandera / Jamf MTD (extended)

**Extended SaaS Audit**
DocuSign Audit, Box Enterprise Audit, Egnyte Audit, Citrix ShareFile Audit, Asana Enterprise Audit

**Extended IoT Threat Detection**
Microsoft Defender for IoT (extended analytics), Armis (extended analytics), Forescout eyeInspect (extended analytics), Claroty xDome (extended analytics), Nozomi Networks Vantage (extended analytics)

**Extended Vulnerability Disclosure**
HackerOne, Bugcrowd, Synack, Intigriti, YesWeHack

**Extended Authentication Tokens**
JWT Audit (extended), OAuth Token Audit, OIDC Token Audit, SAML Audit (extended), Kerberos Audit (extended)

**Extended Database Auditing**
Oracle Database Vault, MySQL Enterprise Audit, PostgreSQL Audit (extended), MongoDB Audit (extended), Microsoft SQL Server Audit (extended)

**Extended Cloud Database Security**
Snowflake Access History (extended), Databricks Unity Catalog (extended), AWS DynamoDB Audit, Azure Cosmos DB Audit, GCP Spanner Audit

**Extended Browser Telemetry**
Google Chrome Enterprise (extended), Microsoft Edge for Business (extended), Mozilla Firefox Enterprise, Brave Browser Enterprise, Vivaldi Browser Enterprise

**Extended File Sharing Audit**
OneDrive for Business (extended), Google Drive Enterprise (extended), Dropbox Business (extended), Box Governance (extended), SharePoint Online Audit (extended)

**Extended Code Security**
Snyk Code (extended), Checkmarx CxSAST (extended), Veracode SAST (extended), SonarQube (extended), Fortify Static Code (OpenText)

**Extended Penetration Testing**
Cobalt.io, Synack Crowdsourced Pentest, NetSPI Resolve, Bishop Fox Cosmos, Pentera Automated Pentest

**Extended Bug Bounty**
HackerOne (extended), Bugcrowd (extended), Synack (extended), YesWeHack (extended), Open Bug Bounty

**Extended OT Network Security**
Tenable.ot (extended), Claroty CTD (extended analytics), Nozomi Guardian (extended), Dragos Sitestore, Forescout SilentDefense (extended)

**Extended Encryption Keys**
AWS KMS (extended audit), Azure Key Vault (extended audit), GCP Cloud KMS (extended audit), HashiCorp Vault Transit (extended), Thales CipherTrust Manager (extended)

**Extended Cloud DLP**
Microsoft Purview DLP (extended), Google Cloud DLP, AWS Macie (extended), Symantec DLP Cloud (extended), Forcepoint DLP Cloud

**Extended Web Application Security**
F5 Distributed Cloud Web App, Imperva DDoS Protection, Cloudflare Bot Management, AWS Shield Advanced, Azure DDoS Protection

**Extended Active Directory Security**
Microsoft Defender for Identity (extended), Quest Active Roles (extended), Tenable.ad, Semperis ADFR, Netwrix Auditor for AD

**Extended Cloud Workload Telemetry**
AWS GuardDuty (extended), Azure Defender (extended), GCP Security Command Center (extended), Falco Cloud Provider, Sysdig Cloud Native (extended)

**Extended Container Orchestration**
Red Hat OpenShift Audit (extended), Rancher Audit (extended), VMware Tanzu Audit, Mirantis Container Cloud, Nomad (HashiCorp) Audit

**Extended Hardware Security Modules**
Thales Luna HSM, Entrust nShield (extended), AWS CloudHSM (extended audit), Azure Dedicated HSM, Utimaco SecurityServer

**Extended Privacy / Data Subject Requests**
OneTrust DSAR, BigID Privacy Suite (extended), TrustArc DSR, DataGrail, Privya AI

**Extended Endpoint Telemetry**
CrowdStrike Falcon LogScale, SentinelOne Storyline, Microsoft Defender XDR Telemetry, Cortex XDR Telemetry, Trend Micro Vision One Telemetry

**Extended Cloud Logging Aggregators**
Datadog Logs, New Relic Logs, Logz.io, Sumo Logic Logs (extended), Better Stack Logs (Logtail)

**Extended Cyber Threat Intelligence Feeds**
AlienVault OTX (extended), Mandiant Threat Intelligence (extended), CrowdStrike Falcon Intel, Recorded Future Intel (extended), IBM X-Force Exchange (extended)

**Extended Identity Providers**
Okta Workforce Identity (extended), Microsoft Entra ID (extended), Google Workspace Cloud Identity (extended), Ping Identity DaVinci, Auth0 (Okta) Audit

**Extended Mainframe Security**
IBM RACF (extended), CA ACF2 (Broadcom), CA Top Secret (Broadcom), z/OS Audit (extended), BMC AMI Security

**Extended Storage Security**
Pure Storage Audit, NetApp ONTAP Audit (extended), Dell EMC Audit (extended), HPE 3PAR Audit, Hitachi Vantara Audit

**Extended Backup Verification**
Veeam Backup Verification (extended), Cohesity DataLock, Rubrik Air-Gap, Commvault Air-Gap Backup, Druva Inviolable Backup

**Extended Cloud Network Detection**
AWS GuardDuty Network (extended), Azure Network Watcher Threat, GCP VPC Service Controls (extended), AWS VPC Lattice, Azure Application Gateway WAF (extended)

**Extended XDR**
CrowdStrike Falcon Insight XDR, SentinelOne Singularity XDR, Microsoft Sentinel XDR, Cortex XDR (extended), Trellix XDR (FireEye / McAfee)

**Extended Email Gateway**
Proofpoint Email Protection (extended), Mimecast Email Security (extended), Cisco Secure Email (extended), Microsoft Defender for Office 365 (extended), Barracuda Email Gateway (extended)

**Extended Cloud Audit Logs**
AWS CloudTrail Lake, Azure Monitor Activity Logs, GCP Cloud Logging Audit, Oracle Cloud Activity, IBM Cloud Activity Tracker (extended)

**Extended Identity Threat Detection**
Microsoft Defender for Identity (extended ITDR), CrowdStrike Falcon Identity Protection, Silverfort, Authomize ITDR, Oort Identity

**Extended Public Cloud Native Security**
AWS Inspector (extended), AWS Detective (extended), Azure Sentinel Fusion, GCP Chronicle (extended), AWS Config Conformance Pack

**Extended Email Encryption**
Virtru Email Encryption, Zix Encrypt (OpenText), Echoworx, Voltage SecureMail (OpenText), Trustifi

**Extended Threat Hunting Platforms**
Hunters AI Threat Hunting, Cyborg Security HUNTER (extended), Recorded Future Hunting Pack, Vectra Cognito Recall, Sumo Logic Cloud SIEM Hunting

**Extended GDPR / DPIA Tools**
OneTrust Privacy Assessment (extended), TrustArc DPIA, BigID DPIA, Privya DPIA, IAPP Privacy Templates

**Extended OT Asset Management**
Tenable OT Security Asset Management, Claroty xDome Asset Inventory, Nozomi Networks Asset Intelligence, Forescout Asset Inventory OT, Armis OT Asset Discovery

**Extended Encryption-at-Rest**
Bitlocker Audit (Microsoft), FileVault Audit (Apple), LUKS Audit (Linux), VMware vSAN Encryption Audit, Azure Disk Encryption Audit

**Extended Threat Detection**
Vectra AI Detect (extended), Darktrace Antigena (extended), CrowdStrike Falcon Insight (extended), Microsoft Sentinel Detect, Cortex XDR Detect (extended)

**Extended Cloud Container Network**
Cilium NetworkPolicy Audit (extended), Calico Cloud (Tigera), AWS App Mesh Control Plane, Azure Service Fabric Mesh, GCP Cloud Service Mesh

**Extended Application Performance Security**
New Relic Vulnerability Management, Datadog ASM (extended), AppDynamics (Cisco Secure), Dynatrace AppSec (extended), Sumo Logic Application Observability

**Extended Cloud Multi-Cloud Posture**
Wiz Multi-Cloud (extended), Orca Multi-Cloud (extended), Lacework Multi-Cloud (extended), Prisma Cloud Multi-Cloud (extended), CrowdStrike Falcon Cloud Security (extended)

**Universal Coverage Final Pass**
Open Source SIEM Federation, Cross-Cloud Audit Aggregation, Unified Identity Risk Score, Universal Asset Telemetry, Federated Threat Intelligence Mesh

**Quantum Resistant Cryptography Telemetry**
NIST PQC Algorithm Audit (Kyber/Dilithium), CRYSTALS-Kyber Key Exchange, FALCON Signature Audit, SPHINCS+ Hash-Based Signature Audit, BIKE / HQC Code-Based Crypto Audit

**Distributed Ledger Audit**
Hyperledger Fabric Audit, R3 Corda Audit, Ethereum Enterprise Audit, Quorum (ConsenSys) Audit, Hedera Hashgraph Audit

**Confidential Computing Audit**
Intel SGX Attestation, AMD SEV-SNP Audit, Azure Confidential VMs Audit, AWS Nitro Enclaves Audit, GCP Confidential VMs Audit

**Extended Industrial Cybersecurity**
TXOne Networks, Otorio RAM2, Mission Secure, OPSWAT Industrial, Owl Cyber Defense (Data Diodes)

**Edge Computing Security**
AWS IoT Greengrass, Azure IoT Edge, Google Distributed Cloud Edge, Cisco Edge Intelligence, Cloudflare Workers Audit

**Extended Application Workload Protection**
Aqua Security Workload, Sysdig Falco Workload (extended), CrowdStrike Falcon for Workloads, Microsoft Defender for Servers, Trend Micro Workload Security

**Extended Cloud SOAR**
Microsoft Sentinel SOAR (extended), Splunk SOAR Cloud (extended), Cortex XSOAR Cloud (extended), IBM SOAR Cloud, ServiceNow Security Operations SOAR Cloud

**Extended Public Cloud DLP**
AWS Macie (extended classification), Azure Information Protection Cloud, Google Cloud DLP Discovery, Oracle Cloud Data Safe, IBM Cloud Pak for Security DLP

**Extended Cloud Container Build**
Sysdig Image Scanner, Aqua Security Image Scanner, Snyk Container Image, Anchore Container Image, Twistlock Image (Prisma)

**Extended Cloud Audit Visualization**
AWS Security Hub Findings, Azure Defender Recommendations, GCP Security Command Center Findings, Falco Sidekick Visualization, Wazuh Dashboard Visualization

---

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DATABASE_URL` | **Yes** | — | PostgreSQL connection string |
| `SESSION_SECRET` | **Yes** | — | Min 32 chars, random string |
| `NODE_ENV` | No | `development` | Set to `production` in prod |
| `PORT` | No | `5000` | HTTP port |
| `ANTHROPIC_API_KEY` | No | — | Enables Claude AI features |
| `OPENAI_API_KEY` | No | — | Enables OpenAI AI features |
| `OLLAMA_BASE_URL` | No | `http://localhost:11434` | Local Ollama endpoint |
| `SENDGRID_API_KEY` | No | — | Email alert notifications |
| `MINIO_ENDPOINT` | No | `http://localhost:9000` | Cold storage (S3-compatible) |

See `.env.example` for the full list.

---

## Scaling

| Deployment | EPS | Config |
|-----------|-----|--------|
| Laptop | ~1K | Single process |
| Small team | ~10K | Single server + Ollama |
| Medium MSSP | ~100K | `CLUSTER_WORKERS=8` |
| Large MSSP | ~500K | Multi-worker + NVMe |

---

## Troubleshooting

**"Cannot connect to database"**
- Check `DATABASE_URL` in `.env`
- Ensure PostgreSQL is running: `sudo systemctl status postgresql`
- Run `npm run db:push` to create tables

**"Session secret too short"**
- Generate: `openssl rand -hex 32`
- Set in `.env`: `SESSION_SECRET=<output>`

**AI features not working**
- Add an API key to `.env` (Anthropic or OpenAI) **or** run Ollama locally
- Go to Settings → AI Models → Add Model

**Empty dashboard after install**
- Run the demo seeder: `POST /api/demo/seed` with `{"scenario":"all"}`

**Docker logs**
```bash
docker compose logs -f exsiem
docker compose logs -f db
```

---

## License

Open source. See [LICENSE](LICENSE).

---

## Version

0.8.2 — See [CHANGELOG.md](CHANGELOG.md) for full history.
