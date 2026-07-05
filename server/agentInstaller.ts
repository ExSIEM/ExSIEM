/**
 * Per-OS installer generators for the ExSIEM endpoint agent.
 *
 * Each generator produces a ready-to-run installer with the target agent's
 * server URL and API key baked in, so an operator can download it from the
 * Agents page and run it with no manual configuration. The plaintext key is
 * only ever written into the returned file body (served over an
 * admin-authenticated, no-store response) — never placed in a URL.
 *
 * Script installers (sh / command / ps1) fetch the agent runtime files from
 * the server's /downloads/agent/ path; the Debian package embeds them.
 *
 * Pure string/Buffer templating plus a tiny ar+tar+gzip writer for the .deb —
 * no new dependencies (Node's zlib is built in).
 */

import { gzipSync } from "zlib";

// The canonical agent runtime version. MUST match AGENT_VERSION in
// agent/exsiem-agent.js — the signed self-upgrade version endpoint
// (GET /api/agents/version) advertises this and agents semver-compare it.
export const AGENT_VERSION = "1.29.3";
export const RUNTIME_JS = ["exsiem-agent.js", "exsiem-sca.js", "exsiem-inventory.js", "exsiem-deps.js", "exsiem-spool.js", "exsiem-rootcheck.js", "exsiem-whodata.js", "exsiem-regfim.js", "exsiem-actions.js", "exsiem-threatscan.js", "exsiem-predetect.js", "exsiem-netmon.js", "exsiem-container.js", "exsiem-selfupdate.js", "exsiem-selfprotect.js", "exsiem-livequery.js", "exsiem-mtls.js", "exsiem-logpipe.js", "exsiem-cloudmeta.js", "exsiem-proctree.js", "exsiem-credguard.js", "exsiem-persist.js", "exsiem-identity.js", "exsiem-usbmon.js", "exsiem-fwmon.js", "exsiem-kmod.js", "exsiem-dnsmon.js", "exsiem-cryptomine.js", "exsiem-ktelemetry.js", "exsiem-ktelfetch.js"];
const RUNTIME_POLICY = "sca-policies/linux-baseline.json";

export type InstallerOs = "windows" | "linux" | "debian" | "macos" | "docker";

export interface InstallerOpts {
  agentName: string;
  apiKey: string;
  baseUrl: string; // no trailing slash
}

export interface RuntimeFile {
  /** path relative to the agent install dir, e.g. "exsiem-agent.js" */
  name: string;
  content: Buffer;
}

export interface GeneratedInstaller {
  filename: string;
  contentType: string;
  body: Buffer;
}

// ── Value escaping ────────────────────────────────────────────────────────────
// baseUrl is derived from the Host header, so treat it as untrusted and keep
// only a plausible scheme://host[:port][/path]. apiKey is server-generated
// (`exs_` + hex) but escaped anyway for defense in depth.
function sanitizeBaseUrl(url: string): string {
  const cleaned = String(url).trim().replace(/\/+$/, "");
  if (!/^https?:\/\/[A-Za-z0-9.\-:_/]+$/.test(cleaned)) {
    throw new Error("Unsafe base URL for installer generation");
  }
  return cleaned;
}

// Strip control characters (notably CR/LF) from free-text values that get
// interpolated into generated installer comment lines. Without this, an agent
// name containing a newline could terminate the comment and inject a command
// that runs when the installer is executed as root/SYSTEM. The agent name is
// only ever used for display, so replacing control chars with a space is safe
// and lossless for legitimate names.
function safeText(v: string): string {
  return String(v ?? "").replace(/[\x00-\x1f\x7f]/g, " ").slice(0, 200);
}

// Escape for embedding inside a double-quoted shell string (also strips
// control chars first so escaping can't be bypassed with an embedded newline).
function shDq(v: string): string {
  return safeText(v).replace(/(["\\$`])/g, "\\$1");
}

// Escape for embedding inside a double-quoted PowerShell string.
function psDq(v: string): string {
  return safeText(v).replace(/(["`$])/g, "`$1");
}

// ── Linux (systemd) ───────────────────────────────────────────────────────────
function buildLinuxSh(opts: InstallerOpts): GeneratedInstaller {
  const url = sanitizeBaseUrl(opts.baseUrl);
  const body = `#!/usr/bin/env bash
# ExSIEM endpoint agent installer (Linux / systemd) for "${shDq(opts.agentName)}"
set -euo pipefail

EXSIEM_URL="${shDq(url)}"
EXSIEM_API_KEY="${shDq(opts.apiKey)}"
INSTALL_DIR="/opt/exsiem-agent"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (e.g. sudo bash $0)." >&2
  exit 1
fi

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js 18+ is required but was not found." >&2
  echo "Install it (e.g. 'apt-get install -y nodejs' or via https://nodejs.org) and re-run." >&2
  exit 1
fi

DL() { curl -fsSL "$1" -o "$2" 2>/dev/null || wget -qO "$2" "$1"; }

mkdir -p "$INSTALL_DIR/sca-policies"
for f in ${RUNTIME_JS.join(" ")}; do
  DL "$EXSIEM_URL/downloads/agent/$f" "$INSTALL_DIR/$f"
done
DL "$EXSIEM_URL/downloads/agent/${RUNTIME_POLICY}" "$INSTALL_DIR/${RUNTIME_POLICY}" || true

cat > "$INSTALL_DIR/agent-config.json" <<EOF
{
  "url": "$EXSIEM_URL",
  "apiKey": "$EXSIEM_API_KEY"
}
EOF
chmod 600 "$INSTALL_DIR/agent-config.json"

NODE_BIN="$(command -v node)"
cat > /etc/systemd/system/exsiem-agent.service <<EOF
[Unit]
Description=ExSIEM Endpoint Agent
After=network.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
ExecStart=$NODE_BIN $INSTALL_DIR/exsiem-agent.js
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable exsiem-agent
systemctl restart exsiem-agent
echo "ExSIEM agent installed and started. Check: systemctl status exsiem-agent"
`;
  return { filename: "exsiem-agent-install-linux.sh", contentType: "text/x-shellscript; charset=utf-8", body: Buffer.from(body, "utf8") };
}

// ── macOS (launchd) ───────────────────────────────────────────────────────────
function buildMacCommand(opts: InstallerOpts): GeneratedInstaller {
  const url = sanitizeBaseUrl(opts.baseUrl);
  const body = `#!/bin/bash
# ExSIEM endpoint agent installer (macOS / launchd) for "${shDq(opts.agentName)}"
# Double-click in Finder or run: bash exsiem-agent-install-macos.command
set -euo pipefail

EXSIEM_URL="${shDq(url)}"
EXSIEM_API_KEY="${shDq(opts.apiKey)}"
INSTALL_DIR="/opt/exsiem-agent"
PLIST="/Library/LaunchDaemons/com.exsiem.agent.plist"

if [ "$(id -u)" -ne 0 ]; then
  echo "Elevating with sudo..." >&2
  exec sudo bash "$0" "$@"
fi

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js 18+ is required but was not found. Install it (e.g. 'brew install node') and re-run." >&2
  exit 1
fi

mkdir -p "$INSTALL_DIR/sca-policies"
for f in ${RUNTIME_JS.join(" ")}; do
  curl -fsSL "$EXSIEM_URL/downloads/agent/$f" -o "$INSTALL_DIR/$f"
done
curl -fsSL "$EXSIEM_URL/downloads/agent/${RUNTIME_POLICY}" -o "$INSTALL_DIR/${RUNTIME_POLICY}" || true

cat > "$INSTALL_DIR/agent-config.json" <<EOF
{
  "url": "$EXSIEM_URL",
  "apiKey": "$EXSIEM_API_KEY"
}
EOF
chmod 600 "$INSTALL_DIR/agent-config.json"

NODE_BIN="$(command -v node)"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.exsiem.agent</string>
  <key>ProgramArguments</key>
  <array><string>$NODE_BIN</string><string>$INSTALL_DIR/exsiem-agent.js</string></array>
  <key>WorkingDirectory</key><string>$INSTALL_DIR</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
EOF

launchctl unload "$PLIST" 2>/dev/null || true
launchctl load "$PLIST"
echo "ExSIEM agent installed and started (launchd: com.exsiem.agent)."
`;
  return { filename: "exsiem-agent-install-macos.command", contentType: "text/x-shellscript; charset=utf-8", body: Buffer.from(body, "utf8") };
}

// ── Windows (scheduled task as SYSTEM) ────────────────────────────────────────
function buildWindowsPs1(opts: InstallerOpts): GeneratedInstaller {
  const url = sanitizeBaseUrl(opts.baseUrl);
  const body = `# ExSIEM endpoint agent installer (Windows) for "${psDq(opts.agentName)}"
# Run in an elevated PowerShell:  powershell -ExecutionPolicy Bypass -File exsiem-agent-install-windows.ps1
# Supported: Windows 10 / 11 and Windows Server 2016 / 2019 / 2022 / 2025
# (Windows PowerShell 5.1+; the ScheduledTasks module ships with all of these).
$ErrorActionPreference = "Stop"

# Windows Server 2016 and older Windows 10 builds run PowerShell 5.1, whose
# .NET default negotiates only TLS 1.0/1.1 — so Invoke-WebRequest to a modern
# HTTPS server (TLS 1.2+) fails outright. Force TLS 1.2 (and 1.3 where the
# runtime supports it) before any download. Uses the numeric protocol values so
# it never throws on a runtime missing a named enum member.
try {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 -bor 12288
} catch {
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
}

$ExsiemUrl = "${psDq(url)}"
$ExsiemApiKey = "${psDq(opts.apiKey)}"
$InstallDir = "C:\\ExSIEM-Agent"

$node = Get-Command node -ErrorAction SilentlyContinue
if (-not $node) {
  Write-Error "Node.js 18+ is required but was not found. Install from https://nodejs.org and re-run."
  exit 1
}
# Reject a too-old Node (the agent targets Node 18+). Parse "vXX.Y.Z".
try {
  $nodeVer = (& node -v) -replace '[^0-9.]',''
  $nodeMajor = [int]($nodeVer.Split('.')[0])
  if ($nodeMajor -lt 18) {
    Write-Error "Node.js 18+ is required but found v$nodeVer. Upgrade from https://nodejs.org and re-run."
    exit 1
  }
} catch { }

New-Item -ItemType Directory -Force -Path "$InstallDir\\sca-policies" | Out-Null
# -UseBasicParsing: required on Server Core / freshly-imaged hosts where the IE
# engine Invoke-WebRequest otherwise depends on has never been initialized (it
# is the default and harmless on Windows 10/11 and Server 2019+).
foreach ($f in ${JSON.stringify(RUNTIME_JS)}) {
  Invoke-WebRequest -UseBasicParsing -Uri "$ExsiemUrl/downloads/agent/$f" -OutFile "$InstallDir\\$f"
}
try { Invoke-WebRequest -UseBasicParsing -Uri "$ExsiemUrl/downloads/agent/${RUNTIME_POLICY}" -OutFile "$InstallDir\\sca-policies\\linux-baseline.json" } catch {}

$config = @{ url = $ExsiemUrl; apiKey = $ExsiemApiKey } | ConvertTo-Json
Set-Content -Path "$InstallDir\\agent-config.json" -Value $config -Encoding UTF8

$nodePath = $node.Source
$action = New-ScheduledTaskAction -Execute $nodePath -Argument "$InstallDir\\exsiem-agent.js" -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
# Robustness for a long-lived agent across every Windows edition:
#  - ExecutionTimeLimit 0  → disable the DEFAULT 72-hour limit, which would
#    otherwise make Windows STOP the agent after 3 days of uptime.
#  - AllowStartIfOnBatteries / DontStopIfGoingOnBatteries → keep it running on
#    Windows 10/11 laptops (default task settings kill tasks on battery).
#  - RestartCount/Interval → auto-recover from a crash without a reboot.
$settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName "ExSIEM Agent" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName "ExSIEM Agent"
Write-Host "ExSIEM agent installed and started (scheduled task 'ExSIEM Agent')."
`;
  return { filename: "exsiem-agent-install-windows.ps1", contentType: "application/octet-stream", body: Buffer.from(body, "utf8") };
}

// ── Docker ────────────────────────────────────────────────────────────────────
function buildDockerCompose(opts: InstallerOpts): GeneratedInstaller {
  const url = sanitizeBaseUrl(opts.baseUrl);
  const dl = RUNTIME_JS.map((f) => `wget -qO /app/${f} ${url}/downloads/agent/${f}`).join(" && ");
  const body = `# ExSIEM endpoint agent (Docker) for "${safeText(opts.agentName)}"
# Save as docker-compose.yml and run:  docker compose up -d
services:
  exsiem-agent:
    image: node:20-alpine
    container_name: exsiem-agent
    restart: unless-stopped
    network_mode: host
    environment:
      EXSIEM_URL: "${url}"
      EXSIEM_API_KEY: "${opts.apiKey}"
    volumes:
      - /var/log:/var/log:ro
    working_dir: /app
    command:
      - sh
      - -c
      - "mkdir -p /app/sca-policies && ${dl} && node exsiem-agent.js"
`;
  return { filename: "docker-compose.yml", contentType: "application/x-yaml; charset=utf-8", body: Buffer.from(body, "utf8") };
}

// ── Debian .deb (minimal ar + ustar tar + gzip, no deps) ──────────────────────
function tarHeader(name: string, size: number, mode: number, typeflag: string): Buffer {
  const h = Buffer.alloc(512, 0);
  const put = (str: string, off: number, len: number) => { h.write(str.slice(0, len), off, "utf8"); };
  put(name, 0, 100);
  put(mode.toString(8).padStart(7, "0") + "\0", 100, 8);
  put("0000000\0", 108, 8); // uid
  put("0000000\0", 116, 8); // gid
  put(size.toString(8).padStart(11, "0") + "\0", 124, 12);
  put("00000000000\0", 136, 12); // mtime 0 (deterministic)
  h.write("        ", 148, 8, "ascii"); // checksum placeholder (8 spaces)
  put(typeflag, 156, 1);
  put("ustar\0", 257, 6);
  put("00", 263, 2);
  put("root", 265, 32);
  put("root", 297, 32);
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += h[i];
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148, 8, "ascii");
  return h;
}

interface TarEntry { name: string; content?: Buffer; mode: number; dir?: boolean; }

function buildTarGz(entries: TarEntry[]): Buffer {
  const chunks: Buffer[] = [];
  for (const e of entries) {
    if (e.dir) {
      chunks.push(tarHeader(e.name.endsWith("/") ? e.name : e.name + "/", 0, e.mode, "5"));
    } else {
      const data = e.content ?? Buffer.alloc(0);
      chunks.push(tarHeader(e.name, data.length, e.mode, "0"));
      chunks.push(data);
      const pad = (512 - (data.length % 512)) % 512;
      if (pad) chunks.push(Buffer.alloc(pad, 0));
    }
  }
  chunks.push(Buffer.alloc(1024, 0)); // two zero blocks = end of archive
  return gzipSync(Buffer.concat(chunks));
}

function arMember(name: string, data: Buffer, mode: string): Buffer {
  const header = Buffer.alloc(60, 0x20); // space-filled
  header.write(name.padEnd(16, " "), 0, 16, "ascii");
  header.write("0".padEnd(12, " "), 16, 12, "ascii");       // mtime
  header.write("0".padEnd(6, " "), 28, 6, "ascii");          // uid
  header.write("0".padEnd(6, " "), 34, 6, "ascii");          // gid
  header.write(mode.padEnd(8, " "), 40, 8, "ascii");         // mode
  header.write(String(data.length).padEnd(10, " "), 48, 10, "ascii"); // size
  header.write("`\n", 58, 2, "ascii");                       // magic
  const out = [header, data];
  if (data.length % 2 === 1) out.push(Buffer.from("\n", "ascii")); // even-align
  return Buffer.concat(out);
}

function buildDeb(opts: InstallerOpts, runtimeFiles: RuntimeFile[]): GeneratedInstaller {
  const url = sanitizeBaseUrl(opts.baseUrl);

  const control =
    `Package: exsiem-agent\n` +
    `Version: ${AGENT_VERSION}\n` +
    `Section: admin\n` +
    `Priority: optional\n` +
    `Architecture: all\n` +
    `Depends: nodejs (>= 18)\n` +
    `Maintainer: ExSIEM <noreply@exsiem.local>\n` +
    `Description: ExSIEM Endpoint Agent\n` +
    ` Lightweight endpoint agent for log collection, file integrity monitoring,\n` +
    ` configuration assessment, and asset inventory.\n`;

  const postinst = `#!/bin/sh
set -e
CONFIG="/opt/exsiem-agent/agent-config.json"
if [ ! -f "$CONFIG" ]; then
  cat > "$CONFIG" <<EOF
{
  "url": "${shDq(url)}",
  "apiKey": "${shDq(opts.apiKey)}"
}
EOF
  chmod 600 "$CONFIG"
fi
cat > /etc/systemd/system/exsiem-agent.service <<EOF
[Unit]
Description=ExSIEM Endpoint Agent
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/exsiem-agent
ExecStart=/usr/bin/node /opt/exsiem-agent/exsiem-agent.js
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload || true
systemctl enable exsiem-agent || true
systemctl restart exsiem-agent || true
exit 0
`;

  const controlTar = buildTarGz([
    { name: "./control", content: Buffer.from(control, "utf8"), mode: 0o644 },
    { name: "./postinst", content: Buffer.from(postinst, "utf8"), mode: 0o755 },
  ]);

  const dataEntries: TarEntry[] = [
    { name: "./opt/", mode: 0o755, dir: true },
    { name: "./opt/exsiem-agent/", mode: 0o755, dir: true },
    { name: "./opt/exsiem-agent/sca-policies/", mode: 0o755, dir: true },
  ];
  for (const f of runtimeFiles) {
    dataEntries.push({ name: `./opt/exsiem-agent/${f.name}`, content: f.content, mode: 0o644 });
  }
  const dataTar = buildTarGz(dataEntries);

  const deb = Buffer.concat([
    Buffer.from("!<arch>\n", "ascii"),
    arMember("debian-binary", Buffer.from("2.0\n", "ascii"), "100644"),
    arMember("control.tar.gz", controlTar, "100644"),
    arMember("data.tar.gz", dataTar, "100644"),
  ]);

  return { filename: "exsiem-agent.deb", contentType: "application/vnd.debian.binary-package", body: deb };
}

// ── Dispatch ──────────────────────────────────────────────────────────────────
export function generateInstaller(
  os: InstallerOs,
  opts: InstallerOpts,
  runtimeFiles: RuntimeFile[],
): GeneratedInstaller {
  switch (os) {
    case "linux":   return buildLinuxSh(opts);
    case "macos":   return buildMacCommand(opts);
    case "windows": return buildWindowsPs1(opts);
    case "docker":  return buildDockerCompose(opts);
    case "debian":  return buildDeb(opts, runtimeFiles);
    default: throw new Error(`Unsupported installer OS: ${os}`);
  }
}

export const INSTALLER_OS_LIST: InstallerOs[] = ["windows", "linux", "debian", "macos", "docker"];
