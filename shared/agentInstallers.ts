/**
 * Single source of truth for the agent-installer options the Agents page shows
 * (OS dropdown → download → run command). The server's generateInstaller()
 * produces exactly these filenames per OS; a test (tests/agent-installer.test.ts)
 * cross-checks this list against the server so the UI and the generated
 * installers can never silently drift.
 *
 * Pure data + one pure helper — safe to import from the client, server, or tests.
 *
 * #StumpIndustriesLLC;)
 */
import { normalizeCapabilityOs, type AgentOs } from "./agentCapabilities";

export type AgentInstallerOs = "windows-exe" | "windows" | "windows-ps1" | "linux" | "debian" | "macos" | "macos-pkg" | "docker";

export interface AgentInstallerOption {
  os: AgentInstallerOs;
  /** dropdown label */
  label: string;
  /** filename the server returns for this OS (must match generateInstaller) */
  filename: string;
  /** short description shown under the dropdown */
  blurb: string;
  /** copy-paste command the operator runs after downloading */
  installCmd: string;
}

export const AGENT_INSTALLER_OPTIONS: AgentInstallerOption[] = [
  {
    // FIRST because it is the one that always works. The MSI needs a package
    // built by CI, carried through a GitHub Release and customised with
    // msitools; each of those failed on a real server. This one the ExSIEM
    // server builds itself (server/agentExe.ts).
    os: "windows-exe",
    label: "Windows",
    filename: "ExSIEMAgent.exe",
    blurb: "One self-contained executable with this agent's server URL, key and the server's certificate already inside. Double-click it, click Yes when Windows asks for Administrator rights, and the agent checks it can reach ExSIEM, then installs itself as a SYSTEM scheduled task — no Windows Installer, no separate Node runtime, nothing to type.",
    installCmd: "ExSIEMAgent.exe",
  },
  {
    os: "windows",
    label: "Windows (MSI, for GPO)",
    filename: "ExSIEMAgent.msi",
    blurb: "The same install as a Windows Installer package, for GPO/SCCM deployment where an .msi is required. Needs the package cached on this server and msitools installed; the page says so when it is not.",
    // Double-clicking runs exactly this. Spelled out so a locked-down desktop
    // that blocks Explorer-launched installs still has a command to paste.
    installCmd: "msiexec /i ExSIEMAgent.msi",
  },
  {
    os: "windows-ps1",
    label: "Windows (PowerShell)",
    filename: "exsiem-agent-install-windows.ps1",
    blurb: "The PowerShell installer — the same install as the MSI, as a script. Use it when the MSI is unavailable on this server or when you want to read what runs. Run in an elevated PowerShell.",
    installCmd: "powershell -ExecutionPolicy Bypass -File .\\exsiem-agent-install-windows.ps1",
  },
  {
    os: "linux",
    label: "Linux",
    filename: "exsiem-agent-install-linux.sh",
    blurb: "Shell installer — installs a systemd service. Run as root. No prerequisites: it downloads and verifies a private Node runtime if the host does not already have Node 18+.",
    installCmd: "sudo bash exsiem-agent-install-linux.sh",
  },
  {
    os: "debian",
    label: "Debian / Ubuntu",
    filename: "exsiem-agent.deb",
    blurb: "Native .deb package — installs and starts the systemd service.",
    installCmd: "sudo apt install -y ./exsiem-agent.deb",
  },
  {
    // FIRST of the Mac options, and the one a Mac browser is offered
    // (detectAgentOs), for the same reason the .exe leads on Windows: it is
    // what a Mac user expects to double-click. Built by this server
    // (server/agentPkg.ts) with the agent's address, key and the server's
    // certificate inside, and it runs the same script as the Terminal option
    // below. Not signed by Apple, so Gatekeeper stops it once; the dialog's Mac
    // steps say where to allow it.
    os: "macos-pkg",
    label: "macOS",
    filename: "ExSIEMAgent.pkg",
    blurb: "A double-click Installer package with this agent's server URL, key and the server's certificate already inside — nothing to type. Built by this server and not signed by Apple, so the first time macOS says it cannot verify it: allow it in System Settings → Privacy & Security → Open Anyway, then Install.",
    installCmd: "sudo installer -pkg ~/Downloads/ExSIEMAgent.pkg -target /",
  },
  {
    os: "macos",
    label: "macOS (Terminal script)",
    filename: "exsiem-agent-install-macos.command",
    // "Requires Homebrew Node" was true once and then was not: the installer
    // gained the same private-Node download the Linux and PowerShell ones have
    // (it fetches the official build from nodejs.org, or from this server's
    // cache on an air-gapped network, and verifies it against SHASUMS256.txt
    // before use). Nothing updated this line, so the page kept telling
    // operators to put Homebrew on every Mac endpoint — which on a managed
    // fleet is not a small ask, and is the kind of stated prerequisite that
    // makes a platform get skipped rather than installed.
    // NOT "double-clickable", which it never was once downloaded: a browser
    // saves the file without permission to run, and macOS blocks a downloaded
    // script Apple has not notarised. Terminal runs it as-is. The package above
    // is the double-click form of this same script.
    blurb: "Installer script, run from Terminal — installs a launchd daemon and asks for your Mac password. No prerequisites: it downloads and verifies a private Node runtime if the Mac does not already have Node 18+.",
    installCmd: "bash ~/Downloads/exsiem-agent-install-macos.command",
  },
  {
    os: "docker",
    label: "Docker",
    filename: "docker-compose.yml",
    blurb: "docker-compose.yml with the key baked in.",
    installCmd: "docker compose up -d",
  },
];

/**
 * The agent OS an installer variant targets, for capability lookups. The
 * PowerShell script and the MSI install the SAME agent on the same OS; only the
 * packaging differs, so "windows-ps1" reports Windows capabilities rather than
 * falling through as an unknown platform with zero features.
 *
 * Delegates rather than repeating the map: a second copy beside the capability
 * table is how the two would come to disagree the next time a variant is added.
 */
export function capabilityOsFor(os: AgentInstallerOs): AgentOs {
  return normalizeCapabilityOs(os);
}

/** Every Windows packaging variant, in the order the page offers them. */
export const WINDOWS_INSTALLER_VARIANTS: AgentInstallerOs[] = ["windows-exe", "windows", "windows-ps1"];

/**
 * The installers that carry the server's certificate (server/lib/serverTrustAnchor.ts):
 * every one whose agent runs on Node against this server. Node verifies against
 * the CA list compiled into it — not the Windows store, not the macOS keychain,
 * not /etc/ssl — so on the default self-signed install each of these failed
 * until it carried the certificate. The Docker compose file is configured by
 * environment and does not carry it yet.
 */
export const TRUST_CARRYING_INSTALLER_VARIANTS: AgentInstallerOs[] = [...WINDOWS_INSTALLER_VARIANTS, "linux", "debian", "macos", "macos-pkg"];

/**
 * Best guess at which installer the operator wants, from the browser's
 * user-agent string.
 *
 * The Agents page used to hard-code `"windows"` on every path into the install
 * dialog. That is not a default so much as a coin-flip presented as an answer:
 * a Mac or Linux admin who did not notice the dropdown downloaded a PowerShell
 * script. Guessing from the UA is right most of the time and the dropdown is
 * still there — and prominent — when it is wrong.
 *
 * Deliberately conservative: an unrecognised UA returns `null` so the caller
 * makes the operator choose rather than inventing a platform. Debian cannot be
 * told from generic Linux by user-agent, so a Linux host resolves to `"linux"`
 * (the shell installer, which works on Debian too); the .deb is one dropdown
 * click away.
 *
 * It names the platform; the catalogue names the installer. What a platform is
 * offered is its LEAD installer — the first one listed above — so the order of
 * AGENT_INSTALLER_OPTIONS is the one place that decides it. Naming a variant
 * here is how the two came apart: the .exe was put first as "the one that
 * always works" while Windows browsers were still handed the MSI, which needs
 * a package this server may not have; and Macs were handed the Terminal script
 * after the double-click .pkg existed.
 *
 * Pure — takes the UA rather than reading `navigator`, so it is unit-testable.
 */
export function detectAgentOs(userAgent: string | null | undefined): AgentInstallerOs | null {
  const ua = String(userAgent ?? "");
  if (!ua) return null;
  // Order matters. "Macintosh" and "Windows" are unambiguous; Android and
  // CrOS both carry "Linux" in the UA and neither has an installer, so they
  // must be rejected BEFORE the Linux check rather than mapped onto it.
  if (/Windows NT|Win64|WOW64/i.test(ua)) return leadInstallerFor("windows");
  if (/Macintosh|Mac OS X/i.test(ua) && !/iPhone|iPad|iPod/i.test(ua)) return leadInstallerFor("macos");
  if (/Android|CrOS|iPhone|iPad|iPod/i.test(ua)) return null;
  if (/Linux|X11/i.test(ua)) return leadInstallerFor("linux");
  return null;
}

/**
 * The installer a platform is offered first: the first catalogue entry that
 * installs onto it. Windows → the .exe, macOS → the .pkg, Linux → the shell
 * installer.
 */
export function leadInstallerFor(platform: AgentOs): AgentInstallerOs | null {
  return AGENT_INSTALLER_OPTIONS.find((o) => capabilityOsFor(o.os) === platform)?.os ?? null;
}

/**
 * Default name for an agent created by the one-click "Download Agent" flow.
 * Time-injected so it's deterministic and unit-testable; base36 of the epoch
 * ms keeps it short and collision-resistant for interactive use.
 */
export function defaultEndpointAgentName(nowMs: number): string {
  return `endpoint-${Math.floor(nowMs).toString(36)}`;
}
