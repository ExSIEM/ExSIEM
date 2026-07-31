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

export type AgentInstallerOs = "windows" | "linux" | "debian" | "macos" | "docker";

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
    os: "windows",
    label: "Windows",
    filename: "exsiem-agent-install-windows.ps1",
    blurb: "PowerShell installer — registers a startup scheduled task running as SYSTEM. Run in an elevated PowerShell.",
    installCmd: "powershell -ExecutionPolicy Bypass -File .\\exsiem-agent-install-windows.ps1",
  },
  {
    os: "linux",
    label: "Linux",
    filename: "exsiem-agent-install-linux.sh",
    blurb: "Shell installer — installs a systemd service. Run as root.",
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
    os: "macos",
    label: "macOS",
    filename: "exsiem-agent-install-macos.command",
    blurb: "Double-clickable installer — installs a launchd daemon. Requires Homebrew Node.",
    installCmd: "bash exsiem-agent-install-macos.command",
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
 * Pure — takes the UA rather than reading `navigator`, so it is unit-testable.
 */
export function detectAgentOs(userAgent: string | null | undefined): AgentInstallerOs | null {
  const ua = String(userAgent ?? "");
  if (!ua) return null;
  // Order matters. "Macintosh" and "Windows" are unambiguous; Android and
  // CrOS both carry "Linux" in the UA and neither has an installer, so they
  // must be rejected BEFORE the Linux check rather than mapped onto it.
  if (/Windows NT|Win64|WOW64/i.test(ua)) return "windows";
  if (/Macintosh|Mac OS X/i.test(ua) && !/iPhone|iPad|iPod/i.test(ua)) return "macos";
  if (/Android|CrOS|iPhone|iPad|iPod/i.test(ua)) return null;
  if (/Linux|X11/i.test(ua)) return "linux";
  return null;
}

/**
 * Default name for an agent created by the one-click "Download Agent" flow.
 * Time-injected so it's deterministic and unit-testable; base36 of the epoch
 * ms keeps it short and collision-resistant for interactive use.
 */
export function defaultEndpointAgentName(nowMs: number): string {
  return `endpoint-${Math.floor(nowMs).toString(36)}`;
}
