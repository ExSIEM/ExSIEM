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
 * Default name for an agent created by the one-click "Download Agent" flow.
 * Time-injected so it's deterministic and unit-testable; base36 of the epoch
 * ms keeps it short and collision-resistant for interactive use.
 */
export function defaultEndpointAgentName(nowMs: number): string {
  return `endpoint-${Math.floor(nowMs).toString(36)}`;
}
