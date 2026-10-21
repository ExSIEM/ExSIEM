/**
 * Whether this server may download from the ExSIEM repository's GitHub
 * Releases or API — off while the repository is private (shared/brand.ts
 * BRAND_RELEASE_DOWNLOADS), on after the beta, and overridable per server.
 *
 * While it is off, nothing the server installs, builds or shows depends on
 * the repository being downloadable: the Windows .exe is built here from the
 * public nodejs.org runtime, the Linux/macOS installers come from this
 * server, and an update comes from the clone the operator installed from.
 */
import { BRAND_RELEASE_DOWNLOADS } from "@shared/brand";

/** "on"/"off" (or true/false, 1/0, yes/no) for one server; unset follows the build. */
export function releaseDownloadsEnabled(env?: NodeJS.ProcessEnv): boolean {
  const raw = env ? env.EXSIEM_RELEASE_DOWNLOADS : process.env.EXSIEM_RELEASE_DOWNLOADS;
  const v = String(raw ?? "").trim().toLowerCase();
  if (["on", "true", "1", "yes"].includes(v)) return true;
  if (["off", "false", "0", "no"].includes(v)) return false;
  return BRAND_RELEASE_DOWNLOADS;
}

/** What an operator is told instead of a release check during the beta. */
export const PRIVATE_BETA_UPDATE_NOTE =
  "ExSIEM is in private beta: its repository is private, so this server does not check GitHub Releases for a newer " +
  "version. To update, pull the clone you installed from and run:  sudo exsiem-update --source /path/to/your/clone";

/** What an operator is told about the Windows MSI during the beta. */
export const PRIVATE_BETA_MSI_NOTE =
  "The Windows MSI is published with GitHub Releases, which start after the private beta. Use the Windows .exe " +
  "(this server builds it) or the PowerShell installer meanwhile; a package you already have can be cached with " +
  "`bash tools/fetch-agent-msi.sh --from <file>`.";
