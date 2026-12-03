/**
 * What this server downloads from GitHub, and from where.
 *
 * Only ever the PUBLIC release repository (shared/brand.ts
 * BRAND_RELEASE_REPO_SLUG), which holds release files and no source: the
 * signed Windows MSI, the signed kernel-telemetry add-ons, and `latest.json`.
 * ExSIEM's source repository's releases and API are never downloaded from
 * (the server's own code comes from it only through exsiem-update's clone). Everything an install or an agent needs otherwise comes from this
 * server: the Windows .exe is built here from the public nodejs.org runtime,
 * and the Linux/macOS installers and agent updates are served from here.
 */
import { BRAND_RELEASE_DOWNLOADS, BRAND_RELEASE_REPO_SLUG, BRAND_RELEASE_REPO_URL } from "@shared/brand";

/** "on"/"off" (or true/false, 1/0, yes/no) for one server; unset follows the build. */
export function releaseDownloadsEnabled(env?: NodeJS.ProcessEnv): boolean {
  const raw = env ? env.EXSIEM_RELEASE_DOWNLOADS : process.env.EXSIEM_RELEASE_DOWNLOADS;
  const v = String(raw ?? "").trim().toLowerCase();
  if (["on", "true", "1", "yes"].includes(v)) return true;
  if (["off", "false", "0", "no"].includes(v)) return false;
  return BRAND_RELEASE_DOWNLOADS;
}

/** A file on the public repository's newest release (`tag` unset) or on one tag. */
export function releaseFileUrl(name: string, tag?: string): string {
  const file = encodeURIComponent(name);
  return tag
    ? `${BRAND_RELEASE_REPO_URL}/releases/download/${encodeURIComponent(tag)}/${file}`
    : `${BRAND_RELEASE_REPO_URL}/releases/latest/download/${file}`;
}

/** The version manifest publish-public-release.yml writes onto every public release. */
export const LATEST_MANIFEST = "latest.json";

export interface LatestManifest {
  version: string;
  tag: string;
  publishedAt?: string;
  agentVersion?: string;
  notes?: string;
  releaseUrl?: string;
}

/**
 * Read a `latest.json` body. Anything that is not a manifest of the shape the
 * publisher writes is refused (null) rather than half-read: the version from
 * it decides whether a whole fleet is told to update.
 */
export function parseLatestManifest(body: string): LatestManifest | null {
  let j: any;
  try { j = JSON.parse(body); } catch { return null; }
  if (!j || typeof j !== "object") return null;
  const version = typeof j.version === "string" ? j.version.trim() : "";
  if (!/^\d+\.\d+\.\d+$/.test(version)) return null;
  if (j.tag !== `v${version}`) return null;
  const str = (v: unknown, max: number) => (typeof v === "string" && v.length <= max ? v : undefined);
  const releaseUrl = str(j.releaseUrl, 300);
  return {
    version, tag: j.tag,
    publishedAt: str(j.publishedAt, 40),
    agentVersion: str(j.agentVersion, 40),
    notes: str(j.notes, 2000),
    // Only a link back into the public repository: this is shown as a button.
    releaseUrl: releaseUrl && releaseUrl.startsWith(`${BRAND_RELEASE_REPO_URL}/`) ? releaseUrl : undefined,
  };
}

/**
 * How the SERVER itself takes an update the version check found. The check
 * reads latest.json from the public release repository; the code comes from
 * the public source repository — Update Now runs exsiem-update, which clones
 * `main` — or, on a host that cannot reach GitHub, from a copy handed to
 * `exsiem-update --source`.
 */
export const UPDATE_AVAILABLE_NOTE =
  "Update Now downloads the new release from ExSIEM's GitHub repository and installs it with exsiem-update, " +
  "taking a rollback point first. On a server that cannot reach GitHub, copy the new release to it (a clone or " +
  "the release zip) and run it from the install directory:  cd /opt/exsiem && sudo exsiem-update --source /path/to/ExSIEM-fixed";

/** Shown when this server has release downloads switched off. */
export const RELEASE_DOWNLOADS_OFF_NOTE =
  `Release checks are switched off on this server (EXSIEM_RELEASE_DOWNLOADS=off), so it does not ask ` +
  `${BRAND_RELEASE_REPO_SLUG} for a newer version.`;

/** Shown when the public repository has no release yet. */
export const NOT_PUBLISHED_NOTE =
  `No ExSIEM release has been published to ${BRAND_RELEASE_REPO_SLUG} yet, so there is no newer version to compare against.`;

/** What an operator is told about the Windows MSI when none is cached. */
export function msiNotCachedNote(): string {
  return releaseDownloadsEnabled()
    ? `Run \`bash tools/fetch-agent-msi.sh\` (or \`sudo exsiem-update\`) to fetch it from ${BRAND_RELEASE_REPO_SLUG}; ` +
      `it is published there once CI signs it. Meanwhile the Windows .exe (built on this server) needs nothing.`
    : `Release downloads are switched off on this server (EXSIEM_RELEASE_DOWNLOADS=off). Use the Windows .exe (built ` +
      `on this server), or cache a package you have with \`bash tools/fetch-agent-msi.sh --from <file>\`.`;
}
