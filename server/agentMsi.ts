/**
 * Windows MSI distribution for the endpoint agent.
 *
 * WHY THIS FILE EXISTS
 * ====================
 * The MSI is built by CI on a Windows runner (.github/workflows/agent-msi.yml)
 * and cannot be built here: WiX is Windows-only. So the server never generates
 * the package — it CUSTOMISES a pre-built one. The customisation is one thing:
 * writing this agent's server URL and credential into the MSI's Property table,
 * so that double-clicking the file installs a configured agent with nothing to
 * type. That is what turns "an MSI exists in CI" into "the Agents page hands a
 * Windows user an executable".
 *
 * HOW A PROPERTY GETS BAKED
 * =========================
 * An MSI is a relational database. The .wxs declares EXSIEM_URL, EXSIEM_API_KEY,
 * EXSIEM_ENROLL_TOKEN and EXSIEM_SERVER_SIGNING_KEY with no value, so they
 * appear only in SecureCustomProperties and the launch conditions demand the
 * URL and a credential at install time. A row in the Property table is a
 * DEFAULT for a property, overridable on the msiexec command line — exactly
 * the semantics a per-agent download wants.
 *
 * EXSIEM_SERVER_SIGNING_KEY is the server's Ed25519 agent-signing PUBLIC key
 * (server/agentInstaller.ts installerSigningKey). Every other installer bakes
 * it into agent-config.json as `serverSigningKey`; the MSI was the one that did
 * not, so an MSI-installed agent pinned whatever key answered its first
 * request. packaging/msi/msi-configure.js maps the property to that field.
 *
 * msitools (an apt/apk package, `msibuild` + `msiinfo`) edits that table from
 * Linux. Measured on a fixture rather than assumed:
 *   - `msiinfo export pkg.msi Property` emits the table as IDT (tab-separated,
 *     three header lines, CRLF).
 *   - `msibuild pkg.msi -i Property.idt` REPLACES the whole table, so baking is
 *     export → strip any prior EXSIEM_* rows → append ours → re-import. A second
 *     bake therefore replaces values rather than duplicating rows.
 *
 * WHAT THIS DOES NOT DO
 * =====================
 * Baking modifies the file, so a baked MSI is unsigned by construction even if
 * the generic one was Authenticode-signed. The GENERIC MSI (served unmodified at
 * /downloads/agent/ExSIEMAgent.msi for GPO/Intune/SCCM with properties on the
 * command line) is the one to sign. Stated in the UI and the docs, not hidden.
 *
 * FAIL HONESTLY
 * =============
 * Two things can be missing on a server: the cached MSI (fetched from the
 * GitHub release by tools/fetch-agent-msi.sh) and msitools. windowsMsiCapability
 * reports which, with the exact remedy, and the Agents page shows it instead of
 * silently handing out a PowerShell script under an MSI label.
 *
 * A THIRD THING CAN BE MISSING, and it used to go unsaid: anything that
 * authenticated the PUBLISHER of the cached package (2.1339.0 audit, M-07).
 * tools/fetch-agent-msi.sh verifies an Authenticode signer only when
 * EXSIEM_MSI_EXPECTED_SIGNER names one, so on a default configuration the file
 * this server hands Windows administrators — which installs a SYSTEM-level
 * scheduled task — arrived with a SHA-256 sidecar from the same release as the
 * package and nothing else. A hash that travels with the bytes proves the bytes
 * are intact, not who made them: whoever can replace one can replace both.
 *
 * The server cannot verify Authenticode itself (that is osslsigncode's job, at
 * fetch time, on the bytes), so it does the next honest thing and SAYS SO.
 * windowsMsiCapability carries `publisherVerified` and, when it is false, a
 * `publisherWarning` naming the setting that fixes it. It is a warning, not a
 * refusal: refusing here would take the MSI away from every existing
 * installation at upgrade time, and the place to fail closed is the fetch, which
 * now does.
 */

import { execFileSync } from "child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, copyFileSync, statSync } from "fs";
import { tmpdir } from "os";
import { dirname as pathDirname, join as pathJoin, resolve as pathResolve } from "path";
import { fileURLToPath } from "url";
import { AGENT_VERSION } from "./agentInstaller";
import { PRIVATE_BETA_MSI_NOTE, releaseDownloadsEnabled } from "./lib/releaseDownloads";

/** Properties the server is permitted to bake. Anything else is refused. Must
 *  equal the EXSIEM_* properties packaging/msi/ExSIEMAgent.wxs declares —
 *  tests/agent-msi-bake.test.ts reads the .wxs and holds the two together. */
export const BAKEABLE_MSI_PROPERTIES = [
  "EXSIEM_URL", "EXSIEM_API_KEY", "EXSIEM_ENROLL_TOKEN", "EXSIEM_SERVER_SIGNING_KEY",
  "EXSIEM_SERVER_CA", "EXSIEM_SERVER_FINGERPRINT",
] as const;
export type BakeableMsiProperty = (typeof BAKEABLE_MSI_PROPERTIES)[number];

/** The filename the generic package is cached under, keyed by agent version. */
export function genericMsiFilename(version: string = AGENT_VERSION): string {
  return `ExSIEMAgent-${version}.msi`;
}

/** The filename a downloaded package is offered as — stable, so docs and the
 *  install command can name it. */
export const MSI_DOWNLOAD_FILENAME = "ExSIEMAgent.msi";
export const MSI_CONTENT_TYPE = "application/x-msi";

/**
 * Where the cached MSI lives. Mirrors node-dist: an explicit env var wins,
 * else ./agent-dist relative to the working directory or the source tree.
 */
export function resolveAgentDistDir(): string | undefined {
  const here = pathDirname(fileURLToPath(import.meta.url));
  return [
    process.env.EXSIEM_AGENT_DIST_DIR,
    pathResolve(process.cwd(), "agent-dist"),
    pathResolve(here, "..", "agent-dist"),
    pathResolve(here, "..", "..", "agent-dist"),
  ].find((p) => p && existsSync(p)) as string | undefined;
}

/** Absolute path of the cached generic MSI for the running agent version, or null. */
export function findGenericMsi(): string | null {
  const dir = resolveAgentDistDir();
  if (!dir) return null;
  const p = pathJoin(dir, genericMsiFilename());
  return existsSync(p) && statSync(p).isFile() ? p : null;
}

let _toolsCache: { at: number; ok: boolean; reason?: string } | null = null;

/** Whether msibuild and msiinfo are on PATH. Cached for a minute — this is
 *  consulted on every Agents-page open. */
export function msitoolsAvailable(): { ok: boolean; reason?: string } {
  const now = Date.now();
  if (_toolsCache && now - _toolsCache.at < 60_000) return _toolsCache;
  // Presence, not exit status. `msiinfo --help` prints usage and exits 1
  // because no subcommand was given; treating that as "absent" made the server
  // fall back to the PowerShell script on a host that had msitools installed.
  // The only reliable signal is whether the binary could be spawned (ENOENT).
  const missing = ["msibuild", "msiinfo"].filter((tool) => {
    try { execFileSync(tool, ["--help"], { stdio: "ignore", timeout: 5000 }); return false; }
    catch (e: any) { return e?.code === "ENOENT"; }
  });
  const result: { ok: boolean; reason?: string } = missing.length === 0
    ? { ok: true }
    : { ok: false, reason: `msitools is not installed on the ExSIEM server (missing: ${missing.join(", ")} — apt install msitools)` };
  _toolsCache = { at: now, ...result };
  return result;
}

export interface WindowsMsiCapability {
  /** A generic MSI for this agent version is cached and can be served as-is. */
  available: boolean;
  /** …and the server can bake a URL + credential into a copy of it. */
  bakeable: boolean;
  version: string;
  filename: string;
  /** Present when something is missing; names the remedy. */
  reason?: string;
  /**
   * Whether the cached package's PUBLISHER was authenticated when it was
   * fetched — i.e. whether EXSIEM_MSI_EXPECTED_SIGNER named a signer for
   * tools/fetch-agent-msi.sh to verify with osslsigncode. False means the
   * package is intact but unattributed; see `publisherWarning`.
   */
  publisherVerified: boolean;
  /** Set when publisherVerified is false; names the setting that fixes it. */
  publisherWarning?: string;
}

/** The expected signer this server was configured with, trimmed, or undefined. */
export function expectedMsiSigner(): string | undefined {
  const cn = (process.env.EXSIEM_MSI_EXPECTED_SIGNER ?? "").trim();
  return cn.length > 0 ? cn : undefined;
}

/**
 * Publisher authentication is a FETCH-TIME property of the cached bytes, and
 * this reports the configuration that decides it. It is deliberately not a
 * re-verification: the server has no osslsigncode dependency, and a second
 * opinion computed here would be a different claim from the one that actually
 * gated the download.
 */
function publisherState(): { publisherVerified: boolean; publisherWarning?: string } {
  const signer = expectedMsiSigner();
  if (signer) return { publisherVerified: true };
  return {
    publisherVerified: false,
    publisherWarning:
      "This MSI's publisher was never authenticated: EXSIEM_MSI_EXPECTED_SIGNER is not set, so tools/fetch-agent-msi.sh cached it on a SHA-256 sidecar alone — and that sidecar comes from the same release as the package, so it proves the bytes are intact, not who produced them. The package installs a SYSTEM-level scheduled task. Set EXSIEM_MSI_EXPECTED_SIGNER to the CN of your code-signing certificate and re-run the fetch.",
  };
}

export function windowsMsiCapability(): WindowsMsiCapability {
  const version = AGENT_VERSION;
  const filename = genericMsiFilename(version);
  const publisher = publisherState();
  const msi = findGenericMsi();
  if (!msi) {
    return {
      available: false, bakeable: false, version, filename, ...publisher,
      // During the private beta there is no release to fetch it from, and
      // "run the fetch script" would send the operator after a 404.
      reason: releaseDownloadsEnabled()
        ? `${filename} is not cached on this server. Run \`bash tools/fetch-agent-msi.sh\` (or \`sudo exsiem-update\`) on the server, or set EXSIEM_AGENT_DIST_DIR.`
        : `${filename} is not cached on this server. ${PRIVATE_BETA_MSI_NOTE}`,
    };
  }
  const tools = msitoolsAvailable();
  if (!tools.ok) {
    return { available: true, bakeable: false, version, filename, ...publisher, reason: tools.reason };
  }
  return { available: true, bakeable: true, version, filename, ...publisher };
}

/** IDT is tab/CRLF-delimited; a value carrying either would corrupt the table
 *  or smuggle a second row. Server-minted keys and validated URLs never do, so
 *  refusing is free and closes the door. */
function assertIdtSafe(name: string, value: string): void {
  if (/[\t\r\n]/.test(value)) throw new Error(`MSI property ${name} contains a tab or newline`);
  if (value.length === 0) throw new Error(`MSI property ${name} is empty`);
  if (value.length > 4000) throw new Error(`MSI property ${name} is too long`);
}

/**
 * Return a copy of `sourceMsi` with `props` written into its Property table.
 *
 * Synchronous on purpose: it is two short local process invocations on a ~26 MB
 * file, and the generator API it serves (generateInstaller) is synchronous. The
 * source file is never modified; work happens on a private copy in a fresh
 * temp directory that is removed on every path out.
 */
export function bakeMsiProperties(
  sourceMsi: string,
  props: Partial<Record<BakeableMsiProperty, string>>,
): Buffer {
  const entries = Object.entries(props).filter(([, v]) => typeof v === "string") as Array<[string, string]>;
  if (entries.length === 0) throw new Error("bakeMsiProperties: no properties supplied");
  for (const [k, v] of entries) {
    if (!(BAKEABLE_MSI_PROPERTIES as readonly string[]).includes(k)) {
      throw new Error(`Refusing to bake non-allowlisted MSI property ${k}`);
    }
    assertIdtSafe(k, v);
  }
  const tools = msitoolsAvailable();
  if (!tools.ok) throw new Error(tools.reason);

  const work = mkdtempSync(pathJoin(tmpdir(), "exsiem-msi-"));
  try {
    const msi = pathJoin(work, "pkg.msi");
    copyFileSync(sourceMsi, msi);

    // Export the current Property table. It is small; a Buffer→string is fine.
    const exported = execFileSync("msiinfo", ["export", msi, "Property"], {
      encoding: "utf8", timeout: 20_000, maxBuffer: 4 * 1024 * 1024,
    });
    const lines = exported.split(/\r?\n/).filter((l) => l.length > 0);
    if (lines.length < 3 || !/^Property\tValue$/.test(lines[0])) {
      throw new Error("Unexpected Property table layout in the cached MSI");
    }
    const header = lines.slice(0, 3);
    const baking = new Set(entries.map(([k]) => k));
    // Drop any prior row for a property we are about to write, so a re-bake
    // replaces rather than duplicates.
    const kept = lines.slice(3).filter((row) => !baking.has(row.split("\t")[0]));
    const rows = [...kept, ...entries.map(([k, v]) => `${k}\t${v}`)];
    // CRLF: msiinfo exports CRLF and msibuild reads either, but matching the
    // tool's own output removes one variable from a bug report.
    writeFileSync(pathJoin(work, "Property.idt"), [...header, ...rows].join("\r\n") + "\r\n", "utf8");

    execFileSync("msibuild", [msi, "-i", pathJoin(work, "Property.idt")], {
      stdio: "ignore", timeout: 30_000,
    });
    return readFileSync(msi);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

const _trustSupport = new Map<string, { stamp: string; ok: boolean }>();

/**
 * Does this package's config action pass EXSIEM_SERVER_CA and
 * EXSIEM_SERVER_FINGERPRINT through to msi-configure.js?
 *
 * Baking a property the package does not use is not an error MSI reports:
 * the row lands in the Property table and nothing reads it. A package built
 * before these two existed would therefore install an agent that refuses a
 * self-signed server, while every step reported success. Read from the
 * CustomAction table — where WiX's SetProperty puts the command line — and
 * cached per file, since the Agents page asks on every Windows download.
 */
export function msiPassesServerTrust(msiPath: string): boolean {
  let stamp: string;
  try { const st = statSync(msiPath); stamp = `${st.size}:${st.mtimeMs}`; } catch { return false; }
  const hit = _trustSupport.get(msiPath);
  if (hit && hit.stamp === stamp) return hit.ok;
  let ok: boolean;
  try {
    const out = execFileSync("msiinfo", ["export", msiPath, "CustomAction"], {
      encoding: "utf8", timeout: 20_000, maxBuffer: 4 * 1024 * 1024,
    });
    ok = out.includes("[EXSIEM_SERVER_CA]") && out.includes("[EXSIEM_SERVER_FINGERPRINT]");
  } catch { ok = false; }
  _trustSupport.set(msiPath, { stamp, ok });
  return ok;
}

/** Read the baked EXSIEM_* properties back out of an MSI buffer. Test/verify
 *  helper — the route never needs it, the gate does. */
export function readMsiProperties(msi: Buffer): Record<string, string> {
  const work = mkdtempSync(pathJoin(tmpdir(), "exsiem-msi-read-"));
  try {
    const p = pathJoin(work, "pkg.msi");
    writeFileSync(p, msi);
    const out = execFileSync("msiinfo", ["export", p, "Property"], { encoding: "utf8", timeout: 20_000 });
    const result: Record<string, string> = {};
    for (const line of out.split(/\r?\n/).slice(3)) {
      const [k, ...rest] = line.split("\t");
      if (k) result[k] = rest.join("\t");
    }
    return result;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
