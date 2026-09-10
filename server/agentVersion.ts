/**
 * Signed agent version manifest — the server half of the agent self-upgrade.
 *
 * GET /api/agents/version returns { version, files:[{name, sha256, size}],
 * signature }. The `files` are the RUNTIME_JS set served from /downloads/agent/.
 * Each file's sha256 is computed at request time and cached, invalidated on
 * mtime/size change. The manifest is signed with HMAC-SHA256 over a canonical
 * string (version + sorted file hashes) using the SAME server secret the
 * active-response signatures use (agentSecretHmac).
 *
 * TRUST MODEL (honest — mirrors active-response): the agent authenticates with
 * its Bearer API key over TLS; that authenticated channel is the trust
 * boundary. The per-file sha256 gives the agent integrity against a
 * corrupted/truncated download. The manifest HMAC is defence-in-depth the
 * SERVER owns — the agent does NOT hold the server secret, so by default it
 * cannot verify the signature (exactly like active-response). An operator who
 * wants true end-to-end verification can set the agent's `updateVerifyToken`
 * to the server's HMAC signing secret; the agent then re-derives and checks the
 * signature itself. Default path is sha256-per-file + TLS.
 *
 * #StumpIndustriesLLC;)
 */

import { createHash } from "crypto";
import { existsSync, readFileSync, statSync } from "fs";
import { resolve as pathResolve } from "path";
import { AGENT_VERSION, RUNTIME_JS } from "./agentInstaller";
import { agentManifestHmac } from "./activeResponse";

export interface ManifestFile {
  name: string;
  sha256: string;
  size: number;
}

export interface AgentVersionManifest {
  version: string;
  files: ManifestFile[];
  signature: string;
}

// sha256 cache keyed by absolute path; invalidated when the file's mtimeMs or
// size changes so a redeploy of the agent runtime is picked up without a
// server restart.
const hashCache = new Map<string, { mtimeMs: number; size: number; sha256: string }>();

function fileHash(absPath: string): { sha256: string; size: number } {
  const st = statSync(absPath);
  const cached = hashCache.get(absPath);
  if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
    return { sha256: cached.sha256, size: cached.size };
  }
  const buf = readFileSync(absPath);
  const sha256 = createHash("sha256").update(buf).digest("hex");
  hashCache.set(absPath, { mtimeMs: st.mtimeMs, size: st.size, sha256 });
  return { sha256, size: st.size };
}

/**
 * Canonical string the manifest HMAC is computed over. Deterministic: version
 * on the first line, then each file as `name:sha256` sorted by name. The agent
 * (when it holds the shared verify token) reproduces this exactly.
 */
export function canonicalManifest(version: string, files: ManifestFile[]): string {
  const lines = files
    .slice()
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((f) => `${f.name}:${f.sha256}`);
  return [version, ...lines].join("\n");
}

/**
 * Build the signed manifest for the runtime files present in `agentDir`.
 * Files that don't exist on disk are skipped (an installer variant may not ship
 * every file). Never throws for a missing file; a read error on a present file
 * propagates so the route can 500.
 */
export function buildAgentVersionManifest(agentDir: string): AgentVersionManifest {
  const files: ManifestFile[] = [];
  for (const name of RUNTIME_JS) {
    const abs = pathResolve(agentDir, name);
    if (!existsSync(abs)) continue;
    const { sha256, size } = fileHash(abs);
    files.push({ name, sha256, size });
  }
  const signature = agentManifestHmac(canonicalManifest(AGENT_VERSION, files));
  return { version: AGENT_VERSION, files, signature };
}

/**
 * The manifest for an agent installed as a SINGLE EXECUTABLE (the Windows
 * .exe). Its only file is the executable.
 *
 * This variant is not an optimisation — it is the difference between an upgrade
 * that lands and one that silently does nothing. A SEA carries the whole agent
 * COMPILED INSIDE the .exe; the RUNTIME_JS files beside it are never loaded.
 * Hand a SEA the ordinary manifest and it would download thirty-four .js files,
 * verify every hash, swap them all in, restart — and run exactly the code it
 * ran before, while reporting the new version. The manifest an agent is given
 * must describe the thing that actually executes on it.
 *
 * `exePath` is the built credential-free executable
 * (server/agentExe.ts ensureGenericWindowsExe). Null when this server has not
 * built it yet: the manifest then carries NO files, which the agent reads as
 * "nothing to upgrade to" and retries later — never a hash for bytes the server
 * cannot serve.
 */
export function buildAgentSeaManifest(exePath: string | null): AgentVersionManifest {
  const files: ManifestFile[] = [];
  if (exePath && existsSync(exePath)) {
    const { sha256, size } = fileHash(exePath);
    files.push({ name: SEA_MANIFEST_FILENAME, sha256, size });
  }
  const signature = agentManifestHmac(canonicalManifest(AGENT_VERSION, files));
  return { version: AGENT_VERSION, files, signature };
}

/**
 * The name the SEA manifest uses, and therefore the path the agent downloads
 * from (/downloads/agent/<name>) and the filename it swaps into its install
 * directory. It must be the name the scheduled task launches, or the upgrade
 * writes a file nothing runs.
 */
export const SEA_MANIFEST_FILENAME = "ExSIEMAgent.exe";
