/**
 * Build the Windows agent executable once, up front, on this server.
 *
 * WHY AT INSTALL TIME. server/agentExe.ts can build ExSIEMAgent.exe on demand,
 * but the FIRST build has to fetch the official Windows node.exe (~34 MB) and
 * verify it — about fifteen seconds while an operator watches a download spinner
 * on the Agents page. Doing it here moves that cost to the install/upgrade,
 * where a fifteen-second step is unremarkable, and leaves every later download
 * at ~12 seconds.
 *
 * It also produces the CREDENTIAL-FREE build served at
 * /downloads/agent/ExSIEMAgent.exe — which is what an agent installed as an .exe
 * downloads to UPGRADE ITSELF. Without it, "Update agent" on a Windows endpoint
 * finds a manifest with no files and correctly refuses; with it, the upgrade
 * works on the first try after an install.
 *
 * NO NEW VERIFICATION LOGIC LIVES HERE. It calls the same functions the server
 * calls, so the checksum policy cannot drift between the pre-warm and the real
 * thing — the failure this repository has hit before is two copies of one rule.
 *
 *   node --import tsx tools/prepare-agent-exe.mjs        (npm run agent:exe)
 *
 * Exit 0 on success. Exit 1 with the reason on failure — callers (install.sh,
 * exsiem-update) treat that as a warning, never a fatal: a server with no
 * internet yet is still a working ExSIEM, and the Agents page reports the state.
 */
import { AGENT_VERSION } from "../server/agentInstaller.ts";
import { ensureGenericWindowsExe, exeToolingAvailable, genericExeIfReady, exeCacheDir, genericExeFilename } from "../server/agentExe.ts";
import { existsSync, readdirSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";

/**
 * Drop cached executables from earlier builds. Each is ~80 MB and the cache is
 * keyed on the agent source's fingerprint, so every update leaves one behind.
 * Only ExSIEMAgent-*.exe is touched — the Node base binaries beside it are
 * shared with the air-gapped endpoint cache and are expensive to refetch.
 */
function pruneOldExes(dir, keep) {
  if (!existsSync(dir)) return 0;
  let freed = 0;
  for (const f of readdirSync(dir)) {
    if (f === keep || !/^ExSIEMAgent-.*\.exe$/.test(f)) continue;
    try { freed += statSync(join(dir, f)).size; rmSync(join(dir, f), { force: true }); } catch {}
  }
  return freed;
}

const t0 = Date.now();
const tooling = exeToolingAvailable();
if (!tooling.ok) {
  console.error(`Cannot build the Windows agent executable: ${tooling.reason}`);
  process.exit(1);
}

const already = genericExeIfReady();
if (already) {
  console.log(`Windows agent executable already built for agent ${AGENT_VERSION}: ${already}`);
  process.exit(0);
}

console.log(`Building the Windows agent executable (agent ${AGENT_VERSION}) — this fetches and verifies the official node.exe on first run...`);
try {
  const out = await ensureGenericWindowsExe();
  const { statSync } = await import("node:fs");
  const mb = (statSync(out).size / 1024 / 1024).toFixed(1);
  console.log(`Built ${out} (${mb} MB) in ${((Date.now() - t0) / 1000).toFixed(1)}s`);
  const freed = pruneOldExes(exeCacheDir(), genericExeFilename());
  if (freed) console.log(`Removed ${(freed / 1048576).toFixed(1)} MB of executables from earlier builds.`);
  console.log("The Agents page can now hand out ExSIEMAgent.exe, and .exe agents can upgrade themselves.");
} catch (e) {
  console.error(`Could not build the Windows agent executable: ${e?.message ?? e}`);
  console.error(`Cache directory: ${exeCacheDir()}`);
  console.error("The server will retry on the first download; an air-gapped host can seed it with: bash tools/fetch-node-dist.sh");
  process.exit(1);
}
