/**
 * Signed kernel-telemetry sidecar (add-on) distribution — the server half of
 * verified sidecar delivery.
 *
 * GET /api/agents/addons returns { version, addons:[{name, os, arch,
 * version, sha256, size}], signature, signatureEd25519, signingKeyId }. The
 * binaries themselves are served from /downloads/agent-addons/<name>
 * (whitelisted to the manifest names, no traversal). Each binary's sha256 is
 * computed at request time and cached, invalidated on mtime/size change.
 *
 * Signed exactly like the upgrade manifest (server/agentVersion.ts): one
 * canonical string (version + sorted name:sha256), an HMAC `signature` under
 * the manifest key for agents that still verify with a copied token, and an
 * Ed25519 `signatureEd25519` under the server's agent signing key
 * (server/agentSigning.ts) that an agent verifies against the public key it
 * pins as `serverSigningKey`. `signingKeyId` names the key.
 *
 * TRUST MODEL (identical to agentVersion.ts): the agent authenticates with its
 * Bearer API key over TLS. The per-binary sha256 lets the agent VERIFY THE
 * NATIVE BINARY BEFORE EXECUTING IT — a real integrity/anti-tamper control,
 * since a swapped sidecar would run with the agent's privileges. The Ed25519
 * signature makes the manifest itself authentic without any server secret on
 * the endpoint. The CI pipeline additionally publishes cosign (keyless)
 * signatures over the release artifacts for out-of-band supply-chain
 * verification.
 *
 * The sidecar binaries are native build artifacts (NOT committed to the repo);
 * an operator populates the add-ons dist directory from the signed CI release
 * (see .github/workflows/agent-addons.yml). When the directory is absent or
 * empty the manifest is simply `{ addons: [] }` and the agent stays on polling.
 *
 * #StumpIndustriesLLC;)
 */

import { createHash } from "crypto";
import { existsSync, readFileSync, statSync } from "fs";
import { resolve as pathResolve } from "path";
import { AGENT_VERSION } from "./agentInstaller";
import { agentManifestHmac } from "./activeResponse";
import { agentSigningKeyId, signAgentPayload } from "./agentSigning";

export interface AddonArtifact {
  /** CI artifact basename served under /downloads/agent-addons/. */
  name: string;
  os: "linux" | "windows";
  arch: "amd64" | "arm64";
  /** Sidecar semantic version (independent of the platform version). */
  version: string;
  sha256: string;
  size: number;
}

export interface AgentAddonsManifest {
  version: string;
  addons: AddonArtifact[];
  /** HMAC-SHA256 hex under the manifest key (legacy, symmetric). */
  signature: string;
  /** Ed25519 base64 under the server's agent signing key, over the SAME canonical string. */
  signatureEd25519: string;
  /** First 8 hex of sha256 over the signing public key (SPKI DER). */
  signingKeyId: string;
}

/**
 * The known sidecar artifacts, keyed by the exact CI output basename. Only files
 * that actually exist in the dist directory are advertised, so an operator who
 * only ships the Linux sidecars gets a Linux-only manifest.
 */
interface AddonSpec {
  name: string;
  os: "linux" | "windows";
  arch: "amd64" | "arm64";
  version: string;
}

export const KNOWN_ADDONS: AddonSpec[] = [
  { name: "exsiem-ktel-ebpf-linux-amd64", os: "linux", arch: "amd64", version: "0.3.0" },
  { name: "exsiem-ktel-ebpf-linux-arm64", os: "linux", arch: "arm64", version: "0.3.0" },
  { name: "exsiem-ktel-etw-windows-amd64.exe", os: "windows", arch: "amd64", version: "0.1.0" },
  { name: "exsiem-ktel-etw-windows-arm64.exe", os: "windows", arch: "arm64", version: "0.1.0" },
];

/** The whitelist of downloadable add-on basenames (for the download route). */
export const ADDON_DOWNLOADABLES: ReadonlySet<string> = new Set(KNOWN_ADDONS.map((a) => a.name));

// sha256 cache keyed by absolute path; invalidated on mtimeMs/size change so a
// re-populated dist dir is picked up without a server restart.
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
 * Canonical string the manifest HMAC is computed over. Deterministic:
 * version first, then each addon as `name:sha256` sorted by name. The
 * agent (when it holds the shared verify token) reproduces this exactly.
 */
export function canonicalAddonsManifest(version: string, addons: AddonArtifact[]): string {
  const lines = addons
    .slice()
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((a) => `${a.name}:${a.sha256}`);
  return [version, ...lines].join("\n");
}

/**
 * Build the signed add-ons manifest for the sidecar binaries present in
 * `addonsDir`. Missing files are skipped (never throws for a missing file); a
 * read error on a present file propagates so the route can 500. When the
 * directory holds none of the known artifacts the manifest lists no addons.
 */
export function buildAgentAddonsManifest(addonsDir: string): AgentAddonsManifest {
  const addons: AddonArtifact[] = [];
  for (const spec of KNOWN_ADDONS) {
    const abs = pathResolve(addonsDir, spec.name);
    if (!existsSync(abs)) continue;
    const { sha256, size } = fileHash(abs);
    addons.push({ name: spec.name, os: spec.os, arch: spec.arch, version: spec.version, sha256, size });
  }
  const canonical = canonicalAddonsManifest(AGENT_VERSION, addons);
  const signature = agentManifestHmac(canonical);
  const signatureEd25519 = signAgentPayload(canonical);
  return { version: AGENT_VERSION, addons, signature, signatureEd25519, signingKeyId: agentSigningKeyId() };
}
