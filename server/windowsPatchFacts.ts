/**
 * A Windows host's patch facts, read from the inventory its agent sent
 * (metadata.patches, agent/exsiem-inventory.js): the full build, where its
 * updates come from, and why its Windows Update search failed if it did.
 * The Agent Hub shows them so a server on WSUS, or one whose search keeps
 * failing, is visible as such. Only drizzle's sql, so storage can use it
 * without pulling in the scanner.
 */
import { sql, type SQL } from "drizzle-orm";

/** What a Windows agent says about its own patch level (agent/exsiem-inventory.js). */
export interface WindowsPatchFacts {
  /** The full build, major.minor.build.UBR. */
  build: string | null;
  productName: string | null;
  installationType: string | null;
  /** Where its updates come from: wsus, microsoft-update or windows-update. */
  updateService: string | null;
  wsusServer: string | null;
  /** Why the Windows Update search did not complete (null when it did). */
  searchError: string | null;
  rebootRequired: boolean | null;
  lastInstalled: string | null;
  installedKbs: number;
}

/** WindowsPatchFacts from what storage read out of metadata.patches; null when none is there. Pure. */
export function windowsPatchFacts(r: Record<string, unknown>): WindowsPatchFacts | null {
  const str = (v: unknown, max = 200) => (typeof v === "string" && v.trim() ? v.trim().slice(0, max) : null);
  const facts: WindowsPatchFacts = {
    build: str(r.winBuild, 40),
    productName: str(r.winProduct, 120),
    installationType: str(r.winInstallType, 40),
    updateService: ["wsus", "microsoft-update", "windows-update"].includes(String(r.winService)) ? String(r.winService) : null,
    wsusServer: str(r.winWsus),
    searchError: str(r.winSearchError, 300),
    rebootRequired: r.winReboot === true ? true : r.winReboot === false ? false : null,
    lastInstalled: str(r.winLastInstalled, 40),
    installedKbs: Number(r.winKbs) || 0,
  };
  return facts.build || facts.updateService || facts.searchError || facts.installedKbs ? facts : null;
}

/** The columns storage selects for windowsPatchFacts, from network_assets.metadata->'patches'. */
export function windowsPatchColumns(metadata: unknown) {
  const p = sql`${metadata}->'patches'`;
  return {
    winBuild: sql<string | null>`${p}->'windowsBuild'->>'build'`,
    winProduct: sql<string | null>`${p}->'windowsBuild'->>'productName'`,
    winInstallType: sql<string | null>`${p}->'windowsBuild'->>'installationType'`,
    winService: sql<string | null>`${p}->>'updateService'`,
    winWsus: sql<string | null>`${p}->>'wsusServer'`,
    winSearchError: sql<string | null>`${p}->>'searchError'`,
    winReboot: sql<boolean | null>`CASE ${p}->>'rebootRequired' WHEN 'true' THEN true WHEN 'false' THEN false ELSE NULL END`,
    winLastInstalled: sql<string | null>`${p}->>'lastInstalled'`,
    winKbs: jsonArrayLength(sql`${p}->'installedKbs'`),
  } satisfies Record<string, SQL>;
}

/** The length of a JSON array at `path`; 0 when it is missing or not an array. */
export function jsonArrayLength(path: SQL) {
  return sql<number>`CASE WHEN jsonb_typeof(${path}) = 'array' THEN jsonb_array_length(${path}) ELSE 0 END`;
}
