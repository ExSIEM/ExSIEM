/**
 * Which commit this screen was built from.
 *
 * Several commits ship under one version number, so the version alone did not
 * say which code a server was running. The build records its commit
 * (tools/write-build-info.cjs) and the shell prints it beside the version.
 * `typeof`, because a test or a tool that renders the shell without Vite's
 * define step has no such global.
 */
export const BUILD_COMMIT: string = typeof __APP_BUILD__ === "string" ? __APP_BUILD__ : "";

/** "v2.1406.0 · c209b38" — or the version alone when the commit is not known. */
export function versionLabel(version: string, commit: string = BUILD_COMMIT): string {
  return /^[0-9a-f]{7}\+?$/.test(commit) ? `v${version} · ${commit}` : `v${version}`;
}

/** What the "+" means, for the tooltip. */
export function buildTitle(commit: string = BUILD_COMMIT): string {
  if (!/^[0-9a-f]{7}\+?$/.test(commit)) return "Build commit not recorded";
  return commit.endsWith("+") ? `Built from commit ${commit.slice(0, 7)}, with uncommitted changes` : `Built from commit ${commit}`;
}
