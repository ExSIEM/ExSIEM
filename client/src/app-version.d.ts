// Injected at build time by vite.config.ts `define` from package.json version.
// Falls back to "dev" only in tooling that doesn't run the Vite define step.
declare const __APP_VERSION__: string;
// The commit the build was made from — 7 hex digits, with "+" when the tree had
// uncommitted changes; "" when unknown. Read it through lib/buildInfo.ts.
declare const __APP_BUILD__: string;
