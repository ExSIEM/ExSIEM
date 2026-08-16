// Loader probe for the .mjs audit launchers (B36 audit T-01). The launchers
// need FULL tsx semantics — not merely "can load a .ts file": Node >= 22.18
// type-strips TypeScript natively, so a bare `import("./x.ts")` succeeds under
// plain `node` too, and the failure then moves deep into the server modules'
// EXTENSIONLESS imports (`from "./batchLogWriter"`), which native stripping
// does not resolve. This probe therefore exercises exactly that: an
// extensionless import of a sibling TS module. It succeeds only under tsx;
// plain node fails with ERR_MODULE_NOT_FOUND (native stripping) or
// ERR_UNKNOWN_FILE_EXTENSION (older node), both of which the launchers catch
// to re-exec through tsx. Deliberately empty of behavior — no side effects.
export { tsLoaderActive } from "./ts-probe-dep";
