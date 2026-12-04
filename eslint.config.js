/**
 * ESLint flat config — correctness rules only, ratcheted against a baseline.
 *
 * WHAT THIS IS FOR. Reviews of this codebase kept finding the same class of
 * defect by hand: a promise created and dropped (`sealAuditLog()` with no
 * `await`, no `void`, no `.catch`), so a rejection surfaced as an unhandled
 * rejection — or not at all. TypeScript does not flag that. This config does,
 * type-aware, for every directory that ships or tests product code.
 *
 * WHAT THIS IS NOT. There are no formatting or stylistic rules here and no
 * Prettier: a 500k-line codebase is not going to be reformatted to satisfy a
 * linter, and a rule that fires on indentation buries the one that fires on a
 * dropped promise. Every rule below either finds a bug or finds dead code.
 *
 * HOW IT IS ENFORCED. The codebase has thousands of pre-existing violations
 * and they are not being fixed wholesale. `tools/lint-ratchet.mjs` compares
 * this config's output against tests/fixtures/lint-baseline.json and fails on
 * any rule or any file whose count went UP. Fix what you touch; the baseline
 * only ever tightens. See CONTRIBUTING.md → Linting.
 *
 * SCOPE. server/, shared/, client/src/, tests/, tools/ and agent/ — type-aware
 * for TypeScript (parserOptions.projectService finds the nearest tsconfig.json:
 * the root one for server/shared/client, tests/tsconfig.json and
 * tools/tsconfig.json for the two directories the root config excludes).
 * Plain JS (tools/*.mjs, tools/*.cjs, tests/fixtures/*.mjs, and every file of
 * the endpoint agent) gets the same core rules without type information. The
 * agent was ignored here until the watchdog was found calling execFileSync()
 * without ever importing it — for months, on every customer host, as root —
 * which no-undef would have reported on day one. Everything else — generated
 * shadcn components, migrations, build output, one-off root-level scripts — is
 * ignored below, each with a reason.
 *
 * #StumpIndustriesLLC;)
 */
import js from "@eslint/js";
import { defineConfig, globalIgnores } from "eslint/config";
import globals from "globals";
import tseslint from "typescript-eslint";

/** Directories the linter covers. tools/lint-ratchet.mjs reads this. */
export const LINT_ROOTS = ["server", "shared", "client/src", "tests", "tools", "agent"];

const unusedVarsOptions = {
  // A leading underscore is the codebase's way of saying "this parameter is
  // part of a signature I do not control" (Express error handlers, callbacks).
  argsIgnorePattern: "^_",
  varsIgnorePattern: "^_",
  caughtErrorsIgnorePattern: "^_",
  // `const { password: _pw, ...safe } = user` is the standard way to drop a
  // field; the discarded binding is the point, not an oversight.
  ignoreRestSiblings: true,
};

export default defineConfig([
  globalIgnores(
    [
      // Everything at the top level is out unless a root below opts it back in:
      // the one-off scripts kept in scripts/dev/ (test-*.ts, copy_bench.ts, seed-art-rules.ts)
      // are not in any tsconfig and are not product code.
      "*",
      "!server",
      "!shared",
      "!tests",
      "!tools",
      // The endpoint agent: plain CommonJS that runs as root on customer
      // hosts. Its one .d.ts (exsiem-proxy.d.ts, the server's type view of
      // exsiem-proxy.js) belongs to no tsconfig project, so the type-aware
      // block cannot parse it; only the JavaScript is in scope.
      "!agent",
      "agent/**/*.ts",
      // Unignoring `client/src` means unignoring `client` and re-ignoring its
      // other children — ESLint cannot descend into an ignored directory to
      // find an unignored one inside it.
      "!client",
      "client/*",
      "!client/src",
      // Generated shadcn/ui components — regenerated from upstream, not edited.
      "client/src/components/ui/**",
      // Vite output served by the production server.
      "server/public/**",
      // Coverage output (npm run coverage) and build output.
      "coverage/**",
      "**/dist/**",
      "**/node_modules/**",
    ],
    "exsiem/scope",
  ),

  // ── Core correctness rules, every file in scope ──────────────────────────
  {
    name: "exsiem/core",
    files: ["**/*.{js,mjs,cjs,ts,tsx,mts,cts}"],
    extends: [js.configs.recommended],
    rules: {
      // The rules this config exists for. Each finds a defect, not a style.
      "eqeqeq": ["error", "always", { null: "ignore" }],
      "no-var": "error",
      "prefer-const": "error",
      "no-constant-condition": "error",
      "no-debugger": "error",
      "no-unreachable": "error",

      // `catch {}` with nothing in it is a decision here (best-effort
      // cleanup); an empty block anywhere else is still a defect.
      "no-empty": ["error", { allowEmptyCatch: true }],
      // Log parsers match control characters on purpose — that is the job.
      "no-control-regex": "off",
      // An escape that does nothing (`\/` outside a character class, `\-` at
      // the end of one) is not a bug, and 2,600 of them live in the parser
      // regexes. Off, because every finding would be a no-op edit.
      "no-useless-escape": "off",
      // "/foo   bar/ is hard to count — use {3}": log lines and CLI output are
      // matched with their literal spacing, and {3} is the same regex read less
      // easily for that purpose.
      "no-regex-spaces": "off",
      // Prescribes `throw new Error(msg, { cause })` on every rethrow. That
      // is a convention, not a bug, and the codebase has its own.
      "preserve-caught-error": "off",
    },
  },

  // ── Plain JS (tools/*.mjs, tools/*.cjs, tests/fixtures/*.mjs) ───────────
  {
    name: "exsiem/js",
    files: ["**/*.{js,mjs,cjs}"],
    languageOptions: {
      ecmaVersion: "latest",
      globals: { ...globals.node, ...globals.es2024 },
    },
    rules: {
      "no-unused-vars": ["error", unusedVarsOptions],
    },
  },
  {
    name: "exsiem/cjs",
    files: ["**/*.cjs"],
    languageOptions: { sourceType: "commonjs" },
  },

  // ── The endpoint agent (agent/*.js) ─────────────────────────────────────
  // CommonJS by agent/package.json ("type": "commonjs"), which ESLint does
  // not read: without this a `.js` file is parsed as an ES module. No
  // type-aware rules — there is no tsconfig project for it and the code is
  // plain JS — so this is js.configs.recommended plus the core rules above,
  // with Node + ES2024 globals from exsiem/js.
  {
    name: "exsiem/agent",
    files: ["agent/**/*.js"],
    languageOptions: {
      sourceType: "commonjs",
      globals: { ...globals.node, ...globals.es2024 },
    },
  },
  {
    // The single-executable build (tools/build-agent-exe, exsiem-agent-sea.js)
    // injects the baked config as this global; nothing else may use it.
    name: "exsiem/agent-sea",
    files: ["agent/exsiem-agent-sea.js"],
    languageOptions: { globals: { __EXSIEM_SEA_CONFIG__: "readonly" } },
  },
  // Browser-driving scripts pass callbacks to page.evaluate() that run inside
  // the page, where `document` and `window` are real. Only these files get
  // the browser globals — everywhere else a bare `document` is a typo.
  {
    name: "exsiem/js-in-browser",
    files: [
      "tools/ui-*.mjs", "tools/page-*.mjs", "tools/detail-click-scan.mjs", "tools/lib/page-readiness.mjs",
      "tests/first-run-journey.mjs", "tests/page-walk.mjs",
    ],
    languageOptions: { globals: { ...globals.browser } },
  },

  // ── TypeScript, type-aware ───────────────────────────────────────────────
  {
    name: "exsiem/typescript",
    files: ["**/*.{ts,tsx,mts,cts}"],
    // Turns off the core rules TypeScript itself checks (no-undef,
    // no-redeclare, no-dupe-class-members …) so they do not double-report.
    extends: [tseslint.configs.eslintRecommended],
    languageOptions: {
      parser: tseslint.parser,
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    plugins: { "@typescript-eslint": tseslint.plugin },
    rules: {
      // eslintRecommended above turns this off because tsc can report it —
      // but only with allowUnreachableCode: false, which tsconfig does not
      // set. Keep the linter's version on.
      "no-unreachable": "error",

      // A promise nobody awaits, voids or catches. The rejection goes to the
      // process-level handler, or nowhere. This is the rule reviews kept
      // finding by hand.
      "@typescript-eslint/no-floating-promises": "error",
      // An async function handed to something that expects a void callback
      // (an Express handler, an event listener, `Array.prototype.forEach`) —
      // the same defect in its other shape.
      "@typescript-eslint/no-misused-promises": "error",

      "no-unused-vars": "off",
      "@typescript-eslint/no-unused-vars": ["error", unusedVarsOptions],
    },
  },
]);
