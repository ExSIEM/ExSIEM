## What this changes

<!-- What the change does and why. Link the issue it fixes, if there is one. -->

## How it was verified

<!-- The tests you ran and their results. If something could not be exercised
(Docker, a live database, a real provider key), say so. -->

## Checklist

- [ ] A fix comes with a test (`tests/<name>.test.ts`) that fails without the fix and passes with it.
- [ ] A new test file starts with `/** ExSIEM — release regression test. */` (TypeScript) or `# ExSIEM — release regression test.` (shell).
- [ ] If this changes install steps, environment variables, first-run behaviour or a user-visible feature, `README.md` is updated in this PR (and `docs/CONFIGURATION.md` for a new setting).
- [ ] `VERSION`, `CHANGELOG.md` and the README release banner are untouched (the release tool writes them).
- [ ] I agree to license this contribution as described in [LICENSING.md](../LICENSING.md#contributions).

See [CONTRIBUTING.md](../CONTRIBUTING.md) for the full rules.
