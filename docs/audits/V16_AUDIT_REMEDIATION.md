# ExSIEM Codebase Scan (September 2026) — Triage and Remediation

Triage of the external codebase scan report *ExSIEM Codebase Scan Report* (assessment date
2026-09-07, against product version 2.1249.0; static review, dependency audit, targeted
regression testing, clean-database validation, native builds, live production-bundle smoke)
and its evidence archive. Each finding was reproduced against **current `main`** before
anything was changed; what did not reproduce is stated as not reproducing, with the evidence.
Every fix carries a gate that was shown to go red with the defect reintroduced.

| ID | Sev | Finding | Verdict on current main | Status |
|----|-----|---------|-------------------------|--------|
| EX-SEC-001 | High | "Secure" backups leave most operational records plaintext | CONFIRMED (by design, documented in the file header as the "planned hardening") | ✅ Fixed — format 4.0 seals the whole archive |
| EX-SEC-002 | Med | AES-256-GCM decryption paths do not enforce a 16-byte tag | CONFIRMED — `decryptField` decrypted a value whose tag was cut to 4 bytes | ✅ Fixed at all 6 sites + source gate |
| EX-SC-003 | Med | Production dependency advisories (qs ×2, xmldom) + dev advisories | PARTIAL — `@xmldom/xmldom` was already 0.8.15 on main; `qs` 6.15.3 was still shipped | ✅ qs → 6.16.0 in both lockfiles; prod audit now 0 and gated in CI. Dev-only advisories: accepted with rationale (below) |
| EX-ARCH-004 | Med | Core routing/parsing/query/storage modules are monoliths | CONFIRMED (a size measurement, not a defect) | ⏸ Accepted as roadmap — see below |
| EX-OPS-005 | Low | `pg-tune.sh` executes Markdown backticks in an expanding heredoc | CONFIRMED — reproduced `timestamp: command not found` | ✅ Fixed; ShellCheck now covers every shell script at warning severity |
| EX-BUILD-006 | Low | Native add-on clean builds need undocumented ordering / toolchain | CONFIRMED — `make test` on a clean eBPF tree fails on the `go:embed` pattern | ✅ Fixed; `make verify` in both add-ons; Go pinned to a full version everywhere |
| EX-NET-007 | Low | nginx forwards arbitrary `Upgrade` and unvalidated `Host` | CONFIRMED (hardening; no bypass demonstrated by the scan or here) | ✅ Fixed in both installer templates and the Compose nginx |
| EX-QUAL-008 | Low | No general TS lint gate; ShellCheck covers two scripts at error severity | CONFIRMED (ShellCheck half) | ✅ 32 scripts, warning severity, 27 findings fixed. ESLint: deferred with rationale |
| EX-OPS-009 | Low | HSTS emitted on direct HTTP despite TLS-only comments | CONFIRMED — the `/api/health` probe carried HSTS over plain HTTP | ✅ Fixed — one helper, `req.secure` required |

The scan also noted `install.sh` "retains an unused `major` variable"; that variable was
removed in the 26.04 installer work that preceded this triage, and `install.sh` is
ShellCheck-clean at warning severity.

---

## EX-SEC-001 — Whole-file backup confidentiality (High)

**Reproduction.** `server/secureBackupService.ts` encrypted six credential columns
(`SENSITIVE_FIELDS`) and serialized every other table — offenses, alerts, correlation rules,
IOCs, SOAR playbooks, compliance reports, login events, security audit events, IP access
rules, users (email, role) — as formatted JSON. The header comment said so and named a
whole-file mode as "the planned hardening". The scan's own round-trip log shows the
write-time warning: *"only credential fields are encrypted; offenses/alerts/logs/audit/user
records are PLAINTEXT"*.

**Fix — format 4.0.** The existing body (field-encrypted credentials + HMAC-SHA256 over the
whole body, i.e. format 3) is still produced, then the entire serialized body is sealed with
AES-256-GCM under a **file key** HKDF-derived from the same PBKDF2 master
(`exsiem-backup-file-v4`), with a 16-byte tag (`authTagLength` set) and the string
`exsiem-secure-backup:4.0:<backupId>` as AAD. The file on disk is a cleartext envelope —
`format`, `formatVersion`, `backupId`, `encryption{algorithm, keyDerivation, iterations,
salt, iv, tagLength, verificationHash, aad}`, `ciphertextLength` — plus one base64
`ciphertext`. Open order: envelope shape → passphrase verifier (fails before any decryption)
→ AAD → GCM → inner-body salt must equal the envelope salt → inner HMAC (with the keys
already derived; no second 600k-iteration PBKDF2). Any failure returns an error and no data.

**Legacy files** (formats 2.x/3.0) are recognised by the absence of the envelope, verified
exactly as before, and every `verify`/`decryptBackup`/`restore` of one now logs **and
returns** a `legacy plaintext-bearing backup format …` warning. The write-time PLAINTEXT
warning is gone because it is no longer true; the header comment, `deleteSecureBackup`'s
rationale, README (*Backup & Export*), `docs/CONFIGURATION.md` (*Backups*) and
`GETTING_STARTED.md` describe the new format and the legacy caveat.

**Gate.** `tests/secure-backup-whole-file.test.ts`. Part 1 (no database) drives the exported
`sealBackupEnvelope`/`openBackupEnvelope`: none of 8 seeded operational strings (offense
title, alert text, analyst email, source IP, IOC, rule name, hostname, audit detail) nor any
table name reaches the file; the header carries exactly `backupId, ciphertext,
ciphertextLength, encryption, format, formatVersion`; wrong passphrase → *Incorrect
passphrase*; one flipped byte in ciphertext or tag → refused; tag truncated to 4 bytes →
refused; re-labelled backup id → refused (AAD); swapped IV → refused; disagreeing length →
malformed; inner body from another master → refused. Part 2 (live database): a real
`createSecureBackup` of a tenant seeded with marker rows (1,416 records here), the file on
disk scanned for every marker (none present), verify/decrypt round-trip, a one-byte tamper
refused by both verify and decrypt, and a delete → `restoreSecureBackup` → row-is-back
round-trip through the sealed format. **Red-proof:** making the seal write the body in the
clear failed 5 assertions (all 8 markers leaked). `tests/review-round3-findings.test.ts`
updated: a genuine format-3 file verifies *with* the plaintext-bearing warning.

## EX-SEC-002 — GCM tag length not enforced (Medium)

**Reproduction.** With `FIELD_ENCRYPTION_KEY` set, `encryptField("exsiem-sensitive-secret")`
→ cut the hex tag to 4 bytes → `decryptField` returned the plaintext. Same for 15, 12 and
8 bytes. `isEncrypted()` did reject those values, but not every caller consults it.

**Fix.** Every `createDecipheriv("aes-256-gcm", …)` in `server/` now passes
`{ authTagLength: 16 }` and validates the frame first: `security.ts` `decryptField` (salt
16 / iv 12 / tag 16 / hex-only / non-empty ciphertext — a malformed 4-part frame is a hard
failure, no longer a pass-through of the input), `logStorageService.ts` `decrypt`,
`oriService.ts` `decryptToken`, `secureBackupService.ts` `decryptValue` (blob must hold
iv + tag + ≥1 byte), `federatedSearch.ts` `gcmDecrypt`, and all three
`coldTierEncryption.ts` paths (the direct-blob path gains the 16-byte check the envelope
path already had).

**Gate.** `tests/gcm-auth-tag-enforced.test.ts` (30 assertions): drives `decryptField`,
`decryptApiKey`, `decryptColdBlob`, `OriService.decryptToken` and
`LogStorageService.decrypt` with tags of 15/12/8/4 bytes (all refused), a 17-byte tag, a
short salt, a short IV, a flipped full-length tag, and confirms a non-frame string is still
returned unchanged (legacy plaintext columns); then scans `server/` and fails on any GCM
`createDecipheriv` without `authTagLength`. **Red-proof:** removing the check and the option
from `decryptField` failed 5 assertions.

## EX-SC-003 — Dependency advisories (Medium)

**Reproduction.** `npm audit --omit=dev` on current main: 3 moderate — `qs` 6.15.3 (GHSA-
x5fp-wj9c-mxmx array-limit bypass; GHSA-4mjr-xmp4-gh2g DoS) via `express`/`body-parser`.
`@xmldom/xmldom` was already **0.8.15** on main (the scan ran on 2.1249.0), so that part
did not reproduce. Full audit: 13 (7 moderate, 6 high), the rest development-only:
`vite` ≤6.4.2 (fix is vite 8, a major), `esbuild` ≤0.24.2 nested under vite 5,
`puppeteer`/`@puppeteer/browsers`/`extract-zip` (fix is puppeteer 25, a major),
`drizzle-kit` via `@esbuild-kit` (the "fix" is a downgrade to 0.18).

**Fix.** `qs: ^6.16.0` added to **both** override tables (`package.json` `overrides` and
`pnpm-workspace.yaml` `overrides`); `package-lock.json` regenerated with
`tools/regenerate-npm-lock.mjs` (release-age window respected: qs 6.16.0 is 9 days old) and
`pnpm-lock.yaml` with `pnpm install --lockfile-only`. Verified per the repo rule: `npm ci`
and `pnpm install --frozen-lockfile` both succeed on clean extracts and resolve qs 6.16.0;
`npm audit --omit=dev` → **0**; `npm run audit:age` → all 1,278 locked entries predate the
7-day window.

**Gates.** CI now blocks on `npm audit --omit=dev --audit-level=moderate`
(typecheck-and-tests) and `pnpm audit --prod --audit-level moderate` (pnpm-clean-install).

**Accepted — development-only advisories.** Same posture as F-005 in the v15 remediation:
none is reachable from the shipped server or from `install.sh`'s `npm ci --omit=dev`; the
fixes are major-version upgrades of the build/test toolchain (vite 8, puppeteer 25) that
cannot be taken inside a security remediation without their own verification, and two are
inside the 7-day release-age window this repo refuses. They stay on the full `npm audit`,
which is not the production gate, and are tracked for the next toolchain upgrade.

## EX-ARCH-004 — Monolithic modules (Medium) — ACCEPTED

A size measurement (`routes.ts` 24k lines, `logParsers.ts` 16k, `exqlEngine.ts` 10k,
`storage.ts` 8k), not a defect, and the scan says so. The concrete risk it names —
middleware order in a single file — already has a gate: `tests/route-manifest.test.ts`
(523 routes; only 9 declared probes precede `setupSecurity`; no literal route shadowed; no
duplicate registration). Decomposing four of the largest modules is a multi-week
refactor with no place in a remediation commit; recorded here as roadmap.

## EX-OPS-005 — `pg-tune.sh` backticks (Low)

**Reproduction.** `shellcheck -S error scripts/pg-tune.sh` → SC1036/SC1088 at line 121;
executing the heredoc → `timestamp: command not found` and the generated comment lost its
quoted text. **Fix.** The two Markdown backtick spans in the heredoc comment are now
quoted with `'…'` and `"…"`. **Gate.** The CI `shell-scripts` job runs `shellcheck -S
warning` over every shell script (was: two files at `error`) — reintroducing a backtick
is an error again.

## EX-BUILD-006 — Native add-on builds (Low)

**Reproduction.** `make clean && make test` in `agent-addons/ebpf-linux` failed:
`main.go:41:12: pattern bpf/exsiem_ktel.bpf.o: no matching files found`. `go.mod` said
`go 1.25.0` while the Makefile comment said Go 1.24+ and CI pinned `1.24`; the ETW module's
bare `go 1.24` names a toolchain that does not exist. **Fix.** `test` now depends on the BPF
object; both Makefiles gain `verify` (what CI should run on a clean checkout); ETW `go.mod`
→ `1.25.0`; CI `GO_VERSION` → `"1.25.0"`. **Verified here** with clang + libbpf: `make test`
on a clean tree compiles the object and passes; `make verify` builds the 3.9 MB binary; the
ETW `make verify` cross-compiles, tests and vets.

## EX-NET-007 — Proxy `Upgrade`/`Host` (Low)

**Fix.** Both `install.sh` templates and `deploy/nginx.conf` now map `$http_upgrade` through
`"~*^websocket$"` for both the forwarded `Upgrade` value and the `Connection` token (default
empty), so only a WebSocket handshake can upgrade the upstream connection and normal requests
keep upstream keepalive; the Compose file's hardcoded `Connection 'upgrade'` is gone. The
installer forwards the configured `TLS_SERVER_NAME` as `Host` when one is set and the
client's `$host` otherwise. **Gate.** `tests/nginx-proxy-hardening.test.ts` checks all three
configurations at the source and, when `nginx` is present (the CI `shell-scripts` job
installs it), renders both installer templates exactly as `install.sh` does and runs
`nginx -t` plus `nginx -T` on them. It caught a real bug in the first version of this fix
(the `$host` fallback was written with a heredoc escape that would have reached the nginx
config as a literal). **Red-proof:** forwarding the raw header again in one template fails.

## EX-QUAL-008 — Lint coverage (Low)

**Fixed:** all 27 ShellCheck warnings across the 32 shell scripts (unused variables in the
demo/e2e scripts removed or the side-effecting command kept without the dead assignment,
`eval "$@"` → `eval "$*"`, `cd … || exit 1`, `ls | grep` → `find`, a single-item loop made a
list, two deliberate cases documented with a scoped `disable`), and the CI gate widened to
every script at warning severity.

**Deferred:** a general ESLint gate. Adding ESLint with security rules to 536k lines of
product code produces a finding count that has to be triaged rule by rule, not folded into a
remediation commit; the type-checker remains the code gate, and this is recorded for a
dedicated change.

## EX-OPS-009 — HSTS over HTTP (Low)

**Reproduction.** A plain-HTTP `GET /api/health` on the production bundle returned
`Strict-Transport-Security`. Two emitters: helmet's `hsts` option in `security.ts` and the
hand-rolled block in `securityHardening.ts`. **Fix.** New `server/hsts.ts` with
`shouldEmitHsts(req)` = production **and** `req.secure` (true behind the configured trusted
proxy for `X-Forwarded-Proto: https`); helmet's `hsts` disabled and `hstsMiddleware` installed
in its place; `securityHardening` uses the same helper. **Gate.**
`tests/hsts-only-over-tls.test.ts` (15) drives both middlewares under `NODE_ENV=production`
with secure/insecure requests and fails on any module that emits the header without the
helper. **Red-proof:** dropping the `req.secure` condition fails 4.

---

## Verification summary

Run in this environment against PostgreSQL 18.3 (Ubuntu 26.04 archive) and 16.13 (host):

| Check | Result |
|---|---|
| `tsc --noEmit` | clean |
| `npm test` (smoke) | 10,189 passed |
| `tests/security-regression.test.ts` | 10,927 passed |
| New gates: whole-file backup 29 (19 without DB), GCM 30, HSTS 15, nginx 22 | all green; each shown red with its defect reintroduced |
| Existing backup gates: restore round-trip 10, truncation surfacing 23, review-round3 78 | green |
| `shellcheck -S warning` over 32 scripts | clean |
| `npm audit --omit=dev` | 0 advisories |
| `npm ci` / `pnpm install --frozen-lockfile` on clean extracts | both succeed, qs 6.16.0 |
| `npm run audit:age` | 1,278 entries, all older than the 7-day window |
| eBPF `make test` (clean) / `make verify`; ETW `make verify` | pass |

Not exercised here: a browser against the new HSTS behaviour behind a real TLS terminator,
and a live nginx serving traffic through the hardened templates (only `nginx -t`/`-T`).
