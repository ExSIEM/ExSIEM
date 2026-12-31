# Semgrep triage — Assessment 110 static scan

Assessment 110 ran Semgrep (`--config auto`, 1,074 community rules, 302 applicable)
over the 916 git-tracked files of `server/`, `client/`, `agent/`, `shared/` and
`go-processor/` of 2.1402.0 and reported **308 findings and 158 scan errors**
(131 rule timeouts, 27 partial parses). Nobody had triaged them. This is the
triage: every finding of a comparable re-scan of current `main`, each with a
disposition and the evidence for it.

**Dispositions**

- **real defect — fixed**: the input can reach the sink in a way that matters.
  Fixed, with a gate that was shown to fail on the old code.
- **safe-by-construction**: the input is not attacker-influenced, or it is
  validated before the sink. The evidence names the validator or the source.
- **false-positive**: the rule matched something that is not the construct it
  looks for (an outbound request taken for a response, an argv `execFile`
  taken for a shell, a canary taken for a credential).

## How the re-scan was run

- **Rules.** The Semgrep registry (`semgrep.dev`) is blocked from this
  environment, so `--config auto` could not be fetched. The public rule source,
  `github.com/semgrep/semgrep-rules` (HEAD of 2026-11-05), was reachable; the
  scan used its `javascript/`, `typescript/`, `go/`, `dockerfile/`, `json/`,
  `generic/secrets/`, `generic/unicode/` and
  `problem-based-packs/insecure-transport/{js-node,go-stdlib}` packs — 583 rules,
  a superset of every rule id that produced a finding or an error in the
  assessment (all 26 are present). The registry's `auto` set is a curated
  subset of these packs, so the re-scan reports more rule ids than the
  assessment did; the triage below covers **the assessment's rule set**, and
  the extra ids are listed at the end.
- **Targets.** The same five directories, at commit `a128648` (2.1404.0 plus
  round-3 commits), exported with `git archive` so other work in progress was
  not scanned: 941 git-tracked files (the tree grew by 58 files since
  2.1402.0; `*_test.go` and `tests/` are excluded by Semgrep's default ignore,
  as in the assessment). Line numbers below are at `a128648`.
- **Timeouts.** The assessment ran with Semgrep's defaults (5 s per rule per
  file, 3 strikes). The re-scan used `--timeout 60 --timeout-threshold 0`
  (`--max-memory 2000`, `-j 1`): **0 timeouts**, so the 131 assessment
  timeouts became real results. The only remaining errors are partial parses
  of `.tsx` files whose JSX text contains a bare `&` (e.g. `EulaModal.tsx`
  "Accept & Logout") — a Semgrep TSX-parser limitation; the rest of each file
  was scanned.
- **Version.** Semgrep 1.183.0 (the assessment used 1.176.1).

## Counts: assessment vs. this re-scan

| Rule | Assessment: findings (unique sites) | Re-scan: findings (unique sites) | Real defects found |
|---|---:|---:|---:|
| `bypass-tls-verification` | 4 (4) | 4 (4) | 0 |
| `detected-aws-access-key-id-value` | 1 (1) | 1 (1) | 0 |
| `contains-bidirectional-characters` | 2 (1) | 2 (1) | 1 |
| `prototype-pollution-loop` | 9 (9) | 11 (11) | 0 |
| `remote-property-injection` | 3 (3) | 3 (3) | 0 |
| `raw-html-format` | 1 (1) | 3 (3) | 0 |
| `direct-response-write` | 1 (1) | 1 (1) | 0 |
| `detect-insecure-websocket` | 1 (1) | 1 (1) | 0 |
| `detect-child-process` | 21 (21) | 21 (21) | 0 |
| `path-join-resolve-traversal` | 182 (130) | 203 (146) | 0 |
| `detect-non-literal-regexp` | 74 (66) | 94 (85) | 7 |
| `unsafe-formatstring` | 4 (4) | 5 (5) | 0 |
| `math-random-used` | 3 (3) | 3 (3) | 0 |
| `using-http-server` | 2 (2) | 2 (2) | 0 |
| **total** | **308 (247)** | **354 (287)** | **8** |

"Findings" counts every reported match as Semgrep does (a taint rule reports
one site once per source, and some rules match a line twice); "unique sites"
counts distinct file:line pairs, which is what is triaged below. The re-scan
finds **more** sites than the assessment, not fewer: the 131 timed-out
rule/file pairs now ran to completion (`fileTailer.ts`, `logStorageService.ts`,
the parser packs, `routes.ts` and others were skipped for one or more rules in
the assessment), and 58 files were added since 2.1402.0. The triage is of the current tree;
it does not map each 2.1402.0 site to its current line.

**Result.** Of 287 unique sites, **8 sites / 5 distinct defects were real** and
are fixed with gates (four in `detect-non-literal-regexp`, one
bidirectional-character literal); 270 are safe by construction and 9 are false
positives. Separately from Semgrep, the triage brief also covered the dev
server's `customLogger.error → process.exit(1)` (one refused `GET /@fs/…`
stopped a dev/from-source instance) — fixed in `server/vite.ts`, gate
`tests/vite-dev-refused-path-keeps-serving.test.ts`.

| Defect | Where | Gate (red on the old code) |
|---|---|---|
| File-watch glob compiled to a backtracking regex: five stars in one segment held the shared event loop 60 s on one 138-char file name, every discovery tick | `server/fileTailer.ts` (globToRegExp → globMatcher, a linear NFA) | `tests/file-tailer-glob-linear-time.test.ts` |
| `logType` from a request body compiled into a regex over the log directory (only `.` escaped) | `server/lib/log-management.ts` | `tests/log-management-log-type-is-not-a-regex.test.ts` |
| Agent `multilineStartPattern` compiled with no ReDoS guard, tested against every tailed line (`(a+)+$`: 18.7 s on a 28-char line) | `agent/exsiem-multiline.js` | `tests/agent-multiline-start-pattern-redos.test.ts` |
| Predetect regex guard missed the same-atom-twice shape (`\w+\w+!`: 14 s on one 3,000-char command line), agent and server copies | `agent/exsiem-predetect.js`, `server/predetect.ts` | `tests/predetect-adjacent-quantifier-redos.test.ts` |
| Raw U+202E/U+202C in a source literal | `server/chaosLogTest.ts` (now `\u202E`/`\u202C` escapes) | `tests/semgrep-triage-ratchet.test.ts` |
| Dev middleware exits the process on any Vite `logger.error`, including a refused request | `server/vite.ts` | `tests/vite-dev-refused-path-keeps-serving.test.ts` |

## `bypass-tls-verification`

- **safe-by-construction** — Server-side requestCert with rejectUnauthorized:false so browsers can connect; cluster routes enforce the client cert against the pinned CA (enforceClusterTransport); mTLS without a pinned CA refuses to boot.  
  Sites: `server/lib/clusterTls.ts`:284

- **safe-by-construction** — Liveness probe of this server's own address; sends nothing, reports only whether a socket answered.  
  Sites: `server/lib/reachabilityCheck.ts`:69

- **safe-by-construction** — Chain inspection: reads socket.authorized against an explicit CA list; a fetched candidate root is trusted only after a second handshake verifies the chain for the host.  
  Sites: `server/lib/serverTrustAnchor.ts`:232,286

## `detected-aws-access-key-id-value`

- **false-positive** — Honeytoken in the fake .env trap: AWS's documented example key with an EXSIEM suffix.  
  Sites: `server/deceptionEngine.ts`:135

## `contains-bidirectional-characters`

- **real defect — fixed** — A raw U+202E/U+202C pair in a chaos-test payload literal. The test value is kept but written as \u202E/\u202C escapes, so no raw bidi control remains in the scanned source; tests/semgrep-triage-ratchet.test.ts fails on any new one (Semgrep-free check).  
  Sites: `server/chaosLogTest.ts`:203

## `prototype-pollution-loop`

- **safe-by-construction** — Read-only dotted-path walk — the loop reassigns its cursor, never a property; author-text paths are own-property-only or block __proto__/constructor/prototype (aiAgentPolicy readField, realtimePipeline, soarEngine resolvePath, exqlPayloadFields), the rest walk code-constant paths.  
  Sites: `server/aiAgentPolicy.ts`:445; `server/beatsReceiver.ts`:778; `server/exqlPayloadFields.ts`:66; `server/logNormalizer.ts`:315,1125; `server/ocsfMappings.ts`:364; `server/realtimePipeline.ts`:2198; `server/routes.ts`:18016; `server/soarEngine.ts`:305,373

- **safe-by-construction** — The one site in this class that WRITES: semconvToEcs set() builds nested objects in a fresh local `out`, and every path it is called with is a string literal in the same function (set("source.ip") … set("event.outcome")) — no input-controlled segment can name __proto__.  
  Sites: `server/lib/structuredRecord.ts`:78

## `remote-property-injection`

- **safe-by-construction** — Keys iterate a fixed allow-list (`for (const key of allowed) updates[key] = req.body[key]`) or Object.keys of a body that sanitizeBody already stripped of __proto__/constructor/prototype (securityHardening.ts sanitizeObject).  
  Sites: `server/huntWorkbenchRoutes.ts`:339; `server/securityHardening.ts`:162; `server/threatHuntingRoutes.ts`:529

## `raw-html-format`

- **false-positive** — A template string in an object returned with res.json() (forwarder usage hints) — JSON, not HTML.  
  Sites: `server/routes.ts`:4002,4003

- **safe-by-construction** — SAML SP metadata: every interpolated value goes through xmlEscape() and the response is application/xml.  
  Sites: `server/ssoLogin.ts`:511

## `direct-response-write`

- **safe-by-construction** — Admin-only table export: server-generated JSON/CSV with explicit Content-Type, attachment disposition and the global nosniff header.  
  Sites: `server/backupRoutes.ts`:116

- **safe-by-construction** — Investigation notebook Markdown export: text/markdown, attachment disposition, sanitised filename, nosniff on the route and globally.  
  Sites: `server/routes/notebooks.ts` (GET /api/notebooks/:id/export.md)

## `detect-insecure-websocket`

- **false-positive** — The string 'ws://' appears in a detection rule's description/pattern text describing C2 traffic — no connection is opened.  
  Sites: `server/rules/pack09-final-batch-miscellaneous-advanced-detection.ts`:1715

## `detect-child-process`

- **safe-by-construction** — An injected exec wrapper (deps.exec / defaultExec / runCollector) — it executes the string its call sites build. Each call site is listed with its validation in the appendix (rule `exsiem-shell-exec-non-literal`); none interpolates an unvalidated server- or log-supplied value.  
  Sites: `agent/exsiem-container.js`:250; `agent/exsiem-credguard.js`:372; `agent/exsiem-cryptomine.js`:429; `agent/exsiem-dnsmon.js`:529; `agent/exsiem-fwmon.js`:436; `agent/exsiem-identity.js`:463; `agent/exsiem-inventory.js`:45; `agent/exsiem-kmod.js`:342; `agent/exsiem-livequery.js`:599; `agent/exsiem-netmon.js`:471; `agent/exsiem-oslog.js`:242; `agent/exsiem-persist.js`:561; `agent/exsiem-proctree.js`:297; `agent/exsiem-regfim.js`:172; `agent/exsiem-rootcheck.js`:380; `agent/exsiem-usbmon.js`:298; `agent/exsiem-whodata.js`:173; `agent/exsiem-winlog.js`:357; `server/hardwareDetector.ts`:44

- **safe-by-construction** — spawn(cmd, args) with an argument vector (no shell); the sidecar path is verify-before-spawn pinned and not remote-pushable (exsiem-agent.js REMOTE_CONFIG_KEYS note).  
  Sites: `agent/exsiem-ktelemetry.js`:602

- **safe-by-construction** — SCA `c:` checks run a command by design; the command text comes from policy files under the agent's own root-owned sca-policies/ directory, and a server-pushed policy name cannot leave it (exsiem-agent.js scanSca).  
  Sites: `agent/exsiem-sca.js`:107

## `path-join-resolve-traversal`

- **safe-by-construction** — Joined name comes from fs.readdir()/a directory entry of a directory the code itself chose (a single path component — readdir never returns a separator or '..'). Remaining sites in this file join constants (home/appData + fixed tool paths, installDir + fixed file names).  
  Sites: `agent/exsiem-agent-collect.js`:294,450,459; `agent/exsiem-aiclient.js`:72,85,92,94,98,100,103,105,108,110,116,117,118,119,121,122,123,124,125,130,131,148; `agent/exsiem-deps.js`:523,533,551,552,553,994,1184,1187,1200,1205; `agent/exsiem-livequery.js`:412; `agent/exsiem-spool.js`:65,83,93,161,187

- **safe-by-construction** — Installer-time paths: the install directory chosen by the operator running the installer, joined with fixed file names (agent-config.json, install.log, EXE_NAME).  
  Sites: `agent/exsiem-agent-sea.js`:604,881,1051,1142,1183

- **safe-by-construction** — fimPaths (server-pushable) only selects which paths are watched/hashed — read-only; directory-walk names come from readdir.  
  Sites: `agent/exsiem-agent.js`:3252,4000

- **safe-by-construction** — Name comes from a server-pushed manifest/marker and is validated before the join: isSafeName (exsiem-selfupdate.js: ^[A-Za-z0-9._\-/]+$, no leading '/', no ''/'.'/'..' segment) or the equivalent isAbsolute + '..' check in exsiem-boot.js; the bootstrap file name is refused outright.  
  Sites: `agent/exsiem-boot.js`:68,69,73,75,99,100

- **safe-by-construction** — path.resolve of a decoyFiles entry that must be absolute and outside DECOY_DENIED_PREFIXES (decoyPathAllowed); the canary is written with flag 'wx' (O_EXCL) only when absent, so it never overwrites or follows a dangling symlink (exsiem-decoy.js).  
  Sites: `agent/exsiem-decoy.js`:118

- **safe-by-construction** — installDir constant + 'quarantine'; the quarantine file name is the file's own sha256 hex.  
  Sites: `agent/exsiem-files.js`:146,209

- **safe-by-construction** — fs.watch filename / readdir entry under an operator-configured FIM root; a relative configured path is anchored at cwd (agent config is local root-owned, fimPaths is server-pushable but only selects what is WATCHED, never what is written).  
  Sites: `agent/exsiem-fimwatch.js`:122,156,165

- **safe-by-construction** — pick.name from the SIGNED addons manifest (verifyManifestSignature) and then isSafeName + a 64-hex sha256 check before path.join(installDir, pick.name) (exsiem-ktelfetch.js).  
  Sites: `agent/exsiem-ktelfetch.js`:261

- **safe-by-construction** — installDir + constants; the backup name is nowStamp() + safeName(name) (exsiem-persist-remove.js safeName strips everything outside [A-Za-z0-9._-]).  
  Sites: `agent/exsiem-persist-remove.js`:166,381

- **safe-by-construction** — rel iterates runtimeFiles — the RUNTIME_JS constant list the agent ships with.  
  Sites: `agent/exsiem-selfprotect.js`:189

- **safe-by-construction** — Name comes from a server-pushed manifest/marker and is validated before the join: isSafeName (exsiem-selfupdate.js: ^[A-Za-z0-9._\-/]+$, no leading '/', no ''/'.'/'..' segment) or the equivalent isAbsolute + '..' check in exsiem-boot.js; the bootstrap file name is refused outright. The unit/backup/runtime paths are installDir + constants.  
  Sites: `agent/exsiem-selfupdate.js`:377,378,421,422,586,611,612,625,704,961,1001,1002,1003,1004,1034,1237

- **safe-by-construction** — spec.name iterates the KNOWN_ADDONS constant list.  
  Sites: `server/agentAddons.ts`:124

- **safe-by-construction** — Build-cache and mkdtemp work directories joined with constant file names (node-dist, SHASUMS256.txt, NODE_DIST_VERSION names); o.outName is a constant from the build target table.  
  Sites: `server/agentExe.ts`:78,210,296

- **safe-by-construction** — name iterates the RUNTIME_JS constant list.  
  Sites: `server/agentVersion.ts`:92

- **safe-by-construction** — BACKUP_DIR (operator env) joined with a generated probe name; nearestExistingAncestor walks up the operator's directory.  
  Sites: `server/backupStorage.ts`:80,200

- **safe-by-construction** — Allowed roots are operator env (FILE_WATCH_ALLOWED_ROOTS) resolved once; a source's path is checked against them (fileTailer.ts validateFileWatchConfig: 'resolves outside the allowed roots'), and the walk joins readdir entries.  
  Sites: `server/fileTailer.ts`:163,167,585,741,1342

- **safe-by-construction** — Spool directory (operator env) + 'w<integer>' + segment names produced by the spool itself / readdir of that directory.  
  Sites: `server/ingestSpool.ts`:101,128,142,150,284,297,325

- **safe-by-construction** — This IS the validated-root helper: localStoragePathProblem() requires an absolute path with no '..' and outside the forbidden system roots; the rest joins generated names (slug, random hex).  
  Sites: `server/lib/localStoragePath.ts`:40,61,75,78,161,162

- **safe-by-construction** — logsDir is fixed (/var/log/exsiem or ./logs); file names come from readdir filtered by the glob (now metacharacter-escaped, see detect-non-literal-regexp); archivePath is lstat-checked for symlinks and realpath-compared (log-management.ts archiveLogs).  
  Sites: `server/lib/log-management.ts`:108,199,240,257,282,308

- **safe-by-construction** — path.resolve(basePath, objectKey) is followed on every site by `if (!fullPath.startsWith(basePath + path.sep) && fullPath !== basePath) throw 'Path traversal detected in objectKey'`; basePath itself passed localStoragePathProblem() when the bucket was saved (routes.ts /api/storage/buckets).  
  Sites: `server/logStorageService.ts`:500,501,708,709,837,838,994,995,1127,1128,1306,1307

- **safe-by-construction** — LOG_DIR constant / cwd + 'logs' joined with constant names and the pid.  
  Sites: `server/logger.ts`:41,191

- **safe-by-construction** — fromFile is resolved under GEOIP_IMPORT_DIR and refused unless it stays inside it (maxmindService.ts: 'fromFile must resolve inside the GeoIP import directory'); admin-only route.  
  Sites: `server/maxmindService.ts`:259

- **safe-by-construction** — Spool directory (operator env) + `${spoolId}.json` where spoolId is generated by the exporter (`${now}-${seq}`, otlpExporter.ts scheduleRetry), or readdir entries of that directory.  
  Sites: `server/otlpExporter.ts`:531,533,535,542,544,545

- **safe-by-construction** — ensureTablespace refuses a location that is not already absolute and normalized or contains '..' (storageDiskTiers.ts); the IOPS probe joins a generated name.  
  Sites: `server/storageDiskTiers.ts`:116,157

- **safe-by-construction** — Same containment check after every resolve ('Path traversal detected in objectKey', storageTieringEngine.ts); bucket.basePath validated at save time by localStoragePathProblem().  
  Sites: `server/storageTieringEngine.ts`:1012,1013,1070,1111,1112,1138,1139,1164,1177,1178

- **safe-by-construction** — cwd/tls-staging and CERT_HELPER_STATE_DIR joined with constant file names.  
  Sites: `server/tlsCert.ts`:221

- **safe-by-construction** — hostKey is EXSIEM_NODE_NAME/os.hostname() with every char outside [A-Za-z0-9._-] replaced by '_' (updateService.ts registeredClusterNodeId).  
  Sites: `server/updateService.ts`:383

## `detect-non-literal-regexp`

- **real defect — fixed** — multilineStartPattern compiled with no ReDoS guard and tested against every tailed line ('(a+)+$' froze the agent 18.7 s on a 28-char line). Now gated through exsiem-logpipe.js compilableRegex; gate tests/agent-multiline-start-pattern-redos.test.ts.  
  Sites: `agent/exsiem-multiline.js`:25

- **real defect — fixed** — Rule/step regexes are gated by isCatastrophicRegex, which missed the same-atom-twice shape (\w+\w+!: 14 s on one 3,000-char command line). Fixed in agent/exsiem-predetect.js + server/predetect.ts; gate tests/predetect-adjacent-quantifier-redos.test.ts.  
  Sites: `agent/exsiem-predetect.js`:254,282,334

- **real defect — fixed** — globToRegExp: a tenant admin's file-watch glob became `[^/]*` per star, and V8 backtracks — five stars in one segment against one 138-char name held the shared event loop 60 s per discovery tick. The walk now uses globMatcher (same grammar, Thompson NFA, linear); globToRegExp is kept only as the test reference. Gate tests/file-tailer-glob-linear-time.test.ts.  
  Sites: `server/fileTailer.ts`:705

- **real defect — fixed** — getLogFiles compiled `${logType}-*.log*` with only '.' escaped, and logType came from req.body (POST /api/logs/verify-integrity, /api/logs/cleanup). Log type now restricted to LOG_TYPES and the glob fully escaped; gate tests/log-management-log-type-is-not-a-regex.test.ts.  
  Sites: `server/lib/log-management.ts`:413

- **real defect — fixed** — Server mirror of the predetect guard — same gap, same fix (tests/predetect-adjacent-quantifier-redos.test.ts).  
  Sites: `server/predetect.ts`:122

- **safe-by-construction** — Every interpolated value is either a code constant (field/key/tag names written in this file) or escaped with the usual [.*+?^${}()|[\]\\] → \\$& replacement before compilation.  
  Sites: `agent/exsiem-agent-sea.js`:375,940; `agent/exsiem-deps.js`:604; `agent/exsiem-proctree.js`:169,172,217,219; `agent/exsiem-winlog.js`:149,153; `server/mailboxPoller.ts`:606; `server/nlHeuristicTranslator.ts`:399,495; `server/parsers/common.ts`:2119,2434,3208; `server/parsers/kvGenericFallback.ts`:148; `server/parsers/pack20-batch-228-extended-vpn-remote-access-cisco-a.ts`:1186,1187; `server/supplyChainMonitor.ts`:242,254

- **safe-by-construction** — Parser helper: the interpolated key/field names are string literals passed by the parser functions in this file (or their alternation of literals); no part of the log line is interpolated into the pattern.  
  Sites: `server/parsers/pack02-sonicwall.ts`:1663,1681; `server/parsers/pack06-pam-secrets-extended.ts`:828,829; `server/parsers/pack07-aws-bedrock-azure-openai-google-vertex-ai-hu.ts`:2378,2379; `server/parsers/pack13-juniper-fortinac-varonis-proofpoint-tap-mime.ts`:1037,1040,1041,1107; `server/parsers/pack17-batch-15-json-parsers.ts`:552,1289

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: compileSignatures (exsiem-credguard.js) rejects nested, adjacent-overlap and degree-≥3 shapes before `new RegExp(pattern, 'i')`; the XML/label helpers interpolate constant names or escaped labels.  
  Sites: `agent/exsiem-credguard.js`:159,161,305

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: compilePipelineRule runs only on rules validatePipelineRule → compilableRegex accepted (exsiem-logpipe.js load loop); builtin redactions are constants.  
  Sites: `agent/exsiem-logpipe.js`:217,305,312,322,324

- **safe-by-construction** — Pattern from an SCA policy file under the agent's own root-owned sca-policies/ directory (policy names are confined there — exsiem-agent.js scanSca); not server-supplied text.  
  Sites: `agent/exsiem-sca.js`:131

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: validateYaraRule (exsiem-threatscan.js) rejects nested, adjacent-overlap and degree-≥3 shapes; hex patterns are built by parseHexPattern from validated hex bytes.  
  Sites: `agent/exsiem-threatscan.js`:313,353,357

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: compilePolicyRegex compiles only when isPolicyRegexSafe() accepts (aiAgentPolicy.ts).  
  Sites: `server/aiAgentPolicy.ts`:315

- **safe-by-construction** — deletePattern callers pass literals ('^users:', '^ueba-anomalies:<tenantId>:') or a tenant id escaped with the metacharacter replacement (cacheService.ts invalidateTenantCache).  
  Sites: `server/cacheService.ts`:148

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: safeRegex() throws unless isSafeRegex() accepts; the format-string regex is re-checked with isSafeRegex before use (customParserEngine.ts).  
  Sites: `server/customParserEngine.ts`:573,872

- **safe-by-construction** — Compile-only syntax check of an AI-generated candidate (new RegExp() is never .test()ed here); the pattern is executed only through customParserEngine.safeRegex → isSafeRegex.  
  Sites: `server/customParserGenerator.ts`:151,168

- **safe-by-construction** — table is one of the partitioned-table constants; the pattern is anchored with fixed \d{4}_\d{2}_\d{2}.  
  Sites: `server/dbOptimize.ts`:1005

- **safe-by-construction** — Coverage harness: compiles a rule's condition only after the production isSafeRegexShape gate and then applies the production withinExecutionBudget probe (detectionCoverage.ts compileConditionRegex), mirroring realtimePipeline.safeRegex.  
  Sites: `server/detectionCoverage.ts`:1618

- **safe-by-construction** — Re-instantiates a declared module-scope RegExp (spec.pattern.source from EXQL_SHORTCUT_SPECS) to get a fresh lastIndex — the source is a code literal.  
  Sites: `server/exqlEngine.ts`:1584

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: safeRegex() returns null unless isSafeRegex() accepts and the length is under MAX_REGEX_LEN (exqlExpr.ts).  
  Sites: `server/exqlExpr.ts`:86

- **safe-by-construction** — likePatternRegExp is called only with the VIRTUAL_SOURCE_FAMILIES constants ('%router%' etc. — one literal between two wildcards, linear); the user never supplies the LIKE pattern.  
  Sites: `server/exqlVirtualSources.ts`:542

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: validateMultilinePattern refuses anything isSafeRegex rejects before compile (fileTailer.ts); the glob converter escapes every metacharacter.  
  Sites: `server/fileTailer.ts`:776,1834

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: safeGateRegex / detectPattern both require isSafeRegex() (logGate.ts).  
  Sites: `server/logGate.ts`:236,584,587

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: compilableRegex runs the agent guard and isSafeRegex (logPipeline.ts); the bare new RegExp is the syntax check inside it.  
  Sites: `server/logPipeline.ts`:115

- **safe-by-construction** — Parser helper: the interpolated key/field names are string literals passed by the parser functions in this file (or their alternation of literals); no part of the log line is interpolated into the pattern. The one value read from the line, the Windows event id `eid`, is captured by `(\d+)`/`(\d{1,5})` (pack01-cef.ts eventId/xmlEventId/providerEid) — digits only.  
  Sites: `server/parsers/pack01-cef.ts`:1976,2037,2038

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: safeRegex() applies isSafeRegexShape and the empirical withinExecutionBudget probe (realtimePipeline.ts).  
  Sites: `server/realtimePipeline.ts`:1919

- **safe-by-construction** — table is one of the partitioned-table constants; anchored, fixed-width date suffix.  
  Sites: `server/retentionEngine.ts`:351

- **safe-by-construction** — Compile-only syntax check for the error message; execution goes through customParserEngine.safeRegex → isSafeRegex.  
  Sites: `server/routes/featureRoutes.ts`:383,391,482,491

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: the regex is compiled only when isSafeRegex() accepts; empty patterns are disabled (suppressionEngine.ts).  
  Sites: `server/suppressionEngine.ts`:191

- **safe-by-construction** — Operator/server-supplied pattern; compiled only after the repo's ReDoS guard accepts it: the multiline start pattern is compiled only when isSafeRegex() accepts, else the built-in heuristic (syslogServer.ts).  
  Sites: `server/syslogServer.ts`:410

- **safe-by-construction** — validateYaraRule: compile-only syntax check after the nested, adjacent-same-class and degree-≥3 checks (threatScan.ts).  
  Sites: `server/threatScan.ts`:185

- **safe-by-construction** — Built from a distro release number captured by \d+ (digits only) and a product name from the vendor feed table in this file; anchored, no nested quantifier.  
  Sites: `server/vulnScanner.ts`:312,313,326,327,336

## `unsafe-formatstring`

- **false-positive** — console.log/warn with a template-literal first argument: at worst a '%s' inside the interpolated value consumes the next argument in the log line; no format-string vulnerability exists in Node's util.format.  
  Sites: `agent/exsiem-agent.js`:118,4254; `client/public/register-sw.js`:40; `client/src/hooks/useTenantBranding.ts`:58; `server/logNormalizer.ts`:16

## `math-random-used`

- **safe-by-construction** — Non-security randomness: AI-sampling decision (main.go), ClickHouse retry jitter (writer/clickhouse.go), synthetic load generator (cmd/loadgen). Row IDs use crypto/rand via uuid.EnableRandPool.  
  Sites: `go-processor/cmd/loadgen/main.go`:27; `go-processor/internal/writer/clickhouse.go`:17; `go-processor/main.go`:28

## `using-http-server`

- **safe-by-construction** — Cloud instance-metadata (IMDS) client: the link-local endpoint is plaintext HTTP by specification.  
  Sites: `agent/exsiem-cloudmeta.js`:107

- **safe-by-construction** — Local OTLP receiver: binds loopback by default; a non-loopback bind is refused unless otlpAuthToken is set, and otlpBind is not remote-pushable (exsiem-otlp.js, exsiem-agent.js).  
  Sites: `agent/exsiem-otlp.js`:1086

## Rule ids outside the assessment's rule set

The local pack set is wider than `--config auto`, so the re-scan also ran rules
the assessment did not. They are not part of the 308; the security-relevant
ones were looked at:

- `private-key`, `detected-username-and-password-in-uri`, `aws-access-token`:
  canary content of the deception features (`agent/exsiem-decoy.js`,
  `agent/exsiem-agent-collect.js` redaction sample `-----BEGIN PRIVATE KEY----- ***`,
  `server/deceptionEngine.ts`) — **false-positive**, no real secret.
- `detect-redos`: anchored linear patterns (`^\d+(\.\d+)*$` and similar) —
  **false-positive**.
- `js-open-redirect-from-function` (`client/src/lib/queryClient.ts`): the
  target is the constant `/mfa-setup` path built by `mfaGateTarget` —
  **false-positive**.
- `unsafe-dynamic-method` (`agent/exsiem-livequery.js`): dispatch over the
  fixed inventory-collector table, keyed by a query type that
  `validateStructure` has already restricted to its allow-list —
  **safe-by-construction**.
- `detect-non-literal-fs-filename` (465) and `detect-non-literal-require` (1)
  share their inputs with `path-join-resolve-traversal`: the same directories
  and validated names listed above. They were not triaged one by one.
- The rest (`jsx-not-internationalized`, `react-props-spreading`,
  `useless-assignment`, `lazy-load-module`, `missing-template-string-indicator`,
  `javascript-confirm`, `no-stringify-keys`, `html-in-template-string`,
  `useless-ternary`, `dockerfile-source-not-pinned`, `incorrect-default-permission`
  on 0o700 directories, …) are code-quality rules, not security findings.

## Observations outside this item

Not Semgrep findings and not fixed here, recorded so they are not lost:

- **A tenant admin chooses a local storage directory.** `POST /api/storage/buckets`
  and `/api/storage/config` (`requireAdmin`, tenant-scoped) accept any absolute
  `basePath` that `localStoragePathProblem()` does not forbid — the forbidden
  list is system roots (`/etc`, `/usr`, `/root`, `/tmp`, …), so `/opt`, `/home`,
  `/srv` and another tenant's bucket directory under `COLD_STORAGE_PATH` are
  accepted, and the server then writes tier exports there. Object keys are
  contained under the chosen base, so this is not a traversal; it is a
  question of who may pick the base on a shared server (storage domain).
- `/api/logs/cleanup` and `/api/logs/verify-integrity` act on the
  process-wide log directory but are gated by tenant `admin`, not
  `superadmin`. The regex defect is fixed; the authority question is not.

**Both since fixed** (follow-up to this triage): a local directory must lie
inside `<COLD_STORAGE_PATH>/tenants/<tenant>`, checked at save and at every
use (`tests/local-storage-path-is-the-tenants-own.test.ts`); the log-directory
routes and their process-wide siblings (maintenance-alert ack/run/mute, GeoIP
licence and sync) are `requireSuperAdmin`
(`tests/process-wide-routes-superadmin-only.test.ts`).

## Keeping it true

`tests/semgrep-triage-ratchet.test.ts` is the gate. It runs eight
ExSIEM-authored rules (`tests/fixtures/semgrep/exsiem-high-severity.yaml` —
written for this repository rather than copied from the registry, so the gate
needs no network and raises no rule-licence question) for the high-severity
classes: certificate verification turned off, AWS-key-shaped literals, raw
bidirectional characters, prototype-walk loops, request-keyed property writes,
request data in a raw response, plaintext `ws://` URLs, and shell-interpreted
commands built from non-literals. Every finding must be in
`tests/fixtures/semgrep-triage-baseline.json` with a disposition and a reason;
a new one fails until it is fixed or triaged here. The baseline only shrinks
(`--write`); `--stub-new` appends an *untriaged* placeholder that keeps the
gate red until someone fills in the reason. The bidirectional-character and
AWS-key checks also run without Semgrep (plain TypeScript), so they hold in CI;
when `semgrep` is not installed the rest is skipped and the gate prints
**NOT VERIFIED** rather than passing silently. A full run takes 3–10 minutes
on two cores.

## Appendix: the gate's accepted findings

`tests/semgrep-triage-ratchet.test.ts` runs the ExSIEM-authored rules in `tests/fixtures/semgrep/exsiem-high-severity.yaml` and accepts only the findings below (`tests/fixtures/semgrep-triage-baseline.json` holds the same list, fingerprinted by matched source text).

| Rule | File | Matched code | Disposition | Why |
|---|---|---|---|---|
| `exsiem-aws-access-key-literal` | `server/deceptionEngine.ts` | `"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXSIEM1",` | false-positive | Honeytoken: the fake .env served by the canary_file trap is meant to look like a credential. AKIAIOSFODNN7EXSIEM1 is AWS's documented example key with an EXSIEM suffix — it authenticates nowhere. |
| `exsiem-aws-access-key-literal` | `server/parsers/pack12-batch-80-json-parsers.ts` | `// aws-iam: event=CreateAccessKey user=svc-deploy key_id=AKIAIOSFODNN7EXAMPLE account=1234` | false-positive | A comment showing a sample log line; AKIAIOSFODNN7EXAMPLE is AWS's published documentation example key. |
| `exsiem-prototype-walk-loop` | `server/aiAgentPolicy.ts` | `cur = cur[seg];` | safe-by-construction | Read-only dotted-path walk: the loop assigns the walk variable, never a property, so no prototype can be modified. Where the path is author text the walk is own-property-only or blocks __proto__/constructor/prototype (aiAgentPolicy readField, realtimePipeline payload walk, soarEngine resolvePath, exqlPayloadFields); elsewhere the paths are code constants (ocsfMappings at(), beatsReceiver dig(), logNormalizer alias tables). |
| `exsiem-prototype-walk-loop` | `server/beatsReceiver.ts` | `cur = (cur as Record<string, unknown>)[seg];` | safe-by-construction | Read-only dotted-path walk: the loop assigns the walk variable, never a property, so no prototype can be modified. Where the path is author text the walk is own-property-only or blocks __proto__/constructor/prototype (aiAgentPolicy readField, realtimePipeline payload walk, soarEngine resolvePath, exqlPayloadFields); elsewhere the paths are code constants (ocsfMappings at(), beatsReceiver dig(), logNormalizer alias tables). |
| `exsiem-prototype-walk-loop` | `server/exqlPayloadFields.ts` | `cur = cur[Number(part)];` | safe-by-construction | Read-only dotted-path walk: the loop assigns the walk variable, never a property, so no prototype can be modified. Where the path is author text the walk is own-property-only or blocks __proto__/constructor/prototype (aiAgentPolicy readField, realtimePipeline payload walk, soarEngine resolvePath, exqlPayloadFields); elsewhere the paths are code constants (ocsfMappings at(), beatsReceiver dig(), logNormalizer alias tables). |
| `exsiem-prototype-walk-loop` | `server/lib/structuredRecord.ts` | `cur = cur[parts[i]] as Record<string, unknown>;` | safe-by-construction | semconvToEcs set(): the only writer in the class. Every path it is called with is a string literal in the same function (structuredRecord.ts set("source.ip") … set("event.outcome")), into a fresh local object — no request-controlled segment can name __proto__. |
| `exsiem-prototype-walk-loop` | `server/logNormalizer.ts` | `cur = (cur as Record<string, unknown>)[p];` | safe-by-construction | Read-only dotted-path walk: the loop assigns the walk variable, never a property, so no prototype can be modified. Where the path is author text the walk is own-property-only or blocks __proto__/constructor/prototype (aiAgentPolicy readField, realtimePipeline payload walk, soarEngine resolvePath, exqlPayloadFields); elsewhere the paths are code constants (ocsfMappings at(), beatsReceiver dig(), logNormalizer alias tables). |
| `exsiem-prototype-walk-loop` | `server/logNormalizer.ts` | `cur = (cur as Record<string, unknown>)[seg];` | safe-by-construction | Read-only dotted-path walk: the loop assigns the walk variable, never a property, so no prototype can be modified. Where the path is author text the walk is own-property-only or blocks __proto__/constructor/prototype (aiAgentPolicy readField, realtimePipeline payload walk, soarEngine resolvePath, exqlPayloadFields); elsewhere the paths are code constants (ocsfMappings at(), beatsReceiver dig(), logNormalizer alias tables). |
| `exsiem-prototype-walk-loop` | `server/ocsfMappings.ts` | `cur = cur[part];` | safe-by-construction | Read-only dotted-path walk: the loop assigns the walk variable, never a property, so no prototype can be modified. Where the path is author text the walk is own-property-only or blocks __proto__/constructor/prototype (aiAgentPolicy readField, realtimePipeline payload walk, soarEngine resolvePath, exqlPayloadFields); elsewhere the paths are code constants (ocsfMappings at(), beatsReceiver dig(), logNormalizer alias tables). |
| `exsiem-prototype-walk-loop` | `server/realtimePipeline.ts` | `cur = cur[p];` | safe-by-construction | Read-only dotted-path walk: the loop assigns the walk variable, never a property, so no prototype can be modified. Where the path is author text the walk is own-property-only or blocks __proto__/constructor/prototype (aiAgentPolicy readField, realtimePipeline payload walk, soarEngine resolvePath, exqlPayloadFields); elsewhere the paths are code constants (ocsfMappings at(), beatsReceiver dig(), logNormalizer alias tables). |
| `exsiem-prototype-walk-loop` | `server/soarEngine.ts` | `cur = cur[p];` | safe-by-construction | Read-only dotted-path walk: the loop assigns the walk variable, never a property, so no prototype can be modified. Where the path is author text the walk is own-property-only or blocks __proto__/constructor/prototype (aiAgentPolicy readField, realtimePipeline payload walk, soarEngine resolvePath, exqlPayloadFields); elsewhere the paths are code constants (ocsfMappings at(), beatsReceiver dig(), logNormalizer alias tables). |
| `exsiem-prototype-walk-loop` | `server/soarEngine.ts` | `cur = cur[part];` | safe-by-construction | Read-only dotted-path walk: the loop assigns the walk variable, never a property, so no prototype can be modified. Where the path is author text the walk is own-property-only or blocks __proto__/constructor/prototype (aiAgentPolicy readField, realtimePipeline payload walk, soarEngine resolvePath, exqlPayloadFields); elsewhere the paths are code constants (ocsfMappings at(), beatsReceiver dig(), logNormalizer alias tables). |
| `exsiem-request-data-in-raw-response` | `server/backupRoutes.ts` | `res.send(result.data);` | safe-by-construction | Admin-only export/download: body is server-generated JSON or CSV, sent with an explicit Content-Type, Content-Disposition: attachment and the global helmet nosniff header (security.ts) — never rendered as HTML. |
| `exsiem-request-data-in-raw-response` | `server/forensicExporter.ts` | `res.status(200).send(out.body);` | safe-by-construction | Body is the generated bundle (JSON) or report (HTML built with esc() on every interpolated value, forensicExporter.ts esc()), delivered as an attachment. |
| `exsiem-request-data-in-raw-response` | `server/routes/notebooks.ts` | `res.send(notebookToMarkdown(n));` | safe-by-construction | Analyst-authored notebook rendered as Markdown and sent as text/markdown with Content-Disposition: attachment, a filename reduced to [A-Za-z0-9._-], and nosniff set on the route as well as globally (helmet, index.ts) — downloaded, never rendered as HTML. The body is the caller's own tenant's notebook (tenant-scoped read, analyst and up). |
| `exsiem-request-data-in-raw-response` | `server/routes/certificates.ts` | `res.type("text/plain").send(answer);` | safe-by-construction | ACME HTTP-01 answer (GET /.well-known/acme-challenge/:token): the body is a key authorization this server stored when it opened an order (token + its own account-key thumbprint, public by design, RFC 8555 §8.3), looked up by a token that must match [A-Za-z0-9_-]{16,128}; an unknown token is 404. Sent as text/plain with the global nosniff header — no request data is reflected. |
| `exsiem-request-data-in-raw-response` | `server/lib/clusterTls.ts` | `if (body !== undefined) req.write(body);` | false-positive | An OUTBOUND https ClientRequest writing the caller's request body to a peer node — not an HTTP response. |
| `exsiem-request-data-in-raw-response` | `server/lib/ssrfGuard.ts` | `else if (b instanceof Uint8Array) req.end(Buffer.from(b));` | false-positive | An OUTBOUND ClientRequest (the SSRF-pinned fetch) writing its request body — not an HTTP response. |
| `exsiem-request-data-in-raw-response` | `server/lib/ssrfGuard.ts` | `else req.end(String(b));` | false-positive | An OUTBOUND ClientRequest (the SSRF-pinned fetch) writing its request body — not an HTTP response. |
| `exsiem-request-data-in-raw-response` | `server/lib/ssrfGuard.ts` | `if (typeof b === "string" \|\| Buffer.isBuffer(b)) req.end(b);` | false-positive | An OUTBOUND ClientRequest (the SSRF-pinned fetch) writing its request body — not an HTTP response. |

**Suppressed inline, not baselined — `server/routes/productionSiem.ts`, the two Sigma exports (`res.send(out.yaml);`).**
`GET /correlation-rules/export.sigma` and `GET /correlation-rules/:id/sigma` send Sigma YAML generated from the tenant's
own stored rules, as `application/x-yaml` with helmet's `nosniff`, never as HTML; the request only selects which rules.
Semgrep reports the taint path (`req.params.id` → the lookup → the YAML) when the file is scanned alone, and in a
full-scope scan sometimes does and sometimes does not: the run for `bcd3dc9` was clean, the run for `d5a2dc1` reported
it with no change to the file, and a full local scan with the same pinned version does not. A baseline entry cannot
hold a finding that comes and goes (absent, it is "stale" and fails; present and unlisted, it is "new" and fails), so
both sinks carry `// nosemgrep: exsiem-request-data-in-raw-response`, which is the same answer on every run.
| `exsiem-request-keyed-property-write` | `server/cloudTrailPoller.ts` | `data.extraConfig[k] = stored[k];` | safe-by-construction | Single-level write onto a local copy ({...x}) or onto a key that already exists on the same object, under keys from Object.keys of that object; sanitizeBody (securityHardening.ts) removes __proto__/constructor/prototype keys from request bodies before any handler. No nested write, so no shared prototype can be reached. |
| `exsiem-request-keyed-property-write` | `server/integrationRoutes.ts` | `if (prev !== undefined) h[name] = prev; else delete h[name];` | safe-by-construction | Single-level write onto a local copy ({...x}) or onto a key that already exists on the same object, under keys from Object.keys of that object; sanitizeBody (securityHardening.ts) removes __proto__/constructor/prototype keys from request bodies before any handler. No nested write, so no shared prototype can be reached. |
| `exsiem-request-keyed-property-write` | `server/integrationRoutes.ts` | `if (typeof h[name] === 'string' && h[name] && isSensitiveHeaderName(name)) h[name] = '••••` | safe-by-construction | Single-level write onto a local copy ({...x}) or onto a key that already exists on the same object, under keys from Object.keys of that object; sanitizeBody (securityHardening.ts) removes __proto__/constructor/prototype keys from request bodies before any handler. No nested write, so no shared prototype can be reached. |
| `exsiem-request-keyed-property-write` | `server/integrationRoutes.ts` | `if (val.length > 0 && !isEncrypted(val)) h[name] = encryptField(val);` | safe-by-construction | Single-level write onto a local copy ({...x}) or onto a key that already exists on the same object, under keys from Object.keys of that object; sanitizeBody (securityHardening.ts) removes __proto__/constructor/prototype keys from request bodies before any handler. No nested write, so no shared prototype can be reached. |
| `exsiem-request-keyed-property-write` | `server/integrationService.ts` | `if (typeof val === 'string' && isSensitiveHeaderName(name) && isEncrypted(val)) h[name] = ` | safe-by-construction | Single-level write onto a local copy ({...x}) or onto a key that already exists on the same object, under keys from Object.keys of that object; sanitizeBody (securityHardening.ts) removes __proto__/constructor/prototype keys from request bodies before any handler. No nested write, so no shared prototype can be reached. |
| `exsiem-request-keyed-property-write` | `server/routes/attackPaths.ts` | `createdNodes[node.tempId \|\| node.nodeLabel] = createdNode.id;` | safe-by-construction | createdNodes is a fresh local map; a single-level write can at most set that object's own prototype (no global pollution), and sanitizeBody (securityHardening.ts) already strips __proto__/constructor/prototype keys from every JSON body. An inherited-name tempId only makes the requester's own insert fail. |
| `exsiem-request-keyed-property-write` | `server/security.ts` | `req.body[key] = req.body[key].substring(0, MAX_FIELD_LEN);` | safe-by-construction | Length-capping middleware: rewrites the value of a key that already exists on req.body / req.query; it never creates a key from input. |
| `exsiem-request-keyed-property-write` | `server/security.ts` | `req.query[key] = v.substring(0, MAX_QUERY_LEN);` | safe-by-construction | Length-capping middleware: rewrites the value of a key that already exists on req.body / req.query; it never creates a key from input. |
| `exsiem-request-keyed-property-write` | `server/soarEngine.ts` | `for (const k of Object.keys(oh)) if (oh[k] === SOAR_MASK && isSensitiveHeaderName(k)) oh[k` | safe-by-construction | Single-level write onto a local copy ({...x}) or onto a key that already exists on the same object, under keys from Object.keys of that object; sanitizeBody (securityHardening.ts) removes __proto__/constructor/prototype keys from request bodies before any handler. No nested write, so no shared prototype can be reached. |
| `exsiem-request-keyed-property-write` | `server/soarEngine.ts` | `if (blank(oh[k]) && isSensitiveHeaderName(k) && typeof eh[k] === "string" && eh[k]) oh[k] ` | safe-by-construction | Single-level write onto a local copy ({...x}) or onto a key that already exists on the same object, under keys from Object.keys of that object; sanitizeBody (securityHardening.ts) removes __proto__/constructor/prototype keys from request bodies before any handler. No nested write, so no shared prototype can be reached. |
| `exsiem-request-keyed-property-write` | `server/soarPlaybookGenerator.ts` | `for (const k of Object.keys(actionConfig)) actionConfig[k] = repair(actionConfig[k]);` | safe-by-construction | Single-level write onto a local copy ({...x}) or onto a key that already exists on the same object, under keys from Object.keys of that object; sanitizeBody (securityHardening.ts) removes __proto__/constructor/prototype keys from request bodies before any handler. No nested write, so no shared prototype can be reached. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-actions.js` | `r = exec(s.file, s.args, { timeoutMs: execTimeoutMs, input });` | false-positive | exec here is defaultExec(file, args) = execFileSync with an argument vector (exsiem-actions.js defaultExec): no shell, and file/args come from the fixed action catalogue. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-agent.js` | `exec(cmd, { encoding: "utf8", timeout: 8000, maxBuffer: WIN_EVENT_MAX_BUFFER }, (err, stdo` | safe-by-construction | Windows logon-event poll: the only interpolations are the module constant WIN_EVENT_PAGE and lastWinEventTime, which is either new Date().toISOString() or a SystemTime attribute captured from wevtutil's own XML by /SystemTime=['"]([^'"]+)['"]/ — it cannot contain a quote, and wevtutil XML-escapes event data. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-container.js` | `const psText = deps.exec(`${runtime} ps --format '{{json .}}'`, execTimeoutMs);` | safe-by-construction | runtime / rt is one of the RUNTIME_CANDIDATES constants (docker, podman, nerdctl); ids come from the runtime daemon's own `ps` JSON (daemon-generated container IDs). |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-container.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-container.js` | `try { inspectMap = parseInspect(deps.exec(`${runtime} inspect ${ids.join(" ")}`, execTimeo` | safe-by-construction | runtime / rt is one of the RUNTIME_CANDIDATES constants (docker, podman, nerdctl); ids come from the runtime daemon's own `ps` JSON (daemon-generated container IDs). |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-container.js` | `try { out = String(deps.exec(`${rt} version --format '{{.Server.Version}}'`, execTimeoutMs` | safe-by-construction | rt iterates the RUNTIME_CANDIDATES constants (docker, podman, nerdctl). |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-credguard.js` | `deps.exec(`auditctl -a always,exit -F arch=${arch} -S ${sc} -F key=${auditKey}`);` | safe-by-construction | arch is from the literal ["b64","b32"], sc from the module's syscall constant list, auditKey the AUDIT_KEY constant (not settable from config — exsiem-agent.js passes none); paths go through shq() single-quote escaping. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-credguard.js` | `deps.exec(`auditctl -w ${shq(p)} -p r -k ${auditKey}`);` | safe-by-construction | arch is from the literal ["b64","b32"], sc from the module's syscall constant list, auditKey the AUDIT_KEY constant (not settable from config — exsiem-agent.js passes none); paths go through shq() single-quote escaping. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-credguard.js` | `exec: options.exec \|\| ((cmd) => execSync(cmd, { encoding: "utf8", timeout: 6000, maxBuffer` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-credguard.js` | `try { deps.exec(`auditctl -d always,exit -F arch=${arch} -S ${sc} -F key=${auditKey}`); }` | safe-by-construction | arch is from the literal ["b64","b32"], sc from the module's syscall constant list, auditKey the AUDIT_KEY constant (not settable from config — exsiem-agent.js passes none); paths go through shq() single-quote escaping. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-credguard.js` | `try { deps.exec(`auditctl -W ${shq(p)} -p r -k ${auditKey}`); }` | safe-by-construction | arch is from the literal ["b64","b32"], sc from the module's syscall constant list, auditKey the AUDIT_KEY constant (not settable from config — exsiem-agent.js passes none); paths go through shq() single-quote escaping. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-cryptomine.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-dnsmon.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-fwmon.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-identity.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-inventory.js` | `return { out: execSync(cmd, { encoding: "utf8", timeout, maxBuffer: EXEC_MAX_BUFFER }), co` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-kmod.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-livequery.js` | `const r = exec(`launchctl list ${name}`, 5000);` | safe-by-construction | name is a server-supplied service name accepted only by isSafeName (exsiem-livequery.js NAME_RE ^[A-Za-z0-9._@+\-]+$, no leading '-'), checked in validateStructure before execution. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-livequery.js` | `const r = exec(`sc query "${name}"`, 5000);` | safe-by-construction | name is a server-supplied service name accepted only by isSafeName (exsiem-livequery.js NAME_RE ^[A-Za-z0-9._@+\-]+$, no leading '-'), checked in validateStructure before execution. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-livequery.js` | `const r = exec(`systemctl is-active -- ${name}`, 5000);` | safe-by-construction | name is a server-supplied service name accepted only by isSafeName (exsiem-livequery.js NAME_RE ^[A-Za-z0-9._@+\-]+$, no leading '-'), checked in validateStructure before execution. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-livequery.js` | `const stdout = execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 4 * 1024 *` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-netmon.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024, s` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-oslog.js` | `const records = parseNdjson(exec(buildMacCommand({ sinceMs: sinceMs - MAC_OVERLAP_SECS * 1` | safe-by-construction | buildMacCommand: the predicate is inside single quotes with every ' removed (sanitizeMacPredicate); the start time is formatted from numbers; maxEvents is parseInt-clamped. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-oslog.js` | `const records = parseNdjson(exec(cmd, execTimeoutMs), maxPerPoll).map(normalizeJournal).fi` | safe-by-construction | cmd from buildJournalCommand/buildUnitCommand: units pass UNIT_RE, the cursor passes validCursor (^[A-Za-z0-9;:=_\-/+.]+$) and is JSON-quoted, numbers are clamped integers. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-oslog.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-persist.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-proctree.js` | `deps.exec(`auditctl -a always,exit -F arch=${arch} -S execve -F key=${auditKey}`);` | safe-by-construction | arch from the literal ["b64","b32"]; auditKey is the AUDIT_KEY constant (exsiem-agent.js passes none). |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-proctree.js` | `deps.exec(`auditctl -d always,exit -F arch=${arch} -S execve -F key=${auditKey}`);` | safe-by-construction | arch from the literal ["b64","b32"]; auditKey is the AUDIT_KEY constant (exsiem-agent.js passes none). |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-proctree.js` | `exec: options.exec \|\| ((cmd) => execSync(cmd, { encoding: "utf8", timeout: 5000, maxBuffer` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-regfim.js` | `out = deps.exec(`reg query "${key}" /s`, execTimeoutMs);` | safe-by-construction | key passed SAFE_KEY_RE (exsiem-regfim.js), which forbids " & \| < > ^ % and newlines. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-regfim.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-rootcheck.js` | `out: execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024, stdi` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-sca.js` | `out = execSync(target, { encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignor` | safe-by-construction | An SCA policy `c:` check runs its command by design. Policies are JSON files under the agent's own sca-policies/ directory (root-owned install dir); a server-pushed policy NAME is confined to that directory (exsiem-agent.js scanSca rejects absolute paths and ./.. segments), so the server cannot supply a command. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-usbmon.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-watchdog.js` | `exec(execPath, ["--register-task"]);` | false-positive | exec is execFileSync(cmd, args) (exsiem-agent.js watchdog wiring); execPath is process.execPath — no shell. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-whodata.js` | `deps.exec(`auditctl -w ${shq(p)} -p wa -k ${auditKey}`);` | safe-by-construction | Watched path goes through shq() single-quote escaping; auditKey is the AUDIT_KEY constant (exsiem-agent.js createWhodata() passes none). |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-whodata.js` | `deps.exec(`auditctl -W ${shq(p)} -p wa -k ${auditKey}`);` | safe-by-construction | Watched path goes through shq() single-quote escaping; auditKey is the AUDIT_KEY constant (exsiem-agent.js createWhodata() passes none). |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-whodata.js` | `exec: options.exec \|\| ((cmd) => execSync(cmd, { encoding: "utf8", timeout: 5000, stdio: ["` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-winlog.js` | `const exists = exec(`wevtutil gl "${spec.name}" 2>nul`, execTimeoutMs);` | safe-by-construction | spec.name passed CHANNEL_RE (exsiem-winlog.js ^[A-Za-z0-9][A-Za-z0-9 _.%\-/]{0,120}$) — no quote, &, \|, <, >; the value sits inside double quotes. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-winlog.js` | `const recs = parseEvents(exec(buildQuery(spec, after, maxPerPoll), execTimeoutMs), spec.na` | safe-by-construction | spec.name passed CHANNEL_RE (exsiem-winlog.js ^[A-Za-z0-9][A-Za-z0-9 _.%\-/]{0,120}$) — no quote, &, \|, <, >; the value sits inside double quotes. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-winlog.js` | `const xml = exec(`wevtutil qe "${spec.name}" /c:1 /rd:true /f:xml /e:Events 2>nul`, execTi` | safe-by-construction | spec.name passed CHANNEL_RE (exsiem-winlog.js ^[A-Za-z0-9][A-Za-z0-9 _.%\-/]{0,120}$) — no quote, &, \|, <, >; the value sits inside double quotes. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-winlog.js` | `return execSync(cmd, { encoding: "utf8", timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024, ` | safe-by-construction | The injected exec wrapper itself: it runs whatever command string its call sites build. Every call site in this module passes a literal or interpolates only module constants / validated values — see docs/SEMGREP_TRIAGE.md (detect-child-process) for each call site. |
| `exsiem-shell-exec-non-literal` | `agent/exsiem-winsys.js` | `const parsed = parsePs(exec(powerShellPath(), powerShellArgs(script), timeoutMs));` | false-positive | exec is defaultExec(file, args) = execFileSync (exsiem-winsys.js defaultExec); the script is a module constant passed as an argument, not through a shell. |
| `exsiem-shell-exec-non-literal` | `server/hardwareDetector.ts` | `return execSync(cmd, { timeout: timeoutMs, stdio: ['pipe', 'pipe', 'pipe'], }).toString().` | safe-by-construction | run() wrapper; every call site passes a string literal (hardwareDetector.ts run("grep -m 1 …"), run('sysctl …'), …). |
| `exsiem-shell-exec-non-literal` | `server/lib/reachabilityCheck.ts` | `const health = await run(`${resolved.url}/api/health`);` | false-positive | run is the HTTP probe() of this module (opts.probe ?? probe), not a process — no shell involved. |
| `exsiem-tls-verification-disabled` | `agent/exsiem-agent.js` | `options.rejectUnauthorized = false;` | safe-by-construction | applyServerTls: (1) serverFingerprint pinning — verification is replaced by a leaf-fingerprint pin enforced in enforceFingerprintPin before any request byte is flushed (checked here: a pinned request to a mismatching server delivered 0 bytes, Authorization header included); (2) the explicit TLS_INSECURE_SKIP_VERIFY lab opt-in, which logs a SECURITY warning. The default is full verification. |
| `exsiem-tls-verification-disabled` | `server/lib/clusterTls.ts` | `const opts: https.ServerOptions = { cert, key, // Ask every client for a cert but do not r` | safe-by-construction | SERVER-side TLS options: requestCert with rejectUnauthorized:false so browsers without a client cert can complete the handshake; cluster routes enforce the client certificate against the pinned CA in enforceClusterTransport(), and EXSIEM_CLUSTER_MTLS without a pinned CA refuses to boot. |
| `exsiem-tls-verification-disabled` | `server/lib/reachabilityCheck.ts` | `{ protocol: u.protocol, hostname: u.hostname, port: u.port \|\| (u.protocol === "https:" ? 4` | safe-by-construction | Liveness probe of this server's OWN address (often a LAN IP not in the certificate's SAN list); it sends no credentials and reports only whether a socket answered — certificate validity is the TLS check's job. |
| `exsiem-tls-verification-disabled` | `server/lib/serverTrustAnchor.ts` | `socket = tls.connect({ // The address thisServerProbeScope checked, when it checked one: t` | safe-by-construction | Certificate-chain inspection: handshake() reports socket.authorized/authorizationError against an explicit CA list; fetchPublishedCa() fetches a candidate root that is only trusted after a second handshake proves the chain verifies for the host. Nothing sensitive is sent. |
| `exsiem-tls-verification-disabled` | `server/lib/serverTrustAnchor.ts` | `socket = tls.connect({ host: connectHost \|\| host, port: Number(u.port) \|\| 443, ...(isIP(ho` | safe-by-construction | Certificate-chain inspection: handshake() reports socket.authorized/authorizationError against an explicit CA list; fetchPublishedCa() fetches a candidate root that is only trusted after a second handshake proves the chain verifies for the host. Nothing sensitive is sent. |
