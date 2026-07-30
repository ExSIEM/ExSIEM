# ExSIEM — Open Source SIEM Platform

> **No license key needed — ever.** ExSIEM is GPLv2 free software with no
> feature gating: every feature works in production on a bare install, from
> source, Docker, or `install.sh`. Register your admin account at `/register`
> and go. The only key ExSIEM issues is an **optional** support-access grant —
> short-lived, unlocking nothing — see [§ Licensing](#licensing) below. (The
> `EXSIEM-SUPPORT-ARKUS626` key referenced in earlier README drafts is **no
> longer accepted** — the license system was refactored to Ed25519-signed
> tokens (`EXS2-…`) and no hardcoded support key exists in the code any more.)

**Version 2.683.0** | Free & Open Source | Enterprise-Grade Security | **3,864 Log Parsers · 1,802+ Detection Rules · 50+ Cloud Rules · 400+ SOAR Playbooks** | **[Benchmarks](BENCHMARKS.md)**

ExSIEM is a **free, open-source (GPLv2) SIEM** built on the architecture the next
generation of security platforms is converging on: **storage decoupled from
compute**, with hot search in PostgreSQL, a ClickHouse long-range tier, and a
columnar Parquet cold tier on S3-compatible object storage — so keeping **years
of searchable logs costs dollars, not licenses**. No feature gates, no ingest
pricing, no license key.

**The receipts** ([full methodology + honesty caveats](BENCHMARKS.md), reproducible with one command):

| | Measured |
|---|---|
| Sustained ingest (4-vCPU VM, zero-loss verified) | **19,025 events/s** (~1.6B events/day) |
| Cold-tier footprint (encrypted Parquet, BROTLI) | **41.4 bytes/event · 17.6× compression** |
| Cost of retaining **1 billion events for a month** (S3 list price) | **$0.95** (Glacier IR: $0.17) |
| 95-day investigation across all three tiers (download + decrypt + merge) | **719–745 ms p50** |
| Recent-window search | **4 ms p50** |

**In the box:** 3,864 log parsers · 1,802+ detection rules mapped to MITRE ATT&CK ·
400+ SOAR playbooks with a visual builder · UEBA/anomaly detection · agentic AI
triage (bring your own model — local LLMs supported) · multi-tenancy with per-tenant
isolation · Sigma import · OpenTelemetry in **and** out (OTLP receivers + egress) ·
Splunk HEC / webhook / CEF / LEEF forwarding · compliance packs (SOC 2, ISO 27001,
PCI, HIPAA) · AES-256-GCM encryption at rest · a 1,219-invariant security-regression
gate run on every change.

## Why ExSIEM exists

ExSIEM is designed and maintained by a SIEM practitioner and threat researcher —
someone who spent years inside the consoles and invoices this project replaces,
watching teams drop log sources to make renewal math work and learning that
"search last quarter" is a budget question before it's a technical one. ExSIEM is
the SIEM I always wished I had in front of me during an investigation: judged on
investigation workflows rather than feature checklists, retention priced like
object storage instead of a license, detection content treated as first-class,
and egress (OTLP/HEC/CEF/LEEF) built so it can run in shadow mode beside your
current SIEM — so you can judge it on behavior, not slides.

**How it gets built:** practitioner-designed, AI-accelerated, adversarially
verified. Development uses AI assistance heavily, under a process most
hand-written software never gets: 500+ adversarially reviewed pull requests, a
1,219-invariant security-regression gate on every change, reproducible published
benchmarks, and a public changelog where every defect found is root-caused in
writing — including the embarrassing ones. Don't take the process on faith
either: the receipts are all in this repo.

## Quick Start

**Ubuntu 24.04+, one command** (installs and configures everything, including PostgreSQL):

```bash
curl -fsSL https://raw.githubusercontent.com/Arkus626/ExSIEM-fixed/main/install.sh | sudo bash
```

**Docker Compose** (any host with Docker — generates secrets for you):

```bash
git clone https://github.com/Arkus626/ExSIEM-fixed.git && cd ExSIEM-fixed
bash scripts/quickstart.sh        # writes .env with fresh secrets, then: docker compose up -d --build
```

Then open `http://localhost:5000`, register the first admin at `/register` (local
network only, by design), and follow **[First Steps After Install](#first-steps-after-install)**
to point a syslog source at port 5514 and watch detections fire.

More: **[full Ubuntu / multi-node install](#install-on-ubuntu)** (manager/ingest/DB
roles, air-gapped mode, TLS) · **[Development setup](#development-setup)** ·
**[Benchmarks](BENCHMARKS.md)** · **[Become a design partner](docs/DESIGN-PARTNERS.md)** ·
**[Changelog](CHANGELOG.md)**

---


> **Latest (2.683.0) — a stale local source now fixes itself.** 2.681.0 detected an installer re-run from an old download and told the operator to pass `--pull`; that is the wrong default, because the person most likely to hit it is the one who does not yet realise their download is stale. A detected downgrade now **fetches the latest release itself** and uses that, falling back to a prompt only when the network cannot help (private repo, no route, no `git`). `--offline` never touches the network — the whole point of that flag — and `--pull` still forces the fetch up front. Guarded so it cannot make things worse: it switches **only** if what it fetched is genuinely newer, a failed clone is reported rather than swallowed and still falls through to the abort-by-default prompt, and the temp clone is removed on every path. Gate 1438/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.682.0) — a fresh install is now *proven* to need no licence key, bundle included.** ExSIEM is GPLv2 with no feature gating, but only one narrow guard enforced that: `no-license-wall` reads **`App.tsx` alone**, so it could not catch a gate in `login.tsx`/`onboarding.tsx`, a server 402, or the case that actually reached an operator — **source clean, shipped bundle stale**, still rendering *"Activate ExSIEM — Enter your license key to unlock full UI access"* and refusing every key. The new guard covers the whole first-run path: no wall copy in **any** client file (matched on the exact strings deleted in 2.639.0, plus the legacy `EXS1-` prefix), login and onboarding never mentioning a licence, no redirect to `/license`, `licenseGate` still a pass-through, **no 402 in any server file**, no installer prompt — and **the built bytes under `dist/public`**. That last one is the point, and it is proven non-vacuous: planting the string in a real asset fails the test and names the file, and `FRESH_INSTALL_REQUIRE_BUILD=1` makes a missing build a failure rather than a skip. CI runs it both ways. **Also fixed:** the workflow did not parse — ten step names carried an unquoted `": "` or `" #"`, and the `" #"` one was silently **truncating** the brand step's name at the house tag. Gate 1436/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.681.0) — re-running the installer from an old download reinstalled old code, silently.** The real cause of the licence screen that survived an uninstall/reinstall, and **not** what 2.680.0 fixed (that was a stale *build*; this is a stale **source tree**, which no rebuild can touch). `resolve_source_root()` prefers a local tree by design — it is what makes air-gapped and private-repo installs work with no network — but the installer printed only the **path**, never the **version**, so a stale folder looked identical to a current one. Re-running out of `~/Downloads/ExSIEM-fixed-main` resynced that tree over `/opt/exsiem` every time, GitHub never consulted, which is how an install kept showing the activation screen **deleted in 2.639.0** while refusing every key typed into it. Now the install line names the version, an older source is reported as a **DOWNGRADE** and stops for confirmation (with `--yes` still unattended), and **`--pull`** ignores any local tree and fetches the latest. Comparison is **numeric, not lexical** (`2.7.0` < `2.10.0`), and anything unorderable reports `unknown` rather than `older`, so a first install never prompts about a downgrade that is not happening. Default behaviour is unchanged. Gate 1429/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.680.0) — an upgrade could keep serving the previous release's client bundle, licence screen and all.** Reported as *"there is still a license key at the beginning when installing, it won't accept anything."* No such prompt exists in the installer or the app — the screen came from a **stale compiled bundle**, and the installer is what let it survive. The rebuild gate compared **file mtimes**, and `sync_source_tree` uses `rsync -a`, which **preserves timestamps**: a source tree from an archive or a backup carries mtimes *older* than the dist already on the box, so the gate reported "current", skipped the build, and left `dist/public` serving the previous release while the schema moved forward. That is how a **pre-2.639 bundle survives an upgrade** — and those builds show an activation screen the current API can never satisfy (`POST /api/license/activate` takes only an Ed25519-signed support grant), so **every key typed is refused**, on a GPLv2 product that has never required one. The gate is now the source **VERSION** + commit, stamped into `dist/.build-stamp` **after** a successful build (an interrupted build must not suppress the next rebuild); mismatch, changed commit, absent stamp, missing dist and even a **rollback** all rebuild, with mtime kept as a second trigger for in-place edits. **On a box showing this now:** `cd /opt/exsiem && sudo -u exsiem npm run build && sudo systemctl restart exsiem`. Gate 1422/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.679.0) — two light brand touches, on surfaces with no external contract.** A `stump-lab-01` host in `demoSeeder`'s random-selection pool (fiction the demo purge cleans up, and plausible enough not to undercut the demo's realism), and a muted second line on the federated-search zero-result card. **Deliberately not touched**, for reasons that are not about taste: honeytoken and canary values — a decoy reading "StumpIndustries" is a fingerprint an attacker can use to identify the product and skip the trap, a real detection-efficacy cost — and our API error codes, which integrators may match on. The earlier fences hold: nothing reaches a CEF/LEEF/OCSF wire field or any legal text, proven against rendered output rather than source. Gate 1417/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.678.0) — the house tag, fenced. `#StumpIndustriesLLC;)`** now rides in the header comment of **174 first-party source files**, on the boot line, and in the UI footer — from a single `BRAND_HASHTAG` constant, never re-typed, and **comments only** (no executable line changed). It is kept out of exactly two kinds of place, enforced by test rather than convention: **machine-read wire fields** (CEF/LEEF headers, OCSF `metadata`, webhook JSON/CEF/LEEF bodies, Splunk HEC, OTLP payloads — parsed by *someone else's* SIEM, where a winking hashtag is a parse error rather than a joke; the test renders a real record of each of those eight shapes and asserts the tag appears in none of their bytes, because a source grep would miss an interpolated value), and **legal text** (LICENSE, the Free Software Notice, the copyright strings, the `package.json` author registries and SBOM tooling read). **Also fixed, surfaced by the sweep's verification run:** `/detection-content` was never added to `SPA_CLIENT_ROOTS`, so a tenant decoy on that segment would have shadowed the real page for **every visitor** (the honeypot dispatcher mounts before the SPA catch-all); and `dark-web-scan-guard` was still pinned to the per-process breaker/cooldown 2.676.0 replaced — retargeted to assert the guards hold rather than the shape they had. Gate 1417/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.677.0) — fleet alert aggregation reported a false all-clear when nodes were unreachable (2.646 audit EX-006, the last open finding).** `GET /api/fleet/alerts` fanned out to every online node, then returned a bare `200` array built only from the fetches that *succeeded* — nodes that were SSRF-filtered (unsafe stored address) or unreachable (timeout, auth failure, connection refused) were **silently dropped**. A superadmin viewing the unified feed during an outage, misconfiguration, or active interference saw an empty or short list and read it as *"the fleet is clean"* — a false negative on exactly the surface meant to catch attacks (CWE-392/CWE-755). The response is now an `{ alerts, coverage }` envelope: **every** online node is accounted for as `ok` / `skipped` / `failed` with a reason, and `coverage` reports `partial`, `requestedNodes`, `queriedNodes`, `successfulNodes`, `skippedNodes`, `failedNodes` and the per-node list. The dashboard consumes it — a **partial-coverage banner** names the missing nodes, and an empty list under partial coverage renders an amber *"not a fleet-wide all-clear"* warning instead of the green all-clear, so the UI can never present a false zero. Live-proven against Postgres + a superadmin session: one unsafe (`10.255.x`) + one unreachable (`203.0.113.x`) online node → `partial:true`, `skippedNodes:1`, `failedNodes` with reasons, `alerts:[]`; zero online nodes → `partial:false` (genuine all-clear). New invariant **#626**; tsc clean; smoke **13,938/0**. **This closes the last of the eight 2.646 code-review findings — the multi-node control plane is now GO on every item the audit filed.** See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.676.0) — ExSIEM stopped naming itself as its own vendor.** "ExSIEM" names the software; **Stump Industries, LLC** names the company that publishes it — and every field that wanted the second one had the first. The vendor appeared in exactly one file in the repository (`LICENSE`), while each interchange field whose spec reads *"the organisation that makes this product"* carried the product name: OCSF `vendor_name`, the CEF **Device Vendor** field, the LEEF **Vendor** field — all `"ExSIEM"`, twice over, so every detection forwarded to ArcSight/QRadar/Splunk or an OCSF lake announced ExSIEM as its own vendor. The UI footer had a *product* asserting copyright (`© {year} ExSIEM. All rights reserved.`), the Free Software Notice named no copyright holder, and `package.json` had no author at all. New **`shared/brand.ts`** is the one place either name is written, with the copyright range pinned to `LICENSE` rather than the wall clock (an invariant asserts the notice appears there verbatim). **Downstream-visible:** a receiver keyed on `deviceVendor=ExSIEM` must key on `deviceProduct` / `product.name` instead — still `ExSIEM`. **Deliberately unchanged:** `EULA_VERSION` stays at `2.0` (acceptance is keyed on it, and attribution is not a change of terms), and the TOTP issuer / PWA title / agent service name / white-label default correctly name the software. Gate 1407/0. See [CHANGELOG.md](CHANGELOG.md).

> **(2.675.0) — the dark-web circuit breaker and manual-scan cooldown were per-worker, not shared.** Under a comment reading `// ── Circuit Breaker (shared state for HIBP) ──`, both guards were module-level `let`s and a `Map`. `scanDomainNow` is reached from an HTTP route, so it runs on whichever of the (default 8) workers served the request: the cooldown bounded one manual scan per domain per minute **per worker**, so a client looping the endpoint got ~N scans a minute against the **shared** HIBP API key — the exact abuse the comment above it says it prevents — and the breaker counted failures per worker, so the fleet needed ~N times as many failures to back off and never backed off completely (the leader-gated automated cycle held yet another copy). Two more defects in the same code: the cooldown was **check-then-set across an `await`**, so concurrent requests on one worker all passed; and its `if (size > 10_000) clear()` bound released **every** domain's window at once. Both now live in Postgres — a single breaker row incremented in SQL, and a `last_manual_scan_at` timestamp on the domain row claimed by one tenant-scoped conditional `UPDATE`, which closes the race as well as the per-worker split. The claim also moved **below** the ownership checks, so a rejected request no longer burns the caller's window. Gate 1397/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.674.0) — the 24-hour breach-likelihood trend lived only on the leader worker.** `/api/breach-likelihood/history` read a module-level `Map` with no fallback, and nothing in the module persisted it — no `INSERT`, no table. The scheduler filling that Map runs under `onBecomeLeader`, so it existed on exactly **one worker of one node**: every other request got `{count: 0, entries: []}` — ~7 of 8 on a default box, and *all* requests on any non-leader node. The chart was empty or fragmentary depending on which worker answered, and changed between page loads; and with nothing persisted, even the leader lost the whole window on restart, so a *"last 24 hours"* trend was wrong for 24 hours after every deploy. Scores now persist with age-based retention and the route reads the DB, tenant-scoped and time-windowed. **Not changed, having checked:** the *current*-score endpoint was never broken — it recomputes on a cache miss — and the test asserts that distinction so the fix is not over-claimed. Gate 1390/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.668.0) — a second runtime round: another duplicate-row find-or-create race and a cold-tier worker-pool silent-loss gap.** Three runtime lanes (SOAR execution / fault-injection / concurrency) fixed two more static-review-resistant defects; the SOAR-execution lane drove `executePlaybook` end-to-end (75 assertions across failure/retry/timeout/cancel/idempotency/branch) and came back clean. **(1)** the case auto-creator (`autoCreateCaseForOffense`) had an **unguarded find-or-create** — SELECT-then-INSERT with no unique index on `cases.offense_id` — fired best-effort from *both* offense-create and PATCH-escalation, so two escalations for the same offense (two analysts, a double-click) created **duplicate cases** (12 under 12 concurrent calls). Fixed with a `db.transaction` + `pg_advisory_xact_lock` per (tenant, offenseId), the same guard the attack-chain/causality engines use. **(2)** the cold-tier **worker-pool** read path dropped rows from a failed/corrupt parquet file while reporting `failures.count = 0` — so `coldTierQuery` under-reported `filesFailed` and a partial cold answer looked **complete**. The in-process path was already hardened against exactly this; the worker path (engaged past `COLD_WORKER_THRESHOLD`, an operator knob) wasn't. Now threads the failure counter through and distinguishes a failed read from an empty one. Each fix has a revert-fails test; the SOAR lane, and the other fault points (pool-exhaustion, partial-egress, scheduler-throw, warm→cold single-tx cutover) traced clean. Gate 1385/0, tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.667.0) — curated detection sources, with a UI toggle.** A new **Detection Content** page lists five SigmaHQ sets (Windows process creation, PowerShell, Linux auditd, AWS CloudTrail, web/proxy) with a switch per source — no URL typing. They are listed for every tenant and **configured for none**, so a fresh install still makes no outbound request it was not asked to make; toggling off keeps the row so history and credentials survive being toggled back on. `sigma_github_dir` imports a whole GitHub rules directory rather than a single file. The page is built around one property: flipping a switch must not feel like subscribing to reading material when it subscribes to **executable content** — so *"imported rules arrive disabled"* and why (a rule drives alerts, offenses, notifications and SOAR) appears **above** the toggles, and the wiring enforces it regardless: no code path lets the toggle enable rules, and the endpoint accepts only `isEnabled`. The SSRF guard now also covers **every file URL a directory listing names**, so a hostile listing cannot redirect the fetch inward. Gate 1385/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.666.0) — three runtime lanes (lifecycle / fault-injection / concurrency) fixed a duplicate-chain race and a disk-full ingest crash; the storage-lifecycle lane proved conservation clean.** **(1)** the attack-chain builder (`analyzeAttackChains`) did an **unguarded check-then-act find-or-create** — no transaction, no lock — reachable from *both* the 5-minute scheduler *and* the on-demand `POST /api/attack-chains/analyze` route, so two concurrent triggers for the same tenant (two analysts, a double-click, a manual run racing the scheduler) both INSERT a fresh chain (**duplicate fork** — one intrusion tracked as N chains, each with a fraction of the evidence) or both UPDATE the same row (**lost update**). Reproduced deterministically (6/5 chains where exactly 1 should exist); fixed with a `db.transaction` + `pg_advisory_xact_lock` keyed per (tenant, sourceIp), the same guard its sibling causality engine already uses. **(2)** the ingest spool's `append()` **threw on a disk-write failure** (ENOSPC/EROFS) instead of returning `false` — violating its own documented "disk-full is the only sanctioned loss, counted and surfaced, never an exception" contract, so a full disk **crashed the ingest hot path** mid-batch instead of degrading gracefully. Now returns a counted non-accept without throwing (the caller keeps the events and decides heap-keep vs drop), with phantom-segment rollback. **(3)** a full hot→warm→cold→frozen→purge lifecycle driven against live Postgres confirmed **row conservation at every transition** (NULL-tier-as-hot, in-transaction warm→cold cutover, `maxTimestamp`-exact purge boundary, and a cutover-during-ingest race landing every row exactly once) — clean, and now guarded by a 25-assertion conservation regression test. Each fix has a revert-fails test. Gate 1379/0, tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.665.0) — a runtime audit caught ~16 shipped correlation rules silently disabled at every boot (HIGH), plus two follow-ups closed.** Booting the real server showed the live log **rejecting ~16 shipped rules** (atom-bombing, HTTP-flood DDoS, DNS-exfil, WMI persistence, K8s RBAC…) as "over the 25 ms ReDoS budget" — yet a clean re-measure of those exact patterns is **0.28–6.4 ms**. Root cause: the budget probe times each regex with `process.cpuUsage()`, which is **process-wide and includes stop-the-world GC** — during boot's allocation storm (each worker compiling ~1,700 rule regexes while seeding runs) a GC pause is charged in full to one probe window, inflating a 0.3 ms benign regex past budget, and the false rejection is **cached permanently** → the rule never fires for the worker's life (a silent detection blackout). The Round 384 fix moved the probe off wall-clock onto CPU time — closing preemption misattribution but not GC's. Fixed by **re-measuring** (3 passes, early-abort): a transient GC pause won't recur in the same probe across independent passes, so a clean pass proves a pattern benign, while a genuinely catastrophic pattern is over budget every pass — re-measuring can only remove a false positive, never create a false negative. Also **closed a follow-up**: ExQL now surfaces the cold-object-cap `filesTruncated` signal in the query plan (`WARNING: N cold object(s) not scanned…`), alongside the existing `filesFailed`/`remoteTruncated` warnings. And **resolved a backlog item as correct-by-design**: the AI local-model discovery global dedup is right because `aiModels.name` is globally unique by schema (a deliberate cross-tenant-leak guard). Gate 1379/0, tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.664.0) — the SSRF literal-parse guard now normalizes per-octet-hex IPv4 (`0x7f.0.0.1`).** A three-lane hunt (AI/ML pipeline, hunt/reference-sets/saved-search, and a cross-cutting date/time & unit sweep) came back clean — a maturity signal for those subsystems — but the AI lane surfaced one genuine defence-in-depth gap in the shared SSRF primitive: `isPrivateHost` normalized pure-integer (`2130706433`), pure-hex (`0x7f000001`), and leading-zero (`0177.0.0.1`) IPv4 encodings, but **missed the per-octet-hex dotted form** `0x7f.0.0.1`, which a resolver still maps to `127.0.0.1`. It was covered in every live path by the connect-time DNS re-check, so not exploitable — but a complete literal-parse layer shouldn't lean solely on that. Now canonicalizes each octet (hex/octal/decimal) to decimal and re-tests against the loopback/RFC1918/link-local/CGNAT set, without over-blocking public addresses in any radix (`0x08.0x08.0x08.0x08` → 8.8.8.8 stays public). The 2-/3-part inet_aton short forms (`127.1`) remain intentionally handled by the resolve-time check. Gate 1379/0, tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.663.0) — scheduled import of community detection content.** Your detection library can now track upstream Sigma sources instead of being whatever was last pasted into the import box: a source is a URL + optional credential + poll interval, polled on a leader-gated schedule. Built around the fact that remote *detection* content is a different risk class from remote *indicator* content — **a correlation rule is executable content**, so rules pulled on a timer **arrive disabled** pending review (the explicit per-source opt-in defaults off in the schema, the API and the type), every rule records **source and licence** so redistribution terms stay answerable, and the operator-supplied URL is SSRF-checked on **every poll** rather than only when added. Credentials are encrypted at rest and never returned over the API. On **detections.ai** specifically: it is invite-based with no public API that could be verified, so rather than code against invented endpoints this ships the general capability a detections.ai driver slots into — and which works today against any Sigma pack over HTTPS. Gate 1379/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.662.0) — a three-lane hunt fixed three detection/data-integrity honesty defects.** **(1)** a cold-tier query spanning **more than 1000 archived objects silently read a subset and reported it as complete** — the read capped candidate objects at `maxFiles` with no truncation signal, the one gap in a module that already surfaces `filesFailed` and `remoteTruncated`. Now surfaces `filesTruncated` + the exact count of dropped objects. **(2)** the shipped **"Azure Global Administrator Role Assigned"** correlation rule was **inert**: it AND-ed `source contains "azure-ad"` with the role-add message regex, but the AAD audit parser sets `source` to the resourceId (no `azure-ad` substring) — `source="azure-ad"` only comes from the *sign-in* parser, whose message can never say "Add member to role". So a Global-Admin grant fired nothing. Fixed to gate on `category contains "AuditLogs"` (matching its already-migrated siblings), verified firing end-to-end through the real parser + matcher. **(3)** MITRE **T1218 (LOLBAS / System Binary Proxy Execution)** was filed under the Execution tactic instead of **Defense Evasion** — the platform's own framework catalog already had it right, and it was the sole cross-catalog disagreement — so LOLBAS activity (certutil/mshta/regsvr32/bitsadmin) was tactic-mis-tagged on alerts and mis-placed in the kill-chain view for 30+ rules. Now correctly under Defense Evasion. Each fix has a revert-fails test. Gate 1368/0, tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.661.0) — a three-lane hunt fixed three defects: a Go-lane detection blind spot, a dead SLA-breach detector, and HIGH-noise typosquat false positives.** **(1)** syslog-`<PRI>`-enveloped vendor logs (Cisco ASA, sshd auth failures) were claimed by the Go processor's **generic syslog parser before the vendor parser ran**, so the Go firehose stored them as `category=syslog` with every identity field (src/dst/user/action) dropped and `level` from the PRI instead of the verdict — a Go↔Node parity break, and failed-SSH-auth losing user/src/category is a **brute-force-detection blind spot** on the Go lane (a detection keyed on `category=authentication`/`action=blocked`/the source IP fires in one lane but not the other). Node already re-parses the inner payload recursively; fixed Go to mirror it (strip PRI → `parseVendorLine`), with corpus routing verified unchanged. **(2)** `GET /api/production/alerts/sla/breaches` matched the SLA policy with `find(s => s.severity === alert.severity)`, but `sla_configurations` has **no `severity` column** (per-severity targets are columns on one `isDefault` row) — so it matched nothing and `continue`'d past **every** alert, a completely dead breach detector even with a configured SLA. The sibling `/sla/metrics` handler already fixed this exact bug; `/breaches` was missed. Now selects the policy row correctly. **(3)** the typosquat detector fired **HIGH supply-chain alerts on ubiquitous packages** within edit-distance 2 of a popular name (`npm install cypress`/`preact`/`vuex`, `pip install scrapy`, `cargo install tonic`) — added them to the safe-package set while keeping real squats (`numpr`, `axois`, `serdes`) firing. Each fix has a revert-fails test (Go + in-process). Gate 1367/0, tsc clean, go test green. See [CHANGELOG.md](CHANGELOG.md).

> **(2.660.0) — a three-lane hunt fixed four HIGH data-loss/integrity defects (plus one client fix).** **(1)** three cloud/EDR pollers (`pollGithubAudit`, `pollPaloAlto`, `pollCiscoUmbrella`) were left on the old watermark idiom the repo already replaced everywhere else: a single vendor record **without a parseable timestamp** falls back to `now()`, becomes the page maximum, and the poll cursor **leaps to wall-clock now** — so the next poll (`<ts> > cursor`) **silently skips every real event in between**. One malformed record drops the rest of the backlog. Fixed all three to advance only on a finite timestamp via the established `advanceWatermark()` (stored event time still falls back to now, so nothing is dropped from the batch). **(2)** `GET /api/logs/export` fetched at most 10,000 rows but **ignored the `total` COUNT it already had** and sent the capped page as a plain 200 with no truncation signal — an analyst pulling a raw-log **forensic timeline or compliance-evidence export** over a window with >10k logs got a partial set that read as the complete period, while every sibling egress path already surfaces truncation. Now emits `X-Export-Truncated`/`-Row-Count`/`-Total` (exact, never false-flagging) and records it in the `DATA_EXPORT` audit event. **(3)** the UEBA realtime toast read `anomalyType`/`severity` fields the server never sends (it broadcasts `{count,...}`), so every BLADE toast degraded to a bare "Anomaly Detected" — now shows the real count. Each server fix has a revert-fails test. Gate 1367/0, tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.659.0) — a three-lane hunt fixed three HIGH defects: an API-key read-floor bypass, an inert UEBA staging detector, and a Go↔Node severity-parity gap.** **(1)** the API-key **read floor** gates the raw log table under `read:logs`, but three sibling routes (`/api/security-logs`, `/api/siem/security-logs`, `/api/dashboard-data/security-logs`) return the **identical** `security_logs` data and weren't in the floor's prefix list, so they fell through to the lenient default — a key scoped `["read:alerts"]` was correctly denied `/api/logs` yet could read the **entire tenant's ingested logs** via `/api/security-logs` (the recurring "unmapped route falls through the coarse floor" class; the floor's own comment already claimed these were gated). Fixed by adding the three paths — a tightening, not a scope-contract break. **(2)** the UEBA data-staging detector (MITRE T1074.001) gated archive events on `/\b(creat|writ|copy|mov)\b/i` — the **trailing `\b`** means `\bcreat\b` never matches `create`/`created`, `\bwrit\b` never matches `write`, `\bmov\b` never matches `moved`; the only string that ever passed was the standalone word `copy`. So a user **zipping/taring collected data before exfiltration** produced no anomaly at all. Fixed by anchoring only the verb-stem start (+ irregulars), still gated by the archive-extension test and a `>=3` threshold. **(3)** the Go log-processor read JSON `severity`/`level` with a string-only accessor, so a **numeric** `{"severity":9}` (a very common logger shape — Winston/GCP) became `info` in Go while Node correctly made it `error` — under-alerting on the Go firehose for any level-keyed gate; fixed with a string-or-number `levelField()` mirroring Node's key list (CI corpus level-diffs 126→123, zero regressions). Each fix has a revert-fails test (live/in-process/Go). Gate 1367/0, tsc clean, go test green. See [CHANGELOG.md](CHANGELOG.md).

> **(2.658.0) — a three-lane hunt fixed two HIGH data-loss/data-hiding defects; the incident lane traced clean.** **(1)** the `uncaughtException` **crash-drain** that spills un-flushed batches to disk before a worker exits used `pending.push(...lane.buffer.splice(0))` — a JS spread of a large array throws `RangeError` above ~130k args, but `splice(0)` had already emptied the lane, so on a real crash **every event in a saturated lane was silently lost** (medium 250k / low 500k / FAST 800k — exactly the crash-under-load case the drain exists for), and the `RangeError` was swallowed by the method's own `catch { return 0 }`. It's the same spread-vs-`concat` hazard the rest of the file already guards against; this one call site was the exception. Fixed with a reference-swap + `concat` — no spread. Proven by a 200k-event crash-drain test (reverting loses all 200k). **(2)** ExQL descending row-sort emitted `ORDER BY col DESC` with **no null placement**, and Postgres defaults `DESC` to **NULLS FIRST** — so `sort threatScore desc | head N` put null/zero-threat rows in the **top triage slots** and, because `head N` only fetches N rows in the wrong order, **silently pushed the genuinely dangerous events off the page** (an in-memory re-sort can't recover them). It also made short-range disagree with the tier-merge/aggregation paths, which already put NULLS LAST. Fixed to `NULLS LAST` on the mainline fetch (and the exact reverse for `tail`), proven end-to-end on live Postgres. The incident/offense/case/notification lane was traced clean — SmartScore (no spurious `lastUpdated` bump, blade self-score guard, alert-less skip) confirmed with a live probe; every notification severity map verified with no inversion. Gate 1367/0, tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.657.0) — a three-lane hunt fixed four defects: two SOAR containment actions that reported success on a no-op, an unknown-operator matcher divergence, and a NetFlow scan detector blind to its own namesake pattern.** **(1)** SOAR `tag_entity` scoped its UPDATE `WHERE id=? AND tenant_id=?` against the alerts *or* offenses table, but when the row didn't exist for that tenant/type it affected **0 rows without throwing** and still reported `{action:"tagged"}` success — so a `legal-hold-do-not-delete` / `compliance-incident-under-review` tag read as applied while the entity stayed **untagged and purgeable**. The most common trigger is entirely ordinary: an **offense-triggered playbook whose `tag_entity` kept the default `entityType:"alert"`**, matching the offense id against the alerts table. Now inspects `rowCount`, throws on a 0-row tag, and rejects unknown entityTypes (a matched row always updates, so `rowCount>0` iff the entity genuinely exists — a legit tag never false-fails). **(2)** SOAR `isolate_host` reported a *successful* containment step while isolating `undefined` when neither the config host nor `triggerData.hostname` resolved (its sibling `block_ip` already threw on a missing IP); now throws `No host specified`. **(3)** correlation `evaluateCondition`'s unknown-operator default returned a field-`contains` result instead of failing closed like `compileRule` — a latent compile-vs-evaluate divergence where an operator typo would over-count a threshold window (a `not-`-prefixed typo would match every log); now `return false` on both paths. **(4)** the NetFlow `horizontal-scan` detector only fired on a *block* scan (≥5 ports × ≥5 hosts) and matched **neither** branch for a **single service port swept across many hosts** — the single most common recon pattern (probing tcp/445 or tcp/22 across a /24) produced **zero** detection signal; added an RFC1918-scoped `intHosts >= 15` internal-fan-out branch so subnet sweeps score without false-positiving on normal high-fanout browsing. CVSS v3.1 math re-verified against 6 first.org reference vectors; Sigma modifiers, vuln dedup, and asset-merge traced clean. Each fix has a revert-fails test on live Postgres or in-process. Gate 1354/0, tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.656.0) — cluster traffic is now TLS + mutual TLS with no insecure fallback (2.646 audit EX-003).** Inter-node cluster traffic — ingest→manager log forwarding, register/heartbeat, manager→node fleet polling, and the update trigger (effectively remote code execution) — travelled over **plaintext HTTP** carrying the shared `CLUSTER_KEY`, per-node secrets, and raw security telemetry (CWE-319). An on-path attacker on the LAN/VLAN/VPC could read those credentials, tamper with events, or replay the privileged update call. Every cluster call site now routes through a single transport module (`server/lib/clusterTls.ts`): `clusterFetch()` speaks **https with the operator cluster CA pinned** (not the public root store), verifies the server SAN, and presents this node's **client certificate for mutual TLS** — and a plaintext cluster URL is **refused** when `EXSIEM_CLUSTER_TLS_REQUIRE=true` (**no automatic insecure fallback**, exactly as the audit demands). Server-side, a configured serving cert makes the app **HTTPS** with `requestCert` (certless browser/UI clients still work), and `enforceClusterTransport` on the node-facing endpoints (register/heartbeat/forward + node-side `/api/system/update`) **fail-closed**: non-TLS refused when required, and a peer whose client cert doesn't chain to the cluster CA refused when mTLS is on. The installer generates a **cluster CA + manager server cert** (manager IP in the SAN) and an `issue-node-cert` helper; manager/ingest `.env` are wired to require TLS + mTLS. Opt-in and backward compatible — with no TLS env set, the platform serves plain HTTP as before. Live-proven against a real self-signed CA: mTLS client cert + valid token → 200; no client cert → 403; wrong CA pin → handshake fails; plaintext refused when required. New invariant **#623**; security gate **1367/0**; tsc clean; smoke **13,938/0**. Remaining 2.646 follow-up: **EX-006 (MEDIUM)** fleet-alerts completeness envelope. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.655.0) — an investigation report 404'd on roughly 7 of 8 retrievals.** Third find from the systemic sweep for process-local state in a multi-worker server. `autonomousInvestigator` held reports in a module-level `Map`, so the POST stored one on whichever worker served it while the later `GET /api/investigate/report/:id` was load-balanced across up to 8 — an analyst retrieving a report they had just generated got **"Report not found" about seven times out of eight**, and every restart discarded them all. Each of those reports is the output of a full LLM pipeline (the route is rate-limited *because it costs real money*) and is evidence on an incident, so they now persist in `investigation_reports` with age-based retention. The same assumption broke the concurrency guard: the 409 "already in progress" check only saw one worker, so the same alert could be investigated concurrently on all of them — each paying for its own LLM run — and `/investigate/running` showed ~1/N of what was actually running. Both are now cluster-wide, with stale rows ageing out so a killed worker cannot wedge a trigger. Also verified-and-left-alone: custom parsers already converge via a 60s refresh, and the alert-stitch index already seeds from the DB. Gate 1354/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.654.0) — tenant-scoped enrollment tokens close the cluster control-plane's headline NO-GO (2.646 audit EX-001/EX-002).** A cluster node's tenant identity was **caller-asserted** — the register endpoint (gated only by the shared `CLUSTER_KEY`) accepted a `tenantId` from the request body. So any `CLUSTER_KEY` holder could bind a node to an **arbitrary victim tenant** and cross-feed telemetry (**EX-002 HIGH**), while a default install that sent *no* `tenantId` produced a **NULL-tenant** node whose forwarded logs were 403'd forever — silent telemetry loss (**EX-001 CRITICAL**). Root cause: tenant identity was *caller-asserted rather than authority-issued*. Now a superadmin **mints a single-use, expiring, tenant-scoped enrollment token** (`POST /api/cluster/enrollment-tokens`, TTL-clamped 1 min–7 days, audited) and the manager **derives the node's tenant from the token row, never from request data**. Register consumes the token atomically (`UPDATE … WHERE used_at IS NULL AND expires_at > NOW() RETURNING tenant_id` — the single-use race guard) and **403s a body `tenantId` presented without a token** unless the operator sets `EXSIEM_ALLOW_LEGACY_CLUSTER_ENROLLMENT=true` for a migration window. The installer prompts for the token on ingest nodes, the forwarder presents it as `x-enrollment-token`, and Cluster Management gains a superadmin **Generate token** panel. Live-proven against Postgres: caller-asserted tenantId → 403; bogus/expired/reused token → 403; a valid token binds the node to the **token's** tenant (not the body-supplied one) and is consumed once. New invariant **#622**; security gate **1348/0**; tsc clean; smoke **13,938/0**. Remaining audit follow-ups: **EX-003 (HIGH)** cluster mTLS/HTTPS transport, **EX-006 (MEDIUM)** fleet-alerts completeness envelope. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.653.0) — a storage-lifecycle runtime lane + two static lanes fixed five defects, four of them silent detection/accounting blind spots.** **(1)** the live IOC matcher missed every *subdomain* of a Domain IOC — `evilcorp.com` never matched a log mentioning `c2.evilcorp.com`, so C2/beacon traffic to a known-bad zone's subdomains fired no live alert (the backfill correlator already did suffix matching; the live path diverged). Now walks parent suffixes label-aligned. **(2)** MISP `*.evil.com` / `evil.com.` domain indicators were stored verbatim and matched nothing; now normalized at import. **(3)** `getStorageTierStats` didn't count `storage_tier IS NULL` rows — the storage_tier-NULL invisibility class resurfacing in the cost/size dashboard (a NULL row counted in neither hot nor warm); the runtime lane also drove the full hot→warm→cold→frozen→purge cycle and verified zero rows lost. **(4)** a saved-search alert threshold sent as a string reset to 1 (alert storm), and **(5)** a failed scheduled run blanked the last-good dashboard cache. Gate 1342/0. See [CHANGELOG.md](CHANGELOG.md).

> **(2.652.0) — a SOC analyst's live dashboard was receiving about 1/8 of events, while looking perfectly connected.** `wsManager` keeps clients in a **process-local** map and every worker runs its own WebSocket server, but production runs up to 8 workers with the kernel spreading both the browser sockets *and* the work that produces events across them — and nothing relayed a broadcast. `startRealtimePipeline()` runs on every worker, so an alert reached only the analysts sharing a worker with the ingesting one (**12.5%** on a default box); the cluster-wide singleton engines (UEBA, breach likelihood, threat-intel matches, source health, causality) are gated to worker 1, so **their events reached nobody except analysts who happened to connect to worker 1**. The socket stays connected and the UI keeps rendering, so the missing events are simply never drawn — and it is invisible in dev, where the worker count is 1. Fixed with the relay `cluster.ts` already uses for the license cache and honeypot routes: deliver locally, then fan out to every other worker, applied locally only so it cannot loop. Proved by forking 8 real processes over real IPC: **8/8 delivery, was 1/8**, tenant scoping intact. Gate 1342/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.651.0) — a parser-fuzzing lane and a lifecycle lane each caught a HIGH; the soak lane proved the data plane stays flat.** **(1)** the post-parse IOC email extractor had a polynomial (O(n²)) ReDoS reachable on the ingest hot path — one 16 KB log line of dotted noise carrying a single `@` cost ~1.3 s of CPU per line, stalling ingest for every tenant (a try/catch can't help; it's CPU, not a throw). Bounded to RFC 5321 ceilings → linear (~1300 ms → <25 ms). **(2)** a TOCTOU let a fresh alert be stitched into a *closed/resolved* offense — the roll-up matched 0 rows but the alert was re-pointed anyway, burying a new detection (and its evidence) inside a settled incident. Now gated on the roll-up's rowcount → falls through to a new offense. **(3)** a sustained-load soak (450k–1.2M distinct-key events) confirmed every accumulator holds its bound and heap stays flat (15 MB delta after 452k events). The rest of the parse surface held under heavy fuzzing (10 MB fields, 100k KV pairs, prototype-key injection, bad UTF-8; Go: 45,000 random inputs, zero panics). Gate 1337/0. See [CHANGELOG.md](CHANGELOG.md).

> **(2.650.0) — Round 374: external 2.646 code-review audit — fixed 4 confirmed control-plane findings (cluster update accounting, IPv6 URLs, private-CIDR allowlist, gofmt).** An external full code review (`ExSIEM_2.646.0_Full_Code_Review`) filed 1 Critical + 4 High + 2 Medium + 1 Low against the multi-node control plane. I verified all 8 against current code (all confirmed open) and remediated the self-contained ones this round: **EX-005 (HIGH)** — cluster update could report `success` over an empty/all-filtered target set (`[].every()===true`) and discarded the no-manager self-update result; now overall success requires a **non-empty** target set with every target succeeding, SSRF/allowlist-filtered nodes get explicit **skipped** result entries, and the self-update result is recorded. **EX-004 (HIGH)** — the public-IP-only SSRF rule rejected the *documented* RFC1918/ULA private deployment topology from fleet polling/alerts/ping/update; added an opt-in operator **`EXSIEM_CLUSTER_PRIVATE_CIDRS`** allowlist (shared `clusterCidrAllows` helper) wired into all three validators, which **never** re-permits cloud-metadata/link-local. **EX-007 (MEDIUM)** — IPv6 node addresses passed validation but produced invalid unbracketed URLs (`ERR_INVALID_URL`); URLs now bracket IPv6 literals in updateService/fleetRoutes/fleetMonitor. **EX-008 (LOW)** — gofmt-cleaned the two flagged Go files. New invariant **#621**; security gate **1333/1333**; tsc clean; smoke passing. Remaining findings scoped as dedicated follow-ups: **EX-001/EX-002 (CRITICAL/HIGH)** tenant-scoped enrollment tokens, **EX-003 (HIGH)** cluster mTLS/HTTPS, **EX-006 (MEDIUM)** fleet-alerts completeness envelope. See [CHANGELOG.md](CHANGELOG.md).

> **(2.649.0) — an API key scoped only to "Ingest logs" could mint and download the entire tenant.** An API key authenticates *as its owner*, and both scope floors are deliberately lenient for paths they do not map — but the bulk-export namespace was unmapped by both. `POST /api/backups` fell to the coarse write floor where any write-ish scope passes, so `write:logs` **minted** a full backup; the listing and `GET /api/backups/:id/download` were unmapped reads, returning **every table in the tenant**; and `GET /api/exports/:tableName` dumped any single table wholesale, including `security_audit_events` — the audit trail itself. That one route defeated every other rule in the read floor at once: the floor gates `/api/logs`, `/api/alerts`, `/api/cases` and `/api/iocs` individually, then left open a route returning all of them together. Now confined by a dedicated `export:data` scope on both floors, deliberately *not* folded into `manage:config`. **Breaking:** a scoped key automating backups needs `export:data` added. Tested by driving the real floor functions, not by matching source text. Also repairs a CI test that had been asserting the pre-data-tier (insecure) read behaviour. Gate 1329/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.648.0) — a concurrency/race runtime audit caught a lost-dedup race in manual alert creation; two other lanes swept clean.** `POST /api/siem/alerts` deduped identical alerts with a lock-free check-then-act plus a JS-side read-modify-write, so two parallel identical POSTs either both INSERT (two alert rows for one incident → double SLA timers + notification fan-out) or both compute the same `+1` (lost `duplicate_count` update). The realtime pipeline path was already `ON CONFLICT`-hardened; this manual endpoint wasn't. Fixed with a transaction-scoped advisory lock + atomic SQL increment (10 concurrent creators → exactly 1 row, `duplicate_count == 10`; revert → 2 rows). The round's other two lanes — **auth/RBAC/session/API-key** and the **AI/ML pipeline** — traced every attack class to live source and came back **clean**; the concurrency lane also failed to break the offense find-or-create lock, correlation fire-gate, auth-lockout counter, tiering-during-ingest, and leader election under true parallel load. Gate 1325/0. See [CHANGELOG.md](CHANGELOG.md).

> **(2.647.0) — the asset risk score ranked assets by how chatty they were, and the ranking was inverted.** Scores came from `security_logs` counts bucketed by log *level*, where `low` is the `COALESCE` default that every routine `info` line falls into — scored linearly at 1 point each. **498 informational lines (16.6/day) pegged an asset at 100/"critical"**, so in any real deployment every asset scored 100 and the sorted ranking carried no information. Worse, it was *inverted*: a host with 20 genuine critical events scored **40**, below a silent box that merely logs at **100**. Informational volume no longer scores at all, and the response to severity-bearing events is now logarithmic so the whole 0-100 band stays in use — a fleet that scored `100/100/100/100/100` now scores `0/22/36/55/78`. The same score was also read as if it were 0-10 in the network view (`riskScore > 7`, `Risk: {n}/10`), so every scored asset rendered a red "100/10" and the "High Risk Assets" count was the whole inventory. Tested on properties — monotonicity, ordering, noise-immunity — not on constants, with three regression witnesses that run the old formula and assert it fails. Gate 1325/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.646.0) — every honeypot announced itself in its response headers.** A trap overwrote the global CSP with `default-src 'none'; …; sandbox` and the Referrer-Policy with `no-referrer`, so one `HEAD` request against any path revealed whether it was a canary. A decoy exists to be *mistaken for the real thing* — an attacker who identifies the fake admin login will not submit credentials to it, and can map every trap in the deployment. Those headers existed because traps serve on the shared origin and a tenant admin controls the response body, so `text/html` + a script would run cross-tenant. The protection moved to **write time** instead: inert types (`text/plain`, `application/json`, `text/csv`) stay open to any tenant admin, while script-capable ones (`text/html`, XML) now require a **superadmin** author, recorded server-side and never accepted from the client. The column defaults closed and is added additively, so a pre-existing tenant HTML decoy degrades to `text/plain` rather than silently gaining script on the shared origin. Proved against a real database on a table created without the column. Gate 1319/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.645.0) — a tracked intrusion forked into duplicate attack chains once a tenant had 50 open ones.** The chain-dedup lookup fetched `.limit(50)` active chains with **no `ORDER BY`** and scanned them in JS for an overlapping alert id. Past 50 open chains the owning chain could be outside that page, so the merge never happened and a **duplicate chain** was created for an intrusion already being tracked — the SOC sees one attacker as N chains, each with a fraction of the evidence, and the logic that accumulates tactics, techniques, kill-chain progress and confidence never runs. Worse, with no ordering, *which* 50 rows came back was planner-dependent, so the same input could merge correctly on one 5-minute cycle and fork on the next. Now tested in SQL against every active chain, newest match first, so the merge target is deterministic. Proved against a real Postgres with 81 open chains — the test first demonstrates the old lookup missing the chain, then the new one finding it. Gate 1314/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.644.0) — a fault-injection resilience audit + two static lanes fixed four silent-data defects.** **(1)** cold-tier LOCAL reads silently dropped rows on a corrupt/missing object and reported `truncated=false` — a partial forensic answer presented as complete (the remote path was accounted, local wasn't); now a `filesFailed` counter surfaces it in the query plan. **(2)** a cross-tenant leak on the SSE realtime channel: a re-tenanted user's open `/api/logs/live` stream kept delivering the old tenant's live log tail (the WebSocket path already re-checked tenant every heartbeat; SSE didn't) — now mirrored, fail-open on a DB blip. **(3)** the supply-chain typosquat detector fired HIGH alerts on `npm install vite`/`cargo install bazel` and other ubiquitous tools — now allowlisted. **(4)** a freshly-planted honey token was unarmed for ~120s (silent canary) — now refreshed and cross-worker-broadcast on create. The audit also confirmed writer-drop, ClickHouse-down, spool-replay, and SIGTERM paths degrade cleanly. Gate 1312/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.643.0) — a runtime integration audit caught a detection rule silently dying at boot, plus 3 notification-delivery fixes and a licensing-tool crash.** The headline (invisible to 1,300+ static invariants — only a running multi-worker process shows it): the correlation-rule ReDoS budget probe timed regexes on **wall-clock**, so an OS context switch during boot (when each worker compiles ~1,700 rule regexes under load) could make a benign 0.37 ms regex appear to blow the 25 ms budget — and that spike was **cached as a permanent rejection**, turning an enabled, shipped rule into a phantom that never fires. Fixed by measuring CPU time (catastrophic backtracking is CPU-bound, so real ReDoS is still caught); runtime-proven the dead rule fires after the fix. Also: OpsGenie now dedups (was re-paging on-call every cycle), VictorOps `info` severity no longer inverts to WARNING, long-titled Slack alerts no longer silently drop (150-char header cap), and `mint-license.cjs` no longer crashes on every successful mint. Gate 1312/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.642.0) — a backup file, which is the whole tenant, was written 0644.** `backupService.ts` used `fs.writeFile(path, data, 'utf8')` into a `fs.mkdir(dir, {recursive:true})` directory — default modes, so **0644 in a 0755 directory**. That file holds offenses, alerts, `security_logs`, IOCs, login history and the audit trail; the plain path redacts a few auth fields, the secure path encrypts five credential columns, and everything else is plaintext in both. `install.sh` pre-creates its backup dir 0750 so installer-managed hosts blocked world traversal, but files were still group-readable and any Docker / from-source / custom-`BACKUP_DIR` deployment got 0755+0644 — **any local account could read a tenant's entire security history.** The tell was the asymmetry: the *secure* path already chmod'd 0600; the plain one, with only field-level redaction, did nothing. Both now write through `backupStorage.ts`, which sets the mode **at creation** — the secure path's write-then-chmod left the file world-readable for the whole write, and an fd opened in that window survives the chmod — and strips only the *world* bits from an existing directory, so an operator's deliberate 0750 group grant survives. Proved on the real filesystem: the test polls the mode of a 24 MB backup mid-write. Gate 1312/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.641.0) — the support-access audit trail was documented in four places and implemented in none.** A support key unlocks nothing, so the record that a third party has consent to look at your SIEM is the *only* thing it does — and `licenseService.ts`, `licenseRoutes.ts`, the README and LICENSING.md all said every activation is "audit-logged," while **no `auditLog` call existed in either file**. Now `support_access_granted` / `support_access_revoked` / `support_access_rejected` are written to the **durable** `security_audit_events` table, not just a rotating file (the key itself is never logged; a refusal records a 5-char prefix). Second defect: consent could be granted but **not withdrawn** — no revoke route, no button, so a grant sat in the DB for up to 7 days unless you edited the table by hand; there's now a superadmin `DELETE /api/license/activate` that reports whether it actually removed anything and fans the cache invalidation cluster-wide, and reports an env-supplied key as still set rather than showing a revocation that only looks complete. Third: the page never *read* the status, claimed "ExSIEM is now fully unlocked" on success, and redirected into the onboarding wizard — it now leads with who holds access and until when, and has earned a **Platform → Support Access** nav entry. Revoke proved against a real Postgres (8/8). Gate 1307/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.640.0) — documented where the support key is actually entered.** 2.639.0 removed the activation wall, which was the only thing that ever led anyone to the key-entry screen. Nothing links to it — the whole `client/src` tree references `/license` exactly twice, in the route registration and the page itself, and the PLATFORM nav has no entry. That's the right call for a page a running deployment never needs, but it means the URL has to be written down, and the README only said "activate it on the **Support Access** page in the UI." Both docs now give `https://<your-host>/license`, say there is deliberately no sidebar link and why, note that activation is **superadmin-only**, and give the `EXSIEM_LICENSE_KEY` env alternative — plus the correct precedence: a DB-activated key beats a stale or expired env key, a *valid* env key wins. Pinned by 6 new assertions so the route can't be dropped out from under the documented URL. Gate 1299/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.639.0) — support access is now optional, and the commercial-tier machinery is gone.** ExSIEM has always been GPLv2 and fully functional with no key, but the licensing code still carried a full tier apparatus the product never honoured — `enterprise`/`professional`/`starter`/`airgap` plus `features[]`, `maxTenants`, `maxEps`, **none of which anything ever read** — and the install still presented an activation screen as though it did. Removed, along with `EXSIEM_STATIC_KEY` (an operator string that validated as a perpetual "enterprise" license **with no signature check at all**) and the legacy `EXS1-` HMAC scheme (whose verifying secret was also its signing secret). What's left is exactly one key: a short-lived, Ed25519-signed, audit-logged **support-access grant** that unlocks nothing — the only paid ExSIEM offering is managed hosting on ExSIEM Cloud. A pre-existing key of a removed type still verifies as authentic but now reports honestly as *no active support grant*, which is what it always was. Verification is no weaker: tampered payloads, foreign signatures, expired grants and non-support types are all refused. Gate 1299/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.638.0) — three silent data-loss/correctness defects fixed across the pollers, compliance exports, and the Go firehose.** **(1)** 13 EDR/cloud collectors advanced their watermark with `created ?? new Date().toISOString()` + a *lexicographic* compare — a vendor record missing its timestamp leapt the cursor to *now* and silently skipped every event since the last poll, and a newer event in a different ISO format (Duo's offset vs JS's `Z`) sorted below the cursor and stalled the poll; now a format-agnostic epoch-ms `advanceWatermark` that never advances on a missing/invalid stamp. **(2)** the log-evidence report export fetched the 5000 *newest* rows then date-filtered in JS, so a compliance export for an older period returned 0 events as HTTP 200 — now windowed in SQL like the offense/alert branches. **(3)** the Go processor leveled numeric severity strings (`pri=4`) as `info` while the Node pipeline said `warn`, making `level>=warn` gates fire non-deterministically per ingest lane. **(4)** a fourth lane hardened the agent: unvalidated server-pushed/persisted config could storm the scheduler with a `NaN` interval, silently mis-bind syslog to an ephemeral port (dropping everything sent to 514), or brick startup — now clamped at every use site; plus a UTF-8 tailer-corruption fix. Gate 1288/0. See [CHANGELOG.md](CHANGELOG.md).

> **Latest (2.637.0) — 8 new out-of-box detection rules (every Purple Team scenario now genuinely detectable), the six R306 LOW findings fixed, and permanently-zero billing charts repaired.** A runtime-accurate inventory of all 31 Purple Team scenarios found 8 attack techniques with NO rule capable of firing on their telemetry — new single-event signatures ship for password spray (T1110.003), Kerberoasting (T1558.003), SUID escalation (T1548.001), timestomping (T1070.006), CreateRemoteThread injection (T1055.001), pass-the-hash (T1550.002), curl/wget exfil (T1041), and email exfil (T1048.003), 5 runtime-proven end-to-end and a satisfiability pin so no future scenario ships inert. The six Round-306 LOWs are closed (SOAR cancel metrics, honest `isParallel`, `/check-triggers` cooldown, alert-trends consistency, UEBA double-count, login-hours floor). And the billing dashboard's usage charts — reading fields `/api/system-status` never returned — now draw real 30-day usage data. Gate 1288/0. See [CHANGELOG.md](CHANGELOG.md).

> **(2.636.0) — a newly created honeypot fired on ~1 in 8 touches, while the UI reported it active.** The dispatcher decides whether to trap a request from a **process-local** map, filled at boot and thereafter only in whichever worker served the write. Production runs one Express server per CPU (default cap **8**), so a new or re-pathed trap lived on exactly one worker: the other 7/8 of touches fell through to the SPA catch-all with **no `deception_events` row, no alert, no `triggerCount`**. A careful adversary touches a canary once — so in practice it never fired. Worse, the asymmetry ran backwards: deactivation *was* already cluster-safe because the dispatcher re-queries the DB, so only **creation** leaked. Fixed with the mechanism `cluster.ts` already uses for the identical license-cache bug — the mutating worker fans a reload out to every worker, which rebuilds its registry from the DB. Verified by forking 8 real processes over real IPC: detection probability **1.0, not 0.125**. See [CHANGELOG.md](CHANGELOG.md).

> **(2.634.0) — CRITICAL: one live query could permanently blind up to 1,000 root agents.** `find_file`'s glob compiled every `*` into an unbounded regex quantifier, and neither the server schema nor the agent capped how many a `namePattern` could carry. Measured on the real function: **16 stars against an 18-character filename took 44,888 ms for a single match** — and that match ran against *every* filename in the walk, on an agent running as root with one event loop. V8 regex execution can't be preempted, so the per-directory time budget couldn't interrupt it, and the `wallClockMs` the module documented was declared and never referenced. One broadcast fans out to 1,000 agents; each wedges permanently, taking FIM, process/network monitoring, heartbeats **and active-response intake** with it — so the fleet can't even be sent `isolate_host` afterwards. The glob is now matched by a linear two-pointer algorithm with no regex at all (**44,888 ms → 0.160 ms**), wildcards are capped on both sides, and the documented wall-clock budget finally exists. Gate 1282/0. See [CHANGELOG.md](CHANGELOG.md).

> **(2.631.0) — external production-readiness audit: all three release blockers + every open defect fixed (11/11 findings).** An independent scan of 2.626.0 scored 71/100, NO-GO as sole production SIEM, on three HIGH blockers — all remediated: **(F-001)** the Docker Quick Start now actually bootstraps the database (one-shot `migrate` service from the builder stage; app waits for it; executed against a real empty PostgreSQL: 129 tables, all supplemental migrations, idempotent re-run). **(F-002)** `db:migrate`/Docker/update no longer skip `migrations/*.sql`: new ledgered `tools/apply-sql-migrations.cjs` chained after a *verified* drizzle push (we caught `drizzle-kit push` crashing on a TTY prompt while exiting 0 — sentinel tables now gate success). **(F-003)** the alert-stitching seq-scan inside the advisory lock (139 ms → 13 ms at 600k alerts) is gone: all four lookups now drive from recent open offenses with an EXISTS probe through `idx_alerts_offense_id`, with an EXPLAIN plan guard at 60k-row cardinality. Plus: cold-tier per-object/per-query byte ceilings, deterministic concurrent parquet results, ExQL IOC case-normalization parity with the live matcher, hardened report prompts, parser corpus 685/685, threshold tests 18/18, gofmt clean. F-004 (cross-tier pagination cursor) deferred honestly to backlog. Gate 1273/0. See [CHANGELOG.md](CHANGELOG.md).

> **(2.630.0) — switching off an AI task assignment didn't switch it off.** `getClientForTask` checked the *model's* `isEnabled` but never the *assignment's*, and only the in-memory storage twin filtered it — which is exactly why the unit tests never saw it. So an admin stopping `threat_analysis_critical` traffic to a cloud model (data residency, compromised key) got `isEnabled: false` back from the API and a disabled toggle in the UI while inference carried on; worse, since selection is `sort(by priority)[0]`, a **disabled** priority-1 row kept **shadowing** an enabled priority-2 one. Fixed at the consumer rather than in storage — the admin list and by-id routes share that method, so filtering there would have made a disabled assignment impossible to re-enable. Gate 1273/0. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.618.0) — the agent's OTLP receiver could be opened to the network, unauthenticated, by the server.** Anything it accepts becomes SIEM telemetry *attributed to this host*, and it had **no authentication at all** — while a non-loopback bind was merely *warned* about after listening, and `otlpBind` was **server-pushable**, so a rogue server could set `0.0.0.0` and open that ingress on a customer host with no operator involvement (forged events, detection poisoning, spoofed provenance). Now: loopback + no token still serves unauthenticated (local exporters keep working — the default deployment is unchanged); **non-loopback + no token refuses to listen**, naming the setting; and when a token is set every request must present it (`Bearer`/`x-api-key`, constant-time compared). `otlpBind` and `otlpAuthToken` are both local-only. Gate 1224/0. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.617.0) — the agent no longer accepts an unsigned add-ons manifest by default.** Manifest signature verification was *optional* (`if (token && ...)`) and the token defaults to null, so the default configuration accepted an **unsigned** manifest naming a binary that is downloaded and **spawned as root** — its only other check being a sha256 supplied by the same party as the binary, which is self-referential. An absent token now **fails closed**, and because silently disabling a working deployment would look like auto-provisioning had just stopped, the refusal is **loud**: it names `UPDATE_VERIFY_TOKEN` and the opt-out. An operator who knowingly accepts unsigned delivery waives it explicitly via `kernelTelemetryAllowUnsignedManifest` (local-only, default false), which still warns on every provision. The waiver is deliberately not server-pushable. Gate 1224/0. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.616.0) — correlation regexes are now execution-budgeted, closing the ReDoS gap a static gate couldn't.** The runtime gate deliberately uses the weaker *shape* check, because the strict quantitative limits false-reject ~1,700 shipped vendor rules (a silent detection blackout) — but that left multi-anchor greedy patterns permitted, and one shipped rule took **~22 seconds** on a crafted 4 KB line. It got there because seeded rules bypass write-time validation entirely, so no static gate could have stopped it. Now every regex clearing the shape gate is **measured** against an adversarial battery and rejected if it blows a 25 ms budget. Probing is safe because the shape gate refuses the *exponential* shapes first, so only bounded polynomial patterns are ever timed; and it's affordable because it runs at rule-compile time (every 120 s) with per-pattern caching — **452 ms once for all 1,837 shipped patterns, zero disabled**. Verified: the pre-fix 22 s pattern is rejected (152 ms), its bounded replacement accepted (3.2 ms). Gate 1222/0. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.615.0) — a 147 KB OTLP payload could block the agent's event loop (record-count cap missing).** The agent's OTLP receiver capped the request *body* (16 MB) but iterated the flattened records with no count limit — and an OTLP `LogRecord` can be ~2 bytes, so **50,000 records fit in 147 KB** and millions fit inside the byte cap. The per-entry loop runs synchronously on the agent's single event loop, so such a payload blocked the root agent for tens of seconds and could OOM it — from a listener that performs no authentication. The server already enforces exactly this bound (`MAX_LOGS_PER_REQUEST = 10_000` → 413); the agent port dropped it. Fixed with a matching `maxRecords` cap checked before the loop. New CI guard: 50 k records → 413 in ~100 ms with nothing enqueued; 5 records still accepted. Gate 1222/0. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.614.0) — a server-pushed YARA rule could permanently freeze the root agent.** `threatYaraRules` are server-pushed and each `regex` is `.test()`'d against file content on the agent's single event loop with no timeout (JS regexes aren't preemptible). The threat-scan validator carried only 2 of the 5 catastrophic-backtracking checks its lockstep partner `exsiem-logpipe.js` performs, so an alternation-group pattern like `^([\s\S]|[\s\S])+ZZZZ$` passed validation and then backtracked forever — verified to hang indefinitely on a **40-byte** subject. Fixed by restoring parity (alternation-group, adjacent same-set quantifier, and polynomial greedy-degree checks). New CI guard asserts all five checks in both modules and that each catastrophic pattern is now rejected but was accepted before. Gate 1222/0. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.613.0) — a server-pushable toggle defeated the agent's own anti-RCE pin (fleet-wide root RCE).** The agent documents — and a regression test enforces — that the sidecar's path and sha256 pin must never be server-pushable, "because accepting the path AND its expected hash from the same server the gate is meant to distrust would let that server re-point the sidecar at an arbitrary binary." But `kernelTelemetryAutoProvision` sat on the next line as remote-pushable, granting that capability **by proxy**: pushing it makes the agent fetch the server's addons manifest and write *its* path + hash into those exact pinned fields, then spawn the binary **as root** — with manifest signature verification opt-in and off by default, so the only check is a hash the attacker supplied. Fixed by making the toggle local-only (it already defaults to false, so no local opt-in is affected); the regression invariant now covers the proxy path. Gate 1222/0; agent suites unchanged. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.612.0) — `mkfifo ~/.bashrc` froze the entire root agent (permanent EDR blackout).** The agent reads shell init files and `~/.ssh/authorized_keys` inside **user-owned** home directories as root, via a plain `fs.readFileSync` with no `O_NOFOLLOW`, no regular-file check and no size cap. `open(2)` on a FIFO with no writer blocks **forever**, so `readFileSync` never returned and the caller's `try/catch` never ran — and because these collectors run synchronously on the agent's single event loop, **one `mkfifo` by any unprivileged user silently killed the whole EDR** (no heartbeat, no log shipping, no kill-switch) while the process still looked alive. A symlink (`ln -sf /etc/shadow ~/.bashrc`) additionally made root read and ship the target's contents. Fixed with `O_NOFOLLOW` + `O_NONBLOCK` + an `S_ISREG` check + a size cap. New CI guard exercises a real FIFO (now returns in ~0 ms) and a real symlink. Gate 1221/0; existing agent suites unchanged. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.611.0) — an unprivileged local user could blind the eBPF kernel sensor with a `kill()` loop.** The sidecar's `resolveUser` re-read and split all of `/etc/passwd` on **every** kernel event, synchronously inside the single-threaded ring-buffer drain loop. The signal probe fires on a plain `kill(child, SIGSTOP)` (~1 µs), so a tight kill loop mints events far faster than the now file-parse-bound drain loop can consume them: the 16 MB ring buffer fills and the attacker's **real** exec/connect/ptrace/setuid events are silently discarded — going dark on the host while the sensor still looks healthy. Fixed by memoizing the passwd parse (60 s TTL, refreshed as a whole so a cache *miss* can't reintroduce the per-event read); lookup semantics unchanged. New Go CI tests: 10k hits and 10k misses must not re-parse, and 20k cached calls must allocate < 4 MB (the old code allocates 68 MB). Gate 1221/0; Go build/vet/test green. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.610.0) — a comma-heavy log line could OOM the Go firehose (memory-amplification DoS).** The Palo Alto CSV parser gated only on the line *containing* `,TRAFFIC,`/`,THREAT,` and then ran a plain `strings.Split(line, ",")`, allocating an N+1-element slice for N commas. A 10 MB line (the Kafka limit) of commas exploded to ~180 MB of transient headers per line, per worker → GC thrash / OOM. Fixed with `strings.SplitN(line, ",", 256)` — real PAN-OS records have far fewer than 256 fields, so parsing is unchanged while a pathological tail folds into one substring. New Go CI test asserts a 4 MB comma line allocates < 1 MB and that real 40-field lines still parse every field. Gate 1221/0; Go build/vet/test green. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.609.0) — the Go firehose health endpoint had no read timeouts (Slowloris → ingest DoS).** The health server — the only raw TCP listener in the process — used a bare `http.ListenAndServe(":8090", nil)` with zero timeouts, and `net/http` spawns one goroutine per connection, so a Slowloris client could pin unbounded goroutines + file descriptors and exhaust the fd limit, after which the Kafka readers and ClickHouse pool could no longer open sockets — a liveness endpoint escalating into a full ingest DoS. Fixed with an explicit `http.Server` carrying `ReadHeaderTimeout` (+ read/write/idle), a private mux, and surfaced bind errors. New Go CI test pins the timeouts. Gate 1221/0; Go build/vet/test green. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.608.0) — the Go firehose could silently lose security logs on a ClickHouse restart.** The writer opened its ClickHouse connection with `async_insert=1` **and** `wait_for_async_insert=0`, so `batch.Send()` returned success the instant rows landed in the server's in-memory async buffer — before they were flushed to the `security_logs` MergeTree. A ClickHouse restart or a deferred async-flush failure then dropped those rows server-side after the client saw success — invisible to the 3-attempt retry loop, tallied as `inserted` (not `dropped`), with the Kafka offset auto-committing past them: silent, unrecoverable log loss that violated the zero-drop guarantee. Fixed with `wait_for_async_insert=1` so `Send()` blocks until durable and real errors reach the retry loop. New Go CI test pins the setting. Gate 1221/0; Go build/vet/test green. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.607.0) — closing an offense from mobile inflated its MTTR and faked an SLA breach.** The mobile offense-status PATCH stamped `resolvedAt = new Date()` unconditionally, so a `resolved → closed` transition (allowed — `resolved` isn't terminal) overwrote the original resolution time with the later close time. MTTR / SLA compliance is `resolved_at − created_at`, so an offense resolved in 30 min but closed hours later reported as a 4-hour SLA breach. Every other status-write path already preserves the first time via `COALESCE(resolved_at, now())`; the mobile path was the lone outlier. Fixed to match. New CI guard `tests/mobile-offense-resolvedat-preserve.test.ts`. Gate 1221/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.606.0) — the correlation pipeline and the stitching engine could each create an offense for one incident (duplicate/split offense).** `createOffenseFromAlert` (every worker) serializes offense creation on a `pg_advisory_xact_lock`, but `alertStitchingEngine`'s create-new branch (leader) ran a lock-free check-then-insert. Because an alert is committed with `offense_id` NULL and only then handed to the pipeline in a separate transaction, the stitcher could read it as unlinked, the pipeline then creates+links an offense, and the stitcher then inserts a second one — no unique key stops it → duplicate/split offense, double SLA timers, double AI-narrative jobs, an orphan offense. Fixed by having the stitcher take the same advisory lock(s) in the same order and re-run the same existing-offense lookup, linking to it instead of inserting. New real-Postgres CI guard `tests/offense-stitch-dedup-race.test.ts` reproduces the race (2 offenses) and proves the fix (1). Gate 1221/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.605.0) — a case-rotated username evaded every brute-force / password-spray rule.** Threshold rules count "N events sharing an entity" (groupBy user/host), but the grouping used the raw, case-preserved value while the condition matcher folds case. Windows AD / most IdPs treat `admin`/`Admin`/`ADMIN` as one account, yet each landed in a distinct count-1 group — so an attacker spraying one account while rotating the username casing never accumulated the threshold, and the detection silently never fired (blinding the whole threshold-correlation class). Fixed with `resolveGroupKey` (case-folded) at every group-key site plus `lower(col)` in the SQL narrow, so the fetch, the in-memory grouping, the cooldown, and the alert fingerprint all agree case-insensitively. New CI guard `tests/threshold-groupby-casefold.test.ts`. Gate 1221/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.604.0) — write-request bodies leaked plaintext secrets into the 365-day audit log.** The audit middleware logs every write body through `sanitizeRequestBody`, which redacted only `password`/`apiKey`/`accessToken` at the top level — so `token` (Splunk HEC bearer), `secret` (webhook HMAC key), `authToken`, `clientSecret`, the cloud-storage creds (`awsSecretAccessKey`/`gcpServiceAccountJson`/`connectionString`…), and anything nested landed in the audit log in the clear, recoverable by anyone with log/forwarder access. Fixed by delegating to the recursive `sanitizeObject` and broadening its key predicate to also catch `connectionString`/`serviceAccount`/`webhookUrl` (names lacking password/token/secret/key); redaction now applies at every depth. New CI guard `tests/audit-secret-redaction.test.ts`. Gate 1220/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.603.0) — the per-tenant rate-limit bucket map leaked memory on tenant churn.** `tenantQuotaMiddleware` runs on every authenticated request and kept a module-scope `_buckets` Map keyed by tenantId that was only ever added to — no delete, cap, or TTL — so every tenant that ever issued a request left a permanent entry (including deleted tenants), trending the long-lived worker toward OOM on high-churn multi-tenant deployments. It was the one rate-limit map lacking the cap its siblings already have. Fixed with a bounded cap (`MAX_BUCKETS`, env-overridable) + idle-window eviction / hard-reset on overflow, mirroring `apiKeyService.keyRateBuckets`. New CI guard `tests/tenant-quota-bucket-cap.test.ts`. Gate 1220/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.602.0) — the tiering engine erased frozen logs under legal hold (compliance violation / data loss).** `purgeFrozenData` permanently deletes frozen archived logs past `frozenRetentionDays`, but the tiering cycle called it gated only on that window — it never read `autoDeleteEnabled` or `complianceMode`. So it was a second destructive path parallel to the retention engine (which *does* honor both): a tenant under a legal/WORM hold, or one that left Auto-Delete OFF (the default), had its frozen evidence irreversibly deleted every cycle. Fixed by deriving the same legal-hold/auto-delete gate the retention engine uses and only purging when Auto-Delete is on AND no hold is active (`shouldPurgeFrozen`); the non-destructive hot/warm/cold transitions stay ungated. New CI guard `tests/tiering-purge-legalhold-gate.test.ts`. Gate 1220/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.601.0) — ExQL `streamstats` was O(n²), an authenticated event-loop-stall DoS.** The running-statistic pipe re-ran the aggregator over the whole GROWING per-group window every row — O(n²), O(n² log n) for `median`/percentiles. With no `by` field all rows share one window, and an analyst can raise the fetch cap to 50k (via `eventstats`) and persist an arbitrary query as a saved hunt, so `logs | eventstats count as c | streamstats median(x) as m` run via `POST /api/hunts/:id/run` froze the single worker for many seconds, stalling every tenant on it. Rewritten to compute incrementally: O(1) exact cumulative accumulators for count/sum/avg/min/max/stddev/dc/mode/etc., and a bounded sorted/raw sliding window for median/pN/values/list — O(n) overall (median over 20k rows: minutes → 28ms). New CI guard `tests/exql-streamstats-perf.test.ts` proves equivalence + the time bound. Gate 1220/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.600.0) — a state-changing GET let a cross-site page rotate an agent's API key (CSRF → agent lockout).** `GET /api/agents/:id/installer` rotates the agent's API key as a side effect and was authenticated only by the SameSite=Lax session cookie — which is still sent on a cross-site top-level GET navigation. A logged-in content-dev/admin visiting an attacker page (`location = ".../api/agents/<id>/installer?os=linux"`) would silently rotate that agent's key server-side, locking the deployed agent out and taking its telemetry/detections dark. The sibling `/api/logout` GET already refuses cross-site requests via Sec-Fetch-Site; this one was missed. Fixed by the same un-spoofable `Sec-Fetch-Site: cross-site` refusal before the rotation (same-origin/direct/bookmarked downloads unaffected). New CI guard `tests/installer-csrf-guard.test.ts`. Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.599.0) — an OTLP/gRPC decompression bomb could OOM the ingest listener pre-auth.** The compressed-frame path called `zlib.gunzipSync` with no `maxOutputLength` and size-checked only *after* inflating, so a frame within the ~16 MB body cap (gzip ratio ~1032:1) inflated toward ~16 GB — allocating up to Node's ~2 GiB limit in one synchronous call before the check could reject it, stalling the event loop and OOM-killing the process. It runs before `resolveTenant`, so it's an unauthenticated DoS on the `:4317` listener (when `ENABLE_OTLP_GRPC=true`). Fixed by bounding the inflate (`{ maxOutputLength: maxBody }`) so zlib aborts before the large allocation and returns RESOURCE_EXHAUSTED. New CI guard `tests/otlp-grpc-decompression-bomb.test.ts` fires a real bomb frame and asserts it's rejected with the server staying alive. Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.598.0) — a live WebSocket kept an admin-suspended/re-tenanted user's real-time security feed flowing.** A socket fixes its `(userId, tenantId)` at handshake; the periodic `revalidateSession` re-checked the session and userId but not the user's *current* `tenantId`/`isActive`, so an admin who suspended or re-tenanted a still-logged-in user (without revoking their session) left the socket streaming its original tenant's live alert feed until it disconnected — a suspended insider keeps watching detections, a re-tenanted user keeps seeing the old tenant's alerts. Fixed: revalidation now re-derives the user's DB row and drops the socket on deletion / `isActive === false` / tenant change (decision factored into a pure, unit-tested `socketDropReasonForUserState`). New CI guard `tests/ws-revalidate-tenant-active.test.ts`. Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.597.0) — unbounded suppression `hours` could 500 the API or suppress a detection rule forever.** `POST /api/siem/correlation-rules/:id/suppress` accepted any positive `hours` and computed `new Date(Date.now() + hours*3.6e6)`: `1e16` overflowed the JS Date max → `Invalid Date.toISOString()` threw → a reproducible HTTP 500, and `1e9` wrote a year-116000 date → the rule was suppressed effectively forever (a silent detection blind spot). Content-dev-gated, so not an unauthenticated DoS, but a real robustness defect — fixed by capping at one year (8760h) and rejecting NaN/Infinity. New CI guard `tests/suppress-hours-bound.test.ts`. Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.596.0) — a SOC-metrics race created duplicate analyst rows that fragmented scores and defeated the row lock.** `getOrCreateAllTimeRecord` used check-then-insert with no unique key, so two concurrent `POST /api/soc-metrics/record` calls for one analyst (bulk-triage UI, or two cluster workers) both inserted, creating duplicate all-time rows; the `/record` handler's own `SELECT … FOR UPDATE` then locked whichever duplicate it read, so the writers never serialized and points scattered across the copies. Fixed with a unique index on `(tenant_id, user_id, period_type)` (and `(tenant, user, achievement)` for badges), an `ON CONFLICT DO NOTHING` + re-select in getOrCreate, and an idempotent startup dedup that consolidates any pre-existing duplicates before adding the index. New behavioral CI guard (real Postgres) fires 25 concurrent getOrCreate calls and asserts exactly one canonical row. Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.595.0) — a shipped detection rule was a 22-second event-loop-hang ReDoS reachable by any log source.** The seeded "Service Version Enumeration Scan" rule carried `[0-9]+.*ports.*scanned.*version`; its unanchored leading `[0-9]+` matched everywhere on an all-digit log line and, with the trailing `.*` chain over absent literals, backtracked O(n³) — a single crafted 4 KB message took ~22 seconds and froze the single-threaded ingest worker, so any source that can emit one long numeric log line could stall detection platform-wide. Seeded rules bypass the write-time strict ReDoS gate, and the runtime gate deliberately omits the strict quantifier limits (they false-reject ~1,700 legit multi-anchor rules), so it reached the hot path unguarded. Fixed by bounding the quantifiers (`[0-9]{1,6}` + `.{0,N}` gaps): worst case ~22,000 ms → ~7 ms, detection preserved. New CI guard `tests/redos-shipped-rules.test.ts` times every one of the 1,873 shipped rule regexes against a 4 KB adversarial battery and fails if any exceeds 500 ms. Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.594.0) — webhook URLs (bearer secrets) were stored plaintext at rest.** Slack/Discord/Teams/Mattermost/custom incoming-webhook URLs — whose embedded token IS the credential — were persisted plaintext (both the `apiEndpoint` column and `config.webhookUrl`) while masked on read, unlike every other integration secret (AES-GCM encrypted). Any DB dump/replica/backup leaked every tenant's live webhook URLs. Fixed with shared `encryptWebhookEndpoint`/`decryptWebhookEndpoint` helpers (encrypt webhook-provider endpoints only; `isEncrypted` dual-read so existing plaintext rows keep working) wired across BOTH integration surfaces — encrypt on create/PATCH, decrypt at every network read, SSRF-check on plaintext first, mask-restore before encrypt. `tests/webhook-secret-at-rest.test.ts` (19 pass). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.593.0) — the founder story: who builds this, and how.** The launch assets had receipts and a quickstart, but no human. New README section **"Why ExSIEM exists"**: ExSIEM is designed and maintained by a SIEM practitioner and threat researcher, and the design bets — retention priced like object storage, shadow-mode coexistence via egress, detection content as first-class — are practitioner decisions, not a feature matrix. Its companion, **"How it gets built,"** answers the AI question on our terms before it's asked: practitioner-designed, AI-accelerated, adversarially verified (500+ reviewed PRs, the 1,219-invariant gate, reproducible benchmarks, a public root-caused changelog). The same story lands as a **"Who's behind it"** section in [docs/DESIGN-PARTNERS.md](docs/DESIGN-PARTNERS.md). Docs-only release; no product-code changes. See [CHANGELOG.md](CHANGELOG.md).

> **(2.592.0) — CEF parser field-injection let an attacker forge `sourceIp`/`user` via data embedded in a value.** `parseCEF` split extension fields on any `\b(\w+)=`, so a WAF's `request=<attacker URL>` (`…?u=x&src=10.0.0.1&suser=root`) had its `&src=`/`&suser=` promoted to top-level fields — forging the event's source IP and user (which feed detection/suppression/SOAR keying: frame a host, evade a brute-force threshold by varying `src`, spoof `user` for allowlist match). Fixed by requiring an extension key boundary to be preceded by whitespace (CEF is space-delimited), so `&src=`/`?u=` inside a value stay part of the value. `tests/cef-extension-injection.test.ts` (10 pass, revert → forgery returns). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.591.0) — native logins were never recorded in `session_audit`, so the max-concurrent cap was inert and native sessions were invisible/un-revocable on the default install.** `recordSessionCreation` (which writes `session_audit` and applies the cap) was called only from the OIDC callback; native username/password login and MFA-verify never called it. OIDC is gated behind `OIDC_DOMAINS`, so on a default native-auth install every session was absent from `session_audit` — `enforceMaxConcurrentSessions` had nothing to revoke, and the admin active-sessions list / bulk-revoke couldn't see native sessions. Fixed by recording the session on all three native full-auth paths (register/login/MFA-verify) via a cycle-safe helper. Completes the 2.586.0 max-concurrent feature (2.589.0 was the store-destroy half). `tests/native-session-audit-recording.test.ts` (6 pass). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.590.0) — SOAR enrichment IOC lookup had a LIKE-pattern injection from an attacker-controlled indicator.** The `enrichment` action ran `value ILIKE ${ioc}` where `ioc` comes from parsed log fields (`triggerData.hostname`/`sourceIp`/`user`) — attacker-controlled — with no escaping, unlike every other ILIKE call site. A log whose parsed host is `%` makes `ILIKE '%'` match **every** IOC, so the enrichment reports found:true for a benign indicator: it flips the playbook's escalate/containment branch and lets a downstream `block_ip` (source:enrichment_result) hit an attacker-selected wrong target. Fixed with `escapeLike()` (case-insensitive exact lookup), matching the rest of the codebase. `tests/soar-enrichment-like-injection.test.ts` (8 pass). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.589.0) — the 2.586.0 max-concurrent-sessions cap was a silent no-op (self-caught).** An adversarial review of the just-shipped session-policy feature found `enforceMaxConcurrentSessions` revoked over-cap sessions only in the `sessionAudit` table — never in the express-session store — while the native auth path reads the store, so a "revoked" session kept authenticating (with `maxConcurrentSessions=1`, device A stayed live after device B logged in). Fixed by also destroying the session in the store (`getSessionStore().destroy(sid)`), matching the existing `/sessions/:id/revoke` pattern. The rest of the session-policy/backup-code code was confirmed sound. `tests/session-policy.test.ts` (24 pass, revert → 1 fail). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.588.0) — enterprise MFA/SSO + Mobile App wired; all nine audit FEAT items now resolved.** The last four "incomplete feature" placeholders: the Okta/Duo/Azure-AD "Configure" buttons (FEAT-002..004) — all three federate as SAML IdPs — now open the real `/sso-config` surface with a provider-specific setup banner (the audit's own recommendation), and the Mobile App route (FEAT-001) renders the existing complete PWA install flow (`mobile-install.tsx` + real `manifest.json`/service worker) instead of a "Coming Soon" placeholder. Combined with session policy (2.586.0), backup-code policy (2.587.0), and the 2.585.0 accessibility/stale-CI cleanup, the entire 2.550.0 feature/button audit is remediated. `tests/enterprise-mfa-provider-wiring.test.ts` (11) + `tests/mobile-app-route-wired.test.ts` (7). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.587.0) — org backup-code policy (audit FEAT-005): allow/disallow one-time MFA recovery codes.** Second audit FEAT item. The Access page's "Allow backup codes" switch was a disabled control that couldn't set anything; now it's a real per-tenant flag (`tenants.allowBackupCodes`, default true) on `/api/admin/mfa-policy`, **enforced at both issuance points** — MFA enrollment issues no backup codes when disallowed and the regenerate endpoint returns 403. UI switch fully wired. `tests/backup-code-policy.test.ts` (10 pass). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.586.0) — tenant session-security policy: idle timeout, max concurrent sessions, IP binding (audit FEAT-006..009).** First of the audit's nine "incomplete feature" items to be built. The Roles-page Session Settings card advertised security controls that couldn't be saved (editable fields with no persistence, a disabled IP-binding switch + Save button — "false confidence"). Now a per-tenant policy store (`server/sessionPolicy.ts`, 60s-cached, secure-by-default no-op until configured, fails OPEN so a hiccup can't lock a tenant out) is persisted via admin-only `GET`/`PUT /api/security/session-policy` and **enforced** in `isAuthenticated`: IP-binding (destroy+401 on origin-IP change), idle timeout (destroy+401 on inactivity), and max-concurrent (revoke oldest sessions at login). The UI card is fully wired. `tests/session-policy.test.ts` (23 pass). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.585.0) — 2.550.0 feature/button audit remediation: accessibility + stale-CI cleanup.** Resolved the actionable findings from the external "every feature/button" audit. **35 icon-only action buttons** (delete/edit/copy/move controls that a screen reader announced only as "button") now carry descriptive `aria-label`s (A11Y-001..035), pinned by `tests/a11y-icon-button-labels.test.ts`. **4 stale CI assertions** that lagged behind correct refactored code — and were producing false red — were refreshed after verifying the code is correct (QA-002 `lazyWithReload` route detection, QA-003 effective-path honeypot guard, QA-004 SOAR dedup-guard slice window, QA-005 unconditional wait-timeout floor); no production code changed. The audit's OTLP schema defect (DEF-001) and two other QA items were already fixed in earlier releases. Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **(2.584.0) — launch readiness: a stranger can now find, understand, and install ExSIEM in 15 minutes.** The README is now a product landing page (what it is → measured numbers → quick start) instead of 4,600 lines of release notes before the first install instruction (the full archive is preserved below, collapsed). New `scripts/quickstart.sh` bootstraps the Docker stack with fresh random secrets and diagnoses incomplete `.env`s with actionable messages; new [docs/DESIGN-PARTNERS.md](docs/DESIGN-PARTNERS.md) is a one-page brief for SOC leads/MSSPs — including an honest current-status section (pre-1.0, zero production deployments, no third-party audit yet). The stranger path was **run, not just documented**: production build boots to healthy in ~14 s against stock Postgres 16, `/register` serves, and a raw syslog line UDP'd at port 5514 was parsed and persisted on the built artifact. See [CHANGELOG.md](CHANGELOG.md).

<details>
<summary><b>Release-notes archive</b> — every release ships with a root-caused writeup; the most recent entry stays below, expand for the rest (they read like an engineering log, which is what they are)</summary>

> **(2.583.0) — first published end-to-end benchmark ([BENCHMARKS.md](BENCHMARKS.md)) + a CRITICAL retention-lifecycle fix its FIRST run caught.** A single-command harness (`tools/bench-cross-tier.ts`) now stands up the whole data plane — real batch-writer ingest, ClickHouse dual-write, the REAL tiering cycle exporting AES-256-GCM-encrypted Parquet over SigV4 HTTP to an S3-compatible store, and real ExQL investigations across all three tiers. On a 4-vCPU VM: **19,025 events/s** sustained ingest (zero-loss verified), **17.6× compression / 41.4 bytes-per-event** cold, 95-day three-tier investigations (download+decrypt+decode+merge) at **719–745 ms p50**, and measured economics of **$0.95/month per BILLION events** retained on S3 Standard vs $52.41 hot in PG — searchable long-term retention decoupled from compute (honesty caveats documented in BENCHMARKS.md). The run's first hour also exposed what 1,214 source invariants never could: the batch writer's COPY path wrote `storage_tier` as NULL (COPY bypasses the column DEFAULT), and the tiering engine matches `'hot'` — so **every batch-ingested log was permanently exempt from the hot→warm→cold lifecycle** (no rawPayload strip, no cold export, no purge; PG grows unbounded). Fixed in both write paths, and the transition now treats NULL as hot so existing installs' backlogs heal on the next cycle — reproduced and verified by the benchmark itself (0 rows tiered before, 500k after). Gate 1214/0; smoke 13,882/0. See [CHANGELOG.md](CHANGELOG.md).
>

>
> **(2.582.0) — auto-suggested suppression rules were dead for correlation alerts (suggester vs runtime taxonomy mismatch).** The runtime suppression check matches the trigger LOG's fields (`alertData.category` = `triggerLog.category`), but a correlation alert's own `category` is the synthetic `'other'`. Both suppression suggesters keyed their proposed `category=` condition on `alerts.category`, so they proposed `category='other'` — a value the runtime never sees, so the suggested rule could never match: analysts applied it, believed the FP pattern was suppressed, and the alerts kept firing. Fixed by deriving the suggested category from the alert's representative source log (`source_log_ids[1]` → `security_logs.category`) — the taxonomy the runtime actually evaluates — in both suggesters. `tests/suppression-suggestion-taxonomy.test.ts` (behavioral + source-invariant; 7 pass, revert → 2 fail). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **2.581.0 — durable case-deletion archive + restore (chain-of-custody parity with offenses).** Follow-up to the 2.580.0 admin gate: case deletion still hard-destroyed the case + evidence + custody timeline with no recovery, while the sibling `offense_deletions` recycle bin proves destroying an investigation record must stay restorable. Now `DELETE /api/cases/:id` snapshots the case + all evidence + all activities (via `to_jsonb`) into a new `case_deletions` archive **before** the hard delete, atomically in one transaction (response returns `restorable: true`); `GET /api/cases/deleted` (admin) lists the recycle bin; `POST /api/cases/:id/restore` (admin) re-inserts everything via `jsonb_populate_record` and clears the archive row (vanished-tenant-safe, idempotent). `tests/case-deletion-archive-restore.test.ts` (20 pass). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **2.580.0 — any analyst could permanently destroy another analyst's case evidence + chain-of-custody.** `DELETE /api/cases/:id` (and the per-item evidence delete) hard-deletes the case, all `caseEvidence`, and the entire `caseActivities` custody timeline with no archive/restore — yet was gated only to `requireAnalyst`, the lowest write role, with no per-case ACL (only tenant scoping). So any analyst (or a compromised analyst account) could wipe any case's evidence across the tenant — while the sibling `DELETE /api/offenses/:id` is `requireAdmin` and snapshots to a restorable `offenseDeletions` archive. Fixed by raising both case-destroy handlers to `requireAdmin`, matching that pattern; create/patch/assign stay `requireAnalyst`. A durable case-deletion archive + restore is tracked separately. `tests/case-delete-admin-gate.test.ts` (7 pass, revert → 2 fail). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **2.579.0 — scheduled-report cadence floor bypassable by a minute range/list (self-sustaining report + mail-bomb DoS).** `validateCronExpression` guards a fixed-minute cadence (each fire = full tenant scan + report + retained artifact + email to 50 recipients) but rejected only `*` and `*/N`. A minute range (`0-59`) or long list (`0,1,…,59`) also passes `cron.validate` and node-cron expands both to every-minute — an authenticated analyst could schedule `"0-59 * * * *"` for ~1440 fires/day (~72k emails/day to arbitrary addresses, unbounded artifact growth, re-registered on restart, 60s-apart so the 50s dedup CAS never collapses them, bypassing per-tenant rate limits). Fixed by requiring each minute token to be a bare 0-59 literal and capping the list length; `0,30`/`0,15,30,45`/hourly/daily/weekly/monthly stay valid. `tests/report-cron-cadence-floor.test.ts` extended (20 pass, revert → 4 fail). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **2.578.0 — the AI analyst re-surfaced deactivated false-positive IOCs (the one matcher that ignored `isActive`).** The convention is that only active indicators may match — deactivating a false-positive IOC must stop it firing — and every other matcher (threatIntelHub, alertEnrichmentPipeline, ipReputationEngine, exqlEngine) scopes to `isActive=true`. `agenticAI`'s four IOC lookups (`enrich_ip`/`enrich_domain`/`enrich_cve`/`check_ioc`) queried by `(tenantId, value)` with no `isActive` filter, so a deactivated indicator still came back as a "match" in AI investigation — a false positive re-injected into automated triage. Fixed by adding `isActive=true` to each. `tests/agentic-ai-ioc-active-filter.test.ts` (6 pass, revert → 2 fail). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **2.577.0 — IOC enrichment negative-cache poisoning: a transient VirusTotal/AbuseIPDB 429 pinned a "clean" verdict on a malicious indicator for an hour.** `queryVirusTotal`/`queryAbuseIPDB` return `null` on every non-success (429/5xx/timeout), indistinguishable from "clean"; when feeds were configured but all calls failed, the local-heuristic fallback (`{malicious:false}`) was cached at the full 1-hour TTL. VirusTotal's free tier is ~4 req/min, so one routine 429 on a real C2 IP pinned it "clean" for an hour and every read served the poisoned verdict without re-querying. Fixed by caching a degraded (feed-failed) verdict with a short 1-minute TTL so it re-queries on recovery; authoritative verdicts and the no-keys heuristic keep the full TTL. `tests/ioc-enrichment-degraded-cache-ttl.test.ts` (behavioral, fetch-mocked; 6 pass, revert → 2 fail). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **2.576.0 — grouped correlation rules coalesced replayed/backfilled distinct bursts into one alert (event-time vs wall-clock mismatch).** `fireIfThresholdMet()` anchors its "N events in M minutes" count to the event's own timestamp (so lagged/replayed/backfilled events are counted correctly), but the per-group re-fire cooldown gating that count used `Date.now()` — wall clock. So two genuinely distinct bursts for the same group an hour apart in event time but replayed together in one wall-clock instant (spool drain, offline-agent flush, cloud-poller backlog) collapsed into a single alert — the second was suppressed before its window was ever counted, masking the true attack scope (an evasion an attacker can induce by forcing ingestion lag). Fixed by keying the cooldown on the event-time anchor (`abs(evtMs − lastFired)`, handling out-of-order replay); live traffic is unchanged. `tests/correlation-group-cooldown-event-time.test.ts` (behavioral; 5 pass, revert → 2 fail). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **2.575.0 — the one outbound integration that wasn't connect-time-pinned: Web-Push send left a DNS-rebinding SSRF.** Every other outbound sender (integrations, SOAR, the pipeline webhook, cloud pollers, AI endpoints) reaches the network through the connect-time-pinned `ssrfGuard` helpers, so a public name rebound to an internal/metadata IP is refused at connect. The Web-Push send (`webPushService.ts` → `webPush.sendNotification`) relied only on the pre-flight `isPublicFetchUrlSafe` check at subscribe time, then let the library re-resolve with no IP pin — a resolve-then-send TOCTOU. A tenant user (no admin role) could subscribe a public endpoint, flip its DNS to `169.254.169.254`, and have the next high/critical offense broadcast POST to that internal address (blind SSRF). Fixed by pinning the send to a guarded `https.Agent`, re-validating the endpoint before each send, and adding a send timeout — parity with every other sender. `tests/webpush-ssrf-pin.test.ts` (behavioral pin-refuses-loopback + source-invariants; 9 pass, revert → 4/3 fail). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **2.574.0 — a compromised agent could rewrite its enrolled hostname on register, defeating the inventory host-binding fix.** The vuln/asset reconcile keys findings on `(tenantId, hostname)` with no agentId FK; the 2.55x fix bound `POST /api/agents/inventory` to the agent's *enrolled* hostname, but `POST /api/agents/register` still unconditionally overwrote `agent.hostname` from the body — an equivalent forge primitive (register `{"hostname":"dc01"}`, then submit inventory to resolve another host's real CVE findings or forge new ones). The enrolled hostname is now immutable on the agent path: only an agent with none adopts the body value (pinned once), and a differing report is logged-and-ignored; legitimate changes go through the admin route. Intra-tenant integrity fix; tenant isolation held throughout. `tests/agent-inventory-hostname-bind.test.ts` extended (11 pass; revert → 4 fail). Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).

> **2.573.0 — the Go firehose ignored Suricata alert severity, downgrading a Priority-1 malware alert on the Go lane.** Continuing the Go↔Node parser-parity audit, the Suricata EVE alert `level` was hard-coded `warn` in Go while Node buckets by `alert.severity` (`<=1→error`, `==2→warn`, else/absent→`info`). So a severity-1 Cobalt Strike beacon alert was downgraded error→warn on the 500K-EPS lane only (and a severity-3/absent alert inflated info→warn), firing `level>=error` gates non-deterministically per-lane; the one corpus Suricata alert was severity 2 (the value that coincidentally agreed), so CI was blind. Also populated `port`/`protocol` and per-event-type category to match Node. Verified field-by-field against the real Node parser. `go-processor/internal/parser/suricata_level_test.go` + 2 corpus fixtures + 2 gate invariants; parity harness 0 mis-claims. Gate 1219/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.572.0) — unguarded numeric params reached the DB as NaN / a negative bound (500s and wrong result windows).** An adversarial numeric-parsing audit (detection gt/lt/count builders, SOAR math, netflow coercion, CIDR shifts, score clamps all confirmed guarded) found three handlers with a guarded sibling and one unguarded outlier: the detection-rules backtest `days` lacked the `|| 7` its correlation-rules twin has, so `{"days":"abc"}` → NaN → Invalid Date → pg `"0NaN-..."` timestamp → 500; a `missingRoutes` list `limit` had no NaN fallback or lower bound (`?limit=abc`/`-1` → `.limit(NaN)`/`.limit(-1)` → 500); and purple-team `limit`/`historyLimit` lacked a lower bound (`?limit=-5` → `slice(0,-5)` = all-but-5 rows). Fixed with the matching clamps. `tests/numeric-limit-nan-guard.test.ts` (25/25) extracts each real expression and hits it with hostile inputs. tsc clean; gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.571.0) — the Go firehose mis-extracted LEEF identity fields, a Go↔Node parity break defeating detection per-lane.** An adversarial parser-correctness audit of the 500K-EPS Go firehose vs the Node reference found two LEEF forms the Go lane extracted differently: **LEEF 2.0 with an explicit delimiter field** (6-header) folded the delimiter into the extensions (`src="203.0.113.7^"`), and **LEEF 1.0 pipe-delimited** extensions left the `|` glued (`src="203.0.113.13|"`). So `sourceIp`/`destIp`/`user` were corrupted in the Go lane only, and any detection keyed on them fired non-deterministically depending on which lane claimed the line. Fixed to mirror the Node reference exactly (6-header regex + delimiter decode + `splitKVDelim`; 5-header splits on tab-or-pipe). Also wires the Go↔Node parser-parity harness into CI for the first time (it had a corpus + harness but no CI step). `go-processor/internal/parser/leef_delimiter_test.go` (6 cases) + 3 corpus fixtures + 3 gate invariants; parity harness 0 mis-claims over 683 lines. Gate 1217/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.570.0) — deeper adversarial hunt over the egress/ExQL/cold-tier code: 4 parallel reviewers, 15 defects fixed.** The headline four: **(HIGH)** the exporter's retry/spool-replay path sent the **OTLP envelope to every destination kind** — the first attempt dispatches on `kind` but `processRetries` hardcoded `alertsToOtlpLogs`, so a Splunk-HEC batch that failed once retried with a body HEC rejects on every attempt until it burned out, and a CEF webhook got OTLP JSON with a valid HMAC over the wrong bytes (retries now rehydrate the LIVE destination — current endpoint included — and build the payload it expects). **(HIGH)** one undecryptable secret row (key rotation) **froze a whole drain kind's refresh forever**: the GCM decrypt throw aborted the kind's table read every tick, so a deleted/disabled webhook kept receiving all tenant alerts indefinitely (per-row decrypt isolation now; refresh failures log at warn, not debug). **(HIGH)** ExQL's tier fan-out **concatenated raw CH/cold rows onto transformed results** — a long-range `stats` returned bucket rows mixed with up to 1000 raw rows, a long-range `dedup` re-introduced duplicates (fan-out now gated on raw rows, with an honest "may be incomplete" plan warning); and `sort timestamp asc | head N` **skipped the cold tier exactly when cold holds the oldest winning rows** (the fill-the-page shortcut keyed on tail-mode instead of selection-end). **(HIGH)** cold-tier remote failure/truncation flags were computed then **dropped by every caller** — revoked S3 creds looked like a normal empty result (both call sites now surface per-tier remote counts + explicit warnings). Plus bounded spool deferral (never-loading kind parks to disk instead of pinning the queue), shutdown spool races, HEC delete route + immediate CRUD refresh, format-true webhook tests, LEEF header escaping, crash-orphaned /tmp plaintext sweeper, TTL'd bucket-credential cache, and more. `data-export-live-delivery` **41/41**, `cold-tier-remote-read` **21/21**, gate **1214/0** (3 invariants realigned to pin the fixes), tsc clean, smoke **13,882/0**. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.569.0) — full self-review of the egress/ExQL/cold-tier work: 8 defects fixed, worst first.** A start-to-finish adversarial review of the recently shipped exporter/drain/`tail`/cold-read code found: **(HIGH)** the restart-durable spool **orphan-dropped tenant-drain batches at boot** — the exporter replays the spool at listen-time but the drain loader runs 2 s + a DB round-trip later, so `currentCredsFor` mistook "cache not loaded yet" for "drain deleted" and deleted the batch *and* its spool file, defeating the durability the spool exists for (same failure on a partial refresh when one drain table's read blanked its kind). Fixed on both ends: the loader keeps **last-known-good drains per kind** on read failure and signals which kinds have actually loaded; the retry path **defers with the spool intact** for a never-loaded kind and drops only when the kind is warm and the drain truly gone. **(MED)** `tail N | head M` under tier fan-out returned up to N rows, not M — the pipe chain ran before the tier merges, whose slice-to-N overrode it; it now runs on the merged pool (single-pipe results byte-identical). **(MED)** the Data Export table rendered empty `events[]` as `None` when the server treats it as **deliver everything** — an operator would believe a firing drain inert; now `All events` + form helper text. Plus five LOW: the destinations gauge counted tenants not drains; a once-per-60s warning now warns once per drain; CEF `rt=` now epoch-millis per spec + LEEF gains `devTimeFormat`; null alert timestamps no longer export as epoch-0 1970; remote cold reads reuse one reader instead of per-object construction. `data-export-live-delivery` **35/35** (boot-race deferral proven), `exql-tail-fanout` **27/27** (chained-pipe semantics pinned), OTLP suites unchanged-green, tsc clean, smoke **13,882/0**. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.568.0) — systemic rule-engine ReDoS: the degree-2 regex exemption rested on a wrong complexity claim.** `isSafeRegex` permits `.*X.*Y` shapes because they dominate the ~1750 shipped rules, justified in comments as "only O(n²)" and therefore tamed by the call-site input caps. Measurement disproves it: degree-2 is O(n²) only when *anchored*; unanchored — how real rules are written — the engine retries at every start position, making it **O(n³)**. At the ingest hot path's own 4 KB cap: `/.*a.*b/` **11.4 s**, `/[^x]*a[^x]*b/` **9.5 s** (vs 2.1 ms anchored) — so one crafted log line stalls ingest for every tenant, and the wrong comment hid it. Since catastrophic backtracking only happens while the engine proves a **non-match**, new `server/lib/regexPrefilter.ts` extracts a conservative CNF required-literal requirement and skips the regex when it cannot possibly match — O(n) instead of O(n³), identical results, no rule rewritten or disabled. End-to-end through `compileRule()`: **11,319 ms → 0.08 ms**. Soundness is the point (a wrong skip = missed detection), so it bails on lookarounds/backrefs/classes/optionals; proven by exhaustive brute force (39,348 checks, zero false negatives) + a 12,000-case fuzz. `tests/regex-prefilter-redos.test.ts` (32/32); gate 1213/0; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.567.0) — Data Export webhooks and Splunk HEC were configured, tested green, and never delivered a single live event (backlog #226).** The Data Export page let an admin wire a webhook or Splunk-HEC drain and the "Test" button really did reach the endpoint — so the SOC got a green result and believed detections were flowing. Nothing ever sent one: only `sendWebhookTest`/`sendHecTest` existed, and no module outside `dataExportRoutes` even read `data_export_webhooks`/`data_export_hec`. A green test on a channel that delivers nothing is worse than an obvious failure. Fixed by putting both drain types on the **same hardened path as the OTLP drains** rather than growing a third delivery stack: `server/otlpExporter.ts` gained a `kind` discriminator (`otlp`|`webhook`|`hec`), so bounded buffers, retry-with-backoff, the restart-durable spool, severity floors, the SSRF-guarded sender and the `exsiem_otlp_export_*` metrics are all shared — only payload and auth differ. **webhook** sends a JSON batch, or real **CEF**/**LEEF** records (the format picker was previously decorative), HMAC-signed over the exact wire bytes and sent as `text/plain` when not JSON; **hec** sends newline-delimited events (deliberately *not* a JSON array, which HEC rejects) with `Authorization: Splunk …`, honouring index/sourcetype. Escaping is correctness here: a `|` in a rule name or `=` in a message would corrupt a CEF record, a tab would fake a LEEF attribute. **Credentials match the OTLP posture** — the signing secret is never spooled and is rehydrated by id (rotations picked up automatically), while the spool keeps `kind`/format so a replayed batch can't silently change encoding. **Still honestly unwired:** the tap publishes `alert.created`; a drain subscribed only to `offense.created`/`log.*` is skipped and **logged by name** rather than joining the inert category this fix removes. Also fixed: the refresher published an empty destination map when every table read failed, silently disabling live drains. New `tests/data-export-live-delivery.test.ts` **29/29**; OTLP path byte-identical (36/36, 10/10, 21/21, 16/16, 23/23); tsc clean; smoke 13,882/0. **Not runtime-proven:** a real webhook/Splunk endpoint + DB aren't available here. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.566.0) — the Prometheus `/metrics` bearer token was compared with a non-constant-time `!==` (timing side-channel).** An adversarial inbound-auth/HMAC audit (log-source tokens, OTLP ingest, agent auth, callback HMACs, self-update signing, cluster/node secrets, mTLS, SAML, license — all confirmed constant-time) found the one non-constant-time secret compare: `prometheusMetrics` gated on `auth !== `Bearer ${token}``, which short-circuits at the first differing byte over the public `Bearer ` prefix — a byte-by-byte recovery of `METRICS_TOKEN` (which guards scrapers on an untrusted network). Fixed with a length-guard + `timingSafeEqual`, mirroring every other secret compare in the codebase. `tests/metrics-token-constant-time.test.ts` (9/9). tsc clean; gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.565.0) — AI-model creation logged custom auth headers in cleartext.** An adversarial secret-leak audit (every stored-secret response path — EDR/webhooks/integrations/notification channels/API keys/log sources/backups — confirmed redacted) found that `POST /api/ai-models` logged the request body (minus `apiKey`) including `headers`, which routinely carries live `Authorization`/`X-Api-Key`/bearer credentials. The response for the same object masks headers via `maskModelHeaders`, but the log line didn't — leaking per-tenant gateway/provider secrets in cleartext to anyone with log access. Fixed by masking `headers` before logging too. `tests/ai-model-create-header-log-redaction.test.ts` (7/7). tsc clean; gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.564.0) — a syslog source IP claimed by two tenants routed one tenant's logs into the other's partition.** An adversarial cross-tenant cache audit (every tenant-specific query/report/IOC/UEBA/enrichment/rule cache confirmed keyed by `tenantId`) found the per-source config cache keyed device configs by source IP alone with last-wins. A raw syslog packet carries only its IP, so this cache *assigns* the tenant; nothing enforces `sourceIp` uniqueness across tenants, so if tenants A and B both registered `10.0.0.5`, every packet from it resolved to whichever loaded last — tenant A's raw logs ingested into tenant B's search/dashboards/offenses. Fixed by detecting an IP/identical-CIDR claimed by >1 tenant and refusing to route it (falls back to normal tenant resolution / strict-mode drop). `tests/source-config-cross-tenant-ip.test.ts` (10/10). tsc clean; gate green (1210/0). See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.563.0) — a read-only `viewer` could write log telemetry via the OCSF import endpoint.** An adversarial RBAC audit (user/tenant/rule/API-key/integration/offense/SOAR management and the whole role ladder confirmed correctly gated) found that `POST /api/logs/ocsf/import` was gated only by `isAuthenticated` + `enforceTenantIsolation` — no role check — while its `/export` sibling and the batch-ingest path both require `requireAnalyst`. So a viewer could persist OCSF events into the tenant's `security_logs`, fabricating telemetry and injecting events that fire `alert_based` correlation rules → auto-run SOAR response playbooks. Fixed by adding `requireAnalyst`. `tests/export-authz-audit.test.ts` (13/13). tsc clean; gate green (1210/0). See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.562.0) — agent OTLP receiver config keys were rejected by the server; stale ExQL gate invariant (gate restored to green, 1210/0).** Two long-standing `security-regression` failures whose code/invariant halves had drifted apart: (1) the agent advertises `enableOtlp`/`otlpPort`/`otlpBind`/`otlpMaxBodyMb` as server-pushable and runs an OTLP/HTTP receiver from them, but `updateAgentConfigSchema` (`.strict()`) never defined them, so a config push enabling the receiver failed validation — fixed by adding the four keys with the agent's own bounds; (2) ExQL's cold-tier fan-out was refined from `tierSortAsc` to `tierFetchOldestFirst` (correctly handling tail queries) but the gate still pinned the old string — the code is more correct, so the invariant was realigned. `tests/agent-otlp-config-schema.test.ts` (15/15). tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.561.0) — report-template PATCH allowed mass-assignment of server-managed columns.** An adversarial mass-assignment / prototype-pollution audit (deep-merge helpers, Sigma import, and the user/role/dashboard/rule PATCH handlers all confirmed to use Zod `.strict()`/allow-lists) found that `PATCH /api/report-templates/:id` stripped only `tenantId`/`createdBy` (a blacklist) and spread the rest into the DB update — letting any analyst reassign the primary key `id`, forge the `generationCount`/`lastGenerated` usage counters, and overwrite `createdAt`/`updatedAt`, none of which the schema-validated create path permits. Fixed by validating the body with `insertReportTemplateSchema.omit({tenantId, createdBy}).partial()`, mirroring create and every sibling handler. `tests/report-template-mass-assignment.test.ts` (15/15). tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.560.0) — the correlation-rule test endpoint ran an uncapped attacker-supplied string through a regex (ReDoS / event-loop DoS).** An adversarial ReDoS audit (custom-parser complexity analysis, ExQL caps, Sigma import, and the ingest hot-path 4 KB regex cap all confirmed sound) found that `POST /api/siem/correlation-rules/:id/test` fed `sampleLog.message` (up to the ~10 MB body limit) straight into `cond.regex.test()` with no cap. `isSafeRegex` permits degree-2 patterns like `.*a.*b`, which are O(n³) unanchored (4096 chars ≈ 18 s), so a stored rule + a multi-MB body froze the event loop for minutes — a whole-process DoS. Fixed by slicing the input to 4096 before `.test()`, mirroring the ingest hot path, decoupling the cost from request size. (Systemic follow-up flagged: the shared `isSafeRegex` + 4096 convention would benefit from re2 or a regex timeout.) `tests/correlation-rule-test-redos.test.ts` (10/10). tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.559.0) — the log-gate AI classifier had a tenant-driven SSRF (bypassed the shared guard with a lexical private-IP check).** An adversarial SSRF/egress audit (SOAR, webhooks, MISP, pollers, federated search, data-export, OTLP, object store, and aiService all confirmed guarded) found that `classifyBatchWithAI` fetched a tenant-configured `model.endpoint` with a raw `fetch()` behind only a lexical private-IP regex that never resolved the host — missing decimal/hex IP encodings (`http://2130706433`), IPv4-mapped IPv6, metadata hostnames, CGNAT metadata, and DNS-rebinding. A tenant admin could drive an ingest-time blind SSRF to internal/cloud-metadata targets. Fixed by routing through the shared `guardedFetch` (resolves + pins the socket IP, blocks metadata/private/encoded/rebinding); a self-hosted local LLM stays reachable only via the operator-set allowlist. `tests/loggate-ai-ssrf-guard.test.ts` (22/22). tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.558.0) — an empty-string-tenant custom parser would parse EVERY tenant's log stream.** An adversarial multi-tenant CRUD/isolation audit (every parser/rule/config CREATE/UPDATE/DELETE handler confirmed tenant-scoped; no cross-tenant write IDOR) found that `tryCustomParsers` applies the global bucket to all tenants and `refreshCustomParsers` routed any *falsy* tenantId there via `if (p.tenantId)` — so a `tenant_id=''` row (malformed, but falsy) would parse every tenant's stream, the same hazard correlation rules were hardened against. Not user-exploitable (create forces a concrete tenant; the FK makes `''` hard to reach) — a defense-in-depth parity gap. Fixed by excluding only the empty-string case (`if (p.tenantId === "") continue;`), keeping the intentional NULL-tenant global parser. `tests/custom-parser-empty-tenant-isolation.test.ts` (6/6, live DB) drives the real engine. tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.557.0) — federated peer API-key decryption failed open on GCM tamper, falling back to a broken XOR "cipher".** An adversarial crypto/secrets audit (field encryption, cold-tier envelope+KEK, secure-backup PBKDF2, MFA/backup codes, all AES-256-GCM sites with random IVs + verified tags confirmed sound) found that `decryptApiKey` caught the GCM auth-tag failure and fell through to a repeating-key XOR that always returns a value — so a tampered ciphertext was never rejected (AEAD guarantee nullified), and legacy XOR-stored peer keys had no confidentiality against a DB read. Fixed by tagging GCM blobs with a 4-byte magic so decrypt identifies them unambiguously and any auth-tag failure THROWS (no fallback); legacy rows stay readable for migration. `tests/federated-apikey-crypto-failopen.test.ts` (8/8) proves tampered ciphertext/IV/tag and wrong key all throw. tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.556.0) — report export bypassed granular API-key read scopes (a read:analytics key could exfiltrate raw logs/offenses).** An adversarial file-download/export audit (cross-tenant IDOR, path traversal, inline stored-XSS all confirmed guarded) found that `GET /api/reports/:id/download` materializes up to 5000 raw offenses/alerts/security-logs/IOCs (by report type) but was gated only by the coarse `/api/reports` read-floor (`read:analytics`). So an API key scoped only `read:analytics` — correctly 403'd on `/api/logs` and `/api/offenses` — could pull those tables via a report id (a confused-deputy exfiltration). Fixed by requiring the matching granular read scope (`read:offenses`/`read:alerts`/`read:logs`/`read:ioc`) for API-key auth before materializing; session/role auth unaffected. `tests/report-export-scope-enforcement.test.ts` (29/29) uses the real scope functions to prove the bypass and its closure. tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.555.0) — SOC analyst score/counter updates were a non-atomic read-modify-write, so concurrent actions were silently lost.** An adversarial concurrency/TOCTOU audit (SOAR dedup+cooldown advisory locks, offense ON CONFLICT + advisory-locked create, poller cursor-gate, FOR UPDATE SKIP LOCKED drains all confirmed sound) found that `POST /api/soc-metrics/record` recomputed every counter as an absolute value from the row it read and wrote it back with a blind `.set()` — no lock. Two concurrent record calls for the same analyst both read the same start value and the second clobbered the first, so N actions landed as 1 (the codebase's other counters already use atomic SQL increments). Fixed by re-reading the row `.for("update")` inside a `db.transaction` so concurrent calls serialize. `tests/gamification-score-lost-update.test.ts` proves it with a deterministic two-client interleaving on the real table (no-lock → 10 lost, FOR UPDATE → 20 kept). tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.554.0) — compliance-report schedules permanently drifted their anchor day ("last day of month" collapsed to the 28th forever).** An adversarial retention/date-arithmetic audit (retention purge, tiering, epoch parsing, TTLs all confirmed unit-correct) found that the compliance scheduler's `addMonthsUTC` re-derived the day from the previous, already-clamped run, so once February clamped a day-31 schedule to the 28th it stayed on the 28th every month after (`Jan 31 → Feb 28 → Mar 28 …` instead of `→ Mar 31 → Apr 30 …`), firing 2-3 days early and drifting out of its window. The schema already had the intended anchor in `schedule_day_of_month` but the scheduler ignored it. Fixed by threading the anchor through the month arithmetic and reading `schedule_day_of_month` in sweep/backfill, so February clamps to 28 but March re-expands to 31 (NULL anchor keeps legacy behavior; no migration). `tests/compliance-schedule-anchor-drift.test.ts` (21/21) walks a full year incl. a leap February. tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.553.0) — login account-lockout leaked a password-confirmation oracle and gave no cross-IP brute-force throttle.** An adversarial rate-limit/brute-force/lockout audit (all limiters, coverage, DB-atomic lockout, MFA throttling confirmed correct) found that on `/api/auth/login` the `lockedUntil` gate ran *after* `verifyPassword` (to close an enumeration oracle), so a **correct** guess against a **locked** account returned a distinct "Account locked" while wrong guesses returned the generic 401 — and wrong guesses were still processed during the lock. A multi-IP attacker beating the per-IP limiter could thus guess unlimited candidates during a lock window *and* get confirmation of the correct one, so the lockout provided no throttle and leaked the password. Fixed by enforcing the lock *before* verify and returning the **same** generic 401 (+ timing-equalizing bcrypt) for correct and wrong passwords — closing the oracle, restoring the cross-IP throttle, and keeping enumeration closed. `tests/auth-login-hardening.test.ts` (22/22) asserts a locked account is identical for correct vs wrong passwords. tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.552.0) — a non-numeric `?limit` on the UEBA user-profiles list returned a 500 (NaN poisoned the SQL LIMIT).** An adversarial pagination/limit/offset audit across ~40 REST list endpoints (all confirmed to clamp their upper bound and NaN-guard `limit`) found one outlier: the UEBA user-profiles handler's `|| "500"` fallback sat *before* `parseInt`, so `?limit=abc` gave `parseInt("abc")` → `NaN`, which flowed into Drizzle `.limit(NaN)` → Postgres `invalid input syntax for type bigint: "NaN"`, turning a malformed request into a 500 (the sibling `offset` line already guarded with `|| 0`). Fixed by adding the matching `|| 500` NaN fallback so `limit` stays within `[1, 2000]` for any input. `tests/ueba-profiles-limit-nan.test.ts` (21/21) extracts the real expression from source and evaluates it against hostile inputs; reverting reproduces the NaN. tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.551.0) — the Go firehose and Node pipeline normalized log level differently, so severity was non-deterministic.** An adversarial audit of the 500K-EPS Go firehose vs the Node pipeline (PAN-OS/CEF/LEEF/PRI leveling all confirmed in parity) found the two hand-maintained `normalizeLevel` token sets had drifted: FortiGate `level=notification` (syslog sev 5) → `warn` in Node but `info` in Go, and `level=panic` → `error` in Go but `info` in Node. So the *same* raw line got a different severity depending on which lane ingested it, and any `level >= warn` gate fired non-deterministically — and the parity harness only diffed identity fields, so CI was blind to it. Fixed by putting the token sets in lockstep (`notification`→warn in Go, `panic`→error in Node). `tests/loglevel-go-node-parity.test.ts` (23/23) extracts both classifiers from source and asserts they agree over the level vocabulary, closing the harness gap. Go build OK; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.550.0) — scheduled-report cron accepted sub-minute cadence (mail-bomb / DB-load DoS).** An adversarial scheduler/cron audit (retention/tiering/poller jobs all confirmed per-tenant-scoped, atomically claimed, interval-clamped) found that `validateCronExpression` checked cron *syntax* only, so an analyst could set `* * * * *` (every minute) or the 6-field `* * * * * *` (every second) on a report that scans the tenant, renders a PDF, persists an artifact, and emails up to 50 recipients on every fire — a mail-bomb/DB-load DoS that also defeats the 50s cross-replica dedup CAS. Fixed by adding a cadence floor: require a 5-field expression with a fixed minute (reject 6-field and any `*`/`*/N` minute), so a report fires at most a few times an hour; `scheduleReport` gates registration on the floored validator so a stored sub-hourly row can't register a runaway cron. `tests/report-cron-cadence-floor.test.ts` (15/15); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.549.0) — the file-upload/log AI paths persisted raw model output and drove offense creation off it.** An adversarial AI/LLM-integration audit (logGate, aiStreamClassifier, agenticAI all confirmed to validate/gate correctly) found that the three upload/log AI consumers in `routes.ts` fed the *raw* model object into `createAiInsight` and the offense decision — unlike the realtime pipeline, which clamps via `normalizeAiThreat` first. Since model output is influenced by attacker-writable log/file content, an injected `threatScore:"9999"` blew past any tenant `autoOffenseThreshold` (defeating offense suppression), and out-of-enum severities + unbounded/control-char title/description/tags were persisted verbatim into `ai_insights`/`offenses` and reached the UI and alert emails. Fixed by wiring the same `normalizeAiThreat` boundary into all three consumers (severity→enum, threatScore→[0,10], control-chars stripped, lengths capped). `tests/upload-ai-threat-clamp.test.ts` (13/13); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.548.0) — cold-tier reads SKIPPED every S3/GCS/MinIO-backed object, returning zero rows silently (backlog #178).** `searchColdTier` resolved each candidate ref to a *local* path and skipped any ref on a remote backend with a `remote read not wired ... yet` warning. Object storage is the normal production posture for a cold tier, so on those installs **every investigation read of the cold window returned zero rows from those objects** — no error, no partial-result warning, just "no results"; the bytes were written fine and were re-hydratable by the tiering engine, only the *query* path couldn't see them. Fixed by reading through the path that already exists: `LogStorageService.getRawObject`, the same per-backend reader the tiering engine's restore uses. A remote ref is downloaded, staged into the **existing per-query tmp lifecycle**, and handed to the same Parquet/NDJSON decoders; the bucket cache widened from `basePath` to the whole row (backend/endpoint/credentials). **Encryption is preserved** — an encrypted remote object is decrypted from its *downloaded bytes* with the same AAD binding and envelope-DEK unwrap, and downloaded + decrypted blobs share one tmp lifecycle wiped in `finally`. Added beyond the filed scope: **bloom pruning now runs BEFORE the fetch** (a ruled-out object is never downloaded), a per-query cap **`COLD_REMOTE_MAX_FILES`** (default 200) whose truncation is logged loudly and reported as `remoteTruncated`, per-object failures counted (`remoteFilesFailed`) rather than silently read as empty, and `remoteBytesFetched` tracked separately so the staged tmp copy isn't double-counted in `bytesRead`. New `tests/cold-tier-remote-read.test.ts` **20/20** (tmp staging incl. traversal-shaped-key defense, plus wiring for every element); tsc clean; smoke 13,882/0; sibling cold-tier suites unchanged. **Not runtime-proven:** the live S3/GCS round-trip needs real object storage + a DB, neither available here — verified by contract/wiring. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.547.0) — the note-attachment upload allowlist was non-functional (MIME/extension combined with OR).** An adversarial audit of every file-upload/import path confirmed they're systematically hardened (no zip-slip/traversal, no XXE, imports override tenantId from the session) and found one broken control: the note-attachment `fileFilter` combined its MIME allowlist and extension allowlist with `||`, while the sibling `upload` config uses `&&`. Both fields are attacker-controlled multipart labels, so the OR let a part declaring `image/png` carry any extension (`payload.html`) — the file was stored and later served with the attacker-declared Content-Type (stored-XSS already neutralized by `Content-Disposition: attachment` + `nosniff`, so residual harm is the defeated type policy). Fixed `||` → `&&`. `tests/attachment-filefilter-and.test.ts` (3/3); tsc clean; security gate 1,207/1. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.546.0) — a long-range ExQL `tail N` returned the N NEWEST rows, i.e. exactly `head N` (backlog #175).** `head` and `tail` select from opposite ends of a result. The single-tier path was fixed earlier, but once a query fans out to the **ClickHouse / cold-Parquet** tiers the merge path took over — and it was head-oriented end to end: every tier was *read* newest-first and all three tier merges kept `.slice(0, N)`. So `logs last 90d | tail 20` silently returned the same 20 rows as `head 20` — the case a `tail` is most often asked for, since the oldest rows are exactly what lives in the historical tiers, and it failed with no error or partial-result warning. Fixed in **both** halves, because either alone is insufficient: (1) each tier is now **read** from the tail-side end — ClickHouse's `orderDir` flips for a tail (`tierReadsOldestFirst`, an XOR with the display direction so `tail` + `sort … asc` flips back), and `searchColdTier` gained an `order` input that walks partitions **ascending** so a limit-truncated cold scan reaches the genuinely-oldest files; (2) all three merge sites cut the **tail-side** N via `sliceTierEnd`. The cold fetch *gate* was inverted too (`requestedLimit - rows.length > 0` assumes the merged rows win — true for `head`, false for `tail`), so tail mode always consults cold for the full N. Byte-for-byte no-op for head/default/`sort`. New `tests/exql-tail-fanout.test.ts` **20/20** (both helpers across every head/tail × asc/desc case, an end-to-end two-tier `tail 3` → the 3 oldest, and a guard proving a *cut-only* fix still returns the wrong rows); tsc clean; smoke 13,882/0. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.545.0) — multi-recipient alert emails disclosed every recipient's address to the others.** An adversarial audit of the notification delivery subsystem (routing, dedup, rate-cap, severity-threshold all confirmed correct and tenant-scoped) found one privacy defect: `sendEmailNotification` — the sender for both alert-delivery paths — passed a multi-recipient distribution list straight to SendGrid as `to:`, so the visible To header listed every recipient (an external MSSP analyst and every SOC member saw each other's addresses on every alert). Both sibling senders (maintenance alerts, scheduled reports) already BCC a >1-recipient list; the alert path never did. Fixed by mirroring them: >1 recipient → `{ to: <neutral From>, bcc: recipients }`; a single recipient stays in To. `tests/email-notification-bcc.test.ts` (7/7); tsc clean; security gate 1,207/1. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.544.0) — deleting a case now leaves a durable chain-of-custody audit record.** An adversarial audit of the case-management/evidence/forensic-bundle subsystem confirmed it's well-hardened (no cross-tenant IDOR, forensic bundles signed + `timingSafeEqual`-verified, FKs tenant-validated) and found one accountability gap: `DELETE /api/cases/:id` hard-deletes the case plus *all* its evidence and the *entire* chain-of-custody timeline, yet — unlike every sibling delete (offense/alert/ioc/user) — emitted no domain audit event, so the destroyed forensic material left only a generic "DELETE 200" line. Added `SecurityEvents.CASE_DELETED` (durable → queryable `security_audit_events`), emitted with the evidence + activity counts destroyed (computed from the real deletes via `.returning()`). Accountability only — the authz tier and hard-delete semantics are deliberately unchanged (product decisions). `tests/case-delete-audit.test.ts` (7/7); tsc clean; security gate 1,207/1. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.543.0) — EDR collector `extraConfig` secrets were masked in responses but stored in cleartext at rest.** An adversarial cloud/EDR-collector audit (cursor/dedup, tenant-binding, and the cloud `pollCredentials` merge all confirmed sound) found a secrets-at-rest gap: the `extraConfig` at-rest **encryption** regex was a strict subset of the response **masking** regex, so `private_key`/`private-key` (canonical GCP/PKCS8 field), `api_key`/`apiKey`, `passphrase`, `credential`, and `access_key` were shown as `"***"` in every response — so the operator believed they were protected — but written to `edr_collectors.extra_config` in cleartext, exposed to every DB reader/replica/backup. Fixed with one **shared** `EXTRA_CONFIG_SECRET_KEY_RE` used by both `encryptExtraConfig` and the response mask, so they can't drift again; `decryptExtraConfig` decrypts by value, so a round-trip re-encrypts existing cleartext going forward. `tests/edr-extraconfig-encryption.test.ts` (42/42); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.542.0) — OTLP detection egress is now observable on `/metrics`.** The exporter's retry (2.529.0) + restart-durable spool (2.539.0) produced health stats but nothing exposed them, so an operator relying on OTLP egress had no way to alert on "detections being lost from egress." `server/routes/metrics.ts` now emits an `exsiem_otlp_export_*` block (behind the existing `METRICS_ENABLED`/`METRICS_TOKEN` gate): the SLO series **`exsiem_otlp_export_dropped_total{reason="delivery"|"overflow"}`** (delivery = undeliverable after retries exhausted, target 0), plus `_delivered_total`/`_failures_total`/`_retry_scheduled_total` counters and `_queued`/`_retrying`/`_spool_active`/`_active`/`_destinations` gauges. A rising `retrying` with `spool_active=1` means a collector is down but the batches are safely queued/durable (recoverable), which distinguishes an outage from actual loss. No exporter behaviour change — purely reads `getOtlpExportStats()`; series exist (zeros) even when unconfigured so alerts can bind. `tests/otlp-export-metrics.test.ts` (10/10, wired into CI); tsc clean; smoke 13,882/0. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.541.0) — offense/compliance report exports silently dropped in-period incidents.** An adversarial audit of the reporting path (compliance evidence tenant-scoped + fail-closed, MTTR excludes reopened items, CSV formula-injection defanged — all confirmed sound) found one correctness defect: the offense branch of the report download fetched `getOffenses()` — the 500 most-recently-*updated* offenses — and *then* JS-filtered by `firstSeen`. So for a tenant with >500 offenses (or one whose recent bulk updates bumped old offenses' `last_updated` into the top 500), in-period incidents fell outside the fetched page and vanished — a monthly/compliance report rendered "0 incidents" for a period that had them, while the sibling alert branch windowed correctly in SQL. Fixed by windowing offenses on `first_seen` in SQL (ordered by `first_seen DESC`, capped 5000), mirroring the alert branch. **Proven live against Postgres**: 501 recent out-of-period offenses + 3 in-period-with-old-`last_updated` → old approach returns 0, new SQL window returns all 3. `tests/report-offense-window.test.ts` (3/3, db-simulation CI job); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.540.0) — SSE live streams never re-validated the session, so revocation/deactivation was bypassed.** An adversarial audit of the real-time channel confirmed the WebSocket path is well-hardened (tenant-scoped broadcasts, authenticated+Origin-checked upgrade, `revalidateSession` on the heartbeat) and found one SSE gap: an SSE stream authenticates once at connect, so `GET /api/logs/live` (the full tenant log tail) and `GET /api/stream/threat-map` streamed live tenant data for the connection's life — a logged-out/deactivated/session-revoked user kept receiving it until they closed the tab, defeating the session-revocation and account-deactivation containment actions (both delete the `sessions` rows). Fixed with `withSseSessionCheck`, which re-reads the backing session on the existing heartbeat/interval and drops the stream when it's gone / no longer authenticated / the user changed, failing *open* on a transient store blip — the SSE analog of the WS guard. Session id/store come from `req.sessionID`/`req.sessionStore` (server-side), never client input; stale exposure is bounded to one interval. `tests/sse-session-revalidation.test.ts` (14/14); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.539.0) — OTLP egress: restart-durable spool.** The retry queue (2.529.0) recovers from a *transient* collector outage but is in-memory — a process restart *during* an outage lost every pending batch. With **`OTLP_EXPORT_SPOOL_DIR`** set, each pending retry batch is now mirrored to a file (one per batch, tmp-file + atomic rename) and **replayed into the retry queue on the next startup**; the file is removed on delivery/exhaustion. `nextAt` is absolute wall-clock ms, so a batch whose backoff elapsed during downtime is immediately due on restart. **No secrets on disk:** the spool stores the batch + routing metadata but **never the destination's auth headers** — those are rehydrated from the live destination *by id* at send time, so nothing sensitive is persisted and a **rotated token is picked up automatically**; if the destination is gone at replay, the orphaned batch is dropped + counted. Files are `0600` in a `0700` dir; a corrupt file is skipped on boot. Honoured only when retry is on; shares the `MAX_QUEUE` bound; stats gain `spoolActive`. `tests/otlp-exporter.test.ts` **36/36** (in-memory `SpoolStore`, simulated restart, rotated-header rehydration, orphan-drop); tsc clean; smoke 13,882/0. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.538.0) — the syslog multiline start-pattern was the one regex-compile path skipping the ReDoS guard.** An adversarial DoS audit confirmed the request surface is bounded (universal `Math.min`/zod `.max()` limit clamps, `isSafeRegex` on every server-side regex sink, 10 MB body cap, bulk caps) and found one latent hot-path gap: a Log Source's `multiline.startPattern` is compiled with `new RegExp(...)` and tested against *every incoming syslog line*, but skipped the `isSafeRegex` guard every sibling uses, so a catastrophic-backtracking pattern would stall the receiver. Not reachable via the API today (the source schemas strip `parserConfig.multiline`), but now gated as defense-in-depth: an unsafe or uncompilable pattern falls back to the safe built-in start heuristic. `tests/syslog-multiline-redos.test.ts` (8/8); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.537.0) — the SOAR dry-run preview was the one read route that didn't redact step secrets.** An adversarial audit of the SOAR execution engine confirmed it's well-hardened (SSRF-pinned outbound sinks with no raw `fetch`, `execFile` not shell, `{{…}}` string interpolation with no `eval`, tenant-scoped executor writes, a correct fail-closed condition DSL, secrets encrypted at rest + redacted on reads) and found one defense-in-depth residual: every route that emits a step's `actionConfig` masks secret-keyed fields via `redactActionConfigSecrets` (create/update/list), but the dry-run preview (`POST /api/soar/playbooks/:id/test`) returned the resolved config unredacted. Secrets are ciphertext at rest so nothing leaked in cleartext, but it was the lone gap in the "every emitted actionConfig is redacted" invariant. Fixed by wrapping the returned config in `redactActionConfigSecrets` (unresolved-template detection still uses the raw copy, so preview accuracy is unchanged). `tests/soar-dryrun-redaction.test.ts` (8/8); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.536.0) — an ExQL hunt like `message in 4624,4625` silently returned zero rows.** An adversarial audit of the search/query/parser layer confirmed it's solid on injection and tenant-isolation (parameterized SQL/ClickHouse, tenant predicate on every branch, field/column allowlists) and found one query-correctness defect: in the ExQL `in` operator, an all-numeric short-circuit ran *before* the free-text `message` substring branch, so `message in 4624,4625` compiled to `message IN ('4624','4625')` — exact equality against a whole log line, which can never hit → 0 rows, no error. A realistic hunt for Windows Event IDs or ports named in raw text silently returned nothing, so the search looked clean while it was broken (a detection-evasion false negative). Fixed by guarding the numeric short-circuit with `validField !== "message"` so `message` always substring-matches (tsvector/ILIKE); real numeric columns like `port` still use the exact integer IN. **Proven live against Postgres**: `message in 4624,4625,4634` now matches the 3 lines mentioning those IDs (pre-fix: 0), while `port in 22,3389` still exact-matches. `tests/exql-in-message-numeric.test.ts` (5/5, db-simulation CI job); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.535.0) — DNS-rebinding TOCTOU SSRF in the integration "test connection" route.** An adversarial SSRF audit confirmed the outbound guard and every notification/poller/feed sender are solid (they pre-check *and* deliver through the IP-pinning `safeFetchJson`/`guardedFetch`), and found one caller that broke the pattern: the connector test-connection route validated a tenant-supplied URL with a one-shot pre-flight DNS check, then issued the real request with Node's *global* `fetch`, which re-resolves at connect time. A low-TTL name could pass the pre-check with a public IP and rebind to `169.254.169.254` (cloud metadata) / `10.x` / `127.0.0.1` for the actual request — a blind SSRF giving an internal reachability/status oracle. Fixed by routing through `guardedFetch`, whose resolver *is* the socket's lookup, so the connected IP is the checked IP (private/loopback/metadata refused, incl. IPv4-mapped IPv6; no redirect followed internally) — the same TOCTOU-closed path the sibling senders use. `tests/ssrf-test-connection-rebind.test.ts` (10/10); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.534.0) — an API key scoped for one thing could still read SOAR playbooks and the security/audit trail.** An adversarial audit of the auth/session/API-key/MFA surface confirmed the primary auth is well-hardened (constant-time secret compares, CSPRNG tokens, hashed API keys, replay-protected MFA, session regeneration on every privilege transition) and found one remaining confused-deputy gap of the same class as 2.532.0: the API-key read-scope floor (`keyAllowsReadToPath`) gates sensitive namespaces but *defaults allow* for anything unmapped, and `/api/soar/playbooks` (definitions embed connector endpoints + auth tokens + script bodies) and the `/api/security` audit surface (audit-events/login-events/sessions/lockouts) were unmapped. So a key scoped `read:logs` was refused `/api/audit` yet returned 200 for the SOAR and security-audit surfaces. Fixed by mapping `/api/soar`+`/api/playbooks` to `read:soar`/`manage:soar` and extending the audit rule to `/api/security`+`/api/audit-events`; the `pre+'/'` prefix guard keeps `/api/security-logs` (raw log data) under `read:logs`. `tests/apikey-read-floor-soar-audit.test.ts` (27/27); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.533.0) — a "deleted" secure backup could physically persist on disk: false erasure attestation, fixed.** An adversarial retention/deletion audit confirmed the storage-tiering purge path is sound (object erased before the DB reference is dropped, gated on the bytes being gone) and surfaced one conditional deletion-integrity defect: a *secure* backup holds plaintext offenses/alerts/logs/audit/user records (only credential fields are encrypted), and `deleteSecureBackup` did `try { unlink } catch {}` then deleted the `backup_records` row (the only reference) unconditionally and returned `true`. So on any non-`ENOENT` unlink failure (`EACCES`/`EIO`/`EPERM`/read-only mount) the plaintext-PII file survived, *orphaned* — invisible to history, unreachable by any later cleanup — while the operator was told the backup (e.g. a right-to-erasure request) was erased. Fixed by erasing the bytes first and gating the row delete on the file actually being gone (`ENOENT` = already-deleted; any other error retains the row and returns `false`), the same truthful object-then-reference ordering the tiering purge uses. **Proven live against Postgres**: an un-unlinkable path now returns `false` and keeps the record + history entry (pre-fix it faked success). `tests/secure-backup-delete-honesty.test.ts` (6/6, db-simulation CI job); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.532.0) — SOC bulk-export routes bypassed the read scope their list-read siblings enforce.** An adversarial audit of the data-egress paths found the tenant-isolation model itself clean (no IDOR, no dropped tenant predicate; every `body.tenantId`/`query.tenantId` override is `isSuperAdmin`-gated) but surfaced one within-tenant scope-enforcement gap: `requireScope(...)` (enforced only for API-key auth) gates the list reads — `GET /api/iocs` needs `read:ioc`, `GET /api/offenses` needs `read:offenses` — but `GET /iocs/export` (dumps up to 100k active IOCs) and `GET /offenses/:id/export` were mounted with only `isAuthenticated` + `enforceTenantIsolation`. So a key scoped *without* the read scope was refused by `/api/iocs` (403) yet could still dump the tenant's whole IOC set via export — a silent bypass on the highest-volume egress path. (Correctly tenant-scoped, so an authorization gap, not a cross-tenant leak.) Fixed by gating both export routes on the same scope as their read siblings. `tests/export-scope-gate.test.ts` (7/7); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.531.0) — IOC-match alerts double-fired for one IPv6 indicator; dedup now keys on the canonical indicator, not the log spelling.** An adversarial detection-runtime audit found `fireIocAlert` (`server/realtimePipeline.ts`) built its dedup fingerprint from `hitValue` — the address as it appeared in the *log* — while the matcher indexes an IPv6 indicator under *every* canonical variant (compressed and expanded). So two logs spelling the same address differently (a firewall's `2001:db8::1` vs an app's `2001:db8:0:0:0:0:0:1`) both matched the one indicator but hashed to *different* fingerprints in the same window, defeated the `ON CONFLICT` dedup, and double-fired one hit as two alerts. Fixed by keying the fingerprint on `matchedIoc.value` (the row's single lowercased spelling) — the same canonical value the adjacent `detection_count` UPDATE already uses, with a comment spelling out this exact IPv6 divergence; the fix simply hadn't reached the fingerprint. **Proven live against Postgres:** the two-variant case now yields ONE alert with `duplicate_count=2` (reverting the fix reproduces the two-row double-fire). `tests/ioc-dedup-ipv6-variant.test.ts` (3/3, db-simulation CI job); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.530.0) — opt-in per-destination circuit breaker for notification delivery.** Follow-up to the outbound-integration audit (2.519.0): every notification sender already has a request timeout, but a persistently-down endpoint still gets re-hit on *every* alert and eats the full timeout each time. New shared `server/lib/circuitBreaker.ts` — `N` consecutive failures **open** the breaker (calls skipped instantly), a cooldown later a single **half-open** probe **closes** it (recovered) or **re-opens** it (still down). `sendNotificationToAllIntegrations` wraps its per-connector dispatch keyed by `connector.id`, so a dead third party stops dragging down every alert's latency; `exsiem_outbound_breakers{state="open|half_open"}` on `/metrics` makes a tripped endpoint alertable. **Opt-in, default OFF** (`OUTBOUND_BREAKER_ENABLED`) — byte-for-byte no-op until enabled, because a breaker that wrongly opens must never silence alerting without an explicit choice. The breaker is deterministic (every method takes `now`), so `tests/circuit-breaker.test.ts` (28/28) drives the full trip/probe/close state machine on a virtual clock; tsc clean; security gate 1,190/1,190. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.529.0) — OTLP egress: in-process retry with exponential backoff.** The exporter (2.525.0–2.528.0) was fire-and-forget — a batch whose delivery failed (collector down, blip, non-2xx) was dropped and counted, no retry, so a brief collector restart lost detections. Now a failed batch (non-2xx **or** thrown) is re-queued with an attempt count + not-before time; `flushOtlpExport()` flushes buffers then processes retries whose backoff has elapsed. Backoff is exponential — `retryBaseMs·2^(attempt-1)`, capped at 60s — and a batch drops + counts only after `OTLP_EXPORT_RETRY_MAX` (default 5; `0` disables) retries. The retry queue shares the exporter's `MAX_QUEUE` bound, so a down collector can't grow memory. Config: `OTLP_EXPORT_RETRY_MAX`, `OTLP_EXPORT_RETRY_BASE_MS` (default 2000); stats gain `retryScheduled` + `retrying`. `tests/otlp-exporter.test.ts` **26/26** (injectable clock for deterministic backoff timing); tsc clean; smoke 13,882/0. See [CHANGELOG.md](CHANGELOG.md).
>
> **Earlier (2.528.0) — client UI for OTLP drains.** The per-tenant OTLP drains (2.526.0) were API-only; this adds the admin surface. **Settings → Data Export** gains an **OTLP Drains** tab beside Webhooks and Splunk HEC (`client/src/pages/data-export.tsx`): a table (name, endpoint, min-severity, auth-set indicator, enable toggle, test + delete) and an **Add OTLP Drain** dialog — name, OTLP logs endpoint, optional JSON **headers** (validated client-side; "stored encrypted, never shown again"), and a **minimum-severity** selector. Uses the existing `/api/data-export/otlp` CRUD + `/:id/test` routes; the test button reports the collector's status + latency. No server change; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Earlier (2.524.0) — OTLP/gRPC health check + reflection.** The gRPC endpoint (`:4317`) now also serves the two standard gRPC infrastructure services that make it deployable and discoverable — still hand-rolled on Node `http2`, **no `@grpc/grpc-js`**. **`grpc.health.v1.Health/Check`** answers `SERVING` (no auth) so k8s liveness/readiness probes and gRPC load balancers can health-check `:4317`. **`grpc.reflection.v1.ServerReflection`** answers `list_services` (also `v1alpha`), so `grpcurl -plaintext host:4317 list` enumerates the OTLP + health + reflection services without a local `.proto`; file-descriptor lookups (`grpcurl describe`) return a clean `UNIMPLEMENTED` (collectors don't need them). `tests/otlp-grpc.test.ts` now **16/16** (health → SERVING, reflection list, error path); tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Earlier (2.523.0) — OTLP/gRPC receiver on `:4317`, the last piece of native OTEL ingest (increment 4 of N — feature complete).** The OTLP work so far covered OTLP/**HTTP** (JSON + protobuf, on the server and embedded in the agent); a real OTel SDK or Collector using the `otlp` (gRPC) exporter, though, speaks **gRPC** — HTTP/2 framing over the *same* protobuf messages. This adds the gRPC listener so those exporters work with no config translation. **License-clean, dependency-free:** `server/otlpGrpc.ts` implements the gRPC unary wire contract directly on Node's built-in `http2` — **no `@grpc/grpc-js`** (Apache-2.0, FSF-incompatible with this project's GPL-2.0-only license). It serves `LogsService`/`MetricsService`/`TraceService` `Export`, reads the length-prefixed frame (`[flag][uint32 len][protobuf]`, gzip-aware), and **reuses the existing decoders, flatteners, and the same `processIngestedLogs` path as the HTTP `/v1/*` routes** — so gRPC ingest is byte-for-byte equivalent. Responses follow the gRPC convention (HTTP 200 always; real status in the `grpc-status` trailer; body = empty `Export*ServiceResponse` for full success or `partial_success{ rejected_*, error_message }` on noise-filter drops). **Same auth + caps:** Bearer agent token or `x-api-key` as gRPC metadata (no anonymous ingest), 10k-record + 16 MB caps, and the full status mapping (UNAUTHENTICATED 16 / INVALID_ARGUMENT 3 / RESOURCE_EXHAUSTED 8 / UNIMPLEMENTED 12 / INTERNAL 13). **Opt-in + safe:** off by default (`ENABLE_OTLP_GRPC=true`; `OTLP_GRPC_PORT` 4317, `OTLP_GRPC_BIND` 0.0.0.0, `OTLP_GRPC_MAX_BODY_MB` 16); binds **h2c** behind a TLS-terminating proxy (exporter `tls.insecure: true` or terminate upstream); `reusePort` for cluster workers. New `tests/otlp-grpc.test.ts` (**13/13**, real `http2` client) proves framing/trailers, auth, partial-success, method routing, and error-status mapping. `otlp-ingest` 23/23, `otlp-agent-parity` 21/21, tsc clean, smoke 13,882/0. **OTLP is now feature-complete** — logs+metrics+traces, JSON+protobuf, over HTTP (server + embedded agent) **and** gRPC. See [CHANGELOG.md](CHANGELOG.md).
>
> **Earlier (2.522.0) — embedded OTLP/HTTP receiver in the ExSIEM endpoint agent (Elastic-Agent-style OTEL ingest, increment 3 of N).** The prior increments added the **server-side** OTLP receivers; this one fulfills the other half of the original request — *"…and into our ExSIEM agent"* — by turning the endpoint agent into a **local OTLP collector**, the way Elastic Agent embeds an OTEL receiver. Point any OTel SDK or `otlphttp` exporter at `http://<agent-host>:4318/v1/{logs,metrics,traces}` (`/api/v1/*` and `/api/otlp/v1/*` prefixes accepted too) and native OpenTelemetry reaches ExSIEM with **no extra sidecar**. The new `agent/exsiem-otlp.js` is a self-contained CommonJS receiver (only Node's `http`, no dependency) that accepts **both** `application/json` and `application/x-protobuf`/`protobuf`/`octet-stream` (the OTel exporter default) and answers with the matching `Export*ServiceResponse`. Each flattened record flows through the **same** path as the agent's syslog forwarder — `enqueue()` → in-memory queue → disk spool → `POST /api/agents/logs` — so OTLP telemetry inherits the agent's **offline buffering + at-least-once delivery + edge log-pipeline** for free; OTLP log lines are also fed to local detection (parity with the syslog listener), and the record's event-time is preserved in `metadata.otlpTimestamp`. The agent can't import the server's TS/ESM OTLP code, so the protobuf reader + flatteners are **ported byte-for-byte** and pinned to the server copy by a new parity test (`tests/otlp-agent-parity.test.ts`, **21/21**): identical JSON-flatten output across logs/metrics/traces and identical protobuf-decode output, so drift fails CI. **Safe by default:** `ENABLE_OTLP` is off; when on it binds **loopback** (`OTLP_BIND`, non-loopback is warned at boot), `OTLP_PORT=4318`, `OTLP_MAX_BODY_MB=16` (larger → 413); POST-only (else 405), two media-type families (else 415), `/v1/<signal>` shape (else 404), clean 400 on a malformed/truncated body (every protobuf read is bounds-checked). All four keys hot-reload the listener in place; the capability advertises as `otlp-receiver`. Server `otlp-ingest` still 23/23. **Scope note:** the last piece — an **OTLP/gRPC** endpoint (`:4317`) — follows as its own verified increment. See [CHANGELOG.md](CHANGELOG.md).
>
> **Earlier (2.520.0–2.521.0) — OTLP/HTTP receivers: metrics + traces, then protobuf (increments 1–2 of N).** 2.520.0 expanded native OpenTelemetry ingest from logs-only to **metrics** and **traces** over OTLP/HTTP JSON (`/v1/metrics`, `/v1/traces` + aliases), flattening every signal into the same ingest→gate→correlate→AI pipeline (each metric data point and span becomes a searchable entry; `aggregationTemporality`/`isMonotonic` and `traceId`/`spanId`/`kind`/`durationMs` preserved; a span-duration rounding bug fixed via BigInt). 2.521.0 then made all three endpoints accept **protobuf** (the OTel exporter default) via a **license-clean, dependency-free** decoder (`server/otlpProtobuf.ts`, written from the OTLP wire spec — no `@grpc`/no Apache `opentelemetry-proto`), verified byte-for-byte against the official `@opentelemetry/otlp-transformer` as a dev-only oracle. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.519.0) — outbound-integration resilience audit: every external call is now bounded by a timeout.** A full audit of every outbound network call in the server (all notification webhooks, cloud/EDR pollers, threat-intel feeds, log forwarders, AI inference, SSO, object storage) confirmed that **all notification webhooks and cloud pollers already carry per-request timeouts** (Slack/Teams/PagerDuty/Jira/ServiceNow/Twilio/Splunk-HEC via `safeFetchJson` 10–30s; EDR/cloud pollers via `AbortSignal.timeout`; AI paths add circuit breakers on top). It surfaced exactly **one** call with no timeout at all: `server/objectStorage.ts` `signObjectURL` — the control-plane call behind every upload/download/delete — was a bare `fetch()` with no `signal`. The default target is the local sidecar, but `OBJECT_STORAGE_ENDPOINT` is env-overridable to a remote host, so a stalled endpoint would hang the request (and its socket) forever. Now it carries a finite `AbortSignal.timeout` (`OBJECT_STORAGE_TIMEOUT_MS`, default 15s, `0` disables) — a stuck endpoint fails fast into a clear error instead of pinning a socket. With this, **every** server outbound call is bounded. `tests/object-storage-timeout.test.ts` (3/3); tsc clean; security gate 1,190/1,190. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.518.0) — supervision advisory: ExSIEM now warns at boot when a single-process production run has no one to restart it.** The in-process self-healing harness (crash-respawn, heap-recycle, hung-worker watchdog) lives in the cluster *primary* and only exists when `CLUSTER_WORKERS>1`. A single-process run has no supervisor at all — a fatal crash exits the one process and nothing brings it back — so self-healing then depends entirely on an *external* supervisor. A bare `node dist/index.js` in production with no supervisor turns any crash into silent permanent downtime, while the operator reasonably believes the platform self-heals (it does under clustering). Now a pure `assessSupervision()` detects the common supervisor signals (systemd / kubernetes / pm2 / nomad / supervisord) and, when none is present in a production single-process run, logs a loud actionable warning naming both fixes: run under a supervisor that restarts on exit (systemd `Restart=always`, k8s liveness probe + `restartPolicy: Always`, `docker run --restart=always`) **or** set `CLUSTER_WORKERS>1` so the primary supervises and respawns workers. Advisory only (never blocks startup); silence with `SUPERVISION_ADVISORY=off` once supervision is confirmed. `tests/supervision-advisory.test.ts` (21/21); tsc clean; security gate 1,190/1,190. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.517.0) — crash-time ingest durability: a fatal crash now drains the un-flushed ingest tail to the spool instead of losing it.** The durable ingest spool (`INGEST_SPOOL_ENABLED`) already made a *graceful* shutdown zero-drop — the shutdown path drains every in-memory lane to disk. But a **fatal `uncaughtException`** exited straight to `process.exit(1)` after its recoverable-error early-return, so any batch still buffered in the four priority lanes (enqueued, not yet flushed) died with the process — the exact tail zero-drop exists to protect. Now the fatal path calls a new `spillPendingToSpoolSync()`: a guarded, **synchronous** best-effort drain (`appendFileSync`/`fsync`, so it completes before exit) that splices every lane to the durable spool and logs how many it captured, so those events **replay on the next boot** instead of being lost. It's a no-op returning `0` when the spool is disabled or nothing is pending, and never throws (a drain failure can't turn a crash into a hang). `tests/crash-drain-spool.test.ts` (5/5); tsc clean; security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.516.0) — self-healing is now OBSERVABLE: worker-recycle counters on /metrics.** The harness respawns crashed workers, recycles them before OOM, and (2.496.0) SIGKILLs a wedged one — but those were log-only, so you couldn't answer "is it firing, and how often?" without grepping logs. Each recycle is now counted by reason in the cluster primary and exposed as `exsiem_worker_recycles_total{reason="crash|heap_recycle|hang"}`, so you can graph it and alert on a rising crash/hang rate (a real bug) while `heap_recycle` is healthy background hygiene. A worker the watchdog SIGKILLs also hits the exit handler, so attribution uses a `_hangKilling` set to count it as `hang`, not double-count a crash; counts ride the existing stats-snapshot broadcast (`getWorkerRecycles()` returns a copy). `tests/self-healing-observability.test.ts` (11/11); tsc clean; security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.515.0) — HTTP resilience timeouts (more self-healing harness).** Following the hung-worker watchdog, the HTTP server set no timeouts — leaving a long-lived ingest server on Node's defaults: `keepAliveTimeout=5s` is *shorter* than a typical load balancer's ~60s idle, so the LB races to reuse a socket the server just closed → spurious 502s; and nothing bounded a slow/stuck client (slowloris) or a wedged handler holding a socket slot. Now set explicitly and configurably: `keepAliveTimeout` above the LB idle (default 65s), `headersTimeout` above keep-alive (default 66s — Node requires this ordering, enforced by computing it as `max(keepAlive+1s, env)` so an operator can't misconfigure it), and a generous `requestTimeout` (default 5min, `REQUEST_TIMEOUT_MS=0` disables) that self-heals a stuck connection without cutting off legitimate long requests (exports, backups, PDFs). `tests/http-timeouts.test.ts` (7/7) verifies the wiring and that the ordering/floor/disable invariants hold for every env combination. tsc clean; security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.513.0) — Round 372: Slack notification channels created in the UI never delivered a single alert, and their webhook URL leaked in cleartext.** The client-contract lane of the Round-371 hunt found a HIGH delivery break in the notification-channels subsystem (`client/src/pages/notifications.tsx` ↔ `server/realtimePipeline.ts` / `server/routes.ts`). The Slack channel form writes the webhook URL under `configuration.slackWebhook`, and the POST handler maps the `configuration` key to the DB `config` column **without renaming inner fields** — but every Slack sender reads `config.webhookUrl` (`grep slackWebhook server/` = zero reads). So a Slack channel created through the UI resolved to `sendSlackNotification(undefined, …)` and **silently delivered nothing** on every correlation alert (and the "Send Test" button always failed), while the SOC believed alerts were routing to Slack — email (`config.email`) and the generic webhook (`config.webhookUrl`) matched their form keys, which is why only Slack was affected. **Secondary (MED, secret exposure):** `maskChannelSecrets` masked `webhookUrl` but **not** `slackWebhook`, and `GET /api/notification-channels` is `isAuthenticated` (not admin-gated), so a stored Slack incoming-webhook URL — a bearer credential anyone can post to the channel with — was returned in cleartext to any authenticated tenant user, while the equivalent generic webhook was masked. Fixed by having both Slack senders accept the UI's key (`config.webhookUrl || config.slackWebhook`) and adding `slackWebhook` to the mask list. **Proven:** a UI-created Slack channel (`config.slackWebhook`) resolves to `undefined` pre-fix (no delivery) and to its webhook URL post-fix (delivers), and its webhook is returned in cleartext pre-fix / masked post-fix; the generic webhook path is unaffected. New invariant **#613**; security gate **1,188/1,188**; tsc clean. (The unimplemented SMS/mobile-push channel types have no server delivery case — a separate feature-completeness item, not a regression.) See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.512.0) — Round 371: closing an alert directly (not via "resolve") dropped it from MTTR and could count it as an SLA breach.** A fresh multi-agent hunt (SmartScore/offense-lifecycle/evidence-accounting + client React contracts traced clean) found a MED metrics-integrity divergence between the single-alert and bulk close paths in `server/routes/productionSiem.ts`. The single-alert `PATCH /api/alerts/:id` stamped `resolvedAt` only on `status='resolved'`, and on `status='closed'` it set `closedAt` but left `resolvedAt` **NULL** (the schema permits closing directly with no state machine forcing `resolved` first). But the alert SLA/MTTR aggregation computes `avgResMin` and per-severity resolve-compliance from `resolvedAt − createdAt`, so an alert taken straight from `new`/`acknowledged`/`investigating` → `closed` was **silently excluded from MTTR**, and — past its resolve-SLA window — the compliance report counted it as an **SLA breach** (`resolvedAt IS NULL AND age > threshold`) even though it had been closed on time. The bulk path (`bulkUpdateAlerts`) already stamps `resolvedAt = COALESCE(resolvedAt, now())` on close — with a comment noting the single PATCH must mirror it — and the offense single/bulk paths were fixed for this in Round 355; only the single-alert path had the gap. Fixed by stamping `resolvedAt = existingAlert.resolvedAt ?? new Date()` on resolve **or** close (preserving any earlier first-resolution time), while a reopen still clears it. **Proven:** a `new→closed` transition leaves `resolvedAt` NULL pre-fix (dropped from MTTR) and stamps it post-fix (true 30-min MTTR); closing an already-resolved alert preserves its first resolution (COALESCE); reopening clears it. New invariant **#612**; security gate **1,185/1,185**; tsc clean. (A LOW lifecycle item — escalate-and-close in one PATCH spawning a phantom open/SLA case — was deferred to backlog.) See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.511.0) — Round 370: three more Go firehose parsers mis-categorized auditd, Cisco, and web-server auth events vs the Node lane.** A fresh multi-agent hunt (ExQL engine + hunt/search endpoints + the ingest/batch-writer/quota path traced clean) found three Go↔Node category/level/source mis-claims — the class where the Go log-processor writes these fields authoritatively but diverges from the Node reference on lines it claims (the parity CI enforces only identity fields). **(1) auditd (MED):** `parseAuditd` (`parser.go`) hardcoded `category="audit"` and inferred level from the message body, but Node derives both from the record **type** — `USER_AUTH`/`CRED_ACQ`/…→`authentication`, `EXECVE`/`SYSCALL`/`PROCTITLE`→`process`, and `USER_ERR`/`ANOM`/`AVC`/`SELINUX_ERR`→`warn`. So every Linux auth and process-exec event was filed under generic `audit`, and SELinux AVC denials were downgraded to `info`. Fixed to mirror the type-based derivation. **(2) Cisco IOS/ASA (MED):** `parseCiscoIOS` (`vendors.go`) left `category="network"` and only flipped to `firewall` on a keyword, but Node `parseCiscoSyslog` derives category from the facility/mnemonic family — `SEC`/`AAA`/`AUTH`/`LOGIN`/`SSH`→`authentication`, `BGP`/`OSPF`/`EIGRP`/`ISIS`/`RIP`→`routing`, `LINK`/`LINE`/`ETHER`/`IF`/`PORT`→`network_link` — with `firewall` reserved for `deny`/`drop`/`teardown` only. So a `%SEC` auth log, `%OSPF` adjacency change, or `%LINK` state change was `network` in Go, and a `Built`/`permit` line was over-claimed as `firewall`. Ported the family heuristics. **(3) web access (LOW-MED):** `parseWebLog` emitted `source="web"`/`category="web"` for every line, but Node `parseWebAccessLog` reclassifies a **401/403** as `category="authentication"` and uses `source="webserver"`. So a brute-force/authz detection keyed on `category=authentication` or `source=webserver` missed Go-ingested 401/403s. Fixed both. (Category parity is a stated goal in these files — CloudTrail/Windows/FortiGate/SonicWall/Meraki/Suricata already match; these three parsers were missed.) **Proven via `go test`:** auditd `USER_AUTH`→authentication, `SYSCALL`→process, `AVC`→audit/warn; Cisco `%OSPF`→routing, `%SEC`+permit→authentication, `%LINK`→network_link, `%ASA` deny→firewall, `%ASA` Built→network (not firewall); web 403→authentication/webserver, 200→web/webserver — all matching the Node reference. New invariant **#611**; security gate **1,184/1,184**; `go build ./...` + `go test ./internal/parser/` green; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.510.0) — Round 368: the shipped Malware/Ransomware IR playbooks recorded their intentional "wait for the IR team" pause as a failed step every run.** A fresh multi-agent hunt (SOAR executors/{{token}}/approval-gate/tenant-scoping + provisioning/quota/licensing traced clean; vuln/CVSS + netflow/DNS + metrics/SLA also clean) found a MED execution-integrity defect in `server/soarEngine.ts`. A `wait` step's duration is an intentional pause, so the engine floors the step timeout at the wait's (capped) duration plus a margin — but that floor was gated on `!step.timeoutSeconds`, and the seeder (`outOfBoxPlaybooks.ts`) writes `timeoutSeconds = step.timeoutSeconds || 300` for any step that omits it. So the two shipped IR "wait" steps (`durationSeconds` 900/600, **no** `timeoutSeconds`) were persisted with `timeoutSeconds = 300` — exactly `MAX_WAIT_MS/1000`. The wait (capped to 300s) and the 300s step-timeout then race, and the timeout — armed first, inside the `Promise.race` construction, before the wait timer — **deterministically wins**: the pause is recorded as a **failed/timed-out** step, the run finishes `completed_with_errors`, and the playbook's `failure_count` is incremented — a false failure on the core malware & ransomware runbooks every execution. Fixed by applying the wait-timeout floor to **every** wait step (not only those lacking an explicit timeout); `Math.max` still respects a larger explicit timeout, and the wait is already bounded by `MAX_WAIT_MS` (5 min) so there is no runaway. This also repairs **already-seeded** playbooks (whose DB rows carry `timeoutSeconds=300`) with no re-seed. **Proven** by reproducing the engine's exact timer-race: pre-fix `stepTimeout==wait==300000ms` → the step resolves **failed** (timedOut); post-fix `stepTimeout=305000 > wait=300000` → the wait elapses and the step **succeeds**. New invariant **#610**; security gate **1,181/1,181**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.509.0) — Round 367: editing a honey-token via PATCH could silently turn it into an inert canary.** A fresh multi-agent hunt (UEBA/BLADE statistics + AI budget/cache/ACL/SSRF traced clean; compliance/reporting + zero-trust/supply-chain also clean) found a MEDIUM silent-detection-failure in the deception engine (`server/deceptionRoutes.ts`). `createHoneypot` deliberately **trims** `tokenValue` at write time (with a comment documenting the hazard) because the scanner cache trims (`refreshHoneyTokenCache`) but `checkHoneyToken` confirms a hit with an **exact** DB match — so a token stored with surrounding whitespace is scanned in its trimmed form yet never confirms. The `PATCH /api/deception/honeypots/:id` route bypassed `createHoneypot` and wrote `body.tokenValue` **verbatim** through a `z.string()` schema with no trim, reintroducing exactly that hazard on update: a honey token created clean but later edited (or first set) via PATCH with whitespace — realistic copy-paste input — became a tripwire that fires **nothing** when tripped (the scan matches, but the exact-match confirmation query returns 0 rows → no deception event, no alert). Fixed by trimming `tokenValue` in the PATCH handler before the write, mirroring `createHoneypot`. **Runtime-proven vs live Postgres:** with the token stored **untrimmed** (pre-fix PATCH) `checkHoneyToken` returns `false` for the scanned (trimmed) value — the silent canary — while with it stored **trimmed** (post-fix) it returns `true` and fires. New invariant **#609**; security gate **1,179/1,179**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.508.0) — Round 366: the Go firehose mis-leveled Kerberos pre-auth failures and mis-categorized FortiGate/SonicWall events vs the Node lane.** A fresh multi-agent hunt (Node parser corpus + client React contracts + REST validation traced clean) found three Go↔Node parity mis-claims — the class where the Go log-processor writes `level`/`category` authoritatively but diverges from the Node reference on lines it claims (the parity CI enforces only identity fields, so these are uncaught). **(1) Windows event levels (HIGH):** `eventIDToLevel` (`parser.go`) put **4771** (Kerberos pre-authentication failed — a password-spray/brute-force indicator) in the `warn` case, but Node `WIN_EVENT_MAP` maps it to `error` → **under-alert** of a failed-auth signal; and it warn-tiered **4688** (new process created — the single highest-volume Windows security event) and **4776** (DC validated NTLM credentials), both `info` in Node → **over-alert** of the firehose. Fixed: 4771→error, 4688/4776 fall through to info. **(2) FortiGate category (MED):** `parseFortiGateKV` (`vendors.go`) hardcoded `category="firewall"` for every line, but Node `parseFortinet` derives it from `FORTINET_CATEGORIES[subtype||type]` — so a `subtype=ips` IPS hit was `firewall` in Go vs `ids` in Node (and `virus`→`malware`, `webfilter`→`web_filtering`, `dlp`→`data_loss_prevention`, …), silently missing any detection/retention gate keyed on those categories. Ported the map and derive category from subtype/type. **(3) SonicWall category (LOW-MED):** `parseSonicWallKV` hardcoded `firewall`, but Node `parseSonicWall` sets `id=sslvpn`→`vpn`; an SSL-VPN login was `firewall` in Go vs `vpn` in Node. Fixed. (Category parity is a stated goal in this file — PaloAlto/Meraki already match Node; these three were missed.) **Proven via `go test`:** 4771→error, 4688/4776→info, FortiGate `subtype=ips`→ids/`virus`→malware, SonicWall `id=sslvpn`→vpn — all matching the Node reference. New invariant **#608** (and #604 updated); security gate **1,178/1,178**; `go build ./...` + `go test ./internal/parser/` green; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.507.0) — Round 365: API-key search reads were governed by the write floor — read-only keys couldn't search, and ingest keys could read every log.** A fresh multi-agent hunt (correlation/Sigma engine + offense/case lifecycle traced clean; auth core + IOC matching also clean) found a MEDIUM API-key scope defect in `server/apiKeyService.ts` + `server/auth.ts`. ExQL log search (`POST /api/logs/ai-search`, plus the `/api/logs/search`, `/api/log-search`, `/api/siem/logs/search` aliases that 307-redirect to it) and saved-search execution (`POST /api/saved-searches/:id/run`) are **reads** whose query lives in the request **body**, so they are exposed over POST. But the per-key write floor (`keyAllowsWriteToPath`) governs *every* mutating method, and these paths prefix-match the `/api/logs` **ingestion** write rule (scope `write:logs`). Two consequences, both wrong: **(1)** a key scoped `read:logs` / `read:search` (advertised "Search and read security logs" / "Execute ExQL queries and run saved searches") was **denied** with 403 — the granular read scopes were dead for their entire advertised purpose, since search is POST-only; **(2)** a `write:logs` ingest/forwarder key ("Push log events into the pipeline") was **allowed**, so an ingest-only credential could read and exfiltrate **every log in the tenant** via the search endpoint — a confused deputy. Fixed by recognizing these read-via-POST search paths (`isReadViaPostSearchPath`, checked before the write-path rules so the ingestion rule can't capture them) and authorizing them against the **search read scopes** (`read:logs`/`read:search`/`manage:search`) instead of the write floor; the saved-search match is anchored to the `/:id/run` execute sub-path, so creating/deleting a saved search stays a write. **Proven** with the real `keyAllowsWriteToPath` export: `read:search`/`read:logs`/`manage:search` now run search (pre-fix 403), `write:logs` is denied search (over-grant closed), while log ingestion stays write-governed (`write:logs` ingests, `read:*` cannot). New invariant **#607**; security gate **1,174/1,174**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.506.0) — Round 364: an integration-config PATCH silently wiped the stored webhook URL, killing all alert delivery.** A fresh multi-agent hunt (SOAR executors, notification dispatch, storage/retention, and ingest/quota accounting all traced clean) found a MEDIUM defect on the `/api/integrations/:id` PATCH surface (`server/integrationRoutes.ts`) — an authorized `manage:config` API-key surface distinct from the bundled-UI's `/api/siem/integrations` path. The handler did a blind `.set({ config })`, **full-replacing** the JSONB config column. `encryptConfigSecrets` only restores masked *secret* keys (`botToken`/`apiKey`/…) resubmitted as the `••••••••` sentinel — it does **not** merge, and `webhookUrl` is masked on read but deliberately **not** in the secret-key set. So an ordinary partial `PATCH {config:{channel:"#soc-2"}}` (the expected REST semantics) **destroyed** the stored `webhookUrl`: the next alert dispatch called `sendSlackNotification(undefined)` → SSRF guard throws → alert **silently dropped** (only `errorCount++`), while the connector still showed `status:'active'`. A second failure mode: a full round-trip resubmitting the masked `webhookUrl`/`apiEndpoint` sentinel hit the write-time SSRF check and **400-rejected** the whole edit (the sentinel isn't a public URL). The sibling `productionSiem` PATCH was explicitly fixed for exactly this in Round 124 — with a comment describing the wipe — but this router still blind-replaced. Fixed by mirroring that path: **merge** the encrypted incoming config over the stored config (`{ ...existingCfg, ...encryptConfigSecrets(incoming, existingCfg) }`), and restore a resubmitted masked `webhookUrl`/`apiEndpoint` sentinel from the stored row **before** the SSRF check. **Proven** with the real `encryptConfigSecrets` export: a partial `{channel}` PATCH preserves the stored `webhookUrl` post-fix (pre-fix: `undefined`), and a masked round-trip resolves both the URL and the secret to their stored values (no 400, no sentinel persisted). New invariant **#606** (and #85 updated); security gate **1,171/1,171**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.505.0) — Round 363: the endpoint proctree/credguard audit tailers dropped events on every log rotation.** A fresh multi-agent hunt (realtime WS/SSE, schedulers, and provisioning all traced clean) found that both auditd-backed endpoint collectors — `agent/exsiem-proctree.js` (process-tree/exec) and `agent/exsiem-credguard.js` (T1003 credential-dumping: ptrace/`process_vm_readv`/`/etc/shadow`) — had reintroduced the **Round-333 file-tail rotation bug**. Their `audit.log` tailers re-opened the log **by path** every tick and reset `tailPos = 0` whenever the inode changed. On auditd's default rename-rotation (`max_log_file_action = ROTATE`), the un-read tail of the rotated-away inode — the last `[tailPos, EOF)` bytes, including any credential-dumping or exec records written just before rotation — was **silently abandoned**: a dropped detection on essentially every rotation, and a targeted attacker could hide a `ptrace` of another process by timing it near a rotation boundary. Fixed by mirroring the R333 `exsiem-agent.js` remedy: hold a persistent `tailFd` across ticks, size the **held** inode via `fstat(tailFd)` (not stat-by-path), drain it (still capped at `MAX_TAIL_READ_BYTES` per tick), and switch to a rotated inode **only** once `tailPos >= heldSize` — so a burst just delays the switch, never loses the tail. The held fd is closed on teardown (no fd leak). **Proven** with an injected-fs harness simulating a rename-rotation where the finalizing `EOE` line lands on the rotated-away inode: the held-fd tailer recovers the ptrace finding (`T1003.007`) that the pre-fix path-reopen tailer drops (1 finding vs 0). New invariant **#605**; security gate **1,169/1,169**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.504.0) — Round 361: the Go firehose under-leveled four vendor event classes vs the Node lane.** The parser-parity lane of a fresh multi-agent hunt ran the full CI corpus through **both** pipelines and extended the comparison to `level`/`category` (the parity CI enforces only identity fields — sourceIp/destIp/port/user — so level/category divergences are uncaught). Four Go firehose parsers actively **mis-claimed** a lower level than their Node reference for lines they claim. **(1) CloudTrail (HIGH):** `parser.go` hardcoded `level:"info"`, so every denied/failed AWS API call (`AccessDenied`, `UnauthorizedOperation`, failed `ConsoleLogin`) was `info` in Go vs `warn` in Node — and its gate (`eventSource` present-as-string) even claimed non-AWS records (a Jira Cloud audit line with `eventSource:""`). Fixed to require `eventName`+AWS corroboration and set `warn` on `errorCode`/failed console login, `category=authentication` for security events — mirroring Node `parseCloudTrail`. **(2) Windows (HIGH):** `eventIDToLevel` omitted **4740** (account lockout → `error`) and **4672** (privileges → `warn`), so a lockout was `info` in Go. Added both. **(3) FortiGate (MED-HIGH):** the Round-358 fix mirrored `parseFortiGateSyslog`, but the **live** Node reference is `parseFortinet` (dispatched first for any `logid=`/`devname=` line), which reads the explicit `level=`/`severity=`/`pri=` field — so a `level=alert action=dropped` IPS hit was `warn` in Go vs `error` in Node. Reworked to read the explicit severity. **(4) Meraki (MED):** no IDS branch, so a `security_event`/`ids-alert` was `info`/`firewall` vs `warn`/`ids` in Node. Added the IDS branch (and dropped a deny→warn over-claim Node doesn't make). **Proven via `go test`:** denied CloudTrail→warn/authentication (Jira no longer claimed), 4740→error/4672→warn, FortiGate `level=alert`→error, Meraki IDS→warn/ids. New invariant **#604** (and #601 updated); security gate **1,161/1,161**; `go build`+`go test ./internal/parser/` green; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.503.0) — Round 360: reactivating a honeypot bypassed the cross-tenant path-collision guard.** A fresh multi-agent hunt (zero-trust, supply-chain, quota, tenant isolation, and licensing all traced clean) found a MEDIUM tenant-isolation gap in the deception decoy PATCH path (`server/deceptionRoutes.ts`). `assertHoneypotPathAvailable` — the guard that stops two tenants owning an *active* custom decoy on the same global route (so `honeypotDispatch` can't mis-attribute hits) — ran only when the PATCH body carried a `path` field. So a `PATCH {isActive:true}` with **no `path`** reactivated a decoy onto a route another tenant had taken in the meantime (deactivate → competitor-creates-same-path → reactivate), putting two tenants active on one path; `honeypotDispatch` then attributes **all** hits to the lexicographically-smallest tenantId and serves that tenant's response template to probes of the other's decoy — the exact cross-tenant hit mis-attribution the guard exists to prevent. Fixed by re-running the guard whenever the honeypot will be **active** after the update (reactivation, path change, or any active-leaving update), on the effective (new-or-current) path, before the write (so a rejection leaves no active-but-unregistered row). **Runtime-proven vs live Postgres:** the guard now throws `HONEYPOT_PATH_TAKEN` when tenant A reactivates a decoy on a path tenant B holds active, while the owner (B) is never blocked by its own row. New invariant **#603**; security gate **1,157/1,157**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.499.0) — Round 356: two Azure detection rules silently missed the canonical AAD audit stream, and Snort alerts were stamped at ingest time.** A fresh multi-agent hunt (threat-intel/IOC + vuln/CVSS + netflow/DNS traced fully clean) found two real detection-pipeline defects. **(1) Two Azure AAD-audit rules had a partially-inert gate (HIGH):** "Azure Suspicious OAuth Application Consent" (T1528) and "Azure AD Conditional Access Policy Disabled" (T1556.006) AND-gated on `source contains "azure"`. But `parseAzureLog` sets `source = obj.resourceId || "azure"`, and AAD audit logs routed through Azure Monitor diagnostic settings **always carry a resourceId** (`/tenants/.../Microsoft.aadiam`) — which contains no `"azure"` — so the rules fired only for the rarer resourceId-less export shape and **silently missed the canonical AAD audit stream**, reporting as enabled coverage while never triggering on the common ingestion path. (A prior Round-341 fix had switched the token from `"azure-ad"` to `"azure"` believing the parser emitted `source="azure"`, but it emits the resourceId.) Fixed by re-gating both on `category contains "AuditLogs"`, which the parser emits for consent AND conditional-access events across **both** export shapes; the specific message regex remains the discriminator. **(2) Snort fast.log timestamp lost (MEDIUM):** `parseSnort` called `extractTimestamp`, which has no branch for Snort's yearless `MM/DD-HH:MM:SS.ffffff` fast.log timestamp, so a directly-ingested alert fell through to `new Date()` — stamping **every** Snort alert at ingest time and breaking time-ordering/correlation windows for batch or delayed ingestion. Fixed by parsing the fast.log timestamp locally in `parseSnort` (year inferred, UTC, same deterministic approach as the RFC3164 path), leaving the shared `extractTimestamp` and all other parsers untouched. **Runtime-proven:** both Azure rules now fire on a resourceId-bearing consent/CA log (the old source gate was confirmed to block), and `07/20-10:15:30.123456` now parses to event time `2026-07-20T10:15:30.123Z` (not ingest time). New invariant **#598** (and #579 updated); security gate **1,149/1,149**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.498.0) — Round 355: bulk-closing an already-resolved offense/alert overwrote its resolution time, inflating MTTR.** A fresh multi-agent hunt (storage/retention/cold-tier + ingest/batch-writer/quota traced fully clean) found a two-site MTTR-integrity defect in `server/routes.ts`. The single-item offense PATCH and the SOC bulk path both already **preserve** an offense's first-resolution timestamp on close via `COALESCE(resolved_at, now())` (Round 349), but the two `routes.ts` bulk helpers — `bulkUpdateOffenses` (`POST /api/offenses/bulk/close`) and `bulkUpdateAlerts` (`POST /api/alerts/bulk/close`) — set `resolvedAt: … ? new Date() : null`, **overwriting** it. Their WHERE clauses admit already-`resolved` rows, so an analyst bulk-selecting resolved items and clicking "close" hours later reset `resolved_at` to *now*. Every MTTR consumer that reads `resolved_at − created_at` — the ROI dashboard, `reportGenerator`, `executiveRiskRoutes` for offenses, and `productionSiem`'s `avgResMin` **plus per-severity SLA-compliance** counts for alerts (which, contrary to a stale comment, do *not* key purely on `resolvedAt IS NOT NULL`) — was corrupted: a genuine 30-minute resolution reported as 240 minutes, and a within-SLA alert could flip to non-compliant. Fixed by mirroring the sibling paths — `COALESCE(resolvedAt, now())` in both bulk helpers — so the first resolution is preserved while a reopen still clears it. **Runtime-proven vs live Postgres:** a resolved-at-10:30 offense bulk-closed at 14:00 now keeps 10:30 (MTTR 30 min) under COALESCE vs 14:00 (MTTR 240 min) under the old `now()`. The correlation/Sigma engine, offense dedup/stitch, SmartScore, and case-SLA paths traced clean. New invariant **#597** (and #279 updated); security gate **1,147/1,147**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.497.0) — Round 354: a custom Anthropic endpoint's user-message input was dropped from the tenant's AI budget.** A fresh multi-agent hunt (auth/RBAC/session/API-key + provisioning/tenant/quota/licensing traced fully clean; UEBA/BLADE + AI/ML in the other lane) found one real token-accounting defect in `server/aiModelProvider.ts`. When an Anthropic (or Anthropic-compatible) endpoint returns a response with **no `usage` object**, the per-tenant monthly budget is charged an *estimate* — but both Anthropic branches (`invokeOnce` and `chatWithModel`) estimated only `systemContent + output`, while the request actually sends `system: systemContent` **plus** `messages: nonSystemMessages`. So the entire user-message input — e.g. the full anomaly-evidence JSON in a BLADE triage call — was dropped from the count, under-charging the tenant. The OpenAI siblings in the very same functions already estimate over the full array (`JSON.stringify(finalMessages/lockedMessages)`); the two Anthropic branches were the outliers. Fixed by estimating over the full message array in both. **Logic-proven:** for a 200-event evidence payload the pre-fix fallback counted **23** tokens vs **8,058** post-fix (~7,118 user-evidence tokens previously dropped). The UEBA/BLADE statistical pipeline (baselines, z-score math, all 22 detectors, dedup windows, risk decay, anomaly→alert wiring) and the AI ACL/SSRF/cache-isolation paths traced clean. New invariant **#596**; security gate **1,145/1,145**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.496.0) — self-healing now covers HANGS, not just crashes: a hung worker is detected and recycled.** The cluster already respawned CRASHED workers (with back-off + heap-recycle), but a worker whose **event loop is blocked** — a runaway sync op, a pathological regex, a deadlocked await — stays alive to the OS, keeps its `SO_REUSEPORT` socket, and black-holes its share of traffic while never emitting `exit`, so it was never respawned. The 5 s `WORKER_STATS` heartbeat already flows to the primary, which used its `lastSeen` only to filter EPS stats. Now a primary-side **liveness watchdog** (every 15 s) `SIGKILL`s any worker that heartbeated once and then went silent past `WORKER_LIVENESS_TIMEOUT_MS` (default 60 s) — a blocked loop can't run a SIGTERM handler — landing it on the existing respawn path. The decision is a pure, unit-tested helper: a worker that has never reported is never judged, so a slow boot can't be mistaken for a hang. On by default (`WORKER_LIVENESS_WATCHDOG=off` disables; timeout configurable). Single-process mode still needs external supervision (systemd `Restart=` / K8s liveness probe) — inherent to running without the cluster manager. `tests/worker-liveness-watchdog.test.ts` (10/10); tsc clean; security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.495.0) — Round 353: two Go↔Node parser-parity defects mislabeled vendor events and collapsed the top CEF severity.** A fresh multi-agent hunt (notification-delivery + SOAR executors traced fully clean; Go log-processor + endpoint agents in the other lane) found two real parity defects, both reproduced by executing **both** pipelines over the CI corpus. **(1) Go mis-claimed non-Suricata JSON as Suricata (HIGH):** the Go `parseJSON` Suricata gate claimed *any* JSON with an `event_type` string — but Duo, Box, Malwarebytes, PingFederate and JumpCloud all emit `event_type` too. The Node reference (`parseSuricataEVE`) guards with `event_type AND (src_ip|dest_ip|alert|proto|flow_id)`; the Go port had dropped the second condition. So a Malwarebytes malware detection, a Box Shield alert, a Duo/PingFederate/JumpCloud auth *failure* were each stored as `source=suricata / category=ids / level=info` (parserUsed `"suricata"` ⇒ stored, not punted), so any filter or retention gate keyed on source/category/level saw the wrong value and the honest generic-JSON classification never ran. Fixed by adding a `suricataCorroborated` guard mirroring Node exactly. **(2) `Very-High` CEF severity collapsed to info in Node (MEDIUM):** the Go and Node `normalizeLevel` functions are meant to be in lockstep, but Node's warn-tier regex omitted `very-high` — the **top** ArcSight/CEF string severity — so a `Very-High` CEF/LEEF line was `warn` in the Go firehose but `info` in the Node lane, exactly the top-severity collapse Node's own comment warns against. Fixed by adding `very-high` to Node's warn tier. **Proven:** a Duo auth-denied JSON no longer claims suricata (a real Suricata alert/flow still does), and a `Very-High` CEF line now parses to `level=warn` (pre-fix `info`) — Go build + `go test ./internal/parser/` green, tsc clean. New invariants **#594/#595**; security gate **1,142/1,142**. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.494.0) — Round 352: two ExQL statistical commands silently returned a row count instead of the statistic.** A fresh multi-agent hunt found a HIGH parity defect in ExQL's `eventstats` and `streamstats`. Each carried its **own** inline aggregation switch that implemented only `sum`/`avg`/`min`/`max` and fell through `default` to the group/running **row count** — so `dc`, `median`, `stddev`, `variance`, `pN`, `values`, `list`, and `mode` all silently returned a *count* (e.g. `eventstats median(threat_score)` over a 5-row group returned `5`, not the median). This is the exact class the maintainers already fixed **everywhere else** (`multistats`, in-memory single-stats, deferred-ioclookup) by routing through the shared `computeStatValue`; these two paths were missed. Both switches also collected only **numeric** values, so `dc(sourceIp)` over a string field saw an empty numeric array and returned the row count too. Fixed by routing both through `computeStatValue` over the group's **raw** field values (`streamstats` keeps a per-group running window). **Runtime-proven vs live Postgres:** `eventstats`/`streamstats` `dc(destination_ip)=5`, `median(threat_score)=30`, `stddev=14.1421` — the pre-fix code returned the row count `5` for `median`/`stddev`. A companion client fix: an offense with terminal status `false_positive` fell through `SLACountdown`'s terminal-state branch (which listed only `resolved`/`closed`) to the live `now − createdAt` clock and rendered a spurious red **"SLA Breached"** badge even though its clock had stopped; `false_positive` is now treated as terminal (renders "SLA Met"). New invariants **#592/#593**; security gate **1,137/1,137**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.493.0) — Round 351: a *critical* Splunk notable was silently persisted to the low-priority lane.** A fresh multi-agent hunt (UEBA/BLADE + AI/ML in one lane — traced fully clean — and cloud/EDR pollers + log parsers in the other) found a severity-mapping bug in the Splunk EDR poller (`edrCollectors.ts`, `pollSplunk`). It compared the incoming `severity` field **exact-case against uppercase literals only** (`== "ERROR"` / `"CRITICAL"` / `"WARN"` / `"WARNING"`) and never mapped `high`/`medium` at all — but Splunk's **Common Information Model** defines `severity` with **lowercase** values (`critical`/`high`/`medium`/`low`/`informational`). So the *entire* CIM vocabulary — including `critical` and `high` — fell through every branch to `level:"info"`. Because EDR-poller levels are authoritative (no downstream `normalizeLevel` re-normalization, unlike the raw-log parser path), a **critical Splunk notable** (e.g. a privileged-account brute-force) was persisted as `info` and routed to the **low-priority lane** — the same case-sensitivity class as the Round 344 Duo fix, and the sibling Elastic poller already did it right with a case-insensitive regex. Fixed by matching case-insensitively over the CIM vocabulary: `critical`/`high`/`error`/`fatal` → `error`, `medium`/`warning` → `warn`, else `info`. **Runtime-proven (15/15):** the full CIM vocabulary now maps correctly (critical/high→error, medium→warn, low/informational→info) and the pre-fix exact-uppercase logic collapsed lowercase critical/high/medium to info. New invariant **#591**; security gate **1,132/1,132**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.492.0) — Round 350: two bulk data-egress endpoints could pull tenant logs and reports with no audit trail.** Two bulk-export routes emitted **no `DATA_EXPORT` audit event**, unlike every sibling export path: **`GET /api/logs/export`** returns up to 10,000 raw security logs and **`GET /api/reports/:id/download`** materializes a tenant's offenses/alerts/logs/IOCs, both with zero rows to `security_audit_events`. Both are `requireAnalyst` data-exfiltration surfaces, so an analyst (or stolen session) could pull the tenant's logs/reports with nothing queryable in the audit trail. Fixed by emitting a `DATA_EXPORT` audit event on both, matching the pattern Round 340 applied to the bulk IOC/offense exports. Runtime-proven against live Postgres; new invariant **#590**; security gate **1,129/1,129**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.482.0) — Round 339: every ExQL `entity:` search failed with a SQL error.** Re-verifying a deferred ExQL backlog against current source confirmed a hard query-breaking defect. ExQL's field-alias map resolved the `entity` token to the column name `"username"` — but `security_logs` has no `username` column (the real column is `user`, and `username`/`account`/`uname` all correctly alias to it). So any generic `logs entity="admin"` (and every virtual-source alias — `firewall entity=…`, `iam entity=…`) emitted `WHERE "username" = 'admin'` and **failed outright** with `column "username" does not exist` — the entire query errored, returning nothing. Fixed by mapping `entity` → `user` like its siblings. The UEBA `blade:anomalies`/`blade:profiles` sources were already correct (their branches match `f.field === "user"` and resolve to `ueba_user_profiles.username`), and they keep working since the normalized field is now `user`. **Runtime-proven** against live Postgres (2/2: `logs entity="admin"` and `logs user="admin"` both now execute cleanly; the entity form previously threw the missing-column error). New invariant **#575**; security gate **1,092/1,092**; tsc clean. (The sibling backlog item — multi-tier `tail` returning the newest N instead of the oldest N across the warm-retention fan-out — is confirmed still open and is being handled in a dedicated follow-up round.) See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.481.0) — Round 338: a custom Splunk search and numeric cloud severities both silently lost/mis-routed data.** A targeted re-verification of a deferred cloud-connector backlog against current source confirmed two still-real defects and two that stay honestly-deferred. **(1) Splunk custom-search burst loss (MEDIUM-HIGH):** the Round-318 fix made the DEFAULT poll search ascending-by-`_time` (`| sort 200 _time`), so its 200-result page cap returns the OLDEST 200 and the watermark drains — but a user-supplied `extraConfig.splunkSearch` was sent **verbatim**. A raw Splunk search is newest-first, so on any window holding >200 matches the poller kept the newest 200, advanced its watermark to ~now, and **permanently skipped the older tail** (only a warning was logged). Fixed by appending `| sort 200 _time` (standard SPL, idempotent) to **every** search, custom included, so the cap always returns the oldest N and the window drains. **(2) cloud_api numeric severity → LOW lane (MEDIUM):** the cloud-API poller mapped severity with a **word-only** vocabulary (`critical`/`high`/`medium`/…), so a NUMERIC severity like `severity: 9` stringified to `"9"`, matched nothing, and collapsed to `info` — routing the entire warn/error band to the LOW-priority lane. Fixed with a numeric branch on the same 0–10 higher-worse scale the generic-JSON parser's `normalizeLevel` uses (`8|9|10→error`, `4–7→warn`, `0|1→debug`), keeping the cloud word vocab as-is (cloud `high` = error, intentionally unlike syslog), and preserving a falsy numeric `0` that `||` used to drop. The **Umbrella and Cloudflare** pollers exhibit the same cap-and-advance shape but a provably-correct drain needs undocumented vendor pagination/ordering semantics — they are **honestly mitigated** (overflow warning + shorten-interval advice) and left deferred rather than fix-by-guessing a vendor API. **Logic-proven** (18/18: numeric 0–10 parity with `normalizeLevel`, numeric 0 preserved, empty-severity fall-through, word vocab intact, Splunk sort appended). New invariants **#573/#574**; security gate **1,091/1,091**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.480.0) — Round 336: the "Block Destination IP" exfil playbook blocked the victim, and ExQL month math added minutes.** A targeted re-verification of a long-standing backlog (three deferred candidates, checked against current source) confirmed two still-real defects and one already-correct-by-design. **(1) SOAR data-exfiltration wrong-target (HIGH):** the seeded "Data Exfiltration Response" playbook's *Block Destination IP* step carried no target key at all (`{direction, reason, duration}` only), so the hardened `block_ip` executor fell through its resolution chain to `context.sourceIp` — **blocking the internal victim host while the actual exfil endpoint stayed reachable**, and still reporting success. Fixed by pointing the step at `field: "destinationIp"` (the enriched destination the step's own name promises), mirroring how the C2 playbook targets its enriched IOC. **(2) ExQL `dateadd`/`datediff` month & year (MEDIUM):** both blanket-lowercased the unit and indexed by its first char, collapsing `'M'`/`"month"` onto `'m'` = **minute** with no month/year entry — so `dateadd("month",1,…)` added **one minute**, `dateadd("year",…)` was a **silent no-op**, and `datediff("month",…)` returned a count in **minutes**. Fixed to resolve month/year explicitly — calendar-aware add via `setUTCMonth`/`setUTCFullYear` (honoring month lengths + year boundaries), boundary-crossing count for the diff — preserving `'M'`≠`'m'` exactly as the `bin`/`bucket` span parser already does. The third candidate (generic-JSON numeric severity) was verified **correct by design** (self-consistent 0–10 higher-worse scale; the inverted syslog scale is routed through `parseSeverityFromPRI` instead), and the fourth (Sigma single-backslash glob) was already confirmed correct in the Round-333 parser audit — so this **closes the backlog item**. **Logic-proven** (15/15 date cases: month-length normalization, year boundaries, negatives, minute/day/hour preserved). New invariants **#571/#572**; security gate **1,088/1,088**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.479.0) — Round 333: the endpoint agent lost a log file's trailing lines on every rotation.** A multi-agent audit of the Go log-processor and the endpoint agents (the Go side traced clean — DSN parse, level normalization, parser dispatch, batch flush all verified; the one at-least-once gap between Kafka offset-commit and durable ClickHouse persistence is explicitly documented in-source as a deferred consume-loop change, not a hidden regression) found one unacknowledged data-loss defect in the JS agent's file tailer. `startFileTail` re-`open`ed the watched path **every 2s poll tick** and, on detecting a rotation (inode change), reset `position=0` on the **new** file — so the bytes written to the **old** file since the last read-to-EOF (its trailing ≤2s of lines) were never read. Because logrotate's default renames `access.log`→`access.log.1` and creates a fresh `access.log`, and rotation almost never lands exactly when the poller is at EOF, **effectively every rotation silently dropped the tail of that file** — directly contradicting the telemetry-completeness posture enforced elsewhere (e.g. syslog parity). Fixed by holding **one descriptor open across ticks**, bound to the inode being drained: each tick reads the held inode to *its own* `fstat` EOF (recovering the old file's final lines even after the path now points at the replacement), and only **then** switches to the rotated inode — plus in-place-truncation (`copytruncate`) handling and fd-close on watcher shutdown (no descriptor leak). **Runtime-proven** against real filesystem rotation (2/2: the old poll-by-path tailer captured only the post-rotation lines `[C,D]` while dropping `[A,B]`; the persistent-fd tailer captures all four `[A,B,C,D]`). New invariant **#570**; security gate **1,084/1,084**; tsc clean. Reconciled against concurrent `main` (2.478.0). See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.478.0) — the two cold-start 500s the UI click-through caught are fixed.** The runtime click-through (2.475.0) flagged `/backup-dashboard` → `500 /api/backups` and `/community-intel` → `500 /api/community/stats` on a cold boot (both 200 once warm). Root cause: both endpoints create their tables lazily on first use, guarded only by a boolean flag — so when several browser requests hit at boot, N callers ran `CREATE TABLE/INDEX IF NOT EXISTS` **concurrently**, which Postgres can reject (duplicate `pg_type` key / tuple concurrently updated), and a raced/swallowed failure left a table half-made so the follow-up SELECT 500'd. Fixed in both paths (`ensureBackupTable`, community `ensureTables`) by caching the in-flight init promise (in-process serialization) **and** wrapping the DDL in a `pg_advisory_xact_lock`'d transaction (cross-worker serialization) — the pattern `causalityEngine` already uses. New `tests/cold-start-ddl-race.test.ts` (3/3, in the db-simulation CI job) fires a 50-way concurrent init stampede against a fresh DB and asserts zero rejections + both handlers' follow-up SELECTs succeed; validated live. tsc clean; security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.477.0) — Round 332: an IPv6 threat-intel hit named the wrong IP and never counted.** A multi-agent audit of threat-intel/IOC enrichment + vuln/asset/CVSS + netflow/DNS (which otherwise traced clean — CVSS v3.0/3.1 scope math, netflow byte/packet offsets, DNS/entropy thresholds, asset-vuln joins, feed dedup/confidence mapping all verified) found one detection-attribution defect, a follow-on to the Round-319 IPv6 IOC-cache fix. The live matcher indexes each IP indicator under **all** canonical IPv6 spellings (so a log stored as `2001:db8:0:0:0:0:0:1` matches an IOC stored `2001:db8::1`), but two spots still assumed a single spelling: **(1)** the alert-attribution ternary `srcIp === ipIoc.value ? srcIp : dstIp` — since the log's source spelling didn't byte-equal the stored IOC spelling, an IPv6 **source** hit was mis-reported as the **destination** (a benign IP), or as an empty string when the log carried only a source, so the alert read *"IOC Match: 8.8.8.8"* (or *"IOC Match: "*) for a malicious source; **(2)** the `detection_count` bump keyed the `UPDATE … WHERE lower(value) = <log spelling>`, which for an IPv6 variant matched **no** row — so the real indicator's hit counter stayed **0** in the UI even as it fired alerts. Fixed by attributing the hit to **which lookup matched** (`srcIoc ? srcIp : dstIp`) and keying the counter `UPDATE` on the matched IOC's own stored `value`. IPv4 (single canonical form) was always correct and stays so. **Runtime-proven** against live Postgres (4/4: an IPv6 IOC stored compressed now increments `detection_count` on a hit logged in expanded form — 0 → 1). New invariant **#569**; security gate **1,081/1,081**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.476.0) — Round 331: a threshold rule's window recount disagreed with the trigger that fired it, dropping detections and inventing others.** A multi-agent audit of the correlation/Sigma engine + offense/case lifecycle (which otherwise traced clean — Sigma modifiers, offense stitch/dedup tenant-scoping, SmartScore math, and evidence accounting all verified) found one high-confidence detection-integrity defect. A count-threshold rule fires from the **compiled** matcher (`compileRule`, which resolves an absent field to `""`), but the follow-up **window recount** — the gate that decides whether the offense actually fires and which rows become evidence — ran the **interpreted** `evaluateCondition`, which fell back to `log.message` for an absent field. On the same candidate rows the two disagreed whenever a rule condition targeted a sometimes-NULL **non-message** field (e.g. `user`, `action`, `sourceIp`): a **negation** op (`not_contains`/`not_in`) **under-counted** — a real burst (e.g. 4 NULL-`user` events whose message text happened to contain the term) recounted to 0 and the offense was **silently dropped**; a **positive** op (`contains`/`in`) **over-counted** — unrelated NULL-field rows whose message matched inflated the count past threshold, firing a **spurious offense** and writing those unrelated rows as **evidence**. Fixed by resolving `String(raw ?? "")` in `evaluateCondition` (no message fallback, matching `compileRule`) and reading numeric ops from `Number(raw)` (so an absent field is `NaN`, not `Number("")===0`). A `field:"message"` rule is unaffected (it already reads message via `raw`). **Logic-proven** (11/11, incl. a 180-case randomized cross-check with 0 divergences between the compiled trigger and the fixed recount). New invariant **#568**; security gate **1,078/1,078**; tsc clean. Reconciled against concurrent `main` (2.475.0). See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.475.0) — runtime UI click-through: every page proven at runtime, not just statically.** The button audit could only check that a control HAS a handler; this new headless click-through proves each page actually WORKS. `tests/ui-clickthrough.e2e.ts` boots the real built server against a live Postgres, logs in a superadmin, and drives Chromium across **every static route in `App.tsx`** — asserting each page mounts (no white-screen), throws no uncaught error / `ChunkLoadError`, returns no 5xx from its own API, and that safe dialog-opener buttons respond (destructive ones are never clicked). Ran live over all **91 routes: 375 passed, 2 failed** — and it caught **two real backend defects a static scan can't see**: `/api/backups` and `/api/community/stats` 500 during the cold-start window (200 once warm). New CI job `ui-clickthrough` (Postgres + build + Puppeteer) gates `main` + on-demand; `tools/page-crash-scan.mjs` now auto-derives its route list from `App.tsx` so coverage can't drift. tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.474.0) — button-audit closeout: the last 4 open items fixed.** The uploaded 2.447.0 "every feature button" audit distilled 37 defects — 33 dead/deceptive UI controls (buttons/switches with no handler, concentrated on `/roles`) and 4 stale regression tests. Verified against the current tree: all 33 dead controls are now wired to real actions (the `/roles` MFA/session/SSO panel was fully rebuilt with real session termination, MFA-policy persistence, and audit-CSV export; the scattered View/Assign/Export/Details controls are all wired). The 4 remaining items were brittle CI tests (correct security fixes, but assertions matched exact source text that a later refactor shifted) — all four repaired to track runtime behavior and now green. Of the audit's 36 raw test-FAILs, the audit itself dispositioned 30 as PASS (agent suites that needed the CommonJS harness) and 2 as environment-blocked, leaving only these 4 as real. tsc clean; security gate green.
>
> **(2.473.0) — Round 330: long-range ExQL results came back in the wrong order (and `sort … asc` dropped the oldest rows).** Closing the ExQL tier-fan-out correctness cluster started in Round 329. When a query crosses the warm-retention boundary, the engine fetches Postgres (hot/warm) and ClickHouse/cold rows **independently** — PG sorted by the requested `orderBy`, the historical tier always `timestamp DESC` — then **concatenates and slices with no re-sort**. Two consequences: **(1)** any non-default sort was violated across the tier seam — `logs | sort threatScore desc last 90d` returned a score-5 recent row *ahead of* a score-100 cold row (the concat appends all cold rows after the PG page); **(2)** `sort timestamp asc` silently dropped the genuinely-oldest rows — CH was fetched newest-first and PG filled the page, so the slice cut off the far end of the range that `asc` is supposed to surface first. Fixed by re-sorting the merged result by the requested DB sort field before every slice (all three merge sites — CH, cold-gap-fill, Parquet-cold), and fetching ClickHouse **oldest-first** when the effective sort is `timestamp asc` so the oldest cold rows are actually retrieved. Default `timestamp desc` is unchanged (the re-sort is a no-op on already-ordered rows); computed-field sorts (already applied pre-fan-out) are left untouched. **Logic-proven** (5/5): threatScore-desc orders 100 before 5 across tiers, timestamp-asc puts the older cold row first, default keeps newest-first, computed-field order is preserved, null sort values sink to the end. New invariant **#567**; security gate **1,075/1,075**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.472.0) — Round 329: long-range `ip:`/`net:` hunts silently missed (or over-returned) every historical match.** A multi-agent audit of the ExQL engine + ClickHouse/cold-tier read path and the ingest/batch-writer/quota lane (which traced clean — dual-write partial-failure accounting, backpressure/drop signalling, EPS arithmetic, durable-queue exactly-once, and tenant scoping all verified correct) found two HIGH IP-filter defects in the tier fan-out, both in the residual-filter re-application. **(1) `ip:X` returned nothing from the historical tiers (false-negative / missed detection):** the `ip:X` shortcut pushes a `sourceIp==X` **AND** `destinationIp==X` pair meaning "X as source **OR** destination" (the hot/warm SQL path OR-joins it). But the fan-out pushed `sourceIp=X` down to ClickHouse — fetching **only** source-side rows — and then re-applied both filters with **AND** in memory, so any cold/CH row where X was only one side was dropped. A `ip:10.0.0.5 last 90d` hunt across the warm boundary returned zero historical hits even when matching events existed. **(2) `net:`/`cidr:`/`ip:X/N` returned EVERY historical row regardless of subnet (false-positive + inflated totals):** the `_cidr` filter was never pushed down **and** never re-applied to tier rows, so `net:10.0.0.0/24 last 90d` merged in unrelated-subnet rows and over-counted. Fixed by suppressing the `source_ip` push-down for the `ip:X` pair (so the tier returns the broader set) at all three fan-out sites, OR-ing the pair in `filterTierRows`, and adding an in-memory IPv4/IPv6 CIDR-containment matcher (mirroring the hot/warm SQL `<<=`) applied to `_cidr` residuals. Also fixed a LOW ingest divergence: the webhook ingest handler never recorded `eventsDropped`/`error` status on writer saturation (a saturated webhook source read as healthy), now mirroring the `/ingest` handler. **Logic-proven** (18/18): IPv4/IPv6 containment incl. exact `/32`, `/0`, cross-family and malformed inputs; `ip:X` returns both source- and dest-side matches; `net:/24` keeps only in-subnet rows. New invariants **#565/#566**; security gate **1,072/1,072**; tsc clean. Reconciled against concurrent `main` (2.471.0). See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.471.0) — Round 328: wired up the remaining dead UI buttons across 14 pages (feature/button audit follow-up).** Round 314 fixed the `/roles` security cluster and *tracked* the remaining ~25 MEDIUM/LOW dead controls found by the every-button audit — buttons that rendered but had NO click handler (did nothing when clicked). This round clears that backlog: billing **Export Report** + per-row **Download invoice** (client-side CSV), breach-calculator **Export as PDF** (CSV) + **Create Compliance Case** (→ /cases), dark-web **Refresh breach data** (refetch) + **Details**, log-search **View Full Offense** / **View Timeline** / **Link to Existing Offense** (→ offense routes), attack-chains **View/Link Offense**, offense-detail **Assign**, executive-dashboard **Assign** (→ /cases), agents **View Activity** (→ live-query dialog), soar-playbooks **Use Template** (prefills the create dialog), dashboard **Notifications** (→ /notifications), fleet-dashboard + InsightsPanel **View All**, DashboardCreationModal **View Preview**, and branding preview swatches. Every fix reuses each pages existing patterns (wouter navigation, TanStack refetch, toast feedback) — no invented endpoints, no new deps. Found by a real headless-browser + source audit and reconciled against concurrent `main` work. New invariant **#564**; security gate **1065/1065**; tsc clean; client build clean; smoke 13,882; 12 affected pages live-rendered clean under a real browser. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.469.0) — Round 325: `/api/hunts` 500'd on an unvalidated `alertThreshold`.** A multi-agent audit of REST input-validation/schema-consistency and reference-sets/suppression/saved-searches (the ref-set/suppression/saved-search lane traced clean — membership case-folding + tenant partitioning, suppression AND-logic + expiry, tenant-scoped saved-search/hunt execution all correct) found one client-triggerable write defect. `POST /api/hunts` and `PUT /api/hunts/:id` copied `req.body.alertThreshold` **straight into a NOT-NULL `integer` column** with no coercion (the `?? 1` only catches null/undefined). A body like `{"alertThreshold":"abc"}` (or `1.5`, or `3000000000` > int4 max) bound the raw value to the int parameter and Postgres rejected it — **HTTP 500** instead of a clean result. The sibling saved-searches route already clamps the equivalent field; the hunt route was the one that omitted it. Fixed with a shared `coerceAlertThreshold()` (bounds to a positive integer 1…1,000,000) applied on both create and update, plus defensive boolean coercion of `alertOnResults`/`isActive`. **Logic-proven** (9/9): strings/floats/overflow/negatives/null all clamp to a valid int, valid values pass through. New invariant **#562**; security gate **1,049/1,049**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.468.0) — Round 324: the causality "timeline" came back reverse-chronological for small offenses.** A multi-agent audit of incident narrative/causality and data-export/forensics/backup (the export/forensics lane traced clean — forensic-bundle HMAC binds the full custody envelope, every export/backup query is tenant-scoped, truncation is surfaced, CSV formula-injection and download filenames are defanged) found one ordering defect. `causalityEngine.analyzeOffense` builds its event set from `collectEvents`, which concatenates three **newest-first** blocks (alerts, then anomalies, then logs). The successful attack-chain path sorts ascending inside `buildChains`, but the **two early-return fallbacks** — taken for the common small offense (fewer than `MIN_EVENTS_FOR_CHAIN` events, or no chain built) — returned the raw filtered order straight into the API's `timeline` field, so the reconstructed incident timeline listed **later effects before earlier causes** (e.g. a 12:00 alert ahead of an 08:00 log). Fixed by sorting `relevantEvents` ascending by timestamp once before the fallbacks (the chain path re-sorts its own copy, so it's unaffected), honoring the engine's documented "chronological sequence of events" contract on every return path. New invariant **#561**; security gate **1,048/1,048**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.467.0) — Round 323: SOAR containment actions could target a literal `{{token}}` and report success.** A multi-agent audit of the SOAR action executors (and provisioning/licensing/quota, which traced clean — every quota/limit comparison and license check verified correct) found a wrong-entity containment defect. The execution context is NOT flattened, so a step config using the shipped `{{username}}` / `{{sourceIp}}` convention can leave the token **unresolved as a literal string**. `block_ip`/`isolate_host` were hardened against this (they detect the `{{`-prefixed literal and fall back to the trigger entity), but the **sibling entity-targeting executors were not**: `disable_user`, `add_to_watchlist`, `rate_limit`, `enrichment`, `tag_entity`, and `collect_evidence` did `config.x || triggerData.y`, and since the literal `"{{username}}"` is truthy it **won over the real entity** — so `disable_user` reported a successful account-disable for a user literally named `{{username}}` (the real account never touched), and `add_to_watchlist` **persisted a garbage IOC** valued `"{{sourceIp}}"` into `ioc_entries` (which then mis-feeds enrichment ranking). Fixed by routing every executor's target through a shared `resolvedTarget()` helper that treats an unresolved `{{token}}` as absent — the same guard `block_ip`/`isolate_host` already relied on — so the trigger-entity fallback wins. **Logic-proven** (7/7): unresolved literals fall back to the real entity, explicit authored values still win. New invariant **#560** (asserts all six executors route through the guard); security gate **1,047/1,047**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.466.0) — Round 322: the last unbounded list — data-fields rendered up to 2,000 heavy rows on open.** A final targeted UI-hang sweep (data-fields grid, dashboard widget counts, per-keystroke editors, remaining graph components, O(n²) maps) confirmed everything bounded EXCEPT one: **`data-fields.tsx` mapped every row of `/api/siem/data-fields` (server-capped at 2,000) into a heavy Radix row** (a controlled `Switch`, three `Button`s, several `Badge`s) with no cap or virtualization — a tenant whose field set approaches the cap (AI auto-creates fields from log sources) mounted ~2,000 Switches + ~6,000 Buttons ≈ 50k DOM nodes in one synchronous commit, blocking the main thread for seconds on open. Fixed with the same pattern as the IOC list: render the first 250 (`MAX_RENDERED_FIELDS`) with a "showing N of M — narrow the filter" notice. The sweep verified the rest bounded: dashboards are grid-bounded (12×20) with async-only widget polling; `detection-rules`/`RuleTester`/ExQL editors gate expensive work behind a Test button (no per-keystroke scan); no other graph has the render-loop shape; every large-collection `JSON.stringify` is sliced. tsc clean, **Vite build clean**, new invariant **#559**; security gate **1,040/1,040**. This closes the UI-hang sweep — five freeze vectors fixed across Rounds 320–322. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.465.0) — Round 321: two more UI-hang fixes — an uncapped attack-path graph and a 5,000-card IOC list.** A second front-end freeze sweep (large lists/tables + heavy visualizations) found the client otherwise well-bounded (~20 large lists verified server-paginated or client-sliced), with two real volume hangs. **(1) Attack-path graph rendered uncapped nodes/edges (MEDIUM-HIGH):** `AttackPathGraph` handed ReactFlow the raw path — a noisy tenant's "Discover Chains" run produces up to hundreds of nodes and ~500 animated `smoothstep` edges plus a live MiniMap; ReactFlow lays out every node synchronously and re-renders every animated edge each frame, locking the tab on open. Fixed by capping to 150 nodes / 300 edges (dropping dangling edges), **disabling per-edge animation past 60 edges**, showing a "showing N of M (capped for performance)" notice, and adding a `LIMIT 1000` to the two `getAttackPath{Nodes,Edges}` storage reads so a huge path can't ship megabytes the UI only truncates. (Its `onNodesChange` was confirmed loop-free — plain setter, no write-back.) **(2) IOC management rendered up to 5,000 heavy cards (HIGH):** the `/api/iocs` list defaults to 5,000 rows (2,000 on search) and the page mapped **every** IOC into a full `<Card>` (multiple badges + tag sub-map + buttons) with no cap or virtualization, so a feed-heavy tenant froze the page on open. Fixed by rendering the first 100 with a "showing N of M — narrow the filter" notice. tsc clean, **Vite build clean**, new invariants **#557/#558**; security gate **1,039/1,039**. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.464.0) — Round 320: two UI-hang fixes — the SOAR Visual Builder froze the tab on open, and the update terminal grew an unbounded buffer.** A focused front-end audit for freezes/lockups (live-stream buffering, render loops, main-thread compute, refetch storms) found the client overwhelmingly hardened (verified caps/refs/backoff on every live consumer, sane `refetchInterval`s, stable query keys, memoized viz) — with two real hang vectors. **(1) SOAR Playbook Visual Builder infinite render loop (HIGH):** opening any playbook's Visual Builder immediately pegged a CPU core at 100% and locked the tab. The ReactFlow rebuild effect set fresh un-measured nodes → ReactFlow fired `dimensions` (measurement) changes → the node-change handler wrote those back to `steps` as a brand-new array → the `steps` identity change re-ran the rebuild effect → re-measure → forever (fired even with zero steps). Fixed by persisting node positions back to steps **only on a settled drag-end move** (ignoring the `dimensions`/`select` churn) and only when a position actually changed. **(2) Update-center unbounded terminal buffer (LOW):** the cluster-update SSE terminal appended every streamed line to state with no cap and rendered them unvirtualized with a per-line smooth `scrollIntoView`, so a long/chatty update grew the array + DOM without bound and janked the tab. Fixed with a `slice(-2000)` cap matching the codebase's live-buffer convention. tsc clean, **Vite build clean**, new invariants **#555/#556**; security gate **1,035/1,035**. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.463.0) — Round 319: the live IOC matcher silently missed IPv6 threat indicators.** A multi-agent audit of threat-intel/IOC enrichment, vuln/asset/CVSS (traced clean — CVSS v3.0/v3.1 formula verified against first.org reference vectors), and client React data contracts (traced clean — ~20 render surfaces + all query-key wiring consistent with their server routes) surfaced one verified defect. **IPv6 IOC match miss (MEDIUM-HIGH):** the real-time hot-path IOC matcher (`realtimePipeline.refreshIocCache` + `lookupIoc`) indexes each IP indicator under exactly one lowercased textual form and does a byte-exact `Map.get` on the log's IP — but an IPv6 address has many equal-value spellings (`2001:db8::1` compressed vs `2001:db8:0:0:0:0:0:1` expanded vs the fully-padded form). An IPv6 IOC imported/stored in one form **silently failed to fire an `IOC Match` alert** against a log that recorded the same address in another form (and `detection_count`/`last_seen` never bumped), even though the sibling `threatIntelHub` backfill matcher already solved exactly this with `canonicalIpVariants()`. Fixed by indexing every IP IOC under all canonical IPv6 forms at cache-build time (zero added hot-path cost; IPv4 has a single form so it's a no-op for the common case). **Runtime-proven** (7/7): an expanded-form IOC now matches a compressed-form log and vice-versa, distinct IPs and domains still behave correctly. New invariant **#554**; security gate **1,032/1,032**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.462.0) — Round 318: EDR poller watermark data-loss hardening + a self-contradictory compliance row.** A multi-agent audit of offense/case lifecycle (traced clean — prior SmartScore fixes intact), cloud/EDR pollers, and compliance/reporting surfaced two verified defects. **(1) Poller watermark data-loss (HIGH):** three page-capped EDR pollers (Splunk, Cisco Umbrella, Cloudflare — the last two from the long-standing backlog, Cloudflare newly found) watermark to `max(event ts)` over a `[cursor, now]` window with a hard page cap but **without an ascending sort** — so when a window holds more events than the page size, the API returns the *newest* N, the watermark jumps to ~now, and the older un-returned events are **permanently skipped every steady-state cycle** (e.g. high-volume DNS through Umbrella). Fixed the **Splunk** default search to sort ascending by `_time` (so the cap returns the oldest N and the window drains over successive polls); the remaining APIs need offset-pagination / endpoint-contract work that can't be runtime-verified here, so all three now emit a **page-cap overflow warning** — the loss is no longer silent — with the full windowed-drain tracked as backlog. **(2) Self-contradictory compliance row (MEDIUM):** ISO 27001 **A.12.4.1 "Event Logging"** keyed its pass/fail on a 30-day check (`hasLogs()`) while its evidence and recommendation describe the 90-day window — a tenant with logs 31–90 days ago but none in the last 30 rendered **status="fail" beside evidence attesting "N events logged in the last 90 days (event logging active)"**. Fixed to key status on `logEvents90d` and return **"partial"** for logs-present (collection verified, retention unverified), matching the hardened HIPAA §164.312(b) control whose comment warns that a "pass" from a recency row-count is a false attestation. New invariants **#552/#553**; security gate **1,030/1,030**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.461.0) — Round 317: two silent-failure defects — the Go punt lane never forwarded a single log, and notification-channel delivery failures were swallowed.** A multi-agent audit of the Go log-processor, storage-tiering/cold-tier, and notification delivery surfaced two verified defects (plus one tracked cold-tier gap). **(1) Go punt lane 100% broken (HIGH):** the shared `kafka.Writer` set a writer-level `Topic` while both `punt()` and `publishDetection()` also set `msg.Topic` — kafka-go v0.4.47 **rejects a message when both are set**, so every `WriteMessages` failed synchronously. Detections were dropped and every unparseable-here line fell through to a silent raw store instead of being forwarded to the Node full-fidelity parse lane (the exact data-fidelity loss the punt lane exists to prevent), with no counter and no log. Reproduced against the pinned module. Fixed by removing the writer-level `Topic` so each message routes by its own `msg.Topic`. **(2) Notification delivery failures swallowed (HIGH):** `dispatchAlertNotifications`'s legacy notification-channel loop called the Slack/Discord/Teams/Telegram/email senders (which return `{success:false}` without throwing) and `safeFetchJson` for webhooks (returns `{ok:false}` on 4xx/5xx without throwing) but **discarded the result** — the surrounding `catch` only fires on a thrown exception, so a revoked Slack webhook (404) or a webhook endpoint returning 500 dropped a security alert with zero trace (no log, no counter). A channel that passed its "Test" and then started failing in production went silently dark. Fixed by inspecting each sender's `success`/`ok` outcome and logging failures. New invariants **#550/#551**; security gate **1,027/1,027**; tsc clean; Go build clean. A remote-backend (S3/GCS/MinIO) cold-read gap — write path deletes PG rows but the query path skips remote refs, silently under-counting long-range queries — is verified and tracked as high-priority backlog. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.460.0) — Round 316: three detection/data-integrity defects — a missed ransomware detection, silent batch-ingest log loss, and UEBA anomaly re-fire storms.** A multi-agent audit of the correlation/Sigma engine, ingest/batch-writer, and UEBA/BLADE surfaced three verified defects. **(1) Missed critical detection (HIGH):** the per-batch threshold dedup keyed the group on a **flat** `log[groupByField]` read, but `fireIfThresholdMet` resolves the group via `resolveEntryField` (ECS payload paths, e.g. `host`→`host.name`). For any rule grouping on a payload-only field (`host`/`hostname`/`url`/…) — including the shipped **ransomware mass-rename** rule (`groupBy: host`) — every match in a flush batch collapsed to one empty key, so only the newest-timestamp group was threshold-checked and a **second host's ransomware burst in the same batch produced NO alert**. Now resolved with the same `resolveEntryField` the count uses. **(2) Silent batch-ingest loss (HIGH):** `/api/logs/ingest/batch` discarded `batchLogWriter.enqueue()`'s boolean, so when the lane was saturated and the durable spool off (default), dropped events were still reported to the shipper as `accepted` — the shipper never retried and the events were **permanently lost** (N in, 0 stored, reported N accepted). Now honors the drop signal (`dropped`, so Fluentbit/Bindplane/OTLP retry), matching every sibling ingest path. **(3) UEBA re-fire storms (MEDIUM):** beaconing (240-min window) and impossible-travel (60-min window) kept seeing the same source events long after the flat **10-min** dedup record expired, re-emitting the identical anomaly every ~3rd cycle — duplicate anomalies, an alert per re-fire, and risk pinned at 100 that never decays. Each anomaly type now dedups against **its own detector window**. New invariants **#547–#549**; security gate **1,024/1,024**; tsc clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.459.0) — Round 315: two concurrency/correctness defects — SOAR cooldown that didn't throttle under an alert storm, and ExQL `tail N` that returned the wrong end.** A multi-agent audit of the ExQL engine, SOAR execution, and auth/tenant-isolation (auth lane: clean, fails closed everywhere) surfaced two verified defects. **(1) SOAR cooldown race (HIGH):** the auto-trigger cooldown throttle read `MAX(created_at)` under only the *per-entity* advisory lock, so two alerts with **different** entity IDs — exactly an alert storm — ran in parallel transactions that never serialized on the throttle: both read the same pre-commit "last run", both passed cooldown, and both fired the playbook, **double-executing containment** (block_ip/isolate_host/disable_user) despite a configured cooldown. The code already fixed this identical race for the concurrency `COUNT(*)` check with a playbook-level lock, but that lock was taken *after* the cooldown read and *only* when `maxConcurrentExecutions > 0`. Fixed by hoisting the playbook-level lock to run **unconditionally, before** the cooldown read, so every entity of the playbook serializes on the throttle. **(2) ExQL `tail N` (HIGH correctness):** on the logs hot path, `tail N` fetched N rows newest-first then did `slice(-N)` — a no-op on an N-length array — so `tail N` silently returned the **same newest N as `head N`**; an analyst asking for the oldest events in a window got the newest. Fixed by reversing the DB fetch order for a tail-only query so it selects the oldest N directly (bounded, no full-table scan), then restoring newest-first order in memory; the multi-tier (ClickHouse/cold) fan-out path is guarded to keep its behavior byte-identical. **Runtime-proven** against live Postgres: `tail 3` now returns the 3 oldest (distinct from `head 3`'s 3 newest). New invariants **#545/#546**; security gate **1,019/1,019**; tsc clean. The entity-source `tail` sites (offenses/alerts/etc.) are triaged as backlog. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.458.0) — Round 314: the /roles security tab was a dead mockup — MFA/session controls that looked applied but did nothing (HIGH, deceptive UI).** An uploaded feature/button audit flagged the entire **`/roles` MFA · Sessions · Audit** tab as static: `<Switch defaultChecked>` with no `onCheckedChange`, buttons with no `onClick`. Verified against current source — real: a security admin toggling "Require MFA for all users", clicking "Terminate session", "Save Session Settings", "Export Log", or a provider "Configure" button believed a security action applied when **nothing happened**. Fixed by wiring every control that has a backend and honestly disabling the rest: **"Require MFA for all users" → `POST /api/admin/mfa-policy`** (reflects real state); the **Active Sessions table now renders the REAL tenant session list** (`GET /api/security/sessions/tenant`) with **Terminate → `/sessions/:id/revoke`** and a working **Refresh**; **Export Log** performs a real client-side CSV export of the loaded audit events. Controls with no backend (SSO Okta/Duo/Azure setup, session timeout/IP-binding policy, backup-codes, org-TOTP) are now rendered **`disabled` with an explanatory tooltip** so they can no longer deceive. tsc clean, Vite build clean, new invariant **#544** (gate 1,014/1,014). The remaining ~25 MEDIUM/LOW dead-control findings and 4 stale-test findings from the audit are triaged and tracked. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.457.0) — Round 313: fixed the app-wide UI defect — CSP-blocked service-worker registration that served stale, broken cached pages.** Ran a real authenticated browser crawl of all **70 UI routes**: every page rendered with no JS errors and no failed API calls **except one systemic problem present on 100% of pages** — a Content-Security-Policy violation. The service-worker registration lived in an **inline** `<script>` in `client/index.html`, but the app CSP is `script-src 'self'` (no `unsafe-inline`/nonce/hash), so the browser **refused it on every load**. Worse, it registered `/sw.js` **without a version query**, so `sw.js` pinned its cache name to a constant and its cross-deploy purge never fired — the exact stale-cache trap its own code comment warns about (dead content-hashed chunks → **ChunkLoadErrors, "new pages don't load"** across the whole UI). **Fix:** moved registration to an external same-origin file (`client/public/register-sw.js`, CSP-compliant) that registers `/sw.js?v=<bundle-hash>` — so each deploy installs a fresh worker that **purges the stale cache** and reloads once into the correct assets. **Proven live:** rebuilt + booted the stack, browser-verified `register-sw.js` loads (200) and **CSP inline-script errors dropped from 70 → 0**; all pages (incl. `/soc-command-center`) render clean. New invariant **#543**; security gate **1001/1001**; tsc clean; smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.452.0) — Round 308: feature pages stop breaking after an update — stale-chunk self-heal.** Fixes the reported "half the buttons on the new-feature pages don't work / pages don't load at all, with red console errors." Root cause: stale content-hashed JS chunks served across a deploy. The service worker used a **constant cache name** (`exsiem-v1`), so its `activate` purge never fired on a new build — old chunks and a stale `index.html` were served indefinitely; a tab open across a deploy then requested an old chunk hash the new server no longer has → **ChunkLoadError**, so that lazy-loaded page never mounts ("doesn't load at all") and its buttons/dialogs are dead, while already-cached pages keep working (= "half the features broken"). Fixes: (1) **`lazyWithReload`** — a drop-in `React.lazy` replacement (all 91 page imports) that, on a failed dynamic import, reloads **once** to fetch the fresh `index.html`+hashes, guarded by `sessionStorage` so a genuinely-missing chunk surfaces to the ErrorBoundary instead of reload-looping; (2) the **service worker cache name is now versioned by build** (`/sw.js?v=<appVersion>`), so each deploy installs a fresh SW that purges the old cache, and route HTML is no longer precached so a stale document can't reference dead chunks. `tests/chunk-reload.test.ts` (7/7); tsc clean; client build clean; security gate green. **If you're seeing this now, hard-refresh once (Ctrl/Cmd+Shift+R) to clear the currently-cached stale worker — it self-heals from then on.** See [CHANGELOG.md](CHANGELOG.md).
>
> **(2.451.0) — Round 307: ClickHouse S3 cold tiering — the $/PB storage lever, opt-in and off-path byte-for-byte unchanged.** The at-scale raw store (`security_logs`) can now age old parts off hot NVMe onto S3-class object storage while staying **fully queryable through the same engine** — no query-federation seam, one query language. With `CH_S3_TIER=on`, `server/clickhouseClient.ts` emits a **two-expression TTL** (`TO VOLUME 's3'` at `CH_S3_TIER_DAYS`=30, then `DELETE` at `CH_RAW_TTL_DAYS`=90) and attaches a `hot_cold` storage policy; an operator can force-move partitions now via `POST /api/clickhouse/move-cold` and watch the split via `GET /api/clickhouse/storage-tiers` (bytes/parts/rows per physical disk from `system.parts`). **Off by default** — the app only references the policy by name, so the S3 disk is an operator-provisioned server concern; single-node and the chdb dev server keep the plain single-DELETE TTL, **provably unchanged** (19/19 live CH round-trip green with the flag off). Reproducible end to end without a cloud account: `bench/pb-harness/docker-compose.s3.yml` runs the firehose into ClickHouse + MinIO with the `hot_cold` policy (`ch-s3-config/storage.xml`). New invariant **#539**; gate 975/975; tsc clean; smoke 13,882; compose + storage.xml config-validated. **Full S3-tiering merge needs clickhouse-server + object storage** (the chdb dev engine has no multi-disk config) — the harness provides that path. See [CHANGELOG.md](CHANGELOG.md). A multi-agent audit of the SOAR / UEBA-BLADE / compliance / offense-lifecycle subsystems (SOAR and compliance came back clean beyond LOW notes) surfaced two real detection bugs, both from a *conflict between two prior hardening rounds*. **(1) SmartScore clobbered engine-authored risk:** BLADE/UEBA create offenses directly with an authoritative `riskScore` (90/70, `source:"blade_engine"`); the F-002 hardening then made BLADE **link its behavioral alert** to that offense — which defeated SmartScore's alert-less skip-guard (`relatedAlerts.length===0`), so the 5-min rescore recomputed from that single alert and overwrote **90 → ~35**, silently demoting genuine critical behavioral incidents below triage thresholds. Fixed by guarding on **source** (`blade_engine`), not alert count. **(2) Impossible-travel was data-starved:** the detector compares two logins up to **30 min** apart, but the cycle only fed it the last **10 min** of logs (like beaconing before its own fix) — so a real NYC→Tokyo login pair 11–30 min apart was **structurally invisible and silently missed**. Fixed with a dedicated 60-min travel window built from the in-memory baseline logs. **Both runtime-proved** against live Postgres + the real engines: a BLADE offense keeps riskScore 90 while a normal stitched offense still rescores (0→42); impossible-travel now fires on a 19-min-apart pair. New invariants **#537/#538**; gate 964/964; tsc clean; smoke 13,882; blade-detectors 44 + ueba-detectors 41 green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.449.0) — Round 305: the ingest log normalizer is hardened against prototype-pollution field injection.** A log record can arrive as parsed JSON, and `JSON.parse('{"__proto__":{…}}')` materializes an OWN enumerable `__proto__` key. When the normalizer copied a caller-supplied raw record key-by-key into a fresh object (`flat[k] = extraRaw[k]`), a `__proto__` key with an object value triggered the `[[Set]]` prototype trap — poisoning that object's prototype chain, which the alias-probe reads then surface as **spoofed normalized fields** (a fake `src_ip` / `user` / `action` written into the stored, searchable event). No global `Object.prototype` pollution, but a real ingest data-integrity/injection vector (and a latent footgun for any future caller that wires a JSON body into `extraRaw`). A `_DANGEROUS_KEYS` guard ({`__proto__`, `constructor`, `prototype`}) is now applied at every point attacker-controlled keys are copied — the record copy loop, the residual-label harvest, and the event_data copy. `tests/normalizer-proto-pollution.test.ts` (13/13) proves no global pollution and — with a benign field present so the result is non-vacuous — that `src_ip`/`user`/`action` from a `__proto__`/`constructor` member are **not** injected, while legitimate fields still normalize; confirmed the test fails without the guard and passes with it. tsc clean, security gate green.
>
> **(2.448.0) — Round 304: log-pipeline rule regexes can no longer smuggle a ReDoS onto the agent fleet.** A pipeline rule's `messageRegex` / `field.regex` / redact patterns run synchronously against every event on each agent's single event loop with no per-match timeout — so a catastrophic pattern (`(a+)+`, `\d+\d+`, `.*a.*a.*b`) from an operator with pipeline write access (or a MITM server) freezes the whole tenant's fleet on one crafted log line. The authoritative **server** validator, which gates what gets stored and distributed, was checking only that the regex *compiled* — strictly weaker than the agent's own guard, so a ReDoS rule persisted and shipped. Now `compilableRegex` runs the same `isSafeRegex` shape/degree/overlap guard as the custom-parser hot path (and the assembler drops any already-stored ReDoS rule). As part of this, `hasAdjacentOverlapQuantifiers` gained a **precise char-class mask** so the common disjoint `\s*[\w.-]+` redaction form is no longer a false positive while `[a-z]+[a-z]+` still is — strictly more accurate, also helping the custom-parser/Sigma path. The agent's edge guard (MITM defense-in-depth) was extended to catch the polynomial-degree and same-set-overlap classes it previously missed. Server + agent pipeline tests extended (ReDoS rejected everywhere, legit `\s*[class]+` still accepted, stored-ReDoS rule dropped by the assembler); all ReDoS suites still green, tsc clean, security gate green.
>
> **(2.447.0) — Round 303: Purple Team drills no longer page the SOC, fire SOAR, or pollute offense/SLA metrics.** The continuous detection-validation feature injects attack telemetry into the real ingest pipeline so real rules fire and coverage is measured — but the resulting alert is a **drill, not an incident**, and until now those `simulatedAttack`/`purple-team-simulator` markers were honored **nowhere downstream**: a coverage run created real, indistinguishable alerts that paged analysts (PagerDuty/Slack/Teams/email — critical severity bypasses the rate cap), executed SOAR response actions (block_ip/isolate), auto-created **offenses** (inflating offense counts, SLA timers, and compliance metrics), and persisted for the full retention window. Fixed in `createAlertFromRule`: a trigger from `source="purple-team-simulator"` (or `rawPayload.simulatedAttack`) now **tags the alert `simulated`**, and simulated alerts **skip SOC notifications, skip SOAR playbook triggers, and never auto-create an offense** — the tagged alert persists as the drill record and still feeds the coverage scorer (which attributes by `source_log_ids`, never offenses). `dispatchAlertNotifications` also carries a defense-in-depth simulated-tag short-circuit for any other caller. **Runtime-proved** against live Postgres + the real correlation pipeline: a high-severity drill scenario still scores **detected**, its alert is tagged `simulated`, and **zero offenses** are created. New invariant **#536**; gate 958/958; tsc clean; purple-team-safety 12/12. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.446.0) — Round 302: historical reparse now reaches the ClickHouse tier — retroactively repair the at-scale event store, not just the hot buffer.** Round 299 added reparse for the Postgres hot/warm tier; at petabyte scale the history lives in ClickHouse, so `POST /api/logs/reparse` gains `tier:"clickhouse"`: it reads stored rows, re-runs the CURRENT parser chain, and repairs the extracted fields IN PLACE via per-id CH mutations — under the SAME safety contract (dry-run by default, in-place by id, never downgrade a good vendor parse, tenant-scoped) plus a harder apply cap (`REPARSE_CH_APPLY_MAX`, default 2000) because CH mutations are heavy while reporting stays cheap. Live-proved against a real ClickHouse engine (embedded 25.x): a stale `raw` row whose text now routes to `parseCiscoASASyslog` gets directional src/dst/port repaired through actual CH `ALTER … UPDATE` mutations, an already-good row is not downgraded, a second apply is a no-op, tenant isolation holds (15/15). Invariant #535 (gate 953/953), PG reparse suite still 16/16, smoke 13,882.
>
> **(2.445.0) — Round 301: Purple Team (continuous detection-validation) scores by evidence, not a time window — coverage can no longer be inflated by background traffic (HIGH).** The built-in breach-and-attack simulator injects MITRE ATT&CK telemetry into the real ingest pipeline and scores how many detection rules fired. The scorer marked a scenario **detected (100 pts)** if *any* tenant alert in the ~7 s window had a title/description containing a generic expected token ("powershell", "rdp", "ntlm", "sudo") — with **no attribution to the injected attack**. On a live tenant with real traffic that meant an unrelated background alert could score a genuinely-**missed** scenario as fully covered, inflating the coverage number — the exact failure a detection-validation tool must never have. (The `partial` path had a MITRE-technique attribution guard, but it keyed on `alerts.mitreTechniqueIds`, which the correlation engine never populates — so it was effectively dead.) Fixed by attributing alerts to a scenario by **evidence**: each injected log now carries a pre-minted id (batchLogWriter honors `entry.id`, threaded into `alerts.source_log_ids` by the correlation engine), and both `detected` and `partial` are scored only from alerts whose `source_log_ids` intersect the scenario's injected ids. **Runtime-proved end-to-end** against live Postgres + the real correlation pipeline: a scenario with a matching rule scores detected and attributes the exact firing rule; a scenario with no rule but a background "mimikatz/lsass" alert in the window now correctly scores **missed** (old code: 100). New invariant **#535**; gate 948/948; tsc clean; purple-team-safety 12/12. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.444.0) — Round 300: the entire built-in parser corpus is proven — and locked in CI — free of catastrophic-backtracking ReDoS.** "Fix the defects in all of the parsers": an empirical audit of **every regex literal in `logParsers.ts`** (13,883 vendor patterns, which never pass through the `isSafeRegex` guard that screens untrusted input) found **zero** exponential and **zero** super-quadratic regexes — the worst are clean O(n²) unanchored `key=value` scanners (measured growth exponent ~2.0), already bounded on the ingest hot path by `_MAX_PARSE_BYTES` (16 KB cap) **and** `LONG_UNBROKEN_RUN` (any ≥2048-char delimiter-free run is short-circuited to raw normalization before the parser chain). The two literals the nested-quantifier detector flags are the classic SAFE "unrolled loop" disjoint form (flat <0.2 ms at n=8000). Rather than fabricate rewrites for non-defects, this **locks the guarantee in**: new `tests/parser-corpus-redos.test.ts` (15/15) does a deterministic AST scan of every literal (no unreviewed nested-quantifier / narrow overlap; two known-safe forms allow-listed by exact body), asserts the hot-path length guards exist and run before the parser chain, and behaviorally proves `parseLogLine()` stays fast on the worst adversarial 16–20 KB lines — so a future parser edit cannot silently introduce a hang. `hasNestedQuantifier` is now exported so the gate screens with the real shipped detector. tsc clean, security gate 942/942, smoke 13,882.
>
> **(2.443.0) — Round 299: historical reparse — retroactively apply a parser fix to logs already stored.** When a parser is fixed, a shadowing collision resolved, or a dead vendor parser wired in (as this session has done repeatedly), the improvement can now be applied RETROACTIVELY: `POST /api/logs/reparse` re-runs the CURRENT parser chain over already-stored raw text and repairs the extracted fields (source_ip / user / action / port / parser) IN PLACE — a capability most SIEMs lack (their historical index is frozen at ingest-time parse quality). Safe by construction: **dry-run by default** (reports how many rows would change + the before/after parser distribution, writing nothing), updates rows in place by id (never re-ingests/duplicates), **never downgrades** a good vendor parse to a generic one, admin-gated + tenant-scoped + row-bounded + audited. Live-proved against Postgres: a row stored as a stale generic parse whose raw text now routes to `parseCiscoASASyslog` gets its directional src/dst/port repaired, while an already-well-parsed row is left untouched; a second apply is a no-op (16/16). Invariant #534 (gate 942/942), smoke 13,882.
>
> **(2.442.0) — Round 298: detection coverage is now DURABLE and visible — a restart-safe time series + a UI panel that shows silent breaks.** Building on Round 296, coverage snapshots persist to a new `detection_coverage_snapshots` table, so the ATT&CK coverage history survives restarts instead of living only in memory. The restart-safety matters: the silent-break diff now HYDRATES its baseline from the durable table before comparing, so a process restart between a good run and a break can no longer reset the baseline and suppress the very regression the feature exists to catch (live-proved: after clearing the in-memory cache, a break is still flagged against the DB baseline). A new **Continuous Detection Validation panel** on the Purple Team page renders the coverage trend (color-coded bars, red = a run with a regression) and, front-and-center, the list of detections that silently broke. `GET /api/detection-validation/history` now reads the durable series. 15/15 live tests (adds durable-history + restart-survival), invariant #533 (gate 936/936), client build clean, smoke 13,882.
>


> **(2.441.0) — Round 297: SOAR playbook-step secrets encrypted at rest + redacted on read (MEDIUM).**
> A SOAR step's `action_config` carries live secrets — a ticketing/IdP `apiToken` (Authorization: Bearer), a Slack/Discord `webhookUrl` (embeds a token), custom auth headers — stored **plaintext** and returned in cleartext by `GET /api/soar/playbooks/:id` and `.../:id/steps` (isAuthenticated-only), so **any** tenant user incl. a read-only viewer could harvest them. New helpers now encrypt the secret sub-keys at rest on every write, decrypt at the single execution read-point, redact on every read/response/export, and restore blank/masked values from the stored secret on edit (no wipe). Legacy plaintext is dual-read + re-encrypted on save. New test: `soar-action-config-secrets` (17, encrypt→decrypt→redact→merge round-trip). tsc + security + smoke gates green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.440.0) — Round 296: continuous detection validation — catch a detection that silently STOPS firing before an attacker does.** ExSIEM now periodically re-runs the purple-team ATT&CK scenario library through the LIVE detection pipeline (`DETECTION_VALIDATION=on`, leader-only, hourly-floor), tracks per-scenario coverage over time, and — the SOC-critical part — raises a **high-severity `T1562.001` (Impair Defenses) alert the moment a detection that PREVIOUSLY fired stops firing**. The failure this closes: a rule edit, parser change, field rename, or schema drift silently breaks a detection — nothing errors, the rule just quietly never matches again, and nobody notices until an incident is missed. A detected→missed transition IS a security event and is alerted as one; still-broken and never-detected scenarios don't re-alert (no fatigue), and alerts are cross-node deduped. New `GET /api/detection-validation/history` (coverage time series) + `POST /api/detection-validation/run` (analyst-gated on-demand cycle). Live-verified against Postgres: the break→alert→dedup→recovery lifecycle proven end to end (13/13), invariant #532 (gate 931/931), smoke 13,882. Most SIEMs never check their own detections still work — this one does, continuously.>
> **(2.439.0) — Round 295: generic BSD-syslog catch no longer shadows late-chain vendor parsers (HIGH).**
> The Round 281 late-chain wiring dispatched ~1,601 previously-dead vendor parsers **after** the generic `syslog3164-bsd` catch-all — but that catch matches the standard `Mon DD HH:MM:SS host tag: msg` frame and **returns immediately**, so any late-chain vendor whose real-world lines arrive syslog-forwarded and which has **no early-chain twin** (e.g. Semperis ADFR, HarfangLab EDR) was claimed as the generic `syslog3164-bsd` and never reached its vendor parser — losing the vendor category, extracted fields, and detection routing. Runtime-reproduced (a `SemperisADFR:` line → `syslog3164-bsd`), fixed by moving the whole BSD catch to run **after** the late-chain block and still **before** the kv-generic fallback; auth-tag lines (`sshd`/`sudo`/…) still route to `parseAuthLog`, generic syslog still normalizes. (The upstream audit's "802 shadowed" figure was overstated — vendors with a hand-ordered early parser, e.g. QRadar/Splunk/Okta/Tenable, were never shadowed; verified at runtime.) New invariant **#531** locks the ordering; two corpus lines lock the routing. Gate 927/927; corpus 680; smoke 13,882; Go↔Node parity 0 mis-claims. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.438.0) — Round 294: non-spoofable global slow-parse degrade closes a rotating-IP ReDoS DoS (HIGH).**
> The runtime slow-parse defense (poison quarantine) accumulated strikes **per source IP** — trivially spoofable over UDP — so a flood with **randomized source IPs** never accumulated strikes on any one IP, was never quarantined, and kept the parser workers pinned on full (slow) parsing, stalling ingest for every tenant. A new **global** slow-parse counter (`SYSLOG_GLOBAL_POISON_STRIKES`, default 20/min) increments on every slow batch **regardless of source**; when it trips (a symptom no spoofed IP can hide) the whole listener drops to **header-only parsing** for a cooldown (events still ingested — graceful degrade). Fed on the normal and fast-lane paths, honored alongside the per-source quarantine. New test: `syslog-global-poison-guard` (9). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.437.0) — Round 293: NUL bytes no longer silently dead-letter ingested events.**
> A NUL byte (U+0000) in a log line silently dropped that event (MEDIUM). PostgreSQL text/jsonb can't store a NUL, so a NUL-bearing row aborts the fast `COPY` path, then the `unnest` insert, and is finally **dropped (dead-lettered)** by the bisect isolator — an attacker who gets a log line ingested with an embedded NUL (crafted username/filename/URL with `%00`) **silently deletes that exact event** from the SIEM (anti-forensics), and a NUL stream collapses ingest throughput for co-located logs. `batchLogWriter.normalize` (the common sink for every ingest path) now strips U+0000 from every string field, keeping the data and the fast COPY path (`.includes()`-guarded, cheap at high EPS). New test: `ingest-nul-strip` (7). tsc + security + smoke gates green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.436.0) — Round 292: ClickHouse HA posture + pivot projections — the "more reliability, more speed" round, live-verified.** `CH_REPLICATED=on` switches `security_logs` to `ReplicatedMergeTree` coordinated by ClickHouse Keeper: every part on ≥2 replicas, node death a non-event, retried inserts exactly-once via replica block dedup (pairs with `wait_for_async_insert=1`); the engine switch touches table creation ONLY — all queries/inserts stay engine-agnostic — and `bench/pb-harness/docker-compose.ha.yml` ships a working Keeper + 2-replica topology with a chaos step (kill a replica mid-run; `measure.sh` still verifies stored == produced on the survivor). New **pivot projections** (`proj_by_source_ip`, `proj_by_user`, default on, env off-switch) keep alternate `(tenant_id, entity, timestamp)` sort orders inside the same table so entity pivots are index lookups, not full scans — live-proved at 300k rows: the user pivot (previously UNINDEXED) reads from `proj_by_user` via primary-key binary search, **5/36 granules**, with row-set equivalence proven against projections force-disabled; the optimizer correctly kept the base table for source_ip at toy scale (existing bloom index suffices there — the planner costs both, projections can never slow a query). Projections exclude `raw_line` so storage overhead stays well under a second copy. Live suite grew to 19/19; invariant #530 (gate 923/923); smoke 13,882.
>
> **(2.433.0) — Round 289: log-source edit no longer wipes stored cloud credentials.**
>
> **(2.435.0) — Round 291: syslog events attributed to the matched source's tenant (HIGH).**
> The syslog listeners resolve the sending device's Log Sources row by IP — carrying the correct per-source `tenantId` — but `processBatch` wrote every event under the global **default** tenant, using the source config only for rate/parser/multiline. So a genuine tenant-B device's logs landed in the default tenant (and superadmin dashboards), never tenant B, and all tenants' syslog **commingled** where default-tenant viewers can read it (tenant-isolation break; independently found by two audits). The write tenant is now `srcCfg.tenantId` when a source row matched, default only for unmatched. Added opt-in `SYSLOG_REQUIRE_SOURCE_MATCH` to drop unmatched-IP traffic (forged-telemetry injection guard) in multi-tenant deployments. New test: `syslog-tenant-attribution` (4). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.434.0) — Round 290: OIDC JIT hardening + SAML login-event pipeline.**
> Two SSO audit follow-ups. **(MEDIUM)** open JIT provisioning auto-created any IdP-authenticated account at the schema-default role `analyst` (write/triage) with no domain restriction — with the default Google issuer, *any Google account* could self-provision. New SSO users now default to **`viewer`** (`OIDC_DEFAULT_ROLE`, clamped low-priv), applied to the INSERT only so existing users are never downgraded on login; an optional **`OIDC_ALLOWED_EMAIL_DOMAINS`** allowlist (default empty) refuses unlisted domains when set. **(LOW)** SAML logins bypassed the login-event / anti-abuse pipeline (no `login_events` row, no new-IP anomaly detection) — the ACS handler now routes success/failure through `recordLoginEvent` at parity with native/OIDC. New test: `oidc-jit-saml-loginevent` (11). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.433.0) — Round 289: log-source edit no longer wipes stored cloud credentials.**> The log-source read paths omit the `pollCredentials` secret sub-fields, so an edit that resubmits `pollCredentials` to change a non-secret field sends the secrets back blank. `PATCH /api/siem/log-sources/:id` did a full-object replace — encrypting the blank secret and **overwriting the stored credential with nothing** (MEDIUM), so ingestion silently failed on the next poll. A new `mergePollCredentialSecrets()` restores any blank/masked secret sub-field (and custom-header secret) from the stored decrypted creds before re-encryption; a re-typed secret still replaces the old one (mirrors the EDR unmask round-trip). New test: `poll-credentials-merge` (8). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.432.0) — Round 288: cloud-side SSRF — outbound probes pinned via guardedFetch.**
> An audit of the cloud metadata / outbound-fetch surface found the SSRF guard strong and nearly all fetchers already connect-time-pinned. Four admin-gated probes still on the "pre-flight check + raw `fetch()`" pattern (DNS-rebinding TOCTOU) are migrated to `guardedFetch` (checked IP == connected IP; refuses redirects) — all MEDIUM: the **CSV import** used only a **literal**-hostname check so a host resolving to an internal IP was a **direct SSRF** (now DNS-resolving + pinned); **testAiModel** and the **Okta/Duo** MFA tests re-resolved independently at connect; and **aiService**'s custom endpoint used a **weak inline private-range regex** (missed IPv6 ULA/CGNAT/octal) — now `guardedFetch`, private allowed only for trusted-local model hosts, metadata always blocked. New test: `ssrf-toctou-guardedfetch` (11). tsc + security + SSRF gates green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.431.0) — Round 287: SSO account takeover via email-based id rebind (HIGH).**
> `storage.upsertUser`'s email-conflict fallback did `db.update(users).set({ ...userData })` with `userData.id` = the OIDC `sub` — **rewriting an existing SSO-managed account's primary key** to the caller's sub while keeping its role/tenant. So a login presenting `sub=<attacker>` + `email=<victim>` at a permissive/rogue IdP (one omitting `email_verified`, which the caller accepted) could take over the victim's account, inheriting role and tenant. `upsertUser` now permits the rebind **only when the email is IdP-verified** (`auth.ts` passes `claims.email_verified === true`); the password-account refusal is unchanged. New test: `sso-email-rebind-guard` (5). Together with Round 285 this closes both HIGH findings from the OIDC audit. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.430.0) — Round 286: cross-tenant ingest-source creation via body.tenantId (HIGH).**
> `POST /api/siem/log-sources` took its target tenant from `req.body.tenantId || req.tenantId` for **every** caller. `requireAdmin` admits an ordinary tenant admin, and `enforceTenantIsolation` evaluates `?tenantId OR body.tenantId` with the **query winning** — so a tenant-A admin could POST `?tenantId=<own>` (passing the isolation guard) with body `{tenantId:<victim>}`, creating an ingest source **owned by the victim tenant**. The response returns a valid webhook ingest **token** for it → cross-tenant log injection / data poisoning under the victim tenant. Only a superadmin's `body.tenantId` is now honored; a regular admin is pinned to their session tenant (mirroring the compliance/EDR routes). New test: `log-source-tenant-pin` (3). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.429.0) — Round 285: account deactivation was dead code on the SSO/API-key paths (HIGH).**
> Every account-deactivation guard on the OIDC, SAML, and API-key auth paths is written `(dbUser as any).isActive === false`, reading the object from `storage.getUser()` — but its explicit-column projection (and `getUserByEmail`'s) **omitted `users.isActive`**, so the field was always `undefined`, `undefined === false` is always false, and **none of the guards ever fired**. A deactivated/offboarded/compromised user could re-login via SSO and mint a fresh session with their old role, and any API key they owned kept authenticating (revocation deletes sessions, not keys). Native password login reads the full row, which masked it. Both projections now select `isActive`, restoring every guard — a one-line data fix. New test: `getuser-isactive-projection` (5). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.428.0) — Round 284: SAML assertion replay guard + deactivated-account rejection.**
> An adversarial audit of the SAML SSO flow found the crypto validation strong (response+assertion signature enforced, XSW-resistant, audience/freshness checked, role/tenant never from the assertion). Two gaps closed. **(MEDIUM)** `validateInResponseTo:"ifPresent"` leaves IdP-initiated (unsolicited) Responses — which carry no `InResponseTo` — bypassing node-saml's replay cache, so a validly-signed assertion captured from a proxy/TLS log could be POSTed to the ACS repeatedly within its `NotOnOrAfter` window; each assertion ID is now single-use (per process, 10-min TTL) in both verify callbacks, preserving IdP-initiated SSO. **(LOW→MEDIUM)** the SAML callbacks never checked `isActive`, so a deactivated user could complete the handshake (cookie + misleading `login_success`); both now reject `isActive===false`. New test: `saml-replay-deactivated` (8). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.427.0) — Round 283: the petabyte benchmark harness — reproducible-by-anyone receipts, with zero-drop CHECKED, never assumed.** `bench/pb-harness/` is a `docker compose up` topology (loadgen → Redpanda → go-processor → ClickHouse) that anyone — including a skeptic — can re-run: the load generator emits a **deterministic, seed-fixed, corpus-shaped traffic mix** (30% FortiGate kv, 20% Cisco ASA, 15% Linux auth, 10% PAN-OS CSV, 10% JSON, 5% syslog-headered CEF, 10% punt-exercising raw) and counts ONLY Kafka-ACKed events; `measure.sh` polls ClickHouse until the stored count reaches the produced count — **a stalled drain exits 1 as a detected drop** — then reports sustained end-to-end EPS, drain time, and the $/PB/day arithmetic with the formula printed so nobody has to trust it. The harness ClickHouse schema mirrors the production table byte-for-byte (codecs included) — no benchmark specials. Executed in this environment (4-core Xeon @2.10GHz, 30s sustained): **189,478 EPS parse-lane, 5.68M lines, 0 errors (~47k EPS/core on the realistic mix)** — the parse stage is not the bottleneck; the compose harness measures the Kafka/ClickHouse end-to-end ceiling on real hardware. Invariant #529 locks the honesty properties (failed produces excluded from counts, loud drop detection, production-mirrored schema). Gate 917/917, smoke 13,882. No SIEM vendor publishes reproducible PB-class benchmarks — this is the receipt printer.
>
> **(2.426.0) — Round 282: the Go firehose lane claims the real-world volume kings — punt rate 56.8% → 46.0% at 0 mis-claims.** Driven by a punt analysis over the CI corpus, seven high-volume vendor families are now parsed at firehose speed in `go-processor` with identity extraction that MIRRORS the Node chain (CI-enforced by the parity harness): Cisco ASA/FTD/IOS (directional ASA connections, FTD DstPort-preference, AAA user extraction — the Round-281 Node fixes, in Go), Linux auth logs (sshd/sudo/systemd/CRON/pam with Node's exact user-capture semantics), Palo Alto CSV (exact column positions), FortiGate, SonicWall, Juniper RT_FLOW + Junos UI, Meraki. CEF/LEEF gates fixed from prefix-only to CONTAINS — syslog-headered CEF (`<13>… host CEF:0|…`), i.e. most real CEF, no longer punts. Parity over the 678-line corpus: **366/366 identity-field agreements, 0 mis-claims**; mixed bench unchanged at 7.6µs/line (~131k EPS/core). 12 new Go tests + invariant #528 (gate 907/907). The corpus over-represents the 293-family long tail by design — real traffic, dominated by firewall/auth/CEF volume, punts far less.
>
> **(2.425.0) — Round 281: enterprise parsing — 1,635 dead parsers found (1,601 wired, 34 duplicates deleted), five shadowing collisions fixed, and the Go firehose lane gets an enforced parity + punt contract.** A reachability audit found **42% of all parser functions were unreachable dead code** — whole authored vendor batches (identity/SIEM/MDM/GRC, the AD-security batch, HAProxy) with no dispatch sites, silently counted in the README number. A hard-asserted codemod wired all 1,601 real parsers late-chain (after the hand-ordered vendor chain, before kv-generic — adds coverage, can never steal; warm-path cost unchanged thanks to the affinity memo) and a new gate invariant re-runs the reachability scan forever: **a parser without a call site can no longer exist**. Five documented parser-shadowing collisions fixed and corpus-locked (Forcepoint's `action=DROP` land-grab, Prisma's bare-`policyId` JSON grab that also leaked `[object Object]` usernames, google-workspace's bare `actor.email` grab, OpsGenie/Lacework's generic `{alertId,severity,status}` grabs, and generic-Cisco mangling ASA connection direction + FTD ports) — with the Microsoft cloud-security batch now dispatching BEFORE generic alert-shape batches. Corpus 665 → **678/678**. For PB scale, the Go lane (bench: **~133k EPS/core mixed** vs Node's ~50k warm) now has an ENFORCED fidelity contract: `tools/parity-go-node.mjs` proves over the whole corpus that Go **may punt, never mis-claim** (293/293 identity-field agreement, 0 violations — one real divergence found and fixed), and a new **punt topic** forwards Go-unparseable lines to Node's full 3,864-parser chain (`PUNT_TOPIC` + `PUNT_CONSUMER=on`) instead of freezing them as raw. Parser count corrected to the honest 3,864. Gate 902/902, smoke 13,882.
>
> **(2.424.0) — Round 280: petabyte-scale S1 — the ClickHouse tier is live-verified for the first time (and it wasn't going to work), plus a CH-primary read mode.** First-ever bring-up against a real engine (embedded ClickHouse 25.8 via the new chdb-backed `tools/ch-dev-server.py`, `npm run ch:dev` — no clickhouse-server binary, no Docker) surfaced **three latent wire-format defects** that would have broken any stock deployment: ISO-`Z` timestamp inserts rejected by `date_time_input_format=basic` (every batch insert threw → dual-write silently degraded to PG-only forever), strict `{x:DateTime64}` param casts rejecting ISO-`Z` (every time-bounded CH query failed → ExQL fan-out silently served ZERO ClickHouse rows), and naive read-back strings parsed in the local timezone (CH-tier rows skewed by the server/client offset). All fixed stock-server-safe; timestamps now round-trip to the exact millisecond UTC. New **`EXQL_CH_PRIMARY=on`** makes ClickHouse the primary event tier — consulted on EVERY time-bounded query, the PB-scale posture where PG shrinks to a hot buffer (live-proved: a CH-only row invisible with the flag off is served with it on, plan-labeled and tier-labeled). Dual-write **tier parity proven under stress**: 67k-EPS burst + flood-limited runs → PG vs CH counts matched exactly (zero divergence); paced within per-source thresholds → **4,000/4,000 (100.0%)** to both stores. Schema v2 codecs (`DoubleDelta` timestamps, `ZSTD(3)` messages), 17-check live suite (self-skips without `CLICKHOUSE_URL`), invariants #521–#524 (gate 889), roadmap in `docs/PETABYTE-SCALE.md`. Honesty note: dev-shim throughput is a correctness harness, not a CH-server benchmark — 12.8k EPS (PG COPY) remains the proven pipeline number until the S3 reproducible harness.
>
> **(2.423.0) — Round 279: ecosystem breadth — real-data parser corpus expanded 397 → 665 verified vendor lines.** The one area Splunk-class tools still clearly led (vendor-family coverage proven against real data) narrows sharply: **distinct vendor parsers exercised by the CI corpus jumped 137 → 293**. Every added line was machine-verified to route to a genuine (non-generic) vendor parser and extract its fields — dropped otherwise, so the number is honest, not aspirational. New families across firewall/NGFW (OPNsense, Stormshield, Zyxel, Sangfor, Cato, Versa, NSX-T, Panorama, Illumio, AWS/Azure Network Firewall, SD-WAN, Tufin/AlgoSec/FireMon), identity/SSO/PAM (CyberArk, Pulse Secure, RSA SecurID, BeyondTrust, Delinea, Keycloak, ForgeRock, PingFederate, Vault, ADFS, Teleport, Cisco AnyConnect), cloud/SaaS (AWS Macie/Inspector/Security-Hub/Bedrock, Azure Firewall/Front-Door/OpenAI, GCP Cloud-Armor/SCC, OCI/Alibaba/Tencent, Vertex AI), endpoint/email (HarfangLab, Cynet, Sekoia, Sublime, Cofense, IRONSCALES, Abnormal, Agari, Vade), IDS/DLP/WAF (Suricata-class NDR, Symantec/Digital-Guardian/Code42 DLP, Wallarm/Signal-Sciences/Imperva/Fastly WAF, threat-intel feeds), and web/db/net (Tomcat, Spring Boot, Envoy, Kong, Arista, A10, Ruckus, Avi). Corpus authoring also surfaced a dead parser (`parseSemperisADFRSyslog`, no dispatch site) — tracked for a follow-up. tsc clean, count-consistency + security gate green.
>
> **(2.422.0) — Round 278: extraction depth + residual field harvest.** "Our parsers extract the majority of the data" is now measurable AND self-correcting: structured k=v pairs a vendor parser matched but didn't lift into first-class fields are harvested into ECS `labels` on every stored row (bounded 24 pairs, first-class keys never duplicated — live-proved: `policyid`/`sessionid`/`service` from a Fortinet line land searchable in `normalized_payload.labels`), and Parse Health now shows a per-source **extraction depth %** (structured tokens present vs fields extracted) beside the fallback rate — shallow parses are visible the way no-parses are. Also live-proved this round: per-source timezone enforcement from 277 (`Jul 21 08:00` device-local at -420 → stored 15:00 UTC exactly). 12 new tests + invariant #520 (gate 879/879).
>
> **(2.421.0) — Round 277: per-source config enforcement, multi-line joining, header-CSV context.** The Log Sources table's parserType / rate limits / parserConfig are now ENFORCED at ingest (matched by device IP/CIDR, refreshed 30s, fail-open): per-source EPS ceilings, per-source RFC3164 timezones (Splunk-props-style, `parserConfig.timezoneOffsetMinutes`), parser-pin validation (pinned source parsing as something else is counted + warned), and opt-in server-side multi-line joining. The agent gains an opt-in multi-line joiner (`multilineJoin`) so stack traces ship as ONE event (bounded 50 lines/16KB/1.5s flush), and bulk uploads gain header-CSV binding — a header row's column names map every data row to canonical fields instead of parsing as garbage. 26 new tests + gate invariant #519 (874/874).
>
> **(2.420.0) — Round 276: best-in-class parsing round — universal ECS normalization, parse-drift detection, weighted queue fairness.** Every ingest path (syslog, agent, OTLP, HTTP, batch) now stores the full ECS `normalized_payload` tree built from the parser's already-extracted output (previously only 2 niche endpoints did; the detection-fields sweep — eventId/commandLine/httpStatus/… — was computed then discarded), unlocking universal detection groupBy on `process.command_line`, `winlog.event_id`, `http.*`, `url.*`, `user.target.name` and an ECS→OCSF export bridge. New per-source **parser-health tracking + drift alerts** kill the silent-misparse blind spot ("firewall degraded to 40% raw after a firmware change" now raises a T1562.006 alert instead of rotting quietly). Syslog shedding is now **two-tier weighted** (heavy sources shed first at 75%, everyone only at 90%, per-source drop attribution) plus a **poison-line quarantine** that wall-clocks worker batches and demotes pathological sources to header-only parsing for a cooldown — events keep flowing, CPU is protected. Custom parsers get a runtime ms/line **budget with auto-disable** (catches what static ReDoS checks miss). RFC3164 timestamps are now **deterministic UTC** (never server-local; `SYSLOG_TZ_OFFSET_MINUTES` for device-local fleets), and AI-promoted parsers now generate **generalized extraction regexes** instead of stamping every line with the sample's field values. Live-proved: 70/70 syslog rows stored with full ECS trees, UTC-exact timestamps, detection 7/7.
>
> **(2.419.0) — Round 275: per-source sticky parser cache (parser affinity).** The dispatcher now remembers which parser claims each source's lines and tries it first (after the structural JSON/CEF/LEEF/syslog gates, which always run in original order), instead of re-running up to ~1,169 vendor format gates on every line the way fixed-parse-order SIEMs do. Measured: keyword-less kv sources (full-chain worst case) drop from 366µs to 15µs/line (**24x**); late-chain vendors 7.4x; early-gate formats (LEEF/CEF/JSON) unchanged. Results can never differ from cold dispatch — a memo miss falls through to the identical full chain, and a 1-in-512 sampled verifier catches greedy-parser shadowing (divergence counted, memo self-heals). `PARSER_AFFINITY=off` escape hatch; hit/miss/divergence counters in `getGateStats().parserAffinity`; 17-test contract suite + gate invariant #512; live-proved through the syslog Piscina worker (60/60 stored byte-identical).
>
> **(2.418.0) — Round 274: closed the v2.413 Defect Register's remaining ops items — non-systemd restart no longer EACCES on root-owned logs (F-004), `--offline` is truly air-gapped npm (F-005), nginx no longer duplicates the app's security headers (F-007), `validate-install.sh` reads the real service user/port (F-009), OS/Node docs unified to the installer's Ubuntu 24.04 / Node 22 baseline (F-010), and the agent README now states TLS verification is ON by default (F-012).**
> A syslog line like `<34>Jul 21 14:30:00 host sshd[777]: Failed password for invalid user root from 203.0.113.77` used to be stamped as generic `category:"syslog"` with `user`/`action` **null** — the auth normalizer's regex doesn't match the leading `<PRI>` token, so it never ran, and brute-force rules, user pivots, and authentication dashboards lost structured context for a very common transport. `parseSyslog3164` now detects auth-daemon program tags (sshd/sudo/pam/login/su/…) and dispatches the payload to the auth normalizer, so PRI-prefixed sshd events resolve `category:"authentication"`, `user`, `action` (`login_failed`/`login_success`), `sourceIp`, and the client `port`, while preserving the syslog framing (host/app/rawLine). Proved with `tests/syslog-auth-normalization.test.ts` (11/11: Failed/Accepted/invalid-user sshd normalize; a generic non-auth daemon line still parses as `syslog3164`; no bogus user extracted), and the parser suites (`parser-completeness`, `parser-corpus`, `microsoft-parsers`, `syslog-agent-parity`) stay green. New gate invariant #505. tsc + security gate (810) + smoke green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.416.0) — Round 272: detection-integrity fix (2 HIGH) — threshold rules no longer fire on unrelated events.**
> The release-blocker from the v2.413 Defect Register. The multi-event threshold gate built its window `COUNT` from a single SQL predicate and, when it couldn't express the rule in SQL, **dropped the predicate and counted every tenant event in the window** — firing false High offenses. **F-001:** a threshold rule whose condition used `regex`/`not_regex` (or an unmapped field) counted *all* tenant events, so 2 benign logs + 1 `/RANSOMWARE/` match with threshold 3 wrongly fired. **F-002:** a rule grouped by a payload-only field (`host`, `process_name`, `url`, …) counted **tenant-wide** instead of per-group, so one failed login on host-A + one on host-B fired a "2 from a host" rule that no single host reached. Both are fixed by computing the count via **in-memory evaluation of the *complete* rule** (all conditions, incl. regex) over the bounded candidate window, then **grouping precisely** by a value resolved from the column *or* the `normalizedPayload` ECS tree (`host`→`host.name`, …) — and **failing closed** (not firing) when a group can't be resolved, never a tenant-wide count. Evidence (**F-008**) is now the exact set of matching survivors, not a truncated 500-row re-query. **Runtime-proved both directions against live Postgres** (`tests/detection-threshold-precision.test.ts`, 7/7: the F-001 and F-002 false-fires are gone *and* real regex/host/sourceIp bursts still fire, evidence exact) with the full detection suite (burst-window, e2e, threshold-window 17/17, acceptance-e2e 25/25) green. New gate invariants under #365 lock the new behavior. tsc + security gate (808) + smoke green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.415.0) — Round 271: zero production dependency vulnerabilities (axios/body-parser pinned to fixed) + stale cookie-test corrected.**
> Acting on the v2.413 Production Readiness / Defect Register audit. **F-003 (HIGH) — supply chain:** `npm audit --omit=dev` flagged **axios 1.16.1** (HIGH: multiple prototype-pollution + DoS advisories, pulled transitively via `@sendgrid/mail` and `@slack/web-api`) and **body-parser 1.20.5** (LOW: DoS on an invalid limit value). `package.json` `overrides` now pin **axios `^1.18.1`** and **body-parser `^1.20.6`**, so `npm audit --omit=dev` reports **0 vulnerabilities**; a new gate invariant (#504) keeps both above the vuln floor so a transitive bump can't silently regress. **F-011 (QA):** the `auth-cookie-secure` test carried a stale source-regex asserting the *old* `NODE_ENV === 'production'` cookie default — updated to the 2.414.0 `'auto'` model (its 4 runtime assertions already passed; this removes the false-red build). The audit's two **HIGH detection-integrity findings (F-001 regex/unmapped threshold conditions counting unrelated events; F-002 payload-only groupBy counting tenant-wide) and F-006 (PRI-prefixed sshd auth normalization) / F-008 (500-row evidence cap) are confirmed real and analyzed to exact line numbers** — they are being fixed in a dedicated, positive-and-negative-live-tested round, because the correct fix rewrites the threshold count to in-memory full-rule evaluation and a hydration mistake there would cause detection *false negatives* (worse than the current over-firing). tsc + security gate (805) + smoke green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.414.0) — Round 270: CRITICAL — plain-HTTP Quick Start login now issues a session cookie; SOAR legacy-`params` step no longer 500s.**
> The v2.413 audit found a real **CRITICAL** that broke the default HTTP Quick Start: the session cookie's `Secure` flag defaulted to `NODE_ENV === 'production'` (a static boolean). The Quick Start Docker runs `NODE_ENV=production` over **plain HTTP**, so express-session **suppressed the `Set-Cookie` header entirely** (it won't send a `Secure` cookie over http) — login "succeeded" server-side but the client never received a session cookie, and every subsequent request 401'd. The default is now **`'auto'`**, which keys the `Secure` flag off the *actual* connection (via `trust proxy` + `proxy:true`): OFF over plain HTTP (Quick Start works), ON behind a TLS terminator like Caddy (`X-Forwarded-Proto=https`). The explicit `COOKIE_SECURE=true|false` overrides are unchanged. **Runtime-proved over real HTTP in production mode** (`tests/session-cookie-http.test.ts`, 4/4: login returns a non-Secure `Set-Cookie` and the authenticated call round-trips 200), and the *old* bug was reproduced by forcing `COOKIE_SECURE=true` (cookie suppressed → the 401 loop). Also fixed (**HIGH**): SOAR create-with-steps 500'd when a step used the legacy `params` field instead of `actionConfig` (`action_config` is `NOT NULL`, and the schema's `z.any()` accepted `undefined` → NULL insert). The route now accepts `params` as an alias and coerces `actionConfig := actionConfig ?? params ?? {}`, so a params-only step is stored cleanly (`tests/soar-step-params-alias.test.ts`, 6/6 live). Triaged the rest: brute-force lockout is **present and working** (`registerAuthFailure` locks at 5 attempts; the auditor's localhost test was rate-limit-exempt and the lockout is deliberately invisible to wrong-password probes for anti-enumeration); `/api/parsers` doesn't exist; XSS + body-limit remain a false-positive + deliberate tradeoff. New gate invariants #502–#503. tsc + security gate (803) + smoke green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.413.0) — Round 269: external audit triage (86/100) — live-query audit-reason parity fixed; the two flagged HIGHs verified already-closed.**
> Triaged the v2.403 "Manus AI" security/functional audit + the Agent/EDR/XDR bug-hunt against current `main`. **Both flagged HIGHs were verified NOT real on current code:** (1) *Stored XSS in offense/case titles (F-009)* — traced sink-by-sink: ExSIEM stores those fields **raw** on purpose (they are incident evidence that legitimately contains captured `<script>`-like attacker payloads; stripping on write would corrupt evidence and break exact-match search), and safety comes from **output-encoding at every sink** — all 3 client `dangerouslySetInnerHTML` sinks apply `escapeHtml()` first, `forensicExporter`/`emailService` HTML-escape via `esc()`/`escapeHtml()`, `reportGenerator` uses pdfkit text glyphs, and CSP `script-src 'self'` independently blocks inline execution in production. Not exploitable. (2) *EDR collector create leaks `clientSecret` (E1-SEC)* — the create route already returns `redactCollector(collector)`, so the secret is masked (the auditor's own corrected re-run confirmed it). **One real (LOW/MED) defect fixed:** live-query dispatch (`POST /api/agents/:id/queries` and `/api/agents/queries/broadcast`) enforced **no audit `reason`**, while the sibling action-dispatch requires one (min 3 chars) — so an analyst could interrogate host state (process lists, connections, files, users) fleet-wide with no accountability record. Both query routes now require a reason and record it to the immutable audit trail; the agents + fleet-query UIs gained a reason field. The remaining audit items (agent `type`/heartbeat-`status`/fleet-policy validation, register-500, body-size limit, CSP `style-src`, cookie flag) were verified as by-design, already-hardened, or deployment-config — not code defects. New `tests/agent-live-query-reason.test.ts` (13/13) + gate invariants #500 (reason parity) and #501 (XSS output-encoding lock, so the false-positive stays false). tsc + security gate (799) + smoke green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.412.0) — Round 268: ExQL non-SQL aggregation parity — dc/median/stddev/pN no longer silently return a row count (HIGH).**
> Two ExQL aggregation paths — the **deferred-ioclookup** aggregator (used when `ioclookup` + a virtual-IOC `where` forces aggregation after enrichment) and the **in-memory single-`stats`** aggregator (used for computed by-field/`fnField`, computed-`where`, and metadata sources like `users`/`agents`/`playbooks`) — only implemented `count/avg/sum/min/max` and let **every other statistical function fall through to the GROUP ROW COUNT**. So `stats dc(user)`, `median(x)`, `stddev(x)`, `variance`, `pN`, `range`, `sumsq`, `values`, `list`, `first`, `last`, `mode` all returned the number of rows in the group — a median or distinct-count **silently masquerading as a count**, directly misleading an investigation (this is the same bug class the SQL path already fixed). The in-memory `dc` additionally counted `null` as a distinct value (off-by-one vs SQL `count(distinct)`). All three broken paths now route through a single shared `computeStatValue` aggregator (extracted from the already-correct `multistats` switch: null-excluding, `percentileCont` for `median`/`pN`, `null`-skipping `dc`), so the in-memory, deferred-ioclookup, multistats, and SQL paths all agree. Runtime-proved 6/6 end-to-end through `executeExQL` against live Postgres (`median(x)` = 30 not the row count, `stddev(x)` = 16.33, `dc(user)` = 2 with a null excluded, `avg` regression-guarded). New invariants #497–#499. tsc + security gate (793) + smoke (13882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.411.0) — Round 267: CEF/LEEF-over-syslog routing + hunt IOC-sweep escaping + SOAR condition coercion + WS suspended-user gate — four fixes.**
> A five-lane hunt (SOAR, ExQL, ref-sets/hunt, provisioning, Go) confirmed four defects (plus a HIGH ExQL-aggregation family routed to the next round). (1) **Go: CEF/LEEF wrapped in a syslog envelope was mis-routed to the syslog parser (MEDIUM — under-alerting)**: the top-level dispatch only matched a *bare* `CEF:`/`LEEF:` prefix, and the syslog parsers re-delegated only to iptables — so standard "CEF over syslog" (ArcSight/Palo-Alto) lost every security field (src/dst/dpt/proto/act/user) and took its level from the syslog PRI (a severity-8 blocked event stored as `info`). Both syslog parsers now delegate CEF/LEEF on the marker substring, mirroring the iptables path and the TS reference. (2) **Threat-hunt IOC-sweep didn't escape ILIKE metacharacters (MEDIUM — false-negative)**: the raw analyst query went straight into `ILIKE '%…%'`, so a Windows-path IOC (`C:\Users\Public\evil.exe`) collapsed under Postgres's `\` escape and the core IOC-sweep returned **0 rows** (and `_`/`%` over-matched); every other ILIKE call site escapes — this one didn't. Now wraps the term in `escapeLike`. (3) **SOAR `condition` `equals`/`not_equals` used strict `===` (MEDIUM)**: the visual builder authors `value` as a string while entity fields (`escalationLevel`, `threatScore`, `slaResponseMet`, …) are numbers/booleans, so `3 === "3"` never held and every UI numeric/boolean equals-branch misrouted (and `not_equals` was always true, double-firing containment guards). Now string-coerces both sides, matching the sibling `gt`/`lt`. (4) **WebSocket auth never re-checked `isActive` (MEDIUM — defense-in-depth)**: the WS path was the lone auth entrypoint that didn't fail closed on a deactivated account, so a suspended user whose session wasn't revoked could keep streaming the tenant's live feed; now terminates on `isActive === false`, matching every HTTP entrypoint. (Also: MSSP tenant-health `activeUsers` now filters `is_active`.) Runtime-proved 8/8 (hunt ILIKE miss→match + `_` over-match, SOAR coercion truth table) against live Postgres + a Go CEF/LEEF-over-syslog unit test. New invariants #492–#496. tsc + security gate (790) + smoke (13882) + Go suite green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.410.0) — Round 282: live-query result callback terminal-state guard + bounded failed payload.**
> `updateAgentActionStatus` guards its terminal transition, but the sibling `updateAgentQueryStatus` wrote **unconditionally** (MEDIUM) — so a query the TTL sweep already flipped to `expired` could be silently **resurrected** to `completed` by a late/replayed result (the agent HMAC covers only `agentId|type|params|createdAt`, not the rows or status, no nonce), and a compromised agent could overwrite the result repeatedly. It now mirrors the action guard: a terminal transition only advances a query still in `{pending,sent}`. Also (LOW): the failed-query error blob was stored verbatim under only the 10 MB body cap while the completed path runs `boundResult` — now capped at 16 KiB. New test: `live-query-result-guard` (8). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.409.0) — Round 281: reference-set membership cache + value hardening.**
> The detection pipeline builds its `in_referenceset` membership cache from `getAllReferenceSetValues()`, which took a flat `LIMIT 1000000` across **all** tenants with **no ordering** (MEDIUM cross-tenant). Once total entries exceeded the cap the truncation dropped an arbitrary subset — **including other tenants' entries** — silently disabling their reference-set detections; a single tenant could trigger it by bulk-loading its own sets. The cache is now capped **per tenant** via `ROW_NUMBER() PARTITION BY tenant_id` with a deterministic order. Also: each value is capped to 1 KiB (in-memory-Set DoS guard), and `owner`/`isPublic` are no longer client-settable on create/PATCH. New test: `reference-set-hardening` (9). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.408.0) — Round 280: custom-dashboard object-level authorization (private/shared model enforced).**
> Custom dashboards have a private/shared model (`createdBy` owner, `isShared` tenant-wide read) plus a per-user share ACL, and the list endpoint enforces private-by-default — but the by-id **read**/**update** and every **widget** CRUD path checked only `tenantId` (MEDIUM intra-tenant IDOR). Any tenant analyst could read another user's **private** dashboard/widgets by id, overwrite them, or flip `isShared` to expose a colleague's private board. A shared `dashboardAccessAllowed()` gate now covers all by-id read + mutation paths: owner/superadmin always, `isShared` grants read only, edit requires an edit/admin share; read-denials 404 (no existence oracle), and `isShared` toggling is owner-only. New test: `dashboard-object-authz` (11). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.407.0) — Round 279: agent inventory bound to enrolled hostname (cross-host vuln-suppression closed).**
> The vulnerability reconcile keys findings on `(tenantId, hostname)`. `POST /api/agents/inventory` took `hostname` **unverified** from the request body (MEDIUM-HIGH), so an attacker holding one agent's key could report a clean inventory under **another** host's name and flip that host's active vuln findings to `resolved` — blinding the SIEM to real vulnerabilities across the whole tenant fleet from a single foothold (and forge findings onto arbitrary hosts). Inventory is now attributed to the agent's **enrolled** hostname: an enrolled agent always uses `agent.hostname` and a conflicting body value is ignored (logged, not rejected); only an agent with no enrolled hostname adopts + pins the body value. New test: `agent-inventory-hostname-bind` (6). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.406.0) — Round 278: API-key granular read-scope enforcement + superadmin-key tenant pinning.**
> An adversarial audit of the API-key lifecycle found the storage/revocation/expiry/minting posture solid; two scope-confinement defects closed. **(HIGH)** the key UI advertises ~14 granular read scopes but the read floor gated only 5 admin namespaces — every other GET defaulted to ALLOW, so a `["read:logs"]` key inherited the owner's **full read surface** (alerts, cases, offenses, iocs, threat-intel, UEBA, analytics, assets, compliance) it was never granted. The read floor now maps the data namespaces to their read scopes and enforces them, mirroring the write floor; unmapped paths stay lenient. **(MEDIUM)** a superadmin-*owned* scoped key honored a client `X-Selected-Tenant` header — a key the operator believes is tenant-X-only could act across **all** tenants; `enforceTenantIsolation` now hard-binds an `api_key` request to the key's own tenant and drops the cross-tenant capability. New test: `apikey-read-scope-tenant` (21). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.405.0) — Round 266: offense severity-suppression on the sync stitch path + SLA-metrics ignoring tenant config — two fixes.**
> A five-lane hunt (incident/offense, cloud/EDR, compliance, client React, realtime) confirmed two defects. (1) **Synchronous correlation stitch never rolled offense severity up (MEDIUM — incident-hiding)**: when a critical alert stitched onto an existing lower-severity offense (same source log within 15 min, or the same rule within 24 h), the F-003/per-rule branches only re-pointed the alert's `offense_id` and returned — leaving `offenses.severity` and `last_updated` untouched. The sibling background `alertStitchingEngine` deliberately rolls severity **up** on attach (SmartScore and severity-sorted triage read the STORED offense.severity), so the sync path did the opposite and left the critical detection hidden below its true severity, and — because `last_updated` never moved — outside the 5-minute rescore window too. Both sync stitch branches now roll severity up (never down) and refresh `last_updated`, gated on a still-active status, mirroring the engine. (2) **`/alerts/sla/metrics` ignored every tenant's configured SLA thresholds (MEDIUM)**: it built a per-severity map keyed on `c.severity`, but `sla_configurations` has **no `severity` column** — targets are per-severity *columns* on one `isDefault` row — so the map was always empty and every ack/resolve threshold silently collapsed to the hardcoded fallbacks, producing wrong compliance percentages. Now reads the default policy row's per-severity columns, mirroring the already-fixed sibling `/sla-metrics`. Runtime-proved the roll-up end-to-end against live Postgres (open high-offense + critical alert → escalates to critical & refreshes `last_updated`; a resolved offense stays untouched) plus the severity-rank truth table. New invariants #490–#491. tsc + security gate (785) + smoke (13882) green. (Deferred: Splunk/Umbrella poller watermark data-loss on over-page-size windows + a cloud_api numeric-severity mapping — routed to a backlog task.) See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.404.0) — Round 277: durable audit-write failures are visible, not silent.**
> Compliance-critical events (user/role/tenant deletion, MFA disable, retention purge, data export) are dual-written to the queryable `security_audit_events` table best-effort. The write's catch block only logged to a child logger, so under DB pressure the queryable row the audit UI / compliance queries read could be **silently dropped** while the action succeeded (MEDIUM — invisible trail gap). The write stays non-blocking (no action rollback), but the gap is now loud: it emits a distinct **CRITICAL `audit_write_failed`** security event and increments `exsiem_audit_durable_write_failures_total` on `/metrics` (alert on any increase). New test: `audit-write-failure-alarm` (10). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.403.0) — Round 265: ExQL CIDR containment (/32 + IPv6) + ingest-queue enqueue-rate accounting — three fixes.**
> A five-lane hunt (auth, UEBA, threat-intel, netflow/CVSS, ingest) confirmed three defects. (1) **ExQL `/32` CIDR hunts matched nothing (MEDIUM, false-negative)**: the inet predicate used PostgreSQL `<<` (STRICT containment), and a host cast to inet has masklen /32, so `host::inet << host/32::inet` is **false** — an exact-host CIDR (`203.0.113.5/32`, the standard single-host feed representation) returned zero rows, reading as "no activity." Switched to `<<=` (contained-or-equal). (2) **ExQL IPv6 CIDR restriction silently vanished (MEDIUM, false over-match)**: the parser routes IPv6 CIDRs (`ip:2001:db8::/48`) to the CIDR path, but the execution-time validator was IPv4-only, so on an IPv6 value **no WHERE clause was emitted** and the query returned **every row in the tenant/window** as if it matched the subnet. IPv6 CIDRs are now validated and applied, and any unvalidatable CIDR **fails closed** (`1=0`) rather than returning everything. (3) **Ingest-queue enqueue counter counted ON-CONFLICT no-ops (LOW, telemetry)**: `_enqueuedTotal += rows.length` ran even though the INSERT is `ON CONFLICT (id) DO NOTHING`, so an idempotent source resend inflated the counter and `capacityMonitor`'s `enqueueRate` overstated intake (queueDepth/drainRate reflect only real rows), which could spuriously flip the backing-up/critical scale-out clauses; now counts the INSERT's actual `rowCount`. Runtime-proved 3/3 end-to-end through `executeExQL` against live Postgres (/32 → the one host, /24 → both hosts, IPv6 /48 → only the in-subnet host, not v4 rows or the outside v6) plus the inet-operator truth table. New invariants #487–#489. tsc + security gate (783) + smoke (13882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.402.0) — Round 264: Sigma modifier wildcard evasion + SOAR fan-out + Go/EDR severity + storage-usage — six fixes.**
> A five-lane hunt confirmed six defects. (1) **Sigma `|contains`/`|startswith`/`|endswith` wildcards matched literally (HIGH, detection-evasion)**: only the plain-equality branch ran the glob→regex translator, so `CommandLine|contains: 'Invoke-*Expression'` was stored as a literal substring the `*` freezes into a **permanently-dead rule** an attacker evades by placing any character where the `*` sits; all three modifier branches now honor embedded Sigma wildcards. (2) **Go raw-parser downgraded errors (HIGH, under-alerting)**: the block/deny-keyword override in `parseRaw` assigned `warn` unconditionally, clobbering the `error` `inferLevel` had derived for lines like `ERROR: token rejected` / `fatal: packet dropped`; it now only escalates an `info` line. (3) **SOAR auto-trigger fired every playbook (MEDIUM)**: `checkAndTriggerPlaybooks` keyed on `conditions.eventTypes`, which no seeded playbook sets, so `!eventTypes` was always true and any critical event ran **every** enabled `alert_based` playbook (isolate_host/block_ip on unrelated events); it now enforces the same `alertCategory`/`alertCategories`/`alertTitle` contract the engine uses. (4) **`/api/storage/usage` always reported 0 bytes (MEDIUM)**: it summed the non-existent `compressedSize`/`originalSize` columns (real column is `file_size_bytes`) and bucketed a dead `archive` tier; now reads `fileSizeBytes` and buckets the real hot/warm/cold/frozen tiers. (5) **Trend Micro + Sophos EDR severity under-triaged (MEDIUM)**: both fed a vendor word-enum straight to `normalizeLevel` (Medium→info), so a Medium ransomware/threat detection was tagged like a routine log; mapped explicitly like the Defender/SentinelOne paths. (6) **Bomgar dead ternary (LOW)**: both arms returned `"info"`, so a denied privileged-remote-access attempt was leveled like a normal session — denied/failed now escalates to `warn`. Runtime-proved 14/14 (TS) + a Go raw-parser unit test + the full Go suite. New invariants #481–#486. tsc + security gate (780) + smoke (13882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.401.0) — Round 276: opt-in per-tenant notification rate cap (notification-bomb guard).**
> Grouped correlation rules fire once per distinct group value with no global cooldown, so an attacker spraying from many source IPs produces N distinct alerts → N × (connectors + channels) outbound messages — N PagerDuty pages, billed Twilio SMS, SendGrid-quota emails (MEDIUM cost-amplification / availability vector). There was **no aggregate throttle** on the dispatch path. `dispatchAlertNotifications` now consults an opt-in per-tenant/minute cap (`NOTIFICATION_RATE_LIMIT_PER_MIN`, **default 0 = disabled**); above the budget non-critical notifications are suppressed and counted, while **CRITICAL always bypasses the cap** so a real page is never dropped. New test: `notification-rate-cap` (8). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.400.0) — Round 275: audit-trail completeness for destructive/egress ops.**
> Follow-ups from the audit-log integrity and reporting/export audits. **(LOW/MEDIUM)** the retention engine deletes records — including `login_events`, the authentication-history trail — but emitted **no security-audit event**; only the retention *policy change* was auditable, so an admin could shorten retention (audited) and then have auth history quietly purged (unaudited). Each per-tenant run that deletes records now records a durable `retention_purge_executed` event with per-table counts (best-effort; can't abort the purge). **(LOW/defense)** the forensic export built its `Content-Disposition` filename from the raw `offenseId` — now defanged to `[a-zA-Z0-9._-]` like the other download routes. New test: `retention-purge-audit` (7). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.399.0) — Round 274: custom_webhook nested-header secret exposure closed.**
> An adversarial audit of alerting/notification routing found the subsystem otherwise clean (SSRF connect-time pinning + redirect refusal, cross-tenant channel isolation, chat/HTML/CRLF escaping, dedup/suppression correctness all re-verified). One credential-exposure gap (LOW): `sanitizeConfig`/`encryptConfigSecrets`/`decryptConfigSecrets` only handled **top-level** config keys, but a `custom_webhook` supports a nested `config.headers` object — a secret placed there (`Authorization: Bearer …`, `X-Api-Key`, …) was stored **plaintext** and returned **in clear** by `GET /api/integrations[/:id]` (isAuthenticated-only), readable by any tenant member incl. a read-only viewer. A shared `isSensitiveHeaderName()` matcher now masks such headers on read, encrypts them at rest on write (with the mask-sentinel round-trip preserving the real secret), and decrypts them at dispatch; non-sensitive headers pass through. New test: `integration-header-secret` (15, behavioral round-trip). Tracked follow-up (MEDIUM): per-tenant notification rate cap. tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.398.0) — Round 273: bulk-export authorization + audit-trail coverage.**
> Two adversarial audits (reporting/export, audit-log integrity) found the export subsystem otherwise clean (tenant isolation, CSV formula-injection defense, PDF/HTML escaping, SSRF guards). Two governance gaps closed. **(LOW/MEDIUM)** `GET /api/logs/export`, `/api/logs/ocsf/export`, and `/api/soar/playbooks/:id/export` were reachable by the read-only **viewer** role while every sibling export requires analyst+ — a viewer could bulk-exfiltrate up to 10k raw logs / OCSF rows or dump detection playbooks; each now carries `requireAnalyst`. **(MEDIUM)** the backup and per-table export routes egress the full tenant dataset (including the `security_audit_events` table itself) but emitted **no audit event** — a privileged insider could snapshot/exfiltrate everything with zero record; backup create/download and table export now emit `DATA_EXPORT` audit events (download only after the ownership-scoped resolve). New test: `export-authz-audit` (11). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.397.0) — Round 272: session cookie Secure + SESSION_SECRET strength hardening.**
> An adversarial audit of session/cookie/CSRF/CORS found the stack otherwise well hardened (fixation, full SSO+native revocation, CORS allowlist with no origin reflection, unconditional httpOnly, WS-cookie HMAC). Two defense-in-depth gaps closed. **(MEDIUM/LOW)** the session-cookie `Secure` flag was contingent on `NODE_ENV==='production'`, so a prod deploy that forgets to set `NODE_ENV` served the cookie **without `Secure`** (MITM/downgrade capture) — an explicit `COOKIE_SECURE=true` now forces it ON in any env, and a loud boot warning fires whenever the cookie lacks `Secure`. **(LOW)** the `SESSION_SECRET` boot gate accepted 16-char/repeated/placeholder secrets (the value signs the session cookie **and** the WS auth HMAC) — it now rejects the documented placeholder and low-distinct strings outright and warns below 32 chars. New test: `session-cookie-secret-hardening` (11). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.396.0) — Round 263: ExQL NOT-compound evasion + multistats null-skew, Defender/LEEF severity — four correctness fixes.**
> A five-lane hunt confirmed four defects. (1) **ExQL `where NOT (compound)` (HIGH, detection-evasion)**: `NOT (A AND B)` / `NOT (A OR B)` was handed whole to the single-leaf clause parser and mis-parsed into a match-all `!=` (value `"A AND B"`), so the query silently **included the very rows the analyst meant to exclude**. The `where` handler now applies De Morgan — `NOT(A AND B) = (NOT A) OR (NOT B)`, `NOT(A OR B) = (NOT A) AND (NOT B)` — distributing the negation over the top-level group. (2) **ExQL `multistats` null-skew (MEDIUM)**: `Number(v) || 0` counted a null value as a real `0`, so `avg`/`min`/`median` over `[50, 80, null]` returned `43.33`/`0`/a spurious `0` while every sibling path (single-agg, eventstats, SQL `avg()`) excludes nulls — the same logical aggregation gave different numbers depending only on whether a second stat function routed it to multistats. Now filters null/blank/non-numeric before coercion. (3) **Microsoft Defender EDR severity (medium-high)**: Defender's `Severity` enum (`Informational|Low|Medium|High`) fell through `normalizeLevel` to `"info"` for Medium/Low (under-triage — a Medium EDR alert tagged like a routine log); now mapped explicitly (High→error, Medium→warn), mirroring the SentinelOne path. (4) **Go LEEF parser**: `Message` was set to the numeric header EventID and never read the LEEF `msg` attribute (the human-readable text), unlike the CEF parser — now prefers `msg`. Runtime-proved 7/7 (TS) + a Go LEEF test + the full Go suite. New invariants #477–#480. tsc + security gate + smoke green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.395.0) — Round 271: agentic AI fabricated fallback report replaced with real findings.**
> When the AI synthesis step is unavailable (provider down, timeout, budget exhausted), the investigation returns `buildFallbackReport()` as its analysis. The old implementation emitted **canned threat-intelligence prose keyed only on regex matches of the query text (HIGH)** — "Cobalt Strike beacon infrastructure", "REMCOS family", "Mimikatz … NTLM hashes", "847 files staged", "krbtgt double-reset", and a fixed list of specific MITRE techniques — **none of it derived from the actual collected results.** In a SIEM that reads as confirmed evidence and could drive real containment (domain-wide password reset, host isolation) on entirely invented findings. The fallback now reports **only real collected data** (executed action summaries, real BLADE anomalies, real MITRE-from-DB matches, real max risk score) and is explicitly labeled as a deterministic fallback that has inferred no attribution or kill-chain; the keyword mock branches are removed. New test: `agentic-fallback-no-fabrication` (18). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.394.0) — Round 270: agentic AI cross-tenant offense-activity write closed.**
> `POST /api/ai-analyst/investigate` accepts an `offenseId` in the request body and passes it into the investigation engine (`agenticAI.ts`), which writes `offenseActivities` rows (`"AI: <summary>"` comments) **keyed on that id**. The id arrived **unvalidated (HIGH)**, so a tenant-A analyst could pass tenant-B's offense id and inject activities into tenant B's offense timeline (a cross-tenant write / audit-trail pollution). `investigate()` now verifies the offense belongs to the caller's tenant up front (`id = ? AND tenant_id = ?`); if it isn't owned — or ownership can't be confirmed — the id is **dropped (fail closed on the write path)** *before* the loop that keys the inserts, so no activity reaches a foreign offense. Read actions already tenant-scope their own queries, so only the unsafe write is removed. New test: `agentic-offense-tenant-write` (8). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.393.0) — Round 269: user-administration create/update hardening.**
> An adversarial audit of the user/tenant admin handlers confirmed the headline risks (self-elevation to superadmin, cross-tenant user takeover) are already correctly closed, and found three residual integrity gaps. **(MEDIUM)** `POST /api/users` parsed the whole body through `insertUserSchema`, which still admits the server-managed columns `mfaSecret`/`backupCodes`/`mfaEnabled`/`isActive`/`loginAttempts`/`lockedUntil` — so a tenant admin could seed an account with an **attacker-known MFA secret / backup codes** (not a privesc: tenantId forced, role ceiling-checked, but an integrity hole). The create path now parses an explicit `.strip()` **whitelist** (email/firstName/lastName/role) and re-attaches only the server-forced tenantId and server-computed passwordHash. **(LOW)** a client-supplied `passwordHash` bypassed hashing + the 8-char policy — now dropped (server-managed). **(LOW/defense)** the PATCH role guard only special-cased `"superadmin"`; it now applies a symmetric `roleAtLeast` ceiling like POST. New test: `user-admin-mass-assignment` (15). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.392.0) — Round 268: IP-access gate no longer nullified by the private-range exemption.**
> An adversarial audit of the IP-access-control gate found one HIGH. `passesIpAccessGate` short-circuited to "allow" whenever the derived client IP was loopback **or anywhere in the RFC-1918 / link-local space** — evaluated against the *forwarded* `req.ip`. On any on-prem LAN deploy (internal clients present a private `req.ip`) the whole IP-access feature was a **no-op**: `block 10.1.2.3` gave zero protection and an allowlist was bypassed by any internal-sourced client. (Exempting on the socket peer instead is no better — in the standard nginx→node-over-loopback deploy the peer is always `127.0.0.1`.) Self-recovery from a bad rule is already guaranteed by the always-exempt `/api/ip-access-rules` routes, so the blanket private exemption is now **off by default** and only restorable via an explicit opt-in env (`IP_ACCESS_EXEMPT_PRIVATE=1`); an undeterminable IP still fails open (anti-lockout). Also (LOW/MEDIUM): the PATCH rule route now mirrors POST's `ruleType`/IP validation so a rule can't be mutated into an inert/deny-all state. New test: `ip-access-gate-hardening` (11). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.391.0) — Round 267: MFA login gate hardened + second-factor audit trail.**
> An adversarial audit of the multi-factor auth path found two integrity gaps, both closed and test-gated. **(1) Fail-closed login gate:** the login handler gated the second factor on `mfaEnabled && mfaSecret`, so a row with `mfaEnabled=true` but a missing/empty secret (inconsistent MFA state) fell through to a **single-factor session** — a silent MFA bypass. The gate now branches on `mfaEnabled` alone and **refuses the login with 403** when the secret is absent, never downgrading to one factor. **(2) Second-factor audit trail:** the password step emitted `login_success`/`login_failure` events but the TOTP/backup-code step was invisible to the platform's own correlation (a TOTP brute-force or a phished second factor left no audit event) — a `mfaAudit` closure now records `createSecurityAuditEvent` on replayed-TOTP failure, invalid-code failure, and success (`totp` vs `backup_code`), and the enable/disable/failed-disable/backup-regen routes emit `MFA_CONFIGURATION` audit events. New test: `mfa-audit-and-failclosed` (13). tsc + security gate (769) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.390.0) — Round 266: case by-id routes hardened against a cross-tenant existence oracle.**
> A three-lens adversarial hunt (SOAR/reference-sets/reports, notifications/IOC/dashboards, cases/RBAC/API-keys) found the in-scope surface almost entirely clean — the two SSRF-heavy and RBAC-heavy areas held up under full data-flow tracing. The one real (LOW) defect: `getCaseWithAccessCheck` (the shared helper behind every `/api/cases/:id` route incl. activities/evidence/assign/link-offense) fetches a case *without* a tenant filter — legitimately, so superadmins can read cross-tenant — then handed a tenant mismatch to `assertTenantAccess`, which answers **403 "belongs to a different tenant."** A nonexistent id, meanwhile, returned **404 "Case not found."** So a tenant-A analyst could distinguish "this case id exists in some other tenant" (403) from "no such case" (404) — an existence oracle (no content leaked; case ids are random UUIDs, hence LOW). The mismatch now folds into the **same 404** as not-found, exactly as the sibling `apiKeyRoutes.fetchKey` already does. Proved with a decision truth-table test (`tests/case-existence-oracle.test.ts`, 9/9: nonexistent and cross-tenant are indistinguishable to a normal analyst; own-tenant and superadmin-cross-tenant still resolve). New invariant #476. tsc + security gate + smoke green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.389.0) — Round 265: purple-team / dark-web / hunt / entity-profiling audit wave — 2 HIGH + fixes across 4 subsystems.**
> A fifth adversarial wave. **Purple-team (HIGH):** the attack simulator injects synthetic telemetry into the *live* pipeline (→ correlation → alerts → SOAR), and several scenarios used **real routable public IPs** (`8.8.8.8`, Google, AWS S3, Tor) as exfil IOCs — a `block_ip` SOAR playbook firing on a simulated alert would blackhole real services. All real IPs are replaced with RFC-5737 TEST-NET doc ranges; runs are now capped one-per-tenant (409). **Dark-web (HIGH):** the manual credential-scan bypassed the *module-global* HIBP circuit breaker with no throttle, so one tenant looping scans could trip the breaker and halt breach detection for **every** tenant — the manual path now honors the breaker + a per-domain cooldown, is `requireAnalyst`-gated (was viewer-open), and requires DNS-verified domain ownership. **Hunt-workbench (MEDIUM×2):** query engine verified injection-safe (ExQL AST + bound params + forced tenant scope); added store-time control-char strip/length caps on hunt fields and bounded the `/run` response rows. **Entity-profiling (MEDIUM):** `entityTypes` on aggregate was unbounded (event-loop DoS via a giant array) — now validated to the 6 known types. Tracked follow-up: an enforced `is_simulated` column so simulated events never drive SOAR/baselines even in principle. New tests: `purple-team-safety` (12), `dark-web-scan-guard` (8), `hunt-workbench-hardening` (11), `entity-profiling-aggregate-bound` (6). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.388.0) — Round 264: realtime/export/poller/zero-trust audit wave — 1 MEDIUM (WS) + fixes across 4 subsystems.**
> A fresh adversarial wave audited the WebSocket realtime channel, data-export/webhooks, the cloud API poller, and the zero-trust engine — **no CRITICAL/HIGH** anywhere (cross-tenant realtime leakage verified absent; SSRF/metadata-theft double-guarded; cursor silent-loss verified fixed). Fixes shipped: **(WS, MEDIUM)** at the per-tenant connection cap the manager *evicted* the oldest socket, so one member could knock every tenant-mate off the feed — it now *rejects* the offender's new socket (per-user/tenant/global caps), plus a defense-in-depth tenant re-check on `broadcastToTenant`. **(zero-trust, MEDIUM)** `POST /assess` bypassed the in-flight de-dup, letting an admin stack heavy log scans — now joins one shared compute; empty-tenant rejected 400 not 500. **(data-export, LOW×2)** TLS now required for export destinations by default (opt-out env), plus a 50/tenant webhook cap. **(cloud-poller, LOW)** due-sources now ordered oldest-first so one tenant can't starve others' ingestion. New tests: `websocket-connection-caps` (10), `zero-trust-assess-dedup` (9), `data-export-hardening` (8), `cloud-poller-fairness` (3). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.387.0) — Round 263: EXQL mvexpand OOM cap + cross-tenant offense-log read guard.**
> A multi-agent hunt confirmed one HIGH and one MEDIUM defect. (1) **HIGH — EXQL `mvexpand` row-explosion OOM**: `split` produced a request-controlled array with no length cap, and `mvexpand` cartesian-expanded it per row — a crafted query like `makeresults count=1000 | eval x=repeat("a,",500000) | split x delim="," as y | mvexpand y` materialized ~5×10⁸ objects and OOM-crashed the worker (a DoS any authenticated analyst could trigger). Both row-multiplying pipes are now bounded to `EXQL_MAX_MV_ROWS` (100k): `split` caps the array and `mvexpand` breaks the outer loop at the ceiling, so the query returns a bounded result instead of killing the process. The `eventstats`/computed-where materialization pool was also lowered from 200k to 50k to match its siblings. (2) **MEDIUM — cross-tenant log exfiltration via offense log-linking**: `linkLogsToOffense`/`getLogsByOffense` never checked that a linked `security_logs` id belonged to the offense's tenant, so a caller could map another tenant's log id to their own offense and read the message back. Both paths are now tenant-scoped — the write only maps same-tenant logs and the read joins `security_logs` on the offense's `tenant_id`, so even a directly-planted bad mapping can't surface a foreign tenant's log. Runtime-proved 7/7 against live Postgres (`tests/sweep-r246-fixes.test.ts`). New invariants #473–#475. tsc + security gate + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.386.0) — Round 262: AI probe-endpoint DNS-rebinding SSRF closed (connect-time pinning).**
> `POST /api/ai/probe-endpoint` (admin) pre-flight-validated the operator-supplied URL with `isPublicFetchUrlSafe` (resolve-then-fetch), then handed the raw string to `probeAnyEndpoint`, which issued the real request with Node's **unpinned global `fetch`** — a DNS-rebinding TOCTOU that turned the probe into an internal-network read-oracle. `probeAnyEndpoint` now takes a `guardPublic` option that routes every probe strategy through `guardedFetch` (socket pinned to the connect-time-validated public IP, no redirects); the admin route passes it. New invariant #472. See [CHANGELOG.md](CHANGELOG.md).

> **Earlier (2.385.0) — Round 261: EDR AWS secret encrypted at rest + tenant API-quota escalation closed.**
> A multi-agent hunt confirmed two HIGH defects. (1) **Secret at rest**: the AWS Security Hub EDR collector reads its **secret access key** from `extraConfig` (a JSONB column), which was persisted in cleartext — bypassing the AES-256-GCM-at-rest that the dedicated `client_secret`/`api_token` columns get. Secret-named `extraConfig` keys are now `encryptField`'d on write and decrypted on read. (2) **Privilege escalation / cross-tenant DoS**: `PATCH /api/tenants/:id` let a regular per-tenant admin write their own tenant's `apiQuotaPerMinute` (incl. the `0` = unlimited sentinel); changing the quota is now superadmin-only. See [CHANGELOG.md](CHANGELOG.md).

> **Earlier (2.384.0) — Round 260: deception dispatch architecture complete — platform-owned built-in decoys.**
> The final architectural deception item. Built-in scan-bait paths (`/.env`, `/admin`, `/.git/config`, …) are generic internet noise on the *shared* product origin, not tenant infrastructure — but were seeded identically per tenant, so a probe fired one **arbitrary** tenant's trap (random SOC) while every other tenant's identical built-in silently never fired. Built-ins are now owned once by the platform/system tenant: seeded a single time under `PLATFORM_TENANT_ID`; a non-destructive, idempotent, leader-only migration deactivates the legacy per-tenant SYSTEM-seeded copies (tenant-*customized* built-in decoys are left untouched); and `honeypotDispatch` attributes hits via a deterministic pure selector that prefers the platform-owned trap. A shared-origin probe now yields a **single platform-level detection** (for superadmins) instead of an arbitrary tenant's alert or fleet-wide background-scan noise. Custom tenant decoys stay tenant-scoped and single-owner (collision guard). **This completes the deception dispatch rework** (custom-path hijack 2.377.0 → SPA shadowing 2.382.0 → built-in attribution here). New `tests/deception-platform-builtins.test.ts` (13 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.383.0) — Round 259: integration-secret leak (Twilio authToken / webhook URL) + vuln-scan reconcile completeness.**
> A multi-agent hunt confirmed two defects. (1) **Secret leak (HIGH)**: the `/api/siem/integrations` masker (`maskConnectorSecrets`, the one the integrations UI actually uses) omitted Twilio's `authToken` and never masked the top-level `apiEndpoint` column, so `GET /api/siem/integrations` returned a full Twilio account credential and Slack/Discord/Teams/Mattermost incoming-webhook URLs (themselves bearer secrets) **in cleartext to any authenticated tenant user — including read-only viewers**. The masker now covers `authToken` and masks `apiEndpoint` for chat/webhook providers, matching the already-hardened sibling `integrationRoutes.sanitizeConfig`/`sanitizeConnector`. (2) **Vuln-scan reconcile (Medium)**: `getVulnerabilityFindings` hard-capped at 1000 rows (a display cap), but `runAssetScan` reuses it to load the `existing` active-findings set it reconciles against — so on a host with >1000 active findings, overflow rows were never flipped to `resolved` when patched (permanent false positives) and still-present matches beyond the window were re-inserted as duplicate active rows (the table has no unique key on tenant+vuln+package+source). Both reconcile reads now request the full host-scoped set (`limit:0` = unbounded); the 1000 cap still governs the display/API path. Runtime-proved the cap fix (3/3: default 1000, `limit:0`→1001, one row invisible to the cap). New invariants #468–#469. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.382.0) — Round 258: deception dispatch architecture — reserve the SPA route namespace against honeypot shadowing.**
> The honeypot dispatcher is mounted *before* the SPA catch-all, so a tenant admin registering a honeypot on a real client route (`/dashboard`, `/offenses`, `/billing`, …) would return the decoy instead of `index.html` for **every** tenant and every visitor — a platform-wide navigation break from one tenant's config. The reserved-path guard covered only backend roots; `isReservedHoneypotPath` now also refuses the entire SPA client-route namespace (90 first-segments from `client/src/App.tsx`). Decoys can still occupy any non-application path (`/.env`, `/admin`, `/wp-login.php`, `/phpmyadmin`, …) — the built-in decoy paths are verified disjoint from the SPA set, so every built-in trap still registers. Drift is fail-closed: a new CI gate parses `App.tsx` and fails the build if any SPA route isn't reserved, so a future route can't silently become shadowable. New `tests/deception-spa-reserved-roots.test.ts` (26 checks). tsc + security gate green. (The remaining architectural piece — attribution of hits on *shared built-in* decoy paths — is a product-model decision laid out for the owner.) See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.381.0) — Round 257: compliance-report cross-tenant leak + terminal-offense freeze — two verified fixes.**
> A multi-agent hunt confirmed two defects. (1) **Cross-tenant leak (HIGH)** in `POST /api/siem/compliance/report`: the handler scoped its evidence queries to `bodyTenantId || tenantId`, but `enforceTenantIsolation` validates only `req.query.tenantId || req.body.tenantId` (first truthy wins). A regular analyst passing `?tenantId=<own>` alongside body `{tenantId: <victim>}` sailed past the cross-tenant check (query matched their own id) while the handler scoped the whole report — log/alert/offense/failed-login/asset counts and per-control pass/fail attestation — to the victim tenant. The handler now scopes strictly to the middleware-resolved `req.tenantId` and no longer reads a `body.tenantId` override (a superadmin's tenant selection is already folded into `req.tenantId` upstream, so the legitimate path is unaffected). (2) **Terminal-offense freeze (Medium)**: the forward-only transition guard lived inside the `if (status !== undefined)` block, so a severity-only `PATCH /api/offenses/:id` on a `closed`/`false_positive` offense skipped it — mutating the terminal offense and, on escalation to critical/high, spawning a fresh `open`, SLA-bound case via `autoCreateCaseForOffense` for an already-closed incident (phantom SOC work). A pre-whitelist guard now rejects any statusless field change on a terminal offense before the update or auto-case trigger. New invariants #466–#467. tsc + security gate (749) + smoke (13882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.380.0) — Round 256: ExQL parenthesized-OR + arbitrary percentile, SonicWall severity inversion, Sigma keyword OR — four correctness fixes.**
> A multi-agent hunt confirmed four silently-wrong-output defects. (1) **ExQL `where`**: `(A OR B) OR C` dropped the parenthesized inner OR — the part `A OR B` was parsed as one filter (value `"A OR B"`) matching nothing, so any query OR-grouping with parentheses silently excluded the grouped rows (under-inclusive detection gap). Each top-OR part now re-splits on OR. (2) **ExQL `stats` percentiles**: the tokenizer accepts `p<N>` and the in-memory path computes any percentile, but both SQL aggregation switches only special-cased p50/p90/p95/p99 — `p25`/`p75`/`p80`/… fell through to `count(*)` labeled `"count"`, silently returning row counts as if they were the percentile. All three paths now derive `percentile_cont` from the number. (3) **SonicWall parser**: `pri=` is a syslog *severity* (0=Emergency…7=Debug, lower = more severe) but was fed into `normalizeLevel`'s higher-is-worse scale, inverting it (`pri=1` Alert → `debug`, default `pri=6` → `warn`) so Alert/Emergency firewall events dropped below the alerting floor; now mapped via `parseSeverityFromPRI`. (4) **Sigma import**: a `keywords` list is OR semantics but emitted N `contains` conditions the flat engine ANDs, so `keywords: [mimikatz, sekurlsa]` only fired when both appeared in one log; now OR-collapses to a single alternation regex. Runtime-proved 13/13 (ExQL parse + DB-backed p75/p50, SonicWall pri 0/1/4/6/7, Sigma collapse). New invariants #462–#465. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.379.0) — Round 255: opt-in strict API-key write-floor (last deferred design item).**
> The API-key write-floor's unmapped-path fallback used the coarse rule "holds any write-ish scope", so a key scoped strictly `write:logs` could still mutate an admin namespace not (yet) in `WRITE_PATH_RULES`. A hard default-deny would break scoped-key integrations writing to long-tail routes, so it's offered as an opt-in: `EXSIEM_APIKEY_STRICT_WRITE_FLOOR` (default off) confines an explicit-scope key to unmapped paths only if it holds a management scope (`manage:*`) — a narrow `write:logs`/`use:ai` key is then kept out of unmapped admin namespaces, while `admin`-scope and unrestricted keys are unaffected and every *mapped* path behaves identically regardless of the flag. Default (unset) preserves current behavior exactly. This completes the four deferred design-round items (network-baseline poisoning, deception custom-path collision, active-response breaker, API-key strict floor). New `tests/api-key-strict-write-floor.test.ts` (25 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.378.0) — Round 254: active-response blast-radius breaker (deferred design item, default-off).**
> Destructive endpoint actions (`isolate_host` / `kill_process` / `disable_user` / `block_ip`) are gated only by `requireAdmin` + tenant match, so a compromised or rogue admin session could mass-issue them across a tenant's whole fleet with no rate bound. Added a per-tenant rate cap that **defaults OFF** (zero behavior change), mirroring the SOAR auto-response circuit breaker: when `EXSIEM_ACTIVE_RESPONSE_MAX_PER_WINDOW > 0`, `POST /api/agents/:id/actions` counts a tenant's destructive actions in the last `EXSIEM_ACTIVE_RESPONSE_WINDOW_MIN` minutes (default 10) and returns 429 once the cap is reached (with a `rate_limit_exceeded` audit event). Reversal actions (`unblock_ip` / `unisolate_host`) are **never** capped so recovery is always possible. A persisted per-tenant enable flag + approval workflow is left for a dedicated product/UX round. New `tests/active-response-breaker.test.ts` (12 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.377.0) — Round 253: deception cross-tenant custom-path collision refused (deferred design item).**
> The honeypot dispatcher's `activeRoutes` map is keyed purely by path (global, no tenant dimension), so a tenant admin could register a custom honeypot on a path a *different* tenant already occupies — the second row shadows the first, serving the wrong tenant's `responseTemplate` and mis-attributing the original tenant's trap hits (a cross-tenant hijack/suppression of a decoy). New `assertHoneypotPathAvailable` refuses a custom path another tenant already has an active honeypot on (409), enforced on both create and the path-changing PATCH (which writes the row directly and would otherwise be a bypass). Built-in standard decoy paths (`/.env`, `/admin`, …) are intentionally shared across tenants and are exempt. The remaining deception items (per-tenant dispatch/attribution on *shared* built-in paths, SPA-route shadowing) are a larger architectural change tracked separately. New `tests/deception-path-collision.test.ts` (8 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.376.0) — Round 252: inert AWS/GCP cloud rules fixed — CloudTrail/GCP parsers now surface the tokens the detection rules pivot on.**
> Eight enabled critical/high cloud rules (AWS IAM privilege-escalation, S3-made-public, Lambda backdoor permission, EBS snapshot shared external, Organizations SCP guardrail removed; GCP primitive-IAM role grant, firewall opened to internet, service-account impersonation) could **never fire**: each matches a discriminating token (`AdministratorAccess`, `AllUsers`, `lambda`, `add`+`userId`, `SCP`, `roles/owner`, `0.0.0.0/0`+`allowed`, `service-account`) that lives in `requestParameters` / `protoPayload.request` — never in the `message` column the rule evaluates. The CloudTrail parser now appends a `cloudTrailSemanticMarkers()` result, and the GCP audit parser emits matching `reqMarkers`, both **gated on the specific privileged eventName/methodName + value predicate** so benign same-service operations (ReadOnly policy attach, owner-only bucket ACL, `GetFunction`, snapshot-permission `remove`, non-SCP detach, `roles/viewer` grant, internal-CIDR firewall, `ListServiceAccounts`) do **not** over-fire. Runtime-proved all 8 rules fire on a malicious event and stay silent on a benign same-eventName one (16/16). New security-regression invariants #460–#461. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.375.0) — Round 251: network-baseline poisoning resistance (deferred design item).**
> Hardening the network anomaly baseline against an already-present attacker who trains it into silence. (1) The volume detector used mean + stdDev — a gradual "boiling-frog" ramp or a few injected outlier days inflate `mean + 3·stdDev` so a later spike hides under threshold. Switched to **robust statistics** (median + scaled-MAD), which barely move under outliers/ramp, keeping the bar reachable; falls back to mean/stdDev only for a perfectly flat baseline. (2) Added a **baseline-drift detector** (`baseline_drift` anomaly) comparing the recent 40% of the window's median vs the older 60% — the boiling frog itself fires even when no single hour spikes, while gentle organic growth (~1.5×) does not. (3) The off-hours detector could be disabled by a 1-event/hour beacon marking every hour "typical"; typical-hours selection now also requires ≥1% volume share. All in pure exported helpers. New `tests/network-baseline-robust.test.ts` (19 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.374.0) — Round 250: case-write hardening — length-cap activity + evidence fields (storage-growth).**
> Closing the last tracked LOW from the cases audit. `POST /api/cases/:id/activities` (`content`) and `POST /api/cases/:id/evidence` (`title`/`description`/`content`/`source`) persisted user text bounded only by the ~1 MB global body net, while every other case field is length-capped — an analyst could inflate a case with megabyte comments/evidence (storage growth). Both handlers now cap each field before persisting (activity content 10k; evidence title 500 / description 10k / content 100k / source 2k), mirroring the existing case title/description validation; `null` is preserved on the optional evidence fields. New `tests/case-write-caps.test.ts` (9 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.373.0) — Round 249: supply-chain audit — apply tenant-isolation + rate-limit middleware; guard manual scan.**
> The supply-chain monitor itself audited clean (passive log scanner — no outbound I/O, no exec, SQL fully parameterized, tenant queries scoped), but its routes had a **MEDIUM** consistent-control gap: every route was `isAuthenticated [, requireAdmin]` only, missing `enforceTenantIsolation` (where the per-tenant IP-access gate + API quota run) and `apiLimiter`. So a client the tenant admin had IP-blocked could still read all supply-chain risk data, and no endpoint was rate-limited. Every route now chains `apiLimiter + isAuthenticated [+ requireAdmin] + enforceTenantIsolation`, matching every sibling router (also fixing the `getTenantId` `""` fallback). Separately (MEDIUM/LOW), `POST /scan` ran a heavy 5000-log × 7-detector scan with no concurrency guard on the manual path — parallel calls stacked full scans (CPU/DB exhaustion + duplicate risks); a per-tenant in-flight guard now returns 429 while one is running. New `tests/supply-chain-route-hardening.test.ts` (41 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.372.0) — Round 248: saved-search LOW hardening — no cross-tenant run-history eviction + query length cap.**
> A third audit wave (case management/evidence, federated-search/mobile, supply-chain monitor) came back with **no HIGH/MEDIUM** in cases or federated-search/mobile (IDOR, RBAC, saved-search re-execution tenant-scoping, federation SSRF with DNS-rebind pinning, and mobile RBAC all verified correct). Two saved-search LOWs were fixed: (1) `deleteSavedSearch` called `runHistory.delete(id)` *before* the tenant-scoped DB delete, so an analyst in tenant A could evict tenant B's ephemeral run-history cache for a known search id (the delete correctly 404s, but the eviction had already fired) — eviction now runs only after the delete confirms ownership; (2) the saved-search `query` was stored uncapped while every sibling field was length-capped, so a scheduled ~1 MB ExQL query would re-parse/execute every cycle — both POST and PATCH now cap it at 10000 chars. New `tests/saved-search-hardening.test.ts` (8 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.371.0) — Round 247: fleet/API-key wave-2 LOW hardening — shared node SSRF guard + no reviving a revoked key.**
> Two LOW items from the live-query/fleet and API-key audits (both audits were otherwise clean — the fleet dispatch has closed action/query allowlists, tenant checks, and capped fan-out; API-key generation/hashing/revocation/IDOR are all correct). (1) SSRF-guard asymmetry: `/api/fleet/alerts` validated each stored cluster-node address before fetching, but `/api/fleet/nodes/:id/ping` called `pollNode()` (which fetches `http://<ip>:<port>/…`) with no guard — a loopback/private/link-local/metadata address in `cluster_nodes` would be fetched. The check is now a shared `isSafeNodeAddress()` helper applied by both routes. (2) API-key rotate revived a revoked key: rotate clones the source's metadata into a fresh *active* secret, but never checked liveness, so rotating a deliberately-revoked (not-yet-purged) key resurrected that lineage. Rotate now returns 409 for a revoked/inactive/expired source. New `tests/fleet-apikey-hardening.test.ts` (27 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.370.0) — Round 246: API-key audit — confine READS of sensitive admin namespaces (HIGH confused-deputy exfil).**
> An adversarial audit of API-key management found generation, hashing (SHA-256 of a 256-bit secret), one-time reveal, revocation/expiry immediacy, tenant binding, and IDOR checks all correct — but a **HIGH** read-confinement gap: a key authenticates *as* its owner, and there was a write-floor with no read equivalent, so a key the UI presents as narrowly scoped (e.g. `read:logs`) inherited the owner role's full read surface and could `GET /api/users`, `/api/audit`, `/api/integrations`, `/api/config` — exfiltrating the user directory, audit trail, and connector config its scope never granted. New `keyAllowsReadToPath` adds a read-floor for a curated set of clearly admin-surface namespaces only (users/roles, audit, tenants, api-keys, integrations/config/sso), each requiring the matching `read:`/`manage:` scope; every other read stays allowed (no coarse floor) so ordinary integrations are unaffected. Wired into `auth.ts` for GET/HEAD mirroring the write-floor. New `tests/api-key-read-scope-floor.test.ts` (35 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.369.0) — Round 236: proactive adversarial sweep — 2 detection/DoS fixes (both HIGH).**
> A four-lens hunt (cross-tenant/IDOR, SQL-injection, detection data-path, auth/RBAC/crash). **HIGH — multi-event threshold rules missed a burst contained in one flush batch:** the batch dedup kept the *earliest* match, and the window `COUNT` is capped at the trigger's own event time, so later same-batch events were excluded → a threshold-N rule saw count=1 and never fired (SSH brute force / password spray / port scan in one batch silently missed). The dedup now keeps the *latest*-timestamp match, covering the whole burst; live-proven in `tests/detection-burst-window.test.ts`. **HIGH — EXQL `repeat`/`pad*` had no output-length cap:** request-controlled `eval x=repeat("A",5000000)` over up to 10k rows OOM-crashed the worker; each produced string is now capped to 1 MB. SQL-injection and broad cross-tenant IDOR audited **clean**; asset-discovery converged with the 2.366.0 fix. Gate invariants #457–#459, new live test. See [CHANGELOG.md](CHANGELOG.md).
> **Previous (2.368.0) — Round 245: licensing audit — project commercial license detail away from non-admins.**
> An adversarial audit of the license/activation-key path found the crypto **sound** — Ed25519 verification is real and enforced (no bypass/alg-confusion/`||true`), the legacy HMAC path and the operator static-override are both env-gated and off by default (no compiled-in backdoor), expiry is enforced on both paths, and `POST /api/license/activate` is superadmin-gated. The one shippable issue was info-disclosure: `GET /api/license/status` is intentionally open to any authenticated user (the frontend banner needs active/tier/expiry) but spread the full status — including `company`, `features`, `maxTenants`, `maxEps` — so a viewer in any tenant could read the deployment's commercial license detail. The handler now projects only the banner fields for non-admins and returns the full object solely to admin/superadmin. Tracked (design follow-up): no tenant/install binding on the signed payload (a leaked license validates anywhere). New `tests/license-status-disclosure.test.ts` (11 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.367.0) — Round 223: multi-agent hunt (client React, parsers, detection-rule content, UEBA/BLADE, REST validation) — 6 fixes.**
> **MEDIUM — UEBA brute-force escalated accounts failing auth *below* their own baseline.** `detectBruteForce` bumped
> severity on an absolute z-score with no high-side guard, so a service account whose failure rate dropped far below
> its 14-day baseline was escalated to critical → a spurious alert + BLADE offense; now gated on `cycleRate > mean`
> like every sibling detector. **MEDIUM — the auditd parser stored the literal `"?"` as sourceIp/hostname** for local
> (sudo/cron/PAM) events (auditd emits `addr=?`/`hostname=?`), polluting IP correlation; `"?"` is now treated as
> absent. **LOW×4** — Microsoft DHCP parser column mapping was shifted one left (Date/Time are separate columns),
> dropping `destinationIp`; `GET /api/cases?limit=abc` (NaN→`.limit(NaN)`) and `GET /api/netflow/flows?page=0`
> (negative OFFSET) both 500'd on bad input; and blank BindPlane/Fluent-Bit agent IDs (`""`) collided on a UNIQUE
> constraint when creating a second tenant (now coerced to null). Runtime-proven (auditd + DHCP parsers). Adds
> invariants #451–#456. **Deferred:** an inert AWS/GCP out-of-box rule cluster (AND-regex needs a `requestParameters`
> token the parser never puts in `message`) — tracked for a focused round. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.366.0) — Round 244: asset-discovery audit — tenant-scope discovery + RBAC-gate the manual trigger.**
> An adversarial audit of the asset/network subsystem found two MEDIUM-class defects. (1) The background discovery sweep ran a single global `.limit(500)` scan across *all* tenants, so one tenant flooding logs with distinct public IPs consumed the whole budget and starved others' discovery. `discoverFromLogs` now accepts an optional `tenantId` (scoping the scan under a per-tenant cap) and a new `discoverAllTenants` driver fans the sweep out per tenant — no single tenant can starve the rest. (2) `POST /api/network-assets/discover` was gated only by `isAuthenticated` (every other asset write requires `requireAdmin`) and ignored `req.tenantId`, letting any user kick a global cross-tenant scan; it's now `requireAdmin`-gated and tenant-scoped. The rest audited clean (tenant isolation solid, no SQL injection, no SSRF/active-scan, no fabricated assets). Baseline-poisoning hardening (robust statistics) tracked as a design follow-up. New `tests/asset-discovery-tenant-scope.test.ts` (11 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
> **Previous (2.365.0) — Round 243: reporting audit — validate scheduled-report recipients (exfil/spam channel).**


> **Round 243: reporting audit — validate scheduled-report recipients (exfil/spam channel).**
> A scheduled report emails the tenant's executive PDF (offense/alert data) to every recipient on every run, and the list is analyst-controlled. The `POST`/`PUT /api/scheduled-reports` handlers stored recipients with no email-format check and no length bound — so an analyst could set recipients to arbitrary external addresses and have the platform mail the tenant briefing out (a sanctioned exfiltration channel bypassing DLP), with an unbounded list also a spam vector. New `validateReportRecipients` enforces a strict addr-spec (single `@`, no quotes/backslashes/commas/whitespace/consecutive-dots), caps the list at 50, and trims/lowercases/de-duplicates; both routes now reject an invalid list with 400 before persisting. The strictness also retires the fragile quote-only escaping of the hand-built PG `text[]` literal. The rest of the reporting/scheduler/email path audited clean (tenant-scoped queries, RBAC present, CSV/HTML/PDF injection defended, no SMTP header injection, no SSRF). New `tests/report-recipient-validation.test.ts` (20 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.364.0) — Round 242: deception-layer audit — HIGH stored-XSS on the shared origin, neutralized.**


> **Round 241: vuln-scan/threat-rule audit — role-gate mutating scan + validate rule severity.**
> An adversarial audit of the vulnerability scanner + agent threat-scan path found two within-tenant defects. (1) `POST /api/assets/:id/vuln-scan` reconciles `vulnerability_findings` (creating findings and flipping active ones to *resolved*) but was gated only by `isAuthenticated` — a viewer-role user could force reconciliation cycles that mask open CVE findings. It now requires `requireAnalyst`, matching every other mutating security-state route. (2) `POST /api/threat-rules` stored the row-level `severity` unvalidated and shipped it fleet-wide via `GET /api/agents/threat-rules`, bypassing the embedded validator — a content-dev could distribute an arbitrary/oversized severity mapping to no agent log level. The create route now rejects any severity outside `VALID_SEVERITIES`. The rest of the scanner audited clean (no SSRF — OSV endpoints are hardcoded HTTPS with body-only user input; no command injection; no fabricated CVE data). New `tests/vuln-scan-authz-severity.test.ts` (8 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Round 240: backup/DR audit LOW hardening — export truncation signal + fail-closed redaction gate.**
> Closing the two LOW items tracked from the backup/restore/DR audit. (1) The unencrypted per-table download (`/api/exports/:tableName`) capped results at 50k rows but returned no indicator, so a caller couldn't tell a capped partial table from a complete one — a compliance/DR footgun. It now fetches cap+1 to detect overflow and surfaces `truncated`/`rowCount` as `X-Export-Truncated` / `X-Export-Row-Count` headers. (2) Secret-column redaction (`BACKUP_REDACTED_FIELDS`) was drift-prone — a new exported table or secret column would silently leak cleartext. Added a **fail-closed CI gate** that enumerates the real Drizzle columns of every exported table and fails the build if any column matching `/secret|password|token|hash|credential|key/i` is absent from the redaction map (and verifies each redaction entry names a real column, catching typo no-ops). New `tests/backup-redaction-gate.test.ts` + `tests/backup-export-truncation.test.ts`. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.360.0) — Round 238: SAML SSO was broken end-to-end — now fixed.**
> A functional defect from the RBAC audit's SAML lead: **SAML single sign-on never worked past the callback.** The verify callback passed `done(null, user[0])` (a raw DB row), but `isAuthenticated()`'s passport branch **requires** `user.expires_at` and reads `user.claims.sub` — a raw row has neither, so every SAML request returned **401** right after login. The verify now shapes the principal like OIDC (`claims.sub`/`email` + an `expires_at` envelope, env-tunable `SAML_SESSION_SECONDS`, default 8h); role/tenant are still re-read from the DB each request (fail-closed), and on expiry the user re-SSOs (SAML has no refresh token; the no-refresh path 401s cleanly). New `tests/saml-session-shape.test.ts` (10 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.359.0) — Round 237: durable/queryable audit trail — compliance mutations now reach the audit store.**
> Closes the last audit-log finding: `auditLog()` wrote **only** to rotating winston files, so the ~90 mutating events (user/offense/IOC/dashboard/retention/config changes, data exports, lockdowns, MFA/security incidents) never reached the queryable `security_audit_events` DB table the admin audit UIs + compliance queries read — an admin destroying evidence left no trace. `auditLog()` now **dual-writes** the compliance-critical events (`DURABLE_AUDIT_EVENTS`) to the DB store: best-effort + non-blocking (a DB blip can't break the request or lose the winston line), storage lazy-imported (no import cycle), actor/tenant server-derived. Login/session events are excluded (localAuth writes them directly — no double write) and high-volume telemetry stays winston-only (no flood). One centralized change makes every existing call site durable. New `tests/audit-durable-store.test.ts` (29 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.358.0) — Round 236: retention/compliance — legal-hold enforcement + platform-policy delete gate.**
> The two compliance gaps from the audit-log/retention audit. **MEDIUM — `complianceMode` was a dead field:** `retention_policies.compliance_mode` was read nowhere, so a tenant under legal/regulatory hold had no protection — a tenant admin could set 1-day retention + auto-delete and permanently purge that tenant's alerts/offenses/IOCs/ai-insights. `resolveRetention` now derives `legalHold` (`legal_hold`/`worm`/`hold`) and `runRetentionEnforcement` **skips all purge** for a held tenant, before the auto-delete gate — the hold overrides the purge. **LOW — platform-policy delete:** a tenant admin could delete a platform-wide (NULL-tenant, non-default) retention policy every other tenant falls back to; it now requires **superadmin** (mirroring the update path, TOCTOU-safe). New `tests/retention-legal-hold.test.ts` (22 checks). Remaining audit item (durable/tamper-evident audit-event store) tracked. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.356.0) — Round 234: two adversarial audits (AI/agentic pipeline + audit-log/retention) — both strong; 2 MEDIUM fixed.**
> Both audits came back strong (prompt-injection-to-action, cross-tenant AI cache, AI-driven privileged actions, audit-record tamper/forgery, retention tenant-scoping, forensic HMAC all closed). **MEDIUM (AI) — the offense "Generate AI Summary" prompt didn't fence untrusted evidence:** both summary prompts interpolated the offense `title`/`description`/`mispTags`/`impactAssessment` raw (AI/correlation offenses inherit these from ingested log content), so a crafted log could steer the analyst-facing summary ("mark this a benign false positive"). Both now wrap the fields in `<UNTRUSTED_EVIDENCE>` with a data-not-instructions directive, matching `incidentNarrativeEngine`. **MEDIUM (audit-log) — forensic evidence export wasn't audit-logged:** `POST /offenses/:id/export-forensic` produced a signed (un-redacted-PII) bundle with no queryable chain-of-custody; it now emits `auditLog(DATA_EXPORT)`. New `tests/ai-prompt-fence-forensic-audit.test.ts` (11 checks). Compliance-enforcement gaps (legal-hold/min-retention floor, tamper-evident audit log) tracked for follow-up. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.355.0) — Round 233: v16 SOC-audit of 2.351.0 — 10 open findings triaged; 4 real fixes, 4 false positives.**
> The external v16 audit confirmed 2.353.0's fixes and raised 10 new "open" items; each was triaged against current code. **Fixed:** SOAR playbook create no longer 500s when steps omit `stepOrder` (F-008); admin `POST /api/users` now enforces the same min-8 password policy as self-registration (F-011); the public `/api/health` body is minimal `{status,timestamp}` (no version/env/DB/replica/memory recon leak — full detail stays on the admin-gated `/api/metrics`) (F-013); and offenses now have an **immutable deletion archive + restore (recycle bin)** — `deleteOffense` snapshots the offense + its links + evidence mappings before the hard delete, so no evidence is destroyed and it is restorable (F-014). **Accepted:** CSP `style-src 'unsafe-inline'` (scripts are strict; Radix/Recharts need it). **Not defects (verified):** F-007 agent-key (null already 401s), F-009 stored-XSS (no sink; blanket `xss()` would corrupt rules/queries), F-010 (delete already audited), F-015 (Secure cookie already prod-default), F-016 (count shares the data filter). New `tests/audit-v16-fixes.test.ts` (21/21, live PG) + invariants #444–#447. tsc + gate + smoke green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.354.0) — Round 219: multi-agent hunt (netflow/vuln, deception/ZT, ref-sets/hunt, metrics/SLA) — 2 fixes; 2 lanes clean.**
> **MEDIUM — the SLA dashboard truncated at 10,000 alerts and under-reported breaches (false-green).** The
> `/sla-metrics` handler fetched alerts with a hard `.limit(10000)` (no `ORDER BY`) and counted breaches/compliance
> in JS, so any tenant with more than 10k alerts in the window got an arbitrary subset — the "SLA Breaches" tile and
> compliance percentages were silently low-balled and non-deterministic. Rewritten to a single SQL `GROUP BY severity`
> aggregation over the full window (no truncation), with the breach count computed in SQL (late-resolved OR overdue-open).
> Runtime-verified over 10,001 alerts: `total=10001` (not capped), `breached=10001`. **LOW — a whitespace-padded honey
> token never fired.** The scanner cache trims the token but `checkHoneyToken` confirms with an exact match on the raw
> DB value, so a padded copy-paste token was scanned yet never confirmed (a tripped trap that silently alerts nothing);
> `createHoneypot` now trims on write. Adds invariants #444–#445 → security gate green. Reference-sets/suppression/hunt
> and netflow/DNS/asset/vuln (incl. CVSS) both audited **clean**. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.353.0) — Round 232: v15 SOC-acceptance audit of 2.351.0 — offense/evidence integrity fixes.** Threshold detections now preserve all contributing event ids, the BLADE offense path is single-authority and maps its evidence, index.html is no longer cached immutably, and the detection-e2e test seeds the system actor and asserts the offense + source-log mapping. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.352.0) — Round 231: two adversarial audits (RBAC/tenant-admin + real-time/dashboards) — both clean; 1 LOW + 1 def-in-depth fixed.**
> Both audits came back **clean on cross-tenant isolation and privilege escalation** (role gates, self-update mass-assignment, session lifecycle, WS/SSE tenant scoping, dashboard IDOR all hardened). **LOW — global ingest telemetry was readable by any authenticated user:** the SSE `/api/stream/ingest-metrics` + JSON `/api/soc/stats/ingestion` and `/api/.../metrics/eps` streamed **process-global, all-tenant** EPS/queue/drop stats behind `isAuthenticated` only, letting any tenant infer others' ingestion volume. All three now require **admin** (matching the already-gated `/api/metrics`). **Defense-in-depth — dashboard share target tenant-validated:** the share route verified the sharer owns the dashboard but not that the recipient is same-tenant; it now rejects a foreign-tenant (or missing) target before writing the share row. New `tests/realtime-telemetry-authz.test.ts` (10 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.350.0) — Round 229: full palette is now variable-driven — recolor ANY color from one file.**
> Round 228 made the accent a single knob; this extends it to the **whole palette**. Every Tailwind color family the app uses (gray, slate, red, orange, amber, yellow, green, emerald, teal, blue, indigo, violet, purple, pink, rose, …) is remapped in `tailwind.config.ts` to CSS variables defined in `client/src/index.css` (`:root` "FULL PALETTE" block, `--<family>-<shade>` as `R G B` channels). So the ~10,000 hardcoded color utilities across the pages (`text-red-500`, `bg-gray-800`, gradients, badges, icons) are **all** driven from that one file — edit a var, recolor everywhere; opacity modifiers (`bg-red-500/20`) still work. Seeded to Tailwind's exact defaults, so this release is a **zero visual change** no-op until you change a value. Verified: palette classes resolve to `rgb(var(--family-shade))` in the compiled CSS; tsc + gate + smoke green; build clean. See the [§ Theming & Accent Color](#theming--accent-color) guide. (~100 one-off arbitrary `[#hex]`/inline-style values remain literal — noted in the guide.) See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.349.0) — Round 228: single-source-of-truth accent — one `--accent-*` scale recolors every page.**
> Round 227 softened the token-driven accent, but ~420 hardcoded Tailwind `cyan-*`/`sky-*` classes across ~60 pages still rendered electric cyan. Rather than hand-edit them, the accent is now **one knob**: an 11-step `--accent-50…950` scale in `client/src/index.css` (`:root`) is the single source of truth. Every theme token (`--primary`/`--ring`/`--accent-foreground`/sidebar, per-theme shade for contrast) references it, and `tailwind.config.ts` maps `brand-*`, `cyan-*`, and `sky-*` to those same vars — so **changing the whole app's accent (both themes, every page, token-driven and utility-class) is an 11-line edit in one file**. Base 500 = cornflower `#569bf0`. Verified in the compiled CSS: `cyan`/`sky` classes now resolve to `hsl(var(--accent-N))`, zero old electric-cyan literals remain. New components should use `brand-*`. tsc + security gate + smoke green; production build clean. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.348.0) — Round 227: dark-mode accent softened from electric cyan to a cornflower blue.**
> UI polish only. The dark theme's accent (`--primary`/`--ring`/`--accent-foreground` + the dark sidebar's active-item/focus tokens in `client/src/index.css`) moves from the high-saturation electric cyan `#00aeff` (`199 100% 52%`) to a softer cornflower blue `#569bf0` (`213 84% 64%`) — calmer and less neon while still matching the deep-navy background. Dark mode only; light theme and the severity/chart data-encoding colors are unchanged. tsc + security gate + smoke green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.347.0) — Round 226: SOC-acceptance audit of 2.346.0 — fresh-install detection blind window (blocker) + 5 more, all fixed.**
> An external SOC-acceptance + full-code audit of 2.346.0 re-verified all prior fixes (v13 F-001…F-012 PASS) and found 1 release blocker + 5 lower items; all are fixed. **F-001 (HIGH, blocker) — fresh-install detection blind window:** on a fresh DB the server accepted telemetry before the built-in correlation rules were seeded + loaded (the rule cache starts empty and only refreshes every 120s), so first-boot events were persisted but never correlated. The pipeline now exposes `areRulesReady()`/`ensureRulesLoaded()`; boot **awaits rule seed + cache load before binding the syslog/NetFlow listeners**, and the **readiness probe returns 503 `rules_loading` until rules are live** — so an event sent right after "ready" is actually evaluated. **F-002 (MED) — offline installer mutated the host before failing:** `--offline` now runs an `offline_preflight` that validates every prerequisite (PostgreSQL/Node/nginx) **before any kernel-tuning/limits/package change** and exits with the full missing list, leaving the host untouched. **F-003 (MED) — direct vs agent syslog forensic parity:** `normalizeRelayedSyslog` now returns the full canonical parse (category/parserUsed/protocol/facility/severity/appName + the header timestamp) from the PRI-intact raw line, and `processIngestedLogs` prefers it — so a syslog line is stored identically by transport. **F-004/F-005 (LOW):** the offense-evidence test now seeds its own `system` actor (CI isolation); the transitive `esbuild`-via-`tsx` advisory is cleared (`npm audit --omit=dev` → **0 vulnerabilities**). **XSS-1 (LOW):** case free-text is now length/type-bounded on write (store-raw + escape-at-every-sink kept — no lossy HTML stripping). The TCP-syslog WARN was a test/port mismatch (ExSIEM listens TCP+UDP on `SYSLOG_PORT` 5514), not a defect. New invariants #432–#437 + a live fresh-boot detection test. tsc + security gate + smoke green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.346.0) — Round 225: Enterprise-scalability evidence — HA + recovery runbook + repeatable ingestion capacity benchmark.**
> Follow-up to the 2.344.0 readiness assessment, which scored Enterprise scalability "Early (5.5)" pending *HA + load benchmarking*. This round adds both as concrete artifacts. **`docs/HA_AND_RECOVERY.md`** — a code-grounded runbook for the HA primitives that already ship (cluster workers with the `CLUSTER_WORKERS_MAX` cap; PostgreSQL advisory-lock **leader election with automatic failover** + split-brain-safe demotion; **read-replica failover** with transparent primary fallback; the **durable Postgres ingest queue** + disk spool for zero-loss ingest; `cluster_nodes` heartbeat + stale-node reaper) plus step-by-step **recovery procedures** (rolling restart, unclean crash, DB failover, connection exhaustion, backup/restore, upgrade rollback). **`tests/ingestion-load.bench.ts`** — a repeatable capacity benchmark driving the real COPY writer into real PostgreSQL: **~11,900–12,800 sustained events/sec on a single 4-core process, 0 drops, 0 silent loss, flat across 3× volume**, wired into the DB-backed CI job. New security-regression invariant #431 pins the benchmark + runbook. Multi-node sustained-load validation on production hardware remains an ops milestone (documented honestly in the runbook). tsc + security gate + smoke green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.345.0) — Round 224: external SOC-acceptance audit of 2.344.0 — all 12 findings (5 High/4 Medium/3 Low) confirmed real and fixed.**
> A full-code SOC-acceptance audit returned 0 Critical, 5 High, 4 Medium, 3 Low; every one triaged CONFIRMED against current `main` and fixed this round. **F-002 (HIGH) — endpoint pre-detection offenses had no evidence:** a promoted agent-detection alert stored `source_log_ids=[]` and its offense `log_count=0` with no `log_offense_mapping`, so an analyst couldn't pivot from a high-severity offense to the triggering event. The persisted-row UUID is now pre-minted at ingestion and threaded into the alert's `source_log_ids` + the offense mapping. **F-003 (HIGH) — one `vssadmin delete shadows` event fanned out into five critical offenses** (five overlapping T1490 rules, dedup keyed only on `correlation_rule_id`); offense creation now stitches alerts sharing the same source log within a 15-min window into ONE canonical offense (every rule's alert retained as evidence). **F-001 (HIGH) — high-core hosts oversubscribed PostgreSQL:** auto workers were uncapped (`os.cpus().length`) and the connection budget was only logged; workers now cap at `CLUSTER_WORKERS_MAX` (8) and the per-worker pools are clamped to fit `DB_MAX_CONNECTIONS` with 15% headroom. **F-004 (HIGH) — `adm-zip` memory-exhaustion advisory** cleared (bumped to ^0.6.0 + a pre-parse compressed-size cap); production `npm audit --omit=dev` now reports **0 Critical / 0 High** (was 1 High + 6 Moderate). **F-005 (HIGH) — `install.sh --offline` still ran `apt-get` for PostgreSQL**; offline mode now validates a pre-installed PostgreSQL and fails fast before any host mutation. Plus F-006 (db:push bootstraps `pg_trgm`), F-007 (agent-relayed syslog canonically normalized for transport parity), F-008 (world-atlas vendored + checksum-pinned), F-009 (js-yaml ^4.2.0 + uuid override — Moderates cleared), F-010 (README banner pinned to VERSION by an extended invariant), F-011 (disk preflight validates `df`), F-012 (HTTP integration test DNS-independent). Adds security-regression invariants #421–#430 (README-banner check folded into #315). tsc + security gate + smoke all green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.344.0) — Round 217: big multi-agent hunt (storage/cold-tier, realtime/schedulers, ingest/quota, AI/ML, export/reports) — 3 fixes; 2 lanes clean.**
> **MEDIUM — long-range `count` aggregations silently undercounted the cold-only window yet dropped the coverage warning.** ClickHouse's raw store is TTL-capped at `CH_RAW_TTL_DAYS` (90d), but the count fan-out asked CH for the whole pre-warm range and then **stripped** the honest partial-coverage warning on merge — so `stats count by source last 120d` returned a total missing ~30 days of cold-only data, presented as authoritative (the row-listing path gap-fills that window from cold storage; the count path can't). The strip is now gated on the CH TTL horizon: the warning stays whenever the range reaches past what CH physically holds. **LOW — on-demand "run now" reports ignored the schedule's configured `format`** (the `runReportNow` SELECT omitted the column, so a json-configured report always persisted as csv); the SELECT now fetches it. **LOW — a WS disconnect during native-auth's DB round-trip stranded a closed socket in the tenant map**; `addClient` now skips a non-OPEN socket. Adds invariants #418–#420 → security gate 647, all green. Ingest/batch-writer/quota and the AI/ML pipeline both audited **clean**. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.343.0) — Round 223: AI Log Search transparency — surface AI-unavailable keyword fallback instead of degrading silently.**
> When a natural-language log query runs but no AI model is configured (or the model call fails), the search silently falls back to the ExQL keyword heuristic — the user got worse results with no indication *why*, so they'd blame the product rather than the missing model. `performAiLogSearch` now returns `naturalLanguage` (true when the input was natural language, not raw ExQL), which disambiguates the two `heuristic` origins: **AI-unavailable NL fallback** vs. **user typed ExQL directly** (both otherwise report `queryOrigin: "heuristic"`). The Log Search UI shows an amber **"AI model unavailable — used keyword search"** note (only for the NL-fallback case) that points to **Settings → AI Models** and shows the ExQL that actually ran — so degraded search is explained, not mysterious. New security-regression invariant #417 pins both the server field and the client note. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.342.0) — Round 222: cold-tier envelope encryption — per-file DEK + KEK rotation.**
> Closes the last cold-tier deferred item. Envelope encryption generates a random per-file **Data Encryption Key (DEK)**, encrypts the blob with the DEK (same tenant/object AAD), and **wraps the DEK with the master KEK** (stored in `encryption_key_id`). **KEK rotation without re-encrypting data:** rotating the master key re-wraps only the tiny DEKs (`rewrapColdKey` / `rewrapColdTierKeys`) — multi-GB blobs are never rewritten — via a **keyring** (new primary + retired keys in `EXSIEM_COLD_MASTER_KEY_RING`) so older-wrapped DEKs still unwrap. A leaked single DEK exposes one file, not the tier. The reader (`decryptColdBlobAuto`) routes on the `aes-256-gcm-env` marker, so **legacy direct blobs are unaffected**; the writer is opt-in (`EXSIEM_COLD_ENVELOPE_ENCRYPTION`, default off). New `tests/cold-tier-envelope-encryption.test.ts` (24 checks incl. the rotation-without-blob-re-encrypt proof). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.341.0) — Round 221: cold-tier deferred items — warm→cold advisory lock + plaintext-tmp hygiene.**
> **Leader-flap split-brain guard:** `transitionWarmToCold` now runs under a pooled-connection-safe per-tenant Postgres advisory lock (`withColdTierLock`), so a brief leader flap can't have two nodes export the same tenant's batch at once (belt-and-suspenders over leader election). **Transient plaintext Parquet on crash:** the warm→cold Parquet is written plaintext to `.tmp` before encryption+move; the `.tmp` dir is now `0700`, the tmp file is always removed in `finally` (even on error), and a startup `sweepColdTmp()` clears crash residue — decrypted log data never lingers on disk when cold encryption is enabled. New `tests/cold-tier-deferred.test.ts` (15 checks). The remaining cold-tier item (envelope encryption with a per-file DEK) is INFO-tier and stays tracked. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.340.0) — Round 220: threat-intel follow-ups closed — IPv6 IOC canonicalization + attribution matching.**
> **IPv6 IOC canonicalization:** IOC↔log IP correlation was an exact string compare, so the same IPv6 address written a different way (compressed vs expanded vs fixed-length, any case) failed to match and produced no alert. A new `canonicalIpVariants` (ipaddr.js) expands each IP IOC to all canonical forms for the match batch and reverse lookup; IPv4/invalid pass through unchanged. **MITRE parent/sub-technique attribution:** `attributeThreatActors` matched observed techniques by exact id, so an actor's parent `T1059` was not satisfied by an observed sub `T1059.001` (or vice versa), undercounting overlap. It now matches across the parent/sub boundary (but not distinct sibling subs like `T1059.001` vs `T1059.003`). New `tests/threat-intel-matching.test.ts` (18 checks). **The threat-intel follow-up backlog is now complete.** tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.339.0) — Round 219: threat-intel follow-ups — MISP key encrypted at rest + community-share privacy.**
> **MISP API key encryption at rest:** the MISP server API key was stored **plaintext** in `misp_configurations.api_key` (masked in responses, but exposed to any DB read/replica/backup). It is now encrypted on write and decrypted on read with dual-read for legacy plaintext, reusing the AI-model-key crypto helpers. **Private/internal IOCs are never community-shared:** `shareIOC()` shared IP IOCs with no public-IP check — an internal `10.x`/`192.168.x`/`169.254.x` address (or an `*.internal` host, or a URL/email at one) could be contributed, leaking internal topology. A new `isNonShareableIndicator` gate (RFC1918/loopback/link-local/ULA + internal name suffixes) makes `shareIOC` return before the INSERT/POST; public indicators and hash/CVE types stay shareable. New `tests/threat-intel-privacy.test.ts` (29 checks). Remaining threat-intel follow-ups (IPv6 IOC canonicalization, MITRE parent/sub-technique attribution) stay tracked. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.338.0) — Round 218: SOC audit 2.323.0 closed — F-03 syslog parity + F-12 parser-count docs + F-08 world-map build.**
> Closes the remaining actionable findings; **every code-relevant finding (F-01..F-13) is now resolved or accounted for** (F-06 tsc>20min is not reproducible — clean `tsc` runs in ~6s here). **F-03 (MEDIUM) — syslog retention depended on the transport:** a benign event retained via the direct listener was dropped via the agent's syslog forwarder because the agent stripped the PRI and guessed level/category while the direct listener derives them from the PRI. The agent now derives `{level,category}` from the PRI with the **same mapping tables** as `server/syslogWorker.ts` (proven byte-identical by test). **F-12 (LOW) — parser counts were inconsistent** (README "3,869" vs docs "78"): the docs now **define** each metric (implementations ~3,869 / documented vendor families / 195 completeness cases / 397 corpus lines) and a CI invariant verifies the README count against the source. **F-08 (MEDIUM) — the world-map asset could be silently omitted:** the prebuild now reports an **explicit** result (present/downloaded/validated, or a prominent warning), `REQUIRE_WORLD_ATLAS=true` makes it a hard build failure, and the runtime CDN fallback is **opt-in only** (`VITE_ALLOW_MAP_CDN`), off by default. Three new tests registered in CI. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.337.0) — Round 217: SOC audit 2.323.0 F-13 — untrusted Sigma YAML parse is bounded (js-yaml DoS).**
> **F-13 (MEDIUM, partial) — the untrusted-YAML DoS surface is hardened at the call site.** js-yaml 4.x has an unpatched quadratic-complexity advisory (alias/merge-key handling); a small blob of repeated aliases can make the **parse itself** block the event loop. The two Sigma-import parse sites now bound the input **before** `yaml.load`/`loadAll` (`assertBoundedSigmaYaml`): a 5 MB byte cap + a 1,000 anchor/alias-token cap (legit Sigma rules essentially never use anchors, so hundreds of `&a`/`*a` tokens is anomalous and is the DoS precondition). Real rules and multi-doc packs are unaffected. New `tests/sigma-yaml-dos-bounds.test.ts` (9 checks). Remaining F-13 items (upgrading js-yaml + the transitive `@google-cloud/storage`→uuid Moderate chain once patched versions ship) stay tracked — all Moderate, 0 Critical/High. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.336.0) — Round 216: SOC audit 2.323.0 F-09 — ExQL where-field validation aligned with the engine.**
> **F-09 (MEDIUM) — an unknown raw-payload field filter looked ignored while it actually ran, and its fail mode was mislabeled.** `where rp.raw contains …` warned "unknown field — filter ignored (returns unfiltered results)", but `rp.*`/`np.*` are computed JSONB paths the engine applies as real SQL filters. `validateExQL` now recognizes well-formed `rp.`/`np.` paths as known (no false "ignored" warning for a filter that runs), and tells the truth for a genuinely unknown field: it maps to no column, so a positive filter matches nothing (**fails closed**) rather than "returns unfiltered results". Known fields and aliases (`src`→`sourceIp`) unaffected. New `tests/exql-unknown-field-validation.test.ts` (12 checks). On current `main` the engine already fails closed for positive unknown-field filters and applies `rp.`/`np.` paths; this closes the validator/engine misalignment. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.335.0) — Round 215: SOC audit 2.323.0 F-04 — bare-indicator search is deterministic.**
> **F-04 (MEDIUM) — a bare IP/indicator search returned unrelated events with no warning.** `203.0.113.241 last 1h` returned 53 unrelated rows (system metrics) while `source_ip:203.0.113.241 last 1h` returned the exact 5 SSH events. `looksLikeExQL` treated a bare indicator + time window as structured ExQL, so it ran verbatim through the keyword engine (the IP degrading to a substring match) instead of the `ip:` pivot. It now recognizes a bare IPv4/IPv6/hash/CVE indicator before the `last N` signal and routes it to the translator's `ip:`/`hash:`/`cve:` pivot (source **and** destination); the IPv6 matcher requires 3+ hextets or `::` so clock times aren't mistaken for addresses, and explicit `source_ip`/`dest_ip`/hash aliases still run verbatim (regression-guarded). New `tests/search-bare-indicator-routing.test.ts` (16 checks). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.334.0) — Round 214: external SOC acceptance audit of 2.323.0 — both release blockers fixed (1 CRITICAL + 1 HIGH).**
> An external SOC acceptance + full-code audit returned 1 Critical, 1 High, 8 Medium, 3 Low; several mediums/lows were already closed in later rounds (object-store SSRF, installer offline, test-harness hygiene). This round fixes the two production blockers. **F-01 (CRITICAL) — the compiled server crashed on Node 22 before DB init:** `server/middleware/audit.ts` imported the ESM `uuid` package, which collided with the CommonJS thrift/parquet `require('uuid')` under the esbuild bundle (temporal-dead-zone crash in thrift `compact_protocol.js`), so `node dist/index.js` died before the database check while `npm run build` still passed — Docker/systemd/PM2 could ship a dead service. Fixed by minting the request id via Node's built-in `crypto.randomUUID`; verified the bundle now clears the import graph and reaches the DB config check, plus a new **`prod-startup-smoke` CI gate** that fails on an import-time crash. **F-02 (HIGH) — ransomware shadow-copy deletion mislabeled as credential dumping:** `detectCredentialDumping` matched `vssadmin[^\n]{0,40}shadow`, so `vssadmin delete shadows` (ransomware, T1490) raised a Critical T1003 credential-dumping offense with the wrong tactic/response. The shadow branch now requires a create/expose verb (the real credential-access precursor); delete-shadows stays with the T1490 impact detectors, so no detection is lost. New `tests/soc-audit-2323-blockers.test.ts` (14 checks) + the startup gate, registered in CI. Remaining findings (F-03/04/06/08/09/12/13, all Medium/Low, none release-blocking) tracked for follow-up. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.333.0) — Round 213: multi-agent hunt (correlation/Sigma, log parsers, cloud/EDR, client React) — 4 fixes (1 HIGH); rest clean.**
> **HIGH — the Sigma importer silently produced dead rules for value wildcards.** In Sigma, `*`/`?` are wildcards
> in every non-`|re` string value (`Image: '*\powershell.exe'` = endswith, `CommandLine: 'foo*bar'` = glob — the
> most common Sigma idiom). Stored verbatim in a `contains`, the literal `*` never appears in a real log, so the
> rule imported enabled but could **never fire**. The importer now translates the glob to a validated case-insensitive
> regex. **MEDIUM — LEEF 2.0 hex-notation delimiter (`x09`/`0x09`) wasn't decoded**, so every extension collapsed into
> one field (src/dst IP, port, user lost); now hex-decoded before splitting. **MEDIUM — storage-bucket PATCH dropped
> `storageBackend`**, so switching an existing bucket's provider on edit silently no-op'd; PATCH now honors it
> (enum-validated). **LOW — MISP "Test Connection" always showed "version Unknown"** (`mispVersion` vs client `version`);
> the route now exposes both. Runtime-proven (Sigma glob→regex, LEEF delimiter). Adds invariants #413–#416 → security
> gate 640, all green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.332.0) — Round 211: outbound-integration + import/upload audits (both strong; 1 MEDIUM + 1 LOW/MEDIUM fixed).**
> **MEDIUM — Twilio `authToken` was plaintext at rest AND readable in cleartext by any tenant user.** Twilio's `authToken` is a full-account credential (send SMS/voice, drain balance), but it was absent from both the encrypt-at-rest list (`INTEGRATION_SECRET_KEYS`) and the response-mask list (`sanitizeConfig`) — so it was persisted plaintext in the connector `config` jsonb (unlike every other provider secret) and returned in clear by `GET /api/integrations[/:id]` to any authenticated tenant user, including read-only viewers (those GET routes are `isAuthenticated`-only). Both lists now include `authToken`; existing rows are covered by the dual-read on decrypt. **LOW/MEDIUM — data-export webhook/HEC *test* fetches DNS-pinned.** The two test senders used a bare global `fetch()` guarded only by a one-shot pre-flight DNS check; undici re-resolves at connect time, so a 0-TTL name (public at check time, `169.254.169.254` at connect time) reached cloud metadata (TOCTOU rebind). Both now dispatch through `safeFetchJson`, which pins the socket to the guard-resolved IP and refuses redirects — matching the integration/SOAR send paths. **Both audited subsystems are otherwise strong:** every integration/SOAR sender already routes user URLs through `safeFetchJson`, notification payloads are escaped at every rich sink (Slack/Discord/Teams/Telegram/email/CRLF), integration IDOR is tenant-scoped, and the entire import/upload surface (path-traversal/zip-slip, prototype-pollution, XXE, decompression-bomb, tenant binding) audited **clean** with explicit guards. New `tests/integration-secret-and-export-ssrf.test.ts` (15 checks) + security-regression invariant #115 tightened to the `safeFetchJson` pin. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.331.0) — Round 209: multi-agent hunt (Go processor/agents, ExQL/search, incident/offense, auth/RBAC/quota) — 1 functional fix; 3 lanes clean.**
> ExQL `top`/`rare` over a long range with ClickHouse enabled slipped through the count-only fan-out guard: the
> cross-tier merge always re-sorts DESC and applies no `N` cap, so `rare N` came back most-frequent-first and
> unbounded (up to CH's 5000-row slice). The fan-out now bails for `top`/`rare`, keeping the correct PG-side
> partial (right order + `N`, honest coverage warning). Runtime-verified via the exported `mergeGroupCounts`.

> **Previous (2.330.0) — Round 210: external v12 audit triage — 3 confirmed display/observability fixes.**
> Triaged the external "v12" report (against 2.320.0). Most findings were false-positive, harness artifacts, or already fixed
> on current main (Hunt-PATCH-crash endpoint doesn't exist; ExQL UI already calls `/execute`; `isFirstInstall` already excludes
> the system user; XSS/SSRF/rate-limit correct-by-design). **Three real defects fixed:** the **IOC "Detections" counter** never
> incremented on a match (hid active indicators) — `fireIocAlert` now bumps `detection_count`+`last_seen`; the **TLS-cert health
> check** returned a false "OK" for a missing cert at a configured `SSL_CERT_PATH` — now critical; the **correlation-rules "MITRE
> Techniques" counter** counted the empty reference library instead of the rules' own mappings — now the distinct
> `mitre_technique_ids` count (363, was 0). New live-Postgres `ioc-detection-count` test (5 checks); gate invariant #411. tsc +
> gate (631) + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Round 209: two adversarial audits — ingest-auth boundary + ExQL/query engine (both strong; 1 MEDIUM + 1 LOW fixed).**
> **MEDIUM (ingest-auth) — agent bearer-token ingest ignored the token lifecycle.** The Bearer machine-ingest path (`POST /v1/logs`, `/api/otlp/v1/logs`, `/api/logs/ingest`) resolved its tenant via `getAgentByTokenHash`, matching the `log_agent_configs` row by token-hash **alone** — ignoring `isEnabled`/`isActive`/`tokenRevokedAt`/`tokenExpiresAt`. Revoke/disable/expire were **phantom controls**: a leaked-then-revoked agent token kept ingesting (hard-delete was the only kill switch), unlike the `X-API-Key` path which already enforces this in `authorizeIngestApiKey`. `getAgentByTokenHash` now resolves only a **live** row (both storage impls), so both Bearer call sites fail closed on a dead token (impact was confined to the token's own tenant). **LOW (query engine) — `runSavedSearch` made tenant-safe by construction.** The ExQL/query-engine audit came back **clean** (identifier allowlisting end-to-end, parameterized values incl. ClickHouse/cold-tier, session-derived tenant scoping, `safeRegex`-guarded fail-closed regex sinks, bounded result sets); the one hardening threads the trusted `tenantId` through `runSavedSearch` so its internal `getSavedSearch(id, tenantId)` is tenant-scoped — safe by construction rather than relying on a caller-side pre-check (which is retained as belt-and-suspenders). Agent key generation/storage/verification and ingest tenant-binding also audited clean. Two new tests (`agent-token-lifecycle` 14, `saved-search-tenant-safety` 10) registered in CI. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.328.0) — Round 208: multi-agent hunt (UEBA/BLADE, compliance/reporting, threat-intel, SOAR/notifications) — 2 functional fixes; 2 lanes clean.**
> Four verification subagents swept UEBA/BLADE scoring math, compliance/reporting/retention, threat-intel/IOC/CVSS, and SOAR/notifications; every finding re-verified against source (the UEBA/BLADE and compliance/retention lanes came back clean — already hardened). **MEDIUM — every out-of-box playbook's `send_notification` step was dead:** the executor only delivered when a `config.webhookUrl` was present, but the entire seeded playbook pack authors the destination as a named `channel` (email/slack/soc_email/pagerduty) with **no URL**, so every "notify SOC / page on-call" step fell through and threw "No webhook URL configured" — the notification intent of the whole shipped library was non-functional. The executor now falls back to the tenant's **configured integrations** (`sendNotificationToAllIntegrations`) when no explicit URL is set, and a tenant with no integrations configured is a benign skip rather than a hard step failure. **MEDIUM — threat-intel domain backfill over-matched on label boundaries:** `correlateIOCsWithLogs` matched a domain IOC via a raw substring (`msg.includes("update.net")`), so a benign log containing `windowsupdate.net` (or `myevil.com` vs IOC `evil.com`) spuriously fired a high-severity "Threat Intel Match" alert. The matcher is now domain-boundary-aware — label-aligned like the live exact-token path — so `windowsupdate.net`, `update.network`, and `update.net.evil.com` are all correctly rejected while real domains and dotted subdomains match (**verified 9/9**). tsc + security gate green (+4 invariants #409–#410, gate now 627); smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.327.0) — Round 207: reporting/export audit — JSON report download is now projected to the report's column set.**
> Completes the cases/reporting/cold-tier audit. The reporting/export subsystem is **well-hardened** overall (session-derived tenant scoping, IDOR-safe, CSV formula-injection defanged, resource-bounded, no secret/PII leak or path traversal), with **one actionable LOW** fixed. **LOW — the report `:id/download` JSON branch over-disclosed fields beyond the report's column set:** the CSV branch projects each row to the report's explicit `columns`, but the JSON branch returned `data: rows` (whole DB rows) — and a `/log/` report's rows come from `getSecurityLogs`, which includes the full `rawData` payload the column list deliberately omits (within-tenant, analyst-gated → LOW). The JSON branch now projects to the **same** `columns` the CSV branch uses, so both shapes disclose exactly the intended set (a missing column → `undefined`, matching CSV cell parity). Bulk-export role-gating (LOW-1) was reviewed and **declined with rationale** (already tenant-scoped + authenticated; gating would break viewer-role API-key export pipelines). New `tests/report-download-projection.test.ts` (7 checks) registered in CI. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
>
> **Previous (2.326.0) — Round 206: SOC audit FIND-07/12/13/14 — installer offline mode + test-tooling hygiene (audit fully closed).**
> The remaining Medium/Low items from the 2.312.0 SOC acceptance audit; with these, **every code-relevant finding (FIND-01..14) is fixed**. **FIND-07 (MED) — `--offline` was not a true offline install:** it only suppressed phone-home while still running `apt update/upgrade`, downloading Node, and installing PM2. `--offline` is now a genuine air-gapped mode that makes **zero** outbound calls (skips apt update/upgrade, fails fast if Node 22 is not already present, skips the PM2 registry install), and `--no-phone-home` is the new alias for phone-home-suppression-only. **FIND-12 (LOW):** `recent-fixes-regression.test.ts` hung after asserting (imported services leave a pg pool open) — now exits deterministically (0 on success). **FIND-13 (LOW) — five tests reported false failures against secured behavior:** the SOAR-watchlist field-adjacency assertion now checks behavior not field order; the UI auth scanner recognizes the `(req.session as any).nativeUserId` guard; the email test asserts an honest `success:false` when SendGrid is unconfigured (not a false no-op success); and `full_e2e_test.sh` now authenticates machine ingest with an API key (`X-API-Key`) instead of a browser session, and draws a **fresh TOTP window** for each MFA verify (no replay of a consumed code). **FIND-14 (LOW):** `feature_check.sh` is parameterized (`BASE_URL` + credentials via env) with a reachability preflight, instead of hardcoding `localhost:5000` and seeded accounts. _FIND-15 is environment-blocked (external corpus downloads), not a product defect._ tsc + security gate green (+16 invariants #408, gate now 623); smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.325.0) — Round 205: cold-tier follow-up — S3/MinIO object I/O is now SSRF-pinned.** Closes the deferred
> MEDIUM from Round 203. The S3/MinIO reads/writes/deletes used global `fetch()` (re-resolves DNS + follows redirects),
> so an admin-set `customEndpoint` validated once as public could DNS-rebind to the cloud metadata IP
> (`169.254.169.254`) and leak instance IAM credentials. The strict `guardedFetch` couldn't be dropped in — it blocks
> **all** private hosts and would break legitimate on-prem MinIO (`localhost:9000` / private-LAN). Fix: a new
> `isMetadataHost` classifier (the SSRF-critical subset — metadata + link-local only) and
> `guardedFetch(…, { allowPrivateExceptMetadata })` (default off; existing callers unchanged), so an on-prem endpoint is
> permitted while a rebind/redirect to metadata is refused and the socket is pinned to the resolved IP. All four S3 I/O
> calls use it; no raw `fetch(url, …)` remains. New test `tests/object-store-ssrf.test.ts` (31 assertions); the existing
> strict SSRF-rebind test still passes. tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.324.0) — Round 202: v11 audit triage FIND-12/13 (contract lows) — triage complete.**
> **FIND-12:** the MISP config `description` was destructured out and had no backing column, yet the UI both wrote and
> rendered it — so it always showed empty. Added a `description` column (schema + runtime `ADD COLUMN` for existing installs)
> and the create/PATCH paths now persist it. **FIND-13:** `POST /integrations/from-provider` discarded the client's
> `connectorType` and always stored the provider-derived value (the create-dialog dropdown was misleading) — it now honors an
> explicit valid client value, falling back to derivation. New live-Postgres `misp-description` test (3 checks); gate
> invariant #407. This **completes the v11 audit triage** (all 14 findings resolved across Rounds 185–202). tsc + gate (613) +
> smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.323.0) — Round 203: cases/reporting/cold-tier audit — federated dedup + cold-tier read/crypto hardening.**
> A four-facet adversarial audit. **Cases and cold-tier came back strongly isolated** — no cross-tenant IDOR (single
> `getCaseWithAccessCheck` chokepoint + `validateCaseFks`), cold-tier encryption is AAD-bound + tag-verified with a
> unique random IV per object, and purge is truthful (real byte-erasure). Residual fixes: **(MEDIUM, silent wrong
> results)** the non-ClickHouse long-range federated query didn't dedup cold rows against the PG rows, so an event in
> both tiers during a transition was returned twice / inflated `totalCount` — now deduped (mirrors the ClickHouse
> branch). **(LOW)** the NDJSON cold key gained a random suffix (same-ms cross-node collision → unreadable object);
> a corrupt `.ndjson.gz` is now surfaced instead of silently returning 0 rows; the GCM auth-tag length is validated on
> decrypt; and case-close `closedBy` is now the authenticated user, not `req.body`. New test
> `tests/cold-tier-hardening.test.ts` (20 assertions). (Deferred/tracked: S3/MinIO object-I/O SSRF residual — needs a
> guard that won't break on-prem MinIO — and the leader-flap advisory lock.) tsc + security gate green.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.322.0) — Round 202: SOC audit FIND-05 — clear all 5 production HIGH dependency advisories.**
> The last remaining HIGH from the 2.312.0 SOC acceptance audit. `npm audit --omit=dev` reported 12 production advisories (5 high, 6 moderate, 1 low); the five **high** ones are now cleared: **multer** 2.1.1→**2.2.0** (DoS via deeply nested field names), **piscina** 5.1.4→**5.2.0** (prototype-pollution gadget → RCE via inherited `options.filename`), **@dsnp/parquetjs** 1.8.7→**1.8.8** (pulls patched **thrift 0.23.0**, closing uncontrolled-recursion + path-traversal/request-splitting), and **form-data** →**4.0.6** / **2.5.6** (CRLF injection via unescaped multipart field names) pinned through package `overrides`. Prod audit now reports **0 high, 0 critical** (down from 5 high). The upgraded libraries were functionally exercised — parquet write+read round-trip (thrift 0.23 serialization), piscina worker-pool run, and multer/form-data/thrift load smoke — plus full tsc + smoke. A new gate invariant reads both the pinned ranges and the lockfile-resolved versions, so a downgrade regression is caught. _Remaining audit items: FIND-07 (offline installer) + FIND-12/13/14 (test-tooling); FIND-15 is environment-blocked._ tsc + security gate green (+6 invariants #406); smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.321.0) — Round 201: v11 audit triage FIND-17/18/19 — query-efficiency lows.**
> The agent poll endpoints (`actions/pending`, `queries/pending`) flipped each row `pending → sent` with one UPDATE per row
> on every poll of every agent — now one guarded bulk UPDATE (`markAgent{Actions,Queries}Sent`, idempotent via
> `status='pending'`). Offense-notes enrichment resolved authors one `getUser` per id — now one `getUsersByIds` query. And
> `integration_connectors` (queried `WHERE tenant_id=? AND is_enabled AND status='active'` on the per-alert notification path)
> had no index — added `idx_integration_connectors_tenant_active`. New live-Postgres `agent-poll-batch` test (6 checks incl.
> idempotency); gate invariant #405. tsc + gate (603) + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Round 200: v11 audit triage FIND-16 — missing AI-metrics time index.**
> `ai_inference_events` (one row per AI inference, fast-growing) had no `created_at` index, but the AI-harness metrics
> dashboard runs ~6 `WHERE tenant_id=? AND created_at >= since` aggregates plus a `tenant_id=? ORDER BY created_at DESC
> LIMIT 50` — so every load scanned and sorted the tenant's whole partition. Added
> `idx_ai_inference_tenant_created (tenant_id, created_at DESC)`; `EXPLAIN` against live Postgres confirms the recent-50 query
> now uses it as a direct index scan with no sort node. Gate invariant #404. tsc + gate (598) + smoke (13,882) green.
> See [CHANGELOG.md](CHANGELOG.md).

> **Round 199: v11 audit triage FIND-15 — fleet-broadcast fan-out was N+1 + non-atomic.**
> `POST /api/agents/queries/broadcast` created its per-agent queries in a serial loop — one INSERT + one UPDATE per target
> (~2N round-trips for up to 1000 agents) — and the unguarded per-item insert meant one failure 500'd the request while the
> batch row already claimed `totalTargets=N` and only a **prefix** of agents had queries (a partial fan-out those agents would
> still execute). It now bulk-inserts all signed rows in **one atomic statement** (a failure inserts zero rows — no partial
> fan-out) and bumps `config_updated_at` for the whole set in **one tenant-scoped UPDATE**. New live-Postgres
> `broadcast-fanout` test (7 checks incl. atomicity + tenant-scoping); gate invariant #403. tsc + gate (597) + smoke (13,882)
> green. See [CHANGELOG.md](CHANGELOG.md).

> **Round 195: offense-evidence integrity — the SOC audit's two HIGH forensic blockers (FIND-02 + FIND-04).**
> Closes the audit's headline finding: an offense's `log_count` must equal the unique source logs mapped to it, and evidence mapping must never be lost or corrupt a transaction. **FIND-02 (HIGH) — count vs evidence:** `log_count` was incremented `+1` per stitched alert while `log_offense_mapping` had no unique constraint (so `ON CONFLICT DO NOTHING` was a no-op), so one ransomware log producing two correlation alerts + a SOAR alert showed `log_count=3` against **one** mapped log — the Logs tab could not substantiate the count. A unique `(log_id, offense_id)` index now makes the conflict clause real, and both engines (correlation + alert-stitching) increment `log_count` only by the rows that actually insert. **FIND-04 (HIGH) — pre-write FK race:** single-event rules evaluate from `onPreWrite`, before the source log is committed, so `createOffenseFromAlert` inserted `log_offense_mapping` rows referencing not-yet-persisted UUIDs → `log_offense_mapping_log_id_security_logs_id_fk` violations that rolled back the whole offense. Mapping now happens **outside** the offense transaction via a shared `offenseEvidence` module: only already-persisted logs are mapped; a not-yet-committed log is queued and reconciled after the next batch flush (when its row exists), bumping `log_count` as each mapping lands — so an FK race can never abort offense creation. **Runtime-proven** against live Postgres (10/10): the exact audit scenario (1 log → 3 alerts → `log_count=1`, not 3), pre-persist mapping queues without throwing then reconciles to `log_count=2` after the log lands, and the unique index blocks raw duplicates. tsc + security gate green (+12 invariants #399–#402, gate now 593); smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.317.0) — Round 194: triage of an external SOC acceptance audit (2.312.0, 15 findings) — 7 verified fixes incl. agent-attribution + a detection false-positive.**
> Four verification subagents re-checked all 15 audit findings against current source; every code-relevant one (FIND-01..14) was genuinely still present — an unusually accurate audit. Shipped the well-bounded, independently-verifiable subset this round. **FIND-01 (HIGH) — agent attribution:** agent-origin logs stored `source_agent_id=NULL` (the schema/queue/storage plumbing existed but the `/api/agents/logs` route never populated it), so analysts couldn't pivot an event to its enrolled endpoint — the agent UUID is now threaded through both the telemetry and gated ingest paths (**runtime-proven** against live Postgres: stored `security_logs.source_agent_id` retains the agent UUID). **FIND-03 (HIGH) — detection false positive:** the "Windows Event Log Cleared" rule matched `EventID.*104`, which substring-matches **4104**, so a normal PowerShell ScriptBlock event fired a high-severity anti-forensic offense — now digit-boundaried `EventID\D*(?:1102|104)\b` (**runtime-proven**: 4104/4103/4688/1104 no longer fire; 104/1102 still do). **FIND-10 (MED) — parser mislabel:** the last-resort BSD-syslog catch sent every timestamp/host/tag line to `parseAuthLog` (which forces `category=authentication`), mislabeling generic app syslog as Linux auth — now gated on an auth-daemon program tag, with non-auth lines getting a neutral `syslog` category (**runtime-proven**). **FIND-09 (MED):** a hand-written agent config with an `https://` URL defaulted to `rejectUnauthorized:false` (trust any cert) — now defaults to verification, requiring an explicit `TLS_INSECURE_SKIP_VERIFY=true` lab opt-out. **FIND-11 (LOW):** the AI narrative engine logged a per-offense ERROR+stack when no model is configured — now a throttled once-per-interval WARN. **FIND-06 (MED):** the installer ignored a valid Node 22 on PATH/NVM — now consults `command -v node` first. **FIND-08 (MED):** the root docker-compose published raw Node HTTP on `0.0.0.0` by default — now binds loopback unless `APP_BIND` is set. _Deferred with tracked follow-ups: FIND-02+FIND-04 (offense `log_count` vs unique mapping + pre-write FK race — intertwined, needs a reconciliation design + concurrency proof; next round), FIND-05 (5 prod dependency advisories — own round for install/re-test), FIND-07 + FIND-12/13/14 (installer offline-mode + test-tooling hygiene)._ tsc + security gate green (+11 invariants #394–#398, gate now 581); smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.316.0) — Round 193: multi-agent deep hunt (auth/RBAC/SOAR, correlation/Sigma, ingest/parsers, client role-guard) — 1 HIGH API-key scope escalation + the deferred client role-guard cluster.**
> Four verification subagents swept auth/RBAC/API-key/SOAR, correlation/Sigma/offense, ingest/parsers/quota, and the client RBAC-UI lane; every finding was re-verified against source (the correlation and data-plane lanes came back clean — already hardened). **SECURITY (HIGH) — API-key scope escalation:** the SOAR write-path rule accepted the `respond:actions` scope for the entire `/api/soar` namespace by prefix match, so a key minted strictly for active response ("block IPs / isolate hosts") could `POST /api/soar/playbooks` (or `/import`) an attacker-controlled `api_call`/`run_script` playbook and execute it — the `manage:soar` authoring capability the scope was meant to exclude. Base scope is now `manage:soar` only; `respond:actions` is re-added solely for the execute/trigger sub-action paths (new `SOAR_TRIGGER_RE`), so an automation key can still *fire* a playbook but cannot *author* one (**runtime-proven**: 14/14 cases — `respond:actions` denied on create/edit/delete/steps/import/test, allowed on `/execute` + `/check-triggers`). **Plus** the deferred client role-guard cluster: Dark Web Monitoring's Add/Delete-domain controls (server `requireAdmin`), Community Intel's participation toggle + Sync + Join CTAs (server `requireAdmin`), and IOC Management's reference-set Create/Edit controls (server `requireContentDev`) were all shown to the lower roles each page admits, producing guaranteed-403 dead UI — now wrapped in `AdminOnly`/`ContentDevOnly` to match the server contract. tsc + security gate green (+11 invariants #390–#393, gate now 570); smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.315.0) — Round 192: multi-agent deep hunt (incident/case, ingest/metrics, netflow/asset, client contract) — 8 fixes incl. a cross-tenant IDOR.**
> Four verification subagents (the client lane fanning out across ~60 pages) swept incident/offense/case + SmartScore, ingest/quota + metrics/SLA, netflow/asset/vuln + attack-graph, and client↔server contract; every finding was re-verified against source. **SECURITY (MEDIUM) — cross-tenant IDOR:** `getAttackPaths(offenseId, tenantId)` ignored `tenantId` in the `offenseId` branch, so a caller authenticated to tenant A could read tenant B's attack-path rows (name/description/affectedAssets/killChainPhases) by supplying a known cross-tenant offense UUID — now tenant-scoped in both storage copies (**runtime-proven**: attacker-tenant read → 0 rows, owner → its row). **Plus:** offense PATCH no longer lets a full-object client body's stale `resolvedAt` override the status-derived value (merged with the Round 191 `safeDate` guard); the primary per-source ingest endpoint's projected SELECT was missing `hourlyWindowStart`, pinning dashboard EPS to ~lastBatch/60 (~30× undercount) — now selected; the NetFlow timeline JS fill bucketed in local time while SQL bucketed in UTC, so every bar read 0 on half-hour-offset TZ hosts — now UTC; IOC edit silently dropped the `source` field (honored on create) — now persisted; the deception "Honey Token" trap 400'd because the form's empty `path` failed the absolute-path regex before the handler's per-type check — path now coerces `""`→undefined; branding "Company Name" silently never persisted (client field `companyName` had no column — the table has `platformName`) — now aliased server-side both ways; and `PATCH /api/credential-breaches/:id` now validates/whitelists its body instead of spreading `req.body`. tsc + security gate green (+11 invariants #382–#389, gate now 559); smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.314.0) — Round 191: v11 audit triage FIND-6..11 — unguarded date parsing on mutation endpoints.**
> Seven create/update handlers built `new Date(userValue)` from a request field with no `isNaN` guard, so a malformed date
> became an Invalid Date that RangeErrors at Drizzle's `.toISOString()` → a misleading 500 (case `slaDeadline`, IP-access-rule
> `expiresAt`, offense `resolvedAt`/`firstSeen`/`lastUpdated`, offense-artifact + IOC `expiresAt`). The module-local `safeDate`
> (malformed → null) was promoted to a shared `server/lib/dates.ts` and all seven now route through it; the offense-artifact
> PATCH also range-validates `retentionDays` (400 unless an integer in `[1, 3650]`, instead of a Postgres parse-error 500 or an
> unclamped value). New `safe-date` contract test (10 checks) + gate invariant #381. tsc + gate (549) + smoke (13,882) green.
> See [CHANGELOG.md](CHANGELOG.md).

> **Round 190: v11 audit triage FIND-14 — silent error-swallowing hid backend failures.**
> 13 GET handlers in `missingRoutes.ts` swallowed every error with a bare `} catch {` and returned a success body with
> empty/zero data — real DB faults were invisible to ops, and two fabricated a **false all-clear on a security dashboard**:
> `/soc/overview` returned "0 open / 0 critical offenses" and `/audit-events` an empty audit trail during an outage. Every
> catch now logs the error; the two security-critical readouts **fail visibly with HTTP 500** instead of a fabricated clean
> state; the remaining dashboard widgets keep a graceful degraded fallback but now log the failure. Gate invariant #380 pins
> no-bare-catch + the two 500s. tsc + gate (543) + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Round 189: v11 audit triage FIND-3 — non-atomic warm→cold cutover duplicated cold rows.**
> `transitionWarmToCold` wrote the cold object, inserted the `log_object_references` row, then deleted the source
> `security_logs` rows as three separately-committed statements. If the DELETE threw (deadlock / statement timeout on the
> ~5000-id `IN` list), the cold object + reference persisted while the source rows stayed `warm` → the next cycle re-exported
> them to a **second** cold object with the same ids → `searchColdTier` returned those ids **twice** and double-counted cold
> rollups. The reference insert and source delete now run in **one `db.transaction`**, so a failure rolls both back and the
> next cycle re-exports cleanly; the orphaned blob is best-effort deleted. New live-Postgres `cold-tier-cutover-atomicity`
> test (5 checks) proves a forced mid-transaction failure leaves no orphan reference and the source rows intact; gate
> invariant #379. tsc + gate (540) + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Round 188: v11 audit triage FIND-2 — reference-set threshold rules silently never fired.**
> A correlation rule whose first condition tested a reference set (e.g. "3+ connections to an IP in `threat_intel_ips` within
> 10 min") never persisted an alert: the window-count builder (`firstConditionCountClause`) had no case for
> `in_referenceset`/`not_in_referenceset`, so it fell through to `ILIKE '%<set-name>%'` — matching the set NAME, which real
> rows never contain → count stayed under threshold → **the rule never fired** even as the in-memory matcher fired on every
> event. Now it resolves the set's members from the per-tenant cache and emits a real membership count
> (`lower(col) = ANY(ARRAY[members])`, NULL-inclusive NOT form), with a size-capped count-all fallback (never-miss). New
> `detection-referenceset-count.test.ts` asserts the generated SQL counts membership with no set-name ILIKE (8 checks); live
> `detection-e2e` 4/4; gate invariant #378. tsc + gate (538) + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.310.0) — Round 187: multi-agent deep hunt (realtime/scheduler, export/forensics, cloud/EDR, parsers) — 5 correctness fixes.**
> Four verification subagents swept realtime WS/SSE + schedulers/boot, data-export/forensics + reference-sets/suppression/hunt, cloud/EDR + deception/supply-chain, and the parser corpus + detection-rule content + Sigma import; every finding was re-verified against source. **Five fixes:** **(1)** two log parsers — `parseS3AccessLog` and `parseNginxIngress` — fed the CLF bracket date (`06/Feb/2019:00:00:38 +0000`) straight to `new Date`, which returns Invalid Date, so the downstream clamp stamped **every** S3-access and nginx-ingress event with **ingest time** (these logs are always batch-delivered hours late) — breaking time-series, retention windows, and any correlation over them; both now apply the same slash/colon normalization `parseWebAccessLog` uses (**runtime-proven**: `06/Feb/2019…` now parses to `2019-02-06T00:00:38Z`). **(2)** the supply-chain batch dedup keyed destination-oriented risks (`ci_cd_compromise`/`build_tool_anomaly`/`compromised_dependency`) on the shared process/tool name, so two distinct malicious destinations from one process collapsed into a single risk — the second C2/exfil host was silently dropped **and** suppressed for 24h; identity now folds in the destination. **(3)** the `/api/stream/threat-map` SSE endpoint had no per-tenant connection cap or rate limit, so N scripted EventSource connections amplified a 3s GROUP-BY-plus-100-reputation-lookups loop unbounded — now capped (mirroring `/api/logs/live`) + `apiLimiter`. **(4)** CSV export omitted `\r` from the RFC-4180 quoting rule, so a bare mid-field carriage return in a log field split one export row into two (forged-row injection into forensic/compliance CSVs) — now quotes on `\r`. The forensic-HMAC, export-SSRF, cloud/EDR-SSRF, cursor-zero-loss, honey-token, suppression-TTL, and WS-broadcast-scoping paths were verified clean. _Deferred (LOW): a report-scheduler cron that a follower node registered is lost if that follower restarts under opt-in `CLUSTER_LEADER_ELECTION` — tracked._ tsc + security gate green (+9 invariants #374–#377, gate now 535); parser-corpus/smoke suites green (smoke 13,882). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.309.0) — Round 186: multi-agent deep hunt (auth/RBAC, UEBA/AI, storage/IOPS, threat-intel) — 1 HIGH API-key over-grant + 2 AI-pipeline fixes.**
> Four verification subagents swept auth/RBAC/provisioning, UEBA/BLADE + AI/ML, storage/retention + the new IOPS disk-tier code + ExQL, and threat-intel/vuln/compliance; every finding was re-verified against source. **HIGH — API-key scope over-grant:** an API key scoped strictly `use:ai` (invoke-only) could perform `manage:ai` model-registry writes via `POST`/`PATCH /api/ai-models` — repointing a model's endpoint URL + credentials at an attacker host (prompt/log exfiltration) or disabling AI. Round 143 fixed this class for the `/api/siem/ai-*` spelling but the canonical top-level `/api/ai-models` fell through to the broad `/api/ai` write-floor rule that accepts `use:ai`. Fixed with defense-in-depth: the canonical paths are added to the `manage:ai` write-floor rule (first-match-wins, before the broad `/api/ai` rule) **and** each of the three model-registry routes now carries an inline `requireScope("manage:ai")`. **Runtime-proven**: `use:ai` is denied on all three `/api/ai-models` writes, `manage:ai` is allowed, and `use:ai` invocation of `/api/ai/*` still works. **Plus two AI-pipeline fixes:** the per-user model ACL (`ai_model_user_access`) was silently bypassed on the analyst `POST /api/alerts/:id/investigate` and `POST /api/offenses/:id/investigate` routes — they didn't thread `userId`, so `getAllowedModelIds(undefined)→null` made the allowlist gate pass unconditionally, serving a model-restricted analyst a model outside their grant (now threaded); and provider `temperature` is now clamped per-provider at dispatch (Anthropic [0,1], OpenAI [0,2]) so an out-of-range assignment no longer 400s every call. The storage/IOPS-disk-tier, ExQL cold-tier, CVSS v3.1, IOC-enrichment, and compliance/asset-scoring lanes were verified clean. tsc + security gate green (+3 invariants #371–#373, gate now 526); UEBA/auth/smoke suites green (smoke 13,882). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.308.0) — Round 185: agent-detection re-alerting + agent remote-config schema coverage (both HIGH).**
> **HIGH #1 — recurring endpoint detections were deduped forever:** the agent-detection alert fingerprint
> (`agentDetectionAlerts.ts`) had **no time window**, so once a credential-access/persistence/rootcheck detection alerted, every
> later recurrence collided with the original all-time fingerprint and fired **no alert/SOAR/offense/notification** — ever. The
> fingerprint now folds in an event-time bucket (30 min default) like the correlation pipeline's `alertFingerprint`, so an ongoing
> attack re-alerts once per window. **HIGH #2 — 4 endpoint capabilities were centrally uncontrollable:** the agent advertised 10
> remote-config keys (credential guard, network monitor, container monitor, detect/enforce prevention mode) that the server's
> `.strict()` `updateAgentConfigSchema` rejected — and because it's strict, a push containing any of them failed **wholesale**,
> silently dropping the other valid keys. All 10 keys added with correct types/bounds; all 73 agent config keys now resolve
> server-side. Gate invariants #369–#370 pin both. tsc + gate + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.307.0) — Round 184: multi-agent deep hunt (SOAR, correlation, ingest, client contract) — 1 HIGH detection gap + 6 correctness fixes.**
> Four verification subagents swept SOAR/notifications, correlation/offense-case, the Go processor/ingest path, and client↔server contract; every finding was re-verified against source before fixing. **HIGH:** ~43 built-in threshold rules — including the CRITICAL "Ransomware File Extension Mass Rename" (`groupBy: host`) — could **never fire**: `fireIfThresholdMet` early-`return`ed whenever the `groupBy` field wasn't a real `security_logs` column (host/process_name/url/namespace/… live in the JSONB payload), so the count/alert path was unreachable. Now a column-backed group field still counts precisely per-group, username synonyms (userId/account_name/admin_user) alias to the real `user` column, and a payload-only group field falls back to an ungrouped tenant-wide count-all threshold (reachable detection over silent non-firing; global cooldown prevents storms). **Runtime-proven** against live Postgres: a `groupBy: host` rule with 20 matching logs now fires (trigger_count 0→1, alert created) where it was permanently dead. **Plus six correctness fixes:** SOAR metrics now count `completed_with_errors` as failures (matching the engine's own `failure_count`, so silently-failing containment steps stop reading as 0 failures); integration delivery counters use race-free atomic SQL increments; the threshold count window is upper-bounded at the trigger event time (no backfill/replay over-count); the offense-note PATCH persists the full editable field set (title/noteType/priority/tags/aiAccessible) instead of silently dropping all but content/isPrivate behind a success toast; the note `priority` enum includes `critical` (the client offered it → was a hard 400); and the agent/HTTP ingest path carries parsed hostname/application into rawPayload (syslog parity). tsc + security gate green (+13 invariants #363–#368, gate now 516); UEBA/auth/threshold-window/SOAR/smoke suites green (smoke 13,882). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.306.0) — Round 183: IOPS-based hot/warm/cold disk-tier designation for data nodes (opt-in).** Closes the
> hot/warm *physical*-tiering gap — previously hot and warm shared one Postgres table and only cold/frozen could target a
> designated disk/backend. Operators can now designate the disks a data node uses per tier **ranked by IOPS** (fastest
> NVMe → HOT, SSD → WARM, slowest → COLD). Since `security_logs` is daily range-partitioned, it's implemented with
> **PostgreSQL tablespaces**: new daily partitions land on the HOT (fastest-disk) tablespace and **age down to the WARM
> disk** as they leave the hot window. New `server/storageDiskTiers.ts` (IOPS ranking, a bounded self-cleaning IOPS
> probe, idempotent validated `CREATE TABLESPACE`, partition placement/aging) + admin APIs under `/api/storage/disk-tiers`.
> **Entirely opt-in** via `STORAGE_DISK_TIERS_ENABLED` (default off = strict no-op; the partition DDL is byte-for-byte
> unchanged when off). New test `tests/storage-disk-tiers.test.ts` (40 assertions); tsc + security gate green.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.305.0) — Round 182: triaged the external v11 audit; fixed the 2 real UI defects, verified the other 19 findings as false positives.**
> An external auditor (Manus AI) reported 16 "vulnerabilities" (SSRF/XSS/IDOR/priv-esc) + 5 UI bugs against a live v11 deploy. Verified
> every claim against current source: **all 16 security findings are already-hardened false positives** — webhook + cloud-poller SSRF are
> gated by the `ssrfGuard` chain (`isPublicFetchUrlSafe`/`guardedFetch`) and `isAllowedCloudApiUrl`; case `title`/`description` are stored
> as data and React auto-escapes on render (no `dangerouslySetInnerHTML`); `DELETE /api/cases/:id` and `DELETE /api/threat-hunting/:id`
> enforce ownership/role guards; `authenticateAgent()` rejects `status='disabled'`; `PATCH /api/users/:id` strips `roleId` from
> self-service edits; ExQL `orderBy`/`limit` are enum/integer-validated, agent ingest is rate-limited, and security headers (HSTS/CSP/
> X-Frame-Options) are set. Of the 5 UI bugs, 3 rested on false premises (ExQL UI already posts `/api/exql/execute`; AI search surfaces a
> toast when no model is configured; SOAR success-rate counts `status='success'` correctly). **Two were genuinely open and are now fixed:**
> **(a)** `isFirstInstall()` counted the boot-seeded `system` user, so a fresh install reported `firstInstall=false` and `/api/auth/register`
> was permanently "closed" — both count sites now exclude `id='system'` (runtime-proven: system-only DB → register OPEN, admin present →
> CLOSED). **(b)** UEBA keyed `jsmith`, `jsmith@CORP.LOCAL` and `CORP\jsmith` as three entities, fragmenting the risk score — a
> `canonicalUser()` fold (strip NetBIOS prefix / UPN realm, lowercase) is applied at both analysis-cycle log-load boundaries so every
> downstream detector sees one principal. tsc + security gate green (+5 invariants #361–#362); UEBA 41/0, auth suites 31/0, smoke 13,882.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.304.0) — Round 181: closed the cold-tier read gap under ClickHouse (last design-deferred item).** MEDIUM.
> Long-range ExQL queries lost the `(90d, coldRetentionDays]` window when ClickHouse was enabled: the fan-out ran CH OR
> cold (never both), and CH's raw store is TTL'd at 90d while the cold tier holds up to 180d — so that slice was served by
> neither. Both prior blockers are resolved: (1) a single exported `CH_RAW_TTL_DAYS` constant now drives the CH DDL `TTL`
> **and** is reconciled onto an existing table via an idempotent `MODIFY TTL` in `initSchema` (making it authoritative for
> the live table, which `CREATE TABLE IF NOT EXISTS` can't); (2) a cold-tier gap-fill in the `useFanout` branch serves the
> older slice **capped at the CH horizon** (no overlap/double-count), id-deduped, page-bounded, and try/catch-guarded, with
> the query plan reporting all three tiers. Entirely CH-path-only — inert when ClickHouse is off, so the common path is
> unchanged. tsc + security gate green (+6 invariants #359–#360); ExQL suites 164/0, smoke 13,882; production boot verified.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.303.0) — Round 179: documented-backlog closure (big-ticket #2).** Five backlog items verified against
> source and fixed; one legitimately stays deferred. **(a)** the supply-chain `build_tool_anomaly` risk type was declared,
> UI-wired and demo-seeded but had NO detector — build-step compromise (a build tool beaconing to a non-registry host) was
> unreachable; added a registry-allowlist-filtered detector. **(b)** SOAR playbook PATCH didn't clamp `priority` (CREATE
> did), so a raw client could store 9999/-5 and skew the priority-ordered trigger sweep — now clamped 1–10. **(c)** the
> offense AI-summary cache key used the ignored client `aiModel` instead of the real `activeModel`, serving a stale
> prior-model summary for 24h after a model switch — now keyed on the active model. **(d)** SOAR visual-builder node
> positions were never persisted (custom layout snapped back every reload) — added `position_x/y` columns + boot migration
> (verified against live Postgres) and wired the client save/restore. **(e)** hardened AI task-assignment `systemPrompt`
> to reject blank/whitespace. The two AI-model-ACL/prompt items were confirmed already-safe. _Deferred: the cold-tier
> `(90d, coldRetentionDays]` window under ClickHouse — needs an authoritative shared TTL constant (CH DDL is
> `CREATE TABLE IF NOT EXISTS`, so a constant change won't re-TTL an existing table) + composable fan-out branches._
> tsc + security gate green (+9 invariants #354–#358); SOAR/parser/smoke suites green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.302.0) — Round 178: data plane & parsers (parser engine, schema, suppression; provisioning/licensing clean).**
> First of the three big-ticket sweeps. Two HIGH + two MEDIUM + a LOW. **(a) HIGH:** the custom-parser `timestampFormat`
> was a ReDoS hole — every other user regex passes `isSafeRegex`, but the format-derived regex was compiled unguarded with
> no length cap, so a degenerate format (`"MMMMMMMM"` → adjacent unbounded groups) fed a ~2 KB value hung the shared ingest
> loop (cross-tenant DoS); now length-capped + `isSafeRegex`-gated. **(b) HIGH:** SOAR `tag_entity` (in out-of-box
> playbooks) wrote to a `tags` column that didn't exist on `alerts`/`offenses`, throwing on every run; added the jsonb
> column (schema + idempotent boot migration, proven against live Postgres). **(c) MEDIUM:** the parser field `map` lookup
> walked the prototype chain (`value="constructor"` → a function stored in the field) — now `hasOwnProperty`-guarded.
> **(d) MEDIUM:** a suppression rule with an empty match value (`contains ""` / empty regex) silently suppressed EVERY
> alert — now fails closed in the engine and is rejected at the create route. **(e) LOW:** parser capture `group:0` was
> coerced to 1 and out-of-bounds groups returned the whole match — fixed with `?? 1` + no-match fallback. The
> **provisioning/licensing/quota** lane (informational-only licensing, no paywall) and **reference-sets/saved-searches**
> were verified clean. tsc + security gate green (+9 invariants #350–#353); parser/ReDoS/reference-set/suppression suites
> green; smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.301.0) — Round 177: detection-core finish (cloud pollers; offense/SmartScore/case/EDR verified clean).**
> **(a) MEDIUM:** a cloud connector poller silently stalled forever when its provider's events used field names other than
> the default `id`/`timestamp` (e.g. CloudTrail `eventID`/`eventTime`) — the cursor never advanced, the source stayed
> `active`, and every cycle re-fetched and re-ingested the identical page-1 events while newer events were never reached,
> indistinguishable from healthy operation. Now detected and surfaced as a `status:"error"` with an operator-actionable
> message. **(b) LOW:** corrected a false "deduped downstream by id" comment on the backpressure re-fetch path — cloud
> events have no idempotency key (fresh UUID per enqueue + non-idempotent COPY write), so a re-fetch persists duplicate
> rows (at-least-once); the comment now states the real tradeoff so nothing relies on a phantom dedup guarantee. The
> **offense lifecycle** (advisory-locked dedup, terminal-state guards, tenant scoping/IDOR, counter math), **SmartScore +
> case management** (clamped/monotonic score, alert-less-offense skip, tenant-scoped linkage), and the **EDR collectors**
> (17 pollers — cursor/pagination, token refresh, severity/field normalization, SSRF-pinned fetch, encrypted secrets) were
> all traced end-to-end and verified clean. This completes the detection-intelligence-core sweep (UEBA/BLADE → AI/ML →
> offense/SmartScore/cloud/EDR). tsc + security gate green (+2 invariants: #349); cloud-poller-cursor 12/0, smoke 13,882.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.300.0) — Round 176: AI/ML pipeline audit (model provider/ACL/SSRF, budget/cache/output, agentic AI/tools, AI analytics).**
> One MEDIUM SSRF + three LOW fixes; the agentic-AI/tools lane verified clean. **(a) MEDIUM:** inference-time DNS-rebind
> SSRF — `aiModelProvider.shouldPinEndpoint` skipped the `guardedFetch` IP pin for any local-typed model, but a local type
> (ollama/vllm) can hold a public HOSTNAME endpoint (`LOCAL_AI_ENDPOINTS=http://gpu-box:port`), leaving it on native fetch
> to rebind toward metadata/internal; now gated on the endpoint being a loopback literal, not modelType. **(b) LOW:** the
> offense AI-summary charged the tenant's token budget before the rule-based/SSRF-blocked fallback check (billing for work
> no model did); usage now recorded only on the real-model path. **(c) LOW:** the AI stream classifier clamped
> threatScore/confidence but not `category`/`recommendedAction`, so a hallucinated enum persisted to Kafka/ClickHouse —
> now clamped to the declared sets. **(d) LOW:** causality attackZone used the compact-literal IP filter instead of
> linking's `isNonEntityIp`, persisting IPv6 loopbacks as "compromised" nodes. The **agentic-AI/tools** lane (single-pass
> loop, destructive tools gated behind `allowResponseActions && admin`, per-tool tenant scoping, planner prompt isolated
> from untrusted evidence) was traced clean; budget gating (fail-closed), ACL, cache keying, and output validation verified
> correct otherwise. tsc + security gate green (+6 invariants: #345–#348); AI test suites (ssrf-pin 18/0, model/task-ACL,
> budget, output-clamp, blade-ai) green against live Postgres; smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.299.0) — Round 175: UEBA/BLADE deep audit (detectors, baseline/scoring, engine, anomaly→alert wiring).**
> Two MEDIUM detection-quality defects fixed; two lanes verified clean. **(a) MEDIUM:** the UEBA per-cycle anomaly cap
> (`MAX_ANOMALIES_PER_CYCLE=50`) was applied BEFORE the `(entityId, detectorName)` dedup — several detectors emit one
> anomaly per matching log, so a single noisy entity (e.g. ≥50 off-hours logins) filled the cap with soon-deduped copies
> and silently dropped DISTINCT detections (and their risk deltas) from later detectors, precisely during an attack
> window. Now collapses duplicates (strongest per key) before the cap. **(b) MEDIUM:** `detectPersistenceMechanisms`
> matched a bare `7045` substring (Windows Service-Install event ID) with no word boundary, so `"Backup completed: 17045
> files"` raised a false persistence anomaly — fixed to `\b7045\b` + a service/event context gate, mirroring the existing
> `\b1102\b` treatment. The **anomaly→alert/offense wiring** lane (dedup under advisory lock, tenant scoping, route auth,
> client contracts) and the **BLADE engine** lane (detector chains, clamped scoring, and the AI path — which fails CLOSED
> and validates/clamps model output) were traced end-to-end and verified clean. tsc + security gate green (+2 invariants:
> #343–#344); blade-detectors 44/0, blade-engine 15/0, ueba-detectors 41/0 against live Postgres; smoke 13,882. See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.298.0) — Round 174: four-lane audit (ExQL/search, auth/RBAC, ingest/quota, compliance/reporting).**
> One HIGH + two MEDIUM defects, and two lanes verified clean end-to-end. **(a) HIGH:** ExQL multi-value port filters
> (`port:22,3389`) matched EVERY cold/ClickHouse-tier row — the in-memory residual filter had no `in_numeric`/
> `not_in_numeric` case so it fell to `default: return true`, returning all historical rows and inflating totals (the
> negated form was a detection-evasion gap); added both cases with NULL-inclusive negation matching the SQL path.
> **(b) MEDIUM:** `PUT /api/scheduled-reports/:id` read `recipients` but never wrote it, so a recipient change returned 200
> while the report kept emailing the old list — added it to the SET clause. **(c) MEDIUM:** scheduled "compliance" reports
> (the UI default type) downloaded table metadata instead of data because `compliance` was missing from the download
> dispatch regex — added it. **(d) LOW:** corrected a tenantQuotas doc line that wrongly said NULL `apiQuotaPerMinute` →
> unlimited (it's → the default 1000/min). The **auth/RBAC** lane (auth paths, API-key write-floor, RBAC rank guards,
> tenant isolation/IDOR, session/WS) and the **ingest/quota** lane (batch writer, EPS accounting, spool/capacity, quota +
> rate limiters) were both traced end-to-end and verified clean. tsc + security gate green (+3 invariants: #340–#342),
> smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.297.0) — Round 173: creation-blocking client/schema enum drift (deferred-backlog closure).**
> Three verified HIGH defects where a form or advertised list could never be persisted. **(a)** Network segment creation
> was completely broken: the form never sent the required `segmentType` (schema `NOT NULL`, no default) so every create
> 400'd, and the `securityZone` options (`dmz/internal/secure/public`) didn't match the schema enum
> (`trusted/untrusted/restricted/public/guest`) — zone edits 400'd and badges rendered gray. Added a `segmentType` Select
> and aligned the zone Select/type/color helper. **(b)** "Azure OpenAI" AI models were uncreatable — the client emitted
> `modelType:"azure"`, absent from the enum; now mapped to `custom_api` (Azure is OpenAI-compatible and the inference
> path detects it from the endpoint). **(c)** Four AI task types advertised by `AI_TASK_TYPES`
> (correlation_rule_generation, compliance_checking, vulnerability_assessment, forensic_analysis) couldn't be assigned a
> model because the `aiTaskAssignments.taskType` schema enum lacked them (Test accepted them, Create rejected them) —
> added to the enum. tsc + security gate green (+3 invariants: #337–#339), smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.296.0) — Round 172: SOAR/notification activation, correlation false-positives, Go RFC5424 parser, client contract drift (multi-agent hunt).**
> Eight verified defects across four lanes. **(a) HIGH:** Twilio SMS connectors (and google_chat/victorops/splunk) could
> never be activated — `testIntegrationConnection` (the only path to `status:'active'`) lacked their cases, so testing set
> `error` and `sendNotificationToAllIntegrations` never dispatched them; SMS alerts were silently dropped. **(b) HIGH:** two
> seeded correlation rules ("RDP from Unusual Country" / "Off-Hours Access") scope their detection via `geoFilter`/
> `timeCondition` ruleLogic keys the engine never reads, so with `threshold:1` they fired on every normal RDP session /
> business-hours login — now ship `isEnabled:false` (the seed insert honors a per-rule flag). **(c) MEDIUM:** RFC5424-wrapped
> UFW/iptables logs lost all netfilter fields (the RFC3164 delegation from Round 123 had no RFC5424 twin, and 5424 dispatches
> first) — now delegates to `parseIPTables`. **(d) MEDIUM:** Update Center history rendered a raw `{"log":"...\n..."}` blob
> (client used `res.text()` on a JSON endpoint) — now unwraps `json.log`. **(e) MEDIUM:** the Observability token-budget card
> read cost fields the server never emits (bare "$") — now renders the real `remaining`/`over` token fields. **(f–h) LOW:**
> data-field sample values double-encoded into a jsonb column (broke edit re-population); entity-profiling sighting dates
> always "—" (read `s.timestamp`, column is `seenAt`); SOAR status badge `replace("_"," ")` only hit the first underscore.
> tsc + go build/test + security gate green (+8 invariants: #329–#336), smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.295.0) — Round 171: IOC-enrichment revival, ROI/dashboard accuracy, vuln dep-scan evasion (multi-agent hunt).**
> Four verified defects across four lanes. **(a) HIGH:** `runDependencyScan` resolved still-open app-dependency findings for
> any ecosystem it never actually scanned — a dep list of only unsupported/version-less entries left `incompleteEcos` empty,
> so the open findings fell through to `resolved`; a compromised agent could clear all its own vuln findings from the SOC view
> by submitting a junk-ecosystem inventory. Now only findings whose ecosystem was actually assessed this run are resolved.
> **(b) MEDIUM:** the background IOC-enrichment worker was **permanently inert** — its recent-source-IP query used
> `SELECT DISTINCT ... ORDER BY timestamp`, which Postgres rejects (`42P10`); it threw every 10s tick and the `.catch`
> swallowed it. Rewritten with `DISTINCT ON (source_ip)` (proven against live Postgres). **(c) MEDIUM:** the ROI
> "Threats Blocked" card counted false_positive offenses as blocked threats (`resolvedOffenses.length + falsePositiveOffenses.length`)
> even though FPs are surfaced separately and every dollar figure excludes them — now counts resolved only. **(d) LOW:** the
> dashboard-stats DB-error fallback dropped false_positive from the resolved tally (so `total != open + resolved`) — now mirrors
> the primary aggregate path. tsc + security gate green (+4 invariants: #325–#328), smoke 13,882 + dep-scan/vuln-scanner green.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.294.0) — Round 170: boot/shutdown hardening + forensic-verify + Go DSN (multi-agent hunt).** Five verified
> defects; the runtime lane was seeded by the Round-169 stability finding and confirmed at runtime (server boots, health
> reports the real version, 0 deadlocks). **(a) HIGH:** boot-time DB index optimization ran `optimizeDatabase()` and
> `optimizeBrinIndexes()` as two un-awaited promises — both issue `CREATE`/`DROP INDEX CONCURRENTLY` on `security_logs`
> (SHARE UPDATE EXCLUSIVE), so they **deadlocked at the PG level** (silently aborting an index build), and the block
> wasn't leader-gated so every node raced the same DDL. Now serialized (`.then`) and leader-gated like the schedulers.
> **(b) MEDIUM:** `gracefulShutdown` never called `server.close()`, so SIGTERM kept accepting connections and severed
> in-flight requests at `process.exit` — now drains first. **(c) LOW:** `/api/health` reported a stale `2.0.0` because it
> read `VERSION` `__dirname`-relative (→ `dist/../../VERSION` in the bundled server); now reads from `process.cwd()`
> (verified: health now reports `2.294.0`). **(d) MEDIUM:** `verifyBundleIntegrity` falsely reported every real forensic
> bundle **TAMPERED** — Date columns rendered differently on export vs the JSON-reparsed verify path; the HTML now renders
> from a JSON-normalized copy. **(e) LOW:** the Go ClickHouse DSN parser left `?query` in the host when no `/db` path was
> present (`clickhouse://host:9000?secure=true` → unresolvable host → startup abort); now stripped. tsc + go build/test +
> security gate green (+5 invariants: #320–#324). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.293.0) — Round 169: production boot-crash fix (found by a stability test).** A full stability test —
> production build, real Postgres-backed boot, health probes, and a request soak — caught a **release-blocking regression
> I introduced in Round 168**: the `vite.config.ts` version read runs at top-level module scope, and because
> `server/index.ts` imports `vite.config` (for `setupVite`) it gets bundled into `dist/index.js`. In the bundled
> production server `import.meta.dirname` is `dist/` (no `package.json`), so `node dist/index.js` (`npm start`) threw
> `ENOENT: dist/package.json` and **crashed at boot** — invisible to `tsc`/`vite build`/dev mode, which all read from the
> project root. **Fix:** the read is now wrapped in try/catch with a fallback (the value is only consumed at client-build
> time; the server never uses it). Re-verified end-to-end: server boots, `/api/health` → 200, **60/60 soak requests 200**,
> ~300 MB RSS, 0 unhandled rejections. tsc + security gate green (+1 invariant: #319). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.292.0) — Round 168: UI version-display fix (v10 audit report).** Triaged a second external audit (Manus AI,
> "PASS", 8/10 production-readiness). Its one clear user-facing bug: the **UI header hardcoded `v2.0.0`**
> (`AppShell.tsx`, `branding.tsx`) while the app was actually 2.288.0. Fixed by injecting the real version at build time
> via a Vite `define` (`__APP_VERSION__`) read from `package.json` — a single source of truth — verified in the built
> bundle (renders the real version, no `v2.0.0`). The report's other items were **not** code bugs: `/api/audit-logs` already
> works via an existing rewrite alias (→ `/api/audit-events`), `/api/watchlist` & `/api/threat-intel/hub` have no client
> callers (paths the auditor probed; the Threat-Intel UI itself passed), AI-models-unconfigured is expected (BYO key),
> and `/api/license/status: valid:false` is by design (GPLv2, non-blocking licensing). tsc + security gate green
> (+2 invariants: #317–#318). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.291.0) — Round 167: Postgres performance audit (zero-risk quick wins).** Audited the live schema against
> the three fragmented index sources and the real query call sites. **Connection budget:** `DB_POOL_MAX` defaulted to 100
> (= Postgres's own `max_connections`), leaving no headroom for the copy/replica/session pools — lowered to 50; the copy
> pool's per-worker floor of 8 broke the "divide across workers" invariant (fixed to a true share), and a boot-time budget
> line now logs `(main + copy) × workers + replica` and errors if it exceeds `DB_MAX_CONNECTIONS`; `statement_timeout` set
> on the Neon pools for parity. **N+1:** `GET /api/agents/queries/batches` ran one query per batch to roll up child
> statuses — replaced with a single projected batched query. **Duplicate indexes** (`idx_alerts_dashboard`,
> `idx_log_offense_map_offense`/`_log`) that byte-for-byte duplicated existing indexes were removed and dropped at boot;
> three **missing indexes** verified against real queries (offense list sort, `getAttackPaths`, webhook history) added.
> tsc + gate + smoke green; all index DDL applied cleanly against a live PG 16.

> **Previous (2.290.0) — Round 166: external code-analysis triage (v10 report).** Verified and fixed the actionable
> findings from an external static-analysis report (which independently confirmed **0 critical / 0 high** and that prior
> release-blockers stay fixed). **M-01 (Medium):** direct HTTP ingest (`/api/logs/ingest`) built `new Date(item.timestamp)`
> for JSON and RFC3164 text without an `isNaN` guard, so a malformed timestamp became an Invalid Date that RangeErrors at
> the DB insert → 500 + poisoned batch flush; both branches now route through a shared `safeDate` helper (the agent path
> already had this guard). **M-04 (Medium):** cluster update delivery was fail-open when `CLUSTER_NODE_ALLOWLIST` is
> unset — it now fails **closed** in production (delivering `CLUSTER_KEY`, which grants RCE on delivery, only to pinned
> node IPs) unless `EXSIEM_ALLOW_UNPINNED_CLUSTER_NODES=true`. **M-02 (Medium):** the `VERSION` file had drifted to
> 2.245.0 while `package.json` was 2.289.0 (and `updateService` reports `currentVersion` from `VERSION`) — synced, plus a
> gate invariant that now fails on any future drift. **M-03/L-01:** root `docker-compose.yml` gained an `APP_BIND` knob
> (default unchanged) + a pointer to the production compose, and `installer_test.sh` is now path-relative. tsc + security
> gate green (+3 invariants: #313–#315). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.289.0) — Round 165: retention cross-tenant deletion + offense AI-summary false-negative.** A multi-agent
> sweep of AI/ML, compliance/reporting, deception/zero-trust/supply-chain, and provisioning; the compliance and
> deception lanes came back clean. **(a)** HIGH multi-tenant break: a **tenant admin could edit the platform-wide default
> retention policy** (its `tenantId` is NULL). `updateRetentionPolicyWithTenantCheck` matched `tenantId = me OR tenantId
> IS NULL` unconditionally — the NULL branch was meant for superadmins editing the global default, but any tenant admin
> could `PATCH` it (e.g. `logRetentionDays:1, autoDeleteEnabled:true`); every tenant *without* its own policy falls back
> to that default, so one tenant admin could trigger **cross-tenant hard-deletion** of logs/offenses/IOCs to a 1-day
> window. The NULL branch is now gated on `isSuperAdmin`. **(b)** MEDIUM: the offense **AI-summary** route treated a
> *failed* AI call as a clean result — `callAIForAnalysis` returns `success:false` without throwing (unsupported model
> type, SSRF-blocked endpoint), and the route turned the empty threats into a reassuring "no specific threats identified"
> summary on a real offense, 24h-cached, budget debited; it now falls back to the deterministic template. **(c)** LOW:
> tenant create now range-validates `apiQuotaPerMinute` (a negative value 429-locked the tenant out of the whole API).
> tsc + security gate green (+3 invariants: #310–#312). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.288.0) — Round 164: client/server contract fixes.** Five verified client-React defects, each traced on
> both sides. **(a)** Data-export **webhooks saved with zero events** — the UI emits granular event ids
> (`alert.created`, `log.critical`, …) that the server whitelist rejected, so the user's entire event selection was
> silently discarded and the webhook never fired. **(b)** Log Search's **Category and Source filters were ignored** — the
> route never read them; they now apply as ExQL base filters across all query paths. **(c)** Sigma rule **Preview
> white-screened** on any non-convertible rule (the server returns `{sigma, error}` with no `converted`, which the UI
> dereferenced unconditionally) — now guarded, showing the per-rule error. **(d)** **"Investigate with AI" on an alert
> never ran** — the `/api/alerts/*`→`/api/siem/alerts/*` prefix rewrite shadowed the handler → 404 → the client showed a
> **fabricated canned** investigation as if real; investigate/enrich are now exempt from the rewrite. **(e)** The Report
> Generator advertised **PDF/Excel** but the server only produces CSV/JSON (it silently coerced to CSV) — the options now
> match. tsc + security gate green (+5 invariants: #305–#309). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.287.0) — Round 163: Sigma dead-rule, plus agent/role/integration/log-source contract drift.** Ten verified
> defects from a multi-agent sweep of the correlation/Sigma engine, incident lifecycle, cloud/EDR pollers, and a broad
> client-page contract audit. **(a)** A Sigma selection whose value is a **list of maps** (a mainstream SigmaHQ
> alternation idiom, e.g. `- Image|endswith: \net.exe` / `- \net1.exe`) was flattened and **AND'd** — requiring both
> strings in one event, so the rule never fired: a silent detection blackout for any imported rule using that construct.
> It now routes through the OR combinator. **(b)** The Register-Agent dialog always 400'd — the form carried a `status`
> default the server's `.strict()` schema rejects. **(c)** Creating a role discarded the entered Display Name (the server
> hard-coded it to the machine name). **(d)** The Integration "Connector Type" dropdown offered source/destination/
> bidirectional — none in the server enum — so editing an integration 400'd and rendered blank; it now uses the real
> enum. **(e)** Creating/editing any non-cloud **log source** 400'd because the client's blank `apiEndpoint` (`""`)
> failed `.url()`; blank is now treated as unset. **(f)** A log source's device IP (`sourceIp`) was stripped by the
> schema and never persisted. **(g)** The cloud-API source "Test" read parse fields from non-existent columns → always
> reported 0 events for a healthy source. **(h)** The Cloudflare EDR collector read a non-existent HTTP-method field
> (method always blank); **(i)** the GitHub-audit collector dropped the actor source IP. **(j)** Dashboard offense stats
> omitted `false_positive` from the resolved bucket (total ≠ open + resolved). tsc + security gate green (+10 invariants:
> #296–#304). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.286.0) — Round 162: UEBA baseline, BLADE categorization, ingest & cold-tier counting.** Four verified
> findings from a multi-agent sweep of auth/RBAC, UEBA/BLADE, ingest/quota, and cold-tier/retention. **(a)** The
> `unusual_credential_use` detector observes distinct **authentication** source IPs, but its `distinctIpsPerHour`
> baseline was built over **every** category — so network/API chatter inflated the mean and stddev and the detector's
> gate could never fire for exactly the chatty/service accounts most likely to be compromised (T1078 silently missed).
> The baseline now filters to `category === "authentication"`, mirroring the detector (and the existing remote-access
> baseline fix). **(b)** BLADE alert/offense categorization keyed off `["reconnaissance","data_exfil"].includes(mitreTactic)`,
> but `mitreTactic` is always a tactic **name** ("Discovery", "Exfiltration", …) so the check was always false — every
> BLADE alert was labeled `intrusion` and every offense `anomalous_behavior`. A `BLADE_TACTIC_TO_CATEGORY` map now
> derives the category from the tactic. **(c)** The cloud-API poller credited `events_received`/`events_last_hour` with
> the full fetched page size, so shed events were counted and — because a shed page holds the cursor and is re-fetched —
> the accepted ones were re-counted every cycle; it now credits only the accepted count (matching the HTTP ingest path).
> **(d)** ExQL's ClickHouse long-range `totalCount` used `max(pgTotal, chTotal)`, but `chTotal` only applied the
> pushed-down predicates — so a residual-filtered query (e.g. `action:denied last 60d`) reported the entire window's row
> count; it now uses `pgTotal + residual-filtered CH count` when residual filters exist. tsc + security gate green
> (+4 invariants: #292–#295). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.285.0) — Round 160: SOAR/ExQL/integration-delivery defects.** Six verified findings from a multi-agent
> sweep of SOAR executors, the ExQL read path, and outbound notification delivery. **(a)** SOAR `block_ip` never read
> `config.ipList`, the field the DDoS / DNS-hijacking / API-abuse out-of-box playbooks use to block the top-N attack
> sources — so those steps blocked a single fallback IP (or failed) while reporting success; it now blocks the whole
> list. **(b)** ExQL `alerts ip:X` returned **every** alert in the tenant: `buildAlertCondition` had no `sourceIp`/
> `destinationIp` case and fell through to `1=1`. Both now map to the `metadata->>'sourceIp'`/`'destinationIp'` JSONB
> path (the alerts table has no IP column) and the `ip:` pair is OR'd, matching the federated IP-pivot. **(c)** ExQL
> `offenses | where sourceIp = … OR …` crashed with a Postgres "column does not exist" 500 (offenses have no inline IP
> column); a field-aware mapper now routes IP fields to a description/title text match. **(d)** The `twilio` connector
> had **no delivery adapter** — it was creatable, passed "Test", and then silently dropped 100% of alerts via the
> dispatcher's `Unsupported provider` default; a real `sendTwilioNotification` adapter is wired in. **(e)** The dead
> `stix_taxii` provider (no adapter) is removed from the create schemas. **(f)** Integration "Test" promoted a connector
> to `active` on any HTTP < 500 — including 401/403/404 — so a revoked-token/wrong-URL endpoint was flagged healthy while
> dropping every dispatch; auth-failure/not-found now fail the test. tsc + security gate green (+5 invariants: #287–#291).
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.284.0) — Round 159: threat-intel/IOC audit — simulated-intel labeling, feed-poison filter, IOC-rep
> verdict, attribution ambiguity:** a three-facet adversarial audit. Tenant isolation, SSRF (MISP fully guarded), TLS,
> and SQL-injection all came back **clean**; `threatIntelHub`'s remote fetch is inert dead code. Four fixes: **(HIGH,
> honesty)** the community network's built-in demo IOCs (random "seen-by-N" counts + malware families) were served
> **unlabeled** via `/enrichment` and `/trending` (`is_simulated` only reached `/feed`) — now propagated everywhere.
> **(MEDIUM, feed poisoning)** the MISP ingest path stored IOC values verbatim, so a hostile MISP could inject
> `127.0.0.1`/`google.com` as high-confidence IOCs → alert flooding; a new `isUnsafeIocValue` filter rejects
> private/reserved IPs, common-benign domains, and over-long values. **(MEDIUM, IP-rep)** an active known-bad IOC with
> `threatLevel:'low'` was classified `clean` (now floored at `suspicious`), and the IP lookup gained a `type='IP'`
> guard. **(MEDIUM, attribution)** near-identical RaaS actors all scored "high" (misdirection) — now only a clearly
> dominant leader keeps "high", else the cluster is demoted + flagged `ambiguous`. New test
> `tests/threat-intel-audit.test.ts` (38 assertions); tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.283.0) — Round 158: tenant alert-threshold, OneLogin/JumpCloud parser fixes.** Four verified defects from a
> multi-agent sweep of client-admin pages, under-sampled identity parsers, and report generation (a fifth — a report
> alert-download querying a non-existent `alerts.source_ip` column → HTTP 500 — was fixed in the same batch). **(a)**
> Editing a tenant's Alert Threshold on the admin page could **never** save: the column is a TEXT severity
> (`critical|high|medium|low`) but the PATCH handler ran `Number(alertThreshold)` and rejected anything outside 0–100, so
> every severity string became `NaN` → HTTP 400. It now validates against the severity vocabulary and stores the string.
> **(b)** `parseOneLogin` scored severity by testing a **non-existent** string field (`obj.event_type`); OneLogin only
> emits a numeric `event_type_id`, so every failed authentication (id 6) was logged as `info`. It now flags id 6 as
> `warn`. **(c)** `parseOneLoginJson` had an **inverted** failure map (`typeId === 5 || 8`); 5 is success, 6 is failure,
> 8 is logout — so successful logins were `warn` and failures `info`. Corrected to key off id 6. **(d)**
> `parseJumpCloudB234Json` fell an OS string (`useragent.os`) back into the IP-typed `sourceIp` field; that fallback is
> removed. tsc + security gate green (+4 invariants: #283–#286). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.282.0) — Round 157: seed-data cleanup (backlog).** Two verified LOW demo-data findings from the Round 156
> schema/seed audit. **(a)** `demoSeeder` set a top-level `sourceIp` on `alerts` inserts, but the `alerts` table has no
> such column, so Drizzle silently dropped it — the seeder's intent (an attacker IP on the alert) was lost. Real alerts
> carry the source IP in the description/metadata; the seeder now does too (the one random-alert path that lacked it in
> its description now includes it, and the two dead writes where the IP was already in the description are removed).
> **(b)** `fullIntegrationSeeder`'s enhancement/top-up pass mapped `off_hours`/`dns_tunnel` to **empty log arrays**, so on
> any re-seed of an established tenant the "Off-Hours Privileged Access" and "DNS Tunneling Detected" offenses appeared
> with `logCount 0`, an empty Logs tab, and no `logOffenseMapping` — a misleading demo. The pass now generates those two
> attacks (via `makeOffHoursAttack`/`makeDNSTunneling`) and links their logs, matching the primary seed path. No runtime
> behavior changes for real data. tsc + security gate green (+1 invariant: #282). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.281.0) — Round 156: a manually-run threat hunt never raised its `alertOnResults` alert.** A verified
> full-audit finding. **LOW–MEDIUM:** the "Run now" endpoint `POST /api/hunts/:id/run` (`server/huntWorkbenchRoutes.ts`)
> re-implemented the run inline — execute query, compute `triggered = alertOnResults && count >= threshold`, persist it to
> `hunt_results` — but then did nothing with `triggered`, so a hunt that crossed its threshold produced **no `alerts` row
> and no `hunt_alert` WebSocket broadcast**. The scheduled path (`runHunt`) was fixed for exactly this in Round 68; the
> manual path was missed, so `alertOnResults` fired when the scheduler ran a hunt but silently not when an analyst ran it
> by hand. **Fix —** the manual handler now raises the same tenant-scoped alert + broadcast on a threshold crossing
> (best-effort, never fails the run), while still returning the full result set inline. (This round's other three lanes —
> compliance evaluation/scoring, endpoint-agent server lifecycle, and the hunt scheduler CAS — were audited and came back
> clean.) tsc + security gate green (+1 invariant: #281). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.280.0) — Round 155: four verified full-audit defects (Sigma import, MSSP tenant health, alert SLA, MITRE
> tactic labels).** **MEDIUM — Sigma import (`server/sigmaImporter.ts`):** an unsupported field modifier (`|cidr`,
> `|base64`, `|gt`, …) fell through to a literal `contains` on the raw value, so importing a standard SigmaHQ
> network/firewall pack (which uses `|cidr`) yielded rules imported `isEnabled:true` that can never match — with no error.
> Now throws (recorded in `errors[]`), matching the file's fail-loud handling of other unsupported constructs.
> **MEDIUM — MSSP tenant health (`server/routes.ts`):** `/api/tenants/health` counted only `status='open'` offenses, so a
> tenant with a critical offense under active `investigating` showed as fully "healthy" (score 100) — now counts
> `IN ('open','investigating')` like every other counter. **MEDIUM — alert SLA (`bulkUpdateAlerts`):** bulk
> acknowledge/escalate never cleared `resolvedAt`, so a re-opened alert kept counting as resolved-within-SLA; now cleared
> on any non-resolve/close status (mirroring the offense path). **MEDIUM — MITRE tactic labels
> (`server/attackChainPredictor.ts`, `server/lib/killChain.ts`):** technique→tactic lookups were case-sensitive against an
> uppercase catalog, so a user/AI-supplied lowercase id (`t1190`) dropped its tactic or was mislabeled (Execution instead
> of Initial Access) in the attack-chain UI — now uppercased before lookup, mirroring the coverage modules. tsc + security
> gate green (+3 invariants: #278–#280). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.279.0) — Round 154: every honeypot HTTP trap was DEAD — decoy paths served the SPA instead of detecting
> the attacker.** A verified full-audit finding. **HIGH:** deception traps were served by a per-path
> `app.all(honeypot.path, …)` layer registered inside `registerHoneypotRoute`, but Express matches layers in
> registration order and the terminal SPA catch-all (`app.use("*")`, `serveStatic`/`setupVite`) was registered first —
> built-in traps because `initDeceptionEngine` runs async and unawaited, and admin-created traps because they register at
> runtime long after boot. So a request to `/.env`, `/admin`, `/backup.sql`, or any custom canary hit the catch-all,
> returned `index.html` (200), and the honeypot handler never ran: **no `deception_events` row, no alert, no
> `triggerCount`, no WebSocket broadcast** — the entire detection purpose silently defeated while the admin UI showed the
> trap `isActive`. **Fix —** the per-path layers are replaced by a single `mountHoneypotDispatcher()` middleware mounted
> at boot **before** `registerRoutes` and the catch-all; it consults the mutable `activeRoutes` map at request time, so
> runtime-created and reactivated honeypots fire regardless of Express layer order, and it can never shadow a real
> API/asset route (it only intercepts vetted, non-reserved decoy paths already in the map). Verified end-to-end (a
> runtime-created trap is intercepted with its parsed body ahead of the catch-all; real + SPA routes unaffected). tsc +
> security gate green (+1 invariant: #277). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.278.0) — Round 153: two verified full-audit defects — a forensic-bundle completeness gap and a leaked
> leader-only timer.** **LOW (evidence integrity) — forensic AI-insights (`server/forensicExporter.ts`):** the signed
> forensic bundle fetched AI insights with `.limit(500)` **unordered** then hard-capped at 50 with no completeness flag,
> so (a) the surviving set varied run-to-run (a signed artifact must re-derive deterministically for HMAC verification)
> and (b) if >50 relevant insights existed they were silently omitted while the bundle/HTML showed "AI Analysis (N
> insights)" as if complete — a partial AI-analysis set in a legal/IR artifact. **Fix —** the window is ordered
> `createdAt desc` and an `aiInsightsTruncated` flag (part of the signed evidence) is set and surfaced in the HTML with a
> warning; the primary evidence was already uncapped and complete. **LOW (wiring) — leader-only approval sweep
> (`server/index.ts`):** the 5-minute SOAR approval-expiry `setInterval` was a local `const` with no module-scoped
> handle, so `stopSingletonEngines()` couldn't clear it on leader loss and it kept firing on the demoted node (idempotent,
> but a leaked timer / singleton-stop-contract violation). **Fix —** hoisted to a module-scoped `_approvalSweepTimer` and
> registered in the stop list, mirroring the agent-health sweep. tsc + security gate green (+2 invariants: #275, #276).
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.277.0) — Round 153 (parallel): UEBA follow-ups — remote-access baseline, zero-variance severity floor,
> slow beacons, geo-less impossible-travel:** the remaining four detector findings from the UEBA/BLADE audit
> (`server/uebaEngine.ts`). **(MED-HIGH, silent miss)** `detectAbnormalRemoteAccess` scored ssh/rdp/smb destinations
> against an all-destinations baseline, so lateral movement was suppressed for network-chatty accounts — now scores
> against a dedicated same-predicate `remoteDestsPerHour` baseline. **(MEDIUM, alert fatigue)** a zero-variance baseline
> (e.g. always 1 source IP) inflated a 1-unit deviation to a z in the thousands → forced CRITICAL; `zScore` now takes a
> count-scale `minStddev` floor. **(HIGH, structural miss)** beacons slower than ~2 min were invisible (10-min window /
> ≥5 samples) — beaconing now runs over a 4h window sliced from the in-memory baseline logs with the interval bound
> raised to 60 min. **(LOW-MED, FP)** impossible-travel flagged any distinct-IP login pair as critical — now requires
> both IPs public, skips same-/24 egress pools, and is downgraded to reflect the geo-less inference.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.276.0) — Round 152: the suppression-rule cache was invalidated on every hit, defeating it on the hot
> path.** A verified full-audit finding (backlog cleanup). **LOW (perf):** `recordSuppressionHit`
> (`server/suppressionEngine.ts`) fires for every suppressed alert on the realtime dispatch path and only bumps
> `hit_count`/`last_hit_at` — neither of which participates in matching (which reads `conditions`/`expiresAt`/`isActive`)
> — yet it called `ruleCache.delete(tenantId)`. So during an active suppression storm (exactly when the 60s rule cache
> matters most) the cache was blown away per-alert, forcing `getSuppressionRules` to re-query every rule from Postgres on
> the ingest hot path. **Fix —** the invalidation is removed from `recordSuppressionHit`; cache invalidation stays on
> create/update/delete (where the rule set actually changes), and a cached `hit_count` read is at most `CACHE_TTL_MS`
> stale with the DB as source of truth. tsc + security gate green (+1 invariant: #274). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.275.0) — Round 151: a tenant's per-minute API quota was settable at create but silently un-editable (PATCH
> returned a false 200).** A verified full-audit finding (create-vs-update inconsistency). **MEDIUM:** `apiQuotaPerMinute`
> is accepted when a tenant is created (`insertTenantSchema`) and exposed in the create UI, but the
> `PATCH /api/tenants/:id` handler (`server/routes.ts`) whitelisted only `name`/`contactEmail`/`alertThreshold`/
> `emailEnabled`/`autoOffenseThreshold` — so a superadmin editing a tenant's quota (e.g. setting `0` = unlimited for a
> trusted tenant, or lowering a noisy tenant that's starving others) had the field dropped while the endpoint returned
> `200 {updated:true}`. `tenantQuotaMiddleware` reads `api_quota_per_minute`, so the stale limit kept enforcing and the
> feature was only changeable by editing the DB directly. **Fix —** `apiQuotaPerMinute` is added to the PATCH whitelist
> with validation (non-negative integer, or `null` to inherit the default). tsc + security gate green (+1 invariant:
> #273). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.274.0) — Round 150: Anthropic threat-analysis ran at temperature 1.0 while every other provider ran at
> 0.2.** A verified full-audit finding (sibling of the earlier Anthropic-temperature bug, in a *different* function).
> **HIGH:** in `callAIForAnalysis` (`server/aiService.ts`) every provider branch pins a low temperature — OpenAI/local
> via `buildOpenAICompatibleRequest` (0.2) and Google via `generationConfig` (0.2) — **except Anthropic**, whose request
> body omitted `temperature`. The Anthropic Messages API defaults `temperature` to **1.0** when omitted, so a tenant on
> an Anthropic model ran structured threat analysis hot: high-variance `severity`/`threatScore`, non-deterministic
> verdicts, and a materially higher malformed-JSON rate (which degrades to the weak keyword heuristic or an empty result
> — i.e. missed/inconsistent threat insights). Reachable from the auto AI-insight→offense path and the analysis routes.
> **Fix —** `temperature: 0.2` added to the Anthropic body to match the siblings; the same omission in the (dead-path)
> `aiLoadBalancer.callModelAPI` Anthropic branch was fixed for consistency. tsc + security gate green (+1 invariant:
> #272). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.273.0) — Round 148: a malformed IPFIX length field dropped an otherwise-parseable NetFlow datagram.** A
> verified full-audit finding. **LOW (robustness):** `parseIpfix` (`server/netflowCollector.ts`) synthesises a NetFlow-v9
> header from the IPFIX header and computed the v9 "count" as `readUInt16BE(2) - 16`. If a sender's IPFIX `length` field
> is `< 16` (while the datagram itself is ≥ 16 bytes, already guarded), that value is negative and `writeUInt16BE` throws
> `RangeError` — caught by the socket handler, so no crash, but the whole datagram is discarded as a "parse error". Since
> `parseNetflowV9` never reads this synthesised count (it iterates on buffer length), the throw was pure downside.
> **Fix —** the value is clamped with `Math.max(0, …)`. tsc + security gate green (+1 invariant: #271).
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.272.0) — Round 146: UI-created Email and Jira alert connectors showed "active" but never delivered.** A
> verified full-audit finding (silent alerting blind spot). **HIGH:** the integration UI collects each provider's config
> under the catalog's field names, and the create endpoint stores that config verbatim — but the notification senders
> (`server/integrationService.ts`) read *different* key names, so a connector that passed the "Test" button (which probes
> a different field) delivered **zero** alerts. **Email:** the catalog collects `fromEmail`/`toEmails`, but
> `sendEmailNotification` read only `config.from`/`config.to` → `to` was `undefined` → every alert email silently
> dropped. **Jira:** the catalog collects `baseUrl`, but `sendJiraNotification` read only `config.instanceUrl` → every
> alert issue-creation failed on an undefined URL (ServiceNow, which uses `instanceUrl` in both places, was the tell).
> **Fix —** both senders now accept either spelling (`to ?? toEmails`, `from ?? fromEmail`, `instanceUrl ?? baseUrl`),
> so UI-created connectors deliver without breaking any config already stored the canonical way; email now also fails
> loudly when no recipient is configured. tsc + security gate green (+1 invariant: #270). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.271.0) — Round 147 (parallel): UEBA privilege-escalation now catches a lone decisive group-membership
> change:** a follow-up from the UEBA audit (`server/uebaEngine.ts`). `detectPrivilegeEscalation` required ≥2 events in
> the window, so a single unambiguous escalation — one Windows event `4728`/`4732`/`4756` (account added to a privileged
> group) or a `net localgroup administrators <user> /add` — silently never fired, though attackers usually escalate once.
> The event IDs are now word-bounded (a stray "4672" substring can't match), the group-add commands are captured, and a
> decisive group-membership change fires on a single event at high severity; low-fidelity keyword hits (sudo/su/runas)
> still need ≥2 for noise control. Test extended in `tests/ueba-detectors.test.ts`. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.270.0) — Round 145: internal IPv6 (ULA `fc00::/7`) hosts were scored internet-exposed and auto-discovered
> as "public" assets.** A verified full-audit finding. **MEDIUM:** the `PRIVATE_IP_PATTERNS` lists in
> `server/assetRiskEngine.ts` and `server/assetDiscovery.ts` covered IPv4 RFC-1918/loopback/link-local/CGNAT and IPv6
> `::1`/`fe80:`, but **omitted IPv6 Unique Local Addresses `fc00::/7`** (`fc`/`fd`). So a normal internal IPv6 host like
> `fd12:3456:789a::1` was classified public: the asset-risk engine applied the `exposureMultiplier = 2.0`
> (systematically doubling every ULA host's risk score and pushing some across the medium→high band), and asset
> discovery upserted the ULA into `networkAssets` as a discovered "public" asset. Both are live-reachable (the 15-min
> risk scheduler + the discovery interval). **Fix —** both pattern lists now include ULA (`/^f[cd][0-9a-f]{2}:/i`) and
> the full link-local `/10` (`fe80–febf`). tsc + security gate green (+1 invariant: #269). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.269.0) — Round 144: two log parsers wrote a hostname into the IP-typed `sourceIp`/`destinationIp` field.**
> Verified full-audit findings (the IP-field-corruption class). **HIGH — CEF (`server/logParsers.ts`):** the CEF parser's
> `sourceIp`/`destinationIp` fallback chains included `shost`/`dhost` — which are CEF *Source/Destination Host Name*
> (hostnames), already correctly mapped to `hostname` — and ordered them **ahead** of `sourceAddress`/`destinationAddress`
> (the long-form IP fields). So a CEF event using `shost=web01.corp.local sourceAddress=203.0.113.9` wrote the hostname
> into `sourceIp` and discarded the real IP. CEF is one of the most common ingest formats, so this broke IP correlation,
> GeoIP/IOC enrichment, and blocklist matching for a broad class of events. **MEDIUM — Windows RDS:** `parseWindowsRDS`
> resolved `sourceIp: ipAddr ?? clientName`, but `ClientName` is the client machine's NetBIOS *host name*; EventID 4778
> (session reconnect) routinely carries `ClientName` with no `IpAddress`, so the hostname landed in `sourceIp`.
> **Fix —** `shost`/`dhost` and `clientName` are removed from the IP chains (they feed `hostname` / the message);
> `sourceIp`/`destinationIp` are now IP-only. tsc + security gate green (+1 invariant: #268). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.268.0) — Round 144 (parallel): UEBA/BLADE audit — detect password spraying + kill two critical false
> positives:** a two-facet adversarial audit of the behavioral-anomaly engine (`server/uebaEngine.ts`). Tenant isolation
> came back **clean** (per-tenant baselines + tenant-qualified profile cache) and the statistical core (z-score,
> circular-hour baseline, severity banding) verified **mathematically correct**. Three detector fixes: **(HIGH, silent
> miss)** password spraying (T1110.003) was structurally undetectable — `detectBruteForce` groups by target user and
> needs ≥5 failures/user, but a spray is ~1 attempt across many accounts; added a source-keyed distinct-account
> aggregation. **(MEDIUM, FP)** credential-dumping fired CRITICAL on the name "sam" (bare `sam\b`) — SAM now needs a
> dumping context, and the missing tools (procdump/comsvcs/secretsdump/dcsync/nanodump) were added. **(MEDIUM, FP)**
> log-clearing fired CRITICAL on "confi**rm**ed …app.log" and any "1102" substring — `rm` is now command-bounded and
> 1102 needs a log/audit/security context. New test `tests/ueba-detectors.test.ts`. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.267.0) — Round 143: a `use:ai` API key could reconfigure AI (the `manage:ai` boundary).** A verified
> full-audit finding. **MEDIUM (scope confinement):** the API-key write-floor (`server/apiKeyService.ts`) mapped the AI
> *configuration* endpoints (`/api/siem/ai-task-assignments`, `/api/siem/ai-token-budget`, `/api/siem/ai-models`) with a
> scope set that accepted **`use:ai`** — even though the scope catalog cleanly separates `use:ai` ("Invoke AI analyst …
> and AI-assisted search") from `manage:ai` ("Configure AI models, task assignments, budgets, and policies"). An
> admin-owned key minted with only `use:ai` (intending invoke-only) could therefore `PUT /api/siem/ai-token-budget` to
> zero (deny all AI) or huge (cost blow-out) and re-route AI task assignments. **Fix —** the three AI-config prefixes
> are split into their own rule requiring `manage:ai` only; the broader AI-invocation namespaces (`/api/ai`,
> `/api/harness`, `/api/agentic`) keep `use:ai` (invocation POSTs that don't match the AI-action regex still work). tsc +
> security gate green (+1 invariant: #267). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.266.0) — Round 142: the SOAR `add_to_watchlist` action ignored the authored IOC confidence.** A verified
> full-audit finding. **MEDIUM (correctness):** the executor (`server/soarEngine.ts`) hardcoded `confidence = 80` in both
> the `ioc_entries` INSERT and the `ON CONFLICT … GREATEST(...)` — `config.confidence` was never read. Playbooks that
> watchlist an IOC with an explicit confidence (e.g. an active-campaign IOC at 90, an exposed-credential at 95, a
> network-anomaly destination at 75) all persisted as 80: the two higher were understated and the lower was
> **over**stated. Because IOC enrichment orders candidates by `confidence DESC`, this silently mis-ranked which IOC an
> analyst sees first. **Fix —** the executor now reads `config.confidence` (clamped 0–100, default 80) and binds it in
> both the INSERT and the conflict-update. tsc + security gate green (+1 invariant: #266). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.265.0) — Round 141: the entity-profiling API mount double-charged the per-tenant quota and triple-counted
> API-key usage.** A verified full-audit finding. **HIGH:** `entityProfilingRoutes` applies `isAuthenticated` and
> `enforceTenantIsolation` itself (via `router.use`), but the `/api` mount (`server/routes.ts`) re-applied **both** —
> and each route additionally re-listed `isAuthenticated`. `enforceTenantIsolation` runs the per-tenant quota meter
> (`bucket.count++`), so it fired **twice per request**: a tenant with a 1,000 req/min quota was shed with HTTP 429 at
> ~500 real requests (and `X-RateLimit-Tenant-Remaining` decremented by 2). `isAuthenticated` ran **three times**, and
> for API-key auth each pass calls `recordApiKeyUsage` + the per-key rate check — inflating `api_keys.usage_count` 3×
> and tripping the key's rate limit at ~⅓ of its configured value. **Fix —** the mount now applies only the shared
> `apiLimiter`; the router owns auth + isolation (once), and the redundant per-route `isAuthenticated` are removed
> (role guards `requireAnalyst`/`requireAdmin` retained). tsc + security gate green (+1 invariant: #265).
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.264.0) — Round 140: ExQL multi-value `NOT` exclusions were silently inverted.** A verified full-audit
> finding. **HIGH:** the `severity:`, `category:`, and `level:` search shortcuts (`server/exqlEngine.ts`) documented and
> honored `NOT` negation in their single-value branch, but the **multi-value** branch dropped `NOT` entirely and emitted
> a *positive* inclusion filter. So a pure-exclusion hunt like `NOT severity:low NOT severity:informational` compiled to
> `severity IN ('low','informational')` — returning **exactly the noise the analyst tried to suppress** (the opposite of
> intent). Reachable from the search box, saved searches, and the hunt workbench. **Fix —** each multi-value branch now
> computes the negation flag (as the single-value branch and the correct `proto:` shortcut already did) and emits
> `not_in` (severity/level) or the new NULL-inclusive `not_or_contains` (category). The new operator is handled in both
> the SQL and the in-memory cold/ClickHouse-tier paths (the latter also closing a pre-existing gap where multi-value
> `category:` fell through to a pass-all default on cold-tier rows). tsc + security gate green (+1 invariant: #264).
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.263.0) — UEBA risk rules were configurable but never evaluated.** Completes the four greenlit dead-knob
> features. `ueba_risk_rules` ships admin CRUD + a "Risk Rules" UI tab (conditions, a `riskScoreImpact`, a cooldown), but
> `uebaEngine` never referenced the table — authoring/tuning a rule did nothing, and `triggerCount`/`lastTriggeredAt`
> never moved. **Fix —** a new Phase-3b step in the BLADE cycle loads the tenant's rules, builds per-entity aggregates
> from the recent-log window (`failedAuthCount`, `fileAccessCount`, `distinctSourceIps`, …), evaluates each rule's
> `{field,operator,value}[]` conditions, and merges the resulting anomalies into the **same** Phase-4 pipeline (dedup →
> risk → alert/offense), so a rule sharing an `anomalyType` with a built-in detector is deduped, never double-counted.
> The authored `riskScoreImpact` is honored (drives the per-profile risk delta), a per-rule cooldown throttles storms,
> and firing updates `triggerCount`/`lastTriggeredAt`. Verified on a live Postgres: 12 evaluator-unit assertions **plus a
> full `runUebaAnalysis` cycle** (seeded rule fired → `privilege_escalation` anomaly with `origin=risk_rule` +
> `risk_contribution=75`, profile risk bumped, `triggerCount=1`). Gate invariant #260; gate 347, tsc + smoke (13,882)
> green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.262.0) — Round 139: the dark-web "credentials exposed" metric counted breaches, not accounts.** A verified
> full-audit finding. **MEDIUM (correctness):** `scanDomain` (`server/darkWebMonitor.ts`) incremented both
> `totalBreachesFound` **and** `totalCredentialsExposed` by the same `newBreachCount`, so the two distinct counters were
> always identical — a domain with one HIBP breach exposing 5,000,000 accounts reported `totalCredentialsExposed = 1`.
> The per-breach account count (HIBP `PwnCount`) was present in the raw API response but discarded before reaching the
> aggregate. **Fix —** `PwnCount` is carried through `BreachResult`, and `totalCredentialsExposed` now accumulates the
> summed `PwnCount` of the breaches *actually inserted this cycle* (attributed by natural key so `onConflictDoNothing`
> duplicates don't inflate it); sources that don't report a count contribute 0 rather than a bogus 1. tsc + security
> gate green (+1 invariant: #263). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.261.0) — Round 138: detection-engine audit — threshold-window event-time anchor + two silent-miss fixes:**
> a two-facet adversarial audit of the real-time correlation engine (`server/realtimePipeline.ts`). Tenant isolation,
> the ReDoS gate, negation inversion, and AND-combination all came back **clean**, and the shipped 1,839-rule library
> has no reachable miss. Three fixes: **(MEDIUM, silent miss)** the threshold window counted rows by *event* time but
> anchored the window to *wall* clock, so a multi-event rule (brute-force / password-spray) silently dropped under
> ingestion lag / clock skew — the window is now anchored to the triggering log's own event time (wall-clock retained
> for the `last_triggered` cooldown). **(MEDIUM, false positive)** a rule grouped by a field a log doesn't populate
> counted tenant-wide across all sources — it now skips a log with no group value. **(MEDIUM, silent dead rule)** an
> unrecognized operator (a typo like `regexp`) aliased to a field-blind `contains` that never matched and never logged —
> it now warns at compile time and fails closed. (`equals` being case-sensitive was confirmed intentional — the DB
> count-clause mirrors it, so no divergence.) New tests `tests/detection-threshold-window.test.ts` +
> `tests/detection-unknown-operator.test.ts`; tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.260.0) — Round 137: SmartScore silently downgraded every alert-less critical offense (BLADE 90 → 30), and
> the Live Log category filter dropped 100% of events.** Two verified full-audit findings.
> **HIGH — SmartScore clobber (`server/alertStitchingEngine.ts`):** `updateSmartScores` recomputes offense risk from the
> alerts correlated into the offense, but selects *all* recently-updated open offenses regardless of source. BLADE/UEBA
> (`createBladeOffense`) and the AI-batch path create offenses directly with an engine-assigned `riskScore` (90 critical
> / 70 high) and link evidence via `logOffenseMapping` — they **never** set `alerts.offenseId`. So the rescore ran with
> zero related alerts: every data-driven factor collapsed and only the base-severity term survived (critical → ~30, high
> → ~23), permanently overwriting the engine score downward on the next 5-min cycle. Genuine critical behavioral
> incidents were persistently displayed and queue-sorted as low/medium. **Fix —** `updateSmartScores` now skips offenses
> with no linked alerts (SmartScore has no alert data to recompute them).
> **HIGH — Live Log category filter (`client/src/pages/live-logs.tsx`):** the category dropdown emitted title-case values
> (`Authentication`, `Firewall`, …) but `liveLogBus` filters with an exact case-sensitive compare and every parser emits
> **lowercase** categories — so selecting any category matched nothing and the live stream showed "Waiting for log
> events…" forever. **Fix —** the six `SelectItem` values are lowercased to match the server vocabulary. tsc + security
> gate green (+2 invariants: #261, #262). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.259.0) — Scheduled compliance reports were configured but never dispatched.** Last of the four greenlit
> dead-knob features. `compliance_reports` persists `isScheduled`/`scheduleFrequency`/`nextScheduledRun` (the UI shows a
> report as "scheduled"), but nothing read them — `nextScheduledRun`/`lastGeneratedAt`/`generationCount` had zero
> readers/writers, so a "monthly" report never auto-generated or emailed (the existing `reportScheduler` drives a
> different cron-string table). **Fix —** a leader-gated 60 s dispatcher (`complianceReportScheduler.ts`) that **claims
> each due report atomically** (advances `next_scheduled_run` in the same guarded UPDATE → double-send-safe), backfills a
> NULL next-run, advances via **calendar arithmetic** (month-end clamped, loops past missed slots), and generates +
> emails via shared `createComplianceRun`/`evaluateComplianceRun` helpers extracted from the HTTP route (no attestation
> drift) + the safe `sendScheduledReportEmail`. Cluster singleton. Verified on a live Postgres (10 assertions:
> claim/advance/one-completed-run, future-skip, NULL-backfill, idempotent re-sweep, calendar math incl. leap year). Gate
> invariant #259; gate 343, tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.258.0) — Round 136: the enriched Cortex XDR parser wrote a process MD5 into the source-IP field:** a
> verified full-audit finding — a sibling of the earlier Cortex XDR `sourceIp=username` bug, in a *different* parser
> function. **HIGH:** `parseCortexXDREnrichedJson` (`server/logParsers.ts`) resolved its source IP as
> `obj.local_ip ?? obj.actor_process_image_md5`. Cortex XDR file/process detections (malware, suspicious-binary) carry
> the process image MD5 but no `local_ip`, and this parser only requires `alert_id` + `name` (not `local_ip`), so the
> fallback fired routinely — writing a 32-character MD5 hex string into the IP-typed `sourceIp` field (and the message
> `ip=` token), corrupting every IP-keyed operation for the event (GeoIP, IOC/threat-intel enrichment, IP-based
> correlation, the `source_ip` column). The MD5 fallback is removed; `sourceIp` now falls back only to another
> IP-typed Cortex field (`action_local_ip`) and is left undefined when the event carries no IP. tsc + security gate
> green (+1 invariant). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.257.0) — IP allow/block access rules were never enforced (the whole feature was security theater).**
> Fourth of four greenlit dead-knob fixes (highest blast radius, built with layered anti-lockout guardrails). The
> `ip_access_rules` feature ships admin CRUD + a UI + `storage.checkIpAccess()`, but that function had **zero callers** —
> a "block" rule never blocked, an "allow" list never restricted — and it matched by exact string equality (ignoring
> CIDR, IPv4-mapped IPv6, and `expiresAt`). **Fix —** `checkIpAccess` now matches via CIDR/IPv6-aware
> `evaluateIpAccessRules()` (reusing `ipAllowed`) and drops expired rules; enforcement is wired into
> `enforceTenantIsolation` (post-auth, tenant-scoped, rules cached 30 s). **Anti-lockout guardrails:** the management
> routes are never gated (locked-out admin can always undo), loopback/private IPs + superadmins are exempt,
> `IP_ACCESS_RULES_ENFORCE=0` kills it, and the gate **fails open** on error. CRUD now validates IP/CIDR at create.
> Verified on a live Postgres (12 evaluator assertions + a boot proving the now-async middleware serves). Gate invariant
> #257; gate 339, tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).
> **Previous (2.256.0) — Round 135: the "AWS GuardDuty High-Severity" detection rule could never fire:** a verified
> full-audit finding. **HIGH:** the seeded out-of-box rule (`server/outOfBoxRules.ts`) ANDed `source contains
> "GuardDuty"` with a message regex requiring the literal word `severity` followed by `7.x–10` (or `finding HIGH`). But
> all three GuardDuty parsers emit the numeric severity as `sev=8.0` and encode high/critical into the normalized
> **`level`** field (`sev >= 7 → "error"`) — none ever writes the word "severity" or "finding HIGH" into the message.
> So the message condition was unsatisfiable and the rule was permanently inert: real high/critical GuardDuty findings
> never raised the SIEM alert. The rule now gates on `level = "error"`, which precisely captures the `sev ≥ 7`
> findings across all three parser variants. Five sibling inert cloud rules found the same round (3 Azure AD audit, 2
> AWS CloudTrail) are **deferred with documentation** — their message regexes require target-resource / request-param
> detail the normalized parser message doesn't yet carry, so they need a focused parser-enrichment follow-up rather
> than a rule tweak (relaxing them would over-fire). tsc + security gate green (+1 invariant). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.255.0) — Round 134: auth subsystem audit — session-cookie + login-flow hardening:** a three-facet
> adversarial audit of authentication. The **authZ/RBAC/tenant-isolation layer came back clean** (no IDOR, privilege
> escalation, or mass-assignment across ~800 handlers; role/tenant are server-controlled, never IdP-claim-trusted), and
> there was no CRITICAL/HIGH anywhere. Four items fixed: **(MEDIUM)** `.env.example` shipped `COOKIE_SECURE=false`
> uncommented — a copied `.env` fronted by HTTPS would send the session cookie with `Secure=false` (MITM-hijackable);
> the runtime is already secure-by-default, so the override now ships commented. **(LOW)** login account-enumeration +
> timing oracle — the locked/deactivated gates ran before the password check and skipped the dummy-bcrypt, so they now
> run *after* `verifyPassword` (distinct responses reach only a caller who knows the password). **(LOW)**
> `change-password` had no lockout on a wrong current password (an unthrottled oracle) — it now honors `lockedUntil` +
> `registerAuthFailure`. **(LOW)** `GET /api/logout` (redirect/OIDC) now refuses a `Sec-Fetch-Site: cross-site`
> request, closing a CSRF-logout nuisance. New tests `tests/auth-cookie-secure.test.ts` + `tests/auth-login-hardening.test.ts`;
> tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).
> **Previous (2.254.0) — Round 133: the storage-tiers dashboard always showed Cold & Frozen as 0:** a verified
> full-audit finding. **HIGH:** `GET /api/siem/storage/tiers` (`server/routes/missingRoutes.ts`) derived all four tier
> counts from `security_logs` bucketed purely by `timestamp` age (cold = 7–30d, frozen = 30d+). But
> `transitionWarmToCold` **hard-DELETEs** rows from `security_logs` once they pass warm retention (~7d) — the archived
> data then lives only in `log_object_references`. So for any tiering-enabled tenant there were no `security_logs` rows
> older than ~7d, and the Cold and Frozen tiles deterministically reported **0 logs / 0 GB** even with terabytes of real
> archived objects (`sizeGB` was hard-coded 0 too). The route now reads Hot/Warm from `security_logs` by the engine's
> `storage_tier` column and sources Cold/Frozen row counts + byte sizes from `log_object_references` (the same source of
> truth the tiering engine's own `getStorageTierStats` uses). tsc + security gate green (+1 invariant). See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.253.0) — Round 132: Cortex XDR parser stuffed a username into the source-IP field:** a verified
> full-audit finding. **HIGH:** `parseCortexXDR` (`server/logParsers.ts`) set `sourceIp: obj.action_remote_ip ||
> obj.actor_primary_username`. On the alert-export event shape the parser explicitly accepts (`alert_id` +
> `actor_process_image_name` + `host_name`, which carries no `action_remote_ip`), that fallback wrote a **username**
> like `CORP\jdoe` into the IP-typed `sourceIp` field — corrupting IP-based correlation, GeoIP, and threat-intel
> enrichment for every alert-shape Cortex event. The user identity is already captured correctly and separately on the
> `user` field, so the username fallback was never intended; it's removed, leaving `sourceIp` undefined when no IP is
> present. A repo-wide sweep this round also re-confirmed the recurring `mapSeverity(field || cond ? a : b)`
> operator-precedence class is fully clean across the 3,800-parser library. tsc + security gate green (+1 invariant).
> See [CHANGELOG.md](CHANGELOG.md).
> **Previous (2.252.0) — System lockdown: the emergency unlock code was never generated or verified.** Third of four
> greenlit dead-knob fixes (security-sensitive, built with a recovery path). `system_security` has an
> `emergencyUnlockCode` (+ `failedUnlockAttempts`/`maxFailedUnlockAttempts`/`lockdownUntil`), but `enableSystemLockdown`
> never generated/stored a code and `disableSystemLockdown` accepted an `emergencyCode` and ignored it — any admin could
> unlock with no second factor. **Fix —** enable now generates a 144-bit code, stores only its **bcrypt hash**, and
> returns the plaintext once (route shows it with a "save now" warning, strips the hash everywhere); disable verifies it
> **constant-time**, increments `failedUnlockAttempts`, trips a 15-min cooldown (`lockdownUntil`) at the max (never a
> permanent brick, correct code refused during cooldown), and lets a **superadmin force-unlock** as recovery. Verified
> end-to-end on a live Postgres (14 assertions across the full state machine). Gate invariant #253; gate 332, tsc +
> smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.251.0) — Round 131: tenant-wide SOAR auto-response circuit breaker (opt-in, default off):** a hardening
> backstop in the SOAR execution engine (`server/soarEngine.ts`). The per-playbook cooldown/concurrency caps bound a
> *single* playbook, but nothing bounded a tenant's **aggregate** auto-response volume across *all* playbooks — so a
> misconfigured detection rule or an attacker spraying distinct-entity alerts could drive a burst of destructive
> containment (`block_ip`/`isolate_host`/`disable_user`) at once. `checkPlaybookTriggers` now optionally counts a
> tenant's auto-triggered (`alert_based`/`offense_based`) runs in a trailing window and, at the cap, **holds** further
> auto-responses and raises one deduped operator alert (manual/scheduled/API runs unaffected). Behind
> `SOAR_AUTORESPONSE_BREAKER_ENABLED` which **defaults to a strict no-op** (only the literal `"true"` enables it);
> tunable via `SOAR_AUTORESPONSE_MAX_ACTIONS` (50) and `SOAR_AUTORESPONSE_WINDOW_MINUTES` (10). New test
> `tests/soar-autoresponse-breaker.test.ts`; tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.250.0) — SOAR: `approvalTimeoutMinutes` was configurable but never enforced.** Second safe dead-knob fix.
> A `requiresApproval` playbook queues in `waiting_approval` until an analyst acts; the playbook's `approvalTimeoutMinutes`
> (default 60, shown in the UI) is meant to bound that wait — but nothing read it, so approvals lingered forever and a
> late approval could still fire stale containment (block_ip / isolate_host) long after the alert went cold. **Fix —**
> new leader-gated `expireStalePendingApprovals()` cancels `waiting_approval` executions past their window
> (`COALESCE(approval_timeout_minutes, 60)`; set 0 to opt out), at startup + every 5 min, touching only
> `waiting_approval` rows. Verified end-to-end on a live Postgres (30/0/60-min playbooks, 6 executions → exactly the 2
> past-window ones cancelled, recent + opt-out + running untouched). Gate invariant #252; gate 328, tsc + smoke (13,882)
> green. (Higher-blast-radius dead knobs — IP allow/block, UEBA rules, lockdown emergency-code — remain deferred for
> product direction.) See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.249.0) — Custom parsers: the configured `timestampFormat` was compiled but never used, so non-ISO event
> times collapsed to ingest time.** A dead-config-knob sweep found that a custom parser's `timestampFormat` (e.g.
> `DD/MM/YYYY HH:mm:ss`) was carried onto the compiled parser but `executeParser` built the event time with a bare
> `new Date(...)` and never consulted it — so EU day/month order, `MMM D HH:mm:ss` syslog, epoch, and 12-hour formats
> were misparsed (wrong time) or rejected and fell back to ingest-time `now()`, corrupting ordering, retention cutoffs,
> and correlation windows for those sources. **Fix —** new `parseTimestampWithFormat` (moment-style tokens: YYYY/YY,
> MMMM/MMM/MM/M, DD/D, 24h+12h/AM-PM, mm, ss, SSS, Z offset, X/x epoch; UTC-by-default, year-less→current year,
> impossible dates rejected) is applied first, with a **fail-safe fallback to native Date on any mismatch** so it can
> only improve accuracy. Covered by a new 14-assertion test + gate invariant #251; gate 326, tsc + smoke (13,882) green.
> (This is the safe, compliance-neutral member of a larger dead-knob finding set; the security-sensitive ones — IP
> allow/block enforcement, UEBA risk-rule evaluation, lockdown emergency-code — are left for explicit product direction.)
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.248.0) — Retention: offense/IOC/report retention windows were configurable but never enforced.** A review
> of the retention/erasure subsystem (tenant scoping, cutoff math, authz all clean). `retention_policies` defines and
> the API stores `offenseRetentionDays`/`iocRetentionDays`/`reportRetentionDays`, but **no engine read them** — the
> retention engine purged only 6 tables, so a tenant that lowered offense retention for GDPR still kept offense/IOC/report
> PII (source IPs, emails, user accounts) **forever** (the R121 dead-column class, worse because the UI presents the
> knobs as working). **Fix —** the engine now enforces all three: **offenses** (only closed-out ones, never an open
> investigation; detaches the 3 non-cascade FK refs — alerts/anomalies/cases — before a batched delete), **ioc_entries**
> (only inactive indicators past retention, aged by last_seen — active threat intel is never dropped), and **reports**
> (by generated_at); all behind the existing auto-delete opt-in, tenant-scoped. Verified end-to-end on a live Postgres
> (30/10/30-day policy, 100-day-old fixtures): old resolved offense deleted with its alert/case/anomaly detached-not-
> deleted, open offense kept, old inactive IOC deleted while active + recent IOCs survived, old report deleted — exactly
> the intended semantics (the live run also caught an array-binding bug before it shipped). New gate invariant #250; gate
> 322/322, tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.247.0) — Root cause found via live-DB testing: the `"system"` actor every engine offense attributes to
> was never seeded, so engine offense creation FK-failed at runtime.** `offenses.created_by` and
> `offense_notes.author_id` are both FK-constrained to `users(id)`, and every engine offense creator (correlation since
> R79, BLADE/UEBA, AI-batch, REST auto-offense, and 2.246.0's alert-stitching) sets `createdBy: "system"` — but **no
> code ever created a `users` row with `id = "system"`.** Proven against a live Postgres on the real schema: a
> `created_by = "system"` offense insert raises `offenses_created_by_users_id_fk` and is swallowed by the engine's
> `catch … continue`, so the offense is silently never created; a full fresh server boot (roles, 3,422 correlation
> rules, 52 playbooks, …) left the `users` table empty. This made 2.246.0's stitching change a **regression** (it would
> have zeroed the primary auto-offense generator) and exposed that correlation/BLADE/AI-batch offense creation has been
> FK-failing since R79. **Fix —** startup (`server/index.ts`) now idempotently seeds the canonical `id = "system"` user
> (`is_active = false`, no tenant/role — attribution target only). Verified end-to-end: fresh boot auto-creates it, then
> real `created_by`/`author_id = "system"` inserts both succeed. New gate invariant #249; gate 321/321, tsc + smoke
> (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.246.0) — Two automated offense creators produced offenses no AI narrative could attach to:** a review of
> the offense→`enqueueNarrativeGeneration` wiring. The incident-narrative engine early-returns when the offense's
> author (`createdBy ?? assignedTo`) is null — `offense_notes.author_id` is `NOT NULL` — so any creator that enqueues a
> narrative without setting `createdBy` produces a **silent no-op**. **Auto-stitched offenses (HIGH) —** the
> alert-stitching engine, the *primary* automated offense generator, omitted `createdBy`; Round 119 had wired an
> `enqueueNarrativeGeneration` into that branch to fix the empty-narrative symptom, but the null author made the engine
> skip every one — the enqueue was inert. **AI-batch offenses (MEDIUM) —** the `saveAIInsights` batch inserts had the
> identical gap. Both now attribute the offense to `"system"` (matching the correlation engine + BLADE), so their
> narratives actually generate. New gate invariant #248 pins `createdBy` on both inline inserts; gate 320/320, tsc +
> smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.245.0) — Adversarial review of the recent SOAR rounds: cooldown-throttle bypass after a partial-failure
> run:** a targeted review of main's freshest SOAR code (Rounds 125–129) found two real defects. **Cooldown bypass
> (MEDIUM, action-storm) —** the auto-trigger anti-storm cooldown re-check (`MAX(created_at) … WHERE status IN
> ('running','completed')`) predated Round 126's new `completed_with_errors` status (set when a step fails but
> `onFailure:'continue'` carries the run on — e.g. enrichment fails yet `block_ip` still fires). A partial-failure run
> ends in a status the cooldown query doesn't count, so for the rest of the window the throttle sees no prior run and the
> playbook re-fires its containment actions on **every** qualifying alert — defeating exactly the protection Round 129
> hardened (cooldown is the *sole* enforcement point for entity-less triggers). The query now counts every run that
> occurred (`running`/`completed`/`completed_with_errors`/`failed`/`cancelled`). **Templated wait skipped (LOW) —** a
> `{{…}}`-templated `wait` `durationSeconds` made the step-timeout floor `NaN` → `setTimeout(0)` → the pause was skipped;
> the floor now coerces and falls back to the hard cap (fails safe, never a hang). The rest of Rounds 125–129 reviewed
> clean (state-machine terminality, tenant isolation, no eval in the condition DSL, SSRF/destructive-action gating
> intact). New gate invariant #247; gate 318/318, tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.244.0) — Round 130: SOAR `add_to_watchlist` swallowed a persistence failure as a benign skip:**
> a verified finding in the SOAR execution engine (`server/soarEngine.ts`). The `add_to_watchlist` executor upserts an
> IOC into `ioc_entries`; on a DB error the catch logged at `debug` and set `action: "watchlist_update_skipped"`, so a
> genuine persist failure was invisible and the step still reported success — the operator would believe the IOC is
> being monitored when nothing landed. It now logs at `warn` and reports honestly (`action: "watchlist_add_failed"`,
> `persisted: false`, the error), while the success path carries `persisted: true` for downstream branching. It
> deliberately still doesn't throw — a transient DB blip on this non-critical enrichment step must not halt an
> in-flight containment playbook (default `onFailure` is `stop`), and the IOC stays in run context for re-persist. New
> test `tests/soar-watchlist-honest.test.ts`; tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.243.0) — Round 129: SOAR auto-trigger cooldown was bypassed when an alert had no entity id:**
> a verified finding in the SOAR execution engine (`server/soarEngine.ts`). `checkPlaybookTriggers` wrapped its entire
> dedup guard in `if (entity.id) { ... }` — but that block also holds the playbook-level `cooldownMinutes` +
> `maxConcurrentExecutions` checks, so an alert that resolved to no entity id skipped **cooldown** entirely and the
> playbook could re-fire ignoring it. (Concurrency was still caught by `executePlaybook`'s non-resume branch;
> per-entity dedup is moot without an id — cooldown was the unguarded protection.) Latent today (both shipped callers
> spread a persisted alert that always has an id). The guard now runs unconditionally — cooldown + concurrency always
> apply, only the per-*entity* recent-dup check is gated on `hasEntity`, and the advisory lock falls back to a
> `soar:<playbook>:noentity:<bucket>` key. New test `tests/soar-trigger-cooldown.test.ts`; tsc + security gate green.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.242.0) — Round 128: a SOAR condition with an interpolated left-hand side always took the false branch:**
> a verified finding in the SOAR execution engine (`server/soarEngine.ts`). A condition step's `config.condition` is
> `{{}}`-resolved by `resolveConfig` *before* `evaluateConditionExpr` parses it, so `"{{alert.count}} > 0"` arrives as
> `"5 > 0"`. The evaluator treated the LHS strictly as a context path — `"5"` resolves to `undefined`, `bothNum` is
> false, and the whole expression evaluated **false**, silently killing the `trueAction`/`escalate` branch for every
> interpolated-literal condition. The evaluator now falls back to the LHS token as a literal when the path resolves to
> nothing (mirroring the RHS), while a genuinely-missing field stays a non-matching literal (`NaN` / name≠value) so
> "field absent" never becomes a false match, and `??` preserves real `0`/`false`/`""` path values. New test
> `tests/soar-condition-expr.test.ts`; tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.241.0) — Round 127: SOAR `wait` steps died at 30s, truncated silently, and ignored cancellation:**
> a verified finding in the SOAR execution engine (`server/soarEngine.ts`). The generic per-step timeout races *every*
> action, including `wait`, so the shipped "Wait 15 min for the IR team" step (`durationSeconds: 900`, no explicit
> `timeoutSeconds`) timed out at the 30s default and was recorded failed — the intentional pause never happened (and
> after Round 125 made a step-timeout terminal, the latent bug surfaced as `completed_with_errors`). Two more defects
> in the same action: the 5-minute cap truncated a longer wait **silently**, and the bare `setTimeout` ignored the
> step's `AbortSignal`, leaving a dangling timer alive for up to 5 minutes. **Fix:** a `wait` step with no explicit
> `timeoutSeconds` now floors the step timeout at its capped duration + margin so it can elapse (explicit timeouts and
> non-`wait` steps unchanged); truncation is surfaced loudly (`requestedSeconds`/`cappedToSeconds`/`truncated`); and the
> wait honors the abort signal. New test `tests/soar-wait.test.ts`; tsc + security gate green (317). See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.240.0) — Round 126: a SOAR run that continued past a failed step reported clean success:**
> a verified finding in the SOAR execution engine (`server/soarEngine.ts`). `finalStatus` starts `"completed"` and the
> `onFailure:'continue'` branch increments `stepsFailed` but never touches it — so a playbook whose `block_ip` /
> `isolate_host` / enrichment step **failed** (but was set to continue) finished `"completed"`, bumped the playbook's
> `success_count`, and drew a green checkmark. An operator reviewing SOAR history saw "the playbook worked" when a
> containment action had actually failed and the run merely carried on. The engine now downgrades such a run to a new
> terminal status `"completed_with_errors"` (when `finalStatus` is still `"completed"` but `stepsFailed > 0`); since the
> stats write keys `success_count` strictly on `=== "completed"`, a partial run now counts toward `failure_count`.
> Stopped-on-failure runs are already `"failed"` and cancelled runs already `"cancelled"` — both untouched; the change
> is additive. `shared/schema.ts` documents the status and the SOAR UI gives it an amber badge + warning icon. New test
> `tests/soar-completed-with-errors.test.ts`; tsc + security gate green (317 invariants). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.239.0) — Round 125: a SOAR step timeout leaked its running action and double-fired containment:**
> a verified finding in the SOAR execution engine (`server/soarEngine.ts`). The per-step retry loop wrapped
> `executeStep` in `Promise.race([stepPromise, timeoutPromise])`; when the timeout won, the step was recorded
> `failed` but the losing `stepPromise` kept running — the fetch was **never aborted**. For the non-idempotent
> containment actions (`block_ip`, `isolate_host`, `api_call`, `disable_user`), all reachable from the shipped seed
> playbooks (`retryCount: 2`, `timeoutSeconds: 60`), that meant **(1)** a slow-but-succeeding action still landed
> *after* the step was declared failed — a status inversion that flips the `onFailure` branch the engine then takes;
> and **(2)** the timed-out step was **retried**, firing the same firewall block / host isolation a second and third
> time. `executeStep` now takes an `AbortSignal` threaded into every `safeFetchJson` action; each attempt gets its own
> `AbortController` and the timeout calls `ac.abort()`, so the in-flight action is *cancelled*, not abandoned. A
> step-level timeout is now **terminal** (`if (timedOut) break;`) since the action's true outcome is unknown and
> re-running risks double-execution — while a genuine *fast* failure still retries. New behavioral test
> `tests/soar-timeout-retry.test.ts`; tsc + security gate green (315 invariants). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.238.0) — Round 124: webhook integrations could never activate, and editing one wiped its credentials:**
> two verified full-audit findings on the live integration surface (`server/routes/productionSiem.ts`, which
> `integrations.tsx` actually calls). **(1) HIGH: Slack/Teams/ServiceNow/Splunk/Elastic connectors could never receive
> an alert.** The connector "Test" endpoint resolved its reachability URL from `config.baseUrl || url || endpoint ||
> host`, but the provider catalog stores those providers' URLs under different keys (`webhookUrl`, `instanceUrl`,
> `hecUrl`, `elasticsearchUrl`). So the URL resolved `undefined`, the test failed with "No endpoint URL configured",
> the connector was flagged `error`, and — since Test is the *only* `configuring → active` promotion and the dispatcher
> sends only to `active` connectors — a fully-valid Slack connector was permanently silent. The lookup now includes the
> real per-provider keys plus the row's `apiEndpoint`, and URL-less transports (PagerDuty routingKey, Telegram
> botToken) that carry valid config are treated as a non-fatal pass instead of an error. **(2) HIGH: editing a
> connector destroyed its stored secrets.** The connector PATCH did `.set({ ...validation.data })`, full-replacing the
> `config` jsonb, and the edit form sends `config: {}` when only the name or enabled-toggle changed — so a name-only
> edit silently wiped the stored `webhookUrl`/`apiKey`/`routingKey`/`botToken`/`password`, after which the connector
> failed all delivery. PATCH now **merges** the incoming config onto the existing row instead of replacing it. tsc +
> security gate green (+1 invariant). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.237.0) — Round 123: Go processor misrouted web logs to the firewall parser + dropped top-severity
> levels:** two verified full-audit findings in the Go log-processor
> (`go-processor/internal/parser/parser.go`). **(1) HIGH: web/proxy access logs whose request path contained the word
> `iptables` or `nftables` were parsed as firewall logs.** `reIPTables` matches those bare words *anywhere* in a line
> and was dispatched before the web-log parser, so a line like `203.0.113.9 - alice [...] "GET /docs/iptables
> HTTP/1.1" 500 ...` decoded as `parser=iptables` with the client IP, user, HTTP method, and status all dropped and a
> 500 mislabeled `info`. `reWebLog` is strongly anchored (`^IP ident user [date] "request" NNN bytes`), so it's now
> dispatched first — no genuine firewall log matches it, and the shadowing is gone. **(2) HIGH: `normalizeLevel`
> under-leveled the most critical structured events.** Its error case listed `emerg` but omitted the full-word
> `emergency` plus `alert` and `panic`, so `{"level":"alert",…}` / `panic` / `emergency` fell through to the default
> and were stored as `info` — inconsistent with the sibling `inferLevel` (maps `alert`) and `priToLevel` (maps
> syslog `alert`/`emerg` → error). Those textual levels now map to `error`. go vet/test/build + tsc + security gate
> green (+1 invariant). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.236.0) — Round 122: credential-abuse detector's baseline was ~144× too coarse + Anthropic inference ran
> hot:** two verified full-audit findings. **(1) HIGH: `detectUnusualCredentialUse` (T1078) silently missed moderate
> credential-abuse bursts.** The detector (`server/uebaEngine.ts`) counts distinct auth source IPs for a user within the
> 10-minute analysis window, but scored that against a **per-DAY** baseline (`distinctIpsPerHour`… was actually
> `distinctIpsPerDay`, mean ~5) — a time base ~144× longer than the observation. Its fire guard
> `ips.size > baseline.mean` therefore needed ~8–15+ distinct IPs *in a single 10-min window* before it could ever
> trip, so distributed credential stuffing from 5 fresh IPs in ten minutes read as normal. It now builds and scores
> against a per-**hour** distinct-IP baseline (compared unscaled, since distinct counts don't rescale linearly — the
> same approach the sibling remote-access detector uses), putting observation and baseline on comparable time bases.
> **(2) HIGH: the Anthropic inference path silently dropped the caller's `temperature`.** `invokeOnce` and
> `chatWithModel` (`server/aiModelProvider.ts`) built the Anthropic `messages.create` call with no `temperature`
> field, so callers requesting deterministic output (BLADE triage at 0.1, detector tuning at 0, incident narratives at
> 0.2) got the Anthropic API default of **1.0** whenever the tenant's assigned model was Anthropic — higher-variance
> verdicts and a materially higher malformed-JSON rate that drops a triage to a null verdict (losing the offense's
> `aiBlock` enrichment). The OpenAI branch passed it correctly; both Anthropic branches now do too. tsc + security gate
> green (+2 invariants). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.235.0) — Round 121: SLA dashboard permanently red + two client contract-drift bugs:** three verified
> full-audit findings. **(1) HIGH: the SLA compliance dashboard read 0% compliant / 100% breached for every tenant.**
> `GET /siem/sla-metrics` (`server/routes/productionSiem.ts`, feeding `sla-config.tsx`) derived all compliance from the
> `alerts.slaResponseMet` / `slaResolutionMet` boolean columns — but a repo-wide grep confirms those columns are
> *declared in the schema and read here, and never written by any code path*, so they're always NULL/false. Result:
> every severity showed 0% ack/resolve compliance and `breached = total − 0` → 100% breached, even for alerts
> acknowledged and resolved well within SLA. Compliance is now computed from the `acknowledgedAt`/`resolvedAt`
> timestamps vs `createdAt` against per-severity thresholds (mirroring the working sibling `/alerts/sla/metrics`), and
> "breached" now counts genuinely-overdue alerts (resolved late OR still open past deadline), not in-window open ones.
> **(2) HIGH: the network-hierarchy asset form wrote a status vocabulary the page can't read.** The form defaulted to
> `"unknown"` and offered `online`/`offline`/`unknown`, but `getStatusColor` and the "Online Assets" count/filter key
> on the schema set `active`/`inactive`/`maintenance`/`decommissioned` — so a saved asset was never counted as active or
> colored. The form now writes the schema vocabulary. **(3) HIGH: dashboard widgets showed stale data after a config
> edit.** `DashboardWidget`'s data query key omitted `configuration.limit/severity/timeRange` (the fields its request
> URL is built from), so editing a widget's filter re-rendered with the same key and React Query served the previous
> filter's cached data for up to 5 min — now those fields are in the key. Two UEBA/AI findings from this hunt
> (credential-use per-day-vs-window baseline, Anthropic temperature dropped) are queued for the next round. tsc +
> security gate green (+3 invariants). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.234.0) — Round 120: two more parsers hit by the recurring severity operator-precedence bug:** a verified
> full-audit finding closing out the `Number/mapSeverity(field || cond ? a : b)` class that already bit `parseAzureLog`
> and `parseCrowdStrikeFalconJson`. **HIGH ×2:** `parseF5AFMB205Json` and `parseRapid7NexposeJson`
> (`server/logParsers.ts`) both wrote `mapSeverity(obj.severity || <cond> ? … : …)` — because `===`/`>=` bind tighter
> than `||` and `||` tighter than `?:`, `obj.severity` was only a truthiness **gate** and its real value never reached
> `mapSeverity`. Every F5 AFM event with a severity string collapsed to `high`→`warn` (a critical/emergency downgraded,
> an info over-escalated); every Rapid7 Nexpose event with a severity string was forced to `error`/the HIGH lane
> regardless of its true value or a low `risk_score`. Both now parenthesize the fallback so `obj.severity`'s value
> flows into `mapSeverity` (matching the correct sibling parser). A repo-wide sweep confirms these were the last two
> instances of this class. UEBA/AI, compliance, and client lanes still in progress. tsc + security gate green (+1
> invariant). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.233.0) — Round 119: auto-stitched offenses never got an AI incident narrative:** a verified full-audit
> finding. **HIGH:** the alert-stitching engine (`server/alertStitchingEngine.ts`) — the **primary automated offense
> generator** — was the only offense-creation site that did not enqueue the AI incident narrative for new high/critical
> offenses. Every other creator does (REST `POST /api/offenses`, the threat-detection loop, correlation + AI-batch
> offenses in `realtimePipeline`, and BLADE in `uebaEngine`), but the stitching engine's new-offense branch triggered
> only causality analysis and skipped `enqueueNarrativeGeneration`, so the majority of real high/critical offenses (the
> auto-stitched ones) had a permanently empty "AI Incident Narrative" — missing on exactly the incidents that most need
> it. The narrative queue is bounded with drop-on-full, confirming this was a missed wiring, not a cost exclusion. The
> new-offense branch now enqueues the narrative under the same severity guard as causality. Deferred with documentation:
> a MEDIUM asymmetry where a single-alert offense's founding IOCs aren't enriched into `offense_artifacts` (they still
> surface in the narrative). Offense/case lifecycle, bulk paths, and state machines otherwise swept clean. tsc +
> security gate green (+1 invariant). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.232.0) — Round 118: two cluster singletons kept running after leader demotion (persistent split-brain):**
> two verified full-audit findings, both the same missing-stop-flag pattern. **HIGH ×2:** the attack-chain analyzer
> (`server/attackChainPredictor.ts`) and the breach-likelihood scheduler (`server/breachLikelihoodEngine.ts`) are
> cluster-singletons started under `onBecomeLeader` and stopped on demotion, and each `cycle()` self-reschedules with
> `setTimeout(cycle, …)` at the *end* of a multi-second, all-tenants-paginating async body. If a node lost leadership
> **while a cycle was in flight**, `stop*()` ran `clearTimeout` on an already-fired timer (a no-op) and the still-running
> cycle then re-armed a **fresh** timer *after* stop — so the demoted ex-leader kept analyzing attack chains (writing
> shared `attack_chains`) and recomputing breach scores + pushing `BREACH_LIKELIHOOD_UPDATE` WS broadcasts to every
> tenant every 5 min forever, racing the new leader with no self-heal (no further demotion event fires). Both now carry
> the module-scoped stop-flag guard (`if (analyzerStopped) return;` / `if (schedulerStopped) return;`) before the
> re-arm, exactly as `fleetMonitor`/`ingestQueueDrain`/`stagingFlusher` already do — they were the only two
> self-rescheduling singletons missing it. Deferred with documentation: a hot-tier ExQL `tail N` correctness bug (it
> behaves like `head N` and collapses the DB fetch for `accum`/streaming pipes) whose fix touches the `exqlEngine.ts`
> query-planner pool-routing owned by a parallel work-stream. WS/SSE, leader-election, and the other schedulers swept
> clean. tsc + security gate green (+1 invariant). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.231.0) — Round 117: CrowdStrike Falcon detections all mislabeled `error` (operator precedence):** a
> verified full-audit finding — the same operator-precedence class fixed earlier in the Azure parser, now in the
> CrowdStrike Falcon EDR parser. **HIGH:** `parseCrowdStrikeFalconJson` (`server/logParsers.ts`) computed
> `sev = Number(ev.Severity || ev.SeverityName === "Critical" ? 4 : … : 1)`, but `===` binds tighter than `||` and
> `||` tighter than `?:`, so `ev.Severity` was only a **truthiness gate** — any numeric `Severity` (which every
> `DetectionSummaryEvent` carries, scale 1–5) forced the ternary to `4`, and the `SeverityName` branches were dead.
> So `sev` was pinned to `4` → `level = "error"` for **every** Falcon detection, routing Low/Informational/Medium
> detections into the HIGH priority lane (with the message still printing the true `severity=Low` — a visible
> misroute). The numeric `Severity` value now flows into `sev` (`Number(ev.Severity) || (…SeverityName fallback…)`),
> so a Low detection maps to `warn`/`info` as intended. Cloud/EDR cursor, SSRF-pinning, and the other cloud parsers
> swept clean. tsc + security gate green (+1 invariant). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.230.0) — Round 116: 27 inert cloud detection rules + firewall-over-syslog dropped all firewall fields:**
> two verified full-audit findings. **(1) HIGH: 27 out-of-box correlation rules could never fire.** Each ANDed a
> `source contains "<VendorToken>"` guard (`server/outOfBoxRules.ts`) whose value no parser emits — 12 used
> `"CloudTrail"` (the CloudTrail parser emits `source = eventSource`, e.g. `signin.amazonaws.com`), 3 `"AzureAD"`
> (parser emits `azure-ad`), 4 `"GCP"` (parser emits the `serviceName`, e.g. `iam.googleapis.com`), 8 `"Kubernetes"`
> (parsers emit `kube-apiserver`/`k8s-audit`). Since conditions are AND-ed, the dead source guard made the whole rule
> permanently inert even when its message regex matched — e.g. **AWS root-account console login never raised its
> critical alert**. This is the same class already fixed in the parallel `cloudDetectionRules.ts`, but the DB self-heal
> is scoped to `rule_logic->>'type' = 'cloud'` and these copies carry no `type`, so they were never repaired. Tokens
> corrected to the parser-emitted values (`amazonaws.com`/`azure-ad`/`googleapis.com`); the Kubernetes guard is dropped
> (no single substring covers both k8s sources) so the specific message regex drives detection. **(2) HIGH: kernel
> firewall logs forwarded over syslog lost every firewall field.** UFW/iptables/nftables logs forwarded with an RFC3164
> `<PRI>`+header envelope matched the syslog3164 parser *before* the iptables parser in the Go processor's dispatch
> (`go-processor/internal/parser/parser.go`), so `[UFW BLOCK] IN=… SRC=… DPT=…` was stored as opaque syslog — SRC/DST/
> port/proto/action all dropped, and level derived from the syslog PRI (a blocked event mislabeled `info`).
> `parseSyslog3164` now delegates a netfilter-signature payload to `parseIPTables`, which recovers all fields and the
> verdict-based level even with the envelope present (empirically verified). Auth (fleet), SOAR, and rule-engine
> semantics otherwise swept clean. tsc + Go vet/test/build + security gate green (+2 invariants). See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.229.0) — Round 115: tenant admin could reach cross-tenant fleet infrastructure:** a verified full-audit
> finding. **HIGH:** `POST /api/fleet/nodes/:nodeId/ping` (`server/fleetRoutes.ts`) gated on an inline
> `["admin","superadmin"].includes(role)` check, so a **tenant-scoped `admin`** passed — but `cluster_nodes`/
> `node_metrics` are provider-operated ingest infrastructure spanning all tenants with no per-tenant column, and every
> sibling fleet route (`/overview`, `/history`, `/eps-trend`, `/alerts`, `/storage`) is gated on `requireSuperAdmin`
> exactly as the file's own header invariant mandates. A tenant admin could therefore `pollNode()` any node by id (an
> outbound poll) and read its freshly-sampled disk/EPS/logs metrics — acting on and leaking other tenants' fleet infra.
> The ping route now uses the same `requireSuperAdmin` middleware as its siblings. Deferred with documentation:
> `POST /api/system/cluster-update` gated at tenant-`admin` (the cluster twin of the already-noted `/api/system/update`
> — same product decision, its code comments frame `admin` as intended). SOAR/notification lane swept clean. tsc +
> security gate green (+1 invariant). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.228.0) — Round 114: federated alert search returned nothing + IPFIX enterprise fields corrupted flow
> records:** two verified full-audit findings. **(1) HIGH: federated ALERT search silently returned zero results for
> every query.** `queryLocalData`'s alerts branch (`server/federatedSearch.ts`) filtered `sql\`name ILIKE …\``, but the
> `alerts` table has `title`/`description` and **no `name` column** — so every alert query raised Postgres 42703
> ("column does not exist"), which the function-level `try/catch` swallowed and returned `[]`. Cross-instance alert
> search was completely dead. Now filters the real `title` column (matching the offenses branch's `description ILIKE`
> and the ioc branch's `value ILIKE`). **(2) HIGH: an IPFIX enterprise element could overwrite a standard flow field
> (e.g. the destination IP).** The NetFlow/IPFIX collector (`server/netflowCollector.ts`) masked the enterprise high
> bit off the element id (`0x8000|id → id`) before storing it in the record map, folding a vendor-private element into
> the IANA key space. An enterprise element whose 15-bit id overlaps a standard id the mapper reads (e.g. `0x800C → 12`
> = `destinationIPv4Address`) then overwrote that field — a demonstrated datagram decoded `dstIp = "1.2.3.4"` from
> vendor data instead of the true `0.0.0.0`; the same could corrupt srcIp/ports/bytes/protocol. The type is now stored
> verbatim (high bit preserved), so enterprise fields stay out of the mapper's read set while still reserving their
> stride width. Threat-intel and client-React lanes swept clean. tsc + security gate green (+2 invariants). See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.227.0) — LOW-tier audit cleanups (batch 2): Sigma OR re-collapse + agent shutdown in-flight batch:**
> the final two low-severity audit findings. **Sigma OR re-collapse —** when a top-level OR of same-field branches
> folds into a regex too long for the correlation engine's 500-char safe-regex cap, `orCollapseToRegex` falls back to
> an engine-level `contains_any`; its needle list was built with `conds.map(c => c.value)`, but a branch already
> collapsed to a `contains_any` carries a **JSON array of substrings** in `value` — so that whole array became one
> literal needle `["a","b",…]` that never matches, silently killing its members. It now flattens a nested
> `contains_any` back to its raw substrings. **Agent shutdown —** on SIGTERM the agent awaited `flushQueue()` (a
> no-op when a flush is already in progress) then spooled only the *remaining* `logQueue` — missing the in-flight
> batch a concurrent flush had spliced out and was holding in send-retry backoff during a delivery outage — then
> wrote the clean-exit marker and exited, killing the flush before it could spool. Now `sendWithRetry` fails fast
> when `shuttingDown` (no backoff), so a failed in-flight flush spools its own batch quickly, and shutdown waits a
> bounded 4s for the flush to clear before spooling the remainder and marking a clean exit. New tests
> (`sigma-contains-any-recollapse`, `agent-shutdown-inflight`). **This closes every actionable finding from the
> full-codebase audit.** See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.226.0) — Round 113: agent telemetry silently dropped + ingest EPS/eventsReceived double-count:** two
> verified full-audit findings on the ingest accounting path. **(1) HIGH: agent telemetry logs were silently dropped
> but reported accepted.** `POST /api/agents/logs` (`server/routes.ts`) enqueued telemetry-category events
> (file-integrity, compliance-SCA, asset-inventory, performance, endpoint-security) via `batchLogWriter.enqueue(...)`
> but ignored its return value and did `accepted++` unconditionally. `enqueue()` returns `false` when the lane is
> saturated and the durable spool is off (the default) — the event is dropped and `totalDropped` bumped. So the agent
> received a `201` marking dropped compliance/FIM/SCA evidence as persisted and never retried — silent loss of exactly
> the telemetry that is gate-bypassed as "always persisted." Every sibling path (HTTP `/ingest`, gated agent, OTLP)
> already honors the boolean; this one now does too (`if (enqueue(...)) accepted++; else dropped++`). **(2) per-source
> `eventsReceived`/EPS inflated ~2× for beats/kafka/file_watch/agent sources.** The `/api/siem/log-sources/:id/ingest`
> endpoint counts `eventsReceived` per-source at ingest for any type, but the batch-writer flush *also* re-counted
> every source type except `webhook`/`cloud_api` — so beats/kafka/file_watch/agent were counted twice and fanned across
> sibling sources of the type. The flush now treats the concrete `/ingest` source-type keys as self-counted
> (liveness-only), while preserving the per-source-type split for the fan-out keys (`direct_api`/`syslog`) so their
> legitimate counts survive (a blanket exclude would have zeroed `direct_api`'s agent count). Client-React and (last
> round) storage/UEBA lanes swept clean. tsc + security gate green (+2 invariants). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.225.0) — LOW-tier audit cleanups (batch 1): bounded AI client cache · bcc'd report recipients · dead
> trend UI removed:** three low-severity findings from the full-codebase audit. **AI SDK-client cache —** the
> OpenAI/Anthropic client caches (`aiModelProvider.ts`) only ever overwrote a recurring key and never deleted expired
> entries, so they grew without bound under many models / rotating API keys; a new `pruneClientCache` reaps expired
> entries and enforces a hard 500-entry cap (oldest-first) on each insert. **Scheduled-report email —**
> `sendScheduledReportEmail` passed the whole recipient array as `to`, exposing the entire distribution list to every
> recipient (and one tenant's recipients to another); a >1-recipient list is now hidden in `bcc` behind a neutral
> visible To, mirroring the maintenance-alert path. **Ops-dashboard trend —** the summary-card `trend` was a
> hard-coded `"+0%"` the client only rendered for up/down, so the indicator was permanently dead; the field is
> removed on both sides (no fake 0% shipped). New test (`audit-low-batch1`, 10 assertions). tsc + security gate 299
> green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.224.0) — Integration test (DB-optional) for reference-set tenant isolation:** no product-code change —
> adds runtime coverage that drives the **real** storage methods against a live database, confirming the reference-set
> tenant-scoping fix (2.155.0) end-to-end. The new `tests/reference-set-tenant-isolation.test.ts` (8 assertions) seeds
> two tenants' reference sets and drives `getReferenceSet`/`updateReferenceSet`/`deleteReferenceSet` with a tenant-B
> scope against tenant-A's id, asserting tenant B cannot read, update, or delete tenant A's set (while same-tenant and
> privileged no-tenant callers still work, and tenant B's own set is untouched). DB-optional — **skips** cleanly if
> `DATABASE_URL`/schema is absent, so it is safe in a DB-less runner and runs fully in an integration environment.
> Verified against a freshly-provisioned Postgres: 8/8 pass; tsc green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.223.0) — Round 112: SOAR create_ticket persisted every P1 at "high" + Ori GPU cost cap was dead:**
> two verified full-audit findings. **(1) HIGH: every SOAR-created offense was persisted at severity `"high"`,
> even declared-critical incidents.** The `create_ticket` executor (`server/soarEngine.ts`) read only
> `config.severity`/`config.description`, but all 46 out-of-box `create_ticket` steps author `priority` (e.g.
> `priority: "critical"`) and a forensic `body` — never `severity`/`description`. So `config.severity` was `undefined`,
> clamped to the default `"high"`, and the authored `body` (hashes, C2 IPs, host counts) was dropped for the generic
> "Auto-created…" text. A critical malware ticket therefore under-ranked in every `?severity=` filter and scored its
> SmartScore with the 0.75 weight instead of 1.0. The executor now accepts the authored aliases
> (`severity ?? priority`, `description || body`) — the same authoring-vs-read drift already reconciled for
> `block_ip`/`api_call`/`run_script` (`target`) and `send_notification` (`subject`/`template`) — plus the `wait`
> (`seconds`) and `send_notification` (`channel`) aliases. **(2) HIGH: the Ori GPU monthly cost cap never fired and
> paused instances billed forever.** `deployInstance` gated on `config.currentMonthlySpend` — a column set to `0` at
> configure time and never incremented, so the guard was always `0 >= limit` (false) and instances deployed without
> bound. And `calculateUptimeHours` returned 0 only for `"stopped"`, so a **paused** instance kept accruing wall-clock
> cost (contradicting pause's "save costs" purpose) and `currentMonth` was really lifetime-since-deployment spend. The
> cap now gates on live current-month spend; billing counts running-only, clamped to the current calendar month.
> Storage and UEBA/BLADE/AI lanes swept clean this round. tsc + security gate green (+2 invariants). See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.222.0) — Dynamic runtime regression for the polynomial ReDoS family:** no product-code change —
> complements `tests/custom-parser-redos.test.ts` (exponential nested-quantifier patterns like `(a+)+$`) with the
> *polynomial* class `.*a.*a.*b` — the exact family the correlation-rule ReDoS fix (2.167.0) closed by applying
> `isSafeRegex` to both `conditions` and `ruleLogic.conditions`. The new `tests/redos-polynomial-dynamic.test.ts`
> (11 assertions) asserts `isSafeRegex` **rejects** the polynomial family (`.*a.*a.*b`, `.*a.*a.*a.*b`, `.+a.+a.+b`)
> before it can compile onto the ingest hot path while still **allowing** legitimate low-degree/bounded patterns, and
> **empirically demonstrates** the DoS — an unguarded degree-3 regex backtracks ~×16 when the input doubles (n=80→160)
> vs ×2 for linear, confirming the super-linear O(n^k) hang the guard prevents (minutes at the 4096-char ingest cap).
> Self-contained (no live DB). New test passes 11/11; gate + smoke (13,882) + tsc unchanged/green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.221.0) — Dynamic runtime regression coverage for the connect-time SSRF guard:** no product-code change —
> this promotes the ad-hoc end-to-end validation of the SSRF fixes (federated search, webhook/notification delivery,
> MISP, cloud pollers, object store, SOAR `api_call`, AI endpoints) into a permanent, self-contained runtime test.
> The prior `safeFetchJson` coverage was source-invariant only; the new `tests/ssrf-guard-dynamic.test.ts` (9 assertions)
> stands up **real** loopback servers and drives real requests: literal `127.0.0.1`/`169.254.169.254`/RFC1918 targets are
> blocked before any connect (and never reach the internal service); a **public hostname that resolves to loopback**
> (`localtest.me`→`127.0.0.1`) is rejected **at connect** by `guardedLookup` — the real DNS-rebinding defence, not a
> pre-flight check; a `302` to an internal target is returned **un-followed**; the body cap is enforced; and with the
> operator bypass on the same target succeeds (proving the guard, not the network, blocked the rest). Self-contained
> (no DB); the rebinding assertion skips gracefully if the runner can't resolve `localtest.me` to loopback. New test
> passes 9/9; security-regression (297) + smoke (13,882) + tsc unchanged/green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.220.0) — Round 111: inert phishing rule + per-tenant retention-assign targeting + role-label fix:**
> three verified full-audit findings. **(1) An out-of-box correlation rule could never fire.** "Phishing Link
> Clicked - Multiple Users" (`server/outOfBoxRules.ts`) gated on `category equals "phishing"`, but no log parser emits
> that category (web/proxy gateways emit `web`/`proxy`, email tools `email`) and conditions are AND-ed with no message
> fallback — so the rule was dead. The inert category condition is removed; the web/proxy "allow of a clicked link"
> message regex + `groupBy:url` + threshold 3 now drives detection. **(2) HIGH: per-tenant "Quick Assign Retention
> Policy" targeted the wrong tenant.** On the `/tenants` page, the assign mutation (`client/src/pages/tenants.tsx`)
> stripped the card's `tenant.id` and the server (`POST /api/retention-policies`) scoped the policy to the
> *requester's* context tenant — so a superadmin assigning from Tenant B's card created a policy for whatever tenant
> was selected in the top bar (or their own) while a "assigned to Tenant B" toast falsely claimed success and Tenant B
> stayed "No Policy." The client now sends the target `tenantId` and the server honors it **only for a superadmin**
> (a per-tenant admin is pinned to their own tenant — no cross-tenant injection). **(3) Access-Control Users tab
> mislabeled roles.** `roles.tsx` rendered every non-`admin` role as "Analyst," so `viewer`/`content_developer`/
> `superadmin` all showed as "Analyst" on the very page used to audit access; it now labels the full role set (mirroring
> `users.tsx`). Two findings deferred with documentation (inert physical/logical "Badge Access" rule whose message
> regex is itself aspirational; install-wide `/api/system/update` gated at tenant-admin vs superadmin). tsc + security
> gate green (+3 invariants). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.219.0) — Round 110: AWS ALB access-log parser read status/request from the wrong columns:** a verified
> full-audit finding. `parseAWSELB` (`server/logParsers.ts`) read the HTTP status from `fields[7]` and the request from
> `fields[11]`, but in the ALB access-log positional layout `[7]` is `response_processing_time` (a float) and `[11]` is
> `sent_bytes` — `elb_status_code` is `[8]` and the request is the quoted `"METHOD url proto"` at `[12..]`. So
> `parseInt("0.000") || 200` pinned the parsed status to **200** for every ALB line, and the request became the byte
> count: every ALB 4xx/5xx was mis-severitied as `info`/`allow` (dropping it out of alerting), and the message's
> method/URL were garbage. The parser now reads `elb_status_code` from `fields[8]` and extracts the request from the
> quoted uppercase-method field (so a 503 → `error`/`deny` with the real `GET /login`). New security-regression
> invariant (#223). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.218.0) — MEDIUM: AI inference now pins the connect IP for custom endpoints (DNS-rebind TOCTOU):** a
> tenant-configured custom AI endpoint passes a store-time public-DNS check, but the OpenAI/Anthropic SDKs' native
> fetch re-resolves the hostname at connect — so a name that validated public could rebind to an internal/metadata IP
> before an inference call dials it (the store-time check is a one-time snapshot; the connect-time pin used on every
> other outbound surface wasn't applied here). New `guardedFetch` (a Fetch-API-compatible function built on Node
> http/https with `{ lookup: guardedLookup }`) makes the **connected IP the validated IP** — rejecting a
> private/metadata resolution — while keeping Host/SNI as the hostname (cert validation unchanged); it streams (SSE
> works) and never follows redirects. Only tenant-configured **non-local** custom endpoints route through it
> (`shouldPinEndpoint`); the default cloud providers (not attacker-controlled) and local runtimes (loopback by
> design) keep the SDK's native fetch, so the common paths are unchanged. New behavioral test (`ai-inference-ssrf-pin`,
> 17 assertions) — including a deterministic proof that the OpenAI SDK v5 invokes the custom fetch and parses its
> `Response`. This closes the last open item from the full-codebase audit. tsc + security gate 290 green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.217.0) — Round 109: ingest-node EPS overstated ~30× + Azure severity collapsed to "warn":** two
> verified full-audit findings. **(1) HIGH: every Azure Activity/Diagnostic event was stored as `warn`.**
> `parseAzureLog` (`server/logParsers.ts`) built `level` as
> `normalizeLevel(obj.level || resultType==="Failure" || … ? "warn" : "info")` — but `===` binds tighter than `||`
> and `||` tighter than `?:`, so `obj.level` was only a **truthiness gate** and `normalizeLevel` never received the
> real Azure severity. Azure Activity entries always carry a `level` string ("Critical"/"Error"/"Informational"/…), so
> the condition was always truthy → every event collapsed to `warn`: a Critical VM/Key-Vault **delete** was downgraded
> out of the HIGH priority lane, and benign Informational events were inflated. The parens are now placed so `obj.level`
> flows **into** `normalizeLevel` (Critical→error, Informational→info), with the result-based value only as a fallback.
> **(2) ingest-node fleet EPS reported ~30× too high.** The ingest forwarder's 30-second heartbeat
> (`server/ingestForwarder.ts`) sent `epsCurrent: currentEpsCounter` — the raw event count accumulated over the ~30s
> window — as an events-per-**second** figure, with no division by the window. The manager stored it verbatim and
> `SUM(eps_current)` inflated the fleet "Total EPS" ~30×. It now divides the counter by the real elapsed seconds since
> the last reset. tsc + security gate green (+2 invariants: #221, #222). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.216.0) — Round 108: scheduled saved-search "Every 6 hours" preset never ran (cron parser gap):** a
> verified full-audit finding. The Saved Searches UI offers a schedule preset "Every 6 hours" → `0 */6 * * *`, but
> `parseCronMinutes` (`server/savedSearches.ts`) only recognized `*/N` in the **minute** field. An interval on the
> **hour** field (`0 */6 * * *`) matched no branch — not the minute-interval case (minute is `0`, not `*/N`), not
> hourly (`hour !== "*"`), not daily/weekly (`hour` isn't all-digits) — so it returned `null`, and the scheduler's
> `if (!intervalMinutes) continue;` skipped the search on **every** cycle, forever. A user's enabled search created via
> the platform's own preset showed its schedule badge but never executed (only a manual Run worked). `parseCronMinutes`
> now parses a fixed-minute + `*/H` hour into `H*60` minutes, so `0 */6 * * *` → 360. New security-regression invariant
> (#220). tsc + security gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.215.0) — LOW: rate-limit loopback exemption disabled brute-force throttling behind a same-host proxy:**
> the auth/API limiters exempt a loopback TCP peer so genuinely-local clients (CI, health checks, monitoring hitting
> `127.0.0.1:PORT` directly) aren't throttled. But on a bare-metal install where nginx runs on the **same host** and
> does `proxy_pass http://127.0.0.1:PORT`, every proxied request also has a loopback peer — so the exemption silently
> disabled the 5-attempt/15-min login lockout and all `/api` throttling for external traffic (the per-account lockout
> still applied; the network-level brute-force / credential-stuffing guard did not). The shipped Docker deploy
> proxies to a container IP, not loopback, so it was never affected. The exemption is now gated on **loopback peer
> AND no forwarding header** (`isLocalRateLimitExempt`) — a same-host proxy forwards the client in `X-Forwarded-For`
> while a direct local client sends neither; the peer is still read from the real socket, so `X-Forwarded-For:
> 127.0.0.1` spoofing still can't grant exemption. New behavioral test (`rate-limit-loopback-exempt`, 11 assertions).
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.214.0) — Round 107: two UEBA baseline scale/population bugs + offense-artifact tenant + MITRE
> coverage labels:** four verified full-audit findings. **(1) HIGH: brute-force severity bump fired
> unconditionally.** `detectBruteForce` z-scored the current 10-min-window failure rate against a **per-day**
> `failedAuthRate` baseline (`server/uebaEngine.ts`); a daily rate averages a burst into a full day of normal auth, so
> the mean/stddev were tiny and z was always ≫ the 4σ threshold — every 10-failure "medium" event was bumped to
> "high", spawning a spurious alert + BLADE offense and nullifying the count-based tiering. The baseline is now built
> **per hour** (matching the detector's window, like the sibling `errorRate` baseline). **(2) `dns_volume_spike` false-fired.**
> The `dnsQueriesPerHour` baseline counted only strictly-tagged DNS (`category/protocol==="dns"`), but the detector's
> volume numerator also counts message-matched DNS — a broader population z-scored against a narrower baseline →
> persistent z inflation → recurring false T1071.004 anomalies. The baseline now uses the same predicate as the
> numerator. **(3) HIGH: user-added offense artifacts were created with `tenantId=NULL`** (`POST /api/offense-artifacts`
> omitted it), so the tenant-scoped delete/list queries never matched them: the artifact was **undeletable** (DELETE
> no-op'd but still decremented `artifact_count` → counter drift) and **invisible** in every tenant-wide artifact view,
> entity profile, and cross-case link. The POST now stamps `tenantId` from the parent offense, `deleteOffenseArtifact`
> also matches NULL-tenant rows, and the count decrement is gated on an actual row removal. **(4) MITRE coverage report
> labels were `undefined`.** `/mitre/coverage` selected only `id`+`tacticIds` but mapped `uncoveredTechniques` from
> `t.name` (never selected) and `t.tactics` (not a column), so every uncovered technique serialized as
> `{ name: undefined, tactics: undefined }`; it now selects `name`+`tacticNames` and labels from the real columns.
> tsc + security gate 290 green (+4 invariants). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.213.0) — MEDIUM: Security dashboard rendered 3 panels as placeholders (field-name drift):**
> `GET /api/security/dashboard-summary` returned raw DB rows, but the page read field names the rows don't carry —
> Recent Critical Events read `type`/`message`/`timestamp` (rows have `eventType`/`description`/`createdAt`),
> Suspicious Logins read `username`/`reason`/`timestamp` (rows have `email`/`failureReason`/`createdAt`), and the
> Event Breakdown bar chart keyed its X-axis on `type` (summary rows use `eventType`). Every field was a wrong name,
> so the client's fallbacks fired and all three panels showed placeholder text ("Critical Event" / "No details
> available" / "N/A") and blank chart labels even with real data. The route now maps each row to the client contract
> via three pure, exported helpers (`mapCriticalEvent`/`mapSuspiciousLogin`/`mapEventSummaryRow`) — `eventType→type`,
> `description→message`, `createdAt→timestamp`, `email→username`, `failureReason`/joined-`suspiciousReasons`→`reason`;
> the client is unchanged. New behavioral test (`security-dashboard-mapping`, 14 assertions). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.212.0) — MEDIUM: cryptominer "suspicious path" detection was dead on macOS + Windows:** the endpoint
> agent's cryptojacking rule #2 — sustained high CPU from a suspicious executable path (the fileless / dropped-miner
> case, T1496) — checks `proc.exe`, but `proc.exe` was resolved **only on Linux**, so it was always `null` (and the
> rule always dead) on macOS and Windows. A renamed, flag-stripped miner running from `/tmp` or `%TEMP%` was caught
> on Linux but missed on the other two platforms; the signature branch still worked everywhere. The agent now
> resolves the exe path for a sustained-high-CPU candidate on **every** platform (only for candidates, so a busy host
> isn't hammered): macOS reuses the `ps command=` path already in hand (no extra exec), Windows does a targeted
> `Get-Process -Id <pid>` lookup, and `isSuspiciousExePath` learned the Windows staging dirs (`\Temp\`,
> `\Users\Public\`) while keeping Program Files / System32 benign. Extended `agent-cryptomine.test.ts` (161
> assertions) and — like `agent-kmod` — **registered it in CI**, where it had never been wired. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.211.0) — Round 106: SOAR "On Success: stop" was silently ignored (destructive steps ran anyway):**
> a verified full-audit finding. The visual playbook builder's "On Success" dropdown only ever emits
> `continue`/`stop`/`skip_next` (`soar-playbooks.tsx`), but the engine's success-path handler
> (`server/soarEngine.ts`) checked only the schema token `"end"` for a halt. A builder-authored `"stop"` — the token an
> analyst picks to halt a run after a triage step, *before* the destructive containment steps — matched no branch and
> fell through to `"continue"`, so `block_ip`/`isolate_host`/`disable_user` executed unconditionally despite the
> operator gating them off. This is exactly the scenario the existing "On Success: End" guard was written for, but the
> fix wired the token `"end"` while the UI only emits `"stop"`. The engine now treats `"stop"` as a synonym for `"end"`
> (halt with `completed`), mirroring the failure path where `onFailure="stop"` already halts. New security-regression
> invariant (#215). tsc + security gate green. (A second finding — builder-authored `send_notification` steps carry
> only `recipient`+`message` but the executor requires a `webhookUrl`, so they always fail/halt — is documented as a
> deferred product decision: the executor has no email/in-app delivery path, so the correct fix is to either wire an
> internal notification sink or surface `channelType`/`webhookUrl` in the editor.) See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.210.0) — MEDIUM: data-export webhook secret + Splunk HEC token now encrypted at rest:** the
> `data_export_webhooks.secret` (HMAC signing key) and `data_export_hec.hec_token` (a live Splunk ingest token) were
> stored in **cleartext**, unlike every other stored credential (bucket creds are `encryptField`'d, API keys hashed).
> The GET routes already omit them from responses — so the code knows they're sensitive — yet any DB-read exposure (a
> backup, read replica, snapshot, or SQLi elsewhere) handed out live tokens and a forgeable `X-ExSIEM-Signature`
> webhook secret; the "secure" backup didn't mark these columns sensitive either, so even it wrote them plaintext.
> Both are now `encryptField`'d (AES-256-GCM) on every write (webhook INSERT + UPDATE, HEC upsert) and decrypted on
> read via a helper that tolerates legacy plaintext rows (`isEncrypted ? decryptField : passthrough`) — closing the
> backup exposure transitively (the column now holds ciphertext). New test (`data-export-secret-encryption`) with a
> real AES-256-GCM round-trip + write-encrypts/read-decrypts invariants. tsc + security gate 285 green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.209.0) — Round 105: correlation in/not_in detection blackout + three client cold-load defects:** four
> verified full-audit findings. **(1) HIGH: `in`/`not_in` threshold correlation rules never fired (silent detection
> blackout).** `firstConditionCountClause` (`server/realtimePipeline.ts`) built `= ANY(${parts})` from a JS array, but
> Drizzle expands an interpolated array as a parenthesized *parameter list* — `ANY(($1,$2,$3))`, a row expression, not
> an array — so Postgres rejected the window-count UPDATE with "op ANY/ALL (array) requires array on right side". The
> error was swallowed upstream, the count stayed 0, and any rule whose **first** condition used `in`/`not_in` on a
> string column with `threshold > 1` never persisted an alert. Now builds `ANY(ARRAY[$1,$2,…]::text[])` (per-element
> params, no manual PG-literal escaping) — matching the file's own `contains_any` and every other `= ANY` callsite. **(2)
> operations-dashboard skeleton dismissed early.** `isLoading = summaryLoading && healthLoading` flipped false when the
> faster of two independent queries resolved, flashing "System Issues Detected" with 0% CPU/uptime until health arrived;
> now `||`. **(3) observability AI-budget bar overflowed.** The token-usage `<Progress>` used the server's *uncapped*
> `usagePercent` (e.g. 150) unclamped while every sibling bar uses `Math.min(100, …)`; now clamped + NaN-guarded. **(4)
> dashboard "environment is secure" flash.** The severity / threat-feed / system-overview cards computed their empty
> state from an `undefined` first-fetch (`total=0`) and rendered "No threats detected" under a Live badge; they now take
> a `loading` prop and show a spinner during the first fetch. tsc + security gate 285 green (+4 invariants). See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.208.0) — MEDIUM: endpoint agent lost memory-pressure spill failures silently:** the agent's
> `pushToQueue` bounds memory during a burst by splicing the oldest batch off the live queue and journaling it to
> the durable disk spool — but it **ignored `spoolFailedBatch`'s return value**. That helper returns `false` when the
> disk append itself throws (disk full / read-only FS), so on a spool disk error the spliced-out batch vanished with
> **no `totalDropped` increment and no `spool-drop` meta event** — invisible loss on the very path the spool exists
> to protect, and inconsistent with the flush-path caller that honors the same return. It now captures the batch and,
> when the spool append fails, counts `batch.length` into `stats.totalDropped` (the queue is over its memory cap so
> it can't be handed back; a disk-cap partial drop is already counted inside `spoolFailedBatch`). New source-invariant
> test (`agent-queue-drop-count`). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.207.0) — MEDIUM: Ollama auto-discovery wrote platform-wide models from a per-tenant admin route:**
> `POST /ai/ollama-discover` is a per-tenant admin route, but its discovery (`autoDiscoverAndRegisterOllama`)
> inserted `ai_models` rows with a **null `tenantId`** — platform-wide, visible to *every* tenant via the
> `isNull(tenantId)` union — and set the "best" discovered model to priority 1 across **all** tenants' rows of that
> name. So one tenant's admin silently mutated the AI-model config every other tenant sees (the exact scoping the
> sibling `localAiDiscovery` path already enforces). The requesting `tenantId` is now threaded end-to-end (route →
> `handleOllamaDiscovery` → `autoDiscoverAndRegisterOllama`) and all three DB operations — the already-registered
> existence check, the insert (rows now carry `tenantId`), and the best-model priority bump — are scoped to it; the
> route gained `enforceTenantIsolation`. New source-invariant test (`ollama-discovery-tenant-scope`). tsc + security
> gate 281 green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.206.0) — MEDIUM: two platform-key AI callsites bypassed the tenant token budget:** the DB-backed AI
> budget gates spend by checking `isOverBudget` before a model call and `recordUsage` after — but the executive
> security brief (`routes.ts`, claude-haiku) and the scheduled-report narrative (`reportGenerator.ts`, claude-opus)
> instantiated the platform Anthropic key and called `messages.create` directly, so a tenant already past its
> monthly cap kept incurring live API cost that was never counted. Both now check `isOverBudget(tenantId)` first
> (falling back to the deterministic template narrative when over budget) and record the tokens consumed from the
> response usage (else an estimate) — the same discipline every other AI path uses. `generateNarrative` gained the
> `tenantId` it needed, threaded from `generateReport`. New source-invariant test (`ai-budget-gating`, 8
> assertions). tsc + security gate 279 green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.205.0) — Round 104: API-key data-export scope confinement + Go firewall-verdict fidelity:** two
> verified full-audit findings. **(1) `/api/data-export` was outside the API-key write-scope map (event-exfil path).**
> The data-export webhook / Splunk-HEC routes (`server/dataExportRoutes.ts`) are admin-role-gated but carry no inline
> `requireScope`, and `/api/data-export` was absent from `WRITE_PATH_RULES` — so an admin-minted key scoped strictly to
> `write:logs` fell through to the coarse "holds any write scope" floor and could `POST` an attacker-owned webhook that
> streams every alert/offense/log/ioc/audit event out (plus stored HEC secrets), despite holding only a push-logs
> scope. The prefix now maps to `manage:config`, matching the existing notification/connector/storage rule for the same
> outbound-forwarding-with-stored-secrets class. **(2) iptables/UFW REJECT and ALLOW verdicts mis-normalized.** The Go
> parser's `parseIPTables` recognized only `BLOCK`/`DROP`→blocked and `ACCEPT`→allowed, so an iptables `-j REJECT`
> verdict and UFW's own `[UFW ALLOW]` log prefix both fell to `action="unknown"` (REJECT also to `level="info"`),
> under-alerting a blocked firewall denial. The verdict detector now covers REJECT/DENY (blocked) and ALLOW/PERMIT
> (allowed), and `actionFromKV` (CEF/LEEF) maps `reject`→blocked so both paths normalize identically. tsc + Go vet/test/
> build + security gate 280 green (+2 invariants). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.204.0) — HIGH: Windows BYOVD driver-load detection was blind (Stopped→Running never fired):** a
> full-audit finding in the endpoint agent's kernel-module monitor. `driverquery` lists **both** Running and Stopped
> kernel drivers, and the collector baselined *all* of them (the computed running state was discarded via `void
> running`) while the diff keys on driver name. So the classic BYOVD sequence — register a vulnerable driver's
> service (it appears **Stopped**, and got baselined), then **start** it (State→Running = loaded into kernel memory)
> — produced **no `loaded` event and no unsigned/BYOVD escalation**, because the name was already in the baseline.
> The collector now baselines only **Running** drivers (normalizing Windows to Linux `/proc/modules` semantics,
> which lists only loaded modules), so a Stopped→Running transition surfaces as a new load mapped to T1547.006; a
> driver with an absent State column is still kept (best-effort). Also **registered `tests/agent-kmod.test.ts` in
> CI** — the 175-assertion suite existed but was never wired into the workflow, so the module was untested in CI;
> added the BYOVD Stopped→Running lifecycle assertions. tsc + security gate 279 green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.203.0) — HIGH: AI-model endpoint SSRF read-oracle closed (modelType could bypass the DNS guard):** a
> full-audit finding. Creating / patching / testing an AI model ran two SSRF checks on the endpoint — a literal one
> (`isAllowedFetchUrl`, blocks private-IP *literals*) and a DNS-resolving one (`isPublicFetchUrlSafe`, catches a
> *hostname* that resolves to an internal/metadata IP). The resolving check was gated on
> `!LOCAL_AI_MODEL_TYPES.has(modelType)` — but `modelType` comes from the request body, so a tenant admin declaring
> `modelType:"ollama"` with an endpoint hostname that resolves to `169.254.169.254` skipped the only check that
> resolves DNS; `POST /api/ai-models/:id/test` then returned the internal service's status and 200 JSON body — an
> SSRF read-oracle crossing the tenant→infrastructure boundary. The DNS-resolving re-check is now gated on the
> endpoint being a **loopback literal** (`isLoopbackEndpoint`) rather than the declared `modelType`, at all three
> sites, so a hostname is always resolved and re-checked regardless of type; legitimate local runtimes on
> `127.x`/`localhost`/`::1` still pass, and the literal guard still blocks RFC1918/metadata literals. New
> source-invariant test (`ai-model-ssrf`) + a strengthened security-regression invariant. tsc + security gate 279
> green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.202.0) — Round 103: Go log-processor parser fidelity (6 field-extraction fixes):** the Go ingest
> parser (`go-processor/internal/parser/parser.go`) silently dropped or misrouted fields the TS reference and the
> ClickHouse schema expect. **(1) Generic netfilter/nftables firewall logs → raw parser.** The detector only matched
> the literal `UFW`/`iptables`/`IPTABLES` tokens, so a standard kernel LOG / nftables line (`IN=… OUT=… DPT=22 ACCEPT`)
> fell through to the raw parser, salvaging only the source IP; the gate now also matches the netfilter signature
> (`IN=…DPT=`) and `nftables`, recovering dst/proto/port/action. **(2) CEF lines with a non-numeric severity → raw.**
> The regex required `\d+` for severity, but CEF permits the strings `Low`/`Medium`/`High`/`Very-High` (Microsoft,
> Imperva, some Palo Alto) — those dumped the whole line to raw; severity is now captured as text and mapped via
> `cefSeverityToLevel`/`normalizeLevel`. **(3) `Port` was never populated** by any Go parser (the ClickHouse `port`
> column was always 0) — now set from `dpt`/`dstPort`/`DPT` for CEF/LEEF/iptables. **(4)** iptables level was hardcoded
> `warn` even for allowed traffic → now `info` unless blocked. **(5)** web-access `-` ident stored as a literal user →
> now empty. **(6)** `eventIDToLevel` gained an `error` tier for 1102 (audit-log-cleared) / 4649 (replay). Verified by
> table test; go vet/test/build + tsc + smoke (13,882) + security-regression (278) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.201.0) — HIGH / compliance: Cold→Frozen MOVES now, so purged data no longer physically survives:** a
> full-audit finding. When a tenant has a *separate* frozen bucket, `transitionColdToFrozen` copied the object from
> the cold bucket to the frozen bucket (same key) and repointed the reference row at frozen — but **never deleted the
> cold-bucket source**. Every purge / retention / GDPR byte-erasure path iterates `log_object_references` by the
> row's *current* bucket (now frozen), so the cold copy had no reference and no code path could reach it — a
> right-to-erasure or retention attestation was false. The transition now deletes the cold source (new
> `deleteFromBucket`) after the reference is repointed, with a `samePhysicalStore` guard. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.200.0) — Round 102: IOC list server-side filters + forensic-export delivery:** two verified
> client/server contract fixes. **`GET /api/iocs` silently ignored the `type`/`threatLevel` filters (`routes.ts`,
> `storage.ts`).** The IOC Management page sends those params and re-filters client-side, but `handleGetIocs` only read
> `search` — so for a tenant with >5000 IOCs, selecting a type/threat-level filter returned the first 5000 *unfiltered*
> rows and the client re-filter could only narrow what it received, so matches beyond the cap were silently missing from
> the table *and* the CSV export. `getIocEntries`/`searchIocEntries` now accept and apply the filters in SQL (before the
> row cap), the count query filters to match "showing N of M", and filtered requests bypass the unfiltered list cache.
> **Offense forensic-export button delivered nothing (`offense-detail.tsx`).** The server streams the report as
> `text/html`, but the client requested it via `apiJson`, which short-circuits any non-JSON response to `null` — so
> `data?.url` was always undefined, `window.open` never fired, and the `Content-Disposition: attachment` header is inert
> for a `fetch()`, so no download happened either: the entire forensic-export feature was dead from this page (silently,
> since `apiJson` doesn't throw on non-JSON). It now fetches the report as a blob and opens it. New gate invariants
> #206–207; tsc + smoke (13,882) + security-regression (277) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.199.0) — Round 101: Sigma import silently created wrong or permanently-dead rules (HIGH):** the Sigma
> condition parser (`sigmaImporter.ts`) splits the condition string on bare `or`/`and` with no respect for `(`/`)`
> grouping, and its `not`-stripper mishandles `1 of X` clauses — so several extremely common SigmaHQ idioms imported as
> **enabled** but wrong/inert rules, with no error surfaced. `( sel1 or sel2 ) and sel3` dropped the entire
> parenthesized clause (importing a rule that fires on `sel3` alone — a false-positive storm with the EventID gating
> gone); `selection and not ( f1 or f2 )` and the dominant `1 of selection_* and not 1 of filter_*` idiom resolved to
> **zero** conditions, which `compileRule` turns into `() => false` — an enabled rule that can never fire (a silent
> detection blackout). This violated the module's own fail-loud design (record unrepresentable conditions in `errors[]`
> rather than import a wrong rule). `parseDetection` now throws on any parenthesized condition, and on any condition
> that references selections yet resolves to zero flat conditions — the throw is caught per-rule by `importSigmaRules`
> into `errors[]` (and the `/sigma/preview` route now converts per-rule so one bad rule surfaces its error instead of
> 500ing the batch). Verified: parens / `1 of … not …` now fail loud; plain OR/AND still import. Distinct from the
> Round-73 value-list OR fix. New gate invariant #205; tsc + smoke (13,882) + sigma-contains-any (13) +
> security-regression (275) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.198.0) — Round 100: API-key scope bypass on productionSiem's `/api/siem-only` mounts (HIGH):**
> continuing the write-floor confinement hardening (Rounds 84/96), the per-key `WRITE_PATH_RULES` still missed the
> config/detection/AI resources that live **only** under the `/api/siem` mount (`productionSiem.ts`, mounted at
> `/api/siem` alone): `integrations` (connectors with stored SMTP/Slack/webhook secrets), `sla-configs`,
> `sigma`/`suppression-rules`/`data-fields`, `ai-task-assignments`/`ai-token-budget`/`ai-models`, and
> `compliance-reports`. None carries an inline `requireScope`, and none matched a rule prefix (the rules listed only the
> bare `/api/integrations`, `/api/sigma`, `/api/ai`, `/api/compliance` spellings) — so `keyAllowsWriteToPath` fell
> through to the coarse "holds any write scope" floor. Proof of inconsistency: the *same* connector table blocks a
> `write:ioc`-scoped key at `/api/integrations` (mapped → `manage:config`) but accepted it at `/api/siem/integrations`,
> where such a key could create a `custom_webhook` connector that exfiltrates alert/notification traffic, or delete all
> connectors (notification DoS). The `/api/siem` spellings are now added to the config/rules/AI/compliance rules.
> (Every route still carries its own `requireAdmin`/`requireContentDev`, so this is a least-privilege/scope bypass for an
> over-permissioned key, not role escalation.) New gate invariant #204; tsc + smoke (13,882) + security-regression (274)
> green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.197.0) — Round 99: dashboard & client contract fixes (dropped filter, missing tile, dead branch, stuck poll):**
> four verified client/server contract defects. **SOC "This Month" leaderboard silently showed all-time data
> (`socGamificationRoutes.ts`).** The `monthly` branch of `/api/soc-metrics/leaderboard` hard-coded
> `periodType = "all_time"` (and computed unused month boundaries), so toggling "This Month" returned the same rows as
> "All Time"; it now queries the requested period with an all-time fallback like daily/weekly. **Billing "Reports
> Generated" tile was permanently 0 (`missingRoutes.ts`).** `/api/billing/usage` never returned a `reportsGenerated`
> field the tile reads; it now counts reports from the last 30 days. **Network-baseline empty state was dead
> (`network-baseline.tsx`).** The friendly "No baseline data — needs recent activity" message was gated on
> `error.message.includes("404")`, but `apiJson` throws with no status prefix, so users saw the alarming "Failed to
> load" instead; now matches the server's actual 404 body. **Fleet-query polled a finished batch forever
> (`fleet-query.tsx`).** `activeBatchId` is never cleared, so a fixed 3s interval hammered the batch-detail endpoint
> (per-batch reads of up to 2000 child rows + all tenant agents) indefinitely on immutable data once the batch was
> terminal; the poll now stops at a terminal rollup status. New gate invariants #200–203; tsc + smoke (13,882) +
> security-regression (273) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.196.0) — CRITICAL zero-drop fix: a DB outage silently destroyed logs instead of spilling them:** a
> full-codebase audit found that the flagship zero-drop guarantee was defeated by its own last-resort insert tier.
> `createSecurityLogBatch` (every ingested log flows through it) has three tiers — COPY → unnest → **bisect** — where
> the bisect tier isolates a genuine poison row by halving a failing batch and dead-lettering the single offending
> row. But its catch caught **every** error and, at one row, dead-lettered it and returned a count — it never
> rethrew. So during a transient DB outage (failover, pool exhaustion) *every* insert threw a connection error, the
> recursion bisected the whole batch down to single rows and dead-lettered each one, and the function **resolved
> normally**. `batchLogWriter.flush` only spills to the durable disk spool / requeues inside its `catch` (it relies
> on a throw), so nothing spilled, the batch was counted as written, and the events were **lost** — at exactly the
> moment the spool exists to protect. The same silent swallow made spool **replay** ack-and-delete segments after a
> dead-lettered write (destroying already-durable data during a blip) and made graceful **shutdown** flush into the
> void before spilling. Fix: the unnest-fallback and bisect catches now **rethrow when the error is a
> connection/transport failure** (`isConnectionError`) — a DB-down error is not a per-row data problem, so it
> propagates and the writer's requeue + durable spill engage; genuine per-row constraint violations are still
> bisected and dead-lettered. One distinction restores live-ingest spill, ack-only-on-real-success replay, and
> shutdown-drain together. New DB-free behavioral test (`ingest-outage-spill`, 6 assertions — points the pools at a
> dead port and asserts the batch call *rejects* on both the live and idempotent-replay paths). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.195.0) — Round 98: Purple Team results-never-render + license-activation dead branch:** two verified
> client-contract fixes. **Purple Team per-scenario results never rendered / async runs stuck on "RUNNING"
> (`purple-team.tsx`).** The `GET /api/purple-team/runs` list endpoint intentionally returns run *summaries* without
> per-scenario `results`, but the scenario grid read `latestRun?.results` (from `runs[0]`), so every scenario showed
> the empty "not-run" state and coverage/recommendations stayed blank — results only appeared transiently on the
> fast-path 200. And a "Run All" returns **202 with no run object**, so `activeRun` became `null` and the poll
> condition (`activeRun?.status === "running"`) never armed, leaving the run stuck on RUNNING until a manual refresh.
> The grid now fetches the full run (with results) from `GET /runs/:id`, polling it while it's running; the list poll
> now watches `runs[0].status` so an async run auto-transitions on completion. **License activation showed a generic
> "422:" error instead of "Invalid key" (`licenseRoutes.ts`).** `apiRequest` throws on any non-2xx, so the server's
> `422` for a rejected key made the client's `data.valid === false` "Invalid key" branch dead code. A well-formed but
> rejected key now returns `200 {valid:false}` (a malformed request is still `400`), so the intended message renders.
> New gate invariants #198–199; tsc + smoke (13,882) + security-regression (269) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.194.0) — Round 97: UEBA exfil-volume detector was a connection-count clone:** BLADE's
> `detectUnusualOutboundVolume` (Exfiltration / T1048) *computed* an outbound byte volume but then scored the
> connection **count** against the `outboundConnsPerHour` baseline — a byte-for-byte duplicate of
> `detectConnectionSpike` (Discovery / T1135), differing only in z-threshold and label. Two consequences: (1) a chatty
> endpoint whose connection count spiked tripped **both** detectors for one behavior, and since both key on the same
> `entityId`, the endpoint was risk-charged **twice (+30)** and two separate BLADE offenses were raised for a single
> event; (2) the canonical exfil case — a few connections carrying a large payload — has a *low* connection count, so
> it scored below the connection baseline and **never fired**, exactly what a volume detector exists to catch. The
> detector now z-scores the data volume (message-length bytes) against a new dedicated `outboundBytesPerHour` baseline
> (built symmetrically alongside `outboundConnsPerHour` in the endpoint baseline builder), so it detects
> high-volume/low-connection exfil and no longer double-charges connection spikes. `blade-detectors.test.ts` updated to
> assert the volume path (5 × 2 KB transfers). New gate invariant #197; tsc + smoke (13,882) + security-regression
> (267) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.193.0) — Round 96: two API-key scope-confinement bypasses (HIGH):** the per-key write-floor
> (`apiKeyService.ts`) governs restricted (explicit-scope) API keys. **`/api/mobile/*` mutations were unmapped.**
> `mobileRoutes` carries `isAuthenticated + requireAnalyst` but no inline `requireScope`, and `WRITE_PATH_RULES` had no
> `/api/mobile` prefixes — so `keyAllowsWriteToPath` fell through to the coarse "holds any write scope" floor. A key
> scoped strictly `write:logs` could `PATCH /api/mobile/offenses/:id/status` (reopen/close offenses), `PATCH
> /api/mobile/alerts/:id/acknowledge`, and **`POST /api/mobile/playbooks/:id/execute` (trigger SOAR playbooks)** — none
> of which its scopes granted. The mobile spellings are now added to the offense/alert/SOAR rules. **`use:ai`/`manage:ai`
> over-granted alert/offense mutations.** Those two AI scopes were listed in the *base* `scopes` of the alerts and
> offenses rules, so a key scoped strictly `use:ai` (AI-analysis only) could acknowledge/resolve/escalate alerts and
> bulk-close/reassign up to 1000 offenses — not "AI analysis." The design already adds `use:ai`/`manage:ai` for genuine
> AI sub-action paths (`/investigate`, `/analyze`, …) via `AI_ACTION_RE`, so they're now removed from the base scopes;
> real mutations again require `write:alerts`/`write:offenses` while AI-assisted investigation keeps working. New gate
> invariant #196; tsc + smoke (13,882) + security-regression (266) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.192.0) — Round 95: client render contract-drift (entity confidence, attack-path kill-chain):** two
> verified UI defects where the client rendered/compared a field in a form the server never produces. **Entity-sighting
> confidence shown at 100× ("5000%"), `entity-profiling.tsx`.** `entity_sightings.confidence` is a 0–100 integer
> (schema + server both write 0–100), but the sighting row rendered `(confidence ?? 0) * 100` → `50` displayed as
> `5000%`. Every aggregate-created sighting was affected. Now renders the value directly. **Attack-path "Kill Chain
> Coverage" panel was permanently empty, `attack-path.tsx`.** The client hardcoded a **Lockheed** Cyber Kill Chain list
> (Weaponization/Delivery/Installation) and matched a phase via `killChainPhases?.includes(phase.toLowerCase().replace(…))`,
> but the server persists `killChainPhases` as title-cased **MITRE ATT&CK tactic** names (`causalityEngine`
> `CATEGORY_TO_TACTIC`). Two independent mismatches — different taxonomy AND case-sensitive `includes` — guaranteed no
> phase ever lit up. The panel now displays and compares the MITRE tactic names the server actually stores. New gate
> invariants #194–195; tsc + smoke (13,882) + security-regression (265) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.191.0) — Adversarial review: boot-seeder lock-key collision (WebSocket / CORS / SOAR / UEBA / billing
> clean):** a four-cluster sweep found **no exploitable defect** — the WebSocket real-time layer + client XSS,
> CORS/CSRF/security-headers + SOAR `run_script`, UEBA/BLADE + distributed locks, and billing/usage-metering + client
> secret handling all reviewed clean (WS upgrade session-auth + tenant-forced channels + Origin check; strict-allowlist
> CORS + `httpOnly`/`sameSite:lax` cookie + `scriptSrc 'self'`; `run_script` via `execFile` on non-tenant-writable
> scripts with no `eval`; tenant-scoped UEBA with atomic lock claims; server-derived tenant-scoped meters + real
> Ed25519 license verify + `httpOnly`-cookie-only client auth). One genuine **non-security** correctness bug was fixed:
> the SOAR playbook boot seeder took `pg_advisory_lock(15204670)` — the same key as the agent-rule seeder — while that
> seeder's comment claims its key is "distinct so the two don't serialize," so the two independent seeders needlessly
> serialized at startup; the playbook seeder now uses its own key `15204671` (three seeders: `…669`/`…670`/`…671`). No
> security impact — a startup-latency/consistency fix, shipped labeled as such. New gate invariant #193; tsc + smoke
> (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.190.0) — Round 93: SOAR editor contract + offense-aging fixes:** two verified HIGH defects. **UI-authored
> `api_call` and `run_script` SOAR steps were dead on arrival (`soarEngine.ts`).** The visual playbook builder writes
> the "Endpoint URL" / "Script Path" value into `actionConfig.target` (exactly like the block_ip "Target IP" field that
> was already reconciled), but the two executors read only `config.url` / `config.scriptName` and never `config.target` —
> so a builder-authored api_call threw "No URL specified" and a run_script threw "Invalid script name", failing the step
> (and, with the default `onFailure:stop`, aborting the rest of the playbook, or silently reporting "success" while the
> containment action never ran). Both now fall back to `config.target`; run_script additionally strips any directory and
> extension the path-style editor value carries before its bare-name allowlist check. **SmartScore recompute defeated
> offense aging and correlation-dedup (`alertStitchingEngine.ts`).** `updateSmartScores` (a background rescore that runs
> ~every 60s) wrote `lastUpdated = now` on every pass, even when the score was unchanged — so every open offense it
> touched was perpetually re-marked "just updated", never aged out of the 5-minute rescore window, and, worse, the 24h
> freshness guard in `createOffenseFromAlert` then merged a days-later recurrence of a rule into the artificially-fresh
> stale offense instead of opening a new one, collapsing temporally distinct incidents. The scorer now writes `riskScore`
> only (never `lastUpdated`) and only when the score actually changed — the same anti-pattern `artifactLifecycle` already
> warns against for `last_seen`. New gate invariants #191–192; tsc + smoke (13,882) + SOAR/leader/ingest suites +
> security-regression (262) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.189.0) — Round 92: detection & parser coverage (inert AWS rules, dead Zeek path, CVSS test):** three
> verified fixes. **Two AWS CloudTrail rules were permanently inert (`logParsers.ts`).** `cloud-aws-009` ("SG port 22
> opened", high) and `cloud-aws-012` ("RDS snapshot made public", **critical**) each AND a `message contains` token —
> `"22"` and `"restore"` — that lives in the CloudTrail record's `requestParameters`, but `parseCloudTrail` built
> `message` only from the operation name + identity and never surfaced `requestParameters`, so the correlation engine
> (which sees normalized fields, not `rawLine`) could never satisfy the second condition. A **critical** "RDS snapshot
> exposed to the world" detection had zero coverage. `parseCloudTrail` now appends compact `requestParameters` markers
> (scoped to the SG-ingress / DB-snapshot-attribute events, mirroring the GCP `allUsers` enrichment) so the tokens are
> present. **Marker-prefixed Zeek lines never reached `parseZeek` (`logParsers.ts`).** The dispatch gate required a
> leading `<epoch>\t`, but syslog-forwarded Zeek carries a log-type marker first (`dns\t<epoch>\t…`) — so `parseZeek`'s
> entire marker-offset branch (dns query / ssl SNI / http host extraction) was dead code and those events fell through
> to raw/syslog, silently dropping `destinationIp`/port/query. The gate now also accepts a leading Zeek log-type token.
> **CVSS scope-changed test correction (`vuln-scanner.test.ts`).** A pre-existing assertion expected 9.9 for
> `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/…` — the stale **v3.0** value; the v3.1 modified-impact formula (Round 77, matching
> FIRST's reference implementation — validated here against the official 9.8/10.0/7.8/5.9 and the scope-changed PR:H=9.1)
> yields **10.0**. The test now asserts the version-correct 10.0 (v3.1) and 9.9 (v3.0). New gate invariants #188–190;
> tsc + smoke (13,882) + vuln-scanner (73) + security-regression (260) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.188.0) — Round 90: ClickHouse DSN with an `@` in the password aborted startup:** the Go
> log-processor's DSN parser (`clickhouse.go`) split the `user:pass@host:port` authority on the **first** `@`, but a
> host can't contain `@`, so userinfo must split on the **last** `@` — any earlier one belongs to the password. For a
> legitimate, explicitly-supported DSN like `clickhouse://user:p@ss@host:9000/exsiem`, `parseDSNAddr` returned host
> `ss@host:9000` and `parseDSNPass` returned `p` (both wrong), so `conn.Ping` failed and `NewBatchWriter` aborted with
> `os.Exit(1)` — the processor never started, against a config that looks correct (and there was no way to express an
> `@`-containing password, since the parser also never percent-decoded). All DSN helpers
> (`parseDSNAddr`/`User`/`Pass`/`DB`, `dsnHasCreds`, `dsnHasDBPath`) now route through a single `dsnParts` splitter
> that isolates the authority (scheme stripped, path removed) and splits userinfo/host on `lastIndexOf(authority, "@")`.
> Verified against `p@ss`, empty-password, default (`clickhouse://localhost:9000`), and db-path cases; go vet/test/build
> clean, new gate invariant #187, tsc + smoke (13,882) + security-regression (257) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.187.0) — Round 89: ingest & quota double-count accounting fixes:** two verified over-counting
> defects. **Per-source `eventsReceived` double-counted + mis-credited to siblings (`batchLogWriter.ts`).** Every
> API/poller ingest path already increments `logIngestionSources.eventsReceived` for the exact source id at ingest
> time (webhook/general → `productionSiem.ts`, cloud_api → `cloudApiPoller.ts`), and then the batch-writer flush
> incremented the **same** column again — keyed only by `(tenantId, sourceType)`, so it both double-counted and fanned
> the increment across *every* enabled source of that type in the tenant (e.g. two webhook sources A & B: 100 events to
> A leaves A=200, B=100 instead of A=100, B=0). The count also silently depended on `SYSLOG_FAST_LANE` (skipped in fast
> mode → counted once; normal mode → twice). The flush now bumps `eventsReceived` only for the lanes that have **no**
> endpoint counter (syslog/agent/kafka/beats/file_watch), refreshing liveness (`lastEventAt`/`status`) only for the
> endpoint-counted webhook/cloud_api types. **Tenant quota consumed at 2× on `/api/enterprise` & `/api/mobile`
> (`routes.ts`).** `enforceTenantIsolation` invokes `tenantQuotaMiddleware` (`bucket.count++`), and both route groups
> applied `enforceTenantIsolation` twice — once at the mount and again via the router's own `router.use(...)` — so
> every request burned 2 quota tokens, silently halving the effective per-minute quota on those endpoints. Both now
> mount with `apiLimiter` only (the routers already self-apply auth + isolation, matching `/api/security`). New gate
> invariants #185–186; tsc + smoke (13,882) + ingest suites + security-regression (256) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.186.0) — Round 88: agent vuln-scan coverage (Windows & Linux never scanned):** two verified fixes
> where the endpoint agent's OS string never matched the server-side vuln classifiers. **Windows missing-update scan
> never ran for any real agent (`vulnScanner.ts`).** The agent reports Node's `os.type()` string —
> `"Windows_NT 10.0.19045"` — but `runWindowsUpdateScan`'s guard `/\b(windows|win32|win64)\b/i` requires a word
> boundary after `windows`, and `_` is a word character, so the regex returned false for every real agent and the scan
> silently produced/reconciled nothing. Dropped the trailing `\b` (`/\bwin(?:dows|32|64)/i`), which still matches
> `Windows_NT …`. **Linux hosts never got OSV CVE correlation (`agent/exsiem-inventory.js`).** On Linux `os.type()` is
> just `"Linux"` with no distro, so `mapOsToEcosystem("Linux 5.15.0-…")` returned null and every agent-inventoried
> Linux host was skipped. `collectInventory` now reads `/etc/os-release` `PRETTY_NAME` (e.g. `"Ubuntu 22.04.3 LTS"`)
> for `operatingSystem`, falling back to `os.type()`/`os.release()` on any error or non-Linux platform, so the OSV
> ecosystem resolves. New gate invariants #183–184; tsc + smoke (13,882) + security-regression (254) + dep-scan green.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.185.0) — Round 87: leader-election mid-stagger split-brain (HIGH):** on a multi-node cluster
> (`CLUSTER_LEADER_ELECTION=true`), a node winning leadership schedules its ~27 heavy singleton engines (UEBA
> anomaly writes, retention *deletes*, storage tiering, alert stitching, community-sync, …) via a 4-seconds-apart
> staggered start spanning ~108s, and the `setTimeout` handles were never stored. If that node was demoted mid-stagger
> (DB blip / a peer wins re-election), its `onLoseLeader → stopSingletonEngines()` stopped only the engines started so
> far — but the ~21 still-pending timers then fired on the **demoted** node, re-launching those engines with no further
> `onLoseLeader` to stop them, so it raced the new leader on shared tenant tables **indefinitely** (retention deletes,
> tiering moves, anomaly writes) — exactly the split-brain the leader gate exists to prevent. The staggered starts are
> now guarded at fire time (`isClusterLeader()` re-check) **and** their handles pushed to a list that
> `stopSingletonEngines()` cancels. Companion fix: the `start*` functions for retention/storage-tiering/UEBA are now
> idempotent (early-return if their interval is live) so a lose→regain flap can't overwrite and orphan a running
> `setInterval`. `isClusterLeader()` returns `workerId() ≤ 1` when election is disabled, so single-node behavior is
> unchanged. New gate invariants #181–182; tsc + smoke (13,882) + security-regression (252) + leader-election (22)
> green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.184.0) — Round 86: negative-`limit` 500s + data-export format validation + AI GPU classifier:** four
> verified fixes from the client/REST and AI-pipeline sweeps. **Negative `?limit` → HTTP 500 (`mobileRoutes.ts` ×3 +
> `productionSiem.ts`).** `parseInt("-1") || 20` keeps `-1` (negative is truthy) and a bare `Math.min` ceiling passes
> it straight to Drizzle `.limit(-1)`, which Postgres rejects (`LIMIT must not be negative`) → 500. Four paginated
> handlers (`GET /api/mobile/offenses`, `/alerts`, `/ueba-anomalies`, and `GET /api/siem/mitre/techniques/:id/alerts`)
> lacked the lower-bound clamp their siblings have; all now floor at `Math.max(…, 1)`. **Data-export webhook PUT
> skipped the `format` enum check (`dataExportRoutes.ts`).** POST validates `format ∈ {json,cef,leef}` but the PUT
> applied it via `COALESCE` without the check, so a bad value hit the table's `CHECK` constraint and surfaced as a 500
> instead of a clean 400; the PUT now carries the same whitelist. **AI model-pool GPU classifier was inverted
> (`aiAnalysisSampler.ts`).** `!m.endpoint.includes("localhost") === false` parses as `(!x) === false` ⇒ plain `x`,
> so only endpoints literally containing `"localhost"` classified as GPU — a `127.0.0.1`/LAN GPU host fell into the CPU
> pool and task routing inverted. Any local ollama/vllm/llamafile endpoint is now GPU. (This path is currently
> unreferenced; the fix removes a latent landmine.) New gate invariants #178–180; tsc + smoke (13,882) +
> security-regression (250) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.183.0) — Round 85: custom-webhook auth header dropped + HIPAA likely-fine overflow:** two verified
> fixes. **Custom-webhook Authorization silently dropped (alerting blind spot), `integrationService.ts`.** The
> `custom_webhook` connector advertises an `authHeader` config field and treats it as an encrypted-at-rest outbound
> credential everywhere, but `sendCustomWebhook` only read `config.headers` — a field the connector form never
> populates — and never `config.authHeader`. So every dispatch to a webhook that requires
> `Authorization: Bearer <token>` went out with only `Content-Type` → 401: the connector's Test stayed stuck in
> `error` and real security alerts routed there were silently rejected. `authHeader` is now folded into the outbound
> Authorization header (keeping the existing CRLF-injection sanitization). **HIPAA likely-fine exceeded the reported
> max, `breachCalculator.ts`.** The prior-violations 1.5× multiplier pushed the HIPAA `likelyFine` above `maxFine`
> (guaranteed in Tier 4, willful-neglect-uncorrected, where min==max so likely=1.5×max always) because it clamped only
> to the annual cap, not to `calcMax` — violating the `min ≤ likely ≤ max` invariant the CCPA/SHIELD siblings
> explicitly enforce. This inflated number fed `totalLikelyFineUSD`, the AI narrative headline, and the persisted
> `total_likely_fine`. `likelyFine` is now clamped to `calcMax`. New gate invariants #176–177; tsc + smoke (13,882) +
> security-regression (247) + breach-window (9) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.182.0) — Round 84: API-key scope-confinement bypass on offense/log alt-mounts (HIGH):** the
> `socOperations` router is mounted at `/api`, `/api/soc`, AND `/api/v1`, but the API-key `WRITE_PATH_RULES` offense
> and log-ingestion entries listed only the `/api` (+`/api/siem`) spellings. Its two state-changing routes that carry
> no inline `requireScope` — `POST /offenses/bulk/update` (status/severity/assignee/close on up to 1000 offenses) and
> `POST /logs/ingest/batch` — were therefore reachable at `/api/soc/offenses/bulk/update` and `/api/v1/…`, where
> `keyAllowsWriteToPath` found no matching prefix and fell through to the coarse "holds any write scope" floor. An
> ingestion-only key scoped `write:logs` (no `write:offenses`) could bulk-close/reassign offenses simply by choosing
> the `/api/soc` mount — the identical request to `/api/offenses/bulk/update` is correctly denied. This is the exact
> bug class already fixed for IOCs in Round 80; the offense and log rules were missed. Both now enumerate the
> `/api/soc` and `/api/v1` spellings. New gate invariant #175; tsc + smoke (13,882) + security-regression (245) green.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.181.0) — Round 83: S3/MinIO cold-tier bucket-path + SOAR disable_user failure semantics:** two
> verified fixes on the storage and response paths. **Cold tiering to every S3-compatible custom endpoint was broken
> (HIGH), `logStorageService.ts`.** `writeToS3Bucket`/`readFromS3Bucket`/`deleteFromS3Bucket` build the request URL as
> `{endpoint}/{objectKey}` on a custom endpoint (which every MinIO bucket uses, and any S3-compatible store), omitting
> the configured `bucketName` entirely — S3-compatible stores are **path-style** (`{endpoint}/{bucket}/{key}`), so the
> first key segment (`cold`/`frozen`) was read as the bucket name → `NoSuchBucket` → the warm→cold PUT threw before the
> Postgres DELETE. Warm rows were correctly retained (fail-safe, no data loss), but cold tiering to MinIO/S3-compat
> was permanently broken and warm-tier rows accumulated unbounded; the frozen-copy and GDPR-erasure paths had the
> identical omission. All three now build a path-style `canonicalPath` (`/{bucket}/{key}` for custom endpoints, `/{key}`
> for AWS virtual-host style) used for both the request URL and the SigV4 canonical path so the signature stays valid.
> **SOAR `disable_user` swallowed IdP failures (MEDIUM), `soarEngine.ts`.** The external-API branch set
> `ok: resp.ok` but never threw on a non-2xx response, while every sibling external action (`api_call`,
> `send_notification`, default) throws — and `executeStep` marks a step failed *only* when it throws. So a
> `disable_user` containment step against a rejecting IdP (bad token, unknown user, 5xx) was recorded as a successful
> account-disable the analyst believes happened. It now throws on non-2xx like `api_call`. New gate invariants
> #173–174; tsc + smoke (13,882) + security-regression (244) + storage-tiering-purge (32) green. See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.180.0) — Round 82: detection & enrichment correctness (Sigma OR / IOC subdomains / alert metric):**
> three verified fixes across the detection and threat-intel paths. **Sigma nested-OR detection blackout (HIGH) —**
> when a same-field value-list (e.g. a 30-entry LOLBin `CommandLine|contains` list) folds into a single engine-level
> `contains_any` condition and then participates in a top-level OR (`sel_a or sel_b`), `orCollapseToRegex` escaped the
> `contains_any`'s JSON-array *value* as a regex literal, so all N alternatives became dead and only the other branch
> survived — a silent, enabled-but-blind rule. It now expands `contains_any` members (`JSON.parse` + `escapeRegex`)
> into the alternation. **IOC subdomain enrichment silently skipped (HIGH) —** `iocEnrichmentService.detectType`'s
> `DOMAIN_RE` allowed hyphens/digits only in the leftmost label, so `login.evil-corp.com`, `api.web-mail.com`,
> `web.srv-01.example.com` failed detection and `enrichIndicator` bailed before caching or calling any feed, leaving a
> whole class of hosts perpetually `{pending}` and un-enrichable; the regex now matches the multi-label sibling in
> `threatIntelHub.ts` (which a comment already claimed parity with). **Alert-count metric (LOW) —** the correlation
> threshold-fire path incremented `pipelineStats.alertsCreated` before calling `createAlertFromRule`, which increments
> again on the real INSERT — double-counting genuine alerts and over-counting suppressed/deduped fires;
> `createAlertFromRule` is now the single source of truth. New gate invariants #170–172; tsc + smoke (13,882) +
> security-regression (242) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.179.0) — Round 81: Go log-processor field-extraction fixes (CEF/LEEF/syslog parity):** the Go
> log-processor is documented to match the TypeScript reference parser byte-for-byte, and two field-extraction
> defects broke that. **Syslog RFC-3164 PID leak —** the app-name capture used `[^\s:]+`, whose class also matches
> `[`, `]`, and digits, so `sshd[22795]` was swallowed whole (the optional `(?:\[\d+\])?` PID-strip group matched
> empty and was dead code). Every process that logs with a PID produced a *distinct* `Source`/`Application` value per
> PID — `sshd[22795]`, `sshd[22796]`, … — breaking any downstream grouping, aggregation, or alerting by application.
> The class now excludes `[` so the PID group strips it (`sshd`). **`extractKV` space truncation —** the generic
> key/value extractor matched unquoted values with `\S+`, which stops at the first space, so CEF/LEEF free-text fields
> (notably `msg=worm stopped`) were truncated to a single token — the primary human-readable `Message` for every
> space-containing CEF/LEEF event, plus any auditd/iptables value with spaces. It now slices each value up to the next
> `key=` boundary (the same key-position strategy the TS `parseCEF` uses), preserving `worm stopped`. Verified against
> the reference inputs; go vet/test/build clean, new gate invariants #168–169, tsc + smoke (13,882) +
> security-regression (239) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.178.0) — Round 80: alert-mutation RBAC/scope gaps + SOAR playbook contract + failover fixes:** two
> agents independently flagged the same live defect. **Alert-feedback RBAC (HIGH) —** `POST /api/siem/alerts/:id/feedback`
> sets an alert's status to `false_positive`/`resolved` and bumps the linked rule's FP counter — the exact write
> `/alerts/:id/resolve` makes — but carried only `isAuthenticated` (no role guard; the router applies no global
> gate). Any authenticated read-only *viewer* could dismiss alerts and poison per-rule FP tuning. Sibling
> `/resolve`, `/acknowledge`, `/escalate`, `PATCH /alerts/:id` all require `requireAnalyst`; `/feedback` now does too.
> **API-key write-scope holes —** `WRITE_PATH_RULES` mapped alerts at `/api/alerts` and IOCs at `/api/iocs`, but the
> canonical alert-mutation handlers mount at `/api/siem/alerts` and socOperations (IOC bulk-import) is also mounted at
> `/api/soc` and `/api/v1`; at those unmapped spellings a key lacking `write:alerts`/`write:ioc` slipped through the
> coarse "holds any write scope" floor. Path map now covers all real mounts (mirroring the offense rule that already
> lists both spellings). **SOAR playbook contract —** four out-of-box playbook steps referenced
> `lateral_movement_hosts.count` (the query-logs executor emits `matchCount`, leaving an escalate branch dead) and
> four `run_script` steps passed dotted script names (`forensic_collection.ps1`) the engine's `^[a-zA-Z0-9_\-]+$`
> allowlist rejects, hard-aborting `onFailure:stop` steps; both corrected. **Offense-severity enum —** the bulk-update
> whitelist and single `PATCH /api/offenses/:id` now constrain severity to the 4-value enum (no alert-only
> `informational`). **System-metrics split-brain —** a demoted ex-leader had no path to stop the system-metrics
> persistence timer (added in Round 72's `onBecomeLeader` move), so it and the new leader double-wrote the same
> interval; a `stopSystemMetricsPersistence()` is now wired into `stopSingletonEngines`. New gate invariants #165–167;
> tsc + smoke (13,882) + security-regression (237) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.177.0) — Adversarial review: federated-search DNS-rebinding SSRF (report generation clean):** a
> two-cluster sweep (federated / cross-cluster search, compliance + scheduled report generation). **Federated SSRF
> (HIGH) —** the three sites that reach a configured federation peer (the parallel `search` fan-out, the 5-minute
> `pingInstance` cycle, and the add-instance connection test) validated the peer `baseUrl` with a pre-flight
> `isPublicFetchUrlSafe` (one-shot DNS resolve) then made the request with global `fetch()`, which re-resolves at
> connect and follows 3xx by default. A tenant admin could add a peer at a short-TTL hostname that resolves public at
> add-time then rebinds to `169.254.169.254` / loopback before a later fan-out or ping — and the JSON response is
> returned to the caller, exfiltrating cloud-metadata/internal data from the SIEM host (a public peer that simply
> `302`s to the metadata endpoint does the same). All three now use `safeFetchJson` (connect-time IP pin via
> `guardedLookup`, no redirects, body cap); the pre-flight check stays as defense-in-depth. Federated **cross-tenant
> scoping + inter-node token auth** (tenant-scoped fan-out, body-`tenantId` ignored on the inbound endpoint,
> `timingSafeEqual` on an AES-GCM-encrypted per-instance token) and **compliance/scheduled PDF report generation** (no
> remote-image embedding or outbound fetch, `doc.text()` not HTML, tenant-scoped report access, formula-escaped CSV)
> reviewed clean. New gate invariant #164; tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.176.0) — Round 79: AI incident narratives now generate for BLADE & correlation offenses:** the
> incident-narrative engine attributes its generated note to `offense.createdBy ?? assignedTo` and early-returns
> when that's null (because `offense_notes.author_id` is `NOT NULL`). But the two **primary** offense sources —
> BLADE/UEBA (`createBladeOffense`) and the correlation engine (`createOffenseFromAlert`) — inserted their offenses
> with **no author**, so their `enqueueNarrativeGeneration` calls were silent no-ops: only offenses created with an
> explicit author (e.g. the AI-file-analysis path) ever got an AI narrative. Both inserts now attribute to the
> `system` actor (matching the existing auto-offense path), so BLADE anomalies and correlation offenses get their
> Phase-3 narratives. tsc + smoke (13,882) + security-regression (232) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.175.0) — Ingest memory leak: threat-scoring state now stays bounded:** the inline anomaly scorer
> (`ingestThreatScoring.ts`, run on every ingested log via `storage.createSecurityLogBatch`) keeps a per-tenant map
> of per-IP sliding-window state for novelty/burst detection. It had an `evictStaleIpState()` routine that **nothing
> ever called** — so nothing removed stale entries: the 100k-per-tenant soft cap only drops entries on *overflow*
> (never on staleness), and the outer per-tenant map was never trimmed at all. An idle tenant that once saw a wide
> spread of source IPs (or a deployment that churns through tenantIds) held that state indefinitely — a slow,
> unbounded leak on the hottest path in the system. The scorer now runs the eviction **inline, throttled to once a
> minute** (a single timestamp compare per event; the full sweep only fires on the minute boundary), so stale per-IP
> entries are reclaimed and emptied per-tenant submaps are deleted — memory stays bounded wherever scoring runs,
> without a separate per-worker interval to remember. New deterministic DB-free test (`ingest-scoring-eviction`, 9
> assertions); scoring output is unchanged. tsc + security gate 221/221 green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.174.0) — Adversarial review: offense-artifact tenant scope hardened (exQL/auth/AI/forensics clean):** a
> four-cluster sweep (exQL query engine + saved searches, auth/session/MFA lifecycle, AI/LLM integration,
> case/forensics/evidence chain). **Offense-artifact authz —** a user-added artifact stores only its linked
> `offenseId` (its own `tenantId` is null), so the linked offense is the authoritative tenant scope; the by-id
> GET/PATCH/DELETE handlers checked it as "deny only if the offense's tenant is present and mismatched" — fail-**open**
> if an artifact ever lacked an `offenseId` or its offense had a null tenant. No current path produces such a row
> (defense-in-depth, not a live exploit), but all three now require a **positive same-tenant linked-offense match**,
> aligning with the codebase's fail-closed norm. **AI-endpoint SSRF reported but verified already-mitigated —** the
> AI-model create/patch routes already DNS-resolve non-local endpoints via `isPublicFetchUrlSafe` before storing (since
> 2.93.0/2.108.0), so a hostname with a static internal A record is rejected at write time; no change made (not
> "fixed" to avoid a phantom edit). The **exQL engine** (allowlisted `sql.raw`, bound values, non-overridable
> `conditions[0]` tenant predicate across every tier, capped limits/regex), **auth/session/MFA lifecycle** (pre-MFA
> sessions can't reach protected routes, replay-protected TOTP + DB lockout, `session.regenerate()` on every privilege
> change, role/tenant-excluding PATCH whitelists), and **case/forensics/evidence chain** (`assertTenantAccess` on every
> by-id route, full-envelope forensic HMAC with constant-time verify, `nosniff` + attachment disposition, escaped HTML
> report) all reviewed clean. New gate invariant #163; tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.173.0) — Round 78: seven fixes across ingest auth, detection coverage, forensics, UEBA & client
> contracts.** **Push-source auth (severe) —** creating a webhook/cloud/agent/beats/kafka log source returned the
> **hashed** token instead of the raw one (only the hash is persisted), so any device configured with the shown
> value could never authenticate — inbound ingestion for every UI-created push source was dead; the create response
> now returns the raw token (like the rotate endpoint). **Inert GCP detections —** three GCP rules (public-GCS-bucket,
> public-BigQuery-dataset, audit-logging-disabled) AND-ed `message contains allUsers`/`auditLogConfigs`, but the GCP
> parser put those request-body tokens only in `rawLine` (which the correlation engine doesn't evaluate) — so all
> three matched zero events forever; the parser now surfaces those markers into `message`. **Forensic report —** the
> court-facing HTML bundle printed a self-verification recipe that HMAC'd the evidence hash **alone**, but the real
> signature binds the full envelope — so a regulator following the printed steps got `TAMPERED` on **authentic**
> evidence; the recipe now reconstructs the full envelope (and names the correct key source). **UEBA false positives —**
> `port_scan`/`network_sweep` fired on an absolute z-score with no high-side guard, so a host *quieter* than its
> baseline raised spurious Discovery anomalies; added the `> baseline.mean` check the sibling detectors already have.
> **Client contracts —** Saved-Search "Run" always showed "0 results" (read `totalCount`/`rows` at the top level
> instead of nested under `result`); the Log-Management "User ID" filter was a silent no-op (client sent `userId`,
> server read `user`); Dark-Web breach cards rendered a blank title (read a non-existent `email`; the row has only
> `emailHash`). 2 new gate invariants; gate 232/232, tsc + smoke (13,882) green. **Deferred:** AI incident narratives
> don't generate for BLADE/correlation offenses (they insert with no author, which the narrative engine requires) —
> left for a follow-up. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.172.0) — Dead-code sweep: orphaned cache helpers + a re-export shim:** a small, behavior-neutral
> cleanup continuing the "one implementation" theme. **Cache helpers —** `cacheService.ts` exported six typed
> convenience wrappers (`get`/`setCachedIoc`, `get`/`setCachedMispCorrelation`, `get`/`setCachedAiResponse`) plus
> the four static key builders (`iocKey`/`mispKey`/`aiKey`/`hashInput`) they depended on — a parallel in-memory
> IOC/MISP/AI cache API with **zero callers anywhere** (the real AI-response cache is the DB-backed `aiCacheService`,
> and the live IOC list route caches on the `'ioc'` namespace directly). Removed all ten (and the now-unused
> `createHash` import); the `CacheService` class, the `cache` singleton, and the live `invalidateTenantCache` are
> untouched. **Shim —** `server/federatedRoutes.ts` was a 10-line file that only re-exported the federated helpers
> from `federatedSearch.ts`, imported by nothing (`index.ts` imports them from `federatedSearch` directly) — deleted.
> No behavior change; tsc + security gate 221/221 green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.171.0) — Round 77: CVSS v3.1 scoring + IPFIX variable-length flows:** two data-correctness fixes.
> **CVSS —** `parseCvssBaseScore` accepts both `CVSS:3.0` and `CVSS:3.1` vectors but used the **v3.0** scope-changed
> modified-impact formula (`(ISC−0.02)^15`) for both; the v3.1 spec is `(ISC×0.9731−0.02)^13`. So every
> scope-changed (`S:C`) CVSS:3.1 advisory — the majority of modern CVEs — got a slightly wrong base score,
> occasionally crossing a severity boundary (e.g. 6.9→7.0 = medium vs high), which then drives the finding's
> stored severity and every downstream vuln dashboard. Now version-aware (v3.1 vectors use the v3.1 coefficients;
> v3.0 unchanged). **IPFIX —** the NetFlow/IPFIX template parser treated a field length of `0xFFFF` (65535) as a
> literal 65535-byte fixed field, but in IPFIX that's the RFC 7011 **variable-length** marker; the bogus width made
> `recordLen` overflow the flowset so the data loop never ran, and **every flow record was silently dropped** for
> any exporter whose template mixes a variable-length field (application/interface/URL/host strings — common on
> Cisco ASA, Palo Alto, nProbe, YAF DPI templates) with its flow fields. The parser now reads per-record
> length-prefixed variable-length fields (keeping the fast fixed-width path for templates without them).
> **Deferred (coordination):** the ExQL base-segment `OR` parser drops the comparison operator (so
> `severity!=high OR severity!=critical` inverts to an `IN`), AND-combines cross-field `OR`, and drops sibling
> `field=value` filters — left for a coordinated fix since `exqlEngine.ts` is under active cross-tier-planner work
> and a correct fix needs an OR-group in the filter model. tsc + smoke (13,882) + security-regression (230) green.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.170.0) — Round 76: ingest poison-port data loss + Duo/GitHub/Cloudflare connector fixes:** four fixes
> to the ingest and connector paths. **Ingest durability —** the `pg`-mode ingest queue (`enqueueToIngestQueue`)
> bound `port` straight into `unnest($8::int4[])` with no range clamp, while the in-process path
> (`batchLogWriter.normalize`) clamps to 0–65535; a single out-of-int4-range port (e.g. Palo Alto/SonicWall's
> `2147483648` sentinel, which several parsers emit via raw `parseInt`) made the whole bulk INSERT throw "integer
> out of range" — and this queue path has **no** dead-letter fallback, so one poison row permanently blocked its
> entire batch and stalled the source's retries (durable data loss in the mode built for horizontal-scale
> durability); the queue path now clamps like `normalize()`. **Duo collector —** the Duo Admin API poll signed its
> HMAC over **unsorted** query params (`mintime` before `limit`), but Duo canonicalizes by sorting alphabetically,
> so every poll failed signature verification (401) and the Duo MFA/auth-log collector ingested nothing — a real
> account-takeover blind spot; params are now sorted (`limit` before `mintime`) in both the signed string and the
> URL. **GitHub / Cloudflare Test-Connection —** the connectivity test read only the legacy `org` / `zone_id`
> extraConfig keys while the UI (and the pollers) use `githubOrg` / `zoneId`, so "Test Connection" always failed
> for UI-configured collectors even though scheduled polling worked; the test now reads the UI keys first. 1 new
> gate invariant; gate 230/230, tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).
> **Previous (2.169.0) — Adversarial review: Sigma-import YAML alias-expansion DoS (agent control-plane clean):** a
> two-cluster sweep (endpoint-agent control plane, file-upload/import handlers), one verified defect fixed. **Sigma
> import DoS (HIGH, cross-tenant) —** the importer's dedup key for an id-less rule did `JSON.stringify(detection)`, but
> `detection` comes from `yaml.loadAll` which resolves YAML anchors/aliases as *shared object references*;
> `JSON.stringify` expands each shared ref into a full copy, so a few-hundred-byte "anchor bomb" (nested aliases, no
> `id`) explodes into an exponential-size string that freezes the single Node event loop for seconds — a cross-tenant
> DoS from the `content_developer` role via `POST /api/siem/sigma/import`. Replaced with a bounded `boundedKey` walk
> (one shared node budget per visit, depth-capped), so a DAG that would expand to billions of nodes aborts after 20k
> visits. Empirically verified: the anchor bomb took `JSON.stringify` 5.4 s / 469 MB vs. `boundedKey` 5 ms / 76 KB.
> The **endpoint-agent control plane reviewed clean** (charset-constrained shell interpolation with stricter agent-side
> re-validation, tenant-asserted + agent-id-scoped command enqueue, Bearer+mTLS auth with no impersonation path,
> secret masking, SHA-256-gated upgrades), as did the rest of the upload surface (adm-zip only on a license-keyed
> MaxMind download never extracted to disk, memory-capped MIME-allow-listed multer uploads with sanitized filenames,
> role-gated tenant-scoped byte-capped CSV/OCSF imports, global prototype-pollution stripping). New gate invariant
> #159; gate 229/229, tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.168.0) — AI-budget cleanup part 2: delete the orphaned in-memory budget store:** the follow-through
> to the enterprise-route consolidation. Once the enterprise routes stopped populating it, `aiLoadBalancer`'s
> in-memory tenant-budget map had **no writer left** — so its remaining readers were dead too: `/api/ai/stats`
> surfaced an always-empty budget block, and the load-balancer's `executeRequest` gate could never trip. Removed the
> dead in-memory budget machinery outright (the `tenantBudgets` map, `setTenantBudget`/`getTenantBudget`/
> `getAllBudgets`, `trackTokenUsage`, and the `TenantBudget`/`BudgetAlert` types), and rewired the (currently unused)
> `executeRequest` engine to enforce the **DB-backed** monthly budget it should have used all along —
> `isOverBudget` before the call, `recordUsage` after, the same ceiling `aiModelProvider.chat()` honors.
> `/api/ai/stats` now sources its quota from `getBudgetStatus`, so the reported budget matches the enforced one. One
> budget implementation remains, end to end. Extended `ai-budget-consolidation` (20 assertions); security gate
> 221/221, tsc green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.167.0) — Adversarial review: webhook SSRF + ClickHouse erasure gap + object-store SSRF + correlation-rule ReDoS bypass:**
> a three-cluster sweep (notification dispatch, detection/correlation, retention/storage), four verified defects fixed.
> **Webhook SSRF (HIGH) —** the automated alert-delivery webhook path and the channel *test* endpoint used a pre-flight
> `isPublicFetchUrlSafe` + global `fetch()` that re-resolves at connect, so a tenant-configured short-TTL host could
> rebind public→`169.254.169.254`/internal after the check (blind SSRF from the SIEM host); both now deliver through
> `safeFetchJson` (connect-time IP pinning, no redirects). **ClickHouse erasure gap (HIGH, compliance) —** logs are
> dual-written to ClickHouse and read back for long-range queries, but retention/GDPR erasure only deleted the Postgres
> rows + cold objects and never the ClickHouse copy, which then survived (queryable) until a fixed 90-day TTL; added a
> tenant+cutoff-scoped `deleteLogsOlderThan` and wired it into the purge so erasure is complete across every tier.
> **Object-store SSRF (MED, blind) —** the S3/MinIO tiering client fetched a tenant-configured `customEndpoint` with no
> host validation; all persist/test routes now reject a private/loopback/metadata endpoint via `isPublicFetchUrlSafe`.
> **Correlation-rule ReDoS bypass (HIGH, cross-tenant DoS) —** the rule schema ran the `isSafeRegex` guard only on the
> top-level `conditions`, but the stored rule falls through to `ruleLogic.conditions` (unguarded), so a
> catastrophic-backtracking pattern (`.*a.*a.*b`, ~O(n³)) smuggled there compiled onto the shared ingest hot path and
> stalled the event loop for every tenant; the refinement now runs on both arrays. 4 new gate invariants (#155–#158),
> #18 realigned; gate 228/228, tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.166.0) — Adversarial review: LDAP group→role substring match (SAML/quota/export clusters clean):** a
> three-cluster sweep. **SAML/LDAP SSO, tenant quotas, and data-export/API-key auth all reviewed clean** — verified
> against the real `@node-saml`/`ldapjs` APIs and enforcement code (SAML signature+assertion both enforced, no XXE,
> JIT users clamped to `analyst` with server-env tenant; quotas superadmin-only and enforced; exports admin-gated +
> tenant-scoped; API keys SHA-256-hashed, session-only management, revoked/IP/rate-limit/write-floor enforced). One
> real low-severity defect fixed: **LDAP group→role mapping used a *substring* match** — `attrAll` joined a user's
> `memberOf` DNs into one string and did `.includes(adminGroupDn)`, so a short configured group DN (`cn=admin`)
> would substring-match a different membership (`cn=admin-readonly,…`) and wrongly grant **admin**, while a
> case-mismatched DN denied a legit admin (DNs are case-insensitive). Now an exact, case-insensitive whole-DN match
> (`dnEquals` + `.some`), fixing both the over-grant and under-grant; verified with a 6-case matcher test. New gate
> invariant #151; gate 224/224, tsc + smoke green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.165.0) — Round 75: incident-lifecycle + auth-key confinement + client contract:** five fixes across
> case lifecycle, API-key scoping, OIDC session, SOAR, and the client. **Case reopen —** `PATCH /api/cases/:id`
> set `closedAt`/`closedBy` when moving to closed/resolved but never cleared them on the reverse transition, so a
> reopened (active) case kept a stale "Closed" date/actor that the detail view rendered and downstream consumers
> treated as still-closed; it now clears them (mirroring the offense reopen fix). **API-key confinement —** the
> `/api/logs` namespace hosts both ingestion (`write:logs`) and destructive admin routes (mass delete / archive /
> cleanup), and the write-floor matcher authorized all of them for a `write:logs` key — so an admin minting a
> narrow "push logs" key unknowingly granted it the power to wipe all logs; the destructive routes now require
> `manage:config`. **OIDC session —** the token-valid and post-refresh re-read paths re-stamped role/tenant but
> didn't re-check `isActive`, so a live OIDC session could outlast account deactivation until token expiry (the
> native-session and API-key paths already reject it every request); added the same check. **SOAR —** `create_ticket`
> wrote `config.severity` to the offense with no enum validation, so an off-enum value (e.g. the alert-only
> `informational`) persisted a severity no dashboard bucket or filter matches; now clamped. **Client —** the offense
> activity feed read a non-existent `createdBy` (the notes carry `authorId`), so every note showed author "System";
> the endpoint now resolves `authorId` → display name and the feed renders it. 2 new gate invariants; gate 223/223,
> tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.164.0) — AI-budget route consolidation (retire the dead in-memory copy):** there were two parallel
> "tenant token budget" stores. The enterprise API's `GET`/`POST /api/enterprise/ai/budget` (and `/ai/budgets`,
> plus the observability block) read and wrote an **in-memory** `aiLoadBalancer` budget that was process-local,
> reset on restart, and only ever populated by that same `POST` — so "configuring a budget" there governed
> nothing: it never touched the **DB-backed** `aiTokenBudget` that actually gates `aiModelProvider.chat()` and
> backs the client's AI-token-budget UI. An admin who set a limit via the enterprise route saw it silently
> evaporate on the next deploy while real spend ran uncapped. All three routes (and the observability dashboard's
> budget block) now read/write the persistent DB-backed budget via `getBudgetStatus`/`setMonthlyBudget`, and a new
> `getAllBudgetStatuses()` left-joins usage so the superadmin all-tenants view shows every configured limit (spend
> included) for the current period. No in-memory `aiLoadBalancer` budget calls remain in `enterpriseRoutes`. Dead
> code removed, one source of truth. New DB-free source-invariant test (`ai-budget-consolidation`); security gate
> 221/221, tsc green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.163.0) — Round 74: Go log-processor ↔ TS parser reconciliation:** three fixes that align the Go
> ingest path with the canonical TS parsers so the SAME raw line normalizes identically on either pipeline.
> **Severity —** the Go CEF/LEEF numeric-severity buckets (`>=7 error, >=4 warn, else info`) disagreed with the TS
> `normalizeLevel` table at two boundaries: severity 7 (a "High" alert) was `error` in Go but `warn` in TS, and
> 0–1 was `info` in Go but `debug` in TS, so level-keyed detection/routing/dashboards fired inconsistently
> depending on which pipeline ingested the event; now `8-10 error, 4-7 warn, 0-1 debug, 2-3 info` on both.
> **RFC 5424 —** the Go structured-data capture `(\S+)?` stopped at the first space, so any 5424 log with
> multi-param structured data (e.g. `[sd@1 iut="3" src="App"]`) leaked the SD params into the message field;
> it now matches the full bracketed SD like the TS parser, keeping the message clean. **Windows Events —** the Go
> `reWinText`/`reWinXML` patterns were compiled but never dispatched, so every non-Sysmon Windows Event (plain XML
> or `EventID:N` text) fell through to the raw parser, losing EventID/computer extraction and the `eventIDToLevel`
> severity map; both forms now route to the Windows handler (Sysmon keeps its label; others are `windows_event`).
> Verified with `go vet` + `go test` (parser package) + full `go build`; JS gates unchanged (221/221). See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.162.0) — Round 73: cold-tier credential decrypt, Sigma OR blackout, SOAR condition/target, SmartScore:**
> five defects across storage, detection, and SOAR. **Cold-tier creds (critical) —** bucket credentials are stored
> **encrypted** at rest but `logStorageService` never decrypted them on read, feeding ciphertext straight into
> `JSON.parse` (GCS) and AWS SigV4 signing (S3/MinIO); every remote warm→cold export, cold→frozen copy, and GDPR
> byte-erasure failed (`SignatureDoesNotMatch`/parse throw), so remote cold tiering silently never progressed and
> data piled up in Postgres warm. All S3/GCS/MinIO readers now decrypt (guarded by `isEncrypted`), the test-connection
> handler too, and the MinIO path now reads its own `minio*` credential columns instead of the empty `aws*` ones.
> **Sigma OR blackout —** the importer flattened `selection1 or selection2` and `1 of selection*` into a single
> **AND**ed condition list, so a rule like `EventID 4728 OR 4732` imported as "contains 4728 AND contains 4732" — a
> single log can't satisfy both, so the (enabled) rule never fired; OR/`1 of` now collapse same-field alternatives
> into one alternation regex, and a cross-field OR the flat-AND engine can't represent fails loudly into `errors[]`
> instead of importing a dead rule. **SOAR —** the condition executor recognized only `gt`/`lt` while the step editor
> emits `greater_than`/`less_than`, so every UI-authored numeric condition fell through to string-equality and
> misrouted the branch gating destructive containment steps; and `block_ip` never read the editor's `target` field,
> so it blocked the trigger's source IP instead of the analyst's typed target. **SmartScore —** the `affectedAssets`
> factor was computed and passed but never read, so incident blast-radius had zero effect on risk score; now a
> bounded log-scaled component. 1 new gate invariant; gate 221/221, tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.161.0) — Adversarial review: MISP DNS-rebinding SSRF + asset-risk coverage/OOM gaps:** a
> three-cluster sweep (reporting, threat-intel/MISP, risk/breach). Reporting reviewed clean. **MISP (MED) —**
> all 6 MISP outbound calls validated the tenant-configured URL with a **pre-flight** `isPublicFetchUrlSafe`
> resolve then fetched with global `fetch()` (re-resolves at connect), so a content-dev pointing a MISP config at
> an attacker-controlled TTL-0 hostname could pass the check then connect to `169.254.169.254` — and the internal
> response body is returned to the caller (exfiltrating metadata/IMDS creds). Routed all 6 through `safeFetchJson`
> (connect-time IP pinning, no-redirect, 64 MB body cap). **Asset risk —** the scheduler fetched tenants with a
> hardcoded `LIMIT 1000` so every tenant beyond the cap was silently never scored (now paginated, mirroring the
> breach-likelihood engine); and the per-tenant risk rollup accumulated every asset into one array + monolithic
> PG array literal, OOM-able via `assetDiscovery` auto-creating an asset per spoofed public source IP (now capped
> at 50k/cycle with a logged truncation). 2 new gate invariants (#148/#149), #65 realigned; gate 219/219, tsc +
> smoke green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.160.0) — Round 72: dead performance-alert persistence + cross-node metrics double-count:** two
> realtime/observability fixes. **Performance alerts —** the handler that persists critical/high system-performance
> alerts to the SIEM `alerts` table guarded on `alert.tenantId` being present, then inserted **without** it — but
> `alerts.tenantId` is `NOT NULL`, so every insert threw a violation the surrounding catch swallowed; the whole
> feature was silently dead. The insert now sets `tenantId`. **Metrics singleton —** `initSystemMetricsPersistence`
> (which appends non-idempotent per-tenant `system_metrics` / `system_health_metrics` snapshot rows) was gated on a
> **per-node** `workerId() <= 1` check instead of the cluster leader gate its sibling shared-aggregate writers use,
> so on a multi-node cluster every node's worker-1 appended its own rows each cycle and dashboards over-counted by
> the node count; it now registers via `onBecomeLeader` like the rollup/partition schedulers. 1 new gate invariant;
> gate 218/218, tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.159.0) — Round 71: AI-budget cap bypass, plaintext bucket secrets, broken audit trail, peer-comparison:**
> a four-agent hunt on the AI/ML, compliance/reporting, UEBA, and provisioning surfaces. **AI-token budget —**
> three route paths (`POST /ai-analyses`, the file-upload analyzer, the offense AI-summary endpoint) called the
> model directly, skipping the `isOverBudget`/`recordUsage` gate every other AI path uses, so a tenant past its
> monthly cap kept incurring live API spend that was **never counted**; all three now gate first (falling back to
> rule-based/template over cap) and accrue an estimate. **Secrets at rest —** the storage-bucket **PATCH** handler
> stored cloud credentials (AWS secret key, GCP service-account JSON, Azure account key/client secret, MinIO secret)
> in **plaintext**, while create encrypts them — so editing a bucket silently leaked secrets into the DB and its
> backups/replicas; PATCH now encrypts with parity. **Audit trail —** 28 `auditLog` calls in `productionSiem.ts`
> passed the actor as the first positional arg (`auditLog(userId, event, details)`), but the signature is
> `(event, details, req)` — so compliance-report/data-export/config-change audit records stored the **user id as
> the event name**, dropped the details, captured no actor, and were never classified as security events; all
> reordered to the canonical form. **UEBA —** the peer-comparison endpoint capped the population at an arbitrary,
> unordered `.limit(50)`, so on any tenant with >50 profiles the selected user was usually excluded (risk
> score/percentile → 0) and "peers" was a random subset; it now aggregates over the full tenant population.
> 2 new gate invariants; gate 217/217, tsc + smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.158.0) — Network-segment cross-tenant parenting (last round-66 audit-deferred security item):**
> `POST`/`PATCH` `/api/network-segments` accepted a `parentSegmentId` without checking the parent belonged to the
> caller's tenant, so a tenant admin could parent a segment under **another tenant's** segment — a cross-tenant
> reference the segment tree/rollup would then pull into this tenant's hierarchy. Both routes now validate the
> parent resolves to a segment in the same tenant (and PATCH rejects self-parenting), returning 400 otherwise.
> New gate invariant #142; tsc + smoke + security-regression gate green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.157.0) — Round 70: SOAR execution regression + silent-failure sweep + RBAC contract fixes:** a
> multi-agent hunt that surfaced a **critical SOAR regression**. The prior "approval-replay defense" scoped the
> `existingExecutionId` resume update to `status='waiting_approval'` — but at resume time the row is never in that
> state (it's `approved` after the approve route's CAS, or `running` when pre-inserted by the auto-trigger), so
> the update matched **zero rows and threw on every path**: every analyst-approved playbook (host isolation,
> `run_script`) and every alert/offense auto-response silently failed to execute. The resume scope is now
> `status IN ('approved','running')` + `playbookId` + `tenantId` — driving both real paths while still refusing to
> resume an un-approved (`waiting_approval`) row. Two more **swallowed-error** bugs: SOAR `add_to_watchlist`
> upserted with `ON CONFLICT (tenant_id, value)` against an index that's actually `(tenant_id, type, value)`
> (42P10 every call → the IOC never persisted while the step reported success; also normalized the off-enum
> lowercase `ip` type), and IP-reputation's "Internal Offense History" — the **highest-weighted** scoring signal —
> queried non-existent `offenses.source_ip`/`raw_data` columns (42703 → `offenseCount` permanently 0); it now joins
> `offense_artifacts` on `artifact_type='ip_address'`. Plus three `autoLogNormalizer` field-extraction fixes (CEF
> `act` mislabeled as user, LEEF severity hardcoded to `info`, syslog notice/sev-5 → warn not info) and four
> **RBAC contract** fixes (IOC / threat-feed / suppression-rule create+delete gated to `content_developer`,
> Add-Tenant to `superadmin`) matching the server guards. 4 new/rewritten gate invariants; gate 214/214, tsc +
> smoke (13,882) green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.156.0) — Round 69: client role-guard cluster + billing-usage contract fix:** a UI-authorization
> and data-contract pass, each fix aligned to a server-side check that was already enforced but not reflected in
> the client. **Role guards —** the cluster-management per-node registry query now runs only for superadmins
> (the `/api/cluster/nodes` route is superadmin-only server-side; non-superadmins previously saw a spinning,
> silently-failing panel and now get an explicit "visible to superadmins only" note); the entity-profiling
> **Configuration** tab (config writes are `requireAdmin`) is hidden from non-admins; the notifications page
> guard is raised from `analyst` to `admin` (every channel mutation is `requireAdmin`); and UEBA's eight
> analyst-action buttons (watch/triage/anomaly-update ×3/feedback ×3) are disabled for viewers. **Billing —**
> the usage panel queried `/api/cost-metrics` (cost dollars) but rendered a *usage* shape, so logs/storage/AI/
> alerts/reports all read 0; it now queries `/api/billing/usage` with a `select` transform mapping the real
> fields, and the endpoint gained a tenant-scoped 30-day `alertsGenerated` count. tsc + smoke (13,882) +
> security-regression (212) all green. **Deferred:** the page-level "Suggest Rules" button still needs an
> FP-history-wide server endpoint (the current `/suppression-rules/suggest` requires a single `alertId`). See

> **Previous (2.155.0) — Audit-backlog close-out: SOAR approval-replay + reference-set tenant scoping:** two
> fail-closed hardenings on authorization/tenant boundaries (neither exploitable today; both remove a footgun a
> future route could trip). **SOAR —** `executePlaybook`'s resume branch promoted a `waiting_approval` execution
> to `running` by `existingExecutionId` **alone**, trusting the caller to have verified approval; the approve
> route does gate correctly, but any other path (mobile/AI/future) passing an id could replay an arbitrary,
> already-run, or cross-tenant execution to run a `requiresApproval` playbook (host isolation, `run_script`)
> unattended. The resume update is now scoped by `status='waiting_approval'` + `playbookId` + `tenantId` →
> fails closed. **Reference sets —** the by-id `get`/`update`/`delete` storage methods filtered by `id` only (a
> latent cross-tenant primitive, no callers today); each now takes an optional `tenantId` that scopes the query.
> 2 new gate invariants (#140–141); gate 212/212, tsc + smoke green. The remaining live item — the EDR-collector
> DNS-rebinding SSRF (~43 poller fetches) — is left to the active parallel round that owns that file. See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.154.0) — Round 68: hunt-workbench duplicate runs + silent-miss, license status:**
> a four-way multi-agent sweep (reference-sets/suppression/saved-searches/hunt, provisioning/tenant/quota/licensing,
> data-export/forensics/backup, realtime WS/SSE/schedulers); three subsystems reviewed largely clean. **Hunt
> workbench —** the scheduled-hunt runner was gated only by a **per-node** `workerId()` check with no leader gate or
> atomic claim, so in a multi-node cluster every node's worker-1 ran the same hunt each interval — duplicate compute
> and inflated run history; now an atomic `lastRunAt` compare-and-set makes each scheduled run exactly-once
> cluster-wide (mirroring the saved-search scheduler). And a hunt with `alertOnResults` computed and stored its
> `triggered` flag but **nothing consumed it** — no alert row, no notification — so a matching scheduled hunt was a
> silent miss (unlike the saved-search path); it now raises a tenant-scoped alert + WS broadcast on trigger.
> **Licensing —** a stale/typo'd `EXSIEM_LICENSE_KEY` env var short-circuited and masked a validly-activated DB
> license key, so `/api/license/status` and the maintenance-monitor probe reported unlicensed/expired (a false
> "License expired" critical health alert) even after activating a good key in the UI; an invalid env key now falls
> through to the DB key. **Deferred:** the HTML forensic report sits outside the HMAC boundary (the report embeds the
> signature, so closing it needs a verify-side regenerate-and-compare) and the reference-set membership feature is
> inert (no `values` column / no consumer). Realtime/WS, schedulers, quota/entitlement, and backup/export reviewed
> clean. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.153.0) — Round 67: EDR event-time + redirect hardening, broken dashboard/timeline, role-guard:**
> clears the backlog deferred from round 66. **EDR —** 11 vendor pollers stamped every ingested event with the
> *poll* time instead of the real event time (`created_timestamp`/`createdDateTime`/`published`/…), collapsing
> timelines and breaking time-based correlation — each now uses the timestamp it already parses for its cursor; and
> all 43 poller/health-check `fetch()` calls now set `redirect:"error"` so a validated public endpoint can't 302 into
> the metadata plane (closing the second half of the round-66 EDR SSRF). **Dashboard —** the main dashboard was a
> permanent red error box for every non-admin (analyst/content-dev): `/api/metrics` is admin-only (global,
> non-tenant-scoped) so analysts always 403'd, and that was treated as fatal — the metric cards already degrade
> gracefully, so only a genuine dashboard-stats failure is fatal now. **Offense timeline —** the Timeline tab was
> always "No correlated events" because the server returned `{events}` with a `detail` field while the client read
> `{timeline}`/`summary` with `description` — the handler now emits the shape the tab renders. **Role-guard —** the
> Observability "AI Resource Mode" override (a process-global, superadmin-only control) was clickable by non-superadmin
> admins and just 403'd — the buttons are now disabled with an explanatory tooltip for non-superadmins. **Still
> deferred:** the remaining role-guard mismatches (cluster-nodes, entity-profiling config, ueba page, notifications),
> billing-usage endpoint, suggest-rules, and the Enterprise AI-budget consolidation. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.152.0) — Round 66: EDR SSRF + duplicate ingestion, a false-green SLA dashboard, and broken UI features:**
> a four-way multi-agent sweep (client React, cloud/EDR collectors, AI/ML pipeline, vuln/asset). **Security —** the
> EDR collector poll-time SSRF guard was literal-hostname only, so a public name an attacker controls that *resolves*
> to `169.254.169.254`/RFC1918 passed it — a poller could then read the SIEM host's cloud IAM metadata into
> `security_logs`; now validated with the DNS-resolving guard. **Ingestion —** the Cloudflare EDR poller ignored its
> cursor and re-queried a fixed rolling 1-hour window every poll (default 120s), ingesting each event ~30× (and
> missing the gap if the interval exceeded 1h) — now queries from the cursor watermark. **SLA —** the
> `/api/siem/sla-metrics` handler (SLA dashboard) matched a non-existent `severity` column, so its per-severity loop
> `continue`d every time and reported **0% / 0% / 0 breaches** regardless of data (this also silently no-op'd the
> round-64 window fix); now gates on the default policy. **Broken UI —** the "Revoke session" button sent the wrong
> identifier (PK vs `sessionId`) → 404 every time; "Dismiss attack chain" PATCHed a non-existent route → 404; the
> Supply-Chain risks table showed blank Type/Component/Detected (raw snake_case rows vs camelCase reads); the
> "Open Alerts" KPI dropped acknowledged alerts; role editing 400'd on every save (`isSystemRole` rejected by a
> strict schema); LDAP "Sync Users" 400'd (env-driven config, empty body). **Inventory —** the asset CSV import used a
> naive `split(',')` that corrupted quoted-comma fields (wrong IP/hostname) and defaulted status to an off-value
> `"online"`. **Deferred to a client+EDR-hardening round:** the remaining client contract-drift/role-guard cluster
> (~10 pages), EDR per-event timestamps (11 pollers stamp poll-time) + `redirect:"error"`, and consolidating the dead
> Enterprise AI-budget route onto the DB-backed budget. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.151.0) — Adversarial review round 57 (DNS-rebinding SSRF in every notification + SOAR outbound path):**
> a five-cluster parallel sweep. WebSocket/push, license/entitlement, and ingestion reviewed **clean**
> (auth-on-upgrade + tenant-bucketed fan-out; Ed25519 license verify with an in-source public key; hashed-token
> ingest with tenant from the principal only). The real finding: **every tenant-controlled outbound dispatch had
> a DNS-rebinding TOCTOU** — the webhook/notification senders (Slack, Discord, Teams, Mattermost, custom-webhook,
> ServiceNow, Jira, ntfy, Google Chat, VictorOps, Splunk HEC) and the SOAR outbound steps (`api_call`,
> `send_notification` webhook, `disable_user`) validated the URL with a **pre-flight** resolve then issued the
> request with global `fetch()`, which re-resolves at connect time. A tenant admin pointing a connector at an
> attacker-controlled TTL-0 hostname could pass the check (public IP) then connect to `169.254.169.254` — a
> blind-SSRF POST into the metadata plane (and a Bearer-token leak for `disable_user`). Same class as the
> round-54 cloud-poller fix. All ~14 dispatch sites now route through `safeFetchJson`, whose connect-time
> `guardedLookup` pins the SSRF check to the socket's actual resolution and refuses redirects + literal metadata
> IPs; verified empirically. gate 208/208, tsc + smoke green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.150.0) — Round 65: ingest durability (spool never replayed, netflow/shutdown loss) + a hot-path ReDoS:**
> a four-way multi-agent sweep (ingest/batch-writer, incident/offense/case lifecycle, notifications, parser engine),
> every finding verified against source. **Ingest —** the durable disk spool (where valid logs are written under
> backpressure/DB blips) was only ever drained once, at **boot** — so logs spilled during a live burst stayed
> invisible to search/detection/correlation until the next restart (days), and the node was pinned in the "spilling"
> capacity state forever; added the missing "capacity-freed → replay" edge (bounded, overlap-guarded, replays only
> when there's spare capacity). The **NetFlow** flush spliced its batch out *before* the insert and only logged on
> error, so a transient DB hiccup silently dropped up to a full buffer of flows every failed flush — now requeued
> (bounded). And graceful shutdown never stopped the **syslog/netflow collectors**, so every clean shutdown lost the
> netflow buffer (process.exit fired before its 500ms flush timer) and raced late syslog parses into torn-down writer
> lanes — the producers are now stopped (and their buffers drained) first. **Parsers —** the strict ReDoS gate for
> untrusted custom-parser / Sigma `|re` regexes missed **adjacent overlapping greedy quantifiers** (`\d+\d+\d+\d+\d+x`,
> `\w+\w+x`, `[a-z]+[a-z]+x`) — a positive-shorthand run the "broad" degree counter skips but which backtracks O(nᵏ)
> and hangs the ingest worker on a ~1KB line (a cross-tenant DoS reachable from an authored parser regex); added a
> precise char-set overlap check that rejects those while still accepting safe disjoint runs like `\d+\s+\w+`. Plus
> `safePort` clamping on three vendor parsers (HAProxy/VPC-Flow/Juniper) that used raw `parseInt` (an out-of-range
> port aborts the whole batch insert). **Incident —** bulk-acknowledging a *resolved* offense left `resolvedAt` set
> (a phantom MTTR sample) — now cleared like the single-item path; and a superadmin compliance view counted open
> offenses across **all** tenants — now scoped. **Notifications:** swept, no defects (already hardened). See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.149.0) — Round 64: a phantom deactivation control, inflated breach risk, dead Sigma rules, false-green SLA:**
> a four-way multi-agent sweep (auth/RBAC, UEBA/BLADE, compliance/reporting, threat-intel/correlation), every finding
> verified against source. **Auth —** the admin "deactivate user" control was a **phantom**: the `users` table had no
> `is_active` column, so `PATCH /api/users {isActive:false}` returned 200 and revoked sessions but never persisted
> anything and no login path checked it — a disabled (offboarded/compromised) account could log straight back in.
> Added the column + idempotent migration and fail-closed enforcement at every entrypoint (password login, MFA-verify,
> OIDC, native session, and API-key). **UEBA —** the breach-likelihood engine divided `kill_chain_progress` (already a
> 0–100 **percentage**) by 14 as if it were a tactic count, over-scaling the 2nd-heaviest feature ~7× → chronic
> false-high breach probability; and the brute-force baseline and detector used **different** auth-failure regexes, so
> a tenant whose failures read "incorrect password" got a spurious severity escalation. **Detection —** long Sigma
> value-lists (e.g. a 30-entry LOLBin `CommandLine|contains`) collapsed into a >500-char regex the correlation engine
> silently rejects → the rule imported enabled but **never fired**; now surfaced as a visible import error instead of a
> silent blackout. Sigma `startswith`/`endswith` on process/command/url fields (which flatten into `message`) anchored
> to the **whole message** with `^`/`$`, missing every event with surrounding args (e.g. `Image|endswith:'\powershell.exe'`
> vs "powershell.exe -enc …"); now substring-matched. Plus a threshold window-count that didn't escape `%`/`_` LIKE
> metacharacters. **Compliance —** the `/api/siem/sla-metrics` alias (the SLA dashboard's source) windowed on
> `resolved_at`, excluding every still-open overdue alert → **100% compliance, 0 breaches** while alerts were in
> breach; now windows on `created_at` like the fixed sibling handler. **Deferred:** making long Sigma value-lists
> actually detectable (an engine-level any-of operator), scheduled-report email delivery, and the PATCH-roles
> reserved-name guard was added. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.148.0) — Round 63: historical-tier query correctness + SOAR paging + endpoint-agent data-loss fixes:**
> a four-way multi-agent sweep (ClickHouse/cold read path, ExQL, SOAR executors, Go processor + endpoint agents),
> every finding verified against source. **Search —** long-range queries silently lost data: the cold/ClickHouse
> fan-out gate fired only past a fixed 30-day boundary, but Postgres physically deletes warm rows at
> `warmRetentionDays` (default **7d**), so any query starting in the **7–30 day window** was served by Postgres
> alone — which no longer held those rows — and the historical tier was never consulted (a ~23-day silent hole).
> The fan-out now triggers on the tenant's actual warm-retention boundary. Two more ExQL correctness fixes: a `|
> where` DB-field filter was dropped for the historical portion of a long-range query (over-inclusive results), and
> `ioclookup … | where ioc_match = true` ignored the page cursor so page 2+ repeated page 1. **SOAR —** the
> `send_notification` executor recorded a step as **successful even when delivery failed** (the Slack/Discord/Teams
> helpers return `{success:false}` without throwing, and a plain webhook 500 set `{sent:false}`) — so a failed
> incident page left the run all-green and the on-call was never told; it now surfaces the failure. **Endpoint
> agent —** the file tailer split a log line into two events when a read landed mid-line (mid-write or the 64KB cap);
> the Windows event watcher advanced its time cursor to the post-query callback time, silently dropping any
> 4624/4625/4634 auth event written while `wevtutil` ran; and the live queue drained only one 100-event batch per
> flush, so a high-volume source out-ran the drain and grew memory without bound (OOM). All three fixed. **Deferred
> (documented):** the ExQL virtual-source predicate (`firewall last 90d`) isn't yet re-applied in-memory to
> historical-tier rows (needs a matcher mirroring ~90 SQL blocks), cross-tier pagination beyond page 1 can still
> duplicate, and the out-of-box SOAR playbook pack has broad content drift (`$var`/`endpoint`/`ipList`) needing a
> coordinated rewrite. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.147.0) — Round 62: fix the HIGH leader-election split-brain + close deferred client/SSE backlog:**
> the multi-node HA leader election (`CLUSTER_LEADER_ELECTION=true`) elected one leader and started the
> cluster-singleton engines (UEBA, retention, tiering, community-sync, …) on it — but had **no demotion path**.
> When a leader's pinned Postgres session died (network blip, failover), `pg_advisory_lock` auto-released and a peer
> was promoted and started its **own** copy of every engine, while the demoted ex-leader **kept its engines running**
> — so both nodes double-wrote shared tenant tables (the exact split-brain the leader gate exists to prevent). Added
> `onLoseLeader` + `fireLost()` to `leaderElection.ts` (fired when the session is lost), made the elected-callback
> registry **persistent** so a re-promoted node re-starts its engines (the old code fired once and dropped the
> callbacks), and wired `stopSingletonEngines()` in `index.ts` to tear down all ~24 leader-only engines in reverse
> order on demotion (added the missing `stop*` exports for asset-risk / community-sync / node-health / update-checker
> and hoisted the agent-health sweep timer). **Client —** the detection-rules editor lost input focus on every
> keystroke (a nested `<RuleForm>` component remounted per render) — now called inline; and federated-search
> auto-select only seeded once, so newly-added instances were never checked — now a union that respects user
> de-selection. **Realtime —** `/api/logs/live` now enforces a per-tenant SSE connection cap (`MAX_SSE_PER_TENANT`,
> default 50) so one tenant can't exhaust the worker's socket budget. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.146.0) — Round 61: client-UI contract-drift cluster + SSE/WS robustness + a dead deception trap:**
> a multi-agent sweep (client React, realtime WS/SSE, deception, provisioning). **Client —** several dashboard
> widgets read fields the API never returns: the "Recent Alerts" widget compared a severity **string** to an
> array (always zero alerts); **Purple Team** was fully broken (the run mutation didn't unwrap the server's
> `{run}`/202, and the coverage view read `overall`/`byTactic` instead of `overallCoverage`/`tacticSummary`, so
> the KPI + matrix were always empty); Network Hierarchy KPIs read a nonexistent `"online"` status and
> `vulnerabilityScore` (real: `active`, `riskScore`); the Fleet Dashboard guarded the page at `admin` while its
> APIs require `superadmin` (admins hit a permanently-broken page); the Retention "Active Policy" card and the
> Widget config modal showed stale data after edits. **Realtime —** `/api/logs/live` (SSE) lacked the `error`
> handlers its siblings have and its writes were un-guarded, so an abrupt disconnect (EPIPE) could crash the
> process — added handlers + write guards; and a WebSocket whose post-handshake auth didn't resolve a user was
> left stranded open forever (now terminated). **Deception —** the shipped "Fake Admin Export API" honeypot sat
> at `/api/v1/admin/export`, which the reserved-namespace guard refuses to register — so it was listed in the UI
> but could never fire; relocated. **Deferred:** the detection-rules form focus-loss (needs a component hoist),
> honey-token *use* detection being unwired, and a dead-code per-tenant AI-budget path — plus the still-open HIGH
> leader-election split-brain. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.145.0) — Round 60: retention data-integrity (archived-log enforcement + can't-delete-un-archived) + asset/DNS/IPFIX:**
> closes the two retention gaps deferred in round 58. **`logRetentionDays` was enforced only on live Postgres
> tables** — but after the warm→cold export (at `warmRetentionDays`, default 7d) logs live only in object storage,
> which retention never purged, so archived logs **outlived the configured window forever** (a compliance/GDPR gap;
> `frozenRetentionDays` defaults to *never*). The audited byte-then-ref deletion is now factored into a shared
> helper and the retention engine purges cold/frozen objects past `logRetentionDays` — gated by the same
> `auto_delete_enabled` opt-in. And because retention and tiering both delete `security_logs` on independent
> cutoffs, a misconfigured `logRetentionDays < warmRetentionDays` could **hard-delete a row before it was archived**
> (permanent loss) — the delete cutoff is now **clamped** so it never touches an un-archived row (strictly deletes
> fewer rows), plus save-time ordering validation. **Asset inventory —** an agent check-in resolved its asset via a
> 500/1000-capped list scan, so past that cap every check-in inserted a **duplicate asset row**; now a targeted
> `(tenant, hostname)` lookup. **DNS/NetFlow —** the DNS-tunneling volume-spike detector only ran for hosts with
> *failed* queries, missing classic tunneling over *successful* queries (now runs for all DNS sources), the DNS
> classifier no longer folds in non-DNS `query` logs (which had suppressed the DGA detector), and the IPFIX template
> parser now consumes the enterprise-field PEN it was skipping (which desynced every field for Cisco ASA / Palo Alto
> / nProbe / YAF exporters). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.144.0) — Round 59: revive the Azure cloud rules + CloudTrail parser enrichment:**
> completes the cloud detection rule-pack remediation (round 58 fixed AWS/GCP). All **15 Azure rules were
> inert** — they AND-ed a `source contains "AzureActiveDirectory"/"AzureActivity"/…` guard, but `parseAzureLog`
> sets `source` to a `/subscriptions/…` resourceId or `azure`, never those tokens. **9 are now fixed** (drop the
> dead guard, match the operationName via `action`) — including corrected literals (`Disable Strong
> Authentication`, `resourceGroups/delete`, `activityLogAlerts/delete`, and `snapshots/beginGetAccess` which
> replaces a bare `snapshot` that also matched routine snapshot *creation*). **6 are explicitly disabled**
> (`enabled:false`) because their discriminator (riskState, the "Global Administrator" role name,
> unfamiliarFeatures, …) lives in a nested property the compact message drops — so they no longer masquerade as
> active coverage. A **minimal CloudTrail parser enrichment** then enables 3 more AWS rules whose signal lived in
> the raw body: a ConsoleLogin **failure** (`responseElements.ConsoleLogin==="Failure"`, which isn't an
> `errorCode`) now carries a `FAILED` marker (enabling the console-login-failure and brute-force rules), and a
> successful login **without MFA** (`additionalEventData.MFAUsed==="No"`) gets a compact `MFA:No` token. Verified
> against the detection corpus: the ConsoleLogin-failure case now fires 3 rules (was 0), 87/87 cases pass.
> **Dashboard KPIs —** `/api/dashboard/metrics` (Active Offenses / Critical Alerts) and `/api/ueba/stats`
> (total profiles / risk distribution) were counted over a **500-row capped page**, so large tenants saw
> undercounted (and, for UEBA, risk-skewed) cards — both now aggregate in the DB. **Deferred:** a HIGH
> split-brain risk flagged in the concurrently-added cluster leader-election (a demoted leader never stops its
> singleton engines) — left to that subsystem's author. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.143.0) — Round 58: revive the (inert) cloud detection rule pack + API-key/IOC/cold-tier fixes:**
> a prior audit found the shipped cloud rule pack was **largely inert** — rules AND-ed a `source contains
> "CloudTrail"/"GCPAudit"` guard, but the AWS/GCP parsers set `source` to the service identifier
> (`iam.amazonaws.com`, `storage.googleapis.com`) and build a compact `message`, so the guard could **never
> match**. This round corrects the AWS (18) and GCP (7) source guards to the value the parser actually emits
> (the message/action conditions already matched), plus specials — GuardDuty (`source equals "guardduty"`), AWS
> Config (`source equals "aws-config"` + `NON_COMPLIANT`), and cross-account AssumeRole (the `sts.amazonaws.com`
> token is the source, not the message) — so **~28 cloud rules now fire**; a self-heal repairs already-seeded
> tenants, not just fresh installs. **API keys —** the per-key resource write-floor called
> `keyAllowsWriteToPath(scopes, req.path)`, but inside sub-mounted routers (`/api/siem`, `/api/soc`) Express
> strips the mount prefix, so a narrowly-scoped key fell back to the coarse "holds any write scope" floor and
> could mutate unrelated resources — now reconstructs the full path. **Threat-intel —** the enrichment merge
> bound the `malicious` verdict to the max-confidence source, but VirusTotal (detection-ratio) and AbuseIPDB
> (0-100 score) use incompatible scales, so AbuseIPDB's higher number could silently flip a real VT detection to
> clean; the verdict is now OR-ed across sources. **Cold tier —** the default NDJSON export to a configured
> bucket wrote **uncompressed** bytes despite the `.ndjson.gz` key (~10× bloat) — now gzipped. **Deferred:** the
> 15 Azure rules (no single source token + several wrong operationName literals) and the AWS/GCP rules whose
> discriminator lives in the dropped request body, plus two retention-lifecycle gaps. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.142.0) — Correctness sweep round 57 (correlation uniqueField, PagerDuty dedup, offense/case SLA):**
> a four-agent sweep across the correlation/Sigma engine, offense/case lifecycle, cloud connectors, and
> notifications. **Detection —** the `uniqueField` (distinct-count) rule setting was compiled away, so ~35 shipped
> rules degraded to plain event counts: "Password Spray" ({threshold:10, groupBy:sourceIp, **uniqueField:user**})
> fired when a **single** account was brute-forced 10× from one IP instead of requiring 10 *distinct* users —
> now `COUNT(DISTINCT user)` when the field maps to a real column; the compiled `in`/`not_in` operators also read
> only the 9-field lowercase cache (so `not_in` on any other field was a no-op that passed every log). **Paging —**
> alert notifications put the alert id at the payload top level while the PagerDuty/VictorOps dedup key reads
> `metadata.alertId`, so every distinct alert from one rule collapsed to a **single** dedup key and on-call was
> **never paged** for the 2nd+ incident; and the email connector reported dropped alerts as "delivered" (and
> tested green) when SendGrid was unconfigured. **Offense/case —** reopening a resolved alert never cleared
> `resolvedAt` (stale MTTR / SLA); case SLA breaches were only flagged when a case was opened/edited, so
> overdue-but-untouched cases showed in-SLA in the KPI and list — now computed live. **Deferred:** the cloud
> detection rule pack is largely inert (rules match a `source`/`message` shape the cloud parsers don't emit) —
> flagged for a dedicated per-rule round. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.141.0) — Closed the three deferred items from round 54:** all three now fixed and verified
> against a real Postgres. **Backups are now cluster-safe:** metadata lived in per-process in-memory arrays,
> so under clustering a backup created on one worker was invisible to the others (list/download/storage-info
> returned per-worker views — a backup made on worker 2 404'd from worker 3). It now persists in a shared
> `backup_records` table (lazy `CREATE TABLE IF NOT EXISTS`, `plain`/`secure` discriminator, salt +
> verification hash), with list/download/delete tenant-scoped **in SQL** (no IDOR) and a cluster-wide
> in-progress guard. **API-key write scopes now confine by resource:** the write-floor only asked "any write
> scope?", so a `write:logs` key could `POST /api/soar/playbooks/import` — now `keyAllowsWriteToPath` maps
> the path to the scope(s) that authorize a mutation there (SOAR→`manage:soar`, threat-intel→
> `manage:threat-intel`, active-response→`respond:actions`, …), falling back to the coarse floor for unmapped
> paths so nothing legit breaks (verified 17 cases). **Backup redaction now names real columns:** both the
> redaction and secure-encryption lists referenced `credentials`/`apiKey`/`apiSecret` on
> `integration_connectors` — columns that don't exist (real: `config`, `credentialSecretId`) — so the
> protection was a silent no-op; the lists now cover the real columns. 3 new gate invariants (#136–138); gate
> 196/196, tsc + smoke green. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.140.0) — Correctness sweep round 56 (ingest capacity/dedup, UEBA decay, SLA window, cross-pipeline parser levels):**
> a four-agent sweep across UEBA/BLADE, the ingest/batch-writer pipeline, compliance/reporting, and parsers.
> **Ingest —** in PG-queue mode the capacity monitor measured `enqueueRate` from the batch writer while the queue
> it drains is filled by a **different** counter, so the rate read ~0 and the `critical`/scale-out trigger
> **never fired** in the exact mode built for horizontal scale-out (now sourced from the queue's own counter); and
> the batch writer lacked a `return` after a CH-success/PG-fail requeue, so it ran the success accounting
> (totalWritten, SSE publish, source-health, AI enrichment) for a batch **not yet in PG** and then **again** when
> the retry landed — double-counting every such event. **UEBA —** risk decay was skipped for tenants with no
> logs in the window, freezing spiked entities at high risk forever; beaconing flagged bulk-imported logs sharing
> a timestamp as C2 "every ~0s"; and a detector's MITRE tactic was mislabeled. **Compliance —** `/alerts/sla/metrics`
> scoped its window on `resolved_at`, silently **excluding open/overdue alerts** and overstating resolve
> compliance — now scoped on `created_at` so a blown deadline counts as a breach. **Parsers —** the Go
> processor's syslog level map never emitted `debug` and disagreed with the TS pipeline on `notice`/`debug`
> severities (same raw line, different level depending on which pipeline handled it); and the CEF normalizer
> mapped **textual** severities (High/Very-High) to `debug` via `Number("High")=NaN`, burying real threats below
> info. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.139.0) — Correctness sweep round 55 (SOAR tenant isolation + SoD, ExQL/cold-tier, broken client editing):**
> a four-agent sweep across ExQL/search, SOAR execution, the ClickHouse/cold-tier read path, and the client.
> **SOAR (security) —** `GET /api/soar/executions?playbookId=…` ignored the tenant filter whenever a
> `playbookId` was supplied, so a user could read **another tenant's** executions (which carry alert contents,
> IPs, hostnames) — a cross-tenant IDOR, now AND-ed with the tenant. The `/execute` route resolved the requester
> as `claims.sub` only while the approval route uses `claims.sub || req.user.id`, so for native-auth logins
> `triggeredBy` was stored null and the **separation-of-duties** guard short-circuited — a user could approve
> their own `requiresApproval` execution (host isolation, run_script); the resolution now matches. And an unknown
> `actionType` returned `status:"success"`, letting a mistyped containment step finish "completed" while doing
> nothing — now it fails. **ExQL —** `timechart` hard-capped at the 500 **oldest** buckets (a `span=1h` chart
> over `last 30d` dropped the newest ~9 days); and the long-range cold/ClickHouse fan-out only pushed a handful
> of fields down and merged the rest **unfiltered**, so `logs last 90d action:denied` returned every historical
> row regardless of the filter — the residual filters are now re-applied in memory. Plus modulo-by-zero NaN, a
> mixed-`port:` negation inversion, and multi-field `stats` summary collisions. **Client —** IOC and
> reference-set **"Edit" created duplicates** (no update mutation — added `PATCH /api/iocs/:id` wiring and a new
> `PATCH /api/reference-sets/:id` route); `sla-config` **crashed** (a return between `useQuery` and `useMutation`
> → "Rendered fewer hooks than expected"); the "Open Alerts" KPI dropped `acknowledged` (and went NaN on a
> missing key); breach-likelihood gauges always rendered a full arc; the roles dialog leaked edit state and its
> role enum rejected `viewer`/`content_developer`; and offense notes didn't refresh after adding. See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.138.0) — Cross-cutting correctness sweep round 54 (input validation, worker reentrancy, tenant isolation, time/math):**
> a four-agent sweep across input validation, error-handling/resource-management, date-time/numeric math, and
> throttling. **Input validation —** bulk & quick IOC import trusted `threatLevel` against a Drizzle enum with
> no DB CHECK, so a single non-string element threw inside the batch INSERT and discarded the **whole batch (up
> to 50k rows)** as a 500 while off-enum strings persisted as under-scored garbage; `POST /api/threat-value-estimates`
> upserted raw `req.body` into the install-wide, tenant-less cost table (a negative/garbage cost poisoned every
> tenant's ROI math); and threat-hunt create/PATCH wrote `status`/`priority`/`huntType` (enums, no CHECK) straight
> from the body. All three now whitelist + bound their inputs. **Resource management —** the retention engine's
> per-tenant loop had no try/catch, so one tenant's DELETE error (deadlock/timeout on a huge backlog) skipped
> **every remaining tenant** that cycle (unbounded storage growth); the alert-stitching, IOC-enrichment and
> supply-chain worker cycles had no reentrancy guard and overlapped themselves under load (double-inserted
> offenses/risks); and fleetMonitor's self-rescheduling timer polled forever after `stop()`. **Time/math —**
> the ingest-queue drain reported `inserted_count` as progress, so redelivery after a restart (ON CONFLICT
> inserts 0 while a full batch drains) read `drainRate=0` and corrupted the capacity state machine; SOC team-MTTR
> averaged over non-resolvers (halving the true figure); the source-health cooldown was AND-ed with the
> status-change, suppressing the critical **silent→dead** escalation (T1562.006) for ~15-20 min; and the
> network-baseline off-hours detector compared a UTC baseline hour against a session-timezone `NOW()`. See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.137.0) — Adversarial review round 54 (cold-tier crypto data-loss, SSRF rebinding, honeypot route-shadow):**
> a five-cluster parallel adversarial sweep, each finding re-verified against source. **Cold tier (HIGH) —**
> encrypted objects became **permanently undecryptable** after a cold→frozen move to a separate frozen bucket:
> the GCM AAD is bound to the object key, but the transition copied ciphertext verbatim while renaming
> `cold/`→`frozen/`, so the read-side AAD no longer matched and every such object was silently dropped from
> queries — now the key is kept stable across the transition. Also fixed an atomicity data-loss: the encrypted
> export stamped its `encryption_*` metadata best-effort then hard-deleted the warm source, so a transient
> failure left unreadable ciphertext with the source gone — the metadata persist now throws to abort before the
> DELETE. **Deception (MED) —** a tenant admin could create a honeypot at a real path (`/api/cases`,
> `/api/auth/user`); because honeypots register `app.all()` before the real routes, it would shadow that
> endpoint for **every** tenant after a restart — now a reserved-namespace guard rejects `/api`, `/downloads`,
> `/assets`, … at both validation and registration. **Cloud poller (MED) —** a DNS-rebinding TOCTOU let a
> tenant SSRF the poller to `169.254.169.254` (cloud-metadata credential theft) because the guard resolved DNS
> but `fetch` re-resolved; added `safeFetchJson`, which pins the SSRF check to the **actual socket resolution**
> (connect-time lookup), refuses redirects, and blocks literal-metadata IPs — verified empirically. Plus an AI
> budget docstring accuracy fix. 4 new gate invariants (#132–135); gate 193/193, tsc + smoke green. See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.136.0) — Deep correctness sweep round 53 (schema throws, dead rules, parser field bugs, offense race):**
> a four-agent deep hunt into the parser extractors, detection-rule content, schema/FKs, and
> concurrency. **Schema —** `POST /api/threat-hunts/:id/escalate` always 500'd because its INSERT named
> a non-existent `offenses.updated_at` (the column is `last_updated`), and deleting any
> correlation/Sigma rule that had ever fired an alert threw a foreign-key violation (500) — the
> referencing alerts are now detached before delete and the FK is `ON DELETE SET NULL`. **Detection
> rules —** three shipped built-ins ("Living-Off-the-Land Binary Execution Chain", "Browser Zero-Day
> Exploitation Attempt", "User Accessing Unusual Number of Distinct Resources") could **never fire**
> because their conditions read log fields (`process_name`/`parent_process`/`event_type`) the engine
> doesn't populate; rewritten to match the message. **Parsers —** `normalizeLevel` mapped the full
> words "emergency"/"notification" to `info` (a vendor's highest-severity event fell below the routine
> floor); the PostgreSQL and LEEF parsers produced Invalid Dates (non-US timezone abbrevs / epoch-millis)
> that silently replaced the real event time with ingest time; Palo Alto SYSTEM logs read
> destinationIp/user from the wrong CSV columns; and Zeek `ssl.log` wrote the TLS version into
> `protocol`. **Concurrency —** the auto-offense dedup had a TOCTOU race (`FOR UPDATE` on a zero-row
> match locks nothing, and the insert ran outside the transaction) that created duplicate offenses +
> duplicate AI-narrative spend under concurrent/multi-worker load — now serialized with an advisory
> lock. Plus a seeder enum-drift fix (seeded alerts were invisible to status/category filters). See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.135.0) — Detection & correlation rule authoring guide:** a new
> **[DETECTION_RULES_GUIDE.md](docs/DETECTION_RULES_GUIDE.md)** documents how to write, tune, and deploy
> detection rules — verified line-by-line against the running engine (no aspirational syntax). It covers rule
> anatomy, the **14 match operators** the pipeline actually implements (`contains`/`regex`/`in`/`gt`/`exists`/…),
> the `threshold`/`groupBy`/`uniqueField` volumetric model, the 4 KB input cap + `isSafeRegexShape` ReDoS
> limits, MITRE mapping, four worked examples drawn from the shipped rule pack, the `/api/correlation-rules`
> CRUD + test/backtest endpoints (with the correct field aliases and the `timeWindow`→`timeWindowMinutes`
> verbatim-store caveat), UI authoring, and how alerts auto-trigger SOAR playbooks via `triggerConditions`.
> Added to the docs index. Docs-only change — no code touched.

> **Previous (2.134.0) — Correctness sweep round 52 (AI ACL/budget, suppression expiry, forensic signature, OIDC refresh):**
> a four-subsystem multi-agent audit (AI/ML, suppression/hunt, backup/evidence, SAML/SSO/mTLS)
> surfaced verified defects, several security-relevant. **AI —** a restricted user's per-user model
> ACL was bypassed by the process-level env-key fallback (a disabled/undecryptable allowed model fell
> through to the platform `ANTHROPIC_API_KEY`, a model outside their allowlist); and the live per-log
> AI path called the model with **no budget gate and no usage recording**, so a tenant past its monthly
> `ai_token_budget` still incurred unbounded cost on the highest-volume path. **Suppression —**
> `createSuppressionRule` silently discarded the caller's `expiresAt`, so a *temporary* suppression
> created with only an expiry got `expires_at=NULL` and became **permanent**, silently dropping real
> alerts forever. **Forensic export —** the HMAC signed only the evidence hash, leaving the
> chain-of-custody timeline and the "Created By" attribution **unsigned and forgeable** while
> verification still passed — a recipient could rewrite custody on a legal/IR bundle; the signature now
> binds the full envelope. **OIDC —** the token-refresh path skipped the DB role/tenant re-stamp the
> valid-token path enforces, so a deprovisioned user got one more request at their stale privilege. Plus
> defense-in-depth: dropped the untrusted `claims.role` IdP fallback at several straggler role checks,
> defanged the compliance-report CSV export, and fixed a secure-backup truncation off-by-one. See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.133.0) — Documentation index + navigability:** the ~35 shipped guides are now catalogued in a
> complete, categorized **[documentation index](docs/README.md)** (previously only 4 of them were listed, and
> the root-doc links were broken). The top-level README gained a **Documentation** section linking the hub and
> the key guides by task (first-run, deploy/TLS/ClickHouse, config, API/SDK, ingestion, AI models, auth/RBAC,
> agent/XDR, threat intel, hardening). All 38 catalog links verified resolving; the ExQL search language is
> pointed at its authoritative in-app reference (`GET /api/exql/syntax`) with the real pipes/operators listed
> (no invented syntax). Docs-only change — no code touched.

> **Previous (2.132.0) — Full code review, part 2 (data-loss, DoS, cross-tenant, false-positive fixes):**
> the second wave of fixes from the whole-codebase sweep — 15 verified defects across storage, detection,
> routes, mobile, AI, syslog, UEBA, and the client. **HIGH:** ExQL `dedup <field>` ran an unbounded
> `SELECT DISTINCT ON` (the `.limit(50000)` was dead code) → multi-tenant OOM — now capped. **Data loss:**
> the default NDJSON warm→cold export persisted only 9 of 17 fields then hard-deleted the Postgres source
> rows, so `user`/`action`/`protocol`/`port`/`threatScore`/`hostname`/`application`/`iocs` were permanently
> gone for the 90–180d window — now the full field set is written. **Cross-tenant:** `/api/fleet/*` returned
> **every tenant's** node inventory + fanned out critical alerts to any tenant-scoped admin — now
> superadmin-gated (matching the node registry). **Detection correctness:** the correlation threshold count-
> clause translated a JS regex to Postgres `~*` (which rejects `(?=…)` and mis-handles `\b`) → the alert
> silently never persisted — now counts-all; ClickHouse fan-out rows weren't camelCase-normalized (blank UI
> columns) — now normalized. **Safety/abuse:** mobile "execute playbook" was a no-op that bypassed the
> approval gate and inflated the counter — now runs through the engine; the AI `/probe-endpoint` gained the
> DNS-resolving SSRF guard + `redirect:"error"`; the two `/investigate` LLM routes gained `aiSearchLimiter`;
> syslog FAST_LANE no longer stamps every merged line with the first source IP; breach-calculator PATCH now
> clamps negative record counts; two UEBA false-positive sources fixed (login-hour stddev floor); offenses
> KPI cards read the full dataset; plus AI-parser global-promotion, IOC-scan caps, and an agent download OOM
> cap. Five new gate invariants (**182 total**). `tsc` clean; smoke 13,882. A few larger items (attack-chain
> windowing, causality host/user pivots, agent TLS-default posture, cluster-update cleartext) are documented
> follow-ups. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.131.0) — CRITICAL: restore ~1,700 silently-disabled correlation rules (full code review, part 1):**
> a whole-codebase adversarial sweep (11 parallel reviewers over ingestion, storage, detection, routes, AI,
> SOAR, integrations, client, agent, cluster, auth) surfaced a **CRITICAL detection blackout** tracing back to
> a ReDoS guard. The `broadUnboundedQuantifierCount ≥ 3` shape-reject (added round 69 for untrusted user
> parsers) is reached by the correlation engine via `realtimePipeline`'s `safeRegex`, and it **false-rejected
> ~1,700 of ~1,800 shipped correlation rules**: the vendor rules are big alternations like
> `(DCOM.*lateral|impacket.*dcom|dcomcnfg.*remote)` where each `.*` is in a *separate* `|` branch (which do not
> compound backtracking), but the counter summed across branches → `regex undefined` → `rx?.test() ?? false` →
> the rule never fired, for every tenant. Empirically confirmed: 1,725/1,838 rejected — a blackout across
> DCOM/SMB lateral movement, LSASS dumping, webshells, cloud IAM abuse, and ~1,700 more. **Fix:** the counter
> is now **alternation-aware** (max across `|` branches, sum within a concatenation), and the trusted,
> 4 KB-capped correlation path uses a catastrophe-**shape** gate (`isSafeRegexShape`: nested quantifiers,
> adjacent `.*.*`) instead of the strict user-parser gate. Verified against the real functions: **0 / 1,838
> vendor rules rejected** now, while `.*a.*a.*a.*a.*b` is still rejected on the untrusted path and `(a+)+`/`.*.*`
> shapes still blocked. Timing proof: vendor multi-anchor rules run 0.04–2.2 ms on adversarial 4 KB input; the
> single-char-anchor attack is 46 ms→775 ms (doubling/char). Two new gate invariants (**177 total**). More
> fixes from the sweep follow. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.130.0) — ClickHouse cold-tier DDL fix, validated against the real engine (round 73):**
> ran the app's actual ClickHouse schema + insert + read queries through a real ClickHouse engine
> (chDB, in-process) and found a latent **HIGH** defect static review had missed: the `security_logs`
> DDL declared `raw_line String CODEC(ZSTD(3)) DEFAULT ''` — but ClickHouse grammar requires **DEFAULT
> before CODEC**, so `CREATE TABLE security_logs` raised a syntax error. `initSchema()` swallows errors
> as "non-fatal" (tables may already exist), so the failure was silent: the table was **never created**
> and every cold-tier insert then failed — the entire ClickHouse tier was dead on any real deployment,
> masked by the "OK" health the previous round also fixed. Reordered to `DEFAULT '' CODEC(ZSTD(3))`
> (canonical, valid on all ClickHouse versions). **Verified end-to-end:** the corrected schema (all 4
> tables + 3 materialized views), a 2-tenant insert, the tenant-scoped `positionCaseInsensitive` search +
> count read path, tenant isolation, and eps/source/threat materialized-view population all pass against
> the real engine. Added a regression invariant that rejects any CODEC-before-DEFAULT column
> (**175 total**). `tsc` clean; smoke 13,882.

> **Previous (2.129.0) — ClickHouse in the production stack + honest health (round 72):**
> the audits flagged that ClickHouse (the cold/warm log-storage tier for 500k+ EPS) was present in the
> root Docker compose but **missing from the `deploy/` production stack**, while System Health showed it
> as a green "OK" even when it wasn't installed. Both fixed. **ClickHouse wired into `deploy/`** —
> `deploy/docker-compose.yml` now runs a localhost-bound ClickHouse service (mounting the repo's
> `docker/clickhouse` config/users), and the app service gets `CLICKHOUSE_URL`/`USER`/`PASSWORD`/`DB` +
> a `depends_on: service_healthy` gate. The app auto-creates its ClickHouse schema on boot and still falls
> back to PostgreSQL for every tier when `CLICKHOUSE_URL` is unset (so small/lab installs are unaffected).
> **Honest health —** an unconfigured ClickHouse now reports a distinct non-alerting **`disabled`** state
> ("cold-tier storage OFF — Postgres serves all tiers"), not a misleading green `ok`; `reconcile` treats
> `disabled` like `ok` (never opens an alert), so operators can tell at a glance whether the cold tier is
> actually live. DEPLOYMENT.md documents the tier and the optional/fallback behavior. Two new gate
> invariants (**174 total**). `tsc` clean; smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.128.0) — Operational-readiness round 71 (turnkey TLS profile, SOAR counter, deploy docs):**
> closing the operational gaps the external audits flagged. **Turnkey production TLS —** a new
> `deploy/docker-compose.tls.yml` overlay adds a [Caddy](https://caddyserver.com) reverse proxy that
> terminates HTTPS and proxies to the app over the internal network (the app is already bound to
> `127.0.0.1`, never publicly reachable except through the proxy). TLS is zero-config: by default Caddy
> serves a locally-trusted self-signed cert (`EXSIEM_TLS_MODE=internal`) — instant HTTPS, no cert files;
> set `EXSIEM_DOMAIN` + an email in `EXSIEM_TLS_MODE` for automatic Let's Encrypt. This also resolves the
> "COOKIE_SECURE breaks login" report: with TLS terminated and `X-Forwarded-Proto` forwarded under
> `trust proxy`, secure session cookies work as intended. **SOAR execution-counter fix —** the demo
> seeder inserted `soar_playbook_executions` rows without reconciling the parent playbook's
> `executionCount`/`successCount`/`lastExecutedAt`, so the UI showed 0 executions while the history tab
> had rows (a real data-consistency defect an audit caught); the seeder now bumps the rollups like the
> live `executePlaybook()` and `megaSeeder` already do. **Deployment docs —** DEPLOYMENT.md now leads with
> a "deployment modes" matrix (lab HTTP vs production HTTPS vs VM) plus AI-model provisioning
> (Claude/OpenAI/local Ollama-compatible) and demo-data steps, closing the discoverability gap. One new
> gate invariant (**172 total**). `tsc` clean; smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.127.0) — External-audit remediation round 70 (Bearer-ingest regression, ingest scope, session double-init):**
> a third-party static code audit of the current build (Manus AI) surfaced a set of verified defects, four of
> which were confirmed against the tree and fixed. **HIGH — Bearer machine-ingest regression:** `/api/logs/ingest`
> and OTLP `/v1/logs` resolved the agent tenant by calling `storage.getLogAgentConfigsByTokenHash(...)` — a method
> that **does not exist**; the optional-chain silently returned `undefined`, so Bearer-token log ingestion failed
> to resolve a tenant (silent 401) while X-API-Key and the endpoint-agent path kept working. Both call sites now
> use the real `getAgentByTokenHash`. **Least-privilege ingest scope:** the API-key ingest check accepted any
> write-ish scope (`use:ai`, `write:cases`, …); it now specifically requires `write:logs` (or admin), so a key
> scoped for another write area can no longer inject logs. **Session double-init:** `getSession()` + `passport`
> middleware were mounted twice (once in `index.ts`, again in `setupAuth`), running the whole session/passport
> stack — with `rolling:true` — twice per request; the duplicate in `setupAuth` is removed (single init in
> `index.ts`). **Version drift:** the `VERSION` file (2.4.0) disagreed with `package.json` — now unified.
> The audit's other items were triaged: the "six broken API paths" are the auditor's guessed paths (the real
> routes exist and respond); TLS/reverse-proxy and public compose ports are deployment-profile guidance; the
> syslogWorker `.ts`/`.js` startup already has a fallback+clear error; AI-model provisioning is expected on a
> fresh install. Three new gate invariants (**171 total**). `tsc` clean; smoke 13,882. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.126.0) — Security-hardening sweep round 69 (custom-parser ReDoS, WS session, redirect SSRF, queue OOM):**
> five parallel adversarial reviews over fresh surfaces (custom-parser/Sigma import, websocket/event-queue,
> export/report/backup crypto, node/fleet enrollment, saved-search/integration SSRF) surfaced one **HIGH**
> and four MED verified defects. **HIGH — custom-parser catastrophic ReDoS:** `isSafeRegex` only rejected
> *adjacent* `.*.*`; the non-adjacent greedy-star class `.*X.*Y.*Z…` (degree ≥3, O(nᵏ) backtracking) sailed
> through and, once persisted as a custom parser or imported via a Sigma `|re` modifier, ran on the ingest
> hot path — `.*a.*a.*a.*a.*b` empirically hangs the event loop at n≈1000, a cross-tenant ingest DoS. The
> guard now counts overlap-capable unbounded quantifiers (`.`, `[^…]`, `\S \D \W`) and rejects degree ≥3,
> while still permitting the ubiquitous safe shapes (IPv4 `\d+\.\d+…`, email, key=value, degree-2 `.*x.*y`).
> **WebSocket stale session:** a socket authenticated once at handshake and streamed its tenant's live feed
> for the socket's whole lifetime — even after logout or an admin session-revoke; the heartbeat now
> re-validates the backing session (~5 min) and drops revoked sockets. **Redirect SSRF:** the export
> webhook/HEC *test* fetches vetted the initial URL with `isPublicFetchUrlSafe` but followed 3xx redirects
> (TOCTOU to `169.254.169.254`/internal) — now `redirect:"error"`. **Event-queue OOM:** the dead-letter
> queue (full raw payloads, all tenants) was the one unbounded structure — now a drop-oldest ring buffer.
> Plus a LOW fleet-monitor IPv6 canonicalization gap (expanded `0:0:…:1` past the loopback blocklist).
> Export/report/backup crypto, IOC-enrichment SSRF, node-secret handling reviewed **clean**; a MED
> node-enrollment tenant-binding item was triaged as deployment-dependent and deferred (no unsafe change).
> Five new gate invariants (168 total). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.125.0) — Correctness sweep round 51 (CH write path, agent collection, client UI):**
> a four-subsystem multi-agent audit (Go processor/agents, client React, realtime/WS/Kafka/CH,
> provisioning/licensing) surfaced verified defects across the ingest tail and the UI. **ClickHouse
> write path —** the batch writer's CH insert omitted the parsed `port`/`protocol`; because the PG
> rawPayload is nulled once CH holds the row (CH becomes the store of record), those network fields
> were permanently lost for any query served from the CH tier. And the AI threat-summary read the
> `threat_hourly` materialized view, which is **permanently empty** — AI category is applied
> post-insert via an `ALTER…UPDATE` mutation, and ClickHouse mutations don't fire materialized views,
> so the dashboard always showed nothing; it now aggregates `security_logs` directly. **Endpoint
> agent —** the Windows Security-event watcher capped each poll at 20 events then advanced its cursor
> to wall-clock now (silently dropping every logon past the newest 20 on a busy host), used a `>=`
> boundary (duplicates), and dumped old historical events on startup — now seeded, strict-`>`, and
> raised to 500; plus a file-descriptor leak in the log tailer on read error. **Client UI —** the
> case Assign-To dropdown crashed (Radix rejects `value=""`); the offense SLA badge labelled every
> *closed* offense "SLA Breached" regardless of when it closed; an AI-generated rule's seconds value
> was written into a minutes field (60× error); the security Login-History hid fetch failures behind
> "No login events"; the federated-search instance checkboxes were inverted; the alert KPI cards
> reflected the filtered fetch instead of global totals; and the executive dashboard could
> white-screen on a partial payload. The HIGH Go-processor Kafka-durability item (offset commit
> decoupled from durable persistence) is a documented, deliberately-deferred consume-loop change. See

> **Previous (2.124.0) — Security-hardening sweep round 68 (SOAR self-approval, cost abuse, authz):**
> three fresh-threat-class reviews — resource-exhaustion / expensive-operation abuse,
> information disclosure, and authorization/business-logic — surfaced three verified MED
> defects (info-disclosure reviewed clean). **SOAR separation-of-duties bypass:** a
> `requiresApproval` playbook (the human checkpoint for host isolation / `run_script`) could
> be **self-approved** — one analyst triggered it (`triggeredBy = self`) and then approved
> their own execution, fully defeating the gate; approval now rejects `requester === approver`.
> **Cost abuse (×2):** the causality-engine `analyze`/`offense` routes ran heavy tenant-wide
> graph computation with no role gate (any viewer could trigger it, unlike every sibling
> engine) — now `requireAnalyst`; and the two autonomous-investigation LLM endpoints lacked the
> tight `aiSearchLimiter` their sibling `/ai-analyst/investigate` has (per-id dedup didn't
> throttle distinct ids, so an analyst could burst ~500 LLM investigations / 15 min) — now
> rate-limited. RBAC hierarchy/operators, offense/case state machines, tenant isolation, secret
> masking, and error handling all reviewed **clean**. Three new gate invariants (163 total). See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.123.0) — Correctness sweep round 50 (vuln reconcile, compliance, offense lifecycle, threat-intel, scheduler):**
> a four-subsystem multi-agent audit surfaced nine verified defects (2 HIGH). **Vulnerability management —**
> a failed or empty inventory pull silently marked **every** one of a host's vulnerabilities "resolved":
> the OSV scan returned an empty match set for a transient OSV outage / cold cache / unversioned
> inventory exactly as it did for a genuinely-clean host, and the reconcile loop resolves any active
> finding not in the match set — so a real unpatched host flipped to a false all-clear. The scan now
> signals "did not complete" (distinct from "clean") and callers leave findings untouched, mirroring the
> Windows-update guard. **Compliance —** SOC2 CC6.1 and NIST PR.AC attested **pass with zero evidence**
> (an empty tenant has 0 failed logins, which satisfied the `< 100/200` threshold, and neither could ever
> score "fail"); they now fail closed when no access logs exist. **Offense lifecycle —** the mobile
> status PATCH had no terminal-state guard (a closed/false_positive offense could be silently reopened)
> and, like the SOC bulk update, never maintained `resolvedAt` — corrupting MTTR; both now mirror the
> canonical single-item PATCH. **Threat-intel —** the IOC-enrichment private-IP check was case-sensitive
> and missed loopback/8, link-local (incl. the `169.254.169.254` metadata address), CGNAT, and
> uppercase IPv6, leaking internal addresses to VirusTotal/AbuseIPDB — replaced with the hardened
> sibling. **Scheduler —** the multi-replica report dedup was a read-then-CAS that could double-fire
> (duplicate artifacts + deliveries); replaced with a single atomic time-guarded claim. Plus a NetFlow
> port-scan window fix (busy gateways no longer stay permanently flagged). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.122.0) — Security-hardening sweep round 67 (session/CSRF, cache, timing-safe):**
> three fresh-threat-class reviews — session/cookie/CSRF posture, cache-key cross-tenant bleed,
> and non-constant-time secret comparisons — all reviewed **clean, no live exploitable defects**.
> Session cookies are `httpOnly` + `sameSite: 'lax'` + secure-in-prod with the id regenerated on
> every privilege transition, `SESSION_SECRET` fails fast (no default), and CORS is a strict
> allowlist — so CSRF is blocked by SameSite. Every tenant-scoped cache includes `tenantId` in its
> key with invalidation aligned to the set keys. Every *live, attacker-reachable* secret/token/HMAC
> compare already uses `crypto.timingSafeEqual` with a length guard. One latent hardening applied:
> `verifyBundleIntegrity` (a forensic-bundle verifier, currently unreferenced dead code) compared
> its HMAC signature with `!==`; switched to a length-guarded `timingSafeEqual` so it can't become a
> timing-forge oracle if ever wired to an import endpoint. One new gate invariant (160 total). See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.121.0) — Correctness sweep round 49 (EDR ingestion, write-path fields, route authz, UEBA):**
> a four-subsystem multi-agent audit surfaced nine verified defects (4 HIGH). **EDR/cloud ingestion —**
> the 17-platform EDR poller advanced its cursor *unconditionally*, discarding the batch writer's
> `dropped` count; when ingest backpressure shed a fetched page (spool off) the cursor still moved past
> those events, so the next poll never re-fetched them — permanent silent log loss. It now uses the
> same zero-loss cursor gate the cloud API poller already had (hold the cursor when anything was shed;
> re-delivery is idempotent by id). **Write path —** the HTTP/OTLP/agent ingest path never copied the
> parser's `port`/`protocol`/`iocs` into their first-class columns, so IOC-pivot detection and network
> analytics saw NULL for every event that didn't arrive over syslog; and events shed at lane capacity
> were **acked as success**, so OTLP/HTTP clients never retried — both fixed. **Authorization —** two
> state-changing routes shipped without an admin guard: `POST /storage/tier-cycle` (a cross-tenant
> hot→cold migration for *all* tenants — a viewer could force an expensive DoS) and
> `POST /ai/ollama-discover` (registers AI models and repoints the default model *globally* — a viewer
> could redirect the AI used for analysis); both now require admin. **Integrations —** a re-saved
> masked secret (`••••••••`) overwrote the real stored credential for token/key-only providers; the
> stored value is now preserved. **UEBA —** the network `off_hours` detector could never fire (any hour
> ever seen counted as "typical", so 24/7 hosts and one-off late-night events suppressed it) — now
> frequency-weighted; plus a `blade:profiles` pagination-count fix and a corrected MITRE mapping. See
> [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.120.0) — Correctness sweep round 48 (detection hot path, ExQL, cold-tier fan-out, SOAR):**
> a four-subsystem multi-agent audit surfaced nine verified defects. **Detection engine —**
> the ReDoS input cap (truncate a rule's regex input to 4 KB) lived only in an interpreted fallback
> that never runs; the compiled hot-path closures ran ~1,839 message-regex rules against the
> *untruncated* field, so a 64 KB log line against a super-linear rule regex stalled the synchronous
> ingest path for **every** tenant — the cap now lives on the path that actually executes. And the
> compiled string ops read only the 9 pre-lowered cache fields, so `not_contains`/`not_in` on any
> other field (`url`, `hostname`, …) evaluated to **true for every log** — a user rule fired on the
> whole stream; they now read the raw field. **ExQL —** `offset` was consumed only by the `logs`
> source, so paging `alerts`/`offenses`/`iocs`/… re-returned page 1 forever (now threaded through all
> 11 sources with a stable `id` tiebreaker); the `alerts` source discarded the sort *field* (always
> `createdAt`, so `sort severity desc` returned the newest not the most severe); and
> `not_between`/`not_in_numeric` weren't NULL-inclusive, so `NOT port:22,23` silently dropped
> null-port events. **Cold tier —** the ClickHouse long-range fan-out capped its query at the 30d
> boundary while Postgres only physically retains ~7d, leaving the **[7d, 30d] window served by
> neither tier** (silently missing rows); CH now spans the full range with id-dedup against the PG
> overlap. **SOAR —** enrichment results dropped the surfaced indicator `value`, so a
> `block_ip source:enrichment_result` step blocked the *input* IOC instead of the C2 the lookup
> found; the out-of-box `condition` string-DSL branch (`trueAction: escalate`) was dead code; and
> `onSuccess: end` was ignored on non-condition steps. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.119.0) — Regression guards for the recent correctness/security fixes (2.116–2.118):**
> a new DB-free suite (`tests/recent-fixes-regression.test.ts`, 36 assertions, wired into the
> `typecheck-and-tests` CI job) locks in every fix that can be proven without Postgres so a future
> refactor can't silently undo it: the agent installer embeds `tlsVerify=true` for `https://` across
> all five generators (linux/macos/windows/docker; F3); the parser survives an out-of-range timestamp
> token without collapsing a fully-parsed event to `parse_error`; parser-extracted IOCs are carried
> through the gate in `parsedFields.iocs`; correlation `groupBy` snake_case aliases (`src_ip`,
> `source_ip`, `dst_ip`, …) normalize to canonical camelCase keys; and error-log redaction
> (`deepRedact`) recurses, matches sensitive keys by substring, collapses a sensitive parent's whole
> subtree, and is depth-capped against cyclic/adversarial input. Two small supporting exports
> (`normalizeGroupByField`, `deepRedact`) were surfaced for direct testing — no behaviour change. The
> DB-backed behaviours (ExQL negation, ingest-key policy, alerts dedup, AI-key decrypt resilience)
> stay covered by the http-integration + fresh-db-smoke suites. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.118.0) — Audit follow-ups (global hardening middleware, OIDC audit id, signed Node keyring):**
> the three deferred items from the 2.117.0 audit remediation. **Hardening middleware is now
> global:** `requestId`/`sanitizeBody`/`preventPathTraversal`/`detectSQLInjection` ran only inside
> `registerRoutes()`, so the routes registered earlier (native auth/register, TLS-cert install,
> license activation) skipped **prototype-pollution stripping** and the path-traversal / SQL-pattern
> checks; they're now registered in `index.ts` right after the body parsers, before any route.
> **OIDC session-audit id:** the callback recorded the session-audit row with the pre-regeneration
> id (which `session.regenerate()` immediately discards), so the forensic trail pointed at a
> non-existent session; recording now happens after regeneration, using the final id. **Installer:**
> the Node install no longer pipes a remote script into root `bash` — it fetches NodeSource's GPG
> key, dearmors it into an apt keyring, and installs signature-verified via apt (checksummed-tarball
> fallback unchanged). The duplicate session/passport init (F5a) is intentionally left as-is — it
> works today and deduping it blind risks the auth path. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.117.0) — External audit remediation (trust-boundary hardening):**
> a third-party static audit flagged inconsistent application of existing controls at trust
> boundaries; each finding was re-verified against current source, and six were fixed. **HIGH —
> machine log ingestion bypassed the API-key policy:** `/api/logs/ingest` and the OTLP path
> accepted any active x-api-key, skipping the source-IP allowlist, write-scope check, per-key rate
> limit, and usage recording the central middleware enforces — a leaked or read-only key could
> inject logs from any host; now all four are applied (legacy unrestricted keys unaffected).
> **HIGH — generated agents defaulted to TLS-verification OFF:** installer configs embedded only
> url+apiKey, so an agent against an HTTPS SIEM ran with `rejectUnauthorized=false` (MITM could
> steal the Bearer key / push active-response); all five installer generators now embed
> `tlsVerify=true` for `https://` URLs. **HIGH — quick-start compose + 1-hop proxy trust** let a
> direct caller spoof `X-Forwarded-For` to forge `req.ip`; set `TRUSTED_PROXY_HOPS=0` for the
> proxy-less compose. **MED — error-log redaction was shallow** (nested secrets + query strings
> logged in the clear); now recursive. **MED — installer** re-validates DB identifiers after CLI
> parsing. **LOW —** removed committed runtime log artifacts. Riskier ordering changes (security-
> middleware placement, duplicate session init, curl\|bash NodeSource) were deferred and flagged.
> See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.116.0) — Correctness sweep round 48 (query, ingest, correlation, cold-tier):**
> a four-subsystem multi-agent audit turned up six verified defects. **ExQL** — the `alerts`/
> `offenses` search sources ignored the query OPERATOR and looked at the field only, so
> `status != resolved` returned *only* resolved and `message not_contains foo` returned rows that
> *do* contain foo (exact-opposite results); now operator-aware with NULL-inclusive negation, plus
> a stable sort tiebreaker so paginated log reads don't skip/duplicate rows. **Ingest** — a
> parser timestamp helper threw a `RangeError` on an out-of-range-but-regex-valid date token,
> collapsing a fully-parsed event into a `parse_error` row and discarding every extracted field;
> and parser-extracted **IOCs (hashes/URLs/CVEs) were dropped** on every non-fast-lane ingest so
> detection/enrichment couldn't pivot on them. **Correlation** — ~97 out-of-box threshold rules
> author `groupBy` in snake_case (`src_ip`/`source_ip`/`dst_ip`), which silently disabled grouping
> and made the window count run **tenant-wide with no per-group cooldown**, firing spray/scan rules
> on unrelated hosts; the aliases are now normalized to real columns. **Cold tier** — when
> ClickHouse is enabled, warm→cold re-inserted rows already written at ingest into the same
> dedup-less MergeTree, **doubling long-range results and every EPS/source/threat rollup**; removed
> the redundant insert. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.115.0) — Security-hardening sweep round 66 (upload / deserialization / proto-pollution):**
> three fresh-threat-class reviews — file-upload/multer (incl. zip-slip/zip-bomb), import &
> deserialization parsers (Sigma YAML, STIX/OpenIOC XML, MISP, dashboard/playbook import), and
> prototype-pollution across every recursive merge / dynamic-key write — all reviewed **clean,
> no exploitable defects**. The upload paths sanitize filenames, use server-controlled
> tenant-scoped storage keys, read archives to memory (no `extractAllTo`, so no zip-slip) with
> uncompressed-size caps, and force `attachment` + `nosniff` on download; the YAML importer uses
> `js-yaml` v4's safe default schema (no `!!js/function`), there is no XML/XXE surface, imported
> rule regexes go through `isSafeRegex`, and a global `sanitizeBody` middleware strips
> `__proto__`/`constructor`/`prototype` from every request body (verified reaching every handler).
> One consistency hardening applied: the SOAR `storeAs` output-alias write now shares the same
> `PROTECTED_CONTEXT_KEYS` guard as `set_variable` (it was single-level and non-exploitable, but
> is now guarded for parity). One new gate invariant (159 total). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.114.0) — CI: removed the CodeQL workflow (all jobs green):**
> the `CodeQL` workflow's `Analyze` jobs ran but always failed at the result-upload step —
> *"code scanning is not enabled for this repository"* — because code scanning requires GitHub
> Advanced Security, a paid add-on for private repos, so the jobs could never go green and only
> added red noise. Removed the workflow; **CI is now fully green**. It can be restored (and code
> scanning enabled under repo Settings → Advanced Security) if the repo goes public or the add-on
> is acquired. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.113.0) — HIGH: ClickHouse fails to start on 24.3+ (shipped docker config):**
> the shipped `docker/clickhouse/users.xml` overrode the built-in `default` user with only a
> `<networks>` element, but ClickHouse **24.3+ requires every user to declare an auth method**, so
> the server aborted at boot (*"Either 'password' … or 'no_password' … must be specified for user
> default"*, `BAD_ARGUMENTS`). This is a real deployment defect — **any install using the shipped
> docker-compose ClickHouse config on 24.3+ would have ClickHouse fail to boot**, silently disabling
> the cold-tier/ClickHouse features. Fixed by declaring `<no_password/>` explicitly (keeps `default`
> passwordless and loopback-confined, satisfies the 24.3 parser). Found via a new diagnostic in the
> `clickhouse-schema` CI job that dumps the container's *internal* `err.log`/`.log` on failure — the
> error was previously invisible because ClickHouse logs to files, so `docker logs` showed only the
> entrypoint banner. Every functional CI job is now green. The two CodeQL `Analyze` jobs report a
> repository *configuration* error ("code scanning is not enabled") — a GitHub Security setting for
> the repo owner, not a code issue. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.112.0) — HIGH: AI dashboard survives a stored-key decrypt failure (key rotation):**
> the AI/system status endpoints (`/api/ai-models`, `/api/ai-model-status`, `/api/ai/stats`,
> `/api/system-status`) all read `getAiModels()`, which decrypts each model's stored API key.
> `decryptField` **throws** when a stored key can't be decrypted — and the list mapped it over
> every row, so **one un-decryptable key 500'd every one of those endpoints**, blanking the AI
> section of the dashboard. That is precisely what happens on a `FIELD_ENCRYPTION_KEY` rotation
> (or ciphertext corruption): a routine key change would take the whole AI dashboard down until
> every key was re-entered. Decrypt now degrades gracefully — an undecryptable key is logged and
> that row returns a null key (operator re-enters it), the rest of the model stays usable, and
> the endpoints keep serving. Surfaced by a new self-diagnosing step in the API-coverage sweep
> that dumps the failing endpoint's body + server stack on any 5xx. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.111.0) — Integration-suite green-up (fresh-DB 500, dup route, audit accuracy):**
> a follow-on pass driving the DB-backed CI integration suites toward green surfaced real
> defects and false positives. **Fixed a fresh-install 500:** `GET /api/assets/risk-summary`
> queried `asset_risk_scores` — a table created lazily by the risk-scoring engine, not by
> `drizzle-kit push` — so on a brand-new install the raw SELECT threw *"relation … does not
> exist"* and 500'd; it now returns `[]` (no scores computed yet is not a fault), catching
> only the undefined-table error so genuine failures still surface. **Removed a shadowed
> duplicate route:** `POST /api/ueba/analyze` was registered twice — the `featureRoutes.ts`
> copy had a weaker authz chain (no `requireAnalyst`) and was dead code behind the canonical
> analyst-gated handler; deleted. **Sharpened two static audits** (both were false-positiving,
> not real bugs): the UI dead-link and route-manifest scanners scraped `/api/…` literals out
> of `invalidateQueries` cache predicates and reported phantom missing routes, and the
> auth-coverage audit didn't recognize the agent Bearer-key primitive (`authenticateAgent`)
> so it flagged 7 correctly-authenticated agent/ingest endpoints — the scanners now strip
> comments/cache-predicates and recognize agent-key auth. See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.110.0) — Fresh-DB smoke test in CI (clean-install runtime confidence):**
> the rest of CI runs DB-free suites that prove `shared/schema.ts` *declares* the right
> shape, but nothing proved that `drizzle-kit push` actually *creates* every table on a
> clean Postgres — the one gap source-level assertions can't close. That gap is exactly
> where a stale-deploy audit went wrong (a running instance was missing the `agent_groups`
> table because an old DB had been reused instead of pushed). The new **Fresh DB smoke**
> workflow provisions a throwaway Postgres, applies the schema the way a real clean install
> does (`drizzle-kit push --force`), then asserts **all 124 Drizzle-declared tables exist**
> and a `tenants` round-trip (insert → select → delete) works. Table names come from
> drizzle's own `getTableConfig`, so the expected set can never drift from a hand-kept list.
> The new test immediately paid for itself: it surfaced a **HIGH** defect where alert
> dedup was broken on a clean install — the pipeline upserts with `ON CONFLICT (fingerprint)`
> but the schema declared only a *non-unique* index, so a freshly-pushed DB had no conflict
> arbiter and **every correlation-rule alert insert threw** ("no unique constraint matching
> the ON CONFLICT specification"); detections landed 0 alerts. The partial UNIQUE index is
> now declared in the schema (so `drizzle-kit push` creates it) and the smoke test asserts
> the arbiter exists. This closes the last gap between source-level and runtime confidence
> for a clean install. See [CHANGELOG.md](CHANGELOG.md) for detail.

> **Previous (2.109.0) — Correctness sweep round 47 (dashboards, schema, SOC metrics):**
> a multi-agent audit of client pages, the REST API layer, schema/data-model
> consistency, and the incident/SOC-metrics engines. **Eight dashboard/form bugs**
> fixed: SLA compliance/breach tiles, billing usage tiles, backup "last backup" and
> "storage" cards all showed 0/blank (response-shape mismatches); the correlation-rule
> **Time Window was labeled seconds but stored minutes (60× window inflation)**; and
> editing a platform-API log collector **NULLed its stored credentials** so it stopped
> authenticating. Schema: compliance report create wrote a free-text `schedule` into
> an enum column so the report showed scheduled but **never ran**; and the demo
> integration seeder wrote non-existent columns so seeded "critical" rules persisted
> as "high" with a wrong time window. SOC metrics: the team **MTTR average was dragged
> toward zero** (wrong denominator), and correctly-identified false positives (good
> work) **inflated the "high FP rate" weakness**. The REST API layer reviewed **clean**.
> See [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.108.0) — Security-hardening sweep round 65 (auth-lockout race, SSRF, MFA):**
> three fresh-threat-class reviews — a codebase-wide SSRF sweep, an MFA/TOTP flow review, and
> a TOCTOU/race audit — each surfaced real defects. **HIGH — the account-lockout counter was a
> non-atomic read-modify-write:** a burst of concurrent failed logins all read
> `login_attempts = 0`, so the "5 strikes → 30-min lock" backstop never tripped, defeating the
> cross-IP brute-force / MFA-guessing control (the per-IP limiter is dodged by rotating source
> IPs). The counter is now a single atomic `UPDATE … login_attempts + 1 … RETURNING` used by
> the password and MFA-verify paths. **Two HIGH SSRF** on the enterprise-MFA "test connection"
> (Okta OIDC-metadata + Duo auth-API): the tenant-admin-supplied `domain` was validated with
> the literal-only guard (no DNS) and fetched with default redirect-follow, so a public
> hostname resolving to — or 302-ing to — `169.254.169.254`/`10.x` reached cloud metadata; both
> now use the DNS-resolving `isPublicFetchUrlSafe` + `redirect:"error"`. The AI-model
> test-connection endpoint got the same treatment. **MED — MFA secret rebind:** `mfa-generate`
> overwrote the TOTP secret with no step-up while MFA was already enabled, so a stolen session
> could rebind the second factor to the attacker's authenticator; it now refuses re-enrollment
> until MFA is disabled (which requires a current code), and the disable step gained an
> account-level lockout. The rest of the SSRF surface and the login/MFA/backup-code/reset paths
> reviewed clean. Four new gate invariants (158 total). See [CHANGELOG.md](CHANGELOG.md) for detail.

> **Previous (2.107.0) — Security-hardening sweep round 64 (roleId mass-assignment + agent trust):**
> a mass-assignment / privilege-escalation audit of the write routes and a continued
> endpoint-agent server-trust review. **HIGH: `POST /api/users` accepted a client-supplied
> `roleId`.** The effective authorization role is resolved as `COALESCE(roles.name, users.role)`,
> so a `roleId` pointing at a superadmin/admin role **overrode** the `role` text field the
> privilege guard checks — a tenant admin could create a user with `role:"viewer"` (passes the
> guard) plus a `roleId` for a `superadmin` role, then log in as full cross-tenant superadmin.
> `roleId` is now stripped on create (the PATCH route already did this), and — defense-in-depth
> along the documented chain — `POST /api/roles` now rejects the reserved names `superadmin`/`admin`.
> Two **MED** agent fixes: server-pushed `scaPolicies` names are now contained to `sca-policies/`
> (an absolute/`..` name could load an arbitrary on-disk JSON policy whose `c:` rules run as
> root), and the agent's HTTP response body is size-capped (a compromised/MITM server could
> otherwise OOM the root agent). All other write routes reviewed clean (zod-strip + forced
> tenantId, `.strict()` whitelists). Four new gate invariants (154 total). See
> [CHANGELOG.md](CHANGELOG.md) for detail.

> **Previous (2.106.0) — Security-hardening sweep round 63 (endpoint-agent trust boundary):**
> an adversarial review of the root-privileged endpoint agent's server-trust boundary —
> the active-response executor, the on-demand live-query module, and the main agent's
> self-update / server-response handling. The active-response executor (`exsiem-actions.js`)
> validated **clean** (every server-supplied param reaching a root command is guarded — IPs
> via `net.isIP`, PIDs numeric-only, names via a metacharacter-free charset with leading-`-`
> and mid-string-`$` rejection; TTL/timestamp fail-closed). One real gap: the **live-query
> `isSafeName` omitted the leading-`-` rejection** its sibling has, and the macOS
> `service_status` branch runs `launchctl list ${name}` unquoted — a server-supplied name
> like `-flag` was argument/flag injection (LOW: the charset blocks all shell metacharacters,
> so no RCE, but a genuine unvalidated-dash gap). Fixed to match the actions guard, with a new
> gate invariant (150 total). See [CHANGELOG.md](CHANGELOG.md) for detail.

> **Previous (2.105.0) — Security-hardening sweep round 62 (data-layer + route-auth audit):**
> a broad verification pass: an IDOR/tenant-scoping audit of the `storage.ts` data-access
> layer, a route-level authorization-gap sweep across every route file (~660 routes), a
> deep four-axis re-review of the ExQL engine, and a client-side XSS review. **All reviewed
> clean** — the data layer consistently protects every by-id method (get-then-`assertTenantAccess`
> or a tenant-scoped WHERE), no route mutates/reads tenant data without its middleware chain
> or a compensating in-handler check, ExQL identifiers are allowlist-gated with the tenant
> predicate seeded first, and every client `dangerouslySetInnerHTML` sink escapes before
> substitution. The one concrete change: removed a latent `req.user.role ?? req.user.claims.role`
> IdP-claim fallback (unreachable dead code, but the same footgun cleaned from SOC routes in
> 2.94.0) from the update/cluster admin gates in `updateService.ts` and `nodeRegistry.ts`, and
> added a gate invariant forbidding `claims.role` there. This marks a convergence point —
> three consecutive review rounds across the remaining subsystems found no exploitable
> defects. See [CHANGELOG.md](CHANGELOG.md) for detail.

> **Previous (2.104.0) — SOAR playbook contract reconciliation round 46:** a focused fix
> so the **400+ out-of-box playbooks actually execute** instead of silently targeting
> the wrong entity or dropping cross-step data. Backward-compatible engine changes
> (explicitly-authored steps that use the primary keys are unaffected): variable
> interpolation now resolves the `{{steps[N].field}}` form and each step's `storeAs`
> alias (cross-step data passing was returning the literal `{{placeholder}}`);
> **enrichment** honors the `field` target (steps meaning to enrich the destination
> IP / CVE were enriching the source IP); **block_ip** honors `field` and
> `source: "enrichment_result"` (exfil-destination / C2 blocks were blocking the
> source IP — the wrong entity — and reporting success); and notifications accept
> `subject`/`template` content aliases. Verified with a standalone interpolation repro.
> A larger follow-up remains for `api_call` relative-URL routing, `$var` +
> snake/camel normalization, and the string `condition` parser. See
> [CHANGELOG.md](CHANGELOG.md) for detail.

> **Previous (2.103.0) — Security-hardening sweep round 59 (systemic ReDoS class close-out):**
> a targeted codebase-wide hunt for the recurring catastrophic-backtracking regex class
> (`A.*B.*C` / `\[.*\].*Z` — two+ greedy stars separated by a literal) that had surfaced
> four times. It found the class **still live on the ingest hot path in four spots** and,
> critically, that **~1750 built-in detection rules share the shape** — so the root fix is a
> content-safe **input length cap at every hot-path regex site**, not a regex-shape reject
> (which would silently disable most shipped rules). The correlation-rule engine now caps
> each field to 4 KB before a rule regex runs, `matchMitrePatterns` caps to 4 KB, and the
> UEBA detectors cap the message — bounding even O(n²) to microseconds regardless of pattern.
> The specific pathological built-ins were additionally rewritten to bounded spans: two
> seeded correlation rules (`su\[.*\].*` / `EXEC.*\[.*\].*` — O(n²), ~3.5 s per 64 KB line),
> five MITRE `email/click/…` logPatterns (super-quadratic, one measured >4 min CPU), the
> UEBA log-clearing detector, and the DHCP noise pattern (the un-fixed sibling of the NTP
> one, in both the gate and the syslog worker). Verified: the worst case dropped from
> seconds to ~1 ms; all 13,882 tests still green. Four new gate invariants (147 total). See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.102.0) — Security-hardening sweep round 58 (syslog ReDoS + UDP-flood OOM):**
> a multi-agent adversarial review of the WebSocket layer, HTTP bootstrap/middleware, Kafka
> + ingest-forwarder, and the syslog listener found **two HIGH DoS vectors in the syslog
> path**, both fixed. The syslog worker carried its **own copy of the built-in noise
> patterns** — including the same quadratic NTP ReDoS (`\[.*\].*synchronized`) fixed in the
> log gate in 2.96.0, which the "kept in sync" copy had missed; one ~64 KB line
> (`ntpd[` + `]`×65000) pinned a Piscina worker ~4 s (verified 1896 ms → 0 ms), and a
> handful stall ingest for all tenants over spoofable UDP. The first star is now bounded and
> the noise text length-capped. Separately, the **per-source-IP UDP rate-limiter map was
> itself the OOM vector** — keyed on the trivially-spoofable UDP source address with a
> 10 s sweep vs ~1 s entry lifetime, a randomized-source flood grew it to millions of
> entries before reclamation; it now has a hard size cap and a 1 s sweep. The WebSocket
> server (upgrade auth, tenant-scoped broadcast, CSWSH origin check, caps + disconnect
> cleanup), HTTP bootstrap (bounded trust-proxy, allowlist CORS, CSP/HSTS, 10 MB body
> limits, no stack-trace leak), and Kafka/forwarder ingest reviewed **clean**. Two new gate
> invariants (143 total). See [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.101.0) — Security-hardening sweep round 57 (auth session, SSO, cloud-poller SSRF):**
> a multi-agent adversarial review of the auth core, SAML SSO, OTLP ingest, the
> production-SIEM cloud-poller routes, and the missing-routes catch-all. **OIDC sessions
> froze role/tenant at login and never revalidated** — a user downgraded or deprovisioned
> in the DB (offboarding/incident) kept their old, possibly superadmin / cross-tenant,
> access for the whole session TTL (up to a rolling week), and token refresh silently
> preserved the stale role; the native-session and API-key paths already re-checked the
> DB every request, so this closes the one path that didn't (now re-stamps role/tenant,
> fail-closed to viewer). **The cloud-API integration-test endpoint followed redirects** —
> the DNS SSRF guard only checks the first hop, so a validated public host could `302` to
> an internal/metadata address (blind SSRF); the reachability fetch now refuses redirects,
> matching its sibling pollers. **OTLP AnyValue decode** got a recursion depth cap
> (defense-in-depth against a stack-overflow from a deeply-nested payload). SAML SSO
> (signature/audience/anti-auto-link/role fail-close all verified), native auth/MFA
> (bcrypt, TOTP replay + lockout, session regeneration), the ClickHouse builder, and the
> missing-routes module reviewed **clean**. Three new gate invariants (141 total). See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.100.0) — Security-hardening sweep round 56 (API-key scope, breach math, zero-trust):**
> a multi-agent adversarial review of API-key auth, the ClickHouse cold-tier query builder,
> the zero-trust engine, MITRE coverage, and the breach calculator. **A coarse API-key
> write gate allowed active-response scope escalation** — a key scoped only for log
> shipping (`write:logs`) passed the generic write check and could `block-ip`/`isolate-host`
> because those routes lacked a per-scope gate; all five active-response routes now enforce
> `requireScope("respond:actions")` (session/browser callers are unaffected — still governed
> by role). **The breach calculator accepted unvalidated `annualRevenue`** (a free-text
> column), so `"1e400"`/`"Infinity"` poisoned the GDPR fine math (which uses an uncapped
> `Math.max`) into `Infinity`/`"∞"` persisted figures; revenue is now finite-guarded and
> `estimatedRecordsAffected` is clamped non-negative (negative counts had inverted the fine
> ranges). **Zero-trust** `countActiveSources` was hardened to match its bounded sibling
> (recent-row cap + try/catch). The ClickHouse query builder (fully bound params +
> allowlisted identifiers), MITRE coverage routes, and the API-key crypto primitives
> reviewed **clean**. Three new gate invariants (138 total). See [CHANGELOG.md](CHANGELOG.md)
> for the full per-fix detail.

> **Previous (2.99.0) — Security-hardening sweep round 55 (AI-model API keys at rest):**
> closes the parallel round-49 secret-at-rest item: **tenant AI-model API keys were stored
> unencrypted** in `ai_models.apiKey` (OpenAI/Anthropic/self-hosted bearer credentials to
> paid third-party APIs) — any DB read, replica, or backup leaked them, even though field
> encryption already protects MFA seeds, object-storage keys, and (as of 2.98.0)
> integration credentials. The key is now **AES-256-GCM encrypted at rest**, centralized at
> the storage layer: encrypted on create/update, decrypted (dual-read) on every read
> (`getAiModel(s)`), with the direct log-gate AI-classifier read path also dual-read
> decrypting before it authenticates. Encryption skips the response mask sentinel and
> already-ciphertext values (idempotent); legacy plaintext rows keep working until re-saved.
> Two new gate invariants (135 total). With this, all known plaintext-secret-at-rest gaps
> flagged by the review series are closed. See [CHANGELOG.md](CHANGELOG.md) for the full
> per-fix detail.

> **Previous (2.98.0) — Security-hardening sweep round 54 (integration credentials at rest):**
> closes the deferred round-53 item: **third-party integration credentials were stored
> unencrypted** in the connector `config` jsonb (Slack/Discord/Teams webhook tokens,
> Jira/ServiceNow/SMTP passwords, PagerDuty routing keys, Telegram bot tokens, Splunk HEC
> tokens) — any DB read, replica, or backup yielded cleartext credentials usable to post
> as the tenant or pivot into their tooling, even though field encryption is used for
> comparable secrets elsewhere. The credential sub-keys are now **AES-256-GCM encrypted at
> rest** on create/update and decrypted at the single send/test dispatch boundary, with
> **dual-read** so pre-encryption rows keep working until re-saved (verified round-trip +
> dual-read + mask-safe). Encryption is idempotent (never double-encrypts) and skips the
> masked sentinel echoed by GET responses. Two new gate invariants (133 total). See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.97.0) — Security-hardening sweep round 53 (collectors: netflow, EDR, integrations):**
> a multi-agent adversarial review of the NetFlow/IPFIX collector, EDR collectors, the
> integration service, SOC gamification, and the causality engine. **NetFlow had a
> remaining OOM** — the per-exporter template map was uncapped, so one spoofed UDP
> exporter could define 2^16 templates (× 1000 cached exporters) and exhaust RAM; it is
> now size-bounded. A crafted 8-byte switched-time field also produced an Invalid Date
> that threw during DB serialization and **dropped the entire flush batch** (incl. other
> tenants' co-buffered flows) — timestamps now go through a clamped `safeDate`. **The EDR
> collectors had a quadratic ReDoS** in the IP-validation regex on endpoint-reported
> Cortex XDR fields (a `:`-heavy string blocked the event loop ~90 s at ~250 KB); the
> input is now length-capped before the regex (verified 2146 ms → 0 ms). Two EDR pollers
> (Duo, GitHub) could also throw on an invalid timestamp and drop a whole poll — now
> guarded. **The Teams integration** escaped message/source but not the card title or
> metadata facts (markdown/phishing-link injection) — now escaped; the Jira error path no
> longer buffers an unbounded body from a tenant-configured host. **SOC gamification**
> MTTR is clamped (a negative/NaN client value poisoned the running average). Causality
> engine, log storage, threat-hunting reviewed **clean**. (One deferred item: integration
> credentials are still stored unencrypted in `config` — a dedicated at-rest-encryption
> round is planned.) Eight new gate invariants (131 total). See [CHANGELOG.md](CHANGELOG.md)
> for the full per-fix detail.

> **Previous (2.96.0) — Security-hardening sweep round 52 (log gate, rate limiter, vuln/purple-team):**
> a multi-agent adversarial review of the ingest gate, threat-hunting, vuln scanner, log
> storage, and purple-team engine. **The log gate's built-in noise filter had a second
> quadratic ReDoS** (an NTP pattern `\[.*\].*synchronized` with two overlapping greedy
> stars, run on the _untruncated_ line before any rate limit) — one ~120 KB line stalled
> the event loop ~10 s (verified 9946 ms → 0 ms after bounding the first star; noise text
> is now also length-capped). **The source rate limiter was tenant-agnostic** — buckets
> keyed on `source` (a spoofable, cross-tenant-colliding hostname/IP) alone, so one
> tenant's flood could `block` another tenant's genuine same-named source (cross-tenant
> detection evasion / data loss); the key now includes `tenantId`, and the bucket map is
> hard-size-capped (was unbounded → OOM from forged unique sources). **The vuln scanner's
> OSV caches** grew without bound on attacker-controlled package keys with lazy-only
> eviction (compromised-agent OOM) — now size-capped. **Purple-team `scenarioIds`** was an
> uncapped/un-deduped array — 10k repeats drove an hours-long telemetry-injection loop;
> now length-capped and deduped. Threat-hunting, log storage, alert stitching, autonomous
> investigator, and community threat-intel reviewed **clean**. Five new gate invariants
> (127 total). See [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.95.0) — Security-hardening sweep round 51 (ingest-path ReDoS / DoS):**
> a multi-agent adversarial review of the ingest-hot-path log normalizers found two real
> event-loop-stall vectors, both now fixed. **The IOC domain-scanner regex** had an
> unbounded label group (`(?:label\.)+`), which quadratic-backtracks on a hostile line of
> many single-character dotted labels with no valid TLD — a single ~63 KB line
> (`a.a.a.…`) sent to the structured-ingest endpoint stalled the shared event loop for
> **all tenants** for seconds (verified: 2.5 s → 35 ms after the fix, identical matches on
> real domains). The label group is now bounded to the DNS maximum (`{1,127}`), making it
> linear. **The `/logs/normalize-auto` and `/logs/identify` array paths capped only the
> line _count_, not per-line length** — one ~10 MB line (under the 10 MB body limit) fed
> the quadratic `key=value` auto-parser; both array paths now enforce the same 64 KB
> per-line cap the single-line paths already had. Two new gate invariants (122 total). See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.94.0) — Security-hardening sweep round 50 (SOC ops, correlation, threat-intel):**
> a multi-agent adversarial review of alert stitching, the autonomous AI investigator,
> the community threat-intel network, the ingest-path log normalizers, and SOC shift/case
> operations. The reviewed modules held up strongly — alert stitching (tenant-prefixed
> correlation keys, bounded aggregation, guarded scoring math), the autonomous
> investigator (tenant-scoped queries, untrusted-evidence prompt wrapping, AI output
> reaching no state-changing sink), and the community threat network (SSRF DNS-guarded
> outbound, tenant-scoped enrichment, parameterized SQL) all reviewed **clean**. The one
> change: SOC secure-backup admin gates read `user.role ?? user.claims.role` — the IdP
> claim fallback is dead code today (the session always stamps a server-controlled role),
> but it is the exact anti-pattern our authz policy forbids, so the untrusted-claim
> fallback is removed (server role only). One new gate invariant locks it in (120 total).
> See [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.93.0) — Security-hardening sweep round 49 (AI-endpoint SSRF, UEBA, SOAR):**
> a multi-agent adversarial review of the AI-model provider, cross-tenant federated
> search, forensic export, the SOAR engine, and UEBA. **The AI-model endpoint was the one
> outbound-fetch surface that skipped the DNS-resolving SSRF guard** used everywhere else:
> a tenant admin could store an endpoint whose public hostname resolves to an internal /
> cloud-metadata IP (`169.254.169.254`, `10.x`), turning inference into server-side
> request forgery. Create/update now resolve and re-check every address for non-local
> model types, and the runtime guard no longer waves RFC-1918 through for "local" model
> types (loopback only). In **UEBA**, the profile-builder and anomaly-writer computed the
> per-tenant advisory-lock key **differently** (one omitted the modulo, overflowing
> `MAX_SAFE_INTEGER`), so they took different locks and never actually serialized —
> concurrent cycles could insert **duplicate profile rows**; the keys are now identical.
> Defense-in-depth: **SOAR `set_variable`** now rejects `__proto__`/`constructor`/
> `prototype` keys, and **federated search** caps results returned by a remote peer.
> Forensic export and federated-search tenant isolation reviewed **clean**. Four new gate
> invariants (119 total). See [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.92.0) — Security-hardening sweep round 48 (tenant isolation, audit, ExQL):**
> a multi-agent adversarial review of the RBAC/tenant-isolation core, case-management
> routes, and the ExQL query engine. **`assertTenantAccess` treated a null/empty
> resource tenant as public** — a non-superadmin passed the check for any resource
> whose `tenantId` was missing; it now requires a concrete, matching tenant (superadmin
> still bypasses). The **audit trail could record IdP-claim role/tenant** rather than
> the server-enforced values, so a forged claim would mislabel the actor; the audit actor
> now logs only the server-stamped `role`/`tenantId`. **Case-evidence create accepted any
> `evidenceType`** free-string; it now validates against the schema enum. And in **ExQL**,
> the `tenants` source scoped the caller's own-tenant predicate behind an `else if` of the
> `_tenant_name` filter — a `tenant:<name>` shortcut **bypassed tenant scope and enumerated
> other tenants**; the own-tenant scope is now unconditional (the name filter only narrows
> within scope). Four new machine-checked gate invariants lock these in (115 total). See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.91.0) — Correctness sweep round 45 (provisioning, supply-chain, ingest):**
> a multi-agent audit of tenant/user provisioning, the deception/zero-trust/supply-chain
> engines, SOAR action executors, and ingest workers. **New tenants got no RBAC roles** —
> `roles.name` was globally unique, so the built-in admin/analyst/viewer roles seeded
> only for the first tenant and every later tenant's `/api/roles` was empty; now
> per-tenant. **The legit Rust crate `reqwest` was flagged as a typosquat** (an
> exact-match guard was checked in the wrong order), raising a false high-severity
> supply-chain alert; supply-chain risks also **duplicated within a scan** and reported
> a hard-coded "5000 logs analyzed." And **`SYSLOG_MAX_QUEUE=0`** (the documented
> unbounded/disable value) was silently forced back to 8192, dropping bursts an operator
> meant to buffer. Zero-trust posture math and the ingest buffer/flush lifecycle reviewed
> **clean**. Also flagged: the 400+ out-of-box **SOAR seed playbooks systematically
> mismatch the engine's config/interpolation contract** — a dedicated fix round. See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.90.0) — Correctness sweep round 44 (ExQL, detection, threat-intel, compliance):**
> a multi-agent audit of the hunt/search workbench, alert suppression, the compliance
> engine, and reference-data. In **ExQL**, `dedup` on a `rex`/`extract`-created field
> **collapsed the whole result to one row** (dedup ran before the field was populated),
> and `transaction … startswith=` **never split an open session** so multiple
> transactions merged into one. A threshold detection rule whose first condition was
> `equals`/`not_equals` mis-counted (case-insensitive DB count vs case-sensitive
> matcher) — the `not_equals` direction could **drop a real detection**. **Domain IOCs
> were never batch-correlated** (the code extracted domains but only matched IPs), so a
> domain indicator added after a matching log produced no alert. And **compliance
> control evidence ignored `periodEnd`**, counting out-of-window logs/offenses so a
> historical-period report could falsely attest. See [CHANGELOG.md](CHANGELOG.md) for
> the full per-fix detail.

> **Previous (2.89.0) — Security-hardening sweep round 47 (crypto AAD, MISP OOM, backup
> honesty):** an adversarial crypto/SSRF review of the cold-tier & ORI encryption, the MISP
> feed importer, and the backup subsystem. The crypto core reviewed **clean** — fresh CSPRNG
> IVs, verified GCM auth tags, 32-byte env keys, no `createCipher` — and MISP SSRF (validated
> config URL), path-injection, tenant attribution, and backup path-traversal/authz are all
> closed. Fixes: cold-tier blobs and ORI API tokens are now **GCM-AAD-bound to their tenant**
> (all share one master key, so without AAD an attacker with metadata-store write access could
> swap a blob/token into another tenant's row and have it decrypt — now the auth tag fails;
> runtime-verified round-trip + swap-blocked, backward-compatible with legacy data); the MISP
> importer now reads responses under a **64 MB byte cap** (a hostile/MITM'd MISP server could
> otherwise OOM the process via `response.json()`); and the backup service's header **overstated
> its protection** — only credential fields are encrypted while alerts/logs/audit/user records
> are plaintext — now corrected with an operator warning at backup time. Gate reached **111
> invariants.** See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.88.0) — Correctness sweep round 43 (realtime, cold-tier, schedulers):**
> a multi-agent audit of the WebSocket/SSE layer, Parquet cold-tier, background
> schedulers, and asset/vuln/netflow. **A cross-tenant leak in the Parquet worker
> path** — the worker (unlike the hardened main reader) failed OPEN on a missing
> tenant_id and didn't force-decode the guard columns, so a cold search on a shared
> bucket prefix could return another tenant's rows (reachable when the worker-pool
> threshold is lowered). The **live feed died permanently** after a ~50s outage (the
> WS client capped reconnects at 10 and could never reset), and the **SSE live-log
> stream had no backpressure** (a slow reader could OOM the server). The retention
> job gained the same overlap guard every sibling has, and the network baseline
> stopped firing **spurious volume-spike anomalies for brand-new IPs** (cold-start
> stddev=0 collapsed the 3σ threshold). Vuln scoring, asset dedup, and netflow
> aggregation reviewed **clean**. See [CHANGELOG.md](CHANGELOG.md) for full detail.

> **Previous (2.87.0) — Security-hardening sweep round 46 (active-response, entity, saved
> searches):** a full adversarial review of the most safety-critical surface — the
> server-pushed **active-response** actions agents run on real endpoints — plus entity
> profiling and saved searches. The core controls reviewed **clean**: actions are
> actionType-allowlisted with strict per-type schemas, HMAC-signed and constant-time
> verified, `requireAdmin`-gated, cross-tenant-blocked (`assertTenantAccess`), and
> TTL/replay-swept; entity profiling and saved-search replay are tenant-scoped,
> ownership-checked, and parameterized (saved queries re-parse through the structured
> ExQL path — no stored injection). Two fixes: the response-action **username/process-name
> allowlist admitted a leading `-`** (`-rf`, `--force`) → **argument/flag injection** into
> the endpoint command — now rejected (verified; `DOMAIN\user`/`user@corp`/`MACHINE$` still
> accepted); and the agent-action **result callback could overwrite an already-terminal or
> expired action** (status-downgrade / post-expiry "completion" via a replayed report) —
> now state-machine-guarded. Gate reached **107 invariants.** See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.86.0) — Correctness sweep round 42 (threat-intel, cloud, AI, attack-graph):**
> a multi-agent audit of IOC lifecycle, cloud pollers, the AI/LLM pipeline, and the
> attack-chain/MITRE graph. **Deactivated IOCs kept firing alerts** — the realtime
> matcher's cache ignored `isActive`, so retiring a false-positive indicator had zero
> effect. **Every cloud-API-polled event lost its severity and raw body** — the poller
> wrote field names (`severity`/`rawLog`) that don't exist on `security_logs` (hidden
> by an `as any[]` cast), so events persisted as `info`/low priority and the raw event
> was dropped. The **AI router's fallback path bypassed the per-user model ACL**
> (dropped `userId` → unrestricted), serving restricted users models they aren't
> granted. In the **attack graph**: `phishing` was mapped to Resource Development
> (fabricating a kill-chain phase + a false nation-state signal), and the agent MITRE
> coverage % double-counted multi-tactic techniques. IOC/cloud cursor logic, AI cache/
> token-budget, and the causality graph reviewed **clean**. See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.85.0) — Security-hardening sweep round 45 (threat-intel, supply-chain, risk
> analytics):** a full adversarial review of the IOC-enrichment / threat-intel hub, the
> supply-chain monitor, and the attack-chain / breach-likelihood engines. The top concerns
> reviewed **clean** — no outbound SSRF (intel calls go to hardcoded vendor hosts with
> URL-encoded IOC args; the configurable feed URL is public-URL-validated; the supply-chain
> monitor makes no outbound calls at all), and all analytics reads/writes are tenant-scoped
> and parameterized. Fixes: the supply-chain typosquat detector fed an **unbounded
> attacker-controlled "package name"** from log text into an O(m·n) Levenshtein (event-loop
> block / OOM) — now length-bounded; the breach engine loaded **all active chains** and did
> `Math.max(...spread)` (a `RangeError` crash an attacker could trigger with many source
> IPs) — now bounded + single-pass; the attack-chain and breach **schedulers capped tenant
> iteration** at 100/200 so extra tenants' risk went uncomputed — now paginated over all
> tenants; and a URL-type IOC is control-char-stripped before it reaches the logs
> (log-forging). Gate reached **105 invariants.** See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.84.0) — Security-hardening sweep round 44 (correlation, deception, ingest):**
> a full adversarial review of the realtime correlation-threshold engine, the deception/
> canary subsystem, and the ingest scoring/forwarder. Most invariants reviewed **clean** —
> correlation ReDoS is guarded, threshold state and alert writes are tenant-scoped, canary
> trips are attributed to the token's stored owner (not a client field), tokens are CSPRNG,
> and the forwarder has no attacker-controlled destination (no SSRF). Fixes: a correlation
> rule with an **empty-string `tenantId`** slipped past the `rule.tenantId && …` guard and
> matched **every** tenant's log stream (cross-tenant alert contamination) — now excluded at
> the query and enforced with strict equality; a tenant-scoped admin could plant a deception
> honeypot with a **wildcard path** (`*`, `/api/(.*)`) that registered a **global Express
> catch-all** affecting all tenants — the path is now validated as a literal (verified);
> plus attacker `User-Agent` is control-char-stripped + capped before storage, and the ingest
> keyword scan now bounds the scanned message prefix. **Security-regression gate reached 100
> invariants.** See [CHANGELOG.md](CHANGELOG.md) for full detail.

> **Previous (2.83.0) — Correctness sweep round 41 (Go processor, agents, parsers, metrics):**
> a multi-agent audit reaching the Go and agent surfaces this time. In the **Go
> log-processor**: MITRE detections tagged a critical technique's ID with a *different*
> match's name; LEEF's numeric `sev` was mapped to `info` (every LEEF event downgraded);
> and `CLICKHOUSE_USER/PASSWORD/DB` were loaded but never used, so any non-default
> deployment authed as `default`/empty and dropped every batch. The **Windows agent**
> reported disk usage as **100% on every host** (wrong `wmic` CSV column → false
> quarantine). **`logsProcessed`** was persisted from a 24h *alerts* count, not logs
> (off by orders of magnitude). **Parsers**: an IPv6 address with a dotted-quad tail
> (`::ffff:1.2.3.4`, NAT64) was truncated to a garbage IP emitted as `destinationIp`;
> and the LEEF normalizer lost fields on pipe-delimited input. UEBA/BLADE, retention/
> tiering, quotas, and the eBPF/ETW telemetry structs reviewed **clean**. See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.82.0) — Security-hardening sweep round 43 (license-key backdoor):** removed a
> **compiled-in static activation key** (`EXSIEM4FREE1234`) that a prior commit had added as
> a default — it validated as a perpetual **enterprise** license for anyone. Harmless today
> (ExSIEM is GPLv2 with no feature gating, so it unlocks nothing that isn't already free),
> but it reintroduced exactly what an earlier hardening pass removed: a publicly-known
> in-source string that mints a valid license — a latent backdoor if gating is ever added,
> and it made `/api/license/status` report a fake enterprise license. The `EXSIEM_STATIC_KEY`
> override is preserved as an operator convenience but now has **no default** — it works only
> when the operator explicitly sets it (runtime-verified). See [CHANGELOG.md](CHANGELOG.md).

> **Previous (2.81.0) — Demo-data coverage + correctness sweep round 40 (offenses, dashboards):**
> a fix for the reported "**demo data doesn't populate everything**" issue plus a
> multi-agent audit of case/offense lifecycle and client dashboards. **"Load Demo
> Data" now populates 12+ previously-empty pages** (vulnerabilities, entity-profiling,
> attack-path, dark-web, deception, network-flow, supply-chain, scheduled-reports,
> custom-dashboards, threat-rules, SOAR execution history) and **backfills the
> dashboard rollups** so the top-source/level/category widgets light up, plus
> compliance controls and FIM/SCA logs. Correctness: offenses set to `in_progress`/
> `escalated` (values outside the schema enum) were **counted by no dashboard bucket**,
> so open+resolved < total and active work went invisible — normalized to the
> canonical active status, and reopening an offense now clears `resolvedAt` (it was
> inflating MTTR). Three dashboard data bugs: the "Logs Processed" tile always showed
> 0 (read a field absent from the persisted metrics row), Log Management pagination
> repeated page 1 (`offset` vs `page`), and network-flow Refresh/Purge never refetched
> (query-key mismatch). See [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.80.0) — Security-hardening sweep round 42 (correlation/tiering/hot-path):**
> a full adversarial review of alert stitching/clustering, the storage-tiering + retention
> engines, and the high-throughput `batchLogWriter`. The critical invariants — cross-tenant
> correlation isolation, tenant+age-scoped retention deletes, tenant-partitioned cold
> export, and COPY-format escaping (no field-content injection / tenant forgery) — all
> reviewed **clean**. Five fixes: alert enrichment now **caps the attacker-controlled IP
> set** (a crafted alert could otherwise expand into a giant IN/ILIKE query that crushes
> Postgres); the COPY `iocs` serializer now **CSV-quotes the whole array literal** (its
> inter-element commas were breaking column framing, silently forcing every IOC batch off
> the fast path — verified against real Postgres COPY); the batch flush now
> **bisect-quarantines an uninsertable row** instead of losing the whole batch (evidence
> loss); cold-tier local writes are **path-traversal guarded**; and a valid string port is
> no longer dropped. See [CHANGELOG.md](CHANGELOG.md) for full detail.

> **Previous (2.79.0) — Correctness-fix sweep round 39 (reporting, on-call, forensics):**
> a multi-agent audit of reporting/export, UEBA/risk scoring, auth/RBAC/tenancy, and
> integrations. **PagerDuty/VictorOps got a fresh incident on every alert cycle** —
> the dedup key was `Date.now()`, so a recurring detection paged on-call repeatedly
> instead of collapsing into one incident; it's now a stable per-alert key. **Scheduled
> `weekly`/`monthly`/`threat` report downloads returned metadata-only** CSV/JSON
> (the type didn't match the download dispatch) instead of the tenant's incident data.
> The **forensic chain-of-custody HTML double-escaped note evidence** (`Ops & IR` →
> `Ops &amp; IR`) and could cut an entity mid-slice. Auth/RBAC and UEBA/BLADE reviewed
> **clean** at the correctness bar; one defense-in-depth tightening — zero-trust /assess
> no longer falls back to the untrusted IdP `claims.role`. See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.78.0) — Security-hardening sweep round 41 (AI-endpoint SSRF, syslog DoS,
> Kafka/VAPID):** a full adversarial review of the ingest pipeline (syslog/Kafka/OTLP),
> notification/push delivery, and the AI-provider layer. Cross-tenant attribution,
> AI-response cache scoping, secret handling, and LLM-output validation all reviewed
> **clean**. Four fixes: the AI-endpoint SSRF guard **waved through integer/hex-encoded
> IP hosts** for local model types (`http://2852039166` = `169.254.169.254`) — an admin
> could point an "ollama" model at cloud metadata for IMDS credential theft; it now
> decodes and range-checks them. The **syslog worker queue was unbounded** — one TCP
> source streaming lines could OOM ingest for every tenant; it's now bounded with
> backpressure shedding. The **Kafka broker client** gained optional TLS/SASL, and the
> **generated VAPID private key is no longer logged**. See [CHANGELOG.md](CHANGELOG.md)
> for full detail.

> **Previous (2.77.0) — Correctness-fix sweep round 38 (Sigma import, ExQL, SOAR, ingestion):**
> a multi-agent audit of the detection engine, ExQL query language, SOAR automation,
> and the ingestion pipeline. **Imported Sigma value-lists silently lost their OR**
> — `CommandLine|contains: [whoami, "net user"]` was compiled into ANDed conditions,
> so it only fired when a single log contained BOTH strings and a real `whoami` never
> matched; now collapsed into one alternation regex. In **ExQL**, `NOT (field between
> a and b)` returned rows *inside* the range (missing negation-map entry) and
> `not_between` on a computed field passed every row; pooled queries (`dedup`/stats)
> repeated page 1 on every page (offset dropped); and the cold-tier NDJSON scan
> admitted tenant-less rows (now fails closed like Parquet). **SOAR**
> `maxConcurrentExecutions` was bypassable across distinct-entity alerts (per-entity
> lock didn't serialize the concurrency count); and ingestion mapped `awsRegion` into
> `cloud.provider` and turned numeric **epoch-seconds timestamps into 1970**. See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.76.0) — Correctness-fix sweep round 37 (AI, scheduler, dashboards):**
> a **NULL threat level outranked "critical"** in agentic threat-intel lookups
> (`indexOf` returns -1, which beat every valid rank), so a confirmed critical IOC
> was reported as "null" severity; and **scheduled reports double-fired across
> replicas** (no run claim → duplicate artifacts + deliveries). Five client
> dashboards showed wrong values: offense-detail IOC confidence as "5000%",
> compliance report Overall Score as "NaN%" with blank tiles (response-shape
> mismatch), case-detail names as raw UUIDs (queried an admin-only endpoint),
> attack-chains hiding all monitoring/resolved chains (missing `status=all`), and
> UEBA peer-comparison always 0 (id-vs-userId mismatch). See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.75.0) — Security-hardening sweep round 40 (MFA seed-at-rest, WebSocket
> auth, live-query):** a full adversarial review of the WebSocket layer, the MFA/TOTP
> login path, and the live-query / threat-hunting routes. All three reviewed **clean**
> on the criticals — WS enforces auth on the HTTP upgrade with tenant-scoped
> broadcasts, origin checks, and payload/connection caps; MFA has no bypass (a pending
> factor never becomes a full session without a verified code), correct lockout, and
> hashed single-use backup codes; hunt/live-query input is fully parameterized,
> tenant-scoped, and `requireAnalyst`-gated. Two fixes: the **TOTP secret is now
> encrypted at rest** (AES-256-GCM) instead of stored as a recoverable base32 seed — a
> DB leak can no longer be used to mint valid codes — with a dual-read + lazy backfill
> so existing enrollments keep working; and the **WebSocket session cookie is now
> HMAC-verified** (`cookie-signature.unsign`) on the upgrade, matching the HTTP path.
> See [CHANGELOG.md](CHANGELOG.md) for full detail.

> **Previous (2.74.0) — Security-hardening sweep round 39 (reporting, object storage,
> API keys, cold-tier tenant fail-closed):** a full adversarial review of the
> report/PDF/forensic-export paths, the GCS object-storage + parquet cold-log tier,
> and the API-key service. All three reviewed **clean** on the criticals — reports
> and exports are tenant-scoped and RBAC-gated with no outbound SSRF; cold-log reads
> are DB-tenant-selected with traversal-guarded local paths, server-generated signed
> URLs, and tenant-bound encryption; API keys are SHA-256-hashed at rest, verified by
> hash lookup (no plaintext compare), tenant+owner scoped, and revocation/expiry is
> enforced at auth time. One defense-in-depth fix: the parquet per-row tenant check
> now **fails closed** — a row written without a `tenant_id` can no longer slip
> through to whichever tenant scans a shared-prefix file. See
> [CHANGELOG.md](CHANGELOG.md) for full detail.

> **Previous (2.73.0) — Security-hardening sweep round 38 (integration secrets, SOAR
> SSRF, cold-tier bounds):** a full adversarial review of the SOAR execution engine,
> outbound integration delivery, ClickHouse cold-tier queries, and the SAML/LDAP
> auth paths. The SSRF surface (every tenant-configured webhook/API URL) reviewed
> **closed** — each sink already DNS-validates against private/loopback/metadata and
> forbids redirects — and the ClickHouse and SAML/LDAP paths reviewed **clean**
> (parameterized + tenant-scoped queries; DB-authoritative role/tenant; signed,
> cert-pinned assertions). One real leak was fixed: the integration
> **create/update/toggle responses returned the `apiEndpoint` webhook secret in
> clear** (a Slack/Discord incoming-webhook URL embeds an unguessable token) — the
> GET routes masked it but these spread the raw row; they now mask it identically.
> Added write-time SSRF validation of `apiEndpoint` and a cold-tier scan bound.
> See [CHANGELOG.md](CHANGELOG.md) for full detail.

> **Previous (2.72.0) — Security-hardening sweep round 37 (CSV import, audit-trail
> integrity):** the remote-CSV asset/segment importer (`/api/assets/bulk-import`)
> was reachable by any authenticated **viewer** and read the whole remote body with
> **no size cap** — a hostile `csvUrl` could exhaust server memory. It now requires
> **admin** and streams the fetch under a **10 MB byte cap** (rejecting oversized
> `Content-Length` early). And the OIDC auth-event/login/session **audit writes
> attributed events by the untrusted IdP `tenant_id` claim** instead of the
> DB-backed tenant — a forged or absent claim could mis-file or silently drop the
> most security-relevant trail entries (login/logout), or steer them into another
> tenant's trail; they now resolve the tenant from the database, matching the
> authorization layer and the native-login path. Silent audit-write failures in the
> native path are now logged. See [CHANGELOG.md](CHANGELOG.md) for full detail.

> **Previous (2.71.0) — Correctness-fix sweep round 36 (session revocation,
> playbook round-trip, cases, Sigma):** **"log out all other devices" never
> evicted OIDC/SAML sessions** — the revoke query matched the serialized passport
> user object instead of `claims.sub`, so a stolen SSO session survived a
> successful-looking revoke; and an **admin password reset didn't invalidate the
> target's sessions**, leaving a compromised account's stolen session valid. The
> **SOAR playbook export→import round-trip always failed** (the export omitted the
> NOT-NULL `category`, plus other fields silently reverted to defaults). **Sigma
> import** didn't dedup within a batch or handle id-less rules (duplicates on
> re-import). And **POST /api/cases** didn't validate priority/severity enums, so
> a `"P1"` case fell out of the stats breakdown and all filters. See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.69.0) — Correctness-fix sweep round 35 (IOC export, STIX, webhook
> ingest):** the **IOC CSV export was unescaped** — a value containing a comma
> (URLs) shifted every downstream column and a `=`/`+`/`-`/`@` prefix executed as
> a spreadsheet formula; now every field is quoted and formula-defanged. The
> **STIX export emitted invalid object types** (`[IP:value = …]` instead of
> `[ipv4-addr:value = …]`, a case mismatch), making the feed unusable for IP/
> domain indicators. And **webhook ingest stored `level: "critical"` verbatim** —
> an out-of-enum value that fell out of every `level = error` view and was routed
> to the LOWEST-priority lane, so the most severe events were flushed last and
> dropped first under backpressure; it now normalizes levels like `/ingest`. See
> [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Previous (2.68.0) — Correctness-fix sweep round 34 (IP/CIDR math, ClickHouse
> search, fleet):** `cidrmatch("0.0.0.0/0", ip)` matched **nothing** instead of
> everything (a `1 << 32` wrap), so a default-allow ExQL filter dropped all
> traffic; `ipv4ToInt` treated malformed/IPv6 input as `0.0.0.0`, false-matching
> `0.0.0.0/N`; and **CGNAT `100.64.0.0/10` was scored as public**, doubling the
> risk of carrier-NAT assets. **ClickHouse** log search used case-sensitive
> `position()` while the hot/cold tiers are case-insensitive, so older-tier
> matches of `contains "failed"` silently vanished from merged results. **Fleet**
> reported a null version for every node (a degenerate ternary) and showed a
> healthy standalone manager as "degraded". See [CHANGELOG.md](CHANGELOG.md) for
> the full per-fix detail.

> **Previous (2.67.0) — Correctness-fix sweep round 33 (Go processor, time windows,
> alert stitching):** the Go log-processor's **default config dropped every
> ingested row** — `parseDSNDB` mis-parsed the default `clickhouse://localhost:9000`
> into a nonexistent target database, so all inserts failed (a default install
> ingested nothing through the Go path). Also in the Go path: Suricata timestamps
> fell back to ingest time, millisecond epochs landed ~50,000 years in the future,
> and a transient ClickHouse error dropped the batch with no retry. **ExQL** —
> `between … and <date>` excluded the whole end day, and `yesterday`/`last week`
> shifted an hour across DST. **Alert stitching** — a too-coarse `category` key
> folded essentially all of a tenant's correlation offenses within a 30-minute
> window into one (incident hiding); removed. See [CHANGELOG.md](CHANGELOG.md) for
> the full per-fix detail.

> **2.66.0 — Compliance false-attestation + UEBA/causality integrity:** hardened
> the compliance evidence/control-status layer against false attestations and
> tightened UEBA/causality integrity.

> **2.65.0 — Offense integrity:** bulk offense endpoints (`/bulk/acknowledge`,
> `/bulk/close`, SOC `/offenses/bulk/update`) now honor the terminal-state guard
> (a closed / false-positive offense can't be bulk-reopened), and offense
> assignment is validated to a user in the caller's tenant on both the PATCH and
> bulk paths.

> **Previous (2.64.0) — Correctness-fix sweep round 32 (SOAR delivery, ExQL/Sigma
> front-end, log parsers):** a focused audit of the query-language front-end,
> SOAR action delivery, and the hand-written parsers. **SOAR `send_notification`
> rendered the literal string "undefined"** to Slack/Discord/Teams (it wrote the
> operator's text into the wrong payload field), so escalations never reached
> responders. **ExQL** `where … contains "failed AND blocked"` split on the
> quoted `AND` and dropped the rest of the clause. **Sigma import** — the common
> `condition: selection and not filter` recursed forever and skipped the rule,
> and `1 of them`/`all of them` compiled to always-false. **Eight log parsers**
> mapped the wrong field or severity (WildFire src/dst from the Type column,
> Kerberos flagging every success as a failure, auth.log missing "authentication
> failure", Cisco IOS-XE downgrading severity-0 emergencies, Umbrella UTC parsed
> as local, and more). Verified with the parser suites (672 cases) and repros.
> See [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **2.63.0 — Deployment/supply-chain hardening:** added a `.dockerignore` so a
> `docker build` can't bake `.env`/TLS keys/`.git` into the builder layer, bound
> the app's `5000` port to loopback so the nginx auth/rate-limit/header layer
> can't be bypassed, stripped spoofable client-cert fingerprint headers at the
> proxy, and confined the ClickHouse built-in `default` user to loopback.

> **Previous (2.62.0) — Correctness-fix sweep (multi-agent audit, rounds 28–31):**
> a whole-platform adversarial audit closed a batch of concrete correctness and
> isolation defects, each tied to a specific input→wrong-output and verified
> against the 13,882-test suite or a standalone repro. Highlights: **credential
> leaks** — AI-model custom `headers` and EDR-collector `extraConfig` (AWS/Azure/
> GCP keys) were returned in API responses and are now redacted; a **compliance
> failed-login count** escaped tenant + time scope via an unparenthesized SQL
> `OR`. **Detection** — ExQL `severity >= high` was ranked lexicographically (and
> dropped `critical`), the `transaction` pipe ignored `maxspan`, and two UEBA
> lateral-movement detectors fired on below-baseline activity. **Ingest** —
> EDR collectors lacked a cross-node claim (duplicate ingestion), the M365 audit
> poll lost events on a mid-batch failure, `/api/siem/logs` pagination
> duplicated/dropped rows, and the Go syslog parser downgraded severity-3 errors.
> **Agents** — a persistent C2 beacon went silent after 64 reconnects, credguard
> reported `pid 0` for LSASS access, and the `schtasks` persistence parser
> collided task ids. Plus six client dashboards that showed wrong values (breach
> risk 100× too small, an always-0 "Resolved" card, an always-full MTTR gauge).
> See [CHANGELOG.md](CHANGELOG.md) for the full per-fix detail.

> **Security-hardening sweep (2.51.0 → 2.132.0) — ingest-path DoS, tenant
> isolation, ReDoS class close-out):** a sustained series of adversarial
> code-review rounds hardened the platform's highest-consequence surfaces. Ingest
> hot-path **ReDoS was enumerated and closed** across every user/server-controlled
> regex sink — the exQL `ilike` matcher was rewritten to a linear (no-regex)
> algorithm, and correlation-rule / Sigma-import / log-gate / agent pre-detection
> / agent log-pipeline compilers were all routed through the canonical
> `isSafeRegex` guard (verified against `(a+)+$`, `(a|a)+$`, `(.*a){20}`, …). Also
> fixed: an **ingest-node forward poison-pill** (un-chunked bulk insert → silent
> per-tenant log loss), **cross-tenant disclosure** via IOC enrichment-stats and
> AI-classifier circuit-breaker, a **WebSocket send-buffer OOM**, **alert-email
> HTML injection**, compliance-report RBAC gaps, and multi-node duplicate-execution
> races (maintenance alerts, cloud-API poller, saved-searches, source-health);
> **log-source ingest tokens are now hashed at rest** (not plaintext); and the
> **deploy/supply-chain surface** was hardened (a `.dockerignore` keeps secrets out
> of the build context, the reverse proxy is no longer bypassable, and inbound mTLS
> trust headers are stripped). A machine-checked **security-regression gate
> (55 invariants)** now guards these against reintroduction. See
> [CHANGELOG.md](CHANGELOG.md) for the per-version detail.

> **2.41.0 — Kernel telemetry in the operator console:** the whole
> kernel-EDR stack is now controllable from the **Agents → Configure** dialog. A
> new *Kernel Telemetry (eBPF / ETW)* section lets an admin enable kernel
> telemetry per agent, flip on **zero-touch auto-provisioning** (download +
> verify the signed sidecar matching the host's OS/arch), or supply a manual
> sidecar path + pinned sha256 — pushed centrally and applied on the agent's next
> heartbeat. The config is validated server-side (`updateAgentConfigSchema` gains
> `kernelTelemetryAutoProvision` + `kernelTelemetrySidecarSha256`), so the toggles
> actually persist and reach the agent. No agent-runtime change (1.29.0).

> **2.40.0 — Turnkey sidecar auto-provisioning (zero-touch sensor):**
> the kernel-EDR sidecar now deploys itself. With `kernelTelemetryAutoProvision`
> on, the agent fetches the **signed add-ons manifest**, selects the artifact
> matching this host's **os + arch**, downloads it, **verifies its sha256**, and
> auto-wires the verified path + pin — no manual binary placement. It **fails
> closed**: a hash mismatch (tamper/corruption) deletes the download and stays on
> polling; it's idempotent (no re-download when already current) and honours the
> optional end-to-end manifest signature. This also fixed a latent packaging drift
> — the installer's file manifest is now derived from the authoritative
> `RUNTIME_JS`, so every module the agent requires is always shipped. Agent
> runtime → 1.29.0. See
> [agent/exsiem-ktelfetch.js](agent/exsiem-ktelfetch.js) and
> [docs/KERNEL_TELEMETRY_SCOPING.md](docs/KERNEL_TELEMETRY_SCOPING.md).

> **2.39.0 — Signed sidecar distribution + verify-before-spawn:** the
> optional native kernel-telemetry sidecars are now delivered through a **signed
> supply chain**. A new signed server manifest (`GET /api/agents/addons`, served
> alongside binaries at `/downloads/agent-addons/`) advertises each sidecar's
> `sha256`; the agent **verifies the binary's hash before executing it** and
> **fails closed** (stays on polling) on any mismatch — a real anti-tamper
> control, since the native sidecar runs with the agent's privileges. A dedicated
> **cross-arch CI workflow** builds + unit-tests both sidecars for amd64/arm64 and,
> on release, publishes **cosign keyless (Fulcio/Rekor) signatures** over the
> checksums + manifest. Agent runtime → 1.28.0. See
> [.github/workflows/agent-addons.yml](.github/workflows/agent-addons.yml) and
> [docs/KERNEL_TELEMETRY_SCOPING.md](docs/KERNEL_TELEMETRY_SCOPING.md).

> **2.38.0 — Windows ETW kernel-telemetry add-on:** the kernel-EDR
> sensor is now **cross-platform**. A new Windows add-on
> (`agent-addons/etw-windows/`, Go) opens a real-time **ETW** session on
> `Microsoft-Windows-Kernel-Process` (process start/stop) and
> `Microsoft-Windows-Kernel-Network` (outbound TCP connect) and emits the
> **identical KTEL NDJSON contract** the Linux eBPF sidecar produces — so the
> agent consumer ingests Windows kernel events with **zero platform-specific
> code** (only `source:"etw"` vs `"ebpf"`). The KTEL mapping is unit-tested on any
> host and the ETW consumer **cross-compiles to a real `PE32+` binary** from Linux
> CI (`GOOS=windows go build`); live ETW capture is validated on a Windows host.
> Off by default, best-effort per-provider enable — the pure-JS agent core is
> unchanged and degrades to userland polling without it. See
> [agent-addons/etw-windows/README.md](agent-addons/etw-windows/README.md).

> **2.37.0 — eBPF add-on gains kernel-level tamper visibility:** the
> Linux eBPF sidecar (`agent-addons/ebpf-linux/` v0.3.0) grows to **6 stable
> kernel tracepoints** with a new `signal:signal_generate` probe. It captures one
> process sending a terminate/stop signal to another — the kill primitive behind
> **disabling a security tool (T1562.001)** or **stopping a service (T1489)**. A
> terminate signal aimed at a security/monitoring process is promoted to a
> **tamper warning**; ordinary kills are low-noise telemetry. Signals are
> filtered **in-kernel** to cross-process control/terminate signals only. This is
> a regular tracepoint (attaches everywhere ≥ 5.8), so it joins exec/connect/exit
> even on hosts without the syscalls group. Live-verified on a real kernel
> (`bash → SIGTERM → sleep` captured end-to-end). Still an **optional add-on, off
> by default** — the pure-JS agent core degrades to userland polling without it.
> See [agent-addons/ebpf-linux/README.md](agent-addons/ebpf-linux/README.md) and
> [docs/KERNEL_TELEMETRY_SCOPING.md](docs/KERNEL_TELEMETRY_SCOPING.md).

> **2.36.0 — eBPF add-on covers 5 kernel tracepoints:** the Linux eBPF sidecar
> grew from 2 to 5 tracepoints — adding `sched:sched_process_exit` (exec→exit
> lineage), `syscalls:sys_enter_ptrace` (credential theft, **T1003**), and
> `syscalls:sys_enter_setuid` (privilege change, **T1548**) alongside exec
> (T1059) and connect (T1071), with best-effort per-probe attach.

> **2.35.0 — Real Linux eBPF kernel-telemetry add-on:** ExSIEM gained
> **genuine kernel-level, event-driven telemetry** — the capability that defines
> kernel-EDR products (CrowdStrike / SentinelOne class). A new optional add-on
> (`agent-addons/ebpf-linux/`, Go + `cilium/ebpf`) loads an eBPF program that
> attaches to the `sched:sched_process_exec` and `sock:inet_sock_set_state`
> kernel tracepoints and streams **every** process exec and outbound TCP connect
> in real time (no between-poll gaps) into the agent's kernel-telemetry consumer
> and on into pre-detection → alerts → SOAR. **Live-verified on a real kernel**:
> actual `exec`/`connect` events captured and normalized end-to-end. It is an
> **optional add-on, off by default** — the pure-JS agent core is unchanged and
> degrades to userland polling without it.

> **2.34.0 — Gated kernel-telemetry integration (agent 1.26.0):** the
> agent now ships the **consumer half** of kernel-level telemetry — a supervisor
> (`exsiem-ktelemetry.js`) that spawns an optional native **eBPF (Linux) / ETW
> (Windows) sidecar**, reads its NDJSON event stream, and normalizes each kernel
> event (exec / connect / ptrace / module-load / setuid / mount …) into the
> existing detection pipeline **in real time** — feeding pre-detection so
> lineage / C2 / credential-theft rules fire *without* the between-poll gaps of
> the userland modules. It is **off by default and a clean no-op when no sidecar
> is present** (degrades to polling). The compiled sidecars remain a documented,
> gated future phase — see
> [docs/KERNEL_TELEMETRY_SCOPING.md](docs/KERNEL_TELEMETRY_SCOPING.md). Verified
> live with a mock sidecar. See [CHANGELOG.md](CHANGELOG.md#2340---2026-07-04).

> **2.33.0 — Cryptominer / resource-hijacking detection (agent 1.25.0):**
> the agent gains the on-device producer for cryptojacking detection (MITRE
> **T1496**) — it flags a process either by **miner signature** (xmrig /
> cpuminer / `stratum+tcp://` / `--donate-level` …) or by **sustained high CPU
> from a suspicious exe path** (`/tmp`, `/dev/shm`, a hidden dir, a `(deleted)`
> binary). Deliberately **low false-positive**: a busy compiler or database at
> 100% CPU on a normal path never alerts. Linux via `/proc/<pid>` CPU deltas,
> Windows via `Win32_PerfFormattedData_PerfProc_Process`, macOS via `ps`. A hit
> auto-promotes to a `malware` alert (and SOAR). Off by default. Verified live
> (an `xmrig --stratum` process → T1496; a 100%-CPU compiler → no event). Full
> agent specs (size, requirements, capability×MITRE matrix) are documented in
> [docs/AGENT_SPECS.md](docs/AGENT_SPECS.md). See
> [CHANGELOG.md](CHANGELOG.md#2330---2026-07-04).

> **2.32.0 — DNS monitoring: DGA / tunneling / exfil / C2 (agent 1.24.0):**
> the agent gains its first **DNS-layer visibility** — it observes resolved
> domains and flags only the suspicious ones via pure heuristics: **DGA**
> (Shannon entropy + consonant/digit ratios + length → T1568.002), **DNS
> tunneling / exfiltration** (over-long labels, hex/base32 labels, high
> subdomain cardinality per registrable parent → T1048.003), and a server-pushed
> **C2 blocklist** (→ T1071.004). Sources: Windows `ipconfig /displaydns`, Linux
> a configurable dnsmasq-style query log, macOS `dscacheutil` (best-effort). A
> suspicious-DNS event auto-promotes to an `intrusion` alert (and SOAR); benign
> lookups are never emitted. Off by default. Verified live end-to-end (a DGA
> domain → T1568.002, a hex-label tunnel → T1048.003, a blocklisted C2 →
> T1071.004, while a benign domain produced nothing). See
> [CHANGELOG.md](CHANGELOG.md#2320---2026-07-04).

> **2.31.0 — Kernel-module / driver-load monitoring (agent 1.23.0):**
> the agent now baselines and change-detects **loaded kernel modules / drivers**
> — the rootkit and BYOVD (bring-your-own-vulnerable-driver) vector — and emits a
> `kernel` event on a new load, mapped to MITRE **T1547.006**. On Linux an
> out-of-tree / unsigned / tainted module (from `/sys/module/<name>/taint`)
> **escalates to error** and is tagged T1014 (Rootkit) / T1068 (BYOVD priv-esc);
> Windows enumerates kernel drivers via `driverquery`, macOS via `kextstat`. A
> kernel event auto-promotes to an `intrusion` alert (and thence SOAR).
> Rate-limited, read-only, off by default. Verified live end-to-end (a loaded
> out-of-tree module surfaced as a T1547.006 **error** with T1014). See
> [CHANGELOG.md](CHANGELOG.md#2310---2026-07-04).

> **2.30.0 — Host firewall change monitoring (agent 1.22.0):** the
> agent now baselines and change-detects the **host firewall** and flags the
> classic defense-evasion moves — the firewall being **disabled** (error) or a
> new **inbound allow-rule** opened / the ruleset flushed (warning) — as
> `firewall` events mapped to MITRE **T1562.004** (Impair Defenses: Disable or
> Modify System Firewall). Linux via `ufw` / `iptables-save` / `firewalld`,
> Windows via `netsh advfirewall` (per-profile state + inbound allow rules),
> macOS via `socketfilterfw` / `pfctl`. A firewall event auto-promotes to an
> `intrusion` alert (and thence SOAR). Rate-limited, read-only, off by default.
> Verified live end-to-end (opening port 4444 → T1562.004 warning; disabling ufw
> → T1562.004 error). See [CHANGELOG.md](CHANGELOG.md#2300---2026-07-04).

> **2.29.0 — Removable-media / USB device monitoring (agent 1.21.0):**
> the agent now baselines and change-detects **removable/USB storage** and
> reports a newly-attached device (warning) or removal (info) as a `device`
> event mapped to MITRE **T1091** (Replication Through Removable Media) — Linux
> via `/sys/block/*/removable` + `/proc/mounts`, Windows via
> `Get-CimInstance Win32_LogicalDisk` (DriveType=2, not the deprecated `wmic`),
> macOS via `/Volumes` + `diskutil` — capturing vendor/model/serial/size. It
> gives ExSIEM a first-class insider-threat / DLP / malware-via-USB detection
> dimension, and a new-device event auto-promotes to a `policy_violation` alert
> (and thence SOAR). Rate-limited, read-only, off by default. Verified live
> end-to-end (a plugged-in USB stick surfaced as a T1091 warning). See
> [CHANGELOG.md](CHANGELOG.md#2290---2026-07-04).

> **2.28.0 — Windows installer hardened for every popular edition:**
> the PowerShell installer now works cleanly on **Windows 10 / 11 and Server
> 2016 / 2019 / 2022 / 2025**. Fixes three real cross-edition bugs: it forces
> **TLS 1.2** before downloading (Server 2016 / older Win10 PowerShell 5.1
> default to TLS 1.0/1.1 and can't reach a modern HTTPS server), adds
> `-UseBasicParsing` (Server Core / freshly-imaged hosts), and disables the
> scheduled task's **default 72-hour execution limit** — which would otherwise
> make Windows kill the long-running agent after three days — while keeping it
> alive on laptop battery and adding a Node 18+ version check. The agent itself
> already uses only universally-available Windows tooling (`net`, `reg`,
> `wevtutil`, `sc`, `schtasks`, `Get-HotFix`), so all capabilities run on every
> supported edition. See [CHANGELOG.md](CHANGELOG.md#2280---2026-07-04).

> **2.27.0 — Endpoint detection-rule content pack:** the agent's
> pre-detection engine now ships with **42 curated, MITRE-mapped rules** seeded
> per-tenant across all four targets — process/lineage (Office→shell, LSASS
> comsvcs dump, LOLBins, ransomware shadow-deletion, sudoers/SSH-key/UID-0
> persistence), connection (C2 ports, RDP/SMB lateral, shell-owned egress),
> container (privileged / hostPID / docker-sock / dangerous-caps escapes), and
> thresholded log rules (SSH/sudo brute force) — so an agent flags real TTPs
> day-one, even offline. A pre-detection rule hit now also **auto-promotes to an
> alert** (Wave 12 extended to normalize the engine's string MITRE tag), closing
> the detect→respond loop for the content pack too. Verified live end-to-end
> (an Office→shell rule fired in the real agent engine → promoted to a T1566.001
> alert). See [CHANGELOG.md](CHANGELOG.md#2270---2026-07-04).

> **2.26.0 — Agent detection → SOAR auto-response:** high-fidelity
> endpoint detections (persistence, identity, credential-theft, container,
> network, process, malware) now promote **directly** to first-class alerts —
> carrying the agent's MITRE technique and a severity derived from the finding
> (credential-dumping T1003, root-backdoor T1078.003, container-escape
> T1610/T1611 and rootkit T1014 escalate to *critical*) — instead of waiting for
> a free-text correlation rule to match. Those alerts flow into the existing SOAR
> auto-trigger path, so an endpoint finding can automatically fire a response
> playbook (block IP, kill process, isolate host, quarantine). The response
> stays admin-gated and opt-in — it only fires if an admin has enabled a matching
> `alert_based` playbook. Verified live end-to-end (a posted T1003 detection →
> critical alert → playbook executed to completion). See
> [CHANGELOG.md](CHANGELOG.md#2260---2026-07-04).

> **2.25.0 — Identity / account & logon monitoring (agent 1.20.0):**
> the agent now delivers the *identity* leg of XDR — it baselines and
> change-detects local **accounts, privileges, and logons** and reports them as
> `identity` events mapped to MITRE: new local users (T1136), UID→0 or a fresh
> UID-0 backdoor account and admin logons (T1078.003), new members of privileged
> groups — root/sudo/wheel/**docker** — and SSH `authorized_keys` additions
> (T1098), and NOPASSWD sudoers grants (T1548.003); Windows via `net` + Security
> 4720/4728/4732/4672, macOS via `dscl`. Fed through pre-detection, rate-limited,
> off by default. See [CHANGELOG.md](CHANGELOG.md#2250---2026-07-04).

> **2.24.0 — Persistence / autoruns monitoring (agent 1.19.0):** the
> agent now baselines and change-detects every OS **autostart surface** and
> reports new/changed/removed entries as `persistence` events mapped to MITRE
> Persistence (TA0003) — Linux cron/systemd services+timers/rc.local/shell
> profiles (T1053/T1543/T1037/T1546), Windows Run keys/Startup/scheduled
> tasks/services/Winlogon+IFEO (T1547/T1053/T1543/T1546), macOS
> LaunchAgents/Daemons + login items (T1543/T1547) — fed through pre-detection,
> rate-limited, off by default. See [CHANGELOG.md](CHANGELOG.md#2240---2026-07-04).

> **2.23.0 — Endpoint-agent MITRE ATT&CK coverage map:** a heatmap of
> which ATT&CK techniques the endpoint agent can surface, computed from the
> capabilities your agents actually report plus their detection rules — honestly
> framed ("can surface a signal, not a tuned detection; most capabilities off by
> default"), with a gaps list telling you what to enable to light up a technique.
> See [CHANGELOG.md](CHANGELOG.md#2230---2026-07-04).

> **2.22.0 — Credential-theft detection, MITRE T1003 (agent 1.18.0):**
> the agent now detects OS credential dumping — Windows LSASS access (Sysmon
> EventID 10 with mimikatz/procdump access masks, benign-accessor whitelisted),
> SAM/registry dumps, and Linux `ptrace`/`process_vm_readv`/`/etc/shadow` reads
> via auditd plus `/proc/*/mem` cmdline heuristics — each tagged with its
> precise T1003 sub-technique. Verified live. See
> [CHANGELOG.md](CHANGELOG.md#2220---2026-07-04).

> **2.21.0 — Fleet health SLA + auto-quarantine (agent 1.17.0):** the
> server now enforces a heartbeat SLA — an agent that goes silent (crashed,
> killed, or disabled by an attacker) or reports high cpu/ram/disk flips to
> `stale`/`degraded` and raises a transition-debounced alert (dead agents don't
> spam), with a Fleet Health page + SLA policy editor and optional
> auto-quarantine of reachable tamper-flagged agents. Verified live. See
> [CHANGELOG.md](CHANGELOG.md#2210---2026-07-04).

> **2.20.0 — Process-exec telemetry + lineage (agent 1.16.0):** the
> agent now emits a process-*execution* stream with parent→child lineage
> (`ppid`, `parentName`, `exe`, `cmdline`, `cwd`, `user`) — Linux via auditd
> execve (with a `/proc`-diff fallback), Windows via Security 4688 + Sysmon —
> instead of just sampling the process list. Feeds the detection engine so you
> can write lineage rules ("winword.exe spawning powershell"). Verified live
> catching a real spawned process with its parent chain. See
> [CHANGELOG.md](CHANGELOG.md#2200---2026-07-04).

> **2.19.0 — Cloud metadata / IMDS enrichment (agent 1.15.0):** the
> agent detects its cloud (AWS/GCP/Azure via IMDS), collects instance identity
> — instance id, region, account/project, IAM role **name** (never the
> credential keys) — stamps it onto every event and inventory so alerts are
> cloud-attributable, and flags the IMDSv1-enabled SSRF-to-credentials
> misconfig. Fast-fails on non-cloud hosts. See
> [CHANGELOG.md](CHANGELOG.md#2190---2026-07-04).

> **2.18.0 — Agent edge log pipeline (agent 1.14.0):** cut SIEM noise,
> bandwidth, and storage at the source — a server-pushed pipeline runs on the
> agent before events ship: **drop** noise, **sample** high-volume sources
> (deterministic, not random), **redact** secrets/PII (AWS keys, JWTs, emails,
> `password=`…), and **enrich** with tags. Fail-open (a bad rule never drops
> data) and the agent's own health/audit events always bypass. Off by default.
> See [CHANGELOG.md](CHANGELOG.md#2180---2026-07-04).

> **2.17.0 — Fleet-wide live-query broadcast:** ask one read-only
> question across your whole fleet at once ("which of my hosts has this file /
> this process / a connection to this IP?") and watch answers aggregate as
> agents report. A broadcast fans out to individually-signed per-agent queries
> over the existing live-query channel — the agent is unchanged — with a Fleet
> Query page that rolls up per-host results. Verified live across 15 agents. See
> [CHANGELOG.md](CHANGELOG.md#2170---2026-07-04).

> **2.16.0 — Container/Docker runtime monitoring (agent 1.13.0):** the
> agent now watches the container runtime (docker/podman/nerdctl) — enumerating
> running containers, flagging risky configs (privileged, host network/PID,
> docker.sock mounted, running as root, dangerous capabilities), reporting
> started/stopped lifecycle, and matching containers against detection rules (a
> new `container` target). Read-only, off by default. See
> [CHANGELOG.md](CHANGELOG.md#2160---2026-07-04).

> **2.15.0 — Certificate-pinned agent auth (agent 1.12.0):** optional
> mTLS-style defense-in-depth — an agent can enroll a client certificate, and
> the server then requires a matching cert fingerprint *in addition to* the
> Bearer key, so a stolen key alone can't impersonate a pinned agent. Backward
> compatible (Bearer-only agents unchanged), admin enroll/unpin, graceful
> degradation. Verified live (pinned agent with no/wrong cert → 401, matching →
> 200, unpin → Bearer restored). See [CHANGELOG.md](CHANGELOG.md#2150---2026-07-03).

> **2.14.0 — Live query (agent 1.11.0):** ask a live endpoint a
> one-shot question — running processes, active connections, "is this file
> present and what's its hash," find-files-by-pattern, package/service status,
> loaded kernel modules — and get rows back within a poll interval. Signed and
> TTL-bounded like active response, admin-gated, and **read-only by design**
> (a fixed allowlist of collectors, no arbitrary shell). An osquery-style IR
> capability Wazuh lacks natively. See [CHANGELOG.md](CHANGELOG.md#2140---2026-07-03).

> **2.13.0 — Agent self-protection (agent 1.10.0):** the agent now
> detects tampering with itself — hashing its own runtime modules and reporting
> if any is modified/replaced, flagging when a monitoring `enable*` flag is
> disabled locally, and recording stop signals and `kill -9` (via the durable
> spool + a clean-exit marker) so blinding the agent leaves evidence. A signed
> self-upgrade re-baselines silently, so it never false-alarms. Tamper-evident,
> not tamper-proof — run under systemd `Restart=always`. See
> [CHANGELOG.md](CHANGELOG.md#2130---2026-07-03).

> **2.12.0 — Network connection monitoring (agent 1.9.0):** the agent
> now watches live network connections — enumerating established/listening
> sockets with the owning process resolved (via `/proc` socket inodes on
> Linux), reporting **new external outbound connections**, flagging **C2
> beaconing** (destinations that recur at a regular cadence), and evaluating
> every connection against the pre-detection engine's new `connection` rule
> target. Off by default, offline-capable via the durable spool. See
> [CHANGELOG.md](CHANGELOG.md#2120---2026-07-03).

> **2.11.0 — Fleet ergonomics (agent 1.8.0):** **agent groups** with
> config templates (deep-merged with per-agent overrides — configure a fleet
> once, and flip settings like auto-upgrade fleet-wide from one template), plus
> **signed self-upgrade**: the server publishes a hashed, HMAC-signed runtime
> manifest, and agents verify every file's sha256, atomically swap with a
> `.bak` rollback, and restart under systemd — with a fail-to-start rollback
> guard so an upgrade can never brick an agent. Off by default. See
> [CHANGELOG.md](CHANGELOG.md#2110---2026-07-03).

> **2.10.0 — Agent-side pre-detection (agent 1.7.0):** the agent now
> runs a **server-pushed detection engine locally** — matching processes and
> log lines against JSON rules (single-shot and thresholded, e.g. brute-force),
> MITRE-tagged — so it flags threats **even when the server is unreachable**,
> buffering detections in the durable spool to deliver on reconnect. The former
> hardcoded patterns become preserved defaults. **Wazuh agents are dumb
> shippers — all detection runs on the manager.** See
> [CHANGELOG.md](CHANGELOG.md#2100---2026-07-03).

> **2.9.0 — On-endpoint threat scanning (agent 1.6.0):** when File
> Integrity Monitoring flags a new or modified file, the agent scans it against
> known-bad hashes and a built-in **YARA-subset engine** (pure JS — no external
> `yara` binary, no plugin). Rules are managed centrally and pulled over the
> authenticated channel; matches raise a malware event with who-data
> attribution. Verified live on-box (hash + YARA both fired). **Wazuh needs a
> third-party integration for this.** See [CHANGELOG.md](CHANGELOG.md#290---2026-07-03).

> **2.8.0 — Application-dependency CVE scanning (agent 1.5.0):** the
> agent now walks dependency **lockfiles** (npm, PyPI, Go, RubyGems, Packagist,
> crates.io, NuGet, Maven) — no code execution — and the server matches them
> against OSV per ecosystem, so you see CVEs in the *code* deployed on a host,
> not just its OS packages. **Wazuh does not do endpoint SCA of code
> dependencies.** Windows hosts get an honest missing-security-updates
> inventory (installed KBs + pending updates), labeled distinctly from OSV CVE
> findings. Verified live: 1,117 deps parsed from 3 lockfiles in 14 ms. See
> [CHANGELOG.md](CHANGELOG.md#280---2026-07-03).

> **2.7.0 — Active Response (agent 1.4.0):** analysts and SOAR
> playbooks can now direct an endpoint agent to contain a threat — **block an
> IP, kill a process, disable a user, or isolate a host** — over the
> authenticated config channel, with a signed audit trail (who, why, outcome).
> Off by default, admin-gated, and heavily guardrailed: isolation always
> preserves the SIEM/DNS/DHCP link, and the agent refuses to kill pid 1, block
> the SIEM server, or disable root. Verified live with a real iptables
> block/unblock. See [CHANGELOG.md](CHANGELOG.md#270---2026-07-03).

> **2.6.0 — Agent hardening (agent 1.3.0):** the endpoint agent gained a
> **durable on-disk log queue** (events survive crashes and outages in a
> bounded NDJSON spool with at-least-once replay), **rootkit/anomaly checks**
> (hidden processes, kernel-hidden ports, SUID baseline), and **FIM who-data**
> (change events carry who made them via auditd) plus **Windows registry FIM**.
> See [CHANGELOG.md](CHANGELOG.md#260---2026-07-02).

> **2.5.0 — CVE Vulnerability Detection + real-data parser validation:**
> Agent package inventory is now automatically correlated against the OSV.dev
> vulnerability feed — CVE IDs, CVSS v3 scores, fixed-in versions, and
> active→resolved lifecycle on every inventory push, with a new
> **Vulnerabilities** page (filters, OSV/NVD links, per-asset rescan). The
> parser pipeline was audited with 397 authentic vendor log lines across ~180
> products: 87 detection/misroute bugs and ~150 field-extraction bugs fixed,
> and the corpus is now a permanent CI gate (100% route to their vendor parser
> with correct fields). See [CHANGELOG.md](CHANGELOG.md#250---2026-07-02).

> **2.2.0 — Production GA:** the runtime now matches the license. The
> 402 license gate and the SPA license wall are gone — core features are never
> gated, and a booted-server CI test boots `dist/index.js` with **no key and no
> bypass flags** and proves register → login → RBAC → tenants all work (a
> permanent regression guard against any future paywall). New disaster-recovery
> CI job: pg_dump → restore → per-table row-count parity on a seeded database.
> Security: d3-color ReDoS fixed, `SECURITY.md`, Dependabot, and CodeQL added
> (remaining `npm audit` advisories are non-reachable transitive deps — see
> `docs/SECURITY_AUDIT.md`). CI grew 0 → 7 jobs this cycle. See
> [CHANGELOG.md](CHANGELOG.md#220---2026-06-12).

> **2.1.0 — Performance & correctness sweep (~40 PRs):** Parser pipeline median throughput nearly tripled — 28.5 → 10.3 µs/call (~35 k → ~97 k EPS/core) via the raw-line fast-path (skips the 1000-gate dispatch for clearly-unstructured lines, 40-50× win on noisy ingest) and the parseJSON generic-only fast-path (skips the 300-deep vendor chain when keys are all generic-log fields, 50× win on flat JSON). BLADE engine: `buildBaseline` rewritten as a single-pass O(n) routine — 30-88× faster at the operating range (n=100-10 000). Single shared baseline fetch replacing 3× `SELECT *` per cycle. 9 O(N×K) `logs.filter(l => l.user === user)` anti-patterns in detector loops collapsed to O(1) `byUser` Map lookups. 3 dead-code BLADE baselines (`failedAuthRate`, `errorRate`, `blockedRate`) wired with proper per-day/hour distributions instead of single-element arrays the z-score guard would always reject. ExQL: cached `ilike`/regex compilation on `Filter` (was rebuilt per row across million-row scans) — plus a follow-up correctness fix for field-vs-field comparisons. 7 `Math.min/max(...arr)` and `push(...arr)` spread sites switched to single-pass loops / `concat` — these stack-overflow at ~100 k elements which a busy SIEM hits routinely. N+1 seeder loops in deception engine, out-of-box rules, out-of-box playbooks, retention engine, and storage tiering engine collapsed to 2-query batch patterns (each was 2N round-trips at engine boot — on a 1000-tenant install, 2000 → 2). ~15 multi-pass `.filter(...).filter(...).reduce()` aggregations across `routes.ts`, `securityRoutes`, `socOperations`, `entityProfilingRoutes`, `emailService`, `soarEngine` collapsed to single-pass for-loops. 14 detection-engineering fields (`eventId`, `processName`, `commandLine`, `parentProcess`, `httpStatus`, `httpMethod`, `requestUrl`, `userAgent`, `fileName`, `filePath`, `targetUser`, `mitreTechniqueId`, `outcome`, `logonType`) now surfaced uniformly across all ~150 vendor parsers via a centralised post-parse extractor — correlation rules, BLADE, and ExQL can pivot on them without per-parser plumbing. Six vendor field-capture gaps closed (CrowdStrike `SHA256String` → `iocs[]`, Slack `_failed` actions → warn, Jira Cloud `remoteAddress` → `sourceIp`, OpenVPN distinctive on-wire syntax recognised, Zscaler ZIA uppercase NSS keys, Elastic ECS network flows). Smoke 13 632/13 632, parser-completeness 191/191, Microsoft 80/80, EDR mocks 116/116. See [CHANGELOG.md](CHANGELOG.md#210---2026-05-29) for the full list.


</details>

ExSIEM is a **free and open-source** (GPLv2) Security Information and Event Management platform built to rival commercial SIEMs like Splunk, QRadar, and Palo Alto XSIAM — run, modify, and redistribute it freely, with optional managed hosting and support available for teams that want them (see [§ License](#license)). It runs on anything from a single laptop to a multi-worker cluster processing millions of events per second.

---

## Install on Ubuntu

**Prerequisites — you do NOT need to install PostgreSQL (or Node.js) yourself.** The only things required up front are:
- **Ubuntu 24.04 LTS (or newer)**, with `sudo`/root.
- **Internet access** so the installer can `apt-get` its dependencies (or a configured local APT mirror on air-gapped hosts).

The installer fetches and configures **PostgreSQL** for you — it is **not** bundled in the release zip and you should **not** install it beforehand. Just extract the archive and run `install.sh`; there is no separate "download SQL" step. (The one exception is the from-source **[Development Setup](#development-setup)** path below, which runs the app directly against a database you provide — that path *does* require PostgreSQL 16 installed and running first.)

**Ubuntu 24.04 LTS — one command, fully automated:**

```bash
curl -fsSL https://raw.githubusercontent.com/Arkus626/ExSIEM-fixed/main/install.sh | sudo bash
```

Or from a downloaded copy (extract the release zip first, then run the script with `sudo` — no `chmod +x` needed when you invoke it via `bash`):
```bash
unzip ExSIEM-fixed-main.zip     # or: tar -xzf ExSIEM-fixed-main.tar.gz
cd ExSIEM-fixed-main
sudo bash install.sh
```

The installer automatically sets up everything: **Node.js 22**, **PostgreSQL 16** (+ optional TimescaleDB), **Nginx** reverse proxy, **PM2** process manager, and a **systemd** service. It takes ~5 minutes on a clean server. When done, open your server's IP in a browser and register your admin account.

For day-to-day upgrades, use **`sudo exsiem-update`** (installed automatically) — it pulls the latest code, rebuilds, migrates, and restarts with a rollback point. The installer is also **safe to re-run** for infrastructure changes (nginx, systemd, kernel tuning): it detects an existing install, preserves the database and all secrets (`SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, `EXSIEM_INSTALL_ID`), and only re-applies what changed.

> **Ubuntu 24.04 LTS (or newer) required.** 22.04 is no longer supported — it ran into too many TimescaleDB / glibc / Node version mismatches. The installer detects the running PostgreSQL major version and selects the matching TimescaleDB package automatically. A database credential smoke test runs after setup and auto-repairs missing GRANT privileges if needed. Hostname resolution and Nginx port-80 reachability are both verified before the installer exits.

---

### Install Modes

ExSIEM supports four deployment modes selectable with `--mode`. The installer will prompt interactively if `--mode` is not provided.

| Mode | What it installs | When to use |
|------|-----------------|-------------|
| `standalone` | Full stack: app + PostgreSQL + Nginx on one server | Default — single-server deployments, home labs, pilots |
| `manager` | App + PostgreSQL + Nginx; accepts connections from ingest nodes | Head node in a multi-server cluster |
| `ingest` | App only (no database, no Nginx); forwards logs to the manager | High-throughput edge nodes / log collectors |
| `database` | PostgreSQL only with ExSIEM tuning; no app process | Dedicated DB server for large deployments |

```bash
# Standalone (default — prompts interactively if --mode omitted)
sudo bash install.sh --mode standalone

# Manager node
sudo bash install.sh --mode manager

# Ingest node (must have manager running first)
sudo bash install.sh --mode ingest \
  --manager-ip 10.0.0.1 \
  --cluster-key YOUR_CLUSTER_KEY \
  --node-name ingest-dc1

# Dedicated database server
sudo bash install.sh --mode database

# Air-gapped / no-internet (disables all outbound phone-home)
sudo bash install.sh --offline
```

---

### All Install Flags

```
sudo bash install.sh [OPTIONS]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--mode <mode>` | `standalone` | Deployment mode: `standalone`, `manager`, `ingest`, `database` |
| `--offline` | `false` | Disable phone-home / registration ping (air-gapped installs) |
| `--dir <path>` | `/opt/exsiem` | Installation directory |
| `--port <n>` | `5000` | App port (Nginx proxies to this) |
| `--service-user <u>` | `exsiem` | System service account name |
| `--db-name <name>` | `exsiem_db` | PostgreSQL database name |
| `--db-user <user>` | `exsiem_user` | PostgreSQL user name |
| `--db-host <host>` | `localhost` | Remote database host (for `ingest` connecting to `database` node) |
| `--manager-ip <ip>` | — | Manager node IP address (required for `ingest` mode) |
| `--manager-port <port>` | `5000` | Manager node port (for `ingest` mode) |
| `--node-name <name>` | `ingest-<hostname>` | Ingest node name shown in cluster view |
| `--cluster-key <key>` | — | Shared cluster secret from manager's `.env` (required for `ingest` mode) |
| `--tls-cert <path>` | — | PEM-encoded X.509 server cert. Enables HTTPS on port 443 via nginx. |
| `--tls-key <path>` | — | PEM-encoded private key paired with `--tls-cert`. |
| `--tls-server-name <host>` | `_` | ServerName for the HTTPS vhost. |
| `--enable-cert-ui` | `false` | Install a scoped sudoers helper so admins can replace the TLS cert from the **System Health** page in one click (no SSH / nginx editing). See [System Health & Maintenance Alerts](#system-health--maintenance-alerts). |
| `--yes`, `-y` | `false` | Non-interactive: accept defaults / use `--mode` without prompting (CI/IaC). |

When `--tls-cert` and `--tls-key` are both set, nginx listens on 443, redirects HTTP→HTTPS (except `/api/health` which stays plaintext for load-balancer probes), enables HSTS, and the app sets `COOKIE_SECURE=true` so session cookies are HTTPS-only.

**Examples:**

```bash
# Custom directory and port
sudo bash install.sh --dir /srv/exsiem --port 8080

# Fully secure install with your own cert + key
sudo bash install.sh --yes --mode standalone \
  --tls-cert /etc/letsencrypt/live/siem.acme.com/fullchain.pem \
  --tls-key  /etc/letsencrypt/live/siem.acme.com/privkey.pem \
  --tls-server-name siem.acme.com

# Ingest node with all flags specified (fully non-interactive)
sudo bash install.sh --mode ingest \
  --manager-ip 10.0.1.50 \
  --manager-port 5000 \
  --cluster-key abc123secret \
  --node-name ingest-eu-west-1 \
  --dir /opt/exsiem

# Dedicated DB node for a large deployment
sudo bash install.sh --mode database \
  --db-name exsiem_prod \
  --db-user exsiem_svc
```

---

### What the Installer Does

1. Checks Ubuntu version (24.04 or newer required) and root access
2. Installs system packages: `curl`, `git`, `jq`, `ufw`, `certbot`, `nginx`
3. Installs **Node.js 22** via NodeSource APT, falls back to Snap, then binary download for air-gapped
4. Installs **PM2** globally for process management
5. Installs **PostgreSQL 16** and attempts **TimescaleDB** (non-fatal if unavailable)
6. Creates PostgreSQL user and database; applies performance tuning to `postgresql.conf`
7. Creates a dedicated `exsiem` system user and sets up `/opt/exsiem`
8. Copies app files, runs `npm install --production`, runs `npm run db:push`
9. Writes `.env` with generated secrets (`SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, `EXSIEM_INSTALL_ID`)
10. Configures **Nginx** reverse proxy on port 80
11. Configures **UFW** firewall (opens ports 22, 80, 443, 5514)
12. Creates and enables a **systemd** service (`exsiem.service`)
13. Sets kernel parameters (`sysctl`) for high-throughput log ingestion
14. Seeds out-of-box detection rules and SOAR playbooks

**On reinstall:** Steps 8–14 update the app; steps 3–7 are skipped if already done. Database and secrets are preserved.

**Install log:** `/var/log/exsiem-installer/install.log`

---

### Updating ExSIEM

**Routine updates** — use the `exsiem-update` command installed automatically at `/usr/local/bin/exsiem-update`. It creates a rollback point, pulls the latest code, rebuilds, runs migrations, restarts the service, and verifies health:

```bash
sudo exsiem-update
```

To roll back a bad update: `sudo exsiem-rollback <timestamp>` (timestamp is printed at the end of each update run).

Or update from the UI: **Settings → System → Check for Updates**.

**Infrastructure updates** (new nginx config, kernel tuning changes, cluster reconfiguration) — re-run the installer. It detects the existing installation, preserves the database and all secrets, and only re-applies infrastructure:

```bash
sudo bash install.sh
```

> **A local source tree always wins.** That is deliberate — it is what lets an
> air-gapped or private-repo install work with no network — but it means running
> `install.sh` out of an **old download** reinstalls that old code, and GitHub is
> never contacted. The installer now prints the version it is about to install
> (`Installing ExSIEM 2.681.0 from …`) and stops for confirmation if that is a
> downgrade. To ignore any local tree and take the latest instead:
>
> ```bash
> sudo bash install.sh --pull
> ```

For a cluster, update the manager first, then each ingest node:

```bash
# On manager
sudo exsiem-update        # or: sudo bash install.sh --mode manager

# On each ingest node
sudo exsiem-update        # or: sudo bash install.sh --mode ingest --manager-ip 10.0.0.1 --cluster-key YOUR_KEY
```

### Licensing

#### No feature gating — a key is never required

ExSIEM is GPLv2 free software: **every feature works without a key, in
production, forever.** There is no evaluation mode, no trial clock, no
paywall, and no activation step — the license middleware is a documented
pass-through and the UI never blocks on license state. The from-scratch
install → use → uninstall cycle works straight through, and CI proves it on
every push (the HTTP integration job boots the production bundle with no key
and no bypass flags and exercises the core API).

The only paid ExSIEM offering is **managed hosting on ExSIEM Cloud**, which is
metered by that infrastructure rather than by anything in this repository. If
you run it yourself, you pay nothing and there is nothing to activate.

#### The one key ExSIEM issues: optional support access

There are no tiers. There is exactly one kind of key — a short-lived
**support-access grant**, issued when a customer wants hands-on help with
their install. It unlocks nothing. It is a consent record: Ed25519-signed,
always expiring, and audit-logged like any other activation, so "someone from
ExSIEM had support access to this deployment, from this time to that time" is
answerable from the audit log rather than from memory.

Only the verification public key ships in the source tree; the matching
private key is held offline by the operator and is the **only** way to mint a
valid grant. The format is `EXS2-base64url(payload).base64url(signature)`,
where the payload carries just `type: "support"`, `iat`, `exp`, and an
optional free-text `company` label.

If you are given one, add it any time:

```ini
# /opt/exsiem/.env
EXSIEM_LICENSE_KEY=EXS2-eyJ0eXBlIj…
```

…or activate it under **Platform → Support Access** in the sidebar
(`https://<your-host>/license`). Activation is **superadmin-only**
(`POST /api/license/activate`); any authenticated user can read the resulting
status for the banner, but only an admin sees the `company` label on it.

Activated keys are persisted in `system_settings.license_key` and take
precedence over a stale or expired `EXSIEM_LICENSE_KEY`; a *valid* env key wins.
Restart with `systemctl restart exsiem`. When the grant expires — or if you
remove it — nothing changes about how the product runs.

#### Seeing and withdrawing support access

Granting access creates a question the operator must be able to answer: **is
anyone able to see this deployment right now, on whose behalf, and until when.**
The Support Access page answers it — active/inactive, the `company` label, and
the time remaining — and lets a superadmin end a grant early with **End support
access now** (`DELETE /api/license/activate`), rather than editing
`system_settings` by hand or waiting out up to 7 days.

All three transitions are written to the **durable** audit table
(`security_audit_events`), not just the rotating log files, so "who could see
this deployment, and when" survives log rotation and is queryable from the audit
UI:

| Event | When |
|---|---|
| `support_access_granted` | a valid key is activated (records the `company` label and expiry — never the key) |
| `support_access_revoked` | a grant is ended early (records whether a stored key was actually removed) |
| `support_access_rejected` | a key is submitted and refused (repeated attempts on a superadmin-only endpoint look like probing) |

A key supplied through `EXSIEM_LICENSE_KEY` lives in the environment rather than
the database, so the page reports that and points you at the `.env` instead of
offering a button that could not remove it.

#### What was removed, and why

The licensing code used to carry a full commercial-tier apparatus that the
product never honoured. It is gone:

- **Tiers** `enterprise` / `professional` / `starter` / `airgap`, and the
  payload fields `features[]`, `maxTenants`, `maxEps`. **Nothing in the
  product ever read those fields** — they were a promise the code did not
  keep, and a trap for anyone who later assumed they were enforced.
- **`EXSIEM_STATIC_KEY`**, an operator-chosen string that validated as a
  perpetual "enterprise" license with no signature check at all. With no tiers
  it grants nothing, and a key-shaped bypass would be a live backdoor the
  moment anything is gated.
- **The legacy `EXS1-` HMAC scheme**, whose verifying secret was also its
  signing secret, and which only ever verified commercial-tier keys.

A pre-existing key of a removed type still verifies as authentic but now
reports honestly as **no active support grant** — which is what it always was
in practice, since nothing was gated.

#### Minting a support grant (for the operator with the private key)

```bash
# Support access — 24 h, auto-expires (7 days is the hard maximum)
node tools/mint-license.cjs --key ~/.exsiem-license-private.pem \
  --company "Acme support call #4711" --hours 24
```

There is no `--type` flag to get wrong and no perpetual option: every grant is
`type: "support"` with an expiry that is always set.

If the private key is lost: generate a new Ed25519 pair, replace the public
key constant in `server/licenseService.ts`, rebuild, and reissue. The public
key rotates with the binary.

---

### Uninstalling ExSIEM

```bash
sudo bash uninstall.sh
```

The uninstaller auto-detects your installation settings from the existing `.env` file. It will prompt for confirmation before removing anything.

**What gets removed:**
- ExSIEM application files and directory (`/opt/exsiem`)
- systemd service and PM2 process
- Nginx site configuration
- PostgreSQL database and user (unless `--keep-data`)
- UFW firewall rules added by the installer
- `sysctl.conf` kernel tuning entries
- `/etc/security/limits.conf` entries
- `/var/log/exsiem*` log directories
- SysV init scripts (for old-version compatibility)

**Uninstall flags:**

```
sudo bash uninstall.sh [OPTIONS]
```

| Flag | Description |
|------|-------------|
| `--keep-data` / `-d` | Keep the PostgreSQL database and all data — only removes app files and services |
| `--force` / `-f` | Skip interactive confirmation prompts |
| `--remove-deps` | Also remove Node.js, PM2, PostgreSQL, and Nginx packages from the system |
| `--remove-backups` | Also delete any ExSIEM backups found on disk |
| `--dir <path>` | Override install directory if it differs from `/opt/exsiem` |

```bash
# Interactive uninstall (recommended — prompts before each step)
sudo bash uninstall.sh

# Remove everything including the database (no prompts)
sudo bash uninstall.sh --force

# Keep the database, remove everything else
sudo bash uninstall.sh --force --keep-data

# Remove app files and all system packages (Node.js, PostgreSQL, Nginx)
sudo bash uninstall.sh --force --remove-deps

# Non-standard install location
sudo bash uninstall.sh --dir /srv/exsiem --force
```

The uninstaller creates a final database backup before removing data (unless `--force` is used without confirmation). It is compatible with both current and older ExSIEM versions.

---

## AI Harness — Hardware-Aware Adaptive Model Routing

ExSIEM v0.8.3 ships a full AI control plane that detects your hardware at startup, selects the smallest capable model for each security task, escalates automatically when confidence is too low, and learns from analyst corrections over time.

### Hardware Tier Classification

The harness reads CPU, RAM, GPU vendor, VRAM (via `nvidia-smi`/`rocm-smi`), and multi-GPU topology to assign one of six tiers:

| Tier | Condition | Typical Hardware |
|---|---|---|
| `cpu_small` | No GPU detected | Cloud VMs, containers, laptops |
| `gpu_small` | GPU with 6–12 GB VRAM | RTX 3060/3070, GTX 1080 Ti |
| `gpu_medium` | GPU with 13–24 GB VRAM | RTX 4080/4090, Intel Arc A770 |
| `gpu_large` | GPU with 25–55 GB VRAM | A100 40 GB, L40 48 GB |
| `enterprise_large` | GPU >55 GB VRAM or multi-GPU | H100 80 GB, dual A100, NVLink |
| `remote_managed` | Cloud API only (no local model) | Always reachable regardless of local tier |

### Small-First Routing

Every AI task (log parsing, severity scoring, MITRE mapping, attack-chain reasoning, executive summary, …) has a routing policy with a minimum tier, preferred tier, confidence threshold, and escalation rules. The router:

1. Selects the **smallest compatible model** on the current hardware
2. Validates output (JSON schema + confidence score extraction)
3. If confidence < threshold or output is invalid → retries once with a stricter schema prompt
4. If still insufficient → escalates to the next tier model
5. Writes a full audit row to `ai_inference_events` (escalation chain, latency, confidence)

### Self-Healing Production Front Door

The real SIEM pipeline calls the model provider directly (`aiModelProvider.chat()`),
and that path is now the single **instrumented, governed, self-healing** entry
point for AI:

- **Self-healing (opt-in).** Pass `selfHeal: true` and a failed inference (SDK
  error, timeout, or empty response) **auto-escalates to the next enabled
  model** — local-first, then by priority — instead of throwing and losing the
  result. The chain is built from the tenant's own enabled, credentialed models
  and respects the per-user model allowlist, so a down or flaky model never
  takes a high-value task offline.
- **Governed end to end.** Every attempt still passes the same per-user task
  ACL, monthly token-budget check, per-task system prompt, and cybersecurity
  domain lock as a single-shot call. Resilience, not an escape hatch around
  governance.
- **Hot paths stay single-shot.** `selfHeal` defaults off, so high-volume
  per-log calls keep their original single-call cost and latency. It is enabled
  only on structured, low-volume, high-value tasks — BLADE anomaly auto-triage,
  incident narrative generation, and autonomous investigation.
- **Full observability.** Every `chat()` call records an `ai_inference_events`
  row (`strategy=single_shot`, or `strategy=self_heal` + `escalated=true` with
  the failed models in `previousModels`). The harness dashboard, the analyst
  feedback loop, and the maintenance **AI model health** probe are all driven by
  this real production telemetry.
- **Bounded telemetry.** The retention engine prunes `ai_inference_events` /
  `ai_health_events` older than `EXSIEM_AI_TELEMETRY_RETENTION_DAYS` (default 30)
  hourly, in batches — so per-log inference logging can't grow the tables without
  bound. Recent data is untouched, so the probe (15 min) and dashboard (24h)
  stay accurate.
- **One governed path.** The tier-based router (`aiSmallFirstRouter`, behind the
  admin `/api/ai/harness/route` endpoint) is held to the same governance as
  `chat()`: domain lock applied, token usage recorded against the tenant budget,
  monthly-budget gate, and per-user model-allowlist filtering of candidates.

### Closing the loop — applying recommendations

Harness recommendations aren't just advisory. From `/ai-harness` (or
`POST /api/ai/harness/recommendations/:id/apply`, admin), a `use_stronger_model`
or `use_weaker_model` recommendation can be **applied** in one click — it
reassigns the task to the next-tier-up enabled model (or the named model) by
writing a task assignment that takes effect on the next inference and marks the
recommendation `applied`. Recommendations that need a human prompt/threshold
edit (`add_context`, `revise_prompt`, `adjust_threshold`) are reported as manual
rather than silently doing nothing.

### Dashboard

Navigate to `/ai-harness` in the UI to see:
- Detected hardware profile and tier badge
- Per-task routing policy table (strategy, min/max tier, confidence threshold)
- 24h performance metrics (total inferences, escalation rate, **self-heal
  recoveries**, **failed inferences**, avg confidence/latency)
- Recent inferences with a per-call status (OK / Escalated / **Recovered** /
  Failed) and the fallback chain (`from: A → B`)
- Analyst feedback stats and pending recommendations, each with **Apply** /
  Approve / Reject

### Mock Hardware (Testing & CI)

Override detected hardware without touching nvidia-smi:

```bash
# Simulate an enterprise H100 80 GB server
EXSIEM_HARDWARE_TIER_OVERRIDE=enterprise_large npm run dev

# Simulate a specific GPU by VRAM
EXSIEM_MOCK_GPU_VRAM_GB=40 npm run dev          # → gpu_large (A100 40 GB)
EXSIEM_MOCK_GPU_VRAM_GB=16 npm run dev          # → gpu_medium (RTX 4080)

# Simulate multi-GPU (always → enterprise_large)
EXSIEM_MOCK_GPU_COUNT=2 EXSIEM_MOCK_GPU_VRAM_GB=40 npm run dev

# Run hardware simulation test suite (94 assertions, no DB needed)
npx tsx tests/harness-hardware.test.ts
```

### Analyst Feedback Loop

After any AI-assisted analysis, analysts can rate results (correct / partial / incorrect) via `POST /api/ai/harness/feedback`. The system accumulates feedback and automatically generates improvement recommendations:

| Pattern | Recommendation | Threshold |
|---|---|---|
| >30% incorrect for a model+task | Use stronger model | 10 events |
| >50% false positives for a task | Add context (known-benign patterns) | 10 events |
| Small model achieves ≥95% correct | Use weaker model (save compute) | 20 events |
| Repeated invalid JSON from a model | Revise prompt for that task | 5 health events |

View and approve/reject recommendations at `/ai-harness` or via `GET /api/ai/harness/recommendations`.

### Per-task model assignment, testing & cost controls

Open **PLATFORM → AI Tasks** to wire a model to each security task (log identification, severity scoring, BLADE anomaly triage, threat-hunt analysis, …). The page makes the control plane self-documenting and safe to run on a budget:

- **What each task controls** — hover the ⓘ on any task for a one-line summary, or click it for a popup describing the phase it drives and what happens if no model is assigned.
- **Per-task connection test** — a **Test** button on each assignment runs the real task → model routing with a tiny prompt and reports success, the model used, and round-trip latency. Works for cloud APIs, local runtimes (Ollama/vLLM/llamafile), and remote GPU VMs alike. Models also have their own connection test on the **AI Models** page (local runtimes are now actually contacted, not faked).
- **Per-call token cap** — each assignment's *Max Tokens* limits output size per request.
- **Monthly token budget** — set a per-tenant monthly token ceiling for cost control on token-based API plans. When usage reaches the cap, AI calls pause and features fall back to rule-based logic until the next month. Email + notification-channel alerts fire at **80 %** and **100 %** of the limit.

ExSIEM runs the same AI control plane on-premise, in the cloud, or against **separate GPU AI VMs** — register a model with the VM's endpoint and assign tasks to it; ExSIEM ships the work out to it.

### Three-phase AI pipeline

- **Phase 1 — Identify logs.** Unknown logs that the built-in parsers miss are parsed and identified by the model assigned to `log_ingestion` (auto-normalizer + ingestion AI gate, which can auto-promote a discovered format into a reusable parser). `POST /api/logs/identify` returns just the detected format/vendor.
- **Phase 2 — Severity & offenses.** Correlation rules and the BLADE/UEBA engine create offenses. BLADE now **auto-triages** high/critical anomalies with the LLM on detection (threat vs. false-positive + recommendations), creates offenses (not just alerts), and queues AI incident narratives for them.
- **Phase 3 — On-the-fly hunting.** The agentic **AI Analyst** (`/ai-analyst`), threat hunts, and hunt workbench drive on-demand investigations; all hunting paths use the assigned model via the phasing layer.

---

## Development Setup

> **Unlike the `install.sh` path, running from source does NOT install PostgreSQL for you.** PostgreSQL is not part of the
> repo/zip, so install and start it **before** `npm run db:push` (which connects to the DB to create the tables), then point
> `DATABASE_URL` at it. On Ubuntu:
> ```bash
> sudo apt-get update && sudo apt-get install -y postgresql postgresql-contrib   # PostgreSQL 16 on 24.04
> sudo systemctl enable --now postgresql
> sudo -u postgres psql -c "CREATE USER exsiem WITH PASSWORD 'exsiem';"
> sudo -u postgres psql -c "CREATE DATABASE exsiem OWNER exsiem;"
> # → DATABASE_URL=postgresql://exsiem:exsiem@localhost:5432/exsiem
> ```
> You also need **Node.js 22+**. (macOS: `brew install postgresql@16 && brew services start postgresql@16`.)

```bash
git clone https://github.com/Arkus626/ExSIEM-fixed.git
cd ExSIEM-fixed
cp .env.example .env   # fill in DATABASE_URL (points at the Postgres above) + SESSION_SECRET
npm install
npm run db:push        # creates required extensions (pg_trgm) + all tables
npm run dev            # hot-reload dev server on http://localhost:5000
```

---

## Theming & Accent Color

The UI accent (buttons, links, focus rings, active nav, badges, chart accents) is
driven by a **single source of truth** — an 11-step accent scale — so you can
recolor the whole app, both light and dark themes and every page, from one place.

### Change the accent for the whole app (one edit)

Edit the `--accent-*` scale in **`client/src/index.css`** (the `:root` block):

```css
:root {
  /* ACCENT SCALE — single source of truth for the brand color.
     Bare "H S% L%" triples so hsl() can consume them and Tailwind opacity
     modifiers (e.g. bg-brand-500/20) keep working. */
  --accent-50:  214 100% 97%;
  --accent-100: 214 96% 93%;
  --accent-200: 213 93% 86%;
  --accent-300: 213 90% 77%;
  --accent-400: 213 87% 70%;
  --accent-500: 213 84% 64%;   /* base — cornflower #569bf0 */
  --accent-600: 214 74% 55%;
  --accent-700: 215 70% 46%;
  --accent-800: 216 66% 38%;
  --accent-900: 216 60% 31%;
  --accent-950: 217 58% 21%;
}
```

Change those values and rebuild (`npm run build`, or hot-reload in `npm run dev`).
That's the only edit needed — no page-by-page hunting.

### How it's wired (why one edit is enough)

- **Theme tokens reference the scale.** In `client/src/index.css`, both the light
  `:root` and the `.dark` block set `--primary`, `--ring`, `--accent-foreground`,
  and the dark sidebar's `--sidebar-primary` / `--sidebar-ring` to
  `var(--accent-…)`. Each theme picks the shade that keeps contrast correct for its
  background — **light mode uses `--accent-600`** (darker, for text/buttons on a
  light ground), **dark mode uses `--accent-500`** (brighter, for the deep-navy
  ground). So a single scale drives both themes without a contrast regression.

- **Tailwind utility classes reference the same scale.** `tailwind.config.ts`
  defines a shared `accentScale` that maps to `hsl(var(--accent-N) / <alpha-value>)`
  and applies it to three color names:
  - **`brand-*`** — the semantic name to use in **new** components
    (`bg-brand-500`, `text-brand-400`, `ring-brand-500`, …).
  - **`cyan-*` / `sky-*`** — remapped so the many existing hardcoded usages across
    pages (headers, icons, badges, gradients, the app shell) follow the same knob
    instead of literal colors. Opacity modifiers (`bg-cyan-500/20`) still work.

Because every accent surface — token-driven shadcn components **and** raw
utility-class usages — resolves through `--accent-*`, editing that one scale
recolors the entire product.

### Change ANY color (the full palette is variable-driven too)

Beyond the accent, **every Tailwind color family** the app uses
(`gray`, `slate`, `zinc`, `neutral`, `stone`, `red`, `orange`, `amber`, `yellow`,
`lime`, `green`, `emerald`, `teal`, `blue`, `indigo`, `violet`, `purple`,
`fuchsia`, `pink`, `rose`) is remapped to CSS variables. So the ~10,000 hardcoded
color utilities across the pages (`text-red-500`, `bg-gray-800`, `border-green-600`,
gradients, badges, icons…) are **all** driven from one place. In
`client/src/index.css` (`:root`) there is a **FULL PALETTE** block:

```css
:root {
  /* space-separated "R G B" channels so rgb(var(--x)/<alpha-value>) keeps
     opacity modifiers (e.g. bg-red-500/20) working. Seeded to Tailwind's
     defaults, so it's a no-op until you change a value. */
  --red-500: 239 68 68;
  --green-500: 34 197 94;
  --gray-800: 31 41 55;
  /* …every family × 11 shades (50–950)… */
}
```

`tailwind.config.ts` maps each family to `rgb(var(--<family>-<shade>) / <alpha-value>)`,
so changing e.g. `--red-500` recolors every `*-red-500` usage app-wide. This means:

- **Rebrand a whole hue** — e.g. make every `green` mintier — by editing that
  family's shades.
- **Global dark/contrast tweaks** — nudge the `gray`/`slate` ramps once.
- **No call-site edits** — the 10k existing usages already point at the vars.

> **Rule of thumb:** to recolor the app, edit `client/src/index.css` only —
> `--accent-*` for the brand accent, the FULL PALETTE block for any other hue, and
> the semantic tokens (below) for severity/charts. `tailwind.config.ts` is just the
> plumbing that points class names at those vars.

**Not yet variable-driven (small residual):** ~100 one-off *arbitrary* values
(`bg-[#123456]`) and some inline `style={{ color: '#…' }}` / SVG `fill` hex —
mostly in a few charts and decorative graphics. Those are literal by design; if you
want them under the palette too, replace the arbitrary hex with the nearest
`brand-*`/family class.

### Per-theme override (optional)

If you want a *different* accent hue in dark vs light (not just a different shade),
override the specific tokens inside the `.dark` block — e.g. point `--primary` /
`--ring` at a different value there. The scale stays the shared default; the
`.dark` overrides win for dark mode only.

### What is intentionally NOT part of the accent scale

Semantic colors are kept on their own tokens so they never move when you re-brand
the accent:

- **Severity** — `--sev-critical` / `--sev-high` / `--sev-medium` / `--sev-low` /
  `--sev-info` (red/orange/amber/blue) encode alert severity and must stay stable
  for at-a-glance triage.
- **Charts** — `--chart-1 … --chart-5` are the distinct data-series colors used in
  legends; recoloring them to the accent would collapse series that need to look
  different.

To retheme those too, edit their tokens directly in `client/src/index.css`.

---

## First Steps After Install

### 1. Register your admin account

On first visit to `http://localhost:5000` you'll be taken to the registration page. Create your account — it becomes the system admin.

After registering, visit **Support** (`/support`) to see your installation ID, support tier, and optionally register the installation with your company name for priority support contact.

### 2. Load demo data (recommended for pilots)

After logging in, seed realistic demo security events:

```bash
curl -X POST http://localhost:5000/api/demo/seed \
  -H "Content-Type: application/json" \
  -b "<your-session-cookie>" \
  -d '{"scenario": "all"}'
```

Or from the browser console after logging in:
```js
fetch('/api/demo/seed', {
  method: 'POST',
  credentials: 'include',
  headers: {'Content-Type': 'application/json'},
  body: JSON.stringify({scenario: 'all'})
})
```

Scenarios: `ssh_brute_force` | `ransomware` | `insider_threat` | `data_exfil` | `all`

### 3. Connect a log source

**Syslog (UDP, any device):**
```bash
echo '<134>Mar 28 10:15:22 server sshd[1234]: Failed password for root from 192.0.2.45 port 22' \
  | nc -u localhost 5514
```

**REST API — single log (session auth):**
```bash
curl -X POST http://localhost:5000/api/logs/ingest \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_API_KEY" \
  -d '{"message": "Failed password for root from 192.0.2.45", "source": "sshd", "level": "error", "category": "authentication"}'
```

**REST API — batch ingest (API key):**
```bash
curl -X POST http://localhost:5000/api/logs/ingest/batch \
  -H "Content-Type: application/json" \
  -H "X-API-Key: YOUR_API_KEY" \
  -d '{
    "logs": [
      {"message": "Blocked SYN flood from 185.220.101.42", "source": "pf-firewall", "level": "error", "category": "firewall"},
      {"message": "Failed password for root from 203.0.113.5", "source": "sshd", "level": "error", "category": "authentication"}
    ]
  }'
```

Create an API key in **Settings → API Keys**.

**CEF (ArcSight format):**
```bash
echo 'CEF:0|Palo Alto Networks|PAN-OS|10.1|threat|Threat Detected|7|src=10.1.2.3 dst=203.0.113.45 act=block' \
  | nc -u localhost 5514
```

**LEEF (IBM QRadar format):**
```bash
echo 'LEEF:2.0|Cisco|ASA|9.14|106023|src=10.1.2.3	dst=203.0.113.45	proto=TCP	spt=45231	dpt=443' \
  | nc -u localhost 5514
```

**File upload:** Web UI → Log Sources → Upload File (CSV, JSON, NDJSON, CEF, LEEF, plain text).

### 4. Configure an AI model (optional but recommended)

Go to **Settings → AI Models** and add one of:

| Provider | What you need |
|----------|---------------|
| **Anthropic Claude** | `ANTHROPIC_API_KEY` in `.env` |
| **OpenAI** | `OPENAI_API_KEY` in `.env` |
| **Ollama** (free, local) | `docker run -d -p 11434:11434 ollama/ollama` |
| Any OpenAI-compatible | Endpoint URL + API key |

Without an AI model, ExSIEM works fully — correlation rules, BLADE detection, alert stitching, and SOAR all run without AI. AI adds agentic investigation, file analysis, and natural language dashboard generation.

### 5. Use the AI Analyst

Navigate to **AI Analyst** and type a natural language query:
- *"Investigate the SSH brute force from 192.0.2.45"*
- *"Show me all critical alerts from the last 24 hours"*
- *"What accounts were targeted in the ransomware scenario?"*

---

## The ExSIEM Endpoint Agent is XDR

Yes — technically ExSIEM's endpoint agent is **XDR** (Extended Detection &
Response), not just EDR. A single zero-dependency Node.js agent (v1.29.6, 28
capability modules) reports across **endpoint, network, cloud, container, and
identity** into one correlation pipeline — which is precisely what puts the
"extended" in XDR:

- **SIEM** — server-side log aggregation, 1,802+ correlation rules, MITRE mapping
- **+ EDR** — endpoint telemetry & response: FIM, process-exec lineage,
  credential-theft (T1003), rootkit checks, YARA/hash scanning, active response
- **+ NDR** — network detection: live-connection monitoring, C2 beaconing
- **+ CDR** — cloud & container: AWS/GCP/Azure IMDS enrichment, docker/podman
  runtime risk
- **= XDR** — one agent, one console, cross-domain correlation

![ExSIEM XDR Endpoint Agent capabilities](docs/exsiem-xdr-agent-capabilities.jpg)

The 28 capability modules span eight domains — Endpoint Integrity, Threat
Detection, Network & Cloud, Vulnerability & Compliance, Response, Reliability &
Trust, Fleet Operations, and Foundation — every one off by default, opt-in per
capability, remotely toggled from the server, and live-verified in CI. See
[§ What Makes ExSIEM Different](#what-makes-exsiem-different) for the per-capability
detail, [docs/AGENT_SPECS.md](docs/AGENT_SPECS.md) for the full agent
specification (size, requirements, capability × MITRE matrix), and
[CHANGELOG.md](CHANGELOG.md) for the wave-by-wave build history.

> **⏳ Gated — kernel telemetry (consumer half built; compiled sidecars deferred):**
> The userland modules are poll/tail based. Event-driven, real-time **kernel-level
> telemetry** (Linux **eBPF** + Windows **ETW**) is now integrated on the *agent
> side*: `exsiem-ktelemetry.js` supervises an optional native **sidecar** and
> streams its normalized kernel events into the detection pipeline in real time —
> **off by default, a clean no-op when no sidecar is present.** What remains
> **intentionally deferred / gated** is the **compiled sidecars themselves** (the
> Go-eBPF and .NET-ETW binaries) and **inline kernel prevention** — because those
> introduce compiled binaries (the pure-JS agent core stays intact, but the agent
> would no longer be strictly "zero external binaries") and, for prevention, real
> BSOD/stability risk. Full design, trade-offs, and open decisions:
> [docs/KERNEL_TELEMETRY_SCOPING.md](docs/KERNEL_TELEMETRY_SCOPING.md) — the
> bookmark to build the sidecars once this userland round is validated in the field.

### Deploying the Endpoint Agent

Deploy an agent from the **Agents** page in three steps — **no prerequisites on
the endpoint**:

1. **Download Agent** (one click) — creates the agent record + API key and opens
   the installer dialog. (Or **Register Agent** first if you want to name it or
   assign it to a group.)
2. **Pick your OS** from the dropdown — Windows, Linux, Debian/Ubuntu, macOS, or
   Docker. Each generates a ready-to-run installer with this agent's server URL
   and API key already baked in.
3. **Download and run** it on the endpoint (the dialog shows the exact command).
   The agent registers, applies its config, and starts reporting.

**No Node.js required on the endpoint.** The Windows/Linux/macOS installers check
for Node 18+; if it's absent they download the official prebuilt Node runtime
(architecture-detected), verify it against `SHASUMS256.txt`, and install a
private copy next to the agent. The Debian package pulls `nodejs` via apt; the
Docker image bundles it.

**Air-gapped endpoints.** Installers fetch Node from the **ExSIEM server first**
(`/downloads/node/`) and only fall back to `nodejs.org`. To serve Node from your
own server for hosts with no internet, run once on the server (then restart
ExSIEM):

```bash
bash tools/fetch-node-dist.sh    # caches the pinned Node build under node-dist/
```

**Live fleet status.** The Agents page shows each agent's connection state derived
from its last heartbeat — **Online / Stale / Offline / Never connected** — using
the tenant's Fleet Health SLA as the boundary (so it never contradicts the Fleet
Health page), plus search, Online/Offline filters, worst-first sort, per-agent
CPU/RAM/disk usage, and bulk revoke.

---

## What Makes ExSIEM Different

- **100% Free** — no license fees, no EPS caps, no feature gates
- **AI-Native** — MITRE ATT&CK threat detection built into the ingestion pipeline
- **Works Day One** — 1,802+ out-of-box correlation rules, 3,864 log parsers, 60 MITRE technique detectors
- **Any AI Model** — OpenAI, Anthropic, Ollama (local CPU), vLLM, llamafile, or any OpenAI-compatible API
- **Universal Log Ingestion** — syslog (RFC 3164/5424), JSON/NDJSON, CEF, LEEF, file upload, REST API — all normalized to the same schema
- **Splunk-Style Storage** — hot/warm/cold/frozen tiering with automatic data lifecycle
- **XSIAM-Style Intelligence** — alert stitching, SmartScore risk prioritization, agentic AI investigation
- **SOAR Built-In** — 16 action types, 400+ playbooks, variable interpolation, real async execution engine with per-step retry and on-failure branching
- **Real-Time Live Streaming** — SSE-based terminal log viewer with sub-100ms latency; no polling
- **Alert Auto-Enrichment** — Every alert automatically gets GeoIP, IOC match, MITRE technique, and dynamic threat score — zero analyst configuration needed
- **Sigma Rule Compatible** — Import any SigmaHQ community rule (5,000+ available) in seconds
- **Enterprise SSO** — SAML 2.0 out of the box: Okta, Azure AD, Ping Identity, any IdP
- **One-Click Compliance** — SOC2, HIPAA, PCI-DSS, NIST CSF, ISO27001 reports with live evidence
- **Cloud-Native Detection** — 50+ built-in rules for AWS CloudTrail, Azure AD, GCP Audit Logs
- **SOAR Visual Canvas** — Drag-and-drop playbook builder with ReactFlow nodes (trigger, action, condition, end) and properties panel; list view preserved
- **Auto Case Management** — High/critical offenses auto-create linked cases (P1 in 4h, P2 in 24h SLA) on creation or severity escalation; idempotent
- **MSSP White-Label** — Per-tenant logo, primary/accent colors, and custom CSS injected at runtime; `/branding` settings page with live preview
- **Asset Risk Scoring** — Criticality × alert-weight × exposure formula (0–100); public IPs 2× multiplier; scores updated every 15 min; top-risk API endpoint
- **EDR Pull Integrations** — Native pollers for CrowdStrike, SentinelOne, Microsoft Defender, AWS Security Hub, Okta, GitHub Audit, Cloudflare
- **Native Endpoint Agent** — Zero-dependency Node.js agent with log collection, file integrity monitoring (with auditd who-data attribution), process monitoring, configuration assessment (SCA), asset inventory, rootkit/anomaly checks, and a durable crash-proof disk queue; one-click per-OS installer generation from the UI; remote config push from the server
- **Active Response** — Direct an agent to contain a threat: block IP (iptables/netsh), kill process, disable user, or isolate host — over the authenticated channel with a signed audit trail, admin-gated, guardrailed so isolation never severs the SIEM link
- **On-Endpoint Threat Scanning** — FIM-flagged files are scanned against known-bad hashes and a built-in YARA-subset engine (pure JS, no external binary); rules managed centrally and pulled over the authenticated channel; matches raise malware events with who-data attribution
- **Agent-Side Pre-Detection** — A server-pushed rule engine runs on the endpoint, matching processes and log lines (single-shot and thresholded, MITRE-tagged) so threats are flagged even while the server is unreachable; detections buffer in the durable spool and deliver on reconnect
- **Fleet Management** — Agent groups with config templates (deep-merged with per-agent overrides) to configure a fleet at once, and signed self-upgrade: agents verify a hashed, HMAC-signed runtime manifest, swap atomically with a `.bak` rollback, and restart — with a fail-to-start rollback guard so an upgrade can't brick an agent
- **Network Connection Monitoring** — The agent enumerates live connections (with the owning process resolved via `/proc` socket inodes on Linux), reports new external outbound connections, flags C2 beaconing by cadence, and matches connections against detection rules (`connection` target) — the endpoint's first real network visibility
- **Agent Self-Protection** — Tamper-evident endpoint agent: it hashes its own runtime modules and reports modification/replacement, flags when a monitoring flag is disabled locally, and records stop signals and `kill -9` via the durable spool — so an attacker blinding the agent leaves evidence; a signed self-upgrade re-baselines silently
- **Live Query** — Ask a live endpoint a one-shot question (processes, connections, file-present-and-hash, find-files, package/service status, kernel modules) and get rows back within a poll interval; signed and TTL-bounded like active response, admin-gated, and read-only by design (a fixed collector allowlist, no arbitrary shell)
- **Fleet-Wide Query Broadcast** — Ask the same read-only live query across all agents, a group, or a selected set at once, and aggregate the answers per host ("which of my hosts has this file / process / connection?"); fans out to individually-signed per-agent queries over the same channel, so the agent is unchanged
- **Edge Log Pipeline** — A server-pushed pipeline runs on the agent before events ship: drop noise, sample high-volume sources (deterministic), redact secrets/PII (AWS keys, JWTs, emails, `password=`), and enrich with tags — cutting SIEM cost and bandwidth at the source; fail-open so a bad rule never drops data, and the agent's own health/audit events always bypass
- **Cloud Metadata Enrichment** — The agent detects its cloud (AWS/GCP/Azure via IMDS) and stamps instance identity — instance id, region, account/project, IAM role name (never credential keys) — onto every event and inventory so alerts are cloud-attributable, and flags the IMDSv1-enabled SSRF-to-credentials misconfig; fast-fails on non-cloud hosts
- **Process-Exec Telemetry + Lineage** — A process-execution event stream with parent→child lineage (`ppid`, `parentName`, `exe`, `cmdline`, `cwd`, `user`) via auditd execve (with a `/proc`-diff fallback), Windows Security 4688 + Sysmon — not just periodic process-list sampling — feeding the detection engine so you can write lineage rules like "Office spawning a shell"; rate-limited and offline-capable
- **Fleet Health SLA** — The server enforces a heartbeat SLA: an agent that goes silent or reports high cpu/ram/disk flips to `stale`/`degraded` and raises a transition-debounced alert (dead agents don't spam every sweep), with a Fleet Health dashboard, per-tenant SLA policy, and optional auto-quarantine of reachable tamper-flagged agents
- **Credential-Theft Detection (T1003)** — The agent detects OS credential dumping: Windows LSASS access (Sysmon EventID 10 with mimikatz/procdump access masks, benign accessors whitelisted) and SAM/registry dumps; Linux `ptrace`/`process_vm_readv`/`/etc/shadow` reads via auditd plus `/proc/*/mem` cmdline heuristics — each tagged with its precise MITRE T1003 sub-technique
- **Endpoint Detection-Rule Content Pack** — The agent's pre-detection engine ships with 42 curated, MITRE-mapped rules seeded per-tenant across all four targets: process/lineage (Office→shell spawn T1566.001, LSASS comsvcs MiniDump T1003.001, LOLBins certutil/regsvr32/mshta/bitsadmin, ransomware shadow-copy deletion T1490, sudoers-NOPASSWD / SSH-authorized_keys / UID-0 persistence), connection (C2 ports 4444/1337/31337, RDP/SMB lateral movement, shell-owned egress), container (privileged / hostPID / docker-sock / dangerous-capability escapes T1610-T1611), and thresholded log rules (SSH & sudo brute force T1110). Every rule is validated against the live agent engine so none is silently dropped; the pack works offline and a hit auto-promotes to an alert. Verified live end-to-end (an Office→shell rule fired in the real agent engine → promoted to a T1566.001 alert)
- **Agent Detection → SOAR Auto-Response** — High-fidelity endpoint detections (persistence, identity, credential-theft, container, network, process, malware) promote directly to first-class alerts carrying the agent's MITRE technique and a finding-derived severity (T1003 / T1078.003 / T1610-T1611 / T1014 escalate to critical) — no brittle free-text correlation rule required — and flow into the existing SOAR auto-trigger path so an endpoint finding can auto-fire a response playbook (block IP, kill process, isolate host, quarantine). Deduped by fingerprint, tenant-scoped, and admin-gated: the response only fires if an admin has enabled a matching `alert_based` playbook. Verified live (T1003 detection → critical alert → playbook completed)
- **Real Linux eBPF Kernel Telemetry (add-on)** — A standalone, optional add-on (`agent-addons/ebpf-linux/` v0.3.0, Go + `cilium/ebpf`) delivers genuine kernel-EDR-class telemetry: an eBPF program on **6 stable kernel tracepoints** — `sched:sched_process_exec` (every process exec, T1059), `sock:inet_sock_set_state` (every outbound TCP connect, T1071), `sched:sched_process_exit` (completes exec→exit lineage), `signal:signal_generate` (one process killing/stopping another — kernel-level tamper visibility, T1562.001 / T1489), `syscalls:sys_enter_ptrace` (credential theft, T1003), and `syscalls:sys_enter_setuid` (privilege change, T1548) — streams events in real time, closing the between-poll gaps of the userland modules, over a BPF ring buffer, enriched with ppid/exe/user, into the agent's kernel-telemetry consumer and pre-detection. Best-effort per-probe attach (a host missing the syscalls group still gets exec/connect/exit/kill; a missing probe never disables the others). No CO-RE/BTF required (stable-ABI tracepoints load across kernels ≥ 5.8); read-only observation (LSM-BPF prevention is a separate gated phase). Live-verified on a real kernel. Off by default; the pure-JS agent core is unchanged and degrades to polling without it
- **Real Windows ETW Kernel Telemetry (add-on)** — The Windows counterpart to the eBPF add-on (`agent-addons/etw-windows/` v0.1.0, Go on `github.com/0xrawsec/golang-etw`) opens a real-time **ETW** session on `Microsoft-Windows-Kernel-Process` (process start → `exec` T1059, stop → `exit`) and `Microsoft-Windows-Kernel-Network` (outbound TCP connect → `connect` T1071), emitting the **same KTEL NDJSON contract** as the Linux sidecar so the agent consumer needs no platform-specific code (only `source:"etw"`). The KTEL mapping is OS-independent and unit-tested on any host; the ETW consumer is `//go:build windows` and cross-compiles to a real `PE32+` binary from Linux CI. Best-effort per-provider enable; read-only observation (a signed minifilter/WFP driver for inline prevention is a separate gated phase). Requires Administrator. Off by default; the agent degrades to polling without it
- **Signed Sidecar Distribution + Verify-Before-Spawn (supply-chain integrity)** — The optional native sidecars are delivered through a signed supply chain. The server exposes a **signed add-ons manifest** (`GET /api/agents/addons`, HMAC over the canonical version + per-binary sha256, same trust anchor as the agent self-upgrade manifest) and serves the binaries at `/downloads/agent-addons/` (whitelisted, no traversal). The agent **verifies each sidecar binary's sha256 against the manifest before executing it** and **fails closed** — a hash mismatch (tamper/corruption/wrong arch) refuses the spawn and the agent stays on userland polling. A cross-arch CI workflow (`.github/workflows/agent-addons.yml`) builds + unit-tests both sidecars for amd64/arm64 and, on release, publishes **cosign keyless (Fulcio/Rekor) signatures** over the checksums + manifest for out-of-band supply-chain verification
- **Turnkey Sidecar Auto-Provisioning (zero-touch sensor deploy)** — With `kernelTelemetryAutoProvision` enabled, the agent (`exsiem-ktelfetch.js`) fetches the signed add-ons manifest, selects the artifact matching this host's **os + arch** (`process.platform`/`process.arch` → linux/windows · amd64/arm64), downloads it from `/downloads/agent-addons/`, **verifies its sha256 before installing**, chmod +x's it (POSIX), atomically moves it into place, and hands the verified path + pin to the verify-before-spawn gate — no manual binary placement. **Fail-closed**: a hash mismatch deletes the staged file and provisions nothing; idempotent (no re-download when already current); honours the optional end-to-end manifest signature. This is CrowdStrike-class zero-touch sensor delivery, with cryptographic integrity at every hop
- **Kernel-Telemetry Integration (gated, eBPF/ETW-ready)** — The agent ships the consumer half of kernel-level telemetry: `exsiem-ktelemetry.js` supervises an optional native **eBPF (Linux) / ETW (Windows) sidecar**, reads its NDJSON event stream, and normalizes each kernel event (exec / connect / ptrace / module-load / setuid / mount) into the existing detection pipeline **in real time** — feeding pre-detection so lineage / C2 / credential-theft rules fire without the between-poll gaps of the userland modules. Stream-driven (self-driven, not polled), rate-limited, restart-supervised with backoff, and **off by default with a clean no-op when no sidecar is present** (degrades to polling). The compiled sidecars and inline kernel prevention are a documented, gated future phase — see [docs/KERNEL_TELEMETRY_SCOPING.md](docs/KERNEL_TELEMETRY_SCOPING.md)
- **Cryptominer / Resource-Hijacking Detection** — The agent flags cryptojacking (MITRE T1496) two ways: a curated **miner signature** match (xmrig / cpuminer / ethminer names, `stratum+tcp://`, `--donate-level`, pool markers) or **sustained high CPU from a suspicious exe path** (`/tmp`, `/dev/shm`, a hidden dir, a `(deleted)` binary). Deliberately low-false-positive — a busy compiler or database at 100% CPU on a normal path never alerts. Linux via `/proc/<pid>` CPU deltas, Windows via `Win32_PerfFormattedData_PerfProc_Process`, macOS via `ps`. A hit auto-promotes to a `malware` alert (and SOAR). Signature list is extendable via remote config; rate-limited, read-only, off by default
- **DNS Monitoring — DGA / Tunneling / Exfil / C2** — The agent's DNS-layer visibility: it observes resolved domains and flags only the suspicious ones with pure heuristics — algorithmically-generated domains (Shannon entropy + consonant/digit ratios + length → T1568.002), DNS tunneling / exfiltration (over-long labels, hex/base32 labels, high subdomain cardinality per registrable parent → T1048.003), and a server-pushed C2 blocklist (→ T1071.004). Sources: Windows `ipconfig /displaydns`, Linux a configurable dnsmasq-style query log, macOS `dscacheutil` (best-effort). A suspicious-DNS event auto-promotes to an `intrusion` alert (and SOAR); benign lookups are never emitted (no flooding). Rate-limited, read-only, off by default
- **Kernel-Module / Driver-Load Monitoring** — The agent baselines and change-detects loaded kernel modules / drivers — the rootkit and BYOVD (bring-your-own-vulnerable-driver) vector — emitting a `kernel` event on a new load mapped to MITRE T1547.006. On Linux it reads `/proc/modules` and best-effort `/sys/module/<name>/taint`, **escalating an out-of-tree / unsigned / tainted module to error** and tagging T1014 (Rootkit) / T1068 (privilege escalation); Windows enumerates kernel drivers via `driverquery`, macOS via `kextstat`. A kernel event auto-promotes to an `intrusion` alert (and SOAR). Rate-limited, read-only, off by default
- **Host Firewall Change Monitoring** — The agent baselines and change-detects the host firewall and flags defense-evasion moves: the firewall being **disabled** (error) or a new **inbound allow-rule** opened / the ruleset flushed (warning), as `firewall` events mapped to MITRE T1562.004 (Impair Defenses: Disable or Modify System Firewall) — Linux via `ufw`/`iptables-save`/`firewalld`, Windows via `netsh advfirewall` (per-profile ON/OFF + inbound allow rules), macOS via `socketfilterfw`/`pfctl`. A firewall event auto-promotes to an `intrusion` alert (and SOAR). Rate-limited, read-only, off by default
- **Removable-Media / USB Device Monitoring** — The agent baselines and change-detects removable/USB storage and reports a newly-attached device (warning) or removal (info) as a `device` event mapped to MITRE T1091 (Replication Through Removable Media), also exposing T1200/T1025/T1052 — Linux via `/sys/block/*/removable` + `/proc/mounts`, Windows via `Get-CimInstance Win32_LogicalDisk` (DriveType=2, not the deprecated `wmic`), macOS via `/Volumes` + `diskutil`, capturing vendor/model/serial/size on a stable device id. Gives ExSIEM a first-class insider-threat / DLP / malware-via-USB dimension; a new-device event auto-promotes to a `policy_violation` alert (and SOAR). Rate-limited, read-only, off by default
- **Identity / Account & Logon Monitoring** — The agent baselines and change-detects the endpoint's local identity surface: new/removed local users (T1136.001) — with a fresh **UID-0 backdoor account** escalated to a root-equivalent alert (T1078.003) — new members of privileged groups (root/sudo/wheel/**docker**, docker flagged root-equivalent) and SSH `authorized_keys` additions (T1098), NOPASSWD sudoers grants (T1548.003), and (Windows) Security-log account/group/admin-logon events 4720/4722/4724/4728/4732/4672; macOS via `dscl`. Each is an `identity` event mapped to its precise MITRE sub-technique (highest-signal cases raised to error), fed through pre-detection; SSH key material is never logged (only a `SHA256:` fingerprint); rate-limited, read-only, off by default
- **Persistence / Autoruns Monitoring** — The agent baselines every OS autostart surface and change-detects it on a poll: Linux crontabs, `cron.*` run-parts, systemd services and timers, `/etc/rc.local`, and shell init profiles; Windows Run/RunOnce keys, the Startup folder, scheduled tasks, services, and Winlogon/IFEO; macOS LaunchAgents/LaunchDaemons and login items — emitting a `persistence` event (warning on add/change, info on removal) mapped to its precise MITRE Persistence sub-technique (T1053 scheduled task/cron, T1543 services/systemd, T1547 boot/logon autostart, T1546 event-triggered, T1037 init scripts) and fed through pre-detection; rate-limited, read-only, off by default
- **Endpoint-Agent ATT&CK Coverage Map** — A heatmap of which MITRE ATT&CK techniques the endpoint agent can surface, computed from the capabilities your agents actually report plus their detection rules, with a gaps list telling you what to enable to light up a technique — honestly framed as "can surface a signal," not a tuned detection
- **Certificate-Pinned Agent Auth** — Optional mTLS-style defense-in-depth: an agent enrolls a client certificate and the server requires a matching cert fingerprint in addition to the Bearer key, so a stolen key alone can't impersonate a pinned agent; backward compatible with Bearer-only agents
- **Container Runtime Monitoring** — The agent watches docker/podman/nerdctl: enumerates running containers, flags risky configs (privileged, host network/PID, docker.sock mounted, root user, dangerous capabilities), reports started/stopped lifecycle, and matches containers against detection rules (a `container` rule target) — read-only, off by default
- **Agent-Based CVE Detection** — Package inventory from agents is automatically correlated against the OSV.dev vulnerability feed (Ubuntu, Debian, Alpine, Rocky, Alma, openSUSE): CVE IDs, CVSS scores, fixed-in versions, and active→resolved lifecycle tracking
- **Application-Dependency SCA** — The agent walks dependency lockfiles (npm, PyPI, Go, RubyGems, Packagist, crates.io, NuGet, Maven — no code execution) and the server matches them against OSV per ecosystem, surfacing CVEs in the code deployed on a host, not just its OS packages; Windows hosts get an honest missing-security-updates inventory
- **Application-Dependency (SCA) CVE Detection** — Agents walk deployed code roots for dependency *lockfiles* (npm, PyPI, Go, RubyGems, Packagist, crates.io, NuGet, Maven) and correlate them against OSV on **any** OS — endpoint software-composition analysis of code dependencies, lockfiles only (no code execution). Windows hosts additionally surface **missing security updates** (installed/pending KBs — honest patch inventory, not Windows-OS CVE matching)
- **AI Incident Narratives** — One-click auto-generated structured narrative (executive summary, timeline, blast radius, MITRE techniques) stored as offense notes
- **Deep Health Readiness** — `/api/health` reports module-level readiness (`reportScheduler`, `dataExport`, `threatHunting`) separately from core liveness — operators see exactly which modules initialized successfully
- **Zero-Drop Durable Ingest** — Under load, a valid security log is **never dropped for performance**. When an ingest lane saturates or the database is briefly unreachable, events spill to a durable, `fsync`-policied on-disk NDJSON spool (`0o600`, per-worker, disk-MB bounded) instead of being discarded; on boot the spool is replayed **straight to storage** with an idempotent, dedup-on-`id` write path (`INSERT … ON CONFLICT (id) DO NOTHING`) so at-least-once replay lands **exactly once**. Source backpressure (TCP syslog `pause()`/`resume()` at spool high/low-water, HTTP/OTLP `503 + Retry-After`) throttles the sender rather than shedding. The only sanctioned losses are malformed/non-security lines (dead-lettered loudly) and a physically-full disk (counted, alerted). SLO: `exsiem_ingest_dropped_total == 0`. Off by default (`INGEST_SPOOL_ENABLED`), byte-for-byte identical to prior behavior when disabled
- **Horizontal Ingest Drain (no manager SPOF)** — An optional Postgres `ingest_queue` table is drained by **N nodes concurrently** via `FOR UPDATE SKIP LOCKED` + an atomic claim→insert CTE, replacing the single-manager forward buffer that trimmed-oldest-in-heap under pressure. Add a drain node and backlog burn-down rate rises; each queued row is processed exactly once cluster-wide. Elastic drain-lane pool scales lanes up under backlog and back down when clear. Off by default (`INGEST_QUEUE_MODE=off|pg|kafka`)
- **Capacity Signal + Scale-Out** — A capacity state machine (`healthy → backing_up → spilling → critical`) over queue depth, spool depth, and enqueue-vs-drain rate surfaces on `/api/health` as an `ingest` block that **stays HTTP 200 while spilling** (a spilling node is working — the LB must not evict it) and flips readiness only on `critical`. A debounced `INGEST_SCALEOUT_WEBHOOK` fires under sustained backlog for orchestrator-driven (k8s HPA) provisioning, while the in-node elastic lane pool provides orchestrator-independent relief. Off by default
- **Prometheus `/metrics`** — A guarded (`METRICS_ENABLED`, optional bearer token) Prometheus text-format endpoint exposes the ingest SLO (`exsiem_ingest_dropped_total`), queue/spool depth, EPS, drain rate, and capacity state — drop-in for Grafana/Alertmanager. Off by default
- **Distributed Leader Election** — Multi-node singleton engines (UEBA, storage tiering, SOAR schedulers, partition/rollup refreshers) are gated by a Postgres advisory-lock leader (`pg_try_advisory_lock`) instead of a process-local `workerId()` check, so a cluster runs each scheduled engine **exactly once**, not once per node; leadership is released and re-elected on failure, and late `onBecomeLeader` registrations fire immediately when already elected. Per-node engines (ingest drain, capacity monitor) stay per-node by design. Falls back to the single-node worker gate when disabled (`CLUSTER_LEADER_ELECTION`)
- **OCSF 1.1 Import/Export** — Native round-trip mapping to the **Open Cybersecurity Schema Framework** (v1.1.0): `GET /api/logs/ocsf/export` emits OCSF events (category/class/severity taxonomy) and `POST /api/logs/ocsf/import` ingests them, both auth-gated and tenant-isolated. ExSIEM-specific fields (threat score, IOCs, protocol, action, category) ride in the OCSF `unmapped` object for **loss-free** round-trip — interoperate with any OCSF-speaking data lake or tool without discarding native context
- **Agent Inline Prevention (gated, detect-only default)** — Pre-detection rules carry an optional `response` field (`block`/`kill`/`quarantine`) resolved through a hard-gated `resolveEnforcement` that **defaults to detect-only** — a rule's prevention action is honored only when the agent is explicitly run in a prevention mode (`EXSIEM_PREVENTION_MODE`). The enforcement decision is stamped into event metadata so the server sees exactly what would have (or did) fire. Read-only LSM-BPF/minifilter enforcement remains a separate gated phase; detection is unchanged when prevention is off
- **On-Device Sequence Correlation** — The endpoint pre-detection engine correlates **ordered multi-step sequences** (e.g. "encoded PowerShell → outbound to :4444 on the same pid") joined by a shared entity key (pid/user/ip) within a bounded window — a pure, ReDoS-guarded state machine with bounded per-key state that survives across evals and fires join-isolated, exactly once. Multi-stage attacks are caught **on the endpoint, offline**, without a server round-trip or a brittle free-text correlation rule
- **Community Feed Honesty** — The Community Threat Network's seeded/simulated IOCs are now explicitly flagged (`is_simulated`) end-to-end — in the schema, the sync path, and the feed API/response — so an analyst can always distinguish simulated demo intelligence from real shared indicators (`COMMUNITY_SIMULATE_FEED`)

---

## Architecture

```
                    ┌─────────────────────────────────────────────┐
  Syslog UDP/TCP    │              ExSIEM Server                  │
  ──────────────────►  Log Parser (3,864 parsers, all formats)    │
                    │       │                                     │
  HTTP API Ingest   │       ▼  NormalizedLog schema               │
  ──────────────────►  Zero-Drop Ingest (spool → durable queue)   │
                    │       │   drops=0 SLO · backpressure sources │
                    │       ▼                                     │
                    │  Real-Time Pipeline                         │
                    │    ├─ Correlation Engine (1,802+ rules)     │
  CEF / LEEF        │    ├─ AI Sampler → AI Models                │
  ──────────────────►    ├─ MITRE Pattern Matcher (60 techniques) │
                    │    ├─ Alert Auto-Enrichment Pipeline         │
  File Upload       │    │    ├─ GeoIP Geolocation                │
  ──────────────────►    │    ├─ IOC Database Match               │
                    │    │    ├─ MITRE ATT&CK Technique Mapping   │
  SSE Live Bus      │    │    ├─ Related Alert Correlation        │
  ──────────────────►    │    └─ Dynamic Threat Score Calculation │
                    │    ├─ IP Reputation Engine (multi-source)   │
                    │    ├─ Alert → SOAR Auto-Trigger             │
                    │    ├─ Alert → Notification Dispatch         │
                    │    ├─ SSE Bus → Live Log Viewer (/live-logs)│
                    │    └─ WebSocket → Real-Time UI              │
                    │                                             │
                    │  Background Engines (leader-elected):       │
                    │    ├─ Ingest Queue Drain (N-node, per-node) │
                    │    ├─ Capacity Monitor → /metrics + scale   │
                    │    ├─ Alert Stitching + SmartScore (60s)    │
                    │    ├─ UEBA / BLADE Anomaly Detection (5min) │
                    │    ├─ Network Baseline Profiler (30-day)    │
                    │    ├─ Causality + Attack Chain Analyzer      │
                    │    ├─ Artifact Lifecycle (5min / hourly)     │
                    │    ├─ Scheduled Report Delivery (cron)      │
                    │    ├─ Dark Web Monitor (15min)              │
                    │    ├─ Threat Intel Hub (feed polling)        │
                    │    ├─ Community Sync Cycle                   │
                    │    ├─ Storage Tiering (hourly)              │
                    │    ├─ Retention Enforcement (hourly)        │
                    │    ├─ SOAR Playbook Execution (on trigger)  │
                    │    ├─ AI Resource Manager (adaptive)        │
                    │    ├─ Source Health Monitor (continuous)     │
                    │    ├─ Asset Discovery + Fleet Monitor        │
                    │    ├─ Asset Risk Scoring (15min)            │
                    │    ├─ EDR Pull Pollers (per-collector)      │
                    │    ├─ Auto Case Creation (on escalation)    │
                    │    ├─ Supply Chain + Zero Trust Scheduler    │
                    │    ├─ Saved Search + Custom Parser Refresh   │
                    │    └─ DB Partition Scheduler                 │
                    │                                             │
                    │  Storage:                                   │
                    │    ├─ PostgreSQL (hot + warm)               │
                    │    ├─ S3 / GCS / MinIO (cold)               │
                    │    └─ S3 / GCS / local (frozen archive)     │
                    └─────────────────────────────────────────────┘
```

---

## Key Features by Page

| Page | What It Does |
|------|-------------|
| **Dashboard** | Live alert counts, event timeline, threat heatmap, EPS gauge |
| **SIEM Alerts** | Alert triage with auto-enrichment (GeoIP, IOC, MITRE, threat score), IP reputation badge, SLA tracking, bulk actions |
| **Offenses** | Grouped incidents with SmartScore risk ranking, timeline, notes, AI summary |
| **AI Analyst** | Agentic natural language investigation — ask questions, get structured findings |
| **Log Search (ExQL)** | ExQL query language (similar to Splunk SPL / QRadar AQL), saved searches; 256-entry parse cache for 10x repeated-query speedup |
| **Live Logs** (`/live-logs`) | SSE-based real-time terminal log viewer; filter by level/category/search; requestAnimationFrame batching; export to text; auto-scroll |
| **Threat Intel** | IOC management, STIX/TAXII feeds, MISP integration |
| **BLADE / UEBA** | 22 behavioral anomaly detectors: Z-score baselines, impossible travel, lateral hopping, data staging, off-hours privileged access, mass file access; per-entity risk timeline and peer comparison |
| **Threat Hunting** | Hypothesis-driven hunt management, query tracking, AI-assisted analysis, escalation |
| **MITRE ATT&CK** | Live coverage heatmap across all 14 tactics, gap analysis, recommended rules |
| **Cases** | Full incident management: evidence upload, activity timeline, offense linking; **auto-created** on high/critical offense escalation with SLA deadlines |
| **Network Hierarchy** | Asset and network segment management, attack path visualization |
| **Network Baseline** (`/network-baseline`) | 30-day statistical profiling per IP; 3σ volume spike detection; off-hours detection; active hours heatmap |
| **NetFlow** | Layer-3 flow analysis, top talkers, traffic timeline (NetFlow v5/v9/IPFIX) |
| **Deception** | Honeypot deployment, honey token management, attacker intelligence |
| **Entity Profiling** | Behavioral profiles for hosts, users, and IPs; sighting history |
| **SOAR** | Playbook automation, 16 action types, 400+ templates, import/export, real async execution engine; **visual drag-drop canvas builder** with ReactFlow nodes |
| **Suppression Rules** (`/suppression-rules`) | Manage alert suppression with condition builder; false-positive-based auto-suggest |
| **Community Threat Network** | Anonymized threat sharing, community IOC feed, trending threats |
| **Compliance** (`/compliance`) | SOC2, HIPAA, PCI-DSS, NIST CSF, ISO27001 — one-click report generation with live DB evidence and CSV export |
| **Executive & Risk** | Risk score summary, breach impact assessments, board-ready reports |
| **Zero Trust** | Posture assessment, gap identification, remediation roadmap |
| **Supply Chain** | Software dependency risk scanning, allowlist management |
| **SOC Gamification** | Analyst performance scoring, achievements, leaderboard |
| **Federated Search** | Cross-instance search across multiple ExSIEM deployments |
| **Fleet** | Multi-node health monitoring, EPS trends, storage status |
| **Custom Dashboards** (`/custom-dashboards`) | Drag-and-drop widget builder: metric cards, alert trend charts, top-sources bar charts, category donut charts, recent alerts lists, MITRE coverage heatmaps |
| **Scheduled Reports** (`/scheduled-reports`) | Cron-based scheduling (daily/weekly/monthly), email delivery, on-demand run-now |
| **Reports** | On-demand reporting (PDF, CSV, JSON) |
| **Sigma Rules** | Import SigmaHQ community rules (YAML); preview before import; full field modifier support (contains, regex, startswith, endswith); bulk multi-document YAML |
| **SSO Config** (`/sso-config`) | SAML 2.0 with Okta, Azure AD, Ping Identity, any IdP; SP metadata export; LDAP sync trigger |
| **Settings** | AI models, notification channels, API keys, retention policies, branding |
| **Branding** (`/branding`) | Per-tenant logo URL, primary/accent color pickers, custom CSS — changes apply instantly across the UI; admin-only |
| **EDR Integrations** (`/edr-integrations`) | Pull-based collectors for CrowdStrike, SentinelOne, MS Defender, AWS Security Hub, Okta, GitHub Audit, Cloudflare — configurable poll interval, cursor-deduplication, live connectivity test |
| **Asset Risk** | Per-asset 0–100 risk score: criticality weight × alert severity score × exposure multiplier; top-risk summary view; auto-refreshed every 15 min |
| **Agents** | Native endpoint agent fleet: register, monitor heartbeat/health, push remote config, generate per-OS installers (deb/rpm/PowerShell/macOS); capability badges for FIM, SCA, inventory, dep-scan |
| **Vulnerabilities** | Agent-inventory CVE findings via OSV.dev correlation across OS packages and application dependencies (npm/PyPI/Maven/Go/RubyGems/Packagist/crates.io/NuGet), plus missing Windows security updates: severity/status/hostname + source-ecosystem filters, CVSS scores, fixed-in versions, OSV + NVD links, per-asset on-demand rescan, active→resolved lifecycle |
| **Support** | Installation ID, registration status, support tier |

---

## Out-of-Box Detection

**1,802+ Correlation Rules** covering MITRE ATT&CK tactics including: brute force (threshold + spray), account lockout, sudo/su abuse, admin group changes, SQLi, web shells, CVE exploits, encoded PowerShell, reverse shells, log clearing, AV disabled, credential dumping, shadow file access, PsExec, pass-the-hash, ransomware indicators, shadow copy deletion, data exfiltration, DNS tunneling, port scans, Kerberos attacks, DCOM lateral movement, SMB admin share abuse, LSASS dump, scheduled task persistence, registry run key persistence, new service installation, AMSI/ETW bypass, UAC bypass, Cobalt Strike beacon, C2 beaconing, VPN brute force, phishing, Active Directory enumeration, cloud storage exposure, cloud IAM privilege escalation, container escape, and more.

**50+ Cloud Detection Rules** — built-in coverage across three major cloud platforms:
- **25 AWS CloudTrail rules**: root account usage, IAM access key creation, S3 public ACL changes, GuardDuty findings, console login without MFA, and more
- **15 Azure AD rules**: MFA disabled, impossible travel, token theft indicators, suspicious OAuth app consent, and more
- **10 GCP Audit rules**: service account key creation, project-level IAM changes, public Cloud Storage bucket, and more

**60 MITRE Techniques** across all 14 tactics.

**3,864 Log Parsers** covering every major vendor and format — see [Log Parser Coverage](#log-parser-coverage) below.

**400+ SOAR Playbooks** including incident response templates for ransomware, brute force, data exfiltration, insider threat, cloud compromise, and more.

---

## Log Parser Coverage

ExSIEM ships with **3,864 log parsers** in `server/logParsers.ts`. Every parser normalizes its input into a unified `NormalizedLog` schema for downstream correlation, AI analysis, and storage.

Parser quality is enforced in CI with a **real-data corpus**: 397 authentic vendor log lines across firewalls, EDR, cloud, IDS/WAF/proxy, web/DB/OS, and email/VPN/network (`tests/fixtures/parser-corpus/`). Every line must route to its vendor parser (never a generic fallback) and extract the expected fields (source IP, action, user, protocol, port) — see `tests/parser-corpus.test.ts`.

### Supported Input Formats

| Format | Description |
|--------|-------------|
| **Syslog RFC 3164** | Traditional BSD syslog |
| **Syslog RFC 5424** | Structured syslog with MSGID |
| **JSON / NDJSON** | Native JSON events from APIs, agents, cloud services |
| **CEF** | ArcSight Common Event Format |
| **LEEF** | IBM QRadar Log Event Extended Format |
| **Key-Value (KV)** | Space-separated `key=value` pairs (Palo Alto, Fortinet, etc.) |
| **CSV / TSV** | Delimited log exports via file upload |

Normalized output schema:
```json
{
  "timestamp": "2026-05-07T10:23:44.000Z",
  "source": "palo-alto-firewall",
  "level": "error",
  "category": "firewall",
  "message": "Traffic blocked: src=10.1.2.3 dst=203.0.113.45 port=443 action=deny",
  "sourceIp": "10.1.2.3",
  "destinationIp": "203.0.113.45",
  "user": null,
  "hostname": "fw-edge-01",
  "rawLine": "<original log line preserved>",
  "parserUsed": "parsePaloAltoSyslog"
}
```

### Platform Coverage

**Firewalls & Network Security**
Palo Alto Networks (PAN-OS), Cisco ASA/FTD/IOS/Meraki, Fortinet FortiGate, Juniper SRX, SonicWall, pfSense/OPNsense, Sophos XG/UTM, WatchGuard, F5 BIG-IP, Barracuda CloudGen, Check Point, VMware NSX

**IDS / IPS / NDR**
Suricata, Snort, Zeek (Bro), Darktrace, ExtraHop Reveal(x), Vectra AI, Corelight, Stamus Networks

**Cloud Platforms**
AWS (CloudTrail, VPC Flow Logs, GuardDuty, WAF, Security Hub, Config, Inspector), Azure (AD/Entra ID, Sentinel, Defender, Activity Log, NSG Flow), GCP (Audit Logs, VPC Flow, Security Command Center, Cloud Armor), Cloudflare, Akamai, Oracle Cloud

**EDR / AV / XDR**
CrowdStrike Falcon, Microsoft Defender (Endpoint/Identity/Office), SentinelOne, Carbon Black, Cylance, Symantec Endpoint, Trend Micro XDR, Trellix (FireEye/McAfee), Cortex XDR, Tanium, Cybereason, Bitdefender

**Identity & Access Management**
Okta, Duo Security, Azure AD/Entra ID, Ping Identity, OneLogin, JumpCloud, Auth0, SailPoint, CyberArk, BeyondTrust, Delinea, RSA SecurID

**Email & Web Security**
Proofpoint, Mimecast, Barracuda Email, Microsoft 365/Defender for Office, Google Workspace, Zscaler, Netskope, Cisco Email Security, Abnormal Security

**SIEM / Logging / Observability**
Splunk, IBM QRadar, LogRhythm, Elastic SIEM, Graylog, Datadog, New Relic, Dynatrace, Grafana/Loki, Sumo Logic, Microsoft Sentinel, Exabeam

**Databases**
PostgreSQL, MySQL, MongoDB, Redis, Elasticsearch, Oracle DB, Microsoft SQL Server, Snowflake, ClickHouse, CockroachDB

**Vulnerability Management**
Tenable (Nessus/Tenable.io), Qualys VMDR, Rapid7 InsightVM, OpenVAS/Greenbone, Microsoft Defender Vulnerability Management, Wiz, Orca, Prisma Cloud

**Industrial / OT / ICS**
Claroty, Dragos, Nozomi Networks, Armis, Siemens SINEMA, Honeywell Forge, CyberX (Microsoft Defender for IoT), Medigate

**PAM / Privileged Access**
CyberArk, BeyondTrust, Delinea (Thycotic), Centrify, Wallix, HashiCorp Vault, Senhasegura

**DevOps / CI/CD / Cloud-Native**
Docker, Kubernetes (API server/audit), AWS ECS, GitLab, GitHub Actions, Jenkins, Terraform Cloud, HashiCorp Vault/Consul, ArgoCD, Ansible Tower

---

## SOAR Actions

| Action | Description |
|--------|-------------|
| `block_ip` | Add IP to firewall blocklist |
| `isolate_host` | Request host network isolation |
| `disable_user` | Disable user account |
| `rate_limit` | Record rate-limit action for an IP |
| `add_to_watchlist` | Add IOC to monitoring watchlist |
| `collect_evidence` | Gather log evidence for a host/IP |
| `tag_entity` | Tag an alert or offense |
| `set_variable` | Set a named context variable |
| `run_script` | Execute a pre-approved named script |
| `api_call` | HTTP request to an external service |
| `query_logs` | Search security logs for context |
| `enrichment` | Look up IOC in threat intel feeds |
| `send_notification` | Send via Slack/Discord/Teams/webhook |
| `create_ticket` | Create an offense or ticket |
| `condition` | Evaluate condition and branch execution |
| `wait` | Pause execution for a specified duration |

Variable interpolation: use `{{triggerData.sourceIp}}`, `{{step_1_output.userId}}` in any config field.

---

## Notification Channels

ExSIEM can send alerts to:

| Channel | Config |
|---------|--------|
| **Email** | SendGrid API key + recipient address |
| **Slack** | Incoming webhook URL |
| **Microsoft Teams** | Incoming webhook URL |
| **Discord** | Incoming webhook URL |
| **Telegram** | Bot token + chat ID |
| **PagerDuty** | Integration key |
| **OpsGenie** | API key |
| **ServiceNow** | Instance URL + credentials |
| **Jira** | Instance URL + API token |
| **Custom Webhook** | Any HTTPS endpoint |

Configure in **Settings → Notification Channels**. All outbound webhooks enforce SSRF protection — private/loopback addresses are blocked.

---

## System Health & Maintenance Alerts

Commercial SIEMs alert well on *security* events but poorly on their own *operational* health. ExSIEM ships a maintenance-monitoring engine that probes the platform itself and pushes alerts to operators **remotely** — over the same email + notification channels (Slack, Teams, webhook, …) used for security alerts — so a stalled ingest, a full disk, or a dead database reaches you wherever you are.

Open **PLATFORM → System Health** (admin) to view, acknowledge, mute, and test everything in one place.

### Health probes

The engine runs every ~3 minutes and alerts only on **state transitions** — opened, escalated (warning → critical), and **resolved** (recovery notice) — so channels are never spammed. Nine checks ship today:

| Check | Alerts when |
|---|---|
| **Database connectivity** | PostgreSQL `SELECT 1` fails (critical) |
| **ClickHouse connectivity** | ClickHouse unreachable when enabled (critical) |
| **Disk space** | data partition < 10 % / < 5 GB free (warning), < 5 % / < 1 GB (critical) |
| **Log ingestion** | platform was ingesting and stopped — 0 logs for 10 min (warning) |
| **AI model health** | ≥ 50 % of AI inferences errored in the last 15 min (warning) |
| **Database connection pool** | ≥ 10 queries waiting on a connection (warning) |
| **Database backups** | most recent backup failed, or no successful backup in 48 h (warning) |
| **License** | license expired (critical) or expiring within 14 days (warning) |
| **TLS certificate** | cert expired (critical) or expiring within 14 days (warning) |

Each check can be **muted** from the System Health page (its open alert is resolved). Alerts go to operators (superadmin/admin users) — their tenants' notification channels and their emails — never to customer tenants. Every probe fails *open*: a probe or notification error never blocks the platform.

### Easy TLS certificate replacement

Replacing the server certificate is normally an SSH-and-edit-nginx ordeal. On the System Health **TLS Certificate** card you:

1. See the current cert — subject, SANs, issuer, expiry, days-left.
2. Paste the new PEM certificate (full chain) and private key.
3. **Validate** — instant feedback: confirms the private key matches the cert and surfaces subject/SANs/expiry; warns on expired / self-signed / soon-to-expire.
4. **Install** — writes the validated pair to the nginx cert paths (`/etc/exsiem/tls/server.{crt,key}`, overridable via `SSL_CERT_PATH` / `SSL_KEY_PATH`), backs up the old files, and reloads nginx.

Because the service runs as a non-root user, install either applies directly (when permitted) or returns **one copy-paste command** to finish as root. Run the installer with **`--enable-cert-ui`** to drop a tightly-scoped sudoers helper (one fixed, root-owned command — no wildcards) so the **Install** button becomes a true one-click action.

---

## API Reference

ExSIEM exposes a comprehensive REST API covering every function available in the UI. All responses are JSON. The API is rate-limited and fully audited.

> **Bundled documentation.** The full guide set and a complete, auto-generated
> OpenAPI spec ship with the product and are served (authenticated) at **`/docs`**
> (e.g. `/docs/openapi-spec.yaml`, `/docs/API_DOCUMENTATION.md`). The in-app
> **API Documentation** page links straight to them. The spec covers **every**
> route the server serves — it's generated from the live route table:
> ```bash
> curl -s -b cookies.txt http://localhost:5000/api/meta/routes > inv.json   # admin
> npx tsx scripts/generate-openapi.ts inv.json                              # → docs/
> ```
> `GET /api/meta/routes` (admin) returns the live route inventory, so the docs
> can never drift from what the server actually serves. `/docs` requires a
> session because a full API map is reconnaissance value on a security product.

### Authentication

Every endpoint (except health probes and the initial register/login calls) requires one of:

| Method | How to use |
|--------|-----------|
| **Session cookie** | POST to `/api/auth/login`, then send the returned `connect.sid` cookie on all subsequent requests |
| **API key** | Add `X-API-Key: YOUR_KEY` header. Create keys in **Settings → API Keys**. |

```bash
# Example: session-based auth
TOKEN=$(curl -s -c cookies.txt -X POST https://exsiem.example.com/api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","password":"yourpassword"}' | jq -r '.token')

# Example: API key auth (stateless, ideal for automation)
curl -H "X-API-Key: exsiem_xxxxxxxxxxxxxxxx" https://exsiem.example.com/api/offenses
```

---

### API Keys — enterprise key management

Manage programmatic access from **Settings → API Keys** (`/api-keys`). Every key
is a 256-bit secret shown **once** at creation; only a SHA-256 hash + a display
prefix are stored. A key authenticates **as its owner**, so it can never exceed
the owner's role — scopes only restrict it further (least privilege).

| Control | What it does |
|---|---|
| **Scopes** | 38 fine-grained permissions across 10 groups (Logs, Alerts & Cases, Threat Intel, Detection & Response, Analytics, Assets, AI, Compliance, Administration, Full). An empty scope set = inherit the owner's full access; `admin` = everything. Enforced on the data plane (e.g. a `read:logs`-only key gets `403 insufficient_scope` on `/api/siem/alerts`). |
| **IP allowlist** | Per-key list of IPs/CIDRs (IPv4 + IPv6). A key used from outside its allowlist is rejected `403` even with a valid secret — defends against a leaked key replayed elsewhere. |
| **Expiry** | Optional expiry, enforced at auth; the UI warns when a key is within 7 days of expiring. |
| **Rotation** | Issue a new secret while preserving scopes/policy, with an optional grace window (0–168h) so callers roll over with zero downtime; rotation lineage is recorded. |
| **Usage telemetry** | Per-key request count, last-used time, source IP, and user-agent. |
| **Audit** | Create / update / rotate / revoke and IP-rejection are written to the security audit log with full actor context. |
| **Ownership** | Any user manages their own keys; admins see and manage every key in the tenant. |

The permission catalog is served at `GET /api/api-keys/scopes` (id, label,
description, group), so tooling and the UI always show the current, complete set.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/api-keys/scopes` | The full permission catalog with descriptions |
| `GET` | `/api/api-keys` | List your keys (admins: all tenant keys), secrets masked |
| `POST` | `/api/api-keys` | Create a key `{"name","scopes":[…],"allowedIps":[…],"expiresAt","rateLimitPerMin","description"}` — returns the secret **once** |
| `GET` | `/api/api-keys/:id` | Get one key (owner or admin) |
| `PATCH` | `/api/api-keys/:id` | Update name/description/scopes/allowedIps/expiry/rate-limit/enabled |
| `POST` | `/api/api-keys/:id/rotate` | Rotate the secret `{"graceHours":0–168}` |
| `DELETE` | `/api/api-keys/:id` | Revoke immediately |

Send the key as `X-API-Key: <key>` or `Authorization: Bearer exsiem_…`. Never put
it in a URL. Store it in a secrets manager and rotate regularly.

---

### Quick Reference — Most Used Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/auth/login` | Login — returns session cookie |
| `GET` | `/api/auth/user` | Get current authenticated user |
| `GET` | `/api/security-logs` | Search & filter log events |
| `POST` | `/api/siem/logs/ingest` | Ingest a single log event |
| `POST` | `/api/siem/logs/ingest/batch` | Ingest batch of logs (`{"logs":[...]}`) |
| `GET` | `/api/offenses` | List security offenses |
| `GET` | `/api/siem/alerts` | List correlated alerts |
| `POST` | `/api/exql/execute` | Run an ExQL query |
| `POST` | `/api/soar/playbooks/:id/execute` | Execute a SOAR playbook |
| `GET` | `/api/siem/system-health` | System health + resource usage |
| `GET` | `/api/health` | Liveness probe (no auth) |

---

### Authentication & Users

#### Auth (`/api/auth/...`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/auth/setup-status` | Public | Check if admin account has been created yet |
| `POST` | `/api/auth/register` | Public | Create the first admin account |
| `POST` | `/api/auth/login` | Public | Login with `{"email","password"}` |
| `POST` | `/api/auth/mfa-login-verify` | Public | Complete MFA/TOTP second-factor `{"tempToken","totp"}` |
| `GET` | `/api/auth/user` | Session | Get current user profile |
| `GET` | `/api/auth/me` | Session | Alias for `/api/auth/user` |
| `GET` | `/api/user` | Session | Legacy/compat alias for `/api/auth/user` |
| `POST` | `/api/auth/accept-eula` | Session | Record EULA acceptance `{"version"}` |
| `POST` | `/api/auth/eula/accept` | Session | Compat alias for `/api/auth/accept-eula` |
| `POST` | `/api/auth/change-password` | Session | Change own password `{"currentPassword","newPassword"}` |
| `POST` | `/api/auth/logout` | Session | Invalidate session |

> **Endpoint aliases.** `/api/user` and `/api/auth/eula/accept` are compatibility
> aliases (verb-last / legacy forms) that share the same handlers as
> `/api/auth/user` and `/api/auth/accept-eula` — added so older clients and docs
> don't hit a 404.

**Login example:**
```bash
curl -X POST /api/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@corp.com","password":"S3cret!"}'
# Returns: {"user":{...},"message":"Login successful"}
```

#### Role-Based Access Control (RBAC)

ExSIEM enforces a four-tier role hierarchy on both the backend (Express middleware) and frontend (React `RoleGuard` component):

| Role | Access level |
|---|---|
| `analyst` | Read, investigate, triage. Can upload evidence/screenshots to cases. |
| `content_developer` | Analyst + create/edit detection rules, playbooks, IOCs, reports. |
| `admin` | Content developer + system config, users, billing, storage, audit logs. |
| `superadmin` | Admin + cross-tenant operations and platform management. |

**Backend enforcement** — `server/rbac.ts`:
- `requireAdmin` — admin and superadmin only
- `requireContentDev` — content_developer, admin, superadmin

**Frontend enforcement** — `RoleGuard` component:
```tsx
<RoleGuard minimum="admin">           {/* full-page access denied for non-admins */}
<AdminOnly>                           {/* renders null when access denied */}
<ContentDevOnly>                      {/* hides UI elements below content_developer */}
```

**Sidebar navigation** is automatically filtered by role — analysts see only operational pages; the `PLATFORM` section (users, tenants, billing, audit) is hidden from analysts and content developers.

#### Users (`/api/users/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/users` | List all users in tenant |
| `POST` | `/api/users` | Create user `{"email","firstName","lastName","role":"analyst\|content_developer\|admin\|superadmin"}` |
| `PATCH` | `/api/users/:id` | Update user profile or role |
| `POST` | `/api/users/:id/reset-password` | Admin reset of user password `{"newPassword"}` |
| `DELETE` | `/api/users/:id` | Delete user |

#### Tenants (`/api/tenants/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/tenants` | List tenants |
| `POST` | `/api/tenants` | Create tenant `{"name","contactEmail","alertThreshold"}` |
| `PATCH` | `/api/tenants/:id` | Update tenant settings |
| `GET` | `/api/tenants/:id` | Get tenant details |
| `GET` | `/api/tenants/health` | Tenant health and ingestion metrics |

> **New tenants are usable immediately.** Creating a tenant seeds its built-in
> Administrator / Analyst / Viewer roles (idempotent) plus default detection
> rules, so `/api/roles` and RBAC work for the new tenant without a manual seed
> step.

#### Superadmin tenant scope

Superadmins operate across tenants. For consistency, both the **log-source
listing** (`GET /api/siem/log-sources`), **single-source read**
(`GET /api/siem/log-sources/:id`), and **log search** (`GET /api/siem/logs`)
span **all tenants** by default for a superadmin; an explicit `?tenantId=<id>`
narrows any of them to one tenant. Regular users are always locked to their own
tenant regardless of query parameters.

---

### Log Ingestion

#### Ingest API (`/api/siem/logs/...`, `/api/logs/...`)

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/siem/logs/ingest` | Ingest a single structured log event |
| `POST` | `/api/siem/logs/ingest/batch` | Ingest batch `{"logs":[...]}` (up to 10 MB) |
| `POST` | `/api/fluentbit/logs/:agentId` | Receive FluentBit JSON log stream |
| `POST` | `/api/bindplane/logs/:agentId` | Receive BindPlane log file upload |
| `POST` | `/api/agents/logs` | Generic agent log push |
| `GET` | `/api/siem/logs` | List logs (params: `level`, `source`, `startDate`, `endDate`, `limit`, `offset`) |
| `GET` | `/api/security-logs` | Search security logs with filtering |
| `GET` | `/api/logs/management` | Log source management overview |
| `GET` | `/api/logs/analytics` | Volume, category, and source analytics |
| `GET` | `/api/logs/statistics` | Ingestion rate and health statistics |
| `GET` | `/api/logs/health` | Log pipeline health status |
| `GET` | `/api/logs/disk-usage` | Current log disk usage |
| `GET` | `/api/logs/export` | Export logs as CSV or JSON (params: `format`, `startDate`, `endDate`) |
| `POST` | `/api/logs/archive` | Archive logs older than cutoff to cold storage |
| `POST` | `/api/logs/cleanup` | Emergency cleanup — delete oldest logs to free space |
| `POST` | `/api/logs/verify-integrity` | Verify log integrity hashes |
| `POST` | `/api/logs/ai-search` | Natural language log search `{"query":"failed logins last hour"}` |

**Single log ingest example:**
```bash
curl -X POST /api/siem/logs/ingest \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{
    "source": "firewall-01",
    "message": "Blocked connection from 1.2.3.4 to port 22",
    "level": "warning",
    "category": "network",
    "timestamp": "2026-05-11T12:00:00Z",
    "sourceIp": "1.2.3.4",
    "destPort": 22
  }'
```

**Batch ingest example:**
```bash
curl -X POST /api/siem/logs/ingest/batch \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"logs":[
    {"source":"web-01","message":"GET /admin HTTP/1.1 401","level":"warning"},
    {"source":"web-01","message":"GET /admin HTTP/1.1 401","level":"warning"},
    {"source":"web-01","message":"GET /admin HTTP/1.1 401","level":"warning"}
  ]}'
```

> **Paused / disabled sources.** Ingestion against a disabled log source is
> rejected with **HTTP 503** (`Log source is disabled`). This is expected,
> in-band control flow — it's recorded at `warn` level (service `http`), **not**
> as an application error with a stack trace, so pausing a source doesn't look
> like a crash in the logs. Genuine 5xx faults are still logged at `error`.

#### ExQL — ExSIEM Query Language v3.3 (`/api/exql/...`)

ExQL is ExSIEM's security query language designed to be **easier than SQL, KQL, SPL, or AQL**. You type what you're looking for in plain English — no schema knowledge, no table names, no `SELECT/FROM/WHERE` boilerplate. Queries are pipe-based and compile to parameterized SQL with full tenant isolation.

**Basic structure:**
```
<source> [shortcuts] [time] | pipe1 | pipe2 | ...
```

**Examples:**
```
ssh last 24h | count by user | head 10
lateral user:admin last 7d | count by sourceIp
bruteforce crit: | where sourceIp != "10.0.0.1" | timeline
aws cve:CVE-2021-44228 since:2024-01-01 | count by sourceIp
```

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/exql/execute` | Execute an ExQL query |
| `GET`  | `/api/exql/syntax`  | Full syntax reference, all examples, pipe docs |
| `POST` | `/api/logs/exql`    | Run ExQL in log context (alias) |

---

##### Log Virtual Sources

Type any of these as the **first word** to filter logs by category — no table name needed:

**Protocols & Services**

| Keyword | What it matches |
|---|---|
| `auth` | Login attempts, MFA, PAM, SSO, LDAP auth |
| `ssh` | SSH / SFTP connections and tunneling |
| `rdp` | Remote Desktop Protocol sessions |
| `smb` | SMB / CIFS file share events |
| `ftp` | FTP transfer events |
| `telnet` | Telnet connections (insecure protocol) |
| `dns` | DNS queries, responses, NXDOMAIN |
| `dhcp` | DHCP lease grants and requests |
| `ntp` | NTP synchronization events |
| `ldap` | LDAP / Active Directory queries |
| `kerberos` | Kerberos ticket events (golden/silver ticket) |
| `saml` | SAML / SSO federation events |
| `oauth` | OAuth / OIDC token events |

**Network & Infrastructure**

| Keyword | What it matches |
|---|---|
| `firewall` | Firewall allow/block/drop events |
| `web` or `proxy` | HTTP proxy, Nginx, Apache, Squid |
| `waf` | Web Application Firewall events |
| `vpn` | VPN connection events (OpenVPN, WireGuard, AnyConnect) |
| `netflow` or `flow` | NetFlow / IPFIX / sFlow network flow data |
| `cdn` | CDN events (Cloudflare, Akamai, Fastly) |
| `api` | API gateway events (Kong, Apigee, AWS API GW) |
| `tor` | Tor exit node / onion routing traffic |

**Endpoint & OS**

| Keyword | What it matches |
|---|---|
| `endpoint` or `edr` | EDR events (CrowdStrike, Defender, Carbon Black) |
| `winlog` or `windows` | Windows Event Log (Security, System, Application) |
| `sysmon` | Sysmon process/network/file events |
| `linux` or `syslog` | Linux syslog, auditd, journald, systemd |
| `powershell` | PowerShell execution and script block logs |
| `registry` | Windows Registry modification events |
| `wmi` | WMI execution logs |
| `scheduled_tasks` or `cron` | Task Scheduler / cron job events |
| `osquery` | OSQuery endpoint telemetry |

**Cloud Platforms**

| Keyword | What it matches |
|---|---|
| `cloud` | Any cloud provider event |
| `aws` or `cloudtrail` | AWS CloudTrail, S3, EC2, IAM events |
| `azure` or `azuread` | Azure Activity Log, Entra ID, Defender |
| `gcp` | Google Cloud Platform audit logs |
| `o365` or `office365` | Microsoft 365, Exchange, SharePoint, Teams |
| `gsuite` or `workspace` | Google Workspace, Gmail, Drive |
| `storage` | Cloud storage — S3, Azure Blob, GCS buckets |
| `serverless` | Lambda, Cloud Functions, Azure Functions |
| `secrets` | Secrets managers — Vault, AWS SM, HSM |

**Security Operations**

| Keyword | What it matches |
|---|---|
| `malware` | AV/EDR detections, infection events |
| `intrusion` or `ids` or `ips` | IDS/IPS alerts (Snort, Suricata, Zeek) |
| `phishing` | Phishing/spear-phishing events |
| `dlp` | Data Loss Prevention policy events |
| `vuln` or `vulnerability` | Vulnerability scanner results (Nessus, Qualys, Tenable) |
| `anomalies` or `ueba` | UEBA behavioral anomaly events |
| `honeypot` or `canary` | Honeypot / deception system alerts |
| `pentest` | Penetration testing / red team activity |
| `insider` | Insider threat behavioral indicators |

**Threat Categories** *(match directly by attack type)*

| Keyword | What it matches |
|---|---|
| `threats` | High-severity / high-threat-score events |
| `blocked` or `denied` | Any blocked/denied/dropped events across all sources |
| `failed` or `failures` | Failed actions, error-level events |
| `bruteforce` or `spray` | Brute force and password spray events |
| `lateral` | Lateral movement — pass-the-hash, pivoting |
| `exfil` or `exfiltration` | Data exfiltration and egress anomalies |
| `c2` or `beacon` | Command & control / beaconing traffic |
| `ransomware` | Ransomware indicators — encryption, ransom notes |
| `exploit` | Exploitation attempts — overflow, shellcode |
| `zeroday` or `0day` | Zero-day / unpatched vulnerability exploitation |
| `scanning` or `recon` | Port scanning and reconnaissance (nmap, masscan) |
| `spam` | Spam and bulk mail events |
| `cryptominer` or `miner` | Cryptocurrency miner / cryptojacking |
| `backdoor` or `rat` | Backdoor, RAT, and remote access trojan events |

**Identity & Access**

| Keyword | What it matches |
|---|---|
| `iam` | Identity and access management events |
| `privileged` or `sudo` | Privileged access — sudo, runas, UAC elevation |
| `admin` | Administrator and root account activity |
| `audit` | Audit log events — compliance, change tracking |

**Other Sources**

| Keyword | What it matches |
|---|---|
| `database` or `db` | Database events (MySQL, Postgres, Oracle, MSSQL) |
| `email` | Email server events (SMTP, Exchange, Postfix) |
| `container` or `k8s` | Container / Kubernetes events |
| `application` or `app_logs` | Application server events |
| `compliance` | Compliance events — PCI, HIPAA, GDPR, SOX |
| `mobile` or `mdm` | MDM / mobile device events |
| `ot` or `scada` | OT / ICS / SCADA industrial control systems |
| `devops` | DevOps / CI-CD events (GitHub, Jenkins, GitLab) |
| `chat` | Collaboration events (Slack, Teams, Discord) |
| `backup` | Backup and restore events (Veeam, Commvault) |
| `supply_chain` or `vendor` | Supply chain / third-party vendor events |
| `helpdesk` | Helpdesk / ticketing (ServiceNow, Jira, Zendesk) |

**Structured Data Sources** *(separate tables)*

| Keyword | Table | Notes |
|---|---|---|
| `alerts` | `alerts` | SIEM alert records |
| `offenses` | `offenses` | Offense / case records |
| `blade:anomalies` | `ueba_anomalies` | UEBA behavioral anomalies |
| `blade:profiles` | `ueba_user_profiles` | UEBA user risk profiles |
| `iocs` | `ioc_entries` | IOC / threat intelligence |
| `assets` / `network` | `network_assets` | Asset inventory |
| `rules` / `correlations` | `correlation_rules` | Detection rules |
| `users` | `users` | User accounts (credentials never returned) |
| `playbooks` | `soar_playbooks` | SOAR automation playbooks |
| `agents` | `agents` | Log collection agents |
| `tenants` | `tenants` | Tenant records — analysts see own tenant, superadmins can search all |

---

##### Field Shortcuts

Add these **anywhere** in your query — no colon-free syntax needed:

**IP & Network**
```
ip:1.2.3.4            match sourceIp OR destinationIp (either direction)
src:1.2.3.4           source IP only
dst:1.2.3.4           destination IP only
net:10.0.0.0/24       CIDR range on source or destination
```

**Identity**
```
user:john             filter by user/username (partial match)
host:server01         filter by hostname or source name
agent:agent-name      filter by collecting agent
sensor:sensor-name    filter by sensor or log source
org:finance           filter by department/org unit
```

**Content**
```
domain:evil.com       domain name in source or message
email:user@corp.com   email address in user or message
process:cmd.exe       process name in message
file:malware.exe      filename in message
cmd:whoami            command line string in message
url:/admin            URL or path in message
hash:abc123...        MD5 / SHA256 file hash in message
```

**Threat Intel**
```
cve:CVE-2021-44228    CVE identifier in message
ttp:T1059             MITRE ATT&CK technique ID
technique:T1059       MITRE technique (alias for ttp:)
tactic:TA0003         MITRE tactic ID
mitre:T1059           any MITRE ID — tactic or technique
actor:APT28           threat actor name in message
sig:sigma-rule-id     Sigma rule ID
family:mirai          malware family name
verdict:malicious     verdict/classification field
```

**Network Details**
```
port:443              destination port
proto:tcp             protocol filter
asn:AS15169           ASN number in message
country:CN            country in message
```

**Severity & Status** *(standalone — no value needed)*
```
crit:     severity = critical
high:     severity = high
med:      severity = medium
low:      severity = low
warn:     level = warning
error:    level = error
info:     level = informational
```

**Action Filters** *(standalone)*
```
blocked:   action = block/deny/drop
allowed:   action = allow/permit
denied:    action = deny
failed:    action = fail
success:   action = success
```

**HTTP**
```
status:404            HTTP response status code
method:POST           HTTP request method
```

**Risk & Score**
```
score:>80             threatScore filter (supports > < >= <= =)
os:windows            operating system in message
app:nginx             application name in source field
tag:suspicious        category or message tag
```

**Date Shortcuts**
```
since:2024-01-01      events on or after this date
before:2024-12-31     events before this date
tenant:Acme Corp      switch to tenants source, filter by tenant name (analysts: own tenant only)
```

**Time Ranges**
```
last 1h / last 24h / last 7d / last 30d
last week / last month / last quarter / last year
today / yesterday
this week / this month / this year
```

---

##### Pipes

Pipes transform results after the initial query. Chain as many as you need with `|`.

**Filtering**

| Pipe | Syntax | Description |
|---|---|---|
| `where` | `where field op value` | Filter rows — ops: `=` `!=` `>` `<` `>=` `<=` `contains` `not_contains` `starts_with` `ends_with` `regex` `not_regex` `in` `between X and Y` `is_null` `is_not_null` |
| `search` | `search "keyword"` | Full-text search on message field |
| `dedup` | `dedup field` | Remove duplicate rows by field value |

**Aggregation**

| Pipe | Syntax | Description |
|---|---|---|
| `count` | `count by field` | Count rows grouped by field |
| `top` | `top N field` | Most frequent N values |
| `rare` | `rare N field` | Rarest N values (opposite of top) |
| `stats` | `stats fn(field) by group` | Single aggregate per group |
| `multistats` | `multistats count, avg(score) by source, category` | Multiple aggregates, multiple group keys |
| `eventstats` | `eventstats avg(field) as name by group` | Compute aggregate and append to every row |
| `streamstats` | `streamstats count(field) as name by group` | Running statistic appended to each row |
| `timechart` | `timechart span=1h count [by field]` | Time-bucketed histogram |

**Stat functions for `stats` / `multistats`:** `count` `avg` `sum` `min` `max` `distinct` `dc` `stddev` `variance` `range` `median` `p50` `p90` `p95` `p99` `values` `list` `first` `last` `mode` `sumsq`

**Sorting & Limiting**

| Pipe | Syntax | Description |
|---|---|---|
| `sort` | `sort field [asc\|desc]` | Sort by one field |
| `multisort` | `multisort field1 desc, field2 asc` | Sort by multiple fields |
| `head` / `limit` | `head N` | First N rows |
| `tail` | `tail N` | Last N rows |
| `sample` | `sample N` | Random N rows |
| `timeline` | `timeline` | Sort by timestamp descending |

**Field Operations**

| Pipe | Syntax | Description |
|---|---|---|
| `eval` | `eval name=expression` | Compute field — supports `if()` `case()` `cidrmatch()` math, string ops |
| `rename` | `rename old as new` | Rename a column |
| `table` | `table f1,f2,f3` | Keep only specified fields |
| `fields` | `fields f1,f2` or `fields - f1 f2` | Include or exclude fields |
| `fillnull` | `fillnull value=X` | Replace nulls with X |
| `replace` | `replace field pattern="re" with="val"` | Regex replacement in a field |
| `coalesce` | `coalesce f1 f2 f3 as result` | First non-null value across fields |
| `concatv` | `concatv f1 f2 as result sep=" "` | Concatenate field values |
| `split` | `split field delim="," as parts` | Split string into array |
| `len` | `len field as name` | String length of a field |
| `bin` / `bucket` | `bin field span=10 as range` | Bucket numeric field into equal-width bins |

**Extraction & Transform**

| Pipe | Syntax | Description |
|---|---|---|
| `extract` | `extract "regex" from field as name` | Regex capture group → new field |
| `rex` | `rex "(?P<name>pattern)" from field` | Named capture groups (Splunk-style) |
| `urldecode` | `urldecode field as name` | URL-decode a field |
| `base64decode` | `base64decode field as name` | Base64-decode a field |

**Analytics**

| Pipe | Syntax | Description |
|---|---|---|
| `delta` | `delta field as name` | Difference between consecutive rows |
| `accum` | `accum field as name` | Running total across rows |
| `addtotals` | `addtotals [col=totalName]` | Append a totals row |
| `transpose` | `transpose [header_field=field]` | Pivot rows to columns |
| `mvexpand` | `mvexpand field` | Expand JSON array field to one row per element |
| `risk` | `risk score=0.7 severity=0.3 as risk_score` | Weighted composite risk score |
| `transaction` | `transaction by field [maxspan=5m] [maxevents=100]` | Group consecutive events into sessions |
| `sequence` | `sequence [field=value] [field2=val2]` | Find ordered event patterns |
| `makeresults` | `makeresults count=N` | Generate N test rows |

**Enrichment**

| Pipe | Syntax | Description |
|---|---|---|
| `ioclookup` | `ioclookup field` | Enrich field value against IOC database |
| `lookup` | `lookup iocs\|assets on field [as prefix]` | Join field against iocs or assets table |
| `join` | `join on field [keep f1,f2]` | Enrich rows by matching a common key |
| `enrich` | `enrich` | Enrich IPs/users via BLADE + IOC DB |

**Output**

| Pipe | Syntax | Description |
|---|---|---|
| `format` | `format json\|csv\|table` | Output format hint |
| `timechart` | `timechart span=15m count by source` | Time-bucketed chart data |

---

##### Eval Expressions

The `eval` pipe supports a full expression language — all the power, none of the complexity:

```bash
# If/else
eval risk = if(threatScore > 80, "critical", if(threatScore > 50, "high", "low"))

# Case statement
eval score = case(level = "critical", 100, level = "high", 75, level = "medium", 50, true(), 10)

# Math
eval combined = (threatScore * 0.7) + (riskScore * 0.3)

# String concatenation (dot operator)
eval label = upper(user) . " [" . source . "]"

# IP range check
eval is_internal = cidrmatch("10.0.0.0/8", sourceIp)

# Time functions
eval age_mins = age_minutes(timestamp)
eval event_date = strftime("%Y-%m-%d", timestamp)
```

**Available functions:** `if()` `case()` `coalesce()` `isnull()` `isnotnull()` · `upper()` `lower()` `trim()` `len()` `substr()` `replace()` `split()` `concat()` · `tonumber()` `tostring()` `typeof()` · `abs()` `round()` `floor()` `ceil()` `sqrt()` `pow()` `log()` `min()` `max()` `mod()` `clamp()` · `cidrmatch()` `ip_to_int()` `is_private_ip()` · `now()` `age()` `age_minutes()` `age_hours()` `age_days()` `strftime()` `dateadd()` `datediff()` · `match()` `like()` · `mvcount()` `mvindex()` `mvjoin()` `mvappend()` `mvdedup()` `mvsort()` · `md5()` `sha256()` `urldecode()` `base64decode()`

---

##### Operators

| Operator | Description |
|---|---|
| `=` `!=` | Exact match / not equal |
| `>` `<` `>=` `<=` | Numeric or date comparison |
| `contains` | Case-insensitive substring match |
| `not_contains` | Does not contain substring |
| `starts_with` | Starts with prefix |
| `ends_with` | Ends with suffix |
| `regex` | Case-insensitive regex match |
| `not_regex` | Does not match regex |
| `in` | Match any in comma-separated list |
| `between X and Y` | Inclusive range |
| `is_null` | Field is null or missing |
| `is_not_null` | Field has a non-null value |
| `OR` / `AND` | Keyword boolean logic (`ssh OR rdp last 24h`) |

---

##### ExQL Quick Reference by Use Case

**Threat Hunting**
```bash
# Brute force attempts in last hour
bruteforce last 1h | count by sourceIp | head 10

# Lateral movement by admin users
lateral user:admin last 7d | count by sourceIp | sort count desc

# C2 beaconing — high-frequency external connections
c2 last 24h | transaction by sourceIp maxspan=1h | where _tx_count > 50 | head 10

# Tor exit node traffic
tor last 24h | timeline

# Ransomware indicators
ransomware last 7d | count by hostname | sort count desc

# Log4Shell exploitation
cve:CVE-2021-44228 last 30d | count by sourceIp | head 10

# PowerShell encoded command execution
powershell last 24h | where message contains "EncodedCommand" | table timestamp,sourceIp,user,message

# Pass-the-hash lateral movement
lateral last 24h | where message contains "NTLM" | count by user | head 10
```

**Authentication & Identity**
```bash
# Failed logins — brute force candidates
auth failed: last 1h | count by sourceIp | where count > 10 | head 20

# Successful logins after many failures (brute force success)
auth last 24h | sequence [action=fail] [action=fail] [action=success]

# Admin account activity outside business hours
admin last 24h | where message contains "logon" | table timestamp,user,sourceIp,message

# Kerberoasting indicators
kerberos last 24h | where message contains "TGS" | count by user | head 10

# MFA bypass attempts
saml last 24h | where message contains "bypass" OR message contains "step-up" | timeline

# Privileged escalation events
privileged last 24h | count by user | sort count desc | head 20

# Service accounts logging in interactively
auth user:svc_ last 24h | where action = success | table timestamp,user,sourceIp
```

**Network & Firewall**
```bash
# Top blocked source IPs
blocked: last 24h | count by sourceIp | head 20

# Port scanning detection
scanning last 1h | count by sourceIp | sort count desc | head 10

# Suspicious DNS — long subdomain chains (DGA / DNS tunnel)
dns last 24h | where len(message) > 200 | count by sourceIp | head 10

# Outbound traffic to unusual ports
firewall last 6h | where action = allow | where port != 80 | where port != 443 | count by port | sort count desc | head 20

# Internal-to-internal SMB — lateral movement path
smb last 24h | count by sourceIp | head 20

# Large data transfers — exfiltration candidates
exfil last 24h | sort bytes desc | head 20

# RDP from unexpected source
rdp last 24h | where sourceIp != "10.0.0.0/8" | count by sourceIp | head 10
```

**Cloud Security**
```bash
# AWS IAM privilege escalation
aws last 24h | where message contains "iam" | where message contains "Policy" | count by user | head 10

# Azure AD impossible travel
azure last 24h | where message contains "signin" | count by user | head 20

# S3 bucket public access changes
storage last 7d | where message contains "public" | timeline

# GCP service account key creation
gcp last 7d | where message contains "ServiceAccount" | where message contains "create" | table timestamp,user,message

# O365 forwarding rule creation (email exfil setup)
o365 last 30d | where message contains "ForwardingRule" OR message contains "InboxRule" | table timestamp,user,message
```

**Windows & Endpoint**
```bash
# Suspicious scheduled task creation
scheduled_tasks last 24h | where message contains "Create" | table timestamp,sourceIp,user,message

# Registry run key persistence
registry last 24h | where message contains "Run" | where message contains "HKLM" | timeline

# WMI abuse for lateral movement
wmi last 24h | count by sourceIp | sort count desc | head 10

# Sysmon process injection (common technique)
sysmon last 24h | where message contains "CreateRemoteThread" | table timestamp,sourceIp,user,message

# Cobalt Strike named pipe indicators
winlog last 24h | where message contains "postex" OR message contains "metsvc" | timeline

# Living off the land — LOLBins
endpoint last 24h | where message contains "certutil" OR message contains "bitsadmin" | count by user
```

**Vulnerability & Compliance**
```bash
# Critical CVEs in your environment
vuln last 30d | where message contains "critical" | count by sourceIp | head 20

# Log4Shell across all sources
cve:CVE-2021-44228 last 90d | count by sourceIp | sort count desc

# PCI compliance events
compliance last 7d | where message contains "PCI" | count by source | head 10

# Unpatched critical systems
assets | where criticality = high | where operatingSystem contains "Windows Server 2008" | table name,ipAddress,lastSeen
```

**User Behavior Analytics**
```bash
# High-risk users
blade:profiles | where riskLevel = critical | sort riskScore desc | head 10

# Users accessing after-hours
auth last 24h | eval hour = strftime("%H", timestamp) | where hour < "08" OR hour > "18" | count by user | head 10

# Accounts with no MFA
users | where mfaEnabled = false | table email,role,lastLoginAt

# Inactive admin accounts (not logged in for 30+ days)
users | where role = admin | where lastLoginAt < "2024-01-01" | table email,lastLoginAt

# Insider threat — large file access
dlp last 7d | where bytes:>10000000 | count by user | sort count desc | head 10
```

**Incident Response**
```bash
# All activity from a suspect IP
ip:192.168.1.100 last 7d | sort timestamp asc | table timestamp,source,level,action,message

# Session reconstruction for a user
auth user:john.doe last 24h | transaction by user maxspan=1h | sort _tx_count desc

# MITRE ATT&CK coverage — T1059 (command execution)
ttp:T1059 last 30d | count by user | sort count desc

# Kill chain — recon → exploit → lateral
last 24h | sequence [category=recon] [category=exploit] [category=lateral]

# Alert enrichment with IOC lookup
alerts last 24h | ioclookup sourceIp | where ioc_threatLevel = critical | timeline

# Evidence timeline for a specific offense
offense:1042 last 30d | sort timestamp asc | table timestamp,source,user,sourceIp,message
```

**Analytics & Reporting**
```bash
# Threat score distribution by source
logs last 24h | bin threatScore span=10 as score_range | count by score_range | sort score_range asc

# Event volume heatmap by hour
logs last 7d | eval hour = strftime("%H", timestamp) | count by hour | sort hour asc

# Top talkers with IOC enrichment
firewall last 24h | count by sourceIp | head 50 | ioclookup sourceIp

# Composite risk score
blade:profiles | risk riskScore=0.6 anomalyCount=0.4 as composite | sort composite desc | head 10

# Multi-dimensional event breakdown
logs last 24h | multistats count, avg(threatScore), max(threatScore) by source, category | sort count desc | head 20

# Weekly comparison
logs | where timestamp between "2024-01-01" and "2024-01-07" | count by level
```

---

**API request:**
```bash
curl -X POST /api/exql/execute \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"query": "bruteforce last 1h | count by sourceIp | head 20"}'
```

---

### Alerts & Offenses

#### Alerts (`/api/siem/alerts/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/siem/alerts` | List alerts (params: `status`, `severity`, `assignee`, `page`, `limit`) |
| `GET` | `/api/siem/alerts/stats/summary` | Alert count breakdown by severity and status |
| `GET` | `/api/siem/alerts/sla/metrics` | SLA compliance metrics |
| `GET` | `/api/siem/alerts/sla/breaches` | Alerts that have breached SLA thresholds |
| `GET` | `/api/siem/alerts/:id` | Get alert details |
| `PATCH` | `/api/siem/alerts/:id` | Update alert (status, assignee, notes) |
| `POST` | `/api/siem/alerts/:id/acknowledge` | Acknowledge alert |
| `POST` | `/api/siem/alerts/:id/resolve` | Resolve alert `{"resolution":"notes"}` |
| `POST` | `/api/siem/alerts/:id/escalate` | Escalate alert to a full offense |
| `GET` | `/api/siem/alerts/:id/notes` | Get alert notes |
| `POST` | `/api/alerts/bulk/acknowledge` | Bulk acknowledge `{"ids":[...]}` |
| `POST` | `/api/alerts/bulk/close` | Bulk close alerts `{"ids":[...]}` |
| `POST` | `/api/alerts/bulk/escalate` | Bulk escalate alerts to offenses |

#### Offenses (`/api/offenses/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/offenses` | List offenses (params: `status`, `severity`, `assignee`, `page`, `limit`) |
| `POST` | `/api/offenses` | Manually create offense `{"title","severity","description"}` |
| `GET` | `/api/offenses/:id` | Get full offense details |
| `PATCH` | `/api/offenses/:id` | Update offense status, assignee, or priority |
| `GET` | `/api/offenses/:id/logs` | Correlated log events for this offense |
| `GET` | `/api/offenses/:offenseId/notes` | Notes on offense |
| `POST` | `/api/offenses/:offenseId/notes` | Add note `{"content","isInternal"}` |
| `GET` | `/api/offenses/:offenseId/activities` | Full activity timeline |
| `GET` | `/api/offenses/:offenseId/artifacts` | Artifacts (IOCs, files) linked to offense |
| `GET` | `/api/offenses/:offenseId/attachments` | File attachments |
| `GET` | `/api/offenses/:offenseId/ai-summary` | AI-generated offense summary and recommendations |
| `GET` | `/api/offenses/:id/timeline` | Chronological event timeline |
| `GET` | `/api/offenses/:id/export` | Export offense as PDF or JSON |
| `POST` | `/api/offenses/bulk/close` | Bulk close offenses `{"ids":[...],"reason":"..."}` |
| `POST` | `/api/offenses/bulk/update` | Bulk update status or assignee |

**Get open critical offenses:**
```bash
curl "/api/offenses?status=open&severity=critical&limit=25" \
  -H "X-API-Key: exs_xxx"
```

---

### Indicators of Compromise (IOCs)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/iocs` | List IOCs (params: `type`, `severity`, `search`, `page`, `limit`) |
| `POST` | `/api/iocs` | Create IOC `{"value","type":"ip\|domain\|hash\|url","severity","description"}` |
| `GET` | `/api/iocs/:id` | Get IOC details |
| `PATCH` | `/api/iocs/:id` | Update IOC |
| `DELETE` | `/api/iocs/:id` | Delete IOC |
| `POST` | `/api/iocs/:iocId/enrich-misp` | Enrich IOC via connected MISP instance |
| `POST` | `/api/iocs/bulk/import` | Bulk import IOCs `{"iocs":[...]}` |
| `POST` | `/api/iocs/quick-import` | Quick import from plain text (IPs, domains, SHA256 hashes) |
| `GET` | `/api/iocs/export` | Export IOCs as CSV or STIX 2.1 (param: `format=stix`) |

**Quick import example — paste a list of IPs:**
```bash
curl -X POST /api/iocs/quick-import \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"text":"1.2.3.4\n5.6.7.8\nevil.example.com","severity":"high","source":"threat-intel-feed"}'
```

---

### AI Analyst & Insights

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/insights` | List AI-generated security insights |
| `POST` | `/api/ai-analyst/investigate` | Ask AI to investigate an offense, IOC, or log pattern `{"type","id","question"}` |
| `GET` | `/api/ai-analyst/actions` | List available AI analyst actions |
| `GET` | `/api/ai-models` | List configured AI model endpoints |
| `POST` | `/api/ai-models` | Add AI model `{"name","provider","baseUrl","apiKey","model"}` |
| `GET` | `/api/ai-models/:id` | Get AI model config |
| `PATCH` | `/api/ai-models/:id` | Update AI model configuration |
| `DELETE` | `/api/ai-models/:id` | Remove AI model |
| `POST` | `/api/ai-models/:id/test` | Test AI model connectivity and response |
| `GET` | `/api/ai-model-status` | Health status of all configured AI models |
| `GET` | `/api/ai-cache-stats` | AI response cache hit/miss statistics |
| `GET` | `/api/ai/stats` | Token usage, cost, and request statistics |
| `POST` | `/api/ai/discover-local` | Auto-discover local Ollama models |
| `POST` | `/api/ai/probe-endpoint` | Manually probe an AI endpoint `{"url","apiKey","model"}` |
| `GET` | `/api/ai/network-hierarchy` | AI endpoint routing hierarchy |
| `GET` | `/api/offenses/:offenseId/ai-summary` | AI-generated offense summary |
| `GET` | `/api/logs/ai-search` | Natural language log search |

**Investigate an offense with AI:**
```bash
curl -X POST /api/ai-analyst/investigate \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"type":"offense","id":"off_123","question":"What is the likely attack vector and recommended remediation?"}'
```

---

### SOAR — Security Orchestration, Automation & Response

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/soar/playbooks` | List all SOAR playbooks |
| `POST` | `/api/soar/playbooks` | Create playbook (JSON workflow definition) |
| `GET` | `/api/soar/playbooks/:id` | Get playbook definition |
| `PATCH` | `/api/soar/playbooks/:id` | Update playbook |
| `DELETE` | `/api/soar/playbooks/:id` | Delete playbook |
| `POST` | `/api/soar/playbooks/:id/execute` | Execute playbook `{"offenseId":"...","context":{}}` |
| `GET` | `/api/soar/playbooks/:id/export` | Export playbook as portable JSON |
| `POST` | `/api/soar/playbooks/import` | Import playbook from JSON |
| `GET` | `/api/soar/templates` | List built-in playbook templates |
| `GET` | `/api/soar/executions` | List playbook execution history |
| `GET` | `/api/soar/executions/:id` | Get step-by-step execution details |
| `GET` | `/api/soar/metrics` | Playbook performance and success rate metrics |
| `POST` | `/api/soar/check-triggers` | Manually trigger rule-based auto-execution check |

**Execute a playbook against an offense:**
```bash
curl -X POST /api/soar/playbooks/pb_456/execute \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"offenseId":"off_123","context":{"analyst":"john@corp.com","priority":"high"}}'
```

---

### UEBA — User & Entity Behavior Analytics

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/ueba/user-profiles` | List all user behavioral profiles |
| `GET` | `/api/ueba/user-profiles/:id` | Get user behavioral baseline and risk score |
| `GET` | `/api/ueba/anomalies` | List detected behavioral anomalies |
| `PATCH` | `/api/ueba/anomalies/:id` | Update anomaly status (investigate, dismiss, escalate) |
| `GET` | `/api/ueba/risk-rules` | List UEBA scoring rules |
| `PATCH` | `/api/ueba/risk-rules/:id` | Update risk rule weight or threshold |
| `POST` | `/api/ueba/analyze` | Trigger on-demand UEBA analysis for a user `{"userId"}` |

---

### Cases — Incident Management

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/cases/stats/summary` | Case statistics (open, in-progress, closed) |
| `GET` | `/api/cases` | List cases (params: `status`, `priority`, `assignee`) |
| `POST` | `/api/cases` | Create case `{"title","description","priority","assigneeId"}` |
| `GET` | `/api/cases/:id` | Get case details |
| `PATCH` | `/api/cases/:id` | Update case status, priority, or assignee |
| `DELETE` | `/api/cases/:id` | Delete case |
| `GET` | `/api/cases/:id/activities` | Case activity timeline |
| `POST` | `/api/cases/:id/activities` | Add comment or activity `{"type","content"}` |
| `GET` | `/api/cases/:id/evidence` | List case evidence |
| `POST` | `/api/cases/:id/evidence` | Upload evidence file (multipart/form-data) |
| `DELETE` | `/api/cases/:id/evidence/:evidenceId` | Remove evidence |
| `POST` | `/api/cases/:id/assign` | Assign case `{"assigneeId"}` |
| `POST` | `/api/cases/:id/link-offense` | Link an offense to this case `{"offenseId"}` |

---

### Threat Intelligence

#### MISP Integration (`/api/misp-configs/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/misp-configs` | List configured MISP servers |
| `POST` | `/api/misp-configs` | Add MISP server `{"name","url","apiKey","enabled"}` |
| `GET` | `/api/misp-configs/:id` | Get MISP configuration |
| `PATCH` | `/api/misp-configs/:id` | Update MISP config |
| `DELETE` | `/api/misp-configs/:id` | Remove MISP server |
| `POST` | `/api/misp-configs/:id/test` | Test MISP connectivity |
| `POST` | `/api/misp-configs/:id/sync` | Pull and sync MISP events |
| `GET` | `/api/misp-configs/:id/browse-events` | Browse MISP events |
| `GET` | `/api/misp-configs/:id/events/:eventId` | Get MISP event detail |
| `POST` | `/api/misp-configs/:id/search-attributes` | Search MISP attributes `{"value","type"}` |
| `POST` | `/api/misp-configs/:id/import-attributes` | Import MISP attributes as ExSIEM IOCs |

#### Threat Intel Feeds (`/api/threat-intel/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-intel/feeds` | List configured threat intel feeds |
| `POST` | `/api/threat-intel/feeds` | Add feed (TAXII, STIX, CSV, JSON) |
| `GET` | `/api/threat-intel/feeds/:id` | Get feed configuration and status |
| `POST` | `/api/threat-intel/poll` | Manually poll a feed for new indicators |

#### Dark Web & Credential Monitoring

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/dark-web-mentions` | List dark web mentions of your organization |
| `GET` | `/api/dark-web-mentions/:id` | Get dark web mention details |
| `GET` | `/api/credential-breaches` | List credential breach findings |
| `GET` | `/api/credential-breaches/:id` | Get breach details |
| `GET` | `/api/credential-monitoring/domains` | List monitored domains |

#### Community Threat Network (`/api/community/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/community/config` | Community sharing configuration |
| `POST` | `/api/community/opt-in` | Opt in to anonymized threat sharing |
| `POST` | `/api/community/opt-out` | Opt out of community sharing |
| `GET` | `/api/community/feed` | Community threat intelligence feed |
| `GET` | `/api/community/trending` | Trending threats across the community |
| `GET` | `/api/community/enrichment/:iocValue` | Look up community data on an IOC |
| `GET` | `/api/community/stats` | Sharing and contribution statistics |
| `GET` | `/api/community/contributions` | Your organization's shared indicators |
| `POST` | `/api/community/share` | Share an IOC with the community `{"iocId","anonymize"}` |
| `POST` | `/api/community/sync` | Sync latest community data |

---

### Detection Engineering

#### Detection Rules (`/api/detection-rules/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/detection-rules` | List all detection rules |
| `POST` | `/api/detection-rules` | Create rule `{"name","logic","severity","category"}` |
| `GET` | `/api/detection-rules/:id` | Get rule definition |
| `PATCH` | `/api/detection-rules/:id` | Update rule logic or thresholds |
| `DELETE` | `/api/detection-rules/:id` | Delete rule |

#### Log Gate Rules (`/api/gate-rules/...`)

Gate rules filter/drop logs before they hit the database — used to reduce noise and control storage costs.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/gate-rules` | List log gate rules |
| `POST` | `/api/gate-rules` | Create gate rule `{"name","conditions","action":"drop\|tag\|escalate"}` |
| `GET` | `/api/gate-rules/:id` | Get gate rule |
| `PATCH` | `/api/gate-rules/:id` | Update gate rule |
| `DELETE` | `/api/gate-rules/:id` | Delete gate rule |
| `GET` | `/api/system/gate-stats` | Gate rule match statistics |

#### Custom Log Parsers (`/api/custom-parsers/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/parsers` | List all parsers (built-in + custom) |
| `GET` | `/api/custom-parsers` | List custom parsers only |
| `POST` | `/api/custom-parsers` | Create parser `{"name","pattern","fields","testInput"}` |
| `GET` | `/api/custom-parsers/stats` | Parser match statistics |
| `GET` | `/api/custom-parsers/:id` | Get parser definition |
| `PATCH` | `/api/custom-parsers/:id` | Update parser |
| `DELETE` | `/api/custom-parsers/:id` | Delete parser |
| `POST` | `/api/custom-parsers/test` | Test parser against sample log `{"parserId","input"}` |

---

### Threat Hunting

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/threat-hunts` | List all threat hunts |
| `POST` | `/api/threat-hunts` | Create threat hunt `{"title","hypothesis","scope"}` |
| `GET` | `/api/threat-hunts/:id` | Get threat hunt |
| `POST` | `/api/threat-hunts/:id/queries` | Add hunt query |
| `GET` | `/api/threat-hunts/:id/evidence` | List collected evidence |
| `POST` | `/api/threat-hunts/:id/analyze` | Run AI analysis on hunt findings |
| `POST` | `/api/threat-hunts/:id/conclude` | Mark hunt complete `{"outcome","findings"}` |
| `POST` | `/api/threat-hunts/:id/escalate` | Escalate to case or offense |

---

### MITRE ATT&CK Coverage

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/mitre-coverage` | MITRE ATT&CK technique coverage matrix |
| `GET` | `/api/mitre-coverage/gaps` | Uncovered techniques and recommended rules |
| `GET` | `/api/mitre-coverage/export` | Export coverage map as JSON or CSV |

---

### Network Analysis

#### NetFlow (`/api/netflow/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/netflow/flows` | List flow records (params: `srcIp`, `dstIp`, `protocol`, `startTime`, `endTime`) |
| `GET` | `/api/netflow/stats` | NetFlow ingestion and volume statistics |
| `GET` | `/api/netflow/timeline` | Flow traffic timeline |
| `GET` | `/api/netflow/top-conversations` | Top talker pairs by bytes |
| `GET` | `/api/netflow/collectors` | List NetFlow collectors and their status |
| `DELETE` | `/api/netflow/flows` | Purge flow records older than cutoff |

#### Attack Paths

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/attack-paths` | List predicted attack paths |
| `GET` | `/api/attack-paths/:id` | Get attack path details |

---

### Entity Profiling

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/entity-profiles` | List entity (host/user/IP) profiles |
| `GET` | `/api/entity-profiles/:id` | Get entity profile |
| `GET` | `/api/entity-profiles/:id/sightings` | Entity sighting history |
| `PATCH` | `/api/entity-profiles/:id` | Update entity profile |
| `DELETE` | `/api/entity-profiles/:id` | Remove entity profile |
| `GET` | `/api/entity-profiling-configs` | List entity profiling configs |
| `POST` | `/api/entity-profiling-configs` | Create config |
| `PATCH` | `/api/entity-profiling-configs/:id` | Update config |
| `DELETE` | `/api/entity-profiling-configs/:id` | Remove config |
| `POST` | `/api/entity-profiling/aggregate` | Aggregate data for entity `{"entityId"}` |
| `GET` | `/api/entity-profiling/stats` | Entity profiling statistics |

---

### Deception Technology

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/deception/honeypots` | List deployed honeypots |
| `POST` | `/api/deception/honeypots` | Deploy honeypot `{"name","type","listenPorts","ip"}` |
| `PATCH` | `/api/deception/honeypots/:id` | Update honeypot configuration |
| `DELETE` | `/api/deception/honeypots/:id` | Remove honeypot |
| `GET` | `/api/deception/events` | Honeypot interaction events |
| `GET` | `/api/deception/stats` | Deception statistics and attacker activity |
| `POST` | `/api/deception/test/:id` | Trigger a test interaction against honeypot |
| `GET` | `/api/deception/honey-tokens` | List honey tokens (canary files/credentials) |
| `POST` | `/api/deception/honey-tokens` | Create honey token `{"type","name","location"}` |
| `GET` | `/api/deception/attacker-intel` | Attacker intel gathered from honeypots |

---

### Compliance

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/compliance/frameworks` | List compliance frameworks (SOC2, PCI-DSS, HIPAA, ISO 27001) |
| `POST` | `/api/compliance/frameworks` | Enable a compliance framework |
| `GET` | `/api/compliance/reports` | List generated compliance reports |
| `POST` | `/api/compliance/reports/generate` | Generate compliance report `{"frameworkId","period"}` |

---

### Executive & Risk

#### Executive Risk Reports

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/executive/risk-summary` | Executive risk summary (scores, trends, top threats) |
| `GET` | `/api/executive/report` | Full executive risk report |

#### Breach Assessments

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/breach-assessments` | List breach impact assessments |
| `POST` | `/api/breach-assessments` | Create breach assessment |
| `GET` | `/api/breach-assessments/:id` | Get assessment details and score |
| `PATCH` | `/api/breach-assessments/:id` | Update assessment |
| `POST` | `/api/breach-assessments/:id/recalculate` | Recalculate breach impact score |
| `POST` | `/api/breach-assessments/auto-detect/:offenseId` | Auto-detect breach parameters from offense |

#### Zero Trust Assessment

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/zero-trust/assessment` | Current zero-trust posture score |
| `POST` | `/api/zero-trust/assess` | Run a fresh zero-trust assessment |
| `GET` | `/api/zero-trust/gaps` | Identified security gaps |
| `GET` | `/api/zero-trust/history` | Assessment score history |
| `GET` | `/api/zero-trust/roadmap` | Remediation roadmap |

#### Supply Chain Risk

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/supply-chain/risks` | List supply chain risks |
| `GET` | `/api/supply-chain/risks/:id` | Get risk details |
| `POST` | `/api/supply-chain/scan` | Trigger a supply chain scan |
| `GET` | `/api/supply-chain/scan-history` | Scan history |
| `GET` | `/api/supply-chain/stats` | Supply chain risk statistics |
| `GET` | `/api/supply-chain/allowlist` | Software allowlist |
| `POST` | `/api/supply-chain/allowlist` | Add software to allowlist |
| `DELETE` | `/api/supply-chain/allowlist/:id` | Remove from allowlist |

---

### Reporting

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/report-templates` | List report templates |
| `POST` | `/api/report-templates` | Create report template |
| `GET` | `/api/report-templates/:id` | Get template |
| `PATCH` | `/api/report-templates/:id` | Update template |
| `DELETE` | `/api/report-templates/:id` | Delete template |
| `GET` | `/api/reports` | List generated reports |
| `POST` | `/api/reports/generate` | Generate report `{"templateId","startDate","endDate","format":"pdf\|json\|csv"}` |
| `GET` | `/api/reports/download/:filename` | Download generated report file |
| `GET` | `/api/logs/export` | Export raw logs (CSV / JSON) |

---

### Saved Searches

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/saved-searches` | List saved searches |
| `POST` | `/api/saved-searches` | Save a search `{"name","query","filters"}` |
| `GET` | `/api/saved-searches/:id` | Get saved search |
| `PATCH` | `/api/saved-searches/:id` | Update saved search |
| `DELETE` | `/api/saved-searches/:id` | Delete saved search |
| `POST` | `/api/saved-searches/:id/run` | Execute a saved search |
| `GET` | `/api/saved-searches/:id/history` | Previous run history |

---

### Notification Channels

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/notification-channels` | List all configured notification channels |
| `POST` | `/api/notification-channels` | Create channel `{"type":"slack\|teams\|discord\|pagerduty\|webhook\|email","name","config":{...}}` |
| `PATCH` | `/api/notification-channels/:id` | Update channel configuration |
| `DELETE` | `/api/notification-channels/:id` | Delete channel |
| `POST` | `/api/notification-channels/:id/test` | Send a test notification through the channel |

Configure in **Settings → Notification Channels**. All outbound webhook targets enforce SSRF protection.

---

### Integrations & Webhooks

#### Integrations (`/api/integrations/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/integrations` | List configured integrations |
| `POST` | `/api/integrations` | Create integration (Slack, Teams, PagerDuty, Jira, etc.) |
| `GET` | `/api/integrations/:id` | Get integration |
| `PATCH` | `/api/integrations/:id` | Update integration settings |
| `DELETE` | `/api/integrations/:id` | Delete integration |
| `POST` | `/api/integrations/:id/test` | Send test notification |
| `POST` | `/api/integrations/:id/toggle` | Enable or disable integration |
| `POST` | `/api/integrations/broadcast` | Broadcast alert to all enabled integrations |
| `GET` | `/api/integrations/providers/available` | List available integration providers |

#### Webhooks (`/api/webhooks/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/webhooks` | List outbound webhooks |
| `POST` | `/api/webhooks` | Create webhook `{"name","url","secret","events":["offense.created",...]}` |
| `GET` | `/api/webhooks/:id` | Get webhook |
| `PATCH` | `/api/webhooks/:id` | Update webhook |
| `DELETE` | `/api/webhooks/:id` | Delete webhook |
| `GET` | `/api/webhooks/:id/logs` | Webhook delivery logs (success/failure history) |

**Create a webhook for offense alerts:**
```bash
curl -X POST /api/webhooks \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "PagerDuty escalation",
    "url": "https://events.pagerduty.com/v2/enqueue",
    "secret": "whsec_xxxxx",
    "events": ["offense.created", "offense.severity_changed"]
  }'
```

---

### API Keys & Access Control

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/api-keys` | List API keys |
| `POST` | `/api/api-keys` | Create API key `{"name","expiresIn":30,"permissions":["read","write"]}` |
| `DELETE` | `/api/api-keys/:id` | Revoke API key |
| `GET` | `/api/ip-access-rules` | List IP allow/blocklist rules |
| `POST` | `/api/ip-access-rules` | Add rule `{"cidr":"10.0.0.0/8","action":"allow","description"}` |
| `PATCH` | `/api/ip-access-rules/:id` | Update rule |
| `DELETE` | `/api/ip-access-rules/:id` | Delete rule |

**Create API key example:**
```bash
curl -X POST /api/api-keys \
  -H "X-API-Key: exs_xxx" \
  -H "Content-Type: application/json" \
  -d '{"name":"ci-pipeline","expiresIn":90}'
# Returns: {"key":"exs_newkeyvalue...","id":"..."}  — save the key, it is only shown once
```

---

### Agents & Log Shippers

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/agents` | List registered agents |
| `POST` | `/api/agents` | Register agent `{"name","type":"fluentbit\|bindplane\|generic"}` |
| `GET` | `/api/agents/:id` | Get agent details and last-seen status |
| `POST` | `/api/agents/:id/revoke` | Revoke agent token |
| `POST` | `/api/agents/logs` | Generic agent log push |
| `POST` | `/api/fluentbit/logs/:agentId` | FluentBit log stream endpoint |
| `POST` | `/api/bindplane/logs/:agentId` | BindPlane log upload endpoint |

**Native ExSIEM agent** (`agent/exsiem-agent.js` — zero-dependency Node.js; see [agent/README.md](agent/README.md) for full config reference):

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/agents/register` | Agent self-registration (Bearer token) |
| `POST` | `/api/agents/heartbeat` | Agent heartbeat with system metrics |
| `POST` | `/api/agents/inventory` | Push asset inventory (packages, ports, users, patches, firewall) — triggers automatic CVE correlation |
| `GET` | `/api/agents/config` | Agent pulls its remote config (FIM paths, SCA policies, intervals) |
| `GET` | `/api/agents/:id/installer?os=` | Generate a ready-to-run installer (deb, rpm, Windows PowerShell, macOS) |

### Vulnerability Detection (`/api/vulnerabilities`)

Agent package inventory is correlated against the [OSV.dev](https://osv.dev) feed (Ubuntu, Debian, Alpine, Rocky Linux, AlmaLinux, openSUSE). Findings carry CVE IDs, CVSS v3 scores, severity, and fixed-in versions, with automatic active→resolved transitions when a patched inventory arrives.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/vulnerabilities?severity=&hostname=&status=` | List findings + summary counts (status defaults to `active`) |
| `POST` | `/api/assets/:id/vuln-scan` | Re-scan an asset's stored inventory on demand |

**FluentBit output configuration:**
```ini
[OUTPUT]
    Name          http
    Match         *
    Host          exsiem.example.com
    Port          443
    URI           /api/fluentbit/logs/AGENT_ID
    Header        X-API-Key exs_yourkey
    Format        json
    tls           On
```

---

### Cluster & Fleet

#### Cluster Management (`/api/cluster/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/cluster/status` | Cluster health and node list |
| `GET` | `/api/cluster/nodes` | List all cluster nodes |
| `POST` | `/api/cluster/nodes/register` | Register a new ingest or manager node |
| `POST` | `/api/cluster/nodes/heartbeat` | Node heartbeat (called by nodes automatically) |
| `DELETE` | `/api/cluster/nodes/:id` | Remove node from cluster |
| `POST` | `/api/cluster/logs/forward` | Forward logs from ingest node to manager |
| `GET` | `/api/cluster/ai-pool` | AI endpoint pool load balancer status |

#### Fleet Monitoring (`/api/fleet/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/fleet/overview` | Fleet-wide health overview |
| `GET` | `/api/fleet/nodes/:nodeId/history` | Node health metric history |
| `GET` | `/api/fleet/eps-trend` | Events-per-second trend across fleet |
| `GET` | `/api/fleet/alerts` | Fleet-wide alerts and anomalies |
| `GET` | `/api/fleet/storage` | Fleet storage usage |
| `POST` | `/api/fleet/nodes/:nodeId/ping` | Ping a specific fleet node |

---

### Storage Management

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/storage/config` | Current warm/cold storage configuration |
| `POST` | `/api/storage/config` | Update storage tiering config |
| `POST` | `/api/storage/test` | Test storage backend connection |
| `GET` | `/api/storage/usage` | Storage usage by tier (hot/warm/cold) |
| `GET` | `/api/storage/buckets` | List configured S3/GCS/Azure buckets |
| `GET` | `/api/storage/buckets/:id` | Get bucket details |
| `POST` | `/api/storage/buckets` | Add bucket `{"name","provider":"s3\|gcs\|azure","config":{...}}` |
| `PATCH` | `/api/storage/buckets/:id` | Update bucket configuration |
| `DELETE` | `/api/storage/buckets/:id` | Remove bucket |
| `POST` | `/api/storage/buckets/:id/test` | Test bucket connectivity and permissions |
| `GET` | `/api/storage-info` | Storage info summary for backups |

#### Retention Policies (`/api/retention-policies/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/retention-policies` | List retention policies |
| `POST` | `/api/retention-policies` | Create policy `{"name","retentionDays":90,"tables":[...]}` |
| `GET` | `/api/retention-policies/default` | Get the default retention policy |
| `GET` | `/api/retention-policies/tenant/:tenantId` | Get tenant-specific policy |
| `GET` | `/api/retention-policies/:id` | Get policy |
| `PATCH` | `/api/retention-policies/:id` | Update policy |
| `DELETE` | `/api/retention-policies/:id` | Delete policy |

#### Backup & Export

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/backups` | List backups |
| `POST` | `/api/backups` | Trigger manual backup |
| `GET` | `/api/backups/:id/download` | Download backup archive |
| `GET` | `/api/exports/:tableName` | Export table as CSV (e.g. `/api/exports/security_logs`) |

---

### Enterprise Operations

#### Enterprise API (`/api/enterprise/...`)

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/enterprise/ai/stats` | User | AI usage across tenant |
| `GET` | `/api/enterprise/ai/health` | User | AI model health status |
| `GET` | `/api/enterprise/ai/budget` | User | Current AI token budget usage |
| `POST` | `/api/enterprise/ai/budget` | User | Set AI budget limits |
| `GET` | `/api/enterprise/ai/budgets` | Admin | All tenant AI budgets |
| `GET` | `/api/enterprise/observability` | User | Full observability dashboard data |
| `GET` | `/api/enterprise/cache/stats` | User | Cache hit/miss statistics |
| `POST` | `/api/enterprise/cache/clear` | Admin | Clear all in-memory caches |
| `GET` | `/api/enterprise/database/status` | Admin | DB connection pool and query stats |
| `GET` | `/api/enterprise/queue/stats` | User | Job queue depths and throughput |
| `POST` | `/api/enterprise/queue/enqueue` | Admin | Manually enqueue a background job |
| `GET` | `/api/enterprise/queue/dead-letter` | Admin | Dead-letter (failed) jobs |
| `POST` | `/api/enterprise/queue/dead-letter/retry` | Admin | Retry dead-letter jobs |
| `GET` | `/api/enterprise/ai-resource` | User | AI resource allocation status |
| `POST` | `/api/enterprise/ai-resource/mode` | User | Set AI resource mode (balanced/performance/economy) |
| `GET` | `/api/enterprise/ai-resource/alerts` | User | AI resource usage alerts |

#### SOC Gamification (`/api/soc-metrics/...`)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/soc-metrics/me` | My SOC performance metrics and score |
| `GET` | `/api/soc-metrics/analyst/:userId` | Analyst performance profile |
| `GET` | `/api/soc-metrics/leaderboard` | SOC analyst leaderboard |
| `GET` | `/api/soc-metrics/team-summary` | Team performance summary |
| `GET` | `/api/soc-metrics/achievements` | All available achievements |
| `GET` | `/api/soc-metrics/achievements/earned` | My earned achievements |
| `POST` | `/api/soc-metrics/record` | Record a SOC action (internal use) |

---

### System & Health

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/health` | Public | Liveness probe — returns `{"status":"ok"}` |
| `GET` | `/api/readiness` | Public | Readiness probe — checks DB connectivity |
| `GET` | `/api/liveness` | Public | Liveness probe (alias) |
| `GET` | `/api/siem/system-health` | User | Full system health: CPU, RAM, disk, EPS |
| `GET` | `/api/siem/system/performance` | User | System performance metrics |
| `GET` | `/api/system-status` | User | System status overview |
| `GET` | `/api/metrics` | User | Prometheus-compatible metrics endpoint |
| `GET` | `/api/system/hardware` | User | Hardware detection results |
| `GET` | `/api/system/gate-stats` | User | Log gate rule match statistics |
| `GET` | `/api/system/version` | User | Current ExSIEM version info |
| `GET` | `/api/system/update` | Admin | Check for available updates |
| `GET` | `/api/system/update-status` | Admin | Current update status |
| `POST` | `/api/system/update` | Admin | Apply available update |
| `GET` | `/api/system/update/history` | Admin | Update history |
| `GET` | `/api/system/update/stream` | Admin | SSE stream of live update progress |
| `POST` | `/api/system/cluster-update` | Admin | Trigger cluster-wide update |

**Monitoring/Prometheus scrape config:**
```yaml
scrape_configs:
  - job_name: exsiem
    static_configs:
      - targets: ['exsiem.example.com:443']
    scheme: https
    authorization:
      credentials: exs_yourkey
    metrics_path: /api/metrics
```

---

### Mobile API (`/api/mobile/...`)

All mobile endpoints require session auth and are optimized for low-bandwidth responses.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/mobile/dashboard` | Mobile dashboard summary |
| `GET` | `/api/mobile/offenses` | Offense list (trimmed for mobile) |
| `GET` | `/api/mobile/offenses/:id` | Offense detail |
| `PATCH` | `/api/mobile/offenses/:id/status` | Update offense status |
| `GET` | `/api/mobile/alerts` | Alert list |
| `PATCH` | `/api/mobile/alerts/:id/acknowledge` | Acknowledge alert |
| `GET` | `/api/mobile/ueba-anomalies` | UEBA anomalies |
| `GET` | `/api/mobile/playbooks` | Playbook list |
| `POST` | `/api/mobile/playbooks/:id/execute` | Execute playbook from mobile |
| `GET` | `/api/mobile/quick-stats` | Quick stats widget data |
| `POST` | `/api/mobile/device-register` | Register device for push notifications `{"token","platform":"ios\|android"}` |

---

### Federated Search (`/api/federated/...`)

Search across multiple ExSIEM instances from one query.

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/federated/instances` | List connected ExSIEM instances |
| `POST` | `/api/federated/instances` | Add instance `{"name","url","apiKey"}` |
| `PATCH` | `/api/federated/instances/:id` | Update instance |
| `DELETE` | `/api/federated/instances/:id` | Remove instance |
| `POST` | `/api/federated/instances/:id/ping` | Ping instance for connectivity check |
| `POST` | `/api/federated/search` | Execute federated search `{"query","instances":["all"\|id]}` |
| `GET` | `/api/federated/search/history` | Federated search history |

---

### Performance & Dashboards

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/performance/dashboard` | Performance overview |
| `GET` | `/api/performance/api` | API endpoint latency percentiles |
| `GET` | `/api/performance/system` | System resource metrics |
| `GET` | `/api/performance/alerts` | Performance degradation alerts |
| `GET` | `/api/performance/regressions` | Detected performance regressions |
| `GET` | `/api/performance/analytics` | Performance analytics and trends |
| `GET` | `/api/dashboard-stats` | Main dashboard statistics and heatmap |
| `GET` | `/api/dashboard/metrics` | Dashboard metric widgets |
| `GET` | `/api/custom-dashboards` | List custom dashboards |
| `POST` | `/api/custom-dashboards` | Create dashboard |
| `GET` | `/api/custom-dashboards/:id` | Get dashboard layout |
| `PATCH` | `/api/custom-dashboards/:id` | Update dashboard |
| `DELETE` | `/api/custom-dashboards/:id` | Delete dashboard |
| `POST` | `/api/custom-dashboards/ai-generate` | AI-generate dashboard from natural language description |
| `POST` | `/api/custom-dashboards/:id/ai-regenerate` | Regenerate dashboard widgets with AI |
| `POST` | `/api/custom-dashboards/:dashboardId/share` | Create share link |

---

### Push Notifications

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/push/vapid-public-key` | Public | VAPID public key for web push setup |
| `POST` | `/api/push/subscribe` | User | Subscribe to web push notifications |
| `DELETE` | `/api/push/unsubscribe` | User | Unsubscribe |
| `GET` | `/api/push/status` | User | Current push subscription status |

---

### Support & Registration

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| `GET` | `/api/support/status` | User | Registration status, install ID, and support tier |
| `POST` | `/api/support/register` | User | Register installation `{"companyName"}` |

---

### Common Query Parameters

Most list endpoints support these standard parameters:

| Parameter | Type | Description |
|-----------|------|-------------|
| `page` | integer | Page number (default: 1) |
| `limit` | integer | Items per page (default: 25, max: 500) |
| `offset` | integer | Offset for manual pagination |
| `search` | string | Full-text search |
| `startDate` | ISO 8601 | Filter from date |
| `endDate` | ISO 8601 | Filter to date |
| `severity` | string | `critical`, `high`, `medium`, `low`, `info` |
| `status` | string | Entity-specific status values |
| `sortBy` | string | Field to sort by |
| `sortOrder` | string | `asc` or `desc` |

### Standard Response Format

```json
{
  "data": [...],
  "pagination": {
    "page": 1,
    "limit": 25,
    "total": 842,
    "pages": 34
  }
}
```

Error responses:
```json
{
  "error": "Unauthorized",
  "message": "Invalid API key",
  "statusCode": 401
}
```

### Rate Limits

| Tier | Limit |
|------|-------|
| Standard API (`apiLimiter`) | 100 requests / 15 minutes per IP |
| Auth endpoints (`authLimiter`) | 5 requests / 15 minutes per IP |
| AI search (`aiSearchLimiter`) | 10 requests / 5 minutes per IP |
| File upload (`uploadLimiter`) | 20 uploads / hour per IP |
| Batch ingest payload | 10 MB max per request |
| Loopback / localhost | Exempt from all rate limits (CI, monitoring) |

### System Health, AI cost controls & TLS (admin)

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/maintenance-alerts` | Open + recently-resolved platform maintenance alerts |
| `POST` | `/api/maintenance-alerts/:id/ack` | Acknowledge an alert |
| `POST` | `/api/maintenance-alerts/run` | Run the health probes on demand (test notifications) |
| `GET` | `/api/maintenance-alerts/config` | List checks with their enabled state |
| `PUT` | `/api/maintenance-alerts/config/:key` | Enable/disable (mute) a check |
| `GET` | `/api/system/tls-certificate` | Current installed certificate info |
| `POST` | `/api/system/tls-certificate/validate` | Validate a pasted cert + key (key-match, expiry, SANs) |
| `POST` | `/api/system/tls-certificate/install` | Install the validated cert + key and reload nginx |
| `GET` | `/api/siem/ai-token-budget` | Monthly AI token limit + month-to-date usage |
| `PUT` | `/api/siem/ai-token-budget` | Set the monthly token limit (`0` = unlimited) |
| `POST` | `/api/siem/ai-task-assignments/:taskType/test` | Test the model assigned to a task (latency + model used) |
| `POST` | `/api/ai-models/:id/test` | Test a model's connection (cloud API or local runtime) |
| `POST` | `/api/logs/identify` | Identify a log's format/vendor (rule-based or AI fallback) |

---

## Documentation

The full documentation set lives in [`docs/`](docs/), with a categorized, always-current
index in **[docs/README.md](docs/README.md)**. Quick links:

| Area | Guide |
|---|---|
| First run | [GETTING_STARTED.md](GETTING_STARTED.md) |
| Architecture | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Deploy (modes, TLS, ClickHouse, AI, demo data) | [DEPLOYMENT.md](DEPLOYMENT.md) · [docs/UBUNTU_DEPLOYMENT.md](docs/UBUNTU_DEPLOYMENT.md) |
| HA, capacity & recovery (clustering, leader election, failover, benchmarks) | [docs/HA_AND_RECOVERY.md](docs/HA_AND_RECOVERY.md) |
| Configuration (every env var) | [docs/CONFIGURATION.md](docs/CONFIGURATION.md) |
| Theming & accent color (recolor from one place) | [§ Theming & Accent Color](#theming--accent-color) |
| REST API + SDK | [docs/API.md](docs/API.md) · [docs/SDK_CODE_EXAMPLES.md](docs/SDK_CODE_EXAMPLES.md) · [docs/openapi-spec.yaml](docs/openapi-spec.yaml) |
| Log ingestion & sources | [docs/LOG_INGESTION_GUIDE.md](docs/LOG_INGESTION_GUIDE.md) · [docs/SUPPORTED_LOG_SOURCES.md](docs/SUPPORTED_LOG_SOURCES.md) |
| AI models (BYO / GPU) | [docs/AI_MODEL_GUIDE.md](docs/AI_MODEL_GUIDE.md) |
| Auth, RBAC & tenancy | [docs/AUTHENTICATION_GUIDE.md](docs/AUTHENTICATION_GUIDE.md) · [docs/USER_MANAGEMENT_GUIDE.md](docs/USER_MANAGEMENT_GUIDE.md) |
| Endpoint agent (XDR) | [docs/AGENT_SPECS.md](docs/AGENT_SPECS.md) · [agent/README.md](agent/README.md) |
| Threat intel & IOCs | [docs/THREAT_INTELLIGENCE_GUIDE.md](docs/THREAT_INTELLIGENCE_GUIDE.md) |
| Security & hardening | [SECURITY.md](SECURITY.md) · [docs/SYSTEM_SECURITY_LOCKDOWN_GUIDE.md](docs/SYSTEM_SECURITY_LOCKDOWN_GUIDE.md) |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md) |

---

## Configuration

Key `.env` variables (see `.env.example` for full list):

```bash
# Required
DATABASE_URL=postgresql://user:pass@localhost:5432/exsiem_db
SESSION_SECRET=<random 64-char hex>

# AI (pick one, or none for rule-based fallback)
ANTHROPIC_API_KEY=sk-ant-...
OPENAI_API_KEY=sk-...
OLLAMA_BASE_URL=http://localhost:11434

# AI harness (all optional)
EXSIEM_PREFER_LOCAL_AI=true              # prefer auto-discovered local models in the default fallback
EXSIEM_AI_DOMAIN_LOCK=true               # prepend the cybersecurity-only domain lock to every AI call
EXSIEM_AI_TELEMETRY_RETENTION_DAYS=30    # prune ai_inference_events / ai_health_events older than N days
EXSIEM_HARDWARE_TIER_OVERRIDE=           # force a hardware tier (testing/CI), e.g. enterprise_large

# Email notifications (optional)
SENDGRID_API_KEY=SG...
EMAIL_FROM=alerts@yourdomain.com

# Performance
CLUSTER_WORKERS=4        # workers × 3 must be < pg max_connections
DB_POOL_MAX=40

# Security
COOKIE_SECURE=true       # set false if running without HTTPS
NODE_ENV=production

# Installation identity (set automatically by install.sh)
EXSIEM_INSTALL_ID=<uuid>           # stable UUID generated at install time
EXSIEM_OFFLINE=false               # set true via --offline flag; disables phone-home
EXSIEM_REGISTRATION_URL=           # webhook to POST registration payload (optional)
                                   # e.g. a Zapier/HubSpot/Airtable endpoint
```

`EXSIEM_INSTALL_ID` is generated once at install time and preserved on reinstall. `EXSIEM_REGISTRATION_URL` is empty by default — set it to receive a JSON payload when admins register their installation (company name, email, version, mode). This is completely optional; the software runs 100% without it.

---

## Support & Registration

ExSIEM follows the same model as Red Hat Enterprise Linux — the software is **100% functional forever without registration**. Registration is opt-in and only used for support contact.

When an admin registers their account, ExSIEM optionally sends a single JSON payload to `EXSIEM_REGISTRATION_URL` (a webhook you configure — Zapier, HubSpot, Airtable, Make, etc.) containing: install ID, version, deployment mode, admin email, and company name.

**Visit `/support` in the UI to:**
- View your installation ID (stable across updates)
- See your support tier (Community or Registered)
- Register your installation with a company name
- Get links to GitHub Issues and the support portal

**Air-gapped deployments:** Use `--offline` during install — phone-home is permanently disabled. The Support page shows an offline notice. No outbound requests are ever made.

---

## Changelog

### v2.23.0 (2026-07-04)

**Endpoint-agent MITRE ATT&CK coverage map**
- New `server/agentAttackCoverage.ts`: honest capability→technique map (credential-guard→T1003, process-exec→T1059/T1055, network-monitor→T1071, FIM/registry→T1547/T1543/T1546, rootcheck→T1014, threat-scan→T1027/T1105, container→T1610/T1611); response/posture/operational caps excluded
- `GET /api/agents/attack-coverage`: a technique is covered iff an active agent reports the enabling capability or an enabled rule carries its MITRE id; per-tactic + overall rollups + remediation gaps; reuses the platform MITRE catalog
- Fixed a route-shadowing bug (`/attack-coverage` was captured by `/api/agents/:id`); MITRE Coverage page gains a "Detection Rules"/"Endpoint Agent" view switcher with the agent heatmap + honest framing
- No agent change; 46-check CI suite + live verification (capabilities + a rule lit up the expected techniques)

### v2.22.0 (2026-07-04)

**Credential-theft / memory-access detection — MITRE T1003 (agent 1.18.0)**
- New `exsiem-credguard.js`: Windows LSASS access (Sysmon 10 dangerous GrantedAccess masks + 4656/4663 fallback, benign-accessor whitelist) → T1003.001; SAM/reg dumps + tool cmdlines → T1003.001/.002
- Linux auditd `ptrace`/`process_vm_readv` (→ T1003.007) + `/etc/shadow` reads (→ T1003.008) via key `exsiem_cred` (coexists with fim/exec keys); `/proc/*/mem`, gcore, mimipenguin, LaZagne cmdline heuristics; macOS keychain/dscl heuristics
- Each finding tagged with its T1003 sub-technique + fed through pre-detect; 24 built-in signatures extensible via config; rate-limited + deduped; off by default (`enableCredentialGuard`)
- 110-check CI suite + live verification (real cmdline heuristics fired on proc-mem/shadow, silent on benign; Sysmon/auditd via fixtures)

### v2.21.0 (2026-07-04)

**Fleet health SLA + stale-agent detection + auto-quarantine (agent 1.17.0)**
- Heartbeat stamps `lastHeartbeatAt` + derives healthy/degraded from cpu/ram/disk vs a per-tenant policy; a 60s sweep marks silent agents `stale`
- Transition-debounced alerts through the normal pipeline (healthy→stale = high, →degraded = medium, recovery = info) — a dead agent alerts once, not every sweep
- Optional auto-quarantine (default off) isolates a still-reachable tamper-flagged agent via active response; silent agents get detect+alert+status (can't command a dead agent — documented honestly)
- New `agent_health_policies` table + agent health columns (`npm run db:push`); `GET /api/fleet/health` + policy routes + Fleet Health page; agent now reports cpu/ram/disk in heartbeat; 44-check CI suite + live verification

### v2.20.0 (2026-07-04)

**Process-exec telemetry + process-tree lineage (agent 1.16.0)**
- New `exsiem-proctree.js`: process-execution stream with lineage — Linux auditd execve (reuses whodata's audit-tail/parse; coexists via key `exsiem_exec`) with a `/proc`-diff fallback; Windows Security 4688 + Sysmon 1; macOS `ps` diff
- Each exec carries `{pid, ppid, user, exe, cmdline, cwd, comm, parentName, parentCmd}`; the pre-detect `process` target gains `ppid`/`parentName`/`exe`/`cwd` for lineage rules; matches ride the durable spool
- Rate-limited (default 50/s) with dropped-count summary; off by default (`enableProcessExec`); banner shows the active source
- 108-check CI suite + lineage cases in agent-predetect; verified live catching a real spawned `sleep 2` with parent=node via the `/proc` poller + fixture auditd/4688/Sysmon parsing

### v2.19.0 (2026-07-04)

**Cloud metadata / IMDS enrichment (agent 1.15.0)**
- New `exsiem-cloudmeta.js`: detects AWS (IMDSv2→v1) / GCP / Azure, collects instance id, region, account/project, IAM role name, private IP; precedence AWS→GCP→Azure, cached + hourly refresh, fast-fail to null on non-cloud
- Stamps `metadata.cloud` on every event + inventory + register/heartbeat (alerts become cloud-attributable); agents UI shows a cloud badge
- Credential-safe: only the IAM role name is read (never the temporary keys), scrubbed agent-side + re-sanitized server-side; IMDSv1-enabled misconfig raises a cloud-posture finding
- New nullable `agents.cloud_metadata` jsonb (`npm run db:push` on upgrade); 73-check CI suite + live fast-fail + fixture per-cloud verification

### v2.18.0 (2026-07-04)

**Agent edge log pipeline (agent 1.14.0)**
- New `exsiem-logpipe.js`: ordered drop/sample/redact/enrich rules applied in `enqueue()` before events ship; deterministic hash-based sampling (not random); built-in redaction sets (email/ipv4/credit-card/jwt/aws-key/secret) + custom regex
- Fail-open (a rule error passes the event through unchanged) and agent-own operational events always bypass; bounded (256-rule cap, per-event budget); off by default (`enableLogPipeline`, passthrough)
- Server `log_pipeline_rules` table (priority-ordered) + machine pull + admin CRUD + Log Pipeline page; shared validator; `npm run db:push` on upgrade
- 89-check CI coverage (`agent-logpipe` 55 + `log-pipeline-api` 34) + live verification (drop/sample/redact/enrich/fail-open/bypass)

### v2.17.0 (2026-07-04)

**Fleet-wide live-query broadcast**
- `POST /api/agents/queries/broadcast` fans a read-only query out to all agents / a group / a selected set as individually-signed per-agent queries (agent unchanged); target resolution is tenant-scoped, capped at 1000, cross-tenant ids rejected
- Aggregation endpoint returns a per-host result table + summary (answered/matched/pending/failed, total rows); batch rollup status computed on read from children; new admin-only Fleet Query page
- New `agent_query_batches` table + `agent_queries.query_batch_id` (`npm run db:push` on upgrade); 39-check CI suite + live end-to-end verification across 15 agents

### v2.16.0 (2026-07-04)

**Container / Docker runtime monitoring (agent 1.13.0)**
- New `exsiem-container.js`: detects docker/podman/nerdctl (daemon-alive probe), enumerates via `ps` + batched `inspect`, normalizes 14 container fields
- Risk flags (once per container+risk): privileged/hostNet/hostPid/docker.sock-mount = error, root-user/dangerous-caps = warn; lifecycle started/stopped diff
- Pre-detection engine gains a `container` target so admins write container rules (image regex, `privileged==true`, `mountsSock==true`); matches ride the durable spool
- Off by default (`enableContainerMonitor`, min 30s); 61-check CI coverage (`agent-container` 48 + 13 predetect cases) + graceful-degradation + fixture verification

### v2.15.0 (2026-07-03)

**Certificate-pinned agent auth — mTLS defense-in-depth (agent 1.12.0)**
- Optional client-cert pinning on top of Bearer: `authenticateAgent` requires a matching cert fingerprint (TLS peer cert or trusted proxy header) whenever an agent has a pinned certificate; backward compatible (Bearer-only agents unaffected)
- Admin enroll/unpin routes + optional TOFU self-enroll; new `agents.auth_method` column (`npm run db:push` on upgrade); `exsiem-mtls.js` presents/generates a client cert via openssl, degrading to Bearer when absent
- Fixed a bug found in live testing: enforcement had gated on a never-persisted `authMethod` field, so pinned agents weren't actually enforced — now keyed on the persisted fingerprint, with a regression test; verified live 8/8
- 75-check CI coverage (`agent-mtls-api` 54 + `agent-mtls` 21). Honest scope: the TLS handshake itself is proxy/operator config, documented in agent/README.md

### v2.14.0 (2026-07-03)

**Live query — on-demand fleet interrogation (agent 1.11.0)**
- New `exsiem-livequery.js`: 9 read-only allowlisted query types (processes, connections, listening_ports, users, installed_package, file, find_file, service_status, kernel_modules) answered by the collectors the agent already has
- Signed + TTL-bounded like active response (`server/liveQuery.ts` mirrors `activeResponse.ts`); admin enqueue + history routes + two Bearer machine endpoints; new `agent_queries` table (`npm run db:push` on upgrade)
- Read-only by design (fixed collector allowlist, no shell); server bounds results (5000 rows / 2 MiB), agent caps rows/time/hash-bytes/walk; Live Query dialog on the agents page
- 77-check CI coverage (`agent-livequery` 36 + `live-query-api` 41) + live verification with real collectors

### v2.13.0 (2026-07-03)

**Agent self-protection / anti-tamper (agent 1.10.0)**
- New `exsiem-selfprotect.js`: sha256-baselines the agent's own runtime modules (incl. itself) and reports HIGH-severity tamper on modify/add/remove
- Config-tamper detection: flipping a monitor `enable*` flag true→false is an error, benign edits warn (before/after flag diff)
- Records stop signals before flush (survives kill via spool) and catches `kill -9` via a missing clean-exit marker on next start; managed/systemd/upgrade restarts distinguished from suspicious kills
- Self-upgrade handshake re-baselines silently so a legitimate signed upgrade never false-alarms; off by default (`enableSelfProtection`); 62-check CI suite + live verification. Tamper-evident, not tamper-proof (run under systemd)

### v2.12.0 (2026-07-03)

**Network connection monitoring + C2 detection (agent 1.9.0)**
- New `exsiem-netmon.js`: enumerates established/listening connections (Linux `/proc/net` hex-parsed with pid/process resolved via socket inodes; Windows netstat/tasklist; macOS best-effort)
- Reports new external outbound connections (baseline-diffed, internal ranges skipped by default) and flags C2 beaconing via inter-arrival cadence (regular = beacon, irregular/persistent = quiet)
- Pre-detection engine gains a `connection` target so admins write connection rules (remoteIp/remotePort/proto/process/direction) in the existing UI; matches ride the durable spool
- Off by default (`enableNetworkMonitor`, min 15s interval); 67-check CI suite + live verification (real connections enumerated with process names)

### v2.11.0 (2026-07-03)

**Fleet ergonomics (agent 1.8.0)**
- Agent groups: a group config template deep-merges with per-agent overrides (objects merge, arrays replace, agent wins); machine config endpoint returns the resolved config + effective `configUpdatedAt = max(agent, group)`, so a group edit re-pulls every member; admin CRUD + Agent Groups page + per-agent group selector
- Signed self-upgrade (off by default): server publishes `GET /api/agents/version` with per-file sha256 + HMAC signature; agent semver-compares, verifies every file (all-or-nothing), backs up to `.bak`, atomically swaps, and restarts (systemd or bare) with a fail-to-start rollback guard
- Fleet UI: per-agent reported-vs-current version, "outdated" badges, fleet summary, auto-upgrade toggle (flip fleet-wide via a group template)
- New `agent_groups` table (`npm run db:push` on upgrade); 128-check CI coverage + live verification (config merge + good/bad manifest swap)

### v2.10.0 (2026-07-03)

**Agent-side pre-detection (agent 1.7.0)**
- Server-pushed local detection engine: JSON rules over processes (cmd/user) and log lines (line/source), conditions regex/contains/equals with any/all, optional thresholded sliding windows (e.g. 5 failed logins in 60s → one brute-force event), MITRE-tagged
- Runs on the endpoint, so threats are flagged even when the server is unreachable; detections buffer in the durable spool and deliver on reconnect
- Former 11 hardcoded process patterns become preserved MITRE-tagged defaults; server-pulled + inline rules add to them; on by default (`enableLocalDetection`)
- New `agent_detection_rules` table (distinct from the server correlation engine) + admin CRUD + Agent Detection Rules page; 79-check CI coverage + live on-box verification

### v2.9.0 (2026-07-03)

**On-endpoint threat scanning (agent 1.6.0)**
- FIM-flagged files scanned against known-bad hashes (MD5/SHA-1/SHA-256, lazy multi-algo) and a pure-JS YARA-subset engine (text/hex/regex strings; any/all/N-of-them/boolean conditions) — no external yara binary
- Central `threat_rules` management (admin CRUD, per-tenant enable/disable) pulled over a Bearer machine endpoint and merged with inline config; new Threat Rules page
- Off by default (`enableThreatScan`), piggybacks FIM add/modify (no extra walk), size cap + time budget + event cap; matches raise `source=threat-scan` malware events with who-data while preserving the FIM event
- 82-check CI coverage + live on-box verification (hash + YARA both fired, size cap honored)

### v2.8.0 (2026-07-03)

**Application-dependency CVE scanning + Windows missing-update inventory (agent 1.5.0)**
- Agent walks dependency lockfiles (npm, PyPI, Go, RubyGems, Packagist, crates.io, NuGet, Maven — lockfiles only, no code execution, bounded walk + 5000-dep cap, prunes node_modules/vendor/.git) and reports `{name, version, ecosystem}` on inventory
- Server `runDependencyScan` groups by ecosystem and reuses the OSV matcher; findings tagged `source=osv-dep` + `package_ecosystem`, reconcile namespaced by source so OS and app-dep scans never resolve each other
- Windows: installed-KB + pending-update inventory surfaced as `source=windows-update` findings labeled "Missing security updates" (honest — OSV has no Windows-OS ecosystem)
- Vulnerabilities page gains a source/ecosystem facet; `enableDepScan` off by default; 76-check CI suite + live 1,117-dep parse in 14ms

### v2.7.0 (2026-07-03)

**Active response (agent 1.4.0)**
- Server-commanded agent actions: block_ip/unblock_ip, kill_process, disable_user, isolate_host/unisolate_host — per-OS (iptables/netsh, usermod/net user)
- Signed action queue over the authenticated config channel with full audit trail (requester, reason, outcome); admin-gated; `enableActiveResponse` off by default
- Guardrails: never kill pid 1 or the agent's own process, never block/isolate away the SIEM link, never disable root; failed commands report `failed` without crashing the poll loop
- New `agent_actions` table (`npm run db:push` on upgrade); per-agent Response + History dialogs shown only when the agent reports the capability; 82-check CI coverage + live iptables verification

### v2.6.0 (2026-07-02)

**Agent hardening (agent 1.3.0)**
- Durable on-disk log queue: bounded NDJSON spool with oldest-first eviction, at-least-once replay after reconnect, crash-safe shutdown persistence; `queueMaxDiskMb` local/remote config; 43-check CI suite + live crash/replay simulation
- Rootkit & anomaly checks (`enableRootcheck`): hidden processes (/proc vs ps), kernel-hidden listening ports (/proc/net vs ss), new-SUID/SGID baseline audit with high-risk path escalation, sticky-bit + unowned-file spot checks; 83-check CI suite + live positive detection test
- FIM who-data (`enableWhodata`, Linux/auditd): FIM change events carry who made the change (user via auid, pid, exe, comm, syscall) joined from auditd watch rules the agent adds and removes surgically (never flushes the ruleset); degrades honestly when auditd is absent
- Windows registry FIM (`registryPaths`): poll-based value diffing of Run/RunOnce, Services, IFEO, and Winlogon persistence keys with per-key baselines; Run/IFEO/Winlogon changes are errors, Services warns; 146-check CI suite covering both features

### v2.5.0 (2026-07-02)

**CVE vulnerability detection (new)**
- Agent package inventory correlated against OSV.dev (Ubuntu, Debian, Alpine, Rocky, Alma, openSUSE): CVE IDs, CVSS v3 scores, severity, fixed-in versions
- Automatic scan on every agent inventory push + per-asset on-demand rescan; active→resolved lifecycle when patched inventory arrives
- New **Vulnerabilities** page: summary cards, severity/status/hostname filters, OSV + NVD links; "Scan for CVEs" on endpoint assets
- New `vulnerability_findings` table (run `npm run db:push` on upgrade)

**Parsers validated against real data**
- 397 authentic vendor log lines across ~180 products: baseline 88% correct routing / 215 field gaps → **100% routing, 0 gaps**
- 15 parsers added, 34 extended, 24 misroutes fixed, ~150 field-extraction bugs fixed
- Corpus is a permanent CI gate (`tests/parser-corpus.test.ts`)

**Docs** — native endpoint agent API reference, Vulnerabilities/Agents feature rows, versioning made consistent

_(v2.4.0 — full security scan with authorization fixes, accessibility pass: see [CHANGELOG.md](CHANGELOG.md#240---2026-06-27).)_

### v2.3.0 (2026-06-25)

**System Health & maintenance alerting (new)**
- New **System Health** page (`/system-health`, admin) — view/acknowledge/mute maintenance alerts, run probes on demand, and manage the TLS certificate in one place
- Maintenance engine with **9 health probes** (database, ClickHouse, disk, ingestion stall, AI model failures, DB connection pool, backups, license expiry, TLS-cert expiry) that alert operators on **state transitions** (open / escalate / recover) via email **and** notification channels (Slack/Teams/webhook), never per-cycle
- Per-check enable/disable; alerts target operators (superadmin/admin), not customer tenants; every probe fails open

**Easy TLS certificates**
- Paste → **validate** (confirms key matches cert, shows subject/SANs/expiry) → **install** (writes nginx cert paths, backs up old, reloads nginx) from System Health — no SSH / nginx editing
- `install.sh --enable-cert-ui` drops a tightly-scoped sudoers helper (one fixed root command, no wildcards) so **Install** is one click; otherwise it returns a single copy-paste command. `uninstall.sh` removes both.

**AI cost controls & operations**
- **Monthly AI token budget** per tenant — AI pauses (falls back to rules) when the cap is hit; **email + notification-channel alerts at 80 % and 100 %**
- **Per-task connection Test** button (runs the real task→model routing); **AI Models** test now actually contacts local runtimes (Ollama/vLLM/llamafile) instead of faking success
- Per-task **ⓘ help** (hover tooltip + details popup) explaining what each AI task controls and its phase

**AI pipeline**
- BLADE/UEBA now **auto-triages** high/critical anomalies with the LLM on detection, **creates offenses** (not just alerts) with AI incident **narratives**
- Threat-hunt AI analysis routed through the model-phasing layer (was hardcoded to a cloud model + env keys)
- New `POST /api/logs/identify` (Phase-1 format/vendor identification)

**Custom dashboards**
- AI-generated dashboards now **persist their widgets** (were silently dropped) and **every widget type renders real data** (added 7 previously-placeholder renderers)
- Dashboard **refresh button + auto-refresh** (auto-starts after creation) and a "click Refresh" prompt

**UI fixes**
- Toast notifications no longer render with a transparent background or a hidden/undismissable close button; fixed two transparent recharts tooltips
- Installer test suite: shellcheck-clean `install.sh`, corrected a stale `limits.conf` backup check

### v2.2.0 (2026-06-24)

_Consolidated from commit history between v1.3.0 and v2.3.0 (intermediate versions were not separately tagged)._

**Multi-tenant & onboarding**
- Canonical **default tenant** so a fresh superadmin sees all data out of the box; superadmin resolves to a concrete tenant on every page; **tenant switcher** (own / specific / all tenants)
- Bootstrap superadmin now joins the default tenant (fixes an empty `/api/users`); seed default **RBAC roles** for the default tenant
- Demo seed populates security/auth, source-health, assets, attack-chains, cases and hunts modules; fixed Fleet 500s

**Detection & correlation**
- Seed the **full rule library per tenant** + fix correlation worker-pool exhaustion; default gate rule (VMware = authentication-only)
- Correlation rules: server-side **pagination + search** (was capped at 50)
- Agent management adds **OpenTelemetry** as an agent type; removed the legacy SOC View page

**BLADE / ingestion**
- Fixed BLADE profile bloat + broken anomaly dedup; added on-demand BLADE/UEBA analysis (`POST /api/ueba/analyze`)
- Fixed remote log ingestion (agent-key / API-key auth without a session); route untenanted syslog to the default tenant
- Hardened log-ingest endpoints with per-request entry caps (DoS bound)

**Installer & audit findings**
- Installer discovers the real PostgreSQL port and gives actionable schema-init failures; port 80/443 preflight + dpkg recovery; `validate-install` scans the real log source
- `uninstall.sh` guards against dropping system DB roles/databases; errorSanitizer preserves intentional 5xx messages

**Routes, navigation & UI**
- Route cleanup: surfaced stranded admin / orphaned / URL-only pages in nav, dropped 11 dead aliases; added a **route-manifest check** in CI; Mobile App + SOAR Playbooks nav entries
- Fixed object-storage 503 leak, attack-chains crash, and a Zero-Trust assessment that could stall the UI under volume; replaced faked dashboard stats with real data
- Fixed transparent cards/popovers/tooltips (wrapped theme colors in `hsl()`)
- Added crash/perf/soak test harnesses (detail-view, per-page latency, leak detection)

### v1.3.0 (2026-06-14)

**Security hardening**
- **RBAC fail-safe**: Unknown/missing roles now default to `viewer` (minimum privilege) instead of `analyst` — prevents privilege escalation on invalid session data
- **TOTP replay prevention**: TOTP codes are now tracked in a per-user in-memory cache for 90 seconds — a captured code cannot be replayed within the same validity window; applies to login, MFA enable, and MFA disable flows
- **SSRF guards**: Added SSRF validation to `federatedSearch.ts` ping and search fan-out paths; SOAR `api_call` and webhook URLs were already guarded
- **Mass-assignment fix**: PATCH `/entity-profiling-configs/:id` now uses an explicit field whitelist instead of spreading `req.body` directly into the DB update

**Data integrity fixes**
- **Dual-write loss (Critical)**: `batchLogWriter.ts` — when ClickHouse succeeds but PostgreSQL metadata fails, the batch is now requeued with `_pgOnly: true` so metadata is never silently lost
- **Cold storage compression (Critical)**: NDJSON files exported to cold tier were written uncompressed to `.ndjson.gz` keys, causing decompression failures on retrieval; now correctly gzip-compressed
- **Cold→frozen migration (Critical)**: When using a single bucket for both cold and frozen tiers, the object key was being renamed in the DB without moving the file; objects are now only relabeled in-place
- **S3/GCS/MinIO writes (Critical)**: `storageTieringEngine` was calling the wrong method for remote bucket writes, silently falling back to local storage and then deleting the source rows; now uses `putRawObject()`
- **Attack-path orphans**: `causalityEngine.ts` — attack path INSERT is now inside the same transaction as nodes/edges; previously a node/edge failure left an orphan path row
- **Alert number race**: Removed non-atomic `getNextAlertNumber()` (SELECT max()+1); `alertNumber` is a PostgreSQL `serial` column and is assigned atomically

**Concurrency fixes**
- **SOAR concurrent limit**: Per-playbook concurrent execution limit check (COUNT) + INSERT now happen inside a single advisory-locked transaction, eliminating the TOCTOU race
- **SOAR dedup**: Advisory lock now covers row insertion so the dedup guarantee holds across commit
- **SOAR cooldown**: Cooldown re-read from DB inside the advisory transaction; burst triggers can no longer all pass a stale cached `lastExecutedAt`
- **UEBA dedup**: Anomaly SELECT-check + INSERT now under per-tenant advisory lock to prevent concurrent workers from both seeing empty dupSet
- **UEBA risk score**: Risk score updates now use `SET risk_score = LEAST(100, COALESCE(risk_score,0)+delta)` SQL expression — eliminates non-atomic read-modify-write loss under concurrency

**Scheduling fixes**
- **Saved search cron**: Parser now handles daily (`0 H * * *`) and weekly (`0 H * * D`) patterns; previously only `*/N` and hourly were recognized
- **Scheduler overlap**: `savedSearches.ts` and `storageTieringEngine.ts` schedulers now use in-flight guards to prevent concurrent cycle overlap
- **Report scheduler stub**: Scheduled and on-demand reports now actually invoke `generateReport()` — the scheduler was previously a no-op that only updated `last_run_at`

**Performance (N+1 elimination)**
- `retentionEngine.ts`: Pre-fetch all tenant policies in one `inArray` query
- `ollamaDiscovery.ts`: Batch-check existing models with `inArray` before inserting
- `artifactLifecycle.ts`: Parallel batch-update offense links via `Promise.all`
- `routes/productionSiem.ts`: MITRE technique queries now select only required columns with `LIMIT 5000`

**Other fixes**
- `netflowCollector.ts`: Flows received before tenant ID resolves are now dropped rather than written with `tenant_id=null`
- `index.ts`: Added `wsManager.shutdown()` and `stopIngestForwarder()` to graceful shutdown
- `logGate.ts`: Added hard-eviction to dedup LRU map when TTL sweep doesn't free enough entries

### v1.2.0 (2026-05-22)

**Installer hardening — Ubuntu 24.04 production-ready**
- **INST-001 (Critical)**: `log()` helper now defined before first use — raw installer no longer exits 127 on Ubuntu 24.04
- **INST-002**: TimescaleDB package version is auto-detected from the running PostgreSQL major version (`timescaledb-2-postgresql-{N}`) instead of being hardcoded to `-16`
- **INST-003**: Database credential smoke test after `setup_database()` — auto-repairs missing `GRANT` privileges and retries before writing `.env`
- **Hostname resolution**: `_ensure_hostname_resolves()` adds the server hostname to `/etc/hosts` early in startup, eliminating `sudo: unable to resolve host` noise
- **Nginx verification**: Post-config curl retry loop (5 attempts, 2s sleep) confirms port 80 is responding; prints a clear warning with diagnostic command if not
- **Better install summary**: Final banner prints both loopback (`127.0.0.1:5000`) and network IP; live backend curl health-check confirms the app is up before the installer exits

**Server reliability fixes**
- **DDL race condition (High)**: `scheduled_reports`, `data_export_webhooks`, and `threat_hunts` tables were being created by all 6 cluster workers simultaneously on startup, causing PostgreSQL DDL lock conflicts. All three `CREATE TABLE IF NOT EXISTS` calls are now gated behind `workerId() <= 1` (runs on first worker or single-process mode only)
- **Duplicate scheduler init**: `initReportScheduler()` was called both from `routes.ts` (all workers) and `index.ts` (worker 1 only). Removed the unguarded duplicate; worker-1-only call remains
- **Health endpoint liveness vs. readiness (High)**: `/api/health` previously returned `status: healthy` even when feature modules failed to initialize. The response now includes a `modules` object — `reportScheduler`, `dataExport`, and `threatHunting` each show `"ready"` or `"degraded"` based on whether their backing tables are present

**UI fix**
- **UI-001**: Authenticated users navigating to `/login` now redirect immediately to `/` instead of rendering a 404 "Page Not Found" screen

### v1.1.0 (2026-05-21)

**SOAR Visual Canvas (Tier 1)**
- Drag-and-drop playbook builder powered by @xyflow/react — four custom node types: Trigger (cyan), Action (blue), Condition (diamond/amber), End (emerald)
- Auto-layout with `buildPlaybookGraph()` converter; properties panel on node click; List ↔ Visual mode toggle

**Auto Case Management (Tier 2)**
- `autoCreateCaseForOffense()` — idempotent auto-case creation on high/critical offense creation or severity escalation
- SLA wired automatically: critical → P1 due in 4h, high → P2 due in 24h; duplicate check prevents double-creation

**MSSP White-Label Branding (Tier 2)**
- Per-tenant logo, primary/accent CSS variables, and custom CSS injected at runtime via `/api/branding`
- `/branding` settings page with live preview panel; Paintbrush nav entry for admins

**Asset Risk Scoring Engine (Tier 2)**
- Formula: `criticalityWeight × alertScore × exposureMultiplier`, normalized 0–100
- Public IPs get 2× exposure multiplier; scores refresh every 15 minutes; `GET /api/assets/risk-summary` returns top-10 highest-risk assets

**ExQL True LRU Cache (Tier 3)**
- Parse cache upgraded from FIFO to true LRU using Map delete-and-reinsert on hit; 26× speedup confirmed on cache hits

**Bug fixes**
- `incidentNarrativeEngine`: Drizzle ORM column reference in raw SQL template fixed (`offense_notes.tags` not `${offenseNotes.tags}`)
- `edrCollectors`: All 7 pollers returned stale cursor on empty result → infinite re-poll; fixed to advance cursor to `NOW()`
- `timescaledbSetup`: `INTERVAL ${days}` → `INTERVAL '${days} days'` (PostgreSQL syntax error)
- `routes.ts`: Added missing `GET /api/edr-collectors/:id` route (SPA catch-all was returning HTML instead of JSON)

### v0.9.0 (2026-05-14)

**ExQL v3.3 — 50 virtual sources, 30+ shortcuts, full English natural language queries**
- **50 virtual sources**: type the attack type or platform name directly — `ssh`, `rdp`, `smb`, `ldap`, `kerberos`, `aws`, `azure`, `gcp`, `o365`, `powershell`, `registry`, `wmi`, `scheduled_tasks`, `tor`, `honeypot`, `bruteforce`, `lateral`, `exfil`, `c2`, `ransomware`, `exploit`, `scanning`, `blocked`, `failed`, `privileged`, `admin`, `compliance`, `mobile`, `ot`, `devops`, `chat`, `backup`, `supply_chain`, and more
- **30+ field shortcuts**: `host:` `src:` `dst:` `hash:` `file:` `cmd:` `url:` `status:` `method:` `cve:` `family:` `verdict:` `agent:` `sensor:` `tactic:` `technique:` `mitre:` `alert:` `offense:` `bytes:` `since:` `before:`
- **Standalone severity/action shortcuts**: `high:` `med:` `low:` `crit:` `warn:` `error:` `blocked:` `failed:` `allowed:` `denied:` `success:` — no value needed
- **Full expression evaluator**: `eval` pipe now supports `if()`, `case()`, `cidrmatch()`, math, string ops, `age_minutes()`, `strftime()`, multi-value functions and 80+ built-in functions
- **6 new pipes**: `transaction` (session grouping), `sequence` (ordered event patterns), `makeresults` (test data), `multisort` (multi-field sort), `multistats` (multiple aggregates × multiple group keys), `join`
- **No schema knowledge needed**: queries read like plain English — `lateral user:admin last 7d | count by sourceIp | head 10`

**ExQL v3.2 — expression evaluator and session analytics**
- Full recursive-descent expression parser wired into `eval` pipe
- `transaction by field maxspan=5m` — group events into sessions with duration/count
- `sequence [field=value] [field2=val2]` — find ordered multi-step attack patterns
- `multistats count, avg(threatScore) by source, category` — multi-dimensional aggregation

**ExQL v3.1 — 26 virtual sources and 19 new pipes**
- Virtual sources for WAF, DLP, vuln scanners, containers, Windows/Sysmon, Linux, NetFlow, IAM, audit, CDN, API gateway, OSQuery
- Pipes: `streamstats`, `eventstats`, `mvexpand`, `rex`, `delta`, `accum`, `addtotals`, `transpose`, `ioclookup`, `bin`, `replace`, `coalesce`, `concatv`, `split`, `urldecode`, `base64decode`, `len`, `risk`, `lookup`
- 185 example queries across 36 categories

### v0.8.4 (2026-05-10)

**ExQL v2.0 — comprehensive query language expansion**
- **5 new queryable sources**: `assets`/`network`, `rules`/`correlations`, `users`, `playbooks`, `agents` — all with tenant isolation and field whitelisting
- **9 new shortcuts**: `cve:CVE-2024-XXX`, `proto:tcp`, `severity:critical`, `category:malware`, `action:block`, `app:nginx`, `net:10.0.0.0/24` (CIDR), `today`, `yesterday`, `this week`, `this month`
- **10 new pipe commands**: `rare N field` (least-frequent), `sample N` (random), `timechart span=1h count`, `fillnull value=X`, `fields - f1 f2` (exclude), `limit N` (alias for head), `extract "regex" from field as name`, `format json|csv`, `rare` aggregation in all sources
- **44 example queries** organized into 8 categories (Threat Hunting, Incident Response, User Behavior, Network Analysis, Detection Engineering, IOC/Threat Intel, Infrastructure, Compliance)
- **Security hardening**: users source never returns `passwordHash`, `mfaSecret`, `backupCodes`; agents source never returns `apiKey` or `apiKeyHash`

**ExQL Explorer UI — complete redesign**
- Dark navy design language matching the rest of the platform
- Query template library organized by category with icons, click-to-load, copy button
- Row click → expand full JSON record with copy-to-clipboard
- CSV and JSON export buttons
- Aggregation results: color-coded multi-bar charts with percentage labels
- Query history: 30 entries, re-run or load without running, clear all
- Improved result table: severity/status cells auto-badged, overflow count, "showing N of total" footer

**Role-Based Access Control (RBAC)**
- Four-tier role hierarchy: `analyst < content_developer < admin < superadmin`
- Backend: `requireAdmin` and `requireContentDev` middleware in `server/rbac.ts` — 15+ endpoints guarded
- Frontend: `RoleGuard` component, `AdminOnly`/`ContentDevOnly` convenience wrappers, `useRole` hook
- Role-filtered sidebar: `PLATFORM` section hidden from analysts and content developers
- Role chip in sidebar: color-coded badge (Analyst=blue, Content Dev=violet, Admin=amber, Super Admin=red)
- 9 admin-only pages with full-page "Access Restricted" UI: integrations, storage, backup, billing, audit logs, tenants, roles, users
- 3 content-dev pages guarded: correlation rules, SOAR playbooks, AI harness
- Analysts can upload evidence/screenshots to offense notes and cases (file upload correctly open to all authenticated users)

### v0.8.3 (2026-05-11)

**Installer improvements**
- **Data-safe reinstall**: Running `install.sh` on an existing installation now preserves the database and all data — the old behavior dropped and recreated the database on every reinstall
- **Secret preservation**: `SESSION_SECRET`, `FIELD_ENCRYPTION_KEY`, and `EXSIEM_INSTALL_ID` are preserved from the existing `.env` on reinstall — changing these values previously made all encrypted data unreadable
- **`--offline` flag**: Disables all outbound phone-home for air-gapped / no-internet environments; sets `EXSIEM_OFFLINE=true` in `.env`
- **Stable install UUID**: `EXSIEM_INSTALL_ID` is generated once at install time and preserved on every subsequent update
- **`--help` updated**: All flags documented in help output

**Uninstaller improvements**
- **Old-version compatibility**: Uninstall is now tested against both current and older ExSIEM deployments
- **Safe sysctl.conf cleanup**: Replaced open-ended `sed` range delete with per-key deletion — no risk of removing unrelated kernel parameters
- **Node.js full cleanup**: Removes `/opt/node22`, `/opt/node20`, `/opt/node18`, `/opt/nodejs` directories and `/usr/local/bin/{node,npm,npx}` symlinks
- **PostgreSQL version detection**: Uses `dpkg -l` to find installed `postgresql-NN` packages and removes them all (not just `postgresql`)
- **Broader process cleanup**: Kills processes by service user and multiple path patterns — catches old versions that ran from different directories
- **limits.conf backward compat**: Removes entries written by both current and older installer formats
- **init.d cleanup**: Removes SysV init.d scripts and rc*.d symlinks for systems that used the legacy init system

**Registration / Support (RHEL-style phone-home)**
- New **Support page** at `/support` — shows installation ID, registration status, and support tier
- Optional registration sends a JSON payload to `EXSIEM_REGISTRATION_URL` (configurable webhook) when an admin registers — software works 100% without this
- `companyName` field added to user registration
- `GET /api/support/status` and `POST /api/support/register` API endpoints
- Pending pings are stored in the database and retried on next server start (handles offline-at-registration scenarios)
- Support card added to the Home dashboard

### v0.8.2 (2026-05-07)
- **Security**: Fixed CSS class injection in email templates — severity now validated against whitelist before use in HTML class attributes
- **Security**: Fixed `getOffensesByThreatId` missing tenant isolation — cross-tenant offense queries no longer possible
- **Security**: Enhanced SSRF protection — decimal/hex/octal IP notation, IPv6 ULA, link-local, and carrier-grade NAT ranges now blocked in webhook targets
- **Reliability**: Added UEBA anomaly deduplication — same anomaly type for same entity no longer inserted multiple times per analysis cycle
- **Reliability**: Fixed SOAR `create_ticket` leaving unresolved `{{placeholder}}` tokens in offense titles
- **Performance**: Replaced N+1 `linkLogToOffense` loop with single batch insert
- **Feature**: Added `email` channel handler to realtime pipeline notification dispatch — alerts now route to configured email channels
- **Feature**: Added `linkLogsToOffense` batch method to storage layer
- **Bug**: Fixed API key validation not checking `isActive` and `expiresAt` — revoked/expired keys no longer accepted
- **Bug**: Fixed notification payload missing `message` field — all integrations (Slack, Discord, Teams, etc.) were silently failing
- **Bug**: Fixed HIBP dark web monitor circuit breaker — 5 consecutive failures now pause scanning for 30 minutes
- **Bug**: Fixed syslog drop stats not being counted — `syslogDropStats` now tracks oversized, lookup-failed, and batch-dropped messages
- **Bug**: Fixed multi-chunk batch log INSERT not wrapped in transaction — partial commits on failure no longer possible
- **Bug**: Fixed entity profile race condition — `onConflictDoUpdate` now used instead of check-then-insert
- **Bug**: Fixed plaintext email storage in credential breach records — only SHA-256 hash stored now (GDPR)
- **UI**: Fixed custom dashboard widget `dataSource` name mismatch (underscores vs hyphens) — all widgets now load correctly
- **UI**: Fixed threat heatmap always showing empty — real DB aggregation query now supplies data
- **UI**: Fixed SOC dashboard wrong health endpoint — `/api/source-health` used instead of non-existent `/api/log-sources/health`
- **UI**: Fixed billing dashboard hardcoded mock data — real API called for invoices and usage

---

## License

**ExSIEM** is published by **Stump Industries, LLC**.
`Copyright (C) 2024-2026 Stump Industries, LLC`

ExSIEM is **free and open source** under the **GNU General Public License v2.0**
([LICENSE](LICENSE)). You may run, study, modify, and redistribute the whole
product under the GPLv2, with no "enterprise-only" code and no feature gating
(see [LICENSING.md](LICENSING.md)).

Development is funded through **optional** paid services — managed hosting
(**ExSIEM Cloud**) and **support** subscriptions — which are services offered
alongside the software and never change or restrict the GPLv2 license of the
code.

On first use the app shows a short **Free Software Notice** (GPLv2 + no-warranty
disclaimer). Contributions are accepted under the GPLv2 — see
[CONTRIBUTING.md](CONTRIBUTING.md).

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports and PRs welcome at https://github.com/Arkus626/ExSIEM-fixed/issues.

---

<sub>ExSIEM — a Stump Industries, LLC product. Copyright (C) 2024-2026 Stump Industries, LLC. Free software under the GNU GPL v2.</sub>
