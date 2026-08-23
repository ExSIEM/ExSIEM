# First-run experience — open design work

Source: the Build 59 new-administrator review (a walkthrough of a fresh install by a
reviewer who had not seen the product before). Ten items were raised. Five were
**truthfulness defects** — the product asserting something it had not verified — and were
fixed in 2.1093.0:

| Fixed | What it was |
|---|---|
| Launch step | "Your ExSIEM platform is ready for production use", stated unconditionally in the same box that lists log upload and AI keys as still-to-do |
| Second exit path | *Go to Dashboard* inside step 8 was a raw `window.location.href = "/"`, bypassing the completion mutation the footer button runs |
| Report provenance | Investigation reports rendered identically whether a model wrote the narrative or the rule-based fallback did |
| Ingestion probe | Reported green on a platform that had never received a single event |
| Notification step | "Configure how your team receives security alerts" over four checkboxes that configure no delivery |

The remaining five items are **product design**, not defects. They are recorded here with
the reviewer's rationale so the next session sees them rather than rediscovering them.
Nothing below has been implemented.

---

## ADM-01 — Readiness state model and gate

**Reviewer's point.** The wizard's completion is the only "you are set up" signal the
product gives, and it means nothing operationally: it records an organisation profile.
There is no state that answers *is this platform actually monitoring anything?*

**What it would take.** A first-class readiness model with named, independently verified
conditions — at least: a log source has delivered events; an alert channel has passed a
send test; an AI model has answered a probe; a backup has completed and been verified
restorable. Each condition owns its own probe (several already exist in
`server/maintenanceMonitor.ts`), and the dashboard renders the aggregate.

**Status.** Not started. 2.1093.0 does the honest half — the launch step now says which of
these are unverified and links to the page that verifies each — but it links out rather
than reporting state, because no state exists to report.

**Note for whoever picks this up.** The probes in `maintenanceMonitor.ts` are close to what
this needs and already distinguish `ok` / `warning` / `critical` / `disabled` / `unknown`
carefully. Building readiness on top of them is more likely to stay truthful than a second
parallel notion of health.

---

## ADM-02 — Source activation guidance

**Reviewer's point.** After finishing the wizard there is no obvious next action. The Log
Sources page lists supported source types but does not tell a new administrator how to make
one of them start sending — which agent, which port, which syslog line to paste into their
firewall.

**What it would take.** Per-source-type activation instructions at the point of adding the
source: the concrete config snippet, the listener address this install is actually
listening on, and a "waiting for first event / first event received at HH:MM" indicator.
`docs/LOG_INGESTION_GUIDE.md` and `docs/SUPPORTED_LOG_SOURCES.md` have much of the content;
it is not surfaced in the product.

**Status.** Not started.

---

## ADM-06 — Demo / sample-data mode

**Reviewer's point.** An empty install shows empty dashboards, so a new administrator
cannot tell a working product with no data from a broken one, and cannot evaluate the
product before committing to a log-source integration.

**What it would take.** A clearly-labelled sample dataset that can be loaded and then fully
removed, with every view it populates marked as demo data. The labelling is the hard part
and the reason this is not a small job: sample offenses that are indistinguishable from
real ones would be a worse defect than the empty state, and squarely the class of problem
the five fixes above were about.

**Status.** Not started. Seeders exist for reference data (parsers, rules, playbooks) but
not for synthetic telemetry presented as demo.

---

## ADM-07 — MSSP wording and the single-tenant path

**Reviewer's point.** Onboarding and navigation assume a multi-client MSSP deployment —
"clients", tenant switchers, per-client dashboards. An internal security team installing
this for one organisation has to read past all of it, and there is no "just me" option.

**What it would take.** A deployment-shape question early in onboarding (single
organisation vs. managing clients) that suppresses the MSSP vocabulary and the client
selector when it isn't relevant. Wording change plus conditional navigation; no data-model
change — the tenant model already supports a single tenant fine.

**Status.** Not started.

---

## ADM-08 — Apply the wizard's answers to real configuration

**Reviewer's point.** The wizard collects notification preferences, AI model choices,
network assets and security policies, and stores them as onboarding progress. Several of
those answers configure nothing: the notification preferences in particular are recorded
and never read.

**What it would take.** Each step writes through to the subsystem it names — the
notification step creates (and test-sends to) a real channel, the AI step writes a model
configuration and probes it, the asset step creates asset records. Steps that cannot
complete without an external credential should say so and defer, rather than accepting the
answer and dropping it.

**Status.** Not started. 2.1093.0 relabels the notification step to say plainly that it
records a preference and configures no delivery — that is a truthful description of the
current behaviour, not a fix for it. This is the item that removes the need for that label.

---

## ADM-09 — Team invitation and MFA on first run

**Reviewer's point.** The wizard's Team Setup step does not invite anyone, and nothing in
the first-run path prompts the administrator to enable MFA on the account that just got
full control of a security platform.

**What it would take.** A real invitation flow in the step (email invite, role assignment,
pending-invite list), and an MFA enrolment prompt for the initial administrator. Both
subsystems exist — see `docs/USER_MANAGEMENT_GUIDE.md` and
`docs/AUTHENTICATION_GUIDE.md` — they are simply not on the first-run path.

**Status.** Not started.

---

## ADM-10 — Navigation friction

**Reviewer's point.** The sidebar is long and flat, and a new administrator cannot tell
which of the pages matter on day one. Finding Log Sources after the wizard took the
reviewer several attempts.

**What it would take.** Grouping, and a first-run emphasis on the handful of pages that
constitute setup. Depends on ADM-01 to know which those are for a given install.

**Status.** Not started.

---

## Two review claims that did not reproduce

Recorded so they are not re-investigated from scratch.

**"Fabricated analysis."** The review reported that Run Investigation claimed 11 attack
phases and 7 IOC matches on an offense whose artifact panel showed 0 IOCs, and read this as
invented output. The counts are computed, not invented: `attackPhases` comes from
`buildRuleBasedAttackPhases` over the related-log window and `iocMatches` from
`lookupIocMatches` against `ioc_entries`, both in `server/autonomousInvestigator.ts`. They
are computed over the related-log window, which is a wider set than the offense's own
artifacts — so the two numbers were never measuring the same thing. The real defect was
that nothing said so, which is the provenance and evidence-scope fix in 2.1093.0.

**"TLS certificate OK when no certificate exists."** The certificate probe already returns
`critical` when `SSL_CERT_PATH` is set and no certificate is present there (an earlier
false-OK, fixed before this review). It returns `ok` only when the path is unset, reading
that as TLS terminated upstream. That is an assumption rather than a false status, and
2.1093.0 makes the probe say so in its message; the status is unchanged because the probe
genuinely cannot see a reverse proxy from inside the process.
